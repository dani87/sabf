// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Running commands: run(), sleep() and the env dict. Commands never go through a shell: each
// argument of run() is exactly one argv entry, so spaces and quotes in values can't split or
// inject anything.

#define _GNU_SOURCE  // clone

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "lang.h"
#include "serve.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

extern char **environ;

#define WRITE_CHUNK    65536
#define COMMAND_SHOWN 200   // characters of the command shown in error messages
#define STDERR_SHOWN  300   // bytes of the last stderr line shown in a CommandError
#define KILL_GRACE    2.0   // seconds between SIGTERM and SIGKILL when a command must be stopped

static Value object_value(Obj *obj, ValueType type) {
    Value v;
    v.type = type;
    v.as.obj = obj;
    return v;
}

// Copies the first len bytes of S->scratch into a new bytes object.
static Value scratch_to_bytes(SabfState *S, size_t len) {
    ObjString *block = new_string(S, VAL_BYTES, len, len);
    if (len) memcpy(block->chars, S->scratch, len);
    return object_value(&block->obj, VAL_BYTES);
}

// ---- the env dict ----

static void env_add(SabfState *S, const char *name, size_t len, const char *value) {
    push(S, make_string(S, name, len));
    push(S, make_string(S, value, strlen(value)));
    dict_set(S, AS_DICT(S->env), S->stack[S->sp - 2], S->stack[S->sp - 1], 0);
    pop(S, 2);
}

// Copies one environment variable into the env dict, or all of them when name is NULL.
void env_load(SabfState *S, const char *name) {
    if (name) {
        const char *value = getenv(name);
        if (value) env_add(S, name, strlen(name), value);
        return;
    }
    for (char **e = environ; e && *e; ++e) {
        const char *eq = strchr(*e, '=');
        if (eq && eq != *e) env_add(S, *e, (size_t)(eq - *e), eq + 1);
    }
}

void define_env(SabfState *S) {
    S->env = new_dict(S);
    define_global(S, "env", S->env);
    env_load(S, NULL);
}

// Writes "NAME=value\0" for each variable into a bytes object: the env dict with run(env=...)
// applied on top (nil removes a variable). Sets *count.
static Value env_block(SabfState *S, Value overrides, int *count, int line) {
    int base = S->sp;
    ObjDict *d = AS_DICT(S->env);
    if (overrides.type != VAL_NIL) {
        push(S, dict_copy(S, d));
        d = AS_DICT(S->stack[base]);
        ObjDict *o = AS_DICT(overrides);
        for (int i = 0; i < o->used; ++i) {
            DictEntry *entry = &o->entries[i];
            if (entry->key.type == VAL_UNDEF) continue;
            if (entry->value.type == VAL_NIL) dict_remove(S, d, entry->key, NULL);
            else dict_set(S, d, entry->key, entry->value, line);
        }
    }
    scratch_reset(S);
    *count = 0;
    for (int i = 0; i < d->used; ++i) {
        DictEntry *entry = &d->entries[i];
        if (entry->key.type == VAL_UNDEF) continue;
        if (entry->key.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "Environment variable names must be strings, not %s",
                       value_type_to_string(entry->key.type));
        ObjString *name = AS_STRING(entry->key);
        if (name->len == 0 || memchr(name->chars, '=', name->len) || memchr(name->chars, '\0', name->len))
            sabf_raise(S, ERR_VALUE, line, "Invalid environment variable name \"%.100s\"", name->chars);
        if (entry->value.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "env[\"%.100s\"] must be a string, not %s", name->chars,
                       value_type_to_string(entry->value.type));
        ObjString *value = AS_STRING(entry->value);
        if (memchr(value->chars, '\0', value->len))
            sabf_raise(S, ERR_VALUE, line, "env[\"%.100s\"] contains a NUL character", name->chars);
        scratch_append(S, name->chars, name->len);
        scratch_append(S, "=", 1);
        scratch_append(S, value->chars, value->len + 1);  // with the terminating NUL
        (*count)++;
    }
    Value block = scratch_to_bytes(S, S->scratch_len);
    S->sp = base;
    return block;
}

// ---- run() ----

enum { OPT_CHECK, OPT_STREAM, OPT_INPUT, OPT_CWD, OPT_ENV, OPT_TIMEOUT, OPT_READONLY, OPT_BINARY, OPT_COUNT };
static const char *const run_params[OPT_COUNT] = {"check", "stream",  "input",    "cwd",
                                                  "env",   "timeout", "readonly", "binary"};

// Appends one argument, NUL-terminated, to S->scratch.
static void add_arg(SabfState *S, Value v, int *count, int line) {
    if (v.type == VAL_STRING || v.type == VAL_BYTES) {
        ObjString *s = AS_STRING(v);
        if (memchr(s->chars, '\0', s->len)) sabf_raise(S, ERR_VALUE, line, "run() argument contains a NUL character");
        scratch_append(S, s->chars, s->len);
    } else if (v.type == VAL_INT || v.type == VAL_FLOAT) {
        format_value(S, v, false);
    } else {
        sabf_raise(S, ERR_TYPE, line, "run() arguments must be strings or numbers, not %s",
                   value_type_to_string(v.type));
    }
    scratch_append(S, "", 1);
    (*count)++;
}

// The command as shell-quoted text, so it can be pasted into a terminal; long ones are cut off.
void command_text(const char *args, int count, char *out, size_t size) {
    size_t n = 0;
    out[0] = '\0';
    for (int i = 0; i < count && n + 4 < size; ++i) {
        const char *a = args;
        args += strlen(args) + 1;
        bool plain = *a != '\0';
        for (const char *p = a; *p; ++p)
            if (!strchr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-", *p))
                plain = false;
        if (i > 0) out[n++] = ' ';
        if (!plain) out[n++] = '\'';
        for (const char *p = a; *p && n + 5 < size; ++p) {
            if (*p == '\'' && !plain) {
                if (n + 8 >= size) break;
                memcpy(out + n, "'\\''", 4);
                n += 4;
            } else {
                out[n++] = *p;
            }
        }
        if (!plain) out[n++] = '\'';
        out[n] = '\0';
    }
    if (n + 4 >= size) strcpy(out + size - 4, "...");
}

typedef struct {
    pid_t pid;
    bool  group;             // the child leads its own process group (unless stream=true)
    int   in, out, err;      // our ends of the child's pipes, or -1
    bool  sigpipe_blocked;   // block_sigpipe() blocked SIGPIPE in this thread
    sigset_t old_mask;
    int   sfd;               // catch_signals(): a signalfd for `caught`, blocked while the command runs, or -1
    sigset_t caught;
    int   pidfd;             // while native_run() waits: readable once the child has exited, or -1
} Child;

static void close_fd(int *fd) {
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

// While we feed a command's input, a write to a pipe it has closed must fail with EPIPE instead of killing us. The
// disposition of SIGPIPE is shared by every thread of the process (a program embedding us may run scripts on
// several), so SIGPIPE is blocked in this thread only, and one our writes raised is taken off again before the mask
// is restored. If one is already pending, it's blocked here already, and isn't ours to take.
static void block_sigpipe(Child *c) {
    sigset_t pipe_only, pending;
    sigemptyset(&pipe_only);
    sigaddset(&pipe_only, SIGPIPE);
    if (sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE)) return;
    c->sigpipe_blocked = pthread_sigmask(SIG_BLOCK, &pipe_only, &c->old_mask) == 0;
}

static void restore_sigpipe(Child *c) {
    if (!c->sigpipe_blocked) return;
    sigset_t pipe_only, pending;
    sigemptyset(&pipe_only);
    sigaddset(&pipe_only, SIGPIPE);
    struct timespec zero = {0, 0};
    if (sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE))
        while (sigtimedwait(&pipe_only, NULL, &zero) < 0 && errno == EINTR) {}
    pthread_sigmask(SIG_SETMASK, &c->old_mask, NULL);
    c->sigpipe_blocked = false;
}

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

// Waits up to `seconds` for output, reading and dropping it, so a command that's being stopped
// neither blocks on a full pipe nor gets SIGPIPE while it cleans up.
static void drain(Child *c, double seconds) {
    struct pollfd fds[2];
    int n = 0;
    if (c->out >= 0) { fds[n].fd = c->out; fds[n].events = POLLIN; n++; }
    if (c->err >= 0) { fds[n].fd = c->err; fds[n].events = POLLIN; n++; }
    if (poll(fds, (nfds_t)n, (int)(seconds * 1000) + 1) <= 0) return;
    for (int i = 0; i < n; ++i) {
        if (!fds[i].revents) continue;
        char sink[4096];
        if (read(fds[i].fd, sink, sizeof(sink)) <= 0 && errno != EAGAIN && errno != EINTR)
            close_fd(fds[i].fd == c->out ? &c->out : &c->err);
    }
}

// Stops the child: sig (SIGTERM, or one passed on to it) to its process group (or only to it with stream=true),
// then SIGKILL if anything is still running after KILL_GRACE seconds. Waits for the child itself.
static void stop_child(Child *c, int sig) {
    pid_t target = c->group ? -c->pid : c->pid;
    bool reaped = false;
    kill(target, sig);
    double give_up = now() + KILL_GRACE;
    for (;;) {
        if (!reaped) {
            pid_t r = waitpid(c->pid, NULL, WNOHANG);
            reaped = r == c->pid || (r < 0 && errno == ECHILD);
        }
        // Once the child is gone, its group lives on while anything is still in it (EPERM: a
        // setuid member we can't signal)
        if (reaped && (!c->group || (kill(target, 0) != 0 && errno != EPERM))) break;
        double left = give_up - now();
        if (left <= 0) break;
        drain(c, left < 0.02 ? left : 0.02);
    }
    if (!reaped || c->group) kill(target, SIGKILL);  // after the child is reaped, only its group
    if (!reaped)
        while (waitpid(c->pid, NULL, 0) < 0 && errno == EINTR) {}
    c->pid = 0;
}

// Ctrl-C, SIGTERM, SIGHUP or SIGQUIT would kill us and leave the command running: in its own process group, it
// doesn't get the terminal's signals, nor a kill meant for us. So while it runs, those that would kill us (their
// default action, and not blocked: serve.auth() and a program embedding us keep theirs) are blocked and read from
// a signalfd instead (on_signal()). Call before spawn(); the child unblocks them again (Spawn.unblock).
static void release_signals(Child *c);
static void catch_signals(Child *c) {
    static const int sigs[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
    sigset_t mask;
    sigemptyset(&c->caught);
    c->sfd = -1;
    if (pthread_sigmask(SIG_BLOCK, NULL, &mask) != 0) return;
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); ++i) {
        struct sigaction sa;
        if (sigaction(sigs[i], NULL, &sa) == 0 && sa.sa_handler == SIG_DFL && !sigismember(&mask, sigs[i]))
            sigaddset(&c->caught, sigs[i]);
    }
    if (sigisemptyset(&c->caught)) return;
    pthread_sigmask(SIG_BLOCK, &c->caught, NULL);
    c->sfd = signalfd(-1, &c->caught, SFD_CLOEXEC | SFD_NONBLOCK);
    if (c->sfd < 0) release_signals(c);
}

// Takes those signals back: one that comes after this has its default action again
static void release_signals(Child *c) {
    close_fd(&c->sfd);
    if (!sigisemptyset(&c->caught)) pthread_sigmask(SIG_UNBLOCK, &c->caught, NULL);
    sigemptyset(&c->caught);
}

// Before raising an error: stops the child if there is one (with sig first), and closes our pipe ends.
static void abandon_with(Child *c, int sig) {
    close_fd(&c->in);
    restore_sigpipe(c);
    if (c->pid > 0) stop_child(c, sig);
    close_fd(&c->out);
    close_fd(&c->err);
    close_fd(&c->pidfd);
    release_signals(c);
}

static void abandon(Child *c) {
    abandon_with(c, SIGTERM);
}

// Dies of sig, which would have killed us had catch_signals() not taken it: stops the command with it first (unless
// it has ended), as a timeout would, and records how the command ended.
static void SABF_NORETURN die_of(SabfState *S, Child *c, int sig, int line) {
    abandon_with(c, sig);
    audit_end(S, -sig);
    signal(sig, SIG_DFL);
    raise(sig);  // the default action: we end here
    sabf_raise(S, ERR_OS, line, "Can't end after signal %d", sig);
}

// The signals waiting on the signalfd. One from the terminal (SI_KERNEL) reached a stream=true command too, as it is
// in our group: like a shell, we wait for the command, and die of it afterwards only if the command did (*held,
// a bit per signal). Any other is passed on to the command (its whole group unless stream=true), and we die of it.
static void on_signal(SabfState *S, Child *c, unsigned *held, int line) {
    struct signalfd_siginfo si;
    while (c->sfd >= 0 && read(c->sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
        int sig = (int)si.ssi_signo;
        if (!c->group && si.ssi_code == SI_KERNEL) {
            *held |= 1u << sig;
        } else {
            die_of(S, c, sig, line);
        }
    }
}

// Milliseconds until the deadline (0 = none), for poll(); -1 waits forever.
static int wait_ms(double deadline) {
    if (deadline == 0) return -1;
    double left = (deadline - now()) * 1000;
    return left <= 0 ? 0 : left > 60000 ? 60000 : (int)left + 1;
}


// Makes sure the output buffer at S->stack[slot] has room for more, doubling it when full.
// Checks the memory limit itself, so the child can be stopped before the error is raised.
static ObjString *reserve(SabfState *S, int slot, size_t used, Child *c, int line) {
    ObjString *buf = AS_STRING(S->stack[slot]);
    if (used < buf->len) return buf;
    if (buf->len > SIZE_MAX / 4) {
        abandon(c);
        sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    }
    size_t cap = buf->len ? buf->len * 2 : 4096;
    size_t need = sizeof(ObjString) + cap + 1;
    if (S->memory_limit && S->bytes_allocated + need > S->memory_limit) {
        sabf_collect(S);
        if (S->bytes_allocated + need > S->memory_limit) {
            abandon(c);
            sabf_raise(S, ERR_MEMORY, line, "Out of memory: the command's output exceeded the %zu byte limit",
                       S->memory_limit);
        }
    }
    ObjString *bigger = new_string(S, VAL_BYTES, cap, cap);
    memcpy(bigger->chars, buf->chars, used);
    S->stack[slot] = object_value(&bigger->obj, VAL_BYTES);
    return bigger;
}

// The last non-empty line of the command's stderr, for the CommandError message.
static void last_line(const char *s, size_t len, char *out, size_t size) {
    while (len > 0 && strchr(" \t\r\n", s[len - 1])) len--;
    size_t start = len;
    while (start > 0 && s[start - 1] != '\n') start--;
    while (start < len && strchr(" \t", s[start])) start++;
    size_t n = len - start < size - 1 ? len - start : size - 1;
    memcpy(out, s + start, n);
    out[n] = '\0';
}

enum { STAGE_NONE = -1, STAGE_STDIN, STAGE_CWD, STAGE_EXEC };

#define CHILD_STACK  65536           // the child's own stack until exec (at most 4.6 KB in the tests, 7.2 under ASan)
#define STACK_GUARD  4096            // a page under it with no access, so an overflow faults instead of writing on
#define DEFAULT_PATH "/usr/local/bin:/bin:/usr/bin"  // when the child's environment has no PATH, as musl's execvp

// A command to start. The child shares our memory until it execs or exits (spawn()), so it writes nothing but
// `stage` and `error`, and only calls functions that are async-signal-safe.
typedef struct {
    const SabfState *S;
    int         in, out, err;  // the child's ends of the pipes, or -1 (in: /dev/null unless stream)
    bool        stream;        // inherit our stdin/stdout/stderr and process group
    const char *cwd;
    const char *program;       // a full path to execve, or NULL to search `path` for argv[0]
    const char *path;          // PATH from the child's environment, or NULL
    char      **argv, **envp;
    pid_t       parent;        // our pid if the command is to be killed when we die (a worker's, a reader), else 0
    sigset_t    mask;          // our signal mask before spawn() blocked everything
    sigset_t    unblock;       // and those of them the child unblocks (catch_signals())
    int         stage, error;  // set by the child if it fails before exec: STAGE_* and errno
} Spawn;

// argv[0] searched in `path` as execvp does (empty entries are the current directory), but with the child's PATH
// and environment: execvp would read ours. Returns the errno that decides the failure.
static int exec_search(const char *file, char **argv, char **envp, const char *path) {
    if (strchr(file, '/')) {
        execve(file, argv, envp);
        return errno;
    }
    size_t k = strlen(file);
    if (k == 0) return ENOENT;
    if (k > NAME_MAX) return ENAMETOOLONG;
    char buf[PATH_MAX];
    bool denied = false;
    for (const char *p = path ? path : DEFAULT_PATH;; ++p) {
        const char *z = p;
        while (*z && *z != ':') z++;
        size_t l = (size_t)(z - p);
        if (l + 1 + k < sizeof(buf)) {
            memcpy(buf, p, l);
            if (l) buf[l++] = '/';
            memcpy(buf + l, file, k + 1);
            execve(buf, argv, envp);
            if (errno == EACCES) denied = true;
            else if (errno != ENOENT && errno != ENOTDIR) return errno;
        }
        if (!*z) break;
        p = z;
    }
    return denied ? EACCES : ENOENT;
}

// The child, on its own stack. Signal handlers we have would run on our memory, so every signal that has one is
// reset before the mask is restored; ignored ones stay ignored across exec, except SIGPIPE, which commands expect
// to have its default action even when the program running us ignores it.
static int child_main(void *arg) {
    Spawn *sp = arg;
    struct sigaction dfl, old;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    for (int sig = 1; sig < _NSIG; ++sig)
        if (sig != SIGKILL && sig != SIGSTOP && sigaction(sig, NULL, &old) == 0 && old.sa_handler != SIG_DFL &&
            (old.sa_handler != SIG_IGN || sig == SIGPIPE))
            sigaction(sig, &dfl, NULL);
    if (sp->parent && (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != sp->parent)) _exit(127);
    if (!sp->stream) setpgid(0, 0);  // its own group, so a timeout can stop everything it starts
    sigprocmask(SIG_SETMASK, &sp->mask, NULL);
    sigprocmask(SIG_UNBLOCK, &sp->unblock, NULL);
    serve_child(sp->S);  // the signal mask from before serve.auth(), and none of its sockets
    signals_child(sp->S);  // and what signals() took, given back
    int stage = STAGE_STDIN, in = sp->in;
    if (in < 0 && !sp->stream) in = open("/dev/null", O_RDONLY | O_CLOEXEC);  // dup2 clears it on 0
    if ((in >= 0 && dup2(in, 0) < 0) || (!sp->stream && (dup2(sp->out, 1) < 0 || dup2(sp->err, 2) < 0))) goto fail;
    // dup2() onto itself keeps close-on-exec: a pipe of ours that got 1 or 2 because we were started without them
    for (int fd = 0; fd < 3; ++fd) fcntl(fd, F_SETFD, 0);
    // and nothing past 2: ours are close-on-exec anyway, and ones we were started with aren't passed on (as Python's
    // close_fds). Without close_range (Linux 5.8 and older), fds past 65535 stay open.
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3u, ~0u, 0u) != 0)
#endif
    {
        long max = sysconf(_SC_OPEN_MAX);
        if (max < 0 || max > 65536) max = 65536;
        for (int fd = 3; fd < max; ++fd) close(fd);
    }
    stage = STAGE_CWD;
    if (sp->cwd && chdir(sp->cwd) != 0) goto fail;
    stage = STAGE_EXEC;
    if (sp->program) {
        execve(sp->program, sp->argv, sp->envp);  // already looked up (and allowed) by guard_run()
    } else {
        errno = exec_search(sp->argv[0], sp->argv, sp->envp, sp->path);
    }
fail:
    sp->error = errno;
    sp->stage = stage;
    _exit(127);
}

// Starts the child without copying our address space, as posix_spawn does: with CLONE_VFORK we wait here until
// it has exec'd or exited, so its stack can go right after, and afterwards sp->stage says whether exec failed.
// fork() would copy the page tables and make every page copy-on-write, which costs milliseconds per command
// once the heap is large. Returns the pid, or -1 with errno set.
static pid_t spawn(Spawn *sp) {
    sp->stage = STAGE_NONE;
    sp->error = 0;
    // the stack shares our address space, so it gets a guard page: without one an overflow would write into
    // whatever mapping lies below, our heap for one
    char *stack = mmap(NULL, STACK_GUARD + CHILD_STACK, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack == MAP_FAILED) return -1;
    if (mprotect(stack + STACK_GUARD, CHILD_STACK, PROT_READ | PROT_WRITE) != 0) {
        int err = errno;
        munmap(stack, STACK_GUARD + CHILD_STACK);
        errno = err;
        return -1;
    }
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &sp->mask);
#ifdef __SANITIZE_THREAD__
    // ThreadSanitizer can't follow a child in our address space: there the child is a copy, and what it has to say
    // (stage and error) comes back through shared memory
    Spawn *shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t pid = -1;
    if (shared != MAP_FAILED) {
        *shared = *sp;
        pid = clone(child_main, stack + STACK_GUARD + CHILD_STACK, CLONE_VFORK | SIGCHLD, shared);
    }
    int saved = errno;
    if (shared != MAP_FAILED) {
        *sp = *shared;
        munmap(shared, sizeof(*shared));
    }
#else
    pid_t pid = clone(child_main, stack + STACK_GUARD + CHILD_STACK, CLONE_VM | CLONE_VFORK | SIGCHLD, sp);
    int saved = errno;
#endif
    pthread_sigmask(SIG_SETMASK, &sp->mask, NULL);
    munmap(stack, STACK_GUARD + CHILD_STACK);
    errno = saved;
    return pid;
}

static bool make_pipe(int fds[2]) {
    if (pipe(fds) != 0) return false;
    fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    return true;
}

// In a restricted run, the environment of a program a built-in starts itself (S-24): what sabf was started with,
// for the names --allow-env gave the script, and nothing the script set: it didn't ask to run a program, so nothing
// of its may configure one (LD_PRELOAD would run its own code there). As env_block().
static Value started_env_block(SabfState *S, int *count) {
    scratch_reset(S);
    *count = 0;
    for (char **e = environ; e && *e; ++e) {
        const char *eq = strchr(*e, '=');
        char name[256];
        size_t len = eq ? (size_t)(eq - *e) : 0;
        if (len == 0 || len >= sizeof(name)) continue;
        memcpy(name, *e, len);
        name[len] = '\0';
        if (!guard_env_allowed(S, name)) continue;
        scratch_append(S, *e, strlen(*e) + 1);
        (*count)++;
    }
    return scratch_to_bytes(S, S->scratch_len);
}

// Starts program (a full path, found by the caller) for a built-in that reads its output itself (journal.c's
// journalctl), without run()'s permission check, audit record or dry run: stdin from /dev/null, stdout and
// stderr to pipes (*out and *err, close-on-exec, the caller's to close), env's variables (in a restricted run
// started_env_block()'s), in its own process group. It's killed when we die, however that happens: it may have
// nothing to write for hours, and only then would it notice. Returns its pid, or -1 with errno set (from fork, or
// from exec in the child).
int spawn_reader(SabfState *S, const char *program, char **argv, int *out, int *err, int line) {
    int base = S->sp, nenv;
    push(S, S->guard.restricted ? started_env_block(S, &nenv) : env_block(S, make_nil(), &nenv, line));
    char **envp = malloc(sizeof(char *) * (size_t)(nenv + 1));
    if (!envp) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    const char *e = AS_STRING(S->stack[base])->chars;
    for (int i = 0; i < nenv; ++i, e += strlen(e) + 1) envp[i] = (char *)e;
    envp[nenv] = NULL;
    // nothing raises from here on
    int o[2] = {-1, -1}, r[2] = {-1, -1};
    pid_t pid = -1;
    Spawn sp = {.S = S, .in = -1, .out = -1, .err = -1, .program = program, .argv = argv, .envp = envp,
                .parent = getpid()};
    // The kernel sends that signal when the thread that started it ends, so an embedding program's other threads, whose
    // state may go on in another one, do without
    if (syscall(SYS_gettid) != sp.parent) sp.parent = 0;
    if (make_pipe(o) && make_pipe(r)) {
        fflush(stdout);
        fflush(stderr);
        sp.out = o[1];
        sp.err = r[1];
        pid = spawn(&sp);
        if (pid > 0) setpgid(pid, pid);  // the child does it too; whichever comes first
    }
    int saved = errno;
    free(envp);
    S->sp = base;
    close_fd(&o[1]);
    close_fd(&r[1]);
    if (pid > 0 && sp.stage != STAGE_NONE) {  // it failed before exec, and has exited
        saved = sp.error;
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
        pid = -1;
    }
    if (pid <= 0) {
        close_fd(&o[0]);
        close_fd(&r[0]);
        errno = saved;
        return -1;
    }
    *out = o[0];
    *err = r[0];
    return (int)pid;
}

// r.out, r.err, r.code, r.ok, r.cmd: the output is in the buffers at base + 2 and base + 3, the
// arguments in the bytes at base. For an error's details (error=true): out, err, code (nil if the
// command didn't finish) and cmd.
static Value run_result(SabfState *S, int base, int nargs, bool binary, const size_t used[2], Value code, bool error) {
    static const char *const names[] = {"out", "err", "code", "ok", "cmd"};
    static const char *const error_names[] = {"out", "err", "code", "cmd"};
    for (int k = 0; k < 2; ++k) {  // text (bad UTF-8 replaced), or with binary=true the bytes as they came
        const char *got = AS_STRING(S->stack[base + 2 + k])->chars;
        S->stack[base + 2 + k] =
            binary ? make_bytes(S, (const unsigned char *)got, used[k]) : make_string(S, got, used[k]);
    }
    push(S, new_list(S, nargs));
    const char *arg_text = AS_STRING(S->stack[base])->chars;
    for (int i = 0; i < nargs; ++i, arg_text += strlen(arg_text) + 1) {
        push(S, make_string(S, arg_text, strlen(arg_text)));
        list_append(S, AS_LIST(S->stack[base + 4]), S->stack[S->sp - 1]);
        pop(S, 1);
    }
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * 5, VAL_NAMESPACE);
    ns->name = "run";
    ns->count = error ? 4 : 5;
    ns->extra = error ? sizeof(Value) : 0;  // allocated for 5 either way
    ns->names = (const char **)(error ? error_names : names);
    ns->values[0] = S->stack[base + 2];
    ns->values[1] = S->stack[base + 3];
    ns->values[2] = code;
    if (error) {
        ns->values[3] = S->stack[base + 4];
    } else {
        ns->values[3] = make_bool(code.type == VAL_INT && code.as.i == 0);
        ns->values[4] = S->stack[base + 4];
    }
    S->sp = base;
    return object_value(&ns->obj, VAL_NAMESPACE);
}

static void SABF_NORETURN raise_with(SabfState *S, Value details, ErrorKind kind, int line, const char *fmt, ...)
    SABF_PRINTF(5, 6);
static void SABF_NORETURN raise_with(SabfState *S, Value details, ErrorKind kind, int line, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    sabf_raise_details(S, details, kind, line, fmt, args);
}

// Raises a CommandError or TimeoutError whose details are what the command did: e.out and e.err
// (what it printed, possibly cut short), e.code (nil if it didn't finish) and e.cmd. The child must
// already be stopped (abandon()).
static void SABF_NORETURN command_error(SabfState *S, int base, int nargs, bool binary, const size_t used[2],
                                        Value code, ErrorKind kind, int line, const char *fmt, ...) SABF_PRINTF(9, 10);
static void SABF_NORETURN command_error(SabfState *S, int base, int nargs, bool binary, const size_t used[2],
                                        Value code, ErrorKind kind, int line, const char *fmt, ...) {
    char message[ERROR_MAX];  // the arguments may point into the scratch buffer, which run_result() can reuse
    va_list args;
    va_start(args, fmt);
    vsnprintf(message, sizeof(message), fmt, args);
    va_end(args);
    raise_with(S, run_result(S, base, nargs, binary, used, code, true), kind, line, "%s", message);
}

static void SABF_NORETURN timed_out(SabfState *S, Child *c, int base, int nargs, bool binary, const size_t used[2],
                                    const char *cmd, double timeout, int line) {
    abandon(c);
    if (S->deadline != 0) deadline_check(S, line);  // a serve hook's time limit came first
    command_error(S, base, nargs, binary, used, make_nil(), ERR_TIMEOUT, line,
                  "\"%s\" timed out after %gs", cmd, timeout);
}

// run(*args, check=true, stream=false, input=nil, cwd=nil, env=nil, timeout=nil, readonly=false, binary=false).
// The keyword slots follow the arguments.
static Value native_run(SabfState *S, int argc, Value *args, int line) {
    Value *opt = args + argc;
    bool check = opt[OPT_CHECK].type == VAL_NIL || is_truthy(opt[OPT_CHECK]);
    bool stream = is_truthy(opt[OPT_STREAM]), binary = is_truthy(opt[OPT_BINARY]);
    Value input = opt[OPT_INPUT], cwd = opt[OPT_CWD], env = opt[OPT_ENV], timeout = opt[OPT_TIMEOUT];
    if (input.type != VAL_NIL && input.type != VAL_STRING && input.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "run() input must be a string or bytes, not %s", value_type_to_string(input.type));
    if (cwd.type != VAL_NIL && cwd.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "run() cwd must be a string, not %s", value_type_to_string(cwd.type));
    if (cwd.type == VAL_STRING && memchr(AS_STRING(cwd)->chars, '\0', AS_STRING(cwd)->len))
        sabf_raise(S, ERR_VALUE, line, "run() cwd contains a NUL character");
    if (env.type != VAL_NIL && env.type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "run() env must be a dict, not %s", value_type_to_string(env.type));
    double seconds = 0;
    if (timeout.type != VAL_NIL) {
        if (timeout.type != VAL_INT && timeout.type != VAL_FLOAT)
            sabf_raise(S, ERR_TYPE, line, "run() timeout must be a number of seconds, not %s",
                       value_type_to_string(timeout.type));
        seconds = as_float(timeout);
        if (!(seconds > 0) || seconds > 1e9) sabf_raise(S, ERR_VALUE, line, "run() timeout must be positive");
    }

    // The arguments and the environment, as NUL-terminated strings in two bytes objects.
    int base = S->sp, nargs = 0, nenv = 0;
    scratch_reset(S);
    for (int i = 0; i < argc; ++i) {
        if (IS_SEQ(args[i])) {
            ObjList *lst = AS_LIST(args[i]);
            for (int j = 0; j < lst->count; ++j) add_arg(S, lst->items[j], &nargs, line);
        } else {
            add_arg(S, args[i], &nargs, line);
        }
    }
    if (nargs == 0) sabf_raise(S, ERR_TYPE, line, "run() needs a command");
    push(S, scratch_to_bytes(S, S->scratch_len));
    push(S, env_block(S, env, &nenv, line));
    const char *arg_text = AS_STRING(S->stack[base])->chars, *env_text = AS_STRING(S->stack[base + 1])->chars;
    char cmd[COMMAND_SHOWN + 4];
    command_text(arg_text, nargs, cmd, sizeof(cmd));
    push(S, object_value(&new_string(S, VAL_BYTES, 0, 0)->obj, VAL_BYTES));  // stdout, at base + 2
    push(S, S->stack[base + 2]);                                             // stderr, at base + 3

    // Record it, check it's allowed, and stop here in a dry run (unless it only looks at things).
    const char *path_var = NULL, *cwd_text = cwd.type == VAL_STRING ? AS_STRING(cwd)->chars : NULL;
    audit_begin(S, "run", line);
    const char *a = arg_text, *e = env_text;
    for (int i = 0; i < nargs; ++i, a += strlen(a) + 1) audit_arg(S, a, strlen(a));
    for (int i = 0; i < nenv; ++i, e += strlen(e) + 1)
        if (strncmp(e, "PATH=", 5) == 0) path_var = e + 5;
    char program[PATH_MAX];
    int allowed = guard_run(S, arg_text, path_var, cwd_text, program, line);
    size_t used[2] = {0, 0};
    if (allowed < 0)
        command_error(S, base, nargs, binary, used, make_nil(), ERR_COMMAND, line,
                      "Command not found: \"%s\"", cmd);
    guard_run_env(S, cmd, env_text, nenv, line);
    if (!is_truthy(opt[OPT_READONLY]) && dry_run_skip(S))
        return run_result(S, base, nargs, binary, used, make_int(0), false);
    audit_ahead(S);  // readonly=true: recorded before it runs all the same

    // argv and envp point into those, from the scratch buffer (owned by S, so nothing leaks).
    scratch_reset(S);
    char **argv = (char **)(void *)scratch_extend(S, sizeof(char *) * (size_t)(nargs + nenv + 2));
    char **envp = argv + nargs + 1;
    for (int i = 0; i < nargs; ++i, arg_text += strlen(arg_text) + 1) argv[i] = (char *)arg_text;
    for (int i = 0; i < nenv; ++i, env_text += strlen(env_text) + 1) envp[i] = (char *)env_text;
    argv[nargs] = envp[nenv] = NULL;

    // inside a serve hook, raises if its time is up (before the command starts, which would be left running)
    double deadline = seconds > 0 ? now() + seconds : 0;
    if (S->deadline != 0) deadline = limit_deadline(S, deadline, line);

    // From here on, nothing raises until abandon() has cleaned up.
    Child c;
    memset(&c, 0, sizeof(c));
    c.in = c.out = c.err = c.pidfd = -1;
    c.group = !stream;
    catch_signals(&c);
    int in[2] = {-1, -1}, out[2] = {-1, -1}, err[2] = {-1, -1};
    bool feed = input.type != VAL_NIL;
    bool ok = (!feed || make_pipe(in)) && (stream || (make_pipe(out) && make_pipe(err)));
    fflush(stdout);
    fflush(stderr);
    Spawn sp = {.S = S, .in = in[0], .out = out[1], .err = err[1], .stream = stream, .cwd = cwd_text,
                .program = allowed > 0 ? program : NULL, .path = path_var, .argv = argv, .envp = envp,
                .parent = S->worker ? getpid() : 0};
    sp.unblock = c.caught;
    if (ok) c.pid = spawn(&sp);
    if (c.pid > 0 && c.group) setpgid(c.pid, c.pid);  // the child does it too; whichever comes first
    int saved = errno;
    close_fd(&in[0]);
    close_fd(&out[1]);
    close_fd(&err[1]);
    c.in = in[1];
    c.out = out[0];
    c.err = err[0];
    if (!ok || c.pid < 0) {
        c.pid = 0;
        abandon(&c);
        command_error(S, base, nargs, binary, used, make_nil(), ERR_COMMAND, line, "Can't start \"%s\": %s", cmd,
                      strerror(saved));
    }

    // A failure before exec (the child has exited).
    int failure[2] = {sp.stage, sp.error};
    if (sp.stage != STAGE_NONE) {
        abandon(&c);
        if (failure[0] == STAGE_EXEC && failure[1] == ENOENT)
            command_error(S, base, nargs, binary, used, make_nil(), ERR_COMMAND, line,
                          "Command not found: \"%s\"", cmd);
        if (failure[0] == STAGE_CWD)
            command_error(S, base, nargs, binary, used, make_nil(), ERR_COMMAND, line,
                          "Can't run \"%s\" in %s: %s", cmd, AS_STRING(cwd)->chars, strerror(failure[1]));
        command_error(S, base, nargs, binary, used, make_nil(), ERR_COMMAND, line, "Can't run \"%s\": %s", cmd,
                      strerror(failure[1]));
    }

    // Feed the input and collect the output, all at once so no pipe can fill up and block.
    const char *in_data = feed ? AS_STRING(input)->chars : NULL;
    size_t in_left = feed ? AS_STRING(input)->len : 0;
    if (feed) {
        block_sigpipe(&c);
        fcntl(c.in, F_SETFL, fcntl(c.in, F_GETFL) | O_NONBLOCK);
        if (in_left == 0) close_fd(&c.in);
    }
    unsigned held = 0;  // the terminal's signals that a stream=true command got too (on_signal())
    while (c.in >= 0 || c.out >= 0 || c.err >= 0) {
        struct pollfd fds[4];
        int n = 0, which[4];
        if (c.in >= 0) { fds[n].fd = c.in; fds[n].events = POLLOUT; which[n++] = 0; }
        if (c.out >= 0) { fds[n].fd = c.out; fds[n].events = POLLIN; which[n++] = 1; }
        if (c.err >= 0) { fds[n].fd = c.err; fds[n].events = POLLIN; which[n++] = 2; }
        if (c.sfd >= 0) { fds[n].fd = c.sfd; fds[n].events = POLLIN; which[n++] = 3; }
        int ready = poll(fds, (nfds_t)n, wait_ms(deadline));
        if (ready < 0 && errno != EINTR) break;
        if (deadline != 0 && now() >= deadline) timed_out(S, &c, base, nargs, binary, used, cmd, seconds, line);
        for (int i = 0; ready > 0 && i < n; ++i) {
            if (!fds[i].revents) continue;
            if (which[i] == 3) {
                on_signal(S, &c, &held, line);
            } else if (which[i] == 0) {
                ssize_t w = write(c.in, in_data, in_left < WRITE_CHUNK ? in_left : WRITE_CHUNK);
                if (w > 0) {
                    in_data += w;
                    in_left -= (size_t)w;
                }
                if (in_left == 0 || (w < 0 && errno != EAGAIN && errno != EINTR)) close_fd(&c.in);
            } else {
                int k = which[i] - 1, *fd = k == 0 ? &c.out : &c.err;
                ObjString *buf = reserve(S, base + 2 + k, used[k], &c, line);
                ssize_t r = read(*fd, buf->chars + used[k], buf->len - used[k]);
                if (r > 0) used[k] += (size_t)r;
                else if (r == 0 || (errno != EAGAIN && errno != EINTR)) close_fd(fd);
            }
        }
    }
    close_fd(&c.in);  // only still open if poll() failed
    close_fd(&c.out);
    close_fd(&c.err);
    restore_sigpipe(&c);

    // Wait for the child to exit (it may outlive its pipes, or have none with stream=true), watching the signalfd.
    // It usually hasn't quite exited when its pipes close, and SIGCHLD doesn't wake the poll(), so it watches a pidfd
    // too. Without one (Linux 5.2 and older, or a seccomp filter that refuses it), it polls with a growing pause.
    int status = 0;
    bool nohang = deadline != 0 || c.sfd >= 0;
#ifdef SYS_pidfd_open
    if (nohang) c.pidfd = (int)syscall(SYS_pidfd_open, c.pid, 0);  // close-on-exec
#endif
    for (double pause = 0.001;;) {
        pid_t r = waitpid(c.pid, &status, nohang ? WNOHANG : 0);
        if (r == c.pid) break;
        if (r < 0 && errno != EINTR) {
            int saved_errno = errno;
            c.pid = 0;  // nothing to wait for or stop
            close_fd(&c.pidfd);
            release_signals(&c);
            command_error(S, base, nargs, binary, used, make_nil(), ERR_COMMAND, line,
                          "Can't get the exit status of \"%s\": %s", cmd, strerror(saved_errno));
        }
        if (r == 0) {
            if (deadline != 0 && now() >= deadline) timed_out(S, &c, base, nargs, binary, used, cmd, seconds, line);
            // poll() skips a -1, and with neither fd only sleeps
            struct pollfd p[2] = {{c.sfd, POLLIN, 0}, {c.pidfd, POLLIN, 0}};
            int ms = c.pidfd >= 0 ? wait_ms(deadline) : (int)(pause * 1000) + 1;
            if (poll(p, 2, ms) > 0 && p[0].revents) on_signal(S, &c, &held, line);
            if (pause < 0.05) pause *= 2;
        }
    }
    close_fd(&c.pidfd);
    c.pid = 0;
    if (WIFSIGNALED(status) && WTERMSIG(status) < 32 && (held >> WTERMSIG(status) & 1))
        die_of(S, &c, WTERMSIG(status), line);
    release_signals(&c);
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : WIFSIGNALED(status) ? -WTERMSIG(status) : -1;
    audit_end(S, code);

    if (check && code != 0) {
        char tail[STDERR_SHOWN];
        last_line(AS_STRING(S->stack[base + 3])->chars, used[1], tail, sizeof(tail));
        if (code < 0)
            command_error(S, base, nargs, binary, used, make_int(code), ERR_COMMAND, line,
                          "\"%s\" was killed by signal %d%s%s", cmd, -code, tail[0] ? ": " : "", tail);
        command_error(S, base, nargs, binary, used, make_int(code), ERR_COMMAND, line,
                      "\"%s\" failed with exit code %d%s%s", cmd, code, tail[0] ? ": " : "", tail);
    }

    return run_result(S, base, nargs, binary, used, make_int(code), false);
}

// ---- sleep() ----

void sleep_seconds(double seconds) {
    fflush(stdout);
    struct timespec ts = {(time_t)seconds, (long)((seconds - floor(seconds)) * 1e9)};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

static Value native_sleep(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "sleep", argc, 1, 1, line);
    if (args[0].type != VAL_INT && args[0].type != VAL_FLOAT)
        sabf_raise(S, ERR_TYPE, line, "sleep() takes a number of seconds, not %s", value_type_to_string(args[0].type));
    double seconds = as_float(args[0]);
    if (!(seconds >= 0)) sabf_raise(S, ERR_VALUE, line, "sleep() length must be non-negative");
    if (seconds > 1e9) sabf_raise(S, ERR_OVERFLOW, line, "sleep() length is too large");
    if (S->deadline != 0 && seconds > 0) {  // inside a serve hook: up to its time limit
        sleep_seconds(limit_seconds(S, seconds, line));
        deadline_check(S, line);
    } else {
        sleep_seconds(seconds);
    }
    return make_nil();
}

// run(*cmd) with every option left at its default (fs.update's validate=); cmd is a rooted list
Value run_list(SabfState *S, Value cmd, int line) {
    int base = S->sp;
    push(S, cmd);
    for (int i = 0; i < OPT_COUNT; ++i) push(S, make_nil());
    Value r = native_run(S, 1, &S->stack[base], line);
    S->sp = base;
    return r;
}

void define_process(SabfState *S) {
    define_env(S);
    define_builtin(S, "run", native_run, run_params, OPT_COUNT, true);
    define_builtin(S, "sleep", native_sleep, NULL, 0, false);
}

// ---- Hook time limits (serve.auth, serve.spoe; used by process.c, net.c, http.c, ...) ----

void deadline_check(SabfState *S, int line) {
    S->deadline_ticks = 0;
    if (S->deadline == 0) return;
    if (S->deadline > 0 && monotonic_seconds() < S->deadline) return;
    S->deadline = -1;  // past it: every later check raises again, and except can't catch it
    char limit[32];
    format_duration(limit, sizeof(limit), S->deadline_limit);
    sabf_raise(S, ERR_TIMEOUT, line, "the %s() hook ran past its time limit (%s)", S->serve ? S->serve->name : "serve.auth",
               limit);
}

bool past_deadline(const SabfState *S) {
    return S->deadline != 0 && (S->deadline < 0 || monotonic_seconds() >= S->deadline);
}

void deadline_stop(SabfState *S, int line) {
    if (S->deadline > 0) S->deadline = -1;  // past_deadline() was true: no second look at the clock
    deadline_check(S, line);
    sabf_raise(S, ERR_TIMEOUT, line, "past the time limit");  // not reached: deadline_check raises once it's -1
}

double limit_seconds(SabfState *S, double seconds, int line) {
    if (S->deadline == 0) return seconds;
    deadline_check(S, line);
    double left = S->deadline - monotonic_seconds();
    if (left < 0.001) left = 0.001;
    return seconds <= 0 || left < seconds ? left : seconds;
}

double limit_deadline(SabfState *S, double deadline, int line) {
    if (S->deadline == 0) return deadline;
    deadline_check(S, line);
    return deadline == 0 || S->deadline < deadline ? S->deadline : deadline;
}

// poll()'s timeout in ms for a wait until `until` (as for a stream's next: 0 = no limit, < 0 = don't wait),
// cut to a serve hook's time left (which raises once it has passed). False once `until` itself has passed.
bool until_ms(SabfState *S, double until, int *ms, int line) {
    if (until < 0) {
        *ms = 0;
        return true;
    }
    double d = limit_deadline(S, until, line);
    if (!d) {
        *ms = -1;
        return true;
    }
    double left = d - monotonic_seconds();
    if (left <= 0 && d == until) return false;
    *ms = left <= 0 ? 1 : left > 86400 ? 86400000 : (int)(left * 1000) + 1;
    return true;
}
