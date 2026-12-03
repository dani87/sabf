// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Commit-confirmed changes, shared by fw.apply(confirm=) and the net changes. Before changing anything,
// the caller starts a watcher: a detached process (its own session, no terminal, so it survives SIGHUP and
// the script) holding what it needs to put things back. It listens on a unix socket in SABF_RUNTIME_DIR
// (else /run/sabf, or $XDG_RUNTIME_DIR/sabf when not root) named after the kind and the network
// namespace, and answers one-line commands:
//
//   status    -> "pending <seconds left> <pid> <what>" ("failing <seconds to the next try> ..." after a failed rollback)
//   confirm   -> "done", then it exits (the change stays)
//   cancel    -> "done", then it exits (nothing changed after all)
//   rollback  -> the outcome, after putting things back
//   other     -> the kind's own commands (net: "touch ...")
//
// At the deadline it rolls back by itself, and at once on SIGTERM (pkill, logind ending the session, systemd
// stopping the unit's processes, shutdown): ending without a rollback would keep a change nobody confirmed. It
// ignores SIGHUP, SIGINT and SIGQUIT, and when root keeps out of the OOM killer's way. Either way it writes
// "<pid> <outcome>" to a .last file next to the socket, so fw.confirm() / net.confirm() can tell a script what
// happened to its change.
//
// A rollback that fails is tried again (after 1, 2, 4 ... 60 s) for up to an hour, as only the watcher still
// has the saved state: a cause fixed by hand (a nexthop object made again) then lets it through. "rollback"
// tries at once, "confirm" stops it and keeps the change as it is, and SIGTERM allows one last try. The failure,
// and how it ended, also go to syslog, since at the deadline nobody may be left to read .last.
//
// Only the watcher's own user (or root) is answered, and the runtime directory must be safe from other users
// (a root run that kept SABF_RUNTIME_DIR through sudo -E, say), or a planted link would make root write
// where another user wants.

#define _GNU_SOURCE  // struct ucred

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <syslog.h>  // the LOG_* numbers only
#include <unistd.h>
#include "lang.h"

static bool failed(Confirm *c, ErrorKind kind, const char *fmt, const char *a, const char *b) {
    c->err_kind = kind;
    snprintf(c->err, sizeof(c->err), fmt, a, b);
    return false;
}

// In a user namespace (unshare -r, a rootless container) the files of users it doesn't map, the real root's
// among them, show as the overflow uid. A run there has no more rights than the user who made the namespace,
// so on the way to the runtime directory that uid counts as root. -1 in the initial namespace.
static uid_t unmapped_uid(void) {
    char line[100] = "";
    FILE *f = fopen("/proc/self/uid_map", "r");
    if (f) {
        if (!fgets(line, sizeof(line), f)) line[0] = '\0';
        fclose(f);
    }
    char *at = line, *end;
    unsigned long inside = strtoul(at, &end, 10), outside = strtoul(end, &at, 10);
    unsigned long count = strtoul(at, &end, 10);
    if (end == line || (inside == 0 && outside == 0 && count == 4294967295UL)) return (uid_t)-1;
    uid_t overflow = 65534;
    f = fopen("/proc/sys/kernel/overflowuid", "r");
    if (f) {
        if (fgets(line, sizeof(line), f)) overflow = (uid_t)strtoul(line, NULL, 10);
        fclose(f);
    }
    return overflow;
}

// Every directory on the way to real (a path without links) belongs to root or to us and only its owner can
// write to it, unless it's sticky as /tmp is; the last one is ours alone. Then no other user can swap a
// directory or plant a file or link in it.
static bool safe_dir(Confirm *c, const char *real) {
    char path[PATH_MAX];
    size_t len = strlen(real), end = 1;  // "/" first, then each longer prefix
    uid_t me = geteuid(), unmapped = unmapped_uid();
    for (;;) {
        bool last = end >= len;
        memcpy(path, real, end);
        path[end] = '\0';
        struct stat st;
        if (lstat(path, &st) < 0) return failed(c, ERR_OS, "can't check %.200s: %s", path, strerror(errno));
        const char *why = NULL;
        if (!S_ISDIR(st.st_mode)) why = "isn't a directory";
        else if (st.st_uid != me && (last || (st.st_uid != 0 && st.st_uid != unmapped)))
            why = "belongs to another user";
        else if (last && (st.st_mode & 077)) why = "can be used by other users (chmod 700 it)";
        else if (!last && (st.st_mode & 022) && !(st.st_mode & S_ISVTX)) why = "can be written by other users";
        if (why) {
            c->err_kind = ERR_PERMISSION;
            snprintf(c->err, sizeof(c->err), "unsafe runtime directory %.160s: %.160s %s", real, path, why);
            return false;
        }
        if (last) return true;
        const char *next = strchr(real + end + (real[end] == '/'), '/');
        end = next ? (size_t)(next - real) : len;
    }
}

bool confirm_init(Confirm *c, const char *kind, const char *noun, bool create) {
    c->kind = kind;
    c->noun = noun;
    c->err_kind = ERR_OS;
    c->err[0] = '\0';
    c->sock[0] = c->last[0] = '\0';
    const char *env = getenv("SABF_RUNTIME_DIR"), *xdg = getenv("XDG_RUNTIME_DIR");
    if (env && *env) snprintf(c->dir, sizeof(c->dir), "%s", env);
    else if (getuid() != 0 && xdg && *xdg) snprintf(c->dir, sizeof(c->dir), "%s/sabf", xdg);
    else snprintf(c->dir, sizeof(c->dir), "/run/sabf");
    if (create && mkdir(c->dir, 0700) < 0 && errno != EEXIST)
        return failed(c, errno == EACCES ? ERR_PERMISSION : ERR_OS, "can't create %s: %s", c->dir, strerror(errno));
    char real[PATH_MAX];
    if (!realpath(c->dir, real)) {
        if (errno == ENOENT && !create) return true;  // no watcher can be there
        return failed(c, errno == EACCES ? ERR_PERMISSION : ERR_OS, "can't find %s: %s", c->dir, strerror(errno));
    }
    if (strlen(real) >= sizeof(c->dir))
        return failed(c, ERR_VALUE, "the runtime directory's path is too long: %.200s...%s", real, "");
    if (!safe_dir(c, real)) return false;
    memcpy(c->dir, real, strlen(real) + 1);  // links resolved now can't be moved later
    struct stat st;
    unsigned long ns = stat("/proc/self/ns/net", &st) == 0 ? (unsigned long)st.st_ino : 0;
    snprintf(c->sock, sizeof(c->sock), "%s/%s-%lu.sock", c->dir, kind, ns);
    snprintf(c->last, sizeof(c->last), "%s/%s-%lu.last", c->dir, kind, ns);
    if (strlen(c->sock) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        c->sock[0] = '\0';  // so no watcher can be there
        if (create) return failed(c, ERR_VALUE, "the runtime directory's path is too long for a socket: %s%s", c->dir, "");
    }
    return true;
}

static void set_addr(const Confirm *c, struct sockaddr_un *a) {
    memset(a, 0, sizeof(*a));
    a->sun_family = AF_UNIX;
    memcpy(a->sun_path, c->sock, strlen(c->sock) + 1);  // confirm_init checked the length
}

int confirm_ask(Confirm *c, const char *cmd, char *answer, size_t size, bool quiet) {
    answer[0] = '\0';
    if (!c->sock[0]) return 0;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (quiet) return 0;
        failed(c, ERR_OS, "can't open a socket: %s%s", strerror(errno), "");
        return -1;
    }
    struct sockaddr_un a;
    set_addr(c, &a);
    if (connect(fd, (const struct sockaddr *)(const void *)&a, sizeof(a)) < 0) {
        int err = errno;
        close(fd);
        if (err == ECONNREFUSED) unlink(c->sock);  // left by a watcher that was killed
        if (quiet || err == ENOENT || err == ECONNREFUSED || err == ENOTDIR) return 0;
        char where[300];
        snprintf(where, sizeof(where), "%s watcher at %s", c->noun, c->sock);
        failed(c, err == EACCES ? ERR_PERMISSION : ERR_OS, "can't reach the %s: %s", where, strerror(err));
        return -1;
    }
    struct timeval tv = {60, 0};  // a rollback can take a while
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (send(fd, cmd, strlen(cmd), MSG_NOSIGNAL) < 0) {
        close(fd);
        return 0;
    }
    size_t got = 0;
    for (;;) {
        ssize_t n = recv(fd, answer + got, size - 1 - got, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += (size_t)n;
        if (got == size - 1) break;
    }
    close(fd);
    answer[got] = '\0';
    if (got && answer[got - 1] == '\n') answer[got - 1] = '\0';
    return got > 0;
}

int confirm_status(Confirm *c, double *left, int *pid, char *what, size_t size, bool quiet) {
    char answer[ERROR_MAX];
    int r = confirm_ask(c, "status\n", answer, sizeof(answer), quiet);
    if (r <= 0) return r;
    // "pending|failing <seconds> <pid> <what>"; parsed by hand, as sscanf alone would pull in 3.5 KB of musl
    int state = strncmp(answer, "pending ", 8) == 0 ? 1 : strncmp(answer, "failing ", 8) == 0 ? 2 : 0;
    if (!state) return 0;
    char *end;
    *left = strtod(answer + 8, &end);
    if (end == answer + 8 || *end != ' ') return 0;
    const char *at = end + 1;
    long p = strtol(at, &end, 10);
    if (end == at || p <= 0 || p > INT_MAX || (*end != ' ' && *end != '\0')) return 0;
    *pid = (int)p;
    while (*end == ' ') ++end;
    snprintf(what, size, "%s", end);
    return state;
}

bool confirm_outcome(const Confirm *c, int pid, char *outcome, size_t size) {
    char last[ERROR_MAX + 100] = "";
    FILE *f = fopen(c->last, "r");
    if (f) {
        if (!fgets(last, sizeof(last), f)) last[0] = '\0';
        fclose(f);
    }
    last[strcspn(last, "\n")] = '\0';
    char *end;
    long got = strtol(last, &end, 10);
    if (got != pid || *end != ' ') return false;
    snprintf(outcome, size, "%s", end + 1);
    return true;
}

static void write_last(const Confirm *c, const char *outcome) {
    int fd = open(c->last, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    char text[ERROR_MAX + 80];
    int n = snprintf(text, sizeof(text), "%ld %s\n", (long)getpid(), outcome);
    if (n > 0 && write(fd, text, (size_t)n) < 0) {
        // nothing more to do: it's only a note for confirm()
    }
    close(fd);
}

static void reply(int client, const char *text) {
    if (send(client, text, strlen(text), MSG_NOSIGNAL) < 0) {
        // the asker went away
    }
}

#ifndef RETRY_FOR
#define RETRY_FOR 3600  // seconds a failed rollback is tried again for (-D for a manual check)
#endif

// A line for the system log (the journal has it too): a rollback that failed, and how that ended. At the deadline
// or on SIGTERM nobody may be left to read .last. Sent to /dev/log by hand: musl's syslog() stamps the local time,
// which links in its own time zone code (8 KB); journald and rsyslog stamp a line without one when it arrives.
static void log_line(const Confirm *c, const WatchOps *ops, int priority, const char *text, const char *error,
                     const char *then) {
    char line[ERROR_MAX + 800];
    int n = snprintf(line, sizeof(line), "<%d>sabf[%ld]: the %s change to %s %s%s%s%s", LOG_DAEMON | priority,
                     (long)getpid(), c->noun, ops->what(ops->ctx), text, error ? ": " : "", error ? error : "", then);
    if (n <= 0) return;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    memcpy(a.sun_path, "/dev/log", 9);
    size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1;
    if (sendto(fd, line, len, MSG_NOSIGNAL, (const struct sockaddr *)(const void *)&a, sizeof(a)) < 0) {
        // no syslog daemon (a container): .last and the audit log still say it
    }
    close(fd);
}

static void watch(Confirm *c, const WatchOps *ops, int lfd, int sfd, double seconds) {
    double deadline = monotonic_seconds() + seconds;  // after a failed rollback: when to try again
    double give_up = 0, backoff = 1;  // after a failed rollback: when to stop trying, and the time to the next try
    const char *first = NULL;      // why the first rollback was done (NULL: asked to)
    char error[ERROR_MAX] = "";    // why the last rollback failed; set while trying again
    for (;;) {
        double left = deadline - monotonic_seconds();
        int client = -1;
        const char *why = error[0] ? "retry" : "deadline";
        if (left > 0) {
            struct pollfd pf[2] = {{lfd, POLLIN, 0}, {sfd, POLLIN, 0}};  // sfd -1 (no signalfd) is skipped
            if (poll(pf, 2, (int)(left * 1000) + 1) <= 0) continue;
            if (pf[1].revents) {
                why = "SIGTERM";
                goto roll_back;
            }
            client = accept(lfd, NULL, NULL);
            if (client < 0) continue;
            struct ucred who;
            socklen_t size = sizeof(who);
            bool known = getsockopt(client, SOL_SOCKET, SO_PEERCRED, &who, &size) == 0;
            if (!known || (who.uid != geteuid() && who.uid != 0)) {
                close(client);  // another user: not answered, and the change stays pending
                continue;
            }
            struct timeval tv = {2, 0};
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            char cmd[ERROR_MAX];
            size_t got = 0;
            while (got < sizeof(cmd) - 1 && (got == 0 || cmd[got - 1] != '\n')) {
                ssize_t n = recv(client, cmd + got, sizeof(cmd) - 1 - got, 0);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                got += (size_t)n;
            }
            cmd[got] = '\0';
            char text[ERROR_MAX + 100];
            if (strcmp(cmd, "status\n") == 0) {
                left = deadline - monotonic_seconds();
                snprintf(text, sizeof(text), "%s %.0f %ld %s\n", error[0] ? "failing" : "pending", left < 1 ? 1 : left,
                         (long)getpid(), ops->what(ops->ctx));
                reply(client, text);
                close(client);
                continue;
            }
            if (strcmp(cmd, "confirm\n") == 0 || strcmp(cmd, "cancel\n") == 0) {
                unlink(c->sock);
                if (error[0]) {  // stop trying: the change stays as it is now
                    snprintf(text, sizeof(text), "rollback failed: %s; kept as it is on confirm", error);
                    write_last(c, text);
                    log_line(c, ops, LOG_WARNING, "couldn't be rolled back", error, "; kept as it is on confirm");
                } else if (cmd[1] == 'o') {
                    write_last(c, "confirmed");
                }
                reply(client, "done\n");
                _exit(0);
            }
            if (strcmp(cmd, "rollback\n") != 0) {
                text[0] = '\0';
                if (error[0]) snprintf(text, sizeof(text), "error a rollback of this change failed and is tried again\n");
                else if (!ops->command || !ops->command(ops->ctx, cmd, text, sizeof(text), &deadline)) text[0] = '\0';
                if (text[0]) reply(client, text);
                close(client);
                continue;
            }
        }
    roll_back:;
        if (client >= 0) why = NULL;  // asked to (audited by the asker)
        if (!error[0]) first = why;
        // the last try: on SIGTERM (the system wants it gone), or when the hour is up
        bool final = why && (strcmp(why, "SIGTERM") == 0 || (error[0] && monotonic_seconds() >= give_up));
        char err[ERROR_MAX] = "", outcome[ERROR_MAX + 100];
        if (ops->rollback(ops->ctx, why, err, sizeof(err))) {
            snprintf(outcome, sizeof(outcome), "rolled back%s%s", !first ? "" : strcmp(first, "deadline") == 0 ? " at the "
                     : " on ", first ? first : "");
            if (error[0]) log_line(c, ops, LOG_NOTICE, "was rolled back after all", NULL, "");
            final = true;
        } else {
            if (!error[0]) {
                give_up = monotonic_seconds() + RETRY_FOR;
                if (!final) log_line(c, ops, LOG_ERR, "couldn't be rolled back", err, "; trying again for up to an hour");
            }
            snprintf(error, sizeof(error), "%s", err[0] ? err : "(no reason given)");
            if (final) {
                bool term = strcmp(why, "SIGTERM") == 0;
                snprintf(outcome, sizeof(outcome), "rollback failed: %s%s", error, term ? "" : "; gave up after an hour");
                log_line(c, ops, LOG_ERR, "couldn't be rolled back", error,
                         term ? "; stays as it is (SIGTERM)" : "; gave up after an hour, so it stays as it is");
            } else {
                snprintf(outcome, sizeof(outcome), "rollback failed: %s; sabf tries again for up to an hour", error);
                deadline = monotonic_seconds() + backoff;
                if (deadline > give_up) deadline = give_up;
                backoff = backoff * 2 > 60 ? 60 : backoff * 2;
            }
        }
        if (final) unlink(c->sock);
        write_last(c, outcome);  // also while trying again, in case the watcher is killed (SIGKILL)
        if (client >= 0) {
            strcat(outcome, "\n");
            reply(client, outcome);
            close(client);
        }
        if (final) _exit(0);
    }
}

int confirm_start(Confirm *c, double seconds, const WatchOps *ops) {
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        failed(c, ERR_OS, "can't open a socket: %s%s", strerror(errno), "");
        return -1;
    }
    struct sockaddr_un a;
    set_addr(c, &a);
    unlink(c->sock);
    int pfd[2] = {-1, -1};
    if (bind(lfd, (const struct sockaddr *)(const void *)&a, sizeof(a)) < 0 || listen(lfd, 8) < 0 || pipe(pfd) < 0) {
        int err = errno;
        close(lfd);
        failed(c, err == EACCES ? ERR_PERMISSION : ERR_OS, "can't listen on %s: %s", c->sock, strerror(err));
        return -1;
    }
    fflush(stdout);
    fflush(stderr);
    sigset_t term, mask;  // SIGTERM is blocked from before the fork, so it can't end the watcher before its signalfd
    sigemptyset(&term);
    sigaddset(&term, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &term, &mask);
    pid_t child = fork();
    if (child == 0) {
        // a detached daemon: no signals blocked but SIGTERM (serve.auth() blocks some while it runs)
        sigprocmask(SIG_SETMASK, &term, NULL);
        close(pfd[0]);
        setsid();
        pid_t w = fork();
        if (w != 0) {
            int v = (int)w;
            if (write(pfd[1], &v, sizeof(v)) < 0) {
                // the parent then reports that the watcher didn't start
            }
            _exit(0);
        }
        close(pfd[1]);
        if (geteuid() == 0) {  // a fork of the whole heap looks big; best effort (refused in a user namespace)
            int oom = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
            if (oom >= 0) {
                if (write(oom, "-1000", 5) < 0) {
                    // stays as it was
                }
                close(oom);
            }
        }
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGQUIT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        int keep = ops->keep_fd, nul = open("/dev/null", O_RDWR);
        if (nul >= 0) {
            dup2(nul, 0);
            dup2(nul, 1);
            if (keep != 2) dup2(nul, 2);
            if (nul > 2) close(nul);
        }
        if (ops->prepare) ops->prepare(ops->ctx);
        long max = sysconf(_SC_OPEN_MAX);
        if (max < 0 || max > 65536) max = 65536;
        for (int fd = 3; fd < max; ++fd)
            if (fd != lfd && fd != keep) close(fd);
        if (chdir("/") < 0) {
            // stays where it was
        }
        // without a signalfd SIGTERM stays blocked: the watcher then waits for its deadline
        watch(c, ops, lfd, signalfd(-1, &term, SFD_CLOEXEC), seconds);
        _exit(0);
    }
    pthread_sigmask(SIG_SETMASK, &mask, NULL);
    close(lfd);
    close(pfd[1]);
    int pid = -1;
    if (child > 0) {
        while (read(pfd[0], &pid, sizeof(pid)) < 0 && errno == EINTR) {}
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
    }
    close(pfd[0]);
    if (pid <= 0) {
        unlink(c->sock);
        failed(c, ERR_OS, "can't start the process that would roll the %s back%s", c->noun, "");
        return -1;
    }
    return pid;
}
