// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// What a script may do: permissions (sabf_restrict / sabf_allow, the CLI's --allow-*), dry runs
// (--dry-run) and the audit log (--audit). run() and every function that changes files go through
// here; see the comment above audit_begin() in lang.h for the order of the calls.

#define _GNU_SOURCE  // O_PATH, syscall (openat2)

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "lang.h"
#include "sabf.h"
#include "unicode.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define RECORD_MAX   65536   // one audit record in a log that's a regular file
#define ARG_SHOWN    1024    // bytes of one argument kept in a record (up to 6x that escaped)

// What each part of a record may take, escaped and quoted. A log that isn't a regular file (a pipe, socket or
// terminal) gets records of at most PIPE_BUF bytes, which one write() puts there whole even when parallel()
// workers write at once (S-19); a file gets 64 KB, where only paths and arguments of control characters are cut.
typedef struct {
    size_t max, path, arg, error;
} Room;
static const Room FILE_ROOM = {RECORD_MAX, 4096 + 256, 6 * ARG_SHOWN + 8, 6 * (ERROR_MAX + 64) + 8};
static const Room PIPE_ROOM = {4096, 400, 400, 600};
#define TAIL_ROOM 128  // the end of a record: "dry_run", "code", "seq", "ms"
#define DEFAULT_PATH "/usr/local/bin:/bin:/usr/bin"  // what a command is looked up in without PATH

static const char *const kind_names[GUARD_KINDS] = {"run", "read", "write", "env", "net", "fw", "sys", "netcfg", "systemd"};

static int refuse_log(SabfState *S, const char *item);

// ---- paths ----

// Makes path absolute and resolves ".", ".." and symlinks, like realpath(), into out (PATH_MAX
// bytes). Parts that don't exist yet are kept as written, so a file about to be created resolves to
// where it will be. follow: whether a symlink as the last part is followed (fs.rm removes the link
// itself; fs.write writes where it points).
static bool resolve(const char *path, bool follow, char *out) {
    char todo[PATH_MAX], next[PATH_MAX], target[PATH_MAX];
    if (path[0] == '/') {
        if (snprintf(todo, sizeof(todo), "%s", path) >= (int)sizeof(todo)) return false;
    } else {
        if (!getcwd(next, sizeof(next))) return false;
        if (snprintf(todo, sizeof(todo), "%s/%s", next, path) >= (int)sizeof(todo)) return false;
    }
    strcpy(out, "/");
    size_t len = 1;
    int hops = 0;
    for (const char *p = todo;;) {
        while (*p == '/') ++p;
        if (!*p) return true;
        const char *end = p;
        while (*end && *end != '/') ++end;
        size_t n = (size_t)(end - p);
        const char *rest = end;
        while (*rest == '/') ++rest;
        if (n == 1 && p[0] == '.') {
            p = end;
            continue;
        }
        if (n == 2 && p[0] == '.' && p[1] == '.') {
            while (len > 1 && out[len - 1] != '/') --len;
            if (len > 1) --len;
            out[len] = '\0';
            p = end;
            continue;
        }
        size_t before = len;
        if (len + 1 + n >= PATH_MAX) return false;
        if (len > 1) out[len++] = '/';
        memcpy(out + len, p, n);
        len += n;
        out[len] = '\0';
        p = end;
        if (!*rest && !follow) return true;
        ssize_t t = readlink(out, target, sizeof(target) - 1);
        if (t < 0) continue;  // not a symlink, or not there (yet)
        if (++hops > 40) return false;
        target[t] = '\0';
        if (snprintf(next, sizeof(next), "%s/%s", target, rest) >= (int)sizeof(next)) return false;
        strcpy(todo, next);
        p = todo;
        len = target[0] == '/' ? 1 : before;
        out[len] = '\0';
    }
}

// Whether path is dir or inside it (both resolved).
static bool inside(const char *path, const char *dir) {
    size_t n = strlen(dir);
    if (n == 1) return true;  // "/"
    return strncmp(path, dir, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

static bool is_program(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

// Finds the program a command name runs, the way execvp() would with that PATH, relative paths
// being relative to cwd (if not NULL). out gets its resolved directory plus its own name, so
// `--allow-run=sh` allows sh but not whatever else sh's symlink points to.
static bool find_command(const char *name, const char *path_var, const char *cwd, char *out) {
    char candidate[PATH_MAX];
    if (strchr(name, '/')) {
        if (name[0] != '/' && cwd) {
            if (snprintf(candidate, sizeof(candidate), "%s/%s", cwd, name) >= (int)sizeof(candidate)) return false;
        } else if (snprintf(candidate, sizeof(candidate), "%s", name) >= (int)sizeof(candidate)) {
            return false;
        }
        return is_program(candidate) && resolve(candidate, false, out);
    }
    if (!*name) return false;
    for (const char *dir = path_var ? path_var : DEFAULT_PATH;;) {
        const char *end = strchr(dir, ':');
        int n = end ? (int)(end - dir) : (int)strlen(dir);
        const char *d = n ? dir : ".";
        int dn = n ? n : 1;
        int w = d[0] != '/' && cwd ? snprintf(candidate, sizeof(candidate), "%s/%.*s/%s", cwd, dn, d, name)
                                   : snprintf(candidate, sizeof(candidate), "%.*s/%s", dn, d, name);
        if (w < (int)sizeof(candidate) && is_program(candidate)) return resolve(candidate, false, out);
        if (!end) return false;
        dir = end + 1;
    }
}

// For built-ins that run a program of their own (journal.c's journalctl): found with path_var (NULL:
// the default), into out (PATH_MAX)
bool find_program(const char *name, const char *path_var, char *out) {
    return find_command(name, path_var, NULL, out);
}

// ---- permissions ----

// real: the resolved path (PATH_MAX), filled when restricted for kind and resolvable
static bool allowed_real(SabfState *S, int kind, const char *path, bool follow, char *real) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[kind]) return true;
    if (resolve(path, follow, real)) {
        for (const char *item = G->items[kind]; item && item < G->items[kind] + G->items_len[kind];
             item += strlen(item) + 1)
            if (inside(real, item)) return true;
    }
    return false;
}

static bool path_allowed(SabfState *S, int kind, const char *path, bool follow) {
    char real[PATH_MAX];
    return allowed_real(S, kind, path, follow, real);
}

static void SABF_NORETURN refuse_path(SabfState *S, int kind, const char *path, int line) {
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to %s %.300s (see --allow-%s)", kind_names[kind], path,
               kind_names[kind]);
}

static void check_path(SabfState *S, int kind, const char *path, bool follow, int line) {
    if (!path_allowed(S, kind, path, follow)) refuse_path(S, kind, path, line);
}

void guard_read(SabfState *S, const char *path, bool follow, int line) {
    check_path(S, GUARD_READ, path, follow, line);
}

void guard_write(SabfState *S, const char *path, bool follow, int line) {
    check_path(S, GUARD_WRITE, path, follow, line);
}

// Whether guard_read lets path through, for walks that skip what they may not read (fs.glob)
bool guard_read_allowed(SabfState *S, const char *path, bool follow) {
    return path_allowed(S, GUARD_READ, path, follow);
}

// For a look at a path before the change's record is open (http.download's "is it a directory?"), so the look
// itself can't tell a script what exists where it may not write; the change then calls guard_write
bool guard_write_allowed(SabfState *S, const char *path, bool follow) {
    return path_allowed(S, GUARD_WRITE, path, follow);
}

// ---- file calls in a restricted run (S-8) ----
//
// A check and the call after it are two steps, and a symlink put in between (by a parallel() worker, say)
// would lead the call somewhere else. So path_at() resolves and checks the path, then opens its parent with
// no symlink allowed on the way: the resolved path has none, so one found there was put in since the check.
// The caller acts on the last part with the *at() calls without following it (p->nofollow, p->at_flags).

// The kernel's struct open_how and RESOLVE_NO_SYMLINKS (linux/openat2.h): spelled out here, as rtnl.h does for
// netlink, because builds without kernel headers (Alpine's build-base) must work too
struct guard_open_how {
    uint64_t flags, mode, resolve;
};
#define GUARD_RESOLVE_NO_SYMLINKS 0x04

int open_no_symlinks(const char *path, int flags) {
    struct guard_open_how how = {(uint64_t)(flags | O_CLOEXEC), 0, GUARD_RESOLVE_NO_SYMLINKS};
    return (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
}

// Splits p->real (resolved, so absolute) into its directory, opened with no symlinks on the way, and p->name.
// 0, or the errno (ELOOP: a symlink, put in since the path was resolved).
static int open_parent(PathAt *p) {
    char *slash = strrchr(p->real, '/');
    const char *dir = p->real;
    if (!slash[1]) {
        p->name = ".";  // "/" itself
    } else {
        p->name = slash + 1;
        *slash = '\0';
        if (slash == p->real) dir = "/";
    }
    p->nofollow = O_NOFOLLOW;
    p->at_flags = AT_SYMLINK_NOFOLLOW;
    p->dir = open_no_symlinks(dir, O_PATH | O_DIRECTORY);
    return p->dir >= 0 ? 0 : errno;
}

// held: a PathAt already open, closed before a refusal raises
static int path_open(SabfState *S, PathAt *held, int kind, const char *path, bool follow, PathAt *p, int line) {
    p->dir = AT_FDCWD;
    p->name = path;
    p->path = path;
    p->kind = kind;
    p->line = line;
    p->nofollow = 0;
    p->at_flags = follow ? 0 : AT_SYMLINK_NOFOLLOW;
    p->restricted = S->guard.restricted && !S->guard.all[kind];
    if (!p->restricted) return 0;
    if (allowed_real(S, kind, path, follow, p->real)) {
        int err = open_parent(p);
        if (err != ELOOP) return err;
    }
    if (held) path_done(held);
    refuse_path(S, kind, path, line);
}

int path_at(SabfState *S, int kind, const char *path, bool follow, PathAt *p, int line) {
    return path_open(S, NULL, kind, path, follow, p, line);
}

int path_at_also(SabfState *S, PathAt *held, int kind, const char *path, bool follow, PathAt *p, int line) {
    return path_open(S, held, kind, path, follow, p, line);
}

void path_done(PathAt *p) {
    if (p->dir >= 0) close(p->dir);
    p->dir = AT_FDCWD;
}

void path_fail(SabfState *S, PathAt *p, int err) {
    path_done(p);
    // a symlink where the check saw none, or a last part that turned into one: changed since the check
    if (p->restricted && (err == ELOOP || err == EOPNOTSUPP)) refuse_path(S, p->kind, p->path, p->line);
    os_error(S, p->line, err, "%s", p->path);
}

// fchmodat() on p. Not following a symlink: fchmodat2 (Linux 6.6), else libc's way through /proc
int path_chmod(PathAt *p, unsigned mode) {
#ifdef SYS_fchmodat2
    if (p->at_flags) {
        long rc = syscall(SYS_fchmodat2, p->dir, p->name, (mode_t)mode, p->at_flags);
        if (rc == 0 || errno != ENOSYS) return (int)rc;
    }
#endif
    return fchmodat(p->dir, p->name, (mode_t)mode, p->at_flags);
}

int guard_run(SabfState *S, const char *argv0, const char *path_var, const char *cwd, char *exec_path, int line) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_RUN]) return 0;
    if (!find_command(argv0, path_var, cwd, exec_path)) return -1;
    for (const char *item = G->items[GUARD_RUN]; item && item < G->items[GUARD_RUN] + G->items_len[GUARD_RUN];
         item += strlen(item) + 1)
        if (strcmp(exec_path, item) == 0) return 1;
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to run \"%.300s\" (see --allow-run)", argv0);
}

// A host as compared: lower case, without a trailing dot or IPv6 brackets. False if it's too long.
static bool normalize_host(const char *host, size_t len, char *out) {
    if (len >= 2 && host[0] == '[' && host[len - 1] == ']') {
        host++;
        len -= 2;
    }
    if (len > 1 && host[len - 1] == '.') len--;
    if (len == 0 || len > 253) return false;
    for (size_t i = 0; i < len; ++i) out[i] = (char)tolower((unsigned char)host[i]);
    out[len] = 0;
    return true;
}

static bool net_allowed(SabfState *S, const char *host, int port) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_NET]) return true;
    char name[256];
    if (normalize_host(host, strlen(host), name)) {
        for (const char *item = G->items[GUARD_NET]; item && item < G->items[GUARD_NET] + G->items_len[GUARD_NET];
             item += strlen(item) + 1) {
            if (item[0] == '/') continue;  // a unix socket
            char *rest;
            long allowed = strtol(item, &rest, 10);
            if (strcmp(rest + 1, name) == 0 && (port == 0 || allowed == 0 || allowed == port)) return true;
        }
    }
    return false;
}

// A unix socket: --allow-net=/path, the socket or a directory it's in (both resolved)
static bool unix_allowed_real(SabfState *S, const char *path, char *real) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_NET]) return true;
    if (resolve(path, true, real)) {
        for (const char *item = G->items[GUARD_NET]; item && item < G->items[GUARD_NET] + G->items_len[GUARD_NET];
             item += strlen(item) + 1)
            if (item[0] == '/' && inside(real, item)) return true;
    }
    return false;
}

static bool unix_allowed(SabfState *S, const char *path) {
    char real[PATH_MAX];
    return unix_allowed_real(S, path, real);
}

void guard_net(SabfState *S, const char *host, int port, int line) {
    if (net_allowed(S, host, port)) return;
    if (port) sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to connect to %.300s:%d (see --allow-net)", host, port);
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to look up %.300s (see --allow-net)", host);
}

// http's unix=
void guard_net_unix(SabfState *S, const char *path, int line) {
    if (unix_allowed(S, path)) return;
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to connect to %.300s (see --allow-net)", path);
}

// serve.auth(listen=): host and port, or path for a unix socket; the same --allow-net items
void guard_listen(SabfState *S, const char *host, int port, const char *path, int line) {
    if (path ? unix_allowed(S, path) : net_allowed(S, host, port)) return;
    if (path) sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to listen on %.300s (see --allow-net)", path);
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to listen on %.300s:%d (see --allow-net)", host, port);
}

// ---- unix sockets in a restricted run (S-8) ----
//
// connect() and bind() take a path and have no *at() form, so what was checked is reached through /proc/self/fd:
// the socket's directory (bind, and the calls on the socket file), or an O_PATH fd of the socket itself (connect;
// a symlink there is refused, not followed).

static void SABF_NORETURN refuse_unix(SabfState *S, PathAt *p, const char *what, const char *why) {
    path_done(p);
    sabf_raise(S, ERR_NOT_ALLOWED, p->line, "Not allowed to %s %.300s (see --allow-net)%s", what, p->path, why);
}

int unix_at(SabfState *S, const char *path, const char *what, PathAt *p, int line) {
    p->dir = AT_FDCWD;
    p->name = path;
    p->path = path;
    p->kind = GUARD_NET;
    p->line = line;
    p->nofollow = 0;
    p->at_flags = 0;
    p->restricted = S->guard.restricted && !S->guard.all[GUARD_NET];
    if (!p->restricted) return 0;
    if (!unix_allowed_real(S, path, p->real)) refuse_unix(S, p, what, "");
    int err = open_parent(p);
    if (err == ELOOP) refuse_unix(S, p, what, "");
    return err;
}

int unix_addr(SabfState *S, PathAt *p, bool connect, const char *what, char *addr, size_t size, int *fd) {
    *fd = -1;
    int n;
    if (!p->restricted) {
        n = snprintf(addr, size, "%s", p->path);
    } else {
        if (access("/proc/self/fd", F_OK) != 0) refuse_unix(S, p, what, ": unix sockets in a sandbox need /proc");
        if (connect) {
            int sock = openat(p->dir, p->name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
            if (sock < 0) return errno;
            struct stat st;
            if (fstat(sock, &st) == 0 && S_ISLNK(st.st_mode)) {
                close(sock);
                refuse_unix(S, p, what, "");  // a symlink, put in since the check
            }
            *fd = sock;
            n = snprintf(addr, size, "/proc/self/fd/%d", sock);
        } else {
            n = snprintf(addr, size, "/proc/self/fd/%d/%s", p->dir, p->name);
        }
    }
    if (n >= 0 && (size_t)n < size) return 0;
    if (*fd >= 0) close(*fd);
    *fd = -1;
    return ENAMETOOLONG;
}

void guard_fw(SabfState *S, const char *family, const char *name, int line) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_FW]) return;
    size_t flen = strlen(family);
    for (const char *item = G->items[GUARD_FW]; item && item < G->items[GUARD_FW] + G->items_len[GUARD_FW];
         item += strlen(item) + 1) {
        if (strcmp(item, name) == 0 && strcmp(item, "conntrack") != 0) return;  // that item is for conntrack
        if (strncmp(item, family, flen) == 0 && item[flen] == ' ' && strcmp(item + flen + 1, name) == 0) return;
    }
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to use firewall table %s %.300s (see --allow-fw)", family, name);
}

// fw.packets(group): --allow-fw=log:N (kept as "log N"), or --allow-fw without items
void guard_fw_log(SabfState *S, int group, int line) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_FW]) return;
    for (const char *item = G->items[GUARD_FW]; item && item < G->items[GUARD_FW] + G->items_len[GUARD_FW];
         item += strlen(item) + 1)
        if (strncmp(item, "log ", 4) == 0 && atoi(item + 4) == group) return;
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to read NFLOG group %d (see --allow-fw=log:%d)", group, group);
}

// net.conntrack / net.conntrack_drop: --allow-fw=conntrack, or --allow-fw without items
void guard_fw_conntrack(SabfState *S, int line) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_FW]) return;
    for (const char *item = G->items[GUARD_FW]; item && item < G->items[GUARD_FW] + G->items_len[GUARD_FW];
         item += strlen(item) + 1)
        if (strcmp(item, "conntrack") == 0) return;
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to use conntrack (see --allow-fw=conntrack)");
}

// --allow-sys=item, or --allow-sys without items; what says what was refused ("read network state")
bool guard_sys_allowed(SabfState *S, const char *item) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_SYS]) return true;
    for (const char *p = G->items[GUARD_SYS]; p && p < G->items[GUARD_SYS] + G->items_len[GUARD_SYS]; p += strlen(p) + 1)
        if (strcmp(p, item) == 0) return true;
    return false;
}

// Whether anything the script may do can start a program: run() with --allow-run, or the journal functions, which run
// journalctl. A built-in that starts another program belongs here too: lockdown() has the kernel refuse it otherwise.
bool guard_starts_programs(SabfState *S) {
    const Guard *G = &S->guard;
    return !G->restricted || G->all[GUARD_RUN] || G->items_len[GUARD_RUN] > 0 || guard_sys_allowed(S, "journal");
}

// --allow-env=name, or --allow-env without names: whether the script was given the variable it was started with
bool guard_env_allowed(SabfState *S, const char *name) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_ENV]) return true;
    for (const char *p = G->items[GUARD_ENV]; p && p < G->items[GUARD_ENV] + G->items_len[GUARD_ENV]; p += strlen(p) + 1)
        if (strcmp(p, name) == 0) return true;
    return false;
}

// A variable that makes any dynamically linked program load code: the loaders' LD_* (LD_PRELOAD, LD_AUDIT,
// LD_LIBRARY_PATH, ...) and glibc's GCONV_PATH (iconv modules)
static bool loader_variable(const char *name, size_t len) {
    return (len >= 3 && memcmp(name, "LD_", 3) == 0) || (len == 10 && memcmp(name, "GCONV_PATH", 10) == 0);
}

// S-24: run() with an --allow-run list refuses to give a command a loader variable, which would let the script run
// its own code there (as Deno does), unless it's the value sabf was started with, for a name --allow-env gave
// the script. env_text holds count "NAME=value" strings.
void guard_run_env(SabfState *S, const char *cmd, const char *env_text, int count, int line) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_RUN]) return;
    for (int i = 0; i < count; ++i, env_text += strlen(env_text) + 1) {
        const char *eq = strchr(env_text, '=');
        size_t len = (size_t)(eq - env_text);
        if (!loader_variable(env_text, len)) continue;
        char name[256];
        if (len < sizeof(name)) {
            memcpy(name, env_text, len);
            name[len] = '\0';
            const char *given = getenv(name);
            if (given && strcmp(given, eq + 1) == 0 && guard_env_allowed(S, name)) continue;
        }
        sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to run \"%s\" with %.*s set (see --allow-run)", cmd,
                   (int)(len < 100 ? len : 100), env_text);
    }
}

void guard_sys(SabfState *S, const char *item, const char *what, int line) {
    if (guard_sys_allowed(S, item)) return;
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to %s (see --allow-sys=%s)", what, item);
}

// --allow-netcfg=link, or --allow-netcfg without items; link NULL is a change that isn't on one link (a
// blackhole route), which only the blanket form allows
void guard_netcfg(SabfState *S, const char *link, int line) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_NETCFG]) return;
    if (!link) sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to change routes without a link (see --allow-netcfg)");
    for (const char *p = G->items[GUARD_NETCFG]; p && p < G->items[GUARD_NETCFG] + G->items_len[GUARD_NETCFG];
         p += strlen(p) + 1)
        if (strcmp(p, link) == 0) return;
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to change network link %.100s (see --allow-netcfg)", link);
}

// --allow-systemd=unit, or --allow-systemd without items; unit NULL is a change to systemd itself
// (daemon_reload), which only the blanket form allows
void guard_systemd(SabfState *S, const char *unit, int line) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_SYSTEMD]) return;
    if (!unit) sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to reload systemd (see --allow-systemd)");
    for (const char *p = G->items[GUARD_SYSTEMD]; p && p < G->items[GUARD_SYSTEMD] + G->items_len[GUARD_SYSTEMD];
         p += strlen(p) + 1)
        if (strcmp(p, unit) == 0) return;
    sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to change systemd unit %.260s (see --allow-systemd)", unit);
}

// "host", "host:port", "[v6]:port" or a bare IPv6 address, as "PORT HOST" (PORT 0 for any)
static bool parse_net_item(const char *item, char *out, size_t size) {
    const char *colon = strrchr(item, ':');
    size_t host_len = strlen(item);
    long port = 0;
    if (item[0] == '[') {
        const char *close = strchr(item, ']');
        if (!close || (close[1] && close[1] != ':')) return false;
        host_len = (size_t)(close + 1 - item);
        colon = close[1] ? close + 1 : NULL;
    } else if (colon && strchr(item, ':') != colon) {
        colon = NULL;  // several colons: an IPv6 address without a port
    } else if (colon) {
        host_len = (size_t)(colon - item);
    }
    if (colon) {
        char *end;
        port = strtol(colon + 1, &end, 10);
        if (*end || end == colon + 1 || port < 1 || port > 65535) return false;
    }
    char host[256];
    if (host_len > 255 || !normalize_host(item, host_len, host)) return false;
    snprintf(out, size, "%ld %s", port, host);
    return true;
}

static bool add_item(Guard *G, int kind, const char *text) {
    size_t n = strlen(text) + 1;
    char *items = realloc(G->items[kind], G->items_len[kind] + n);
    if (!items) return false;
    memcpy(items + G->items_len[kind], text, n);
    G->items[kind] = items;
    G->items_len[kind] += n;
    return true;
}

static void load_env(SabfState *S, const void *name) {
    env_load(S, name);
}

static void clear_env(SabfState *S, const void *unused) {
    (void)unused;
    S->env = new_dict(S);
    set_builtin(S, "env", S->env);  // modules see this one too
}

int sabf_restrict(SabfState *S) {
    if (S->guard.restricted) return SABF_OK;
    int probe = open_no_symlinks("/", O_PATH | O_DIRECTORY);  // path_at() needs it: refuse rather than leak
    if (probe < 0) {
        set_error(S, "--sandbox and --allow-* need openat2() (Linux 5.6 or later): %s", strerror(errno));
        return SABF_ERROR;
    }
    close(probe);
    int status = protected_call(S, clear_env, NULL);
    if (status == SABF_OK) S->guard.restricted = true;
    return status;
}

int sabf_allow(SabfState *S, int what, const char *item) {
    Guard *G = &S->guard;
    if (what < 0 || what >= GUARD_KINDS) {
        set_error(S, "sabf_allow: unknown permission %d", what);
        return SABF_ERROR;
    }
    int status = sabf_restrict(S);
    if (status != SABF_OK) return status;
    if (what == GUARD_ENV) {
        status = protected_call(S, load_env, item);
        if (status == SABF_OK && !item) G->all[what] = true;
        if (status == SABF_OK && item && !add_item(G, what, item)) {
            set_error(S, "Out of memory");
            return SABF_ERROR;
        }
        return status;
    }
    if (!item) {
        G->all[what] = true;
        return SABF_OK;
    }
    char real[PATH_MAX];
    if (what == GUARD_FW) {  // "name", "family name" or "family:name", kept as "name" / "family name"
        size_t n = strlen(item);
        if (n == 0 || n >= sizeof(real)) n = sizeof(real);
        else memcpy(real, item, n + 1);
        char *sep = n < sizeof(real) ? strpbrk(real, " :") : NULL;
        if (sep) *sep = ' ';
        if (n == sizeof(real) || (sep && (strpbrk(sep + 1, " :") || !sep[1] || sep == real))) {
            set_error(S, "--allow-fw: expected a table name or family:name, not %.300s", item);
            return SABF_ERROR;
        }
        if (sep && strncmp(real, "log ", 4) == 0 &&
            (strspn(sep + 1, "0123456789") != strlen(sep + 1) || strlen(sep + 1) > 5 || atoi(sep + 1) > 65535)) {
            set_error(S, "--allow-fw: log:N needs an NFLOG group from 0 to 65535, not %.300s", item);
            return SABF_ERROR;
        }
        if (!add_item(G, what, real)) {
            set_error(S, "Out of memory");
            return SABF_ERROR;
        }
        return SABF_OK;
    }
    if (what == GUARD_SYS) {
        if (strcmp(item, "net") != 0 && strcmp(item, "systemd") != 0 && strcmp(item, "journal") != 0) {
            set_error(S, "--allow-sys: unknown item %.300s (known: net, systemd, journal)", item);
            return SABF_ERROR;
        }
        if (!add_item(G, what, item)) {
            set_error(S, "Out of memory");
            return SABF_ERROR;
        }
        return SABF_OK;
    }
#ifndef SABF_CORE  // without systemd, the items are never checked
    if (what == GUARD_SYSTEMD) {  // a unit name, as systemd takes it ("nginx" is nginx.service)
        char unit[256];
        const char *bad = systemd_unit_name(item, false, unit);
        if (bad) {
            set_error(S, "--allow-systemd: \"%.200s\": %s", item, bad);
            return SABF_ERROR;
        }
        if (!add_item(G, what, unit)) {
            set_error(S, "Out of memory");
            return SABF_ERROR;
        }
        return SABF_OK;
    }
#endif
    if (what == GUARD_NETCFG) {  // a link name, as the kernel takes it
        size_t n = strlen(item);
        if (n == 0 || n > 15 || strpbrk(item, "/: \t\n\r\v\f") || strcmp(item, ".") == 0 || strcmp(item, "..") == 0) {
            set_error(S, "--allow-netcfg: expected a link name (1 to 15 characters, no /, : or "
                         "spaces), not %.300s", item);
            return SABF_ERROR;
        }
        if (!add_item(G, what, item)) {
            set_error(S, "Out of memory");
            return SABF_ERROR;
        }
        return SABF_OK;
    }
    if (what == GUARD_NET) {
        if (item[0] == '/' ? !resolve(item, true, real) : !parse_net_item(item, real, sizeof(real))) {
            set_error(S, item[0] == '/' ? "--allow-net: can't resolve %.300s"
                      : "--allow-net: expected host, host:port or a unix socket's /path, not %.300s", item);
            return SABF_ERROR;
        }
        if (!add_item(G, what, real)) {
            set_error(S, "Out of memory");
            return SABF_ERROR;
        }
        return SABF_OK;
    }
    bool found = what == GUARD_RUN ? find_command(item, getenv("PATH"), NULL, real) : resolve(item, true, real);
    if (!found) {
        set_error(S, what == GUARD_RUN ? "--allow-run: command not found: %.300s"
                                       : "--allow-%s: can't resolve %.300s",
                  what == GUARD_RUN ? item : kind_names[what], item);
        return SABF_ERROR;
    }
    if (what == GUARD_WRITE && G->audit_path && !G->all[GUARD_WRITE] && inside(G->audit_path, real))
        return refuse_log(S, real);  // an audit log set before (S-20)
    if (!add_item(G, what, real)) {
        set_error(S, "Out of memory");
        return SABF_ERROR;
    }
    return SABF_OK;
}

// ---- dry runs and the audit log ----

void sabf_set_dry_run(SabfState *S, int on) {
    S->guard.dry_run = on != 0;
    set_sys_member(S, "dry_run", make_bool(on != 0));
}

// The --allow-write item the audit log is in, if any (S-20): a script that may write there could replace the log.
// Without a list (--allow-write alone) the script may write anywhere, so there's nothing to keep it from.
static const char *log_writable(const Guard *G) {
    if (!G->audit_path || !G->restricted || G->all[GUARD_WRITE]) return NULL;
    for (const char *item = G->items[GUARD_WRITE]; item && item < G->items[GUARD_WRITE] + G->items_len[GUARD_WRITE];
         item += strlen(item) + 1)
        if (inside(G->audit_path, item)) return item;
    return NULL;
}

static int refuse_log(SabfState *S, const char *item) {
    set_error(S, "The audit log %.300s is inside --allow-write=%.300s, where the script could change it",
              S->guard.audit_path, item);
    return SABF_ERROR;
}

int sabf_set_audit(SabfState *S, const char *path, const char *script) {
    Guard *G = &S->guard;
    if (G->audit_owned) close(G->audit_fd);
    G->audit_fd = -1;
    G->audit_owned = false;
    free(G->audit_path);
    G->audit_path = NULL;
    free(G->script);
    G->script = NULL;
    if (script && !(G->script = strdup(script))) {
        set_error(S, "Out of memory");
        return SABF_ERROR;
    }
    if (!path) return SABF_OK;
    if (strcmp(path, "-") == 0) {
        G->audit_fd = 2;
        return SABF_OK;
    }
    char real[PATH_MAX];
    if (resolve(path, true, real) && !(G->audit_path = strdup(real))) {
        set_error(S, "Out of memory");
        return SABF_ERROR;
    }
    const char *item = log_writable(G);
    if (item) {  // before open() creates it
        refuse_log(S, item);
        free(G->audit_path);
        G->audit_path = NULL;
        return SABF_ERROR;
    }
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {
        set_error(S, "Can't open the audit log %.300s: %s", path, strerror(errno));
        return SABF_ERROR;
    }
    G->audit_fd = fd;
    G->audit_owned = true;
    return SABF_OK;
}

void guard_free(SabfState *S) {
    Guard *G = &S->guard;
    if (G->audit_owned) close(G->audit_fd);
    for (int i = 0; i < GUARD_KINDS; ++i) free(G->items[i]);
    free(G->audit_path);
    free(G->script);
    free(G->record);
}

static const Room *room_of(const Guard *G) {
    return G->small ? &PIPE_ROOM : &FILE_ROOM;
}

static void put(Guard *G, const char *text, size_t n) {
    if (G->record_len + n > RECORD_MAX) n = RECORD_MAX - G->record_len;  // can't happen: Room keeps it short
    memcpy(G->record + G->record_len, text, n);
    G->record_len += n;
}

static void put_text(Guard *G, const char *text) {
    put(G, text, strlen(text));
}

// Appends text as a JSON string of at most room bytes, quotes included. Invalid UTF-8 (in bytes arguments)
// becomes U+FFFD; control characters, DEL and C1 controls are escaped, so neither a reader of the log nor a
// terminal showing it takes them as anything but text. Text cut short (for room, or by the caller: cut) ends
// in "...".
static void put_json(Guard *G, const char *text, size_t n, size_t room, bool cut) {
    const unsigned char *p = (const unsigned char *)text, *end = p + n;
    size_t limit = G->record_len + room - 4;  // what may come before ..."
    put(G, "\"", 1);
    while (p < end) {
        unsigned char c = *p;
        char esc[8];
        const char *piece = esc;
        size_t len = 1;
        int step = 1;
        uint32_t cp = c;
        if (c >= 0x80) {
            step = utf8_check(p, end, &cp);
            if (step <= 0) {
                piece = "\\ufffd";
                len = 6;
                step = -step;
                cp = 0xfffd;  // not whatever utf8_check left there, which the checks below could take as a control
            } else {
                piece = (const char *)p;
                len = (size_t)step;
            }
        } else {
            piece = (const char *)p;
        }
        if (cp == '"' || cp == '\\') {
            esc[0] = '\\';
            esc[1] = (char)cp;
            piece = esc;
            len = 2;
        } else if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) {
            len = (size_t)snprintf(esc, sizeof(esc), cp == '\n' ? "\\n" : cp == '\t' ? "\\t" : "\\u%04x", (unsigned)cp);
            piece = esc;
        }
        if (G->record_len + len > limit) {
            cut = true;
            break;
        }
        put(G, piece, len);
        p += step;
    }
    put_text(G, cut ? "...\"" : "\"");
}

// The UTC date of a time (civil_from_days() is in time.c): gmtime_r() would bring in musl's time
// zone code, several KB that nothing else needs.
static void utc_date(int64_t secs, int *year, int *month, int *day, int *rest) {
    int64_t days = secs / 86400;
    *rest = (int)(secs % 86400);
    if (*rest < 0) {
        *rest += 86400;
        --days;
    }
    civil_from_days(days, year, month, day);
}

// Starts a line: {"time":...,"pid":N,
static void put_time(Guard *G) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    int year, month, day, rest;
    utc_date((int64_t)ts.tv_sec, &year, &month, &day, &rest);
    char head[120];
    int n = snprintf(head, sizeof(head), "{\"time\":\"%04d-%02d-%02dT%02d:%02d:%02d.%03dZ\",\"pid\":%ld,", year, month,
                     day, rest / 3600, rest / 60 % 60, rest % 60, (int)(ts.tv_nsec / 1000000), (long)getpid());
    G->record_len = 0;
    put(G, head, (size_t)n);
}

void audit_begin(SabfState *S, const char *action, int line) {
    Guard *G = &S->guard;
    G->pending = false;
    if (G->audit_fd < 0 && !G->dry_run) return;
    if (!G->record && !(G->record = malloc(RECORD_MAX))) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    struct stat st;
    G->small = fstat(G->audit_fd >= 0 ? G->audit_fd : 2, &st) != 0 || !S_ISREG(st.st_mode);
    const Room *r = room_of(G);
    put_time(G);
    char head[48];
    int n = snprintf(head, sizeof(head), "\"uid\":%ld,", (long)getuid());
    put(G, head, (size_t)n);
    if (G->script) {
        put_text(G, "\"script\":");
        put_json(G, G->script, strlen(G->script), r->path, false);
        put(G, ",", 1);
    }
    n = snprintf(head, sizeof(head), "\"line\":%d,", LINE_NUMBER(line));
    put(G, head, (size_t)n);
    const char *file = line_file(S, line);
    if (file) {
        put_text(G, "\"file\":");
        put_json(G, file, strlen(file), r->path, false);
        put(G, ",", 1);
    }
    put_text(G, "\"action\":");
    put_json(G, action, strlen(action), r->arg, false);
    put_text(G, ",\"args\":[");
    G->nargs = 0;
    G->args_cut = false;
    G->ahead = false;
    G->started = monotonic_seconds();
    G->pending = true;
}

// Whether one more argument fits, leaving room for the outcome; if not, the arguments end with one "...".
static bool arg_room(Guard *G) {
    const Room *r = room_of(G);
    if (G->args_cut) return false;
    if (G->record_len + 1 + r->arg + 8 + r->error + TAIL_ROOM <= r->max) return true;
    put_text(G, G->nargs++ ? ",\"...\"" : "\"...\"");
    G->args_cut = true;
    return false;
}

void audit_arg(SabfState *S, const char *text, size_t len) {
    Guard *G = &S->guard;
    if (!G->pending || !arg_room(G)) return;
    if (G->nargs++) put(G, ",", 1);
    put_json(G, text, len > ARG_SHOWN ? ARG_SHOWN : len, room_of(G)->arg, len > ARG_SHOWN);
}

void audit_arg_value(SabfState *S, Value v) {
    Guard *G = &S->guard;
    if (!G->pending) return;
    char num[40];
    switch (v.type) {
    case VAL_STRING:
    case VAL_BYTES: audit_arg(S, AS_STRING(v)->chars, AS_STRING(v)->len); return;
    case VAL_INT: snprintf(num, sizeof(num), "%lld", (long long)v.as.i); break;
    case VAL_FLOAT: snprintf(num, sizeof(num), "%.17g", v.as.f); break;
    case VAL_BOOL: snprintf(num, sizeof(num), "%s", v.as.i ? "true" : "false"); break;
    case VAL_NIL: snprintf(num, sizeof(num), "null"); break;
    case VAL_IP:
    case VAL_NET: {  // as text, a network with its prefix
        char text[64];
        size_t n = addr_text(AS_ADDR(v), text);
        if (v.type == VAL_NET) n += (size_t)snprintf(text + n, sizeof(text) - n, "/%d", AS_ADDR(v)->prefix);
        audit_arg(S, text, n);
        return;
    }
    default: audit_arg(S, value_type_to_string(v.type), strlen(value_type_to_string(v.type))); return;
    }
    if (!arg_room(G)) return;
    if (G->nargs++) put(G, ",", 1);
    put_text(G, strchr(num, 'n') && v.type == VAL_FLOAT ? "null" : num);  // nan and inf aren't JSON
}

// Writes the line in record with one write(), so that lines from scripts sharing a log don't interleave.
// Returns false if it couldn't be written.
static bool write_line(Guard *G) {
    int fd = G->audit_fd >= 0 ? G->audit_fd : 2;
    if (fd == 2) fflush(stdout);  // keep the order when both go to one terminal or pipe
    for (size_t done = 0; done < G->record_len;) {
        ssize_t w = write(fd, G->record + done, G->record_len - done);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        done += (size_t)w;
    }
    return true;
}

// Ends the record (or the outcome line) with the duration and writes it.
static bool finish(Guard *G) {
    G->pending = false;
    char ms[48];
    snprintf(ms, sizeof(ms), ",\"ms\":%.3f}\n", (monotonic_seconds() - G->started) * 1000);
    put_text(G, ms);
    return write_line(G);
}

static void finish_or_raise(SabfState *S) {
    if (!finish(&S->guard)) sabf_raise(S, ERR_OS, S->line, "Can't write the audit log: %s", strerror(errno));
}

// Writes the record before the change it describes (S-18), so that a change is never made unrecorded: when
// the record can't be written, the change isn't made. Its outcome follows in a line of its own, joined to it
// by pid and seq. dry_run_skip() calls this outside a dry run; a change made without asking it calls it itself.
void audit_ahead(SabfState *S) {
    Guard *G = &S->guard;
    if (!G->pending || G->ahead) return;
    char tail[48];
    G->seq = ++G->last_seq;
    snprintf(tail, sizeof(tail), "],\"seq\":%llu}\n", G->seq);
    put_text(G, tail);
    if (!write_line(G)) {
        G->pending = false;
        sabf_raise(S, ERR_OS, S->line, "Can't write the audit log, so nothing was changed: %s", strerror(errno));
    }
    G->ahead = true;
}

AuditHeld audit_hold(SabfState *S) {
    Guard *G = &S->guard;
    AuditHeld held = {G->pending, G->ahead, G->seq, G->started};
    G->pending = false;
    return held;
}

void audit_resume(SabfState *S, AuditHeld held) {
    Guard *G = &S->guard;
    G->pending = held.pending;
    G->ahead = held.ahead;
    G->seq = held.seq;
    G->started = held.started;
}

// Ends the record of an operation that found nothing to change: one line, nothing written ahead of it (a dry
// run's line says it was one)
void audit_unchanged(SabfState *S) {
    audit_arg(S, "unchanged", 9);
    if (S->guard.dry_run) dry_run_skip(S);
    else audit_end(S, AUDIT_NO_CODE);
}

bool dry_run_skip(SabfState *S) {
    Guard *G = &S->guard;
    if (!G->dry_run) {
        audit_ahead(S);
        return false;
    }
    if (G->pending) {
        put_text(G, "],\"dry_run\":true");
        finish_or_raise(S);
    }
    return true;
}

// Starts what follows the arguments: the record's end, or for one written ahead, a line of its own
static void outcome(Guard *G) {
    if (!G->ahead) {
        put_text(G, "]");
        return;
    }
    put_time(G);
    char seq[40];
    snprintf(seq, sizeof(seq), "\"seq\":%llu", G->seq);
    put_text(G, seq);
}

void audit_end(SabfState *S, int code) {
    Guard *G = &S->guard;
    if (!G->pending) return;
    outcome(G);
    if (code != AUDIT_NO_CODE) {
        char text[40];
        snprintf(text, sizeof(text), ",\"code\":%d", code);
        put_text(G, text);
    }
    finish_or_raise(S);
}

void audit_failed(SabfState *S) {
    Guard *G = &S->guard;
    char text[ERROR_MAX + 64];
    snprintf(text, sizeof(text), "%s: %s", S->err_kind ? S->err_kind->name : "Error", S->err_message);
    outcome(G);
    put_text(G, ",\"error\":");
    put_json(G, text, strlen(text), room_of(G)->error, false);
    finish(G);  // already failing: a log that can't be written can't be reported too
}
