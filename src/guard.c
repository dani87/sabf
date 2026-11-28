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

#define RECORD_MAX   65536   // one audit record; arguments past ARGS_MAX are cut short
#define ARGS_MAX     (RECORD_MAX - 16384)  // room for one more argument and the error, escaped
#define ARG_SHOWN    1024    // bytes of one argument kept in a record (up to 6x that escaped)
#define DEFAULT_PATH "/usr/local/bin:/bin:/usr/bin"  // what a command is looked up in without PATH

static const char *const kind_names[GUARD_KINDS] = {"run", "read", "write", "env", "net", "fw", "sys", "netcfg", "systemd"};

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

static int open_no_symlinks(const char *path, int flags) {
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

// --allow-env=name, or --allow-env without names: whether the script was given the variable it was started with
bool guard_env_allowed(SabfState *S, const char *name) {
    Guard *G = &S->guard;
    if (!G->restricted || G->all[GUARD_ENV]) return true;
    for (const char *p = G->items[GUARD_ENV]; p && p < G->items[GUARD_ENV] + G->items_len[GUARD_ENV]; p += strlen(p) + 1)
        if (strcmp(p, name) == 0) return true;
    return false;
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

int sabf_set_audit(SabfState *S, const char *path, const char *script) {
    Guard *G = &S->guard;
    if (G->audit_owned) close(G->audit_fd);
    G->audit_fd = -1;
    G->audit_owned = false;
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
    free(G->script);
    free(G->record);
}

static void put(Guard *G, const char *text, size_t n) {
    if (G->record_len + n > RECORD_MAX) n = RECORD_MAX - G->record_len;
    memcpy(G->record + G->record_len, text, n);
    G->record_len += n;
}

static void put_text(Guard *G, const char *text) {
    put(G, text, strlen(text));
}

// Appends text as a JSON string. Invalid UTF-8 (in bytes arguments) becomes U+FFFD.
static void put_json(Guard *G, const char *text, size_t n) {
    const unsigned char *p = (const unsigned char *)text, *end = p + n;
    put(G, "\"", 1);
    while (p < end) {
        unsigned char c = *p;
        char esc[8];
        if (c == '"' || c == '\\') {
            esc[0] = '\\';
            esc[1] = (char)c;
            put(G, esc, 2);
            ++p;
        } else if (c < 0x20) {
            put(G, esc, (size_t)snprintf(esc, sizeof(esc), c == '\n' ? "\\n" : c == '\t' ? "\\t" : "\\u%04x", c));
            ++p;
        } else if (c < 0x80) {
            put(G, (const char *)p++, 1);
        } else {
            uint32_t cp;
            int k = utf8_check(p, end, &cp);
            if (k > 0) put(G, (const char *)p, (size_t)k);
            else put_text(G, "\\ufffd");
            p += k > 0 ? k : -k;
        }
    }
    put(G, "\"", 1);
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


void audit_begin(SabfState *S, const char *action, int line) {
    Guard *G = &S->guard;
    G->pending = false;
    if (G->audit_fd < 0 && !G->dry_run) return;
    if (!G->record && !(G->record = malloc(RECORD_MAX))) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    int year, month, day, rest;
    utc_date((int64_t)ts.tv_sec, &year, &month, &day, &rest);
    char head[160];
    int n = snprintf(head, sizeof(head), "{\"time\":\"%04d-%02d-%02dT%02d:%02d:%02d.%03dZ\",\"pid\":%ld,\"uid\":%ld,",
                     year, month, day, rest / 3600, rest / 60 % 60, rest % 60, (int)(ts.tv_nsec / 1000000),
                     (long)getpid(), (long)getuid());
    G->record_len = 0;
    put(G, head, (size_t)n);
    if (G->script) {
        put_text(G, "\"script\":");
        put_json(G, G->script, strlen(G->script));
        put(G, ",", 1);
    }
    n = snprintf(head, sizeof(head), "\"line\":%d,", LINE_NUMBER(line));
    put(G, head, (size_t)n);
    const char *file = line_file(S, line);
    if (file) {
        put_text(G, "\"file\":");
        put_json(G, file, strlen(file));
        put(G, ",", 1);
    }
    put_text(G, "\"action\":");
    put_json(G, action, strlen(action));
    put_text(G, ",\"args\":[");
    G->nargs = 0;
    G->started = monotonic_seconds();
    G->pending = true;
}

void audit_arg(SabfState *S, const char *text, size_t len) {
    Guard *G = &S->guard;
    if (!G->pending) return;
    if (G->record_len > ARGS_MAX) {
        if (G->record_len < ARGS_MAX + 16) put_text(G, G->nargs++ ? ",\"...\"" : "\"...\"");
        return;
    }
    if (G->nargs++) put(G, ",", 1);
    if (len > ARG_SHOWN) {
        put_json(G, text, ARG_SHOWN);
        G->record_len--;  // reopen the string to mark it as cut short
        put_text(G, "...\"");
    } else {
        put_json(G, text, len);
    }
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
    if (G->record_len > ARGS_MAX) return;
    if (G->nargs++) put(G, ",", 1);
    put_text(G, strchr(num, 'n') && v.type == VAL_FLOAT ? "null" : num);  // nan and inf aren't JSON
}

// Adds the duration, ends the record and writes it in one write(), so that records from scripts
// sharing a log don't interleave. Returns false if it couldn't be written.
static bool finish(Guard *G) {
    G->pending = false;
    char ms[48];
    snprintf(ms, sizeof(ms), ",\"ms\":%.3f}\n", (monotonic_seconds() - G->started) * 1000);
    put_text(G, ms);
    if (G->record_len == RECORD_MAX) G->record[RECORD_MAX - 1] = '\n';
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

static void finish_or_raise(SabfState *S) {
    if (!finish(&S->guard)) sabf_raise(S, ERR_OS, S->line, "Can't write the audit log: %s", strerror(errno));
}

bool dry_run_skip(SabfState *S) {
    Guard *G = &S->guard;
    if (!G->dry_run) return false;
    if (G->pending) {
        put_text(G, "],\"dry_run\":true");
        finish_or_raise(S);
    }
    return true;
}

void audit_end(SabfState *S, int code) {
    Guard *G = &S->guard;
    if (!G->pending) return;
    char fields[40] = "]";
    if (code != AUDIT_NO_CODE) snprintf(fields, sizeof(fields), "],\"code\":%d", code);
    put_text(G, fields);
    finish_or_raise(S);
}

void audit_failed(SabfState *S) {
    Guard *G = &S->guard;
    char text[ERROR_MAX + 64];
    snprintf(text, sizeof(text), "%s: %s", S->err_kind ? S->err_kind->name : "Error", S->err_message);
    put_text(G, "],\"error\":");
    put_json(G, text, strlen(text));
    finish(G);  // already failing: a log that can't be written can't be reported too
}
