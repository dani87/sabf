// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Files and paths: the fs namespace. Failures raise the OSError kind that matches errno, as in
// Python (FileNotFoundError, PermissionError, ...). Every file descriptor and DIR is closed before
// anything can raise, so an error never leaks one.

#define _XOPEN_SOURCE 700  // realpath

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "lang.h"
#include "unicode.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define COPY_CHUNK 65536

static Value object_value(Obj *obj, ValueType type) {
    Value v;
    v.type = type;
    v.as.obj = obj;
    return v;
}

// Raises the OSError kind that matches err: "<what>: No such file or directory".
void os_error(SabfState *S, int line, int err, const char *fmt, ...) {
    char what[ERROR_MAX];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(what, sizeof(what), fmt, ap);
    va_end(ap);
    ErrorKind kind = err == ENOENT ? ERR_FILE_NOT_FOUND
                   : err == EACCES || err == EPERM ? ERR_PERMISSION
                   : err == EEXIST ? ERR_FILE_EXISTS
                   : err == EISDIR ? ERR_IS_A_DIRECTORY
                   : err == ENOTDIR ? ERR_NOT_A_DIRECTORY
                   : ERR_OS;
    sabf_raise(S, kind, line, "%s: %s", what, strerror(err));
}

// args[i] as a path: a non-empty string without NUL characters.
const char *fs_path_arg(SabfState *S, const char *fname, Value v, int line) {
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() path must be a string, not %s", fname, value_type_to_string(v.type));
    ObjString *s = AS_STRING(v);
    if (s->len == 0) sabf_raise(S, ERR_VALUE, line, "%s() path is empty", fname);
    if (memchr(s->chars, '\0', s->len)) sabf_raise(S, ERR_VALUE, line, "%s() path contains a NUL character", fname);
    return s->chars;
}

// Starts the audit record of a change to files, with the arguments it was given.
static void begin_change(SabfState *S, const char *action, const Value *args, int nargs, int line) {
    audit_begin(S, action, line);
    for (int i = 0; i < nargs; ++i) audit_arg_value(S, args[i]);
}

static Value change_done(SabfState *S) {
    audit_end(S, AUDIT_NO_CODE);
    return make_nil();
}

int fs_mode_arg(SabfState *S, const char *fname, Value v, int fallback, int line) {
    if (v.type == VAL_NIL) return fallback;
    if (!int_like(v)) sabf_raise(S, ERR_TYPE, line, "%s() mode must be an int, like 0o644", fname);
    if (v.as.i < 0 || v.as.i > 07777) sabf_raise(S, ERR_VALUE, line, "%s() mode must be 0 to 0o7777", fname);
    return (int)v.as.i;
}

// A path built up in a fixed buffer, for walking directory trees without a buffer per level.
typedef struct {
    char   text[PATH_MAX];
    size_t len;
} Path;

static bool path_set(Path *p, const char *s) {
    size_t n = strlen(s);
    if (n >= sizeof(p->text)) return false;
    memcpy(p->text, s, n + 1);
    p->len = n;
    return true;
}

// Appends "/name"; returns the old length to restore, or (size_t)-1 if it doesn't fit.
static size_t path_push(Path *p, const char *name) {
    size_t old = p->len, n = strlen(name);
    bool slash = old > 0 && p->text[old - 1] != '/';
    if (old + slash + n >= sizeof(p->text)) return (size_t)-1;
    if (slash) p->text[p->len++] = '/';
    memcpy(p->text + p->len, name, n + 1);
    p->len += n;
    return old;
}

static void path_pop(Path *p, size_t old) {
    p->len = old;
    p->text[old] = '\0';
}

static const char *last_slash(const char *s, size_t len) {
    while (len > 0)
        if (s[--len] == '/') return s + len;
    return NULL;
}

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

// ---- calls on paths ----
// Every call on a path goes through path_at() (lang.h), so a restricted run acts on exactly what it checked.

// stat(), or lstat() without follow: 0 or errno
static int at_stat(SabfState *S, int kind, const char *path, bool follow, struct stat *st, int line) {
    PathAt p;
    int err = path_at(S, kind, path, follow, &p, line);
    if (err) return err;
    err = fstatat(p.dir, p.name, st, p.at_flags) == 0 ? 0 : errno;
    path_done(&p);
    return err;
}

// open() following a symlink, with O_CLOEXEC: the fd, or -1 with errno set. If every descriptor is in use it
// collects first: files left open (after a break) close when they're garbage.
static int at_open(SabfState *S, int kind, const char *path, int flags, mode_t mode, int line) {
    PathAt p;
    int err = path_at(S, kind, path, true, &p, line);
    if (err) {
        errno = err;
        return -1;
    }
    int fd = openat(p.dir, p.name, flags | p.nofollow | O_CLOEXEC, mode);
    if (fd < 0 && (errno == EMFILE || errno == ENFILE)) {
        sabf_collect(S);
        fd = openat(p.dir, p.name, flags | p.nofollow | O_CLOEXEC, mode);
    }
    err = errno;
    if (fd < 0 && p.restricted && err == ELOOP) path_fail(S, &p, err);  // a symlink put in since the check
    path_done(&p);
    errno = err;
    return fd;
}

// ---- reading ----

// Reads a whole file into a bytes buffer pushed onto the stack; *used is how much is filled.
static ObjString *read_whole(SabfState *S, const char *path, size_t *used, int line);

ObjString *fs_read_file(SabfState *S, const char *path, size_t *used, int line) {
    guard_read(S, path, true, line);
    return read_whole(S, path, used, line);
}

// A file opened for reading by a caller that streams it (crypto.hash_file), after the read check: the fd, which
// the caller closes. A directory is an IsADirectoryError, as fs.read gives.
int fs_open_read(SabfState *S, const char *path, int line) {
    guard_read(S, path, true, line);
    int fd = at_open(S, GUARD_READ, path, O_RDONLY, 0, line);
    if (fd < 0) os_error(S, line, errno, "%s", path);
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        close(fd);
        os_error(S, line, EISDIR, "%s", path);
    }
    return fd;
}

// The file's bytes, without a permission check; pushes the buffer
static ObjString *read_whole(SabfState *S, const char *path, size_t *used, int line) {
    int fd = at_open(S, GUARD_READ, path, O_RDONLY, 0, line);
    if (fd < 0) os_error(S, line, errno, "%s", path);
    struct stat st;
    size_t cap = 4096;
    if (fstat(fd, &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            close(fd);
            os_error(S, line, EISDIR, "%s", path);
        }
        if (S_ISREG(st.st_mode) && st.st_size > 0 && (uint64_t)st.st_size < SIZE_MAX / 4)
            cap = (size_t)st.st_size + 1;  // one more, so the end is seen without growing
    }
    int slot = S->sp;
    push(S, make_nil());
    *used = 0;
    ObjString *buf = NULL;
    for (;;) {
        if (!buf || *used == buf->len) {
            if (buf) cap = buf->len * 2;
            size_t need = sizeof(ObjString) + cap + 1;
            if (cap > SIZE_MAX / 4 ||
                (S->memory_limit && S->bytes_allocated + need > S->memory_limit &&
                 (sabf_collect(S), S->bytes_allocated + need > S->memory_limit))) {
                close(fd);
                sabf_raise(S, ERR_MEMORY, line, "Out of memory: reading %s exceeded the %zu byte limit", path,
                           S->memory_limit);
            }
            ObjString *bigger = new_string(S, VAL_BYTES, cap, cap);
            if (*used) memcpy(bigger->chars, buf->chars, *used);
            S->stack[slot] = object_value(&bigger->obj, VAL_BYTES);
            buf = bigger;
        }
        ssize_t n = read(fd, buf->chars + *used, buf->len - *used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            int err = errno;
            close(fd);
            os_error(S, line, err, "%s", path);
        }
        if (n == 0) break;
        *used += (size_t)n;
    }
    close(fd);
    return buf;
}

// fs.read(path): the file as text; bytes that aren't valid UTF-8 become U+FFFD.
static Value fs_read(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.read", argc, 1, 1, line);
    size_t used;
    ObjString *buf = fs_read_file(S, fs_path_arg(S, "fs.read", args[0], line), &used, line);
    Value text = make_string(S, buf->chars, used);
    pop(S, 1);
    return text;
}

// fs.read_bytes(path): the file exactly.
static Value fs_read_bytes(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.read_bytes", argc, 1, 1, line);
    size_t used;
    ObjString *buf = fs_read_file(S, fs_path_arg(S, "fs.read_bytes", args[0], line), &used, line);
    ObjString *out = new_string(S, VAL_BYTES, used, used);
    memcpy(out->chars, buf->chars, used);
    pop(S, 1);
    return object_value(&out->obj, VAL_BYTES);
}

// fs.lines(path): the lines of the file as text, without "\n" or "\r\n".
static Value fs_lines(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.lines", argc, 1, 1, line);
    size_t used;
    ObjString *buf = fs_read_file(S, fs_path_arg(S, "fs.lines", args[0], line), &used, line);
    push(S, new_list(S, 0));
    ObjList *lines = AS_LIST(S->stack[S->sp - 1]);
    const char *p = buf->chars, *end = p + used;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *stop = nl ? nl : end;
        size_t len = (size_t)(stop - p);
        if (nl && len > 0 && p[len - 1] == '\r') len--;
        push(S, make_string(S, p, len));
        list_append(S, lines, S->stack[S->sp - 1]);
        pop(S, 1);
        p = nl ? nl + 1 : end;
    }
    Value result = S->stack[S->sp - 1];
    pop(S, 2);
    return result;
}

// ---- writing ----

static int write_all(int fd, const char *data, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, data, len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return errno;
        data += n;
        len -= (size_t)n;
    }
    return 0;
}

static ObjString *data_arg(SabfState *S, const char *fname, Value v, int line) {
    if (v.type != VAL_STRING && v.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "%s() data must be a string or bytes, not %s", fname,
                   value_type_to_string(v.type));
    return AS_STRING(v);
}

// The process's umask. umask() can only read it by setting it, and another thread creating a file in between would
// get the wrong mode, so it's read from /proc/self/status (Linux 4.7 and later) when that's there.
static mode_t current_umask(void) {
    int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char text[512];  // Umask: is the second line, after the name (at most 64 bytes)
        ssize_t n = read(fd, text, sizeof(text) - 1);
        close(fd);
        const char *p = n > 0 ? (text[n] = '\0', strstr(text, "\nUmask:")) : NULL;
        if (p) {
            for (p += 7; *p == ' ' || *p == '\t'; ++p) {}
            unsigned mask = 0;
            const char *digits = p;
            for (; *p >= '0' && *p <= '7'; ++p) mask = mask * 8 + (unsigned)(*p - '0');
            if (p > digits && p - digits <= 4 && *p == '\n') return (mode_t)mask;
        }
    }
    mode_t mask = umask(0);
    umask(mask);
    return mask;
}

// An atomic write: a temporary file next to the target, renamed over it at the end, so readers see the
// old file or the new one and never half of one. A symlink is followed: its target is replaced, not the
// link. An existing file keeps its mode, and its owner when running as root. In a sticky directory such as
// /tmp, another user's link or file is refused, as the kernel refuses opening it (sticky_refuses). Raises on
// failure; afterwards the caller writes to a->fd, then calls fs_atomic_commit() or fs_atomic_abort().
// Restricted, target is the resolved path and the calls are relative to its directory (opened with no symlinks:
// path_at), not following the last part.
static void SABF_NORETURN atomic_fail(SabfState *S, FsAtomic *a, bool refused, int err, const char *path, int line) {
    fs_atomic_abort(a);
    if (refused) guard_write(S, path, true, line);  // raises: the path changed since it was checked
    os_error(S, line, err, "%s", path);
}

// The kernel's fs.protected_symlinks and fs.protected_regular rules, which a link followed or a file replaced in user
// space would get around: in a world-writable sticky directory (/tmp), don't follow a link or replace a file that
// belongs to neither us nor the directory's owner. Applied whatever the sysctls say.
static bool sticky_refuses(const struct stat *dir, uid_t owner) {
    return (dir->st_mode & (S_ISVTX | S_IWOTH)) == (S_ISVTX | S_IWOTH) && owner != geteuid() && owner != dir->st_uid;
}

// stat() of the directory path is in: 0 or errno
static int parent_stat(const char *path, struct stat *st) {
    const char *base = base_name(path);
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%.*s", base == path ? 1 : (int)(base - path), base == path ? "." : path);
    return stat(dir, st) == 0 ? 0 : errno;
}

// Follows the symlink at out (st: its lstat) to what it finally points at, in place, one link at a time as the kernel
// does, refusing (EACCES) a link sticky_refuses(). The parts before the last one are left to the kernel. 0 or errno
// (ENOENT for a dangling link).
static int follow_links(char out[PATH_MAX], struct stat *st) {
    char link[PATH_MAX];
    for (int hops = 0; S_ISLNK(st->st_mode); ++hops) {
        struct stat dir;
        int err = parent_stat(out, &dir);
        if (err) return err;
        if (sticky_refuses(&dir, st->st_uid)) return EACCES;
        if (hops == 40) return ELOOP;
        ssize_t n = readlink(out, link, sizeof(link) - 1);
        if (n < 0) return errno;
        link[n] = '\0';
        size_t at = link[0] == '/' ? 0 : (size_t)(base_name(out) - out);  // a relative link is from its directory
        if (at + (size_t)n >= PATH_MAX) return ENAMETOOLONG;
        memcpy(out + at, link, (size_t)n + 1);
        if (lstat(out, st) != 0) return errno;
    }
    return 0;
}

void fs_atomic_open(SabfState *S, const char *path, int mode, FsAtomic *a, int line) {
    a->fd = -1;
    a->dir = AT_FDCWD;
    a->name_at = 0;
    struct stat st;
    PathAt p;
    int err = path_at(S, GUARD_WRITE, path, true, &p, line);
    if (err) os_error(S, line, err, "%s", path);
    if (p.restricted) {
        a->dir = p.dir;  // a owns it now
        int n = snprintf(a->target, sizeof(a->target), "%s/%s", p.real, p.name);  // p.real: the directory ("" for /)
        if (n < 0 || (size_t)n >= sizeof(a->target)) atomic_fail(S, a, false, ENAMETOOLONG, path, line);
        a->name_at = (size_t)n - strlen(p.name);
    } else if (snprintf(a->target, sizeof(a->target), "%s", path) >= (int)sizeof(a->target)) {
        os_error(S, line, ENAMETOOLONG, "%s", path);
    } else if (lstat(path, &st) == 0 && S_ISLNK(st.st_mode)) {
        if ((err = follow_links(a->target, &st)) != 0) os_error(S, line, err, "%s", path);
    }
    a->exists = fstatat(a->dir, a->target + a->name_at, &st, p.at_flags) == 0;
    if (!a->exists && errno != ENOENT) atomic_fail(S, a, false, errno, path, line);
    if (a->exists && S_ISLNK(st.st_mode)) atomic_fail(S, a, true, ELOOP, path, line);  // restricted: put in since
    if (a->exists && S_ISDIR(st.st_mode)) atomic_fail(S, a, false, EISDIR, path, line);
    if (a->exists) {  // the rename keeps its owner, who could then read what we write
        struct stat dir;
        err = p.restricted ? (fstat(a->dir, &dir) == 0 ? 0 : errno) : parent_stat(a->target, &dir);
        if (!err && sticky_refuses(&dir, st.st_uid)) err = EACCES;
        if (err) atomic_fail(S, a, false, err, path, line);
    }
    a->mode = mode >= 0 ? (unsigned)mode : a->exists ? (unsigned)(st.st_mode & 07777) : 0666 & ~(unsigned)current_umask();
    a->uid = a->exists ? (unsigned)st.st_uid : 0;
    a->gid = a->exists ? (unsigned)st.st_gid : 0;
    a->chown = false;

    const char *base = base_name(a->target);
    int n = snprintf(a->tmp, sizeof(a->tmp), "%.*s.%s.sabf-XXXXXX", (int)(base - a->target), a->target, base);
    if (n < 0 || (size_t)n >= sizeof(a->tmp)) atomic_fail(S, a, false, ENAMETOOLONG, path, line);
    // mkstemp() has no *at() form: the same, with O_EXCL making a guessed name harmless
    static const char digits[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t r = (uint64_t)ts.tv_nsec * 0x9e3779b97f4a7c15u ^ (uint64_t)ts.tv_sec ^ ((uint64_t)getpid() << 32);
    for (int tries = 0; a->fd < 0; ++tries) {
        r = r * 6364136223846793005u + 1442695040888963407u + (uint64_t)(uintptr_t)a;
        for (int i = 0; i < 6; ++i) a->tmp[n - 6 + i] = digits[(r >> (8 * i + 3)) % 62];
        a->fd = openat(a->dir, a->tmp + a->name_at, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (a->fd < 0 && (errno != EEXIST || tries == 100)) atomic_fail(S, a, false, errno, path, line);
    }
}

// 0, or the errno of a failed write
int fs_atomic_write(FsAtomic *a, const char *data, size_t len) {
    return write_all(a->fd, data, len);
}

// Closes and removes the temporary file, if one is open
void fs_atomic_abort(FsAtomic *a) {
    if (a->fd >= 0) {
        close(a->fd);
        unlinkat(a->dir, a->tmp + a->name_at, 0);
        a->fd = -1;
    }
    if (a->dir >= 0) close(a->dir);
    a->dir = AT_FDCWD;
}

// Puts the temporary file in place of the target (path is what errors name)
void fs_atomic_commit(SabfState *S, FsAtomic *a, const char *path, int line) {
    int err = 0;
    if (fchmod(a->fd, (mode_t)a->mode) != 0) err = errno;
    if (!err && (a->chown || (a->exists && geteuid() == 0)) && fchown(a->fd, (uid_t)a->uid, (gid_t)a->gid) != 0)
        err = errno;
    if (!err && fsync(a->fd) != 0) err = errno;
    if (close(a->fd) != 0 && !err) err = errno;
    a->fd = -1;
    if (!err && renameat(a->dir, a->tmp + a->name_at, a->dir, a->target + a->name_at) != 0) err = errno;
    if (err) {
        unlinkat(a->dir, a->tmp + a->name_at, 0);
        fs_atomic_abort(a);
        os_error(S, line, err, "%s", path);
    }
    // Make the rename itself durable. Failing here can't undo the write, so it's best-effort.
    int dfd;
    if (a->dir >= 0) {
        dfd = openat(a->dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    } else {
        const char *base = base_name(a->target);
        char dir[PATH_MAX];
        snprintf(dir, sizeof(dir), "%.*s", base == a->target ? 1 : (int)(base - a->target),
                 base == a->target ? "." : a->target);
        dfd = open(dir, O_RDONLY | O_CLOEXEC);
    }
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
    fs_atomic_abort(a);  // closes the directory
}

void fs_write_atomic(SabfState *S, const char *path, ObjString *data, int mode, int line) {
    FsAtomic a;
    fs_atomic_open(S, path, mode, &a, line);
    int err = fs_atomic_write(&a, data->chars, data->len);
    if (err) {
        fs_atomic_abort(&a);
        os_error(S, line, err, "%s", path);
    }
    fs_atomic_commit(S, &a, path, line);
}

static void write_plain(SabfState *S, const char *path, ObjString *data, int mode, bool append, int line) {
    int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
    int fd = at_open(S, GUARD_WRITE, path, flags, mode >= 0 ? (mode_t)mode : 0666, line);
    if (fd < 0) os_error(S, line, errno, "%s", path);
    int err = write_all(fd, data->chars, data->len);
    if (!err && mode >= 0 && fchmod(fd, (mode_t)mode) != 0) err = errno;
    if (close(fd) != 0 && !err) err = errno;
    if (err) os_error(S, line, err, "%s", path);
}

static const char *const write_params[] = {NULL, NULL, "atomic", "mode"};

// fs.write(path, data, atomic=true, mode=nil)
static Value fs_write(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.write", argc, 2, 4, line);
    const char *path = fs_path_arg(S, "fs.write", args[0], line);
    ObjString *data = data_arg(S, "fs.write", args[1], line);
    bool atomic = argc < 3 || args[2].type == VAL_NIL || is_truthy(args[2]);
    int mode = fs_mode_arg(S, "fs.write", argc > 3 ? args[3] : make_nil(), -1, line);
    begin_change(S, "fs.write", args, 1, line);  // the path, not the data
    guard_write(S, path, true, line);
    if (dry_run_skip(S)) return make_nil();
    if (atomic) fs_write_atomic(S, path, data, mode, line);
    else write_plain(S, path, data, mode, false, line);
    return change_done(S);
}

// fs.append(path, data): adds to the end, creating the file if needed.
static Value fs_append(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.append", argc, 2, 2, line);
    const char *path = fs_path_arg(S, "fs.append", args[0], line);
    ObjString *data = data_arg(S, "fs.append", args[1], line);
    begin_change(S, "fs.append", args, 1, line);
    guard_write(S, path, true, line);
    if (dry_run_skip(S)) return make_nil();
    write_plain(S, path, data, -1, true, line);
    return change_done(S);
}

// ---- fs.update and fs.diff ----

static void copy_file(SabfState *S, int src_kind, const char *src, const char *dst, mode_t mode, int line);
static unsigned owner_id(SabfState *S, const char *fname, Value v, int i, int line);

// The diff fs.update shows under --dry-run, to stderr
static void show_diff(SabfState *S, const char *path, bool exists, const char *old, size_t oldlen, ObjString *data) {
    char from[PATH_MAX + 16], to[PATH_MAX + 16];
    snprintf(from, sizeof(from), "%s", exists ? path : "/dev/null");
    snprintf(to, sizeof(to), "%s (new)", path);
    scratch_reset(S);
    if (memchr(old, '\0', oldlen) || memchr(data->chars, '\0', data->len) || !utf8_valid(old, oldlen, NULL) ||
        !utf8_valid(data->chars, data->len, NULL)) {
        fprintf(stderr, "Binary files %s and %s differ\n", from, to);
        return;
    }
    unified_diff(S, from, to, old, oldlen, data->chars, data->len);
    fflush(stdout);
    fwrite(S->scratch, 1, S->scratch_len, stderr);
}

// Keeps the old file as <target>.<local time>.bak (.1.bak, .2.bak, ... if taken): a hard link, so the
// rename that follows leaves it the old content, or a copy where links aren't possible.
static void make_backup(SabfState *S, FsAtomic *a, int line) {
    const char *target = a->target;
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    char stamp[32], path[PATH_MAX];
    strftime(stamp, sizeof(stamp), "%Y%m%dT%H%M%S", &tm);
    for (int i = 0;; ++i) {
        int n = i ? snprintf(path, sizeof(path), "%s.%s.%d.bak", target, stamp, i)
                  : snprintf(path, sizeof(path), "%s.%s.bak", target, stamp);
        if (n < 0 || (size_t)n >= sizeof(path)) os_error(S, line, ENAMETOOLONG, "%s", target);
        guard_write(S, path, false, line);
        // in the target's directory: a->dir when restricted, and then the backup's name starts at name_at too
        if (linkat(a->dir, target + a->name_at, a->dir, path + a->name_at, 0) == 0) return;
        if (errno == EEXIST) continue;
        struct stat st;
        if (errno != EPERM && errno != EXDEV && errno != EMLINK && errno != ENOTSUP && errno != EOPNOTSUPP)
            os_error(S, line, errno, "%s", path);
        if (fstatat(a->dir, path + a->name_at, &st, AT_SYMLINK_NOFOLLOW) == 0) continue;
        int err = at_stat(S, GUARD_READ, target, true, &st, line);
        if (err) os_error(S, line, err, "%s", target);
        copy_file(S, GUARD_READ, target, path, st.st_mode, line);
        return;
    }
}

// fs.update's validate=: the command with "{}" in its arguments replaced by the temporary file's path
static Value validate_command(SabfState *S, Value cmd, const char *tmp) {
    ObjList *items = AS_LIST(cmd);
    int base = S->sp;
    push(S, new_list(S, items->count));
    for (int i = 0; i < items->count; ++i) {
        Value v = items->items[i];
        if (v.type == VAL_STRING && strstr(AS_STRING(v)->chars, "{}")) {
            scratch_reset(S);
            const char *p = AS_STRING(v)->chars, *hit;
            while ((hit = strstr(p, "{}"))) {
                scratch_append(S, p, (size_t)(hit - p));
                scratch_append(S, tmp, strlen(tmp));
                p = hit + 2;
            }
            scratch_append(S, p, strlen(p));
            v = make_string(S, S->scratch, S->scratch_len);
        }
        push(S, v);
        list_append(S, AS_LIST(S->stack[base]), v);
        pop(S, 1);
    }
    return S->stack[base];  // left on the stack
}

static const char *const update_params[] = {NULL, NULL, "mode", "owner", "group", "validate", "backup"};

// fs.update(path, data, mode=nil, owner=nil, group=nil, validate=nil, backup=false): writes data atomically
// (as fs.write), but only if the file's content, mode or owner differ; returns whether anything changed.
// validate=[cmd, ..., "{}", ...] runs on the new content first, "{}" being its temporary file, and a
// failure leaves the file as it was. backup=true keeps the old file (make_backup). Under --dry-run it
// prints the diff to stderr.
static Value fs_update(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.update", argc, 2, 7, line);
    const char *path = fs_path_arg(S, "fs.update", args[0], line);
    ObjString *data = data_arg(S, "fs.update", args[1], line);
    Value none = make_nil();
    int mode = fs_mode_arg(S, "fs.update", argc > 2 ? args[2] : none, -1, line);
    unsigned uid = owner_id(S, "fs.update", argc > 3 ? args[3] : none, 0, line);
    unsigned gid = owner_id(S, "fs.update", argc > 4 ? args[4] : none, 1, line);
    Value validate = argc > 5 ? args[5] : none;
    bool backup = argc > 6 && is_truthy(args[6]);
    if (validate.type != VAL_NIL) {
        bool marked = false;
        if (IS_SEQ(validate))
            for (int i = 0; i < AS_LIST(validate)->count; ++i) {
                Value v = AS_LIST(validate)->items[i];
                marked |= v.type == VAL_STRING && strstr(AS_STRING(v)->chars, "{}") != NULL;
            }
        if (!IS_SEQ(validate) || !marked)
            sabf_raise(S, ERR_TYPE, line, "fs.update() validate must be a command list with \"{}\" for the new file, "
                       "like [\"nginx\", \"-t\", \"-c\", \"{}\"]");
    }

    int base = S->sp;
    audit_begin(S, "fs.update", line);
    audit_arg_value(S, args[0]);
    guard_write(S, path, true, line);
    guard_read(S, path, true, line);  // it reads the old content, shows it in a diff and links it as a backup
    struct stat st;
    int serr = at_stat(S, GUARD_WRITE, path, true, &st, line);
    bool exists = serr == 0;
    if (!exists && serr != ENOENT) os_error(S, line, serr, "%s", path);
    if (exists && S_ISDIR(st.st_mode)) os_error(S, line, EISDIR, "%s", path);
    size_t oldlen = 0;
    const char *old = "";
    if (exists) old = read_whole(S, path, &oldlen, line)->chars;  // pushed
    bool content = !exists || oldlen != data->len || memcmp(old, data->chars, oldlen) != 0;
    bool chmod_ = exists && mode >= 0 && (unsigned)(st.st_mode & 07777) != (unsigned)mode;
    bool chown_ = exists && ((uid != (unsigned)-1 && uid != st.st_uid) || (gid != (unsigned)-1 && gid != st.st_gid));
    const char *names[3] = {content ? (exists ? "content" : "new") : NULL, chmod_ ? "mode" : NULL,
                            chown_ ? "owner" : NULL};
    for (int i = 0; i < 3; ++i)
        if (names[i]) audit_arg(S, names[i], strlen(names[i]));
    if (!content && !chmod_ && !chown_) {
        audit_arg(S, "unchanged", 9);
        audit_end(S, AUDIT_NO_CODE);
        S->sp = base;
        return make_bool(false);
    }
    if (dry_run_skip(S)) {
        if (content) show_diff(S, path, exists, old, oldlen, data);
        S->sp = base;
        return make_bool(true);
    }

    if (!content) {  // only the mode or owner
        PathAt p;
        int err = path_at(S, GUARD_WRITE, path, true, &p, line);
        if (!err && chmod_ && path_chmod(&p, (unsigned)mode) != 0) err = errno;
        if (!err && chown_ && fchownat(p.dir, p.name, (uid_t)uid, (gid_t)gid, p.at_flags) != 0) err = errno;
        if (err) path_fail(S, &p, err);
        path_done(&p);
        audit_end(S, AUDIT_NO_CODE);
        S->sp = base;
        return make_bool(true);
    }
    FsAtomic *a = malloc(sizeof(FsAtomic));  // freed (and the temporary file removed) on any error
    if (!a) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    a->fd = -1;
    a->dir = AT_FDCWD;
    jmp_buf on_error, *outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        fs_atomic_abort(a);
        free(a);
        sabf_rethrow(S);
    }
    fs_atomic_open(S, path, mode, a, line);
    int err = fs_atomic_write(a, data->chars, data->len);
    if (err) os_error(S, line, err, "%s", path);
    if (uid != (unsigned)-1 || gid != (unsigned)-1) {
        a->chown = true;
        if (uid != (unsigned)-1) a->uid = uid;
        else if (!a->exists) a->uid = (unsigned)-1;
        if (gid != (unsigned)-1) a->gid = gid;
        else if (!a->exists) a->gid = (unsigned)-1;
    }
    if (validate.type != VAL_NIL) {
        if (fsync(a->fd) != 0) os_error(S, line, errno, "%s", path);
        int top = S->sp;
        Value cmd = validate_command(S, validate, a->tmp);
        AuditHeld held = audit_hold(S);  // the command's record comes between this one and its outcome
        jmp_buf on_fail;
        S->error_jmp = &on_fail;
        if (setjmp(on_fail) != 0) {  // say which file failed; the command names only the temporary one
            S->error_jmp = &on_error;
            audit_resume(S, held);
            if (!S->exiting && (S->err_kind == S->kinds[ERR_COMMAND] || S->err_kind == S->kinds[ERR_TIMEOUT])) {
                // the temporary file's name is shown as {}, as in validate=
                char msg[ERROR_MAX], *at = strstr(S->err_message, a->tmp);
                if (at) memmove(at + 2, at + strlen(a->tmp), strlen(at + strlen(a->tmp)) + 1), memcpy(at, "{}", 2);
                snprintf(msg, sizeof(msg), "fs.update(): the new %.200s didn't pass validation: %.700s", path,
                         S->err_message);
                memcpy(S->err_message, msg, sizeof(msg));
                S->err_text = make_nil();
            }
            sabf_rethrow(S);
        }
        run_list(S, cmd, line);
        S->error_jmp = &on_error;
        S->sp = top;
        audit_resume(S, held);
    }
    if (backup && a->exists) make_backup(S, a, line);
    fs_atomic_commit(S, a, path, line);
    S->error_jmp = outer;
    free(a);
    audit_end(S, AUDIT_NO_CODE);
    S->sp = base;
    return make_bool(true);
}

static const char *const diff_params[] = {NULL, NULL, "from_name", "to_name"};

// fs.diff(a, b, from_name="a", to_name="b"): a unified diff of two texts, "" if they're the same
static Value fs_diff(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.diff", argc, 2, 4, line);
    const char *label[2] = {"a", "b"};
    for (int i = 0; i < 2; ++i) {
        if (args[i].type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "fs.diff() compares two strings, not %s", value_type_to_string(args[i].type));
        Value name = argc > 2 + i ? args[2 + i] : make_nil();
        if (name.type == VAL_NIL) continue;
        if (name.type != VAL_STRING || strchr(AS_STRING(name)->chars, '\n'))
            sabf_raise(S, ERR_TYPE, line, "fs.diff() %s must be a string without line breaks", diff_params[2 + i]);
        label[i] = AS_STRING(name)->chars;
    }
    scratch_reset(S);
    unified_diff(S, label[0], label[1], AS_STRING(args[0])->chars, AS_STRING(args[0])->len, AS_STRING(args[1])->chars,
                 AS_STRING(args[1])->len);
    return make_string(S, S->scratch, S->scratch_len);
}

// ---- questions about paths ----

static Value fs_exists(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.exists", argc, 1, 1, line);
    struct stat st;
    const char *path = fs_path_arg(S, "fs.exists", args[0], line);
    guard_read(S, path, true, line);
    return make_bool(at_stat(S, GUARD_READ, path, true, &st, line) == 0);
}

static Value fs_isfile(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.isfile", argc, 1, 1, line);
    struct stat st;
    const char *path = fs_path_arg(S, "fs.isfile", args[0], line);
    guard_read(S, path, true, line);
    return make_bool(at_stat(S, GUARD_READ, path, true, &st, line) == 0 && S_ISREG(st.st_mode));
}

static Value fs_isdir(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.isdir", argc, 1, 1, line);
    struct stat st;
    const char *path = fs_path_arg(S, "fs.isdir", args[0], line);
    guard_read(S, path, true, line);
    return make_bool(at_stat(S, GUARD_READ, path, true, &st, line) == 0 && S_ISDIR(st.st_mode));
}

// ---- listing ----

static int compare_strings(const void *a, const void *b) {
    return strcmp(AS_STRING(*(const Value *)a)->chars, AS_STRING(*(const Value *)b)->chars);
}

// Pushes a sorted list of the `count` NUL-terminated names in S->scratch.
static void push_names(SabfState *S, int count) {
    push(S, new_list(S, count));
    ObjList *lst = AS_LIST(S->stack[S->sp - 1]);
    size_t at = 0;
    for (int i = 0; i < count; ++i) {
        size_t len = strlen(S->scratch + at);
        push(S, make_string(S, S->scratch + at, len));
        list_append(S, lst, S->stack[S->sp - 1]);
        pop(S, 1);
        at += len + 1;
    }
    if (lst->count > 1) qsort(lst->items, (size_t)lst->count, sizeof(Value), compare_strings);
}

// Pushes the sorted names in a directory, without . and .. If it can't be read, raises, or
// with quiet returns false and pushes nothing. kind: the permission the listing is part of (fs.rm's is writing).
static bool push_dir_names(SabfState *S, int kind, const char *path, bool quiet, int line) {
    int fd = at_open(S, kind, path, O_RDONLY | O_DIRECTORY, 0, line);
    DIR *dir = fd >= 0 ? fdopendir(fd) : NULL;
    if (!dir) {
        int err = errno;
        if (fd >= 0) close(fd);
        if (quiet) return false;
        os_error(S, line, err, "%s", path);
    }
    scratch_reset(S);
    int count = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir)) != NULL) {
        const char *name = entry->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        scratch_append(S, name, strlen(name) + 1);
        count++;
    }
    int err = errno;
    closedir(dir);
    if (err) {
        if (quiet) return false;
        os_error(S, line, err, "%s", path);
    }
    push_names(S, count);
    return true;
}

// fs.listdir(path="."): the names in a directory, sorted.
static Value fs_listdir(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.listdir", argc, 0, 1, line);
    const char *path = argc == 1 ? fs_path_arg(S, "fs.listdir", args[0], line) : ".";
    guard_read(S, path, true, line);
    push_dir_names(S, GUARD_READ, path, false, line);
    Value result = S->stack[S->sp - 1];
    pop(S, 1);
    return result;
}

// ---- glob ----
// POSIX patterns (* ? [abc] [!a-z] [[:alpha:]], \ to escape), matched by character rather than
// by byte. Our own matcher instead of glob(3), which in a static musl build pulls in 16 KB of
// wide-character tables, and in the C locale lets ? match only one byte of a UTF-8 name.

typedef struct {
    SabfState  *S;
    int         line;
    const char *pattern;
    Path        path;     // the directory being searched ("" for the current one)
    ObjList    *out;      // rooted on the stack
} Glob;

static bool glob_class(Glob *g, const char *name, size_t len, uint32_t c) {
    static const struct { const char *name; bool (*test)(uint32_t); } classes[] = {
        {"alpha", uni_isalpha}, {"digit", uni_isdigit}, {"alnum", uni_isalnum},
        {"space", uni_isspace}, {"upper", uni_isupper}, {"lower", uni_islower},
    };
    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); ++i)
        if (strlen(classes[i].name) == len && memcmp(classes[i].name, name, len) == 0) return classes[i].test(c);
    sabf_raise(g->S, ERR_VALUE, g->line, "Unknown character class [:%.*s:] in \"%s\" (known: alpha digit alnum "
               "space upper lower)", (int)len, name, g->pattern);
}

// Matches c against the bracket expression at *pp, moving *pp past it. Returns -1 if there's no
// closing "]", and then "[" is an ordinary character.
static int glob_bracket(Glob *g, const char **pp, const char *pe, uint32_t c) {
    const char *p = *pp + 1;
    bool negate = p < pe && (*p == '!' || *p == '^');
    if (negate) p++;
    bool found = false;
    for (bool first = true; p < pe && (*p != ']' || first); first = false) {
        if (*p == '[' && p + 1 < pe && p[1] == ':') {
            const char *name = p + 2, *end = name;
            while (end + 1 < pe && !(end[0] == ':' && end[1] == ']')) end++;
            if (end + 1 < pe) {
                found |= glob_class(g, name, (size_t)(end - name), c);
                p = end + 2;
                continue;
            }
        }
        if (*p == '\\' && p + 1 < pe) p++;
        uint32_t lo = utf8_next(&p), hi = lo;
        if (p + 1 < pe && *p == '-' && p[1] != ']') {
            p++;
            if (*p == '\\' && p + 1 < pe) p++;
            hi = utf8_next(&p);
        }
        if (lo <= c && c <= hi) found = true;
    }
    if (p >= pe) return -1;
    *pp = p + 1;
    return found != negate;
}

// Whether name matches the pattern component [p, pe). A leading "." must be matched literally.
static bool glob_match(Glob *g, const char *p, const char *pe, const char *s) {
    const char *se = s + strlen(s);
    if (*s == '.' && *p != '.' && !(p + 1 < pe && p[0] == '\\' && p[1] == '.')) return false;
    const char *star_p = NULL, *star_s = NULL;
    while (s < se) {
        if (p < pe && *p == '*') {
            star_p = ++p;
            star_s = s;
            continue;
        }
        if (p < pe) {
            const char *np = p, *ns = s;
            uint32_t c = utf8_next(&ns);
            int r = *np == '[' ? glob_bracket(g, &np, pe, c) : -1;
            bool ok;
            if (r >= 0) {
                ok = r;
            } else if (*np == '?') {
                np++;
                ok = true;
            } else {
                if (*np == '\\' && np + 1 < pe) np++;
                ok = utf8_next(&np) == c;
            }
            if (ok) {
                p = np;
                s = ns;
                continue;
            }
        }
        if (!star_p) return false;  // backtrack: let the last * take one more character
        p = star_p;
        utf8_next(&star_s);
        s = star_s;
    }
    while (p < pe && *p == '*') p++;
    return p == pe;
}

static bool has_magic(const char *p, const char *pe) {
    for (; p < pe; ++p) {
        if (*p == '\\' && p + 1 < pe) p++;
        else if (*p == '*' || *p == '?' || *p == '[') return true;
    }
    return false;
}

static void glob_add(Glob *g, bool dir_only) {
    size_t old = g->path.len;
    if (dir_only && path_push(&g->path, "") == (size_t)-1) return;
    push(g->S, make_string(g->S, g->path.text, g->path.len));
    list_append(g->S, g->out, g->S->stack[g->S->sp - 1]);
    pop(g->S, 1);
    path_pop(&g->path, old);
}

static bool is_dir(SabfState *S, const char *path, int line) {
    struct stat st;
    return at_stat(S, GUARD_READ, path, true, &st, line) == 0 && S_ISDIR(st.st_mode);
}

// Under --allow-read the walk lists and stats only where it may read: a directory reached through ".." or a
// symlink that leads outside is skipped, as Python skips one it can't read. Names in one it may read are listed.
static bool glob_readable(Glob *g, const char *path) {
    return guard_read_allowed(g->S, *path ? path : ".", true);
}

static bool glob_dir(Glob *g) {
    return glob_readable(g, g->path.text) && is_dir(g->S, g->path.text, g->line);
}

// Matches the components from comp on, inside the directory g->path.
static void glob_walk(Glob *g, const char *comp) {
    while (*comp == '/') comp++;
    const char *end = strchr(comp, '/');
    if (!end) end = comp + strlen(comp);
    const char *rest = end;
    while (*rest == '/') rest++;
    bool last = *rest == '\0', dir_only = last && *end == '/';

    if (!has_magic(comp, end)) {
        char name[PATH_MAX];
        size_t n = 0;
        for (const char *p = comp; p < end && n < sizeof(name) - 1; ++p) {
            if (*p == '\\' && p + 1 < end) p++;
            name[n++] = *p;
        }
        name[n] = '\0';
        if (last && !glob_readable(g, g->path.text)) return;  // the lstat looks inside it
        size_t old = path_push(&g->path, name);
        if (old == (size_t)-1) return;
        struct stat st;
        if (!last) glob_walk(g, rest);
        else if (at_stat(g->S, GUARD_READ, g->path.text, false, &st, g->line) == 0 && (!dir_only || glob_dir(g)))
            glob_add(g, dir_only);
        path_pop(&g->path, old);
        return;
    }
    if (!glob_readable(g, g->path.text) ||
        !push_dir_names(g->S, GUARD_READ, g->path.len ? g->path.text : ".", true, g->line))
        return;
    ObjList *names = AS_LIST(g->S->stack[g->S->sp - 1]);
    for (int i = 0; i < names->count; ++i) {
        const char *name = AS_STRING(names->items[i])->chars;
        if (!glob_match(g, comp, end, name)) continue;
        size_t old = path_push(&g->path, name);
        if (old == (size_t)-1) continue;
        if (!last) {
            if (glob_dir(g)) glob_walk(g, rest);
        } else if (!dir_only || glob_dir(g)) {
            glob_add(g, dir_only);
        }
        path_pop(&g->path, old);
    }
    pop(g->S, 1);
}

// Checks the directory a pattern is matched in (the part before the first wildcard) may be read.
static void guard_glob(SabfState *S, const char *pattern, int line) {
    if (!S->guard.restricted) return;
    char dir[PATH_MAX];
    size_t n = strcspn(pattern, "*?[\\"), cut = 0;
    for (size_t i = 0; i < n; ++i)
        if (pattern[i] == '/') cut = i + 1;
    if (cut >= sizeof(dir)) os_error(S, line, ENAMETOOLONG, "%s", pattern);
    memcpy(dir, pattern, cut);
    dir[cut] = '\0';
    guard_read(S, cut ? dir : ".", true, line);
}

// fs.glob(pattern): the matching paths, sorted. * and ? don't match a leading dot, as in the shell.
static Value fs_glob(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.glob", argc, 1, 1, line);
    Glob g = {S, line, fs_path_arg(S, "fs.glob", args[0], line), {"", 0}, NULL};
    guard_glob(S, g.pattern, line);
    if (g.pattern[0] == '/') path_set(&g.path, "/");
    push(S, new_list(S, 0));
    g.out = AS_LIST(S->stack[S->sp - 1]);
    glob_walk(&g, g.pattern);
    if (g.out->count > 1) qsort(g.out->items, (size_t)g.out->count, sizeof(Value), compare_strings);
    Value result = S->stack[S->sp - 1];
    pop(S, 1);
    return result;
}

// ---- creating, copying, moving, removing ----

// fs.mkdir(path, mode=0o777): like mkdir -p, creates missing parents and is fine if the
// directory already exists.
static Value fs_mkdir(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.mkdir", argc, 1, 2, line);
    const char *path = fs_path_arg(S, "fs.mkdir", args[0], line);
    mode_t mode = (mode_t)fs_mode_arg(S, "fs.mkdir", argc > 1 ? args[1] : make_nil(), 0777, line);
    begin_change(S, "fs.mkdir", args, argc, line);
    guard_write(S, path, true, line);
    if (dry_run_skip(S)) return make_nil();
    Path p;
    if (!path_set(&p, path)) os_error(S, line, ENAMETOOLONG, "%s", path);
    for (size_t i = 1; i <= p.len; ++i) {
        if (i < p.len && p.text[i] != '/') continue;
        char saved = p.text[i];
        p.text[i] = '\0';
        // restricted: a parent outside the allow list isn't made (it has to be there already)
        if (!guard_write_allowed(S, p.text, false)) {
            p.text[i] = saved;
            continue;
        }
        PathAt at;
        int err = path_at(S, GUARD_WRITE, p.text, false, &at, line);
        if (!err && mkdirat(at.dir, at.name, mode) != 0) err = errno;
        path_done(&at);
        if (err) {
            struct stat st;
            if (err != EEXIST && !(err == EACCES && at_stat(S, GUARD_WRITE, p.text, true, &st, line) == 0))
                os_error(S, line, err, "%s", p.text);
            if ((err = at_stat(S, GUARD_WRITE, p.text, true, &st, line)) != 0) os_error(S, line, err, "%s", p.text);
            if (!S_ISDIR(st.st_mode)) os_error(S, line, i == p.len ? EEXIST : ENOTDIR, "%s", p.text);
        }
        p.text[i] = saved;
    }
    return change_done(S);
}

// Copies one regular file, with its permission bits. dst naming src itself (another name, a symlink, a hard link)
// is an error, as in cp and shutil: opening it with O_TRUNC would empty both. src_kind: the permission reading
// src is part of (fs.move's is writing).
static void copy_file(SabfState *S, int src_kind, const char *src, const char *dst, mode_t mode, int line) {
    PathAt from, to;  // a refusal of dst closes from's directory
    int err = path_at(S, src_kind, src, true, &from, line);
    int to_err = err ? 0 : path_at_also(S, &from, GUARD_WRITE, dst, true, &to, line);
    int in = err ? -1 : openat(from.dir, from.name, O_RDONLY | O_CLOEXEC | from.nofollow);
    if (in < 0) {
        if (!err) err = errno;
        if (!to_err) path_done(&to);
        path_fail(S, &from, err);  // src first, as before
    }
    path_done(&from);
    if (to_err) {
        close(in);
        os_error(S, line, to_err, "%s", dst);
    }
    struct stat in_st, out_st;
    if (fstat(in, &in_st) == 0 && fstatat(to.dir, to.name, &out_st, to.at_flags) == 0 &&
        in_st.st_dev == out_st.st_dev && in_st.st_ino == out_st.st_ino) {
        close(in);
        path_done(&to);
        sabf_raise(S, ERR_OS, line, "%s and %s are the same file", src, dst);
    }
    int out = openat(to.dir, to.name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | to.nofollow, 0600);
    if (out < 0) {
        err = errno;
        close(in);
        path_fail(S, &to, err);
    }
    path_done(&to);
    char buf[COPY_CHUNK];
    const char *culprit = dst;
    for (;;) {
        ssize_t n = read(in, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            err = errno;
            culprit = src;
            break;
        }
        if (n == 0) break;
        if ((err = write_all(out, buf, (size_t)n)) != 0) break;
    }
    if (!err && fchmod(out, mode & 07777) != 0) err = errno;
    close(in);
    if (close(out) != 0 && !err) err = errno;
    if (err) os_error(S, line, err, "%s", culprit);
}

// Makes dst a symlink with src's target. Kept out of copy_tree, so its PATH_MAX buffer isn't in every level's
// frame: a tree can be PATH_MAX / 2 levels deep.
static SABF_NOINLINE void copy_link(SabfState *S, int src_kind, const char *src, const char *dst, int line) {
    char target[PATH_MAX];
    PathAt p;
    int err = path_at(S, src_kind, src, false, &p, line);
    ssize_t n = err ? -1 : readlinkat(p.dir, p.name, target, sizeof(target) - 1);
    if (n < 0) path_fail(S, &p, err ? err : errno);
    path_done(&p);
    target[n] = '\0';
    err = path_at(S, GUARD_WRITE, dst, false, &p, line);
    if (err || symlinkat(target, p.dir, p.name) != 0) path_fail(S, &p, err ? err : errno);
    path_done(&p);
}

// Makes the directory path (mode 0700), or raises
static SABF_NOINLINE void make_dir(SabfState *S, const char *path, int line) {
    PathAt p;
    int err = path_at(S, GUARD_WRITE, path, false, &p, line);
    if (err || mkdirat(p.dir, p.name, 0700) != 0) path_fail(S, &p, err ? err : errno);
    path_done(&p);
}

// chmod(), following a symlink, or raises
static SABF_NOINLINE void change_mode(SabfState *S, const char *path, mode_t mode, int line) {
    PathAt p;
    int err = path_at(S, GUARD_WRITE, path, true, &p, line);
    if (err || path_chmod(&p, mode) != 0) path_fail(S, &p, err ? err : errno);
    path_done(&p);
}

// Copies a directory tree. Symlinks are copied as links; other special files are an error.
static void copy_tree(SabfState *S, int src_kind, Path *src, Path *dst, mode_t mode, int line) {
    make_dir(S, dst->text, line);
    push_dir_names(S, src_kind, src->text, false, line);
    ObjList *names = AS_LIST(S->stack[S->sp - 1]);
    for (int i = 0; i < names->count; ++i) {
        const char *name = AS_STRING(names->items[i])->chars;
        size_t s_old = path_push(src, name), d_old = path_push(dst, name);
        if (s_old == (size_t)-1 || d_old == (size_t)-1) os_error(S, line, ENAMETOOLONG, "%s", src->text);
        struct stat st;
        int err = at_stat(S, src_kind, src->text, false, &st, line);
        if (err) os_error(S, line, err, "%s", src->text);
        if (S_ISDIR(st.st_mode)) {
            copy_tree(S, src_kind, src, dst, st.st_mode, line);
        } else if (S_ISLNK(st.st_mode)) {
            copy_link(S, src_kind, src->text, dst->text, line);
        } else if (S_ISREG(st.st_mode)) {
            copy_file(S, src_kind, src->text, dst->text, st.st_mode, line);
        } else {
            sabf_raise(S, ERR_OS, line, "%s: can't copy a special file (device, socket or pipe)", src->text);
        }
        path_pop(src, s_old);
        path_pop(dst, d_old);
    }
    pop(S, 1);
    change_mode(S, dst->text, mode & 07777, line);
}

// Where copy and move put src: inside dst when dst is a directory, as cp and mv do.
static void destination(SabfState *S, Path *out, const char *src, const char *dst, int line) {
    struct stat st;
    if (!path_set(out, dst)) os_error(S, line, ENAMETOOLONG, "%s", dst);
    if (at_stat(S, GUARD_WRITE, dst, true, &st, line) == 0 && S_ISDIR(st.st_mode)) {
        char name[PATH_MAX];
        snprintf(name, sizeof(name), "%s", base_name(src));
        size_t n = strlen(name);
        while (n > 1 && name[n - 1] == '/') name[--n] = '\0';  // "dir/" copies as "dir"
        if (path_push(out, base_name(name)[0] ? base_name(name) : name) == (size_t)-1)
            os_error(S, line, ENAMETOOLONG, "%s", dst);
    }
}

// Whether the new path `to` (not there yet) would be inside the directory src: copying src there would copy the copy.
static bool inside_itself(const char *src, const char *to) {
    char parent[PATH_MAX], real_src[PATH_MAX], real_parent[PATH_MAX];
    snprintf(parent, sizeof(parent), "%s", to);
    char *slash = strrchr(parent, '/');
    if (!slash) snprintf(parent, sizeof(parent), ".");
    else if (slash == parent) parent[1] = '\0';
    else *slash = '\0';
    if (!realpath(src, real_src) || !realpath(parent, real_parent)) return false;  // then mkdir reports it
    size_t n = strlen(real_src);
    if (strncmp(real_parent, real_src, n) != 0) return false;
    return real_parent[n] == '\0' || real_parent[n] == '/' || (n == 1 && real_src[0] == '/');
}

// Copies src to the path `to` itself (copy and move have already put it inside a directory when dst is one).
static void copy_to(SabfState *S, int src_kind, const char *src, Path *to, bool recursive, int line) {
    struct stat st;
    int err = at_stat(S, src_kind, src, true, &st, line);
    if (err) os_error(S, line, err, "%s", src);
    if (!S_ISDIR(st.st_mode)) {
        copy_file(S, src_kind, src, to->text, st.st_mode, line);
        return;
    }
    if (!recursive) sabf_raise(S, ERR_IS_A_DIRECTORY, line, "%s is a directory; use recursive=true to copy it", src);
    if (inside_itself(src, to->text)) sabf_raise(S, ERR_OS, line, "Can't copy the directory %s into itself (%s)", src, to->text);
    Path from;
    if (!path_set(&from, src)) os_error(S, line, ENAMETOOLONG, "%s", src);
    copy_tree(S, src_kind, &from, to, st.st_mode, line);
}

static const char *const copy_params[] = {NULL, NULL, "recursive"};

// fs.copy(src, dst, recursive=false): copies a file (or a tree), keeping permission bits.
static Value fs_copy(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.copy", argc, 2, 3, line);
    const char *src = fs_path_arg(S, "fs.copy", args[0], line), *dst = fs_path_arg(S, "fs.copy", args[1], line);
    begin_change(S, "fs.copy", args, argc, line);
    guard_read(S, src, true, line);
    guard_write(S, dst, true, line);
    if (dry_run_skip(S)) return make_nil();
    Path to;
    destination(S, &to, src, dst, line);
    copy_to(S, GUARD_READ, src, &to, argc > 2 && is_truthy(args[2]), line);
    return change_done(S);
}

// unlink(), or rmdir() with dir; never follows a symlink. Raises.
static SABF_NOINLINE void remove_one(SabfState *S, const char *path, bool dir, int line) {
    PathAt p;
    int err = path_at(S, GUARD_WRITE, path, false, &p, line);
    if (err || unlinkat(p.dir, p.name, dir ? AT_REMOVEDIR : 0) != 0) path_fail(S, &p, err ? err : errno);
    path_done(&p);
}

static void remove_tree(SabfState *S, Path *p, int line) {
    push_dir_names(S, GUARD_WRITE, p->text, false, line);
    ObjList *names = AS_LIST(S->stack[S->sp - 1]);
    for (int i = 0; i < names->count; ++i) {
        size_t old = path_push(p, AS_STRING(names->items[i])->chars);
        if (old == (size_t)-1) os_error(S, line, ENAMETOOLONG, "%s", p->text);
        struct stat st;
        int err = at_stat(S, GUARD_WRITE, p->text, false, &st, line);
        if (err) os_error(S, line, err, "%s", p->text);
        if (S_ISDIR(st.st_mode)) remove_tree(S, p, line);
        else remove_one(S, p->text, false, line);
        path_pop(p, old);
    }
    pop(S, 1);
    remove_one(S, p->text, true, line);
}

// Removes a file, a symlink (never what it points to) or, with recursive, a directory tree. The path is looked at
// without its trailing slashes: lstat("link/") follows the link, which would empty the directory it points to (as
// GNU rm -r does); a symlink named with a trailing slash is a NotADirectoryError instead, as in shutil.rmtree.
static void remove_any(SabfState *S, const char *path, bool recursive, bool missing_ok, int line) {
    char trimmed[PATH_MAX];
    snprintf(trimmed, sizeof(trimmed), "%s", path);
    size_t len = strlen(trimmed);
    while (len > 1 && trimmed[len - 1] == '/') trimmed[--len] = '\0';
    const char *base = base_name(trimmed);
    if (strcmp(base, ".") == 0 || strcmp(base, "..") == 0)
        sabf_raise(S, ERR_VALUE, line, "Refusing to remove %s", path);
    char real[PATH_MAX];
    if (realpath(path, real) && strcmp(real, "/") == 0) sabf_raise(S, ERR_VALUE, line, "Refusing to remove /");

    struct stat st;
    int err = at_stat(S, GUARD_WRITE, trimmed, false, &st, line);
    if (err) {
        if (err == ENOENT && missing_ok) return;
        os_error(S, line, err, "%s", path);
    }
    if (len < strlen(path) && !S_ISDIR(st.st_mode)) os_error(S, line, ENOTDIR, "%s", path);
    path = trimmed;
    if (!S_ISDIR(st.st_mode)) {
        remove_one(S, path, false, line);
        return;
    }
    if (!recursive) sabf_raise(S, ERR_IS_A_DIRECTORY, line, "%s is a directory; use recursive=true to remove it", path);
    Path p;
    if (!path_set(&p, path)) os_error(S, line, ENAMETOOLONG, "%s", path);
    remove_tree(S, &p, line);
}

static const char *const rm_params[] = {NULL, "recursive", "missing_ok"};

// fs.rm(path, recursive=false, missing_ok=false)
static Value fs_rm(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.rm", argc, 1, 3, line);
    const char *path = fs_path_arg(S, "fs.rm", args[0], line);
    begin_change(S, "fs.rm", args, argc, line);
    guard_write(S, path, false, line);
    if (dry_run_skip(S)) return make_nil();
    remove_any(S, path, argc > 1 && is_truthy(args[1]), argc > 2 && is_truthy(args[2]), line);
    return change_done(S);
}

// fs.move(src, dst): renames, or copies and removes when dst is on another filesystem.
static Value fs_move(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.move", argc, 2, 2, line);
    const char *src = fs_path_arg(S, "fs.move", args[0], line), *dst = fs_path_arg(S, "fs.move", args[1], line);
    begin_change(S, "fs.move", args, argc, line);
    guard_write(S, src, false, line);
    guard_write(S, dst, true, line);
    if (dry_run_skip(S)) return make_nil();
    Path to;
    destination(S, &to, src, dst, line);
    PathAt from, into;  // rename() follows neither: a symlink at dst is replaced, not what it points to
    int err = path_at(S, GUARD_WRITE, src, false, &from, line);
    if (!err && (err = path_at_also(S, &from, GUARD_WRITE, to.text, false, &into, line)) != 0) path_done(&from);
    if (!err) {
        err = renameat(from.dir, from.name, into.dir, into.name) == 0 ? 0 : errno;
        path_done(&from);
        path_done(&into);
    }
    if (err == 0) return change_done(S);
    if (err != EXDEV) os_error(S, line, err, "Can't move %s to %s", src, to.text);
    struct stat st;
    if ((err = at_stat(S, GUARD_WRITE, src, false, &st, line)) != 0) os_error(S, line, err, "%s", src);
    if (S_ISLNK(st.st_mode)) copy_link(S, GUARD_WRITE, src, to.text, line);
    else copy_to(S, GUARD_WRITE, src, &to, true, line);
    remove_any(S, src, true, false, line);
    return change_done(S);
}

static Value fs_symlink(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.symlink", argc, 2, 2, line);
    const char *target = fs_path_arg(S, "fs.symlink", args[0], line), *link = fs_path_arg(S, "fs.symlink", args[1], line);
    begin_change(S, "fs.symlink", args, argc, line);
    guard_write(S, link, false, line);
    if (dry_run_skip(S)) return make_nil();
    PathAt p;
    int err = path_at(S, GUARD_WRITE, link, false, &p, line);
    if (err || symlinkat(target, p.dir, p.name) != 0) path_fail(S, &p, err ? err : errno);
    path_done(&p);
    return change_done(S);
}

static Value fs_readlink(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.readlink", argc, 1, 1, line);
    const char *path = fs_path_arg(S, "fs.readlink", args[0], line);
    char target[PATH_MAX];
    PathAt p;
    int err = path_at(S, GUARD_READ, path, false, &p, line);
    ssize_t n = err ? -1 : readlinkat(p.dir, p.name, target, sizeof(target));
    if (n < 0) path_fail(S, &p, err ? err : errno);
    path_done(&p);
    return make_string(S, target, (size_t)n);
}

// ---- metadata ----

// fs.stat(path): size, mode (permission bits), mtime (a Time in the local zone), uid, gid,
// isfile, isdir and islink. It follows symlinks, apart from islink.
static Value fs_stat(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.stat", argc, 1, 1, line);
    const char *path = fs_path_arg(S, "fs.stat", args[0], line);
    guard_read(S, path, true, line);
    struct stat st, lst;
    int err = at_stat(S, GUARD_READ, path, false, &lst, line);
    if (err) os_error(S, line, err, "%s", path);
    if (at_stat(S, GUARD_READ, path, true, &st, line) != 0) st = lst;  // a dangling symlink describes itself
    static const char *const names[] = {"size", "mode", "mtime", "uid", "gid", "isfile", "isdir", "islink"};
    Value mtime = time_from_unix(S, (int64_t)st.st_mtim.tv_sec, st.st_mtim.tv_nsec, line);
    push(S, mtime);
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * 8, VAL_NAMESPACE);
    ns->name = "stat";
    ns->count = 8;
    ns->extra = 0;
    ns->names = (const char **)names;
    ns->values[0] = make_int((int64_t)st.st_size);
    ns->values[1] = make_int((int64_t)(st.st_mode & 07777));
    ns->values[2] = mtime;
    ns->values[3] = make_int((int64_t)st.st_uid);
    ns->values[4] = make_int((int64_t)st.st_gid);
    ns->values[5] = make_bool(S_ISREG(st.st_mode));
    ns->values[6] = make_bool(S_ISDIR(st.st_mode));
    ns->values[7] = make_bool(S_ISLNK(lst.st_mode));
    pop(S, 1);
    return object_value(&ns->obj, VAL_NAMESPACE);
}

static Value fs_chmod(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.chmod", argc, 2, 2, line);
    const char *path = fs_path_arg(S, "fs.chmod", args[0], line);
    if (args[1].type == VAL_NIL) sabf_raise(S, ERR_TYPE, line, "fs.chmod() mode must be an int, like 0o644");
    mode_t mode = (mode_t)fs_mode_arg(S, "fs.chmod", args[1], 0, line);
    begin_change(S, "fs.chmod", args, argc, line);
    guard_write(S, path, true, line);
    if (dry_run_skip(S)) return make_nil();
    change_mode(S, path, mode, line);
    return change_done(S);
}

static const char *const chown_params[] = {NULL, "user", "group"};

// A user (i == 0) or group (i == 1) given by name or id; nil gives -1 (unchanged)
static unsigned owner_id(SabfState *S, const char *fname, Value v, int i, int line) {
    if (v.type == VAL_NIL) return (unsigned)-1;
    if (int_like(v)) {
        if (v.as.i < 0 || v.as.i > 0x7fffffff) sabf_raise(S, ERR_VALUE, line, "%s() ids must be 0 or more", fname);
        return (unsigned)v.as.i;
    }
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() %s must be a name or an id, not %s", fname, i == 0 ? "user" : "group",
                   value_type_to_string(v.type));
    const char *name = c_text(S, v, fname, i == 0 ? "user" : "group", line);
    // getpwnam() and getgrnam() return memory that another thread's lookup may be overwriting: the _r forms
    // write into a buffer of ours, grown while they say it's too small.
    unsigned id = 0;
    bool found = false, no_memory = false;
    for (size_t size = 1024; !found && size <= (1 << 20); size *= 2) {
        char *buf = malloc(size);
        if (!buf) { no_memory = true; break; }
        int rc;
        if (i == 0) {
            struct passwd pw, *got = NULL;
            rc = getpwnam_r(name, &pw, buf, size, &got);
            if (got) { found = true; id = (unsigned)pw.pw_uid; }
        } else {
            struct group gr, *got = NULL;
            rc = getgrnam_r(name, &gr, buf, size, &got);
            if (got) { found = true; id = (unsigned)gr.gr_gid; }
        }
        free(buf);
        if (rc == ENOMEM) no_memory = true;
        if (rc != ERANGE) break;
    }
    if (no_memory && !found) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    if (!found) sabf_raise(S, ERR_VALUE, line, "Unknown %s \"%.100s\"", i == 0 ? "user" : "group", name);
    return id;
}

// fs.chown(path, user=nil, group=nil): names or numeric ids; nil leaves that one unchanged.
static Value fs_chown(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.chown", argc, 1, 3, line);
    const char *path = fs_path_arg(S, "fs.chown", args[0], line);
    uid_t uid = (uid_t)owner_id(S, "fs.chown", argc > 1 ? args[1] : make_nil(), 0, line);
    gid_t gid = (gid_t)owner_id(S, "fs.chown", argc > 2 ? args[2] : make_nil(), 1, line);
    begin_change(S, "fs.chown", args, argc, line);
    guard_write(S, path, true, line);
    if (dry_run_skip(S)) return make_nil();
    PathAt p;
    int err = path_at(S, GUARD_WRITE, path, true, &p, line);
    if (err || fchownat(p.dir, p.name, uid, gid, p.at_flags) != 0) path_fail(S, &p, err ? err : errno);
    path_done(&p);
    return change_done(S);
}

// ---- path text (nothing is looked up on disk) ----

// fs.join(a, b, ...): joins with "/"; an absolute part starts over, as in Python.
static Value fs_join(SabfState *S, int argc, Value *args, int line) {
    if (argc == 0) sabf_raise(S, ERR_TYPE, line, "fs.join() needs at least one part");
    scratch_reset(S);
    for (int i = 0; i < argc; ++i) {
        if (args[i].type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "fs.join() parts must be strings, not %s", value_type_to_string(args[i].type));
        ObjString *part = AS_STRING(args[i]);
        if (part->len > 0 && part->chars[0] == '/') scratch_reset(S);
        else if (S->scratch_len > 0 && S->scratch[S->scratch_len - 1] != '/') scratch_append(S, "/", 1);
        scratch_append(S, part->chars, part->len);
    }
    return make_string(S, S->scratch, S->scratch_len);
}

// fs.basename(path): the part after the last "/" ("" for "dir/").
static Value fs_basename(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.basename", argc, 1, 1, line);
    if (args[0].type != VAL_STRING) sabf_raise(S, ERR_TYPE, line, "fs.basename() path must be a string");
    ObjString *s = AS_STRING(args[0]);
    const char *slash = last_slash(s->chars, s->len);
    const char *start = slash ? slash + 1 : s->chars;
    return make_string(S, start, (size_t)(s->chars + s->len - start));
}

// fs.dirname(path): everything before the last "/", without trailing slashes ("/" stays "/").
static Value fs_dirname(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.dirname", argc, 1, 1, line);
    if (args[0].type != VAL_STRING) sabf_raise(S, ERR_TYPE, line, "fs.dirname() path must be a string");
    ObjString *s = AS_STRING(args[0]);
    const char *slash = last_slash(s->chars, s->len);
    size_t len = slash ? (size_t)(slash - s->chars) + 1 : 0;
    size_t all_slashes = 0;
    while (all_slashes < len && s->chars[all_slashes] == '/') all_slashes++;
    if (all_slashes < len)
        while (len > 0 && s->chars[len - 1] == '/') len--;
    return make_string(S, s->chars, len);
}

// fs.abspath(path): an absolute path with "." and ".." worked out; symlinks aren't resolved.
static Value fs_abspath(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.abspath", argc, 1, 1, line);
    const char *path = fs_path_arg(S, "fs.abspath", args[0], line);
    char cwd[PATH_MAX];
    if (path[0] != '/' && !getcwd(cwd, sizeof(cwd))) os_error(S, line, errno, "Current directory");
    scratch_reset(S);
    if (path[0] != '/') scratch_append(S, cwd, strlen(cwd));
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        const char *end = strchr(p, '/');
        size_t n = end ? (size_t)(end - p) : strlen(p);
        if (n == 0) break;
        if (n == 1 && p[0] == '.') {
        } else if (n == 2 && p[0] == '.' && p[1] == '.') {
            while (S->scratch_len > 0 && S->scratch[S->scratch_len - 1] != '/') S->scratch_len--;
            if (S->scratch_len > 0) S->scratch_len--;
        } else {
            scratch_append(S, "/", 1);
            scratch_append(S, p, n);
        }
        p += n;
    }
    if (S->scratch_len == 0) scratch_append(S, "/", 1);
    return make_string(S, S->scratch, S->scratch_len);
}

// ---- open files: fs.open ----

#define FILE_BUFFER 16384

static void close_fd(ObjFile *f) {
    if (f->fd >= 0) close(f->fd);
    f->fd = -1;
}

static ObjFile *new_file(SabfState *S, Value path, bool binary, bool append) {
    ObjFile *f = (ObjFile *)alloc_obj(S, sizeof(ObjFile), VAL_FILE);
    f->path = path;
    f->fd = -1;
    f->binary = binary;
    f->append = append;
    f->open = true;
    f->eof = false;
    f->follow = false;
    f->inherited = false;
    f->idle = 0;
    f->dev = f->ino = 0;
    f->off = 0;
    f->buf = NULL;
    f->start = f->end = f->cap = 0;
    return f;
}

// fs.open(path, mode="r", binary=false): a file to read line by line ("r") or add to ("a").
// Lines come without "\n" or "\r\n", as from fs.lines. A file closes itself at its end, when
// close() is called, and when it's garbage-collected.
static Value fs_open(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.open", argc, 1, 3, line);
    const char *path = fs_path_arg(S, "fs.open", args[0], line);
    Value mode = argc > 1 ? args[1] : make_nil();
    bool append = false;
    if (mode.type != VAL_NIL) {
        if (mode.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "fs.open() mode must be a string, not %s", value_type_to_string(mode.type));
        const char *m = AS_STRING(mode)->chars;
        if (strcmp(m, "w") == 0)
            sabf_raise(S, ERR_VALUE, line, "fs.open() can't write a file from the start; use fs.write(), which "
                                           "replaces it atomically, or mode \"a\" to add to it");
        if (strcmp(m, "a") != 0 && strcmp(m, "r") != 0)
            sabf_raise(S, ERR_VALUE, line, "fs.open() mode must be \"r\" or \"a\", not \"%.20s\"", m);
        append = m[0] == 'a';
    }
    bool binary = argc > 2 && is_truthy(args[2]);
    ObjFile *f = new_file(S, args[0], binary, append);
    Value v = object_value(&f->obj, VAL_FILE);
    push(S, v);
    if (append) {
        begin_change(S, "fs.open", args, 1, line);
        audit_arg(S, "a", 1);
        guard_write(S, path, true, line);
        if (dry_run_skip(S)) {
            pop(S, 1);
            return v;
        }
        f->fd = at_open(S, GUARD_WRITE, path, O_WRONLY | O_CREAT | O_APPEND, 0666, line);
        if (f->fd < 0) os_error(S, line, errno, "%s", path);
        audit_end(S, AUDIT_NO_CODE);
    } else {
        f->buf = sabf_realloc(S, NULL, 0, FILE_BUFFER);
        f->cap = FILE_BUFFER;
        f->fd = at_open(S, GUARD_READ, path, O_RDONLY, 0, line);
        if (f->fd < 0) os_error(S, line, errno, "%s", path);
        struct stat st;
        if (fstat(f->fd, &st) == 0 && S_ISDIR(st.st_mode)) {
            close(f->fd);
            f->fd = -1;
            os_error(S, line, EISDIR, "%s", path);
        }
    }
    pop(S, 1);
    return v;
}

// fs.follow(path, from_start=false, timeout=nil): the lines added to a file, like tail -F: at the end
// it waits for more, and follows the path when the file is rotated or truncated. It starts at the end
// unless from_start, and ends after timeout seconds without new data (never without one).
static Value fs_follow(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fs.follow", argc, 1, 3, line);
    const char *path = fs_path_arg(S, "fs.follow", args[0], line);
    bool from_start = argc > 1 && is_truthy(args[1]);
    double idle = 0;
    if (argc > 2 && args[2].type != VAL_NIL) {
        if (args[2].type == VAL_BOOL || !is_number(args[2]))
            sabf_raise(S, ERR_TYPE, line, "fs.follow() timeout takes seconds (timeout=10m), not %s",
                       value_type_to_string(args[2].type));
        idle = as_float(args[2]);
        if (!(idle > 0 && idle <= 1e9)) sabf_raise(S, ERR_VALUE, line, "fs.follow() timeout must be more than 0");
    }
    ObjFile *f = new_file(S, args[0], false, false);
    Value v = object_value(&f->obj, VAL_FILE);
    push(S, v);
    f->buf = sabf_realloc(S, NULL, 0, FILE_BUFFER);
    f->cap = FILE_BUFFER;
    f->fd = at_open(S, GUARD_READ, path, O_RDONLY, 0, line);
    if (f->fd < 0) os_error(S, line, errno, "%s", path);
    struct stat st;
    if (fstat(f->fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        close_fd(f);
        os_error(S, line, EISDIR, "%s", path);
    }
    f->follow = true;
    f->idle = idle;
    f->dev = (uint64_t)st.st_dev;
    f->ino = (uint64_t)st.st_ino;
    if (!from_start) {
        off_t end = lseek(f->fd, 0, SEEK_END);
        f->off = end > 0 ? (int64_t)end : 0;
    }
    pop(S, 1);
    return v;
}

// Called by the collector
void free_file(SabfState *S, ObjFile *f) {
    close_fd(f);
    if (f->buf) sabf_realloc(S, f->buf, f->cap, 0);
    f->buf = NULL;
}

static void check_open(SabfState *S, ObjFile *f, bool for_append, int line) {
    if (f->inherited) raise_inherited(S, &f->obj, line);
    if (!f->open && !f->eof)
        sabf_raise(S, ERR_VALUE, line, "%s is closed", AS_STRING(f->path)->chars);
    if (f->append != for_append)
        sabf_raise(S, ERR_VALUE, line, "%s is open for %s", AS_STRING(f->path)->chars,
                   f->append ? "adding to (mode \"a\"), not reading" : "reading, not writing (use mode \"a\")");
}

// Makes room after buf[end], keeping buf[start..end). May allocate: the file must be rooted.
static void make_room(SabfState *S, ObjFile *f, int line) {
    if (f->start == f->end) f->start = f->end = 0;
    if (f->end == f->cap) {
        if (f->start > 0) {
            memmove(f->buf, f->buf + f->start, f->end - f->start);
            f->end -= f->start;
            f->start = 0;
        } else {
            if (f->cap > SIZE_MAX / 4) sabf_raise(S, ERR_MEMORY, line, "Out of memory: line too long");
            f->buf = sabf_realloc(S, f->buf, f->cap, f->cap * 2);
            f->cap *= 2;
        }
    }
}

// fs.follow at the end of the file: waits until it grows, is truncated (read again from its start)
// or the path names another file (rotated: that one is read from its start, and a last line without
// "\n" in the old one ends there). False once `until` passes without any of that (as for a stream's next: < 0
// looks once; 0 means the file's own timeout).
static bool follow_wait(SabfState *S, ObjFile *f, double until, int line) {
    const char *path = AS_STRING(f->path)->chars;
    double deadline = until ? until : f->idle > 0 ? monotonic_seconds() + f->idle : 0;
    for (;;) {
        struct stat st;
        if (fstat(f->fd, &st) == 0 && (int64_t)st.st_size != f->off) {
            if ((int64_t)st.st_size < f->off) {
                lseek(f->fd, 0, SEEK_SET);
                f->off = 0;
            }
            return true;
        }
        // the path may lead elsewhere now (a symlink): at_stat() and at_open() check it again
        if (at_stat(S, GUARD_READ, path, true, &st, line) == 0 &&
            ((uint64_t)st.st_dev != f->dev || (uint64_t)st.st_ino != f->ino)) {
            struct stat old;
            if (fstat(f->fd, &old) == 0 && (int64_t)old.st_size > f->off) return true;  // read the old file's rest
            int fd = at_open(S, GUARD_READ, path, O_RDONLY, 0, line);
            if (fd >= 0 && fstat(f->fd, &old) == 0 && (int64_t)old.st_size > f->off) {
                close(fd);  // the old file got more first: read that
                return true;
            }
            if (fd >= 0 && fstat(fd, &st) == 0) {
                close(f->fd);
                f->fd = fd;
                f->dev = (uint64_t)st.st_dev;
                f->ino = (uint64_t)st.st_ino;
                f->off = 0;
                if (f->end > f->start && f->buf[f->end - 1] != '\n') {
                    make_room(S, f, line);
                    f->buf[f->end++] = '\n';
                }
                return true;
            }
            if (fd >= 0) close(fd);
        }
        if (deadline < 0) return false;
        double wait = limit_seconds(S, 0.25, line);  // a serve hook's time limit
        if (deadline > 0) {
            double left = deadline - monotonic_seconds();
            if (left <= 0) return false;
            if (left < wait) wait = left;
        }
        sleep_seconds(wait);
    }
}

// Reads more into the buffer, keeping buf[start..end): 1, 0 at the end of the file (which closes it), or -1
// when fs.follow has nothing more by `until` (0 for its own timeout; see follow_wait). May allocate: the
// file must be rooted.
static int fill(SabfState *S, ObjFile *f, double until, int line) {
    if (f->fd < 0) return 0;
    make_room(S, f, line);
    ssize_t n;
    do {
        n = read(f->fd, f->buf + f->end, f->cap - f->end);
        if (n == 0 && f->follow) {
            if (!follow_wait(S, f, until, line)) {
                if (until) return -1;
            } else {
                make_room(S, f, line);
                n = -1;
                errno = EINTR;  // read again
            }
        }
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        int err = errno;
        close_fd(f);
        f->open = false;
        os_error(S, line, err, "%s", AS_STRING(f->path)->chars);
    }
    if (n == 0) {
        close_fd(f);
        return 0;
    }
    f->end += (size_t)n;
    f->off += n;
    return 1;
}

static Value take(SabfState *S, ObjFile *f, size_t len, size_t skip) {
    Value v = f->binary ? make_bytes(S, (const unsigned char *)f->buf + f->start, len)
                        : make_string(S, f->buf + f->start, len);
    f->start += len + skip;
    return v;
}

// The next line without its "\n" or "\r\n", nil at the end, or VAL_UNDEF when fs.follow has no whole line by
// `until` (as for a stream's next; what it has stays buffered). The file must be rooted.
Value file_readline_until(SabfState *S, Value file, double until, int line) {
    ObjFile *f = AS_FILE(file);
    check_open(S, f, false, line);
    size_t scanned = 0;  // bytes after start known to have no newline
    for (;;) {
        char *nl = memchr(f->buf + f->start + scanned, '\n', f->end - f->start - scanned);
        if (nl) {
            size_t len = (size_t)(nl - (f->buf + f->start));
            bool cr = len > 0 && nl[-1] == '\r';
            return take(S, f, len - cr, 1 + cr);
        }
        scanned = f->end - f->start;
        int got = fill(S, f, until, line);
        if (got < 0) return make_undef();
        if (!got) break;
    }
    if (f->start == f->end) {
        f->open = false;
        f->eof = true;
        return make_nil();
    }
    return take(S, f, f->end - f->start, 0);
}

// The next line, waiting for it on fs.follow; nil at the end. The file must be rooted.
Value file_readline(SabfState *S, Value file, int line) {
    return file_readline_until(S, file, 0, line);
}

// f.read(n=nil): n characters (bytes for a binary file), or everything left; "" at the end
static Value file_read(SabfState *S, ObjFile *f, Value count, int line) {
    check_open(S, f, false, line);
    int64_t n = -1;
    if (count.type != VAL_NIL) {
        if (!int_like(count)) sabf_raise(S, ERR_TYPE, line, "read() size must be an int, not %s",
                                              value_type_to_string(count.type));
        if (count.as.i >= 0) n = count.as.i;
    }
    size_t at = 0;  // bytes after start taken so far
    for (int64_t taken = 0; n < 0 || taken < n; ++taken) {
        if (f->start + at == f->end && fill(S, f, 0, line) <= 0) break;
        size_t need = 1;
        if (!f->binary) {
            unsigned char c = (unsigned char)f->buf[f->start + at];
            need = c < 0xC0 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : c < 0xF8 ? 4 : 1;
        }
        while (f->end - f->start - at < need && fill(S, f, 0, line) > 0) {}
        size_t have = f->end - f->start - at;
        at += need < have ? need : have;
    }
    if (f->start == f->end && f->fd < 0) {
        f->open = false;
        f->eof = true;
    }
    return take(S, f, at, 0);
}

static Value file_write(SabfState *S, ObjFile *f, Value data, int line) {
    check_open(S, f, true, line);
    if (data.type != (f->binary ? VAL_BYTES : VAL_STRING))
        sabf_raise(S, ERR_TYPE, line, "write() to a %s file needs %s, not %s", f->binary ? "binary" : "text",
                   f->binary ? "bytes" : "a string", value_type_to_string(data.type));
    begin_change(S, "file.write", &f->path, 1, line);
    if (dry_run_skip(S)) return make_nil();
    int err = write_all(f->fd, AS_STRING(data)->chars, AS_STRING(data)->len);
    if (err) os_error(S, line, err, "%s", AS_STRING(f->path)->chars);
    return change_done(S);
}

static Value file_close(SabfState *S, ObjFile *f, int line) {
    bool was_open = f->fd >= 0;
    int fd = f->fd;
    f->fd = -1;
    f->open = false;
    f->eof = false;
    if (was_open && close(fd) != 0 && f->append) os_error(S, line, errno, "%s", AS_STRING(f->path)->chars);
    return make_nil();
}

bool file_attribute(SabfState *S, Value v, const char *name, Value *out) {
    ObjFile *f = AS_FILE(v);
    if (strcmp(name, "path") == 0) *out = f->path;
    else if (strcmp(name, "mode") == 0) *out = make_string(S, f->append ? "a" : "r", 1);
    else if (strcmp(name, "binary") == 0) *out = make_bool(f->binary);
    else if (strcmp(name, "closed") == 0) *out = make_bool(!f->open);
    else return false;
    return true;
}

Value call_file_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                       const char *const *kwnames, int kwcount, int line) {
    ObjFile *f = AS_FILE(target);
    if (kwcount > 0) sabf_raise(S, ERR_TYPE, line, "%s() takes no keyword arguments", name);
    (void)kwnames;
    if (strcmp(name, "readline") == 0) {
        expect_argc(S, "readline", argc, 0, 0, line);
        return file_readline(S, target, line);
    }
    if (strcmp(name, "read") == 0) {
        expect_argc(S, "read", argc, 0, 1, line);
        return file_read(S, f, argc ? args[0] : make_nil(), line);
    }
    if (strcmp(name, "write") == 0) {
        expect_argc(S, "write", argc, 1, 1, line);
        return file_write(S, f, args[0], line);
    }
    if (strcmp(name, "close") == 0) {
        expect_argc(S, "close", argc, 0, 0, line);
        return file_close(S, f, line);
    }
    sabf_raise(S, ERR_ATTRIBUTE, line, "A file has no method '%s'", name);
}

static const char *const mkdir_params[] = {NULL, "mode"};
static const char *const open_params[] = {NULL, "mode", "binary"};
static const char *const follow_params[] = {NULL, "from_start", "timeout"};

void define_fs(SabfState *S) {
    static const BuiltinSpec specs[] = {
        {"read", fs_read, NULL, 0, false},
        {"read_bytes", fs_read_bytes, NULL, 0, false},
        {"lines", fs_lines, NULL, 0, false},
        {"open", fs_open, open_params, 3, false},
        {"follow", fs_follow, follow_params, 3, false},
        {"write", fs_write, write_params, 4, false},
        {"update", fs_update, update_params, 7, false},
        {"diff", fs_diff, diff_params, 4, false},
        {"append", fs_append, NULL, 0, false},
        {"exists", fs_exists, NULL, 0, false},
        {"isfile", fs_isfile, NULL, 0, false},
        {"isdir", fs_isdir, NULL, 0, false},
        {"listdir", fs_listdir, NULL, 0, false},
        {"glob", fs_glob, NULL, 0, false},
        {"mkdir", fs_mkdir, mkdir_params, 2, false},
        {"copy", fs_copy, copy_params, 3, false},
        {"move", fs_move, NULL, 0, false},
        {"rm", fs_rm, rm_params, 3, false},
        {"symlink", fs_symlink, NULL, 0, false},
        {"readlink", fs_readlink, NULL, 0, false},
        {"stat", fs_stat, NULL, 0, false},
        {"chmod", fs_chmod, NULL, 0, false},
        {"chown", fs_chown, chown_params, 3, false},
        {"join", fs_join, NULL, 0, false},
        {"basename", fs_basename, NULL, 0, false},
        {"dirname", fs_dirname, NULL, 0, false},
        {"abspath", fs_abspath, NULL, 0, false},
    };
    define_namespace(S, "fs", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}
