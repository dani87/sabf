// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The journal namespace. journal.read() and journal.follow() run `journalctl --output=json` (from the
// standard directories when permissions are restricted, else found with env's PATH) and turn each entry
// into a dict: a few named keys plus every field under "fields". grep= is ours (SABF's re), so a pattern
// means what it means everywhere else, and journalctl needn't have been built with PCRE. journal.send()
// writes to journald's native socket as sd_journal_send() does, through a sealed memfd when the entry is
// too big for one datagram. systemd.c uses journal_tail() for a failed job's last messages.

#define _GNU_SOURCE  // memfd_create, F_ADD_SEALS

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "lang.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define SAFE_PATH   "/usr/bin:/bin"                  // where journalctl is looked for when permissions are restricted
#define SOCKET_PATH "/run/systemd/journal/socket"
#define ERR_KEEP    400                              // bytes of journalctl's stderr kept for an error message
#define LINE_LIMIT  ((size_t)256 << 20)              // a longer line from journalctl is an error
#define UNIT_LEN    256

static const char *const levels[] = {"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"};

static Value obj_value(Obj *obj, ValueType type) {
    Value v;
    v.type = type;
    v.as.obj = obj;
    return v;
}

// ---- journalctl as a child ----

typedef struct {
    pid_t  pid;              // 0 once waited for
    int    out, err;         // -1 once closed
    char  *buf;              // stdout not yet split into lines: buf[off..len)
    size_t off, len, cap;
    char   errtext[ERR_KEEP + 1];  // the end of stderr
    size_t errlen;
    char **argv;
} Jc;

static void close_fd(int *fd) {
    if (*fd >= 0) close(*fd);
    *fd = -1;
}

static void keep_err(Jc *j) {
    char tmp[1024];
    ssize_t n = read(j->err, tmp, sizeof(tmp));
    if (n < 0 && errno == EINTR) return;
    if (n <= 0) {
        close_fd(&j->err);
        return;
    }
    for (ssize_t i = 0; i < n; ++i) {
        if (j->errlen == ERR_KEEP) {
            memmove(j->errtext, j->errtext + ERR_KEEP / 2, ERR_KEEP / 2);
            j->errlen = ERR_KEEP / 2;
        }
        j->errtext[j->errlen++] = tmp[i];
    }
    j->errtext[j->errlen] = '\0';
}

// The next line of output, NUL-terminated in place: 1, 0 at the end, -1 when deadline (monotonic seconds,
// 0: none, < 0: don't wait) passed, -2 on an error (errno)
static int jc_line(Jc *j, double deadline, char **line, size_t *n) {
    for (;;) {
        char *nl = j->len > j->off ? memchr(j->buf + j->off, '\n', j->len - j->off) : NULL;
        if (nl || (j->out < 0 && j->len > j->off)) {
            *line = j->buf + j->off;
            *n = nl ? (size_t)(nl - *line) : j->len - j->off;
            (*line)[*n] = '\0';  // there's always room: reads leave a byte free
            j->off += *n + (nl ? 1 : 0);
            return 1;
        }
        if (j->out < 0) return 0;
        if (j->off) {
            memmove(j->buf, j->buf + j->off, j->len - j->off);
            j->len -= j->off;
            j->off = 0;
        }
        if (j->cap - j->len < 65536 + 1) {
            if (j->cap >= LINE_LIMIT) {
                errno = E2BIG;
                return -2;
            }
            size_t cap = j->cap ? j->cap * 2 : 128 * 1024;
            char *buf = realloc(j->buf, cap);
            if (!buf) {
                errno = ENOMEM;
                return -2;
            }
            j->buf = buf;
            j->cap = cap;
        }
        int ms = deadline < 0 ? 0 : -1;
        if (deadline > 0) {
            double left = deadline - monotonic_seconds();
            if (left <= 0) return -1;
            ms = left > 86400 ? 86400000 : (int)(left * 1000) + 1;
        }
        struct pollfd fds[2] = {{j->out, POLLIN, 0}, {j->err, POLLIN, 0}};
        int r = poll(fds, j->err >= 0 ? 2 : 1, ms);
        if (r < 0 && errno != EINTR) return -2;
        if (r == 0 && deadline < 0) return -1;
        if (r <= 0) continue;
        if (j->err >= 0 && fds[1].revents) keep_err(j);
        if (!fds[0].revents) continue;
        ssize_t got = read(j->out, j->buf + j->len, j->cap - j->len - 1);
        if (got < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (got < 0) return -2;
        if (got == 0) close_fd(&j->out);
        else j->len += (size_t)got;
    }
}

// Waits for journalctl and frees what it held: its exit code, or -1 if a signal ended it
static int jc_finish(Jc *j) {
    close_fd(&j->out);
    while (j->err >= 0) keep_err(j);
    int status = 0;
    if (j->pid > 0)
        while (waitpid(j->pid, &status, 0) < 0 && errno == EINTR) {}
    j->pid = 0;
    free(j->buf);
    free(j->argv);
    j->buf = NULL;
    j->argv = NULL;
    j->off = j->len = j->cap = 0;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void jc_stop(Jc *j) {
    if (j->pid > 0) kill(-j->pid, SIGKILL);
    close_fd(&j->err);
    jc_finish(j);
}

// The last line journalctl wrote to stderr ("Failed to parse timestamp: x")
static const char *err_line(Jc *j) {
    char *t = j->errtext;
    size_t n = j->errlen;
    while (n && (t[n - 1] == '\n' || t[n - 1] == ' ')) t[--n] = '\0';
    char *nl = strrchr(t, '\n');
    return nl ? nl + 1 : *t ? t : "no message";
}

// ---- arguments ----

typedef struct {
    const char *fname;
    int         nargs;   // argument texts, NUL-separated in S->scratch while they're collected
    int         lines;   // -1: all
    bool        user, grep, follow;
    char        start[600];  // follow with grep and lines: --cursor=... or --after-cursor=... or --since=...
} Query;

static void add(SabfState *S, Query *q, const char *a, const char *b) {
    scratch_append(S, a, strlen(a));
    if (b) scratch_append(S, b, strlen(b));
    scratch_append(S, "", 1);
    q->nargs++;
}

static int priority_arg(SabfState *S, const char *fname, Value v, int unset, int line) {
    if (v.type == VAL_NIL) return unset;
    if (int_like(v)) {
        if (v.as.i < 0 || v.as.i > 7) sabf_raise(S, ERR_VALUE, line, "%s(): priority must be from 0 (emerg) to 7 (debug)", fname);
        return (int)v.as.i;
    }
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): priority takes a level (\"err\") or 0 to 7, not %s", fname,
                   value_type_to_string(v.type));
    const char *s = AS_STRING(v)->chars;
    for (int i = 0; i < 8; ++i)
        if (strcmp(s, levels[i]) == 0) return i;
    if (strcmp(s, "error") == 0) return 3;
    if (strcmp(s, "warn") == 0) return 4;
    sabf_raise(S, ERR_VALUE, line, "%s(): \"%.50s\" isn't a level (emerg alert crit err warning notice info debug)",
               fname, s);
}

// A journal field name, as journald takes them: capital letters, digits and _, not starting with a digit
static bool field_name(const char *s, size_t n, bool sending) {
    if (n == 0 || n > 64 || (*s >= '0' && *s <= '9') || (sending && *s == '_')) return false;
    for (size_t i = 0; i < n; ++i)
        if (!((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '_')) return false;
    return true;
}

static double realtime(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

// since= / until=: a Time, seconds ago (since=1h), or journalctl's own syntax ("today", "2026-11-06 09:00")
static void time_arg(SabfState *S, Query *q, const char *opt, Value v, int line) {
    char text[64], name[8];
    snprintf(name, sizeof(name), "%.*s", (int)strlen(opt) - 3, opt + 2);  // "--since=" -> "since"
    if (v.type == VAL_NIL) return;
    if (v.type == VAL_TIME) {
        snprintf(text, sizeof(text), "@%lld.%06d", (long long)AS_TIME(v)->sec, (int)(AS_TIME(v)->nsec / 1000));
    } else if (v.type != VAL_BOOL && is_number(v)) {
        double ago = as_float(v);
        if (!(ago >= 0 && ago < 1e10)) sabf_raise(S, ERR_VALUE, line, "%s(): %s takes seconds ago, 0 or more", q->fname, name);
        snprintf(text, sizeof(text), "@%.6f", realtime() - ago);
    } else if (v.type == VAL_STRING) {
        ObjString *s = AS_STRING(v);
        if (s->len == 0 || memchr(s->chars, '\0', s->len))
            sabf_raise(S, ERR_VALUE, line, "%s(): %s can't be an empty string", q->fname, name);
        add(S, q, opt, s->chars);
        return;
    } else {
        sabf_raise(S, ERR_TYPE, line, "%s(): %s takes a time, seconds ago (1h) or journalctl's syntax (\"today\"), not %s",
                   q->fname, name, value_type_to_string(v.type));
    }
    add(S, q, opt, text);
}

static void unit_arg(SabfState *S, Query *q, Value v, int line) {
    ObjList *l = IS_SEQ(v) ? AS_LIST(v) : NULL;
    Value one = v;
    for (int i = 0; l ? i < l->count : v.type != VAL_NIL && i < 1; ++i) {
        if (l) one = l->items[i];
        if (one.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s(): unit takes a name or a list of them, not %s", q->fname,
                       value_type_to_string(one.type));
        char unit[UNIT_LEN];
        const char *bad = systemd_unit_name(c_text(S, one, q->fname, "unit", line), true, unit);
        if (bad) sabf_raise(S, ERR_VALUE, line, "%s(): \"%.100s\": %s", q->fname, AS_STRING(one)->chars, bad);
        add(S, q, q->user ? "--user-unit=" : "--unit=", unit);
    }
}

static void match_value(SabfState *S, Query *q, const char *name, Value v, int line) {
    char text[32];
    const char *s;
    if (v.type == VAL_STRING) {
        if (memchr(AS_STRING(v)->chars, '\0', AS_STRING(v)->len))
            sabf_raise(S, ERR_VALUE, line, "%s(): match[\"%s\"] contains a NUL character", q->fname, name);
        s = AS_STRING(v)->chars;
    } else if (v.type == VAL_INT) {
        snprintf(text, sizeof(text), "%lld", (long long)v.as.i);
        s = text;
    } else {
        sabf_raise(S, ERR_TYPE, line, "%s(): match values are strings, ints or lists of them, not %s", q->fname,
                   value_type_to_string(v.type));
    }
    scratch_append(S, name, strlen(name));
    scratch_append(S, "=", 1);
    scratch_append(S, s, strlen(s) + 1);
    q->nargs++;
}

static void match_arg(SabfState *S, Query *q, Value v, int line) {
    if (v.type == VAL_NIL) return;
    if (v.type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "%s(): match takes a dict of fields ({\"_PID\": 1}), not %s", q->fname,
                   value_type_to_string(v.type));
    ObjDict *d = AS_DICT(v);
    for (int i = 0; i < d->used; ++i) {
        DictEntry *e = &d->entries[i];
        if (e->key.type == VAL_UNDEF) continue;
        if (e->key.type != VAL_STRING || !field_name(AS_STRING(e->key)->chars, AS_STRING(e->key)->len, false))
            sabf_raise(S, ERR_VALUE, line, "%s(): match keys are journal field names (capital letters, digits and _)",
                       q->fname);
        const char *name = AS_STRING(e->key)->chars;
        if (IS_SEQ(e->value)) {  // any of them
            ObjList *l = AS_LIST(e->value);
            if (l->count == 0) sabf_raise(S, ERR_VALUE, line, "%s(): match[\"%s\"] is an empty list", q->fname, name);
            for (int k = 0; k < l->count; ++k) match_value(S, q, name, l->items[k], line);
        } else {
            match_value(S, q, name, e->value, line);
        }
    }
}

enum { A_UNIT, A_SINCE, A_UNTIL, A_PRIORITY, A_GREP, A_LINES, A_BOOT, A_USER, A_MATCH, A_TIMEOUT };

// journalctl's arguments for q, from the script's (at their A_ positions; follow has no until), into
// S->scratch. A read gets --lines unless grep picks the last ones itself; a follow starts at q->start.
static void build_args(SabfState *S, Query *q, const Value *a, int line) {
    scratch_reset(S);
    q->nargs = 0;
    add(S, q, "journalctl", NULL);
    add(S, q, "--output=json", NULL);
    add(S, q, "--all", NULL);  // fields over 4 KB too, rather than null
    add(S, q, "--quiet", NULL);
    add(S, q, "--no-pager", NULL);
    if (q->user) add(S, q, "--user", NULL);
    unit_arg(S, q, a[A_UNIT], line);
    if (!q->follow || !q->start[0]) time_arg(S, q, "--since=", a[A_SINCE], line);
    if (!q->follow) time_arg(S, q, "--until=", a[A_UNTIL], line);
    int p = priority_arg(S, q->fname, a[A_PRIORITY], -1, line);
    if (p >= 0) {
        char text[4] = {(char)('0' + p), 0};
        add(S, q, "--priority=", text);
    }
    Value boot = a[A_BOOT];
    if (boot.type == VAL_BOOL) {
        if (boot.as.i) add(S, q, "--boot", NULL);
    } else if (boot.type == VAL_INT) {
        char text[32];
        snprintf(text, sizeof(text), "%lld", (long long)boot.as.i);
        add(S, q, "--boot=", text);
    } else if (boot.type == VAL_STRING) {
        ObjString *s = AS_STRING(boot);
        if (s->len != 32 || strspn(s->chars, "0123456789abcdef") != 32)
            sabf_raise(S, ERR_VALUE, line, "%s(): boot takes a boot ID (32 hex digits), not \"%.50s\"", q->fname, s->chars);
        add(S, q, "--boot=", s->chars);
    } else if (boot.type != VAL_NIL) {
        sabf_raise(S, ERR_TYPE, line, "%s(): boot takes true (this boot), an offset (-1: the one before) or a boot ID, not %s",
                   q->fname, value_type_to_string(boot.type));
    }
    if (q->follow) {
        add(S, q, "--follow", NULL);
        if (q->start[0]) add(S, q, q->start, NULL);
    } else if (q->lines >= 0 && !q->grep) {
        char text[32];
        snprintf(text, sizeof(text), "%d", q->lines);
        add(S, q, "--lines=", text);
    }
    match_arg(S, q, a[A_MATCH], line);
}

// The arguments in S->scratch as bytes (pushed), for the argv of jc_start
static Value push_args(SabfState *S) {
    ObjString *s = new_string(S, VAL_BYTES, S->scratch_len, S->scratch_len);
    memcpy(s->chars, S->scratch, S->scratch_len);
    Value v = obj_value(&s->obj, VAL_BYTES);
    push(S, v);
    return v;
}

static bool find_journalctl(SabfState *S, char *program) {
    const char *path = SAFE_PATH;
    if (!S->guard.restricted) {  // run() can run anything anyway, so env's PATH is fine
        Value key = make_string(S, "PATH", 4), v;
        path = dict_get(S, AS_DICT(S->env), key, &v) && v.type == VAL_STRING ? AS_STRING(v)->chars : NULL;
    }
    return find_program("journalctl", path, program);
}

// Starts journalctl with the nargs arguments in args (bytes, rooted); raises if it can't
static void jc_start(SabfState *S, const Query *q, Jc *j, const char *program, Value args, int line) {
    j->pid = 0;
    j->out = j->err = -1;
    j->buf = NULL;
    j->off = j->len = j->cap = j->errlen = 0;
    j->errtext[0] = '\0';
    j->argv = malloc(sizeof(char *) * (size_t)(q->nargs + 1));
    if (!j->argv) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    const char *p = AS_STRING(args)->chars;
    for (int i = 0; i < q->nargs; ++i, p += strlen(p) + 1) j->argv[i] = (char *)p;
    j->argv[q->nargs] = NULL;
    int pid = spawn_reader(S, program, j->argv, &j->out, &j->err, line);
    if (pid < 0) {
        int err = errno;
        free(j->argv);
        j->argv = NULL;
        sabf_raise(S, ERR_OS, line, "%s(): can't run %s: %s", q->fname, program, strerror(err));
    }
    j->pid = pid;
}

// ---- entries ----

// A field's raw value: binary data comes from journalctl as a list of byte values, and a field that's there
// more than once as a list of its values
static Value raw_value(SabfState *S, Value v) {
    if (v.type != VAL_LIST) return v;
    ObjList *l = AS_LIST(v);
    bool bytes = true;
    for (int i = 0; i < l->count && bytes; ++i)
        bytes = l->items[i].type == VAL_INT && l->items[i].as.i >= 0 && l->items[i].as.i <= 255;
    if (bytes) {
        ObjString *s = new_string(S, VAL_BYTES, (size_t)l->count, (size_t)l->count);
        for (int i = 0; i < l->count; ++i) s->chars[i] = (char)l->items[i].as.i;
        return obj_value(&s->obj, VAL_BYTES);
    }
    for (int i = 0; i < l->count; ++i) {
        Value item = raw_value(S, l->items[i]);  // l is rooted through the fields dict
        l->items[i] = item;
    }
    return v;
}

static bool field(SabfState *S, ObjDict *f, const char *name, Value *out) {
    return dict_get(S, f, make_string(S, name, strlen(name)), out);
}

// A field as text: bytes with bad UTF-8 replaced, the first of several; nil if it's not there
static Value text_field(SabfState *S, ObjDict *f, const char *const *names, int count) {
    Value v;
    for (int i = 0; i < count; ++i) {
        if (!field(S, f, names[i], &v)) continue;
        if (v.type == VAL_LIST && AS_LIST(v)->count > 0) v = AS_LIST(v)->items[0];
        if (v.type == VAL_STRING) return v;
        if (v.type == VAL_BYTES) return make_string(S, AS_STRING(v)->chars, AS_STRING(v)->len);
    }
    return make_nil();
}

static bool digits_value(Value v, long long *n) {
    if (v.type != VAL_STRING || AS_STRING(v)->len == 0) return false;
    char *end;
    errno = 0;
    *n = strtoll(AS_STRING(v)->chars, &end, 10);
    return *end == '\0' && errno == 0;
}

static Value int_field(SabfState *S, ObjDict *f, const char *const *names, int count) {
    Value v;
    long long n;
    for (int i = 0; i < count; ++i)
        if (field(S, f, names[i], &v) && digits_value(v, &n)) return make_int(n);
    return make_nil();
}

static void put(SabfState *S, ObjDict *d, const char *key, Value v, int line) {  // d rooted
    push(S, v);
    push(S, make_string(S, key, strlen(key)));
    dict_set(S, d, S->stack[S->sp - 1], S->stack[S->sp - 2], line);
    S->sp -= 2;
}

// One line of journalctl's JSON as an entry dict
static Value entry_dict(SabfState *S, const char *text, size_t n, int line) {
    static const char *const message[] = {"MESSAGE"}, *const priority[] = {"PRIORITY"},
                             *const unit[] = {"UNIT", "USER_UNIT", "_SYSTEMD_USER_UNIT", "_SYSTEMD_UNIT"},
                             *const ident[] = {"SYSLOG_IDENTIFIER", "_COMM"}, *const pid[] = {"_PID", "SYSLOG_PID"},
                             *const host[] = {"_HOSTNAME"}, *const boot[] = {"_BOOT_ID"};
    int base = S->sp;
    Value raw = json_parse_text(S, text, n, "journalctl", line);
    if (raw.type != VAL_DICT) sabf_raise(S, ERR_VALUE, line, "journalctl: expected an entry, not %s", value_type_to_string(raw.type));
    push(S, raw);
    ObjDict *f = AS_DICT(raw);
    for (int i = 0; i < f->used; ++i) {
        if (f->entries[i].key.type == VAL_UNDEF || f->entries[i].value.type != VAL_LIST) continue;
        Value v = raw_value(S, f->entries[i].value);
        f->entries[i].value = v;
    }
    push(S, new_dict(S));
    ObjDict *e = AS_DICT(S->stack[base + 1]);
    Value t = make_nil(), when;
    long long us;
    if (field(S, f, "__REALTIME_TIMESTAMP", &when) && digits_value(when, &us) && us >= 0)
        t = time_from_unix(S, us / 1000000, (us % 1000000) * 1000, line);
    put(S, e, "time", t, line);
    put(S, e, "message", text_field(S, f, message, 1), line);
    put(S, e, "priority", int_field(S, f, priority, 1), line);
    put(S, e, "unit", text_field(S, f, unit, 4), line);
    put(S, e, "ident", text_field(S, f, ident, 2), line);
    put(S, e, "pid", int_field(S, f, pid, 2), line);
    put(S, e, "host", text_field(S, f, host, 1), line);
    put(S, e, "boot", text_field(S, f, boot, 1), line);
    put(S, e, "fields", raw, line);
    Value result = S->stack[base + 1];
    S->sp = base;
    return result;
}

static bool grep_ok(SabfState *S, const Query *q, Value grep, Value entry, int line) {  // both rooted
    if (!q->grep) return true;
    Value message;
    if (!field(S, AS_DICT(entry), "message", &message) || message.type != VAL_STRING) return false;
    char name[40];
    snprintf(name, sizeof(name), "%s(): grep", q->fname);
    return re_found(S, name, grep, message, line);
}

static void SABF_NORETURN failed(SabfState *S, const Query *q, Jc *j, int status, int line) {
    if (status < 0) sabf_raise(S, ERR_COMMAND, line, "%s(): journalctl was killed", q->fname);
    // A user who may not read the journal ("No journal files were opened due to insufficient permissions.", or
    // "...: Permission denied") gets a PermissionError, as Python would raise for a file it can't open.
    const char *text = err_line(j);
    size_t n = strlen(text), d = sizeof("Permission denied") - 1;
    bool denied = strstr(text, "insufficient permissions") || (n >= d && !strcmp(text + n - d, "Permission denied"));
    sabf_raise(S, denied ? ERR_PERMISSION : ERR_COMMAND, line, "%s(): journalctl: %s", q->fname, text);
}

// Runs journalctl with the arguments in args (rooted) and appends the entries grep (rooted) lets through
// to out (rooted). last gets the last entry's cursor, if any.
static void scan(SabfState *S, const Query *q, const char *program, Value args, Value grep, ObjList *out,
                 char *last, size_t size, int line) {
    Jc *j = malloc(sizeof(Jc));
    if (!j) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    j->pid = 0;
    j->out = j->err = -1;
    j->buf = NULL;
    j->argv = NULL;
    jmp_buf on_error, *outer = S->error_jmp;
    int sp = S->sp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = sp;
        jc_stop(j);
        free(j);
        sabf_rethrow(S);
    }
    jc_start(S, q, j, program, args, line);
    char *text;
    size_t n;
    int r;
    while ((r = jc_line(j, 0, &text, &n)) == 1) {
        if (n == 0) continue;
        Value e = entry_dict(S, text, n, line);
        push(S, e);
        Value cursor;
        if (last && field(S, AS_DICT(e), "fields", &cursor) && field(S, AS_DICT(cursor), "__CURSOR", &cursor) &&
            cursor.type == VAL_STRING)
            snprintf(last, size, "%s", AS_STRING(cursor)->chars);
        if (grep_ok(S, q, grep, e, line)) list_append(S, out, e);
        pop(S, 1);
    }
    if (r < 0) sabf_raise(S, ERR_OS, line, "%s(): reading journalctl's output: %s", q->fname, strerror(errno));
    int status = jc_finish(j);
    S->error_jmp = outer;
    if (status != 0) {
        Jc copy = *j;
        free(j);
        failed(S, q, &copy, status, line);
    }
    free(j);
}

static void query_flags(SabfState *S, Query *q, const Value *a, int line) {
    if (a[A_USER].type != VAL_NIL && a[A_USER].type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "%s(): user takes true or false, not %s", q->fname, value_type_to_string(a[A_USER].type));
    q->user = a[A_USER].type == VAL_BOOL && a[A_USER].as.i;
    q->lines = -1;
    if (a[A_LINES].type != VAL_NIL) {
        if (!int_like(a[A_LINES]))
            sabf_raise(S, ERR_TYPE, line, "%s(): lines takes an int, not %s", q->fname, value_type_to_string(a[A_LINES].type));
        if (a[A_LINES].as.i < 0 || a[A_LINES].as.i > INT_MAX) sabf_raise(S, ERR_VALUE, line, "%s(): lines must be 0 or more", q->fname);
        q->lines = (int)a[A_LINES].as.i;
    }
    q->grep = a[A_GREP].type != VAL_NIL;
}

static void need_journalctl(SabfState *S, const Query *q, char *program, int line) {
    if (!find_journalctl(S, program))
        sabf_raise(S, ERR_OS, line, "%s(): there's no journalctl here (is systemd's journal installed?)", q->fname);
}

// journal.read(unit, since, until, priority, grep, lines, boot, user, match): entries, oldest first
static Value journal_read(SabfState *S, int argc, Value *args, int line) {
    Query q;
    memset(&q, 0, sizeof(q));
    q.fname = "journal.read";
    expect_argc(S, q.fname, argc, 0, 9, line);
    Value a[A_TIMEOUT + 1];
    for (int i = 0; i <= A_TIMEOUT; ++i) a[i] = i < argc && i < A_TIMEOUT ? args[i] : make_nil();
    query_flags(S, &q, a, line);
    int base = S->sp;
    push(S, q.grep ? re_pattern(S, q.follow ? "journal.follow(): grep" : "journal.read(): grep", a[A_GREP], line) : make_nil());
    build_args(S, &q, a, line);
    Value argv = push_args(S);
    guard_sys(S, "journal", "read the journal", line);
    char program[PATH_MAX];
    need_journalctl(S, &q, program, line);
    push(S, new_list(S, 0));
    ObjList *out = AS_LIST(S->stack[base + 2]);
    scan(S, &q, program, argv, S->stack[base], out, NULL, 0, line);
    if (q.lines >= 0 && out->count > q.lines) {  // with grep: the last lines of what it let through
        memmove(out->items, out->items + (out->count - q.lines), sizeof(Value) * (size_t)q.lines);
        out->count = q.lines;
    }
    Value result = S->stack[base + 2];
    S->sp = base;
    return result;
}

// ---- journal.follow ----

static Value next_entry(SabfState *S, ObjStream *s, double until, int line) {
    Jc *j = s->data;
    Query q;
    memset(&q, 0, sizeof(q));
    q.fname = "journal.follow";
    q.follow = true;
    q.grep = s->keep.type != VAL_NIL;
    for (;;) {
        char *text;
        size_t n;
        int r = jc_line(j, until, &text, &n);
        s->fd2 = j->err;  // closed when journalctl is done
        if (r == -1) return make_undef();
        if (r == -2) sabf_raise(S, ERR_OS, line, "journal.follow(): reading journalctl's output: %s", strerror(errno));
        if (r == 0) {
            int status = jc_finish(j);
            if (status != 0) failed(S, &q, j, status, line);
            return make_nil();
        }
        if (n == 0) continue;
        Value e = entry_dict(S, text, n, line);
        push(S, e);
        bool ok = grep_ok(S, &q, s->keep, e, line);
        pop(S, 1);
        if (ok) return e;
    }
}

static void close_follow(ObjStream *s) {
    Jc *j = s->data;
    if (j) {
        jc_stop(j);
        free(j);
    }
    s->data = NULL;
}

// journal.follow(unit, since, priority, grep, lines, boot, user, match, timeout): a stream of entries as
// they come (after the ones since= or lines= ask for), ending after timeout seconds without one
static Value journal_follow(SabfState *S, int argc, Value *args, int line) {
    Query q;
    memset(&q, 0, sizeof(q));
    q.fname = "journal.follow";
    q.follow = true;
    expect_argc(S, q.fname, argc, 0, 9, line);
    // the parameters, at their A_ positions (follow has no until)
    Value a[A_TIMEOUT + 1];
    Value none = make_nil();
    a[A_UNIT] = argc > 0 ? args[0] : none;
    a[A_SINCE] = argc > 1 ? args[1] : none;
    a[A_UNTIL] = none;
    for (int i = A_PRIORITY; i <= A_TIMEOUT; ++i) a[i] = argc > i - 1 ? args[i - 1] : none;
    query_flags(S, &q, a, line);
    double idle = 0;
    if (a[A_TIMEOUT].type != VAL_NIL) {
        if (a[A_TIMEOUT].type == VAL_BOOL || !is_number(a[A_TIMEOUT]))
            sabf_raise(S, ERR_TYPE, line, "journal.follow(): timeout takes seconds (timeout=10m), not %s",
                       value_type_to_string(a[A_TIMEOUT].type));
        idle = as_float(a[A_TIMEOUT]);
        if (!(idle > 0 && idle <= 1e9)) sabf_raise(S, ERR_VALUE, line, "journal.follow(): timeout must be more than 0");
    }
    int base = S->sp;
    push(S, q.grep ? re_pattern(S, q.follow ? "journal.follow(): grep" : "journal.read(): grep", a[A_GREP], line) : make_nil());
    build_args(S, &q, a, line);  // checks every argument before anything runs
    guard_sys(S, "journal", "read the journal", line);
    char program[PATH_MAX];
    need_journalctl(S, &q, program, line);
    // Where following starts is fixed now, not when journalctl gets going: with lines=, a read of what's
    // there finds the first of the last `lines` entries (that grep lets through) and following starts at it,
    // or after the last one read; else at since=, or at this moment.
    double began = realtime();
    if (q.lines > 0) {
        q.follow = false;
        build_args(S, &q, a, line);
        Value argv = push_args(S);
        push(S, new_list(S, 0));
        ObjList *found = AS_LIST(S->stack[S->sp - 1]);
        char last[sizeof(q.start) - 20] = "";
        scan(S, &q, program, argv, S->stack[base], found, last, sizeof(last), line);
        Value cursor;
        if (found->count > 0 && field(S, AS_DICT(found->items[found->count > q.lines ? found->count - q.lines : 0]), "fields", &cursor) &&
            field(S, AS_DICT(cursor), "__CURSOR", &cursor) && cursor.type == VAL_STRING && AS_STRING(cursor)->len < sizeof(last))
            snprintf(q.start, sizeof(q.start), "--cursor=%s", AS_STRING(cursor)->chars);
        else if (last[0])
            snprintf(q.start, sizeof(q.start), "--after-cursor=%s", last);
        else if (a[A_SINCE].type == VAL_NIL)
            snprintf(q.start, sizeof(q.start), "--since=@%.6f", began);
        q.follow = true;
        S->sp = base + 1;
    } else if (a[A_SINCE].type == VAL_NIL) {
        snprintf(q.start, sizeof(q.start), "--since=@%.6f", began);
    }
    build_args(S, &q, a, line);
    Value argv = push_args(S);
    ObjStream *s = new_stream(S, "journal.follow");
    Value v = obj_value(&s->obj, VAL_STREAM);
    push(S, v);
    s->keep = S->stack[base];
    s->idle = idle;
    s->next = next_entry;
    s->close = close_follow;
    Jc *j = malloc(sizeof(Jc));
    if (!j) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    j->pid = 0;
    j->out = j->err = -1;
    j->buf = NULL;
    j->argv = NULL;
    s->data = j;
    jc_start(S, &q, j, program, argv, line);  // on an error the stream closes when collected
    s->fd = j->out;
    s->fd2 = j->err;
    s->num = j->pid;
    S->sp = base;
    return v;
}

// ---- journal.send ----

static void add_field(SabfState *S, const char *name, const char *v, size_t len) {
    scratch_append(S, name, strlen(name));
    if (memchr(v, '\n', len)) {  // NAME\n, the length as 64-bit little endian, the data, \n
        char le[8];
        for (int i = 0; i < 8; ++i) le[i] = (char)(((uint64_t)len >> (8 * i)) & 0xff);
        scratch_append(S, "\n", 1);
        scratch_append(S, le, 8);
    } else {
        scratch_append(S, "=", 1);
    }
    scratch_append(S, v, len);
    scratch_append(S, "\n", 1);
}

static void send_value(SabfState *S, const char *name, Value v, int line) {
    char text[64];
    if (v.type == VAL_STRING || v.type == VAL_BYTES) {
        add_field(S, name, AS_STRING(v)->chars, AS_STRING(v)->len);
        return;
    }
    if (v.type == VAL_BOOL) snprintf(text, sizeof(text), "%s", v.as.i ? "true" : "false");
    else if (v.type == VAL_INT) snprintf(text, sizeof(text), "%lld", (long long)v.as.i);
    else if (v.type == VAL_FLOAT) format_float(v.as.f, text, sizeof(text));
    else
        sabf_raise(S, ERR_TYPE, line, "journal.send(): fields[\"%s\"] must be a string, bytes, a number or a list of them, not %s",
                   name, value_type_to_string(v.type));
    add_field(S, name, text, strlen(text));
}

// The entry in S->scratch, through a sealed memfd: for one too big for a datagram
static int send_memfd(int fd, const struct sockaddr_un *a, const char *data, size_t len) {
    int m = memfd_create("journal-data", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (m < 0) return errno;
    for (size_t done = 0; done < len;) {
        ssize_t n = write(m, data + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            int err = n < 0 ? errno : EIO;
            close(m);
            return err;
        }
        done += (size_t)n;
    }
    if (fcntl(m, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) < 0) {
        int err = errno;
        close(m);
        return err;
    }
    union {
        struct cmsghdr h;
        char           space[CMSG_SPACE(sizeof(int))];
    } control;
    memset(&control, 0, sizeof(control));
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_name = (void *)a;
    mh.msg_namelen = sizeof(*a);
    mh.msg_control = &control;
    mh.msg_controllen = sizeof(control);
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &m, sizeof(int));
    int err = sendmsg(fd, &mh, MSG_NOSIGNAL) < 0 ? errno : 0;
    close(m);
    return err;
}

// journal.send(message, priority="info", fields=nil)
static Value journal_send(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "journal.send", argc, 1, 3, line);
    Value message = args[0], fields = argc > 2 ? args[2] : make_nil();
    if (message.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "journal.send() takes the message as a string, not %s", value_type_to_string(message.type));
    int priority = priority_arg(S, "journal.send", argc > 1 ? args[1] : make_nil(), 6, line);
    if (fields.type != VAL_NIL && fields.type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "journal.send(): fields takes a dict ({\"ORDER_ID\": 42}), not %s",
                   value_type_to_string(fields.type));
    bool ident = false;
    ObjDict *d = fields.type == VAL_DICT ? AS_DICT(fields) : NULL;
    for (int i = 0; d && i < d->used; ++i) {
        Value k = d->entries[i].key;
        if (k.type == VAL_UNDEF) continue;
        if (k.type != VAL_STRING || !field_name(AS_STRING(k)->chars, AS_STRING(k)->len, true))
            sabf_raise(S, ERR_VALUE, line, "journal.send(): field names are capital letters, digits and _, not starting "
                       "with _ or a digit");
        const char *name = AS_STRING(k)->chars;
        if (strcmp(name, "MESSAGE") == 0 || strcmp(name, "PRIORITY") == 0)
            sabf_raise(S, ERR_VALUE, line, "journal.send(): give %s as an argument, not in fields", name[0] == 'M' ? "the message" : "priority");
        if (strcmp(name, "SYSLOG_IDENTIFIER") == 0) ident = true;
    }
    scratch_reset(S);
    add_field(S, "MESSAGE", AS_STRING(message)->chars, AS_STRING(message)->len);
    char level[2] = {(char)('0' + priority), 0};
    add_field(S, "PRIORITY", level, 1);
    if (!ident) {  // the script's name, as a program logging through syslog() gives its own
        const char *script = S->guard.script ? S->guard.script : "sabf";
        const char *slash = strrchr(script, '/');
        if (slash && slash[1]) script = slash + 1;
        add_field(S, "SYSLOG_IDENTIFIER", script, strlen(script));
    }
    for (int i = 0; d && i < d->used; ++i) {
        DictEntry *e = &d->entries[i];
        if (e->key.type == VAL_UNDEF) continue;
        const char *name = AS_STRING(e->key)->chars;
        if (IS_SEQ(e->value)) {  // the field more than once
            ObjList *l = AS_LIST(e->value);
            for (int k = 0; k < l->count; ++k) send_value(S, name, l->items[k], line);
        } else {
            send_value(S, name, e->value, line);
        }
    }
    guard_sys(S, "journal", "write to the journal", line);  // after the arguments: they're all checked by now
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    memcpy(a.sun_path, SOCKET_PATH, sizeof(SOCKET_PATH));
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) sabf_raise(S, ERR_OS, line, "journal.send(): can't open a socket: %s", strerror(errno));
    int err = 0;
    if (sendto(fd, S->scratch, S->scratch_len, MSG_NOSIGNAL, (const struct sockaddr *)(const void *)&a, sizeof(a)) < 0) {
        err = errno;
        if (err == EMSGSIZE || err == ENOBUFS) err = send_memfd(fd, &a, S->scratch, S->scratch_len);
    }
    close(fd);
    if (err == ENOENT || err == ECONNREFUSED || err == ENOTDIR)
        sabf_raise(S, ERR_OS, line, "journal.send(): journald isn't running here (there's no %s)", SOCKET_PATH);
    if (err == EACCES || err == EPERM)
        sabf_raise(S, ERR_PERMISSION, line, "journal.send(): can't write to %s: %s", SOCKET_PATH, strerror(err));
    if (err) sabf_raise(S, ERR_OS, line, "journal.send(): %s", strerror(err));
    return make_nil();
}

// ---- for systemd.c ----

// The latest messages of unit since `since` (realtime seconds), for a failed job's error: a list of up to n
// message texts, oldest first, or nil when the journal can't be read here (not allowed, no journalctl, an
// error). own gets the last message the unit's own processes logged ("" if none). Never raises.
Value journal_tail(SabfState *S, const char *unit, bool user, double since, int n, char *own, size_t size, int line) {
    own[0] = '\0';
    char program[PATH_MAX];
    if (!guard_sys_allowed(S, "journal") || !find_journalctl(S, program)) return make_nil();
    int base = S->sp;
    bool pending = S->guard.pending;  // the systemd change's audit record waits for its own error
    S->guard.pending = false;
    jmp_buf on_error, *outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = base;
        S->guard.pending = pending;
        return make_nil();
    }
    Query q;
    memset(&q, 0, sizeof(q));
    q.fname = "journal";
    q.user = user;
    q.lines = n;
    Value a[A_TIMEOUT + 1];
    for (int i = 0; i <= A_TIMEOUT; ++i) a[i] = make_nil();
    build_args(S, &q, a, line);
    add(S, &q, user ? "--user-unit=" : "--unit=", unit);
    char text[64];
    snprintf(text, sizeof(text), "@%.6f", since);
    add(S, &q, "--since=", text);
    Value argv = push_args(S);
    push(S, new_list(S, 0));
    ObjList *found = AS_LIST(S->stack[base + 1]);
    scan(S, &q, program, argv, make_nil(), found, NULL, 0, line);
    push(S, new_list(S, found->count));
    ObjList *messages = AS_LIST(S->stack[base + 2]);
    for (int i = 0; i < found->count; ++i) {
        ObjDict *e = AS_DICT(found->items[i]);
        Value m, f, who;
        if (!field(S, e, "message", &m) || m.type != VAL_STRING) continue;
        list_append(S, messages, m);
        if (field(S, e, "fields", &f) && field(S, AS_DICT(f), user ? "_SYSTEMD_USER_UNIT" : "_SYSTEMD_UNIT", &who) &&
            who.type == VAL_STRING && strcmp(AS_STRING(who)->chars, unit) == 0) {
            // its first line, cut at a character boundary
            const char *s = AS_STRING(m)->chars;
            size_t len = strcspn(s, "\n");
            if (len > 200) {
                len = 200;
                while (len && ((unsigned char)s[len] & 0xc0) == 0x80) len--;
            }
            snprintf(own, size, "%.*s", (int)len, s);
        }
    }
    Value result = S->stack[base + 2];
    S->error_jmp = outer;
    S->guard.pending = pending;
    S->sp = base;
    return result;
}

void define_journal(SabfState *S) {
    static const char *const read_params[] = {"unit", "since", "until", "priority", "grep", "lines", "boot", "user", "match"};
    static const char *const follow_params[] = {"unit", "since", "priority", "grep", "lines", "boot", "user", "match", "timeout"};
    static const char *const send_params[] = {"message", "priority", "fields"};
    static const BuiltinSpec specs[] = {
        {"read", journal_read, read_params, 9, false},
        {"follow", journal_follow, follow_params, 9, false},
        {"send", journal_send, send_params, 3, false},
    };
    define_namespace(S, "journal", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}
