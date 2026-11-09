// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The systemd namespace: units read and changed over D-Bus (dbus.c), without systemctl. systemd.unit(name)
// and systemd.units(...) read; start stop restart reload try_restart reload_or_restart enqueue a job and
// wait for it, raising CommandError if it fails; enable disable mask unmask change unit files and then
// reload systemd's configuration, as systemctl does. Changes are idempotent: each returns whether it
// changed anything (start on a running unit is false). user=true talks to the user's own manager. Names
// without a type get ".service", as with systemctl. In allow-list mode reading needs --allow-sys=systemd
// and changing --allow-systemd=unit (daemon_reload: --allow-systemd without a list).

#define _XOPEN_SOURCE 700

#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include "lang.h"
#include "dbus.h"

#define UNIT_MAX   256   // a unit name and its NUL
#define LIST_MAX   32    // patterns or states in systemd.units()
#define PATH_MAX_  1024  // an object path
#define MANAGER    "org.freedesktop.systemd1.Manager"
#define UNIT_IFACE "org.freedesktop.systemd1.Unit"
#define PROPS      "org.freedesktop.DBus.Properties"
#define ROOT       "/org/freedesktop/systemd1"

static const char *const types[] = {"service", "socket", "target", "device", "mount", "automount",
                                    "swap", "timer", "path", "slice", "scope"};
static const char *const ifaces[] = {"Service", "Socket", "Target", "Device", "Mount", "Automount",
                                     "Swap", "Timer", "Path", "Slice", "Scope"};
#define TYPES ((int)(sizeof(types) / sizeof(types[0])))
enum { T_SERVICE, T_SOCKET, T_TARGET, T_DEVICE, T_MOUNT, T_AUTOMOUNT, T_SWAP, T_TIMER, T_PATH, T_SLICE, T_SCOPE };

enum { UNIT, UNITS, START, STOP, RESTART, RELOAD, TRY_RESTART, RELOAD_OR_RESTART, ENABLE, DISABLE, MASK, UNMASK,
       DAEMON_RELOAD };
static const char *const job_methods[] = {[START] = "StartUnit", [STOP] = "StopUnit", [RESTART] = "RestartUnit",
                                          [RELOAD] = "ReloadUnit", [TRY_RESTART] = "TryRestartUnit",
                                          [RELOAD_OR_RESTART] = "ReloadOrRestartUnit"};
static const char *const verbs[] = {[START] = "starting", [STOP] = "stopping", [RESTART] = "restarting",
                                    [RELOAD] = "reloading", [TRY_RESTART] = "restarting",
                                    [RELOAD_OR_RESTART] = "reloading or restarting"};

typedef struct {
    const char *fname;
    int         op;
    bool        user, now;
    char        unit[UNIT_MAX];
    int         npatterns, nstates;
    char        patterns[LIST_MAX][UNIT_MAX];
    char        states[LIST_MAX][64];
    void       *rows;     // malloc'd while systemd.units() sorts its rows
    double      started;  // when the job was asked for (realtime seconds), for its journal lines
} Sd;

typedef Value (*Body)(SabfState *S, Bus *b, Sd *d, int line);

// ---- unit names ----

static int type_of(const char *name) {
    const char *dot = strrchr(name, '.');
    for (int i = 0; dot && i < TYPES; ++i)
        if (strcmp(dot + 1, types[i]) == 0) return i;
    return -1;
}

// name as systemd takes it into out (UNIT_MAX bytes): ".service" added unless it has a type (or, with glob,
// is a pattern). Returns NULL, or what's wrong with it.
const char *systemd_unit_name(const char *name, bool glob, char *out) {
    size_t n = strlen(name);
    bool pattern = false;
    if (n == 0) return "an empty unit name";
    for (const char *p = name; *p; ++p) {
        if (glob && strchr("*?[]", *p)) pattern = true;
        else if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
                   strchr(":-_.\\@", *p)))
            return "a unit name has only letters, digits and : - _ . \\ @";
    }
    if (name[0] == '.' || name[0] == '@') return "a unit name can't start with . or @";
    bool typed = type_of(name) >= 0 || pattern;
    if (n + (typed ? 0 : 8) >= UNIT_MAX) return "a unit name has at most 255 characters";
    memcpy(out, name, n);
    memcpy(out + n, typed ? "" : ".service", typed ? 1 : 9);
    return NULL;
}

static void unit_arg(SabfState *S, Sd *d, Value v, int line) {
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() takes a unit name, not %s", d->fname, value_type_to_string(v.type));
    const char *bad = systemd_unit_name(c_text(S, v, d->fname, "unit", line), false, d->unit);
    if (bad) sabf_raise(S, ERR_VALUE, line, "%s(): \"%.100s\": %s", d->fname, AS_STRING(v)->chars, bad);
}

static bool flag_arg(SabfState *S, const Sd *d, const char *name, Value v, int line) {
    if (v.type == VAL_NIL) return false;
    if (v.type != VAL_BOOL) sabf_raise(S, ERR_TYPE, line, "%s(): %s must be true or false", d->fname, name);
    return v.as.i != 0;
}

static void init_sd(Sd *d, const char *fname, int op) {
    memset(d, 0, sizeof(*d));
    d->fname = fname;
    d->op = op;
}

// ---- talking to systemd ----

static void SABF_NORETURN io_fail(SabfState *S, const Sd *d, int err, int line) {
    if (err == ETIMEDOUT) sabf_raise(S, ERR_TIMEOUT, line, "%s(): systemd didn't answer", d->fname);
    if (err == EPROTO) sabf_raise(S, ERR_OS, line, "%s(): unexpected message from systemd", d->fname);
    sabf_raise(S, ERR_OS, line, "%s(): talking to systemd: %s", d->fname, strerror(err));
}

static void SABF_NORETURN reply_fail(SabfState *S, const Sd *d, const DbusReply *r, int line) {
    const char *text = *r->message ? r->message : r->error;
    if (strcmp(r->error, "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired") == 0 ||
        (strcmp(r->error, "org.freedesktop.DBus.Error.AccessDenied") == 0 && strstr(text, "interactive")))
        sabf_raise(S, ERR_PERMISSION, line, "%s(): permission denied: this needs root (or a polkit rule allowing it)",
                   d->fname);
    ErrorKind kind = strcmp(r->error, "org.freedesktop.DBus.Error.AccessDenied") == 0 ? ERR_PERMISSION : ERR_COMMAND;
    if (*d->unit && !strstr(text, d->unit)) sabf_raise(S, kind, line, "%s(): %s: %.300s", d->fname, d->unit, text);
    sabf_raise(S, kind, line, "%s(): %.300s", d->fname, text);
}

static void check(SabfState *S, const Sd *d, int err, const DbusReply *r, const char *sig, int line) {
    if (err) io_fail(S, d, err, line);
    if (r->error) reply_fail(S, d, r, line);
    if (strcmp(r->sig, sig) != 0) io_fail(S, d, EPROTO, line);
}

static void read_check(SabfState *S, const Sd *d, const DbusRd *r, int line) {
    if (r->bad) io_fail(S, d, EPROTO, line);
}

static Value with_bus(SabfState *S, Sd *d, Body body, int line) {
    struct stat st;
    if (!d->user && stat("/run/systemd/system", &st) != 0)
        sabf_raise(S, ERR_OS, line, "%s(): systemd isn't running here (there's no /run/systemd/system)", d->fname);
    Bus *b = NULL;
    char where[200];
    int err = bus_open(&b, d->user, where, sizeof(where));
    if (err == EACCES || err == EPERM)
        sabf_raise(S, ERR_PERMISSION, line, "%s(): can't connect to %s: %s", d->fname, where, strerror(err));
    if (err)
        sabf_raise(S, ERR_OS, line, "%s(): can't connect to the %s manager (%s): %s", d->fname,
                   d->user ? "user's" : "system", where, strerror(err));
    jmp_buf on_error, *outer = S->error_jmp;
    int sp = S->sp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = sp;
        bus_free(b);
        free(d->rows);
        sabf_rethrow(S);
    }
    Value result = body(S, b, d, line);
    S->error_jmp = outer;
    bus_free(b);
    free(d->rows);
    d->rows = NULL;
    return result;
}

// The object path of d->unit (loading it if it isn't), in path
static void unit_path(SabfState *S, Bus *b, const Sd *d, char *path, int line) {
    DbusReply r;
    const char *p;
    check(S, d, bus_call(b, ROOT, MANAGER, "LoadUnit", &r, "s", d->unit), &r, "o", line);
    if (!rd_str(&r.body, &p)) io_fail(S, d, EPROTO, line);
    snprintf(path, PATH_MAX_, "%s", p);
}

// Property name of interface iface ("Unit", "Service", ...): positions r after the variant's signature and
// returns it, or NULL if systemd has no such property
static const char *get(SabfState *S, Bus *b, const Sd *d, const char *path, const char *iface, const char *name,
                       DbusReply *r, int line) {
    char full[64];
    const char *sig;
    snprintf(full, sizeof(full), "org.freedesktop.systemd1.%s", iface);
    int err = bus_call(b, path, PROPS, "Get", r, "ss", full, name);
    if (err) io_fail(S, d, err, line);
    if (r->error) return NULL;
    if (strcmp(r->sig, "v") != 0 || !rd_variant(&r->body, &sig)) io_fail(S, d, EPROTO, line);
    return sig;
}

static bool get_text(SabfState *S, Bus *b, const Sd *d, const char *path, const char *iface, const char *name,
                     char *out, size_t size, int line) {
    DbusReply r;
    const char *sig = get(S, b, d, path, iface, name, &r, line), *s;
    if (!sig || strcmp(sig, "s") != 0) return false;
    if (!rd_str(&r.body, &s)) io_fail(S, d, EPROTO, line);
    snprintf(out, size, "%s", s);
    return true;
}

// ---- building values ----

static void put(SabfState *S, int slot, const char *key, int line) {  // dict[key] = top of stack, popped
    push(S, make_string(S, key, strlen(key)));
    dict_set(S, AS_DICT(S->stack[slot]), S->stack[S->sp - 1], S->stack[S->sp - 2], line);
    pop(S, 2);
}

static Value text_or_nil(SabfState *S, const char *s) {
    return s && *s ? make_string(S, s, strlen(s)) : make_nil();
}

// ---- reading ----

enum { P_NAME, P_DESCRIPTION, P_LOAD, P_ACTIVE, P_SUB, P_ENABLED, P_SINCE, P_PATH, P_RESULT, P_PID, P_RESTARTS,
       P_MEMORY, P_COUNT };
static const char *const keys[P_COUNT] = {"name", "description", "load", "active", "sub", "enabled", "since", "path",
                                          "result", "pid", "restarts", "memory"};
static const char *const unit_props[] = {"Id", "Description", "LoadState", "ActiveState", "SubState",
                                         "UnitFileState", "StateChangeTimestamp", "FragmentPath"};

static Value body_unit(SabfState *S, Bus *b, Sd *d, int line) {
    char path[PATH_MAX_];
    unit_path(S, b, d, path, line);
    DbusReply r;
    check(S, d, bus_call(b, path, PROPS, "GetAll", &r, "s", UNIT_IFACE), &r, "a{sv}", line);
    int base = S->sp;
    for (int k = 0; k < P_COUNT; ++k) push(S, make_nil());
    bool found = true;
    size_t end;
    if (!rd_array(&r.body, '{', &end)) io_fail(S, d, EPROTO, line);
    while (r.body.pos < end) {  // nothing here allocates on the bus: the reply stays valid
        const char *name, *sig;
        if (!rd_struct(&r.body) || !rd_str(&r.body, &name) || !rd_variant(&r.body, &sig)) break;
        int k = 0;
        while (k <= P_PATH && strcmp(unit_props[k], name) != 0) k++;
        if (k == P_SINCE && strcmp(sig, "t") == 0) {
            uint64_t usec;
            if (rd_u64(&r.body, &usec) && usec)
                S->stack[base + k] = time_from_unix(S, (int64_t)(usec / 1000000), (int64_t)(usec % 1000000) * 1000, line);
        } else if (k <= P_PATH && strcmp(sig, "s") == 0) {
            const char *s;
            if (!rd_str(&r.body, &s)) break;
            S->stack[base + k] = text_or_nil(S, s);
            if (k == P_LOAD && strcmp(s, "not-found") == 0) found = false;
        } else {
            rd_skip(&r.body, &sig);
        }
    }
    read_check(S, d, &r.body, line);
    if (!found) {
        S->sp = base;
        return make_nil();
    }
    int type = S->stack[base + P_NAME].type == VAL_STRING ? type_of(AS_STRING(S->stack[base + P_NAME])->chars) : -1;
    if (type >= 0 && type != T_TARGET && type != T_DEVICE && type != T_SLICE) {
        char text[64];
        if (get_text(S, b, d, path, ifaces[type], "Result", text, sizeof(text), line))
            S->stack[base + P_RESULT] = text_or_nil(S, text);
    }
    if (type == T_SERVICE) {
        const char *sig;
        uint32_t u;
        if ((sig = get(S, b, d, path, "Service", "MainPID", &r, line)) && strcmp(sig, "u") == 0 && rd_u32(&r.body, &u) && u)
            S->stack[base + P_PID] = make_int(u);
        if ((sig = get(S, b, d, path, "Service", "NRestarts", &r, line)) && strcmp(sig, "u") == 0 && rd_u32(&r.body, &u))
            S->stack[base + P_RESTARTS] = make_int(u);
    }
    if (type == T_SERVICE || type == T_SOCKET || type == T_MOUNT || type == T_SWAP || type == T_SLICE ||
        type == T_SCOPE) {
        const char *sig = get(S, b, d, path, ifaces[type], "MemoryCurrent", &r, line);
        uint64_t t;
        if (sig && strcmp(sig, "t") == 0 && rd_u64(&r.body, &t) && t != UINT64_MAX && t <= INT64_MAX)
            S->stack[base + P_MEMORY] = make_int((int64_t)t);
    }
    push(S, new_dict(S));
    for (int k = 0; k < P_COUNT; ++k) {
        push(S, S->stack[base + k]);
        put(S, base + P_COUNT, keys[k], line);
    }
    Value result = S->stack[S->sp - 1];
    S->sp = base;
    return result;
}

typedef struct {
    const char *name, *description, *load, *active, *sub;
} Row;

static int row_cmp(const void *a, const void *b) {
    return strcmp(((const Row *)a)->name, ((const Row *)b)->name);
}

static Value body_units(SabfState *S, Bus *b, Sd *d, int line) {
    const char *states[LIST_MAX], *patterns[LIST_MAX];
    for (int i = 0; i < d->nstates; ++i) states[i] = d->states[i];
    for (int i = 0; i < d->npatterns; ++i) patterns[i] = d->patterns[i];
    DbusReply r;
    check(S, d, bus_call(b, ROOT, MANAGER, "ListUnitsByPatterns", &r, "asas", states, d->nstates, patterns,
                         d->npatterns), &r, "a(ssssssouso)", line);
    size_t end, n = 0, cap = 0;
    if (!rd_array(&r.body, '(', &end)) io_fail(S, d, EPROTO, line);
    while (r.body.pos < end) {
        Row row;
        const char *skipped = "souso";
        if (!rd_struct(&r.body) || !rd_str(&r.body, &row.name) || !rd_str(&r.body, &row.description) ||
            !rd_str(&r.body, &row.load) || !rd_str(&r.body, &row.active) || !rd_str(&r.body, &row.sub))
            break;
        while (*skipped && rd_skip(&r.body, &skipped)) {}
        if (r.body.bad) break;
        if (n == cap) {
            cap = cap ? cap * 2 : 64;
            Row *more = realloc(d->rows, cap * sizeof(Row));
            if (!more) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
            d->rows = more;
        }
        ((Row *)d->rows)[n++] = row;
    }
    read_check(S, d, &r.body, line);
    Row *rows = d->rows;
    if (n > 1) qsort(rows, n, sizeof(Row), row_cmp);
    if (n > INT32_MAX / 2) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    Value list = new_list(S, (int)n);
    push(S, list);
    int slot = S->sp;
    for (size_t i = 0; i < n; ++i) {
        push(S, new_dict(S));
        const char *values[] = {rows[i].name, rows[i].description, rows[i].load, rows[i].active, rows[i].sub};
        for (int k = 0; k < 5; ++k) {
            push(S, text_or_nil(S, values[k]));
            put(S, slot, keys[k], line);
        }
        list_append(S, AS_LIST(list), S->stack[slot]);
        pop(S, 1);
    }
    pop(S, 1);
    return list;
}

// ---- changing ----

static void SABF_NORETURN raise_details(SabfState *S, Value details, ErrorKind kind, int line, const char *fmt, ...)
    SABF_PRINTF(5, 6);
static void SABF_NORETURN raise_details(SabfState *S, Value details, ErrorKind kind, int line, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    sabf_raise_details(S, details, kind, line, fmt, args);
}

// CommandError for a job that didn't finish as "done": e.unit, e.job (the job's result: failed, timeout,
// dependency, canceled, ...) and e.result (the unit's own: exit-code, signal, core-dump, ...; nil if none)
static void SABF_NORETURN job_failed(SabfState *S, Bus *b, const Sd *d, const char *path, const char *job, int line) {
    static const char *const names[] = {"unit", "job", "result", "journal"};
    char result[64] = "", own[256];
    int type = type_of(d->unit);
    if (strcmp(job, "failed") == 0 && type >= 0 && type != T_TARGET && type != T_DEVICE && type != T_SLICE)
        get_text(S, b, d, path, ifaces[type], "Result", result, sizeof(result), line);
    int base = S->sp;
    push(S, make_string(S, d->unit, strlen(d->unit)));
    push(S, make_string(S, job, strlen(job)));
    push(S, text_or_nil(S, result));
    push(S, journal_tail(S, d->unit, d->user, d->started, 10, own, sizeof(own), line));
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * 4, VAL_NAMESPACE);
    ns->name = "systemd";
    ns->count = 4;
    ns->extra = 0;
    ns->names = (const char **)names;
    for (int i = 0; i < 4; ++i) ns->values[i] = S->stack[base + i];
    S->sp = base;
    Value details;
    details.type = VAL_NAMESPACE;
    details.as.obj = &ns->obj;
    const char *why = strcmp(job, "failed") == 0     ? (*result ? result : "failed")
                      : strcmp(job, "dependency") == 0 ? "a dependency failed"
                      : strcmp(job, "timeout") == 0    ? "timed out"
                      : strcmp(job, "canceled") == 0   ? "the job was canceled"
                      : strcmp(job, "invalid") == 0    ? (d->op == RELOAD ? "it isn't active" : "not possible in its state")
                                                       : job;
    if (own[0])  // what the unit itself said last usually says why
        raise_details(S, details, ERR_COMMAND, line, "%s(): %s %s failed: %s (last log: %s)", d->fname, verbs[d->op],
                      d->unit, why, own);
    raise_details(S, details, ERR_COMMAND, line, "%s(): %s %s failed: %s", d->fname, verbs[d->op], d->unit, why);
}

static bool is(const char *s, const char *a, const char *b, const char *c) {
    return strcmp(s, a) == 0 || (b && strcmp(s, b) == 0) || (c && strcmp(s, c) == 0);
}

// Whether job op would change anything, from the unit's state; raises if the unit doesn't exist
static bool job_needed(SabfState *S, Bus *b, const Sd *d, int op, const char *path, int line) {
    char load[32] = "", active[32] = "";
    get_text(S, b, d, path, "Unit", "LoadState", load, sizeof(load), line);
    get_text(S, b, d, path, "Unit", "ActiveState", active, sizeof(active), line);
    if (strcmp(load, "not-found") == 0 && !is(active, "active", "reloading", "deactivating"))
        sabf_raise(S, ERR_COMMAND, line, "%s(): Unit %s not found.", d->fname, d->unit);
    if (op == START) return !is(active, "active", "reloading", "refreshing");
    if (op == STOP || op == TRY_RESTART) return !is(active, "inactive", "failed", NULL);
    return true;
}

// Enqueues job op for d->unit and waits for it
static void run_job(SabfState *S, Bus *b, Sd *d, int op, const char *path, int line) {
    DbusReply r;
    int err = bus_subscribe(b);
    if (err) io_fail(S, d, err, line);
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    d->started = (double)now.tv_sec + now.tv_nsec / 1e9;
    check(S, d, bus_call(b, ROOT, MANAGER, job_methods[op], &r, "ss", d->unit, "replace"), &r, "o", line);
    const char *p;
    char job[PATH_MAX_], result[32];
    if (!rd_str(&r.body, &p)) io_fail(S, d, EPROTO, line);
    snprintf(job, sizeof(job), "%s", p);
    if ((err = bus_wait_job(b, job, result, sizeof(result)))) io_fail(S, d, err, line);
    if (!is(result, "done", "skipped", NULL)) {
        d->op = op;  // for the message: enable(now=true) failing to start says "starting"
        job_failed(S, b, d, path, result, line);
    }
}

static Value unchanged(SabfState *S) {
    audit_arg(S, "unchanged", 9);
    if (!dry_run_skip(S)) audit_end(S, AUDIT_NO_CODE);
    return make_bool(false);
}

static Value body_job(SabfState *S, Bus *b, Sd *d, int line) {
    char path[PATH_MAX_];
    unit_path(S, b, d, path, line);
    if (!job_needed(S, b, d, d->op, path, line)) return unchanged(S);
    if (dry_run_skip(S)) return make_bool(true);
    run_job(S, b, d, d->op, path, line);
    audit_end(S, AUDIT_NO_CODE);
    return make_bool(true);
}

// The unit file's state ("enabled", "disabled", "static", "masked", ...)
static void file_state(SabfState *S, Bus *b, const Sd *d, char *out, size_t size, int line) {
    DbusReply r;
    const char *s;
    check(S, d, bus_call(b, ROOT, MANAGER, "GetUnitFileState", &r, "s", d->unit), &r, "s", line);
    if (!rd_str(&r.body, &s)) io_fail(S, d, EPROTO, line);
    snprintf(out, size, "%s", s);
}

static bool starts(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static void SABF_NORETURN no_install(SabfState *S, const Sd *d, int line) {
    sabf_raise(S, ERR_VALUE, line, "%s(): %s has no [Install] section, so it can't be enabled", d->fname, d->unit);
}

// The number of changes in an a(sss) reply, at r
static size_t count_changes(SabfState *S, const Sd *d, DbusRd *r, int line) {
    size_t end, n = 0;
    if (!rd_array(r, '(', &end)) io_fail(S, d, EPROTO, line);
    while (r->pos < end) {
        const char *sig = "(sss)";
        if (!rd_skip(r, &sig)) io_fail(S, d, EPROTO, line);
        n++;
    }
    return n;
}

static Value body_files(SabfState *S, Bus *b, Sd *d, int line) {
    char state[64], path[PATH_MAX_];
    file_state(S, b, d, state, sizeof(state), line);
    bool would;
    switch (d->op) {
    case ENABLE:
        if (starts(state, "masked")) sabf_raise(S, ERR_COMMAND, line, "%s(): Unit file %s is masked.", d->fname, d->unit);
        if (strcmp(state, "static") == 0) no_install(S, d, line);
        would = strcmp(state, "enabled") != 0;
        break;
    case DISABLE: would = starts(state, "enabled") || starts(state, "linked"); break;
    case MASK: would = !starts(state, "masked"); break;
    default: would = starts(state, "masked");
    }
    int job = d->op == ENABLE ? START : STOP;
    if (d->now) {
        unit_path(S, b, d, path, line);
        would |= job_needed(S, b, d, job, path, line);
    }
    if (!would) return unchanged(S);
    if (dry_run_skip(S)) return make_bool(true);

    const char *files[1] = {d->unit};
    DbusReply r;
    size_t changes;
    if (d->op == ENABLE) {
        bool install;
        check(S, d, bus_call(b, ROOT, MANAGER, "EnableUnitFiles", &r, "asbb", files, 1, 0, 0), &r, "ba(sss)", line);
        if (!rd_bool(&r.body, &install)) io_fail(S, d, EPROTO, line);
        changes = count_changes(S, d, &r.body, line);
        if (!install && !changes) no_install(S, d, line);
    } else if (d->op == MASK) {
        check(S, d, bus_call(b, ROOT, MANAGER, "MaskUnitFiles", &r, "asbb", files, 1, 0, 0), &r, "a(sss)", line);
        changes = count_changes(S, d, &r.body, line);
    } else {
        check(S, d, bus_call(b, ROOT, MANAGER, d->op == DISABLE ? "DisableUnitFiles" : "UnmaskUnitFiles", &r, "asb",
                             files, 1, 0), &r, "a(sss)", line);
        changes = count_changes(S, d, &r.body, line);
    }
    if (changes) check(S, d, bus_call(b, ROOT, MANAGER, "Reload", &r, ""), &r, "", line);
    bool changed = changes > 0;
    if (d->now) {
        unit_path(S, b, d, path, line);  // again: the reload may have replaced the unit
        if (job_needed(S, b, d, job, path, line)) {
            run_job(S, b, d, job, path, line);
            changed = true;
        }
    }
    if (!changed) audit_arg(S, "unchanged", 9);
    audit_end(S, AUDIT_NO_CODE);
    return make_bool(changed);
}

static Value body_daemon_reload(SabfState *S, Bus *b, Sd *d, int line) {
    DbusReply r;
    if (dry_run_skip(S)) return make_nil();
    check(S, d, bus_call(b, ROOT, MANAGER, "Reload", &r, ""), &r, "", line);
    audit_end(S, AUDIT_NO_CODE);
    return make_nil();
}

// ---- the natives ----

// systemd.unit(name, user=false): the unit's state as a dict, or nil if there's no such unit
static Value sd_unit(SabfState *S, int argc, Value *args, int line) {
    Sd d;
    init_sd(&d, "systemd.unit", UNIT);
    expect_argc(S, d.fname, argc, 1, 1, line);
    unit_arg(S, &d, args[0], line);
    d.user = flag_arg(S, &d, "user", args[argc], line);
    guard_sys(S, "systemd", "read systemd units", line);
    return with_bus(S, &d, body_unit, line);
}

static int list_arg(SabfState *S, Sd *d, const char *what, Value v, bool pattern, int line) {
    int n = 0;
    Value one = v;
    ObjList *l = v.type == VAL_LIST ? AS_LIST(v) : NULL;
    for (int i = 0; l ? i < l->count : v.type != VAL_NIL && i < 1; ++i) {
        if (l) one = l->items[i];
        if (n == LIST_MAX) sabf_raise(S, ERR_VALUE, line, "%s(): at most %d %ss", d->fname, LIST_MAX, what);
        if (one.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s(): %s takes a string or a list of them, not %s", d->fname, what,
                       value_type_to_string(one.type));
        const char *s = c_text(S, one, d->fname, what, line);
        if (pattern) {
            const char *bad = systemd_unit_name(s, true, d->patterns[n]);
            if (bad) sabf_raise(S, ERR_VALUE, line, "%s(): \"%.100s\": %s", d->fname, s, bad);
        } else {
            size_t len = strlen(s);
            if (len == 0 || len >= sizeof(d->states[0]) || strspn(s, "abcdefghijklmnopqrstuvwxyz-") != len)
                sabf_raise(S, ERR_VALUE, line, "%s(): \"%.100s\" isn't a unit state (active, failed, running, ...)",
                           d->fname, s);
            memcpy(d->states[n], s, len + 1);
        }
        n++;
    }
    return n;
}

// systemd.units(pattern=nil, state=nil, user=false): the units systemd has loaded, sorted by name
static Value sd_units(SabfState *S, int argc, Value *args, int line) {
    Sd d;
    init_sd(&d, "systemd.units", UNITS);
    expect_argc(S, d.fname, argc, 0, 3, line);
    Value none = make_nil();
    d.npatterns = list_arg(S, &d, "pattern", argc > 0 ? args[0] : none, true, line);
    d.nstates = list_arg(S, &d, "state", argc > 1 ? args[1] : none, false, line);
    d.user = flag_arg(S, &d, "user", argc > 2 ? args[2] : none, line);
    guard_sys(S, "systemd", "read systemd units", line);
    return with_bus(S, &d, body_units, line);
}

static void audit_flags(SabfState *S, const Sd *d) {
    if (d->now) audit_arg(S, "now=true", 8);
    if (d->user) audit_arg(S, "user=true", 9);
}

static Value change(SabfState *S, const char *fname, int op, int argc, Value *args, int line) {
    Sd d;
    init_sd(&d, fname, op);
    expect_argc(S, fname, argc, 1, 1, line);
    unit_arg(S, &d, args[0], line);
    Value *kw = args + argc;
    if (op == ENABLE || op == DISABLE) {
        d.now = flag_arg(S, &d, "now", kw[0], line);
        d.user = flag_arg(S, &d, "user", kw[1], line);
    } else {
        d.user = flag_arg(S, &d, "user", kw[0], line);
    }
    audit_begin(S, fname, line);
    audit_arg(S, d.unit, strlen(d.unit));
    audit_flags(S, &d);
    guard_systemd(S, d.unit, line);
    return with_bus(S, &d, op >= ENABLE ? body_files : body_job, line);
}

#define JOB(fn, name, op)                                          \
    static Value fn(SabfState *S, int argc, Value *args, int line) { \
        return change(S, "systemd." name, op, argc, args, line);     \
    }
JOB(sd_start, "start", START)
JOB(sd_stop, "stop", STOP)
JOB(sd_restart, "restart", RESTART)
JOB(sd_reload, "reload", RELOAD)
JOB(sd_try_restart, "try_restart", TRY_RESTART)
JOB(sd_reload_or_restart, "reload_or_restart", RELOAD_OR_RESTART)
JOB(sd_enable, "enable", ENABLE)
JOB(sd_disable, "disable", DISABLE)
JOB(sd_mask, "mask", MASK)
JOB(sd_unmask, "unmask", UNMASK)

// systemd.daemon_reload(user=false): reloads systemd's configuration (unit files), as systemctl daemon-reload
static Value sd_daemon_reload(SabfState *S, int argc, Value *args, int line) {
    Sd d;
    init_sd(&d, "systemd.daemon_reload", DAEMON_RELOAD);
    expect_argc(S, d.fname, argc, 0, 0, line);
    d.user = flag_arg(S, &d, "user", args[argc], line);
    audit_begin(S, d.fname, line);
    audit_flags(S, &d);
    guard_systemd(S, NULL, line);
    return with_bus(S, &d, body_daemon_reload, line);
}

void define_systemd(SabfState *S) {
    static const char *const user[] = {"user"};
    static const char *const now_user[] = {"now", "user"};
    static const char *const units[] = {"pattern", "state", "user"};
    static const BuiltinSpec specs[] = {
        {"unit", sd_unit, user, 1, true},
        {"units", sd_units, units, 3, false},
        {"start", sd_start, user, 1, true},
        {"stop", sd_stop, user, 1, true},
        {"restart", sd_restart, user, 1, true},
        {"reload", sd_reload, user, 1, true},
        {"try_restart", sd_try_restart, user, 1, true},
        {"reload_or_restart", sd_reload_or_restart, user, 1, true},
        {"enable", sd_enable, now_user, 2, true},
        {"disable", sd_disable, now_user, 2, true},
        {"mask", sd_mask, user, 1, true},
        {"unmask", sd_unmask, user, 1, true},
        {"daemon_reload", sd_daemon_reload, user, 1, true},
    };
    define_namespace(S, "systemd", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}
