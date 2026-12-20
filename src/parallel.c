// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// parallel(fn, items, workers=8, timeout=nil, errors="raise"): fn(item) for every item, at most `workers` at a time,
// each in a forked copy of this process (a worker), so the whole language works there and nothing is shared: what a
// worker changes in its globals stays there. The results come back in item order, sent over a pipe in a small
// binary form of the value (encode / decode below); functions, files, streams and the like can't be sent.
//
// A worker's stdout goes into a pipe and is printed as one block when its item ends (stderr passes straight
// through), so the output of different items never interleaves. timeout= is per item: the worker is killed, and
// with it the commands it runs (PR_SET_PDEATHSIG, set in process.c's start_child for workers).
//
// errors="raise" (the default): after a failure no new item starts, the running ones finish, and the failure of
// the lowest item raises, with e.item and e.index added. errors="collect" puts each failure's error value in its
// item's place instead. sys.exit() in a worker ends the whole script, once the running items have finished.

#define _GNU_SOURCE  // pipe2, strsignal
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include "lang.h"

#define WORKERS_MAX 1024
#define NEST_MAX   1000       // nesting in a result, as json's limit; also what catches a list that contains itself
#define BLOCK_MAX   (1 << 20)  // a worker's output beyond this is printed as it comes rather than held back

typedef struct {
    char  *p;
    size_t len, cap;
} Buf;  // plain malloc: the parent's handler frees it

typedef struct {
    int    index;     // the item, or -1 for a free slot
    pid_t  pid;
    int    out, res;  // read ends of its stdout and of its result, -1 once closed
    double deadline;  // monotonic seconds, 0 for none
    bool   killed;    // by its timeout
    Buf    text, result;
} Worker;

typedef struct {
    Worker *w;
    int     count;  // slots
} Pool;

static bool buf_put(Buf *b, const void *data, size_t n) {
    if (b->len + n > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap < b->len + n) cap *= 2;
        char *p = realloc(b->p, cap);
        if (!p) return false;
        b->p = p;
        b->cap = cap;
    }
    memcpy(b->p + b->len, data, n);
    b->len += n;
    return true;
}

static void buf_free(Buf *b) {
    free(b->p);
    b->p = NULL;
    b->len = b->cap = 0;
}

// ---- encoding (in the worker) ----

typedef struct {
    SabfState *S;
    Buf        b;
    int        index;  // the item, for errors
    int        line;
} Enc;

static void put(Enc *e, const void *data, size_t n) {
    if (!buf_put(&e->b, data, n)) sabf_raise(e->S, ERR_MEMORY, e->line, "Out of memory");
}
static void put_u8(Enc *e, int c) {
    unsigned char u = (unsigned char)c;
    put(e, &u, 1);
}
static void put_i64(Enc *e, int64_t i) { put(e, &i, sizeof(i)); }
static void put_text(Enc *e, const char *s, size_t len) {
    put_i64(e, (int64_t)len);
    put(e, s, len);
}

static int kind_index(SabfState *S, const ObjKind *k) {
    for (int i = 0; i < ERR_COUNT; ++i)
        if (S->kinds[i] == k) return i;
    return 0;  // every kind is one of S->kinds
}

static void encode(Enc *e, Value v, int depth) {
    SabfState *S = e->S;
    if (depth > NEST_MAX)
        sabf_raise(S, ERR_VALUE, e->line, "parallel(): item %d's result is nested too deeply (or contains itself)",
                   e->index);
    switch (v.type) {
    case VAL_NIL: put_u8(e, 'n'); return;
    case VAL_BOOL: put_u8(e, v.as.i ? 't' : 'f'); return;
    case VAL_INT: put_u8(e, 'i'); put_i64(e, v.as.i); return;
    case VAL_FLOAT: put_u8(e, 'd'); put(e, &v.as.f, sizeof(double)); return;
    case VAL_STRING:
        put_u8(e, 's');
        put_i64(e, (int64_t)AS_STRING(v)->length);
        put_text(e, AS_STRING(v)->chars, AS_STRING(v)->len);
        return;
    case VAL_BYTES: put_u8(e, 'b'); put_text(e, AS_STRING(v)->chars, AS_STRING(v)->len); return;
    case VAL_LIST:
    case VAL_TUPLE: {
        ObjList *l = AS_LIST(v);
        put_u8(e, v.type == VAL_TUPLE ? 'u' : 'l');
        put_i64(e, l->count);
        for (int i = 0; i < l->count; ++i) encode(e, l->items[i], depth + 1);
        return;
    }
    case VAL_DICT: {
        ObjDict *d = AS_DICT(v);
        put_u8(e, 'D');
        put_i64(e, d->count);
        for (int i = 0; i < d->used; ++i) {
            if (d->entries[i].key.type == VAL_UNDEF) continue;
            encode(e, d->entries[i].key, depth + 1);
            encode(e, d->entries[i].value, depth + 1);
        }
        return;
    }
    case VAL_NAMESPACE: {
        ObjNamespace *ns = AS_NAMESPACE(v);
        int count = 0;
        for (int i = 0; i < ns->count; ++i)  // members that are functions (sys.exit) stay behind
            if (ns->values[i].type != VAL_NATIVE && ns->values[i].type != VAL_FUNCTION) count++;
        put_u8(e, 'N');
        put_text(e, ns->name, strlen(ns->name));
        put_i64(e, count);
        for (int i = 0; i < ns->count; ++i) {
            if (ns->values[i].type == VAL_NATIVE || ns->values[i].type == VAL_FUNCTION) continue;
            put_text(e, ns->names[i], strlen(ns->names[i]));
            encode(e, ns->values[i], depth + 1);
        }
        return;
    }
    case VAL_ERROR: {
        ObjError *err = AS_ERROR(v);
        put_u8(e, 'E');
        put_i64(e, kind_index(S, err->kind));
        encode(e, err->message, depth + 1);
        put_i64(e, err->line);
        encode(e, err->details, depth + 1);
        return;
    }
    case VAL_KIND: put_u8(e, 'K'); put_i64(e, kind_index(S, AS_KIND(v))); return;
    case VAL_RANGE: {
        ObjRange *r = AS_RANGE(v);
        put_u8(e, 'R');
        put_i64(e, r->start);
        put_i64(e, r->stop);
        put_i64(e, r->step);
        return;
    }
    case VAL_TIME: {
        int64_t sec;
        int32_t nsec, fixed;
        const char *zone;
        bool local;
        time_parts(S, v, &sec, &nsec, &fixed, &zone, &local);
        put_u8(e, 'T');
        put_i64(e, sec);
        put_i64(e, nsec);
        put_i64(e, fixed);
        put_u8(e, local ? 'l' : zone ? 'z' : '-');
        if (zone && !local) put_text(e, zone, strlen(zone));
        return;
    }
    case VAL_IP:
    case VAL_NET: {
        ObjAddr *a = AS_ADDR(v);
        unsigned char bytes[16];
        for (int i = 0; i < 8; ++i) {
            bytes[i] = (unsigned char)(a->hi >> (56 - 8 * i));
            bytes[8 + i] = (unsigned char)(a->lo >> (56 - 8 * i));
        }
        put_u8(e, v.type == VAL_IP ? 'I' : 'C');
        put_u8(e, a->version);
        put_u8(e, a->prefix);
        if (a->version == 4) put(e, bytes + 12, 4);
        else put(e, bytes, 16);
        return;
    }
    default:
        sabf_raise(S, ERR_TYPE, e->line, "parallel(): item %d's result has a %s, which can't leave its worker",
                   e->index, value_type_to_string(v.type));
    }
}

// ---- decoding (in the parent) ----

typedef struct {
    SabfState           *S;
    const unsigned char *p, *end;
    int                  line;
} Dec;

static void SABF_NORETURN broken(Dec *d) {
    sabf_raise(d->S, ERR_RUNTIME, d->line, "parallel(): a worker sent a broken result");
}
static void take(Dec *d, void *out, size_t n) {
    if ((size_t)(d->end - d->p) < n) broken(d);
    memcpy(out, d->p, n);
    d->p += n;
}
static int take_u8(Dec *d) {
    unsigned char c;
    take(d, &c, 1);
    return c;
}
static int64_t take_i64(Dec *d) {
    int64_t i;
    take(d, &i, sizeof(i));
    return i;
}
static size_t take_len(Dec *d) {
    int64_t n = take_i64(d);
    if (n < 0 || n > d->end - d->p) broken(d);
    return (size_t)n;
}
static int take_count(Dec *d) {  // each item takes at least a byte
    int64_t n = take_i64(d);
    if (n < 0 || n > d->end - d->p || n > INT32_MAX) broken(d);
    return (int)n;
}
static ObjKind *take_kind(Dec *d) {
    int64_t k = take_i64(d);
    if (k < 0 || k >= ERR_COUNT) broken(d);
    return d->S->kinds[k];
}

static Value obj_value(ValueType type, Obj *o) {
    Value v;
    v.type = type;
    v.as.obj = o;
    return v;
}

static Value new_error(SabfState *S, ObjKind *kind, Value message, int line, Value details) {
    push(S, message);
    push(S, details);
    ObjError *err = (ObjError *)alloc_obj(S, sizeof(ObjError), VAL_ERROR);
    err->kind = kind;
    err->message = S->stack[S->sp - 2];
    err->line = line;
    err->details = S->stack[S->sp - 1];
    S->sp -= 2;
    return obj_value(VAL_ERROR, &err->obj);
}

// A namespace from S->stack[base..): count pairs of name (a string) and value. Names live in its own allocation.
static Value make_namespace(SabfState *S, const char *name, int base, int count) {
    size_t names_size = sizeof(const char *) * (size_t)count + strlen(name) + 1;
    for (int i = 0; i < count; ++i) names_size += AS_STRING(S->stack[base + 2 * i])->len + 1;
    size_t head = sizeof(ObjNamespace) + sizeof(Value) * (size_t)count;
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, head + names_size, VAL_NAMESPACE);
    ns->count = count;
    ns->extra = names_size;
    const char **names = (const char **)(void *)((char *)ns + head);
    char *text = (char *)(names + count);
    for (int i = 0; i < count; ++i) {
        ObjString *n = AS_STRING(S->stack[base + 2 * i]);
        memcpy(text, n->chars, n->len + 1);
        names[i] = text;
        text += n->len + 1;
        ns->values[i] = S->stack[base + 2 * i + 1];
    }
    memcpy(text, name, strlen(name) + 1);
    ns->name = text;
    ns->names = names;
    return obj_value(VAL_NAMESPACE, &ns->obj);
}

static Value decode(Dec *d, int depth) {
    SabfState *S = d->S;
    if (depth > NEST_MAX + 1) broken(d);
    int tag = take_u8(d);
    switch (tag) {
    case 'n': return make_nil();
    case 't': return make_bool(1);
    case 'f': return make_bool(0);
    case 'i': return make_int(take_i64(d));
    case 'd': {
        double f;
        take(d, &f, sizeof(f));
        return make_float(f);
    }
    case 's': {
        int64_t length = take_i64(d);
        size_t len = take_len(d);
        if (length < 0 || (size_t)length > len) broken(d);
        Value v = make_text(S, (const char *)d->p, len, (size_t)length);
        d->p += len;
        return v;
    }
    case 'S': {  // a string whose characters aren't counted yet
        size_t len = take_len(d);
        Value v = make_string(S, (const char *)d->p, len);
        d->p += len;
        return v;
    }
    case 'b': {
        size_t len = take_len(d);
        Value v = make_bytes(S, d->p, len);
        d->p += len;
        return v;
    }
    case 'l':
    case 'u': {  // a list, or a tuple (made as a list first: nothing has seen it yet)
        int count = take_count(d);
        push(S, new_list(S, count));
        for (int i = 0; i < count; ++i) {
            push(S, decode(d, depth + 1));
            list_append(S, AS_LIST(S->stack[S->sp - 2]), S->stack[S->sp - 1]);
            pop(S, 1);
        }
        Value v = S->stack[S->sp - 1];
        pop(S, 1);
        return tag == 'u' ? make_tuple(v) : v;
    }
    case 'D': {
        int count = take_count(d);
        push(S, new_dict(S));
        for (int i = 0; i < count; ++i) {
            push(S, decode(d, depth + 1));
            push(S, decode(d, depth + 1));
            dict_set(S, AS_DICT(S->stack[S->sp - 3]), S->stack[S->sp - 2], S->stack[S->sp - 1], d->line);
            pop(S, 2);
        }
        Value v = S->stack[S->sp - 1];
        pop(S, 1);
        return v;
    }
    case 'N': {
        int base = S->sp;
        size_t n = take_len(d);
        char name[64];
        snprintf(name, sizeof(name), "%.*s", (int)n, (const char *)d->p);
        d->p += n;
        int count = take_count(d);
        for (int i = 0; i < count; ++i) {
            size_t len = take_len(d);
            push(S, make_string(S, (const char *)d->p, len));
            d->p += len;
            push(S, decode(d, depth + 1));
        }
        Value v = make_namespace(S, name, base, count);
        S->sp = base;
        return v;
    }
    case 'E': {
        ObjKind *kind = take_kind(d);
        push(S, decode(d, depth + 1));
        if (S->stack[S->sp - 1].type != VAL_STRING) broken(d);
        int64_t line = take_i64(d);
        push(S, decode(d, depth + 1));
        Value v = new_error(S, kind, S->stack[S->sp - 2], (int)line, S->stack[S->sp - 1]);
        S->sp -= 2;
        return v;
    }
    case 'K': return obj_value(VAL_KIND, &take_kind(d)->obj);
    case 'R': {
        ObjRange *r = (ObjRange *)alloc_obj(S, sizeof(ObjRange), VAL_RANGE);
        r->start = take_i64(d);
        r->stop = take_i64(d);
        r->step = take_i64(d);
        return obj_value(VAL_RANGE, &r->obj);
    }
    case 'T': {
        int64_t sec = take_i64(d), nsec = take_i64(d), fixed = take_i64(d);
        int how = take_u8(d);
        char zone[256] = "";
        if (how == 'z') {
            size_t n = take_len(d);
            if (n >= sizeof(zone)) broken(d);
            take(d, zone, n);
            zone[n] = '\0';
        }
        return time_from_parts(S, sec, (int32_t)nsec, (int32_t)fixed, how == 'z' ? zone : NULL, how == 'l', d->line);
    }
    case 'I':
    case 'C': {
        int version = take_u8(d), prefix = take_u8(d);
        unsigned char bytes[16];
        if (version != 4 && version != 6) broken(d);
        take(d, bytes, version == 4 ? 4 : 16);
        return addr_from_bytes(S, tag == 'C', version, prefix, bytes);
    }
    default: broken(d);
    }
}

// ---- the worker ----

// Right after the fork: the files and streams the script has open are dropped here, so a worker can't move a file's
// read position under the script or take a stream's items. Only this process's copies of their fds are closed, and
// no close callback runs (journal.follow's would stop the script's journalctl); using one raises (check_open,
// stream_take).
static void drop_inherited(SabfState *S) {
    for (Obj *o = S->objects; o; o = o->next) {
        if (o->type == VAL_FILE) {
            ObjFile *f = (ObjFile *)o;
            if (!f->open && f->fd < 0) continue;  // closed already: it says so as usual
            if (f->fd >= 0) close(f->fd);
            f->fd = -1;
            f->open = f->eof = false;
            f->inherited = true;
        } else if (o->type == VAL_STREAM) {
            ObjStream *s = (ObjStream *)o;
            if (s->fd < 0) continue;
            close(s->fd);
            if (s->fd2 >= 0) close(s->fd2);
            s->fd = s->fd2 = -1;
            s->close = NULL;
            s->inherited = true;
        }
    }
}

static void write_all(int fd, const char *p, size_t n) {
    while (n > 0) {
        ssize_t k = write(fd, p, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return;  // the parent is gone
        p += k;
        n -= (size_t)k;
    }
}

// Calls fn(item) (stack[base] is fn, stack[base + 1] the items) and encodes the result after a 'v'; false if
// it raised (the error is in S->err_*)
static bool run_item(SabfState *S, Enc *e, int base, int line) {
    jmp_buf on_error;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) return false;
    push(S, AS_LIST(S->stack[base + 1])->items[e->index]);
    Value v = sabf_call(S, S->stack[base], &S->stack[S->sp - 1], 1, line);
    push(S, v);
    put_u8(e, 'v');
    encode(e, v, 0);
    return true;
}

// The error after an 'e', as an error value, with details (rooted) or nil; false if that failed too
static bool encode_error(SabfState *S, Enc *e, int kind, const char *message, size_t len, int line, Value details) {
    jmp_buf on_error;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) return false;
    e->b.len = 0;
    put_u8(e, 'e');
    put_u8(e, 'E');
    put_i64(e, kind);
    put_u8(e, 'S');  // characters are counted when it arrives
    put_text(e, message, len);
    put_i64(e, line);
    encode(e, details, 1);
    return true;
}

// In the forked worker: runs the item, then sends a record and ends: 'v' value, 'e' error, 'x' exit code + message
static void SABF_NORETURN worker_main(SabfState *S, Pool *P, Worker *w, int out, int res, pid_t parent, int base,
                                      int line) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent) _exit(1);
    for (int i = 0; i < P->count; ++i) {  // the parent's ends of the other workers' pipes
        if (P->w[i].out >= 0) close(P->w[i].out);
        if (P->w[i].res >= 0) close(P->w[i].res);
    }
    drop_inherited(S);
    if (dup2(out, 1) < 0) _exit(1);
    close(out);
    S->worker = true;

    Enc e;
    memset(&e, 0, sizeof(e));
    e.S = S;
    e.index = w->index;
    e.line = line;
    if (run_item(S, &e, base, line)) {
        // sent as is
    } else if (S->exiting) {  // nothing that could raise from here: there's no handler any more
        const char *text = S->err_message;
        int64_t code = S->exit_code, len = (int64_t)strlen(text);
        if (S->err_text.type == VAL_STRING) {  // the whole message
            text = AS_STRING(S->err_text)->chars;
            len = (int64_t)AS_STRING(S->err_text)->len;
        }
        char rec[1 + 2 * sizeof(int64_t)];
        rec[0] = 'x';
        memcpy(rec + 1, &code, sizeof(code));
        memcpy(rec + 1 + sizeof(code), &len, sizeof(len));
        fflush(stdout);
        write_all(res, rec, sizeof(rec));
        write_all(res, text, (size_t)len);
        _exit(0);
    } else {
        // if its details can't be sent (out of memory, or a function in them), without them. A failed attempt
        // sets S->err_*, so the message is kept aside: copied, or its string kept on the stack.
        int kind = kind_index(S, S->err_kind), err_line = S->err_line;
        char message[ERROR_MAX];
        snprintf(message, sizeof(message), "%s", S->err_message);
        S->sp = base + 2;
        push(S, S->err_details);
        push(S, S->err_text);
        const char *text = message;
        size_t len = strlen(message);
        if (S->stack[base + 3].type == VAL_STRING) {
            text = AS_STRING(S->stack[base + 3])->chars;
            len = AS_STRING(S->stack[base + 3])->len;
        }
        if (!encode_error(S, &e, kind, text, len, err_line, S->stack[base + 2]) &&
            !encode_error(S, &e, kind, text, len, err_line, make_nil()))
            _exit(70);  // nothing could be sent: the parent reports a worker that ended without a result
    }
    fflush(stdout);
    write_all(res, e.b.p, e.b.len);
    _exit(0);
}

// ---- the parent ----

static void stop_all(Pool *P) {
    for (int i = 0; i < P->count; ++i) {
        Worker *w = &P->w[i];
        if (w->index < 0) continue;
        kill(w->pid, SIGKILL);
        while (waitpid(w->pid, NULL, 0) < 0 && errno == EINTR) {}
        if (w->out >= 0) close(w->out);
        if (w->res >= 0) close(w->res);
        w->index = -1;
    }
}

static void free_pool(Pool *P) {
    for (int i = 0; i < P->count; ++i) {
        buf_free(&P->w[i].text);
        buf_free(&P->w[i].result);
    }
    free(P->w);
    free(P);
}

static void print_block(Buf *b) {
    if (b->len) {
        fwrite(b->p, 1, b->len, stdout);
        fflush(stdout);
    }
    b->len = 0;
}

// Reads what's there (text: a worker's stdout, printed early past BLOCK_MAX); false at the end or on an error
static bool drain(int fd, Buf *b, bool text, bool *full) {
    char chunk[16384];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
        if (n <= 0) return false;
        if (!buf_put(b, chunk, (size_t)n)) *full = true;
        if (text && b->len >= BLOCK_MAX) print_block(b);
        if ((size_t)n < sizeof(chunk)) return true;
    }
}

static bool start_worker(SabfState *S, Pool *P, Worker *w, int index, double timeout, int base, int line) {
    int o[2], r[2];
    if (pipe2(o, O_CLOEXEC) != 0) return false;
    if (pipe2(r, O_CLOEXEC) != 0) {
        close(o[0]);
        close(o[1]);
        return false;
    }
    fflush(stdout);
    fflush(stderr);
    pid_t parent = getpid();
    w->index = index;
    pid_t pid = fork();
    if (pid == 0) {
        serve_child(S);
        S->serve = NULL;  // the worker isn't the server
        close(o[0]);
        close(r[0]);
        w->out = w->res = -1;
        worker_main(S, P, w, o[1], r[1], parent, base, line);
    }
    close(o[1]);
    close(r[1]);
    if (pid < 0) {
        close(o[0]);
        close(r[0]);
        w->index = -1;
        return false;
    }
    fcntl(o[0], F_SETFL, O_NONBLOCK);
    fcntl(r[0], F_SETFL, O_NONBLOCK);
    w->pid = pid;
    w->out = o[0];
    w->res = r[0];
    w->deadline = timeout > 0 ? monotonic_seconds() + timeout : 0;
    w->killed = false;
    w->text.len = w->result.len = 0;
    return true;
}

// The item's result or error value, once its worker has ended; *exit is set for sys.exit()
static Value finish(SabfState *S, Worker *w, double timeout, bool *exit, int line) {
    int status = 0;
    while (waitpid(w->pid, &status, 0) < 0 && errno == EINTR) {}
    if (w->out >= 0) {
        bool full = false;
        drain(w->out, &w->text, true, &full);
        close(w->out);
        w->out = -1;
    }
    print_block(&w->text);
    int index = w->index;
    w->index = -1;
    char why[160];
    Dec d = {S, (const unsigned char *)w->result.p, (const unsigned char *)w->result.p + w->result.len, line};
    if (w->killed) {
        char took[32];
        format_duration(took, sizeof(took), timeout);
        snprintf(why, sizeof(why), "parallel(): item %d timed out after %s", index, took);
        push(S, make_string(S, why, strlen(why)));
        Value v = new_error(S, S->kinds[ERR_TIMEOUT], S->stack[S->sp - 1], line, make_nil());
        pop(S, 1);
        return v;
    }
    if (w->result.len == 0) {
        if (WIFSIGNALED(status))
            snprintf(why, sizeof(why), "parallel(): the worker for item %d was killed by signal %d (%s)", index, WTERMSIG(status),
                     strsignal(WTERMSIG(status)));
        else snprintf(why, sizeof(why), "parallel(): the worker for item %d ended without a result (exit code %d)", index,
                      WEXITSTATUS(status));
        push(S, make_string(S, why, strlen(why)));
        Value v = new_error(S, S->kinds[ERR_RUNTIME], S->stack[S->sp - 1], line, make_nil());
        pop(S, 1);
        return v;
    }
    int tag = take_u8(&d);
    if (tag == 'x') {
        S->exit_code = (int)take_i64(&d);
        size_t n = take_len(&d);
        set_err_text(S, make_string(S, (const char *)d.p, n));  // the whole message, NUL characters included
        *exit = true;
        return make_nil();
    }
    if (tag != 'v' && tag != 'e') broken(&d);
    Value v = decode(&d, 0);
    if (d.p != d.end || (tag == 'e' && v.type != VAL_ERROR)) broken(&d);
    return v;
}

// The error's details with item and index added (an error from the worker keeps its own, e.code and so on)
static void add_item(SabfState *S, Value err, Value item, int index) {
    ObjError *e = AS_ERROR(err);
    int base = S->sp;
    push(S, err);
    if (e->details.type == VAL_NAMESPACE) {
        ObjNamespace *ns = AS_NAMESPACE(e->details);
        for (int i = 0; i < ns->count; ++i) {
            if (strcmp(ns->names[i], "item") == 0 || strcmp(ns->names[i], "index") == 0) continue;
            push(S, make_string(S, ns->names[i], strlen(ns->names[i])));
            push(S, AS_NAMESPACE(AS_ERROR(S->stack[base])->details)->values[i]);
        }
    }
    push(S, make_string(S, "item", 4));
    push(S, item);
    push(S, make_string(S, "index", 5));
    push(S, make_int(index));
    const char *name = e->details.type == VAL_NAMESPACE ? AS_NAMESPACE(e->details)->name : "parallel";
    char copy[64];
    snprintf(copy, sizeof(copy), "%s", name);
    Value ns = make_namespace(S, copy, base + 1, (S->sp - base - 1) / 2);
    AS_ERROR(S->stack[base])->details = ns;
    S->sp = base;
}

static Value native_parallel(SabfState *S, int argc, Value *args, int line) {
    // fn, items, workers, timeout, errors (keywords fill the slots after argc with nil)
    Value a[5];
    for (int i = 0; i < 5; ++i) a[i] = i < argc ? args[i] : make_nil();
    expect_argc(S, "parallel", argc, 2, 5, line);
    if (a[0].type != VAL_FUNCTION && a[0].type != VAL_NATIVE && a[0].type != VAL_KIND)
        sabf_raise(S, ERR_TYPE, line, "parallel() fn must be a function, not %s", value_type_to_string(a[0].type));
    int workers = 8;
    if (a[2].type != VAL_NIL) {
        if (!int_like(a[2]))
            sabf_raise(S, ERR_TYPE, line, "parallel() workers must be an int, not %s", value_type_to_string(a[2].type));
        if (a[2].as.i < 1 || a[2].as.i > WORKERS_MAX)
            sabf_raise(S, ERR_VALUE, line, "parallel() workers must be 1 to %d", WORKERS_MAX);
        workers = (int)a[2].as.i;
    }
    double timeout = 0;
    if (a[3].type != VAL_NIL) {
        if (a[3].type != VAL_INT && a[3].type != VAL_FLOAT)
            sabf_raise(S, ERR_TYPE, line, "parallel() timeout must be a number of seconds, not %s",
                       value_type_to_string(a[3].type));
        timeout = as_float(a[3]);
        if (!(timeout > 0 && timeout <= 1e9))
            sabf_raise(S, ERR_VALUE, line, "parallel() timeout must be more than 0 and at most 1e9 seconds");
    }
    bool collect = false;
    if (a[4].type != VAL_NIL) {
        const char *s = a[4].type == VAL_STRING ? AS_STRING(a[4])->chars : "";
        if (a[4].type != VAL_STRING || (strcmp(s, "raise") != 0 && strcmp(s, "collect") != 0))
            sabf_raise(S, ERR_VALUE, line, "parallel() errors must be \"raise\" or \"collect\"");
        collect = strcmp(s, "collect") == 0;
    }
    if (S->worker) sabf_raise(S, ERR_VALUE, line, "parallel() can't be used inside a parallel() worker");

    int base = S->sp;
    push(S, a[0]);
    push(S, a[1]);
    S->stack[base + 1] = iterable_to_list(S, a[1], line);
    int n = AS_LIST(S->stack[base + 1])->count;
    push(S, new_list(S, n));  // stack[base + 2]: the results
    ObjList *results = AS_LIST(S->stack[base + 2]);
    for (int i = 0; i < n; ++i) list_append(S, results, make_nil());
    if (n == 0) {
        S->sp = base;
        return obj_value(VAL_LIST, &results->obj);
    }
    if (workers > n) workers = n;

    Pool *volatile P = calloc(1, sizeof(Pool));
    if (P && !(P->w = calloc((size_t)workers, sizeof(Worker)))) {
        free(P);
        P = NULL;
    }
    if (!P) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    P->count = workers;
    for (int i = 0; i < workers; ++i) P->w[i].index = P->w[i].out = P->w[i].res = -1;
    struct pollfd *volatile fds = malloc(sizeof(struct pollfd) * 2 * (size_t)workers);
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    if (!fds) {
        free_pool(P);
        sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    }
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        stop_all(P);
        free_pool(P);
        free(fds);
        S->error_jmp = outer;
        sabf_rethrow(S);
    }

    int next = 0, running = 0, failed = -1;
    bool exiting = false;
    while (running > 0 || (next < n && failed < 0 && !exiting)) {
        for (int i = 0; i < workers && next < n && failed < 0 && !exiting; ++i) {
            if (P->w[i].index >= 0) continue;
            if (!start_worker(S, P, &P->w[i], next, timeout, base, line))
                sabf_raise(S, ERR_OS, line, "parallel(): can't start a worker: %s", strerror(errno));
            next++;
            running++;
        }
        int nfds = 0;
        double now = monotonic_seconds(), wait = -1;
        for (int i = 0; i < workers; ++i) {
            Worker *w = &P->w[i];
            if (w->index < 0) continue;
            if (w->out >= 0) fds[nfds++] = (struct pollfd){w->out, POLLIN, 0};
            if (w->res >= 0) fds[nfds++] = (struct pollfd){w->res, POLLIN, 0};
            if (w->deadline > 0 && !w->killed) {
                double left = w->deadline - now;
                if (left < 0) left = 0;
                if (wait < 0 || left < wait) wait = left;
            }
        }
        if (poll(fds, (nfds_t)nfds, wait < 0 ? -1 : (int)(wait * 1000) + 1) < 0 && errno != EINTR)
            sabf_raise(S, ERR_OS, line, "parallel(): %s", strerror(errno));
        now = monotonic_seconds();
        for (int i = 0; i < workers; ++i) {
            Worker *w = &P->w[i];
            if (w->index < 0) continue;
            bool full = false;
            if (w->out >= 0 && !drain(w->out, &w->text, true, &full)) {
                close(w->out);
                w->out = -1;
            }
            if (w->res >= 0 && !drain(w->res, &w->result, false, &full)) {
                close(w->res);
                w->res = -1;
            }
            if (full) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
            if (w->deadline > 0 && !w->killed && now >= w->deadline) {
                kill(w->pid, SIGKILL);
                w->killed = true;
            }
            if (w->res >= 0) continue;  // done once its result is in (a command it left behind may keep stdout open)
            int index = w->index;
            bool exit = false;
            Value v = finish(S, w, timeout, &exit, line);
            running--;
            if (exit) {
                exiting = true;
                continue;
            }
            if (v.type == VAL_ERROR) {
                push(S, v);
                add_item(S, v, AS_LIST(S->stack[base + 1])->items[index], index);
                pop(S, 1);
                if (!collect && (failed < 0 || index < failed)) failed = index;
            }
            results->items[index] = v;
        }
    }
    S->error_jmp = outer;
    free_pool(P);
    free(fds);
    if (exiting) {
        S->exiting = true;
        S->sp = base;
        sabf_rethrow(S);
    }
    if (failed >= 0) {
        ObjError *e = AS_ERROR(results->items[failed]);
        S->err_kind = e->kind;
        set_err_text(S, e->message);
        S->err_line = e->line;
        S->err_details = e->details;
        S->sp = base;
        sabf_rethrow(S);
    }
    S->sp = base;
    return obj_value(VAL_LIST, &results->obj);
}

void define_parallel(SabfState *S) {
    static const char *const params[] = {NULL, NULL, "workers", "timeout", "errors"};
    define_builtin(S, "parallel", native_parallel, params, 5, false);
}
