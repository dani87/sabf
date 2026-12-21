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

#define _GNU_SOURCE  // pipe2, strsignal, MSG_CMSG_CLOEXEC
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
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
    SabfState  *S;
    Buf        *b;
    const char *what;  // for errors: "parallel(): item 3's result"
    const char *fate;  // "which can't leave its worker"
    int         line;
} Enc;

static void put(Enc *e, const void *data, size_t n) {
    if (!buf_put(e->b, data, n)) sabf_raise(e->S, ERR_MEMORY, e->line, "Out of memory");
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
        sabf_raise(S, ERR_VALUE, e->line, "%s is nested too deeply (or contains itself)", e->what);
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
        sabf_raise(S, ERR_TYPE, e->line, "%s has a %s, %s", e->what, value_type_to_string(v.type), e->fate);
    }
}

// ---- decoding (in the parent) ----

typedef struct {
    SabfState           *S;
    const unsigned char *p, *end;
    int                  line;
    const char          *fname;  // "parallel", for errors
} Dec;

static void SABF_NORETURN broken(Dec *d) {
    sabf_raise(d->S, ERR_RUNTIME, d->line, "%s(): a worker sent a broken result", d->fname);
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
            if (s->ops && s->ops->drop) s->ops->drop(s);
            close(s->fd);
            if (s->fd2 >= 0) close(s->fd2);
            s->fd = s->fd2 = -1;
            s->close = NULL;
            s->inherited = true;
        }
    }
    signals_child(S);  // a worker dies of TERM again, and so do the commands it starts
    S->sig_taken = S->sig_unblock = S->sig_ignored = 0;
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
static bool run_item(SabfState *S, Enc *e, int index, int base, int line) {
    jmp_buf on_error;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) return false;
    push(S, AS_LIST(S->stack[base + 1])->items[index]);
    Value v = sabf_call(S, S->stack[base], &S->stack[S->sp - 1], 1, line);
    push(S, v);
    put_u8(e, 'v');
    encode(e, v, 0);
    return true;
}

// The error after an 'e' (from e->b's byte `from` on), as an error value, with details (rooted) or nil; false if
// that failed too
static bool encode_error(SabfState *S, Enc *e, size_t from, int kind, const char *message, size_t len, int line,
                         Value details) {
    jmp_buf on_error;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) return false;
    e->b->len = from;
    put_u8(e, 'e');
    put_u8(e, 'E');
    put_i64(e, kind);
    put_u8(e, 'S');  // characters are counted when it arrives
    put_text(e, message, len);
    put_i64(e, line);
    encode(e, details, 1);
    return true;
}

// After fn raised, its record in e->b from byte `from` on: 'x' code + message for sys.exit() (*exit set), or 'e' and
// the error. The stack from `scratch` on is free. False if no record could be made (out of memory).
static bool failure_record(SabfState *S, Enc *e, size_t from, int scratch, bool *exit) {
    if (S->exiting) {  // nothing that could raise from here: there's no handler any more
        const char *text = S->err_message;
        int64_t code = S->exit_code, len = (int64_t)strlen(text);
        if (S->err_text.type == VAL_STRING) {  // the whole message
            text = AS_STRING(S->err_text)->chars;
            len = (int64_t)AS_STRING(S->err_text)->len;
        }
        e->b->len = from;
        *exit = true;
        return buf_put(e->b, "x", 1) && buf_put(e->b, &code, sizeof(code)) && buf_put(e->b, &len, sizeof(len)) &&
               buf_put(e->b, text, (size_t)len);
    }
    // if its details can't be sent (out of memory, or a function in them), without them. A failed attempt sets
    // S->err_*, so the message is kept aside: copied, or its string kept on the stack.
    int kind = kind_index(S, S->err_kind), err_line = S->err_line;
    char message[ERROR_MAX];
    snprintf(message, sizeof(message), "%s", S->err_message);
    S->sp = scratch;
    push(S, S->err_details);
    push(S, S->err_text);
    const char *text = message;
    size_t len = strlen(message);
    if (S->stack[scratch + 1].type == VAL_STRING) {
        text = AS_STRING(S->stack[scratch + 1])->chars;
        len = AS_STRING(S->stack[scratch + 1])->len;
    }
    return encode_error(S, e, from, kind, text, len, err_line, S->stack[scratch]) ||
           encode_error(S, e, from, kind, text, len, err_line, make_nil());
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

    Buf b = {NULL, 0, 0};
    char what[48];
    snprintf(what, sizeof(what), "parallel(): item %d's result", w->index);
    Enc e = {S, &b, what, "which can't leave its worker", line};
    bool exit = false;
    if (!run_item(S, &e, w->index, base, line) && !failure_record(S, &e, 0, base + 2, &exit))
        _exit(70);  // nothing could be sent: the parent reports a worker that ended without a result
    fflush(stdout);
    write_all(res, b.p, b.len);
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
    Dec d = {S, (const unsigned char *)w->result.p, (const unsigned char *)w->result.p + w->result.len, line, "parallel"};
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

// The error's details with item and index added (index < 0: item only), keeping the error's own (e.code and so on).
// fname names the details when the error had none.
static void add_item(SabfState *S, Value err, Value item, int index, const char *fname) {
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
    if (index >= 0) {
        push(S, make_string(S, "index", 5));
        push(S, make_int(index));
    }
    const char *name = e->details.type == VAL_NAMESPACE ? AS_NAMESPACE(e->details)->name : fname;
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
                add_item(S, v, AS_LIST(S->stack[base + 1])->items[index], index, "parallel");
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

// ---- workers(): a pool of long-lived workers ----
//
// workers(fn, count=4, queue=10000, timeout=nil, errors="raise") forks a template process ("sabf: workers"), which
// forks the `count` workers ("sabf: worker") and later their replacements. So every worker is a copy of the script
// as it was at workers(), whenever it started, and none holds an fd the script opened since. The template only
// forks, kills and reaps, when the script asks over a socketpair, and passes the script each new worker's ends
// (SCM_RIGHTS): a socketpair for items and results, and the read end of its stdout. Items and results go directly
// between the script and the worker. Kills go through the template, which reaps: a pid it kills can't have been
// reused. The template dies with the script and the workers with the template (PR_SET_PDEATHSIG); a dead template
// closes the pool with a RuntimeError.
//
// The pool is a stream: a source for events(), and `for item, result in pool` ends once nothing is pending (the
// pool stays open). Its fd is an epoll set over the workers' sockets and stdout pipes, the template's socket
// (readable only once it died) and a timerfd for the next timeout. The work happens in the script's own calls
// (send() and the stream's next): results are read, timed-out and dead workers replaced, queued items handed out.
//
// Records, both ways: an int64 length, then the bytes. An item is encode()d; a result is 'v' value, 'e' error or
// 'x' exit code + message, as parallel's.

#define QUEUE_LIMIT  INT32_MAX
#define TAG_TEMPLATE 0xFFFFFFFFu  // epoll tags: these two, or slot * 2 (its socket) and slot * 2 + 1 (its stdout)
#define TAG_TIMER    0xFFFFFFFEu

// The pool's stream->keep, a list. K_QUEUE: item, record pairs waiting for a worker, from qhead on. K_RUNNING: each
// slot's item (nil when it has none). K_DONE: value, output (bytes or nil), how (DONE_*) triples, from dhead on.
// K_DROPPED: an int.
enum { K_QUEUE, K_RUNNING, K_DONE, K_DROPPED, K_COUNT };
enum { DONE_RESULT, DONE_RAISE, DONE_EXIT };  // the value: an (item, result) tuple, an error, (code, message)

typedef struct {
    int    sock, out;  // its socket and stdout, -1 for none (between a kill and a start, or a start that failed)
    bool   busy;       // has an item (in K_RUNNING)
    double deadline;   // monotonic seconds, 0 for none
    Buf    send;       // the rest of the item's record when the socket was full, from `sent` on
    size_t sent;
    Buf    res, text;  // the result coming in, and what the worker printed for its item
} Slot;

typedef struct {
    int    count, queue_max, busy;
    int    qhead, dhead;  // the first entries of K_QUEUE and K_DONE
    double timeout;       // per item, 0 for none
    double armed;         // what the timer is set to, 0 for nothing
    bool   collect;
    pid_t  tpl;           // the template, 0 once reaped
    int    tsock, tfd;    // the socket to the template, the timerfd
    Buf    enc;           // send()'s encoding
    Slot   w[];
} WPool;

typedef struct { int32_t op, slot; } TplAsk;  // 'K': kill and reap slot's worker; 'S': start one in it
typedef struct { int32_t pid, err, status, had; } TplReply;  // pid, or err (errno) if it failed; had: status is set

static bool read_full(int fd, void *p, size_t n) {
    while (n > 0) {
        ssize_t k = read(fd, p, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        p = (char *)p + k;
        n -= (size_t)k;
    }
    return true;
}

static bool send_full(int fd, const void *p, size_t n) {  // false once the other end is gone
    while (n > 0) {
        ssize_t k = send(fd, p, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        p = (const char *)p + k;
        n -= (size_t)k;
    }
    return true;
}

static void describe_end(char *text, size_t size, int status) {
    if (WIFSIGNALED(status))
        snprintf(text, size, "was killed by signal %d (%s)", WTERMSIG(status), strsignal(WTERMSIG(status)));
    else snprintf(text, size, "ended (exit code %d)", WEXITSTATUS(status));
}

// ---- in a worker ----

// fn (stack[base]) on the item in `in`: 'v' + the result into e->b; false if it raised
static bool pool_item(SabfState *S, Enc *e, const Buf *in, int base, int line) {
    jmp_buf on_error;
    volatile int depth = S->depth, frames = S->frame_count;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {  // as an except clause leaves things
        S->depth = depth;
        S->frame_count = frames;
        return false;
    }
    Dec d = {S, (const unsigned char *)in->p, (const unsigned char *)in->p + in->len, line, "workers"};
    push(S, decode(&d, 0));
    Value v = sabf_call(S, S->stack[base], &S->stack[S->sp - 1], 1, line);
    push(S, v);
    put_u8(e, 'v');
    encode(e, v, 0);
    return true;
}

// A worker: reads an item, sends back its result, until the script closes the socket (or sys.exit() in fn)
static void SABF_NORETURN pool_worker(SabfState *S, int sock, int out, pid_t parent, int base, int line) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent) _exit(1);
    prctl(PR_SET_NAME, "sabf: worker");
    if (dup2(out, 1) < 0) _exit(1);
    close(out);
    Buf in = {NULL, 0, 0}, b = {NULL, 0, 0};
    Enc e = {S, &b, "workers(): the result", "which can't leave its worker", line};
    for (;;) {
        int64_t size;
        if (!read_full(sock, &size, sizeof(size))) _exit(0);  // the pool was closed
        if (size < 0 || (uint64_t)size > SIZE_MAX / 2) _exit(1);
        if (in.cap < (size_t)size) {
            char *p = realloc(in.p, (size_t)size);
            if (!p) _exit(70);
            in.p = p;
            in.cap = (size_t)size;
        }
        if (!read_full(sock, in.p, (size_t)size)) _exit(0);
        in.len = (size_t)size;
        S->sp = base + 1;
        b.len = 0;
        bool exit = false;
        size = 0;
        if (!buf_put(&b, &size, sizeof(size))) _exit(70);
        if (!pool_item(S, &e, &in, base, line) && !failure_record(S, &e, sizeof(size), base + 1, &exit)) _exit(70);
        size = (int64_t)(b.len - sizeof(size));
        memcpy(b.p, &size, sizeof(size));
        fflush(stdout);  // its output is in the pipe before its result is in the socket
        if (!send_full(sock, b.p, b.len) || exit) _exit(0);
    }
}

static bool send_fds(int sock, const TplReply *rep, int fd1, int fd2) {
    struct iovec iov = {(void *)rep, sizeof(*rep)};
    union {
        struct cmsghdr h;
        char           space[CMSG_SPACE(2 * sizeof(int))];
    } c;
    memset(&c, 0, sizeof(c));
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = c.space;
    m.msg_controllen = sizeof(c.space);
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(2 * sizeof(int));
    int fds[2] = {fd1, fd2};
    memcpy(CMSG_DATA(h), fds, sizeof(fds));
    for (;;) {
        ssize_t k = sendmsg(sock, &m, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        return k == (ssize_t)sizeof(*rep);
    }
}

// The template: starts, kills and reaps workers when the script asks, until the script closes the socket
static void SABF_NORETURN template_main(SabfState *S, int sock, pid_t script, int count, int base, int line) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != script) _exit(1);
    prctl(PR_SET_NAME, "sabf: workers");
    signal(SIGCHLD, SIG_DFL);  // a worker stays a zombie until it's reaped here, so a pid it kills is never reused
    drop_inherited(S);
    S->worker = true;
    pid_t *pids = calloc((size_t)count, sizeof(pid_t));
    if (!pids) _exit(70);
    for (;;) {
        TplAsk ask;
        if (!read_full(sock, &ask, sizeof(ask))) _exit(0);  // the pool was closed: the workers die with this process
        if (ask.slot < 0 || ask.slot >= count) _exit(1);
        TplReply rep = {0, 0, 0, 0};
        bool sent;
        if (ask.op == 'K') {
            if (pids[ask.slot] > 0) {
                kill(pids[ask.slot], SIGKILL);
                while (waitpid(pids[ask.slot], &rep.status, 0) < 0 && errno == EINTR) {}
                rep.had = 1;
                pids[ask.slot] = 0;
            }
            sent = send_full(sock, &rep, sizeof(rep));
        } else {
            int sv[2] = {-1, -1}, o[2] = {-1, -1};
            pid_t pid = -1, self = getpid();
            if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0 || pipe2(o, O_CLOEXEC) != 0) {
                rep.err = errno;
            } else if ((pid = fork()) == 0) {
                close(sock);
                close(sv[0]);
                close(o[0]);
                pool_worker(S, sv[1], o[1], self, base, line);
            } else if (pid < 0) {
                rep.err = errno;
            }
            rep.pid = pid;
            if (pid > 0) pids[ask.slot] = pid;
            if (sv[1] >= 0) close(sv[1]);
            if (o[1] >= 0) close(o[1]);
            sent = pid > 0 ? send_fds(sock, &rep, sv[0], o[0]) : send_full(sock, &rep, sizeof(rep));
            if (sv[0] >= 0) close(sv[0]);
            if (o[0] >= 0) close(o[0]);
        }
        if (!sent) _exit(0);
    }
}

// ---- in the script ----

static Value stream_of(ObjStream *s) { return obj_value(VAL_STREAM, &s->obj); }
static ObjList *klist(ObjStream *s, int k) { return AS_LIST(AS_LIST(s->keep)->items[k]); }
static int queued(ObjStream *s, WPool *p) { return klist(s, K_QUEUE)->count / 2 - p->qhead; }
static int done_count(ObjStream *s, WPool *p) { return klist(s, K_DONE)->count / 3 - p->dhead; }

static int64_t pending_of(ObjStream *s) {
    if (s->fd < 0 || !s->data) return 0;
    WPool *p = s->data;
    return (int64_t)queued(s, p) + p->busy + done_count(s, p);
}

// Takes `width` values from the front of a list used as a queue (head counts entries); no allocation
static void list_shift(ObjList *l, int *head, int width) {
    for (int k = 0; k < width; ++k) l->items[*head * width + k] = make_nil();
    if (++*head * width == l->count) {
        l->count = 0;
        *head = 0;
    } else if (*head >= 64 && *head * width * 2 >= l->count) {
        memmove(l->items, l->items + *head * width, sizeof(Value) * (size_t)(l->count - *head * width));
        l->count -= *head * width;
        *head = 0;
    }
}

static void close_fd(int epfd, int *fd) {
    if (*fd < 0) return;
    epoll_ctl(epfd, EPOLL_CTL_DEL, *fd, NULL);  // a forked child may hold a copy, which would keep it in the set
    close(*fd);
    *fd = -1;
}

static void pool_clear(ObjStream *s) {  // what close() drops: the queue, the running items, unread results
    if (s->keep.type != VAL_LIST) return;
    ObjList *r = klist(s, K_RUNNING);
    for (int i = 0; i < r->count; ++i) r->items[i] = make_nil();
    klist(s, K_QUEUE)->count = klist(s, K_DONE)->count = 0;
    if (s->data) ((WPool *)s->data)->qhead = ((WPool *)s->data)->dhead = 0;
}

static void pool_close(ObjStream *s) {
    WPool *p = s->data;
    if (p) {
        for (int i = 0; i < p->count; ++i) {
            Slot *w = &p->w[i];
            if (w->sock >= 0) close(w->sock);
            if (w->out >= 0) close(w->out);
            buf_free(&w->send);
            buf_free(&w->res);
            buf_free(&w->text);
        }
        if (p->tsock >= 0) close(p->tsock);
        if (p->tfd >= 0) close(p->tfd);
        if (p->tpl > 0) {  // its workers die with it
            kill(p->tpl, SIGKILL);
            while (waitpid(p->tpl, NULL, 0) < 0 && errno == EINTR) {}
        }
        buf_free(&p->enc);
        free(p);
    }
    if (s->fd >= 0) close(s->fd);
    s->data = NULL;
}

// In a forked child (drop_inherited): only this process's copies of the fds; the template isn't touched
static void pool_drop(ObjStream *s) {
    WPool *p = s->data;
    if (!p) return;
    for (int i = 0; i < p->count; ++i) {
        if (p->w[i].sock >= 0) close(p->w[i].sock);
        if (p->w[i].out >= 0) close(p->w[i].out);
        p->w[i].sock = p->w[i].out = -1;
    }
    if (p->tsock >= 0) close(p->tsock);
    if (p->tfd >= 0) close(p->tfd);
    p->tsock = p->tfd = -1;
    p->tpl = 0;
}

static void SABF_NORETURN template_died(SabfState *S, ObjStream *s, int line) {
    WPool *p = s->data;
    pid_t pid = p->tpl;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    p->tpl = 0;
    char how[96];
    describe_end(how, sizeof(how), status);
    pool_clear(s);
    stream_close(s);
    sabf_raise(S, ERR_RUNTIME, line, "workers(): the pool's template process (pid %d) %s; the pool is closed",
               (int)pid, how);
}

// Asks the template; for 'S' the new worker's socket and stdout come in fds
static void tpl_ask(SabfState *S, ObjStream *s, int op, int slot, TplReply *rep, int fds[2], int line) {
    WPool *p = s->data;
    TplAsk ask = {op, slot};
    if (!send_full(p->tsock, &ask, sizeof(ask))) template_died(S, s, line);
    struct iovec iov = {rep, sizeof(*rep)};
    union {
        struct cmsghdr h;
        char           space[CMSG_SPACE(2 * sizeof(int))];
    } c;
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = c.space;
    m.msg_controllen = sizeof(c.space);
    ssize_t k;
    while ((k = recvmsg(p->tsock, &m, MSG_CMSG_CLOEXEC)) < 0 && errno == EINTR) {}
    if (k <= 0) template_died(S, s, line);
    if (fds) {
        fds[0] = fds[1] = -1;
        for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
            if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS && h->cmsg_len == CMSG_LEN(2 * sizeof(int)))
                memcpy(fds, CMSG_DATA(h), 2 * sizeof(int));
    }
    if (k < (ssize_t)sizeof(*rep) && !read_full(p->tsock, (char *)rep + k, sizeof(*rep) - (size_t)k)) {
        if (fds && fds[0] >= 0) close(fds[0]);
        if (fds && fds[1] >= 0) close(fds[1]);
        template_died(S, s, line);
    }
}

static bool watch(int epfd, int fd, uint32_t events, uint32_t tag, int op) {
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.u32 = tag;
    return epoll_ctl(epfd, op, fd, &ev) == 0;
}

// Kills and reaps slot i's worker (through the template): its wait status, or -1 if it had none
static int slot_kill(SabfState *S, ObjStream *s, int i, int line) {
    WPool *p = s->data;
    Slot *w = &p->w[i];
    TplReply rep;
    tpl_ask(S, s, 'K', i, &rep, NULL, line);
    if (w->out >= 0) {  // it's reaped: all it printed is in the pipe (R4)
        bool full = false;
        drain(w->out, &w->text, true, &full);
    }
    close_fd(s->fd, &w->sock);
    close_fd(s->fd, &w->out);
    w->res.len = w->send.len = w->sent = 0;
    return rep.had ? rep.status : -1;
}

// A new worker in slot i, which has none; OSError if it can't be started
static void slot_start(SabfState *S, ObjStream *s, int i, int line) {
    WPool *p = s->data;
    Slot *w = &p->w[i];
    TplReply rep;
    int fds[2];
    tpl_ask(S, s, 'S', i, &rep, fds, line);
    int err = rep.pid <= 0 ? rep.err : fds[0] < 0 || fds[1] < 0 ? EMFILE : 0;  // EMFILE: we couldn't take the fds
    if (!err) {
        fcntl(fds[0], F_SETFL, O_NONBLOCK);
        fcntl(fds[1], F_SETFL, O_NONBLOCK);
        if (!watch(s->fd, fds[0], EPOLLIN, (uint32_t)i * 2, EPOLL_CTL_ADD) ||
            !watch(s->fd, fds[1], EPOLLIN, (uint32_t)i * 2 + 1, EPOLL_CTL_ADD)) {
            err = errno;
            epoll_ctl(s->fd, EPOLL_CTL_DEL, fds[0], NULL);
        }
    }
    if (err) {
        if (fds[0] >= 0) close(fds[0]);
        if (fds[1] >= 0) close(fds[1]);
        sabf_raise(S, ERR_OS, line, "workers(): can't start a worker: %s", strerror(err ? err : EAGAIN));
    }
    w->sock = fds[0];
    w->out = fds[1];
    w->busy = false;
    w->deadline = 0;
    w->res.len = w->send.len = w->sent = w->text.len = 0;
}

// Adds an entry to K_DONE: v (rooted), the worker's output for it, how
static void done_add(SabfState *S, ObjStream *s, Value v, Slot *w, int how) {
    int base = S->sp;
    push(S, w->text.len ? make_bytes(S, (const unsigned char *)w->text.p, w->text.len) : make_nil());
    w->text.len = 0;
    list_append(S, klist(s, K_DONE), v);
    list_append(S, klist(s, K_DONE), S->stack[base]);
    list_append(S, klist(s, K_DONE), make_int(how));
    S->sp = base;
}

// Slot i's item has ended: with the record in its res buffer (rec), or else with a `kind` error saying `why`
static void item_end(SabfState *S, ObjStream *s, int i, bool rec, int kind, const char *why, int line) {
    WPool *p = s->data;
    Slot *w = &p->w[i];
    int base = S->sp;
    push(S, klist(s, K_RUNNING)->items[i]);
    klist(s, K_RUNNING)->items[i] = make_nil();
    w->busy = false;
    p->busy--;
    w->deadline = 0;
    w->send.len = w->sent = 0;
    if (w->out >= 0) {  // the worker printed before it sent the result
        bool full = false;
        if (!drain(w->out, &w->text, true, &full)) close_fd(s->fd, &w->out);
    }
    Value v;
    int how = DONE_RESULT;
    if (rec) {
        int64_t size;
        memcpy(&size, w->res.p, sizeof(size));
        w->res.len = 0;  // the bytes stay where they are until the next read
        Dec d = {S, (const unsigned char *)w->res.p + sizeof(size),
                 (const unsigned char *)w->res.p + sizeof(size) + size, line, "workers"};
        int tag = take_u8(&d);
        if (tag == 'x') {
            push(S, new_list(S, 2));
            list_append(S, AS_LIST(S->stack[S->sp - 1]), make_int(take_i64(&d)));
            size_t n = take_len(&d);
            Value message = make_string(S, (const char *)d.p, n);
            list_append(S, AS_LIST(S->stack[S->sp - 1]), message);
            done_add(S, s, make_tuple(S->stack[S->sp - 1]), w, DONE_EXIT);
            S->sp = base;
            return;
        }
        if (tag != 'v' && tag != 'e') broken(&d);
        v = decode(&d, 0);
        if (d.p != d.end || (tag == 'e' && v.type != VAL_ERROR)) broken(&d);
        if (tag == 'e' && !p->collect) how = DONE_RAISE;
    } else {
        push(S, make_string(S, why, strlen(why)));
        v = new_error(S, S->kinds[kind], S->stack[S->sp - 1], line, make_nil());
        pop(S, 1);
        if (!p->collect) how = DONE_RAISE;
    }
    push(S, v);
    if (v.type == VAL_ERROR) add_item(S, v, S->stack[base], -1, "workers");
    if (how == DONE_RESULT) {
        push(S, new_list(S, 2));
        list_append(S, AS_LIST(S->stack[S->sp - 1]), S->stack[base]);
        list_append(S, AS_LIST(S->stack[S->sp - 1]), S->stack[base + 1]);
        S->stack[base + 1] = make_tuple(S->stack[S->sp - 1]);
    }
    done_add(S, s, S->stack[base + 1], w, how);
    S->sp = base;
}

// Slot i's worker is gone (or killed for its timeout, why_kind ERR_TIMEOUT): its item gets an error, and a new
// worker takes the slot
static void slot_lost(SabfState *S, ObjStream *s, int i, int why_kind, int line) {
    WPool *p = s->data;
    int status = slot_kill(S, s, i, line);
    if (p->w[i].busy) {
        char why[160], how[96];
        if (why_kind == ERR_TIMEOUT) {
            format_duration(how, sizeof(how), p->timeout);
            snprintf(why, sizeof(why), "workers(): the item timed out after %s", how);
        } else {
            if (status != -1 && WIFSIGNALED(status)) describe_end(how, sizeof(how), status);
            else if (status != -1) snprintf(how, sizeof(how), "ended without a result (exit code %d)", WEXITSTATUS(status));
            else snprintf(how, sizeof(how), "ended without a result");
            snprintf(why, sizeof(why), "workers(): the worker running the item %s", how);
        }
        item_end(S, s, i, false, why_kind, why, line);
    }
    slot_start(S, s, i, line);
}

// Reads slot i's socket: a whole result ends its item; the end of the socket means the worker is gone
static void slot_read(SabfState *S, ObjStream *s, int i, int line) {
    WPool *p = s->data;
    Slot *w = &p->w[i];
    if (w->sock < 0) return;
    bool full = false;
    bool open = drain(w->sock, &w->res, false, &full);
    if (full) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    int64_t size = -1;
    if (w->res.len >= sizeof(size)) memcpy(&size, w->res.p, sizeof(size));
    if (size >= 0 && w->res.len - sizeof(size) >= (uint64_t)size) {
        if (w->busy && w->res.len - sizeof(size) == (uint64_t)size) item_end(S, s, i, true, 0, NULL, line);
        else open = false;  // more than one result, or one nobody asked for: not a worker to trust
    } else if (size < -1) {
        open = false;
    }
    if (!open) slot_lost(S, s, i, ERR_RUNTIME, line);
}

static void slot_write(SabfState *S, ObjStream *s, int i, const char *data, size_t n, int line) {
    Slot *w = &((WPool *)s->data)->w[i];
    ssize_t k;
    while ((k = send(w->sock, data, n, MSG_NOSIGNAL | MSG_DONTWAIT)) < 0 && errno == EINTR) {}
    if (k < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return;  // the worker is gone: its socket's end says so
    if (k < 0) k = 0;
    if ((size_t)k == n) return;
    w->send.len = w->sent = 0;
    if (!buf_put(&w->send, data + k, n - (size_t)k)) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    watch(s->fd, w->sock, EPOLLIN | EPOLLOUT, (uint32_t)i * 2, EPOLL_CTL_MOD);
}

static void slot_flush(ObjStream *s, int i) {
    Slot *w = &((WPool *)s->data)->w[i];
    while (w->sent < w->send.len) {
        ssize_t k = send(w->sock, w->send.p + w->sent, w->send.len - w->sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (k < 0 && errno == EINTR) continue;
        if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (k <= 0) break;  // gone
        w->sent += (size_t)k;
    }
    w->send.len = w->sent = 0;
    watch(s->fd, w->sock, EPOLLIN, (uint32_t)i * 2, EPOLL_CTL_MOD);
}

// Hands queued items to free workers, oldest first
static void dispatch(SabfState *S, ObjStream *s, int line) {
    WPool *p = s->data;
    for (int i = 0; i < p->count && queued(s, p) > 0; ++i) {
        Slot *w = &p->w[i];
        if (w->busy || w->sock < 0) continue;
        ObjList *q = klist(s, K_QUEUE);
        Value rec = q->items[2 * p->qhead + 1];
        klist(s, K_RUNNING)->items[i] = q->items[2 * p->qhead];
        list_shift(q, &p->qhead, 2);
        push(S, rec);
        w->busy = true;
        p->busy++;
        w->deadline = p->timeout > 0 ? monotonic_seconds() + p->timeout : 0;
        slot_write(S, s, i, AS_STRING(rec)->chars, AS_STRING(rec)->len, line);
        pop(S, 1);
    }
}

// The timer at the first deadline (nothing if there's none)
static void arm(WPool *p) {
    double first = 0;
    for (int i = 0; i < p->count; ++i)
        if (p->w[i].busy && p->w[i].deadline > 0 && (first == 0 || p->w[i].deadline < first)) first = p->w[i].deadline;
    if (first == p->armed) return;
    struct itimerspec t;
    memset(&t, 0, sizeof(t));
    if (first > 0) {
        t.it_value.tv_sec = (time_t)first;
        t.it_value.tv_nsec = (long)((first - (double)t.it_value.tv_sec) * 1e9) + 1;  // not before the deadline
        if (t.it_value.tv_nsec > 999999999) t.it_value.tv_nsec = 999999999;
    }
    timerfd_settime(p->tfd, TFD_TIMER_ABSTIME, &t, NULL);
    p->armed = first;
}

// Waits up to ms (-1: no limit, 0: not at all) for something to happen, then handles all of it: results, output,
// workers that died or ran out of time, then hands out queued items
static void pool_step(SabfState *S, ObjStream *s, int ms, int line) {
    struct epoll_event ev[64];
    for (;;) {
        int n = epoll_wait(s->fd, ev, 64, ms);
        if (n < 0 && errno != EINTR) sabf_raise(S, ERR_OS, line, "workers(): %s", strerror(errno));
        WPool *p = s->data;
        for (int k = 0; k < n; ++k) {
            uint32_t tag = ev[k].data.u32;
            if (tag == TAG_TEMPLATE) template_died(S, s, line);
            if (tag == TAG_TIMER) {
                uint64_t ticks;
                if (read(p->tfd, &ticks, sizeof(ticks)) < 0) {}
                p->armed = 0;  // set it again, even to the same deadline
                continue;
            }
            int i = (int)(tag / 2);
            if (i >= p->count) continue;
            Slot *w = &p->w[i];
            if (tag & 1) {
                bool full = false;
                if (w->out >= 0 && !drain(w->out, &w->text, true, &full)) close_fd(s->fd, &w->out);
                if (full) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
                continue;
            }
            if (w->send.len) slot_flush(s, i);
            slot_read(S, s, i, line);
        }
        if (n < 64) break;
        ms = 0;
    }
    WPool *p = s->data;
    double now = monotonic_seconds();
    for (int i = 0; i < p->count; ++i) {
        Slot *w = &p->w[i];
        if (w->busy && w->deadline > 0 && now >= w->deadline) {
            slot_read(S, s, i, line);  // a result that's in by now counts
            if (w->busy) slot_lost(S, s, i, ERR_TIMEOUT, line);
        }
        if (w->sock < 0) slot_start(S, s, i, line);  // one that couldn't be started before
    }
    dispatch(S, s, line);
    arm(p);
}

// The next finished entry: its output printed, then the (item, result) tuple returned, or its error raised
static Value pool_take(SabfState *S, ObjStream *s) {
    WPool *p = s->data;
    ObjList *d = klist(s, K_DONE);
    Value v = d->items[3 * p->dhead], text = d->items[3 * p->dhead + 1];
    int how = (int)d->items[3 * p->dhead + 2].as.i;
    if (text.type == VAL_BYTES) {
        fwrite(AS_STRING(text)->chars, 1, AS_STRING(text)->len, stdout);
        fflush(stdout);
    }
    list_shift(d, &p->dhead, 3);  // nothing allocates from here: v is safe
    if (how == DONE_RESULT) return v;
    if (how == DONE_EXIT) {
        S->exit_code = (int)AS_LIST(v)->items[0].as.i;
        set_err_text(S, AS_LIST(v)->items[1]);
        S->exiting = true;
        sabf_rethrow(S);
    }
    ObjError *e = AS_ERROR(v);
    S->err_kind = e->kind;
    set_err_text(S, e->message);
    S->err_line = e->line;
    S->err_details = e->details;
    sabf_rethrow(S);
}

// The stream's next: an (item, result) tuple; with nothing pending, nil (the end of a `for`) to a caller that would
// wait, and VAL_UNDEF to one that wouldn't (events(): the pool has nothing yet)
static Value pool_next(SabfState *S, ObjStream *s, double until, int line) {
    pool_step(S, s, 0, line);
    for (;;) {
        if (done_count(s, s->data) > 0) return pool_take(S, s);
        if (pending_of(s) == 0) return until < 0 ? make_undef() : make_nil();
        int ms;
        if (until < 0 || !until_ms(S, until, &ms, line)) return make_undef();
        pool_step(S, s, ms, line);
    }
}

static Value pool_send(SabfState *S, Value target, Value *args, int argc, const char *const *kwnames, int kwcount,
                       int line) {
    static const char *const params[] = {NULL, "wait"};
    expect_argc(S, "send", argc, 1, 2, line);
    argc = bind_keywords(S, "send", params, 2, false, args, argc, kwnames, kwcount, line);
    bool wait = false;
    if (argc > 1 && args[1].type != VAL_NIL) {
        if (args[1].type != VAL_BOOL)
            sabf_raise(S, ERR_TYPE, line, "send() wait must be true or false, not %s", value_type_to_string(args[1].type));
        wait = args[1].as.i != 0;
    }
    ObjStream *s = AS_STREAM(target);
    if (s->inherited) raise_inherited(S, &s->obj, line);
    if (s->fd < 0) sabf_raise(S, ERR_VALUE, line, "send(): the workers pool is closed");
    WPool *p = s->data;
    Enc e = {S, &p->enc, "send(): the item", "which can't be sent to a worker", line};
    int64_t size = 0;
    p->enc.len = 0;
    put(&e, &size, sizeof(size));
    encode(&e, args[0], 0);
    size = (int64_t)(p->enc.len - sizeof(size));
    memcpy(p->enc.p, &size, sizeof(size));
    int base = S->sp;
    push(S, make_bytes(S, (const unsigned char *)p->enc.p, p->enc.len));
    pool_step(S, s, 0, line);  // a worker may have become free
    for (;;) {
        p = s->data;
        int q = queued(s, p), idle = 0;
        for (int i = 0; i < p->count; ++i) idle += !p->w[i].busy && p->w[i].sock >= 0;
        if (q < p->queue_max || idle > q) break;
        if (!wait) {
            ObjList *keep = AS_LIST(s->keep);
            keep->items[K_DROPPED].as.i++;
            S->sp = base;
            return make_bool(0);
        }
        int ms;
        until_ms(S, 0, &ms, line);  // no limit, but a serve hook's
        pool_step(S, s, ms, line);
    }
    list_append(S, klist(s, K_QUEUE), args[0]);
    list_append(S, klist(s, K_QUEUE), S->stack[base]);
    dispatch(S, s, line);
    arm(s->data);
    S->sp = base;
    return make_bool(1);
}

static bool pool_attribute(ObjStream *s, const char *name, Value *out) {
    if (strcmp(name, "pending") == 0) *out = make_int(pending_of(s));
    else if (strcmp(name, "dropped") == 0) *out = AS_LIST(s->keep)->items[K_DROPPED];
    else return false;
    return true;
}

static bool pool_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                        const char *const *kwnames, int kwcount, int line, Value *out) {
    if (strcmp(name, "send") == 0) {
        *out = pool_send(S, target, args, argc, kwnames, kwcount, line);
        return true;
    }
    if (strcmp(name, "close") != 0) return false;
    if (kwcount) sabf_raise(S, ERR_TYPE, line, "close() takes no keyword arguments");
    expect_argc(S, name, argc, 0, 0, line);
    pool_clear(AS_STREAM(target));
    stream_close(AS_STREAM(target));
    *out = make_nil();
    return true;
}

static void pool_format(ObjStream *s, char *text, size_t size) {
    if (s->fd < 0) snprintf(text, size, "<workers: %lld, closed>", (long long)s->num);
    else snprintf(text, size, "<workers: %lld, %lld pending, %lld dropped>", (long long)s->num,
                  (long long)pending_of(s), (long long)AS_LIST(s->keep)->items[K_DROPPED].as.i);
}

static const StreamOps pool_ops = {pool_attribute, pool_method, pool_format, pool_drop, true, true};

static Value native_workers(SabfState *S, int argc, Value *args, int line) {
    // fn, count, queue, timeout, errors (keywords fill the slots after argc with nil)
    Value a[5];
    for (int i = 0; i < 5; ++i) a[i] = i < argc ? args[i] : make_nil();
    expect_argc(S, "workers", argc, 1, 5, line);
    if (a[0].type != VAL_FUNCTION && a[0].type != VAL_NATIVE && a[0].type != VAL_KIND)
        sabf_raise(S, ERR_TYPE, line, "workers() fn must be a function, not %s", value_type_to_string(a[0].type));
    int count = 4, queue = 10000;
    if (a[1].type != VAL_NIL) {
        if (!int_like(a[1]))
            sabf_raise(S, ERR_TYPE, line, "workers() count must be an int, not %s", value_type_to_string(a[1].type));
        if (a[1].as.i < 1 || a[1].as.i > WORKERS_MAX)
            sabf_raise(S, ERR_VALUE, line, "workers() count must be 1 to %d", WORKERS_MAX);
        count = (int)a[1].as.i;
    }
    if (a[2].type != VAL_NIL) {
        if (!int_like(a[2]))
            sabf_raise(S, ERR_TYPE, line, "workers() queue must be an int, not %s", value_type_to_string(a[2].type));
        if (a[2].as.i < 0 || a[2].as.i > QUEUE_LIMIT)
            sabf_raise(S, ERR_VALUE, line, "workers() queue must be 0 to %d", QUEUE_LIMIT);
        queue = (int)a[2].as.i;
    }
    double timeout = 0;
    if (a[3].type != VAL_NIL) {
        if (a[3].type != VAL_INT && a[3].type != VAL_FLOAT)
            sabf_raise(S, ERR_TYPE, line, "workers() timeout must be a number of seconds, not %s",
                       value_type_to_string(a[3].type));
        timeout = as_float(a[3]);
        if (!(timeout > 0 && timeout <= 1e9))
            sabf_raise(S, ERR_VALUE, line, "workers() timeout must be more than 0 and at most 1e9 seconds");
    }
    bool collect = false;
    if (a[4].type != VAL_NIL) {
        const char *e = a[4].type == VAL_STRING ? AS_STRING(a[4])->chars : "";
        if (a[4].type != VAL_STRING || (strcmp(e, "raise") != 0 && strcmp(e, "collect") != 0))
            sabf_raise(S, ERR_VALUE, line, "workers() errors must be \"raise\" or \"collect\"");
        collect = strcmp(e, "collect") == 0;
    }
    if (S->worker) sabf_raise(S, ERR_VALUE, line, "workers() can't be used in a parallel() or workers() worker");
    if (S->serve) sabf_raise(S, ERR_VALUE, line, "workers() can't be used in a serve hook");

    int base = S->sp;
    push(S, a[0]);  // stack[base]: fn, where the template's workers find it
    ObjStream *s = new_stream(S, "workers");
    push(S, stream_of(s));
    s->num = count;
    push(S, new_list(S, K_COUNT));
    for (int k = 0; k < K_COUNT; ++k) {
        Value v = k == K_DROPPED ? make_int(0) : new_list(S, k == K_RUNNING ? count : 0);
        push(S, v);
        list_append(S, AS_LIST(S->stack[base + 2]), v);
        pop(S, 1);
    }
    for (int i = 0; i < count; ++i) list_append(S, AS_LIST(AS_LIST(S->stack[base + 2])->items[K_RUNNING]), make_nil());
    s->keep = S->stack[base + 2];
    pop(S, 1);
    WPool *p = calloc(1, sizeof(WPool) + sizeof(Slot) * (size_t)count);
    if (!p) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    p->count = count;
    p->queue_max = queue;
    p->timeout = timeout;
    p->collect = collect;
    p->tsock = p->tfd = -1;
    for (int i = 0; i < count; ++i) p->w[i].sock = p->w[i].out = -1;
    s->data = p;
    s->next = pool_next;
    s->close = pool_close;  // from here on, closing the stream undoes everything
    s->ops = &pool_ops;
    s->fd = epoll_create1(EPOLL_CLOEXEC);
    if (s->fd < 0) sabf_raise(S, ERR_OS, line, "workers(): %s", strerror(errno));
    p->tfd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    int ts[2];
    if (p->tfd < 0 || !watch(s->fd, p->tfd, EPOLLIN, TAG_TIMER, EPOLL_CTL_ADD) ||
        socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ts) != 0) {
        int err = errno;
        stream_close(s);
        sabf_raise(S, ERR_OS, line, "workers(): %s", strerror(err));
    }
    fflush(stdout);
    fflush(stderr);
    pid_t script = getpid(), pid = fork();
    if (pid == 0) {
        serve_child(S);
        S->serve = NULL;
        close(ts[0]);
        template_main(S, ts[1], script, count, base, line);
    }
    int err = errno;
    close(ts[1]);
    if (pid < 0) {
        close(ts[0]);
        stream_close(s);
        sabf_raise(S, ERR_OS, line, "workers(): can't start the pool: %s", strerror(err));
    }
    p->tpl = pid;
    p->tsock = ts[0];
    if (!watch(s->fd, p->tsock, EPOLLIN, TAG_TEMPLATE, EPOLL_CTL_ADD)) {
        err = errno;
        stream_close(s);
        sabf_raise(S, ERR_OS, line, "workers(): %s", strerror(err));
    }

    // the workers; if one can't start, the pool is closed at once, not left to the collector
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        stream_close(AS_STREAM(S->stack[base + 1]));
        sabf_rethrow(S);
    }
    for (int i = 0; i < count; ++i) slot_start(S, s, i, line);
    S->error_jmp = outer;
    S->sp = base;
    return stream_of(s);
}

void define_parallel(SabfState *S) {
    static const char *const params[] = {NULL, NULL, "workers", "timeout", "errors"};
    define_builtin(S, "parallel", native_parallel, params, 5, false);
    static const char *const pool_params[] = {NULL, "count", "queue", "timeout", "errors"};
    define_builtin(S, "workers", native_workers, pool_params, 5, false);
}
