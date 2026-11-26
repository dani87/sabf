// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// serve.spoe(fn, listen=, timeout=1s, mode=): an agent for HAProxy's Stream Processing Offload Engine. HAProxy
// connects and sends NOTIFY frames holding messages (spoe-message: a name and arguments); each message goes
// to fn, or to the dict's function for its name (others are ignored), as a "message" namespace (name, args).
// The answer, a dict of variable -> value, comes back in the ACK as set-var actions (nil: unset-var) in
// the transaction scope, or another one with a "sess." / "req." / ... prefix. A handler that raises or runs
// past its time limit gets its variables dropped and the variable "error" (1) set instead, and is reported
// on stderr. The listening, the loop, stopping and the time limits are serve.c's.
//
// SPOP 2.0 (doc/SPOE.txt and src/mux_spop.c in HAProxy): frames are a 4-byte big-endian length (not counting
// itself), then TYPE (1 byte), FLAGS (4 bytes), STREAM-ID and FRAME-ID (varints), then the payload. No
// fragmentation; pipelining is announced, which only means HAProxy may send the next NOTIFY before our ACK:
// frames are answered in order, one at a time.

#define _GNU_SOURCE  // sigset_t in serve.h
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "serve.h"

enum {
    F_HAPROXY_HELLO = 1, F_HAPROXY_DISCONNECT = 2, F_NOTIFY = 3,
    F_AGENT_HELLO = 101, F_AGENT_DISCONNECT = 102, F_ACK = 103
};
enum { FL_FIN = 1, FL_ABORT = 2 };
enum { T_NULL, T_BOOL, T_INT32, T_UINT32, T_INT64, T_UINT64, T_IPV4, T_IPV6, T_STR, T_BIN };
enum { FL_TRUE = 0x10 };
enum { A_SET_VAR = 1, A_UNSET_VAR = 2 };
enum { SC_PROC, SC_SESS, SC_TXN, SC_REQ, SC_RES };
enum {  // AGENT-DISCONNECT status codes
    E_NONE = 0, E_IO = 1, E_TIMEOUT = 2, E_TOO_BIG = 3, E_INVALID = 4, E_NO_VERSION = 5, E_NO_FRAME_SIZE = 6,
    E_BAD_VERSION = 8, E_BAD_FRAME_SIZE = 9, E_FRAGMENTED = 10, E_RESOURCE = 13
};
enum {
    FRAME_MIN = 256,             // the smallest max-frame-size SPOP allows
    FRAME_CAP = 1024 * 1024,     // the largest we agree to (HAProxy's default is tune.bufsize - 4: 16380)
    HELLO_MAX = 16 * 1024        // a frame before HELLO (anything else on the port is refused quickly)
};

// ---- Reading ----

typedef struct {
    const uint8_t *p, *end;
} Rd;

// HAProxy's varint (also its peers protocol): < 240 in one byte, else 4 bits, then 7 bits a byte
static bool rd_varint(Rd *r, uint64_t *out) {
    if (r->p >= r->end) return false;
    uint64_t v = *r->p++;
    if (v >= 240) {
        unsigned shift = 4;
        uint8_t b;
        do {
            if (r->p >= r->end || shift > 60) return false;
            b = *r->p++;
            v += (uint64_t)b << shift;
            shift += 7;
        } while (b >= 128);
    }
    *out = v;
    return true;
}

static bool rd_bytes(Rd *r, const uint8_t **s, size_t *len) {
    uint64_t n;
    if (!rd_varint(r, &n) || n > (uint64_t)(r->end - r->p)) return false;
    *s = r->p;
    *len = (size_t)n;
    r->p += n;
    return true;
}

typedef struct {
    int type;
    bool b;
    uint64_t u;          // the ints, as sent
    const uint8_t *s;    // IPV4 IPV6 STR BIN
    size_t len;
} Datum;

static bool rd_datum(Rd *r, Datum *d) {
    if (r->p >= r->end) return false;
    uint8_t t = *r->p++;
    d->type = t & 0x0F;
    switch (d->type) {
    case T_NULL: return true;
    case T_BOOL: d->b = (t & 0xF0) == FL_TRUE; return true;
    case T_INT32: case T_UINT32: case T_INT64: case T_UINT64: return rd_varint(r, &d->u);
    case T_IPV4: case T_IPV6:
        d->len = d->type == T_IPV4 ? 4 : 16;
        if ((size_t)(r->end - r->p) < d->len) return false;
        d->s = r->p;
        r->p += d->len;
        return true;
    case T_STR: case T_BIN: return rd_bytes(r, &d->s, &d->len);
    default: return false;
    }
}

static bool is_int_type(int t) { return t == T_INT32 || t == T_UINT32 || t == T_INT64 || t == T_UINT64; }

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

// ---- Writing (into a plain buffer) ----

typedef struct {
    uint8_t *p;
    size_t len, cap;
    bool failed;  // out of memory
} Wr;

static void wr(Wr *w, const void *data, size_t len) {
    if (w->failed) return;
    if (!serve_grow((char **)&w->p, &w->cap, w->len + len)) {
        w->failed = true;
        return;
    }
    memcpy(w->p + w->len, data, len);
    w->len += len;
}

static void wr_byte(Wr *w, uint8_t b) { wr(w, &b, 1); }

static void wr_varint(Wr *w, uint64_t v) {
    uint8_t b[10];
    int n = 0;
    if (v < 240) {
        b[n++] = (uint8_t)v;
    } else {
        b[n++] = (uint8_t)(v | 240);
        v = (v - 240) >> 4;
        while (v >= 128) {
            b[n++] = (uint8_t)(v | 128);
            v = (v - 128) >> 7;
        }
        b[n++] = (uint8_t)v;
    }
    wr(w, b, (size_t)n);
}

static void wr_bytes(Wr *w, const void *s, size_t len) {
    wr_varint(w, len);
    wr(w, s, len);
}

static void wr_text(Wr *w, const char *s) { wr_bytes(w, s, strlen(s)); }

// The frame header, with room for the length (filled in by wr_end)
static void wr_frame(Wr *w, uint8_t type, uint64_t stream, uint64_t frame) {
    static const uint8_t room[4] = {0}, fin[4] = {0, 0, 0, FL_FIN};
    w->len = 0;
    wr(w, room, 4);
    wr_byte(w, type);
    wr(w, fin, 4);
    wr_varint(w, stream);
    wr_varint(w, frame);
}

static void wr_end(Wr *w) {
    if (w->failed) return;
    uint32_t n = (uint32_t)(w->len - 4);
    w->p[0] = (uint8_t)(n >> 24);
    w->p[1] = (uint8_t)(n >> 16);
    w->p[2] = (uint8_t)(n >> 8);
    w->p[3] = (uint8_t)n;
}

// ---- Connection-level frames ----

// AGENT-DISCONNECT, then close; status 0 is a normal close
static void disconnect(Conn *c, int status, const char *message) {
    if (c->close_after) return;
    Wr w = {0};
    wr_frame(&w, F_AGENT_DISCONNECT, 0, 0);
    wr_text(&w, "status-code");
    wr_byte(&w, T_UINT32);
    wr_varint(&w, (uint64_t)status);
    wr_text(&w, "message");
    wr_byte(&w, T_STR);
    wr_text(&w, message);
    wr_end(&w);
    if (!w.failed) serve_queue(c, (const char *)w.p, w.len);
    free(w.p);
    c->close_after = true;
    if (status != E_NONE) {
        fflush(stdout);
        fprintf(stderr, "serve.spoe: closing a connection from HAProxy: %s (status %d)\n", message, status);
        fflush(stderr);
    }
}

void spoe_stop(Conn *c) { disconnect(c, E_NONE, "agent is stopping"); }

static bool version_offered(const uint8_t *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        while (i < len && (s[i] == ' ' || s[i] == '\t')) ++i;
        size_t start = i;
        while (i < len && s[i] != ',' && s[i] != ' ' && s[i] != '\t') ++i;
        if (i - start == 3 && memcmp(s + start, "2.0", 3) == 0) return true;
        while (i < len && s[i] != ',') ++i;
        if (i < len) ++i;
    }
    return false;
}

// HAPROXY-HELLO: the version, HAProxy's max-frame-size and capabilities; a health check closes after
static void hello(Conn *c, Rd *r) {
    bool version = false, has_version = false, healthcheck = false;
    uint64_t size = 0;
    bool has_size = false;
    while (r->p < r->end) {
        const uint8_t *key;
        size_t klen;
        Datum d;
        if (!rd_bytes(r, &key, &klen) || !rd_datum(r, &d)) {
            disconnect(c, E_INVALID, "invalid HAPROXY-HELLO frame");
            return;
        }
        if (klen == 18 && memcmp(key, "supported-versions", 18) == 0 && d.type == T_STR) {
            has_version = true;
            version = version_offered(d.s, d.len);
        } else if (klen == 14 && memcmp(key, "max-frame-size", 14) == 0 && is_int_type(d.type)) {
            has_size = true;
            size = d.u;
        } else if (klen == 11 && memcmp(key, "healthcheck", 11) == 0 && d.type == T_BOOL) {
            healthcheck = d.b;
        }
    }
    int status = !has_version ? E_NO_VERSION : !version ? E_BAD_VERSION : !has_size ? E_NO_FRAME_SIZE
               : size < FRAME_MIN ? E_BAD_FRAME_SIZE : E_NONE;
    if (status != E_NONE) {
        disconnect(c, status, status == E_NO_VERSION ? "HAPROXY-HELLO has no supported-versions"
                            : status == E_BAD_VERSION ? "HAProxy doesn't offer SPOP version 2.0"
                            : status == E_NO_FRAME_SIZE ? "HAPROXY-HELLO has no max-frame-size"
                            : "HAProxy's max-frame-size is below 256");
        return;
    }
    c->frame_max = size > FRAME_CAP ? FRAME_CAP : (uint32_t)size;

    Wr w = {0};
    wr_frame(&w, F_AGENT_HELLO, 0, 0);
    wr_text(&w, "version");
    wr_byte(&w, T_STR);
    wr_text(&w, "2.0");
    wr_text(&w, "max-frame-size");
    wr_byte(&w, T_UINT32);
    wr_varint(&w, c->frame_max);
    wr_text(&w, "capabilities");
    wr_byte(&w, T_STR);
    wr_text(&w, "pipelining");
    wr_end(&w);
    if (w.failed) {
        free(w.p);
        disconnect(c, E_RESOURCE, "out of memory");
        return;
    }
    serve_queue(c, (const char *)w.p, w.len);
    free(w.p);
    if (healthcheck) c->close_after = true;
}

// HAPROXY-DISCONNECT: answered, then closed; an error HAProxy reports goes to stderr
static void haproxy_disconnect(Conn *c, Rd *r) {
    uint64_t status = 0;
    const uint8_t *msg = (const uint8_t *)"";
    size_t mlen = 0;
    while (r->p < r->end) {
        const uint8_t *key;
        size_t klen;
        Datum d;
        if (!rd_bytes(r, &key, &klen) || !rd_datum(r, &d)) break;
        if (klen == 11 && memcmp(key, "status-code", 11) == 0 && is_int_type(d.type)) status = d.u;
        else if (klen == 7 && memcmp(key, "message", 7) == 0 && d.type == T_STR) msg = d.s, mlen = d.len;
    }
    if (status != 0) {
        char text[804];  // HAProxy's own text, escaped like anything from the other side
        safe_text(text, sizeof(text), (const char *)msg, mlen > 200 ? 200 : mlen);
        fflush(stdout);
        fprintf(stderr, "serve.spoe: HAProxy closed a connection: %s (status %d)\n", text, (int)(status > 999 ? 999 : status));
        fflush(stderr);
    }
    disconnect(c, E_NONE, "");
}

// ---- NOTIFY: messages to handlers, answers to actions ----

// A message's structure: NAME, NB-ARGS (1 byte), then NB-ARGS times NAME and typed data
static bool skip_message(Rd *r) {
    const uint8_t *s;
    size_t len;
    if (!rd_bytes(r, &s, &len) || r->p >= r->end) return false;
    int n = *r->p++;
    for (int i = 0; i < n; ++i) {
        Datum d;
        if (!rd_bytes(r, &s, &len) || !rd_datum(r, &d)) return false;
    }
    return true;
}

static Value datum_value(SabfState *S, const Datum *d, int line) {
    switch (d->type) {
    case T_BOOL: return make_bool(d->b);
    case T_INT32: return make_int((int32_t)(uint32_t)d->u);
    case T_UINT32: return make_int((int64_t)(uint32_t)d->u);
    case T_INT64: return make_int((int64_t)d->u);
    case T_UINT64:
        if (d->u > INT64_MAX)
            sabf_raise(S, ERR_OVERFLOW, line, "serve.spoe(): HAProxy sent %llu, past the int range",
                       (unsigned long long)d->u);
        return make_int((int64_t)d->u);
    case T_IPV4: return addr_from_bytes(S, false, 4, 32, d->s);
    case T_IPV6: return addr_from_bytes(S, false, 6, 128, d->s);
    case T_STR: return make_string(S, (const char *)d->s, d->len);
    case T_BIN: return make_bytes(S, d->s, d->len);
    default: return make_nil();
    }
}

static const char *const message_names[] = {"name", "args"};

typedef struct {
    Serve *sv;
    const ServeOptions *o;
    Rd msg;      // the message
    Wr *w;       // the ACK being written
    bool called; // a handler was found
} Notify;

static Value object_value(Obj *o, ValueType type) {
    Value v;
    v.type = type;
    v.as.obj = o;
    return v;
}

static bool valid_var_name(const char *s, size_t len) {
    if (len == 0) return false;
    for (size_t i = 0; i < len; ++i) {
        char ch = s[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' ||
              ch == '.'))
            return false;
    }
    return true;
}

static void put_value(SabfState *S, Wr *w, const char *name, Value v, int line) {
    switch (v.type) {
    case VAL_BOOL: wr_byte(w, T_BOOL | (v.as.i ? FL_TRUE : 0)); return;
    case VAL_INT:
        wr_byte(w, T_INT64);
        wr_varint(w, (uint64_t)v.as.i);
        return;
    case VAL_STRING: case VAL_BYTES:
        wr_byte(w, v.type == VAL_STRING ? T_STR : T_BIN);
        wr_bytes(w, AS_STRING(v)->chars, AS_STRING(v)->len);
        return;
    case VAL_IP: {
        ObjAddr *a = AS_ADDR(v);
        uint8_t b[16];
        for (int i = 0; i < 8; ++i) {
            b[i] = (uint8_t)(a->hi >> (56 - 8 * i));
            b[8 + i] = (uint8_t)(a->lo >> (56 - 8 * i));
        }
        if (a->version == 4) {
            wr_byte(w, T_IPV4);
            wr(w, b + 12, 4);
        } else {
            wr_byte(w, T_IPV6);
            wr(w, b, 16);
        }
        return;
    }
    default:
        sabf_raise(S, ERR_TYPE, line,
                   "serve.spoe(): variable \"%.100s\" can't be %s (bool, int, string, bytes, net.ip or nil to unset)",
                   name, value_type_to_string(v.type));
    }
}

// The handler's answer: nil, or a dict of variable -> value (nil unsets); "sess.x" etc. pick the scope
static void put_actions(SabfState *S, Wr *w, Value result, int line) {
    if (result.type == VAL_NIL) return;
    if (result.type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "serve.spoe(): a handler must return a dict of variables or nil, not %s",
                   value_type_to_string(result.type));
    static const struct { const char *prefix; int scope; } scopes[] = {
        {"proc.", SC_PROC}, {"sess.", SC_SESS}, {"txn.", SC_TXN}, {"req.", SC_REQ}, {"res.", SC_RES}};
    ObjDict *d = AS_DICT(result);
    for (int i = 0; i < d->used; ++i) {
        DictEntry *e = &d->entries[i];
        if (e->key.type == VAL_UNDEF) continue;
        if (e->key.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "serve.spoe(): variable names must be strings, not %s",
                       value_type_to_string(e->key.type));
        const char *name = AS_STRING(e->key)->chars;
        size_t len = AS_STRING(e->key)->len;
        int scope = SC_TXN;
        for (size_t k = 0; k < sizeof(scopes) / sizeof(scopes[0]); ++k) {
            size_t plen = strlen(scopes[k].prefix);
            if (len > plen && memcmp(name, scopes[k].prefix, plen) == 0) {
                scope = scopes[k].scope;
                name += plen;
                len -= plen;
                break;
            }
        }
        if (!valid_var_name(name, len))
            sabf_raise(S, ERR_VALUE, line,
                       "serve.spoe(): \"%.100s\" isn't a valid variable name (letters, digits, '_' and '.')",
                       AS_STRING(e->key)->chars);
        bool unset = e->value.type == VAL_NIL;
        wr_byte(w, unset ? A_UNSET_VAR : A_SET_VAR);
        wr_byte(w, unset ? 2 : 3);
        wr_byte(w, (uint8_t)scope);
        wr_bytes(w, name, len);
        if (!unset) put_value(S, w, AS_STRING(e->key)->chars, e->value, line);
    }
    if (w->failed) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
}

// One message: its namespace, the handler, the actions
static void message_body(SabfState *S, void *ctx) {
    Notify *n = ctx;
    Rd r = n->msg;
    int line = n->o->line, base = S->sp;
    const uint8_t *name = NULL;
    size_t name_len = 0;
    rd_bytes(&r, &name, &name_len);  // checked by skip_message
    int nargs = *r.p++;
    push(S, make_string(S, (const char *)name, name_len));  // base
    Value fn = n->o->fn;
    if (fn.type == VAL_DICT && !dict_get(S, AS_DICT(fn), S->stack[base], &fn)) return;  // no handler: ignored
    n->called = true;
    push(S, fn);                // base + 1
    push(S, new_dict(S));       // base + 2: args
    for (int i = 0; i < nargs; ++i) {
        const uint8_t *an = NULL;
        size_t alen = 0;
        Datum d = {0};
        rd_bytes(&r, &an, &alen);
        rd_datum(&r, &d);
        // an unnamed argument (args src) is keyed by its position
        push(S, alen ? make_string(S, (const char *)an, alen) : make_int(i));
        push(S, datum_value(S, &d, line));
        dict_set(S, AS_DICT(S->stack[base + 2]), S->stack[S->sp - 2], S->stack[S->sp - 1], line);
        S->sp -= 2;
    }
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * 2, VAL_NAMESPACE);
    ns->name = "message";
    ns->count = 2;
    ns->names = (const char **)message_names;
    ns->extra = 0;
    ns->values[0] = S->stack[base];
    ns->values[1] = S->stack[base + 2];
    push(S, object_value(&ns->obj, VAL_NAMESPACE));  // base + 3
    Value result = serve_call(S, n->o, S->stack[base + 1], &S->stack[base + 3]);
    push(S, result);
    put_actions(S, n->w, result, line);
}

static void report(SabfState *S, const uint8_t *name, size_t len) {
    char error[700], shown[404];
    serve_error_text(S, error, sizeof(error));
    safe_text(shown, sizeof(shown), (const char *)name, len > 100 ? 100 : len);
    fflush(stdout);
    fprintf(stderr, "serve.spoe: message %s: %s (error set)\n", shown, error);
    fflush(stderr);
}

static void put_error(Wr *w) {
    wr_byte(w, A_SET_VAR);
    wr_byte(w, 3);
    wr_byte(w, SC_TXN);
    wr_text(w, "error");
    wr_byte(w, T_INT64);
    wr_varint(w, 1);
}

// NOTIFY: every message to its handler, then one ACK. -1: sys.exit() in a handler.
static int notify(SabfState *S, Serve *sv, Conn *c, const ServeOptions *o, uint64_t stream, uint64_t frame_id, Rd *r) {
    Rd check = *r;
    while (check.p < check.end)
        if (!skip_message(&check)) {
            disconnect(c, E_INVALID, "invalid NOTIFY frame");
            return 0;
        }
    Wr w = {0};
    wr_frame(&w, F_ACK, stream, frame_id);
    size_t head = w.len;
    bool error = false;
    int result = 0;
    while (r->p < r->end) {
        Notify n = {sv, o, *r, &w, false};
        skip_message(r);
        n.msg.end = r->p;
        size_t mark = w.len;
        int status = serve_protected(S, message_body, &n);
        if (status < 0) {
            result = -1;
            break;
        }
        if (status == 0) {
            const uint8_t *name = NULL;
            size_t len = 0;
            Rd m = n.msg;
            rd_bytes(&m, &name, &len);
            report(S, name, len);
            w.len = mark;
            w.failed = false;
            error = true;
        }
    }
    fflush(stdout);  // what the handlers printed
    if (result < 0) {
        free(w.p);
        return -1;
    }
    if (!w.failed && w.len - 4 > c->frame_max) {
        fflush(stdout);
        fprintf(stderr, "serve.spoe: the answer is larger than HAProxy's max-frame-size (%zu bytes, at most %u) (error set)\n",
                w.len - 4, c->frame_max);
        fflush(stderr);
        w.len = head;
        error = true;
    }
    if (error) put_error(&w);
    wr_end(&w);
    if (w.failed) disconnect(c, E_RESOURCE, "out of memory");
    else serve_queue(c, (const char *)w.p, w.len);
    free(w.p);
    return 0;
}

// One frame (without its length); -1: sys.exit() in a handler
static int frame(SabfState *S, Serve *sv, Conn *c, const ServeOptions *o, const uint8_t *p, size_t len) {
    Rd r = {p + 5, p + len};
    uint64_t stream, frame_id;
    if (len < 7 || !rd_varint(&r, &stream) || !rd_varint(&r, &frame_id)) {
        disconnect(c, E_INVALID, "invalid frame");
        return 0;
    }
    uint8_t type = p[0];
    uint32_t flags = get32(p + 1);
    if (flags & FL_ABORT) return 0;  // the end of a fragmented frame we refused anyway
    if (!(flags & FL_FIN)) {
        disconnect(c, E_FRAGMENTED, "fragmentation is not supported");
        return 0;
    }
    if (!c->frame_max) {
        if (type == F_HAPROXY_HELLO) hello(c, &r);
        else disconnect(c, E_INVALID, "the first frame must be HAPROXY-HELLO");
        return 0;
    }
    switch (type) {
    case F_NOTIFY: return notify(S, sv, c, o, stream, frame_id, &r);
    case F_HAPROXY_DISCONNECT: haproxy_disconnect(c, &r); return 0;
    case F_HAPROXY_HELLO: disconnect(c, E_INVALID, "a second HAPROXY-HELLO"); return 0;
    default: return 0;  // a frame type from a later version: ignored
    }
}

// Reads what the connection has and answers every complete frame; false if it should close now
bool spoe_conn(SabfState *S, Serve *sv, Conn *c, const ServeOptions *o, bool readable, bool *exiting) {
    bool ended = false;  // HAProxy shut down its side: the frames that came in full are still answered
    if (readable && !c->close_after) {
        size_t limit = 4 + (c->frame_max ? c->frame_max : HELLO_MAX);
        for (;;) {
            if (!serve_grow(&c->in, &c->cap, c->len + 16384)) return false;
            ssize_t n = recv(c->fd, c->in + c->len, c->cap - c->len, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n < 0) return false;  // the connection broke
            if (n == 0) {
                ended = true;
                break;
            }
            if (c->len == 0) c->started = monotonic_seconds();
            c->len += (size_t)n;
            if (c->len >= limit) break;  // one frame at most; the rest waits in the socket
        }
    }
    size_t used = 0;
    while (!c->close_after && c->len - used >= 4) {
        const uint8_t *p = (const uint8_t *)c->in + used;
        uint32_t len = get32(p);
        if (len > (c->frame_max ? c->frame_max : HELLO_MAX)) {
            disconnect(c, E_TOO_BIG, "frame too big");
            break;
        }
        if (c->len - used - 4 < len) break;
        int r = frame(S, sv, c, o, p + 4, len);
        used += 4 + (size_t)len;
        if (r < 0) {
            *exiting = true;
            return true;
        }
    }
    if (ended) c->close_after = true;  // nothing more will come, so a partial frame can't complete
    if (used) {
        memmove(c->in, c->in + used, c->len - used);
        c->len -= used;
        if (c->len) c->started = monotonic_seconds();
    }
    if (sv->stopping && c->frame_max && c->len == 0) spoe_stop(c);
    if (!serve_flush(c)) return false;
    if (c->close_after && c->out_len == 0) return false;
    double now = monotonic_seconds();
    if (c->out_len) {
        if (c->until == 0) c->until = now + WRITE_SECONDS;  // serve_flush moves it on while HAProxy takes data
    } else if (c->len || !c->frame_max) {
        c->until = c->started + PARTIAL_SECONDS;  // a frame (or the HELLO) must arrive in time
    } else {
        c->until = 0;  // HAProxy keeps connections open for later streams
    }
    return true;
}
