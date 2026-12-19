// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// JSON: the json namespace. Parsing is strict RFC 8259 (no comments, trailing commas, NaN or
// Infinity); a duplicate key or an integer past int64 is an error rather than a silent guess.

#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lang.h"
#include "unicode.h"
#include "utils.h"

#define JSON_DEPTH_MAX 1000
#define KEY_MEMO       64   // object keys remembered per parse (a power of two)
#define KEY_MEMO_LEN   32   // the longest key remembered, in bytes

// ---- parsing ----

typedef struct {
    SabfState  *S;
    const char *start, *p, *end;
    const char *what;   // "json.parse" or the file's path, to start error messages
    int         line;
    int         depth;
    // Keys seen in this parse, by a hash of their text: a repeated key gives the same string (with its dict hash
    // already computed). Each one is in a dict under the container being parsed, which is on the stack.
    ObjString  *keys[KEY_MEMO];
} Parser;

// Raises kind with "<what>: <message> (JSON line L, column C)" for the position at.
static void SABF_NORETURN fail_at(Parser *P, ErrorKind kind, const char *at, const char *fmt, ...) SABF_PRINTF(4, 5);
static void fail_at(Parser *P, ErrorKind kind, const char *at, const char *fmt, ...) {
    char message[ERROR_MAX / 2];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(message, sizeof(message), fmt, ap);
    va_end(ap);
    int line = 1;
    const char *line_start = P->start;
    for (const char *q = P->start; q < at; ++q)
        if (*q == '\n') {
            line++;
            line_start = q + 1;
        }
    size_t column = utf8_count(line_start, (size_t)(at - line_start)) + 1;
    sabf_raise(P->S, kind, P->line, "%s: %s (JSON line %d, column %zu)", P->what, message, line, column);
}

// What's at p, for "expected X, got Y" messages.
static const char *describe(Parser *P, const char *p, char buf[16]) {
    if (p >= P->end) return "the end";
    if ((unsigned char)*p < 0x20) return "a control character";
    int n = 1;
    while (p + n < P->end && n < 4 && ((unsigned char)p[n] & 0xC0) == 0x80) n++;
    snprintf(buf, 16, *p == '\'' ? "\"%.*s\"" : "'%.*s'", n, p);
    return buf;
}

static void SABF_NORETURN expected(Parser *P, const char *what) {
    char buf[16];
    fail_at(P, ERR_VALUE, P->p, "expected %s, got %s", what, describe(P, P->p, buf));
}

static void skip_space(Parser *P) {
    while (P->p < P->end && (*P->p == ' ' || *P->p == '\t' || *P->p == '\n' || *P->p == '\r')) P->p++;
}

static int hex4(Parser *P, const char *p) {
    int v = 0;
    for (int i = 0; i < 4; ++i, ++p) {
        int d = p >= P->end ? -1 : *p >= '0' && *p <= '9' ? *p - '0'
              : *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 : *p >= 'A' && *p <= 'F' ? *p - 'A' + 10 : -1;
        if (d < 0) fail_at(P, ERR_VALUE, p, "expected 4 hex digits after \\u");
        v = v * 16 + d;
    }
    return v;
}

// Parses the string at P->p (on its opening quote) and returns it.
static Value parse_string(Parser *P) {
    SabfState *S = P->S;
    const char *opening = P->p++;
    scratch_reset(S);
    size_t length = 0;
    for (;;) {
        const char *run = P->p;
        while (P->p < P->end && *P->p != '"' && *P->p != '\\' && (unsigned char)*P->p >= 0x20) {
            if (((unsigned char)*P->p & 0xC0) != 0x80) length++;
            P->p++;
        }
        scratch_add(S, run, (size_t)(P->p - run));
        if (P->p >= P->end) fail_at(P, ERR_VALUE, opening, "unterminated string");
        char c = *P->p;
        if (c == '"') break;
        if (c != '\\') fail_at(P, ERR_VALUE, P->p, "control characters must be escaped in strings");
        const char *esc = P->p++;
        char out = 0;
        switch (P->p < P->end ? *P->p : 0) {
        case '"': out = '"'; break;
        case '\\': out = '\\'; break;
        case '/': out = '/'; break;
        case 'b': out = '\b'; break;
        case 'f': out = '\f'; break;
        case 'n': out = '\n'; break;
        case 'r': out = '\r'; break;
        case 't': out = '\t'; break;
        case 'u': {
            uint32_t cp = (uint32_t)hex4(P, P->p + 1);
            P->p += 4;
            if (cp >= 0xDC00 && cp <= 0xDFFF) fail_at(P, ERR_VALUE, esc, "lone surrogate \\u%04X in string", cp);
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if (!(P->p + 2 < P->end && P->p[1] == '\\' && P->p[2] == 'u'))
                    fail_at(P, ERR_VALUE, esc, "lone surrogate \\u%04X in string", cp);
                uint32_t low = (uint32_t)hex4(P, P->p + 3);
                if (low < 0xDC00 || low > 0xDFFF) fail_at(P, ERR_VALUE, esc, "lone surrogate \\u%04X in string", cp);
                cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                P->p += 6;
            }
            char buf[4];
            scratch_add(S, buf, (size_t)utf8_encode(cp, buf));
            length++;
            P->p++;
            continue;
        }
        default:
            fail_at(P, ERR_VALUE, esc, "invalid escape in string");
        }
        scratch_add(S, &out, 1);
        length++;
        P->p++;
    }
    P->p++;
    return make_text(S, S->scratch, S->scratch_len, length);
}

// Parses the object key at P->p (on its opening quote): a short key without escapes seen before is reused.
static Value parse_key(Parser *P) {
    const char *text = P->p + 1, *q = text;
    const char *limit = (size_t)(P->end - text) > KEY_MEMO_LEN ? text + KEY_MEMO_LEN : P->end;
    uint32_t h = 0;
    while (q < limit && *q != '"' && *q != '\\' && (unsigned char)*q >= 0x20) h = h * 31 + (unsigned char)*q++;
    if (q >= limit || *q != '"') return parse_string(P);
    size_t n = (size_t)(q - text);
    ObjString **slot = &P->keys[(h ^ (uint32_t)n) & (KEY_MEMO - 1)];
    if (FAST(*slot && (*slot)->len == n && bytes_equal((*slot)->chars, text, n))) {
        P->p = q + 1;
        return string_value(*slot);
    }
    Value key = parse_string(P);
    *slot = AS_STRING(key);
    return key;
}

static Value parse_number(Parser *P) {
    const char *start = P->p, *p = P->p;
    bool integer = true;
    if (p < P->end && *p == '-') p++;
    if (p < P->end && *p == '0') {
        p++;
        if (p < P->end && *p >= '0' && *p <= '9') fail_at(P, ERR_VALUE, start, "numbers can't have leading zeros");
    } else if (p < P->end && *p >= '1' && *p <= '9') {
        while (p < P->end && *p >= '0' && *p <= '9') p++;
    } else {
        P->p = p;
        expected(P, "a digit");
    }
    if (p < P->end && *p == '.') {
        integer = false;
        if (!(++p < P->end && *p >= '0' && *p <= '9')) {
            P->p = p;
            expected(P, "a digit after '.'");
        }
        while (p < P->end && *p >= '0' && *p <= '9') p++;
    }
    if (p < P->end && (*p == 'e' || *p == 'E')) {
        integer = false;
        p++;
        if (p < P->end && (*p == '+' || *p == '-')) p++;
        if (!(p < P->end && *p >= '0' && *p <= '9')) {
            P->p = p;
            expected(P, "a digit in the exponent");
        }
        while (p < P->end && *p >= '0' && *p <= '9') p++;
    }
    P->p = p;
    if (integer) {
        // Accumulate as a negative number, so INT64_MIN fits.
        bool negative = *start == '-';
        int64_t v = 0;
        for (const char *q = start + negative; q < p; ++q) {
            int d = *q - '0';
            if (v < (INT64_MIN + d) / 10) fail_at(P, ERR_OVERFLOW, start, "integer %.*s is too large",
                                                  (int)(p - start > 40 ? 40 : p - start), start);
            v = v * 10 - d;
        }
        if (!negative) {
            if (v == INT64_MIN) fail_at(P, ERR_OVERFLOW, start, "integer %.*s is too large", (int)(p - start), start);
            v = -v;
        }
        return make_int(v);
    }
    char buf[64];
    if ((size_t)(p - start) >= sizeof(buf)) {
        // Long but legal: fast_strtod needs a NUL-terminated copy, so build one in the scratch buffer.
        scratch_reset(P->S);
        scratch_add(P->S, start, (size_t)(p - start));
        scratch_add(P->S, "", 1);
        double d = fast_strtod(P->S->scratch, NULL);
        if (isinf(d)) fail_at(P, ERR_OVERFLOW, start, "number is too large for a float");
        return make_float(d);
    }
    memcpy(buf, start, (size_t)(p - start));
    buf[p - start] = '\0';
    double d = fast_strtod(buf, NULL);
    if (isinf(d)) fail_at(P, ERR_OVERFLOW, start, "number %s is too large for a float", buf);
    return make_float(d);
}

static bool literal(Parser *P, const char *word) {
    size_t n = strlen(word);
    if ((size_t)(P->end - P->p) < n || memcmp(P->p, word, n) != 0) return false;
    P->p += n;
    return true;
}

static Value parse_value(Parser *P);

// Parses the array or object at P->p (on its bracket); returns it pushed on the stack.
static void parse_container(Parser *P) {
    SabfState *S = P->S;
    const char *opening = P->p;
    bool object = *P->p++ == '{';
    if (++P->depth > JSON_DEPTH_MAX) fail_at(P, ERR_VALUE, opening, "nested more than %d levels deep", JSON_DEPTH_MAX);
    push(S, object ? new_dict(S) : new_list(S, 0));
    Value container = S->stack[S->sp - 1];
    char close = object ? '}' : ']';
    skip_space(P);
    if (P->p < P->end && *P->p == close) {
        P->p++;
        P->depth--;
        return;
    }
    for (;;) {
        skip_space(P);
        if (object) {
            if (P->p >= P->end || *P->p != '"')
                expected(P, P->p < P->end && *P->p == '}' ? "a key (no trailing commas in JSON)" : "a key in quotes");
            const char *key_at = P->p;
            push(S, parse_key(P));
            Value key = S->stack[S->sp - 1];
            Value old;
            if (dict_get(S, AS_DICT(container), key, &old))
                fail_at(P, ERR_VALUE, key_at, "duplicate key \"%.100s\"", AS_STRING(key)->chars);
            skip_space(P);
            if (P->p >= P->end || *P->p != ':') expected(P, "':' after the key");
            P->p++;
            push(S, parse_value(P));
            dict_set(S, AS_DICT(container), key, S->stack[S->sp - 1], P->line);
            pop(S, 2);
        } else {
            if (P->p < P->end && *P->p == ']') expected(P, "a value (no trailing commas in JSON)");
            push(S, parse_value(P));
            list_append(S, AS_LIST(container), S->stack[S->sp - 1]);
            pop(S, 1);
        }
        skip_space(P);
        if (P->p < P->end && *P->p == ',') {
            P->p++;
            continue;
        }
        if (P->p < P->end && *P->p == close) break;
        expected(P, object ? "',' or '}'" : "',' or ']'");
    }
    P->p++;
    P->depth--;
}

static Value parse_value(Parser *P) {
    skip_space(P);
    char c = P->p < P->end ? *P->p : 0;
    if (c == '{' || c == '[') {
        parse_container(P);
        Value v = P->S->stack[P->S->sp - 1];
        pop(P->S, 1);
        return v;
    }
    if (c == '"') return parse_string(P);
    if (c == '-' || (c >= '0' && c <= '9')) {
        if (c == '-' && P->p + 1 < P->end && P->p[1] == 'I')
            fail_at(P, ERR_VALUE, P->p, "-Infinity isn't valid JSON");
        return parse_number(P);
    }
    if (literal(P, "true")) return make_bool(true);
    if (literal(P, "false")) return make_bool(false);
    if (literal(P, "null")) return make_nil();
    if (c == 'N' || c == 'I') {
        const char *at = P->p;
        if (literal(P, "NaN") || literal(P, "Infinity")) fail_at(P, ERR_VALUE, at, "%s isn't valid JSON", c == 'N' ? "NaN" : "Infinity");
    }
    expected(P, "a value");
}

static Value parse_text(SabfState *S, const char *text, size_t len, const char *what, int line) {
    Parser P = {.S = S, .start = text, .p = text, .end = text + len, .what = what, .line = line};
    if (len >= 3 && memcmp(text, "\xEF\xBB\xBF", 3) == 0) P.p += 3;  // a byte order mark
    Value v = parse_value(&P);
    push(S, v);
    skip_space(&P);
    if (P.p < P.end) {
        char buf[16];
        fail_at(&P, ERR_VALUE, P.p, "unexpected %s after the value", describe(&P, P.p, buf));
    }
    pop(S, 1);
    return v;
}

// For other built-ins reading JSON (journal.c); what names the source in errors
Value json_parse_text(SabfState *S, const char *text, size_t len, const char *what, int line) {
    return parse_text(S, text, len, what, line);
}

// json.parse(text): text is a string, or bytes holding UTF-8.
static Value json_parse(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "json.parse", argc, 1, 1, line);
    if (args[0].type != VAL_STRING && args[0].type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "json.parse() needs a string or bytes, not %s", value_type_to_string(args[0].type));
    ObjString *s = AS_STRING(args[0]);
    size_t bad;
    if (args[0].type == VAL_BYTES && !utf8_valid(s->chars, s->len, &bad))
        sabf_raise(S, ERR_VALUE, line, "json.parse: the bytes aren't valid UTF-8 (at byte %zu)", bad);
    return parse_text(S, s->chars, s->len, "json.parse", line);
}

// json.read(path): parses a file.
static Value json_read(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "json.read", argc, 1, 1, line);
    const char *path = fs_path_arg(S, "json.read", args[0], line);
    size_t used, bad;
    ObjString *buf = fs_read_file(S, path, &used, line);
    if (!utf8_valid(buf->chars, used, &bad))
        sabf_raise(S, ERR_VALUE, line, "%s: not valid UTF-8 (at byte %zu)", path, bad);
    Value v = parse_text(S, buf->chars, used, path, line);
    pop(S, 1);
    return v;
}

// ---- encoding ----

typedef struct {
    SabfState  *S;
    const char *fname;
    int         line;
    int         indent;      // -1: one line
    bool        sort_keys;
    int         depth;
    int         base;        // S->stack[base..sp) holds the containers being written
} Encoder;

static void put(Encoder *E, const char *s) { scratch_add(E->S, s, strlen(s)); }

static void newline(Encoder *E) {
    if (E->indent < 0) return;
    put(E, "\n");
    for (int i = 0; i < E->indent * E->depth; ++i) put(E, " ");
}

static void put_string(Encoder *E, const char *s, size_t len) {
    put(E, "\"");
    const char *run = s;
    for (const char *p = s; p < s + len; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c >= 0x20 && c != '"' && c != '\\') continue;
        scratch_add(E->S, run, (size_t)(p - run));
        run = p + 1;
        char esc[8];
        switch (c) {
        case '"': put(E, "\\\""); break;
        case '\\': put(E, "\\\\"); break;
        case '\n': put(E, "\\n"); break;
        case '\r': put(E, "\\r"); break;
        case '\t': put(E, "\\t"); break;
        case '\b': put(E, "\\b"); break;
        case '\f': put(E, "\\f"); break;
        default:
            snprintf(esc, sizeof(esc), "\\u%04x", c);
            put(E, esc);
        }
    }
    scratch_add(E->S, run, (size_t)(s + len - run));
    put(E, "\"");
}

// A dict key's text: strings as they are, ints in decimal; anything else is an error.
static void key_text(Encoder *E, Value key, char buf[24], const char **s, size_t *len) {
    if (key.type == VAL_STRING) {
        *s = AS_STRING(key)->chars;
        *len = AS_STRING(key)->len;
    } else if (key.type == VAL_INT) {
        *len = (size_t)snprintf(buf, 24, "%lld", (long long)key.as.i);
        *s = buf;
    } else {
        sabf_raise(E->S, ERR_TYPE, E->line, "%s() dict keys must be strings or ints, not %s", E->fname,
                   value_type_to_string(key.type));
    }
}

// Starts writing a container: an error if it's already being written further up (it contains itself).
static void enter(Encoder *E, Value container) {
    for (int i = E->base; i < E->S->sp; ++i)
        if (E->S->stack[i].type == container.type && E->S->stack[i].as.obj == container.as.obj)
            sabf_raise(E->S, ERR_VALUE, E->line, "%s() can't encode a %s that contains itself", E->fname,
                       value_type_to_string(container.type));
    if (E->depth >= JSON_DEPTH_MAX)
        sabf_raise(E->S, ERR_VALUE, E->line, "%s(): value nested more than %d levels deep", E->fname, JSON_DEPTH_MAX);
    push(E->S, container);
    E->depth++;
}

static void leave(Encoder *E) {
    pop(E->S, 1);
    E->depth--;
    newline(E);
}

// Orders [text, value] pairs by their text.
static int compare_pairs(const void *a, const void *b) {
    ObjString *x = AS_STRING(AS_LIST(*(const Value *)a)->items[0]);
    ObjString *y = AS_STRING(AS_LIST(*(const Value *)b)->items[0]);
    int c = memcmp(x->chars, y->chars, x->len < y->len ? x->len : y->len);
    return c ? c : (x->len > y->len) - (x->len < y->len);
}

static void encode(Encoder *E, Value v);

static void encode_entry(Encoder *E, bool first, const char *key, size_t len, Value value) {
    if (!first) put(E, E->indent < 0 ? ", " : ",");
    newline(E);
    put_string(E, key, len);
    put(E, ": ");
    encode(E, value);
}

// Encoding runs no script code, so the dict can't change while it's written.
static void encode_dict(Encoder *E, Value dict) {
    SabfState *S = E->S;
    ObjDict *d = AS_DICT(dict);
    if (d->count == 0) {
        put(E, "{}");
        return;
    }
    enter(E, dict);
    put(E, "{");
    char buf[24];
    const char *s;
    size_t len;
    if (!E->sort_keys) {
        bool first = true;
        for (int i = 0; i < d->used; ++i) {
            if (d->entries[i].key.type == VAL_UNDEF) continue;
            key_text(E, d->entries[i].key, buf, &s, &len);
            encode_entry(E, first, s, len, d->entries[i].value);
            first = false;
        }
    } else {
        push(S, new_list(S, d->count));
        ObjList *pairs = AS_LIST(S->stack[S->sp - 1]);
        for (int i = 0; i < d->used; ++i) {
            if (d->entries[i].key.type == VAL_UNDEF) continue;
            key_text(E, d->entries[i].key, buf, &s, &len);
            push(S, new_list(S, 2));
            ObjList *pair = AS_LIST(S->stack[S->sp - 1]);
            list_append(S, pairs, S->stack[S->sp - 1]);
            pop(S, 1);
            Value text = make_string(S, s, len);
            list_append(S, pair, text);
            list_append(S, pair, d->entries[i].value);
        }
        qsort(pairs->items, (size_t)pairs->count, sizeof(Value), compare_pairs);
        for (int i = 0; i < pairs->count; ++i) {
            ObjList *pair = AS_LIST(pairs->items[i]);
            encode_entry(E, i == 0, AS_STRING(pair->items[0])->chars, AS_STRING(pair->items[0])->len, pair->items[1]);
        }
        pop(S, 1);
    }
    leave(E);
    put(E, "}");
}

static void encode(Encoder *E, Value v) {
    char buf[40];
    switch (v.type) {
    case VAL_NIL: put(E, "null"); return;
    case VAL_BOOL: put(E, v.as.i ? "true" : "false"); return;
    case VAL_INT:
        snprintf(buf, sizeof(buf), "%lld", (long long)v.as.i);
        put(E, buf);
        return;
    case VAL_FLOAT:
        if (!isfinite(v.as.f))
            sabf_raise(E->S, ERR_VALUE, E->line, "%s() can't encode %s: it isn't valid JSON", E->fname,
                       isnan(v.as.f) ? "nan" : v.as.f > 0 ? "inf" : "-inf");
        format_float(v.as.f, buf, sizeof(buf));
        put(E, buf);
        return;
    case VAL_STRING: put_string(E, AS_STRING(v)->chars, AS_STRING(v)->len); return;
    case VAL_LIST:
    case VAL_TUPLE: {  // a tuple is an array too, as in Python
        ObjList *lst = AS_LIST(v);
        if (lst->count == 0) {
            put(E, "[]");
            return;
        }
        enter(E, v);
        put(E, "[");
        for (int i = 0; i < lst->count; ++i) {
            if (i) put(E, E->indent < 0 ? ", " : ",");
            newline(E);
            encode(E, lst->items[i]);
        }
        leave(E);
        put(E, "]");
        return;
    }
    case VAL_DICT: encode_dict(E, v); return;
    case VAL_IP:  // the text, which needs no escapes
    case VAL_NET:
        put(E, "\"");
        format_addr(E->S, v);
        put(E, "\"");
        return;
    case VAL_TIME:  // ISO 8601, which needs no escapes
        put(E, "\"");
        format_time(E->S, v);
        put(E, "\"");
        return;
    default:
        sabf_raise(E->S, ERR_TYPE, E->line, "%s() can't encode a value of type %s", E->fname,
                   value_type_to_string(v.type));
    }
}

static int indent_arg(SabfState *S, const char *fname, Value v, int fallback, int line) {
    if (v.type == VAL_NIL) return fallback;
    if (!int_like(v)) sabf_raise(S, ERR_TYPE, line, "%s() indent must be an int", fname);
    if (v.as.i < 0 || v.as.i > 16) sabf_raise(S, ERR_VALUE, line, "%s() indent must be 0 to 16", fname);
    return (int)v.as.i;
}

// Encodes v into S->scratch.
static void encode_value(SabfState *S, const char *fname, Value v, int indent, bool sort_keys, int line) {
    Encoder E = {S, fname, line, indent, sort_keys, 0, S->sp};
    scratch_reset(S);
    encode(&E, v);
}

void json_encode(SabfState *S, const char *fname, Value v, int line) {
    encode_value(S, fname, v, -1, false, line);
}

static const char *const text_params[] = {NULL, "indent", "sort_keys"};

// json.text(value, indent=nil, sort_keys=false): one line, or indented with indent spaces.
static Value json_text(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "json.text", argc, 1, 3, line);
    int indent = indent_arg(S, "json.text", argc > 1 ? args[1] : make_nil(), -1, line);
    encode_value(S, "json.text", args[0], indent, argc > 2 && is_truthy(args[2]), line);
    return make_string(S, S->scratch, S->scratch_len);
}

static const char *const write_params[] = {NULL, NULL, "indent", "sort_keys"};

// json.write(path, value, indent=2, sort_keys=false): atomically, with a trailing newline.
static Value json_write(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "json.write", argc, 2, 4, line);
    const char *path = fs_path_arg(S, "json.write", args[0], line);
    int indent = indent_arg(S, "json.write", argc > 2 ? args[2] : make_nil(), 2, line);
    encode_value(S, "json.write", args[1], indent, argc > 3 && is_truthy(args[3]), line);
    scratch_add(S, "\n", 1);
    push(S, make_string(S, S->scratch, S->scratch_len));
    audit_begin(S, "json.write", line);
    audit_arg_value(S, args[0]);
    guard_write(S, path, true, line);
    if (!dry_run_skip(S)) {
        fs_write_atomic(S, path, AS_STRING(S->stack[S->sp - 1]), -1, line);
        audit_end(S, AUDIT_NO_CODE);
    }
    pop(S, 1);
    return make_nil();
}

void define_json(SabfState *S) {
    static const BuiltinSpec specs[] = {
        {"parse", json_parse, NULL, 0, false},
        {"text", json_text, text_params, 3, false},
        {"read", json_read, NULL, 0, false},
        {"write", json_write, write_params, 4, false},
    };
    define_namespace(S, "json", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}
