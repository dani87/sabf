// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The re namespace: Python's re module (compile, search, match, fullmatch, findall, finditer,
// sub, subn, split, escape) and its Pattern and Match types, on top of the engine in regex.c.
// Matches are found in time linear in the text. Positions are byte offsets inside and character
// indices outside, as everywhere else. Compiled patterns are cached, so re.search("...", line)
// in a loop compiles once, and string-literal patterns in re.* calls are checked while the
// script is parsed (re_check_call), so a bad one is a SyntaxError before anything runs.

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ast.h"
#include "lexer.h"
#include "regex.h"
#include "unicode.h"

#define REGEX(p) ((const Regex *)((p) + 1))  // the program follows its ObjPattern

static Value object_value(Obj *obj, ValueType type) {
    Value v;
    v.type = type;
    v.as.obj = obj;
    return v;
}

static const NamedInt flag_constants[] = {
    {"NOFLAG", 0},           {"I", RE_IGNORECASE}, {"IGNORECASE", RE_IGNORECASE}, {"M", RE_MULTILINE},
    {"MULTILINE", RE_MULTILINE}, {"S", RE_DOTALL},  {"DOTALL", RE_DOTALL},         {"X", RE_VERBOSE},
    {"VERBOSE", RE_VERBOSE}, {"A", RE_ASCII},      {"ASCII", RE_ASCII},           {"U", RE_UNICODE},
    {"UNICODE", RE_UNICODE},
};
#define FLAG_CONSTANTS ((int)(sizeof(flag_constants) / sizeof(flag_constants[0])))

static int flags_arg(SabfState *S, const char *fname, Value v, int line) {
    if (v.type == VAL_NIL) return 0;
    if (!int_like(v)) sabf_raise(S, ERR_TYPE, line, "%s: flags must be an int, not %s", fname, value_type_to_string(v.type));
    if (v.as.i & ~(int64_t)RE_ALL_FLAGS)
        sabf_raise(S, ERR_VALUE, line, "%s: unknown flags %" PRId64 " (use re.I, re.M, re.S, re.X, re.A)", fname, v.as.i);
    return (int)v.as.i;
}

// ---- compiling, with a cache ----

static Value compile_text(SabfState *S, Value source, int flags, int line) {
    for (int i = 0; i < RE_CACHE_SIZE; ++i) {
        Value c = S->re_cache[i];
        if (c.type == VAL_PATTERN && AS_PATTERN(c)->given_flags == flags && AS_PATTERN(c)->source.type == source.type &&
            values_equal(S, AS_PATTERN(c)->source, source))
            return c;
    }
    ObjString *src = AS_STRING(source);
    bool bytes = source.type == VAL_BYTES;
    RegexError err;
    size_t size;
    int status = regex_compile(src->chars, src->len, flags, bytes, NULL, &size, &err);
    if (status == -1) {
        char text[ERROR_MAX];
        regex_error_text(text, sizeof(text), &err, src->chars, src->len);
        sabf_raise(S, ERR_VALUE, line, "%s", text);
    }
    if (status != 0) sabf_raise(S, ERR_MEMORY, line, "Out of memory compiling a regular expression");
    ObjPattern *p = (ObjPattern *)alloc_obj(S, sizeof(ObjPattern) + size, VAL_PATTERN);
    p->source = source;  // rooted by the caller
    p->work = make_nil();
    p->given_flags = flags;
    p->size = size;
    if (regex_compile(src->chars, src->len, flags, bytes, (Regex *)(p + 1), &size, &err) != 0) {
        p->size = 0;
        sabf_raise(S, ERR_MEMORY, line, "Out of memory compiling a regular expression");
    }
    Value v = object_value(&p->obj, VAL_PATTERN);
    S->re_cache[S->re_cache_next] = v;
    S->re_cache_next = (S->re_cache_next + 1) % RE_CACHE_SIZE;
    return v;
}

// The pattern argument of a re.* function: a string, bytes or a compiled pattern.
static Value pattern_arg(SabfState *S, const char *fname, Value v, Value flags, int line) {
    int f = flags_arg(S, fname, flags, line);
    if (v.type == VAL_PATTERN) {
        if (f) sabf_raise(S, ERR_VALUE, line, "%s: can't change the flags of a compiled pattern", fname);
        return v;
    }
    if (v.type != VAL_STRING && v.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "%s: the pattern must be a string, bytes or a pattern, not %s", fname,
                   value_type_to_string(v.type));
    return compile_text(S, v, f, line);
}

// ---- positions ----

static size_t char_index(const ObjString *s, size_t byte) {
    return s->length == s->len ? byte : utf8_count(s->chars, byte);
}

// Byte offset of character index i, clamped to the text, as Python treats pos and endpos.
static size_t byte_at(const ObjString *s, int64_t i) {
    if (i <= 0) return 0;
    if ((uint64_t)i >= s->length) return s->len;
    if (s->length == s->len) return (size_t)i;
    const char *p = s->chars;
    for (int64_t k = 0; k < i; ++k) utf8_next(&p);
    return (size_t)(p - s->chars);
}

static Value slice(SabfState *S, Value text, size_t from, size_t to) {
    ObjString *s = AS_STRING(text);
    if (text.type == VAL_BYTES) return make_bytes(S, (const unsigned char *)s->chars + from, to - from);
    size_t length = s->length == s->len ? to - from : utf8_count(s->chars + from, to - from);
    return make_text(S, s->chars + from, to - from, length);
}

// ---- matching ----

typedef struct {
    SabfState  *S;
    const char *fname;
    int         line;
    Value       pattern;    // rooted
    Value       subject;    // rooted
    const Regex *re;
    size_t      pos, end;   // where the next search starts, and endpos (bytes)
    size_t      not_empty;  // an empty match here is passed over, or (size_t)-1
    void       *work;
    Value       work_value;  // the bytes holding caps and work (rooted)
    size_t     *caps;
    int         ncap;
} Scan;

#define WORK_KEEP (128 * 1024)  // work memory up to this size is kept with the pattern for the next scan

// Checks the subject and pushes the engine's work memory (callers restore S->sp).
static void scan_begin(Scan *sc, SabfState *S, const char *fname, Value pattern, Value subject, Value pos,
                       Value endpos, int line) {
    ObjPattern *p = AS_PATTERN(pattern);
    if (subject.type != VAL_STRING && subject.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "%s: expected a string or bytes to search, not %s", fname,
                   value_type_to_string(subject.type));
    if (subject.type != p->source.type)
        sabf_raise(S, ERR_TYPE, line, "%s: can't use a %s pattern on %s", fname,
                   p->source.type == VAL_STRING ? "string" : "bytes",
                   subject.type == VAL_STRING ? "a string" : "bytes");
    ObjString *text = AS_STRING(subject);
    sc->S = S;
    sc->fname = fname;
    sc->line = line;
    sc->pattern = pattern;
    sc->subject = subject;
    sc->re = REGEX(p);
    sc->ncap = 2 * (regex_groups(sc->re) + 1);
    if (pos.type != VAL_NIL && !int_like(pos))
        sabf_raise(S, ERR_TYPE, line, "%s: pos must be an int, not %s", fname, value_type_to_string(pos.type));
    if (endpos.type != VAL_NIL && !int_like(endpos))
        sabf_raise(S, ERR_TYPE, line, "%s: endpos must be an int, not %s", fname, value_type_to_string(endpos.type));
    sc->pos = int_like(pos) ? byte_at(text, pos.as.i) : 0;
    sc->end = int_like(endpos) ? byte_at(text, endpos.as.i) : text->len;
    sc->not_empty = (size_t)-1;
    // A pattern lends its work memory to one scan at a time (run_op() gives it back); a scan
    // started meanwhile (from a sub() callback) or after an error, or one that needs more room for
    // a longer text, makes its own.
    size_t size = sizeof(size_t) * (size_t)sc->ncap + 8 +
                  regex_work_size(sc->re, sc->end > sc->pos ? sc->end - sc->pos : 0);
    if (p->work.type == VAL_BYTES && AS_STRING(p->work)->len >= size) {
        sc->work_value = p->work;
        p->work = make_nil();
    } else {
        sc->work_value = object_value(&new_string(S, VAL_BYTES, size, size)->obj, VAL_BYTES);
    }
    push(S, sc->work_value);
    ObjString *work = AS_STRING(sc->work_value);
    size_t caps = sizeof(size_t) * (size_t)sc->ncap;
    sc->caps = (size_t *)(((uintptr_t)work->chars + 7) & ~(uintptr_t)7);
    sc->work = (char *)sc->caps + caps;
}

static void scan_tick(void *ctx) {
    Scan *sc = ctx;
    deadline_check(sc->S, sc->line);
}

static bool scan_next(Scan *sc, int mode) {
    if (sc->pos > sc->end) return false;
    // A serve hook's time limit, checked before every search and during a long one: one search takes time linear in
    // the text's length (times the program's size, up to 100,000 instructions), but findall(), sub(), split() and
    // finditer() search again after each match, which can take time quadratic in it. A TimeoutError out of
    // regex_exec() leaves nothing behind: the work memory is a bytes value.
    bool timed = sc->S->deadline != 0;
    if (timed) deadline_check(sc->S, sc->line);
    if (!regex_exec(sc->re, AS_STRING(sc->subject)->chars, sc->end, sc->pos, mode, sc->not_empty, sc->work, sc->caps,
                    timed ? scan_tick : NULL, sc))
        return false;
    sc->pos = sc->caps[1];
    sc->not_empty = sc->caps[0] == sc->caps[1] ? sc->caps[1] : (size_t)-1;
    return true;
}

static Value new_match(Scan *sc) {
    ObjMatch *m = (ObjMatch *)alloc_obj(sc->S, sizeof(ObjMatch) + sizeof(size_t) * (size_t)sc->ncap, VAL_MATCH);
    m->string = sc->subject;
    m->pattern = sc->pattern;
    m->ncap = sc->ncap;
    memcpy(m->caps, sc->caps, sizeof(size_t) * (size_t)sc->ncap);
    return object_value(&m->obj, VAL_MATCH);
}

// Group g of the last match, or `missing` if it didn't take part.
static Value scan_group(Scan *sc, int g, Value missing) {
    if (sc->caps[2 * g] == (size_t)-1) return missing;
    return slice(sc->S, sc->subject, sc->caps[2 * g], sc->caps[2 * g + 1]);
}

static Value do_findall(Scan *sc, bool iter) {
    SabfState *S = sc->S;
    push(S, new_list(S, 0));
    ObjList *out = AS_LIST(S->stack[S->sp - 1]);
    int groups = sc->ncap / 2 - 1;
    push(S, slice(S, sc->subject, 0, 0));  // "" or b"" for groups that didn't match
    Value empty = S->stack[S->sp - 1];
    while (scan_next(sc, RE_SEARCH)) {
        if (iter) {
            push(S, new_match(sc));
        } else if (groups <= 1) {
            push(S, scan_group(sc, groups, empty));
        } else {
            push(S, new_list(S, groups));
            for (int g = 1; g <= groups; ++g) {
                push(S, scan_group(sc, g, empty));
                list_append(S, AS_LIST(S->stack[S->sp - 2]), S->stack[S->sp - 1]);
                pop(S, 1);
            }
        }
        list_append(S, out, S->stack[S->sp - 1]);
        pop(S, 1);
    }
    pop(S, 1);
    return S->stack[S->sp - 1];
}

static Value do_split(Scan *sc, int64_t maxsplit) {
    SabfState *S = sc->S;
    push(S, new_list(S, 0));
    ObjList *out = AS_LIST(S->stack[S->sp - 1]);
    size_t last = 0;
    for (int64_t n = 0; (maxsplit == 0 || n < maxsplit) && maxsplit >= 0; ++n) {
        if (!scan_next(sc, RE_SEARCH)) break;
        push(S, slice(S, sc->subject, last, sc->caps[0]));
        list_append(S, out, S->stack[S->sp - 1]);
        pop(S, 1);
        for (int g = 1; g < sc->ncap / 2; ++g) {
            push(S, scan_group(sc, g, make_nil()));
            list_append(S, out, S->stack[S->sp - 1]);
            pop(S, 1);
        }
        last = sc->caps[1];
    }
    push(S, slice(S, sc->subject, last, AS_STRING(sc->subject)->len));
    list_append(S, out, S->stack[S->sp - 1]);
    pop(S, 1);
    return S->stack[S->sp - 1];
}

// ---- replacement templates ----

// A growing buffer on the stack, for output that a callback may interrupt (S->scratch can't
// be used across a call into the script).
typedef struct {
    SabfState *S;
    int        slot;
    size_t     len;
} Buffer;

static void buffer_init(Buffer *b, SabfState *S) {
    b->S = S;
    b->len = 0;
    ObjString *s = new_string(S, VAL_BYTES, 256, 256);
    push(S, object_value(&s->obj, VAL_BYTES));
    b->slot = S->sp - 1;
}

static void buffer_add(Buffer *b, const char *data, size_t n) {
    ObjString *s = AS_STRING(b->S->stack[b->slot]);
    if (b->len + n > s->len) {
        size_t cap = s->len * 2;
        while (cap < b->len + n) cap *= 2;
        ObjString *bigger = new_string(b->S, VAL_BYTES, cap, cap);  // s stays rooted in its slot
        memcpy(bigger->chars, s->chars, b->len);
        b->S->stack[b->slot] = object_value(&bigger->obj, VAL_BYTES);
        s = bigger;
    }
    if (n) memcpy(s->chars + b->len, data, n);
    b->len += n;
}

static Value buffer_value(Buffer *b, ValueType type) {
    ObjString *s = AS_STRING(b->S->stack[b->slot]);
    if (type == VAL_BYTES) return make_bytes(b->S, (const unsigned char *)s->chars, b->len);
    return make_text(b->S, s->chars, b->len, utf8_count(s->chars, b->len));
}

static void SABF_NORETURN template_error(SabfState *S, const char *fname, size_t at, int line, const char *what) {
    sabf_raise(S, ERR_VALUE, line, "%s: %s at position %zu in the replacement", fname, what, at);
}

// Parses a replacement template as Python does (\1, \g<name>, \g<0>, \n and other escapes) into
// a list of literal strings and group numbers. Leaves the list on the stack.
static void parse_template(SabfState *S, const char *fname, Value pattern, Value tmpl, int line) {
    const Regex *re = REGEX(AS_PATTERN(pattern));
    ObjString *t = AS_STRING(tmpl);
    bool bytes = tmpl.type == VAL_BYTES;
    push(S, new_list(S, 0));
    ObjList *pieces = AS_LIST(S->stack[S->sp - 1]);
    const char *s = t->chars, *end = s + t->len;
    scratch_reset(S);
    char msg[160];
    while (s < end) {
        if (*s != '\\') {
            const char *run = s;
            while (s < end && *s != '\\') s++;
            scratch_append(S, run, (size_t)(s - run));
            continue;
        }
        const char *esc = s++;
        size_t at = bytes ? (size_t)(esc - t->chars) : utf8_count(t->chars, (size_t)(esc - t->chars));
        if (s >= end) template_error(S, fname, at, line, "bad escape (end of the replacement)");
        char c = *s++;
        int group = -1;
        uint32_t literal = 0;
        bool have_literal = false;
        if (c == 'g') {
            if (s >= end || *s != '<') template_error(S, fname, at, line, "missing < after \\g");
            const char *name = ++s;
            while (s < end && *s != '>') s++;
            if (s >= end) template_error(S, fname, at, line, "missing >, unterminated name");
            size_t len = (size_t)(s - name);
            s++;
            if (len == 0) template_error(S, fname, at, line, "missing group name");
            bool digits = true;
            for (size_t i = 0; i < len; ++i) digits = digits && name[i] >= '0' && name[i] <= '9';
            if (digits) {
                group = 0;
                for (size_t i = 0; i < len && group <= regex_groups(re); ++i) group = group * 10 + (name[i] - '0');
            } else {
                group = regex_group_index(re, name, len);
                if (group < 0) {
                    snprintf(msg, sizeof(msg), "%s: unknown group name '%.*s' in the replacement", fname,
                             (int)(len > 60 ? 60 : len), name);
                    sabf_raise(S, ERR_INDEX, line, "%s", msg);
                }
            }
        } else if (c == '0') {
            literal = 0;
            for (int i = 0; i < 2 && s < end && *s >= '0' && *s <= '7'; ++i) literal = literal * 8 + (uint32_t)(*s++ - '0');
            have_literal = true;
        } else if (c >= '1' && c <= '9') {
            group = c - '0';
            if (s < end && *s >= '0' && *s <= '9') {
                if (c <= '7' && *s <= '7' && s + 1 < end && s[1] >= '0' && s[1] <= '7') {
                    literal = (uint32_t)((c - '0') * 64 + (s[0] - '0') * 8 + (s[1] - '0'));
                    if (literal > 0377) {
                        snprintf(msg, sizeof(msg), "octal escape value \\%c%c%c outside of range 0-0o377", c, s[0], s[1]);
                        template_error(S, fname, at, line, msg);
                    }
                    s += 2;
                    have_literal = true;
                    group = -1;
                } else {
                    group = group * 10 + (*s++ - '0');
                }
            }
        } else {
            const char *escapes = "a\ab\bf\fn\nr\rt\tv\v\\\\";
            const char *e = strchr(escapes, c);
            if (c && e && (e - escapes) % 2 == 0) {
                scratch_append(S, e + 1, 1);
            } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                snprintf(msg, sizeof(msg), "bad escape \\%c", c);
                template_error(S, fname, at, line, msg);
            } else {
                scratch_append(S, esc, (size_t)(s - esc));  // \. stays \., as in Python
            }
            continue;
        }
        if (have_literal) {
            char buf[4];
            if (bytes || literal < 0x80) {
                buf[0] = (char)literal;
                scratch_append(S, buf, 1);
            } else {
                scratch_append(S, buf, (size_t)utf8_encode(literal, buf));
            }
            continue;
        }
        if (group > regex_groups(re)) {
            snprintf(msg, sizeof(msg), "invalid group reference %d", group);
            template_error(S, fname, at, line, msg);
        }
        if (S->scratch_len) {
            push(S, bytes ? make_bytes(S, (const unsigned char *)S->scratch, S->scratch_len)
                          : make_text(S, S->scratch, S->scratch_len, utf8_count(S->scratch, S->scratch_len)));
            list_append(S, pieces, S->stack[S->sp - 1]);
            pop(S, 1);
            scratch_reset(S);
        }
        list_append(S, pieces, make_int(group));
    }
    if (S->scratch_len) {
        push(S, bytes ? make_bytes(S, (const unsigned char *)S->scratch, S->scratch_len)
                      : make_text(S, S->scratch, S->scratch_len, utf8_count(S->scratch, S->scratch_len)));
        list_append(S, pieces, S->stack[S->sp - 1]);
        pop(S, 1);
    }
}

// Appends a parsed template filled in with the groups of a match (caps into subject).
static void expand(Buffer *b, ObjList *pieces, Value subject, const size_t *caps) {
    const char *text = AS_STRING(subject)->chars;
    for (int i = 0; i < pieces->count; ++i) {
        Value piece = pieces->items[i];
        if (piece.type == VAL_INT) {
            int g = (int)piece.as.i;
            if (caps[2 * g] != (size_t)-1) buffer_add(b, text + caps[2 * g], caps[2 * g + 1] - caps[2 * g]);
        } else {
            buffer_add(b, AS_STRING(piece)->chars, AS_STRING(piece)->len);
        }
    }
}

static bool is_callable(Value v) {
    return v.type == VAL_FUNCTION || v.type == VAL_NATIVE || v.type == VAL_KIND;
}

static Value do_sub(Scan *sc, Value repl, Value count_arg, bool subn) {
    SabfState *S = sc->S;
    const char *fname = sc->fname;
    int line = sc->line;
    if (count_arg.type != VAL_NIL && !int_like(count_arg))
        sabf_raise(S, ERR_TYPE, line, "%s: count must be an int, not %s", fname, value_type_to_string(count_arg.type));
    int64_t count = int_like(count_arg) ? count_arg.as.i : 0;
    if (count < 0) sabf_raise(S, ERR_VALUE, line, "%s: count must not be negative", fname);
    ValueType type = sc->subject.type;
    bool call = is_callable(repl);
    if (!call) {
        if (repl.type != VAL_STRING && repl.type != VAL_BYTES)
            sabf_raise(S, ERR_TYPE, line, "%s: the replacement must be a string, bytes or a function, not %s", fname,
                       value_type_to_string(repl.type));
        if (repl.type != type)
            sabf_raise(S, ERR_TYPE, line, "%s: the replacement must be %s, like the text", fname,
                       type == VAL_STRING ? "a string" : "bytes");
        parse_template(S, fname, sc->pattern, repl, line);
    } else {
        push(S, make_nil());
    }
    int pieces_slot = S->sp - 1;
    Buffer b;
    buffer_init(&b, S);
    size_t last = 0;
    int64_t n = 0;
    while ((count == 0 || n < count) && scan_next(sc, RE_SEARCH)) {
        const char *text = AS_STRING(sc->subject)->chars;
        buffer_add(&b, text + last, sc->caps[0] - last);
        if (call) {
            int base = S->sp;
            push(S, new_match(sc));
            Value r = sabf_call(S, repl, &S->stack[base], 1, line);
            S->sp = base;
            if (r.type != VAL_NIL) {
                if (r.type != type)
                    sabf_raise(S, ERR_TYPE, line, "%s: the replacement function must return %s, not %s", fname,
                               type == VAL_STRING ? "a string" : "bytes", value_type_to_string(r.type));
                push(S, r);
                buffer_add(&b, AS_STRING(r)->chars, AS_STRING(r)->len);
                pop(S, 1);
            }
        } else {
            expand(&b, AS_LIST(S->stack[pieces_slot]), sc->subject, sc->caps);
        }
        last = sc->caps[1];
        n++;
    }
    ObjString *text = AS_STRING(sc->subject);
    buffer_add(&b, text->chars + last, text->len - last);
    Value result = buffer_value(&b, type);
    if (!subn) return result;
    push(S, result);
    push(S, new_list(S, 2));
    ObjList *pair = AS_LIST(S->stack[S->sp - 1]);
    list_append(S, pair, S->stack[S->sp - 2]);
    list_append(S, pair, make_int(n));
    return S->stack[S->sp - 1];
}

// ---- the operations, shared by re.f(pattern, ...) and pattern.f(...) ----

enum { OP_SEARCH, OP_MATCH, OP_FULLMATCH, OP_FINDALL, OP_FINDITER, OP_SUB, OP_SUBN, OP_SPLIT };

static const struct {
    const char *name;
    const char *qualified;
    int         required;  // arguments re.f(...) needs, counting the pattern
    int         flags_at;  // position of its flags argument
} ops[] = {
    {"search", "re.search", 2, 2},   {"match", "re.match", 2, 2}, {"fullmatch", "re.fullmatch", 2, 2},
    {"findall", "re.findall", 2, 2}, {"finditer", "re.finditer", 2, 2}, {"sub", "re.sub", 3, 4},
    {"subn", "re.subn", 3, 4},       {"split", "re.split", 2, 3},
};
#define OPS ((int)(sizeof(ops) / sizeof(ops[0])))

// a: the arguments after the pattern, with nil for those not given: (string, pos, endpos),
// (repl, string, count) or (string, maxsplit). The pattern must be rooted.
static Value run_op(SabfState *S, int op, const char *fname, Value pattern, const Value *a, int line) {
    int base = S->sp;
    Scan sc;
    Value result;
    if (op == OP_SUB || op == OP_SUBN) {
        scan_begin(&sc, S, fname, pattern, a[1], make_nil(), make_nil(), line);
        result = do_sub(&sc, a[0], a[2], op == OP_SUBN);
    } else if (op == OP_SPLIT) {
        if (a[1].type != VAL_NIL && !int_like(a[1]))
            sabf_raise(S, ERR_TYPE, line, "%s: maxsplit must be an int, not %s", fname, value_type_to_string(a[1].type));
        scan_begin(&sc, S, fname, pattern, a[0], make_nil(), make_nil(), line);
        result = do_split(&sc, int_like(a[1]) ? a[1].as.i : 0);
    } else {
        scan_begin(&sc, S, fname, pattern, a[0], a[1], a[2], line);
        if (op == OP_FINDALL || op == OP_FINDITER) {
            result = do_findall(&sc, op == OP_FINDITER);
        } else {
            int mode = op == OP_SEARCH ? RE_SEARCH : op == OP_MATCH ? RE_MATCH : RE_FULLMATCH;
            result = scan_next(&sc, mode) ? new_match(&sc) : make_nil();
        }
    }
    if (AS_STRING(sc.work_value)->len <= WORK_KEEP) AS_PATTERN(pattern)->work = sc.work_value;
    S->sp = base;
    return result;
}

// For other built-ins taking a pattern (journal.read(grep=)): a string or a compiled pattern, compiled
Value re_pattern(SabfState *S, const char *fname, Value v, int line) {
    return pattern_arg(S, fname, v, make_nil(), line);
}

// Whether pattern (from re_pattern) matches anywhere in text; both rooted
bool re_found(SabfState *S, const char *fname, Value pattern, Value text, int line) {
    int base = S->sp;
    Scan sc;
    scan_begin(&sc, S, fname, pattern, text, make_nil(), make_nil(), line);
    bool found = scan_next(&sc, RE_SEARCH);
    if (AS_STRING(sc.work_value)->len <= WORK_KEEP) AS_PATTERN(pattern)->work = sc.work_value;
    S->sp = base;
    return found;
}

static Value module_op(SabfState *S, int op, int argc, Value *args, int line) {
    const char *fname = ops[op].qualified;
    int flags_at = ops[op].flags_at;
    expect_argc(S, fname, argc, ops[op].required, flags_at + 1, line);
    push(S, pattern_arg(S, fname, args[0], argc > flags_at ? args[flags_at] : make_nil(), line));
    Value a[3] = {make_nil(), make_nil(), make_nil()};
    for (int i = 1; i < flags_at && i < argc; ++i) a[i - 1] = args[i];
    Value result = run_op(S, op, fname, S->stack[S->sp - 1], a, line);
    pop(S, 1);
    return result;
}

static const char *const search_params[] = {NULL, NULL, "flags"};
static const char *const sub_params[] = {NULL, NULL, NULL, "count", "flags"};
static const char *const split_params[] = {NULL, NULL, "maxsplit", "flags"};
static const char *const compile_params[] = {NULL, "flags"};

static Value re_search(SabfState *S, int argc, Value *args, int line) { return module_op(S, OP_SEARCH, argc, args, line); }
static Value re_match(SabfState *S, int argc, Value *args, int line) { return module_op(S, OP_MATCH, argc, args, line); }
static Value re_fullmatch(SabfState *S, int argc, Value *args, int line) { return module_op(S, OP_FULLMATCH, argc, args, line); }
static Value re_findall(SabfState *S, int argc, Value *args, int line) { return module_op(S, OP_FINDALL, argc, args, line); }
static Value re_finditer(SabfState *S, int argc, Value *args, int line) { return module_op(S, OP_FINDITER, argc, args, line); }
static Value re_sub(SabfState *S, int argc, Value *args, int line) { return module_op(S, OP_SUB, argc, args, line); }
static Value re_subn(SabfState *S, int argc, Value *args, int line) { return module_op(S, OP_SUBN, argc, args, line); }
static Value re_split(SabfState *S, int argc, Value *args, int line) { return module_op(S, OP_SPLIT, argc, args, line); }

static Value re_compile(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "re.compile", argc, 1, 2, line);
    return pattern_arg(S, "re.compile", args[0], argc > 1 ? args[1] : make_nil(), line);
}

// re.escape(text): a backslash before each character that's special in a pattern.
static Value re_escape(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "re.escape", argc, 1, 1, line);
    if (args[0].type != VAL_STRING && args[0].type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "re.escape() needs a string or bytes, not %s", value_type_to_string(args[0].type));
    ObjString *s = AS_STRING(args[0]);
    scratch_reset(S);
    size_t added = 0;
    for (size_t i = 0; i < s->len; ++i) {
        char c = s->chars[i];
        if (c && strchr("()[]{}?*+-|^$\\.&~# \t\n\r\v\f", c)) {
            scratch_append(S, "\\", 1);
            added++;
        }
        scratch_append(S, &c, 1);
    }
    if (args[0].type == VAL_BYTES) return make_bytes(S, (const unsigned char *)S->scratch, S->scratch_len);
    return make_text(S, S->scratch, S->scratch_len, s->length + added);
}

void define_re(SabfState *S) {
    static const BuiltinSpec specs[] = {
        {"compile", re_compile, compile_params, 2, false},
        {"search", re_search, search_params, 3, false},
        {"match", re_match, search_params, 3, false},
        {"fullmatch", re_fullmatch, search_params, 3, false},
        {"findall", re_findall, search_params, 3, false},
        {"finditer", re_finditer, search_params, 3, false},
        {"sub", re_sub, sub_params, 5, false},
        {"subn", re_subn, sub_params, 5, false},
        {"split", re_split, split_params, 4, false},
        {"escape", re_escape, NULL, 0, false},
    };
    define_namespace(S, "re", specs, (int)(sizeof(specs) / sizeof(specs[0])), flag_constants, FLAG_CONSTANTS);
}

// ---- Pattern and Match: attributes, methods, m[g] ----

static int group_number(SabfState *S, const Regex *re, Value g, int line) {
    if (g.type == VAL_INT || g.type == VAL_BOOL) {
        if (g.as.i >= 0 && g.as.i <= regex_groups(re)) return (int)g.as.i;
    } else if (g.type == VAL_STRING) {
        int i = regex_group_index(re, AS_STRING(g)->chars, AS_STRING(g)->len);
        if (i >= 0) return i;
    }
    scratch_reset(S);
    format_value(S, g, true);
    sabf_raise(S, ERR_INDEX, line, "no such group: %s", S->scratch);
}

static Value match_group(SabfState *S, ObjMatch *m, int g, Value missing) {
    if (m->caps[2 * g] == (size_t)-1) return missing;
    return slice(S, m->string, m->caps[2 * g], m->caps[2 * g + 1]);
}

static const Regex *match_regex(ObjMatch *m) { return REGEX(AS_PATTERN(m->pattern)); }

// m[g]: the text of group g (a number or a name), or nil if it didn't take part.
Value re_match_index(SabfState *S, Value match, Value index, int line) {
    ObjMatch *m = AS_MATCH(match);
    return match_group(S, m, group_number(S, match_regex(m), index, line), make_nil());
}

static Value group_index_dict(SabfState *S, const Regex *re) {
    push(S, new_dict(S));
    for (int g = 1; g <= regex_groups(re); ++g) {
        const char *name = regex_group_name(re, g);
        if (!name) continue;
        push(S, make_string(S, name, strlen(name)));
        dict_set(S, AS_DICT(S->stack[S->sp - 2]), S->stack[S->sp - 1], make_int(g), 0);
        pop(S, 1);
    }
    Value d = S->stack[S->sp - 1];
    pop(S, 1);
    return d;
}

bool re_attribute(SabfState *S, Value object, const char *name, Value *out) {
    if (object.type == VAL_PATTERN) {
        ObjPattern *p = AS_PATTERN(object);
        if (strcmp(name, "pattern") == 0) *out = p->source;
        else if (strcmp(name, "flags") == 0) *out = make_int(regex_flags(REGEX(p)));
        else if (strcmp(name, "groups") == 0) *out = make_int(regex_groups(REGEX(p)));
        else if (strcmp(name, "groupindex") == 0) *out = group_index_dict(S, REGEX(p));
        else return false;
        return true;
    }
    ObjMatch *m = AS_MATCH(object);
    if (strcmp(name, "string") == 0) *out = m->string;
    else if (strcmp(name, "re") == 0) *out = m->pattern;
    else return false;
    return true;
}

static Value match_method(SabfState *S, Value target, const char *name, Value *args, int argc, int line) {
    ObjMatch *m = AS_MATCH(target);
    const Regex *re = match_regex(m);
    int groups = regex_groups(re);
    if (strcmp(name, "group") == 0) {
        if (argc == 0) return match_group(S, m, 0, make_nil());
        if (argc == 1) return match_group(S, m, group_number(S, re, args[0], line), make_nil());
        push(S, new_list(S, argc));
        for (int i = 0; i < argc; ++i) {
            push(S, match_group(S, m, group_number(S, re, args[i], line), make_nil()));
            list_append(S, AS_LIST(S->stack[S->sp - 2]), S->stack[S->sp - 1]);
            pop(S, 1);
        }
        Value list = S->stack[S->sp - 1];
        pop(S, 1);
        return list;
    }
    if (strcmp(name, "groups") == 0 || strcmp(name, "groupdict") == 0) {
        expect_argc(S, name, argc, 0, 1, line);
        Value missing = argc ? args[0] : make_nil();
        bool dict = name[5] == 'd';
        push(S, dict ? new_dict(S) : new_list(S, groups));
        for (int g = 1; g <= groups; ++g) {
            const char *gname = regex_group_name(re, g);
            if (dict && !gname) continue;
            push(S, match_group(S, m, g, missing));
            if (dict) {
                push(S, make_string(S, gname, strlen(gname)));
                dict_set(S, AS_DICT(S->stack[S->sp - 3]), S->stack[S->sp - 1], S->stack[S->sp - 2], line);
                pop(S, 2);
            } else {
                list_append(S, AS_LIST(S->stack[S->sp - 2]), S->stack[S->sp - 1]);
                pop(S, 1);
            }
        }
        Value result = S->stack[S->sp - 1];
        pop(S, 1);
        return result;
    }
    if (strcmp(name, "start") == 0 || strcmp(name, "end") == 0 || strcmp(name, "span") == 0) {
        expect_argc(S, name, argc, 0, 1, line);
        int g = argc ? group_number(S, re, args[0], line) : 0;
        ObjString *text = AS_STRING(m->string);
        bool missing = m->caps[2 * g] == (size_t)-1;
        int64_t start = missing ? -1 : (int64_t)char_index(text, m->caps[2 * g]);
        int64_t end = missing ? -1 : (int64_t)char_index(text, m->caps[2 * g + 1]);
        if (name[0] == 's' && name[1] == 't') return make_int(start);
        if (name[0] == 'e') return make_int(end);
        push(S, new_list(S, 2));
        list_append(S, AS_LIST(S->stack[S->sp - 1]), make_int(start));
        list_append(S, AS_LIST(S->stack[S->sp - 1]), make_int(end));
        Value span = S->stack[S->sp - 1];
        pop(S, 1);
        return span;
    }
    if (strcmp(name, "expand") == 0) {
        expect_argc(S, name, argc, 1, 1, line);
        if (args[0].type != m->string.type)
            sabf_raise(S, ERR_TYPE, line, "expand() needs %s, like the text", m->string.type == VAL_STRING ? "a string" : "bytes");
        int base = S->sp;
        parse_template(S, "expand", m->pattern, args[0], line);
        Buffer b;
        buffer_init(&b, S);
        expand(&b, AS_LIST(S->stack[base]), m->string, m->caps);
        Value result = buffer_value(&b, m->string.type);
        S->sp = base;
        return result;
    }
    sabf_raise(S, ERR_ATTRIBUTE, line, "Unknown match method '%s'", name);
}

// pattern.f(...) and m.f(...). The target and args are rooted; keyword values follow the args.
Value call_re_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                     const char *const *kwnames, int kwcount, int line) {
    if (target.type == VAL_MATCH) {
        static const char *const default_params[] = {"default"};
        if (strcmp(name, "groups") == 0 || strcmp(name, "groupdict") == 0) {
            argc = bind_keywords(S, name, default_params, 1, false, args, argc, kwnames, kwcount, line);
        } else if (kwcount > 0) {
            sabf_raise(S, ERR_TYPE, line, "%s() takes no keyword arguments", name);
        }
        return match_method(S, target, name, args, argc, line);
    }
    int op = 0;
    while (op < OPS && strcmp(ops[op].name, name) != 0) op++;
    if (op == OPS) sabf_raise(S, ERR_ATTRIBUTE, line, "Unknown pattern method '%s'", name);
    static const char *const scan_params[] = {NULL, "pos", "endpos"};
    static const char *const method_sub_params[] = {NULL, NULL, "count"};
    static const char *const method_split_params[] = {NULL, "maxsplit"};
    const char *const *params = op == OP_SUB || op == OP_SUBN ? method_sub_params
                              : op == OP_SPLIT                ? method_split_params
                                                              : scan_params;
    int nparams = op == OP_SPLIT ? 2 : 3;
    argc = bind_keywords(S, name, params, nparams, false, args, argc, kwnames, kwcount, line);
    expect_argc(S, name, argc, op == OP_SUB || op == OP_SUBN ? 2 : 1, nparams, line);
    Value a[3] = {make_nil(), make_nil(), make_nil()};
    for (int i = 0; i < argc; ++i) a[i] = args[i];
    return run_op(S, op, name, target, a, line);
}

// ---- printing ----

// re.compile("a+", re.IGNORECASE) and <match [0, 3] "abc">, into S->scratch.
void format_regex(SabfState *S, Value v) {
    if (v.type == VAL_PATTERN) {
        ObjPattern *p = AS_PATTERN(v);
        ObjString *src = AS_STRING(p->source);
        scratch_append(S, "re.compile(", 11);
        append_quoted(S, src->chars, src->len, p->source.type == VAL_BYTES);
        int flags = regex_flags(REGEX(p)) & ~RE_UNICODE;
        static const int order[] = {RE_IGNORECASE, RE_MULTILINE, RE_DOTALL, RE_VERBOSE, RE_ASCII};
        const char *sep = ", ";
        for (int i = 0; i < 5; ++i) {
            if (!(flags & order[i])) continue;
            for (int k = 0; k < FLAG_CONSTANTS; ++k) {
                if (flag_constants[k].value == order[i] && strlen(flag_constants[k].name) > 1) {
                    scratch_append(S, sep, strlen(sep));
                    scratch_append(S, "re.", 3);
                    scratch_append(S, flag_constants[k].name, strlen(flag_constants[k].name));
                    sep = "|";
                    break;
                }
            }
        }
        scratch_append(S, ")", 1);
        return;
    }
    ObjMatch *m = AS_MATCH(v);
    ObjString *text = AS_STRING(m->string);
    char buf[64];
    snprintf(buf, sizeof(buf), "<match [%zu, %zu] ", char_index(text, m->caps[0]), char_index(text, m->caps[1]));
    scratch_append(S, buf, strlen(buf));
    append_quoted(S, text->chars + m->caps[0], m->caps[1] - m->caps[0], m->string.type == VAL_BYTES);
    scratch_append(S, ">", 1);
}

// ---- checking literal patterns while the script is parsed ----

static bool static_flags(const Expr *e, int re_slot, int *flags) {
    switch (e->kind) {
        case EXPR_INT:
            if (e->as.i < 0 || e->as.i > RE_ALL_FLAGS) return false;
            *flags = (int)e->as.i;
            return true;
        case EXPR_NIL:
            *flags = 0;
            return true;
        case EXPR_ATTR:
            if (e->as.attr.object->kind != EXPR_GLOBAL || e->as.attr.object->as.var.slot != re_slot) return false;
            for (int k = 0; k < FLAG_CONSTANTS; ++k) {
                if (strcmp(flag_constants[k].name, e->as.attr.name) == 0) {
                    *flags = (int)flag_constants[k].value;
                    return true;
                }
            }
            return false;
        case EXPR_BINARY: {
            int a, b;
            if (e->as.binary.op != TOK_PIPE || !static_flags(e->as.binary.left, re_slot, &a) ||
                !static_flags(e->as.binary.right, re_slot, &b))
                return false;
            *flags = a | b;
            return true;
        }
        default:
            return false;
    }
}

// re.f("literal", ...): checks the pattern now, if its flags are known, so that a bad one is a
// SyntaxError. Called by the resolver once it knows `re` is the re namespace.
void re_check_call(SabfState *S, const Expr *e, int re_slot) {
    int op = 0, at = -1;
    if (strcmp(e->as.method.name, "compile") == 0) {
        at = 1;
    } else {
        while (op < OPS && strcmp(ops[op].name, e->as.method.name) != 0) op++;
        if (op == OPS) return;
        at = ops[op].flags_at;
    }
    if (e->as.method.argc < 1) return;
    const Expr *pattern = e->as.method.args[0];
    if (pattern->kind != EXPR_STRING && pattern->kind != EXPR_BYTES) return;
    int flags = 0;
    const Expr *f = NULL;
    if (e->as.method.argc > at) f = e->as.method.args[at];
    for (int k = 0; k < e->as.method.kwcount; ++k)
        if (strcmp(e->as.method.kwnames[k], "flags") == 0) f = e->as.method.args[e->as.method.argc + k];
    if (f && !static_flags(f, re_slot, &flags)) return;
    RegexError err;
    size_t size;
    int status = regex_compile(pattern->as.str.chars, pattern->as.str.len, flags, pattern->kind == EXPR_BYTES, NULL,
                               &size, &err);
    if (status == -2) sabf_raise(S, ERR_MEMORY, e->line, "Out of memory compiling a regular expression");
    if (status != -1) return;
    char text[ERROR_MAX];
    regex_error_text(text, sizeof(text), &err, pattern->as.str.chars, pattern->as.str.len);
    sabf_raise(S, ERR_SYNTAX, e->line, "%s", text);
}
