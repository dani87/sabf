// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Recursive-descent parser: source -> Program (ast.h). It only builds the tree; nothing is
// evaluated here, so a script with a syntax error doesn't run at all.
//
// Precedence matches Python, lowest to highest (one function each):
//   or
//     and
//       not
//         comparison (== != < > <= >= in, not in; chained: a < b in c)
//           |
//             ^
//               &
//                 shifts (<< >>)
//                   term (+ -)
//                     factor (* / // %)
//                       unary (- + ~)
//                         power (**, right-assoc; -2 ** 2 is -(2 ** 2))
//                           postfix (x[i], x[a:b], x.m(...), f(...)) on an atom

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "lexer.h"
#include "unicode.h"

typedef struct {
    SabfState *S;
    Lexer      lexer;
    Token      current;
    Token      next;   // one token of lookahead, for "not in"
    int        depth;
    int        links;           // operators in the chains being parsed (a + b + c, x.a.b, 2 ** 3 ** 4): tree depth
    int        loop_depth;      // for "'break' outside loop"
    int        function_depth;  // for "'return' outside function"
    const char *field;          // parsing an f-string field or template tag: what its end is called
    bool       top_level;       // the statement being parsed is at the top level of the file
} Parser;

static Expr *parse_expression(Parser *P);
static Expr *parse_expression_or_tuple(Parser *P);
static Expr *parse_unary(Parser *P);

static void advance(Parser *P) {
    P->current = P->next;
    P->next = lexer_next(&P->lexer);
}

static bool check(Parser *P, TokenType type) {
    return P->current.type == type;
}

static bool match(Parser *P, TokenType type) {
    if (!check(P, type)) return false;
    advance(P);
    return true;
}

// Describes the current token for error messages.
static void describe(Token tok, char *buf, size_t size) {
    switch (tok.type) {
        case TOK_EOF:     snprintf(buf, size, "end of file"); break;
        case TOK_NEWLINE: snprintf(buf, size, "end of line"); break;
        case TOK_INDENT:  snprintf(buf, size, "indent"); break;
        case TOK_DEDENT:  snprintf(buf, size, "dedent"); break;
        case TOK_STRING:  snprintf(buf, size, "string"); break;
        case TOK_BYTES:   snprintf(buf, size, "bytes"); break;
        case TOK_FSTRING: snprintf(buf, size, "f-string"); break;
        default:          snprintf(buf, size, "'%.*s'", tok.length > 20 ? 20 : tok.length, tok.start);
    }
}

static void SABF_NORETURN unexpected(Parser *P, const char *expected) {
    if (P->current.type == TOK_RESERVED)  // `x is nil`: say why, not just where
        sabf_raise(P->S, ERR_SYNTAX, P->current.line, "'%.*s' is not supported yet", P->current.length,
                   P->current.start);
    char found[32];
    describe(P->current, found, sizeof(found));
    if (P->field && (P->current.type == TOK_NEWLINE || P->current.type == TOK_EOF))
        snprintf(found, sizeof(found), "%s", P->field);
    if (expected)
        sabf_raise(P->S, ERR_SYNTAX, P->current.line, "Expected %s but found %s", expected, found);
    sabf_raise(P->S, ERR_SYNTAX, P->current.line, "Unexpected %s", found);
}

static void expect(Parser *P, TokenType type, const char *what) {
    if (!check(P, type)) unexpected(P, what);
    advance(P);
}

static void enter(Parser *P) {
    if (++P->depth > DEPTH_MAX)
        sabf_raise(P->S, ERR_SYNTAX, P->current.line, "Expression nested too deeply");
}

// One more operator in a chain. A chain of n operators is a tree n deep, which the resolver walks and the
// evaluator runs recursively, so a long one would exhaust the C stack; past EVAL_DEPTH_MAX it couldn't run anyway.
static void link(Parser *P) {
    if (++P->links > EVAL_DEPTH_MAX)
        sabf_raise(P->S, ERR_SYNTAX, P->current.line, "Expression nested too deeply");
}

static Expr *new_expr(Parser *P, ExprKind kind, int line) {
    Expr *e = arena_alloc(P->S, sizeof(Expr));
    memset(e, 0, sizeof(*e));
    e->kind = kind;
    e->line = line;
    e->fn = eval_generic;
    return e;
}

static char *copy_text(Parser *P, const char *start, size_t len) {
    char *s = arena_alloc(P->S, len + 1);
    memcpy(s, start, len);
    s[len] = '\0';
    return s;
}

// Growable array of pointers, kept in the arena so nothing leaks if parsing fails.
typedef struct {
    void **items;
    int    count;
    int    capacity;
} Vec;

static void vec_push(Parser *P, Vec *v, void *item) {
    if (v->count == v->capacity) {
        int capacity = v->capacity ? v->capacity * 2 : 4;
        void **items = arena_alloc(P->S, sizeof(void *) * capacity);
        if (v->count) memcpy(items, v->items, sizeof(void *) * v->count);
        v->items = items;
        v->capacity = capacity;
    }
    v->items[v->count++] = item;
}

// ---- string literals ----

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// p is on a backslash. Decodes the escape into buf at *len and returns the pointer after it.
// Unknown escapes are errors rather than kept as is, so "\d" can't silently differ from r"\d".
static const char *decode_escape(Parser *P, const char *p, int *line, bool bytes, char *buf, size_t *len) {
    char c = p[1];
    switch (c) {
        case 'n':  buf[(*len)++] = '\n'; return p + 2;
        case 't':  buf[(*len)++] = '\t'; return p + 2;
        case 'r':  buf[(*len)++] = '\r'; return p + 2;
        case '\\': buf[(*len)++] = '\\'; return p + 2;
        case '\'': buf[(*len)++] = '\''; return p + 2;
        case '"':  buf[(*len)++] = '"';  return p + 2;
        case '\n': (*line)++; return p + 2;  // backslash-newline continues the string
        case '\r':
            if (p[2] == '\n') {
                (*line)++;
                return p + 3;
            }
            break;
        case '0':
            if (p[2] >= '0' && p[2] <= '9')
                sabf_raise(P->S, ERR_SYNTAX, *line, "Octal escapes aren't supported; use '\\x' (a lone '\\0' is NUL)");
            buf[(*len)++] = '\0';
            return p + 2;
        case 'x':
        case 'u':
        case 'U': {
            if (bytes && c != 'x')
                sabf_raise(P->S, ERR_SYNTAX, *line, "'\\%c' escapes aren't allowed in bytes; use '\\x'", c);
            int digits = c == 'x' ? 2 : c == 'u' ? 4 : 8;
            uint32_t cp = 0;
            for (int i = 0; i < digits; ++i) {
                int d = hex_value(p[2 + i]);
                if (d < 0)
                    sabf_raise(P->S, ERR_SYNTAX, *line, "'\\%c' escape needs %d hex digits", c, digits);
                cp = cp * 16 + (uint32_t)d;
            }
            if (bytes) {
                buf[(*len)++] = (char)cp;
            } else {
                if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
                    sabf_raise(P->S, ERR_SYNTAX, *line, "Invalid character U+%04X in escape", (unsigned)cp);
                *len += (size_t)utf8_encode(cp, buf + *len);
            }
            return p + 2 + digits;
        }
        default:
            break;
    }
    if (c > ' ' && c < 0x7f)
        sabf_raise(P->S, ERR_SYNTAX, *line, "Invalid escape '\\%c'; write '\\\\%c' for a backslash, or use a raw string r\"...\"",
                   c, c);
    sabf_raise(P->S, ERR_SYNTAX, *line, "Invalid escape after '\\'; write '\\\\' for a backslash");
}

// Copies one source character of a literal (not an escape), normalizing \r\n to \n.
static const char *copy_literal_char(Parser *P, const char *p, int *line, bool bytes, char *buf, size_t *len) {
    if (*p == '\r' && p[1] == '\n') p++;
    if (*p == '\n') (*line)++;
    if (bytes && (unsigned char)*p >= 0x80)
        sabf_raise(P->S, ERR_SYNTAX, *line, "Bytes literals can only contain ASCII characters; use '\\x' escapes");
    buf[(*len)++] = *p;
    return p + 1;
}

static Expr *string_expr(Parser *P, ExprKind kind, int line, const char *chars, size_t len) {
    Expr *e = new_expr(P, kind, line);
    e->as.str.chars = chars;
    e->as.str.len = len;
    e->as.str.length = kind == EXPR_STRING ? utf8_count(chars, len) : len;
    return e;
}

// A string or bytes token: escapes decoded into a NUL-terminated arena buffer.
static Expr *parse_quoted(Parser *P, ExprKind kind) {
    Token tok = P->current;
    bool bytes = kind == EXPR_BYTES;
    char *buf = arena_alloc(P->S, (size_t)tok.length + 1);  // escapes only shrink the text
    size_t len = 0;
    int line = tok.line;
    const char *p = tok.start, *end = tok.start + tok.length;
    while (p < end) {
        if (*p == '\\' && !tok.raw) p = decode_escape(P, p, &line, bytes, buf, &len);
        else if (*p == '\\') {  // raw: the backslash and the character after it stay
            buf[len++] = *p++;
            p = copy_literal_char(P, p, &line, bytes, buf, &len);
        } else p = copy_literal_char(P, p, &line, bytes, buf, &len);
    }
    buf[len] = '\0';
    advance(P);
    return string_expr(P, kind, tok.line, buf, len);
}

// Parses the expression of an f-string field on its own. Line breaks inside it are whitespace.
static Expr *parse_field_expression(Parser *P, const char *start, const char *end, int line) {
    while (start < end && (*start == ' ' || *start == '\t' || *start == '\n' || *start == '\r')) {
        if (*start == '\n') line++;
        start++;
    }
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\n' || end[-1] == '\r')) end--;
    if (start == end) sabf_raise(P->S, ERR_SYNTAX, line, "f-string field has no expression");
    char *text = copy_text(P, start, (size_t)(end - start));

    Parser sub;
    memset(&sub, 0, sizeof(sub));
    sub.S = P->S;
    sub.depth = P->depth;  // nested f-strings count toward the nesting limits
    sub.links = P->links;
    sub.field = "end of f-string field";
    lexer_init(&sub.lexer, P->S, text);
    sub.lexer.line = line;
    sub.lexer.field = true;
    sub.lexer.at_line_start = false;
    advance(&sub);
    advance(&sub);
    Expr *e = parse_expression_or_tuple(&sub);  // f"{a, b}" shows a tuple, as in Python
    if (!check(&sub, TOK_NEWLINE)) unexpected(&sub, "the end of the f-string field");
    return e;
}

static void add_literal(Parser *P, Vec *parts, const char *buf, size_t from, size_t to) {
    if (from == to) return;
    FPart *part = arena_alloc(P->S, sizeof(FPart));
    memset(part, 0, sizeof(*part));
    part->text = buf + from;
    part->len = to - from;
    part->length = utf8_count(buf + from, to - from);
    vec_push(P, parts, part);
}

// f"text {expr!r:>10} more": literal pieces and fields, each field's expression parsed separately.
static Expr *parse_fstring(Parser *P) {
    Token tok = P->current;
    char *buf = arena_alloc(P->S, (size_t)tok.length + 1);  // literal text, all pieces one after another
    size_t len = 0, literal_start = 0;
    int line = tok.line;
    Vec parts = {0};
    const char *p = tok.start, *end = tok.start + tok.length;

    while (p < end) {
        if (*p == '\\' && !tok.raw) {
            p = decode_escape(P, p, &line, false, buf, &len);
        } else if ((*p == '{' && p[1] == '{') || (*p == '}' && p[1] == '}')) {
            buf[len++] = *p;
            p += 2;
        } else if (*p == '{') {
            Lexer L;
            lexer_init(&L, P->S, p + 1);
            L.line = line;
            FField f;
            lex_fstring_field(&L, tok.quote, tok.triple, &f);

            // {x=} and {x = }: the text, as written, comes before the value
            const char *expr_end = f.expr_end;
            const char *q = expr_end;
            while (q > f.expr && (q[-1] == ' ' || q[-1] == '\t')) q--;
            bool debug = q > f.expr && q[-1] == '=' && !(q - 1 > f.expr && strchr("=!<>", q[-2]));
            if (debug) {
                memcpy(buf + len, f.expr, (size_t)(f.expr_end - f.expr));
                len += (size_t)(f.expr_end - f.expr);
                expr_end = q - 1;
            }
            add_literal(P, &parts, buf, literal_start, len);

            FPart *part = arena_alloc(P->S, sizeof(FPart));
            memset(part, 0, sizeof(*part));
            part->value = parse_field_expression(P, f.expr, expr_end, f.line);
            part->conversion = f.conversion;
            if (f.spec && f.spec_end > f.spec) {
                size_t n = (size_t)(f.spec_end - f.spec);
                char *text = arena_alloc(P->S, n + 1);
                memcpy(text, f.spec, n);
                text[n] = 0;
                part->spec_text = text;
                part->spec_len = n;
                FormatSpec *spec = arena_alloc(P->S, sizeof(FormatSpec));
                const char *error = parse_format_spec(f.spec, n, spec);
                if (error && memchr(text, '%', n) && !time_format_error(text, n)) part->time_only = true;
                else if (error)
                    sabf_raise(P->S, ERR_SYNTAX, L.line, "Invalid format spec '%.*s': %s", (int)n, f.spec, error);
                else part->spec = spec;
            }
            if (debug && !part->conversion && !part->spec_text) part->conversion = 'r';
            vec_push(P, &parts, part);

            literal_start = len;
            line = L.line;
            p = f.end;
        } else if (*p == '\\') {  // raw: the backslash and the character after it stay, unless it's a field
            buf[len++] = *p++;
            if (p < end && *p != '{' && *p != '}') p = copy_literal_char(P, p, &line, false, buf, &len);
        } else {
            p = copy_literal_char(P, p, &line, false, buf, &len);
        }
    }
    buf[len] = '\0';
    add_literal(P, &parts, buf, literal_start, len);
    advance(P);

    Expr *e = new_expr(P, EXPR_FSTRING, tok.line);
    e->as.fstr.count = parts.count;
    e->as.fstr.parts = arena_alloc(P->S, sizeof(FPart) * (size_t)(parts.count ? parts.count : 1));
    for (int i = 0; i < parts.count; ++i) e->as.fstr.parts[i] = *(FPart *)parts.items[i];
    return e;
}

static int digit_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    return 99;
}

// Parses the current number token. `negative` is set when a unary minus was folded into the
// literal, which is what lets -9223372036854775808 (the smallest int) be written at all.
// Units after a decimal number: durations in seconds, sizes in bytes.
static const struct {
    const char *name;
    int64_t     factor;
    bool        size;
} units[] = {
    {"ms", 1, false},  // divided by 1000
    {"s", 1, false},          {"m", 60, false},          {"h", 3600, false},
    {"d", 86400, false},      {"w", 604800, false},
    {"B", 1, true},           {"KB", 1000, true},        {"MB", 1000000, true},
    {"GB", 1000000000, true}, {"TB", 1000000000000, true},
    {"KiB", 1024, true},      {"MiB", 1048576, true},    {"GiB", 1073741824, true},
    {"TiB", 1099511627776, true},
};

static bool mul_overflows(uint64_t a, uint64_t b, uint64_t limit) {
    return b != 0 && a > limit / b;
}

// strtod() on len bytes that aren't NUL-terminated; false if over 127 of them can't be copied
static bool text_to_double(const char *s, int len, double *x) {
    char buf[128];
    if (len < (int)sizeof(buf)) {
        memcpy(buf, s, (size_t)len);
        buf[len] = 0;
        *x = strtod(buf, NULL);
        return true;
    }
    char *copy = malloc((size_t)len + 1);
    if (!copy) return false;
    memcpy(copy, s, (size_t)len);
    copy[len] = 0;
    *x = strtod(copy, NULL);
    free(copy);
    return true;
}

#define NUMBER_ERROR(...) (snprintf(err, err_size, __VA_ARGS__), false)

// 30s, 500ms, 1.5h, 5GB, 512MiB: durations become seconds (an int, or a float for ms or a
// float number) and sizes become a whole number of bytes, worked out exactly in decimal.
static bool unit_number(const char *s, int len, int number_len, bool is_float, bool negative, Value *out, char *err,
                        size_t err_size) {
    const char *unit = s + number_len;
    int unit_len = len - number_len;
    size_t u = 0, count = sizeof(units) / sizeof(units[0]);
    while (u < count && !(strlen(units[u].name) == (size_t)unit_len && memcmp(units[u].name, unit, unit_len) == 0))
        u++;
    if (u == count) {
        if (!isalpha((unsigned char)unit[0])) return NUMBER_ERROR("Invalid number '%.*s'", len, s);
        return NUMBER_ERROR("Unknown unit '%.*s' in '%.*s' (durations: ms s m h d w; sizes: B KB MB GB TB KiB MiB GiB TiB)",
                            unit_len, unit, len, s);
    }
    if (!units[u].size && (is_float || u == 0)) {
        double x;
        if (!text_to_double(s, number_len, &x)) return NUMBER_ERROR("%s", "");  // out of memory
        x = u == 0 ? x / 1000 : x * (double)units[u].factor;
        *out = make_float(negative ? -x : x);
        return true;
    }

    // digits * 10^exponent * factor, exactly: the digits without the point, and the exponent
    // from the e part minus the digits after the point.
    uint64_t digits = 0, limit = (uint64_t)INT64_MAX;
    int exponent = 0;
    bool point = false;
    const char *p = s, *end = s + number_len;
    for (; p < end && *p != 'e' && *p != 'E'; ++p) {
        if (*p == '.') {
            point = true;
            continue;
        }
        if (mul_overflows(digits, 10, limit) || digits * 10 > limit - (uint64_t)(*p - '0'))
            return NUMBER_ERROR("Number too large: '%.*s'", len, s);
        digits = digits * 10 + (uint64_t)(*p - '0');
        if (point) exponent--;
    }
    if (p < end) {
        long e10 = strtol(p + 1, NULL, 10);  // saturates; anything past +-1000 fails below anyway
        exponent += e10 > 1000 ? 1000 : e10 < -1000 ? -1000 : (int)e10;
    }
    if (mul_overflows(digits, (uint64_t)units[u].factor, limit)) return NUMBER_ERROR("Number too large: '%.*s'", len, s);
    uint64_t value = digits * (uint64_t)units[u].factor;
    for (; exponent > 0 && value != 0; --exponent) {
        if (mul_overflows(value, 10, limit)) return NUMBER_ERROR("Number too large: '%.*s'", len, s);
        value *= 10;
    }
    for (; exponent < 0 && value != 0; ++exponent) {
        if (value % 10 != 0) return NUMBER_ERROR("'%.*s' isn't a whole number of bytes", len, s);
        value /= 10;
    }
    *out = make_int(negative ? -(int64_t)value : (int64_t)value);
    return true;
}

static bool number_literal(const char *s, int len, bool negative, Value *out, char *err, size_t err_size);

// 1_000_000, 0xffff_ffff, 1_000MB: as in Python, each _ sits between two digits, or right after 0x, 0o or
// 0b. The number is read without them, and an error message shows it as written.
static bool separated_number(const char *s, int len, bool negative, Value *out, char *err, size_t err_size) {
    bool prefixed = len > 2 && s[0] == '0' && strchr("xXoObB", s[1]);
    for (int i = 0; i < len; ++i) {
        if (s[i] != '_') continue;
        unsigned char before = i > 0 ? (unsigned char)s[i - 1] : 0, after = i + 1 < len ? (unsigned char)s[i + 1] : 0;
        if (!(prefixed ? isxdigit(after) && (isxdigit(before) || i == 2) : isdigit(after) && isdigit(before)))
            return NUMBER_ERROR("Invalid number '%.*s': '_' only goes between digits", len, s);
    }
    char small[128], *copy = len < (int)sizeof(small) ? small : malloc((size_t)len + 1);
    if (!copy) return NUMBER_ERROR("%s", "");  // out of memory
    int n = 0;
    for (int i = 0; i < len; ++i)
        if (s[i] != '_') copy[n++] = s[i];
    copy[n] = 0;
    bool ok = number_literal(copy, n, negative, out, err, err_size);
    char *at = ok || !err[0] ? NULL : strstr(err, copy);
    if (at) {  // "Unknown unit 'x' in '1000x'" -> "... in '1_000x'"
        char rest[ERROR_MAX];
        snprintf(rest, sizeof(rest), "%s", at + n);
        snprintf(at, err_size - (size_t)(at - err), "%.*s%s", len, s, rest);
    }
    if (copy != small) free(copy);
    return ok;
}

// The value of a number literal as the lexer scans it (digits, a point, an exponent, then any
// letters as a unit), negated if `negative`, which is what lets -9223372036854775808 be written.
// On failure, returns false with the message in err, which is empty if memory ran out.
static bool number_literal(const char *s, int len, bool negative, Value *out, char *err, size_t err_size) {
    if (len == 0 || !isdigit((unsigned char)s[0])) return NUMBER_ERROR("Invalid number '%.*s'", len, s);
    if (memchr(s, '_', (size_t)len)) return separated_number(s, len, negative, out, err, err_size);
    bool prefixed = len > 1 && s[0] == '0' && strchr("xXoObB", s[1]) && !(len == 2 && s[1] == 'B');  // 0B: zero bytes
    if (!prefixed) {  // where the digits end and a unit may start
        int n = 0;
        bool is_float = false;
        while (n < len && isdigit((unsigned char)s[n])) n++;
        if (n < len && s[n] == '.') {
            is_float = true;
            n++;
            while (n < len && isdigit((unsigned char)s[n])) n++;
        }
        if (n + 1 < len && (s[n] == 'e' || s[n] == 'E') &&
            (isdigit((unsigned char)s[n + 1]) ||
             (n + 2 < len && strchr("+-", s[n + 1]) && isdigit((unsigned char)s[n + 2])))) {
            is_float = true;
            n += 2;
            while (n < len && isdigit((unsigned char)s[n])) n++;
        }
        if (n < len) {
            if (n > 1 && s[0] == '0' && isdigit((unsigned char)s[1]))
                return NUMBER_ERROR("Leading zeros are not allowed in numbers; use 0o for octal (0o755)");
            return unit_number(s, len, n, is_float, negative, out, err, err_size);
        }
        if (is_float) {
            double x;
            if (!text_to_double(s, len, &x)) return NUMBER_ERROR("%s", "");  // out of memory
            *out = make_float(negative ? -x : x);
            return true;
        }
    }

    int base = 10, i = 0;
    if (len > 1 && s[0] == '0') {
        switch (s[1]) {
            case 'x': case 'X': base = 16; i = 2; break;
            case 'o': case 'O': base = 8;  i = 2; break;
            case 'b': case 'B': base = 2;  i = 2; break;
            default: return NUMBER_ERROR("Leading zeros are not allowed in numbers; use 0o for octal (0o755)");
        }
        if (i == len) return NUMBER_ERROR("Invalid number '%.*s'", len, s);
    }

    // Accumulate the magnitude; it may reach 2^63 only when negated.
    uint64_t limit = negative ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX;
    uint64_t value = 0;
    for (; i < len; ++i) {
        int d = digit_value(s[i]);
        if (d >= base) return NUMBER_ERROR("Invalid number '%.*s'", len, s);
        if (value > (limit - d) / base) return NUMBER_ERROR("Integer overflow");
        value = value * base + d;
    }
    *out = make_int(negative ? (value == (uint64_t)INT64_MAX + 1 ? INT64_MIN : -(int64_t)value) : (int64_t)value);
    return true;
}

// A whole string as a number literal with an optional sign: "30s", "-5", "0x50", "2GiB". Used by
// args for option values. On failure, the message in err is empty if memory ran out.
bool parse_number_text(const char *text, size_t len, Value *out, char *err, size_t err_size) {
    bool negative = len > 0 && text[0] == '-';
    size_t skip = len > 0 && (text[0] == '-' || text[0] == '+');
    if (len - skip > 1000) return NUMBER_ERROR("Invalid number '%.40s...'", text);
    return number_literal(text + skip, (int)(len - skip), negative, out, err, err_size);
}

static Expr *parse_number(Parser *P, bool negative) {
    Token tok = P->current;
    Value v;
    char err[ERROR_MAX];
    if (!number_literal(tok.start, tok.length, negative, &v, err, sizeof(err)))
        sabf_raise(P->S, err[0] ? ERR_SYNTAX : ERR_MEMORY, tok.line, "%s", err[0] ? err : "Out of memory");
    Expr *e = new_expr(P, v.type == VAL_FLOAT ? EXPR_FLOAT : EXPR_INT, tok.line);
    if (v.type == VAL_FLOAT) e->as.f = v.as.f;
    else e->as.i = v.as.i;
    advance(P);
    return e;
}

// `f(x for x in xs)` and `(x for x in xs)` would be generators, which SABF doesn't have yet
static void no_generator(Parser *P) {
    if (check(P, TOK_FOR))
        sabf_raise(P->S, ERR_SYNTAX, P->current.line,
                   "Generator expressions aren't supported yet; use a list comprehension, like [x for x in xs]");
}

static Expr *parse_or(Parser *P);
static Expr *parse_target(Parser *P);
static Expr *parse_expression_list(Parser *P, Expr *first, Expr *(*item)(Parser *));
static Expr *parse_tuple(Parser *P, Expr *first);
static void check_target(Parser *P, Expr *e, int line);

// The `for target in iterable if cond ...` clauses after the first item of a comprehension, up to
// the closing bracket. As in Python, iterables and conditions can't be bare conditional expressions.
static Expr *parse_comprehension(Parser *P, Expr *key, Expr *value, int line, TokenType close, const char *what) {
    Vec clauses = {0};
    while (check(P, TOK_FOR)) {
        CompClause *c = arena_alloc(P->S, sizeof(CompClause));
        int clause_line = P->current.line;
        advance(P);
        c->target = parse_expression_list(P, parse_target(P), parse_target);
        check_target(P, c->target, clause_line);
        expect(P, TOK_IN, "'in'");
        c->iterable = parse_or(P);
        Vec conds = {0};
        while (match(P, TOK_IF)) vec_push(P, &conds, parse_or(P));
        c->conds = (Expr **)conds.items;
        c->cond_count = conds.count;
        vec_push(P, &clauses, c);
    }
    expect(P, close, what);
    Expr *e = new_expr(P, EXPR_COMP, line);
    e->as.comp.key = key;
    e->as.comp.value = value;
    e->as.comp.clauses = (CompClause **)clauses.items;
    e->as.comp.count = clauses.count;
    return e;
}

// Parses "(arg, ..., name=value, ...)" after the opening parenthesis has been checked. The
// positional arguments come first in *args, then the keyword values, whose names go in *kwnames.
// Returns the positional count.
static int parse_args(Parser *P, Expr ***args, const char ***kwnames, int *kwcount) {
    expect(P, TOK_LPAREN, "'('");
    Vec values = {0}, names = {0};
    while (!check(P, TOK_RPAREN)) {
        if (check(P, TOK_IDENTIFIER) && P->next.type == TOK_ASSIGN) {
            Token name = P->current;
            const char *text = copy_text(P, name.start, name.length);
            for (int i = 0; i < names.count; ++i)
                if (strcmp(names.items[i], text) == 0)
                    sabf_raise(P->S, ERR_SYNTAX, name.line, "Keyword argument '%s' repeated", text);
            advance(P);
            advance(P);
            vec_push(P, &names, (void *)text);
        } else if (names.count > 0) {
            sabf_raise(P->S, ERR_SYNTAX, P->current.line, "Positional argument after a keyword argument");
        }
        vec_push(P, &values, parse_expression(P));
        no_generator(P);
        if (!match(P, TOK_COMMA)) break;
    }
    expect(P, TOK_RPAREN, "')'");
    *args = (Expr **)values.items;
    *kwnames = (const char **)names.items;
    *kwcount = names.count;
    return values.count - names.count;
}

static Expr *parse_atom(Parser *P) {
    Token tok = P->current;
    Expr *e;

    switch (tok.type) {
        case TOK_INT:
        case TOK_FLOAT:
            return parse_number(P, false);
        case TOK_STRING:
            return parse_quoted(P, EXPR_STRING);
        case TOK_BYTES:
            return parse_quoted(P, EXPR_BYTES);
        case TOK_FSTRING:
            return parse_fstring(P);
        case TOK_TRUE:
        case TOK_FALSE:
            e = new_expr(P, EXPR_BOOL, tok.line);
            e->as.i = tok.type == TOK_TRUE;
            advance(P);
            return e;
        case TOK_NIL:
            advance(P);
            return new_expr(P, EXPR_NIL, tok.line);
        case TOK_IDENTIFIER:
            e = new_expr(P, EXPR_VAR, tok.line);  // resolve.c decides global or local
            e->as.var.name = copy_text(P, tok.start, tok.length);
            advance(P);
            return e;
        case TOK_LPAREN:
            advance(P);
            if (match(P, TOK_RPAREN)) {  // ()
                e = new_expr(P, EXPR_TUPLE, tok.line);
                e->as.list.items = NULL;
                e->as.list.count = 0;
                return e;
            }
            e = parse_expression(P);
            no_generator(P);
            if (check(P, TOK_COMMA)) e = parse_tuple(P, e);  // (a, b) or (a,); (a) is just a
            expect(P, TOK_RPAREN, "')'");
            return e;
        case TOK_LBRACKET: {
            advance(P);
            Vec items = {0};
            while (!check(P, TOK_RBRACKET)) {
                vec_push(P, &items, parse_expression(P));
                if (items.count == 1 && check(P, TOK_FOR))
                    return parse_comprehension(P, NULL, items.items[0], tok.line, TOK_RBRACKET, "']'");
                if (!match(P, TOK_COMMA)) break;
            }
            expect(P, TOK_RBRACKET, "']'");
            e = new_expr(P, EXPR_LIST, tok.line);
            e->as.list.items = (Expr **)items.items;
            e->as.list.count = items.count;
            return e;
        }
        case TOK_LBRACE: {
            advance(P);
            Vec keys = {0}, values = {0};
            while (!check(P, TOK_RBRACE)) {
                vec_push(P, &keys, parse_expression(P));
                if (check(P, TOK_FOR))
                    sabf_raise(P->S, ERR_SYNTAX, P->current.line,
                               "Sets aren't supported; use a list comprehension, like [x for x in xs]");
                expect(P, TOK_COLON, "':' after dict key");
                vec_push(P, &values, parse_expression(P));
                if (keys.count == 1 && check(P, TOK_FOR))
                    return parse_comprehension(P, keys.items[0], values.items[0], tok.line, TOK_RBRACE, "'}'");
                if (!match(P, TOK_COMMA)) break;
            }
            expect(P, TOK_RBRACE, "'}'");
            e = new_expr(P, EXPR_DICT, tok.line);
            e->as.dict.keys = (Expr **)keys.items;
            e->as.dict.values = (Expr **)values.items;
            e->as.dict.count = keys.count;
            return e;
        }
        case TOK_RESERVED:
            sabf_raise(P->S, ERR_SYNTAX, tok.line, "'%.*s' is not supported yet", tok.length, tok.start);
        default:
            unexpected(P, NULL);
    }
}

static Expr *parse_postfix(Parser *P, Expr *left) {
    for (int links = 0;; ++links) {
        int line = P->current.line;
        if (links) link(P);
        if (match(P, TOK_LBRACKET)) {
            Expr *first = NULL;
            bool bare_tuple = false;
            if (!check(P, TOK_COLON)) first = parse_expression(P);
            if (first && check(P, TOK_COMMA)) {  // d[ip, port] is d[(ip, port)], as in Python
                first = parse_tuple(P, first);
                bare_tuple = true;
            }
            if (!bare_tuple && match(P, TOK_COLON)) {
                Expr *e = new_expr(P, EXPR_SLICE, line);
                e->as.slice.object = left;
                e->as.slice.start = first;
                if (!check(P, TOK_RBRACKET) && !check(P, TOK_COLON)) e->as.slice.end = parse_expression(P);
                if (match(P, TOK_COLON) && !check(P, TOK_RBRACKET)) e->as.slice.step = parse_expression(P);
                expect(P, TOK_RBRACKET, "']' after slice");
                left = e;
            } else {
                expect(P, TOK_RBRACKET, "']' after list index");
                Expr *e = new_expr(P, EXPR_INDEX, line);
                e->as.index.object = left;
                e->as.index.index = first;
                left = e;
            }
        } else if (match(P, TOK_DOT)) {
            if (!check(P, TOK_IDENTIFIER)) unexpected(P, "a name after '.'");
            int name_line = P->current.line;
            const char *name = copy_text(P, P->current.start, P->current.length);
            advance(P);
            Expr *e;
            if (check(P, TOK_LPAREN)) {  // x.name(args)
                e = new_expr(P, EXPR_METHOD, name_line);
                e->as.method.object = left;
                e->as.method.name = name;
                e->as.method.argc = parse_args(P, &e->as.method.args, &e->as.method.kwnames,
                                                &e->as.method.kwcount);
            } else {                     // x.name
                e = new_expr(P, EXPR_ATTR, name_line);
                e->as.attr.object = left;
                e->as.attr.name = name;
            }
            left = e;
        } else if (check(P, TOK_LPAREN)) {
            Expr *e = new_expr(P, EXPR_CALL, line);
            e->as.call.callee = left;
            e->as.call.argc = parse_args(P, &e->as.call.args, &e->as.call.kwnames, &e->as.call.kwcount);
            if (e->as.call.kwcount) {  // here, not on the first call: a template's AST has an arena of its own
                e->as.call.kwcache = arena_alloc(P->S, sizeof(KwCache) + sizeof(int) * (size_t)e->as.call.kwcount);
                e->as.call.kwcache->decl = NULL;
            }
            left = e;
        } else {
            P->links -= links;
            return left;
        }
    }
}

static Expr *binary(Parser *P, ExprKind kind, int op, int line, Expr *left, Expr *right) {
    Expr *e = new_expr(P, kind, line);
    e->as.binary.op = op;
    e->as.binary.left = left;
    e->as.binary.right = right;
    return e;
}

static Expr *unary(Parser *P, int op, int line, Expr *operand) {
    Expr *e = new_expr(P, EXPR_UNARY, line);
    e->as.unary.op = op;
    e->as.unary.operand = operand;
    return e;
}

static Expr *parse_power(Parser *P) {
    Expr *base = parse_postfix(P, parse_atom(P));
    if (!check(P, TOK_POW)) return base;
    int line = P->current.line;
    advance(P);
    link(P);
    Expr *e = binary(P, EXPR_BINARY, TOK_POW, line, base, parse_unary(P));  // right-assoc: 2**3**2 = 2**9
    P->links--;
    return e;
}

static Expr *parse_unary(Parser *P) {
    TokenType op = P->current.type;
    if (op != TOK_MINUS && op != TOK_PLUS && op != TOK_BITNOT) return parse_power(P);

    int line = P->current.line;
    enter(P);
    advance(P);
    Expr *e;
    // Fold "-<number>" into a negative literal, unless ** follows (-2 ** 2 is -(2 ** 2)).
    if (op == TOK_MINUS && (check(P, TOK_INT) || check(P, TOK_FLOAT)) && P->next.type != TOK_POW)
        e = parse_postfix(P, parse_number(P, true));
    else
        e = unary(P, op, line, parse_unary(P));
    P->depth--;
    return e;
}

// Parses a left-associative chain of binary operators from `ops` (TOK_EOF-terminated).
static Expr *parse_binary_level(Parser *P, const TokenType *ops, Expr *(*operand)(Parser *)) {
    Expr *left = operand(P);
    for (int links = 0;; ++links) {
        int op = P->current.type, line = P->current.line;
        const TokenType *t = ops;
        while (*t != TOK_EOF && *t != (TokenType)op) t++;
        if (*t == TOK_EOF) {
            P->links -= links;
            return left;
        }
        advance(P);
        link(P);
        left = binary(P, EXPR_BINARY, op, line, left, operand(P));
    }
}

static Expr *parse_factor(Parser *P) {
    static const TokenType ops[] = {TOK_STAR, TOK_SLASH, TOK_FLOORDIV, TOK_PERCENT, TOK_EOF};
    return parse_binary_level(P, ops, parse_unary);
}

static Expr *parse_term(Parser *P) {
    static const TokenType ops[] = {TOK_PLUS, TOK_MINUS, TOK_EOF};
    return parse_binary_level(P, ops, parse_factor);
}

static Expr *parse_shifts(Parser *P) {
    static const TokenType ops[] = {TOK_SHL, TOK_SHR, TOK_EOF};
    return parse_binary_level(P, ops, parse_term);
}

static Expr *parse_bitand(Parser *P) {
    static const TokenType ops[] = {TOK_AMPERSAND, TOK_EOF};
    return parse_binary_level(P, ops, parse_shifts);
}

static Expr *parse_bitxor(Parser *P) {
    static const TokenType ops[] = {TOK_CARET, TOK_EOF};
    return parse_binary_level(P, ops, parse_bitand);
}

static Expr *parse_bitor(Parser *P) {
    static const TokenType ops[] = {TOK_PIPE, TOK_EOF};
    return parse_binary_level(P, ops, parse_bitxor);
}

// Returns the comparison operator at the current position (TOK_NOT for "not in"), or TOK_EOF.
static TokenType comparison_op(Parser *P) {
    switch (P->current.type) {
        case TOK_EQEQ: case TOK_NEQ: case TOK_LT: case TOK_GT: case TOK_LE: case TOK_GE: case TOK_IN:
            return P->current.type;
        case TOK_NOT:
            return P->next.type == TOK_IN ? TOK_NOT : TOK_EOF;
        default:
            return TOK_EOF;
    }
}

static Expr *parse_comparison(Parser *P) {
    Expr *first = parse_bitor(P);
    if (comparison_op(P) == TOK_EOF) return first;

    Expr *e = new_expr(P, EXPR_COMPARE, P->current.line);
    Vec operands = {0}, ops = {0};
    vec_push(P, &operands, first);
    TokenType op;
    while ((op = comparison_op(P)) != TOK_EOF) {
        int *slot = arena_alloc(P->S, sizeof(int));
        *slot = op;
        vec_push(P, &ops, slot);
        advance(P);
        if (op == TOK_NOT) advance(P);  // "not in" is two tokens
        vec_push(P, &operands, parse_bitor(P));
    }

    e->as.compare.count = operands.count;
    e->as.compare.operands = (Expr **)operands.items;
    e->as.compare.ops = arena_alloc(P->S, sizeof(int) * ops.count);
    for (int i = 0; i < ops.count; ++i) e->as.compare.ops[i] = *(int *)ops.items[i];
    return e;
}

static Expr *parse_not(Parser *P) {
    if (!check(P, TOK_NOT)) return parse_comparison(P);
    int line = P->current.line;
    enter(P);
    advance(P);
    Expr *e = unary(P, TOK_NOT, line, parse_not(P));
    P->depth--;
    return e;
}

static Expr *parse_and(Parser *P) {
    Expr *left = parse_not(P);
    int links = 0;
    for (; check(P, TOK_AND); ++links) {
        int line = P->current.line;
        advance(P);
        link(P);
        left = binary(P, EXPR_LOGICAL, TOK_AND, line, left, parse_not(P));
    }
    P->links -= links;
    return left;
}

static Expr *parse_or(Parser *P) {
    Expr *left = parse_and(P);
    int links = 0;
    for (; check(P, TOK_OR); ++links) {
        int line = P->current.line;
        advance(P);
        link(P);
        left = binary(P, EXPR_LOGICAL, TOK_OR, line, left, parse_and(P));
    }
    P->links -= links;
    return left;
}

// `a if cond else b`, the lowest precedence of all (and right-associative).
static Expr *parse_ternary(Parser *P) {
    Expr *e = parse_or(P);
    if (!check(P, TOK_IF)) return e;
    Expr *t = new_expr(P, EXPR_TERNARY, P->current.line);
    advance(P);
    t->as.ternary.then = e;
    t->as.ternary.cond = parse_or(P);
    expect(P, TOK_ELSE, "'else' in the conditional expression");
    t->as.ternary.otherwise = parse_expression(P);
    return t;
}

static Expr *name_expr(Parser *P);
static Stmt *new_stmt(Parser *P, StmtKind kind, int line);
static void parse_params(Parser *P, FuncDecl *decl, TokenType end);

// lambda a, b=1: expr. It's a function whose body is `return expr`.
static Expr *parse_lambda(Parser *P) {
    Expr *e = new_expr(P, EXPR_LAMBDA, P->current.line);
    advance(P);
    FuncDecl *decl = arena_alloc(P->S, sizeof(FuncDecl));
    memset(decl, 0, sizeof(*decl));
    decl->line = e->line;
    decl->name = "<lambda>";
    parse_params(P, decl, TOK_COLON);
    expect(P, TOK_COLON, "':'");
    Stmt *ret = new_stmt(P, STMT_RETURN, e->line);
    ret->as.expr = parse_expression(P);
    decl->body.stmts = arena_alloc(P->S, sizeof(Stmt *));
    decl->body.stmts[0] = ret;
    decl->body.count = 1;
    e->as.lambda = decl;
    return e;
}

static Expr *parse_expression(Parser *P) {
    enter(P);
    Expr *e = check(P, TOK_LAMBDA) ? parse_lambda(P) : parse_ternary(P);
    P->depth--;
    return e;
}

static Stmt *new_stmt(Parser *P, StmtKind kind, int line) {
    Stmt *st = arena_alloc(P->S, sizeof(Stmt));
    memset(st, 0, sizeof(*st));
    st->kind = kind;
    st->line = line;
    st->fn = exec_generic;
    return st;
}

static Stmt *parse_statement(Parser *P);

static Expr *name_expr(Parser *P) {
    if (!check(P, TOK_IDENTIFIER)) unexpected(P, "a name");
    Expr *e = new_expr(P, EXPR_VAR, P->current.line);
    e->as.var.name = copy_text(P, P->current.start, P->current.length);
    advance(P);
    return e;
}

static int augmented_op(Token tok) {
    switch (tok.start[0]) {
        case '+': return TOK_PLUS;
        case '-': return TOK_MINUS;
        case '*': return tok.length == 3 ? TOK_POW : TOK_STAR;
        case '/': return tok.length == 3 ? TOK_FLOORDIV : TOK_SLASH;
        case '%': return TOK_PERCENT;
        case '&': return TOK_AMPERSAND;
        case '|': return TOK_PIPE;
        case '^': return TOK_CARET;
        case '<': return TOK_SHL;
        default:  return TOK_SHR;
    }
}

// `first, b, c`: when a comma follows the first item, collects all of them into an EXPR_LIST
// (a trailing comma is allowed). Otherwise returns `first` unchanged.
static Expr *parse_expression_list(Parser *P, Expr *first, Expr *(*item)(Parser *)) {
    if (!check(P, TOK_COMMA)) return first;
    Vec items = {0};
    vec_push(P, &items, first);
    while (match(P, TOK_COMMA)) {
        if (check(P, TOK_ASSIGN) || check(P, TOK_AUGASSIGN) || check(P, TOK_IN) || check(P, TOK_NEWLINE) ||
            check(P, TOK_EOF) || check(P, TOK_RPAREN) || check(P, TOK_RBRACKET) || check(P, TOK_COLON))
            break;
        vec_push(P, &items, item(P));
    }
    Expr *e = new_expr(P, EXPR_LIST, first->line);
    e->as.list.items = (Expr **)items.items;
    e->as.list.count = items.count;
    return e;
}

// `first, b, c` (a comma follows first) as a tuple
static Expr *parse_tuple(Parser *P, Expr *first) {
    Expr *e = parse_expression_list(P, first, parse_expression);
    e->kind = EXPR_TUPLE;
    return e;
}

// An expression, or a tuple of them where Python takes bare commas (x = 1, 2; return a, b; for x in 1, 2)
static Expr *parse_expression_or_tuple(Parser *P) {
    Expr *e = parse_expression(P);
    return check(P, TOK_COMMA) ? parse_tuple(P, e) : e;
}

// Assignment targets: a name, x[i], or a list of targets to unpack into (a, [b, c] = ..., (a, b) = ...). A tuple
// target unpacks exactly as a list does, so it becomes one.
static void check_target(Parser *P, Expr *e, int line) {
    if (e->kind == EXPR_VAR || e->kind == EXPR_INDEX || e->kind == EXPR_SLICE) return;
    if (e->kind == EXPR_TUPLE) e->kind = EXPR_LIST;
    if (e->kind != EXPR_LIST) sabf_raise(P->S, ERR_SYNTAX, line, "Cannot assign to this expression");
    for (int i = 0; i < e->as.list.count; ++i) check_target(P, e->as.list.items[i], line);
}

static Expr *parse_target(Parser *P) {
    return parse_postfix(P, parse_atom(P));  // stops before `in`, unlike parse_expression
}

// A statement that fits on one line: expression, assignment, pass, break, continue, return,
// global, nonlocal, del. Consumes the end of the line.
#define MODULE_NAME_MAX 200

// A module name: NAME or NAME.NAME... (a file NAME.sab or NAME/NAME.sab), copied into the arena
static const char *module_name(Parser *P) {
    if (check(P, TOK_DOT))
        sabf_raise(P->S, ERR_SYNTAX, P->current.line,
                   "Relative imports aren't supported: modules are found by name, in the importing file's "
                   "directory first");
    char buf[MODULE_NAME_MAX + 1];
    size_t len = 0;
    for (;;) {
        if (!check(P, TOK_IDENTIFIER)) unexpected(P, "a module name");
        if (len + (size_t)P->current.length + 1 > MODULE_NAME_MAX)
            sabf_raise(P->S, ERR_SYNTAX, P->current.line, "Module name too long (more than %d characters)",
                       MODULE_NAME_MAX);
        if (len) buf[len++] = '.';
        memcpy(buf + len, P->current.start, (size_t)P->current.length);
        len += (size_t)P->current.length;
        advance(P);
        if (!match(P, TOK_DOT)) break;
    }
    return copy_text(P, buf, len);
}

static ImportName *import_name(Parser *P, Vec *names, const char *module, const char *member, Expr *target) {
    ImportName *n = arena_alloc(P->S, sizeof(ImportName));
    memset(n, 0, sizeof(*n));
    n->module = module;
    n->member = member;
    n->target = target;
    n->builtin.type = VAL_NIL;
    vec_push(P, names, n);
    return n;
}

// import a [as x], b.c as y  |  from a.b import x [as y], ...  |  from a import (x, y,)
// Only at the top level of a file, so every import is known before anything runs.
static Stmt *parse_import(Parser *P) {
    int line = P->current.line;
    bool from = check(P, TOK_FROM);
    if (!P->top_level)
        sabf_raise(P->S, ERR_SYNTAX, line, "'%s' is only allowed at the top level of a file, not inside a def, if, "
                   "loop or try", from ? "from ... import" : "import");
    advance(P);
    Stmt *st = new_stmt(P, STMT_IMPORT, line);
    Vec names = {0};
    if (from) {
        const char *module = module_name(P);
        expect(P, TOK_IMPORT, "'import'");
        if (check(P, TOK_STAR))
            sabf_raise(P->S, ERR_SYNTAX, line, "'from %s import *' isn't supported: import the names one by one",
                       module);
        bool paren = match(P, TOK_LPAREN);
        do {
            if (paren && check(P, TOK_RPAREN)) break;  // a trailing comma
            Expr *member = name_expr(P);
            Expr *target = member;
            if (match(P, TOK_AS)) target = name_expr(P);
            import_name(P, &names, module, member->as.var.name, target);
        } while (match(P, TOK_COMMA));
        if (names.count == 0) unexpected(P, "a name");
        if (paren) expect(P, TOK_RPAREN, "')'");
    } else {
        do {
            int mline = P->current.line;
            const char *module = module_name(P);
            Expr *target;
            if (match(P, TOK_AS)) {
                target = name_expr(P);
            } else {
                if (strchr(module, '.'))
                    sabf_raise(P->S, ERR_SYNTAX, mline, "'import %s' needs a name to bind: write 'import %s as %s'",
                               module, module, strrchr(module, '.') + 1);
                target = new_expr(P, EXPR_VAR, mline);
                target->as.var.name = module;
            }
            import_name(P, &names, module, NULL, target);
        } while (match(P, TOK_COMMA));
    }
    st->as.import.from = from;
    st->as.import.count = names.count;
    st->as.import.names = arena_alloc(P->S, sizeof(ImportName) * (size_t)names.count);
    for (int i = 0; i < names.count; ++i) st->as.import.names[i] = *(ImportName *)names.items[i];
    return st;
}

static Stmt *parse_simple_statement(Parser *P) {
    int line = P->current.line;
    Stmt *st;

    switch (P->current.type) {
        case TOK_PASS:
            advance(P);
            st = new_stmt(P, STMT_PASS, line);
            break;
        case TOK_IMPORT:
        case TOK_FROM:
            st = parse_import(P);
            break;
        case TOK_BREAK:
        case TOK_CONTINUE: {
            bool is_break = check(P, TOK_BREAK);
            if (P->loop_depth == 0)
                sabf_raise(P->S, ERR_SYNTAX, line, "'%s' outside loop", is_break ? "break" : "continue");
            advance(P);
            st = new_stmt(P, is_break ? STMT_BREAK : STMT_CONTINUE, line);
            break;
        }
        case TOK_RAISE:
            advance(P);
            st = new_stmt(P, STMT_RAISE, line);
            if (!check(P, TOK_NEWLINE) && !check(P, TOK_EOF)) st->as.expr = parse_expression(P);
            break;
        case TOK_RETURN:
            if (P->function_depth == 0) sabf_raise(P->S, ERR_SYNTAX, line, "'return' outside function");
            advance(P);
            st = new_stmt(P, STMT_RETURN, line);
            if (!check(P, TOK_NEWLINE) && !check(P, TOK_EOF)) st->as.expr = parse_expression_or_tuple(P);
            break;
        case TOK_DEL: {
            advance(P);
            st = new_stmt(P, STMT_DEL, line);
            Expr *targets = parse_expression_list(P, parse_expression(P), parse_expression);
            if (targets->kind == EXPR_LIST || targets->kind == EXPR_TUPLE) {  // del a, b  (or del [a, b], del (a, b))
                st->as.del.targets = targets->as.list.items;
                st->as.del.count = targets->as.list.count;
            } else {
                st->as.del.targets = arena_alloc(P->S, sizeof(Expr *));
                st->as.del.targets[0] = targets;
                st->as.del.count = 1;
            }
            for (int i = 0; i < st->as.del.count; ++i) {
                ExprKind kind = st->as.del.targets[i]->kind;
                if (kind != EXPR_VAR && kind != EXPR_INDEX && kind != EXPR_SLICE)
                    sabf_raise(P->S, ERR_SYNTAX, line, "Cannot delete this expression");
            }
            break;
        }
        case TOK_GLOBAL:
        case TOK_NONLOCAL: {
            st = new_stmt(P, check(P, TOK_GLOBAL) ? STMT_GLOBAL : STMT_NONLOCAL, line);
            advance(P);
            Vec names = {0};
            do {
                vec_push(P, &names, (void *)name_expr(P)->as.var.name);
            } while (match(P, TOK_COMMA));
            st->as.names.names = (const char **)names.items;
            st->as.names.count = names.count;
            break;
        }
        default: {
            Expr *first = parse_expression(P);
            Expr *expr = parse_expression_list(P, first, parse_expression);
            if (check(P, TOK_AUGASSIGN)) {
                if (expr->kind != EXPR_VAR && expr->kind != EXPR_INDEX && expr->kind != EXPR_SLICE)
                    sabf_raise(P->S, ERR_SYNTAX, line, "Cannot assign to this expression");
                st = new_stmt(P, STMT_AUGASSIGN, line);
                st->as.assign.op = augmented_op(P->current);
                advance(P);
                st->as.assign.target = expr;
                st->as.assign.value = parse_expression_or_tuple(P);  // x += 1, 2
            } else if (check(P, TOK_ASSIGN)) {
                check_target(P, expr, line);
                st = new_stmt(P, STMT_ASSIGN, line);
                advance(P);
                st->as.assign.target = expr;
                Expr *value = parse_expression(P);
                // a, b = b, a: the values form a list that is unpacked straight away, which nothing can tell from
                // a tuple; x = 1, 2 makes a tuple
                if (check(P, TOK_COMMA))
                    value = expr->kind == EXPR_LIST ? parse_expression_list(P, value, parse_expression)
                                                    : parse_tuple(P, value);
                st->as.assign.value = value;
            } else {
                if (expr != first) expr->kind = EXPR_TUPLE;  // a statement 1, 2 makes a tuple, as in Python
                st = new_stmt(P, STMT_EXPR, line);
                st->as.expr = expr;
            }
        }
    }

    if (!check(P, TOK_NEWLINE) && !check(P, TOK_EOF)) unexpected(P, "end of line");
    match(P, TOK_NEWLINE);
    return st;
}

// Parses the body after a ':' -- an indented block, or one simple statement on the same line.
static Block parse_block(Parser *P) {
    expect(P, TOK_COLON, "':'");
    P->top_level = false;
    Vec stmts = {0};
    if (!match(P, TOK_NEWLINE)) {
        vec_push(P, &stmts, parse_simple_statement(P));
    } else {
        if (!check(P, TOK_INDENT)) unexpected(P, "an indented block");
        advance(P);
        enter(P);
        while (!check(P, TOK_DEDENT) && !check(P, TOK_EOF)) vec_push(P, &stmts, parse_statement(P));
        P->depth--;
        match(P, TOK_DEDENT);
    }
    Block block = {(Stmt **)stmts.items, stmts.count};
    return block;
}

static Stmt *parse_if(Parser *P) {
    Stmt *st = new_stmt(P, STMT_IF, P->current.line);
    Vec conds = {0};
    Vec blocks = {0};
    do {  // "if" and every "elif"
        advance(P);
        vec_push(P, &conds, parse_expression(P));
        Block *block = arena_alloc(P->S, sizeof(Block));
        *block = parse_block(P);
        vec_push(P, &blocks, block);
    } while (check(P, TOK_ELIF));
    if (match(P, TOK_ELSE)) {
        st->as.if_.else_block = arena_alloc(P->S, sizeof(Block));
        *st->as.if_.else_block = parse_block(P);
    }

    st->as.if_.count = conds.count;
    st->as.if_.conds = (Expr **)conds.items;
    st->as.if_.blocks = arena_alloc(P->S, sizeof(Block) * blocks.count);
    for (int i = 0; i < blocks.count; ++i) st->as.if_.blocks[i] = *(Block *)blocks.items[i];
    return st;
}

// A loop's `else:` block, run when the loop ends without `break`. A `break` in it belongs to an
// outer loop, so it's parsed outside this one.
static Block *parse_loop_else(Parser *P) {
    if (!match(P, TOK_ELSE)) return NULL;
    Block *block = arena_alloc(P->S, sizeof(Block));
    *block = parse_block(P);
    return block;
}

static Stmt *parse_while(Parser *P) {
    Stmt *st = new_stmt(P, STMT_WHILE, P->current.line);
    advance(P);
    st->as.while_.cond = parse_expression(P);
    P->loop_depth++;
    st->as.while_.body = parse_block(P);
    P->loop_depth--;
    st->as.while_.else_block = parse_loop_else(P);
    return st;
}

static Stmt *parse_for(Parser *P) {
    Stmt *st = new_stmt(P, STMT_FOR, P->current.line);
    advance(P);
    st->as.for_.target = parse_expression_list(P, parse_target(P), parse_target);
    check_target(P, st->as.for_.target, st->line);
    expect(P, TOK_IN, "'in'");
    st->as.for_.iterable = parse_expression_or_tuple(P);  // for x in 1, 2:
    P->loop_depth++;
    st->as.for_.body = parse_block(P);
    P->loop_depth--;
    st->as.for_.else_block = parse_loop_else(P);
    return st;
}

// Parameters `a, b=default, ...` up to (not including) `end`
static void parse_params(Parser *P, FuncDecl *decl, TokenType end) {
    Vec params = {0}, defaults = {0};
    while (!check(P, end)) {
        int line = P->current.line;
        const char *param = name_expr(P)->as.var.name;
        for (int i = 0; i < params.count; ++i)
            if (strcmp(params.items[i], param) == 0)
                sabf_raise(P->S, ERR_SYNTAX, line, "Duplicate parameter '%s'", param);
        vec_push(P, &params, (void *)param);
        if (match(P, TOK_ASSIGN))
            vec_push(P, &defaults, parse_expression(P));
        else if (defaults.count > 0)
            sabf_raise(P->S, ERR_SYNTAX, line, "Parameter '%s' without a default follows one with a default", param);
        if (!match(P, TOK_COMMA)) break;
    }
    decl->params = (const char **)params.items;
    decl->param_count = params.count;
    decl->required = params.count - defaults.count;
    decl->defaults = (Expr **)defaults.items;
}

static Stmt *parse_def(Parser *P) {
    Stmt *st = new_stmt(P, STMT_DEF, P->current.line);
    advance(P);
    FuncDecl *decl = arena_alloc(P->S, sizeof(FuncDecl));
    memset(decl, 0, sizeof(*decl));
    decl->line = st->line;
    st->as.def.target = name_expr(P);
    decl->name = st->as.def.target->as.var.name;

    expect(P, TOK_LPAREN, "'('");
    parse_params(P, decl, TOK_RPAREN);
    expect(P, TOK_RPAREN, "')'");

    int saved_loops = P->loop_depth;
    P->loop_depth = 0;  // break/continue can't cross a function boundary
    P->function_depth++;
    decl->body = parse_block(P);
    P->function_depth--;
    P->loop_depth = saved_loops;

    st->as.def.decl = decl;
    return st;
}

static Stmt *parse_try(Parser *P) {
    Stmt *st = new_stmt(P, STMT_TRY, P->current.line);
    advance(P);
    st->as.try_.body = parse_block(P);

    Vec handlers = {0};
    while (check(P, TOK_EXCEPT)) {
        ExceptClause *clause = arena_alloc(P->S, sizeof(ExceptClause));
        memset(clause, 0, sizeof(*clause));
        clause->line = P->current.line;
        if (handlers.count > 0 && ((ExceptClause *)handlers.items[handlers.count - 1])->kind == NULL)
            sabf_raise(P->S, ERR_SYNTAX, clause->line, "A bare 'except:' must be the last one");
        advance(P);
        if (!check(P, TOK_COLON)) {
            clause->kind = parse_expression(P);
            if (match(P, TOK_AS)) clause->target = name_expr(P);
        }
        clause->body = parse_block(P);
        vec_push(P, &handlers, clause);
    }
    if (match(P, TOK_FINALLY)) {
        st->as.try_.finally_block = arena_alloc(P->S, sizeof(Block));
        *st->as.try_.finally_block = parse_block(P);
    }
    if (handlers.count == 0 && !st->as.try_.finally_block)
        sabf_raise(P->S, ERR_SYNTAX, st->line, "'try' needs at least one 'except' or a 'finally'");

    st->as.try_.handler_count = handlers.count;
    st->as.try_.handlers = arena_alloc(P->S, sizeof(ExceptClause) * (handlers.count ? handlers.count : 1));
    for (int i = 0; i < handlers.count; ++i)
        st->as.try_.handlers[i] = *(ExceptClause *)handlers.items[i];
    return st;
}

static Stmt *parse_statement(Parser *P) {
    switch (P->current.type) {
        case TOK_INDENT:   sabf_raise(P->S, ERR_SYNTAX, P->current.line, "Unexpected indent");
        case TOK_IF:       return parse_if(P);
        case TOK_WHILE:    return parse_while(P);
        case TOK_FOR:      return parse_for(P);
        case TOK_DEF:      return parse_def(P);
        case TOK_TRY:      return parse_try(P);
        case TOK_RESERVED:
            sabf_raise(P->S, ERR_SYNTAX, P->current.line, "'%.*s' is not supported yet",
                       P->current.length, P->current.start);
        default:           return parse_simple_statement(P);
    }
}

// What's inside a template tag (template.c), with lines counted from `line`: kind 'e' is an expression,
// 'f' is `target in expression` (for) and 's' is `target = expression` (set), which store the target
// in *target. The text is copied into the arena.
Expr *parse_template_tag(SabfState *S, const char *start, const char *end, int line, int kind, Expr **target) {
    Parser sub;
    memset(&sub, 0, sizeof(sub));
    sub.S = S;
    sub.field = "end of the tag";
    char *text = copy_text(&sub, start, (size_t)(end - start));
    lexer_init(&sub.lexer, S, text);
    sub.lexer.line = line;
    sub.lexer.field = true;
    sub.lexer.at_line_start = false;
    advance(&sub);
    advance(&sub);
    if (kind != 'e') {
        Expr *t = parse_expression_list(&sub, parse_target(&sub), parse_target);
        check_target(&sub, t, t->line);
        if (kind == 'f') expect(&sub, TOK_IN, "'in'");
        else expect(&sub, TOK_ASSIGN, "'='");
        *target = t;
    }
    Expr *e = parse_expression(&sub);
    if (!check(&sub, TOK_NEWLINE) && !check(&sub, TOK_EOF)) unexpected(&sub, "the end of the tag");
    return e;
}

Program *parse_program(SabfState *S, const char *source, int file) {
    Parser P;
    memset(&P, 0, sizeof(P));
    P.S = S;
    int base = file << FILE_SHIFT;
    size_t bad, len = strlen(source);
    if (!utf8_valid(source, len, &bad)) {
        int line = 1;
        for (size_t i = 0; i < bad; ++i) line += source[i] == '\n';
        sabf_raise(S, ERR_SYNTAX, base + line, "The %s isn't valid UTF-8", file ? "module" : "script");
    }
    size_t lines = 1;  // lines must fit below FILE_SHIFT
    for (const char *p = source; (p = memchr(p, '\n', len - (size_t)(p - source))); ++p)
        if (++lines >= (1u << FILE_SHIFT))
            sabf_raise(S, ERR_SYNTAX, base + 1, "The %s is too long (more than %d lines)", file ? "module" : "script",
                       (1 << FILE_SHIFT) - 1);
    lexer_init(&P.lexer, S, source);
    P.lexer.line = base + 1;
    advance(&P);  // fill P.next
    advance(&P);  // ... and P.current

    Vec stmts = {0};
    while (!check(&P, TOK_EOF)) {
        P.top_level = true;
        vec_push(&P, &stmts, parse_statement(&P));
    }

    Program *program = arena_alloc(S, sizeof(Program));
    program->body.stmts = (Stmt **)stmts.items;
    program->body.count = stmts.count;
    return program;
}
