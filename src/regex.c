// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Regular expressions: Python's syntax is parsed into a small tree, which is compiled into a
// program for a Pike VM (Thompson's construction, as in RE2). The VM runs every possible
// thread in lockstep over the text, keeping at most one thread per instruction, so a match
// takes time proportional to the text times the pattern, never exponential. Threads are kept
// in priority order, so the result is leftmost-first like Python's: alternatives and greedy or
// lazy repeats are preferred in the order Python tries them. Backreferences and lookaround
// can't be done this way, so they're reported as unsupported.

#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "regex.h"
#include "unicode.h"
#include "utils.h"

#define MAX_INST     100000    // instructions in a program
#define MAX_WORK     (1 << 19) // instructions * capture slots, which bounds the VM's memory
#define MAX_DEPTH    200       // nested groups
#define MAX_REPEAT   100000    // the n in {n}

enum { OP_CHAR, OP_ANY, OP_ANY_NL, OP_CLASS, OP_SPLIT, OP_JMP, OP_SAVE, OP_ASSERT, OP_MATCH };
enum { A_BOL, A_EOL, A_BOL_M, A_EOL_M, A_BOT, A_EOT, A_WORD, A_NOT_WORD };
enum { FOLD_NONE, FOLD_UNICODE, FOLD_ASCII };
enum { C_DIGIT = 1, C_NOT_DIGIT = 2, C_WORD = 4, C_NOT_WORD = 8, C_SPACE = 16, C_NOT_SPACE = 32 };

typedef struct {
    uint8_t op;
    uint8_t fold;    // CHAR, CLASS: FOLD_*
    uint8_t ascii;   // ASSERT: \b with ASCII \w
    uint8_t pad;
    int32_t x, y;    // CHAR: x the code point (folded); CLASS: x class index; CHAR, CLASS, ANY: y where
                     // to go next; SPLIT: x preferred, y other; JMP: x; SAVE: x slot; ASSERT: x kind
} Inst;

typedef struct {
    int32_t first, count;   // ranges[first .. first + count)
    uint8_t negated, builtins, ascii;
    uint8_t mapped;         // map is filled (in the compiled program)
    uint8_t map[16];        // in the compiled program: the answer for each ASCII character, case and
                            // negation included (a class is used with one fold setting)
} Class;

struct Regex {
    int32_t flags, ngroups, ninst, nclasses, nranges, names_len;
    int32_t first_byte;     // every match starts with this byte, or -1
    int32_t bytes;
    int32_t use_start;      // matches can only start at a byte in `start`
    int32_t lit_rare;       // the offset of the literal's least common byte, which searches look for
    int32_t lit_len;        // every match contains these bytes (literal_of), or 0
    int32_t lit_prefix;     // ... and starts with them
    int32_t onepass;        // where the one-pass tables start (bytes from the Regex), or 0 if there are none
    uint8_t start[32];      // a bit per byte
    // followed by Inst[ninst], Class[nclasses], uint32_t[2 * nranges], char names[names_len],
    // uint8_t literal[lit_len], then (4-byte aligned) the one-pass tables
};

// One-pass tables (RE2's term), for patterns where every character has at most one way forward: from each
// state (the instructions reachable from one place in the program without reading anything) the next character
// picks at most one instruction that reads it, so a match is one walk over the text. A state's entries are
// the instructions it reaches that read a character, plus MATCH, in the Pike VM's priority order, with the
// capture slots set and the assertions passed on the way.
typedef struct {
    int32_t nstates, width;  // width: the bytes a table covers (128, or 256 for bytes patterns)
    int32_t anchored;        // every way from the start passes \A or ^ (not multiline), so a search is one try
    // followed by OpState[nstates], OpEntry[], uint8_t table[nstates][width]: for each byte 0 if nothing reads it,
    // 0x80 + the next state if the entry reading it sets nothing, checks nothing and the state has no MATCH,
    // else the entry + 1 (< 0x80)
} OnePass;

typedef struct {
    int32_t first;           // its entries
    uint8_t count;
    uint8_t match;           // the MATCH entry + 1, or 0
    uint16_t pad;
} OpState;

typedef struct {
    uint32_t saves[2];       // the capture slots set on the way, a bit each
    uint16_t conds;          // the assertions passed on the way: a bit per kind, + 8 for \b with ASCII \w
    uint16_t next;           // the state after reading the character
    int32_t pc;              // the instruction
} OpEntry;

#define OP_MAX_TABLE 16384   // bytes of tables (so at most 128 states)

static const Inst *insts_of(const Regex *re) { return (const Inst *)(re + 1); }
static const Class *classes_of(const Regex *re) { return (const Class *)(insts_of(re) + re->ninst); }
static const uint32_t *ranges_of(const Regex *re) { return (const uint32_t *)(classes_of(re) + re->nclasses); }
static const char *names_of(const Regex *re) { return (const char *)(ranges_of(re) + 2 * re->nranges); }
static const char *literal_of(const Regex *re) { return names_of(re) + re->names_len; }

// ---- characters ----

static uint32_t lower1(uint32_t c) {
    uint32_t out[3];
    return uni_lower(c, out) == 1 ? out[0] : c;
}

static uint32_t upper1(uint32_t c) {
    uint32_t out[3];
    return uni_upper(c, out) == 1 ? out[0] : c;
}

// Characters that are equal ignoring case fold to the same one: lower(upper(c)) maps the
// Kelvin sign and k, long s and s, micro sign and mu together, as Python does. İ folds to i, its
// simple lowercase (Python's re uses those), so I, i, İ and ı are one. tools/gen_unicode.py follows this.
static uint32_t fold_char(uint32_t c, int fold) {
    if (fold == FOLD_ASCII) return c >= 'A' && c <= 'Z' ? c + 32 : c;
    if (c < 0x80) return c >= 'A' && c <= 'Z' ? c + 32 : c;
    if (c == 0x130) return 'i';
    return lower1(upper1(c));
}

static bool is_digit(uint32_t c, bool ascii) {
    if (c < 0x80) return c >= '0' && c <= '9';
    return !ascii && uni_decimal(c) >= 0;
}

static bool is_word(uint32_t c, bool ascii) {
    if (c < 0x80) return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
    return !ascii && uni_isalnum(c);
}

static bool is_space(uint32_t c, bool ascii) {
    if (ascii) return c == ' ' || (c >= '\t' && c <= '\r');
    return uni_isspace(c);
}

static bool class_has(const Regex *re, const Class *cl, uint32_t c) {
    const uint32_t *r = ranges_of(re) + 2 * cl->first;
    for (int i = 0; i < cl->count; ++i)
        if (c >= r[2 * i] && c <= r[2 * i + 1]) return true;
    int b = cl->builtins;
    bool ascii = cl->ascii;
    if (b && (((b & C_DIGIT) && is_digit(c, ascii)) || ((b & C_NOT_DIGIT) && !is_digit(c, ascii)) ||
              ((b & C_WORD) && is_word(c, ascii)) || ((b & C_NOT_WORD) && !is_word(c, ascii)) ||
              ((b & C_SPACE) && is_space(c, ascii)) || ((b & C_NOT_SPACE) && !is_space(c, ascii))))
        return true;
    return false;
}

static bool class_match(const Regex *re, const Class *cl, uint32_t c, int fold) {
    bool in = class_has(re, cl, c);
    if (!in && fold != FOLD_NONE) {
        if (fold == FOLD_ASCII) {
            if (c >= 'a' && c <= 'z') in = class_has(re, cl, c - 32);
            else if (c >= 'A' && c <= 'Z') in = class_has(re, cl, c + 32);
        } else {
            uint32_t l = lower1(c), u = upper1(c), f = lower1(u), peers[4];
            in = (l != c && class_has(re, cl, l)) || (u != c && class_has(re, cl, u)) ||
                 (f != c && f != l && class_has(re, cl, f)) || (f != u && class_has(re, cl, upper1(f)));
            // [ſ] takes s and S: folds with members upper() / lower() don't lead to
            for (int i = 0, n = in ? 0 : uni_fold_peers(fold_char(c, fold), peers); i < n && !in; ++i)
                in = peers[i] != c && class_has(re, cl, peers[i]);
        }
    }
    return in != (bool)cl->negated;
}

// Whether an instruction that reads a character (CHAR, ANY, ANY_NL, CLASS) takes c. Needs the class maps.
static inline bool reads(const Regex *re, const Inst *in, uint32_t c) {
    switch (in->op) {
    case OP_CHAR:
        if (in->fold == FOLD_NONE) return c == (uint32_t)in->x;
        return fold_char(c, in->fold == FOLD_ASCII || re->bytes ? FOLD_ASCII : FOLD_UNICODE) == (uint32_t)in->x;
    case OP_ANY: return c != '\n';
    case OP_ANY_NL: return true;
    default: {
        const Class *cl = &classes_of(re)[in->x];
        return c < 0x80 ? (cl->map[c >> 3] >> (c & 7)) & 1 : class_match(re, cl, c, in->fold);
    }
    }
}

// ---- parsing ----

enum { N_EMPTY, N_CHAR, N_ANY, N_CLASS, N_CAT, N_ALT, N_REPEAT, N_GROUP, N_ASSERT };

#define MAX_LITERAL 32

typedef struct {
    uint8_t kind;
    uint8_t fold;    // CHAR, CLASS
    uint8_t flag;    // REPEAT: lazy; ANY: dotall; ASSERT: ascii
    int32_t a, b;    // CHAR: a code point; CLASS: a index; REPEAT: a min, b max (-1: no limit);
                     // GROUP: a group (-1: none); ASSERT: a kind
    int32_t child, next;
} Node;

typedef struct {
    const unsigned char *start, *p, *end;
    bool        bytes;
    int         flags;          // the flags in effect here
    bool        at_start;       // nothing parsed yet, so global (?flags) are allowed
    int         depth;
    Node       *nodes;
    int         nnodes, cap_nodes;
    Class      *classes;
    int         nclasses, cap_classes;
    uint32_t   *ranges;
    int         nranges, cap_ranges;
    char       *names;          // one NUL-terminated name per group, "" if it has none
    int         names_len, cap_names;
    int         ngroups;
    Inst       *insts;
    int         ninst, cap_insts;
    unsigned char lit[MAX_LITERAL], run[MAX_LITERAL];  // required_literal(): the longest run, the current one
    int         lit_len, run_len;
    bool        lit_prefix, run_prefix, before;  // before: the current run may not start the match
    RegexError *err;
    int         built;          // finish(): 0, or -2 out of memory
    jmp_buf     fail;
} Compiler;

#if defined(__GNUC__) || defined(__clang__)
#define NORETURN __attribute__((noreturn))
#define PRINTF(a, b) __attribute__((format(printf, a, b)))
#define NOINLINE __attribute__((noinline))
#else
#define NORETURN
#define PRINTF(a, b)
#define NOINLINE
#endif

static void NORETURN fail(Compiler *C, const unsigned char *where, const char *fmt, ...) PRINTF(3, 4);
static void fail(Compiler *C, const unsigned char *where, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(C->err->message, sizeof(C->err->message), fmt, ap);
    va_end(ap);
    if (!where) C->err->position = (size_t)-1;
    else C->err->position = C->bytes ? (size_t)(where - C->start)
                                     : utf8_count((const char *)C->start, (size_t)(where - C->start));
    longjmp(C->fail, 1);
}

static void *grow(Compiler *C, void *items, int *cap, int need, size_t size) {
    if (need <= *cap) return items;
    int n = *cap ? *cap : 16;
    while (n < need) n *= 2;
    void *bigger = realloc(items, (size_t)n * size);
    if (!bigger) longjmp(C->fail, 2);
    *cap = n;
    return bigger;
}

static int new_node(Compiler *C, int kind) {
    C->nodes = grow(C, C->nodes, &C->cap_nodes, C->nnodes + 1, sizeof(Node));
    Node *n = &C->nodes[C->nnodes];
    memset(n, 0, sizeof(*n));
    n->kind = (uint8_t)kind;
    n->child = n->next = -1;
    return C->nnodes++;
}

static int fold_mode(Compiler *C) {
    if (!(C->flags & RE_IGNORECASE)) return FOLD_NONE;
    return C->bytes || (C->flags & RE_ASCII) ? FOLD_ASCII : FOLD_UNICODE;
}

static bool ascii_mode(Compiler *C) { return C->bytes || (C->flags & RE_ASCII); }

static int char_node(Compiler *C, uint32_t c) {
    int n = new_node(C, N_CHAR);
    C->nodes[n].a = (int32_t)c;
    C->nodes[n].fold = (uint8_t)fold_mode(C);
    return n;
}

static int assert_node(Compiler *C, int kind) {
    int n = new_node(C, N_ASSERT);
    C->nodes[n].a = kind;
    C->nodes[n].flag = ascii_mode(C);
    return n;
}

static int class_node(Compiler *C, int builtins, bool negated) {
    C->classes = grow(C, C->classes, &C->cap_classes, C->nclasses + 1, sizeof(Class));
    Class *cl = &C->classes[C->nclasses];
    memset(cl, 0, sizeof(*cl));
    cl->first = C->nranges;
    cl->builtins = (uint8_t)builtins;
    cl->negated = negated;
    cl->ascii = ascii_mode(C);
    int n = new_node(C, N_CLASS);
    C->nodes[n].a = C->nclasses++;
    C->nodes[n].fold = (uint8_t)fold_mode(C);
    return n;
}

static void add_range(Compiler *C, uint32_t lo, uint32_t hi) {
    C->ranges = grow(C, C->ranges, &C->cap_ranges, 2 * (C->nranges + 1), sizeof(uint32_t));
    C->ranges[2 * C->nranges] = lo;
    C->ranges[2 * C->nranges + 1] = hi;
    C->nranges++;
    C->classes[C->nclasses - 1].count++;
}

static uint32_t next_char(Compiler *C) {
    if (C->bytes) return *C->p++;
    const char *p = (const char *)C->p;
    uint32_t c = utf8_next(&p);
    C->p = (const unsigned char *)p;
    return c;
}

static bool at(Compiler *C, char c) { return C->p < C->end && *C->p == (unsigned char)c; }

static void skip_verbose(Compiler *C) {
    if (!(C->flags & RE_VERBOSE)) return;
    while (C->p < C->end) {
        unsigned char c = *C->p;
        if (c == ' ' || (c >= '\t' && c <= '\r')) {
            C->p++;
        } else if (c == '#') {
            while (C->p < C->end && *C->p != '\n') C->p++;
        } else {
            break;
        }
    }
}

static int hex_value(unsigned char c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static uint32_t read_hex(Compiler *C, const unsigned char *esc, int digits) {
    uint32_t v = 0;
    for (int i = 0; i < digits; ++i) {
        int d = C->p < C->end ? hex_value(*C->p) : -1;
        if (d < 0) fail(C, esc, "incomplete escape %.*s", (int)(C->p - esc), (const char *)esc);
        v = v * 16 + (uint32_t)d;
        C->p++;
    }
    return v;
}

static bool is_octal(const unsigned char *p, const unsigned char *end) { return p < end && *p >= '0' && *p <= '7'; }

enum { ESC_CHAR, ESC_CLASS, ESC_ASSERT };

// Parses the escape at C->p (its backslash), as Python's sre_parse does.
static int parse_escape(Compiler *C, bool in_class, uint32_t *value) {
    const unsigned char *esc = C->p++;
    if (C->p >= C->end) fail(C, esc, "bad escape (end of pattern)");
    unsigned char c = *C->p;
    switch (c) {
    case 'd': C->p++; *value = C_DIGIT; return ESC_CLASS;
    case 'D': C->p++; *value = C_NOT_DIGIT; return ESC_CLASS;
    case 'w': C->p++; *value = C_WORD; return ESC_CLASS;
    case 'W': C->p++; *value = C_NOT_WORD; return ESC_CLASS;
    case 's': C->p++; *value = C_SPACE; return ESC_CLASS;
    case 'S': C->p++; *value = C_NOT_SPACE; return ESC_CLASS;
    case 'a': C->p++; *value = 7; return ESC_CHAR;
    case 'f': C->p++; *value = '\f'; return ESC_CHAR;
    case 'n': C->p++; *value = '\n'; return ESC_CHAR;
    case 'r': C->p++; *value = '\r'; return ESC_CHAR;
    case 't': C->p++; *value = '\t'; return ESC_CHAR;
    case 'v': C->p++; *value = '\v'; return ESC_CHAR;
    case 'x': C->p++; *value = read_hex(C, esc, 2); return ESC_CHAR;
    case 'u':
    case 'U':
        if (C->bytes) break;
        C->p++;
        *value = read_hex(C, esc, c == 'u' ? 4 : 8);
        if (*value > 0x10FFFF) fail(C, esc, "bad escape %.*s", (int)(C->p - esc), (const char *)esc);
        return ESC_CHAR;
    case 'N':
        if (C->bytes) break;
        fail(C, esc, "named characters like \\N{...} aren't supported; use \\u or \\U");
    case 'b':
        C->p++;
        if (in_class) {
            *value = '\b';
            return ESC_CHAR;
        }
        *value = A_WORD;
        return ESC_ASSERT;
    case 'B':
    case 'A':
    case 'Z':
    case 'z':
        if (in_class) break;
        C->p++;
        *value = c == 'B' ? A_NOT_WORD : c == 'A' ? A_BOT : A_EOT;
        return ESC_ASSERT;
    default:
        break;
    }
    if (c >= '0' && c <= '9') {
        if (in_class || c == '0') {
            if (c > '7') fail(C, esc, "bad escape \\%c", c);
            uint32_t v = 0;
            int n = 0;
            while (n < 3 && is_octal(C->p, C->end)) v = v * 8 + (uint32_t)(*C->p++ - '0'), n++;
            if (v > 0377) fail(C, esc, "octal escape value \\%.3s outside of range 0-0o377", (const char *)esc + 1);
            *value = v;
            return ESC_CHAR;
        }
        if (is_octal(C->p, C->end) && is_octal(C->p + 1, C->end) && is_octal(C->p + 2, C->end)) {
            uint32_t v = (uint32_t)((C->p[0] - '0') * 64 + (C->p[1] - '0') * 8 + (C->p[2] - '0'));
            if (v > 0377) fail(C, esc, "octal escape value \\%.3s outside of range 0-0o377", (const char *)esc + 1);
            C->p += 3;
            *value = v;
            return ESC_CHAR;
        }
        fail(C, esc, "backreferences like \\%c aren't supported (SABF regexes run in linear time)", c);
    }
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) fail(C, esc, "bad escape \\%c", c);
    *value = next_char(C);
    return ESC_CHAR;
}

static int parse_class(Compiler *C) {
    const unsigned char *open = C->p++;
    bool negated = at(C, '^');
    if (negated) C->p++;
    int node = class_node(C, 0, negated);
    Class *cl;
    for (bool first = true;; first = false) {
        if (C->p >= C->end) fail(C, open, "unterminated character set");
        if (*C->p == ']' && !first) {
            C->p++;
            break;
        }
        const unsigned char *item = C->p;
        uint32_t lo, hi;
        int kind = *C->p == '\\' ? parse_escape(C, true, &lo) : (lo = next_char(C), ESC_CHAR);
        bool range = C->p + 1 < C->end && *C->p == '-' && C->p[1] != ']';
        if (kind == ESC_CLASS) {
            if (range) fail(C, item, "bad character range %.*s", (int)(C->p + 2 - item), (const char *)item);
            cl = &C->classes[C->nclasses - 1];
            cl->builtins |= (uint8_t)lo;
            continue;
        }
        if (!range) {
            add_range(C, lo, lo);
            continue;
        }
        C->p++;
        int hi_kind = *C->p == '\\' ? parse_escape(C, true, &hi) : (hi = next_char(C), ESC_CHAR);
        if (hi_kind != ESC_CHAR || hi < lo)
            fail(C, item, "bad character range %.*s", (int)(C->p - item), (const char *)item);
        add_range(C, lo, hi);
    }
    return node;
}

// {m}, {m,}, {,n} or {m,n} at C->p; anything else isn't a repeat, and "{" is a literal.
static bool parse_braces(Compiler *C, int *min, int *max) {
    const unsigned char *p = C->p + 1;
    long lo = -1, hi = -1;
    if (p < C->end && *p >= '0' && *p <= '9')
        for (lo = 0; p < C->end && *p >= '0' && *p <= '9'; ++p) lo = lo > MAX_REPEAT ? lo : lo * 10 + (*p - '0');
    bool comma = p < C->end && *p == ',';
    if (comma) {
        p++;
        if (p < C->end && *p >= '0' && *p <= '9')
            for (hi = 0; p < C->end && *p >= '0' && *p <= '9'; ++p) hi = hi > MAX_REPEAT ? hi : hi * 10 + (*p - '0');
    }
    if (!(p < C->end && *p == '}') || (lo < 0 && !comma)) return false;
    if (lo > MAX_REPEAT || hi > MAX_REPEAT) fail(C, C->p, "the repetition number is too large");
    *min = lo < 0 ? 0 : (int)lo;
    *max = comma ? (int)hi : (int)lo;
    if (*max >= 0 && *max < *min) fail(C, C->p + 1, "min repeat greater than max repeat");
    C->p = p + 1;
    return true;
}

static int parse_alt(Compiler *C);

static bool flag_letter(Compiler *C, const unsigned char *at_, unsigned char c, int *flag) {
    switch (c) {
    case 'i': *flag = RE_IGNORECASE; return true;
    case 'm': *flag = RE_MULTILINE; return true;
    case 's': *flag = RE_DOTALL; return true;
    case 'x': *flag = RE_VERBOSE; return true;
    case 'a': *flag = RE_ASCII; return true;
    case 'u': *flag = RE_UNICODE; return true;
    case 'L': fail(C, at_, "bad inline flag: the LOCALE flag isn't supported");
    default: return false;
    }
}

// (?aimsux) and (?aimsux-imsx:...) at C->p (just after "(?"). Returns the group's node, or -1
// for global flags, which only change C->flags.
static int parse_flags(Compiler *C, const unsigned char *open) {
    int add = 0, remove = 0, flag;
    while (C->p < C->end && flag_letter(C, C->p, *C->p, &flag)) add |= flag, C->p++;
    if (at(C, '-')) {
        C->p++;
        if (C->p >= C->end || !flag_letter(C, C->p, *C->p, &flag)) fail(C, C->p, "missing flag");
        while (C->p < C->end && flag_letter(C, C->p, *C->p, &flag)) {
            if (flag & (RE_ASCII | RE_UNICODE)) fail(C, C->p, "bad inline flag: cannot turn off flags 'a', 'u' and 'L'");
            remove |= flag;
            C->p++;
        }
        if (add & remove) fail(C, open, "bad inline flag: flag turned on and off");
    }
    if ((add & RE_UNICODE) && C->bytes) fail(C, open, "bad inline flag: cannot use 'u' flag with a bytes pattern");
    if ((add & RE_ASCII) && (add & RE_UNICODE)) fail(C, open, "bad inline flag: flags 'a', 'u' and 'L' are incompatible");
    if ((add & (RE_ASCII | RE_UNICODE)) && (C->flags & (RE_ASCII | RE_UNICODE)) &&
        (C->flags & (RE_ASCII | RE_UNICODE)) != (add & (RE_ASCII | RE_UNICODE)))
        fail(C, open, "bad inline flag: flags 'a', 'u' and 'L' are incompatible");
    if (at(C, ')')) {
        if (remove) fail(C, C->p, "missing :");
        if (!C->at_start || C->depth > 0) fail(C, open, "global flags not at the start of the expression");
        C->p++;
        C->flags |= add;
        return -1;
    }
    if (!at(C, ':')) fail(C, C->p, C->p < C->end ? "unknown flag" : "missing -, : or )");
    C->p++;
    int saved = C->flags;
    C->flags = (C->flags | add) & ~remove;
    if (add & RE_ASCII) C->flags &= ~RE_UNICODE;
    if (++C->depth > MAX_DEPTH) fail(C, open, "too many nested groups (the limit is %d)", MAX_DEPTH);
    C->at_start = false;
    int inner = parse_alt(C);
    C->depth--;
    if (!at(C, ')')) fail(C, open, "missing ), unterminated subpattern");
    C->p++;
    C->flags = saved;
    return inner;
}

static bool name_char(uint32_t c, bool first) {
    if (c == '_' || (c < 0x80 && ((c | 32) >= 'a' && (c | 32) <= 'z'))) return true;
    if (c < 0x80) return !first && c >= '0' && c <= '9';
    return first ? uni_isalpha(c) : uni_isalnum(c);
}

static int parse_group(Compiler *C) {
    const unsigned char *open = C->p++;
    int group = -1;
    if (at(C, '?')) {
        C->p++;
        unsigned char c = C->p < C->end ? *C->p : 0;
        if (c == ':') {
            C->p++;
        } else if (c == 'P' && C->p + 1 < C->end && C->p[1] == '<') {
            C->p += 2;
            const unsigned char *name = C->p, *close = memchr(name, '>', (size_t)(C->end - name));
            if (!close) fail(C, name, "missing >, unterminated name");
            size_t len = (size_t)(close - name);
            if (len == 0) fail(C, name, "missing group name");
            while (C->p < close) {
                const unsigned char *ch = C->p;
                uint32_t cp = next_char(C);
                if (!name_char(cp, ch == name) || (C->bytes && cp >= 0x80))
                    fail(C, name, "bad character in group name '%.*s'", (int)len, (const char *)name);
            }
            C->p++;
            int g = 1;
            for (const char *n = C->names; g <= C->ngroups; n += strlen(n) + 1, ++g)
                if (strlen(n) == len && memcmp(n, name, len) == 0)
                    fail(C, name, "redefinition of group name '%.*s' as group %d; was group %d", (int)len,
                         (const char *)name, C->ngroups + 1, g);
            group = ++C->ngroups;
            C->names = grow(C, C->names, &C->cap_names, C->names_len + (int)len + 1, 1);
            memcpy(C->names + C->names_len, name, len);
            C->names_len += (int)len;
            C->names[C->names_len++] = '\0';
        } else if (c == 'P' && C->p + 1 < C->end && C->p[1] == '=') {
            fail(C, open, "backreferences like (?P=name) aren't supported (SABF regexes run in linear time)");
        } else if (c == 'P') {
            fail(C, open, "unknown extension ?P%.1s", C->p + 1 < C->end ? (const char *)C->p + 1 : "");
        } else if (c == '#') {
            while (C->p < C->end && *C->p != ')') C->p++;
            if (C->p >= C->end) fail(C, open, "missing ), unterminated comment");
            C->p++;
            return -1;
        } else if (c == '=' || c == '!') {
            fail(C, open, "lookahead (?%c...) isn't supported (SABF regexes run in linear time)", c);
        } else if (c == '<' && C->p + 1 < C->end && (C->p[1] == '=' || C->p[1] == '!')) {
            fail(C, open, "lookbehind (?<%c...) isn't supported (SABF regexes run in linear time)", C->p[1]);
        } else if (c == '<') {
            fail(C, open, "unknown extension ?<; a named group is written (?P<name>...)");
        } else if (c == '>') {
            fail(C, open, "atomic groups (?>...) aren't supported");
        } else if (c == '(') {
            fail(C, open, "conditional groups (?(...)...) aren't supported");
        } else if (c == '-' || (c && strchr("aimsuxL", c))) {
            return parse_flags(C, open);
        } else {
            fail(C, open, "unknown extension ?%.1s", c ? (const char *)C->p : "");
        }
    } else {
        group = ++C->ngroups;
        C->names = grow(C, C->names, &C->cap_names, C->names_len + 1, 1);
        C->names[C->names_len++] = '\0';
    }
    if (++C->depth > MAX_DEPTH) fail(C, open, "too many nested groups (the limit is %d)", MAX_DEPTH);
    C->at_start = false;
    int inner = parse_alt(C);
    C->depth--;
    if (!at(C, ')')) fail(C, open, "missing ), unterminated subpattern");
    C->p++;
    if (group < 0) return inner;
    int n = new_node(C, N_GROUP);
    C->nodes[n].a = group;
    C->nodes[n].child = inner;
    return n;
}

static int parse_atom(Compiler *C) {
    unsigned char c = *C->p;
    int min, max;
    switch (c) {
    case '(': return parse_group(C);
    case '[': C->at_start = false; return parse_class(C);
    case '.': {
        C->p++;
        int n = new_node(C, N_ANY);
        C->nodes[n].flag = (C->flags & RE_DOTALL) != 0;
        return n;
    }
    case '^': C->p++; return assert_node(C, C->flags & RE_MULTILINE ? A_BOL_M : A_BOL);
    case '$': C->p++; return assert_node(C, C->flags & RE_MULTILINE ? A_EOL_M : A_EOL);
    case '*':
    case '+':
    case '?': fail(C, C->p, "nothing to repeat");
    case '{': {
        const unsigned char *brace = C->p;
        if (parse_braces(C, &min, &max)) fail(C, brace, "nothing to repeat");
        C->p++;
        return char_node(C, '{');
    }
    case '\\': {
        uint32_t v;
        int kind = parse_escape(C, false, &v);
        if (kind == ESC_CHAR) return char_node(C, v);
        if (kind == ESC_ASSERT) return assert_node(C, (int)v);
        return class_node(C, (int)v, false);
    }
    default:
        return char_node(C, next_char(C));
    }
}

static int parse_repeat(Compiler *C) {
    bool group = at(C, '(');  // (?:^)* is allowed, ^* isn't
    int atom = parse_atom(C);
    if (atom < 0) return -1;
    C->at_start = false;
    bool repeated = false;
    for (;;) {
        skip_verbose(C);
        if (C->p >= C->end) break;
        const unsigned char *q = C->p;
        int min, max;
        if (*q == '*') min = 0, max = -1, C->p++;
        else if (*q == '+') min = 1, max = -1, C->p++;
        else if (*q == '?') min = 0, max = 1, C->p++;
        else if (!(*q == '{' && parse_braces(C, &min, &max))) break;
        if (repeated) fail(C, q, "multiple repeat");
        if (!group && C->nodes[atom].kind == N_ASSERT) fail(C, q, "nothing to repeat");
        bool lazy = at(C, '?');
        if (lazy) C->p++;
        else if (at(C, '+'))
            fail(C, q, "possessive quantifiers like %.*s+ aren't supported", (int)(C->p - q), (const char *)q);
        int r = new_node(C, N_REPEAT);
        C->nodes[r].a = min;
        C->nodes[r].b = max;
        C->nodes[r].flag = lazy;
        C->nodes[r].child = atom;
        atom = r;
        repeated = true;
    }
    return atom;
}

static int parse_cat(Compiler *C) {
    int head = -1, tail = -1, count = 0;
    for (;;) {
        skip_verbose(C);
        if (C->p >= C->end || *C->p == '|' || *C->p == ')') break;
        int n = parse_repeat(C);
        if (n < 0) continue;
        if (tail < 0) head = n;
        else C->nodes[tail].next = n;
        tail = n;
        count++;
    }
    if (count == 0) return new_node(C, N_EMPTY);
    if (count == 1) return head;
    int cat = new_node(C, N_CAT);
    C->nodes[cat].child = head;
    return cat;
}

static int parse_alt(Compiler *C) {
    int first = parse_cat(C);
    if (!at(C, '|')) return first;
    C->at_start = false;
    int alt = new_node(C, N_ALT);
    C->nodes[alt].child = first;
    int last = first;
    while (at(C, '|')) {
        C->p++;
        int n = parse_cat(C);
        C->nodes[last].next = n;
        last = n;
    }
    return alt;
}

// ---- the literal every match contains ----

// Searches look for it with memmem first: without it there's no match, and when every match
// starts with it, a search jumps from one place it occurs to the next. It's the longest run of
// characters that can only match themselves along what every match goes through: sequences,
// groups and the first time round a repeat. Assertions consume nothing, so they don't end a run.

static void run_end(Compiler *C) {
    if (C->run_len > C->lit_len) {
        memcpy(C->lit, C->run, (size_t)C->run_len);
        C->lit_len = C->run_len;
        C->lit_prefix = C->run_prefix;
    }
    C->run_len = 0;
    C->before = true;
}

// How common a byte is in the text scripts search (logs, config, commands' output), roughly: lower is rarer.
static int byte_rank(unsigned char c) {
    if (c == ' ') return 9;
    if (strchr("etaoinsr", c) && c) return 8;
    if (c >= '0' && c <= '9') return 7;
    if (c >= 'a' && c <= 'z') return strchr("xjqz", c) ? 5 : 6;
    if (c && strchr(".-/:\",=_\n\t", c)) return 5;
    if (c >= 'A' && c <= 'Z') return strchr("ETASRINO", c) ? 4 : 3;
    if (c >= 0x80) return 2;  // UTF-8, usually 1 in 4 bytes or fewer
    return c >= 0x20 ? 2 : 1;  // other punctuation, control characters
}

static int rarest_byte(const unsigned char *lit, int len) {
    int best = 0;
    for (int i = 1; i < len; ++i)
        if (byte_rank(lit[i]) < byte_rank(lit[best])) best = i;
    return best;
}

static void run_add(Compiler *C, uint32_t c) {
    char buf[4];
    int n = 1;
    if (C->bytes) buf[0] = (char)c;
    else n = utf8_encode(c, buf);
    if (C->run_len + n > MAX_LITERAL) run_end(C);
    if (C->run_len == 0) C->run_prefix = !C->before;
    memcpy(C->run + C->run_len, buf, (size_t)n);
    C->run_len += n;
}

static void literal_walk(Compiler *C, int n) {
    const Node *node = &C->nodes[n];
    switch (node->kind) {
    case N_EMPTY:
    case N_ASSERT: return;
    case N_CHAR: {
        // ignoring case, only ASCII characters other than letters still match just themselves
        uint32_t c = (uint32_t)node->a, l = c | 32;
        if (node->fold == FOLD_NONE || (c < 0x80 && !(l >= 'a' && l <= 'z'))) run_add(C, c);
        else run_end(C);
        return;
    }
    case N_CAT:
        for (int c = node->child; c >= 0; c = C->nodes[c].next) literal_walk(C, c);
        return;
    case N_GROUP: literal_walk(C, node->child); return;
    case N_REPEAT:
        if (node->a == 0) {
            run_end(C);
            return;
        }
        literal_walk(C, node->child);
        if (node->a != 1 || node->b != 1) run_end(C);
        return;
    default: run_end(C); return;  // ANY, CLASS, ALT
    }
}

static void required_literal(Compiler *C, int root) {
    C->lit_len = C->run_len = 0;
    C->before = false;
    literal_walk(C, root);
    run_end(C);
}

// ---- code generation ----

static int emit(Compiler *C, int op, int x, int y) {
    if (C->ninst >= MAX_INST) fail(C, NULL, "pattern is too large (more than %d instructions)", MAX_INST);
    C->insts = grow(C, C->insts, &C->cap_insts, C->ninst + 1, sizeof(Inst));
    Inst *in = &C->insts[C->ninst];
    memset(in, 0, sizeof(*in));
    in->op = (uint8_t)op;
    in->x = x;
    in->y = y;
    return C->ninst++;
}

static bool nullable(Compiler *C, int n) {
    const Node *node = &C->nodes[n];
    switch (node->kind) {
    case N_EMPTY:
    case N_ASSERT: return true;
    case N_CAT:
        for (int c = node->child; c >= 0; c = C->nodes[c].next)
            if (!nullable(C, c)) return false;
        return true;
    case N_ALT:
        for (int c = node->child; c >= 0; c = C->nodes[c].next)
            if (nullable(C, c)) return true;
        return false;
    case N_REPEAT: return node->a == 0 || nullable(C, node->child);
    case N_GROUP: return nullable(C, node->child);
    default: return false;
    }
}

static void emit_node(Compiler *C, int n);

static bool consumes(int op) { return op == OP_CHAR || op == OP_ANY || op == OP_ANY_NL || op == OP_CLASS; }

static void emit_consuming(Compiler *C, int op, int x, int fold) {
    int i = emit(C, op, x, 0);  // emit() may move C->insts
    C->insts[i].y = i + 1;
    C->insts[i].fold = (uint8_t)fold;
}

// One optional iteration of a repeat. Python leaves a loop once an iteration matched nothing,
// so when the body can match empty it's emitted twice: a first copy for "nothing consumed
// yet", whose end leaves the loop (a JMP linked into *exits through x), and a second copy that
// the first one's consuming instructions continue in, whose end goes round the loop again.
// Each copy is laid out the same way, so the second is the first shifted by its length.
static void emit_iteration(Compiler *C, int child, bool twice, int *exits) {
    if (!twice) {
        emit_node(C, child);
        return;
    }
    int start = C->ninst;
    emit_node(C, child);
    int end = C->ninst;
    *exits = emit(C, OP_JMP, *exits, 0);
    for (int pc = start; pc < end; ++pc)
        if (consumes(C->insts[pc].op)) C->insts[pc].y += C->ninst - start;
    emit_node(C, child);
}

static void patch_jumps(Compiler *C, int chain, int target) {
    while (chain >= 0) {
        int next = C->insts[chain].x;
        C->insts[chain].x = target;
        chain = next;
    }
}

static void emit_node(Compiler *C, int n) {
    Node node = C->nodes[n];
    switch (node.kind) {
    case N_EMPTY: return;
    case N_CHAR: {
        int32_t c = node.fold == FOLD_NONE ? node.a : (int32_t)fold_char((uint32_t)node.a, node.fold);
        emit_consuming(C, OP_CHAR, c, node.fold);
        return;
    }
    case N_ANY: emit_consuming(C, node.flag ? OP_ANY_NL : OP_ANY, 0, FOLD_NONE); return;
    case N_CLASS: emit_consuming(C, OP_CLASS, node.a, node.fold); return;
    case N_ASSERT: {
        int i = emit(C, OP_ASSERT, node.a, 0);
        C->insts[i].ascii = node.flag;
        return;
    }
    case N_CAT:
        for (int c = node.child; c >= 0; c = C->nodes[c].next) emit_node(C, c);
        return;
    case N_GROUP:
        emit(C, OP_SAVE, 2 * node.a, 0);
        emit_node(C, node.child);
        emit(C, OP_SAVE, 2 * node.a + 1, 0);
        return;
    case N_ALT: {
        int jumps = -1;  // a chain of JMPs to patch, linked through x
        for (int c = node.child; c >= 0; c = C->nodes[c].next) {
            if (C->nodes[c].next < 0) {
                emit_node(C, c);
                break;
            }
            int split = emit(C, OP_SPLIT, C->ninst + 1, 0);
            emit_node(C, c);
            jumps = emit(C, OP_JMP, jumps, 0);
            C->insts[split].y = C->ninst;
        }
        patch_jumps(C, jumps, C->ninst);
        return;
    }
    case N_REPEAT: {
        bool lazy = node.flag;
        for (int i = 0; i < node.a; ++i) emit_node(C, node.child);
        if (node.b == node.a) return;
        bool twice = nullable(C, node.child);
        int exits = -1;
        if (node.b < 0) {
            int split = emit(C, OP_SPLIT, 0, 0);
            emit_iteration(C, node.child, twice, &exits);
            emit(C, OP_JMP, split, 0);
            C->insts[split].x = lazy ? C->ninst : split + 1;
            C->insts[split].y = lazy ? split + 1 : C->ninst;
            patch_jumps(C, exits, C->ninst);
            return;
        }
        int chain = -1;  // SPLITs whose "skip" branch goes to the end, linked through that branch
        for (int i = node.a; i < node.b; ++i) {
            int split = emit(C, OP_SPLIT, 0, 0);
            if (lazy) C->insts[split].x = chain, C->insts[split].y = split + 1;
            else C->insts[split].x = split + 1, C->insts[split].y = chain;
            chain = split;
            emit_iteration(C, node.child, twice && i + 1 < node.b, &exits);
        }
        patch_jumps(C, exits, C->ninst);
        while (chain >= 0) {
            Inst *in = &C->insts[chain];
            int32_t *skip = lazy ? &in->x : &in->y;
            int next = *skip;
            *skip = C->ninst;
            chain = next;
        }
        return;
    }
    }
}

// The bytes a match can start with, so a search can skip to the next place one could begin
// (with memchr when there's only one). Follows the program from the start to the instructions
// that read the first character; if a match can be empty, or start with any character, there's
// nothing to skip.
static bool may_start(const Regex *re, const Inst *in, unsigned b) {
    if (!re->bytes && b >= 0x80) {
        if (in->op == OP_CHAR && in->fold == FOLD_NONE) {
            char buf[4];
            utf8_encode((uint32_t)in->x, buf);
            return (unsigned char)buf[0] == b;
        }
        return b >= 0xC0;  // the first byte of any non-ASCII character
    }
    if (in->op == OP_CLASS) return class_match(re, &classes_of(re)[in->x], b, in->fold);
    if (in->fold == FOLD_NONE) return b == (uint32_t)in->x;
    return fold_char(b, in->fold == FOLD_ASCII || re->bytes ? FOLD_ASCII : FOLD_UNICODE) == (uint32_t)in->x;
}

// Fills each class's map of ASCII answers, so matching an ASCII character is a bit test. Once per class: a counted
// repeat such as [a-z]{1,40000} unrolls into many instructions that share one class (and its fold setting).
// Not inlined: regex_compile() calls setjmp, and gcc would then warn about these locals.
static NOINLINE void ascii_maps(Regex *re) {
    const Inst *prog = insts_of(re);
    Class *classes = (Class *)classes_of(re);
    for (int pc = 0; pc < re->ninst; ++pc) {
        if (prog[pc].op != OP_CLASS) continue;
        Class *cl = &classes[prog[pc].x];
        if (cl->mapped) continue;
        cl->mapped = 1;
        memset(cl->map, 0, sizeof(cl->map));
        for (uint32_t c = 0; c < 0x80; ++c)
            if (class_match(re, cl, c, prog[pc].fold)) cl->map[c >> 3] |= (uint8_t)(1 << (c & 7));
    }
}

static NOINLINE void start_bytes(Regex *re) {
    re->first_byte = -1;
    re->use_start = 0;
    memset(re->start, 0, sizeof(re->start));
    const Inst *prog = insts_of(re);
    int32_t *stack = malloc(sizeof(int32_t) * (size_t)re->ninst);
    uint8_t *seen = calloc((size_t)re->ninst, 1);
    bool any = stack == NULL || seen == NULL;
    int top = 0;
    if (!any) stack[top++] = 0, seen[0] = 1;
    while (top > 0 && !any) {
        int32_t pc = stack[--top], next[2] = {-1, -1};
        const Inst *in = &prog[pc];
        switch (in->op) {
        case OP_SPLIT: next[0] = in->x, next[1] = in->y; break;
        case OP_JMP: next[0] = in->x; break;
        case OP_SAVE:
        case OP_ASSERT: next[0] = pc + 1; break;  // as if every assertion held
        case OP_CHAR:
        case OP_CLASS:
            for (unsigned b = 0; b < 256; ++b)
                if (may_start(re, in, b)) re->start[b >> 3] |= (uint8_t)(1 << (b & 7));
            break;
        default: any = true; break;  // ANY, ANY_NL, MATCH
        }
        for (int k = 0; k < 2; ++k)
            if (next[k] >= 0 && !seen[next[k]]) seen[next[k]] = 1, stack[top++] = next[k];
    }
    free(stack);
    free(seen);
    if (any) return;
    int count = 0, last = -1;
    for (int b = 0; b < 256; ++b)
        if (re->start[b >> 3] & (1 << (b & 7))) count++, last = b;
    if (count == 1) re->first_byte = last;
    else re->use_start = 1;
}

static uint16_t cond_bit(const Inst *in) { return (uint16_t)(1u << (in->x + (in->ascii && in->x >= A_WORD ? 8 : 0))); }

typedef struct {
    int32_t pc;
    uint32_t saves[2];
    uint16_t conds;
} OpPath;

// Makes the one-pass tables (see OnePass) for a compiled program, or returns NULL if it isn't one-pass (or there's
// no memory). Each state's instructions are followed in add_thread's order, so its entries have the Pike VM's
// priorities and captures. It's one-pass if no two entries of a state read the same ASCII character (for non-ASCII
// ones the search checks as it goes), and if no instruction is reached twice in a state in a way where an
// assertion could decide which way reaches it first.
static NOINLINE void *onepass_build(const Regex *re, size_t *size) {
    int ncap = 2 * (re->ngroups + 1), n = re->ninst, width = re->bytes ? 256 : 128, max = OP_MAX_TABLE / width;
    if (ncap > 64) return NULL;
    const Inst *prog = insts_of(re);
    int32_t *state_of = malloc(sizeof(int32_t) * (size_t)n), *starts = malloc(sizeof(int32_t) * (size_t)max);
    int32_t *mark = calloc((size_t)n, sizeof(int32_t));
    uint16_t *seen = malloc(sizeof(uint16_t) * (size_t)n);
    OpPath *stack = malloc(sizeof(OpPath) * (size_t)n);
    OpState *states = malloc(sizeof(OpState) * (size_t)max);
    uint8_t *tables = calloc((size_t)max, (size_t)width);
    OpEntry *entries = NULL, *grown;
    int nstates = 0, nentries = 0, cap_entries = 0;
    void *result = NULL;
    if (!state_of || !starts || !mark || !seen || !stack || !states || !tables) goto done;
    for (int i = 0; i < n; ++i) state_of[i] = -1;
    state_of[0] = 0;
    starts[nstates++] = 0;
    for (int s = 0; s < nstates; ++s) {
        OpState *st = &states[s];
        uint8_t *table = tables + (size_t)s * (size_t)width;
        *st = (OpState){nentries, 0, 0, 0};
        int top = 0;
        stack[top++] = (OpPath){starts[s], {0, 0}, 0};
        while (top > 0) {
            OpPath t = stack[--top];
            for (;;) {
                int32_t pc = t.pc;
                if (mark[pc] == s + 1) {
                    if (seen[pc] & ~t.conds) goto done;  // reached first here only if some assertion holds
                    break;
                }
                mark[pc] = s + 1;
                seen[pc] = t.conds;
                const Inst *in = &prog[pc];
                if (in->op == OP_JMP) {
                    t.pc = in->x;
                } else if (in->op == OP_SPLIT) {
                    stack[top++] = (OpPath){in->y, {t.saves[0], t.saves[1]}, t.conds};
                    t.pc = in->x;
                } else if (in->op == OP_SAVE) {
                    t.saves[in->x >> 5] |= 1u << (in->x & 31);
                    t.pc++;
                } else if (in->op == OP_ASSERT) {
                    t.conds |= cond_bit(in);
                    t.pc++;
                } else {
                    if (st->count == 127) goto done;
                    if (nentries == cap_entries) {
                        cap_entries = cap_entries ? 2 * cap_entries : 64;
                        if (!(grown = realloc(entries, sizeof(OpEntry) * (size_t)cap_entries))) goto done;
                        entries = grown;
                    }
                    OpEntry *e = &entries[nentries++];
                    *e = (OpEntry){{t.saves[0], t.saves[1]}, t.conds, 0, pc};
                    st->count++;
                    if (in->op == OP_MATCH) {
                        st->match = st->count;
                        break;
                    }
                    if (state_of[in->y] < 0) {
                        if (nstates == max) goto done;
                        state_of[in->y] = nstates;
                        starts[nstates++] = in->y;
                    }
                    e->next = (uint16_t)state_of[in->y];
                    break;
                }
            }
        }
        for (int k = 0; k < st->count; ++k) {
            const OpEntry *e = &entries[st->first + k];
            const Inst *in = &prog[e->pc];
            if (in->op == OP_MATCH) continue;
            bool plain = !e->saves[0] && !e->saves[1] && !e->conds && !st->match;
            for (int b = 0; b < width; ++b) {
                if (!reads(re, in, (uint32_t)b)) continue;
                if (table[b]) goto done;  // two ways forward
                table[b] = (uint8_t)(plain ? 0x80 | e->next : k + 1);
            }
        }
    }
    size_t at = sizeof(OnePass), tables_at = at + sizeof(OpState) * (size_t)nstates + sizeof(OpEntry) * (size_t)nentries;
    *size = tables_at + (size_t)nstates * (size_t)width;
    if (!(result = malloc(*size))) goto done;
    OnePass *op = result;
    op->nstates = nstates;
    op->width = width;
    op->anchored = states[0].count > 0;
    for (int i = 0; i < states[0].count; ++i)
        if (!(entries[i].conds & (1u << A_BOT | 1u << A_BOL))) op->anchored = 0;
    memcpy((char *)result + at, states, sizeof(OpState) * (size_t)nstates);
    memcpy((char *)result + at + sizeof(OpState) * (size_t)nstates, entries, sizeof(OpEntry) * (size_t)nentries);
    memcpy((char *)result + tables_at, tables, (size_t)nstates * (size_t)width);
done:
    free(state_of);
    free(starts);
    free(mark);
    free(seen);
    free(stack);
    free(states);
    free(tables);
    free(entries);
    return result;
}

// Builds the Regex (in out, if given: *size bytes from an earlier call) and sets *size. Returns 0, or -2 when out
// of memory.
static NOINLINE int finish(Compiler *C, Regex *out, size_t *size) {
    size_t base = sizeof(Regex) + sizeof(Inst) * (size_t)C->ninst + sizeof(Class) * (size_t)C->nclasses +
                  sizeof(uint32_t) * 2 * (size_t)C->nranges + (size_t)C->names_len + (size_t)C->lit_len;
    size_t at = (base + 3) & ~(size_t)3, opsize = 0;
    Regex *re = malloc(base);
    if (!re) return -2;
    memset(re, 0, sizeof(Regex));
    re->flags = C->flags;
    re->ngroups = C->ngroups;
    re->ninst = C->ninst;
    re->nclasses = C->nclasses;
    re->nranges = C->nranges;
    re->names_len = C->names_len;
    re->bytes = C->bytes;
    memcpy((Inst *)insts_of(re), C->insts, sizeof(Inst) * (size_t)C->ninst);
    if (C->nclasses) memcpy((Class *)classes_of(re), C->classes, sizeof(Class) * (size_t)C->nclasses);
    if (C->nranges) memcpy((uint32_t *)ranges_of(re), C->ranges, sizeof(uint32_t) * 2 * (size_t)C->nranges);
    if (C->names_len) memcpy((char *)names_of(re), C->names, (size_t)C->names_len);
    re->lit_len = C->lit_len;
    re->lit_prefix = C->lit_prefix;
    re->lit_rare = rarest_byte(C->lit, C->lit_len);
    if (C->lit_len) memcpy((char *)literal_of(re), C->lit, (size_t)C->lit_len);
    ascii_maps(re);
    start_bytes(re);  // needs the program in place
    void *op = onepass_build(re, &opsize);
    if (op && out && at + opsize > *size) {  // no memory for them in the first call
        free(op);
        op = NULL;
    }
    re->onepass = op ? (int32_t)at : 0;
    *size = op ? at + opsize : base;
    if (out) {
        memcpy(out, re, base);
        if (op) memcpy((char *)out + at, op, opsize);
    }
    free(re);
    free(op);
    return 0;
}

int regex_compile(const char *pattern, size_t len, int flags, bool bytes, Regex *out, size_t *size, RegexError *err) {
    Compiler C;
    memset(&C, 0, sizeof(C));
    C.start = C.p = (const unsigned char *)pattern;
    C.end = C.start + len;
    C.bytes = bytes;
    C.flags = flags;
    C.at_start = true;
    C.err = err;
    int status = setjmp(C.fail);
    if (status == 0) {
        if (bytes && (flags & RE_UNICODE)) fail(&C, NULL, "cannot use UNICODE flag with a bytes pattern");
        if ((flags & RE_ASCII) && (flags & RE_UNICODE)) fail(&C, NULL, "ASCII and UNICODE flags are incompatible");
        int root = parse_alt(&C);
        if (C.p < C.end) fail(&C, C.p, "unbalanced parenthesis");
        required_literal(&C, root);
        emit(&C, OP_SAVE, 0, 0);
        emit_node(&C, root);
        emit(&C, OP_SAVE, 1, 0);
        emit(&C, OP_MATCH, 0, 0);
        if ((long)C.ninst * 2 * (C.ngroups + 1) > MAX_WORK)
            fail(&C, NULL, "pattern is too large (%d instructions with %d groups)", C.ninst, C.ngroups);
        if (!bytes && !(C.flags & RE_ASCII)) C.flags |= RE_UNICODE;
        C.built = finish(&C, out, size);
    }
    free(C.nodes);
    free(C.classes);
    free(C.ranges);
    free(C.names);
    free(C.insts);
    return status == 0 ? C.built : status == 1 ? -1 : -2;
}

void regex_error_text(char *buf, size_t size, const RegexError *err, const char *pattern, size_t len) {
    if (err->position == (size_t)-1) {
        snprintf(buf, size, "re: %s", err->message);
        return;
    }
    snprintf(buf, size, "re: %s at position %zu in \"%.*s%s\"", err->message, err->position,
             (int)(len > 80 ? 80 : len), pattern, len > 80 ? "..." : "");
}

int regex_groups(const Regex *re) { return re->ngroups; }
int regex_flags(const Regex *re) { return re->flags; }

const char *regex_group_name(const Regex *re, int group) {
    if (group < 1 || group > re->ngroups) return NULL;
    const char *n = names_of(re);
    for (int g = 1; g < group; ++g) n += strlen(n) + 1;
    return *n ? n : NULL;
}

int regex_group_index(const Regex *re, const char *name, size_t len) {
    const char *n = names_of(re);
    for (int g = 1; g <= re->ngroups; ++g, n += strlen(n) + 1)
        if (strlen(n) == len && memcmp(n, name, len) == 0) return g;
    return -1;
}

// ---- the Pike VM ----

typedef struct {
    int32_t  count;
    int32_t *sparse;  // pc -> index in dense, if dense[sparse[pc]] == pc
    int32_t *dense;   // the threads' pcs, in priority order
    size_t  *caps;    // ncap per thread
} List;

typedef struct {
    int32_t pc;       // -1: restore caps[slot] to old
    int32_t slot;
    size_t  old;
} Entry;

#define ALIGN_UP(n) (((n) + 15) & ~(size_t)15)

// The backtracker (see backtrack()) needs a visited bit per (instruction, position) and a job stack. Texts
// where instructions * (bytes left + 1) is more than BT_BITS use the Pike VM. The job stack is sized from the
// text too (bt_jobs); when it runs out, the Pike VM takes over.
#define BT_BITS     (128 * 1024)  // 16 KB
#define BT_JOBS_MAX 8192          // 64 KB

typedef struct {
    int32_t  pc;   // >= 0: try pc at pos; < 0: restore capture slot -1 - pc to pos
    uint32_t pos;  // relative to where the search starts; BT_UNSET for a capture slot that's unset
} Job;

#define BT_UNSET UINT32_MAX

// The backtracker's room for a text of `width` positions: the visited bitmap's bytes (16-aligned) and the
// number of jobs. Both only grow with width, so room made for a scan suits every search within it.
static size_t bt_bitmap(const Regex *re, size_t width) {
    size_t bits = (size_t)re->ninst * width;
    return ALIGN_UP((bits < BT_BITS ? bits : BT_BITS) / 64 * 8 + 8);
}

static size_t bt_jobs(const Regex *re, size_t width) {
    size_t jobs = 4 * width + 64, bound = (size_t)re->ninst * width + 1;  // each pair pushes at most one job
    if (jobs > bound) jobs = bound;
    return jobs < BT_JOBS_MAX ? jobs : BT_JOBS_MAX;
}

size_t regex_work_size(const Regex *re, size_t text_len) {
    size_t ncap = 2 * (size_t)(re->ngroups + 1), n = (size_t)re->ninst, width = text_len + 1;
    size_t list = ALIGN_UP(sizeof(size_t) * n * ncap) + ALIGN_UP(sizeof(int32_t) * n) * 2;
    return 16 + 2 * list + ALIGN_UP(sizeof(Entry) * (n + 1)) + ALIGN_UP(sizeof(size_t) * ncap) +
           bt_bitmap(re, width) + sizeof(Job) * bt_jobs(re, width);
}

typedef struct {
    const Regex         *re;
    const Inst          *prog;
    const unsigned char *s;
    size_t               len;
    int                  ncap;
    Entry               *stack;
    size_t              *cur;
} VM;

static uint32_t char_at(const VM *vm, size_t pos, size_t *next) {
    const unsigned char *p = vm->s + pos;
    if (vm->re->bytes || *p < 0x80) {
        *next = pos + 1;
        return *p;
    }
    const char *q = (const char *)p;
    uint32_t c = utf8_next(&q);
    *next = (size_t)((const unsigned char *)q - vm->s);
    return c;
}

static uint32_t char_before(const VM *vm, size_t pos) {
    size_t start = pos - 1, next;
    if (!vm->re->bytes)
        while (start > 0 && (vm->s[start] & 0xC0) == 0x80) start--;
    return char_at(vm, start, &next);
}

static bool assertion(const VM *vm, const Inst *in, size_t pos) {
    const unsigned char *s = vm->s;
    size_t len = vm->len, next;
    switch (in->x) {
    case A_BOT:
    case A_BOL: return pos == 0;
    case A_BOL_M: return pos == 0 || s[pos - 1] == '\n';
    case A_EOT: return pos == len;
    case A_EOL: return pos == len || (pos == len - 1 && s[pos] == '\n');
    case A_EOL_M: return pos == len || s[pos] == '\n';
    default: {
        bool before = pos > 0 && is_word(char_before(vm, pos), in->ascii);
        bool after = pos < len && is_word(char_at(vm, pos, &next), in->ascii);
        return (before != after) == (in->x == A_WORD);
    }
    }
}

static inline void copy_caps(size_t *to, const size_t *from, int n) {
    for (int k = 0; k < n; ++k) to[k] = from[k];  // a few slots: cheaper than calling memcpy
}

// Adds the thread at pc (with vm->cur as its captures) to the list, following jumps, splits,
// saves and assertions at position pos, in priority order.
static void add_thread(VM *vm, List *list, int32_t pc0, size_t pos) {
    int top = 0;
    int32_t pc = pc0;
    for (;;) {
        for (;;) {
            int32_t i = list->sparse[pc];
            if (i < list->count && list->dense[i] == pc) break;  // already there, with higher priority
            i = list->count++;
            list->sparse[pc] = i;
            list->dense[i] = pc;
            const Inst *in = &vm->prog[pc];
            if (in->op == OP_JMP) {
                pc = in->x;
            } else if (in->op == OP_SPLIT) {
                vm->stack[top++] = (Entry){in->y, 0, 0};
                pc = in->x;
            } else if (in->op == OP_SAVE) {
                vm->stack[top++] = (Entry){-1, in->x, vm->cur[in->x]};
                vm->cur[in->x] = pos;
                pc++;
            } else if (in->op == OP_ASSERT) {
                if (!assertion(vm, in, pos)) break;
                pc++;
            } else {
                copy_caps(list->caps + (size_t)i * (size_t)vm->ncap, vm->cur, vm->ncap);
                break;
            }
        }
        // the next branch to follow, after undoing the saves made since it was put aside
        for (;;) {
            if (top == 0) return;
            Entry e = vm->stack[--top];
            if (e.pc >= 0) {
                pc = e.pc;
                break;
            }
            vm->cur[e.slot] = e.old;
        }
    }
}

// One attempt of the backtracker from position p0 (relative to base). Returns 1 on a match (caps set), 0 if
// none starts at p0, -1 if the job stack ran out.
static int backtrack_at(const VM *vm, uint64_t *visited, Job *jobs, int njobs, size_t base, size_t width,
                        size_t p0, int mode, size_t not_empty_at, uint32_t *cap, size_t *caps) {
    const Regex *re = vm->re;
    const Inst *prog = vm->prog;
    size_t len = vm->len, ncap = (size_t)vm->ncap;
    int top = 0;
    jobs[top++] = (Job){0, (uint32_t)p0};
    while (top > 0) {
        Job job = jobs[--top];
        if (job.pc < 0) {
            cap[-1 - job.pc] = job.pos;
            continue;
        }
        int32_t pc = job.pc;
        size_t pos = job.pos;  // relative
        for (;;) {
            size_t k = (size_t)pc * width + pos;
            uint64_t bit = (uint64_t)1 << (k & 63);
            if (visited[k >> 6] & bit) break;  // tried before, with higher priority: it failed
            visited[k >> 6] |= bit;
            const Inst *in = &prog[pc];
            if (in->op == OP_JMP) {
                pc = in->x;
            } else if (in->op == OP_SPLIT) {
                if (top == njobs) return -1;
                jobs[top++] = (Job){in->y, (uint32_t)pos};
                pc = in->x;
            } else if (in->op == OP_SAVE) {
                if (top == njobs) return -1;
                jobs[top++] = (Job){-1 - in->x, cap[in->x]};
                cap[in->x] = (uint32_t)pos;
                pc++;
            } else if (in->op == OP_ASSERT) {
                if (!assertion(vm, in, base + pos)) break;
                pc++;
            } else if (in->op == OP_MATCH) {
                if (mode == RE_FULLMATCH && base + pos != len) break;
                if (cap[0] == pos && base + pos == not_empty_at) break;
                for (size_t j = 0; j < ncap; ++j) caps[j] = cap[j] == BT_UNSET ? (size_t)-1 : base + cap[j];
                return 1;
            } else {
                if (base + pos >= len) break;
                size_t next;
                uint32_t c = char_at(vm, base + pos, &next);
                if (!reads(re, in, c)) break;
                pc = in->y;
                pos = next - base;
            }
        }
    }
    return 0;
}

// A bounded backtracker (RE2's BitState), for short texts: much faster there than the Pike VM, which copies
// every thread's captures at every character. It explores in the Pike VM's priority order, so the first match
// it reaches is the same leftmost-first match with the same captures, and a pair (instruction, position) is
// never tried twice, so it stays linear. The visited bits aren't cleared between starting positions: a pair
// that failed from an earlier start fails again (captures don't decide anything, and the not_empty_at check
// only rejects a match starting there). Returns 1 / 0 as regex_exec, or -1 to leave it to the Pike VM.
static int backtrack(const VM *vm, unsigned char *w, size_t start, int mode, size_t not_empty_at, uint32_t *cap,
                     size_t *caps) {
    const Regex *re = vm->re;
    size_t len = vm->len, ncap = (size_t)vm->ncap, width = len - start + 1;
    if ((size_t)re->ninst * width > BT_BITS) return -1;
    uint64_t *visited = (uint64_t *)w;
    Job *jobs = (Job *)(w + bt_bitmap(re, width));
    int njobs = (int)bt_jobs(re, width);
    memset(visited, 0, ((size_t)re->ninst * width + 63) / 64 * sizeof(uint64_t));
    const char *lit = literal_of(re);
    size_t lit_len = (size_t)re->lit_len, p = start;
    for (;;) {
        if (mode == RE_SEARCH) {  // the Pike VM's skipping ahead
            if (re->lit_prefix && lit_len > 1) {
                const char *hit = memmem_at((const char *)vm->s + p, len - p, lit, lit_len, (size_t)re->lit_rare);
                if (!hit) return 0;
                p = (size_t)((const unsigned char *)hit - vm->s);
            } else if (re->first_byte >= 0) {
                const unsigned char *hit = p < len ? memchr(vm->s + p, re->first_byte, len - p) : NULL;
                if (!hit) return 0;
                p = (size_t)(hit - vm->s);
            } else if (re->use_start) {
                while (p < len && !(re->start[vm->s[p] >> 3] & (1 << (vm->s[p] & 7)))) p++;
                if (p >= len) return 0;
            }
        }
        for (size_t k = 0; k < ncap; ++k) cap[k] = BT_UNSET;
        int r = backtrack_at(vm, visited, jobs, njobs, start, width, p - start, mode, not_empty_at, cap, caps);
        if (r != 0 || mode != RE_SEARCH || p >= len) return r < 0 ? -1 : r;
        size_t next;
        char_at(vm, p, &next);
        p = next;
    }
}

static bool conds_hold(const VM *vm, unsigned conds, size_t pos) {
    for (; conds; conds &= conds - 1) {
        int k = __builtin_ctz(conds);
        Inst in = {OP_ASSERT, 0, k >= 8, 0, k & 7, 0};
        if (!assertion(vm, &in, pos)) return false;
    }
    return true;
}

static inline void put_saves(size_t *cap, const uint32_t saves[2], size_t pos) {
    for (int w = 0; w < 2; ++w)
        for (uint32_t m = saves[w]; m; m &= m - 1) cap[32 * w + __builtin_ctz(m)] = pos;
}

// One attempt at start with the one-pass tables: the one thread the Pike VM would keep, plus the match it found
// last (a lower-priority one the thread may still improve on). Returns 1 / 0 as regex_exec, or -1 when a
// non-ASCII character has two ways forward (then the other engines decide).
static int onepass(const VM *vm, size_t start, int mode, size_t not_empty_at, size_t *cap, size_t *caps) {
    const Regex *re = vm->re;
    const OnePass *op = (const OnePass *)((const char *)re + re->onepass);
    const OpState *states = (const OpState *)(op + 1);
    const OpEntry *entries = (const OpEntry *)(states + op->nstates);
    const uint8_t *tables = (const uint8_t *)(entries + states[op->nstates - 1].first + states[op->nstates - 1].count);
    const unsigned char *s = vm->s;
    size_t len = vm->len, pos = start, ncap = (size_t)vm->ncap;
    bool matched = false;
    for (size_t k = 0; k < ncap; ++k) cap[k] = (size_t)-1;
    size_t width = (size_t)op->width;  // also the first byte the tables don't cover
    for (int state = 0;;) {
        while (pos < len && s[pos] < width) {  // the steps that only move on
            unsigned t = tables[(size_t)state * width + s[pos]];
            if (t < 0x80) break;
            state = (int)(t & 0x7F);
            pos++;
        }
        const OpState *st = &states[state];
        const OpEntry *e = entries + st->first;
        int i = -1;  // the entry that reads the next character
        size_t next = pos;
        if (pos < len) {
            if (s[pos] < width) {
                i = tables[(size_t)state * width + s[pos]] - 1;
                next = pos + 1;
            } else {
                uint32_t c = char_at(vm, pos, &next);
                for (int k = 0; k < st->count; ++k) {
                    const Inst *in = &vm->prog[e[k].pc];
                    if (in->op == OP_MATCH || !reads(re, in, c)) continue;
                    if (i >= 0) return -1;
                    i = k;
                }
            }
            if (i >= 0 && e[i].conds && !conds_hold(vm, e[i].conds, pos)) i = -1;
        }
        int m = st->match - 1;
        if (m >= 0) {  // a match here; if the thread goes on (i before m), it may still find a better one
            const OpEntry *me = &e[m];
            size_t first = me->saves[0] & 1 ? pos : cap[0];
            if ((!me->conds || conds_hold(vm, me->conds, pos)) && (mode != RE_FULLMATCH || pos == len) &&
                !(first == pos && pos == not_empty_at)) {
                copy_caps(caps, cap, (int)ncap);
                put_saves(caps, me->saves, pos);
                matched = true;
                if (i < 0 || m < i) return 1;  // the ways after it have lower priority
            }
        }
        if (i < 0) return matched;
        if (e[i].saves[0] | e[i].saves[1]) put_saves(cap, e[i].saves, pos);
        state = e[i].next;
        pos = next;
    }
}

bool regex_exec(const Regex *re, const char *s, size_t len, size_t start, int mode, size_t not_empty_at,
                void *work, size_t *caps, RegexTick tick, void *ctx) {
    size_t ncap = 2 * (size_t)(re->ngroups + 1), n = (size_t)re->ninst;
    unsigned char *w = (unsigned char *)(((uintptr_t)work + 15) & ~(uintptr_t)15);
    List lists[2];
    for (int k = 0; k < 2; ++k) {
        lists[k].caps = (size_t *)w;
        w += ALIGN_UP(sizeof(size_t) * n * ncap);
        lists[k].sparse = (int32_t *)w;
        w += ALIGN_UP(sizeof(int32_t) * n);
        lists[k].dense = (int32_t *)w;
        w += ALIGN_UP(sizeof(int32_t) * n);
        lists[k].count = 0;
    }
    VM vm = {re, insts_of(re), (const unsigned char *)s, len, (int)ncap, (Entry *)w, NULL};
    w += ALIGN_UP(sizeof(Entry) * (n + 1));
    size_t *fresh = (size_t *)w;  // the captures of a thread starting a new match
    w += ALIGN_UP(sizeof(size_t) * ncap);

    if (FAST(re->onepass && start <= len &&
             (mode != RE_SEARCH || ((const OnePass *)((const char *)re + re->onepass))->anchored))) {
        int r = onepass(&vm, start, mode, not_empty_at, fresh, caps);  // before the literal: it's one pass too
        if (r >= 0) return r == 1;
    }
    const char *lit = literal_of(re);
    size_t lit_len = (size_t)re->lit_len;
    if (FAST(lit_len && (start > len || !memmem_at(s + start, len - start, lit, lit_len, (size_t)re->lit_rare))))
        return false;
    if (FAST(start <= len)) {
        int r = backtrack(&vm, w, start, mode, not_empty_at, (uint32_t *)fresh, caps);
        if (r >= 0) return r == 1;
    }
    for (int k = 0; k < 2; ++k) memset(lists[k].sparse, 0, sizeof(int32_t) * n);

    List *clist = &lists[0], *nlist = &lists[1];
    bool matched = false;
    size_t pos = start, steps = 0;
    for (;;) {
        if (!matched && (mode == RE_SEARCH || pos == start)) {
            if (clist->count == 0 && mode == RE_SEARCH && re->lit_prefix && lit_len > 1) {
                const char *hit = memmem_at(s + pos, len - pos, lit, lit_len, (size_t)re->lit_rare);
                if (!hit) break;
                pos = (size_t)(hit - s);
            } else if (clist->count == 0 && mode == RE_SEARCH && re->first_byte >= 0) {
                const unsigned char *hit = pos < len ? memchr(vm.s + pos, re->first_byte, len - pos) : NULL;
                if (!hit) break;
                pos = (size_t)(hit - vm.s);
            } else if (clist->count == 0 && mode == RE_SEARCH && re->use_start) {
                while (pos < len && !(re->start[vm.s[pos] >> 3] & (1 << (vm.s[pos] & 7)))) pos++;
                if (pos >= len) break;  // matches can't be empty, or use_start would be off
            }
            vm.cur = fresh;
            for (size_t k = 0; k < ncap; ++k) fresh[k] = (size_t)-1;
            add_thread(&vm, clist, 0, pos);
        }
        if (clist->count == 0) break;
        if (tick && (steps += (size_t)clist->count) >= REGEX_TICK_STEPS) {  // one-pass is O(n), the backtracker bounded
            steps = 0;
            tick(ctx);
        }
        size_t next = pos;
        uint32_t c = 0, folded = UINT32_MAX;  // c case-folded, made when first needed
        bool have = pos < len;
        if (have) c = char_at(&vm, pos, &next);
        nlist->count = 0;
        for (int32_t i = 0; i < clist->count; ++i) {
            const Inst *in = &vm.prog[clist->dense[i]];
            size_t *tcaps = clist->caps + (size_t)i * ncap;
            bool ok;
            switch (in->op) {
            case OP_MATCH:
                if (mode == RE_FULLMATCH && pos != len) continue;
                if (tcaps[0] == pos && pos == not_empty_at) continue;
                copy_caps(caps, tcaps, (int)ncap);
                matched = true;
                i = clist->count;  // threads after this one have lower priority
                continue;
            case OP_CHAR:
                if (!have) ok = false;
                else if (in->fold == FOLD_NONE) ok = c == (uint32_t)in->x;
                else if (in->fold == FOLD_ASCII) ok = fold_char(c, FOLD_ASCII) == (uint32_t)in->x;
                else {
                    if (folded == UINT32_MAX) folded = fold_char(c, re->bytes ? FOLD_ASCII : FOLD_UNICODE);
                    ok = folded == (uint32_t)in->x;
                }
                break;
            case OP_ANY: ok = have && c != '\n'; break;
            case OP_ANY_NL: ok = have; break;
            case OP_CLASS: {
                const Class *cl = &classes_of(re)[in->x];
                ok = have && (c < 0x80 ? (cl->map[c >> 3] >> (c & 7)) & 1 : class_match(re, cl, c, in->fold));
                break;
            }
            default: ok = false; break;
            }
            if (ok) {
                vm.cur = tcaps;  // saves on the way change it and put it back
                add_thread(&vm, nlist, in->y, next);
            }
        }
        List *t = clist;
        clist = nlist;
        nlist = t;
        if (!have) break;
        pos = next;
    }
    return matched;
}
