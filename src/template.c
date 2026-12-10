// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Templates for config files: template.render(text, vars) and template.file(path, vars). The syntax is
// Jinja's: {{ expression }}, {% if %} {% elif %} {% else %} {% endif %}, {% for x in xs %} {% else %}
// {% endfor %}, {% set x = expression %}, {% raw %} {% endraw %} and {# comments #}, but the expressions
// are ordinary SABF expressions (parsed by parser.c, so there are no filters). A template sees only the
// vars dict and some built-ins, never the script's globals. A line that holds nothing but block tags,
// comments and whitespace disappears from the output; {%- -%} and {{- -}} strip whitespace by hand, and
// {%+ +%} keep a tag's line.
//
// A template is parsed once per distinct text, into an arena of its own, and cached by the text: up to
// TEMPLATE_CACHE of them, the oldest not being rendered making room for a new one. One with a lambda is
// kept for good (the function may outlive the render), and one that finds the cache all in use is dropped
// after its render. Each template's arena counts against the memory limit while it exists. Its expressions
// are resolved into one environment of their own (resolve_template), with a slot for each name: vars fill
// those, then the built-ins, and the rest stay undefined until set. Lines in a template's expressions are
// LINE_BASE + the template line, so an error raised there is told apart and reported as
// "<template> line N: ..." on the line of the call.

#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ast.h"

#define NEST_MAX   100       // tags inside tags
#define BUCKETS    64

static const char *const builtin_names[TEMPLATE_BUILTINS] = {
    "len", "str", "int", "float", "bool", "list", "dict", "range", "min", "max", "sum",
    "sorted", "reversed", "enumerate", "zip", "any", "all", "abs", "round", "repr", "json", "re",
};

typedef enum { N_TEXT, N_EMIT, N_IF, N_FOR, N_SET } NodeKind;

typedef struct Node Node;
struct Node {
    NodeKind kind;
    Node    *next;
    int      line;
    union {
        struct { const char *s; size_t n; } text;
        Expr *expr;                                                    // N_EMIT
        struct { Expr **conds; Node **blocks; int count; Node *otherwise; } if_;  // count conditions
        struct { Expr *target; Expr *iterable; Node *body; Node *otherwise; } for_;
        struct { Expr *target; Expr *value; } set;
    } as;
};

typedef struct Template {
    struct Template *next;     // in its bucket
    ArenaBlock      *arena;    // its own: the Template itself is in it
    size_t           size;     // the arena's, counted against the memory limit
    int              pins;     // renders in progress
    bool             cached;   // in the buckets (else dropped once its render ends)
    bool             kept;     // has a lambda: never dropped
    uint64_t         hash;
    const char      *text;
    size_t           len;
    Node            *body;
    int              nnames;
    const char     **names;
    signed char     *builtin;  // per name: its index in S->template_builtins, or -1
    int              loop;     // the slot of `loop`, or -1
} Template;

typedef struct TemplateCache {
    Template *buckets[BUCKETS];
    Template *ring[TEMPLATE_CACHE];  // the ones that may be dropped, replaced in turn
    int       ring_count, ring_next;
} TemplateCache;

// What's left to free if rendering fails
typedef struct {
    struct Tok *toks;
    int         ntoks, cap;
    char       *out;
    size_t      len, out_cap;
    ArenaBlock *main;     // while parsing: S->arena, put back after (S->arena is then the template's)
    ArenaBlock *own;      // a new template's arena until it's counted against the memory limit
    bool        parsing;
} Work;

// ---- reading the text into tokens ----

typedef struct Tok {
    char        kind;     // 'T' text, '{' expression, '%' block, '#' comment
    bool        lminus;   // {%- : strip the whitespace before
    bool        rminus;   // -%} : strip the whitespace after
    bool        plus;     // {%+ or +%}: keep the line
    int         line;
    const char *s;        // the text, or what's inside the tag (without its markers)
    size_t      n;
    size_t      b, e;     // text: the part kept, s[b..e)
} Tok;

static Tok *add_tok(SabfState *S, Work *w, char kind, const char *s, size_t n, int line) {
    if (w->ntoks == w->cap) {
        int cap = w->cap ? w->cap * 2 : 64;
        Tok *toks = realloc(w->toks, sizeof(Tok) * (size_t)cap);
        if (!toks) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
        w->toks = toks;
        w->cap = cap;
    }
    Tok *t = &w->toks[w->ntoks++];
    memset(t, 0, sizeof(*t));
    t->kind = kind;
    t->s = s;
    t->n = t->e = n;
    t->line = line;
    return t;
}

static int count_lines(const char *s, size_t from, size_t to) {
    int n = 0;
    for (size_t i = from; i < to; ++i) n += s[i] == '\n';
    return n;
}

// Where the tag that starts at `open` ends: the index of its closer ("}}", "%}" or "#}"). Quoted strings
// and brackets are skipped, so {{ {"a": {"b": 1}} }} and {{ "}}" }} work.
static size_t tag_end(SabfState *S, const char *t, size_t len, size_t i, size_t open, int line) {
    char kind = t[open + 1], close = kind == '{' ? '}' : kind;
    int depth = 0;
    while (i < len) {
        char c = t[i];
        if (kind == '#') {
            if (c == '#' && i + 1 < len && t[i + 1] == '}') return i;
            i++;
            continue;
        }
        if (c == '"' || c == '\'') {
            bool triple = i + 2 < len && t[i + 1] == c && t[i + 2] == c;
            i += triple ? 3 : 1;
            while (i < len) {
                if (t[i] == '\\') i += 2;
                else if (triple ? (i + 2 < len && t[i] == c && t[i + 1] == c && t[i + 2] == c) : t[i] == c) {
                    i += triple ? 3 : 1;
                    break;
                } else if (!triple && t[i] == '\n') {
                    break;  // the parser reports it
                } else {
                    i++;
                }
            }
            continue;
        }
        if (depth == 0 && c == close && i + 1 < len && t[i + 1] == '}') return i;
        if (c == '(' || c == '[' || c == '{') depth++;
        else if ((c == ')' || c == ']' || c == '}') && depth > 0) depth--;
        i++;
    }
    sabf_raise(S, ERR_SYNTAX, LINE_BASE + line, "%c%c isn't closed (expected %c})", '{', kind, close);
}

static bool word_is(const char *s, size_t n, const char *word) {
    while (n > 0 && (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')) s++, n--;
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\n' || s[n - 1] == '\r')) n--;
    return n == strlen(word) && memcmp(s, word, n) == 0;
}

// After {% raw %}: the start of the {% endraw %} tag, or len
static size_t find_endraw(const char *t, size_t len, size_t i) {
    for (; i + 1 < len; ++i) {
        if (t[i] != '{' || t[i + 1] != '%') continue;
        size_t j = i + 2;
        if (j < len && (t[j] == '-' || t[j] == '+')) j++;
        while (j < len && (t[j] == ' ' || t[j] == '\t')) j++;
        if (len - j < 6 || memcmp(t + j, "endraw", 6) != 0) continue;
        j += 6;
        while (j < len && (t[j] == ' ' || t[j] == '\t')) j++;
        if (j < len && (t[j] == '-' || t[j] == '+')) j++;
        if (j + 1 < len && t[j] == '%' && t[j + 1] == '}') return i;
    }
    return len;
}

static void tokenize(SabfState *S, Work *w, const char *t, size_t len) {
    size_t i = 0, start = 0, counted = 0;
    int line = 1;
    while (i + 1 < len) {
        if (t[i] != '{' || (t[i + 1] != '{' && t[i + 1] != '%' && t[i + 1] != '#')) {
            i++;
            continue;
        }
        line += count_lines(t, counted, start);
        counted = start;
        if (i > start) add_tok(S, w, 'T', t + start, i - start, line);
        line += count_lines(t, counted, i);
        counted = i;
        size_t j = i + 2;
        bool lminus = false, plus = false, rminus = false;
        if (j < len && (t[j] == '-' || t[j] == '+')) {
            lminus = t[j] == '-';
            plus = t[j] == '+';
            j++;
        }
        size_t k = tag_end(S, t, len, j, i, line), end = k;
        if (end > j && (t[end - 1] == '-' || t[end - 1] == '+')) {
            rminus = t[end - 1] == '-';
            plus |= t[end - 1] == '+';
            end--;
        }
        Tok *tok = add_tok(S, w, t[i + 1], t + j, end - j, line);
        tok->lminus = lminus;
        tok->rminus = rminus;
        tok->plus = plus && tok->kind != '{';
        i = start = k + 2;
        if (tok->kind == '%' && word_is(tok->s, tok->n, "raw")) {  // the text up to {% endraw %} as it is
            size_t stop = find_endraw(t, len, i);
            if (stop == len)
                sabf_raise(S, ERR_SYNTAX, LINE_BASE + tok->line, "{%% raw %%} isn't closed (expected {%% endraw %%})");
            line += count_lines(t, counted, i);
            counted = i;
            if (stop > i) add_tok(S, w, 'T', t + i, stop - i, line);
            i = start = stop;
        }
    }
    line += count_lines(t, counted, start);
    if (len > start) add_tok(S, w, 'T', t + start, len - start, line);
}

// ---- whitespace ----

static bool blank(const char *s, size_t n) {
    for (size_t i = 0; i < n; ++i)
        if (s[i] != ' ' && s[i] != '\t' && s[i] != '\r') return false;
    return true;
}

static bool spaces(const char *s, size_t n) {  // line breaks too
    for (size_t i = 0; i < n; ++i)
        if (s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') return false;
    return true;
}

static bool quiet(const Tok *t) {  // a tag that may share a line that disappears
    return (t->kind == '%' || t->kind == '#') && !t->plus;
}

// A line holding only block tags, comments and whitespace disappears: the whitespace before the first
// tag, and the line break after the last. Then the - markers strip all whitespace next to their tag.
static void trim(SabfState *S, Work *w) {
    Tok *toks = w->toks;
    int n = w->ntoks;
    enum { HEAD = 1, TAIL = 2, ALL = 4 };
    unsigned char *cut = calloc((size_t)n + 1, 1);
    if (!cut) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");  // not untrimmed output: render() frees w
    for (int i = 0; i < n; ++i) {
        if (!quiet(&toks[i])) continue;
        int left = -1, right = n;  // the text tokens holding the line breaks, if any
        bool alone = true;
        for (int j = i - 1; j >= 0 && alone; --j) {
            if (toks[j].kind != 'T') {
                alone = quiet(&toks[j]);
                continue;
            }
            const char *nl = NULL;
            for (size_t k = toks[j].n; k > 0; --k)
                if (toks[j].s[k - 1] == '\n') {
                    nl = toks[j].s + k - 1;
                    break;
                }
            const char *from = nl ? nl + 1 : toks[j].s;
            alone = blank(from, (size_t)(toks[j].s + toks[j].n - from));
            if (nl) {
                left = j;
                break;
            }
        }
        for (int j = i + 1; j < n && alone; ++j) {
            if (toks[j].kind != 'T') {
                alone = quiet(&toks[j]);
                continue;
            }
            const char *nl = memchr(toks[j].s, '\n', toks[j].n);
            alone = blank(toks[j].s, nl ? (size_t)(nl - toks[j].s) : toks[j].n);
            if (nl) {
                right = j;
                break;
            }
        }
        if (!alone) continue;
        for (int j = left + 1; j < right; ++j)
            if (toks[j].kind == 'T') cut[j] |= ALL;
        if (left >= 0) cut[left] |= TAIL;
        if (right < n) cut[right] |= HEAD;
    }
    for (int i = 0; i < n; ++i) {
        Tok *t = &toks[i];
        if (t->kind != 'T') continue;
        size_t b = 0, e = t->n;
        if (cut[i] & ALL) b = e;
        if (cut[i] & HEAD) b = (size_t)((const char *)memchr(t->s, '\n', t->n) - t->s) + 1;
        if (cut[i] & TAIL)
            while (e > 0 && t->s[e - 1] != '\n') e--;
        t->b = b < e ? b : e;
        t->e = e;
    }
    free(cut);
    for (int i = 0; i < n; ++i) {
        Tok *t = &toks[i];
        if (t->kind == 'T') continue;
        if (t->lminus && i > 0 && toks[i - 1].kind == 'T') {
            Tok *p = &toks[i - 1];
            while (p->e > p->b && (p->s[p->e - 1] == ' ' || p->s[p->e - 1] == '\t' || p->s[p->e - 1] == '\n' ||
                                   p->s[p->e - 1] == '\r'))
                p->e--;
        }
        if (t->rminus && i + 1 < n && toks[i + 1].kind == 'T') {
            Tok *p = &toks[i + 1];
            while (p->b < p->e && (p->s[p->b] == ' ' || p->s[p->b] == '\t' || p->s[p->b] == '\n' || p->s[p->b] == '\r'))
                p->b++;
        }
    }
}

// ---- tokens into a tree ----

typedef struct {
    SabfState *S;
    Tok       *toks;
    int        ntoks, pos, depth;
    Expr     **exprs;  // every expression and target, for resolve_template
    int        nexprs;
} Build;

static Node *new_node(Build *B, NodeKind kind, int line) {
    Node *n = arena_alloc(B->S, sizeof(Node));
    memset(n, 0, sizeof(*n));
    n->kind = kind;
    n->line = line;
    return n;
}

// A block tag's first word, and what follows it
static void split_tag(const Tok *t, const char **word, size_t *wlen, const char **rest) {
    const char *s = t->s, *end = t->s + t->n;
    while (s < end && (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')) s++;
    const char *w = s;
    while (s < end && ((*s >= 'a' && *s <= 'z') || *s == '_')) s++;
    *word = w;
    *wlen = (size_t)(s - w);
    *rest = s;
}

static bool is_word(const char *w, size_t n, const char *word) {
    return n == strlen(word) && memcmp(w, word, n) == 0;
}

// The expression in a tag, from `from` on; kind as for parse_template_tag. `what` names the tag.
static Expr *tag_expr(Build *B, const Tok *t, const char *from, int kind, Expr **target, const char *what) {
    const char *end = t->s + t->n;
    if (spaces(from, (size_t)(end - from)))
        sabf_raise(B->S, ERR_SYNTAX, LINE_BASE + t->line, "%s has no expression", what);
    int line = LINE_BASE + t->line + count_lines(t->s, 0, (size_t)(from - t->s));
    Expr *e = parse_template_tag(B->S, from, end, line, kind, target);
    if (target) B->exprs[B->nexprs++] = *target;
    B->exprs[B->nexprs++] = e;
    return e;
}

// Nodes up to a block tag named in `stops` (whose index is left in *stop), or the end (*stop = -1)
static Node *parse_body(Build *B, const char *const *stops, int *stop) {
    SabfState *S = B->S;
    Node *head = NULL, **tail = &head;
    *stop = -1;
    if (++B->depth > NEST_MAX) {
        int line = B->pos < B->ntoks ? B->toks[B->pos].line : 1;
        sabf_raise(S, ERR_SYNTAX, LINE_BASE + line, "Tags nested too deeply (more than %d levels)", NEST_MAX);
    }
    while (B->pos < B->ntoks) {
        Tok *t = &B->toks[B->pos++];
        Node *n = NULL;
        if (t->kind == 'T') {
            if (t->e == t->b) continue;
            n = new_node(B, N_TEXT, t->line);
            n->as.text.s = t->s + t->b;
            n->as.text.n = t->e - t->b;
        } else if (t->kind == '{') {
            n = new_node(B, N_EMIT, t->line);
            n->as.expr = tag_expr(B, t, t->s, 'e', NULL, "{{ }}");
        } else if (t->kind == '%') {
            const char *w, *rest;
            size_t wn;
            split_tag(t, &w, &wn, &rest);
            bool takes = is_word(w, wn, "if") || is_word(w, wn, "elif") || is_word(w, wn, "for") || is_word(w, wn, "set");
            if (!takes && wn > 0 && !spaces(rest, (size_t)(t->s + t->n - rest)))
                sabf_raise(S, ERR_SYNTAX, LINE_BASE + t->line, "{%% %.*s %%} takes nothing more", (int)wn, w);
            for (int i = 0; stops && stops[i]; ++i)
                if (is_word(w, wn, stops[i])) {
                    *stop = i;
                    B->depth--;
                    return head;
                }
            if (is_word(w, wn, "if")) {
                n = new_node(B, N_IF, t->line);
                int count = 0, cap = 0, which;
                Expr *cond = tag_expr(B, t, rest, 'e', NULL, "{% if %}");
                static const char *const if_stops[] = {"elif", "else", "endif", NULL};
                static const char *const endif[] = {"endif", NULL};
                for (;;) {
                    if (count == cap) {  // grown in the arena: an if is parsed once
                        cap = cap ? cap * 2 : 4;
                        Expr **conds = arena_alloc(S, sizeof(Expr *) * (size_t)cap);
                        Node **blocks = arena_alloc(S, sizeof(Node *) * (size_t)cap);
                        if (count) memcpy(conds, n->as.if_.conds, sizeof(Expr *) * (size_t)count);
                        if (count) memcpy(blocks, n->as.if_.blocks, sizeof(Node *) * (size_t)count);
                        n->as.if_.conds = conds;
                        n->as.if_.blocks = blocks;
                    }
                    n->as.if_.conds[count] = cond;
                    n->as.if_.blocks[count++] = parse_body(B, if_stops, &which);
                    n->as.if_.count = count;
                    if (which < 0)
                        sabf_raise(S, ERR_SYNTAX, LINE_BASE + t->line, "{%% if %%} isn't closed (expected {%% endif %%})");
                    if (which != 0) break;
                    Tok *e = &B->toks[B->pos - 1];
                    const char *ew, *erest;
                    size_t ewn;
                    split_tag(e, &ew, &ewn, &erest);
                    cond = tag_expr(B, e, erest, 'e', NULL, "{% elif %}");
                }
                if (which == 1) {
                    n->as.if_.otherwise = parse_body(B, endif, &which);
                    if (which < 0)
                        sabf_raise(S, ERR_SYNTAX, LINE_BASE + t->line, "{%% if %%} isn't closed (expected {%% endif %%})");
                }
            } else if (is_word(w, wn, "for")) {
                n = new_node(B, N_FOR, t->line);
                n->as.for_.iterable = tag_expr(B, t, rest, 'f', &n->as.for_.target, "{% for %}");
                static const char *const for_stops[] = {"else", "endfor", NULL};
                static const char *const endfor[] = {"endfor", NULL};
                int which;
                n->as.for_.body = parse_body(B, for_stops, &which);
                if (which == 0) n->as.for_.otherwise = parse_body(B, endfor, &which);
                if (which < 0)
                    sabf_raise(S, ERR_SYNTAX, LINE_BASE + t->line, "{%% for %%} isn't closed (expected {%% endfor %%})");
            } else if (is_word(w, wn, "set")) {
                n = new_node(B, N_SET, t->line);
                n->as.set.value = tag_expr(B, t, rest, 's', &n->as.set.target, "{% set %}");
            } else if (is_word(w, wn, "raw") || is_word(w, wn, "endraw")) {
                continue;  // the tokenizer took the text between them as it is
            } else if (is_word(w, wn, "elif") || is_word(w, wn, "else") || is_word(w, wn, "endif") ||
                       is_word(w, wn, "endfor")) {
                sabf_raise(S, ERR_SYNTAX, LINE_BASE + t->line, "{%% %.*s %%} without a matching {%% %s %%}", (int)wn, w,
                           is_word(w, wn, "endfor") ? "for" : is_word(w, wn, "else") ? "if %} or {% for" : "if");
            } else if (wn == 0) {
                sabf_raise(S, ERR_SYNTAX, LINE_BASE + t->line, "Empty {%% %%} tag");
            } else {
                sabf_raise(S, ERR_SYNTAX, LINE_BASE + t->line,
                           "Unknown tag {%% %.*s %%} (tags are if, elif, else, endif, for, endfor, set, raw, endraw)",
                           wn > 30 ? 30 : (int)wn, w);
            }
        } else {
            continue;  // a comment
        }
        *tail = n;
        tail = &n->next;
    }
    B->depth--;
    return head;
}

static uint64_t hash_text(const char *s, size_t len) {
    uint64_t h = 1469598103934665603u;
    for (size_t i = 0; i < len; ++i) h = (h ^ (unsigned char)s[i]) * 1099511628211u;
    return h;
}

static void free_template(SabfState *S, Template *t) {
    memory_release(S, t->size);
    arena_release(t->arena);  // t with it
}

// After a render: unpins t, and frees it if it isn't cached
static void template_done(SabfState *S, Template *t) {
    if (--t->pins == 0 && !t->cached) free_template(S, t);
}

// Puts t in the cache. A template without a lambda takes a free place or the oldest one not being
// rendered; if all are being rendered (renders nest), t stays out and goes when its render ends.
static void cache_template(SabfState *S, TemplateCache *c, Template *t) {
    if (!t->kept) {
        if (c->ring_count < TEMPLATE_CACHE) {
            c->ring[c->ring_count++] = t;
        } else {
            int i = 0;
            while (i < TEMPLATE_CACHE && c->ring[(c->ring_next + i) % TEMPLATE_CACHE]->pins) i++;
            if (i == TEMPLATE_CACHE) return;
            int k = (c->ring_next + i) % TEMPLATE_CACHE;
            Template *old = c->ring[k];
            Template **p = &c->buckets[old->hash % BUCKETS];
            while (*p != old) p = &(*p)->next;
            *p = old->next;
            free_template(S, old);
            c->ring[k] = t;
            c->ring_next = (k + 1) % TEMPLATE_CACHE;
        }
    }
    Template **bucket = &c->buckets[t->hash % BUCKETS];
    t->next = *bucket;
    *bucket = t;
    t->cached = true;
}

// The parsed template for text, pinned: the caller unpins it with template_done
static Template *find_template(SabfState *S, Work *w, const char *text, size_t len) {
    uint64_t h = hash_text(text, len);
    if (!S->templates) {
        S->templates = arena_alloc(S, sizeof(TemplateCache));
        memset(S->templates, 0, sizeof(TemplateCache));
    }
    TemplateCache *c = S->templates;
    for (Template *t = c->buckets[h % BUCKETS]; t; t = t->next)
        if (t->hash == h && t->len == len && memcmp(t->text, text, len) == 0) {
            t->pins++;
            return t;
        }

    w->main = S->arena;  // everything below goes into the template's own arena
    S->arena = NULL;
    w->parsing = true;
    char *copy = arena_alloc(S, len + 1);
    memcpy(copy, text, len);
    copy[len] = '\0';
    tokenize(S, w, copy, len);
    trim(S, w);
    Build B;
    memset(&B, 0, sizeof(B));
    B.S = S;
    B.toks = w->toks;
    B.ntoks = w->ntoks;
    B.exprs = arena_alloc(S, sizeof(Expr *) * (size_t)(2 * w->ntoks + 1));
    int stop;
    Node *body = parse_body(&B, NULL, &stop);

    Template *t = arena_alloc(S, sizeof(Template));
    memset(t, 0, sizeof(*t));
    t->hash = h;
    t->text = copy;
    t->len = len;
    t->body = body;
    bool lambda;
    t->names = resolve_template(S, B.exprs, B.nexprs, &t->nnames, &lambda);
    t->builtin = arena_alloc(S, (size_t)t->nnames + 1);
    t->loop = -1;
    for (int i = 0; i < t->nnames; ++i) {
        t->builtin[i] = -1;
        for (int k = 0; k < TEMPLATE_BUILTINS; ++k)
            if (strcmp(t->names[i], builtin_names[k]) == 0) t->builtin[i] = (signed char)k;
        if (strcmp(t->names[i], "loop") == 0) t->loop = i;
    }
    t->kept = lambda;
    t->arena = w->own = S->arena;
    S->arena = w->main;
    w->parsing = false;
    t->size = arena_size(t->arena);
    memory_charge(S, t->size);
    w->own = NULL;
    t->pins = 1;
    cache_template(S, c, t);
    return t;
}

void free_templates(SabfState *S) {
    TemplateCache *c = S->templates;
    for (int i = 0; c && i < BUCKETS; ++i)
        for (Template *t = c->buckets[i], *next; t; t = next) {
            next = t->next;
            arena_release(t->arena);
        }
    S->templates = NULL;
}

// ---- rendering ----

typedef struct {
    SabfState *S;
    Template  *t;
    ObjEnv    *env;
    Work      *w;
} Run;

static void emit(Run *R, const char *s, size_t n) {
    if (n == 0) return;  // w->out may still be NULL, and memcpy(NULL, s, 0) is undefined
    Work *w = R->w;
    if (n > w->out_cap - w->len) {
        size_t cap = w->out_cap ? w->out_cap : 1024;
        while (cap - w->len < n) cap *= 2;
        SabfState *S = R->S;
        if (S->memory_limit && cap > S->memory_limit)
            sabf_raise(S, ERR_MEMORY, S->line, "Out of memory: the template's output exceeded the %zu byte limit",
                       S->memory_limit);
        char *out = realloc(w->out, cap);
        if (!out) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
        w->out = out;
        w->out_cap = cap;
    }
    memcpy(w->out + w->len, s, n);
    w->len += n;
}

static const char *const loop_names[] = {"index", "index0", "revindex", "revindex0", "first", "last", "length"};

static Value loop_value(SabfState *S, int i, int count) {
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * 7, VAL_NAMESPACE);
    ns->name = "loop";
    ns->count = 7;
    ns->names = (const char **)loop_names;
    ns->extra = 0;
    ns->values[0] = make_int(i + 1);
    ns->values[1] = make_int(i);
    ns->values[2] = make_int(count - i);
    ns->values[3] = make_int(count - i - 1);
    ns->values[4] = make_bool(i == 0);
    ns->values[5] = make_bool(i == count - 1);
    ns->values[6] = make_int(count);
    Value v;
    v.type = VAL_NAMESPACE;
    v.as.obj = &ns->obj;
    return v;
}

static void run_nodes(Run *R, Node *n) {
    SabfState *S = R->S;
    for (; n; n = n->next) {
        switch (n->kind) {
            case N_TEXT:
                emit(R, n->as.text.s, n->as.text.n);
                break;
            case N_EMIT: {
                Value v = eval_expr(S, n->as.expr);
                if (v.type == VAL_STRING) {
                    emit(R, AS_STRING(v)->chars, AS_STRING(v)->len);
                } else {
                    push(S, v);
                    scratch_reset(S);
                    format_value(S, v, false);
                    pop(S, 1);
                    emit(R, S->scratch, S->scratch_len);
                }
                break;
            }
            case N_IF: {
                Node *chosen = n->as.if_.otherwise;
                for (int i = 0; i < n->as.if_.count; ++i)
                    if (is_truthy(eval_expr(S, n->as.if_.conds[i]))) {
                        chosen = n->as.if_.blocks[i];
                        break;
                    }
                run_nodes(R, chosen);
                break;
            }
            case N_SET: {
                push(S, eval_expr(S, n->as.set.value));
                assign_target(S, n->as.set.target, S->stack[S->sp - 1], LINE_BASE + n->line);
                pop(S, 1);
                break;
            }
            case N_FOR: {
                int base = S->sp;
                push(S, eval_expr(S, n->as.for_.iterable));
                S->stack[base] = iterable_to_list(S, S->stack[base], LINE_BASE + n->line);
                ObjList *items = AS_LIST(S->stack[base]);
                int loop = R->t->loop;
                push(S, loop >= 0 ? R->env->slots[loop] : make_nil());  // the outer loop's, put back after
                int count = items->count;
                if (count == 0) run_nodes(R, n->as.for_.otherwise);
                for (int i = 0; i < count && i < items->count; ++i) {
                    if (loop >= 0) R->env->slots[loop] = loop_value(S, i, count);
                    push(S, items->items[i]);
                    assign_target(S, n->as.for_.target, S->stack[S->sp - 1], LINE_BASE + n->line);
                    pop(S, 1);
                    run_nodes(R, n->as.for_.body);
                }
                if (loop >= 0) R->env->slots[loop] = S->stack[base + 1];
                S->sp = base;
                break;
            }
        }
    }
}

// Renders text (rooted by the caller) with vars (nil or a dict, rooted). `name` names the template in errors.
static Value render(SabfState *S, const char *fname, const char *text, size_t len, Value vars, const char *name,
                    int line) {
    if (vars.type != VAL_NIL && vars.type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "%s() vars must be a dict, not %s", fname, value_type_to_string(vars.type));
    ObjDict *d = vars.type == VAL_DICT ? AS_DICT(vars) : NULL;
    for (int i = 0; d && i < d->used; ++i)
        if (d->entries[i].key.type != VAL_UNDEF && d->entries[i].key.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s() vars keys must be strings, not %s", fname,
                       value_type_to_string(d->entries[i].key.type));

    Work *w = calloc(1, sizeof(Work));
    if (!w) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    int sp = S->sp, frames = S->frame_count;
    Template *volatile t = NULL;
    jmp_buf on_error, *outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        if (w->parsing) {  // the template's arena is S->arena
            w->own = S->arena;
            S->arena = w->main;
        }
        arena_release(w->own);
        if (t) template_done(S, t);
        free(w->toks);
        free(w->out);
        free(w);
        S->sp = sp;
        S->frame_count = frames;
        if (!S->exiting && S->err_line >= LINE_BASE) {
            char msg[ERROR_MAX];
            snprintf(msg, sizeof(msg), "%.200s line %d: %.800s", name, S->err_line - LINE_BASE, S->err_message);
            memcpy(S->err_message, msg, sizeof(msg));
            S->err_line = line;
        }
        sabf_rethrow(S);
    }

    t = find_template(S, w, text, len);
    free(w->toks);
    w->toks = NULL;
    if (S->frame_count == FRAMES_MAX) sabf_raise(S, ERR_RECURSION, line, "Maximum recursion depth exceeded");
    ObjEnv *env = new_env(S, t->nnames, NULL);
    S->frames[S->frame_count++] = env;  // a GC root from here on
    for (int i = 0; i < t->nnames; ++i) {
        env->slots[i].type = VAL_UNDEF;
        if (t->builtin[i] >= 0) env->slots[i] = S->template_builtins[t->builtin[i]];
    }
    for (int i = 0; d && i < d->used; ++i) {
        DictEntry *e = &d->entries[i];
        if (e->key.type != VAL_STRING) continue;
        ObjString *key = AS_STRING(e->key);
        for (int k = 0; k < t->nnames; ++k)
            if (strlen(t->names[k]) == key->len && memcmp(t->names[k], key->chars, key->len) == 0)
                env->slots[k] = e->value;
    }
    Run R = {S, t, env, w};
    run_nodes(&R, t->body);
    Value out = make_string(S, w->out ? w->out : "", w->len);
    S->frame_count = frames;
    S->error_jmp = outer;
    template_done(S, t);
    free(w->out);
    free(w);
    return out;
}

static const char *const render_params[] = {NULL, "vars"};

// template.render(text, vars=nil)
static Value template_render(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "template.render", argc, 1, 2, line);
    if (args[0].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "template.render() takes the template's text, not %s",
                   value_type_to_string(args[0].type));
    ObjString *text = AS_STRING(args[0]);
    return render(S, "template.render", text->chars, text->len, argc > 1 ? args[1] : make_nil(), "template", line);
}

// template.file(path, vars=nil): the file read as text (bad UTF-8 replaced, as fs.read does)
static Value template_file(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "template.file", argc, 1, 2, line);
    const char *path = fs_path_arg(S, "template.file", args[0], line);
    size_t used;
    ObjString *buf = fs_read_file(S, path, &used, line);
    S->stack[S->sp - 1] = make_string(S, buf->chars, used);
    ObjString *text = AS_STRING(S->stack[S->sp - 1]);
    Value out = render(S, "template.file", text->chars, text->len, argc > 1 ? args[1] : make_nil(), path, line);
    pop(S, 1);
    return out;
}

void define_template(SabfState *S) {
    for (int i = 0; i < TEMPLATE_BUILTINS; ++i)
        S->template_builtins[i] = S->globals[global_slot(S, builtin_names[i], strlen(builtin_names[i]))];
    static const BuiltinSpec specs[] = {
        {"render", template_render, render_params, 2, false},
        {"file", template_file, render_params, 2, false},
    };
    define_namespace(S, "template", specs, 2, NULL, 0);
}
