// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Unified diffs (fw.diff, fs.diff, fs.update under --dry-run): the longest common subsequence of the
// lines that differ, with 3 lines of context, written as Python's difflib does. A last line without a
// line break gets diff's "\ No newline at end of file".

#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lang.h"

typedef struct {
    const char *p;
    int         n;  // with its '\n', if it has one
} Line;

typedef struct {
    char op;     // ' ', '-' or '+'
    int  ai, bi; // the line in a and b this is, or comes before
} Op;

static int split_lines(const char *text, size_t len, Line *lines) {
    int n = 0;
    for (size_t i = 0, start = 0; i < len; ++i)
        if (text[i] == '\n' || i + 1 == len) {
            if (lines) lines[n] = (Line){text + start, (int)(i - start + 1)};
            n++;
            start = i + 1;
        }
    return n;
}

static bool same_line(const Line *a, const Line *b) {
    return a->n == b->n && memcmp(a->p, b->p, (size_t)a->n) == 0;
}

static const char *diff_range(char *buf, int start, int len) {
    if (len == 1) snprintf(buf, 32, "%d", start + 1);
    else snprintf(buf, 32, "%d,%d", len ? start + 1 : start, len);
    return buf;
}

typedef struct {
    Line *A, *B;
    Op   *ops;
    int  *L;
} Mem;

static void free_mem(Mem *m) {
    free(m->A);
    free(m->B);
    free(m->ops);
    free(m->L);
}

static void *get(SabfState *S, Mem *m, size_t size) {
    void *p = malloc(size ? size : 1);
    if (!p) {
        free_mem(m);
        sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    }
    return p;
}

static int compare(SabfState *S, Mem *m, const char *a, size_t alen, const char *b, size_t blen, int *na, int *nb) {
    *na = split_lines(a, alen, NULL);
    *nb = split_lines(b, blen, NULL);
    m->A = get(S, m, sizeof(Line) * (size_t)*na);
    m->B = get(S, m, sizeof(Line) * (size_t)*nb);
    split_lines(a, alen, m->A);
    split_lines(b, blen, m->B);
    const Line *A = m->A, *B = m->B;
    int pre = 0, suf = 0;
    while (pre < *na && pre < *nb && same_line(&A[pre], &B[pre])) pre++;
    while (suf < *na - pre && suf < *nb - pre && same_line(&A[*na - 1 - suf], &B[*nb - 1 - suf])) suf++;
    int n = *na - pre - suf, k = *nb - pre - suf;
    if (n == 0 && k == 0) return 0;
    m->ops = get(S, m, sizeof(Op) * (size_t)(*na + *nb + 1));
    Op *ops = m->ops;
    int nops = 0;
    for (int i = 0; i < pre; ++i) ops[nops++] = (Op){' ', i, i};
    if ((double)(n + 1) * (k + 1) <= 4e6) {  // the longest common subsequence of the middle
        m->L = get(S, m, sizeof(int) * (size_t)(n + 1) * (size_t)(k + 1));
        int *L = m->L;
#define AT(i, j) L[(size_t)(i) * (size_t)(k + 1) + (size_t)(j)]
        for (int i = n; i >= 0; --i)
            for (int j = k; j >= 0; --j)
                AT(i, j) = i == n || j == k ? 0
                         : same_line(&A[pre + i], &B[pre + j]) ? AT(i + 1, j + 1) + 1
                         : AT(i + 1, j) > AT(i, j + 1) ? AT(i + 1, j) : AT(i, j + 1);
        int i = 0, j = 0;
        while (i < n || j < k) {
            if (i < n && j < k && same_line(&A[pre + i], &B[pre + j])) ops[nops++] = (Op){' ', pre + i++, pre + j++};
            else if (i < n && (j == k || AT(i + 1, j) >= AT(i, j + 1))) ops[nops++] = (Op){'-', pre + i++, pre + j};
            else ops[nops++] = (Op){'+', pre + i, pre + j++};
        }
#undef AT
    } else {  // too large to compare line by line: all of the middle changed
        for (int i = 0; i < n; ++i) ops[nops++] = (Op){'-', pre + i, pre};
        for (int j = 0; j < k; ++j) ops[nops++] = (Op){'+', pre + n, pre + j};
    }
    for (int i = 0; i < suf; ++i) ops[nops++] = (Op){' ', *na - suf + i, *nb - suf + i};
    return nops;
}

// The diff text goes to a buffer of its own first, so nothing can raise while the work memory is held
typedef struct {
    char  *p;
    size_t len, cap;
    bool   failed;
} Text;

static void add(Text *t, const char *s, size_t n) {
    if (t->failed) return;
    if (n > t->cap - t->len) {
        size_t cap = t->cap ? t->cap : 4096;
        while (cap - t->len < n) cap *= 2;
        char *p = realloc(t->p, cap);
        if (!p) {
            t->failed = true;
            return;
        }
        t->p = p;
        t->cap = cap;
    }
    memcpy(t->p + t->len, s, n);
    t->len += n;
}

static void put(Text *t, const char *s) {
    add(t, s, strlen(s));
}

static void write_diff(Text *t, const Mem *m, int nops, const char *from, const char *to) {
    const Op *ops = m->ops;
    put(t, "--- ");
    put(t, from);
    put(t, "\n+++ ");
    put(t, to);
    put(t, "\n");
    for (int i = 0; i < nops;) {
        if (ops[i].op == ' ') {
            i++;
            continue;
        }
        int start = i > 3 ? i - 3 : 0, last = i;
        for (int j = i; j < nops; ++j) {
            if (ops[j].op != ' ') last = j;
            else if (j - last > 6) break;
        }
        int stop = last + 4 < nops ? last + 4 : nops, ca = 0, cb = 0;
        for (int k = start; k < stop; ++k) {
            ca += ops[k].op != '+';
            cb += ops[k].op != '-';
        }
        char r1[32], r2[32], head[80];
        snprintf(head, sizeof(head), "@@ -%s +%s @@\n", diff_range(r1, ops[start].ai, ca), diff_range(r2, ops[start].bi, cb));
        put(t, head);
        for (int k = start; k < stop; ++k) {
            const Line *l = ops[k].op == '+' ? &m->B[ops[k].bi] : &m->A[ops[k].ai];
            add(t, &ops[k].op, 1);
            add(t, l->p, (size_t)l->n);
            if (l->p[l->n - 1] != '\n') put(t, "\n\\ No newline at end of file\n");
        }
        i = stop;
    }
}

// Moves the text into the scratch buffer, which can raise (the memory limit)
static void to_scratch(SabfState *S, char *text, size_t len) {
    jmp_buf on_error, *outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        free(text);
        sabf_rethrow(S);
    }
    scratch_append(S, text, len);
    S->error_jmp = outer;
    free(text);
}

void unified_diff(SabfState *S, const char *from, const char *to, const char *a, size_t alen, const char *b,
                  size_t blen) {
    Mem m;
    memset(&m, 0, sizeof(m));
    int na, nb, nops = compare(S, &m, a, alen, b, blen, &na, &nb);
    Text t = {NULL, 0, 0, false};
    if (nops) write_diff(&t, &m, nops, from, to);
    free_mem(&m);
    if (t.failed) {
        free(t.p);
        sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    }
    if (t.p) to_scratch(S, t.p, t.len);
}
