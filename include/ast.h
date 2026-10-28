// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Syntax tree produced by parser.c and executed by interp.c. All nodes live in the
// per-run arena (arena_alloc) and are freed together when sabf_run() returns.

#ifndef SABF_AST_H
#define SABF_AST_H

#include "lang.h"

typedef enum {
    EXPR_INT, EXPR_FLOAT, EXPR_STRING, EXPR_BYTES, EXPR_BOOL, EXPR_NIL,
    EXPR_LIST,      // [a, b, ...]
    EXPR_VAR,       // global variable, resolved to a slot
    EXPR_UNARY,     // - + ~ not
    EXPR_BINARY,    // arithmetic, bitwise and shift operators
    EXPR_COMPARE,   // a < b <= c ..., including in / not in (chained, as in Python)
    EXPR_LOGICAL,   // and / or (short-circuit)
    EXPR_INDEX,     // x[i]
    EXPR_SLICE,     // x[a:b], either bound optional
    EXPR_CALL,      // f(args)
    EXPR_METHOD     // x.name(args)
} ExprKind;

typedef struct Expr Expr;

struct Expr {
    ExprKind kind;
    int      line;
    union {
        int64_t i;
        double  f;
        struct { const char *chars; size_t len; } str;                   // STRING, BYTES (decoded)
        struct { Expr **items; int count; } list;
        struct { int slot; const char *name; } var;
        struct { int op; Expr *operand; } unary;                         // op is a TokenType
        struct { int op; Expr *left, *right; } binary;                   // BINARY, LOGICAL
        struct { int count; int *ops; Expr **operands; } compare;        // count operands, count-1 ops;
                                                                         // TOK_NOT means "not in"
        struct { Expr *object, *index; } index;
        struct { Expr *object, *start, *end; } slice;                    // start/end may be NULL
        struct { Expr *callee; Expr **args; int argc; } call;
        struct { Expr *object; const char *name; Expr **args; int argc; } method;
    } as;
};

typedef enum { STMT_EXPR, STMT_ASSIGN } StmtKind;

typedef struct {
    StmtKind kind;
    int      line;
    Expr    *target;  // STMT_ASSIGN: EXPR_VAR or EXPR_INDEX
    Expr    *value;
} Stmt;

typedef struct {
    Stmt **stmts;
    int    count;
} Program;

Program *parse_program(SabfState *S, const char *source);
void     exec_program(SabfState *S, Program *program);

#endif // SABF_AST_H
