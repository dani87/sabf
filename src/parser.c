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

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "lexer.h"

typedef struct {
    SabfState *S;
    Lexer      lexer;
    Token      current;
    Token      next;   // one token of lookahead, for "not in"
    int        depth;
} Parser;

static Expr *parse_expression(Parser *P);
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
        default:          snprintf(buf, size, "'%.*s'", tok.length > 20 ? 20 : tok.length, tok.start);
    }
}

static void SABF_NORETURN unexpected(Parser *P, const char *expected) {
    char found[32];
    describe(P->current, found, sizeof(found));
    if (expected)
        sabf_raise(P->S, P->current.line, "Expected %s but found %s", expected, found);
    sabf_raise(P->S, P->current.line, "Unexpected %s", found);
}

static void expect(Parser *P, TokenType type, const char *what) {
    if (!check(P, type)) unexpected(P, what);
    advance(P);
}

static void enter(Parser *P) {
    if (++P->depth > DEPTH_MAX)
        sabf_raise(P->S, P->current.line, "Expression nested too deeply");
}

static Expr *new_expr(Parser *P, ExprKind kind, int line) {
    Expr *e = arena_alloc(P->S, sizeof(Expr));
    memset(e, 0, sizeof(*e));
    e->kind = kind;
    e->line = line;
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

// Decodes escapes in a string/bytes token into a NUL-terminated arena buffer.
static Expr *parse_quoted(Parser *P, ExprKind kind) {
    Token tok = P->current;
    char *buf = arena_alloc(P->S, tok.length + 1);  // escapes only shrink the literal
    size_t len = 0;
    for (const char *p = tok.start; p < tok.start + tok.length; p++) {
        if (*p == '\\') {
            p++;
            switch (*p) {
                case 'n':  buf[len++] = '\n'; break;
                case 't':  buf[len++] = '\t'; break;
                case '"':  buf[len++] = '"';  break;
                case '\\': buf[len++] = '\\'; break;
                default:   buf[len++] = *p;   break;
            }
        } else {
            buf[len++] = *p;
        }
    }
    buf[len] = '\0';

    Expr *e = new_expr(P, kind, tok.line);
    e->as.str.chars = buf;
    e->as.str.len = len;
    advance(P);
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
static Expr *parse_number(Parser *P, bool negative) {
    Token tok = P->current;
    Expr *e;
    if (tok.type == TOK_FLOAT) {
        e = new_expr(P, EXPR_FLOAT, tok.line);
        e->as.f = strtod(copy_text(P, tok.start, tok.length), NULL);
        if (negative) e->as.f = -e->as.f;
        advance(P);
        return e;
    }

    int base = 10, i = 0;
    if (tok.length > 1 && tok.start[0] == '0') {
        switch (tok.start[1]) {
            case 'x': case 'X': base = 16; i = 2; break;
            case 'o': case 'O': base = 8;  i = 2; break;
            case 'b': case 'B': base = 2;  i = 2; break;
            default:
                sabf_raise(P->S, tok.line,
                           "Leading zeros are not allowed in numbers; use 0o for octal (0o755)");
        }
        if (i == tok.length) sabf_raise(P->S, tok.line, "Invalid number '%.*s'", tok.length, tok.start);
    }

    // Accumulate the magnitude; it may reach 2^63 only when negated.
    uint64_t limit = negative ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX;
    uint64_t value = 0;
    for (; i < tok.length; ++i) {
        int d = digit_value(tok.start[i]);
        if (d >= base) sabf_raise(P->S, tok.line, "Invalid number '%.*s'", tok.length, tok.start);
        if (value > (limit - d) / base) sabf_raise(P->S, tok.line, "Integer overflow");
        value = value * base + d;
    }

    e = new_expr(P, EXPR_INT, tok.line);
    if (negative)
        e->as.i = value == (uint64_t)INT64_MAX + 1 ? INT64_MIN : -(int64_t)value;
    else
        e->as.i = (int64_t)value;
    advance(P);
    return e;
}

// Parses "(arg, ...)" after the opening parenthesis has been checked. Returns the argument
// count and stores the array in *out.
static int parse_args(Parser *P, Expr ***out) {
    expect(P, TOK_LPAREN, "'('");
    Vec args = {0};
    while (!check(P, TOK_RPAREN)) {
        vec_push(P, &args, parse_expression(P));
        if (!match(P, TOK_COMMA)) break;
    }
    expect(P, TOK_RPAREN, "')'");
    *out = (Expr **)args.items;
    return args.count;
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
            e = new_expr(P, EXPR_VAR, tok.line);
            e->as.var.name = copy_text(P, tok.start, tok.length);
            e->as.var.slot = global_slot(P->S, tok.start, tok.length);
            advance(P);
            return e;
        case TOK_LPAREN:
            advance(P);
            e = parse_expression(P);
            expect(P, TOK_RPAREN, "')'");
            return e;
        case TOK_LBRACKET: {
            advance(P);
            Vec items = {0};
            while (!check(P, TOK_RBRACKET)) {
                vec_push(P, &items, parse_expression(P));
                if (!match(P, TOK_COMMA)) break;
            }
            expect(P, TOK_RBRACKET, "']'");
            e = new_expr(P, EXPR_LIST, tok.line);
            e->as.list.items = (Expr **)items.items;
            e->as.list.count = items.count;
            return e;
        }
        case TOK_RESERVED:
            sabf_raise(P->S, tok.line, "'%.*s' is not supported yet", tok.length, tok.start);
        default:
            unexpected(P, NULL);
    }
}

static Expr *parse_postfix(Parser *P, Expr *left) {
    for (;;) {
        int line = P->current.line;
        if (match(P, TOK_LBRACKET)) {
            Expr *first = NULL;
            if (!check(P, TOK_COLON)) first = parse_expression(P);
            if (match(P, TOK_COLON)) {
                Expr *e = new_expr(P, EXPR_SLICE, line);
                e->as.slice.object = left;
                e->as.slice.start = first;
                if (!check(P, TOK_RBRACKET)) e->as.slice.end = parse_expression(P);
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
            if (!check(P, TOK_IDENTIFIER)) unexpected(P, "method name after '.'");
            Expr *e = new_expr(P, EXPR_METHOD, P->current.line);
            e->as.method.object = left;
            e->as.method.name = copy_text(P, P->current.start, P->current.length);
            advance(P);
            e->as.method.argc = parse_args(P, &e->as.method.args);
            left = e;
        } else if (check(P, TOK_LPAREN)) {
            Expr *e = new_expr(P, EXPR_CALL, line);
            e->as.call.callee = left;
            e->as.call.argc = parse_args(P, &e->as.call.args);
            left = e;
        } else {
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
    return binary(P, EXPR_BINARY, TOK_POW, line, base, parse_unary(P));  // right-assoc: 2**3**2 = 2**9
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
    for (;;) {
        int op = P->current.type, line = P->current.line;
        const TokenType *t = ops;
        while (*t != TOK_EOF && *t != (TokenType)op) t++;
        if (*t == TOK_EOF) return left;
        advance(P);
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
    while (check(P, TOK_AND)) {
        int line = P->current.line;
        advance(P);
        left = binary(P, EXPR_LOGICAL, TOK_AND, line, left, parse_not(P));
    }
    return left;
}

static Expr *parse_or(Parser *P) {
    Expr *left = parse_and(P);
    while (check(P, TOK_OR)) {
        int line = P->current.line;
        advance(P);
        left = binary(P, EXPR_LOGICAL, TOK_OR, line, left, parse_and(P));
    }
    return left;
}

static Expr *parse_expression(Parser *P) {
    enter(P);
    Expr *e = parse_or(P);
    P->depth--;
    return e;
}

static Stmt *parse_statement(Parser *P) {
    if (check(P, TOK_INDENT)) sabf_raise(P->S, P->current.line, "Unexpected indent");

    Stmt *s = arena_alloc(P->S, sizeof(Stmt));
    memset(s, 0, sizeof(*s));
    s->line = P->current.line;

    Expr *expr = parse_expression(P);
    if (match(P, TOK_ASSIGN)) {
        if (expr->kind != EXPR_VAR && expr->kind != EXPR_INDEX)
            sabf_raise(P->S, s->line, "Cannot assign to this expression");
        s->kind = STMT_ASSIGN;
        s->target = expr;
        s->value = parse_expression(P);
    } else {
        s->kind = STMT_EXPR;
        s->value = expr;
    }

    if (!check(P, TOK_NEWLINE) && !check(P, TOK_EOF)) unexpected(P, "end of line");
    match(P, TOK_NEWLINE);
    return s;
}

Program *parse_program(SabfState *S, const char *source) {
    Parser P;
    memset(&P, 0, sizeof(P));
    P.S = S;
    lexer_init(&P.lexer, S, source);
    advance(&P);  // fill P.next
    advance(&P);  // ... and P.current

    Vec stmts = {0};
    while (!check(&P, TOK_EOF)) vec_push(&P, &stmts, parse_statement(&P));

    Program *program = arena_alloc(S, sizeof(Program));
    program->stmts = (Stmt **)stmts.items;
    program->count = stmts.count;
    return program;
}
