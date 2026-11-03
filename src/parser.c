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
    int        loop_depth;      // for "'break' outside loop"
    int        function_depth;  // for "'return' outside function"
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
                sabf_raise(P->S, ERR_SYNTAX, tok.line,
                           "Leading zeros are not allowed in numbers; use 0o for octal (0o755)");
        }
        if (i == tok.length) sabf_raise(P->S, ERR_SYNTAX, tok.line, "Invalid number '%.*s'", tok.length, tok.start);
    }

    // Accumulate the magnitude; it may reach 2^63 only when negated.
    uint64_t limit = negative ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX;
    uint64_t value = 0;
    for (; i < tok.length; ++i) {
        int d = digit_value(tok.start[i]);
        if (d >= base) sabf_raise(P->S, ERR_SYNTAX, tok.line, "Invalid number '%.*s'", tok.length, tok.start);
        if (value > (limit - d) / base) sabf_raise(P->S, ERR_SYNTAX, tok.line, "Integer overflow");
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

// Python would make a tuple here. SABF has none yet, and a list in its place would behave
// differently once tuples arrive, so only unpacking (a, b = b, a) accepts bare commas.
static void SABF_NORETURN no_tuples(Parser *P) {
    sabf_raise(P->S, ERR_SYNTAX, P->current.line, "Tuples aren't supported yet; use a list, like [a, b]");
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
            e = new_expr(P, EXPR_VAR, tok.line);  // resolve.c decides global or local
            e->as.var.name = copy_text(P, tok.start, tok.length);
            advance(P);
            return e;
        case TOK_LPAREN:
            advance(P);
            if (check(P, TOK_RPAREN)) no_tuples(P);
            e = parse_expression(P);
            if (check(P, TOK_COMMA)) no_tuples(P);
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
        case TOK_LBRACE: {
            advance(P);
            Vec keys = {0}, values = {0};
            while (!check(P, TOK_RBRACE)) {
                vec_push(P, &keys, parse_expression(P));
                expect(P, TOK_COLON, "':' after dict key");
                vec_push(P, &values, parse_expression(P));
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
            if (!check(P, TOK_IDENTIFIER)) unexpected(P, "a name after '.'");
            int name_line = P->current.line;
            const char *name = copy_text(P, P->current.start, P->current.length);
            advance(P);
            Expr *e;
            if (check(P, TOK_LPAREN)) {  // x.name(args)
                e = new_expr(P, EXPR_METHOD, name_line);
                e->as.method.object = left;
                e->as.method.name = name;
                e->as.method.argc = parse_args(P, &e->as.method.args);
            } else {                     // x.name
                e = new_expr(P, EXPR_ATTR, name_line);
                e->as.attr.object = left;
                e->as.attr.name = name;
            }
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

static Stmt *new_stmt(Parser *P, StmtKind kind, int line) {
    Stmt *st = arena_alloc(P->S, sizeof(Stmt));
    memset(st, 0, sizeof(*st));
    st->kind = kind;
    st->line = line;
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
        if (check(P, TOK_ASSIGN) || check(P, TOK_IN) || check(P, TOK_NEWLINE) || check(P, TOK_EOF)) break;
        vec_push(P, &items, item(P));
    }
    Expr *e = new_expr(P, EXPR_LIST, first->line);
    e->as.list.items = (Expr **)items.items;
    e->as.list.count = items.count;
    return e;
}

// Assignment targets: a name, x[i], or a list of targets to unpack into (a, [b, c] = ...).
static void check_target(Parser *P, Expr *e, int line) {
    if (e->kind == EXPR_VAR || e->kind == EXPR_INDEX) return;
    if (e->kind != EXPR_LIST) sabf_raise(P->S, ERR_SYNTAX, line, "Cannot assign to this expression");
    for (int i = 0; i < e->as.list.count; ++i) check_target(P, e->as.list.items[i], line);
}

static Expr *parse_target(Parser *P) {
    return parse_postfix(P, parse_atom(P));  // stops before `in`, unlike parse_expression
}

// A statement that fits on one line: expression, assignment, pass, break, continue, return,
// global, nonlocal, del. Consumes the end of the line.
static Stmt *parse_simple_statement(Parser *P) {
    int line = P->current.line;
    Stmt *st;

    switch (P->current.type) {
        case TOK_PASS:
            advance(P);
            st = new_stmt(P, STMT_PASS, line);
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
            if (!check(P, TOK_NEWLINE) && !check(P, TOK_EOF)) st->as.expr = parse_expression(P);
            if (check(P, TOK_COMMA)) no_tuples(P);
            break;
        case TOK_DEL: {
            advance(P);
            st = new_stmt(P, STMT_DEL, line);
            Expr *targets = parse_expression_list(P, parse_expression(P), parse_expression);
            if (targets->kind == EXPR_LIST) {  // del a, b  (or del [a, b])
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
                if (expr->kind != EXPR_VAR && expr->kind != EXPR_INDEX)
                    sabf_raise(P->S, ERR_SYNTAX, line, "Cannot assign to this expression");
                st = new_stmt(P, STMT_AUGASSIGN, line);
                st->as.assign.op = augmented_op(P->current);
                advance(P);
                st->as.assign.target = expr;
                st->as.assign.value = parse_expression(P);
            } else if (check(P, TOK_ASSIGN)) {
                check_target(P, expr, line);
                st = new_stmt(P, STMT_ASSIGN, line);
                advance(P);
                st->as.assign.target = expr;
                Expr *value = parse_expression(P);
                // a, b = b, a: the values form a list that is unpacked straight away
                if (check(P, TOK_COMMA) && expr->kind != EXPR_LIST) no_tuples(P);
                st->as.assign.value = parse_expression_list(P, value, parse_expression);
            } else {
                if (expr != first) no_tuples(P);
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

static Stmt *parse_while(Parser *P) {
    Stmt *st = new_stmt(P, STMT_WHILE, P->current.line);
    advance(P);
    st->as.while_.cond = parse_expression(P);
    P->loop_depth++;
    st->as.while_.body = parse_block(P);
    P->loop_depth--;
    return st;
}

static Stmt *parse_for(Parser *P) {
    Stmt *st = new_stmt(P, STMT_FOR, P->current.line);
    advance(P);
    st->as.for_.target = parse_expression_list(P, parse_target(P), parse_target);
    check_target(P, st->as.for_.target, st->line);
    expect(P, TOK_IN, "'in'");
    st->as.for_.iterable = parse_expression(P);
    P->loop_depth++;
    st->as.for_.body = parse_block(P);
    P->loop_depth--;
    return st;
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
    Vec params = {0}, defaults = {0};
    while (!check(P, TOK_RPAREN)) {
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
    expect(P, TOK_RPAREN, "')'");

    decl->params = (const char **)params.items;
    decl->param_count = params.count;
    decl->required = params.count - defaults.count;
    decl->defaults = (Expr **)defaults.items;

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
    program->body.stmts = (Stmt **)stmts.items;
    program->body.count = stmts.count;
    return program;
}
