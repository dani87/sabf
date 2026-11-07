// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#ifndef LEXER_H
#define LEXER_H

#include "lang.h"

#define INDENT_MAX 100

typedef enum {
    TOK_EOF, TOK_NEWLINE, TOK_INDENT, TOK_DEDENT,
    TOK_IDENTIFIER, TOK_INT, TOK_FLOAT, TOK_STRING, TOK_BYTES, TOK_FSTRING,
    TOK_LPAREN, TOK_RPAREN, TOK_LBRACKET, TOK_RBRACKET, TOK_LBRACE, TOK_RBRACE, TOK_COMMA, TOK_DOT, TOK_COLON, TOK_ASSIGN,
    TOK_PLUS, TOK_MINUS, TOK_STAR, TOK_SLASH, TOK_FLOORDIV, TOK_PERCENT, TOK_POW,
    TOK_AMPERSAND, TOK_PIPE, TOK_CARET, TOK_BITNOT, TOK_SHL, TOK_SHR,
    TOK_EQEQ, TOK_NEQ, TOK_LT, TOK_GT, TOK_LE, TOK_GE,
    TOK_AUGASSIGN,  // += -= *= /= //= %= **= &= |= ^= <<= >>= (the text says which)
    TOK_AND, TOK_OR, TOK_NOT, TOK_IN, TOK_NIL, TOK_TRUE, TOK_FALSE,
    TOK_DEF, TOK_RETURN, TOK_IF, TOK_ELIF, TOK_ELSE, TOK_WHILE, TOK_FOR,
    TOK_BREAK, TOK_CONTINUE, TOK_PASS, TOK_GLOBAL, TOK_NONLOCAL,
    TOK_TRY, TOK_EXCEPT, TOK_FINALLY, TOK_RAISE, TOK_AS, TOK_DEL, TOK_LAMBDA, TOK_IMPORT, TOK_FROM,
    TOK_RESERVED    // keyword set aside for later (with, import, ...)
} TokenType;

// start/length point into the source. For TOK_STRING, TOK_BYTES and TOK_FSTRING they cover
// the contents between the quotes, escapes still encoded.
typedef struct {
    TokenType   type;
    const char *start;
    int         length;
    int         line;
    bool        raw;     // r"..." : backslashes are kept
    bool        triple;  // """...""" or '''...'''
    char        quote;   // ' or "
} Token;

typedef struct {
    SabfState  *S;
    const char *p;
    int         line;
    int         indents[INDENT_MAX];  // indentation widths of the open blocks; [0] is 0
    int         indent_top;
    int         pending_dedents;
    int         paren_depth;          // newlines inside (), [], {} don't end a statement
    char        paren_chars[DEPTH_MAX];  // open brackets and their lines, for "never closed" errors
    int         paren_lines[DEPTH_MAX];
    bool        at_line_start;
    bool        line_has_tokens;      // emit NEWLINE at EOF if the last line didn't end with one
    bool        field;                // lexing an f-string field: newlines are whitespace
} Lexer;

// One {...} field of an f-string. The pointers are into the source.
typedef struct {
    const char *expr, *expr_end;  // the expression, including a trailing `=` for {x=}
    char        conversion;       // 'r', 's' or 0
    const char *spec, *spec_end;  // the format spec after ':', or both NULL
    const char *end;              // just past the closing '}'
    int         line;             // the line the field starts on
} FField;

void  lexer_init(Lexer *L, SabfState *S, const char *source);
Token lexer_next(Lexer *L);

// Scans the f-string field whose '{' is just before L->p, for a string quoted with `quote`.
// Leaves L->p and L->line after the closing '}'.
void  lex_fstring_field(Lexer *L, char quote, bool triple, FField *out);

#endif // LEXER_H
