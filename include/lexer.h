// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#ifndef LEXER_H
#define LEXER_H

#define MAX_TOK_LEN 64

typedef enum {
    TOK_EOF, TOK_DEF, TOK_IF, TOK_ELSE, TOK_RETURN,
    TOK_IDENTIFIER, TOK_NUMBER, TOK_STRING,
    TOK_LPAREN, TOK_RPAREN, TOK_COLON, TOK_NEWLINE, TOK_INDENT, TOK_DEDENT,
    TOK_ASSIGN, TOK_PRINT, TOK_PLUS,
    TOK_MINUS, TOK_STAR, TOK_SLASH, TOK_FLOORDIV, TOK_EQEQ, TOK_NEQ,
    TOK_LT, TOK_GT, TOK_LE, TOK_GE, TOK_PERCENT, TOK_POW, TOK_AMPERSAND, TOK_PIPE, TOK_CARET,
    TOK_BITNOT, TOK_SHL, TOK_SHR, TOK_IN, TOK_NOTIN, TOK_BYTES, TOK_LBRACKET, TOK_RBRACKET,
    TOK_COMMA, TOK_NIL, TOK_DOT, TOK_LEN
} TokenType;

typedef struct {
    TokenType type;
    char text[MAX_TOK_LEN];
    int line;
    char   *str;      // heap payload for TOK_STRING (NUL-terminated) and TOK_BYTES
    size_t  str_len;
} Token;

Token next_token();
void set_source(char *input);

#endif // LEXER_H
