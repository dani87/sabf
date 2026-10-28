// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "lexer.h"

char *src;
static int line = 1;  // Global line counter

static int is_ident_char(char c) {
    return isalnum((unsigned char)c) || c == '_';
}

// Lex a "..." literal starting at the opening quote into a heap buffer (tok->str / tok->str_len).
static void lex_quoted(Token *tok) {
    src++;  // skip opening "
    size_t cap = 0;
    while (src[cap] && src[cap] != '"') {
        if (src[cap] == '\\' && src[cap + 1]) cap++;
        cap++;
    }
    if (src[cap] != '"') {
        fprintf(stderr, "Unterminated string literal on line %d\n", line);
        exit(1);
    }

    char *buf = malloc(cap + 1);  // escapes only shrink the literal
    size_t len = 0;
    while (*src != '"') {
        if (*src == '\\') {
            src++;
            switch (*src) {
              case 'n':  buf[len++] = '\n'; break;
              case 't':  buf[len++] = '\t'; break;
              case '"':  buf[len++] = '"';  break;
              case '\\': buf[len++] = '\\'; break;
              default:   buf[len++] = *src; break;
            }
            src++;
        } else {
            if (*src == '\n') line++;
            buf[len++] = *src++;
        }
    }
    src++;  // skip closing "
    buf[len] = '\0';
    tok->str = buf;
    tok->str_len = len;
    tok->line = line;
}

Token next_token() {
    while (*src == ' ' || *src == '\t') src++;

    // Skip comments
    if (*src == '#') {
        while (*src && *src != '\n') src++;
        return next_token(); // Resume after comment
    }

    Token tok = { .type = TOK_EOF, .line = line };
    if (*src == '\0') return tok;

    if (strncmp(src, "def", 3) == 0 && !is_ident_char(src[3])) {
        tok.type = TOK_DEF; strcpy(tok.text, "def"); src += 3; return tok;
    }
    if (strncmp(src, "if", 2) == 0 && !is_ident_char(src[2])) {
        tok.type = TOK_IF; strcpy(tok.text, "if"); src += 2; return tok;
    }
    if (strncmp(src, "print", 5) == 0 && !is_ident_char(src[5])) {
        tok.type = TOK_PRINT; strcpy(tok.text, "print"); src += 5; return tok;
    }

    if (strncmp(src, "len", 3) == 0 && !is_ident_char(src[3])) {
        tok.type = TOK_LEN;
        strcpy(tok.text, "len");
        src += 3;
        return tok;
    }

    if (*src == 'b' && *(src + 1) == '"') {
        tok.type = TOK_BYTES;
        src++;  // skip b
        lex_quoted(&tok);
        return tok;
    }

    if (*src == '"') {
        tok.type = TOK_STRING;
        lex_quoted(&tok);
        return tok;
    }

    if (isdigit(*src)) {
        tok.type = TOK_NUMBER;
        char *start = src;
        while (isdigit(*src)) src++;
        if (*src == '.') {
            src++; // consume dot
            while (isdigit(*src)) src++;
        }
        int len = src - start;
        if (len >= MAX_TOK_LEN) {
            fprintf(stderr, "Number literal too long on line %d\n", line);
            exit(1);
        }
        strncpy(tok.text, start, len);
        tok.text[len] = '\0';
        return tok;
    }

    if (*src == '+') { tok.type = TOK_PLUS; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '-') { tok.type = TOK_MINUS; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '*' && *(src + 1) == '*') { tok.type = TOK_POW; tok.text[0] = *src++; tok.text[1] = *src++; tok.text[2] = '\0'; return tok; }
    if (*src == '*') { tok.type = TOK_STAR; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '/' && *(src + 1) == '/') { tok.type = TOK_FLOORDIV; tok.text[0] = *src++; tok.text[1] = *src++; tok.text[2] = '\0'; return tok; }
    if (*src == '/') { tok.type = TOK_SLASH; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '%') { tok.type = TOK_PERCENT; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '&') { tok.type = TOK_AMPERSAND; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '|') { tok.type = TOK_PIPE; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '^') { tok.type = TOK_CARET; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '~') { tok.type = TOK_BITNOT; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '<' && *(src + 1) == '<') { tok.type = TOK_SHL; tok.text[0] = *src++; tok.text[1] = *src++; tok.text[2] = '\0'; return tok; }
    if (*src == '>' && *(src + 1) == '>') { tok.type = TOK_SHR; tok.text[0] = *src++; tok.text[1] = *src++; tok.text[2] = '\0'; return tok; }
    if (*src == '=' && *(src + 1) == '=') { tok.type = TOK_EQEQ; tok.text[0] = *src++; tok.text[1] = *src++; tok.text[2] = '\0'; return tok; }
    if (*src == '<' && *(src + 1) == '=') { tok.type = TOK_LE; tok.text[0] = *src++; tok.text[1] = *src++; tok.text[2] = '\0'; return tok; }
    if (*src == '>' && *(src + 1) == '=') { tok.type = TOK_GE; tok.text[0] = *src++; tok.text[1] = *src++; tok.text[2] = '\0'; return tok; }
    if (*src == '<') { tok.type = TOK_LT; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '>') { tok.type = TOK_GT; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '!' && *(src + 1) == '=') { tok.type = TOK_NEQ; tok.text[0] = *src++; tok.text[1] = *src++; tok.text[2] = '\0'; return tok; }
    if (*src == '(') { tok.type = TOK_LPAREN; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == ')') { tok.type = TOK_RPAREN; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == ':') { tok.type = TOK_COLON; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == '=') { tok.type = TOK_ASSIGN; tok.text[0] = *src++; tok.text[1] = '\0'; return tok; }
    if (*src == ',') {
        tok.type = TOK_COMMA;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '[') {
        tok.type = TOK_LBRACKET;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == ']') {
        tok.type = TOK_RBRACKET;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '.') {
        tok.type = TOK_DOT;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '\n') {
        tok.type = TOK_NEWLINE;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        line++;  // Increment line counter
        tok.line = line;
        return tok;
    }

    if (strncmp(src, "not in", 6) == 0 && !is_ident_char(src[6])) {
        tok.type = TOK_NOTIN;
        strcpy(tok.text, "not in");
        src += 6;
        return tok;
    }

    if (strncmp(src, "in", 2) == 0 && !is_ident_char(src[2])) {
        tok.type = TOK_IN;
        strcpy(tok.text, "in");
        src += 2;
        return tok;
    }

    if (strncmp(src, "nil", 3) == 0 && !is_ident_char(src[3])) {
        tok.type = TOK_NIL;
        strcpy(tok.text, "nil");
        src += 3;
        return tok;
    }

    if (isalpha(*src) || *src == '_') {
        tok.type = TOK_IDENTIFIER;
        char *start = src;
        while (is_ident_char(*src)) src++;
        if (src - start >= MAX_TOK_LEN) {
            fprintf(stderr, "Identifier too long on line %d\n", line);
            exit(1);
        }
        strncpy(tok.text, start, src - start);
        tok.text[src - start] = '\0';
        tok.line = line;
        return tok;
    }

    fprintf(stderr, "Unexpected character: %c\n", *src);
    exit(1);
}

void set_source(char *input) {
    src = input;
    line = 1;
}
