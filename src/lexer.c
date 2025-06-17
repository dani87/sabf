#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "lexer.h"

char *src;

Token next_token() {
    while (*src == ' ' || *src == '\t') src++;

    // Skip comments
    if (*src == '#') {
        while (*src && *src != '\n') src++;
        return next_token(); // Resume after comment
    }

    Token tok = { TOK_EOF, "" };
    if (*src == '\0') return tok;

    if (strncmp(src, "def", 3) == 0 && !isalnum(src[3])) {
        tok.type = TOK_DEF; strcpy(tok.text, "def"); src += 3; return tok;
    }
    if (strncmp(src, "if", 2) == 0 && !isalnum(src[2])) {
        tok.type = TOK_IF; strcpy(tok.text, "if"); src += 2; return tok;
    }
    if (strncmp(src, "print", 5) == 0 && !isalnum(src[5])) {
        tok.type = TOK_PRINT; strcpy(tok.text, "print"); src += 5; return tok;
    }

    if (*src == '"') {
        tok.type = TOK_STRING;
        src++; // skip opening quote
        char *dst = tok.text;
        while (*src && *src != '"') {
            if (*src == '\\') {
                src++;
                if (*src == 'n') *dst++ = '\n';
                else if (*src == 't') *dst++ = '\t';
                else if (*src == '"') *dst++ = '"';
                else if (*src == '\\') *dst++ = '\\';
                else *dst++ = *src;
                src++;
            } else {
                *dst++ = *src++;
            }
        }
        if (*src == '"') src++; // skip closing quote
        *dst = '\0';
        return tok;
    }

    if (isdigit(*src)) {
        tok.type = TOK_NUMBER;
        char *start = src;
        while (isdigit(*src)) src++;
        strncpy(tok.text, start, src - start);
        tok.text[src - start] = '\0';
        return tok;
    }

    if (*src == '+') {
        tok.type = TOK_PLUS;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '-') {
        tok.type = TOK_MINUS;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '*' && *(src + 1) == '*') {
        tok.type = TOK_POW;
        tok.text[0] = *src++;
        tok.text[1] = *src++;
        tok.text[2] = '\0';
        return tok;
    }

    if (*src == '*') {
        tok.type = TOK_STAR;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '/' && *(src + 1) == '/') {
        tok.type = TOK_FLOORDIV;
        tok.text[0] = *src++;
        tok.text[1] = *src++;
        tok.text[2] = '\0';
        return tok;
    }

    if (*src == '/') {
        tok.type = TOK_SLASH;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '%' ) {
        tok.type = TOK_PERCENT;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '&') {
        tok.type = TOK_AMPERSAND;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '|') {
        tok.type = TOK_PIPE;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '^') {
        tok.type = TOK_CARET;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '~') {
        tok.type = TOK_BITNOT;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '<' && *(src + 1) == '<') {
        tok.type = TOK_SHL;
        tok.text[0] = *src++;
        tok.text[1] = *src++;
        tok.text[2] = '\0';
        return tok;
    }

    if (*src == '>' && *(src + 1) == '>') {
        tok.type = TOK_SHR;
        tok.text[0] = *src++;
        tok.text[1] = *src++;
        tok.text[2] = '\0';
        return tok;
    }

    if (*src == '=' && *(src + 1) == '=') {
        tok.type = TOK_EQEQ;
        tok.text[0] = *src++;
        tok.text[1] = *src++;
        tok.text[2] = '\0';
        return tok;
    }

    if (*src == '<' && *(src + 1) == '=') {
        tok.type = TOK_LE;
        tok.text[0] = *src++;
        tok.text[1] = *src++;
        tok.text[2] = '\0';
        return tok;
    }

    if (*src == '>' && *(src + 1) == '=') {
        tok.type = TOK_GE;
        tok.text[0] = *src++;
        tok.text[1] = *src++;
        tok.text[2] = '\0';
        return tok;
    }

    if (*src == '<') {
        tok.type = TOK_LT;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '>' ) {
        tok.type = TOK_GT;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '!' && *(src + 1) == '=') {
        tok.type = TOK_NEQ;
        tok.text[0] = *src++;
        tok.text[1] = *src++;
        tok.text[2] = '\0';
        return tok;
    }

    if (*src == '(') {
        tok.type = TOK_LPAREN;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == ')') {
        tok.type = TOK_RPAREN;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == ':') {
        tok.type = TOK_COLON;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '=') {
        tok.type = TOK_ASSIGN;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (*src == '\n') {
        tok.type = TOK_NEWLINE;
        tok.text[0] = *src++;
        tok.text[1] = '\0';
        return tok;
    }

    if (isalpha(*src)) {
        tok.type = TOK_IDENTIFIER;
        char *start = src;
        while (isalnum(*src) || *src == '_') src++;
        strncpy(tok.text, start, src - start);
        tok.text[src - start] = '\0';
        return tok;
    }

    fprintf(stderr, "Unexpected character: %c\n", *src);
    exit(1);
}

void set_source(char *input) {
    src = input;
}
