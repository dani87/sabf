// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Hand-written lexer. Emits Python-style NEWLINE / INDENT / DEDENT tokens: blank and
// comment-only lines are skipped, and newlines inside (), [] or {} don't end a statement.

#include <ctype.h>
#include <string.h>
#include "lexer.h"

static const struct {
    const char *word;
    TokenType   type;
} keywords[] = {
    {"and", TOK_AND}, {"or", TOK_OR}, {"not", TOK_NOT}, {"in", TOK_IN},
    {"nil", TOK_NIL}, {"true", TOK_TRUE}, {"false", TOK_FALSE},
    {"def", TOK_DEF}, {"return", TOK_RETURN}, {"if", TOK_IF}, {"elif", TOK_ELIF},
    {"else", TOK_ELSE}, {"while", TOK_WHILE}, {"for", TOK_FOR}, {"break", TOK_BREAK},
    {"continue", TOK_CONTINUE}, {"pass", TOK_PASS}, {"global", TOK_GLOBAL},
    {"nonlocal", TOK_NONLOCAL},
    {"try", TOK_TRY}, {"except", TOK_EXCEPT}, {"finally", TOK_FINALLY}, {"raise", TOK_RAISE},
    {"as", TOK_AS}, {"del", TOK_DEL},
    // reserved so scripts can't use them as names before they're implemented
    {"with", TOK_RESERVED}, {"lambda", TOK_RESERVED}, {"import", TOK_RESERVED},
    {"from", TOK_RESERVED}, {"class", TOK_RESERVED},
    {"is", TOK_RESERVED}, {"assert", TOK_RESERVED}, {"yield", TOK_RESERVED},
    {"async", TOK_RESERVED}, {"await", TOK_RESERVED},
};

static int is_ident_char(char c) {
    return isalnum((unsigned char)c) || c == '_';
}

void lexer_init(Lexer *L, SabfState *S, const char *source) {
    memset(L, 0, sizeof(*L));
    L->S = S;
    L->p = source;
    L->line = 1;
    L->at_line_start = true;
}

static Token make_token(Lexer *L, TokenType type, const char *start, int length) {
    Token tok;
    tok.type   = type;
    tok.start  = start;
    tok.length = length;
    tok.line   = L->line;
    L->line_has_tokens = true;
    return tok;
}

static TokenType identifier_type(const char *start, int length) {
    for (size_t i = 0; i < sizeof(keywords) / sizeof(keywords[0]); ++i) {
        if ((int)strlen(keywords[i].word) == length &&
            strncmp(start, keywords[i].word, length) == 0)
            return keywords[i].type;
    }
    return TOK_IDENTIFIER;
}

// L->p is on the opening quote. The token covers the raw contents; the parser decodes escapes.
static Token lex_quoted(Lexer *L, TokenType type) {
    int line = L->line;
    const char *start = ++L->p;
    while (*L->p && *L->p != '"') {
        if (*L->p == '\\' && L->p[1]) L->p++;
        if (*L->p == '\n') L->line++;
        L->p++;
    }
    if (*L->p != '"') sabf_raise(L->S, ERR_SYNTAX, line, "Unterminated string literal");

    Token tok = make_token(L, type, start, (int)(L->p - start));
    tok.line = line;
    L->p++;  // skip closing "
    return tok;
}

// Handles indentation at the start of a logical line. Returns true and sets *tok if it
// produced an INDENT or DEDENT.
static bool lex_indentation(Lexer *L, Token *tok) {
    for (;;) {
        int width = 0;
        const char *q = L->p;
        for (;; q++) {
            if (*q == ' ') width++;
            else if (*q == '\t') width = (width / 8 + 1) * 8;
            else if (*q != '\r') break;
        }
        if (*q == '#') {
            while (*q && *q != '\n') q++;
        }
        if (*q == '\n') {  // blank or comment-only line: indentation doesn't count
            L->p = q + 1;
            L->line++;
            continue;
        }

        L->p = q;
        L->at_line_start = false;
        if (*q == '\0') return false;  // EOF closes blocks in lexer_next

        int current = L->indents[L->indent_top];
        if (width > current) {
            if (L->indent_top + 1 == INDENT_MAX)
                sabf_raise(L->S, ERR_SYNTAX, L->line, "Too many indentation levels");
            L->indents[++L->indent_top] = width;
            *tok = make_token(L, TOK_INDENT, q, 0);
            L->line_has_tokens = false;
            return true;
        }
        if (width < current) {
            int dedents = 0;
            while (L->indent_top > 0 && L->indents[L->indent_top] > width) {
                L->indent_top--;
                dedents++;
            }
            if (L->indents[L->indent_top] != width)
                sabf_raise(L->S, ERR_SYNTAX, L->line, "Unindent does not match any outer indentation level");
            L->pending_dedents = dedents - 1;
            *tok = make_token(L, TOK_DEDENT, q, 0);
            L->line_has_tokens = false;
            return true;
        }
        return false;
    }
}

static void open_bracket(Lexer *L, char c) {
    if (L->paren_depth == DEPTH_MAX) sabf_raise(L->S, ERR_SYNTAX, L->line, "Too many nested brackets");
    L->paren_chars[L->paren_depth] = c;
    L->paren_lines[L->paren_depth] = L->line;
    L->paren_depth++;
}

Token lexer_next(Lexer *L) {
    Token tok;
    for (;;) {
        if (L->pending_dedents > 0) {
            L->pending_dedents--;
            tok = make_token(L, TOK_DEDENT, L->p, 0);
            L->line_has_tokens = false;
            return tok;
        }

        if (L->at_line_start && L->paren_depth == 0 && lex_indentation(L, &tok))
            return tok;

        while (*L->p == ' ' || *L->p == '\t' || *L->p == '\r') L->p++;

        // Skip comments
        if (*L->p == '#') {
            while (*L->p && *L->p != '\n') L->p++;
        }

        if (*L->p == '\n') {
            if (L->paren_depth > 0) {  // implicit line joining inside brackets
                L->p++;
                L->line++;
                continue;
            }
            tok = make_token(L, TOK_NEWLINE, L->p, 1);
            L->p++;
            L->line++;
            L->at_line_start = true;
            L->line_has_tokens = false;
            return tok;
        }

        if (*L->p == '\0') {
            if (L->paren_depth > 0) {
                int i = L->paren_depth - 1;
                sabf_raise(L->S, ERR_SYNTAX, L->paren_lines[i], "'%c' was never closed", L->paren_chars[i]);
            }
            if (L->line_has_tokens) {  // last line had no trailing newline
                tok = make_token(L, TOK_NEWLINE, L->p, 0);
                L->line_has_tokens = false;
                return tok;
            }
            if (L->indent_top > 0) {
                L->indent_top--;
                tok = make_token(L, TOK_DEDENT, L->p, 0);
                L->line_has_tokens = false;
                return tok;
            }
            tok = make_token(L, TOK_EOF, L->p, 0);
            L->line_has_tokens = false;
            return tok;
        }
        break;
    }

    const char *start = L->p;
    char c = *L->p;

    if (c == 'b' && L->p[1] == '"') {
        L->p++;  // skip b
        return lex_quoted(L, TOK_BYTES);
    }
    if (c == '"') return lex_quoted(L, TOK_STRING);

    if (isdigit((unsigned char)c)) {
        TokenType type = TOK_INT;
        if (c == '0' && strchr("xXoObB", L->p[1]) && L->p[1]) {
            // 0x / 0o / 0b literal; the parser checks the digits
            L->p += 2;
            while (isalnum((unsigned char)*L->p)) L->p++;
            return make_token(L, type, start, (int)(L->p - start));
        }
        while (isdigit((unsigned char)*L->p)) L->p++;
        if (*L->p == '.') {
            type = TOK_FLOAT;
            L->p++;  // consume dot
            while (isdigit((unsigned char)*L->p)) L->p++;
        }
        if ((*L->p == 'e' || *L->p == 'E') &&
            (isdigit((unsigned char)L->p[1]) ||
             ((L->p[1] == '+' || L->p[1] == '-') && isdigit((unsigned char)L->p[2])))) {
            type = TOK_FLOAT;
            L->p += 2;
            while (isdigit((unsigned char)*L->p)) L->p++;
        }
        return make_token(L, type, start, (int)(L->p - start));
    }

    if (isalpha((unsigned char)c) || c == '_') {
        while (is_ident_char(*L->p)) L->p++;
        int length = (int)(L->p - start);
        return make_token(L, identifier_type(start, length), start, length);
    }

    // augmented assignment: three-character forms first, then two-character ones
    static const char *const augmented[] = {
        "**=", "//=", "<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
    };
    for (size_t i = 0; i < sizeof(augmented) / sizeof(augmented[0]); ++i) {
        size_t n = strlen(augmented[i]);
        if (strncmp(L->p, augmented[i], n) == 0) {
            L->p += n;
            return make_token(L, TOK_AUGASSIGN, start, (int)n);
        }
    }

    // two-character operators
    static const struct { char a, b; TokenType type; } pairs[] = {
        {'*', '*', TOK_POW}, {'/', '/', TOK_FLOORDIV}, {'<', '<', TOK_SHL}, {'>', '>', TOK_SHR},
        {'=', '=', TOK_EQEQ}, {'!', '=', TOK_NEQ}, {'<', '=', TOK_LE}, {'>', '=', TOK_GE},
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); ++i) {
        if (c == pairs[i].a && L->p[1] == pairs[i].b) {
            L->p += 2;
            return make_token(L, pairs[i].type, start, 2);
        }
    }

    TokenType type;
    switch (c) {
        case '+': type = TOK_PLUS; break;
        case '-': type = TOK_MINUS; break;
        case '*': type = TOK_STAR; break;
        case '/': type = TOK_SLASH; break;
        case '%': type = TOK_PERCENT; break;
        case '&': type = TOK_AMPERSAND; break;
        case '|': type = TOK_PIPE; break;
        case '^': type = TOK_CARET; break;
        case '~': type = TOK_BITNOT; break;
        case '<': type = TOK_LT; break;
        case '>': type = TOK_GT; break;
        case '=': type = TOK_ASSIGN; break;
        case ',': type = TOK_COMMA; break;
        case '.': type = TOK_DOT; break;
        case ':': type = TOK_COLON; break;
        case '(': type = TOK_LPAREN;   open_bracket(L, c); break;
        case '[': type = TOK_LBRACKET; open_bracket(L, c); break;
        case '{': type = TOK_LBRACE;   open_bracket(L, c); break;
        case ')': type = TOK_RPAREN;   if (L->paren_depth > 0) L->paren_depth--; break;
        case ']': type = TOK_RBRACKET; if (L->paren_depth > 0) L->paren_depth--; break;
        case '}': type = TOK_RBRACE;   if (L->paren_depth > 0) L->paren_depth--; break;
        default:
            if (isprint((unsigned char)c))
                sabf_raise(L->S, ERR_SYNTAX, L->line, "Unexpected character '%c'", c);
            sabf_raise(L->S, ERR_SYNTAX, L->line, "Unexpected byte 0x%02x", (unsigned char)c);
    }
    L->p++;
    return make_token(L, type, start, 1);
}
