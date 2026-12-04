// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Hand-written lexer. Emits Python-style NEWLINE / INDENT / DEDENT tokens: blank and
// comment-only lines are skipped, and newlines inside (), [] or {} don't end a statement.

#include <ctype.h>
#include <string.h>
#include "lexer.h"
#include "unicode.h"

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
    {"as", TOK_AS}, {"del", TOK_DEL}, {"lambda", TOK_LAMBDA}, {"import", TOK_IMPORT}, {"from", TOK_FROM},
    // reserved so scripts can't use them as names before they're implemented
    {"with", TOK_RESERVED}, {"class", TOK_RESERVED},
    {"is", TOK_RESERVED}, {"assert", TOK_RESERVED}, {"yield", TOK_RESERVED},
    {"async", TOK_RESERVED}, {"await", TOK_RESERVED},
};

static int is_ident_char(char c) {
    return isalnum((unsigned char)c) || c == '_';
}

// A digit of a decimal number, or a _ between two (1_000_000); the parser checks where each _ sits
static bool number_char(const char *p) {
    return isdigit((unsigned char)p[0]) || (p[0] == '_' && isdigit((unsigned char)p[1]));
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
    tok.raw    = false;
    tok.triple = false;
    tok.quote  = 0;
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

// ---- strings ----

#define FSTRING_NESTING_MAX 20

static void scan_field(Lexer *L, char quote, bool triple, FField *out, int nesting);

static bool at_close(const Lexer *L, char quote, bool triple) {
    return *L->p == quote && (!triple || (L->p[1] == quote && L->p[2] == quote));
}

static void SABF_NORETURN unterminated(Lexer *L, bool triple, int line) {
    sabf_raise(L->S, ERR_SYNTAX, line, triple ? "Unterminated triple-quoted string" : "Unterminated string literal");
}

// Reads a string prefix of 1-2 letters (b, r, f, br, rb, fr, rf, in any case). Returns false if
// [start, start + n) isn't one.
static bool string_prefix(const char *start, int n, bool *bytes, bool *raw, bool *fstring) {
    *bytes = *raw = *fstring = false;
    if (n < 1 || n > 2) return false;
    for (int i = 0; i < n; ++i) {
        char c = (char)tolower((unsigned char)start[i]);
        bool *flag = c == 'b' ? bytes : c == 'r' ? raw : c == 'f' ? fstring : NULL;
        if (!flag || *flag) return false;
        *flag = true;
    }
    return !(*bytes && *fstring);
}

// L->p is just past the opening quote(s); leaves it on the closing quote. Fields of an f-string are
// scanned too, so a quote inside {...} doesn't end the string.
static void scan_string_body(Lexer *L, char quote, bool triple, bool fstring, bool raw, int line, int nesting) {
    for (;;) {
        char c = *L->p;
        if (c == '\0') unterminated(L, triple, line);
        if (at_close(L, quote, triple)) return;
        if (c == '\n') {
            if (!triple) unterminated(L, triple, line);
            L->line++;
        } else if (c == '\\') {
            if (raw && fstring && (L->p[1] == '{' || L->p[1] == '}')) {  // rf"\{x}": a backslash, then a field
                L->p++;
                continue;
            }
            L->p++;
            if (*L->p == '\0') unterminated(L, triple, line);
            if (*L->p == '\r' && L->p[1] == '\n') L->p++;  // backslash-CRLF continues the line, as backslash-LF
            if (*L->p == '\n') L->line++;
        } else if (fstring && c == '{') {
            if (L->p[1] == '{') {
                L->p++;
            } else {
                FField field;
                L->p++;
                scan_field(L, quote, triple, &field, nesting + 1);
                continue;
            }
        } else if (fstring && c == '}') {
            if (L->p[1] != '}')
                sabf_raise(L->S, ERR_SYNTAX, L->line, "A single '}' isn't allowed in an f-string; write '}}'");
            L->p++;
        }
        L->p++;
    }
}

// Skips a string inside an f-string field. L->p is on its opening quote; prefix letters before it
// (within the field) decide whether it is an f-string itself.
static void skip_nested_string(Lexer *L, const FField *field, int nesting) {
    const char *q = L->p;
    int n = 0;
    while (q - n > field->expr && isalpha((unsigned char)q[-n - 1])) n++;
    bool bytes = false, raw = false, fstring = false;
    if (q - n == field->expr || !is_ident_char(q[-n - 1])) string_prefix(q - n, n, &bytes, &raw, &fstring);

    char quote = *L->p;
    bool triple = L->p[1] == quote && L->p[2] == quote;
    L->p += triple ? 3 : 1;
    scan_string_body(L, quote, triple, fstring, raw, L->line, nesting);
    L->p += triple ? 3 : 1;
}

static void scan_field(Lexer *L, char quote, bool triple, FField *out, int nesting) {
    if (nesting > FSTRING_NESTING_MAX) sabf_raise(L->S, ERR_SYNTAX, L->line, "f-strings nested too deeply");
    out->line = L->line;
    out->expr = L->p;
    out->conversion = 0;
    out->spec = out->spec_end = NULL;
    char open[DEPTH_MAX];  // brackets opened in the expression
    int depth = 0;
    for (;;) {
        char c = *L->p;
        if (c == '\0') sabf_raise(L->S, ERR_SYNTAX, out->line, "f-string field is missing its '}'");
        if (c == '\\') sabf_raise(L->S, ERR_SYNTAX, L->line, "f-string fields can't contain a backslash");
        if (c == '#') sabf_raise(L->S, ERR_SYNTAX, L->line, "f-string fields can't contain a comment");
        if (c == '\'' || c == '"') {
            skip_nested_string(L, out, nesting);
            continue;
        }
        if (depth == 0 && (c == '}' || c == ':' || (c == '!' && L->p[1] != '='))) break;
        if (c == '(' || c == '[' || c == '{') {
            if (depth == DEPTH_MAX) sabf_raise(L->S, ERR_SYNTAX, L->line, "Too many nested brackets");
            open[depth++] = c;
        } else if (c == ')' || c == ']' || c == '}') {
            char want = c == ')' ? '(' : c == ']' ? '[' : '{';
            if (depth == 0) sabf_raise(L->S, ERR_SYNTAX, L->line, "Unmatched '%c' in f-string field", c);
            if (open[depth - 1] != want)
                sabf_raise(L->S, ERR_SYNTAX, L->line, "'%c' doesn't match '%c' in f-string field", c, open[depth - 1]);
            depth--;
        } else if (c == '\n') {
            L->line++;
        }
        L->p++;
    }

    out->expr_end = L->p;
    if (*L->p == '!') {
        char conv = L->p[1];
        if (conv == 'a')
            sabf_raise(L->S, ERR_SYNTAX, L->line, "f-string conversion '!a' isn't supported; use '!r'");
        if (conv != 'r' && conv != 's')
            sabf_raise(L->S, ERR_SYNTAX, L->line, "f-string conversion must be '!r' or '!s'");
        out->conversion = conv;
        L->p += 2;
        if (*L->p != ':' && *L->p != '}')
            sabf_raise(L->S, ERR_SYNTAX, L->line, "Expected ':' or '}' after '!%c' in f-string", conv);
    }
    if (*L->p == ':') {
        out->spec = ++L->p;
        for (;;) {
            char c = *L->p;
            if (c == '}') break;
            if (c == '{')
                sabf_raise(L->S, ERR_SYNTAX, L->line, "Nested fields in f-string format specs aren't supported");
            if (c == '\0' || (c == '\n' && !triple) || at_close(L, quote, triple))
                sabf_raise(L->S, ERR_SYNTAX, out->line, "f-string field is missing its '}'");
            if (c == '\n') L->line++;
            L->p++;
        }
        out->spec_end = L->p;
    }
    L->p++;  // the closing '}'
    out->end = L->p;
}

void lex_fstring_field(Lexer *L, char quote, bool triple, FField *out) {
    scan_field(L, quote, triple, out, 0);
}

// L->p is on the prefix (if any), which is `prefix_len` letters long. The token covers the raw
// contents; the parser decodes escapes and splits f-strings into fields.
static Token lex_string(Lexer *L, int prefix_len) {
    bool bytes = false, raw = false, fstring = false;
    string_prefix(L->p, prefix_len, &bytes, &raw, &fstring);
    L->p += prefix_len;

    int line = L->line;
    char quote = *L->p;
    bool triple = L->p[1] == quote && L->p[2] == quote;
    L->p += triple ? 3 : 1;
    const char *start = L->p;
    scan_string_body(L, quote, triple, fstring, raw, line, 0);

    if (L->p - start > INT32_MAX / 2) sabf_raise(L->S, ERR_SYNTAX, line, "String literal too long");
    Token tok = make_token(L, bytes ? TOK_BYTES : fstring ? TOK_FSTRING : TOK_STRING, start, (int)(L->p - start));
    tok.line = line;
    tok.raw = raw;
    tok.triple = triple;
    tok.quote = quote;
    L->p += triple ? 3 : 1;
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
            if (L->paren_depth > 0 || L->field) {  // implicit line joining inside brackets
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

    if (c == '"' || c == '\'') return lex_string(L, 0);
    if (isalpha((unsigned char)c)) {
        int n = 1;
        while (n < 3 && isalpha((unsigned char)L->p[n])) n++;
        bool bytes, raw, fstring;
        if (n <= 2 && (L->p[n] == '"' || L->p[n] == '\'') && string_prefix(L->p, n, &bytes, &raw, &fstring))
            return lex_string(L, n);
    }

    if (isdigit((unsigned char)c)) {
        TokenType type = TOK_INT;
        if (c == '0' && strchr("xXoObB", L->p[1]) && L->p[1]) {
            // 0x / 0o / 0b literal; the parser checks the digits
            L->p += 2;
            while (isalnum((unsigned char)*L->p) || *L->p == '_') L->p++;
            return make_token(L, type, start, (int)(L->p - start));
        }
        while (number_char(L->p)) L->p++;
        if (*L->p == '.') {
            type = TOK_FLOAT;
            L->p++;  // consume dot
            while (number_char(L->p)) L->p++;
        }
        if ((*L->p == 'e' || *L->p == 'E') &&
            (isdigit((unsigned char)L->p[1]) ||
             ((L->p[1] == '+' || L->p[1] == '-') && isdigit((unsigned char)L->p[2])))) {
            type = TOK_FLOAT;
            L->p += 2;
            while (number_char(L->p)) L->p++;
        }
        while (is_ident_char(*L->p)) L->p++;  // a unit (30s, 5GB); the parser checks it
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
        default: {
            if (isprint((unsigned char)c))
                sabf_raise(L->S, ERR_SYNTAX, L->line, "Unexpected character '%c'", c);
            uint32_t cp;
            const unsigned char *u = (const unsigned char *)L->p;
            int n = utf8_check(u, u + strlen(L->p), &cp);
            if (n > 1) sabf_raise(L->S, ERR_SYNTAX, L->line, "Unexpected character '%.*s' (U+%04X)", n, L->p, (unsigned)cp);
            sabf_raise(L->S, ERR_SYNTAX, L->line, "Unexpected byte 0x%02x", (unsigned char)c);
        }
    }
    L->p++;
    return make_token(L, type, start, 1);
}
