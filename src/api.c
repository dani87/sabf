// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Public API (sabf.h), error raising, and the globals table.

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"

void sabf_rethrow(SabfState *S) {
    if (S->guard.pending) audit_failed(S);  // a command or file change failed: record that first
    if (!S->error_jmp) {  // only possible if sabf_new() itself fails
        fprintf(stderr, "sabf: %s\n", S->err_message);
        abort();
    }
    longjmp(*S->error_jmp, 1);
}

// vsnprintf for error messages, without libc's printf for the conversions they use: musl's printf goes through
// its FILE machinery and costs more than raising and catching the error itself (try/except as control flow).
// Handles flags 0 and -, a width, a precision (digits or *), the length modifiers l ll z j t and the
// conversions d i u x X c s %; anything else (floats) makes it give the whole message to vsnprintf.
static void format_message(char *out, size_t size, const char *fmt, va_list args) {
    va_list again;
    va_copy(again, args);
    size_t n = 0;
    for (const char *f = fmt; *f; ++f) {
        if (*f != '%') {
            if (n + 1 < size) out[n++] = *f;
            continue;
        }
        const char *spec = f++;
        bool zero = false, left = false;
        for (;; ++f) {
            if (*f == '0') zero = true;
            else if (*f == '-') left = true;
            else break;
        }
        int width = 0, precision = -1;
        if (*f == '*') {
            width = va_arg(args, int);
            if (width < 0) {
                left = true;
                width = -width;
            }
            f++;
        } else {
            while (*f >= '0' && *f <= '9') width = width * 10 + (*f++ - '0');
        }
        if (*f == '.') {
            f++;
            precision = 0;
            if (*f == '*') {
                precision = va_arg(args, int);
                f++;
            } else {
                while (*f >= '0' && *f <= '9') precision = precision * 10 + (*f++ - '0');
            }
        }
        int length = 0;  // 0 int, 1 long, 2 long long, 3 size_t, 4 intmax_t, 5 ptrdiff_t
        if (*f == 'h') goto fallback;  // unused
        if (*f == 'l') {
            length = 1;
            if (*++f == 'l') {
                length = 2;
                f++;
            }
        } else if (*f == 'z' || *f == 'j' || *f == 't') {
            length = *f == 'z' ? 3 : *f == 'j' ? 4 : 5;
            f++;
        }
        if (precision >= 0 && *f != 's') goto fallback;  // %.5d pads with zeros; unused
        char buf[24];
        const char *text = buf;
        size_t len;
        bool number = true;
        switch (*f) {
        case 'd': case 'i': {
            intmax_t v = length == 0 ? va_arg(args, int) : length == 1 ? va_arg(args, long)
                       : length == 2 ? va_arg(args, long long) : length == 3 ? (intmax_t)va_arg(args, size_t)
                       : length == 4 ? va_arg(args, intmax_t) : va_arg(args, ptrdiff_t);
            len = (size_t)int_to_text((int64_t)v, buf);
            break;
        }
        case 'u': case 'x': case 'X': {
            uintmax_t v = length == 0 ? va_arg(args, unsigned) : length == 1 ? va_arg(args, unsigned long)
                        : length == 2 ? va_arg(args, unsigned long long) : length == 3 ? va_arg(args, size_t)
                        : length == 4 ? va_arg(args, uintmax_t) : (uintmax_t)va_arg(args, ptrdiff_t);
            unsigned base = *f == 'u' ? 10 : 16;
            const char *digits = *f == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
            char *p = buf + sizeof(buf);
            do {
                *--p = digits[v % base];
                v /= base;
            } while (v);
            text = p;
            len = (size_t)(buf + sizeof(buf) - p);
            break;
        }
        case 'c':
            buf[0] = (char)va_arg(args, int);
            len = 1;
            number = false;
            break;
        case 's':
            text = va_arg(args, const char *);
            if (!text) text = "(null)";
            if (precision >= 0) {
                len = 0;
                while (len < (size_t)precision && text[len]) len++;
            } else {
                len = strlen(text);
            }
            number = false;
            break;
        case '%':
            if (f != spec + 1) goto fallback;
            if (n + 1 < size) out[n++] = '%';
            continue;
        default:
            goto fallback;
        }
        size_t pad = (size_t)width > len ? (size_t)width - len : 0;
        char fill = zero && number && !left ? '0' : ' ';
        if (fill == '0' && text[0] == '-' && pad) {  // the sign goes before the zeros
            if (n + 1 < size) out[n++] = '-';
            text++;
            len--;
        }
        for (; !left && pad; --pad)
            if (n + 1 < size) out[n++] = fill;
        size_t room = n + 1 < size ? size - 1 - n : 0;
        size_t take = len < room ? len : room;
        memcpy(out + n, text, take);
        n += take;
        for (; pad; --pad)
            if (n + 1 < size) out[n++] = ' ';
    }
    if (size) out[n] = '\0';
    va_end(again);
    return;
fallback:
    vsnprintf(out, size, fmt, again);
    va_end(again);
}

// How much of the UTF-8 text s (len bytes) fits in max bytes without cutting a character
static size_t utf8_cut(const char *s, size_t len, size_t max) {
    if (len <= max) return len;
    while (max > 0 && ((unsigned char)s[max] & 0xC0) == 0x80) --max;
    return max;
}

void set_err_text(SabfState *S, Value text) {
    ObjString *s = AS_STRING(text);
    size_t n = utf8_cut(s->chars, s->len, ERROR_MAX - 1);  // for C code that reports errors (logs, outcomes)
    memcpy(S->err_message, s->chars, n);
    S->err_message[n] = '\0';
    S->err_text = text;
}

void set_error(SabfState *S, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vsnprintf(S->error, sizeof(S->error), fmt, args);
    va_end(args);
    free(S->error_long);
    S->error_long = NULL;
    S->error_len = strlen(S->error);
}

size_t error_text_length(const SabfState *S) {
    return S->error_len;
}

// sabf_error()'s text for the error being raised: "Kind: message on WHERE", without " on WHERE" if where is NULL,
// or the message alone if kind is NULL (sys.exit). The message is err_text when that's set, whole.
static void error_text(SabfState *S, const char *kind, const char *where) {
    const char *message = S->err_message;
    size_t len = strlen(message);
    if (S->err_text.type == VAL_STRING) {
        message = AS_STRING(S->err_text)->chars;
        len = AS_STRING(S->err_text)->len;
    }
    size_t klen = kind ? strlen(kind) : 0, wlen = where ? strlen(where) : 0;
    size_t total = (kind ? klen + 2 : 0) + len + (where ? wlen + 4 : 0);
    char *out = total < sizeof(S->error) ? S->error : malloc(total + 1);
    if (!out) {  // no memory for all of it: as much as fits
        set_error(S, "%s%s%.*s%s%s", kind ? kind : "", kind ? ": " : "", (int)utf8_cut(message, len, ERROR_MAX - 1),
                  message, where ? " on " : "", where ? where : "");
        return;
    }
    size_t n = 0;
    if (kind) {
        memcpy(out, kind, klen);
        memcpy(out + klen, ": ", 2);
        n = klen + 2;
    }
    memcpy(out + n, message, len);
    n += len;
    if (where) {
        memcpy(out + n, " on ", 4);
        memcpy(out + n + 4, where, wlen);
        n += 4 + wlen;
    }
    out[n] = '\0';
    free(S->error_long);
    S->error_long = out == S->error ? NULL : out;
    S->error_len = n;
}

void sabf_raise_details(SabfState *S, Value details, ErrorKind kind, int line, const char *fmt, va_list args) {
    format_message(S->err_message, ERROR_MAX, fmt, args);
    S->err_text = make_nil();
    S->err_kind = S->kinds[kind];  // NULL only while sabf_new() creates the kinds
    S->err_line = line;
    S->err_details = details;
    sabf_rethrow(S);
}

void sabf_raise(SabfState *S, ErrorKind kind, int line, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    sabf_raise_details(S, make_nil(), kind, line, fmt, args);
}

static char *copy_cstr(const char *s) {  // strdup() isn't C99
    char *copy = malloc(strlen(s) + 1);
    if (copy) strcpy(copy, s);
    return copy;
}

void define_global(SabfState *S, const char *name, Value value) {
    int slot = global_slot(S, name, strlen(name));  // may move S->globals
    S->globals[slot] = value;
}

int global_slot(SabfState *S, const char *name, size_t len) {
    for (int i = 0; i < S->global_count; ++i) {
        if (strlen(S->global_names[i]) == len && memcmp(S->global_names[i], name, len) == 0)
            return i;
    }

    if (S->global_count == S->global_capacity) {
        int capacity = S->global_capacity ? S->global_capacity * 2 : 32;
        char **names = realloc(S->global_names, sizeof(char *) * capacity);
        if (!names) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
        S->global_names = names;
        Value *values = realloc(S->globals, sizeof(Value) * capacity);
        if (!values) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
        S->globals = values;
        S->global_capacity = capacity;
    }

    char *copy = malloc(len + 1);
    if (!copy) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    memcpy(copy, name, len);
    copy[len] = '\0';

    S->global_names[S->global_count] = copy;
    S->globals[S->global_count].type = VAL_UNDEF;
    return S->global_count++;
}

SabfState *sabf_new(void) {
    SabfState *volatile S = calloc(1, sizeof(SabfState));  // volatile: read after longjmp
    if (!S) return NULL;
    S->next_gc = 1024 * 1024;
    S->return_value.type = VAL_NIL;

    S->handling.type = VAL_NIL;
    S->memory_error.type = VAL_NIL;
    S->err_details.type = VAL_NIL;
    S->err_text.type = VAL_NIL;
    S->args.type = VAL_NIL;
    S->env.type = VAL_NIL;
    S->guard.audit_fd = -1;
    seed_hash(S);

    jmp_buf on_error;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = NULL;
        sabf_free(S);
        return NULL;
    }
    S->args = new_list(S, 0);
    define_builtins(S);
    // What modules see of the built-ins, whatever the main script does to its globals later
    S->builtins = malloc(sizeof(Value) * (size_t)S->global_count);
    if (!S->builtins) sabf_raise(S, ERR_MEMORY, 0, "Out of memory");
    memcpy(S->builtins, S->globals, sizeof(Value) * (size_t)S->global_count);
    S->builtin_count = S->global_count;
    const char *path = getenv("SABF_PATH");
    if (path && *path && !(S->sabf_path = copy_cstr(path))) sabf_raise(S, ERR_MEMORY, 0, "Out of memory");
    S->error_jmp = NULL;
    return S;
}

void sabf_free(SabfState *S) {
    if (!S) return;
    free_objects(S);
    time_free(S);
    http_free(S);
    free_templates(S);  // before arena_free: the cache itself is in the arena
    arena_free(S);
    for (int i = 0; i < S->global_count; ++i) free(S->global_names[i]);
    free(S->global_names);
    free(S->globals);
    free(S->builtins);
    free(S->modules);
    free((void *)S->files);
    free(S->sabf_path);
    free(S->embed_path);
    sabf_realloc(S, S->scratch, S->scratch_cap, 0);  // may be a pool block
    pool_destroy(S);
    guard_free(S);
    fw_free(S);
    free(S->error_long);
    free(S);
}

void sabf_set_memory_limit(SabfState *S, size_t bytes) {
    S->memory_limit = bytes;
}

// Runs fn(S, arg) with errors caught; returns SABF_OK, SABF_ERROR or SABF_EXIT.
int protected_call(SabfState *S, void (*fn)(SabfState *, const void *), const void *arg) {
    jmp_buf on_error;
    jmp_buf *outer = S->error_jmp;
    volatile int status = SABF_OK;

    S->error_jmp = &on_error;
    S->exiting = false;
    free(S->error_long);
    S->error_long = NULL;
    S->error[0] = '\0';
    S->error_len = 0;
    if (setjmp(on_error) == 0) {
        fn(S, arg);
        S->err_kind = NULL;  // not the kind of an error the script caught
    } else if (S->exiting) {
        status = SABF_EXIT;
        error_text(S, NULL, NULL);  // sys.exit("message")
        S->err_kind = NULL;
    } else {
        status = SABF_ERROR;
        char where[400];
        line_text(S, S->err_line, where, sizeof(where));
        error_text(S, S->err_kind ? S->err_kind->name : "Error", S->err_line > 0 ? where : NULL);
    }

    S->error_jmp = outer;
    S->setting_up = false;
    S->sp = 0;
    S->depth = 0;
    S->line = 0;
    S->frame_count = 0;
    S->return_value = make_nil();
    S->handling = make_nil();
    S->err_details = make_nil();
    S->err_text = make_nil();
    return status;
}

typedef struct {
    const char *source;
    const char *path;  // NULL for sabf_run()
} Script;

static void run_source(SabfState *S, const void *arg) {
    const Script *script = arg;
    S->setting_up = true;
    set_main_file(S, script->path);
    Program *program = parse_program(S, script->source, 0);
    load_imports(S, program, script->path ? source_dir(S, script->path) : NULL);
    define_global(S, "__name__", make_string(S, "__main__", 8));
    define_global(S, "__file__", script->path ? make_string(S, script->path, strlen(script->path)) : make_nil());
    resolve_program(S, program);
    S->setting_up = false;
    exec_program(S, program);
}

int sabf_run(SabfState *S, const char *source) {
    Script script = {source, NULL};
    return protected_call(S, run_source, &script);
}

int sabf_run_file(SabfState *S, const char *path) {
    char *source = read_source(path, false);
    if (!source) {
        int err = errno;
        ErrorKind kind = err == ENOENT ? ERR_FILE_NOT_FOUND : err == EACCES || err == EPERM ? ERR_PERMISSION
                       : err == EISDIR ? ERR_IS_A_DIRECTORY : err == ENOMEM ? ERR_MEMORY : ERR_OS;
        S->err_kind = S->kinds[kind];
        set_error(S, "%s: Can't read %.300s: %s", S->err_kind->name, path, strerror(err));
        return SABF_ERROR;
    }
    Script script = {source, path};
    int status = protected_call(S, run_source, &script);
    free(source);
    return status;
}

int sabf_set_path(SabfState *S, const char *dirs) {
    char *copy = NULL;
    if (dirs && !(copy = copy_cstr(dirs))) {
        S->err_kind = S->kinds[ERR_MEMORY];
        set_error(S, "MemoryError: Out of memory");
        return SABF_ERROR;
    }
    free(S->embed_path);
    S->embed_path = copy;
    return SABF_OK;
}

typedef struct {
    int                argc;
    const char *const *argv;
} ArgsList;

// Replaces a member of the sys namespace (sys.args, sys.dry_run): the built-in one, which modules see, even if the
// main script has bound the name sys to something else.
void set_sys_member(SabfState *S, const char *name, Value v) {
    int slot = global_slot(S, "sys", 3);
    Value sys = slot < S->builtin_count ? S->builtins[slot] : S->globals[slot];  // the latter while sabf_new() runs
    if (sys.type != VAL_NAMESPACE) return;
    ObjNamespace *ns = AS_NAMESPACE(sys);
    for (int i = 0; i < ns->count; ++i)
        if (strcmp(ns->names[i], name) == 0) ns->values[i] = v;
}

static void build_args(SabfState *S, const void *arg) {
    const ArgsList *a = arg;
    S->setting_up = true;
    Value lst = new_list(S, a->argc);
    push(S, lst);
    for (int i = 0; i < a->argc; ++i) {
        push(S, make_string(S, a->argv[i], strlen(a->argv[i])));
        list_append(S, AS_LIST(lst), S->stack[S->sp - 1]);
        pop(S, 1);
    }
    S->args = lst;
    set_sys_member(S, "args", lst);
    pop(S, 1);
}

int sabf_set_args(SabfState *S, int argc, const char *const *argv) {
    ArgsList a = {argc, argv};
    return protected_call(S, build_args, &a);
}

const char *sabf_error(const SabfState *S) {
    return S->error_long ? S->error_long : S->error;
}

const char *sabf_error_kind(const SabfState *S) {
    return S->err_kind ? S->err_kind->name : NULL;
}

int sabf_exit_code(const SabfState *S) {
    return S->exit_code;
}
