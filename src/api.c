// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Public API (sabf.h), error raising, and the globals table.

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"

void sabf_raise(SabfState *S, int line, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(S->error, ERROR_MAX, fmt, args);
    va_end(args);
    if (line > 0 && n >= 0 && n < ERROR_MAX)
        snprintf(S->error + n, ERROR_MAX - n, " on line %d", line);

    if (!S->error_jmp) {  // only possible if sabf_new() itself fails
        fprintf(stderr, "sabf: %s\n", S->error);
        abort();
    }
    longjmp(*S->error_jmp, 1);
}

int global_slot(SabfState *S, const char *name, size_t len) {
    for (int i = 0; i < S->global_count; ++i) {
        if (strlen(S->global_names[i]) == len && memcmp(S->global_names[i], name, len) == 0)
            return i;
    }

    if (S->global_count == S->global_capacity) {
        int capacity = S->global_capacity ? S->global_capacity * 2 : 32;
        char **names = realloc(S->global_names, sizeof(char *) * capacity);
        if (!names) sabf_raise(S, S->line, "Out of memory");
        S->global_names = names;
        Value *values = realloc(S->globals, sizeof(Value) * capacity);
        if (!values) sabf_raise(S, S->line, "Out of memory");
        S->globals = values;
        S->global_capacity = capacity;
    }

    char *copy = malloc(len + 1);
    if (!copy) sabf_raise(S, S->line, "Out of memory");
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

    jmp_buf on_error;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = NULL;
        sabf_free(S);
        return NULL;
    }
    define_builtins(S);
    S->error_jmp = NULL;
    return S;
}

void sabf_free(SabfState *S) {
    if (!S) return;
    free_objects(S);
    arena_free(S);
    for (int i = 0; i < S->global_count; ++i) free(S->global_names[i]);
    free(S->global_names);
    free(S->globals);
    free(S);
}

void sabf_set_memory_limit(SabfState *S, size_t bytes) {
    S->memory_limit = bytes;
}

int sabf_run(SabfState *S, const char *source) {
    jmp_buf on_error;
    jmp_buf *outer = S->error_jmp;
    volatile int status = SABF_OK;

    S->error_jmp = &on_error;
    if (setjmp(on_error) == 0) {
        S->error[0] = '\0';
        Program *program = parse_program(S, source);
        resolve_program(S, program);
        exec_program(S, program);
    } else {
        status = SABF_ERROR;
    }

    S->error_jmp = outer;
    S->sp = 0;
    S->depth = 0;
    S->line = 0;
    S->frame_count = 0;
    S->return_value = make_nil();
    return status;
}

const char *sabf_error(const SabfState *S) {
    return S->error;
}
