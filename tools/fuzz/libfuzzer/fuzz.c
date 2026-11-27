// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// libFuzzer driver (built by tools/fuzz/libfuzzer/build.sh). SABF_FUZZ picks the target:
//
//   parse        the input is a script: lexer, parser and resolver only, nothing runs
//   script       the input is a script, run under sabf_restrict() with nothing allowed, a memory limit and a
//                time limit (parallel, journal, sleep, wait_for and serve are set to nil first)
//   FILE.sab     FILE defines target(data); each input is passed to it as bytes
//
// An error the script raises is an ordinary outcome. A target reports a broken property with
// sys.exit("FUZZ: what"), which aborts, as do crashes, sanitizer reports and memory past the limit outside the
// heap SABF counts.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "lang.h"
#include "sabf.h"

#define MEMORY_LIMIT (256u << 20)
#define TIME_LIMIT   2.0  // seconds; the TimeoutError is an ordinary outcome

enum { MODE_CALL, MODE_PARSE, MODE_SCRIPT };
static int mode;
static SabfState *T;  // MODE_CALL: the state that holds target(), kept between inputs
static int target_slot;

static const char *const prelude = "parallel = nil\njournal = nil\nsleep = nil\nwait_for = nil\nserve = nil\n";

static SabfState *new_state(void) {
    SabfState *S = sabf_new();
    if (!S || sabf_restrict(S) != SABF_OK) abort();
    sabf_set_memory_limit(S, MEMORY_LIMIT);
    return S;
}

static void check_exit(SabfState *S, int status) {
    if (status == SABF_EXIT && strncmp(sabf_error(S), "FUZZ:", 5) == 0) {
        fprintf(stderr, "%s\n", sabf_error(S));
        abort();
    }
}

typedef struct {
    const uint8_t *data;
    size_t         size;
} Input;

static void call_target(SabfState *S, const void *arg) {
    const Input *in = arg;
    S->deadline = monotonic_seconds() + TIME_LIMIT;
    S->deadline_limit = TIME_LIMIT;
    S->deadline_ticks = 0;
    push(S, make_bytes(S, in->data, in->size));
    sabf_call(S, S->globals[target_slot], &S->stack[S->sp - 1], 1, 0);
}

// As serve_protected() in serve.c: what an error part way through a call leaves behind is put back, so the
// state can take the next input
static int protected_target(SabfState *S, const Input *in) {
    int sp = S->sp, depth = S->depth, frames = S->frame_count, line = S->line;
    Value handling = S->handling;
    int status = protected_call(S, call_target, in);
    S->deadline = 0;
    S->sp = sp;
    S->depth = depth;
    S->frame_count = frames;
    S->line = line;
    S->handling = handling;
    S->return_value = make_nil();
    S->err_details = make_nil();
    S->err_text = make_nil();
    return status;
}

static void parse_only(SabfState *S, const void *arg) {
    resolve_program(S, parse_program(S, arg, 0));
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    const char *what = getenv("SABF_FUZZ");
    if (!what || !*what) {
        fprintf(stderr, "set SABF_FUZZ to parse, script or a target file\n");
        exit(2);
    }
    if (strcmp(what, "parse") == 0) mode = MODE_PARSE;
    else if (strcmp(what, "script") == 0) mode = MODE_SCRIPT;
    else {
        mode = MODE_CALL;
        T = new_state();
        if (sabf_run_file(T, what) != SABF_OK) {
            fprintf(stderr, "%s\n", sabf_error(T));
            exit(2);
        }
        target_slot = global_slot(T, "target", 6);
        if (T->globals[target_slot].type != VAL_FUNCTION) {
            fprintf(stderr, "%s doesn't define target(data)\n", what);
            exit(2);
        }
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (mode == MODE_CALL) {
        Input in = {data, size};
        check_exit(T, protected_target(T, &in));
        return 0;
    }
    char *source = malloc(size + 1);
    if (!source) return 0;
    memcpy(source, data, size);
    source[size] = '\0';
    SabfState *S = new_state();
    if (mode == MODE_PARSE) {
        protected_call(S, parse_only, source);
    } else if (sabf_run(S, prelude) == SABF_OK) {
        S->deadline = monotonic_seconds() + TIME_LIMIT;
        S->deadline_limit = TIME_LIMIT;
        sabf_run(S, source);
    }
    sabf_free(S);
    free(source);
    return 0;
}
