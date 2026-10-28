// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Public embedding API. Everything else in include/ is internal.

#ifndef SABF_H
#define SABF_H

#include <stddef.h>

#define SABF_OK    0
#define SABF_ERROR 1

typedef struct SabfState SabfState;

// Creates an interpreter with its own globals and heap. Returns NULL if out of memory.
SabfState *sabf_new(void);

// Frees the interpreter and every value it allocated.
void sabf_free(SabfState *S);

// Caps the bytes the script's values may use (0 = unlimited). Exceeding it is a runtime error.
void sabf_set_memory_limit(SabfState *S, size_t bytes);

// Parses and runs a whole script. Nothing runs if the script has a syntax error.
// Returns SABF_OK, or SABF_ERROR with the message available from sabf_error().
// Globals persist between calls on the same state.
int sabf_run(SabfState *S, const char *source);

// The message of the last error, e.g. "Integer overflow on line 7".
const char *sabf_error(const SabfState *S);

#endif // SABF_H
