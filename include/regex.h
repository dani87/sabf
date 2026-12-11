// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The regular expression engine behind the re namespace (internal). Python's syntax without
// backreferences or lookaround, compiled to a program that a Pike VM runs in time linear in
// the text. It knows nothing about SABF values, so the resolver can check patterns too.

#ifndef SABF_REGEX_H
#define SABF_REGEX_H

#include <stdbool.h>
#include <stddef.h>

// Python's flag values.
#define RE_IGNORECASE 2
#define RE_MULTILINE  8
#define RE_DOTALL     16
#define RE_UNICODE    32
#define RE_VERBOSE    64
#define RE_ASCII      256
#define RE_ALL_FLAGS  (RE_IGNORECASE | RE_MULTILINE | RE_DOTALL | RE_UNICODE | RE_VERBOSE | RE_ASCII)

typedef struct {
    char   message[160];
    size_t position;   // in characters (bytes for a bytes pattern); (size_t)-1 if it's about the flags
} RegexError;

typedef struct Regex Regex;   // a compiled program: one position-independent block

// Compiles pattern (valid UTF-8 unless bytes). With out == NULL it only checks the pattern and
// sets *size; then call again with *size bytes at out (8-byte aligned). Returns 0, -1 with *err
// set, or -2 when out of memory.
int regex_compile(const char *pattern, size_t len, int flags, bool bytes, Regex *out, size_t *size,
                  RegexError *err);

// "re: <message> at position N in "<pattern>"" for an error from regex_compile.
void regex_error_text(char *buf, size_t size, const RegexError *err, const char *pattern, size_t len);

int         regex_groups(const Regex *re);              // capture groups, not counting group 0
int         regex_flags(const Regex *re);               // including (?aimsx) at the start
const char *regex_group_name(const Regex *re, int group);  // NULL if unnamed
int         regex_group_index(const Regex *re, const char *name, size_t len);  // -1 if none
size_t      regex_work_size(const Regex *re, size_t text_len);  // work memory for searches in text_len bytes

enum { RE_SEARCH, RE_MATCH, RE_FULLMATCH };

// Called now and then during a long search when given (every REGEX_TICK_STEPS thread steps of the Pike VM, whose
// time is the program's size times the text's length): it may longjmp out, which leaves nothing to free.
typedef void (*RegexTick)(void *ctx);
#define REGEX_TICK_STEPS (1 << 16)
// Looks for a match in s[0..len) from byte offset start. caps gets 2 * (groups + 1) byte
// offsets, (size_t)-1 for a group that didn't take part. An empty match starting at
// not_empty_at is passed over ((size_t)-1 for none), which is how findall/sub/split move past
// an empty match. work is at least regex_work_size(re, n) bytes, any alignment, where n >= len - start.
// Never fails. tick may be NULL.
bool regex_exec(const Regex *re, const char *s, size_t len, size_t start, int mode, size_t not_empty_at,
                void *work, size_t *caps, RegexTick tick, void *ctx);

#endif
