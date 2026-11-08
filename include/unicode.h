// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// UTF-8 and Unicode character properties (src/unicode.c). SABF strings are always valid UTF-8.

#ifndef SABF_UNICODE_H
#define SABF_UNICODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define UNI_REPLACEMENT 0xFFFD

// Checks the sequence at p (p < end). Returns its length (1-4) and sets *cp if it's valid UTF-8,
// or minus the length of the invalid part to replace with one U+FFFD (Python's "replace" rule).
int utf8_check(const unsigned char *p, const unsigned char *end, uint32_t *cp);

// Decodes the character at *p in a string known to be valid, and advances *p past it.
uint32_t utf8_next(const char **p);

int    utf8_encode(uint32_t cp, char out[4]);          // returns 1-4

// How many bytes at the start of s are ASCII, checked 8 at a time.
static inline size_t ascii_prefix(const char *s, size_t len) {
    size_t i = 0;
    for (; len - i >= 8; i += 8) {
        uint64_t w;
        memcpy(&w, s + i, 8);
        if (w & 0x8080808080808080ull) break;
    }
    while (i < len && (unsigned char)s[i] < 0x80) i++;
    return i;
}
size_t utf8_count(const char *s, size_t len);          // characters in valid UTF-8
bool   utf8_valid(const char *s, size_t len, size_t *bad_offset);

bool uni_isalpha(uint32_t cp);
bool uni_isdigit(uint32_t cp);
bool uni_isalnum(uint32_t cp);
bool uni_isspace(uint32_t cp);
bool uni_isupper(uint32_t cp);
bool uni_islower(uint32_t cp);
bool uni_istitle(uint32_t cp);
bool uni_iscased(uint32_t cp);
bool uni_isignorable(uint32_t cp);  // Case_Ignorable, for the final-sigma rule in lower()
int  uni_decimal(uint32_t cp);      // 0-9 for decimal digits in any script, else -1

// Full case mapping, as Python's str.upper() / str.lower(): writes 1-3 code points, returns the count.
int uni_upper(uint32_t cp, uint32_t out[3]);
int uni_lower(uint32_t cp, uint32_t out[3]);
// The code points a regex's case folding maps to `fold` when they can't all be reached through upper() / lower()
// of each other (k, K and the Kelvin sign): writes up to 4, returns the count (0 for the other folds).
int uni_fold_peers(uint32_t fold, uint32_t out[4]);

#endif // SABF_UNICODE_H
