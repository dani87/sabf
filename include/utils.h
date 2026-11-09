// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#ifndef SABF_UTILS_H
#define SABF_UTILS_H

#include <stdint.h>
#include <string.h>
#include <math.h>

// A shortcut that has a general route next to it is written `if (FAST(cond))`. A test build with -DSABF_SLOW_PATHS
// turns every one off, so the tests and fuzzers can check that both routes give the same results.
#ifdef SABF_SLOW_PATHS
#define FAST(cond) (0 && (cond))
#else
#define FAST(cond) (cond)
#endif

// Float == is approximate: equal if within one part in a billion (relative), or 1e-12 near zero.
#define REL_TOL 1e-9
#define ABS_TOL 1e-12

static inline int float_eq(double a, double b) {
    if (a == b) return 1;  // also covers equal infinities
    if (isinf(a) || isinf(b)) return 0;  // else the tolerance would be infinite too
    double diff = fabs(a - b);
    double m    = fmax(fabs(a), fabs(b));
    double tol  = fmax(REL_TOL * m, ABS_TOL);
    return diff <= tol;
}

#define FLOAT_EQ(a,b) float_eq((a),(b))

// memchr, inlined and 8 bytes at a time: most searches here end within a few bytes (the next space, the next
// '"'), where a call into musl's memchr costs more than the search. Little-endian x86/ARM; else memchr.
static inline const unsigned char *find_byte(const unsigned char *p, unsigned char c, size_t n) {
#if defined(__GNUC__) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const uint64_t ones = 0x0101010101010101ull, highs = 0x8080808080808080ull, pattern = ones * c;
    for (; n >= 8; p += 8, n -= 8) {
        uint64_t w;
        memcpy(&w, p, 8);
        w ^= pattern;
        uint64_t zero = (w - ones) & ~w & highs;  // the lowest set bit marks the first byte equal to c
        if (zero) return p + (__builtin_ctzll(zero) >> 3);
    }
    for (; n; ++p, --n)
        if (*p == c) return p;
    return NULL;
#else
    return (const unsigned char *)memchr(p, c, n);
#endif
}

// memcmp(a, b, n) == 0 and the sign of memcmp, 8 bytes at a time: musl's memcmp goes byte by byte, and string
// equality, ordering and sorting all come here. Little-endian x86/ARM; else memcmp.
static inline int bytes_equal(const void *a, const void *b, size_t n) {
#if defined(__GNUC__) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    for (; n >= 8; x += 8, y += 8, n -= 8) {
        uint64_t u, v;
        memcpy(&u, x, 8);
        memcpy(&v, y, 8);
        if (u != v) return 0;
    }
    for (; n; ++x, ++y, --n)
        if (*x != *y) return 0;
    return 1;
#else
    return memcmp(a, b, n) == 0;
#endif
}

static inline int bytes_compare(const void *a, const void *b, size_t n) {
#if defined(__GNUC__) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    for (; n >= 8; x += 8, y += 8, n -= 8) {
        uint64_t u, v;
        memcpy(&u, x, 8);
        memcpy(&v, y, 8);
        if (u != v) {
            int at = __builtin_ctzll(u ^ v) >> 3;  // the first byte that differs (the lowest, little-endian)
            return x[at] < y[at] ? -1 : 1;
        }
    }
    for (; n; ++x, ++y, --n)
        if (*x != *y) return *x < *y ? -1 : 1;
    return 0;
#else
    return memcmp(a, b, n);
#endif
}

// memmem that jumps between occurrences of needle[at] (pick a byte that's rare in the haystack), then compares
// the whole needle; still finds the first occurrence.
static inline void *memmem_at(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen,
                              size_t at) {
    if (!needlelen) return (void *)haystack;  // trivially match empty needle
    if (needlelen > haystacklen) return NULL;
    const unsigned char *h = (const unsigned char *)haystack, *n = (const unsigned char *)needle;
    const unsigned char *p = h + at, *last = h + (haystacklen - needlelen) + at;
    while (p <= last) {
        p = find_byte(p, n[at], (size_t)(last - p) + 1);
        if (!p) return NULL;
        if (bytes_equal(p - at, n, needlelen)) return (void *)(p - at);
        p++;
    }
    return NULL;
}

// Portable memmem (glibc only declares it with _GNU_SOURCE, musl does by default).
static inline void *sabf_memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen) {
    return memmem_at(haystack, haystacklen, needle, needlelen, 0);
}

#endif // SABF_UTILS_H
