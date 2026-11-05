// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#ifndef SABF_UTILS_H
#define SABF_UTILS_H

#include <string.h>
#include <math.h>

// Float == is approximate: equal if within one part in a billion (relative), or 1e-12 near zero.
#define REL_TOL 1e-9
#define ABS_TOL 1e-12

static inline int float_eq(double a, double b) {
    if (a == b) return 1;  // also covers equal infinities
    double diff = fabs(a - b);
    double m    = fmax(fabs(a), fabs(b));
    double tol  = fmax(REL_TOL * m, ABS_TOL);
    return diff <= tol;
}

#define FLOAT_EQ(a,b) float_eq((a),(b))

// Portable memmem (glibc only declares it with _GNU_SOURCE, musl does by default).
static inline void *sabf_memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen) {
    if (!needlelen) return (void*)haystack; // trivially match empty needle
    if (needlelen > haystacklen) return NULL;

    // jump between occurrences of the first byte, then compare the rest
    const unsigned char *p = (const unsigned char *)haystack, *first = (const unsigned char *)needle;
    const unsigned char *last = p + haystacklen - needlelen;
    while (p <= last) {
        p = (const unsigned char *)memchr(p, *first, (size_t)(last - p) + 1);
        if (!p) return NULL;
        if (memcmp(p + 1, first + 1, needlelen - 1) == 0) return (void *)p;
        p++;
    }
    return NULL;
}

#endif // SABF_UTILS_H
