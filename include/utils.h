// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#ifndef SABF_UTILS_H
#define SABF_UTILS_H

#include <string.h>
#include <math.h>

#define REL_TOL 1e-6f    // ≈ six significant digits
#define ABS_TOL 1e-9f    // small floor for very small values

static inline int float_eq(float a, float b) {
    float diff = fabsf(a - b);
    float m    = fmaxf(fabsf(a), fabsf(b));
    float tol  = fmaxf(REL_TOL * m, ABS_TOL);
    return diff <= tol;
}

#define FLOAT_EQ(a,b) float_eq((a),(b))

// Portable memmem (glibc only declares it with _GNU_SOURCE, musl does by default).
static inline void *sabf_memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen) {
    if (!needlelen) return (void*)haystack; // trivially match empty needle

    const char *last = (const char *)haystack + haystacklen - needlelen;
    for (const char *p = (const char *)haystack; p <= last; ++p) {
        if (memcmp(p, needle, needlelen) == 0)
            return (void*)p;
    }
    return NULL;
}

#endif // SABF_UTILS_H
