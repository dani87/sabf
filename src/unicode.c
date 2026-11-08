// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// UTF-8 decoding and Unicode character properties. The property and case tables come from
// tools/gen_unicode.py, which reads them from Python's unicodedata, so the results match Python.

#include "unicode.h"

typedef struct {
    uint32_t start;
    int32_t  delta;   // added to the code point
    uint16_t count;   // code points in the run: start, start + stride, ...
    uint8_t  stride;  // 1, or 2 where upper and lower case letters alternate
} CaseRun;

typedef struct {
    uint16_t cp;
    uint16_t out[3];  // unused entries are 0
} CaseSpecial;

#include "unicode_tables.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

int utf8_check(const unsigned char *p, const unsigned char *end, uint32_t *cp) {
    unsigned c = p[0];
    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    int n;
    unsigned lo = 0x80, hi = 0xBF;  // allowed range for the second byte
    uint32_t value;
    if (c >= 0xC2 && c <= 0xDF) {
        n = 2;
        value = c & 0x1F;
    } else if (c >= 0xE0 && c <= 0xEF) {
        n = 3;
        value = c & 0x0F;
        if (c == 0xE0) lo = 0xA0;        // no overlong forms
        if (c == 0xED) hi = 0x9F;        // no surrogates
    } else if (c >= 0xF0 && c <= 0xF4) {
        n = 4;
        value = c & 0x07;
        if (c == 0xF0) lo = 0x90;
        if (c == 0xF4) hi = 0x8F;        // nothing above U+10FFFF
    } else {
        return -1;
    }
    for (int i = 1; i < n; ++i) {
        if (p + i >= end) return -i;
        unsigned b = p[i];
        if (i == 1 ? (b < lo || b > hi) : (b < 0x80 || b > 0xBF)) return -i;
        value = (value << 6) | (b & 0x3F);
    }
    *cp = value;
    return n;
}

uint32_t utf8_next(const char **p) {
    const unsigned char *s = (const unsigned char *)*p;
    uint32_t cp;
    int n;
    if (s[0] < 0x80) { cp = s[0]; n = 1; }
    else if (s[0] < 0xE0) { cp = ((uint32_t)(s[0] & 0x1F) << 6) | (s[1] & 0x3F); n = 2; }
    else if (s[0] < 0xF0) { cp = ((uint32_t)(s[0] & 0x0F) << 12) | ((uint32_t)(s[1] & 0x3F) << 6) | (s[2] & 0x3F); n = 3; }
    else {
        cp = ((uint32_t)(s[0] & 0x07) << 18) | ((uint32_t)(s[1] & 0x3F) << 12) |
             ((uint32_t)(s[2] & 0x3F) << 6) | (s[3] & 0x3F);
        n = 4;
    }
    *p += n;
    return cp;
}

int utf8_encode(uint32_t cp, char out[4]) {
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

size_t utf8_count(const char *s, size_t len) {
    size_t n = 0, i = 0;
    for (; len - i >= 8; i += 8) {  // 8 bytes minus the continuation bytes (10xxxxxx) among them
        uint64_t w;
        memcpy(&w, s + i, 8);
        uint64_t cont = (w & ~(w << 1) & 0x8080808080808080ull) >> 7;  // 1 in each continuation byte
        n += 8 - (size_t)((cont * 0x0101010101010101ull) >> 56);
    }
    for (; i < len; ++i)
        if (((unsigned char)s[i] & 0xC0) != 0x80) n++;
    return n;
}

bool utf8_valid(const char *s, size_t len, size_t *bad_offset) {
    const unsigned char *p = (const unsigned char *)s, *end = p + len;
    while (p < end) {
        p += ascii_prefix((const char *)p, (size_t)(end - p));
        if (p == end) break;
        uint32_t cp;
        int n = utf8_check(p, end, &cp);
        if (n < 0) {
            if (bad_offset) *bad_offset = (size_t)(p - (const unsigned char *)s);
            return false;
        }
        p += n;
    }
    return true;
}

static unsigned props_of(uint32_t cp) {
    if (cp < 0x80) return ascii_props[cp];
    size_t lo = 0, hi = COUNT(props);  // last entry with start <= cp
    while (hi - lo > 1) {
        size_t mid = (lo + hi) / 2;
        if ((props[mid] >> 8) <= cp) lo = mid;
        else hi = mid;
    }
    return props[lo] & 0xFF;
}

bool uni_isalpha(uint32_t cp)     { return props_of(cp) & U_ALPHA; }
bool uni_isdigit(uint32_t cp)     { return props_of(cp) & U_DIGIT; }
bool uni_isalnum(uint32_t cp)     { return props_of(cp) & U_ALNUM; }
bool uni_isspace(uint32_t cp)     { return props_of(cp) & U_SPACE; }
bool uni_isupper(uint32_t cp)     { return props_of(cp) & U_UPPER; }
bool uni_islower(uint32_t cp)     { return props_of(cp) & U_LOWER; }
bool uni_istitle(uint32_t cp)     { return props_of(cp) & U_TITLE; }
bool uni_iscased(uint32_t cp)     { return props_of(cp) & (U_UPPER | U_LOWER | U_TITLE); }
bool uni_isignorable(uint32_t cp) { return props_of(cp) & U_IGNORABLE; }

int uni_decimal(uint32_t cp) {
    if (cp < 0x80) return cp >= '0' && cp <= '9' ? (int)(cp - '0') : -1;
    size_t lo = 0, hi = COUNT(decimal_zeros);
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (decimal_zeros[mid] + 9 < cp) lo = mid + 1;
        else hi = mid;
    }
    if (lo < COUNT(decimal_zeros) && cp >= decimal_zeros[lo]) return (int)(cp - decimal_zeros[lo]);
    return -1;
}

static int map_case(uint32_t cp, uint32_t out[3], const CaseRun *runs, size_t run_count,
                    const CaseSpecial *special, size_t special_count) {
    for (size_t i = 0; i < special_count; ++i) {
        if (special[i].cp == cp) {
            int n = 0;
            while (n < 3 && special[i].out[n]) {
                out[n] = special[i].out[n];
                n++;
            }
            return n;
        }
    }
    size_t lo = 0, hi = run_count;  // first run that ends at or after cp
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        const CaseRun *r = &runs[mid];
        if (r->start + (uint32_t)(r->count - 1) * r->stride < cp) lo = mid + 1;
        else hi = mid;
    }
    out[0] = cp;
    if (lo < run_count) {
        const CaseRun *r = &runs[lo];
        if (cp >= r->start && (cp - r->start) % r->stride == 0) out[0] = (uint32_t)((int32_t)cp + r->delta);
    }
    return 1;
}

int uni_upper(uint32_t cp, uint32_t out[3]) {
    if (cp < 0x80) {
        out[0] = cp >= 'a' && cp <= 'z' ? cp - 32 : cp;
        return 1;
    }
    return map_case(cp, out, upper_runs, COUNT(upper_runs), upper_special, COUNT(upper_special));
}

int uni_lower(uint32_t cp, uint32_t out[3]) {
    if (cp < 0x80) {
        out[0] = cp >= 'A' && cp <= 'Z' ? cp + 32 : cp;
        return 1;
    }
    return map_case(cp, out, lower_runs, COUNT(lower_runs), lower_special, COUNT(lower_special));
}

int uni_fold_peers(uint32_t fold, uint32_t out[4]) {
    size_t lo = 0, hi = COUNT(fold_peers);  // the first entry with this fold
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (fold_peers[mid][0] < fold) lo = mid + 1;
        else hi = mid;
    }
    int n = 0;
    while (lo < COUNT(fold_peers) && fold_peers[lo][0] == fold && n < 4) out[n++] = fold_peers[lo++][1];
    return n;
}
