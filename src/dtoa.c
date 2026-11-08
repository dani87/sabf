// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Floats as text: format_float() (str, print, json) and format_fixed() ("%.*f" for f-strings).

#include <float.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "lang.h"
#include "utils.h"

// Adds one to the last digit of "[-]d.ddde+x" and drops trailing zeros, as %g would; false if it carries out of
// the first digit.
static bool digit_up(char *t) {
    char *e = strchr(t, 'e');
    for (char *p = e - 1;; --p) {
        if (*p == '.') continue;
        if (*p != '9') { ++*p; break; }
        *p = '0';
        if (p == t || p[-1] == '-') return false;
    }
    char *end = e;
    while (end[-1] == '0') --end;
    if (end[-1] == '.') --end;
    memmove(end, e, strlen(e) + 1);
    return true;
}

// The old way, for doubles outside the tables below (and compilers without 128-bit integers): any decimal of up
// to 15 digits survives a round trip through a normal double, so %.15g already gives the shortest text when
// that's 15 digits or fewer. Subnormals hold fewer digits: 5e-324, not 4.94065645841247e-324.
// A power of 2 is the exception: the gap to the next double above is twice the gap below, so the nearest
// decimal of a length can miss while the one a digit above it reads back (2^-496: 4.887898181599368e-150, not
// ...367e-150). Those are e-notation: up to 15 digits, powers of 2 between 1e-4 and 1e15 are exact.
static void format_float_printf(double d, char *buf, size_t size) {
    uint64_t bits;
    memcpy(&bits, &d, sizeof(bits));
    bool power_of_2 = (bits & (((uint64_t)1 << 52) - 1)) == 0;
    for (int precision = fabs(d) < DBL_MIN ? 1 : 15; precision <= 17; ++precision) {
        snprintf(buf, size, "%.*g", precision, d);
        if (fast_strtod(buf, NULL) == d) break;
        if (power_of_2 && strchr(buf, 'e') && size >= 32) {
            char up[32];
            snprintf(up, sizeof(up), "%.*e", precision - 1, d);
            if (digit_up(up) && fast_strtod(up, NULL) == d) {
                memcpy(buf, up, strlen(up) + 1);
                break;
            }
        }
    }
    if (!strpbrk(buf, ".e")) strncat(buf, ".0", size - strlen(buf) - 1);
}

#if defined(__SIZEOF_INT128__)
#define SHORTEST_DIGITS 1
__extension__ typedef unsigned __int128 uint128;
#include "ryu_tables.h"

// Shortest digits after Ryu (Ulf Adams, "Ryū: fast float-to-string conversion", PLDI 2018): the interval of
// decimals that read back as d is scaled by a power of 10 in 64-bit integers, and digits are dropped while its
// ends still differ. snprintf + strtod took up to three rounds of musl's exact big-number code per float.
static int pow5_bits(int e)   { return (int)(((uint32_t)e * 1217359) >> 19) + 1; }  // bits in 5^e
static int log10_pow2(int e)  { return (int)(((uint32_t)e * 78913) >> 18); }        // floor(log10(2^e))
static int log10_pow5(int e)  { return (int)(((uint32_t)e * 732923) >> 20); }       // floor(log10(5^e))

static bool divisible_by_pow5(uint64_t v, int p) {
    for (int n = 0; n < p; ++n, v /= 5)
        if (v % 5) return false;
    return true;
}

static uint64_t mul_shift(uint64_t m, const uint64_t mul[2], int j) {
    uint128 low = (uint128)m * mul[0], high = (uint128)m * mul[1];
    return (uint64_t)(((low >> 64) + high) >> (j - 64));
}

// The shortest decimal that reads back as d (finite, > 0), the closest to d if there are several: d is
// *digits * 10^*exp10, with no trailing zeros in *digits. False when d is outside the tables.
static bool shortest(double d, uint64_t *digits, int *exp10) {
    uint64_t bits;
    memcpy(&bits, &d, sizeof(bits));
    uint64_t fraction = bits & (((uint64_t)1 << 52) - 1);
    int biased = (int)(bits >> 52 & 0x7FF);
    uint64_t m2 = biased ? fraction | (uint64_t)1 << 52 : fraction;
    int e2 = (biased ? biased : 1) - 1023 - 52 - 2;  // d = 4 * m2 * 2^e2: room for the interval's ends
    bool even = (m2 & 1) == 0;                       // ties at the ends read back as d (round half to even)
    uint64_t mv = 4 * m2;
    int mm_shift = fraction != 0 || biased <= 1;     // the gap below d is half as big at a power of 2
    uint64_t vr, vp, vm;                             // d, the interval's top and bottom, scaled
    int e10;
    bool vm_zeros = false, vr_zeros = false;         // digits dropped from vm / vr so far are all 0
    if (e2 >= 0) {
        int q = log10_pow2(e2) - (e2 > 3);
        if (q >= RYU_INV_COUNT) return false;
        e10 = q;
        int j = -e2 + q + 125 + pow5_bits(q) - 1;
        vr = mul_shift(mv, RYU_INV[q], j);
        vp = mul_shift(mv + 2, RYU_INV[q], j);
        vm = mul_shift(mv - 1 - (uint64_t)mm_shift, RYU_INV[q], j);
        if (q <= 21) {  // the scaled values can only be exact when 5^q divides them
            if (mv % 5 == 0) vr_zeros = divisible_by_pow5(mv, q);
            else if (even) vm_zeros = divisible_by_pow5(mv - 1 - (uint64_t)mm_shift, q);
            else vp -= divisible_by_pow5(mv + 2, q);
        }
    } else {
        int q = log10_pow5(-e2) - (-e2 > 1);
        int i = -e2 - q;
        if (i >= RYU_POW_COUNT) return false;
        e10 = q + e2;
        int j = q - (pow5_bits(i) - 125);
        vr = mul_shift(mv, RYU_POW[i], j);
        vp = mul_shift(mv + 2, RYU_POW[i], j);
        vm = mul_shift(mv - 1 - (uint64_t)mm_shift, RYU_POW[i], j);
        if (q <= 1) {
            vr_zeros = true;
            if (even) vm_zeros = mm_shift == 1;
            else --vp;
        } else if (q < 63) {
            vr_zeros = (mv & (((uint64_t)1 << q) - 1)) == 0;  // exact when 2^q divides mv
        }
    }

    int removed = 0;
    uint64_t out;
    if (vm_zeros || vr_zeros) {  // rare: exact ends, so ties matter
        int last = 0;
        for (; vp / 10 > vm / 10; ++removed) {
            vm_zeros = vm_zeros && vm % 10 == 0;
            vr_zeros = vr_zeros && last == 0;
            last = (int)(vr % 10);
            vr /= 10, vp /= 10, vm /= 10;
        }
        if (vm_zeros) {
            for (; vm % 10 == 0; ++removed) {
                vr_zeros = vr_zeros && last == 0;
                last = (int)(vr % 10);
                vr /= 10, vp /= 10, vm /= 10;
            }
        }
        if (vr_zeros && last == 5 && vr % 2 == 0) last = 4;  // exactly halfway: to even
        out = vr + ((vr == vm && (!even || !vm_zeros)) || last >= 5);
    } else {
        bool up = false;
        if (vp / 100 > vm / 100) {
            up = vr % 100 >= 50;
            vr /= 100, vp /= 100, vm /= 100;
            removed += 2;
        }
        for (; vp / 10 > vm / 10; ++removed) {
            up = vr % 10 >= 5;
            vr /= 10, vp /= 10, vm /= 10;
        }
        out = vr + (vr == vm || up);
    }
    e10 += removed;
    while (out % 10 == 0) out /= 10, e10++;  // rounding up can end in zeros: 9.99... -> 10
    *digits = out;
    *exp10 = e10;
    return true;
}

// The digits of n into buf, most significant first; returns how many.
static int decimal_digits(uint64_t n, char buf[20]) {
    char tmp[20];
    int k = 0;
    do {
        tmp[k++] = (char)('0' + n % 10);
        n /= 10;
    } while (n);
    for (int i = 0; i < k; ++i) buf[i] = tmp[k - 1 - i];
    return k;
}

// Whether digits * 10^exp10 (from shortest(), no trailing zeros) is exactly d (finite, > 0).
static bool exact_decimal(double d, uint64_t digits, int exp10) {
    uint64_t bits;
    memcpy(&bits, &d, sizeof(bits));
    int biased = (int)(bits >> 52 & 0x7FF);
    uint64_t m = bits & (((uint64_t)1 << 52) - 1);
    if (biased) m |= (uint64_t)1 << 52;
    int e = (biased ? biased : 1) - 1075;  // d = m * 2^e
    while (!(m & 1)) m >>= 1, e++;
    if (e >= 0) {  // an integer: compare in 64 bits, else don't know
        if (exp10 < 0 || e > 63 || m > UINT64_MAX >> e) return false;
        uint128 v = digits;
        for (int i = 0; i < exp10; ++i)
            if ((v *= 10) > UINT64_MAX) return false;
        return v == (uint128)(m << e);
    }
    // m / 2^-e with m odd has exactly -e digits after the point: m * 5^-e / 10^-e
    if (exp10 != e) return false;
    uint128 v = m;
    for (int i = 0; i < -e; ++i)
        if ((v *= 5) > digits) return false;
    return v == digits;
}
#endif

#define FIXED_MAX (FIXED_TEXT - 3)  // digits format_fixed() writes at most

// a (finite, >= 0) with decimals digits after the point, as "%.*f" would write it (point: '#', a point even
// without decimals), into buf (FIXED_TEXT bytes). Rounds the shortest digits, which gives the same
// as rounding a's exact binary value unless they end exactly on the halfway 5 or the text needs more digits
// than they have; then, unless the shortest digits are exactly a, it returns -1 and the caller uses snprintf.
// Returns the length.
int format_fixed(double a, int decimals, bool point, char *buf) {
    if (!FAST(true)) return -1;  // the general route: snprintf
#ifdef SHORTEST_DIGITS
    char dig[20], num[FIXED_MAX + 1];
    int n = 1, x = 0;
    bool exact = true;
    dig[0] = '0';
    if (a != 0) {
        uint64_t out;
        int e10;
        if (!shortest(a, &out, &e10)) return -1;
        n = decimal_digits(out, dig);
        x = e10 + n - 1;
        exact = exact_decimal(a, out, e10);
    }
    if (decimals > FIXED_MAX || x + 1 + decimals > FIXED_MAX) return -1;
    int keep = x + 1 + decimals;  // digits up to the last decimal
    bool up = false;
    if (keep >= n) {
        uint64_t bits;
        memcpy(&bits, &a, sizeof(bits));
        bool power_of_2 = (bits & (((uint64_t)1 << 52) - 1)) == 0 && bits >> 52;  // a lopsided interval
        if (!exact && (keep > n || power_of_2)) return -1;
    } else if (keep >= 0) {
        int next = dig[keep] - '0';
        if (next != 5) up = next > 5;
        else if (keep + 1 < n) up = true;  // more digits after the 5, none of them a trailing 0
        else if (exact) up = keep > 0 && (dig[keep - 1] - '0') % 2;  // exactly halfway: to even
        else return -1;
    }
    int len = keep > 0 ? keep : 0;
    for (int i = 0; i < len; ++i) num[i] = i < n ? dig[i] : '0';
    if (up) {
        int i = len - 1;
        while (i >= 0 && num[i] == '9') num[i--] = '0';
        if (i >= 0) {
            num[i]++;
        } else {
            memmove(num + 1, num, (size_t)len);
            num[0] = '1';
            len++;
        }
    }
    // num holds the value * 10^decimals
    char *p = buf;
    int whole = len - decimals;
    if (whole > 0) {
        memcpy(p, num, (size_t)whole);
        p += whole;
    } else {
        *p++ = '0';
    }
    if (decimals > 0 || point) *p++ = '.';
    for (int i = len; i < decimals; ++i) *p++ = '0';
    int from = whole > 0 ? whole : 0;
    memcpy(p, num + from, (size_t)(len - from));
    p += len - from;
    *p = '\0';
    return (int)(p - buf);
#else
    (void)a, (void)decimals, (void)point, (void)buf;
    return -1;
#endif
}

// Shortest text that reads back as exactly the same double, Python-style: 0.1, 1.4142135623730951,
// 10.0 (always shows it's a float), 1e+16, inf, nan. The notation is %g's with 15 digits (17 when the
// digits need them): Python switches to an exponent at 1e16 rather than 1e15 or 1e17.
void format_float(double d, char *buf, size_t size) {
    if (isnan(d)) { snprintf(buf, size, "nan"); return; }
    if (isinf(d)) { snprintf(buf, size, d > 0 ? "inf" : "-inf"); return; }
#ifdef SHORTEST_DIGITS
    uint64_t out;
    int e10;
    char text[40], dig[20], *p = text;
    if (signbit(d)) *p++ = '-';
    if (d == 0) {
        memcpy(p, "0.0", 4);
    } else if (!FAST(shortest(fabs(d), &out, &e10))) {
        format_float_printf(d, buf, size);
        return;
    } else {
        int n = decimal_digits(out, dig);
        int x = e10 + n - 1;  // the exponent in d.ddd * 10^x
        int precision = fabs(d) < DBL_MIN || n > 15 ? n : 15;
        if (x < -4 || x >= precision) {
            *p++ = dig[0];
            if (n > 1) {
                *p++ = '.';
                memcpy(p, dig + 1, (size_t)n - 1);
                p += n - 1;
            }
            *p++ = 'e';
            *p++ = x < 0 ? '-' : '+';
            int ax = x < 0 ? -x : x;
            if (ax >= 100) *p++ = (char)('0' + ax / 100);
            *p++ = (char)('0' + ax / 10 % 10);
            *p++ = (char)('0' + ax % 10);
        } else if (x < 0) {
            *p++ = '0', *p++ = '.';
            for (int i = 0; i < -x - 1; ++i) *p++ = '0';
            memcpy(p, dig, (size_t)n);
            p += n;
        } else if (x >= n - 1) {
            memcpy(p, dig, (size_t)n);
            p += n;
            for (int i = 0; i < x - (n - 1); ++i) *p++ = '0';
            *p++ = '.', *p++ = '0';
        } else {
            memcpy(p, dig, (size_t)x + 1);
            p += x + 1;
            *p++ = '.';
            memcpy(p, dig + x + 1, (size_t)(n - x - 1));
            p += n - x - 1;
        }
        *p = '\0';
    }
    size_t len = strlen(text);
    if (len >= size) len = size - 1;
    memcpy(buf, text, len);
    buf[len] = '\0';
#else
    format_float_printf(d, buf, size);
#endif
}
