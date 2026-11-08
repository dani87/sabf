// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// IP addresses and networks: net.ip("10.0.0.1"), net.cidr("10.0.0.0/8"). Both are ObjAddr values
// (VAL_IP, VAL_NET) holding a 128-bit number; IPv4 uses the low 32 bits. Parsing, printing and the
// is_private family follow Python's ipaddress module (3.14). Our own parser and printer, so glibc
// and musl behave the same.

#include <stdio.h>
#include <string.h>
#include "ast.h"
#include "lang.h"
#include "lexer.h"

typedef struct {
    uint64_t hi, lo;
} U128;

static int bits_of(int version) {
    return version == 4 ? 32 : 128;
}

static U128 u128(uint64_t hi, uint64_t lo) {
    U128 x = {hi, lo};
    return x;
}

static int u128_cmp(U128 a, U128 b) {
    if (a.hi != b.hi) return a.hi < b.hi ? -1 : 1;
    return (a.lo > b.lo) - (a.lo < b.lo);
}

static U128 u128_and(U128 a, U128 b) {
    return u128(a.hi & b.hi, a.lo & b.lo);
}

static U128 u128_or(U128 a, U128 b) {
    return u128(a.hi | b.hi, a.lo | b.lo);
}

// The netmask of a prefix length, within the address's bits
static U128 netmask(int version, int prefix) {
    if (version == 4) return u128(0, prefix == 0 ? 0 : (0xffffffffu << (32 - prefix)) & 0xffffffffu);
    U128 m = {0, 0};
    if (prefix >= 64) {
        m.hi = ~(uint64_t)0;
        m.lo = prefix == 64 ? 0 : ~(uint64_t)0 << (128 - prefix);
    } else if (prefix > 0) {
        m.hi = ~(uint64_t)0 << (64 - prefix);
    }
    return m;
}

static U128 hostmask(int version, int prefix) {
    U128 m = netmask(version, prefix);
    return version == 4 ? u128(0, ~m.lo & 0xffffffffu) : u128(~m.hi, ~m.lo);
}

// a + delta; false if the result leaves the address space
static bool u128_add(int version, U128 a, int64_t delta, U128 *out) {
    if (version == 4) {
        int64_t r = (int64_t)a.lo + delta;  // a.lo < 2^32, so no overflow
        if (delta > 0 && (int64_t)a.lo > INT64_MAX - delta) return false;
        if (r < 0 || r > 0xffffffffLL) return false;
        *out = u128(0, (uint64_t)r);
        return true;
    }
    U128 r = a;
    if (delta >= 0) {
        r.lo = a.lo + (uint64_t)delta;
        if (r.lo < a.lo && ++r.hi == 0) return false;
    } else {
        uint64_t d = 0 - (uint64_t)delta;
        r.lo = a.lo - d;
        if (r.lo > a.lo && r.hi-- == 0) return false;
    }
    *out = r;
    return true;
}

static Value new_addr(SabfState *S, ValueType type, int version, int prefix, U128 value) {
    ObjAddr *a = (ObjAddr *)alloc_obj(S, sizeof(ObjAddr), type);
    a->version = (uint8_t)version;
    a->prefix = (uint8_t)prefix;
    a->hi = value.hi;
    a->lo = value.lo;
    Value v;
    v.type = type;
    v.as.obj = &a->obj;
    return v;
}

// An address (net false) or a network from big-endian bytes, 4 for IPv4 or 16 for IPv6 (fw.list)
Value addr_from_bytes(SabfState *S, bool net, int version, int prefix, const uint8_t *p) {
    uint64_t hi = 0, lo = 0;
    if (version == 4) {
        for (int i = 0; i < 4; ++i) lo = (lo << 8) | p[i];
    } else {
        for (int i = 0; i < 8; ++i) hi = (hi << 8) | p[i];
        for (int i = 8; i < 16; ++i) lo = (lo << 8) | p[i];
    }
    return new_addr(S, net ? VAL_NET : VAL_IP, version, net ? prefix : bits_of(version), u128(hi, lo));
}

static U128 addr_value(const ObjAddr *a) {
    return u128(a->hi, a->lo);
}

static Value make_ip(SabfState *S, int version, U128 value) {
    return new_addr(S, VAL_IP, version, bits_of(version), value);
}

// ---- parsing ----

// Dotted IPv4 as Python reads it: four decimal parts of 1-3 digits, no leading zeros, each <= 255
static bool parse_v4(const char *s, size_t len, uint32_t *out) {
    uint32_t value = 0;
    int parts = 0;
    size_t i = 0;
    while (parts < 4) {
        size_t start = i;
        unsigned part = 0;
        while (i < len && s[i] >= '0' && s[i] <= '9' && i - start < 3) part = part * 10 + (unsigned)(s[i++] - '0');
        size_t digits = i - start;
        if (digits == 0 || part > 255 || (digits > 1 && s[start] == '0')) return false;
        value = value << 8 | part;
        if (++parts < 4) {
            if (i >= len || s[i] != '.') return false;
            i++;
        }
    }
    if (i != len) return false;
    *out = value;
    return true;
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// IPv6 as Python reads it: up to 8 groups of 1-4 hex digits, at most one "::", optionally ending
// in a dotted IPv4 address. Scope ids ("%eth0") aren't supported.
static bool parse_v6(const char *s, size_t len, U128 *out, const char **why) {
    uint16_t groups[8];
    int count = 0, gap = -1;  // gap: the group index where "::" stands
    size_t i = 0;
    *why = NULL;
    if (memchr(s, '%', len)) {
        *why = "zone ids (\"%eth0\") aren't supported";
        return false;
    }
    if (len >= 2 && s[0] == ':' && s[1] == ':') {
        gap = 0;
        i = 2;
        if (i == len) {
            memset(out, 0, sizeof(*out));
            return true;
        }
    } else if (len > 0 && s[0] == ':') {
        return false;
    }
    while (i < len) {
        // a trailing dotted IPv4 part?
        size_t end = i;
        while (end < len && s[end] != ':') end++;
        if (end == len && memchr(s + i, '.', len - i)) {
            uint32_t v4;
            if (count > 6 || !parse_v4(s + i, len - i, &v4)) return false;
            groups[count++] = (uint16_t)(v4 >> 16);
            groups[count++] = (uint16_t)v4;
            i = len;
            break;
        }
        if (end - i < 1 || end - i > 4 || count == 8) return false;
        unsigned g = 0;
        for (size_t k = i; k < end; ++k) {
            int d = hex_digit(s[k]);
            if (d < 0) return false;
            g = g << 4 | (unsigned)d;
        }
        groups[count++] = (uint16_t)g;
        i = end;
        if (i == len) break;
        i++;  // the ':'
        if (i < len && s[i] == ':') {
            if (gap >= 0) return false;  // a second "::"
            gap = count;
            i++;
        } else if (i == len) {
            return false;  // ends in a single ':'
        }
    }
    if (gap < 0 ? count != 8 : count > 7) return false;
    uint16_t full[8] = {0};
    if (gap < 0) {
        memcpy(full, groups, sizeof(full));
    } else {
        for (int k = 0; k < gap; ++k) full[k] = groups[k];
        for (int k = gap; k < count; ++k) full[8 - (count - k)] = groups[k];
    }
    U128 v = {0, 0};
    for (int k = 0; k < 4; ++k) v.hi = v.hi << 16 | full[k];
    for (int k = 4; k < 8; ++k) v.lo = v.lo << 16 | full[k];
    *out = v;
    return true;
}

// An address of either version; *version is 4 or 6
static bool parse_address(const char *s, size_t len, int *version, U128 *out, const char **why) {
    *why = NULL;
    *version = 4;
    if (len == 0 || len > 45) return false;
    if (memchr(s, ':', len)) {
        *version = 6;
        return parse_v6(s, len, out, why);
    }
    uint32_t v4;
    *version = 4;
    if (!parse_v4(s, len, &v4)) return false;
    *out = u128(0, v4);
    return true;
}

// The prefix length of an IPv4 netmask (255.255.255.0) or hostmask (0.0.0.255), or -1
static int mask_prefix(uint32_t mask) {
    for (int p = 0; p <= 32; ++p)  // a netmask first, as Python reads it
        if (mask == (uint32_t)netmask(4, p).lo) return p;
    for (int p = 0; p <= 32; ++p)
        if (mask == (uint32_t)~netmask(4, p).lo) return p;
    return -1;
}

// "addr/prefix", "addr/netmask" (IPv4) or "addr". Returns NULL, or a message (into buf).
static const char *parse_network(const char *s, size_t len, bool strict, int *version, int *prefix, U128 *out,
                                 char *buf, size_t size) {
    const char *slash = memchr(s, '/', len);
    size_t addr_len = slash ? (size_t)(slash - s) : len;
    const char *why;
    if (!parse_address(s, addr_len, version, out, &why)) {
        snprintf(buf, size, "\"%.*s\" is not a valid network%s%s", (int)(len > 100 ? 100 : len), s, why ? ": " : "",
                 why ? why : "");
        return buf;
    }
    int bits = bits_of(*version);
    *prefix = bits;
    if (slash) {
        const char *p = slash + 1;
        size_t n = len - addr_len - 1;
        bool digits = n > 0;  // any number of digits, leading zeros too, as in Python
        for (size_t k = 0; k < n && digits; ++k) digits = p[k] >= '0' && p[k] <= '9';
        uint32_t mask;
        if (digits) {
            int v = 0;
            for (size_t k = 0; k < n && v <= 128; ++k) v = v * 10 + (p[k] - '0');
            *prefix = v;
        } else if (*version == 4 && parse_v4(p, n, &mask)) {
            *prefix = mask_prefix(mask);
        } else {
            *prefix = -1;
        }
        if (*prefix < 0 || *prefix > bits) {
            snprintf(buf, size, "\"%.*s\" is not a valid network: the prefix must be 0 to %d", (int)(len > 100 ? 100 : len),
                     s, bits);
            return buf;
        }
    }
    U128 masked = u128_and(*out, netmask(*version, *prefix));
    if (strict && u128_cmp(masked, *out) != 0) {
        char text[48];  // the masked address, for the suggestion
        ObjAddr tmp;
        memset(&tmp, 0, sizeof(tmp));
        tmp.version = (uint8_t)*version;
        tmp.prefix = (uint8_t)bits;
        tmp.hi = masked.hi;
        tmp.lo = masked.lo;
        addr_text(&tmp, text);
        snprintf(buf, size, "%.*s has host bits set (the network is %s/%d; strict=false allows it)",
                 (int)(len > 100 ? 100 : len), s, text, *prefix);
        return buf;
    }
    *out = masked;
    return NULL;
}

// ---- text ----

// The address part (no prefix), as Python prints it, into buf (at least 46 bytes); returns its length
size_t addr_text(const ObjAddr *a, char *buf) {
    if (a->version == 4) {
        uint32_t v = (uint32_t)a->lo;
        return (size_t)snprintf(buf, 16, "%u.%u.%u.%u", v >> 24, (v >> 16) & 255, (v >> 8) & 255, v & 255);
    }
    uint16_t g[8];
    for (int k = 0; k < 4; ++k) g[k] = (uint16_t)(a->hi >> (48 - 16 * k));
    for (int k = 0; k < 4; ++k) g[4 + k] = (uint16_t)(a->lo >> (48 - 16 * k));
    size_t n = 0;
    if (a->hi == 0 && (a->lo >> 32) == 0xffff) {  // IPv4-mapped: ::ffff:1.2.3.4
        uint32_t v = (uint32_t)a->lo;
        return (size_t)snprintf(buf, 46, "::ffff:%u.%u.%u.%u", v >> 24, (v >> 16) & 255, (v >> 8) & 255, v & 255);
    }
    // The longest run of zero groups (the first if tied, and at least 2 long) becomes "::"
    int best = -1, best_len = 1;
    for (int k = 0; k < 8;) {
        if (g[k] != 0) {
            k++;
            continue;
        }
        int start = k;
        while (k < 8 && g[k] == 0) k++;
        if (k - start > best_len) {
            best = start;
            best_len = k - start;
        }
    }
    for (int k = 0; k < 8; ++k) {
        if (k == best) {
            n += (size_t)snprintf(buf + n, 46 - n, "::");
            k += best_len - 1;
            continue;
        }
        if (k > 0 && k != best + best_len) buf[n++] = ':';
        n += (size_t)snprintf(buf + n, 46 - n, "%x", g[k]);
    }
    buf[n] = 0;
    return n;
}

// The text of an IP or network ("10.0.0.0/8"), appended to S->scratch
void format_addr(SabfState *S, Value v) {
    char buf[64];
    const ObjAddr *a = AS_ADDR(v);
    size_t n = addr_text(a, buf);
    if (v.type == VAL_NET) n += (size_t)snprintf(buf + n, sizeof(buf) - n, "/%d", a->prefix);
    scratch_append(S, buf, n);
}

// ---- the special ranges (Python 3.14's tables) ----

// Generated from Python 3.14's ipaddress._IPv4Constants / _IPv6Constants
typedef struct {
    int  version, prefix;
    U128 value;
} Range;

static const Range private_ranges[] = {
    {4, 8, {0x0u, 0x0u}}  /* 0.0.0.0/8 */,
    {4, 8, {0x0u, 0xa000000u}}  /* 10.0.0.0/8 */,
    {4, 8, {0x0u, 0x7f000000u}}  /* 127.0.0.0/8 */,
    {4, 16, {0x0u, 0xa9fe0000u}}  /* 169.254.0.0/16 */,
    {4, 12, {0x0u, 0xac100000u}}  /* 172.16.0.0/12 */,
    {4, 24, {0x0u, 0xc0000000u}}  /* 192.0.0.0/24 */,
    {4, 31, {0x0u, 0xc00000aau}}  /* 192.0.0.170/31 */,
    {4, 24, {0x0u, 0xc0000200u}}  /* 192.0.2.0/24 */,
    {4, 16, {0x0u, 0xc0a80000u}}  /* 192.168.0.0/16 */,
    {4, 15, {0x0u, 0xc6120000u}}  /* 198.18.0.0/15 */,
    {4, 24, {0x0u, 0xc6336400u}}  /* 198.51.100.0/24 */,
    {4, 24, {0x0u, 0xcb007100u}}  /* 203.0.113.0/24 */,
    {4, 4, {0x0u, 0xf0000000u}}  /* 240.0.0.0/4 */,
    {4, 32, {0x0u, 0xffffffffu}}  /* 255.255.255.255/32 */,
    {6, 128, {0x0u, 0x1u}}  /* ::1/128 */,
    {6, 128, {0x0u, 0x0u}}  /* ::/128 */,
    {6, 96, {0x0u, 0xffff00000000u}}  /* ::ffff:0.0.0.0/96 */,
    {6, 48, {0x64ff9b00010000u, 0x0u}}  /* 64:ff9b:1::/48 */,
    {6, 64, {0x100000000000000u, 0x0u}}  /* 100::/64 */,
    {6, 23, {0x2001000000000000u, 0x0u}}  /* 2001::/23 */,
    {6, 32, {0x20010db800000000u, 0x0u}}  /* 2001:db8::/32 */,
    {6, 16, {0x2002000000000000u, 0x0u}}  /* 2002::/16 */,
    {6, 20, {0x3fff000000000000u, 0x0u}}  /* 3fff::/20 */,
    {6, 7, {0xfc00000000000000u, 0x0u}}  /* fc00::/7 */,
    {6, 10, {0xfe80000000000000u, 0x0u}}  /* fe80::/10 */,
};
static const Range private_exceptions[] = {
    {4, 32, {0x0u, 0xc0000009u}}  /* 192.0.0.9/32 */,
    {4, 32, {0x0u, 0xc000000au}}  /* 192.0.0.10/32 */,
    {6, 128, {0x2001000100000000u, 0x1u}}  /* 2001:1::1/128 */,
    {6, 128, {0x2001000100000000u, 0x2u}}  /* 2001:1::2/128 */,
    {6, 32, {0x2001000300000000u, 0x0u}}  /* 2001:3::/32 */,
    {6, 48, {0x2001000401120000u, 0x0u}}  /* 2001:4:112::/48 */,
    {6, 28, {0x2001002000000000u, 0x0u}}  /* 2001:20::/28 */,
    {6, 28, {0x2001003000000000u, 0x0u}}  /* 2001:30::/28 */,
};
static const Range shared_range[] = {
    {4, 10, {0x0u, 0x64400000u}}  /* 100.64.0.0/10 */,
};
static const Range reserved_ranges[] = {
    {4, 4, {0x0u, 0xf0000000u}}  /* 240.0.0.0/4 */,
    {6, 8, {0x0u, 0x0u}}  /* ::/8 */,
    {6, 8, {0x100000000000000u, 0x0u}}  /* 100::/8 */,
    {6, 7, {0x200000000000000u, 0x0u}}  /* 200::/7 */,
    {6, 6, {0x400000000000000u, 0x0u}}  /* 400::/6 */,
    {6, 5, {0x800000000000000u, 0x0u}}  /* 800::/5 */,
    {6, 4, {0x1000000000000000u, 0x0u}}  /* 1000::/4 */,
    {6, 3, {0x4000000000000000u, 0x0u}}  /* 4000::/3 */,
    {6, 3, {0x6000000000000000u, 0x0u}}  /* 6000::/3 */,
    {6, 3, {0x8000000000000000u, 0x0u}}  /* 8000::/3 */,
    {6, 3, {0xa000000000000000u, 0x0u}}  /* a000::/3 */,
    {6, 3, {0xc000000000000000u, 0x0u}}  /* c000::/3 */,
    {6, 4, {0xe000000000000000u, 0x0u}}  /* e000::/4 */,
    {6, 5, {0xf000000000000000u, 0x0u}}  /* f000::/5 */,
    {6, 6, {0xf800000000000000u, 0x0u}}  /* f800::/6 */,
    {6, 9, {0xfe00000000000000u, 0x0u}}  /* fe00::/9 */,
};
static const Range link_local_ranges[] = {
    {4, 16, {0x0u, 0xa9fe0000u}}  /* 169.254.0.0/16 */,
    {6, 10, {0xfe80000000000000u, 0x0u}}  /* fe80::/10 */,
};
static const Range multicast_ranges[] = {
    {4, 4, {0x0u, 0xe0000000u}}  /* 224.0.0.0/4 */,
    {6, 8, {0xff00000000000000u, 0x0u}}  /* ff00::/8 */,
};
static const Range loopback_ranges[] = {
    {4, 8, {0x0u, 0x7f000000u}}  /* 127.0.0.0/8 */,
    {6, 128, {0x0u, 0x1u}}  /* ::1/128 */,
};
static const Range unspecified_ranges[] = {
    {4, 32, {0x0u, 0x0u}}  /* 0.0.0.0/32 */,
    {6, 128, {0x0u, 0x0u}}  /* ::/128 */,
};

#define COUNT(a) ((int)(sizeof(a) / sizeof((a)[0])))

static bool in_range(int version, U128 v, const Range *r) {
    return r->version == version && u128_cmp(u128_and(v, netmask(version, r->prefix)), r->value) == 0;
}

static bool in_any(int version, U128 v, const Range *r, int n) {
    for (int i = 0; i < n; ++i)
        if (in_range(version, v, &r[i])) return true;
    return false;
}

enum { IS_PRIVATE, IS_GLOBAL, IS_LOOPBACK, IS_MULTICAST, IS_LINK_LOCAL, IS_UNSPECIFIED, IS_RESERVED, IS_COUNT };
static const char *const is_names[IS_COUNT] = {"is_private", "is_global", "is_loopback", "is_multicast",
                                               "is_link_local", "is_unspecified", "is_reserved"};

// One of the is_* properties of an address, as Python defines it (an IPv4-mapped IPv6 address
// answers for its IPv4 address)
static bool address_is(int which, int version, U128 v) {
    if (version == 6 && v.hi == 0 && (v.lo >> 32) == 0xffff) {
        version = 4;
        v = u128(0, v.lo & 0xffffffffu);
    }
    switch (which) {
        case IS_PRIVATE:
            return in_any(version, v, private_ranges, COUNT(private_ranges)) &&
                   !in_any(version, v, private_exceptions, COUNT(private_exceptions));
        case IS_GLOBAL:
            return !address_is(IS_PRIVATE, version, v) && !in_range(version, v, shared_range);
        case IS_LOOPBACK:    return in_any(version, v, loopback_ranges, COUNT(loopback_ranges));
        case IS_MULTICAST:   return in_any(version, v, multicast_ranges, COUNT(multicast_ranges));
        case IS_LINK_LOCAL:  return in_any(version, v, link_local_ranges, COUNT(link_local_ranges));
        case IS_UNSPECIFIED: return in_any(version, v, unspecified_ranges, COUNT(unspecified_ranges));
        default:             return in_any(version, v, reserved_ranges, COUNT(reserved_ranges));
    }
}

// A network's: its first and last addresses both have it, both outside the exceptions for
// is_private; is_global is not is_private, and for IPv4 not within 100.64.0.0/10 (as in Python)
static bool network_is(int which, const ObjAddr *n) {
    U128 first = addr_value(n), last = u128_or(first, hostmask(n->version, n->prefix));
    if (which == IS_GLOBAL)  // IPv4: also not inside 100.64.0.0/10 (shared address space)
        return !network_is(IS_PRIVATE, n) &&
               !(in_range(n->version, first, shared_range) && in_range(n->version, last, shared_range));
    if (which != IS_PRIVATE) return address_is(which, n->version, first) && address_is(which, n->version, last);
    bool any = false;
    for (int i = 0; i < COUNT(private_ranges) && !any; ++i)
        any = in_range(n->version, first, &private_ranges[i]) && in_range(n->version, last, &private_ranges[i]);
    for (int i = 0; i < COUNT(private_exceptions) && any; ++i)
        if (in_range(n->version, first, &private_exceptions[i]) || in_range(n->version, last, &private_exceptions[i]))
            any = false;
    return any;
}

// ---- the interpreter's hooks ----

bool addr_equal(Value a, Value b) {
    const ObjAddr *x = AS_ADDR(a), *y = AS_ADDR(b);
    return a.type == b.type && x->version == y->version && x->prefix == y->prefix && x->hi == y->hi && x->lo == y->lo;
}

// Ordering: IPv4 before IPv6, then by address, then (networks) by prefix length
int addr_compare(Value a, Value b) {
    const ObjAddr *x = AS_ADDR(a), *y = AS_ADDR(b);
    if (x->version != y->version) return x->version < y->version ? -1 : 1;
    int c = u128_cmp(addr_value(x), addr_value(y));
    return c ? c : (x->prefix > y->prefix) - (x->prefix < y->prefix);
}

uint64_t addr_hash_bits(Value v) {
    const ObjAddr *a = AS_ADDR(v);
    return a->hi * 0x9e3779b97f4a7c15u ^ a->lo ^ ((uint64_t)a->prefix << 56) ^ ((uint64_t)a->version << 48) ^
           (v.type == VAL_NET ? 0x5a5a5a5a : 0);
}

// `item in network`: an IP in it, or a network inside it (a subnet, or the same network)
bool addr_contains(Value item, Value net) {
    const ObjAddr *n = AS_ADDR(net);
    if (item.type != VAL_IP && item.type != VAL_NET) return false;
    const ObjAddr *a = AS_ADDR(item);
    if (a->version != n->version || (item.type == VAL_NET && a->prefix < n->prefix)) return false;
    return u128_cmp(u128_and(addr_value(a), netmask(n->version, n->prefix)), addr_value(n)) == 0;
}

// The number of addresses in a network, capped at INT64_MAX (for iteration)
int64_t net_count(Value net) {
    const ObjAddr *n = AS_ADDR(net);
    int host_bits = bits_of(n->version) - n->prefix;
    return host_bits >= 63 ? INT64_MAX : (int64_t)1 << host_bits;
}

static int64_t net_size(SabfState *S, Value net, int line) {
    const ObjAddr *n = AS_ADDR(net);
    int host_bits = bits_of(n->version) - n->prefix;
    if (host_bits >= 63)
        sabf_raise(S, ERR_OVERFLOW, line, "A /%d network has 2**%d addresses, too many for an int", n->prefix, host_bits);
    return (int64_t)1 << host_bits;
}

int64_t net_length(SabfState *S, Value net, int line) {
    return net_size(S, net, line);
}

// network[i]: the i-th address (negative from the end)
Value net_item(SabfState *S, Value net, int64_t i, int line) {
    const ObjAddr *n = AS_ADDR(net);
    int host_bits = bits_of(n->version) - n->prefix;
    U128 base = addr_value(n), out;
    if (i < 0) base = u128_or(base, hostmask(n->version, n->prefix));
    int64_t offset = i < 0 ? i + 1 : i;  // from the last address, -1 is +0
    uint64_t magnitude = offset < 0 ? 0 - (uint64_t)offset : (uint64_t)offset;
    if ((host_bits < 64 && magnitude >> host_bits) || !u128_add(n->version, base, offset, &out))
        sabf_raise(S, ERR_INDEX, line, "Network index out of range");
    return make_ip(S, n->version, out);
}

// ip + n, n + ip, ip - n
bool addr_binary(SabfState *S, int op, Value a, Value b, Value *out, int line) {
    if (op != TOK_PLUS && op != TOK_MINUS) return false;
    Value ip = a.type == VAL_IP ? a : b, n = a.type == VAL_IP ? b : a;
    if (ip.type != VAL_IP || !int_like(n) || (op == TOK_MINUS && a.type != VAL_IP)) return false;
    const ObjAddr *x = AS_ADDR(ip);
    int64_t delta = n.as.i;
    if (op == TOK_MINUS) {
        if (delta == INT64_MIN) sabf_raise(S, ERR_VALUE, line, "IP address out of range");
        delta = -delta;
    }
    U128 r;
    if (!u128_add(x->version, addr_value(x), delta, &r)) {
        char text[48];
        addr_text(x, text);
        sabf_raise(S, ERR_VALUE, line, "IP address out of range: %s %c %lld", text, op == TOK_PLUS ? '+' : '-',
                   (long long)n.as.i);
    }
    *out = make_ip(S, x->version, r);
    return true;
}

bool addr_attribute(SabfState *S, Value v, const char *name, Value *out) {
    const ObjAddr *a = AS_ADDR(v);
    if (strcmp(name, "version") == 0) {
        *out = make_int(a->version);
        return true;
    }
    for (int k = 0; k < IS_COUNT; ++k) {
        if (strcmp(name, is_names[k]) == 0) {
            *out = make_bool(v.type == VAL_IP ? address_is(k, a->version, addr_value(a)) : network_is(k, a));
            return true;
        }
    }
    if (v.type == VAL_IP) {
        if (strcmp(name, "ipv4_mapped") == 0) {  // 1.2.3.4 for ::ffff:1.2.3.4, else nil
            *out = a->version == 6 && a->hi == 0 && (a->lo >> 32) == 0xffff ? make_ip(S, 4, u128(0, a->lo & 0xffffffffu))
                                                                             : make_nil();
            return true;
        }
        if (strcmp(name, "packed") == 0) {  // the address in network order: 4 or 16 bytes
            uint8_t p[16];
            int n = a->version == 4 ? 4 : 16;
            for (int i = 0; i < n; ++i) {
                int shift = 8 * (n - 1 - i);  // bit offset of byte i in the 128-bit value
                p[i] = (uint8_t)(shift >= 64 ? a->hi >> (shift - 64) : a->lo >> shift);
            }
            *out = make_bytes(S, p, (size_t)n);
            return true;
        }
        return false;
    }
    if (strcmp(name, "prefix") == 0) {
        *out = make_int(a->prefix);
    } else if (strcmp(name, "netmask") == 0) {
        *out = make_ip(S, a->version, netmask(a->version, a->prefix));
    } else if (strcmp(name, "hostmask") == 0) {
        *out = make_ip(S, a->version, hostmask(a->version, a->prefix));
    } else if (strcmp(name, "first") == 0) {
        *out = make_ip(S, a->version, addr_value(a));
    } else if (strcmp(name, "last") == 0) {
        *out = make_ip(S, a->version, u128_or(addr_value(a), hostmask(a->version, a->prefix)));
    } else if (strcmp(name, "size") == 0) {
        *out = make_int(net_size(S, v, S->line));
    } else {
        return false;
    }
    return true;
}

static Value new_net(SabfState *S, int version, int prefix, U128 value) {
    return new_addr(S, VAL_NET, version, prefix, u128_and(value, netmask(version, prefix)));
}

static int prefix_arg(SabfState *S, const char *fname, Value v, int line) {
    if (!int_like(v)) sabf_raise(S, ERR_TYPE, line, "%s() prefix must be an int, not %s", fname,
                                      value_type_to_string(v.type));
    return (int)(v.as.i < -1 || v.as.i > 200 ? 200 : v.as.i);
}

#define SUBNETS_MAX 65536

Value call_addr_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                       const char *const *kwnames, int kwcount, int line) {
    if (target.type != VAL_NET) sabf_raise(S, ERR_ATTRIBUTE, line, "An ip has no method '%s'", name);
    const ObjAddr *n = AS_ADDR(target);
    int bits = bits_of(n->version);
    if (strcmp(name, "overlaps") == 0) {
        if (kwcount) sabf_raise(S, ERR_TYPE, line, "overlaps() takes no keyword arguments");
        expect_argc(S, "overlaps", argc, 1, 1, line);
        if (args[0].type != VAL_NET)
            sabf_raise(S, ERR_TYPE, line, "overlaps() needs a network, not %s", value_type_to_string(args[0].type));
        return make_bool(addr_contains(args[0], target) || addr_contains(target, args[0]));
    }
    if (strcmp(name, "subnets") == 0 || strcmp(name, "supernet") == 0) {
        static const char *const names[] = {"new_prefix"};
        argc = bind_keywords(S, name, names, 1, false, args, argc, kwnames, kwcount, line);
        expect_argc(S, name, argc, 0, 1, line);
        bool sub = name[1] == 'u' && name[2] == 'b';
        // Python's: the same prefix gives the network itself, and so does the default on a /32 (/128) or /0
        int p = argc > 0 && args[0].type != VAL_NIL ? prefix_arg(S, name, args[0], line)
                : sub ? (n->prefix < bits ? n->prefix + 1 : bits) : (n->prefix > 0 ? n->prefix - 1 : 0);
        if (sub) {
            if (p < n->prefix || p > bits)
                sabf_raise(S, ERR_VALUE, line, "subnets() new_prefix must be from %d to %d for a /%d", n->prefix, bits,
                           n->prefix);
            if (p - n->prefix > 16)
                sabf_raise(S, ERR_VALUE, line, "subnets(): a /%d has 2**%d /%d subnets, more than %d", n->prefix,
                           p - n->prefix, p, SUBNETS_MAX);
            int count = 1 << (p - n->prefix);
            Value list = new_list(S, count);
            push(S, list);
            U128 step = hostmask(n->version, p), v = addr_value(n);
            for (int i = 0; i < count; ++i) {
                push(S, new_addr(S, VAL_NET, n->version, p, v));
                list_append(S, AS_LIST(list), S->stack[S->sp - 1]);
                pop(S, 1);
                U128 next;
                if (!u128_add(n->version, u128_or(v, step), 1, &next)) break;
                v = next;
            }
            pop(S, 1);
            return list;
        }
        if (p < 0 || p > n->prefix)
            sabf_raise(S, ERR_VALUE, line, "supernet() new_prefix must be from 0 to %d for a /%d", n->prefix, n->prefix);
        return new_net(S, n->version, p, addr_value(n));
    }
    sabf_raise(S, ERR_ATTRIBUTE, line, "A network has no method '%s'", name);
}

// ---- constructors ----

static const char *ip_error(const char *s, size_t len, char *buf, size_t size) {
    int version;
    U128 v;
    const char *why;
    if (parse_address(s, len, &version, &v, &why)) return NULL;
    snprintf(buf, size, "\"%.*s\" is not a valid IP address%s%s%s", (int)(len > 100 ? 100 : len), s, why ? ": " : "",
             why ? why : "", !why && memchr(s, '/', len) ? " (for a network, use net.cidr())" : "");
    return buf;
}

// For fw.c: text as an address or, with a '/', a network (strict), into *a (its Obj header unused).
// Returns VAL_IP or VAL_NET, or VAL_NIL with a message in err.
ValueType addr_from_text(const char *s, size_t len, ObjAddr *a, char *err, size_t size) {
    int version, prefix;
    U128 v;
    const char *why;
    if (memchr(s, '/', len)) {
        if (parse_network(s, len, true, &version, &prefix, &v, err, size)) return VAL_NIL;
    } else {
        if (ip_error(s, len, err, size)) return VAL_NIL;
        parse_address(s, len, &version, &v, &why);
        prefix = bits_of(version);
    }
    a->version = (uint8_t)version;
    a->prefix = (uint8_t)prefix;
    a->hi = v.hi;
    a->lo = v.lo;
    return prefix == bits_of(version) && !memchr(s, '/', len) ? VAL_IP : VAL_NET;
}

// net.ip(text): an IPv4 or IPv6 address; net.ip(bytes): from 4 or 16 bytes in network order
Value native_net_ip(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "net.ip", argc, 1, 1, line);
    if (args[0].type == VAL_IP) return args[0];
    if (args[0].type == VAL_BYTES) {
        ObjString *b = AS_STRING(args[0]);
        if (b->len != 4 && b->len != 16)
            sabf_raise(S, ERR_VALUE, line, "net.ip() needs 4 bytes (IPv4) or 16 (IPv6), not %zu", b->len);
        return addr_from_bytes(S, false, b->len == 4 ? 4 : 6, 0, (const uint8_t *)b->chars);
    }
    if (args[0].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "net.ip() needs a string or bytes, not %s", value_type_to_string(args[0].type));
    ObjString *s = AS_STRING(args[0]);
    char buf[ERROR_MAX];
    if (ip_error(s->chars, s->len, buf, sizeof(buf))) sabf_raise(S, ERR_VALUE, line, "net.ip(): %s", buf);
    int version;
    U128 v;
    const char *why;
    parse_address(s->chars, s->len, &version, &v, &why);
    return make_ip(S, version, v);
}

// For serve.c: text as an address (no network, no brackets), or nil if it isn't one
Value ip_from_text(SabfState *S, const char *s, size_t len) {
    int version;
    U128 v;
    const char *why;
    if (!parse_address(s, len, &version, &v, &why)) return make_nil();
    return make_ip(S, version, v);
}

// net.cidr(text, strict=true): a network, "10.0.0.0/8", "10.0.0.0/255.0.0.0" or one address
Value native_net_cidr(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "net.cidr", argc, 1, 2, line);
    bool strict = argc < 2 || args[1].type == VAL_NIL || is_truthy(args[1]);
    if (args[0].type == VAL_NET) return args[0];
    if (args[0].type == VAL_IP) {
        const ObjAddr *a = AS_ADDR(args[0]);
        return new_net(S, a->version, a->prefix, addr_value(a));
    }
    if (args[0].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "net.cidr() needs a string, not %s", value_type_to_string(args[0].type));
    ObjString *s = AS_STRING(args[0]);
    char buf[ERROR_MAX];
    int version, prefix;
    U128 v;
    if (parse_network(s->chars, s->len, strict, &version, &prefix, &v, buf, sizeof(buf)))
        sabf_raise(S, ERR_VALUE, line, "net.cidr(): %s", buf);
    return new_net(S, version, prefix, v);
}

// At parse time: net.ip("literal") and net.cidr("literal", strict=<bool literal>) are checked, so
// a typo in an address is a SyntaxError before anything runs
void net_check_call(SabfState *S, const Expr *e) {
    bool ip = strcmp(e->as.method.name, "ip") == 0;
    if (!ip && strcmp(e->as.method.name, "cidr") != 0) return;
    if (e->as.method.argc < 1 || e->as.method.args[0]->kind != EXPR_STRING) return;
    const Expr *text = e->as.method.args[0];
    char buf[ERROR_MAX];
    if (ip) {
        if (ip_error(text->as.str.chars, text->as.str.len, buf, sizeof(buf)))
            sabf_raise(S, ERR_SYNTAX, e->line, "net.ip(): %s", buf);
        return;
    }
    const Expr *strict = e->as.method.argc > 1 ? e->as.method.args[1] : NULL;
    for (int k = 0; k < e->as.method.kwcount; ++k)
        if (strcmp(e->as.method.kwnames[k], "strict") == 0) strict = e->as.method.args[e->as.method.argc + k];
    if (strict && strict->kind != EXPR_BOOL) return;
    int version, prefix;
    U128 v;
    if (parse_network(text->as.str.chars, text->as.str.len, !strict || strict->as.i, &version, &prefix,
                      &v, buf, sizeof(buf)))
        sabf_raise(S, ERR_SYNTAX, e->line, "net.cidr(): %s", buf);
}
