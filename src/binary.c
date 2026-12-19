// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Bytes and binary data, as in Python: bytes() chr() ord() hex() bin() oct(), n.to_bytes(), int.from_bytes(),
// bytes.fromhex(), bytes.frombase64() (and the base64 encoder that b.base64() and crypto.token() use), and the
// struct namespace (pack, unpack, unpack_from, iter_unpack, calcsize) with Python's format codes. One difference:
// a struct format must start with its byte order (@ = < > !), since Python's default, native order with C
// alignment, surprises anyone reading network data. unpack gives a list (built-ins return lists, not tuples), and a 'Q' value
// past the largest int is an OverflowError.

#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lang.h"
#include "unicode.h"

#define STRUCT_MAX 0x7fffffff  // the largest size a struct format may describe

static Value bytes_of(ObjString *s) {
    return string_value(s);
}

static const char *type_name(Value v) {
    return value_type_to_string(v.type);
}

static bool is_int(Value v) {
    return v.type == VAL_INT || v.type == VAL_BOOL;
}

// ---- bytes() chr() ord() hex() bin() oct() ----

// bytes(), bytes(n), bytes([1, 2]), bytes(b"x"), bytes("text", "utf-8", errors="strict")
static Value native_bytes(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "bytes", argc, 0, 3, line);
    bool encoding = argc > 1 && (args[1].type != VAL_NIL || (argc > 2 && args[2].type != VAL_NIL));
    if (argc == 0) return make_bytes(S, NULL, 0);
    Value x = args[0];
    if (x.type == VAL_STRING) {
        if (argc < 2 || args[1].type == VAL_NIL)
            sabf_raise(S, ERR_TYPE, line, "bytes() needs an encoding for a string (bytes(text, \"utf-8\"), or text.encode())");
        int n = argc > 2 && args[2].type != VAL_NIL ? 2 : 1;
        return call_string_method(S, x, "encode", &args[1], n, NULL, 0, line);
    }
    if (encoding) sabf_raise(S, ERR_TYPE, line, "bytes() takes an encoding only with a string, not %s", type_name(x));
    if (x.type == VAL_BYTES) return x;
    if (is_int(x)) {
        if (x.as.i < 0) sabf_raise(S, ERR_VALUE, line, "bytes() count can't be negative");
        if ((uint64_t)x.as.i > SIZE_MAX / 4) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
        ObjString *out = new_string(S, VAL_BYTES, (size_t)x.as.i, (size_t)x.as.i);
        memset(out->chars, 0, (size_t)x.as.i);
        return bytes_of(out);
    }
    if (x.type == VAL_FLOAT || x.type == VAL_NIL)
        sabf_raise(S, ERR_TYPE, line, "bytes() can't convert %s", type_name(x));
    Value items = iterable_to_list(S, x, line);
    push(S, items);
    ObjList *lst = AS_LIST(items);
    for (int i = 0; i < lst->count; ++i) {
        Value v = lst->items[i];
        if (!is_int(v)) sabf_raise(S, ERR_TYPE, line, "bytes() items must be ints, not %s", type_name(v));
        if (v.as.i < 0 || v.as.i > 255) sabf_raise(S, ERR_VALUE, line, "bytes() items must be in range(0, 256), not %lld", (long long)v.as.i);
    }
    ObjString *out = new_string(S, VAL_BYTES, (size_t)lst->count, (size_t)lst->count);
    for (int i = 0; i < lst->count; ++i) out->chars[i] = (char)lst->items[i].as.i;
    pop(S, 1);
    return bytes_of(out);
}

static Value native_chr(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "chr", argc, 1, 1, line);
    if (!is_int(args[0])) sabf_raise(S, ERR_TYPE, line, "chr() takes an int, not %s", type_name(args[0]));
    int64_t cp = args[0].as.i;
    if (cp < 0 || cp > 0x10FFFF) sabf_raise(S, ERR_VALUE, line, "chr() arg not in range(0x110000)");
    if (cp >= 0xD800 && cp <= 0xDFFF)
        sabf_raise(S, ERR_VALUE, line, "chr() can't make the surrogate U+%04llX: strings are UTF-8", (long long)cp);
    char buf[4];
    int n = utf8_encode((uint32_t)cp, buf);
    return make_text(S, buf, (size_t)n, 1);
}

static Value native_ord(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "ord", argc, 1, 1, line);
    Value x = args[0];
    if (x.type != VAL_STRING && x.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "ord() expected a string of length 1, but %s found", type_name(x));
    ObjString *s = AS_STRING(x);
    if (s->length != 1)
        sabf_raise(S, ERR_TYPE, line, "ord() expected a character, but %s of length %zu found", type_name(x), s->length);
    if (x.type == VAL_BYTES) return make_int((unsigned char)s->chars[0]);
    const char *p = s->chars;
    return make_int(utf8_next(&p));
}

// hex(255) is "0xff", bin(-5) is "-0b101", oct(8) is "0o10"
static Value int_text(SabfState *S, const char *fname, int base, const char *prefix, int argc, Value *args, int line) {
    expect_argc(S, fname, argc, 1, 1, line);
    if (!is_int(args[0])) sabf_raise(S, ERR_TYPE, line, "%s() takes an int, not %s", fname, type_name(args[0]));
    int64_t v = args[0].as.i;
    uint64_t m = v < 0 ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;
    char digits[64], out[72];
    int n = 0;
    do {
        digits[n++] = "0123456789abcdef"[m % (uint64_t)base];
        m /= (uint64_t)base;
    } while (m);
    int len = snprintf(out, sizeof(out), "%s%s", v < 0 ? "-" : "", prefix);
    while (n) out[len++] = digits[--n];
    return make_text(S, out, (size_t)len, (size_t)len);
}

static Value native_hex(SabfState *S, int argc, Value *args, int line) {
    return int_text(S, "hex", 16, "0x", argc, args, line);
}

static Value native_bin(SabfState *S, int argc, Value *args, int line) {
    return int_text(S, "bin", 2, "0b", argc, args, line);
}

static Value native_oct(SabfState *S, int argc, Value *args, int line) {
    return int_text(S, "oct", 8, "0o", argc, args, line);
}

// ---- n.to_bytes() and int.from_bytes() ----

static bool little_arg(SabfState *S, const char *fname, Value v, int line) {
    if (v.type == VAL_NIL) return false;
    if (v.type != VAL_STRING) sabf_raise(S, ERR_TYPE, line, "%s() byteorder must be a string, not %s", fname, type_name(v));
    const char *s = AS_STRING(v)->chars;
    if (strcmp(s, "little") == 0) return true;
    if (strcmp(s, "big") == 0) return false;
    sabf_raise(S, ERR_VALUE, line, "%s() byteorder must be either 'little' or 'big'", fname);
}

// n.to_bytes(length=1, byteorder="big", signed=false)
Value call_int_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                      const char *const *kwnames, int kwcount, int line) {
    if (strcmp(name, "to_bytes") != 0)
        sabf_raise(S, ERR_ATTRIBUTE, line, "Unknown method '%s' for type %s", name, type_name(target));
    static const char *const params[] = {"length", "byteorder", "signed"};
    if (argc > 2) sabf_raise(S, ERR_TYPE, line, "to_bytes() takes at most 2 positional arguments (%d given)", argc);
    argc = bind_keywords(S, name, params, 3, false, args, argc, kwnames, kwcount, line);
    int64_t length = 1;
    if (argc > 0 && args[0].type != VAL_NIL) {
        if (!is_int(args[0])) sabf_raise(S, ERR_TYPE, line, "to_bytes() length must be an int, not %s", type_name(args[0]));
        length = args[0].as.i;
        if (length < 0) sabf_raise(S, ERR_VALUE, line, "to_bytes() length argument must be non-negative");
        if ((uint64_t)length > SIZE_MAX / 4) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    }
    bool little = little_arg(S, "to_bytes", argc > 1 ? args[1] : make_nil(), line);
    bool is_signed = argc > 2 && is_truthy(args[2]);
    int64_t v = target.as.i;
    if (!is_signed && v < 0) sabf_raise(S, ERR_OVERFLOW, line, "can't convert negative int to unsigned");
    if (length < 8) {
        int bits = (int)length * 8;
        bool fits = is_signed ? (length == 0 ? v == 0 : v >= -(INT64_C(1) << (bits - 1)) && v < (INT64_C(1) << (bits - 1)))
                              : (uint64_t)v < (UINT64_C(1) << bits);
        if (!fits) sabf_raise(S, ERR_OVERFLOW, line, "int too big to convert");
    }
    ObjString *out = new_string(S, VAL_BYTES, (size_t)length, (size_t)length);
    uint64_t u = (uint64_t)v;
    for (int64_t i = 0; i < length; ++i) {
        unsigned char byte = i < 8 ? (unsigned char)(u >> (8 * i)) : v < 0 ? 0xff : 0;
        out->chars[little ? i : length - 1 - i] = (char)byte;
    }
    return bytes_of(out);
}

// int.from_bytes(data, byteorder="big", signed=false): data is bytes or a list of ints
static Value native_from_bytes(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "int.from_bytes", argc, 1, 3, line);
    Value data = args[0];
    if (data.type != VAL_BYTES) {
        if (data.type == VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "int.from_bytes() takes bytes, not a string (use .encode() or bytes.fromhex())");
        Value one[1] = {data};
        data = native_bytes(S, 1, one, line);
    }
    push(S, data);
    bool little = little_arg(S, "int.from_bytes", argc > 1 ? args[1] : make_nil(), line);
    bool is_signed = argc > 2 && is_truthy(args[2]);
    ObjString *s = AS_STRING(data);
    const unsigned char *p = (const unsigned char *)s->chars;
    size_t n = s->len;
    unsigned char b[8];
    // From the most significant byte: drop bytes that only repeat the sign
#define AT(i) p[little ? n - 1 - (i) : (i)]
    size_t start = 0;
    bool negative = is_signed && n > 0 && (AT(0) & 0x80);
    unsigned char fill = negative ? 0xff : 0;
    while (n - start > 8 && AT(start) == fill) start++;
    size_t k = n - start;
    // 8 bytes left: their top bit must be the sign (0 for unsigned), or the value needs more than 64 bits
    bool fits = k < 8 || (k == 8 && ((AT(start) & 0x80) != 0) == negative);
    if (!fits) sabf_raise(S, ERR_OVERFLOW, line, "int.from_bytes(): the value doesn't fit in a 64-bit int");
    for (size_t i = 0; i < 8; ++i) b[i] = i < 8 - k ? fill : AT(start + i - (8 - k));
#undef AT
    uint64_t u = 0;
    for (int i = 0; i < 8; ++i) u = u << 8 | b[i];
    pop(S, 1);
    return make_int((int64_t)u);
}

// bytes.fromhex("de ad be ef") is b"\xde\xad\xbe\xef": pairs of hex digits, ASCII whitespace between them
static int hex_digit(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static Value native_fromhex(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "bytes.fromhex", argc, 1, 1, line);
    Value x = args[0];
    if (x.type != VAL_STRING && x.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "bytes.fromhex() takes a string, not %s", type_name(x));
    ObjString *s = AS_STRING(x);
    const unsigned char *p = (const unsigned char *)s->chars, *end = p + s->len;
    size_t count = 0, at = 0;
    bool bad = false;
    for (const unsigned char *q = p; q < end;) {
        if (hex_space(*q)) {
            q++;
            continue;
        }
        if (hex_digit(*q) < 0) {
            bad = true, at = (size_t)(q - p);
            break;
        }
        if (q + 1 == end) {
            bad = true, at = SIZE_MAX;
            break;
        }
        if (hex_digit(q[1]) < 0) {
            bad = true, at = (size_t)(q + 1 - p);
            break;
        }
        count++;
        q += 2;
    }
    if (x.type == VAL_STRING && s->length != s->len) {  // Python points at the first non-ASCII character
        bad = true;
        size_t i = 0;
        while ((unsigned char)s->chars[i] < 0x80) i++;
        at = i;
    }
    if (bad) {
        if (at == SIZE_MAX)
            sabf_raise(S, ERR_VALUE, line, "fromhex() arg must contain an even number of hexadecimal digits");
        size_t position = x.type == VAL_STRING ? utf8_count(s->chars, at) : at;
        sabf_raise(S, ERR_VALUE, line, "non-hexadecimal number found in fromhex() arg at position %zu", position);
    }
    ObjString *out = new_string(S, VAL_BYTES, count, count);
    size_t i = 0;
    for (const unsigned char *q = p; q < end;) {
        if (hex_space(*q)) {
            q++;
            continue;
        }
        out->chars[i++] = (char)(hex_digit(q[0]) << 4 | hex_digit(q[1]));
        q += 2;
    }
    return bytes_of(out);
}

// ---- base64 (RFC 4648) ----

// n bytes as base64 into out (base64_length(n, pad) bytes): the standard alphabet, or the URL-safe one, which has
// - and _ for + and /. Without pad, the last group has no = after it (JWT, crypto.token).
size_t base64_encode(const unsigned char *in, size_t n, char *out, bool urlsafe, bool pad) {
    const char *a = urlsafe ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                            : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char *o = out;
    size_t i = 0;
    for (; n - i >= 3; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8 | in[i + 2];
        *o++ = a[v >> 18];
        *o++ = a[v >> 12 & 63];
        *o++ = a[v >> 6 & 63];
        *o++ = a[v & 63];
    }
    if (i < n) {
        uint32_t v = (uint32_t)in[i] << 16 | (n - i == 2 ? (uint32_t)in[i + 1] << 8 : 0);
        *o++ = a[v >> 18];
        *o++ = a[v >> 12 & 63];
        if (n - i == 2) *o++ = a[v >> 6 & 63];
        else if (pad) *o++ = '=';
        if (pad) *o++ = '=';
    }
    return (size_t)(o - out);
}

size_t base64_length(size_t n, bool pad) {
    return pad ? (n + 2) / 3 * 4 : n / 3 * 4 + (n % 3 ? n % 3 + 1 : 0);
}

static int base64_value(unsigned char c, bool urlsafe) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == (urlsafe ? '-' : '+')) return 62;
    if (c == (urlsafe ? '_' : '/')) return 63;
    return -1;
}

// bytes.frombase64(s, urlsafe=false): as Python's b64decode(validate=True), but whitespace anywhere is skipped
// (wrapped and PEM-style text), and with urlsafe the padding may be left out (JWT parts have none). Like Python,
// the unused bits of the last character needn't be zero.
static Value native_frombase64(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "bytes.frombase64", argc, 1, 2, line);
    Value x = args[0];
    if (x.type != VAL_STRING && x.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "bytes.frombase64() takes a string or bytes, not %s", type_name(x));
    bool urlsafe = argc > 1 && is_truthy(args[1]);
    ObjString *s = AS_STRING(x);
    const unsigned char *p = (const unsigned char *)s->chars, *end = p + s->len;
    size_t data = 0, pads = 0;  // data characters and = seen
    const char *why = NULL;
    const unsigned char *q = p;
    for (; q < end; ++q) {
        if (hex_space(*q)) continue;
        if (*q == '=') {
            if (pads == 0 && data % 4 < 2) {
                why = "padding where data belongs";
                break;
            }
            if (data % 4 + pads == 4) {
                why = "too much padding";
                break;
            }
            pads++;
        } else if (base64_value(*q, urlsafe) < 0) {
            why = "";
            break;
        } else if (pads) {
            why = "data after the padding";
            break;
        } else {
            data++;
        }
    }
    if (why) {
        size_t at = (size_t)(q - p), position = x.type == VAL_STRING ? utf8_count(s->chars, at) : at;
        if (*why)
            sabf_raise(S, ERR_VALUE, line, "bytes.frombase64(): %s at position %zu", why, position);
        const char *alphabet = urlsafe ? "URL-safe base64" : "base64";
        if (*q > ' ' && *q < 0x7f)
            sabf_raise(S, ERR_VALUE, line, "bytes.frombase64(): '%c' at position %zu is not %s", *q, position,
                       alphabet);
        sabf_raise(S, ERR_VALUE, line, "bytes.frombase64(): the character at position %zu is not %s", position,
                   alphabet);
    }
    size_t rest = data % 4;
    if (rest == 1)
        sabf_raise(S, ERR_VALUE, line, "bytes.frombase64(): the last group has one character (%zu in all)", data);
    if (rest && (pads ? rest + pads != 4 : !urlsafe))
        sabf_raise(S, ERR_VALUE, line, "bytes.frombase64(): missing padding at the end");
    size_t count = data / 4 * 3 + (rest ? rest - 1 : 0);
    ObjString *out = new_string(S, VAL_BYTES, count, count);
    uint32_t acc = 0;
    int bits = 0;
    size_t i = 0;
    for (q = p; q < end && i < count; ++q) {
        int v = base64_value(*q, urlsafe);
        if (v < 0) continue;  // whitespace or padding: checked above
        acc = (acc << 6 | (uint32_t)v) & 0xffffff;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out->chars[i++] = (char)(acc >> bits & 0xff);
        }
    }
    return bytes_of(out);
}

// ---- struct ----

typedef struct {
    const char *fname;  // "struct.pack", for errors
    const char *text;   // the format
    size_t      len;
    size_t      pos;
    bool        native;  // '@': native sizes and alignment
    bool        little;
    int         line;
} Format;

typedef struct {
    char   code;
    size_t count;  // the repeat count (the length for s and p)
    size_t size;   // of one item (s and p: 1)
    size_t align;  // padding before it, in native mode
} Item;

static bool host_little(void) {
    const uint16_t one = 1;
    unsigned char first;
    memcpy(&first, &one, 1);
    return first == 1;
}

static void SABF_NORETURN format_error(SabfState *S, const Format *f, const char *what) {
    sabf_raise(S, ERR_VALUE, f->line, "%s(): %s in struct format \"%.*s\"", f->fname, what, (int)f->len, f->text);
}

static void format_start(SabfState *S, Format *f, const char *fname, Value fmt, int line) {
    if (fmt.type != VAL_STRING && fmt.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "%s() format must be a string, not %s", fname, type_name(fmt));
    ObjString *s = AS_STRING(fmt);
    f->fname = fname;
    f->text = s->chars;
    f->len = s->len;
    f->line = line;
    char order = s->len ? s->chars[0] : '\0';
    if (!order || !strchr("@=<>!", order))
        sabf_raise(S, ERR_VALUE, line,
                   "%s(): struct format \"%.*s\" must start with its byte order: < (little-endian), > or ! "
                   "(big-endian, network), = (this machine's) or @ (this machine's, with C sizes and alignment)",
                   fname, (int)s->len, s->chars);
    f->pos = 1;
    f->native = order == '@';
    f->little = order == '<' || ((order == '@' || order == '=') && host_little());
}

// The next item, or false at the end
static bool format_next(SabfState *S, Format *f, Item *it) {
    while (f->pos < f->len && hex_space((unsigned char)f->text[f->pos])) f->pos++;
    if (f->pos >= f->len) return false;
    size_t count = 1;
    char c = f->text[f->pos];
    if (c >= '0' && c <= '9') {
        count = 0;
        while (f->pos < f->len && f->text[f->pos] >= '0' && f->text[f->pos] <= '9') {
            count = count * 10 + (size_t)(f->text[f->pos++] - '0');
            if (count > STRUCT_MAX) format_error(S, f, "a repeat count is too large");
        }
        if (f->pos >= f->len) format_error(S, f, "a repeat count needs a format code after it");
        c = f->text[f->pos];
    }
    f->pos++;
    size_t size;
    switch (c) {
        case 'x': case 'c': case 'b': case 'B': case '?': case 's': case 'p': size = 1; break;
        case 'h': case 'H': case 'e': size = 2; break;
        case 'i': case 'I': case 'f': size = 4; break;
        case 'l': case 'L': size = f->native ? sizeof(long) : 4; break;
        case 'q': case 'Q': case 'd': size = 8; break;
        case 'n': case 'N': case 'P':
            if (!f->native) {
                char what[64];
                snprintf(what, sizeof(what), "'%c' is only for @ (native) formats", c);
                format_error(S, f, what);
            }
            size = sizeof(size_t);
            break;
        default: {
            char what[64];
            if ((unsigned char)c < 0x80 && c > ' ') snprintf(what, sizeof(what), "bad code '%c'", c);
            else snprintf(what, sizeof(what), "bad character at position %zu", f->pos - 1);
            format_error(S, f, what);
        }
    }
    it->code = c;
    it->count = count;
    it->size = size;
    it->align = f->native && !strchr("xcsp?", c) ? size : 1;
    return true;
}

// The size in bytes, and the number of values to pack
static size_t format_size(SabfState *S, Format *f, size_t *values) {
    size_t total = 0, n = 0;
    Item it;
    while (format_next(S, f, &it)) {
        total = (total + it.align - 1) / it.align * it.align;
        size_t bytes = it.code == 's' || it.code == 'p' ? it.count : it.count * it.size;
        if (it.code != 'x') n += it.code == 's' || it.code == 'p' ? 1 : it.count;
        if (bytes > STRUCT_MAX - total) format_error(S, f, "the total size is too large");
        total += bytes;
    }
    f->pos = 1;
    if (values) *values = n;
    return total;
}

static void put_uint(unsigned char *p, size_t size, bool little, uint64_t v) {
    for (size_t i = 0; i < size; ++i) p[little ? i : size - 1 - i] = (unsigned char)(v >> (8 * i));
}

static uint64_t get_uint(const unsigned char *p, size_t size, bool little) {
    uint64_t v = 0;
    for (size_t i = 0; i < size; ++i) v |= (uint64_t)p[little ? i : size - 1 - i] << (8 * i);
    return v;
}

// IEEE 754 half precision, rounding half to even, as Python's PyFloat_Pack2
static bool pack_half(double x, uint16_t *out) {
    uint16_t sign = signbit(x) ? 0x8000 : 0;
    if (isnan(x)) {  // the top of the payload is kept, as in Python 3.14 (a quiet NaN if none of it fits)
        uint64_t u;
        memcpy(&u, &x, 8);
        uint16_t m = (uint16_t)((u >> 42) & 0x3ff);
        *out = sign | 0x7c00 | (m ? m : 0x200);
        return true;
    }
    x = fabs(x);
    if (isinf(x)) {
        *out = sign | 0x7c00;
        return true;
    }
    if (x == 0) {
        *out = sign;
        return true;
    }
    int e;
    frexp(x, &e);
    e -= 1;  // x = 1.m * 2^e
    if (e < -14) {  // subnormal: units of 2^-24 (a result of 1024 is the smallest normal number)
        double m = nearbyint(ldexp(x, 24));
        *out = sign | (uint16_t)m;
        return true;
    }
    double m = nearbyint((ldexp(x, -e) - 1) * 1024);
    if (m == 1024) {
        m = 0;
        e++;
    }
    if (e > 15) return false;
    *out = sign | (uint16_t)((e + 15) << 10) | (uint16_t)m;
    return true;
}

// A NaN keeps its sign and payload bits (signaling ones too), as in Python 3.14
static double nan_bits(bool negative, uint64_t payload, int shift) {
    uint64_t u = (negative ? UINT64_C(1) << 63 : 0) | UINT64_C(0x7ff) << 52 | payload << shift;
    double x;
    memcpy(&x, &u, 8);
    return x;
}

static double unpack_half(uint16_t h) {
    int e = (h >> 10) & 0x1f, m = h & 0x3ff;
    if (e == 31 && m) return nan_bits(h & 0x8000, (uint64_t)m, 42);
    double v = e == 0 ? ldexp(m, -24) : e == 31 ? INFINITY : ldexp(m + 1024, e - 25);
    return h & 0x8000 ? -v : v;
}

// Standard sizes keep a NaN's payload; native '@' converts as C does (Python's nu_float/np_float)
static uint32_t pack_float(double x, bool native) {
    uint32_t u;
    if (isnan(x) && !native) {  // without the conversion, which would make a signaling NaN quiet
        uint64_t d;
        memcpy(&d, &x, 8);
        uint32_t m = (uint32_t)((d >> 29) & 0x7fffff);
        return (signbit(x) ? UINT32_C(1) << 31 : 0) | 0x7f800000 | (m ? m : 0x400000);
    }
    float y = (float)x;
    memcpy(&u, &y, 4);
    return u;
}

static double unpack_float(uint32_t u, bool native) {
    if (!native && (u & 0x7f800000) == 0x7f800000 && (u & 0x7fffff)) return nan_bits(u >> 31, u & 0x7fffff, 29);
    float y;
    memcpy(&y, &u, 4);
    return y;
}

static void SABF_NORETURN range_error(SabfState *S, const Format *f, char code, bool is_signed, size_t size) {
    if (is_signed)
        sabf_raise(S, ERR_VALUE, f->line, "%s(): '%c' format requires %lld <= number <= %lld", f->fname, code,
                   size == 8 ? (long long)INT64_MIN : -(1LL << (8 * size - 1)),
                   size == 8 ? (long long)INT64_MAX : (1LL << (8 * size - 1)) - 1);
    sabf_raise(S, ERR_VALUE, f->line, "%s(): '%c' format requires 0 <= number <= %llu", f->fname, code,
               size == 8 ? (unsigned long long)UINT64_MAX : (1ULL << (8 * size)) - 1);
}

static void pack_one(SabfState *S, const Format *f, const Item *it, Value v, unsigned char *p) {
    char c = it->code;
    switch (c) {
        case '?':
            *p = is_truthy(v);
            return;
        case 'c':
            if (v.type != VAL_BYTES)
                sabf_raise(S, ERR_TYPE, f->line, "%s(): 'c' needs bytes of length 1, not %s", f->fname, type_name(v));
            if (AS_STRING(v)->len != 1)
                sabf_raise(S, ERR_VALUE, f->line, "%s(): 'c' needs bytes of length 1, not %zu", f->fname, AS_STRING(v)->len);
            *p = (unsigned char)AS_STRING(v)->chars[0];
            return;
        case 'e': case 'f': case 'd': {
            if (!is_number(v))
                sabf_raise(S, ERR_TYPE, f->line, "%s(): '%c' needs a number, not %s", f->fname, c, type_name(v));
            double x = as_float(v);
            if (c == 'd') {
                uint64_t u;
                memcpy(&u, &x, 8);
                put_uint(p, 8, f->little, u);
            } else if (c == 'f') {
                if (!isnan(x) && !isinf(x) && isinf((float)x))
                    sabf_raise(S, ERR_OVERFLOW, f->line, "%s(): float too large to pack with f format", f->fname);
                put_uint(p, 4, f->little, pack_float(x, f->native));
            } else {
                uint16_t h;
                if (!pack_half(x, &h))
                    sabf_raise(S, ERR_OVERFLOW, f->line, "%s(): float too large to pack with e format", f->fname);
                put_uint(p, 2, f->little, h);
            }
            return;
        }
        default: {
            if (!is_int(v))
                sabf_raise(S, ERR_TYPE, f->line, "%s(): '%c' needs an int, not %s", f->fname, c, type_name(v));
            int64_t x = v.as.i;
            bool is_signed = c == 'b' || c == 'h' || c == 'i' || c == 'l' || c == 'q' || c == 'n';
            size_t size = it->size;
            if (c != 'P' && (is_signed ? size < 8 && (x < -(INT64_C(1) << (8 * size - 1)) || x >= (INT64_C(1) << (8 * size - 1)))
                          : x < 0 || (size < 8 && (uint64_t)x >= (UINT64_C(1) << (8 * size)))))
                range_error(S, f, c, is_signed, size);
            put_uint(p, size, f->little, (uint64_t)x);
        }
    }
}

// struct.pack(fmt, *values)
static Value struct_pack(SabfState *S, int argc, Value *args, int line) {
    if (argc < 1) sabf_raise(S, ERR_TYPE, line, "struct.pack() takes a format and the values");
    Format f;
    format_start(S, &f, "struct.pack", args[0], line);
    size_t want, size = format_size(S, &f, &want);
    if ((size_t)(argc - 1) != want)
        sabf_raise(S, ERR_VALUE, line, "struct.pack(): the format takes %zu value%s, got %d", want, want == 1 ? "" : "s", argc - 1);
    ObjString *out = new_string(S, VAL_BYTES, size, size);
    unsigned char *p = (unsigned char *)out->chars;
    memset(p, 0, size);
    push(S, bytes_of(out));
    size_t at = 0;
    int next = 1;
    Item it;
    while (format_next(S, &f, &it)) {
        at = (at + it.align - 1) / it.align * it.align;
        if (it.code == 'x') {
            at += it.count;
        } else if (it.code == 's' || it.code == 'p') {
            Value v = args[next++];
            if (v.type != VAL_BYTES)
                sabf_raise(S, ERR_TYPE, line, "struct.pack(): '%c' needs bytes, not %s", it.code, type_name(v));
            ObjString *s = AS_STRING(v);
            if (it.code == 's') {
                memcpy(p + at, s->chars, s->len < it.count ? s->len : it.count);
            } else if (it.count > 0) {
                size_t n = s->len < it.count - 1 ? s->len : it.count - 1;
                memcpy(p + at + 1, s->chars, n);
                p[at] = (unsigned char)(n > 255 ? 255 : n);
            }
            at += it.count;
        } else {
            for (size_t k = 0; k < it.count; ++k, at += it.size) pack_one(S, &f, &it, args[next++], p + at);
        }
    }
    return S->stack[--S->sp];
}

// Appends v to lst (rooted)
static void add(SabfState *S, ObjList *lst, Value v) {
    push(S, v);
    list_append(S, lst, v);
    pop(S, 1);
}

static Value unpack_one(SabfState *S, const Format *f, const Item *it, const unsigned char *p) {
    char c = it->code;
    switch (c) {
        case '?': return make_bool(*p != 0);
        case 'c': return make_bytes(S, p, 1);
        case 'e': return make_float(unpack_half((uint16_t)get_uint(p, 2, f->little)));
        case 'f': return make_float(unpack_float((uint32_t)get_uint(p, 4, f->little), f->native));
        case 'd': {
            uint64_t u = get_uint(p, 8, f->little);
            double x;
            memcpy(&x, &u, 8);
            return make_float(x);
        }
        default: {
            size_t size = it->size;
            uint64_t u = get_uint(p, size, f->little);
            bool is_signed = c == 'b' || c == 'h' || c == 'i' || c == 'l' || c == 'q' || c == 'n';
            if (is_signed) {
                if (size < 8 && (u >> (8 * size - 1))) u |= ~UINT64_C(0) << (8 * size);
                return make_int((int64_t)u);
            }
            if (u > INT64_MAX)
                sabf_raise(S, ERR_OVERFLOW, f->line, "%s(): the '%c' value %llu is past the largest int (2**63 - 1)",
                           f->fname, c, (unsigned long long)u);
            return make_int((int64_t)u);
        }
    }
}

// The values in size bytes at p, which must stay put: data is rooted, and nothing here moves it
static Value unpack_at(SabfState *S, Format *f, const unsigned char *p) {
    Value result = new_list(S, 0);
    push(S, result);
    ObjList *lst = AS_LIST(result);
    size_t at = 0;
    Item it;
    while (format_next(S, f, &it)) {
        at = (at + it.align - 1) / it.align * it.align;
        if (it.code == 'x') {
            at += it.count;
        } else if (it.code == 's') {
            add(S, lst, make_bytes(S, p + at, it.count));
            at += it.count;
        } else if (it.code == 'p') {
            size_t n = it.count ? p[at] : 0;
            if (it.count && n >= it.count) n = it.count - 1;
            add(S, lst, make_bytes(S, it.count ? p + at + 1 : p, n));
            at += it.count;
        } else {
            for (size_t k = 0; k < it.count; ++k, at += it.size) add(S, lst, unpack_one(S, f, &it, p + at));
        }
    }
    f->pos = 1;
    pop(S, 1);
    return result;
}

static ObjString *data_arg(SabfState *S, const char *fname, Value v, int line) {
    if (v.type != VAL_BYTES) sabf_raise(S, ERR_TYPE, line, "%s() takes bytes, not %s", fname, type_name(v));
    return AS_STRING(v);
}

// struct.unpack(fmt, data) -> list
static Value struct_unpack(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "struct.unpack", argc, 2, 2, line);
    Format f;
    format_start(S, &f, "struct.unpack", args[0], line);
    size_t size = format_size(S, &f, NULL);
    ObjString *data = data_arg(S, "struct.unpack", args[1], line);
    if (data->len != size)
        sabf_raise(S, ERR_VALUE, line, "struct.unpack() requires a buffer of %zu bytes, not %zu", size, data->len);
    return unpack_at(S, &f, (const unsigned char *)data->chars);
}

// struct.unpack_from(fmt, data, offset=0): a negative offset counts from the end
static Value struct_unpack_from(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "struct.unpack_from", argc, 2, 3, line);
    Format f;
    format_start(S, &f, "struct.unpack_from", args[0], line);
    size_t size = format_size(S, &f, NULL);
    ObjString *data = data_arg(S, "struct.unpack_from", args[1], line);
    int64_t offset = 0, len = (int64_t)data->len;
    if (argc > 2 && args[2].type != VAL_NIL) offset = expect_int_arg(S, "struct.unpack_from", args[2], line);
    if (offset < 0) {
        if (offset + len < 0)
            sabf_raise(S, ERR_VALUE, line, "struct.unpack_from(): offset %lld out of range for %lld-byte buffer",
                       (long long)offset, (long long)len);
        offset += len;
    }
    if (offset > len)
        sabf_raise(S, ERR_VALUE, line, "struct.unpack_from(): offset %lld out of range for %lld-byte buffer",
                   (long long)offset, (long long)len);
    if ((uint64_t)(len - offset) < size)
        sabf_raise(S, ERR_VALUE, line,
                   "struct.unpack_from() requires a buffer of at least %lld bytes for unpacking %zu bytes at offset "
                   "%lld (actual buffer size is %lld)",
                   (long long)(size + (uint64_t)offset), size, (long long)offset, (long long)len);
    return unpack_at(S, &f, (const unsigned char *)data->chars + offset);
}

// struct.iter_unpack(fmt, data) -> a list of lists, one per size bytes
static Value struct_iter_unpack(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "struct.iter_unpack", argc, 2, 2, line);
    Format f;
    format_start(S, &f, "struct.iter_unpack", args[0], line);
    size_t size = format_size(S, &f, NULL);
    ObjString *data = data_arg(S, "struct.iter_unpack", args[1], line);
    if (size == 0) sabf_raise(S, ERR_VALUE, line, "struct.iter_unpack(): cannot iteratively unpack with a struct of length 0");
    if (data->len % size)
        sabf_raise(S, ERR_VALUE, line, "struct.iter_unpack() requires a buffer of a multiple of %zu bytes, not %zu", size, data->len);
    Value result = new_list(S, 0);
    push(S, result);
    for (size_t at = 0; at < data->len; at += size)
        add(S, AS_LIST(result), unpack_at(S, &f, (const unsigned char *)data->chars + at));
    pop(S, 1);
    return result;
}

// struct.calcsize(fmt)
static Value struct_calcsize(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "struct.calcsize", argc, 1, 1, line);
    Format f;
    format_start(S, &f, "struct.calcsize", args[0], line);
    return make_int((int64_t)format_size(S, &f, NULL));
}

// ---- registration ----

// A namespace of members for the built-in function named name (int.from_bytes)
static void add_members(SabfState *S, const char *name, const BuiltinSpec *specs, int count) {
    Value fn = S->globals[global_slot(S, name, strlen(name))];
    if (fn.type != VAL_NATIVE) return;
    // define_namespace replaces the global (fn stays rooted there until then); put fn back
    define_namespace(S, name, specs, count, NULL, 0);
    int slot = global_slot(S, name, strlen(name));
    AS_NATIVE(fn)->members = S->globals[slot];
    S->globals[slot] = fn;
}

void define_binary(SabfState *S) {
    static const char *const bytes_params[] = {NULL, "encoding", "errors"};
    define_builtin(S, "bytes", native_bytes, bytes_params, 3, false);
    define_builtin(S, "chr", native_chr, NULL, 0, false);
    define_builtin(S, "ord", native_ord, NULL, 0, false);
    define_builtin(S, "hex", native_hex, NULL, 0, false);
    define_builtin(S, "bin", native_bin, NULL, 0, false);
    define_builtin(S, "oct", native_oct, NULL, 0, false);
    static const char *const from_bytes_params[] = {NULL, "byteorder", "signed"};
    static const BuiltinSpec from_bytes = {"from_bytes", native_from_bytes, from_bytes_params, 3, false};
    static const char *const frombase64_params[] = {NULL, "urlsafe"};
    static const BuiltinSpec bytes_members[] = {
        {"fromhex", native_fromhex, NULL, 0, false},
        {"frombase64", native_frombase64, frombase64_params, 2, false},
    };
    add_members(S, "int", &from_bytes, 1);
    add_members(S, "bytes", bytes_members, 2);
    static const char *const unpack_from_params[] = {NULL, NULL, "offset"};
    static const BuiltinSpec specs[] = {
        {"pack", struct_pack, NULL, 0, true},
        {"unpack", struct_unpack, NULL, 0, false},
        {"unpack_from", struct_unpack_from, unpack_from_params, 3, false},
        {"iter_unpack", struct_iter_unpack, NULL, 0, false},
        {"calcsize", struct_calcsize, NULL, 0, false},
    };
    define_namespace(S, "struct", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}
