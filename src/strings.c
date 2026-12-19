// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Strings and bytes: indexing and slicing by character, the methods, f-string format specs, and
// encode() / decode(). A string's chars are valid UTF-8 (see make_string()), so a character never
// starts in the middle of another, and searching the bytes finds whole characters only.

#include <inttypes.h>
#include <stdlib.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "lang.h"
#include "unicode.h"
#include "utils.h"

static const char *type_name(Value v) {
    return value_type_to_string(v.type);
}

// "an int", "a string"
static const char *article(Value v) {
    return strchr("aeiou", type_name(v)[0]) ? "an" : "a";
}

// ---- positions ----

static bool is_continuation(char c) {
    return ((unsigned char)c & 0xC0) == 0x80;
}

// Byte offset of character `index` (0 <= index <= length).
static size_t byte_offset(const ObjString *s, size_t index) {
    if (s->length == s->len) return index;  // bytes, or ASCII text
    if (index > s->length / 2) {
        const char *q = s->chars + s->len;
        for (size_t i = s->length; i > index; --i) {
            q--;
            while (is_continuation(*q)) q--;
        }
        return (size_t)(q - s->chars);
    }
    const char *p = s->chars;
    for (size_t i = 0; i < index; ++i) {
        p++;
        while (is_continuation(*p)) p++;
    }
    return (size_t)(p - s->chars);
}

// Number of characters in the first `bytes` bytes.
static size_t char_count(const ObjString *s, size_t bytes) {
    return s->length == s->len ? bytes : utf8_count(s->chars, bytes);
}

// v[from:to] by byte offsets, which must be character boundaries. v must be rooted.
static Value substring(SabfState *S, Value v, size_t from, size_t to) {
    ObjString *s = AS_STRING(v);
    if (from == 0 && to == s->len) return v;  // strings are immutable, so sharing is safe
    if (v.type == VAL_BYTES) return make_bytes(S, (const unsigned char *)s->chars + from, to - from);
    size_t length = s->length == s->len ? to - from : utf8_count(s->chars + from, to - from);
    return make_text(S, s->chars + from, to - from, length);
}

Value string_index(SabfState *S, Value v, int64_t index, int line) {
    ObjString *s = AS_STRING(v);
    int64_t n = (int64_t)s->length, original = index;
    if (index < 0) index += n;
    if (index < 0 || index >= n)
        sabf_raise(S, ERR_INDEX, line, "%s index out of range: %" PRId64 " (length: %" PRId64 ")",
                   v.type == VAL_BYTES ? "Bytes" : "String", original, n);
    if (v.type == VAL_BYTES) return make_int((unsigned char)s->chars[index]);
    size_t from = byte_offset(s, (size_t)index);
    const char *p = s->chars + from;
    utf8_next(&p);
    return make_text(S, s->chars + from, (size_t)(p - s->chars) - from, 1);
}

// v[start::step], count characters (or bytes), as computed by slice_range() in interp.c.
Value string_slice(SabfState *S, Value v, int64_t start, int64_t step, int64_t count) {
    ObjString *s = AS_STRING(v);
    if (step == 1) return substring(S, v, byte_offset(s, (size_t)start), byte_offset(s, (size_t)(start + count)));
    if (s->length == s->len) {  // bytes or ASCII: one byte per item
        ObjString *r = new_string(S, v.type, (size_t)count, (size_t)count);
        for (int64_t i = 0; i < count; ++i) r->chars[i] = s->chars[start + i * step];
        return string_value(r);
    }
    // Walk the UTF-8 twice: once to measure the result, once to copy it.
    size_t first = byte_offset(s, (size_t)start), bytes = 0;
    for (int pass = 0; pass < 2; ++pass) {
        ObjString *r = pass ? new_string(S, VAL_STRING, bytes, (size_t)count) : NULL;
        const char *p = s->chars + first;
        char *out = r ? r->chars : NULL;
        for (int64_t i = 0; i < count; ++i) {
            const char *q = p + 1;
            while (is_continuation(*q)) q++;
            if (out) memcpy(out, p, (size_t)(q - p));
            if (out) out += q - p;
            else bytes += (size_t)(q - p);
            if (i + 1 == count) break;
            for (int64_t k = step; k > 0; --k) {  // forwards
                p++;
                while (is_continuation(*p)) p++;
            }
            for (int64_t k = step; k < 0; ++k) {  // backwards
                p--;
                while (is_continuation(*p)) p--;
            }
        }
        if (r) return string_value(r);
    }
    return v;  // not reached
}

bool string_contains(SabfState *S, Value item, Value container, int line) {
    ObjString *hay = AS_STRING(container);
    if (container.type == VAL_BYTES && (item.type == VAL_INT || item.type == VAL_BOOL)) {
        if (item.as.i < 0 || item.as.i > 255) sabf_raise(S, ERR_VALUE, line, "A byte must be in range(0, 256)");
        return find_byte((const unsigned char *)hay->chars, (unsigned char)item.as.i, hay->len) != NULL;
    }
    if (item.type != container.type)
        sabf_raise(S, ERR_TYPE, line, "Can't look for %s %s in %s %s", article(item), type_name(item),
                   article(container), type_name(container));
    ObjString *needle = AS_STRING(item);
    return sabf_memmem(hay->chars, hay->len, needle->chars, needle->len) != NULL;
}

static const char *memrmem(const char *hay, size_t hay_len, const char *needle, size_t needle_len) {
    if (needle_len > hay_len) return NULL;
    for (const char *p = hay + hay_len - needle_len;; --p) {
        if (memcmp(p, needle, needle_len) == 0) return p;
        if (p == hay) return NULL;
    }
}

// ---- method calls ----

typedef struct {
    SabfState  *S;
    Value       self;
    ObjString  *s;
    bool        bytes;
    const char *name;
    Value      *args;
    int         argc;
    int         line;
} Call;

static bool given(const Call *c, int i) {
    return i < c->argc && c->args[i].type != VAL_NIL;
}

// args[i], which must be the same type as the target (a string for a string method).
static ObjString *text_arg(const Call *c, int i) {
    Value v = c->args[i];
    if (v.type != c->self.type)
        sabf_raise(c->S, ERR_TYPE, c->line, "%s() argument %d must be %s, not %s", c->name, i + 1,
                   type_name(c->self), type_name(v));
    return AS_STRING(v);
}

static int64_t int_arg(const Call *c, int i, int64_t fallback) {
    if (!given(c, i)) return fallback;
    Value v = c->args[i];
    if (v.type != VAL_INT && v.type != VAL_BOOL)
        sabf_raise(c->S, ERR_TYPE, c->line, "%s() argument %d must be int, not %s", c->name, i + 1, type_name(v));
    return v.as.i;
}

static uint32_t next_char(const Call *c, const char **p) {
    if (c->bytes) return (unsigned char)*(*p)++;
    return utf8_next(p);
}

// Start of the character that ends at p (p > start).
static const char *prev_char(const Call *c, const char *start, const char *p) {
    p--;
    if (!c->bytes)
        while (p > start && is_continuation(*p)) p--;
    return p;
}

static bool is_space(const Call *c, uint32_t cp) {
    if (c->bytes) return cp == ' ' || (cp >= '\t' && cp <= '\r');
    return uni_isspace(cp);
}

// is_space for a byte below 0x80, which is a whole character in UTF-8 too: str adds the separators 0x1C-0x1F
static inline bool space_byte(const Call *c, unsigned char ch) {
    return ch == ' ' || (ch >= '\t' && ch <= '\r') || (!c->bytes && ch >= 0x1C && ch <= 0x1F);
}

static const char *start_of(const Call *c) {
    return c->s->chars;
}

static const char *end_of(const Call *c) {
    return c->s->chars + c->s->len;
}

// Adds self[a:b] to the list on top of the stack.
static void add_piece(const Call *c, const char *a, const char *b) {
    push(c->S, substring(c->S, c->self, (size_t)(a - start_of(c)), (size_t)(b - start_of(c))));
    list_append(c->S, AS_LIST(c->S->stack[c->S->sp - 2]), c->S->stack[c->S->sp - 1]);
    pop(c->S, 1);
}

static void reverse_list(ObjList *lst) {
    for (int i = 0, j = lst->count - 1; i < j; ++i, --j) {
        Value t = lst->items[i];
        lst->items[i] = lst->items[j];
        lst->items[j] = t;
    }
}

// The start/end arguments at args[i] and args[i + 1], as character indices, turned into a byte
// range. False if the range is empty in a way that makes find() give -1 (start past the end).
static bool range_args(const Call *c, int i, size_t *from, size_t *to) {
    int64_t n = (int64_t)c->s->length;
    int64_t start = int_arg(c, i, 0), end = int_arg(c, i + 1, n);
    if (end > n) end = n;
    else if (end < 0 && (end += n) < 0) end = 0;
    if (start < 0 && (start += n) < 0) start = 0;
    if (start > n || end < start) return false;
    *from = byte_offset(c->s, (size_t)start);
    *to = *from + byte_offset(c->s, (size_t)end) - byte_offset(c->s, (size_t)start);
    return true;
}

static const char *skip_space(const Call *c, const char *p, const char *end, bool space) {
    while (p < end) {
        unsigned char ch = (unsigned char)*p;
        if (ch < 0x80) {
            if (space_byte(c, ch) != space) break;
            p++;
            continue;
        }
        const char *q = p;
        if (is_space(c, next_char(c, &q)) != space) break;
        p = q;
    }
    return p;
}

static const char *skip_space_back(const Call *c, const char *start, const char *p, bool space) {
    while (p > start) {
        unsigned char ch = (unsigned char)p[-1];
        if (ch < 0x80) {
            if (space_byte(c, ch) != space) break;
            p--;
            continue;
        }
        const char *r = prev_char(c, start, p), *q = r;
        if (is_space(c, next_char(c, &q)) != space) break;
        p = r;
    }
    return p;
}

// split() and rsplit(), as in Python: no separator splits on runs of whitespace.
static Value split(Call *c, bool right) {
    int64_t maxsplit = int_arg(c, 1, -1);
    if (maxsplit < 0) maxsplit = INT64_MAX;
    ObjString *sep = given(c, 0) ? text_arg(c, 0) : NULL;
    if (sep && sep->len == 0) sabf_raise(c->S, ERR_VALUE, c->line, "Empty separator");

    push(c->S, new_list(c->S, 0));
    const char *start = start_of(c), *end = end_of(c);
    if (!sep && !right) {
        const char *p = start;
        while (maxsplit-- > 0) {
            p = skip_space(c, p, end, true);
            if (p == end) break;
            const char *word = p;
            p = skip_space(c, p, end, false);
            add_piece(c, word, p);
        }
        if (p < end) {
            p = skip_space(c, p, end, true);
            if (p < end) add_piece(c, p, end);
        }
    } else if (!sep) {
        const char *q = end;
        while (maxsplit-- > 0) {
            q = skip_space_back(c, start, q, true);
            if (q == start) break;
            const char *word_end = q;
            q = skip_space_back(c, start, q, false);
            add_piece(c, q, word_end);
        }
        if (q > start) {
            q = skip_space_back(c, start, q, true);
            if (q > start) add_piece(c, start, q);
        }
    } else if (!right) {
        const char *p = start, *hit;
        while (maxsplit-- > 0 && (hit = sabf_memmem(p, (size_t)(end - p), sep->chars, sep->len))) {
            add_piece(c, p, hit);
            p = hit + sep->len;
        }
        add_piece(c, p, end);
    } else {
        const char *q = end, *hit;
        while (maxsplit-- > 0 && (hit = memrmem(start, (size_t)(q - start), sep->chars, sep->len))) {
            add_piece(c, hit + sep->len, q);
            q = hit;
        }
        add_piece(c, start, q);
    }
    Value result = c->S->stack[c->S->sp - 1];
    if (right) reverse_list(AS_LIST(result));
    pop(c->S, 1);
    return result;
}

static bool is_line_break(const Call *c, uint32_t cp) {
    if (cp == '\n' || cp == '\r') return true;
    if (c->bytes) return false;
    return cp == 0x0B || cp == 0x0C || (cp >= 0x1C && cp <= 0x1E) || cp == 0x85 || cp == 0x2028 || cp == 0x2029;
}

static Value m_splitlines(Call *c) {
    bool keepends = c->argc > 0 && is_truthy(c->args[0]);
    push(c->S, new_list(c->S, 0));
    const char *p = start_of(c), *end = end_of(c);
    bool ascii = FAST(c->s->length == c->s->len);  // bytes or ASCII text: a byte is a character
    while (p < end) {
        const char *line = p, *eol = NULL, *next = end;
        while (p < end) {
            const char *q = p;
            uint32_t cp = ascii ? (unsigned char)*q++ : next_char(c, &q);
            if ((cp <= 0x1E || (!ascii && cp >= 0x85)) && is_line_break(c, cp)) {
                eol = p;
                next = cp == '\r' && q < end && *q == '\n' ? q + 1 : q;
                break;
            }
            p = q;
        }
        if (!eol) {
            add_piece(c, line, end);
            break;
        }
        add_piece(c, line, keepends ? next : eol);
        p = next;
    }
    Value result = c->S->stack[c->S->sp - 1];
    pop(c->S, 1);
    return result;
}

static Value m_split(Call *c)  { return split(c, false); }
static Value m_rsplit(Call *c) { return split(c, true); }

static Value m_join(Call *c) {
    SabfState *S = c->S;
    Value items = c->args[0];
    if (!IS_SEQ(items)) items = iterable_to_list(S, items, c->line);
    push(S, items);
    ObjList *lst = AS_LIST(items);
    size_t len = 0, length = 0;
    for (int i = 0; i < lst->count; ++i) {
        Value item = lst->items[i];
        if (item.type != c->self.type)
            sabf_raise(S, ERR_TYPE, c->line, "join() needs %s items, but item %d is %s %s", type_name(c->self), i,
                       article(item), type_name(item));
        len += AS_STRING(item)->len;
        length += AS_STRING(item)->length;
    }
    if (lst->count > 1) {
        size_t gaps = (size_t)lst->count - 1;
        if (c->s->len && gaps > (SIZE_MAX / 4 - len) / c->s->len)
            sabf_raise(S, ERR_MEMORY, c->line, "Out of memory: joined %s too large", type_name(c->self));
        len += gaps * c->s->len;
        length += gaps * c->s->length;
    }
    ObjString *out = new_string(S, c->self.type, len, length);
    char *q = out->chars;
    for (int i = 0; i < lst->count; ++i) {
        if (i) {
            memcpy(q, c->s->chars, c->s->len);
            q += c->s->len;
        }
        ObjString *item = AS_STRING(lst->items[i]);
        memcpy(q, item->chars, item->len);
        q += item->len;
    }
    pop(S, 1);
    return string_value(out);
}

// For strip(): is the character [a, b) one to remove?
static bool strip_match(const Call *c, const ObjString *chars, const char *a, const char *b, uint32_t cp) {
    if (!chars) return is_space(c, cp);
    return sabf_memmem(chars->chars, chars->len, a, (size_t)(b - a)) != NULL;
}

static Value strip(Call *c, bool left, bool right) {
    ObjString *chars = given(c, 0) ? text_arg(c, 0) : NULL;
    const char *a = start_of(c), *b = end_of(c);
    if (!chars) {  // whitespace: skip_space handles ASCII without decoding
        if (left) a = skip_space(c, a, b, true);
        if (right) b = skip_space_back(c, a, b, true);
        return substring(c->S, c->self, (size_t)(a - start_of(c)), (size_t)(b - start_of(c)));
    }
    while (left && a < b) {
        const char *q = a;
        uint32_t cp = next_char(c, &q);
        if (!strip_match(c, chars, a, q, cp)) break;
        a = q;
    }
    while (right && b > a) {
        const char *r = prev_char(c, a, b), *q = r;
        uint32_t cp = next_char(c, &q);
        if (!strip_match(c, chars, r, b, cp)) break;
        b = r;
    }
    return substring(c->S, c->self, (size_t)(a - start_of(c)), (size_t)(b - start_of(c)));
}

static Value m_strip(Call *c)  { return strip(c, true, true); }
static Value m_lstrip(Call *c) { return strip(c, true, false); }
static Value m_rstrip(Call *c) { return strip(c, false, true); }

static void SABF_NORETURN too_large(const Call *c) {
    sabf_raise(c->S, ERR_MEMORY, c->line, "Out of memory: result of %s() too large", c->name);
}

static Value m_replace(Call *c) {
    ObjString *old = text_arg(c, 0), *new = text_arg(c, 1);
    int64_t count = int_arg(c, 2, -1);
    if (count < 0) count = INT64_MAX;
    const char *start = start_of(c), *end = end_of(c);

    // how many replacements, and the result's size
    uint64_t k = 0;
    if (old->len == 0) {
        k = (uint64_t)count < c->s->length + 1 ? (uint64_t)count : c->s->length + 1;
    } else {
        for (const char *p = start, *hit; k < (uint64_t)count &&
             (hit = sabf_memmem(p, (size_t)(end - p), old->chars, old->len)); p = hit + old->len)
            k++;
    }
    if (k == 0) return c->self;
    if (new->len && k > (SIZE_MAX / 4 - c->s->len) / new->len) too_large(c);
    size_t len = c->s->len - k * old->len + k * new->len;
    size_t length = c->s->length - k * old->length + k * new->length;
    ObjString *out = new_string(c->S, c->self.type, len, length);
    char *q = out->chars;
    const char *p = start;
    for (uint64_t i = 0; i < k; ++i) {
        const char *hit = p;
        if (old->len) {
            hit = sabf_memmem(p, (size_t)(end - p), old->chars, old->len);
        } else if (i > 0) {  // empty `old`: before every character, and at the end
            next_char(c, &hit);
        }
        memcpy(q, p, (size_t)(hit - p));
        q += hit - p;
        memcpy(q, new->chars, new->len);
        q += new->len;
        p = hit + old->len;
    }
    memcpy(q, p, (size_t)(end - p));
    return string_value(out);
}

static bool has_affix(const Call *c, const ObjString *affix, size_t from, size_t to, bool suffix) {
    if (affix->len > to - from) return false;
    return memcmp(c->s->chars + (suffix ? to - affix->len : from), affix->chars, affix->len) == 0;
}

// startswith(x) / endswith(x), where x is a string or a list or tuple of them; optional start and end.
static Value affix_check(Call *c, bool suffix) {
    size_t from, to;
    Value arg = c->args[0];
    bool found = false;
    bool ok = range_args(c, 1, &from, &to);
    if (IS_SEQ(arg)) {
        ObjList *lst = AS_LIST(arg);
        for (int i = 0; i < lst->count; ++i) {
            if (lst->items[i].type != c->self.type)
                sabf_raise(c->S, ERR_TYPE, c->line, "%s() needs %s %s or a list or tuple of them, but item %d is %s %s",
                           c->name, article(c->self), type_name(c->self), i, article(lst->items[i]),
                           type_name(lst->items[i]));
            if (ok && has_affix(c, AS_STRING(lst->items[i]), from, to, suffix)) found = true;
        }
    } else {
        if (arg.type != c->self.type)
            sabf_raise(c->S, ERR_TYPE, c->line, "%s() needs %s %s or a list or tuple of them, not %s", c->name,
                       article(c->self), type_name(c->self), type_name(arg));
        found = ok && has_affix(c, AS_STRING(arg), from, to, suffix);
    }
    return make_bool(found);
}

static Value m_startswith(Call *c) { return affix_check(c, false); }
static Value m_endswith(Call *c)   { return affix_check(c, true); }

// find(sub, start, end) and friends: the character index, or -1.
static int64_t find(Call *c, bool right) {
    ObjString *sub = text_arg(c, 0);
    size_t from, to;
    if (!range_args(c, 1, &from, &to)) return -1;
    const char *hay = c->s->chars + from, *hit;
    if (right) hit = memrmem(hay, to - from, sub->chars, sub->len);
    else hit = sabf_memmem(hay, to - from, sub->chars, sub->len);
    if (!hit) return -1;
    return (int64_t)char_count(c->s, (size_t)(hit - c->s->chars));
}

static Value m_find(Call *c)  { return make_int(find(c, false)); }
static Value m_rfind(Call *c) { return make_int(find(c, true)); }

static Value m_index(Call *c) {
    int64_t i = find(c, c->name[0] == 'r');
    if (i < 0) sabf_raise(c->S, ERR_VALUE, c->line, "Substring not found");
    return make_int(i);
}

static Value m_count(Call *c) {
    ObjString *sub = text_arg(c, 0);
    size_t from, to;
    if (!range_args(c, 1, &from, &to)) return make_int(0);
    if (sub->len == 0) return make_int((int64_t)char_count(c->s, to) - (int64_t)char_count(c->s, from) + 1);
    int64_t n = 0;
    const char *p = c->s->chars + from, *end = c->s->chars + to, *hit;
    while ((hit = sabf_memmem(p, (size_t)(end - p), sub->chars, sub->len))) {
        n++;
        p = hit + sub->len;
    }
    return make_int(n);
}

// Σ lowercases to ς at the end of a word: after a cased letter and not before one, skipping
// case-ignorable characters such as apostrophes (Unicode's Final_Sigma rule, as Python does it).
static bool final_sigma(const Call *c, const char *at, const char *after) {
    const char *start = start_of(c), *end = end_of(c);
    bool cased_before = false;
    for (const char *q = at; q > start;) {
        const char *r = prev_char(c, start, q), *t = r;
        uint32_t cp = utf8_next(&t);
        if (!uni_isignorable(cp)) {
            cased_before = uni_iscased(cp);
            break;
        }
        q = r;
    }
    if (!cased_before) return false;
    for (const char *t = after; t < end;) {
        uint32_t cp = utf8_next(&t);
        if (!uni_isignorable(cp)) return !uni_iscased(cp);
    }
    return true;
}

// Changes the case of ASCII letters in n bytes, 8 at a time; bytes from 0x80 up stay as they are. Per byte:
// adding 0x80 - 'a' sets the top bit from 'a' up, adding 0x80 - 'z' - 1 from past 'z' up; no carry reaches
// the next byte, as every byte of a word on the fast path is below 0x80.
static void ascii_case(char *out, const char *in, size_t n, bool upper) {
    const uint64_t ones = 0x0101010101010101ull, highs = ones * 0x80;
    char first = upper ? 'a' : 'A', last = upper ? 'z' : 'Z';
    uint64_t from = ones * (uint64_t)(0x80 - first), past = ones * (uint64_t)(0x80 - last - 1);
    size_t i = 0;
    for (; n - i >= 8; i += 8) {
        uint64_t w;
        memcpy(&w, in + i, 8);
        if (w & highs) break;
        w ^= ((w + from) & ~(w + past) & highs) >> 2;  // 0x20 where the byte is a letter to change
        memcpy(out + i, &w, 8);
    }
    for (; i < n; ++i) {
        char ch = in[i];
        out[i] = ch >= first && ch <= last ? (char)(ch ^ 0x20) : ch;
    }
}

static Value change_case(Call *c, bool upper) {
    SabfState *S = c->S;
    if (FAST(c->s->length == c->s->len)) {  // bytes or ASCII text: one byte each way
        ObjString *out = new_string(S, c->self.type, c->s->len, c->s->len);
        ascii_case(out->chars, c->s->chars, c->s->len, upper);
        return string_value(out);
    }
    scratch_reset(S);
    const char *p = start_of(c), *end = end_of(c);
    size_t length = 0;
    while (p < end) {
        const char *at = p;
        uint32_t cp = next_char(c, &p), out[3];
        int n;
        if (c->bytes) {
            out[0] = upper ? (cp >= 'a' && cp <= 'z' ? cp - 32 : cp) : (cp >= 'A' && cp <= 'Z' ? cp + 32 : cp);
            n = 1;
        } else if (!upper && cp == 0x3A3) {
            out[0] = final_sigma(c, at, p) ? 0x3C2 : 0x3C3;
            n = 1;
        } else {
            n = upper ? uni_upper(cp, out) : uni_lower(cp, out);
        }
        for (int i = 0; i < n; ++i) {
            char buf[4];
            if (c->bytes) {
                buf[0] = (char)out[i];
                scratch_append(S, buf, 1);
            } else {
                scratch_append(S, buf, (size_t)utf8_encode(out[i], buf));
            }
            length++;
        }
    }
    if (c->bytes) return make_bytes(S, (const unsigned char *)S->scratch, S->scratch_len);
    return make_text(S, S->scratch, S->scratch_len, length);
}

static Value m_upper(Call *c) { return change_case(c, true); }
static Value m_lower(Call *c) { return change_case(c, false); }

static Value m_removeprefix(Call *c) {
    ObjString *affix = text_arg(c, 0);
    if (!has_affix(c, affix, 0, c->s->len, false)) return c->self;
    return substring(c->S, c->self, affix->len, c->s->len);
}

static Value m_removesuffix(Call *c) {
    ObjString *affix = text_arg(c, 0);
    if (!has_affix(c, affix, 0, c->s->len, true)) return c->self;
    return substring(c->S, c->self, 0, c->s->len - affix->len);
}

// partition(sep) -> [before, sep, after]; rpartition splits at the last sep.
static Value partition(Call *c, bool right) {
    ObjString *sep = text_arg(c, 0);
    if (sep->len == 0) sabf_raise(c->S, ERR_VALUE, c->line, "Empty separator");
    const char *start = start_of(c), *end = end_of(c);
    const char *hit = right ? memrmem(start, c->s->len, sep->chars, sep->len)
                            : sabf_memmem(start, c->s->len, sep->chars, sep->len);
    push(c->S, new_list(c->S, 3));
    if (hit) {
        add_piece(c, start, hit);
        add_piece(c, hit, hit + sep->len);
        add_piece(c, hit + sep->len, end);
    } else if (right) {
        add_piece(c, start, start);
        add_piece(c, start, start);
        add_piece(c, start, end);
    } else {
        add_piece(c, start, end);
        add_piece(c, end, end);
        add_piece(c, end, end);
    }
    Value result = c->S->stack[c->S->sp - 1];
    pop(c->S, 1);
    return result;
}

static Value m_partition(Call *c)  { return partition(c, false); }
static Value m_rpartition(Call *c) { return partition(c, true); }

static bool ascii_digit(uint32_t c) { return c >= '0' && c <= '9'; }
static bool ascii_alpha(uint32_t c) { return (c | 32) >= 'a' && (c | 32) <= 'z'; }
static bool ascii_alnum(uint32_t c) { return ascii_digit(c) || ascii_alpha(c); }
static bool ascii_space(uint32_t c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
static bool ascii_upper(uint32_t c) { return c >= 'A' && c <= 'Z'; }
static bool ascii_lower(uint32_t c) { return c >= 'a' && c <= 'z'; }
static bool never(uint32_t c) { (void)c; return false; }

// isdigit() and friends: true if there is at least one character and all of them match.
static Value all_chars(Call *c, bool (*text_test)(uint32_t), bool (*bytes_test)(uint32_t)) {
    bool (*test)(uint32_t) = c->bytes ? bytes_test : text_test;
    const char *p = start_of(c), *end = end_of(c);
    if (p == end) return make_bool(0);
    while (p < end)
        if (!test(next_char(c, &p))) return make_bool(0);
    return make_bool(1);
}

static Value m_isdigit(Call *c) { return all_chars(c, uni_isdigit, ascii_digit); }
static Value m_isalpha(Call *c) { return all_chars(c, uni_isalpha, ascii_alpha); }
static Value m_isalnum(Call *c) { return all_chars(c, uni_isalnum, ascii_alnum); }
static Value m_isspace(Call *c) { return all_chars(c, uni_isspace, ascii_space); }

// isupper(): has a cased character, and none is lowercase or titlecase (islower() the other way).
static Value cased_check(Call *c, bool upper) {
    bool (*want)(uint32_t) = c->bytes ? (upper ? ascii_upper : ascii_lower) : (upper ? uni_isupper : uni_islower);
    bool (*other)(uint32_t) = c->bytes ? (upper ? ascii_lower : ascii_upper) : (upper ? uni_islower : uni_isupper);
    bool (*title)(uint32_t) = c->bytes ? never : uni_istitle;
    bool cased = false;
    for (const char *p = start_of(c), *end = end_of(c); p < end;) {
        uint32_t cp = next_char(c, &p);
        if (other(cp) || title(cp)) return make_bool(0);
        if (want(cp)) cased = true;
    }
    return make_bool(cased);
}

static Value m_isupper(Call *c) { return cased_check(c, true); }
static Value m_islower(Call *c) { return cased_check(c, false); }

// ljust / rjust / center: pad to `width` characters with a fill character (a space by default).
static Value pad(Call *c, int which) {
    int64_t width = int_arg(c, 0, 0);
    if (c->args[0].type == VAL_NIL)
        sabf_raise(c->S, ERR_TYPE, c->line, "%s() argument 1 must be int, not nil", c->name);
    const char *fill = " ";
    size_t fill_len = 1;
    if (given(c, 1)) {
        ObjString *f = text_arg(c, 1);
        if (f->length != 1)
            sabf_raise(c->S, ERR_TYPE, c->line, "%s() fill must be exactly one character", c->name);
        fill = f->chars;
        fill_len = f->len;
    }
    if (width <= (int64_t)c->s->length) return c->self;
    uint64_t total = (uint64_t)width - c->s->length;
    if (total > (SIZE_MAX / 4 - c->s->len) / fill_len) too_large(c);
    uint64_t left = which == '<' ? 0 : which == '>' ? total : total / 2 + (total & (uint64_t)width & 1);
    ObjString *out = new_string(c->S, c->self.type, c->s->len + total * fill_len, (size_t)width);
    char *q = out->chars;
    for (uint64_t i = 0; i < left; ++i, q += fill_len) memcpy(q, fill, fill_len);
    memcpy(q, c->s->chars, c->s->len);
    q += c->s->len;
    for (uint64_t i = left; i < total; ++i, q += fill_len) memcpy(q, fill, fill_len);
    return string_value(out);
}

static Value m_ljust(Call *c)  { return pad(c, '<'); }
static Value m_rjust(Call *c)  { return pad(c, '>'); }
static Value m_center(Call *c) { return pad(c, '^'); }

// zfill(width): zeros on the left, after a leading sign. "-42".zfill(5) is "-0042".
static Value m_zfill(Call *c) {
    if (c->args[0].type == VAL_NIL) sabf_raise(c->S, ERR_TYPE, c->line, "zfill() argument 1 must be int, not nil");
    int64_t width = int_arg(c, 0, 0);
    if (width <= (int64_t)c->s->length) return c->self;
    uint64_t zeros = (uint64_t)width - c->s->length;
    if (zeros > SIZE_MAX / 4 - c->s->len) too_large(c);
    ObjString *out = new_string(c->S, c->self.type, c->s->len + zeros, (size_t)width);
    size_t sign = c->s->len && (c->s->chars[0] == '+' || c->s->chars[0] == '-');
    memcpy(out->chars, c->s->chars, sign);
    memset(out->chars + sign, '0', zeros);
    memcpy(out->chars + sign + zeros, c->s->chars + sign, c->s->len - sign);
    return string_value(out);
}

// ---- encode / decode ----

enum { CODEC_UTF8, CODEC_ASCII, CODEC_LATIN1 };
enum { ON_ERROR_STRICT, ON_ERROR_REPLACE, ON_ERROR_IGNORE };

static const char *const codec_names[] = {"utf-8", "ascii", "latin-1"};

// Reads a name argument, lowercased with '_' as '-', into buf.
static void name_arg(const Call *c, int i, char *buf, size_t size) {
    Value v = c->args[i];
    if (v.type != VAL_STRING)
        sabf_raise(c->S, ERR_TYPE, c->line, "%s() argument %d must be string, not %s", c->name, i + 1, type_name(v));
    ObjString *s = AS_STRING(v);
    size_t n = 0;
    for (; n < s->len && n + 1 < size; ++n) {
        char ch = s->chars[n];
        buf[n] = ch == '_' ? '-' : (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch;
    }
    buf[n] = '\0';
    if (s->len >= size) buf[0] = '?';  // too long to be a known name
}

static int codec_arg(const Call *c, int i) {
    if (!given(c, i)) return CODEC_UTF8;
    char name[16];
    name_arg(c, i, name, sizeof(name));
    if (!strcmp(name, "utf-8") || !strcmp(name, "utf8")) return CODEC_UTF8;
    if (!strcmp(name, "ascii") || !strcmp(name, "us-ascii")) return CODEC_ASCII;
    if (!strcmp(name, "latin-1") || !strcmp(name, "latin1") || !strcmp(name, "iso-8859-1") ||
        !strcmp(name, "iso8859-1"))
        return CODEC_LATIN1;
    scratch_reset(c->S);
    format_value(c->S, c->args[i], true);
    sabf_raise(c->S, ERR_VALUE, c->line, "Unknown encoding %s (use \"utf-8\", \"ascii\" or \"latin-1\")",
               c->S->scratch);
}

static int errors_arg(const Call *c, int i) {
    if (!given(c, i)) return ON_ERROR_STRICT;
    char name[16];
    name_arg(c, i, name, sizeof(name));
    if (!strcmp(name, "strict")) return ON_ERROR_STRICT;
    if (!strcmp(name, "replace")) return ON_ERROR_REPLACE;
    if (!strcmp(name, "ignore")) return ON_ERROR_IGNORE;
    scratch_reset(c->S);
    format_value(c->S, c->args[i], true);
    sabf_raise(c->S, ERR_VALUE, c->line, "Unknown error handler %s (use \"strict\", \"replace\" or \"ignore\")",
               c->S->scratch);
}

static Value m_encode(Call *c) {
    int codec = codec_arg(c, 0), errors = errors_arg(c, 1);
    if (codec == CODEC_UTF8) return make_bytes(c->S, (const unsigned char *)c->s->chars, c->s->len);
    uint32_t limit = codec == CODEC_ASCII ? 0x7F : 0xFF;
    scratch_reset(c->S);
    size_t position = 0;
    for (const char *p = start_of(c), *end = end_of(c); p < end; ++position) {
        const char *at = p;
        uint32_t cp = utf8_next(&p);
        char byte = (char)cp;
        if (cp > limit) {
            if (errors == ON_ERROR_STRICT)
                sabf_raise(c->S, ERR_VALUE, c->line, "'%s' codec can't encode character '%.*s' at position %zu",
                           codec_names[codec], (int)(p - at), at, position);
            if (errors == ON_ERROR_IGNORE) continue;
            byte = '?';
        }
        scratch_append(c->S, &byte, 1);
    }
    return make_bytes(c->S, (const unsigned char *)c->S->scratch, c->S->scratch_len);
}

static Value m_decode(Call *c) {
    int codec = codec_arg(c, 0), errors = errors_arg(c, 1);
    SabfState *S = c->S;
    scratch_reset(S);
    const unsigned char *start = (const unsigned char *)c->s->chars, *end = start + c->s->len;
    for (const unsigned char *p = start; p < end;) {
        uint32_t cp = *p;
        int n = 1;
        if (codec == CODEC_UTF8) n = utf8_check(p, end, &cp);
        else if (codec == CODEC_ASCII && cp > 0x7F) n = -1;
        if (n < 0) {  // invalid: -n bytes make up the bad part (each is one U+FFFD with "replace")
            if (errors == ON_ERROR_STRICT)
                sabf_raise(S, ERR_VALUE, c->line, "'%s' codec can't decode byte 0x%02x at position %zu",
                           codec_names[codec], *p, (size_t)(p - start));
            if (errors == ON_ERROR_REPLACE) scratch_append(S, "\xEF\xBF\xBD", 3);
            p += -n;
            continue;
        }
        char buf[4];
        scratch_append(S, buf, (size_t)utf8_encode(cp, buf));
        p += n;
    }
    return make_string(S, S->scratch, S->scratch_len);
}

// b.hex(sep=nil, bytes_per_sep=1): a separator every bytes_per_sep bytes, counted from the right
// (from the left when negative), as in Python
static Value m_hex(Call *c) {
    static const char digits[] = "0123456789abcdef";
    size_t n = c->s->len, group = 0, seps = 0;
    char sep = 0;
    if (given(c, 0)) {
        Value v = c->args[0];
        if (v.type != VAL_STRING && v.type != VAL_BYTES)
            sabf_raise(c->S, ERR_TYPE, c->line, "hex() sep must be a string or bytes, not %s", type_name(v));
        if (AS_STRING(v)->len != 1 || (unsigned char)AS_STRING(v)->chars[0] > 127)
            sabf_raise(c->S, ERR_VALUE, c->line, "hex() sep must be one ASCII character");
        sep = AS_STRING(v)->chars[0];
        int64_t per = int_arg(c, 1, 1);
        group = per < 0 ? (uint64_t)0 - (uint64_t)per : (uint64_t)per;
        if (group && n) seps = (n - 1) / group;
    }
    if (n > SIZE_MAX / 4) too_large(c);
    size_t len = n * 2 + seps;
    ObjString *out = new_string(c->S, VAL_STRING, len, len);
    bool from_left = given(c, 1) && c->args[1].as.i < 0;
    for (size_t i = 0, j = 0; i < n; ++i) {
        // a separator before byte i when it starts a group
        if (seps && i && (from_left ? i % group == 0 : (n - i) % group == 0)) out->chars[j++] = sep;
        unsigned char b = (unsigned char)c->s->chars[i];
        out->chars[j++] = digits[b >> 4];
        out->chars[j++] = digits[b & 15];
    }
    return string_value(out);
}

// b.base64(urlsafe=false, pad=true): a string, as Python's b64encode / urlsafe_b64encode (which give bytes)
static Value m_base64(Call *c) {
    bool urlsafe = given(c, 0) && is_truthy(c->args[0]), pad = !given(c, 1) || is_truthy(c->args[1]);
    size_t n = c->s->len;
    if (n > SIZE_MAX / 2) too_large(c);
    size_t len = base64_length(n, pad);
    ObjString *out = new_string(c->S, VAL_STRING, len, len);
    base64_encode((const unsigned char *)c->s->chars, n, out->chars, urlsafe, pad);
    return string_value(out);
}

// ---- dispatch ----

enum { FOR_STR = 1, FOR_BYTES = 2, FOR_BOTH = 3 };

static const struct {
    const char *name;
    Value     (*fn)(Call *);
    int         min, max;
    int         types;
} methods[] = {
    {"split", m_split, 0, 2, FOR_BOTH},           {"rsplit", m_rsplit, 0, 2, FOR_BOTH},
    {"splitlines", m_splitlines, 0, 1, FOR_BOTH}, {"join", m_join, 1, 1, FOR_BOTH},
    {"strip", m_strip, 0, 1, FOR_BOTH},           {"lstrip", m_lstrip, 0, 1, FOR_BOTH},
    {"rstrip", m_rstrip, 0, 1, FOR_BOTH},         {"replace", m_replace, 2, 3, FOR_BOTH},
    {"startswith", m_startswith, 1, 3, FOR_BOTH}, {"endswith", m_endswith, 1, 3, FOR_BOTH},
    {"find", m_find, 1, 3, FOR_BOTH},             {"rfind", m_rfind, 1, 3, FOR_BOTH},
    {"index", m_index, 1, 3, FOR_BOTH},           {"rindex", m_index, 1, 3, FOR_BOTH},
    {"count", m_count, 1, 3, FOR_BOTH},           {"upper", m_upper, 0, 0, FOR_BOTH},
    {"lower", m_lower, 0, 0, FOR_BOTH},           {"removeprefix", m_removeprefix, 1, 1, FOR_BOTH},
    {"removesuffix", m_removesuffix, 1, 1, FOR_BOTH}, {"partition", m_partition, 1, 1, FOR_BOTH},
    {"rpartition", m_rpartition, 1, 1, FOR_BOTH}, {"isdigit", m_isdigit, 0, 0, FOR_BOTH},
    {"isalpha", m_isalpha, 0, 0, FOR_BOTH},       {"isalnum", m_isalnum, 0, 0, FOR_BOTH},
    {"isspace", m_isspace, 0, 0, FOR_BOTH},       {"isupper", m_isupper, 0, 0, FOR_BOTH},
    {"islower", m_islower, 0, 0, FOR_BOTH},       {"ljust", m_ljust, 1, 2, FOR_BOTH},
    {"rjust", m_rjust, 1, 2, FOR_BOTH},           {"center", m_center, 1, 2, FOR_BOTH},
    {"zfill", m_zfill, 1, 1, FOR_BOTH},           {"encode", m_encode, 0, 2, FOR_STR},
    {"decode", m_decode, 0, 2, FOR_BYTES},        {"hex", m_hex, 0, 2, FOR_BYTES},
    {"base64", m_base64, 0, 2, FOR_BYTES},
};

// The methods that take keyword arguments, as in Python; the others take none.
static const struct {
    const char *name;
    const char *params[2];
} keyword_methods[] = {
    {"split", {"sep", "maxsplit"}},       {"rsplit", {"sep", "maxsplit"}}, {"splitlines", {"keepends", NULL}},
    {"encode", {"encoding", "errors"}}, {"decode", {"encoding", "errors"}},
    {"hex", {"sep", "bytes_per_sep"}},  {"base64", {"urlsafe", "pad"}},
};

// Every string and bytes method with its keyword parameters, for each_method() (interp.c)
void each_string_method(MethodFn fn, void *ctx) {
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); ++i) {
        const char *const *params = NULL;
        int nparams = 0;
        for (size_t k = 0; k < sizeof(keyword_methods) / sizeof(keyword_methods[0]); ++k)
            if (strcmp(keyword_methods[k].name, methods[i].name) == 0) {
                params = keyword_methods[k].params;
                nparams = params[1] ? 2 : 1;
            }
        if (methods[i].types & FOR_STR) fn(ctx, "str", methods[i].name, params, nparams);
        if (methods[i].types & FOR_BYTES) fn(ctx, "bytes", methods[i].name, params, nparams);
    }
}

// The index in methods[] of a string (or bytes) method, or -1 if there's none by that name.
int string_method_index(const char *name, bool bytes) {
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); ++i)
        if (strcmp(methods[i].name, name) == 0 && (methods[i].types & (bytes ? FOR_BYTES : FOR_STR))) return (int)i;
    return -1;
}

// Calls methods[index], which string_method_index() found for target's type. Keyword values follow the
// positional args, at the top of the stack. The stack may grow (see bind_keywords), so callers restore S->sp.
Value call_string_method_at(SabfState *S, int index, Value target, Value *args, int argc,
                            const char *const *kwnames, int kwcount, int line) {
    const char *name = methods[index].name;
    if (kwcount > 0) {
        const char *const *params = NULL;
        for (size_t k = 0; k < sizeof(keyword_methods) / sizeof(keyword_methods[0]); ++k)
            if (strcmp(keyword_methods[k].name, name) == 0) params = keyword_methods[k].params;
        argc = bind_keywords(S, name, params, params ? 2 : 0, false, args, argc, kwnames, kwcount, line);
    }
    expect_argc(S, name, argc, methods[index].min, methods[index].max, line);
    Call c = {S, target, AS_STRING(target), target.type == VAL_BYTES, name, args, argc, line};
    return methods[index].fn(&c);
}

Value call_string_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                         const char *const *kwnames, int kwcount, int line) {
    bool bytes = target.type == VAL_BYTES;
    int index = string_method_index(name, bytes);
    if (index < 0) sabf_raise(S, ERR_ATTRIBUTE, line, "Unknown %s method '%s'", bytes ? "bytes" : "string", name);
    return call_string_method_at(S, index, target, args, argc, kwnames, kwcount, line);
}

// The whitespace int() and float() trim, as in Python: the six C ones below 0x80 (not \x1c-\x1f, which
// str.strip() takes), and Unicode whitespace from there on.
static bool number_space(uint32_t cp) {
    return cp < 0x80 ? cp == ' ' || (cp >= '\t' && cp <= '\r') : uni_isspace(cp);
}

// int() and float() read digits from any script ("٤٢" is 42) and trim whitespace (number_space). This puts the
// trimmed text, with those digits as ASCII, into S->scratch; anything else stays as it is.
void number_text(SabfState *S, Value text) {
    ObjString *s = AS_STRING(text);
    const char *p = s->chars, *end = p + s->len;
    if (FAST(s->length == s->len)) {  // ASCII: only trimming to do
        while (p < end && number_space((unsigned char)*p)) p++;
        while (end > p && number_space((unsigned char)end[-1])) end--;
        scratch_reset(S);
        scratch_append(S, p, (size_t)(end - p));
        return;
    }
    while (p < end) {
        const char *q = p;
        if (!number_space(utf8_next(&q))) break;
        p = q;
    }
    while (end > p) {
        const char *r = end - 1;
        while (r > p && is_continuation(*r)) r--;
        const char *q = r;
        if (!number_space(utf8_next(&q))) break;
        end = r;
    }
    scratch_reset(S);
    while (p < end) {
        const char *at = p;
        uint32_t cp = utf8_next(&p);
        int digit = cp >= 0x80 ? uni_decimal(cp) : -1;
        if (digit >= 0) {
            char ch = (char)('0' + digit);
            scratch_append(S, &ch, 1);
        } else {
            scratch_append(S, at, (size_t)(p - at));
        }
    }
}

// ---- format specs: f"{x:>10}", f"{n:,}", f"{ratio:.1%}" ----

static bool is_align(char c) {
    return c == '<' || c == '>' || c == '^' || c == '=';
}

static bool is_digit(char c) {
    return c >= '0' && c <= '9';
}

// Python's mini-language: [[fill]align][sign][#][0][width][,|_][.precision][type]
const char *parse_format_spec(const char *spec, size_t len, FormatSpec *f) {
    memset(f, 0, sizeof(*f));
    f->fill = ' ';
    f->precision = -1;
    const char *p = spec, *end = spec + len;

    if (p < end) {
        uint32_t cp;
        int n = utf8_check((const unsigned char *)p, (const unsigned char *)end, &cp);
        if (n > 0 && p + n < end && is_align(p[n])) {
            f->fill = cp;
            f->fill_given = true;
            f->align = p[n];
            p += n + 1;
        } else if (is_align(*p)) {
            f->align = *p++;
        }
    }
    if (p < end && (*p == '+' || *p == '-' || *p == ' ')) f->sign = *p++;
    if (p < end && *p == '#') {
        f->alternate = true;
        p++;
    }
    if (p < end && *p == '0') {
        f->zero = true;
        p++;
    }
    while (p < end && is_digit(*p)) {
        f->width = f->width * 10 + (*p++ - '0');
        if (f->width > FORMAT_NUMBER_MAX) return "the width is too large";
    }
    if (p < end && (*p == ',' || *p == '_')) f->grouping = *p++;
    if (p < end && *p == '.') {
        p++;
        if (p == end || !is_digit(*p)) return "the precision is missing after '.'";
        f->precision = 0;
        while (p < end && is_digit(*p)) {
            f->precision = f->precision * 10 + (*p++ - '0');
            if (f->precision > FORMAT_NUMBER_MAX) return "the precision is too large";
        }
    }
    if (p < end && strchr("sdboxXeEfFgG%", *p)) f->type = *p++;
    if (p != end) return "expected [[fill]align][sign][#][0][width][,][.precision][type]";
    return NULL;
}

// Builds the result: head (sign and 0x prefix, ASCII) and body, padded to the width with the
// fill character. body_chars is the body's length in characters.
static Value pad_field(SabfState *S, const FormatSpec *f, char align, uint32_t fill, const char *head,
                       size_t head_len, const char *body, size_t body_len, size_t body_chars) {
    size_t chars = head_len + body_chars;
    size_t padding = (size_t)f->width > chars ? (size_t)f->width - chars : 0;
    char fill_bytes[4];
    size_t fill_len = (size_t)utf8_encode(fill, fill_bytes);
    size_t left = align == '<' ? 0 : align == '^' ? padding / 2 : align == '=' ? 0 : padding;
    size_t middle = align == '=' ? padding : 0;
    size_t right = padding - left - middle;

    ObjString *out = new_string(S, VAL_STRING, head_len + body_len + padding * fill_len, chars + padding);
    char *q = out->chars;
    for (size_t i = 0; i < left; ++i, q += fill_len) memcpy(q, fill_bytes, fill_len);
    memcpy(q, head, head_len);
    q += head_len;
    for (size_t i = 0; i < middle; ++i, q += fill_len) memcpy(q, fill_bytes, fill_len);
    memcpy(q, body, body_len);
    q += body_len;
    for (size_t i = 0; i < right; ++i, q += fill_len) memcpy(q, fill_bytes, fill_len);
    return string_value(out);
}

static void SABF_NORETURN bad_code(SabfState *S, char type, Value v, int line) {
    sabf_raise(S, ERR_VALUE, line, "Format code '%c' can't be used with %s %s", type, article(v), type_name(v));
}

// Formats a number whose text is at the start of the scratch buffer, body_len bytes long, of which
// the first int_len are the integer digits: adds separators to those, zero-pads them if needed,
// and pads the whole to the width.
static Value finish_number(SabfState *S, const FormatSpec *f, char align, uint32_t fill, bool negative,
                           const char *prefix, size_t body_len, size_t int_len, int group) {
    char head[4];
    size_t head_len = 0;
    if (negative) head[head_len++] = '-';
    else if (f->sign == '+' || f->sign == ' ') head[head_len++] = f->sign;
    for (const char *p = prefix; *p; ++p) head[head_len++] = *p;

    size_t rest = body_len - int_len;

    // Zero padding with separators puts separators among the zeros too: f"{1234:08,}" is "0,001,234".
    size_t digits = int_len;
    char sep = f->grouping;
    if (sep && int_len) {
        size_t min_width = 0;
        if (fill == '0' && align == '=' && (size_t)f->width > head_len + rest)
            min_width = (size_t)f->width - head_len - rest;
        while (digits + (digits - 1) / (size_t)group < min_width) digits++;
    }
    size_t seps = sep && digits ? (digits - 1) / (size_t)group : 0;
    size_t out_len = digits + seps + rest;

    scratch_extend(S, out_len);  // may move the buffer, so only index it from here on
    const char *src = S->scratch;
    char *dst = S->scratch + body_len;
    for (size_t i = 0; i < digits; ++i) {
        *dst++ = i < digits - int_len ? '0' : src[i - (digits - int_len)];
        size_t left = digits - i - 1;  // digits after this one
        if (sep && left && left % (size_t)group == 0) *dst++ = sep;
    }
    memcpy(dst, src + int_len, rest);
    return pad_field(S, f, align, fill, head, head_len, S->scratch + body_len, out_len, out_len);
}

static Value format_int(SabfState *S, Value v, const FormatSpec *f, char align, uint32_t fill, int line) {
    int64_t x = v.as.i;
    char type = f->type ? f->type : 'd';
    int base = type == 'b' ? 2 : type == 'o' ? 8 : (type == 'x' || type == 'X') ? 16 : 10;
    if (f->grouping == ',' && base != 10)
        sabf_raise(S, ERR_VALUE, line, "Can't use ',' with format code '%c'", type);
    if (f->precision >= 0) sabf_raise(S, ERR_VALUE, line, "A precision can't be used when formatting an int");
    const char *digits = type == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
    uint64_t mag = x < 0 ? 0 - (uint64_t)x : (uint64_t)x;
    char buf[72];
    size_t n = sizeof(buf);
    do {
        buf[--n] = digits[mag % (uint64_t)base];
        mag /= (uint64_t)base;
    } while (mag);
    const char *prefix = "";
    if (f->alternate) prefix = base == 2 ? "0b" : base == 8 ? "0o" : type == 'X' ? "0X" : base == 16 ? "0x" : "";
    scratch_reset(S);
    scratch_append(S, buf + n, sizeof(buf) - n);
    return finish_number(S, f, align, fill, x < 0, prefix, sizeof(buf) - n, sizeof(buf) - n, base == 10 ? 3 : 4);
}

// Appends snprintf(fmt, precision, x) to the scratch buffer.
static void append_printf(SabfState *S, const char *fmt, int precision, double x) {
    int n = snprintf(NULL, 0, fmt, precision, x);
    char *dest = scratch_extend(S, (size_t)n);
    snprintf(dest, (size_t)n + 1, fmt, precision, x);
}

// Removes trailing zeros after the point in the scratch buffer's number, and the point if bare,
// keeping any exponent: 1.500e+03 -> 1.5e+03, 2.000 -> 2.
static void strip_zeros(SabfState *S) {
    char *s = S->scratch, *point = strchr(s, '.');
    if (!point) return;
    char *e = strchr(point, 'e');
    char *end = e ? e : s + S->scratch_len;
    char *q = end;
    while (q > point + 1 && q[-1] == '0') q--;
    if (q == point + 1) q = point;
    size_t tail = (size_t)(s + S->scratch_len - end);
    memmove(q, end, tail);
    S->scratch_len = (size_t)(q - s) + tail;
    s[S->scratch_len] = '\0';
}

static Value format_float_spec(SabfState *S, double x, const FormatSpec *f, char align, uint32_t fill) {
    bool negative = signbit(x) && !isnan(x);
    double a = fabs(x);
    char type = f->type;
    int precision = f->precision;
    bool percent = type == '%';
    char fixed_text[FIXED_TEXT];
    int fixed;
    if (percent) {
        a *= 100;
        type = 'f';
    }
    scratch_reset(S);
    if (type == 0 && precision < 0) {  // the shortest text that reads back exactly, as str() does
        char buf[64];
        format_float(a, buf, sizeof(buf));
        char *e = strchr(buf, 'e');
        if (f->alternate && e && !strchr(buf, '.')) {  // '#' keeps the point: 1.e-05, as Python
            scratch_append(S, buf, (size_t)(e - buf));
            scratch_append(S, ".", 1);
            scratch_append(S, e, strlen(e));
        } else {
            scratch_append(S, buf, strlen(buf));
        }
    } else if (type == 0 && isfinite(a)) {
        // A precision but no type: like 'g' with that many digits, except that the exponent form
        // starts one digit earlier and fixed notation keeps a digit after the point (Python's rule).
        int digits = precision ? precision : 1;
        append_printf(S, f->alternate ? "%#.*e" : "%.*e", digits - 1, a);
        int exponent = atoi(strchr(S->scratch, 'e') + 1);
        if (exponent >= -4 && exponent < digits - 1) {
            scratch_reset(S);
            append_printf(S, f->alternate ? "%#.*f" : "%.*f", digits - 1 - exponent, a);
        }
        if (!f->alternate) strip_zeros(S);
        if (!strpbrk(S->scratch, ".e")) scratch_append(S, ".0", 2);
    } else if ((type == 'f' || type == 'F') && isfinite(a) &&
               (fixed = format_fixed(a, precision < 0 ? 6 : precision, f->alternate, fixed_text)) >= 0) {
        scratch_append(S, fixed_text, (size_t)fixed);
    } else {
        char fmt[8];
        if (precision < 0) precision = 6;
        snprintf(fmt, sizeof(fmt), "%%%s.*%c", f->alternate ? "#" : "", type ? type : 'g');
        append_printf(S, fmt, precision, a);
    }
    if (percent) scratch_append(S, "%", 1);

    size_t int_len = 0;
    while (int_len < S->scratch_len && is_digit(S->scratch[int_len])) int_len++;
    return finish_number(S, f, align, fill, negative, "", S->scratch_len, int_len, 3);
}

// Formats v by a (non-empty) spec. Numbers use the numeric codes; anything else is str(v) padded or
// cut to a precision.
Value format_with_spec(SabfState *S, Value v, const FormatSpec *f, int line) {
    if (v.type == VAL_BOOL) v = make_int(v.as.i);  // as in Python, f"{true:>3}" is "  1"
    bool numeric = v.type == VAL_INT || v.type == VAL_FLOAT;
    char align = f->align;
    uint32_t fill = f->fill;
    if (f->zero) {
        if (!f->fill_given) fill = '0';
        if (!align) align = numeric ? '=' : '<';
    }
    if (!align) align = numeric ? '>' : '<';

    if (v.type == VAL_INT) {
        if (f->type && strchr("eEfFgG%", f->type)) return format_float_spec(S, (double)v.as.i, f, align, fill);
        if (f->type == 's') bad_code(S, f->type, v, line);
        return format_int(S, v, f, align, fill, line);
    }
    if (v.type == VAL_FLOAT) {
        if (f->type && !strchr("eEfFgG%", f->type)) bad_code(S, f->type, v, line);
        return format_float_spec(S, v.as.f, f, align, fill);
    }

    if (f->type && f->type != 's') bad_code(S, f->type, v, line);
    const char *a = article(v), *what = type_name(v);
    if (f->sign) sabf_raise(S, ERR_VALUE, line, "A sign can't be used when formatting %s %s", a, what);
    if (f->alternate) sabf_raise(S, ERR_VALUE, line, "'#' can't be used when formatting %s %s", a, what);
    if (f->grouping) sabf_raise(S, ERR_VALUE, line, "'%c' can't be used when formatting %s %s", f->grouping, a, what);
    if (align == '=') sabf_raise(S, ERR_VALUE, line, "'=' alignment can't be used when formatting %s %s", a, what);

    push(S, value_to_string(S, v));
    ObjString *s = AS_STRING(S->stack[S->sp - 1]);
    size_t len = s->len, length = s->length;
    if (f->precision >= 0 && (size_t)f->precision < length) {
        length = (size_t)f->precision;
        len = byte_offset(s, length);
    }
    Value result = pad_field(S, f, align, fill, "", 0, s->chars, len, length);
    pop(S, 1);
    return result;
}
