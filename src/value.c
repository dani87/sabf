// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#include <float.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "unicode.h"
#include "utils.h"

static Value obj_value(Obj *obj) {
    Value v; v.type = obj->type; v.as.obj = obj; return v;
}

Value string_value(ObjString *str) {
    return obj_value(&str->obj);
}

ObjString *new_string(SabfState *S, ValueType type, size_t len, size_t length) {
    if (len > SIZE_MAX - sizeof(ObjString) - 1) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    ObjString *str = (ObjString *)alloc_obj(S, sizeof(ObjString) + len + 1, type);
    str->len = len;
    str->length = length;
    str->chars[len] = '\0';
    return str;
}

Value make_text(SabfState *S, const char *s, size_t len, size_t length) {
    ObjString *str = new_string(S, VAL_STRING, len, length);
    if (len) memcpy(str->chars, s, len);
    return obj_value(&str->obj);
}

// Text from outside (sys.args, error messages, decoded files) may not be valid UTF-8: each
// invalid sequence becomes U+FFFD, the way Python's errors="replace" does it.
Value make_string(SabfState *S, const char *s, size_t len) {
    if (len == 0) return make_text(S, "", 0, 0);  // s may be NULL then (an empty scratch buffer): no p + 0
    const unsigned char *p = (const unsigned char *)s, *end = p + len;
    size_t length = 0, out_len = 0;
    bool valid = true;
    while (p < end) {
        size_t ascii = ascii_prefix((const char *)p, (size_t)(end - p));
        p += ascii, out_len += ascii, length += ascii;
        if (p == end) break;
        uint32_t cp;
        int n = utf8_check(p, end, &cp);
        if (n < 0) {
            valid = false;
            p += -n;
            out_len += 3;
        } else {
            p += n;
            out_len += (size_t)n;
        }
        length++;
    }
    if (valid) return make_text(S, s, len, length);

    ObjString *str = new_string(S, VAL_STRING, out_len, length);
    char *q = str->chars;
    for (p = (const unsigned char *)s; p < end;) {
        uint32_t cp;
        int n = utf8_check(p, end, &cp);
        if (n < 0) {
            q += utf8_encode(UNI_REPLACEMENT, q);
            p += -n;
        } else {
            memcpy(q, p, (size_t)n);
            q += n;
            p += n;
        }
    }
    return obj_value(&str->obj);
}

Value make_bytes(SabfState *S, const unsigned char *data, size_t len) {
    ObjString *str = new_string(S, VAL_BYTES, len, len);
    if (len) memcpy(str->chars, data, len);
    return obj_value(&str->obj);
}

// Both operands must be rooted: allocating the result may run the collector.
Value concat_strings(SabfState *S, ValueType type, ObjString *a, ObjString *b) {
    ObjString *str = new_string(S, type, a->len + b->len, a->length + b->length);
    memcpy(str->chars, a->chars, a->len);
    memcpy(str->chars + a->len, b->chars, b->len);
    return obj_value(&str->obj);
}

// Fills total bytes at dst with copies of the size bytes at src, doubling what's done each time ("7" * 3e9 is 32
// copies, not 3e9).
static void fill_repeated(void *dst, const void *src, size_t size, size_t total) {
    char *out = dst;
    if (total == 0) return;
    memcpy(out, src, size);
    for (size_t done = size; done < total; done *= 2) memcpy(out + done, out, done < total - done ? done : total - done);
}

// "-" * 40, b"\x00" * 4, [0] * 8. A count below 1 gives an empty value, as in Python.
Value repeat_value(SabfState *S, Value v, int64_t count, int line) {
    if (count < 0) count = 0;
    if (IS_SEQ(v)) {
        ObjList *lst = AS_LIST(v);
        int64_t n = lst->count;
        if (n == 0) count = 0;  // [] * 10**18 is [] at once, not 10**18 empty copies
        if (n && count > (INT32_MAX / (int64_t)sizeof(Value)) / n)
            sabf_raise(S, ERR_MEMORY, line, "Out of memory: repeated %s too large", value_type_to_string(v.type));
        Value result = new_list(S, (int)(n * count));
        ObjList *out = AS_LIST(result);
        fill_repeated(out->items, lst->items, sizeof(Value) * (size_t)n, sizeof(Value) * (size_t)(n * count));
        out->count = (int)(n * count);
        return v.type == VAL_TUPLE ? make_tuple(result) : result;
    }
    ObjString *str = AS_STRING(v);
    if (str->len == 0) count = 0;
    if (str->len && (uint64_t)count > (SIZE_MAX / 2) / str->len)
        sabf_raise(S, ERR_MEMORY, line, "Out of memory: repeated %s too large", value_type_to_string(v.type));
    ObjString *out = new_string(S, v.type, str->len * (size_t)count, str->length * (size_t)count);
    fill_repeated(out->chars, str->chars, str->len, str->len * (size_t)count);
    return obj_value(&out->obj);
}

Value new_list(SabfState *S, int capacity) {
    ObjList *lst = (ObjList *)alloc_obj(S, sizeof(ObjList), VAL_LIST);
    lst->items    = NULL;
    lst->count    = 0;
    lst->capacity = 0;
    Value v = obj_value(&lst->obj);
    if (capacity > 0) {
        push(S, v);
        lst->items    = sabf_realloc(S, NULL, 0, sizeof(Value) * capacity);
        lst->capacity = capacity;
        pop(S, 1);
    }
    return v;
}

// Both lists must be rooted: allocating the result may run the collector.
// A tuple is a list that nothing changes after it's made, so it shares ObjList and the code that reads one. list
// must be new, with its items in place, and not yet seen by anything that could keep it as a list.
Value make_tuple(Value list) {
    list.as.obj->type = VAL_TUPLE;
    list.type = VAL_TUPLE;
    return list;
}

Value list_concat(SabfState *S, ObjList *a, ObjList *b) {
    Value v = new_list(S, a->count + b->count);
    ObjList *result = AS_LIST(v);
    if (a->count) memcpy(result->items, a->items, sizeof(Value) * a->count);
    if (b->count) memcpy(result->items + a->count, b->items, sizeof(Value) * b->count);
    result->count = a->count + b->count;
    return v;
}

// parent must be reachable (it's an active frame or a rooted function's closure).
ObjEnv *new_env(SabfState *S, int count, ObjEnv *parent) {
    ObjEnv *env = (ObjEnv *)alloc_obj(S, sizeof(ObjEnv) + sizeof(Value) * count, VAL_ENV);
    env->parent = parent;
    env->count = count;
    for (int i = 0; i < count; ++i) env->slots[i].type = VAL_UNDEF;
    return env;
}

uint64_t range_length(const ObjRange *r) {
    if (r->step > 0 && r->start < r->stop)
        return ((uint64_t)r->stop - (uint64_t)r->start - 1) / (uint64_t)r->step + 1;
    if (r->step < 0 && r->start > r->stop)
        return ((uint64_t)r->start - (uint64_t)r->stop - 1) / (0 - (uint64_t)r->step) + 1;
    return 0;
}

const char *value_type_to_string(ValueType type) {
    switch (type) {
        case VAL_INT:    return "int";
        case VAL_FLOAT:  return "float";
        case VAL_BYTES:  return "bytes";
        case VAL_STRING: return "string";
        case VAL_LIST:   return "list";
        case VAL_TUPLE:  return "tuple";
        case VAL_BOOL:   return "bool";
        case VAL_NIL:    return "nil";
        case VAL_NATIVE:
        case VAL_FUNCTION: return "function";
        case VAL_RANGE:  return "range";
        case VAL_KIND:   return "error kind";
        case VAL_ERROR:  return "error";
        case VAL_NAMESPACE: return "namespace";
        case VAL_DICT:   return "dict";
        case VAL_PATTERN: return "pattern";
        case VAL_MATCH:  return "match";
        case VAL_TIME:   return "time";
        case VAL_IP:     return "ip";
        case VAL_NET:    return "network";
        case VAL_FILE:   return "file";
        case VAL_WINDOW: return "window";
        case VAL_SHARED: return "shared table";
        case VAL_STREAM: return "stream";
        case VAL_MODULE: return "module";
        default:         return "unknown";
    }
}

int is_truthy(Value v) {
    switch (v.type) {
        case VAL_INT:
        case VAL_BOOL:   return v.as.i != 0;
        case VAL_FLOAT:  return v.as.f != 0.0;
        case VAL_STRING:
        case VAL_BYTES:  return AS_STRING(v)->len > 0;
        case VAL_LIST:
        case VAL_TUPLE:  return AS_LIST(v)->count > 0;
        case VAL_DICT:   return AS_DICT(v)->count > 0;
        case VAL_RANGE:  return range_length(AS_RANGE(v)) > 0;
        case VAL_SHARED: return shared_count(v) > 0;
        case VAL_NIL:    return 0;
        default:         return 1;
    }
}

int values_equal(SabfState *S, Value a, Value b) {
    if (is_number(a) && is_number(b)) {
        if (a.type == VAL_FLOAT || b.type == VAL_FLOAT)
            return FLOAT_EQ(as_float(a), as_float(b));
        return a.as.i == b.as.i;
    }
    if (a.type != b.type) return 0;
    switch (a.type) {
        case VAL_STRING:
        case VAL_BYTES:
            return AS_STRING(a)->len == AS_STRING(b)->len &&
                   bytes_equal(AS_STRING(a)->chars, AS_STRING(b)->chars, AS_STRING(a)->len);
        case VAL_LIST:
        case VAL_TUPLE: {
            // The same list is equal to itself, as Python's item-by-item identity check makes it (so one that
            // contains itself compares). Nesting counts towards EVAL_DEPTH_MAX: two different lists that contain
            // themselves, or very deep ones, are a RecursionError instead of a C stack overflow.
            ObjList *x = AS_LIST(a), *y = AS_LIST(b);
            if (x == y) return 1;
            if (x->count != y->count) return 0;
            if (++S->depth > EVAL_DEPTH_MAX) sabf_raise(S, ERR_RECURSION, S->line, "Maximum recursion depth exceeded");
            int equal = 1;
            for (int i = 0; i < x->count && equal; ++i) equal = values_equal(S, x->items[i], y->items[i]);
            S->depth--;
            return equal;
        }
        case VAL_DICT: {  // as lists
            if (a.as.obj == b.as.obj) return 1;
            if (++S->depth > EVAL_DEPTH_MAX) sabf_raise(S, ERR_RECURSION, S->line, "Maximum recursion depth exceeded");
            bool equal = dicts_equal(S, AS_DICT(a), AS_DICT(b));
            S->depth--;
            return equal;
        }
        case VAL_NATIVE:
        case VAL_FUNCTION:
        case VAL_KIND:
        case VAL_ERROR:
        case VAL_NAMESPACE:
        case VAL_MATCH:
        case VAL_FILE:
        case VAL_WINDOW:
        case VAL_SHARED:
        case VAL_STREAM:
        case VAL_MODULE:
            return a.as.obj == b.as.obj;
        case VAL_TIME:  // the same instant, whatever the zone
            return time_compare(a, b) == 0;
        case VAL_IP:
        case VAL_NET:
            return addr_equal(a, b);
        case VAL_PATTERN:  // same text and flags, as in Python
            return values_equal(S, AS_PATTERN(a)->source, AS_PATTERN(b)->source) &&
                   AS_PATTERN(a)->source.type == AS_PATTERN(b)->source.type &&
                   AS_PATTERN(a)->given_flags == AS_PATTERN(b)->given_flags;
        case VAL_RANGE: {  // as sequences, as in Python: range(0) == range(2, 2), range(0, 3, 2) == range(0, 4, 2)
            ObjRange *x = AS_RANGE(a), *y = AS_RANGE(b);
            uint64_t n = range_length(x);
            if (n != range_length(y)) return 0;
            return n == 0 || (x->start == y->start && (n == 1 || x->step == y->step));
        }
        case VAL_NIL:
            return 1;
        default:
            return 0;
    }
}

// The list (and item) must be rooted: growing the list may run the collector.
static void list_grow(SabfState *S, ObjList *lst) {
    if (lst->count < lst->capacity) return;
    int capacity = lst->capacity ? lst->capacity * 2 : 4;
    lst->items = sabf_realloc(S, lst->items, sizeof(Value) * lst->capacity,
                              sizeof(Value) * capacity);
    lst->capacity = capacity;
}

void list_append(SabfState *S, ObjList *lst, Value item) {
    list_grow(S, lst);
    lst->items[lst->count++] = item;
}

// The first index in [start, stop) whose item == item (values_equal), or -1. stop is at most lst->count. Ints
// and strings are compared here directly; everything else goes through values_equal.
const char *c_text(SabfState *S, Value s, const char *fname, const char *what, int line) {
    ObjString *str = AS_STRING(s);
    if (memchr(str->chars, '\0', str->len)) sabf_raise(S, ERR_VALUE, line, "%s() %s contains a NUL character", fname, what);
    return str->chars;
}

int list_find(SabfState *S, ObjList *lst, Value item, int start, int stop) {
    const Value *v = lst->items;
    int n = stop;
    if (item.type == VAL_INT || item.type == VAL_BOOL) {
        int64_t x = item.as.i;
        for (int i = start; i < n; ++i) {
            if (v[i].type == VAL_INT || v[i].type == VAL_BOOL) {
                if (v[i].as.i == x) return i;
            } else if (v[i].type == VAL_FLOAT && FLOAT_EQ((double)x, v[i].as.f)) {
                return i;
            }
        }
        return -1;
    }
    if (item.type == VAL_STRING || item.type == VAL_BYTES) {
        const ObjString *s = AS_STRING(item);
        for (int i = start; i < n; ++i) {
            if (v[i].type != item.type) continue;
            const ObjString *t = AS_STRING(v[i]);
            if (t == s) return i;
            if (t->len != s->len || (t->obj.hash && s->obj.hash && t->obj.hash != s->obj.hash)) continue;
            if (bytes_equal(t->chars, s->chars, s->len)) return i;
        }
        return -1;
    }
    for (int i = start; i < n; ++i)
        if (values_equal(S, item, v[i])) return i;
    return -1;
}

// list.index(x, start, stop): start and stop are clamped as slice bounds.
int list_index(SabfState *S, ObjList *lst, Value item, int64_t start, int64_t stop, int line) {
    int64_t n = lst->count;
    if (start < 0) start = start + n < 0 ? 0 : start + n;
    if (stop < 0) stop = stop + n < 0 ? 0 : stop + n;
    if (stop > n) stop = n;
    int i = start < stop ? list_find(S, lst, item, (int)start, (int)stop) : -1;
    if (i < 0) {
        const char *what = lst->obj.type == VAL_TUPLE ? "tuple" : "list";
        sabf_raise(S, ERR_VALUE, line, "%s.index(x): x not in %s", what, what);
    }
    return i;
}

int list_count(SabfState *S, ObjList *lst, Value item) {
    int count = 0;
    for (int i = list_find(S, lst, item, 0, lst->count); i >= 0; i = list_find(S, lst, item, i + 1, lst->count)) count++;
    return count;
}

void list_reverse(ObjList *lst) {
    for (int i = 0, j = lst->count - 1; i < j; ++i, --j) {
        Value t = lst->items[i];
        lst->items[i] = lst->items[j];
        lst->items[j] = t;
    }
}

void list_remove(SabfState *S, ObjList *lst, Value item, int line) {
    int i = list_find(S, lst, item, 0, lst->count);
    if (i < 0) sabf_raise(S, ERR_VALUE, line, "list.remove(x): x not in list");
    memmove(&lst->items[i], &lst->items[i + 1], sizeof(Value) * (size_t)(lst->count - i - 1));  // slide down one
    lst->count--;
}

// Turns a Python-style index (-1 is the last element) into a position, or raises.
static int checked_index(SabfState *S, ObjList *lst, int64_t index, int line) {
    int64_t original = index;
    if (index < 0) index += lst->count;
    if (index < 0 || index >= lst->count)
        sabf_raise(S, ERR_INDEX, line, "%s index out of range: %" PRId64 " (size: %d)",
                   lst->obj.type == VAL_TUPLE ? "Tuple" : "List", original, lst->count);
    return (int)index;
}

Value list_get(SabfState *S, ObjList *lst, int64_t index, int line) {
    return lst->items[checked_index(S, lst, index, line)];
}

void list_set(SabfState *S, ObjList *lst, int64_t index, Value value, int line) {
    lst->items[checked_index(S, lst, index, line)] = value;
}

void list_insert(SabfState *S, ObjList *lst, int64_t index, Value item) {
    // normalize negative index: insert(-1, x) goes before the last element, as in Python
    if (index < 0) index += lst->count;
    if (index < 0) index = 0;
    if (index > lst->count) index = lst->count;

    list_grow(S, lst);
    int pos = (int)index;

    // make room
    memmove(&lst->items[pos + 1],
            &lst->items[pos],
            sizeof(Value) * (lst->count - pos));
    lst->items[pos] = item;
    lst->count++;
}

Value list_pop(SabfState *S, ObjList *lst, int64_t index, int line) {
    if (lst->count == 0) sabf_raise(S, ERR_INDEX, line, "pop from empty list");
    // normalize negative index
    int64_t original = index;
    if (index < 0) index += lst->count;
    if (index < 0 || index >= lst->count)
        sabf_raise(S, ERR_INDEX, line, "pop index out of range: %" PRId64, original);
    int pos = (int)index;

    Value popped = lst->items[pos];
    // shift down
    memmove(&lst->items[pos],
            &lst->items[pos + 1],
            sizeof(Value) * (lst->count - pos - 1));
    lst->count--;
    return popped;
}

// lst[start::step], count items (see SliceRange in interp.c). lst must be rooted: allocating the
// new list may run the collector.
Value list_slice(SabfState *S, ObjList *lst, int64_t start, int64_t step, int64_t count) {
    Value v = new_list(S, (int)count);
    ObjList *result = AS_LIST(v);
    if (step == 1 && count) memcpy(result->items, lst->items + start, sizeof(Value) * (size_t)count);
    else
        for (int64_t i = 0; i < count; ++i) result->items[i] = lst->items[start + i * step];
    result->count = (int)count;
    return v;
}

// del lst[start::step], count items.
void list_delete_slice(ObjList *lst, int64_t start, int64_t step, int64_t count) {
    if (count == 0) return;
    if (step < 0) {  // the same items, walked forwards
        start += (count - 1) * step;
        step = -step;
    }
    int64_t kept = start, next = start;
    for (int64_t i = start; i < lst->count; ++i) {
        if (i == next && count > 0) {
            next += step;
            --count;
        } else {
            lst->items[kept++] = lst->items[i];
        }
    }
    lst->count = (int)kept;
}

// Appends the items of any iterable (lst.extend(items), lst += items). Both must be rooted.
void list_extend(SabfState *S, ObjList *lst, Value items, int line) {
    if (!IS_SEQ(items) || AS_LIST(items) == lst) items = iterable_to_list(S, items, line);  // a new list
    push(S, items);
    list_assign_slice(S, lst, lst->count, 1, 0, AS_LIST(items), line);
    pop(S, 1);
}

// lst[start::step] = items, where the slice has count items. With step 1 the list grows or shrinks
// to fit; otherwise items must have exactly count values, as in Python. Both must be rooted, and
// items must not be lst.
void list_assign_slice(SabfState *S, ObjList *lst, int64_t start, int64_t step, int64_t count, ObjList *items,
                       int line) {
    int64_t m = items->count;
    if (step != 1) {
        if (m != count)
            sabf_raise(S, ERR_VALUE, line, "Can't assign %" PRId64 " items to an extended slice of %" PRId64, m, count);
        for (int64_t i = 0; i < m; ++i) lst->items[start + i * step] = items->items[i];
        return;
    }
    int64_t n = lst->count, total = n - count + m;
    if (total > INT_MAX / 2) sabf_raise(S, ERR_MEMORY, line, "Out of memory: list too long");
    if (total > lst->capacity) {
        lst->items = sabf_realloc(S, lst->items, sizeof(Value) * (size_t)lst->capacity, sizeof(Value) * (size_t)total);
        lst->capacity = (int)total;
    }
    if (n - start - count)  // an empty list's items may be NULL, and memmove(NULL, NULL, 0) is undefined
        memmove(lst->items + start + m, lst->items + start + count, sizeof(Value) * (size_t)(n - start - count));
    if (m) memcpy(lst->items + start, items->items, sizeof(Value) * (size_t)m);
    lst->count = (int)total;
}

void list_delete(ObjList *lst, int64_t start, int64_t end) {
    int64_t n = lst->count;
    if (start < 0) start += n;
    if (end   < 0) end   += n;
    if (start < 0) start = 0;
    if (end   > n) end   = n;
    if (start >= end) return;
    memmove(&lst->items[start], &lst->items[end], sizeof(Value) * (size_t)(n - end));
    lst->count -= (int)(end - start);
}

void list_clear(ObjList *lst) {
    lst->count = 0;
}

// lst must be rooted: allocating the copy may run the collector.
Value list_copy(SabfState *S, ObjList *lst) {
    Value v = new_list(S, lst->count);
    ObjList *copy = AS_LIST(v);
    if (lst->count) memcpy(copy->items, lst->items, sizeof(Value) * lst->count);
    copy->count = lst->count;
    return v;
}

// n in decimal into buf (at least 21 bytes), NUL-terminated; returns the length. snprintf is slow for this
// (most of str(n) under musl).
int int_to_text(int64_t n, char *buf) {
    char tmp[20];
    uint64_t u = n < 0 ? 0 - (uint64_t)n : (uint64_t)n;
    int k = 0;
    do {
        tmp[k++] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    int len = 0;
    if (n < 0) buf[len++] = '-';
    while (k) buf[len++] = tmp[--k];
    buf[len] = '\0';
    return len;
}

// strtod, with Clinger's fast path first: when the significant digits fit in 2^53 and the power of ten is at
// most 22, both are exact doubles and one multiplication or division rounds correctly. That covers most
// numbers in logs and JSON, and musl's strtod is slow (it always takes the exact big-number route).
double fast_strtod(const char *s, char **end) {
#if FLT_EVAL_METHOD == 0
    static const double pow10[] = {1e0,  1e1,  1e2,  1e3,  1e4,  1e5,  1e6,  1e7,  1e8,  1e9,  1e10, 1e11,
                                   1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22};
    const char *p = s;
    bool negative = *p == '-';
    if (*p == '+' || *p == '-') p++;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) return strtod(s, end);  // hex: strtod's own
    uint64_t m = 0;
    int digits = 0, scale = 0;
    bool any = false;
    for (; *p >= '0' && *p <= '9'; ++p, any = true) {
        if (m == 0 && *p == '0') continue;
        if (++digits > 19) return strtod(s, end);
        m = m * 10 + (uint64_t)(*p - '0');
    }
    if (*p == '.') {
        for (++p; *p >= '0' && *p <= '9'; ++p, any = true) {
            scale--;
            if (m == 0 && *p == '0') continue;
            if (++digits > 19) return strtod(s, end);
            m = m * 10 + (uint64_t)(*p - '0');
        }
    }
    if (!any) return strtod(s, end);
    if (*p == 'e' || *p == 'E') {
        const char *q = p + 1;
        bool down = *q == '-';
        if (*q == '+' || *q == '-') q++;
        if (*q >= '0' && *q <= '9') {
            int e = 0;
            for (; *q >= '0' && *q <= '9'; ++q) {
                if (e > 9999) return strtod(s, end);
                e = e * 10 + (*q - '0');
            }
            scale += down ? -e : e;
            p = q;
        }
    }
    if (!FAST(m <= (uint64_t)1 << 53 && scale >= -22 && scale <= 22)) return strtod(s, end);
    double d = (double)m;
    if (m) d = scale < 0 ? d / pow10[-scale] : d * pow10[scale];
    if (end) *end = (char *)p;
    return negative ? -d : d;
#else
    return strtod(s, end);
#endif
}


// ---- text: print, str() and error messages all format values the same way ----

void scratch_reset(SabfState *S) {
    S->scratch_len = 0;
}

char *scratch_extend(SabfState *S, size_t len) {
    if (len > SIZE_MAX / 4 - S->scratch_len) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    if (S->scratch_len + len + 1 > S->scratch_cap) {
        size_t cap = S->scratch_cap ? S->scratch_cap : 256;
        while (cap < S->scratch_len + len + 1) cap *= 2;
        // On failure this raises before touching the buffer, which stays owned by S.
        S->scratch = sabf_realloc(S, S->scratch, S->scratch_cap, cap);
        S->scratch_cap = cap;
    }
    char *start = S->scratch + S->scratch_len;
    S->scratch_len += len;
    S->scratch[S->scratch_len] = '\0';
    return start;
}

void scratch_append(SabfState *S, const char *s, size_t len) {
    char *dest = scratch_extend(S, len);
    if (len) memcpy(dest, s, len);
}

static void append_cstr(SabfState *S, const char *s) {
    scratch_add(S, s, strlen(s));
}

// Quoted, with escapes, as in the source: "a\nb", b"\x00\xff". Strings keep UTF-8 as is.
void append_quoted(SabfState *S, const char *s, size_t len, bool bytes) {
    append_cstr(S, bytes ? "b\"" : "\"");
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        char esc[8];
        switch (c) {
            case '"':  append_cstr(S, "\\\""); break;
            case '\\': append_cstr(S, "\\\\"); break;
            case '\n': append_cstr(S, "\\n"); break;
            case '\t': append_cstr(S, "\\t"); break;
            case '\r': append_cstr(S, "\\r"); break;
            default:
                if (c < 0x20 || c == 0x7f || (bytes && c >= 0x80)) {
                    snprintf(esc, sizeof(esc), "\\x%02x", c);
                    append_cstr(S, esc);
                } else {
                    scratch_add(S, (const char *)&c, 1);
                }
        }
    }
    append_cstr(S, "\"");
}

char *safe_text(char *out, size_t size, const char *in, size_t len) {
    size_t n = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)in[i];
        bool plain = c >= 0x20 && c != 0x7f;
        if (n + (plain ? 1 : 4) >= size) break;
        if (plain) {
            out[n++] = (char)c;
        } else {
            static const char hex[] = "0123456789abcdef";
            out[n++] = '\\';
            out[n++] = 'x';
            out[n++] = hex[c >> 4];
            out[n++] = hex[c & 15];
        }
    }
    out[n] = 0;
    return out;
}

// Containers being formatted, so one that contains itself prints as [...] or {...}. Nesting past
// FORMAT_DEPTH_MAX (as json.text) is a RecursionError, not a silent [...].
#define FORMAT_DEPTH_MAX 1000
typedef struct {
    const Obj *open[FORMAT_DEPTH_MAX];
    int        count;
} FormatGuard;

// run()'s result as <run ls -l '/my dir': exit 0>, with the command shell-quoted as in a CommandError.
// False if it isn't one, or r.cmd was changed to hold something other than strings, or nothing.
static bool format_run_result(SabfState *S, ObjNamespace *ns) {
    if (strcmp(ns->name, "run") != 0) return false;
    Value cmd = make_nil(), code = make_nil();
    for (int i = 0; i < ns->count; ++i) {
        if (strcmp(ns->names[i], "cmd") == 0) cmd = ns->values[i];
        if (strcmp(ns->names[i], "code") == 0) code = ns->values[i];
    }
    if (!IS_SEQ(cmd) || AS_LIST(cmd)->count == 0 || code.type != VAL_INT) return false;
    char args[2048], text[256], buf[64];
    size_t used = 0;
    int count = 0;
    for (int i = 0; i < AS_LIST(cmd)->count; ++i) {
        Value a = AS_LIST(cmd)->items[i];
        if (a.type != VAL_STRING) return false;
        size_t len = AS_STRING(a)->len;
        if (memchr(AS_STRING(a)->chars, 0, len)) return false;
        if (used + len + 1 > sizeof(args)) break;  // past what fits in text anyway
        memcpy(args + used, AS_STRING(a)->chars, len + 1);
        used += len + 1;
        count++;
    }
    command_text(args, count, text, sizeof(text));
    if (code.as.i < 0) snprintf(buf, sizeof(buf), ": signal %" PRId64 ">", -code.as.i);
    else snprintf(buf, sizeof(buf), ": exit %" PRId64 ">", code.as.i);
    append_cstr(S, "<run ");
    append_cstr(S, text);
    append_cstr(S, buf);
    return true;
}

static void format_inner(SabfState *S, Value v, bool repr, FormatGuard *guard) {
    char buf[64];
    switch (v.type) {
        case VAL_INT:
            int_to_text(v.as.i, buf);
            append_cstr(S, buf);
            return;
        case VAL_FLOAT:
            format_float(v.as.f, buf, sizeof(buf));
            append_cstr(S, buf);
            return;
        case VAL_BOOL:
            append_cstr(S, v.as.i ? "true" : "false");
            return;
        case VAL_NIL:
            append_cstr(S, "nil");
            return;
        case VAL_STRING:
            if (repr) append_quoted(S, AS_STRING(v)->chars, AS_STRING(v)->len, false);
            else scratch_add(S, AS_STRING(v)->chars, AS_STRING(v)->len);
            return;
        case VAL_BYTES:
            append_quoted(S, AS_STRING(v)->chars, AS_STRING(v)->len, true);
            return;
        case VAL_LIST:
        case VAL_TUPLE:
        case VAL_DICT: {
            bool is_list = v.type != VAL_DICT;
            const char *open = v.type == VAL_LIST ? "[" : v.type == VAL_TUPLE ? "(" : "{";
            const char *close = v.type == VAL_LIST ? "]" : v.type == VAL_TUPLE ? ")" : "}";
            for (int i = 0; i < guard->count; ++i) {
                if (guard->open[i] == v.as.obj) {  // [...], (...) or {...}, as Python
                    append_cstr(S, open);
                    append_cstr(S, "...");
                    append_cstr(S, close);
                    return;
                }
            }
            if (guard->count == FORMAT_DEPTH_MAX)
                sabf_raise(S, ERR_RECURSION, S->line,
                           "Maximum recursion depth exceeded: can't print a value nested more than %d levels deep",
                           FORMAT_DEPTH_MAX);
            guard->open[guard->count++] = v.as.obj;
            append_cstr(S, open);
            if (is_list) {
                ObjList *lst = AS_LIST(v);
                for (int i = 0; i < lst->count; ++i) {
                    if (i) append_cstr(S, ", ");
                    format_inner(S, lst->items[i], true, guard);
                }
                if (lst->count == 1 && v.type == VAL_TUPLE) append_cstr(S, ",");  // (1,)
            } else {
                ObjDict *d = AS_DICT(v);
                bool first = true;
                for (int i = 0; i < d->used; ++i) {
                    if (d->entries[i].key.type == VAL_UNDEF) continue;
                    if (!first) append_cstr(S, ", ");
                    first = false;
                    format_inner(S, d->entries[i].key, true, guard);
                    append_cstr(S, ": ");
                    format_inner(S, d->entries[i].value, true, guard);
                }
            }
            append_cstr(S, close);
            guard->count--;
            return;
        }
        case VAL_NATIVE:
            snprintf(buf, sizeof(buf), "<function %s>", AS_NATIVE(v)->name);
            append_cstr(S, buf);
            return;
        case VAL_FUNCTION:
            append_cstr(S, "<function ");
            append_cstr(S, AS_FUNCTION(v)->decl->name);
            append_cstr(S, ">");
            return;
        case VAL_KIND:
            append_cstr(S, AS_KIND(v)->name);
            return;
        case VAL_ERROR:
            format_inner(S, AS_ERROR(v)->message, repr, guard);
            return;
        case VAL_PATTERN:
        case VAL_MATCH:
            format_regex(S, v);
            return;
        case VAL_TIME:
            format_time(S, v);
            return;
        case VAL_IP:
        case VAL_NET:
            format_addr(S, v);
            return;
        case VAL_FILE:
            append_cstr(S, "<file ");
            format_inner(S, AS_FILE(v)->path, true, guard);
            append_cstr(S, AS_FILE(v)->append ? " a>" : " r>");
            return;
        case VAL_MODULE:  // <module lib.nginx from lib/nginx.sab>
            append_cstr(S, "<module ");
            append_cstr(S, AS_MODULE(v)->name);
            append_cstr(S, " from ");
            append_cstr(S, AS_MODULE(v)->path);
            append_cstr(S, ">");
            return;
        case VAL_STREAM: {
            char text[96];
            if (AS_STREAM(v)->ops && AS_STREAM(v)->ops->format) {
                AS_STREAM(v)->ops->format(AS_STREAM(v), text, sizeof(text));
                append_cstr(S, text);
                return;
            }
            snprintf(text, sizeof(text), " %lld>", (long long)AS_STREAM(v)->num);
            append_cstr(S, "<");
            append_cstr(S, AS_STREAM(v)->name);
            append_cstr(S, text);
            return;
        }
        case VAL_SHARED: {
            char text[80];
            snprintf(text, sizeof(text), "<shared: %lld of %lld keys>", (long long)shared_count(v),
                     (long long)(AS_SHARED(v)->map ? shared_capacity(v) : 0));
            append_cstr(S, text);
            return;
        }
        case VAL_WINDOW: {
            char text[64];  // the span in seconds, as an int when whole
            double span = AS_WINDOW(v)->span;
            if (span == (double)(int64_t)span) snprintf(text, sizeof(text), "%lld", (long long)span);
            else format_float(span, text, sizeof(text));
            append_cstr(S, "<window ");
            append_cstr(S, text);
            append_cstr(S, "s>");
            return;
        }
        case VAL_NAMESPACE:
            if (format_run_result(S, AS_NAMESPACE(v))) return;
            append_cstr(S, "<namespace ");
            append_cstr(S, AS_NAMESPACE(v)->name);
            append_cstr(S, ">");
            return;
        case VAL_RANGE: {
            ObjRange *r = AS_RANGE(v);
            if (r->step != 1)
                snprintf(buf, sizeof(buf), "range(%" PRId64 ", %" PRId64 ", %" PRId64 ")", r->start, r->stop, r->step);
            else
                snprintf(buf, sizeof(buf), "range(%" PRId64 ", %" PRId64 ")", r->start, r->stop);
            append_cstr(S, buf);
            return;
        }
        default:
            append_cstr(S, "nil");
            return;
    }
}

// repr: strings in quotes, the way they appear inside lists and dicts. Never inlined: the guard is 8 KB, and
// inlined into call_value() (through value_to_string) it made every call through there take that much stack.
SABF_NOINLINE void format_value(SabfState *S, Value v, bool repr) {
    FormatGuard guard;
    guard.count = 0;
    format_inner(S, v, repr, &guard);
}

Value value_to_string(SabfState *S, Value v) {
    if (v.type == VAL_STRING) return v;
    scratch_reset(S);
    format_value(S, v, false);
    return make_string(S, S->scratch, S->scratch_len);
}

// A new list of the items `for` would visit: list items, range numbers, dict keys, characters.
Value iterable_to_list(SabfState *S, Value v, int line) {
    if (IS_SEQ(v)) return list_copy(S, AS_LIST(v));
    if (v.type == VAL_SHARED) return shared_keys(S, v, line);
    if (v.type == VAL_RANGE) {
        ObjRange *r = AS_RANGE(v);
        uint64_t n = range_length(r);
        if (n > INT32_MAX / sizeof(Value))
            sabf_raise(S, ERR_MEMORY, line, "Out of memory: range too large for a list");
        Value result = new_list(S, (int)n);
        for (int i = 0; i < (int)n; ++i) AS_LIST(result)->items[i] = make_int(range_item(r, (uint64_t)i));
        AS_LIST(result)->count = (int)n;
        return result;
    }
    if (v.type == VAL_STRING || v.type == VAL_BYTES) {  // characters, or byte values
        ObjString *str = AS_STRING(v);
        if (str->length > INT32_MAX / sizeof(Value))
            sabf_raise(S, ERR_MEMORY, line, "Out of memory: %s too large for a list", value_type_to_string(v.type));
        Value result = new_list(S, (int)str->length);
        push(S, result);
        ObjList *lst = AS_LIST(result);
        const char *p = str->chars, *end = p + str->len;
        while (p < end) {
            if (v.type == VAL_BYTES) {
                lst->items[lst->count++] = make_int((unsigned char)*p++);
            } else {
                const char *start = p;
                utf8_next(&p);
                lst->items[lst->count] = make_text(S, start, (size_t)(p - start), 1);  // list is rooted
                lst->count++;
            }
        }
        pop(S, 1);
        return result;
    }
    if (v.type == VAL_DICT) {
        ObjDict *d = AS_DICT(v);
        Value result = new_list(S, d->count);
        ObjList *lst = AS_LIST(result);
        for (int i = 0; i < d->used; ++i)
            if (d->entries[i].key.type != VAL_UNDEF) lst->items[lst->count++] = d->entries[i].key;
        return result;
    }
    if (v.type == VAL_NET) {  // its addresses
        int64_t n = net_count(v);
        if (n > INT32_MAX / (int64_t)sizeof(Value))
            sabf_raise(S, ERR_MEMORY, line, "Out of memory: network too large for a list");
        Value result = new_list(S, (int)n);
        push(S, result);
        for (int64_t i = 0; i < n; ++i) {
            Value item = net_item(S, v, i, line);
            AS_LIST(result)->items[i] = item;  // the list is rooted, and counts it from here
            AS_LIST(result)->count = (int)i + 1;
        }
        pop(S, 1);
        return result;
    }
    if (v.type == VAL_FILE || v.type == VAL_STREAM) {  // the remaining lines or items
        Value result = new_list(S, 0);
        push(S, result);
        for (;;) {
            Value item = v.type == VAL_FILE ? file_readline(S, v, line) : stream_next(S, v, line);
            if (item.type == VAL_NIL) break;
            push(S, item);
            list_append(S, AS_LIST(result), item);
            pop(S, 1);
        }
        pop(S, 1);
        return result;
    }
    sabf_raise(S, ERR_TYPE, line, "'%s' is not iterable", value_type_to_string(v.type));
}

// ---- streams: endless sources such as fw.packets(); the source fills in fd, next, close and data ----

ObjStream *new_stream(SabfState *S, const char *name) {
    ObjStream *s = (ObjStream *)alloc_obj(S, sizeof(ObjStream), VAL_STREAM);
    s->name = name;
    s->num = 0;
    s->fd = -1;
    s->fd2 = -1;
    s->inherited = false;
    s->ops = NULL;
    s->idle = 0;
    s->next = NULL;
    s->close = NULL;
    s->data = NULL;
    s->keep = make_nil();
    return s;
}

void stream_close(ObjStream *s) {
    if (s->close) s->close(s);
    s->close = NULL;
    s->fd = -1;
}

// A parallel() worker's copy of a file or stream the script had open (drop_inherited in parallel.c)
void raise_inherited(SabfState *S, Obj *o, int line) {
    if (o->type == VAL_FILE)
        sabf_raise(S, ERR_VALUE, line, "%s was opened before this worker started; open it in the worker's function",
                   AS_STRING(((ObjFile *)o)->path)->chars);
    sabf_raise(S, ERR_VALUE, line, "this %s stream was opened before this worker started; open it in the worker's "
               "function", ((ObjStream *)o)->name);
}

// The next item, nil at the end (and then closed), or VAL_UNDEF when there's none by `until` (see ObjStream)
Value stream_take(SabfState *S, Value v, double until, int line) {
    ObjStream *s = AS_STREAM(v);
    if (s->inherited) raise_inherited(S, &s->obj, line);
    if (s->fd < 0) return make_nil();
    Value item = s->next(S, s, until, line);
    if (item.type == VAL_NIL && !(s->ops && s->ops->stays_open)) stream_close(s);
    return item;
}

// For `for` and list(): waits for the next item; `idle` seconds without one ends the stream
Value stream_next(SabfState *S, Value v, int line) {
    ObjStream *s = AS_STREAM(v);
    Value item = stream_take(S, v, s->idle > 0 ? monotonic_seconds() + s->idle : 0, line);
    if (item.type == VAL_UNDEF) {
        stream_close(s);
        return make_nil();
    }
    return item;
}

bool stream_attribute(SabfState *S, Value v, const char *name, Value *out) {
    (void)S;
    ObjStream *s = AS_STREAM(v);
    if (s->ops && s->ops->attribute && s->ops->attribute(s, name, out)) return true;
    if (strcmp(name, "closed") != 0) return false;
    *out = make_bool(AS_STREAM(v)->fd < 0);
    return true;
}

// close(): stops reading (and lets the kernel stop sending)
Value call_stream_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                         const char *const *kwnames, int kwcount, int line) {
    const StreamOps *ops = AS_STREAM(target)->ops;
    Value out;
    if (ops && ops->method && ops->method(S, target, name, args, argc, kwnames, kwcount, line, &out)) return out;
    if (strcmp(name, "close") != 0) sabf_raise(S, ERR_ATTRIBUTE, line, "A %s stream has no method '%s'", AS_STREAM(target)->name, name);
    if (kwcount) sabf_raise(S, ERR_TYPE, line, "close() takes no keyword arguments");
    expect_argc(S, name, argc, 0, 0, line);
    stream_close(AS_STREAM(target));
    return make_nil();
}
