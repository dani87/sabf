// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "utils.h"

Value make_int(int64_t i) {
    Value v; v.type = VAL_INT; v.as.i = i; return v;
}

Value make_float(double f) {
    Value v; v.type = VAL_FLOAT; v.as.f = f; return v;
}

Value make_bool(int boolean) {
    Value v; v.type = VAL_BOOL; v.as.i = boolean ? 1 : 0; return v;
}

Value make_nil(void) {
    Value v; v.type = VAL_NIL; v.as.i = 0; return v;
}

static Value obj_value(Obj *obj) {
    Value v; v.type = obj->type; v.as.obj = obj; return v;
}

static ObjString *alloc_string(SabfState *S, size_t len, ValueType type) {
    ObjString *str = (ObjString *)alloc_obj(S, sizeof(ObjString) + len + 1, type);
    str->len = len;
    str->chars[len] = '\0';
    return str;
}

Value make_string(SabfState *S, const char *s, size_t len) {
    ObjString *str = alloc_string(S, len, VAL_STRING);
    if (len) memcpy(str->chars, s, len);
    return obj_value(&str->obj);
}

Value make_bytes(SabfState *S, const unsigned char *data, size_t len) {
    ObjString *str = alloc_string(S, len, VAL_BYTES);
    if (len) memcpy(str->chars, data, len);
    return obj_value(&str->obj);
}

// Both operands must be rooted: allocating the result may run the collector.
Value concat_strings(SabfState *S, ValueType type, ObjString *a, ObjString *b) {
    ObjString *str = alloc_string(S, a->len + b->len, type);
    memcpy(str->chars, a->chars, a->len);
    memcpy(str->chars + a->len, b->chars, b->len);
    return obj_value(&str->obj);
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

int64_t range_length(const ObjRange *r) {
    if (r->step > 0 && r->start < r->stop)
        return (int64_t)(((uint64_t)r->stop - (uint64_t)r->start - 1) / (uint64_t)r->step + 1);
    if (r->step < 0 && r->start > r->stop)
        return (int64_t)(((uint64_t)r->start - (uint64_t)r->stop - 1) / (0 - (uint64_t)r->step) + 1);
    return 0;
}

const char *value_type_to_string(ValueType type) {
    switch (type) {
        case VAL_INT:    return "int";
        case VAL_FLOAT:  return "float";
        case VAL_BYTES:  return "bytes";
        case VAL_STRING: return "string";
        case VAL_LIST:   return "list";
        case VAL_BOOL:   return "bool";
        case VAL_NIL:    return "nil";
        case VAL_NATIVE:
        case VAL_FUNCTION: return "function";
        case VAL_RANGE:  return "range";
        case VAL_KIND:   return "error kind";
        case VAL_ERROR:  return "error";
        case VAL_NAMESPACE: return "namespace";
        default:         return "unknown";
    }
}

int is_number(Value v) {
    return v.type == VAL_INT || v.type == VAL_FLOAT || v.type == VAL_BOOL;
}

double as_float(Value v) {
    return v.type == VAL_FLOAT ? v.as.f : (double)v.as.i;
}

int is_truthy(Value v) {
    switch (v.type) {
        case VAL_INT:
        case VAL_BOOL:   return v.as.i != 0;
        case VAL_FLOAT:  return v.as.f != 0.0;
        case VAL_STRING:
        case VAL_BYTES:  return AS_STRING(v)->len > 0;
        case VAL_LIST:   return AS_LIST(v)->count > 0;
        case VAL_RANGE:  return range_length(AS_RANGE(v)) > 0;
        case VAL_NIL:    return 0;
        default:         return 1;
    }
}

int values_equal(Value a, Value b) {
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
                   memcmp(AS_STRING(a)->chars, AS_STRING(b)->chars, AS_STRING(a)->len) == 0;
        case VAL_LIST: {
            ObjList *x = AS_LIST(a), *y = AS_LIST(b);
            if (x->count != y->count) return 0;
            for (int i = 0; i < x->count; ++i)
                if (!values_equal(x->items[i], y->items[i])) return 0;
            return 1;
        }
        case VAL_NATIVE:
        case VAL_FUNCTION:
        case VAL_KIND:
        case VAL_ERROR:
        case VAL_NAMESPACE:
            return a.as.obj == b.as.obj;
        case VAL_RANGE: {
            ObjRange *x = AS_RANGE(a), *y = AS_RANGE(b);
            return x->start == y->start && x->stop == y->stop && x->step == y->step;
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

void list_remove(SabfState *S, ObjList *lst, Value item, int line) {
    for (int i = 0; i < lst->count; ++i) {
        if (values_equal(lst->items[i], item)) {
            // slide everything down one slot
            memmove(&lst->items[i],
                    &lst->items[i + 1],
                    sizeof(Value) * (lst->count - i - 1));
            lst->count--;
            return;
        }
    }
    sabf_raise(S, ERR_VALUE, line, "list.remove(x): x not in list");
}

// Turns a Python-style index (-1 is the last element) into a position, or raises.
static int checked_index(SabfState *S, ObjList *lst, int64_t index, int line) {
    int64_t original = index;
    if (index < 0) index += lst->count;
    if (index < 0 || index >= lst->count)
        sabf_raise(S, ERR_INDEX, line, "List index out of range: %" PRId64 " (size: %d)", original, lst->count);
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

// lst must be rooted: allocating the new list may run the collector.
Value list_slice(SabfState *S, ObjList *lst, int64_t start, int64_t end) {
    int64_t n = lst->count;
    if (start < 0) start += n;
    if (end   < 0) end   += n;
    if (start < 0) start = 0;
    if (end   > n) end   = n;
    if (start > end) start = end;

    int m = (int)(end - start);
    Value v = new_list(S, m);
    ObjList *result = AS_LIST(v);
    if (m) memcpy(result->items, lst->items + start, sizeof(Value) * m);
    result->count = m;
    return v;
}

void list_clear(ObjList *lst) {
    lst->count = 0;
}

static int cmp_val(const void *ap, const void *bp) {
    const Value *a = ap, *b = bp;
    switch (a->type) {
        case VAL_INT:
            return (a->as.i < b->as.i ? -1 : a->as.i > b->as.i ? 1 : 0);
        case VAL_FLOAT:
            return (FLOAT_EQ(a->as.f, b->as.f) ? 0 : a->as.f < b->as.f ? -1 : 1);
        default:  // VAL_STRING, checked by list_sort
            return strcmp(AS_STRING(*a)->chars, AS_STRING(*b)->chars);
    }
}

void list_sort(SabfState *S, ObjList *lst, int line) {
    if (lst->count < 2) return;
    // Check types up front: the comparator can't raise errors from inside qsort.
    ValueType type = lst->items[0].type;
    for (int i = 1; i < lst->count; ++i)
        if (lst->items[i].type != type) sabf_raise(S, ERR_TYPE, line, "Cannot sort mixed types");
    if (type != VAL_INT && type != VAL_FLOAT && type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "sort() only supports int, float, string");
    qsort(lst->items, lst->count, sizeof(Value), cmp_val);
}

// lst must be rooted: allocating the copy may run the collector.
Value list_copy(SabfState *S, ObjList *lst) {
    Value v = new_list(S, lst->count);
    ObjList *copy = AS_LIST(v);
    if (lst->count) memcpy(copy->items, lst->items, sizeof(Value) * lst->count);
    copy->count = lst->count;
    return v;
}

// Shortest text that reads back as exactly the same double, Python-style: 0.1, 1.4142135623730951,
// 10.0 (always shows it's a float), 1e+16, inf, nan.
void format_float(double d, char *buf, size_t size) {
    if (isnan(d)) { snprintf(buf, size, "nan"); return; }
    if (isinf(d)) { snprintf(buf, size, d > 0 ? "inf" : "-inf"); return; }
    for (int precision = 15; precision <= 17; ++precision) {
        snprintf(buf, size, "%.*g", precision, d);
        if (strtod(buf, NULL) == d) break;
    }
    if (!strpbrk(buf, ".e")) strncat(buf, ".0", size - strlen(buf) - 1);
}

// Lists currently being printed, so a list that contains itself prints as [...]
static ObjList *printing[DEPTH_MAX];
static int printing_count = 0;

static void print_single_value(Value v, bool is_nested) {
    switch (v.type) {
        case VAL_INT:
            printf("%" PRId64, v.as.i);
            break;
        case VAL_FLOAT: {
            char buf[32];
            format_float(v.as.f, buf, sizeof(buf));
            fputs(buf, stdout);
            break;
        }
        case VAL_BYTES:
            printf("b\"");
            fwrite(AS_STRING(v)->chars, 1, AS_STRING(v)->len, stdout);
            printf("\"");
            break;
        case VAL_STRING:
            // Print strings with quotes only if they are part of a nested structure
            if (is_nested) printf("\"");
            fwrite(AS_STRING(v)->chars, 1, AS_STRING(v)->len, stdout);
            if (is_nested) printf("\"");
            break;
        case VAL_BOOL:
            printf("%s", v.as.i ? "true" : "false");
            break;
        case VAL_LIST: {
            ObjList *lst = AS_LIST(v);
            for (int i = 0; i < printing_count; ++i) {
                if (printing[i] == lst) {
                    printf("[...]");
                    return;
                }
            }
            if (printing_count == DEPTH_MAX) {
                printf("[...]");
                return;
            }
            printing[printing_count++] = lst;
            printf("[");
            for (int i = 0; i < lst->count; ++i) {
                print_single_value(lst->items[i], true);
                if (i < lst->count - 1)
                    printf(", ");
            }
            printf("]");
            printing_count--;
            break;
        }
        case VAL_NATIVE:
            printf("<function %s>", AS_NATIVE(v)->name);
            break;
        case VAL_FUNCTION:
            printf("<function %s>", AS_FUNCTION(v)->decl->name);
            break;
        case VAL_KIND:
            printf("%s", AS_KIND(v)->name);
            break;
        case VAL_ERROR:
            print_single_value(AS_ERROR(v)->message, is_nested);
            break;
        case VAL_NAMESPACE:
            printf("<namespace %s>", AS_NAMESPACE(v)->name);
            break;
        case VAL_RANGE: {
            ObjRange *r = AS_RANGE(v);
            printf("range(%" PRId64 ", %" PRId64, r->start, r->stop);
            if (r->step != 1) printf(", %" PRId64, r->step);
            printf(")");
            break;
        }
        default:
            printf("nil");
            break;
    }
}

void print_value(Value v) {
    print_single_value(v, false);
    printf("\n");
}

void print_values(int argc, Value *args) {
    for (int i = 0; i < argc; ++i) {
        if (i) printf(" ");
        print_single_value(args[i], false);
    }
    printf("\n");
}
