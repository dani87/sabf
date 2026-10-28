// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#define _POSIX_C_SOURCE 200809L

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lang.h"
#include "utils.h"

Value make_int(int i) {
    Value v; v.type = VAL_INT; v.as.i = i; return v;
}

Value make_float(float f) {
    Value v; v.type = VAL_FLOAT; v.as.f = f; return v;
}

Value make_bytes(const unsigned char *data, size_t len) {
    Value v;
    v.type        = VAL_BYTES;
    v.as.b.len    = len;
    v.as.b.data   = malloc(len);
    memcpy(v.as.b.data, data, len);
    return v;
}

Value make_string(const char *s) {
    Value v; v.type = VAL_STRING; v.as.s = strdup(s); return v;
}

Value make_bool(int boolean) {
    Value val;
    val.type = VAL_BOOL;
    val.as.i = boolean ? 1 : 0; // Typically, true as 1, false as 0
    return val;
}

Value make_nil() {
    Value v; v.type = VAL_NIL; return v;
}

int is_number(Value v) {
    return v.type == VAL_INT || v.type == VAL_FLOAT || v.type == VAL_BOOL;
}

float as_float(Value v) {
    return v.type == VAL_FLOAT ? v.as.f : (float)v.as.i;
}

int is_truthy(Value v) {
    switch (v.type) {
        case VAL_INT:
        case VAL_BOOL:   return v.as.i != 0;
        case VAL_FLOAT:  return v.as.f != 0.0f;
        case VAL_STRING: return v.as.s[0] != '\0';
        case VAL_BYTES:  return v.as.b.len > 0;
        case VAL_LIST:   return v.as.list->count > 0;
        case VAL_NIL:    return 0;
    }
    return 0;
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
            return strcmp(a.as.s, b.as.s) == 0;
        case VAL_BYTES:
            return a.as.b.len == b.as.b.len &&
                   memcmp(a.as.b.data, b.as.b.data, a.as.b.len) == 0;
        case VAL_LIST:
            if (a.as.list->count != b.as.list->count) return 0;
            for (int i = 0; i < a.as.list->count; ++i)
                if (!values_equal(a.as.list->items[i], b.as.list->items[i])) return 0;
            return 1;
        case VAL_NIL:
            return 1;
        default:
            return 0;
    }
}

void list_append(List *lst, Value item) {
    // Check if the current list is full and needs resizing
    if (lst->count == lst->capacity) {
        lst->capacity = lst->capacity ? lst->capacity * 2 : 4;  // Ensure initial capacity
        lst->items = realloc(lst->items, sizeof(Value) * lst->capacity);
        if (!lst->items) {
            fprintf(stderr, "Memory allocation failed during list append\n");
            exit(1);
        }
    }

    // Add the new item to the list and increase the count
    lst->items[lst->count++] = item;
}

void list_remove(List *lst, Value item) {
    for (int i = 0; i < lst->count; ++i) {
        if (values_equal(lst->items[i], item)) {
            // slide everything down one slot
            memmove(&lst->items[i],
                    &lst->items[i+1],
                    sizeof(Value) * (lst->count - i - 1));
            lst->count--;
            return;
        }
    }
    fprintf(stderr, "list.remove(x): x not in list\n");
    exit(1);
}

Value list_get(List *lst, int index) {
    // Handle negative indices (Python-style: -1 means last element)
    if (index < 0) {
        index = lst->count + index;
    }

    // Check for index out of bounds
    if (index < 0 || index >= lst->count) {
        fprintf(stderr, "List index out of range: %d (size: %d)\n", index, lst->count);
        exit(1);
    }

    return lst->items[index];
}

void list_set(List *lst, int index, Value value) {
    // Handle negative indices (Python-style: -1 means last element)
    if (index < 0) {
        index = lst->count + index;
    }

    // Check for index out of bounds
    if (index < 0 || index >= lst->count) {
        fprintf(stderr, "List index out of range: %d (size: %d)\n", index, lst->count);
        exit(1);
    }

    // Update the value
    lst->items[index] = value;
}

void list_insert(List *lst, int index, Value item) {
    // normalize negative index
    if (index < 0) index = lst->count + index + 1;
    if (index < 0) index = 0;
    if (index > lst->count) index = lst->count;

    // grow if needed
    if (lst->count == lst->capacity) {
        lst->capacity = lst->capacity ? lst->capacity * 2 : 4;
        lst->items = realloc(lst->items, sizeof(Value) * lst->capacity);
        if (!lst->items) { perror("realloc"); exit(1); }
    }

    // make room
    memmove(&lst->items[index + 1],
            &lst->items[index],
            sizeof(Value) * (lst->count - index));
    lst->items[index] = item;
    lst->count++;
}

Value list_pop(List *lst, int index) {
    if (lst->count == 0) {
        fprintf(stderr, "pop from empty list\n");
        exit(1);
    }
    // normalize negative index
    if (index < 0) index = lst->count + index;
    if (index < 0 || index >= lst->count) {
        fprintf(stderr, "pop index out of range: %d\n", index);
        exit(1);
    }
    Value popped = lst->items[index];
    // shift down
    memmove(&lst->items[index],
            &lst->items[index + 1],
            sizeof(Value) * (lst->count - index - 1));
    lst->count--;
    return popped;
}

Value list_slice(List *lst, int start, int end) {
    int n = lst->count;
    if (start < 0) start += n;
    if (end   < 0) end   += n;
    if (start < 0) start = 0;
    if (end   > n) end   = n;
    if (start > end) start = end;

    int m = end - start;
    List *new = malloc(sizeof(List));
    new->count    = m;
    new->capacity = m;
    new->items    = malloc(sizeof(Value) * m);
    for (int i = 0; i < m; i++)
        new->items[i] = lst->items[start + i];

    Value v;
    v.type     = VAL_LIST;
    v.as.list  = new;
    return v;
}

void list_clear(List *lst) {
    lst->count = 0;
}

static int cmp_val(const void *ap, const void *bp) {
    const Value *a = ap, *b = bp;
    if (a->type != b->type) {
        fprintf(stderr, "Cannot sort mixed types\n");
        exit(1);
    }
    switch (a->type) {
      case VAL_INT:
        return (a->as.i < b->as.i ? -1 : a->as.i > b->as.i ? 1 : 0);
      case VAL_FLOAT:
        return (FLOAT_EQ(a->as.f, b->as.f) ? 0 : a->as.f < b->as.f ? -1 : 1);
      case VAL_STRING:
        return strcmp(a->as.s, b->as.s);
      default:
        fprintf(stderr, "sort() only supports int, float, string\n");
        exit(1);
    }
}

void list_sort(List *lst) {
    qsort(lst->items, lst->count, sizeof(Value), cmp_val);
}

Value list_copy(List *lst) {
    List *n = malloc(sizeof(List));
    n->count    = lst->count;
    n->capacity = lst->capacity;
    n->items    = malloc(sizeof(Value) * n->capacity);
    memcpy(n->items, lst->items, sizeof(Value) * lst->count);

    Value v;
    v.type    = VAL_LIST;
    v.as.list = n;
    return v;
}

void print_single_value(Value v, bool is_nested);

void print_value(Value v) {
    print_single_value(v, false);
    printf("\n");
}

void print_single_value(Value v, bool is_nested) {
    switch (v.type) {
        case VAL_INT:
            printf("%d", v.as.i);
            break;
        case VAL_FLOAT:
            printf("%g", v.as.f);
            break;
        case VAL_BYTES:
            printf("b\"");
            fwrite(v.as.b.data, 1, v.as.b.len, stdout);
            printf("\"");
            break;
        case VAL_STRING:
            // Print strings with quotes only if they are part of a nested structure
            if (is_nested) {
                printf("\"%s\"", v.as.s);
            } else {
                printf("%s", v.as.s);
            }
            break;
        case VAL_BOOL:
            // Print "true" or "false" for boolean values
            printf("%s", v.as.i ? "true" : "false");
            break;
        case VAL_LIST:
            printf("[");
            for (int i = 0; i < v.as.list->count; ++i) {
                print_single_value(v.as.list->items[i], true);
                if (i < v.as.list->count - 1)
                    printf(", ");
            }
            printf("]");
            break;
        case VAL_NIL:
            printf("nil");
            break;
    }
}