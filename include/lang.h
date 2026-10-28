// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#ifndef SABF_LANG_H
#define SABF_LANG_H

typedef enum { VAL_INT, VAL_FLOAT, VAL_BYTES, VAL_STRING, VAL_LIST, VAL_BOOL, VAL_NIL } ValueType;

typedef struct Value Value;

typedef struct {
    unsigned char *data;
    size_t        len;
} Bytes;

typedef struct {
    Value *items;
    int    count;
    int    capacity;
} List;

struct Value {
    ValueType type;
    union {
        int    i;
        float  f;
        char  *s;      // for UTF-8 strings
        Bytes  b;      // for byte strings
        List  *list;
    } as;
};

Value make_int(int i);
Value make_float(float f);
Value make_bytes(const unsigned char *data, size_t len);
Value make_string(const char *s);
Value make_bool(int boolean);
Value make_nil();
int is_number(Value v);
float as_float(Value v);
int is_truthy(Value v);
int values_equal(Value a, Value b);
void list_append(List *lst, Value item);
void list_remove(List *lst, Value item);
void list_insert(List *lst, int index, Value item);
Value list_pop(List *lst, int index);
Value list_get(List *lst, int index);
void list_set(List *lst, int index, Value value);
Value list_slice(List *lst, int start, int end);
void list_clear(List *lst);
void list_sort(List *lst);
Value list_copy(List *lst);
void print_value(Value v);

#endif // SABF_LANG_H
