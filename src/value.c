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
        Value v = lst->items[i];
        int match = 0;
        if (v.type == item.type) {
            switch (v.type) {
              case VAL_INT:
                match = (v.as.i == item.as.i);
                break;
              case VAL_FLOAT:
                match = FLOAT_EQ(v.as.f, item.as.f);
                break;
              case VAL_STRING:
                match = (strcmp(v.as.s, item.as.s) == 0);
                break;
              case VAL_BYTES:
                match = (v.as.b.len == item.as.b.len) &&
                        (memcmp(v.as.b.data, item.as.b.data, v.as.b.len) == 0);
                break;
              default:
                break;
            }
        }
        if (match) {
            // slide everything down one slot
            memmove(&lst->items[i],
                    &lst->items[i+1],
                    sizeof(Value) * (lst->count - i - 1));
            lst->count--;
            return;
        }
    }
    fprintf(stderr, "Value not found in list on line %d\n", /* need line here? */0);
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

void list_pop(List *lst, int index) {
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
    // shift down
    memmove(&lst->items[index],
            &lst->items[index + 1],
            sizeof(Value) * (lst->count - index - 1));
    lst->count--;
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