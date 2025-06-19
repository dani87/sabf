#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lang.h"

Value make_int(int i) {
    Value v; v.type = VAL_INT; v.as.i = i; return v;
}

Value make_float(float f) {
    Value v; v.type = VAL_FLOAT; v.as.f = f; return v;
}

Value make_string(const char *s) {
    Value v; v.type = VAL_STRING; v.as.s = strdup(s); return v;
}

Value make_nil() {
    Value v; v.type = VAL_NIL; return v;
}

void print_value(Value v) {
    switch (v.type) {
        case VAL_INT:
            printf("%d\n", v.as.i);
            break;
        case VAL_FLOAT:
            printf("%g\n", v.as.f);
            break;
        case VAL_STRING:
            fwrite(v.as.s, 1, strlen(v.as.s), stdout);
            printf("\n");
            break;
        case VAL_LIST:
            printf("[");
            for (int i = 0; i < v.as.list->count; ++i) {
                print_value(v.as.list->items[i]);
                if (i < v.as.list->count - 1)
                    printf(", ");
            }
            printf("]\n");
            break;
        case VAL_NIL:
            printf("nil\n");
            break;
    }
}
