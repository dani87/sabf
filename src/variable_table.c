// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#define _POSIX_C_SOURCE 200809L

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "lang.h"
#include "variable_table.h"

typedef struct Var {
    char* name;
    Value value;
    struct Var* next;
} Var;

static Var* var_table = NULL;

void set_var(const char* name, Value value) {
    Var* v = var_table;
    while (v) {
        if (strcmp(v->name, name) == 0) {
            v->value = value;
            return;
        }
        v = v->next;
    }
    Var* new_var = malloc(sizeof(Var));
    new_var->name = strdup(name);
    new_var->value = value;
    new_var->next = var_table;
    var_table = new_var;
}

Value get_var(const char* name) {
    Var* v = var_table;
    while (v) {
        if (strcmp(v->name, name) == 0) {
            return v->value;
        }
        v = v->next;
    }
    fprintf(stderr, "Undefined variable: %s\n", name);
    exit(1);
}

int has_var(const char* name) {
    Var* v = var_table;
    while (v) {
        if (strcmp(v->name, name) == 0) return 1;
        v = v->next;
    }
    return 0;
}
