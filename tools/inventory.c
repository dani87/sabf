// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Lists everything a script can call or read that SABF defines: built-in functions, namespace members, methods,
// constants and error kinds, one per line, tab-separated:
//
//   function  fs.write    path data atomic mode     (the parameters that can be passed by keyword)
//   function  print       * sep end                 (* = any number of positional arguments first)
//   function  int         - base                    (- = a positional-only parameter)
//   method    str.split   sep maxsplit
//   method    Time.format ?                         (? = the method binds its keywords itself)
//   value     re.I
//   kind      ValueError
//
// Built with `make inventory`. tools/inventory.py reads the list and checks that test/ uses each entry.

#include <stdio.h>
#include <string.h>
#include "lang.h"

static void print_params(const ObjNative *n) {
    const char *sep = "";
    if (n->variadic) printf("*"), sep = " ";
    for (int i = 0; i < n->nparams; ++i, sep = " ") printf("%s%s", sep, n->params[i] ? n->params[i] : "-");
}

static void list_value(const char *name, Value v);

static void list_namespace(const char *prefix, const ObjNamespace *ns) {
    if (ns->count == 0) printf("namespace\t%s\tnot built\n", prefix);
    for (int i = 0; i < ns->count; ++i) {
        char name[256];
        snprintf(name, sizeof(name), "%s.%s", prefix, ns->names[i]);
        list_value(name, ns->values[i]);
    }
}

static void list_value(const char *name, Value v) {
    if (v.type == VAL_NATIVE) {
        const ObjNative *n = AS_NATIVE(v);
        printf("function\t%s\t", name);
        print_params(n);
        printf("\n");
        if (n->members.type == VAL_NAMESPACE) list_namespace(name, (const ObjNamespace *)n->members.as.obj);
    } else if (v.type == VAL_NAMESPACE) {
        list_namespace(name, (const ObjNamespace *)v.as.obj);
    } else if (v.type == VAL_KIND) {
        printf("kind\t%s\t\n", name);
    } else {
        printf("value\t%s\t\n", name);
    }
}

static void list_method(void *ctx, const char *type, const char *name, const char *const *params, int nparams) {
    (void)ctx;
    printf("method\t%s.%s\t", type, name);
    if (nparams < 0) printf("?");
    for (int i = 0; i < nparams; ++i) printf("%s%s", i ? " " : "", params[i]);
    printf("\n");
}

int main(void) {
    SabfState *S = sabf_new();
    for (int i = 0; i < S->builtin_count; ++i) list_value(S->global_names[i], S->globals[i]);
    each_method(list_method, NULL);
    sabf_free(S);
    return 0;
}
