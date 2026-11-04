// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Sliding-window counters: w = window(10m); w.add(key) counts a hit for key and returns how many it has
// had within the last 10 minutes. For "ban after 5 failures in 10 minutes" and rate limits. An
// ObjWindow keeps a dict of key -> list of the hits' monotonic times, oldest first; old hits are
// dropped when a key is used, and every key is swept once per span, so memory follows recent hits.

#include <string.h>

#include "lang.h"

#define SPAN_MAX (3650.0 * 86400)

static Value window_value(ObjWindow *w) {
    Value v;
    v.type = VAL_WINDOW;
    v.as.obj = &w->obj;
    return v;
}

// window(span): span in seconds (window(10m))
static Value native_window(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "window", argc, 1, 1, line);
    if (args[0].type == VAL_BOOL || !is_number(args[0]))
        sabf_raise(S, ERR_TYPE, line, "window() takes seconds (window(10m)), not %s", value_type_to_string(args[0].type));
    double span = as_float(args[0]);
    if (!(span > 0 && span <= SPAN_MAX)) sabf_raise(S, ERR_VALUE, line, "window() span must be more than 0 and at most 3650d");
    Value hits = new_dict(S);
    push(S, hits);
    ObjWindow *w = (ObjWindow *)alloc_obj(S, sizeof(ObjWindow), VAL_WINDOW);
    w->span = span;
    w->swept = monotonic_seconds();
    w->hits = hits;
    pop(S, 1);
    return window_value(w);
}

// Drops the hits in l at or before cutoff; returns how many are left
static int prune(ObjList *l, double cutoff) {
    int i = 0;
    while (i < l->count && l->items[i].as.f <= cutoff) ++i;
    if (i) {
        memmove(l->items, l->items + i, sizeof(Value) * (size_t)(l->count - i));
        l->count -= i;
    }
    return l->count;
}

// Drops old hits from every key, and keys left without any, once per span
static void sweep(SabfState *S, ObjWindow *w, double now) {
    if (now - w->swept < w->span) return;
    w->swept = now;
    ObjDict *d = AS_DICT(w->hits);
    for (int i = 0; i < d->used; ++i) {
        DictEntry *e = &d->entries[i];
        if (e->key.type == VAL_UNDEF) continue;
        if (prune(AS_LIST(e->value), now - w->span) == 0) dict_remove(S, d, e->key, NULL);  // marks it removed in place
    }
}

// The hits of key within the span, or NULL (the window must be rooted)
static ObjList *hits_of(SabfState *S, ObjWindow *w, Value key, double now) {
    Value l;
    if (!dict_get(S, AS_DICT(w->hits), key, &l)) return NULL;
    if (prune(AS_LIST(l), now - w->span) > 0) return AS_LIST(l);
    dict_remove(S, AS_DICT(w->hits), key, NULL);
    return NULL;
}

bool window_attribute(SabfState *S, Value v, const char *name, Value *out) {
    (void)S;
    ObjWindow *w = AS_WINDOW(v);
    if (strcmp(name, "span") != 0) return false;
    *out = w->span == (double)(int64_t)w->span ? make_int((int64_t)w->span) : make_float(w->span);
    return true;
}

// The keys with hits within the span (the window must be rooted)
int64_t window_length(SabfState *S, Value v) {
    ObjWindow *w = AS_WINDOW(v);
    w->swept = -w->span;  // sweep now
    sweep(S, w, monotonic_seconds());
    return AS_DICT(w->hits)->count;
}

// add(key): counts a hit now and returns the key's hits within the span; count(key): the hits without
// adding one; reset(key=nil): forgets key's hits, or every key's; keys(): the keys with hits
Value call_window_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                         const char *const *kwnames, int kwcount, int line) {
    (void)kwnames;
    ObjWindow *w = AS_WINDOW(target);
    if (kwcount) sabf_raise(S, ERR_TYPE, line, "%s() takes no keyword arguments", name);
    double now = monotonic_seconds();
    if (strcmp(name, "add") == 0 || strcmp(name, "count") == 0) {
        expect_argc(S, name, argc, 1, 1, line);
        check_key(S, args[0], line);
        sweep(S, w, now);
        ObjList *l = hits_of(S, w, args[0], now);
        if (name[0] == 'c') return make_int(l ? l->count : 0);
        if (!l) {
            Value nl = new_list(S, 1);
            push(S, nl);
            dict_set(S, AS_DICT(w->hits), args[0], nl, line);
            pop(S, 1);
            l = AS_LIST(nl);
        }
        list_append(S, l, make_float(now));
        return make_int(l->count);
    }
    if (strcmp(name, "reset") == 0) {
        expect_argc(S, name, argc, 0, 1, line);
        if (argc && args[0].type != VAL_NIL) {
            check_key(S, args[0], line);
            dict_remove(S, AS_DICT(w->hits), args[0], NULL);
        } else {
            dict_clear(S, AS_DICT(w->hits));
        }
        return make_nil();
    }
    if (strcmp(name, "keys") == 0) {
        expect_argc(S, name, argc, 0, 0, line);
        window_length(S, target);
        ObjDict *d = AS_DICT(w->hits);
        Value list = new_list(S, d->count);
        push(S, list);
        for (int i = 0; i < d->used; ++i)
            if (d->entries[i].key.type != VAL_UNDEF) list_append(S, AS_LIST(list), d->entries[i].key);
        pop(S, 1);
        return list;
    }
    sabf_raise(S, ERR_ATTRIBUTE, line, "A window has no method '%s'", name);
}

void define_window(SabfState *S) {
    define_builtin(S, "window", native_window, NULL, 0, false);
}
