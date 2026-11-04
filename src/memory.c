// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Tracked allocation, mark-and-sweep garbage collection, and the AST arena.
//
// GC roots are the evaluator's temporary stack (S->stack) and the globals. Any Value that is
// only held in a C local must be push()ed before the next allocation, or the collector may free
// it. Build with -DSABF_GC_STRESS to collect on every allocation, which turns such mistakes into
// immediate use-after-free errors under AddressSanitizer.

#include <stdio.h>
#include <stdlib.h>
#include "lang.h"

#define GC_MIN_THRESHOLD (4 * 1024 * 1024)
#define ARENA_BLOCK_SIZE (16 * 1024)

struct ArenaBlock {
    ArenaBlock *next;
    size_t      used;
    size_t      capacity;
    char        data[];
};

void *sabf_realloc(SabfState *S, void *ptr, size_t old_size, size_t new_size) {
    if (new_size > old_size) {
        size_t grow = new_size - old_size;
#ifdef SABF_GC_STRESS
        sabf_collect(S);
#else
        if (S->bytes_allocated + grow > S->next_gc) sabf_collect(S);
#endif
        if (S->memory_limit && S->bytes_allocated + grow > S->memory_limit) {
            sabf_collect(S);
            if (S->bytes_allocated + grow > S->memory_limit)
                sabf_raise(S, ERR_MEMORY, S->line, "Out of memory: script exceeded the %zu byte limit",
                           S->memory_limit);
        }
    }

    if (new_size == 0) {
        free(ptr);
        S->bytes_allocated -= old_size;
        return NULL;
    }

    void *result = realloc(ptr, new_size);
    if (!result) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    S->bytes_allocated = S->bytes_allocated - old_size + new_size;
    return result;
}

Obj *alloc_obj(SabfState *S, size_t size, ValueType type) {
    Obj *obj = sabf_realloc(S, NULL, 0, size);
    obj->type   = type;
    obj->marked = false;
    obj->next   = S->objects;
    S->objects  = obj;
    return obj;
}

void push(SabfState *S, Value v) {
    if (S->sp >= STACK_MAX) sabf_raise(S, ERR_RECURSION, S->line, "Expression too complex");
    S->stack[S->sp++] = v;
}

void pop(SabfState *S, int n) {
    S->sp -= n;
}

static void mark_obj(SabfState *S, Obj *obj) {
    if (!obj || obj->marked) return;
    obj->marked = true;
    // only these reference other objects
    if (obj->type != VAL_LIST && obj->type != VAL_ENV && obj->type != VAL_FUNCTION &&
        obj->type != VAL_KIND && obj->type != VAL_ERROR && obj->type != VAL_NAMESPACE &&
        obj->type != VAL_DICT && obj->type != VAL_PATTERN && obj->type != VAL_MATCH &&
        obj->type != VAL_FILE && obj->type != VAL_WINDOW) return;

    if (S->gray_count == S->gray_capacity) {
        S->gray_capacity = S->gray_capacity ? S->gray_capacity * 2 : 64;
        Obj **gray = realloc(S->gray, sizeof(Obj *) * S->gray_capacity);
        if (!gray) {
            fprintf(stderr, "sabf: out of memory during garbage collection\n");
            abort();
        }
        S->gray = gray;
    }
    S->gray[S->gray_count++] = obj;
}

static void mark_value(SabfState *S, Value v) {
    if (IS_OBJ(v)) mark_obj(S, v.as.obj);
}

static void free_obj(SabfState *S, Obj *obj) {
    switch (obj->type) {
        case VAL_STRING:
        case VAL_BYTES:
            sabf_realloc(S, obj, sizeof(ObjString) + ((ObjString *)obj)->len + 1, 0);
            break;
        case VAL_LIST: {
            ObjList *lst = (ObjList *)obj;
            sabf_realloc(S, lst->items, sizeof(Value) * lst->capacity, 0);
            sabf_realloc(S, obj, sizeof(ObjList), 0);
            break;
        }
        case VAL_DICT: {
            ObjDict *d = (ObjDict *)obj;
            sabf_realloc(S, d->entries, dict_alloc_size(d->capacity), 0);
            sabf_realloc(S, obj, sizeof(ObjDict), 0);
            break;
        }
        case VAL_NATIVE:
            sabf_realloc(S, obj, sizeof(ObjNative), 0);
            break;
        case VAL_ENV:
            sabf_realloc(S, obj, sizeof(ObjEnv) + sizeof(Value) * ((ObjEnv *)obj)->count, 0);
            break;
        case VAL_FUNCTION:
            sabf_realloc(S, obj, sizeof(ObjFunction) +
                         sizeof(Value) * ((ObjFunction *)obj)->default_count, 0);
            break;
        case VAL_RANGE:
            sabf_realloc(S, obj, sizeof(ObjRange), 0);
            break;
        case VAL_KIND:
            sabf_realloc(S, obj, sizeof(ObjKind), 0);
            break;
        case VAL_ERROR:
            sabf_realloc(S, obj, sizeof(ObjError), 0);
            break;
        case VAL_NAMESPACE:
            sabf_realloc(S, obj, sizeof(ObjNamespace) + sizeof(Value) * ((ObjNamespace *)obj)->count +
                                          ((ObjNamespace *)obj)->extra, 0);
            break;
        case VAL_PATTERN:
            sabf_realloc(S, obj, sizeof(ObjPattern) + ((ObjPattern *)obj)->size, 0);
            break;
        case VAL_MATCH:
            sabf_realloc(S, obj, sizeof(ObjMatch) + sizeof(size_t) * (size_t)((ObjMatch *)obj)->ncap, 0);
            break;
        case VAL_TIME:
            sabf_realloc(S, obj, sizeof(ObjTime), 0);
            break;
        case VAL_IP:
        case VAL_NET:
            sabf_realloc(S, obj, sizeof(ObjAddr), 0);
            break;
        case VAL_FILE:
            free_file(S, (ObjFile *)obj);
            sabf_realloc(S, obj, sizeof(ObjFile), 0);
            break;
        case VAL_WINDOW:
            sabf_realloc(S, obj, sizeof(ObjWindow), 0);
            break;
        case VAL_STREAM:
            stream_close((ObjStream *)obj);
            sabf_realloc(S, obj, sizeof(ObjStream), 0);
            break;
        default:
            break;
    }
}

void sabf_collect(SabfState *S) {
    for (int i = 0; i < S->sp; ++i) mark_value(S, S->stack[i]);
    for (int i = 0; i < S->global_count; ++i) mark_value(S, S->globals[i]);

    for (int i = 0; i < S->frame_count; ++i) mark_obj(S, &S->frames[i]->obj);
    mark_value(S, S->return_value);
    mark_value(S, S->handling);
    mark_value(S, S->err_details);
    mark_value(S, S->args);
    mark_value(S, S->env);
    for (int i = 0; i < RE_CACHE_SIZE; ++i) mark_value(S, S->re_cache[i]);
    for (int i = 0; i < S->constant_count; ++i) mark_value(S, S->constants[i]);
    for (int i = 0; i < ERR_COUNT; ++i)
        if (S->kinds[i]) mark_obj(S, &S->kinds[i]->obj);

    while (S->gray_count > 0) {
        Obj *obj = S->gray[--S->gray_count];
        if (obj->type == VAL_LIST) {
            ObjList *lst = (ObjList *)obj;
            for (int i = 0; i < lst->count; ++i) mark_value(S, lst->items[i]);
        } else if (obj->type == VAL_ENV) {
            ObjEnv *env = (ObjEnv *)obj;
            for (int i = 0; i < env->count; ++i) mark_value(S, env->slots[i]);
            if (env->parent) mark_obj(S, &env->parent->obj);
        } else if (obj->type == VAL_FUNCTION) {
            ObjFunction *fn = (ObjFunction *)obj;
            for (int i = 0; i < fn->default_count; ++i) mark_value(S, fn->defaults[i]);
            if (fn->closure) mark_obj(S, &fn->closure->obj);
        } else if (obj->type == VAL_KIND) {
            ObjKind *kind = (ObjKind *)obj;
            if (kind->parent) mark_obj(S, &kind->parent->obj);
        } else if (obj->type == VAL_DICT) {
            ObjDict *d = (ObjDict *)obj;
            for (int i = 0; i < d->used; ++i) {
                mark_value(S, d->entries[i].key);  // removed entries are VAL_UNDEF, skipped
                mark_value(S, d->entries[i].value);
            }
        } else if (obj->type == VAL_PATTERN) {
            mark_value(S, ((ObjPattern *)obj)->source);
        } else if (obj->type == VAL_FILE) {
            mark_value(S, ((ObjFile *)obj)->path);
        } else if (obj->type == VAL_WINDOW) {
            mark_value(S, ((ObjWindow *)obj)->hits);
        } else if (obj->type == VAL_MATCH) {
            mark_value(S, ((ObjMatch *)obj)->string);
            mark_value(S, ((ObjMatch *)obj)->pattern);
        } else if (obj->type == VAL_ERROR) {
            ObjError *err = (ObjError *)obj;
            mark_obj(S, &err->kind->obj);
            mark_value(S, err->message);
            mark_value(S, err->details);
        } else {
            ObjNamespace *ns = (ObjNamespace *)obj;
            for (int i = 0; i < ns->count; ++i) mark_value(S, ns->values[i]);
        }
    }

    Obj **link = &S->objects;
    while (*link) {
        Obj *obj = *link;
        if (obj->marked) {
            obj->marked = false;
            link = &obj->next;
        } else {
            *link = obj->next;
            free_obj(S, obj);
        }
    }

    S->next_gc = S->bytes_allocated * 2;
    if (S->next_gc < GC_MIN_THRESHOLD) S->next_gc = GC_MIN_THRESHOLD;
}

void free_objects(SabfState *S) {
    Obj *obj = S->objects;
    while (obj) {
        Obj *next = obj->next;
        free_obj(S, obj);
        obj = next;
    }
    S->objects = NULL;
    free(S->gray);
    S->gray = NULL;
    free(S->constants);
    S->constants = NULL;
    S->constant_count = S->constant_capacity = 0;
    S->gray_count = S->gray_capacity = 0;
}

void *arena_alloc(SabfState *S, size_t size) {
    size = (size + 7) & ~(size_t)7;  // keep 8-byte alignment
    ArenaBlock *block = S->arena;
    if (!block || block->used + size > block->capacity) {
        size_t capacity = size > ARENA_BLOCK_SIZE ? size : ARENA_BLOCK_SIZE;
        block = malloc(sizeof(ArenaBlock) + capacity);
        if (!block) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
        block->next     = S->arena;
        block->used     = 0;
        block->capacity = capacity;
        S->arena = block;
    }
    void *p = block->data + block->used;
    block->used += size;
    return p;
}

void arena_free(SabfState *S) {
    ArenaBlock *block = S->arena;
    while (block) {
        ArenaBlock *next = block->next;
        free(block);
        block = next;
    }
    S->arena = NULL;
}
