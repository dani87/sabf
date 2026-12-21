// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Tracked allocation, mark-and-sweep garbage collection, and the AST arena.
//
// GC roots are the evaluator's temporary stack (S->stack) and the globals. Any Value that is
// only held in a C local must be push()ed before the next allocation, or the collector may free
// it. Build with -DSABF_GC_STRESS to collect on every allocation, which turns such mistakes into
// immediate use-after-free errors under AddressSanitizer (until a time limit has passed, then as usual).

#define _POSIX_C_SOURCE 200809L  // posix_memalign

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lang.h"

#define GC_MIN_THRESHOLD (4 * 1024 * 1024)
#define ARENA_BLOCK_SIZE (16 * 1024)
#define ARENA_FIRST_BLOCK 1024

// Small blocks (up to POOL_MAX bytes) come from 64 KB pages, each serving one size class in
// POOL_STEP steps, much like Python's pymalloc: no per-block header, freeing is a push onto the
// page's free list. A page whose blocks are all free is kept for reuse by any class while the
// empty pages fit in what may be allocated before the next collection, and goes back to malloc
// otherwise (pool_trim() after each collection), so memory shrinks again after a peak without
// mapping and unmapping pages on every cycle.
// The memory limit counts the sizes asked for, as before. Sanitizer builds pass everything to
// malloc instead, so AddressSanitizer still sees each use after free (the GC-stress job needs that).
#define POOL_PAGE (64 * 1024)
#define POOL_STEP 16
#define POOL_MAX  (POOL_CLASSES * POOL_STEP)

#if defined(__SANITIZE_ADDRESS__)
#define SABF_NO_POOL
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SABF_NO_POOL
#endif
#endif

struct PoolPage {
    PoolPage *next, *prev;          // in S->pool_avail[cls] while it has a free block
    PoolPage *all_next, *all_prev;  // in S->pool_pages while in use; all_next links S->pool_empty
    void     *free;                 // blocks freed since, each holding the next one's address
    char     *bump, *end;           // blocks never handed out yet
    int       used;                 // blocks handed out
    int       cls;
    bool      avail;
};

#define POOL_HEADER ((sizeof(PoolPage) + POOL_STEP - 1) / POOL_STEP * POOL_STEP)

// Larger blocks, up to LARGE_MAX, are rounded up to one of 8 sizes per power of two (at most 12.5% more), and
// freed ones are kept on a list per size for the next block of that size, at most LARGE_KEEP in all, and after
// a collection only what fits in the room left beside the empty pages. musl's malloc maps and unmaps every block over 128 KB: a string built
// with += then cost a mmap, a munmap and a page fault per 4 KB on every step, ten times what glibc's malloc
// does. Resizing within a size is free. Bigger blocks go to malloc and realloc as they are: rounding and
// caching those raised peak memory by megabytes (a growing list leaves blocks behind it rarely reuses).
#define LARGE_SHIFT 9                       // POOL_MAX is 1 << LARGE_SHIFT
#define LARGE_MAX   ((size_t)1 << (LARGE_SHIFT + LARGE_CLASSES / 8))
#define LARGE_KEEP  ((size_t)4 * 1024 * 1024)

#ifndef SABF_NO_POOL
// The size class of a block of size bytes, POOL_MAX < size <= LARGE_MAX
static int large_class(size_t size) {
    size_t x = size - 1;
    int top = 0;  // the highest bit of size - 1: 2^top < size <= 2^(top + 1)
#if defined(__GNUC__)
    top = 63 - __builtin_clzll((unsigned long long)x);
#else
    while (x >> (top + 1)) top++;
#endif
    size_t step = (size_t)1 << (top - 3);
    int k = (int)((size - ((size_t)1 << top) + step - 1) / step);  // 1..8
    return (top - LARGE_SHIFT) * 8 + k - 1;
}
#endif

static size_t large_size(int cls) {
    int top = LARGE_SHIFT + cls / 8;
    return ((size_t)1 << top) + (size_t)(cls % 8 + 1) * ((size_t)1 << (top - 3));
}

#ifndef SABF_NO_POOL
static void avail_unlink(SabfState *S, PoolPage *p) {
    if (p->prev) p->prev->next = p->next;
    else S->pool_avail[p->cls] = p->next;
    if (p->next) p->next->prev = p->prev;
    p->avail = false;
}

static void avail_push(SabfState *S, PoolPage *p) {
    p->prev = NULL;
    p->next = S->pool_avail[p->cls];
    if (p->next) p->next->prev = p;
    S->pool_avail[p->cls] = p;
    p->avail = true;
}

static void *pool_alloc(SabfState *S, size_t size) {
    int cls = (int)((size - 1) / POOL_STEP);
    size_t block = (size_t)(cls + 1) * POOL_STEP;
    PoolPage *p = S->pool_avail[cls];
    if (!p) {
        if (S->pool_empty) {
            p = S->pool_empty;
            S->pool_empty = p->all_next;
            S->pool_empty_count--;
        } else {
            void *mem;
            if (posix_memalign(&mem, POOL_PAGE, POOL_PAGE) != 0) return NULL;
            p = mem;
        }
        p->free = NULL;
        p->bump = (char *)p + POOL_HEADER;
        p->end = (char *)p + POOL_PAGE;
        p->used = 0;
        p->cls = cls;
        p->all_prev = NULL;
        p->all_next = S->pool_pages;
        if (p->all_next) p->all_next->all_prev = p;
        S->pool_pages = p;
        avail_push(S, p);
    }
    void *result;
    if (p->free) {
        result = p->free;
        p->free = *(void **)result;
    } else {
        result = p->bump;
        p->bump += block;
    }
    p->used++;
    if (!p->free && (size_t)(p->end - p->bump) < block) avail_unlink(S, p);
    return result;
}

static void pool_free(SabfState *S, void *ptr) {
    PoolPage *p = (PoolPage *)((uintptr_t)ptr & ~(uintptr_t)(POOL_PAGE - 1));
    *(void **)ptr = p->free;
    p->free = ptr;
    p->used--;
    if (!p->avail) avail_push(S, p);
    if (p->used > 0) return;
    avail_unlink(S, p);
    if (p->all_prev) p->all_prev->all_next = p->all_next;
    else S->pool_pages = p->all_next;
    if (p->all_next) p->all_next->all_prev = p->all_prev;
    p->all_next = S->pool_empty;
    S->pool_empty = p;
    S->pool_empty_count++;
}

#endif

// What may be allocated before the next collection: the most that empty pages and cached blocks may hold.
static size_t room(const SabfState *S) {
    return S->next_gc > S->bytes_allocated ? S->next_gc - S->bytes_allocated : 0;
}

// Gives back cached blocks, largest first, until at most keep bytes are cached.
static void large_drop(SabfState *S, size_t keep) {
    for (int cls = LARGE_CLASSES - 1; cls >= 0 && S->large_cached > keep; --cls) {
        while (S->large_free[cls] && S->large_cached > keep) {
            void *block = S->large_free[cls];
            S->large_free[cls] = *(void **)block;
            S->large_cached -= large_size(cls);
            free(block);
        }
    }
}

// Gives back the cached blocks, then the empty pages, that don't fit in the room left before the next collection.
static void pool_trim(SabfState *S) {
    size_t room_left = room(S);
    large_drop(S, room_left);
    room_left = room_left > S->large_cached ? room_left - S->large_cached : 0;
    while (S->pool_empty && (size_t)S->pool_empty_count * POOL_PAGE > room_left) {
        PoolPage *p = S->pool_empty;
        S->pool_empty = p->all_next;
        S->pool_empty_count--;
        free(p);
    }
}

static void *block_alloc(SabfState *S, size_t size) {
#ifndef SABF_NO_POOL
    if (size <= POOL_MAX) return pool_alloc(S, size);
    if (size <= LARGE_MAX) {
        int cls = large_class(size);
        void *block = S->large_free[cls];
        if (!block) return malloc(large_size(cls));
        S->large_free[cls] = *(void **)block;
        S->large_cached -= large_size(cls);
        return block;
    }
#endif
    (void)S;
    return malloc(size);
}

static void block_free(SabfState *S, void *ptr, size_t size) {
    if (!ptr) return;
#ifndef SABF_NO_POOL
    if (size <= POOL_MAX) {
        pool_free(S, ptr);
        return;
    }
    if (size <= LARGE_MAX) {
        int cls = large_class(size);  // kept like empty pages: pool_trim() fits both into the room after a collection
        if (S->large_cached + large_size(cls) <= LARGE_KEEP) {
            *(void **)ptr = S->large_free[cls];
            S->large_free[cls] = ptr;
            S->large_cached += large_size(cls);
            return;
        }
    }
#endif
    (void)S;
    (void)size;
    free(ptr);
}

// realloc() for blocks that may be pooled: ptr is NULL or a block of old_size bytes, new_size > 0.
static void *block_resize(SabfState *S, void *ptr, size_t old_size, size_t new_size) {
    if (!ptr) return block_alloc(S, new_size);
#ifndef SABF_NO_POOL
    if (old_size <= LARGE_MAX || new_size <= LARGE_MAX) {
        if (old_size <= POOL_MAX && new_size <= POOL_MAX && (old_size - 1) / POOL_STEP == (new_size - 1) / POOL_STEP)
            return ptr;  // the same size class
        if (old_size > POOL_MAX && new_size > POOL_MAX && old_size <= LARGE_MAX && new_size <= LARGE_MAX &&
            large_class(old_size) == large_class(new_size))
            return ptr;
        void *result = block_alloc(S, new_size);
        if (!result) return NULL;
        memcpy(result, ptr, old_size < new_size ? old_size : new_size);
        block_free(S, ptr, old_size);
        return result;
    }
#endif
    (void)old_size;
    return realloc(ptr, new_size);
}

void pool_destroy(SabfState *S) {
    S->next_gc = 0;
    pool_trim(S);  // with no room, every cached block and empty page
    PoolPage *p = S->pool_pages;
    while (p) {
        PoolPage *next = p->all_next;
        free(p);
        p = next;
    }
    S->pool_pages = NULL;
    for (int i = 0; i < POOL_CLASSES; ++i) S->pool_avail[i] = NULL;
}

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
        // Past a time limit (a serve hook's, the fuzz harness's), as without stress: one built-in call that makes
        // thousands of objects would otherwise take a minute under ASan, long after the limit
        if (S->deadline == 0 || (S->deadline > 0 && monotonic_seconds() < S->deadline)) sabf_collect(S);
        else if (S->bytes_allocated + grow > S->next_gc) sabf_collect(S);
#else
        if (S->bytes_allocated + grow > S->next_gc) sabf_collect(S);
#endif
        // Set-up is exempt, so a run can start when the last one left the memory full, and let go of it
        if (S->memory_limit && !S->setting_up && S->bytes_allocated + grow > S->memory_limit) {
            sabf_collect(S);
            if (S->bytes_allocated + grow > S->memory_limit)
                sabf_raise(S, ERR_MEMORY, S->line, "Out of memory: script exceeded the %zu byte limit",
                           S->memory_limit);
        }
    }

    if (new_size == 0) {
        block_free(S, ptr, old_size);
        S->bytes_allocated -= old_size;
        return NULL;
    }

    void *result = block_resize(S, ptr, old_size, new_size);
    if (!result) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    S->bytes_allocated = S->bytes_allocated - old_size + new_size;
    return result;
}

Obj *alloc_obj(SabfState *S, size_t size, ValueType type) {
    Obj *obj = sabf_realloc(S, NULL, 0, size);
    obj->type   = type;
    obj->marked = false;
    obj->hash   = 0;
    obj->next   = S->objects;
    S->objects  = obj;
    return obj;
}

static void mark_obj(SabfState *S, Obj *obj) {
    if (!obj || obj->marked) return;
    obj->marked = true;
    // only these reference other objects
    if (obj->type != VAL_LIST && obj->type != VAL_TUPLE && obj->type != VAL_ENV && obj->type != VAL_FUNCTION &&
        obj->type != VAL_KIND && obj->type != VAL_ERROR && obj->type != VAL_NAMESPACE &&
        obj->type != VAL_DICT && obj->type != VAL_PATTERN && obj->type != VAL_MATCH &&
        obj->type != VAL_FILE && obj->type != VAL_WINDOW && obj->type != VAL_STREAM && obj->type != VAL_NATIVE &&
        obj->type != VAL_MODULE) return;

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
        case VAL_LIST:
        case VAL_TUPLE: {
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
        case VAL_SHARED:
            shared_free(S, (ObjShared *)obj);
            sabf_realloc(S, obj, sizeof(ObjShared), 0);
            break;
        case VAL_STREAM:
            stream_close((ObjStream *)obj);
            sabf_realloc(S, obj, sizeof(ObjStream), 0);
            break;
        case VAL_MODULE:
            sabf_realloc(S, obj, sizeof(ObjModule), 0);
            break;
        default:
            break;
    }
}

void sabf_collect(SabfState *S) {
    memset(S->spare_envs, 0, sizeof(S->spare_envs));  // unreachable now, so swept below
    for (int i = 0; i < S->sp; ++i) mark_value(S, S->stack[i]);
    for (int i = 0; i < S->global_count; ++i) mark_value(S, S->globals[i]);

    for (int i = 0; i < S->frame_count; ++i) mark_obj(S, &S->frames[i]->obj);
    mark_value(S, S->return_value);
    mark_value(S, S->handling);
    mark_value(S, S->memory_error);
    mark_value(S, S->err_details);
    mark_value(S, S->err_text);
    mark_value(S, S->args);
    mark_value(S, S->env);
    for (int i = 0; i < RE_CACHE_SIZE; ++i) mark_value(S, S->re_cache[i]);
    for (int i = 0; i < TEMPLATE_BUILTINS; ++i) mark_value(S, S->template_builtins[i]);
    for (int i = 0; i < S->constant_count; ++i) mark_value(S, S->constants[i]);
    for (int i = 0; i < S->builtin_count; ++i) mark_value(S, S->builtins[i]);
    for (int i = 0; i < S->module_count; ++i) mark_obj(S, &S->modules[i]->obj);
    for (int i = 0; i < ERR_COUNT; ++i)
        if (S->kinds[i]) mark_obj(S, &S->kinds[i]->obj);

    while (S->gray_count > 0) {
        Obj *obj = S->gray[--S->gray_count];
        if (obj->type == VAL_LIST || obj->type == VAL_TUPLE) {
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
            mark_value(S, ((ObjPattern *)obj)->work);
        } else if (obj->type == VAL_FILE) {
            mark_value(S, ((ObjFile *)obj)->path);
        } else if (obj->type == VAL_WINDOW) {
            mark_value(S, ((ObjWindow *)obj)->hits);
        } else if (obj->type == VAL_STREAM) {
            mark_value(S, ((ObjStream *)obj)->keep);
        } else if (obj->type == VAL_MODULE) {
            if (((ObjModule *)obj)->env) mark_obj(S, &((ObjModule *)obj)->env->obj);
        } else if (obj->type == VAL_NATIVE) {
            mark_value(S, ((ObjNative *)obj)->members);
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

    // Blocks still cached from before weren't wanted for a whole cycle (a growing string or list never asks for its
    // old sizes again): the sweep caches the ones it frees instead, newest objects first.
    large_drop(S, 0);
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
    pool_trim(S);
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
        // Blocks double from ARENA_FIRST_BLOCK, so a small template's own arena stays small
        size_t capacity = block ? block->capacity * 2 : ARENA_FIRST_BLOCK;
        if (capacity > ARENA_BLOCK_SIZE) capacity = ARENA_BLOCK_SIZE;
        if (capacity < size) capacity = size;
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

// The bytes an arena holds, blocks and headers
size_t arena_size(const ArenaBlock *block) {
    size_t n = 0;
    for (; block; block = block->next) n += sizeof(ArenaBlock) + block->capacity;
    return n;
}

void arena_release(ArenaBlock *block) {
    while (block) {
        ArenaBlock *next = block->next;
        free(block);
        block = next;
    }
}

void arena_free(SabfState *S) {
    arena_release(S->arena);
    S->arena = NULL;
}

// Counts n bytes held outside the heap (a cached template's arena) against the memory limit, as
// sabf_realloc counts a heap block; memory_release gives them back.
void memory_charge(SabfState *S, size_t n) {
    if (!memory_try_charge(S, n))
        sabf_raise(S, ERR_MEMORY, S->line, "Out of memory: script exceeded the %zu byte limit", S->memory_limit);
}

// memory_charge for code that mustn't raise: false, with nothing counted, if n more bytes don't fit
bool memory_try_charge(SabfState *S, size_t n) {
    if (S->memory_limit && !S->setting_up && S->bytes_allocated + n > S->memory_limit) {
        sabf_collect(S);
        if (S->bytes_allocated + n > S->memory_limit) return false;
    }
    S->bytes_allocated += n;
    return true;
}

void memory_release(SabfState *S, size_t n) {
    S->bytes_allocated -= n;
}
