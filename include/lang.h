// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#ifndef SABF_LANG_H
#define SABF_LANG_H

#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "sabf.h"

#if defined(__GNUC__)
#define SABF_NORETURN __attribute__((noreturn))
#define SABF_PRINTF(fmt, args) __attribute__((format(printf, fmt, args)))
#else
#define SABF_NORETURN
#define SABF_PRINTF(fmt, args)
#endif

// VAL_UNDEF marks variables that were never assigned, and VAL_ENV is a function call's
// environment; scripts can't see either.
typedef enum {
    VAL_INT, VAL_FLOAT, VAL_BYTES, VAL_STRING, VAL_LIST, VAL_BOOL, VAL_NIL,
    VAL_NATIVE, VAL_FUNCTION, VAL_RANGE, VAL_ENV, VAL_UNDEF
} ValueType;

// Every heap value starts with this header. `next` links all objects for the sweep phase.
typedef struct Obj {
    ValueType   type;
    bool        marked;
    struct Obj *next;
} Obj;

typedef struct Value {
    ValueType type;
    union {
        int64_t i;     // VAL_INT, VAL_BOOL
        double  f;     // VAL_FLOAT
        Obj    *obj;   // heap types (see IS_OBJ)
    } as;
} Value;

// Strings and bytes share one layout. chars is always NUL-terminated; len excludes the NUL.
typedef struct {
    Obj    obj;
    size_t len;
    char   chars[];
} ObjString;

typedef struct {
    Obj    obj;
    Value *items;
    int    count;
    int    capacity;
} ObjList;

typedef Value (*NativeFn)(SabfState *S, int argc, Value *args, int line);

typedef struct {
    Obj         obj;
    const char *name;
    NativeFn    fn;
} ObjNative;

// One call's local variables. `parent` is the environment the function was defined in, so
// closures can reach their enclosing function's variables.
typedef struct ObjEnv {
    Obj            obj;
    struct ObjEnv *parent;
    int            count;
    Value          slots[];
} ObjEnv;

struct FuncDecl;

typedef struct {
    Obj              obj;
    struct FuncDecl *decl;
    ObjEnv          *closure;        // NULL for functions defined at module level
    int              default_count;
    Value            defaults[];
} ObjFunction;

typedef struct {
    Obj     obj;
    int64_t start, stop, step;
} ObjRange;

#define IS_OBJ(v)      ((v).type == VAL_STRING || (v).type == VAL_BYTES || (v).type == VAL_LIST || \
                        (v).type == VAL_NATIVE || (v).type == VAL_FUNCTION || (v).type == VAL_RANGE || \
                        (v).type == VAL_ENV)
#define AS_STRING(v)   ((ObjString *)(v).as.obj)
#define AS_LIST(v)     ((ObjList *)(v).as.obj)
#define AS_NATIVE(v)   ((ObjNative *)(v).as.obj)
#define AS_FUNCTION(v) ((ObjFunction *)(v).as.obj)
#define AS_RANGE(v)    ((ObjRange *)(v).as.obj)

#define STACK_MAX      8192   // temporaries alive during evaluation, across all active calls
#define DEPTH_MAX      200    // nesting limit for parsing (protects the C stack)
#define EVAL_DEPTH_MAX 3000   // nesting limit for evaluation, across calls (protects the C stack)
#define FRAMES_MAX     1000   // function call depth
#define ERROR_MAX      256

typedef struct ArenaBlock ArenaBlock;

struct SabfState {
    // Garbage-collected heap
    Obj    *objects;
    size_t  bytes_allocated;
    size_t  next_gc;
    size_t  memory_limit;     // 0 = unlimited
    Obj   **gray;             // mark worklist (plain malloc, not counted)
    int     gray_count;
    int     gray_capacity;

    // Temporaries the evaluator is holding; the GC treats them as roots
    Value   stack[STACK_MAX];
    int     sp;
    int     depth;

    // Call stack: the environment of each active function call (roots for the GC)
    ObjEnv *frames[FRAMES_MAX];
    int     frame_count;
    Value   return_value;     // set by `return` while the call unwinds

    // Globals: names are resolved to slots before the script runs
    char  **global_names;
    Value  *globals;
    int     global_count;
    int     global_capacity;

    // AST memory: kept until sabf_free(), since functions can outlive the run that defined them
    ArenaBlock *arena;

    // Error handling: sabf_raise() longjmps to the innermost sabf_run()
    int      line;            // line of the statement being executed, for errors without one
    jmp_buf *error_jmp;
    char     error[ERROR_MAX];
};

// errors (api.c)
void sabf_raise(SabfState *S, int line, const char *fmt, ...) SABF_NORETURN SABF_PRINTF(3, 4);

// memory.c
void *sabf_realloc(SabfState *S, void *ptr, size_t old_size, size_t new_size);
Obj  *alloc_obj(SabfState *S, size_t size, ValueType type);
void  sabf_collect(SabfState *S);
void  free_objects(SabfState *S);
void *arena_alloc(SabfState *S, size_t size);
void  arena_free(SabfState *S);
void  push(SabfState *S, Value v);
void  pop(SabfState *S, int n);

// globals (api.c), built-in functions (interp.c)
int  global_slot(SabfState *S, const char *name, size_t len);
void define_builtins(SabfState *S);

// value.c
Value make_int(int64_t i);
Value make_float(double f);
Value make_bool(int boolean);
Value make_nil(void);
Value make_string(SabfState *S, const char *s, size_t len);
Value make_bytes(SabfState *S, const unsigned char *data, size_t len);
Value concat_strings(SabfState *S, ValueType type, ObjString *a, ObjString *b);
Value new_list(SabfState *S, int capacity);
Value list_concat(SabfState *S, ObjList *a, ObjList *b);
ObjEnv *new_env(SabfState *S, int count, ObjEnv *parent);
int64_t range_length(const ObjRange *r);
const char *value_type_to_string(ValueType type);
int   is_number(Value v);
double as_float(Value v);
int   is_truthy(Value v);
int   values_equal(Value a, Value b);
void  format_float(double d, char *buf, size_t size);
void  print_value(Value v);
void  print_values(int argc, Value *args);

void  list_append(SabfState *S, ObjList *lst, Value item);
void  list_remove(SabfState *S, ObjList *lst, Value item, int line);
void  list_insert(SabfState *S, ObjList *lst, int64_t index, Value item);
Value list_pop(SabfState *S, ObjList *lst, int64_t index, int line);
Value list_get(SabfState *S, ObjList *lst, int64_t index, int line);
void  list_set(SabfState *S, ObjList *lst, int64_t index, Value value, int line);
Value list_slice(SabfState *S, ObjList *lst, int64_t start, int64_t end);
void  list_clear(ObjList *lst);
void  list_sort(SabfState *S, ObjList *lst, int line);
Value list_copy(SabfState *S, ObjList *lst);

#endif // SABF_LANG_H
