// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Syntax tree produced by parser.c, resolved by resolve.c and executed by interp.c. All nodes
// live in the state's arena (arena_alloc) and stay allocated until sabf_free(), because a function
// defined by one sabf_run() can still be called by a later one.

#ifndef SABF_AST_H
#define SABF_AST_H

#include "lang.h"

typedef enum {
    EXPR_INT, EXPR_FLOAT, EXPR_STRING, EXPR_BYTES, EXPR_BOOL, EXPR_NIL,
    EXPR_LIST,      // [a, b, ...]; also an unpacking target (a, b = ... or (a, b) = ...) and its values
    EXPR_TUPLE,     // (a, b), (a,), (), or bare a, b where Python makes a tuple; as.list holds the items
    EXPR_DICT,      // {k: v, ...}
    EXPR_FSTRING,   // f"...": literal text and formatted fields
    EXPR_VAR,       // a name, before resolve.c turns it into EXPR_GLOBAL or EXPR_LOCAL
    EXPR_GLOBAL,    // global variable, by slot
    EXPR_LOCAL,     // function variable: `depth` environments up, at `index`
    EXPR_UNARY,     // - + ~ not
    EXPR_BINARY,    // arithmetic, bitwise and shift operators
    EXPR_COMPARE,   // a < b <= c ..., including in / not in (chained, as in Python)
    EXPR_LOGICAL,   // and / or (short-circuit, result is one of the operands)
    EXPR_TERNARY,   // a if cond else b
    EXPR_INDEX,     // x[i]
    EXPR_SLICE,     // x[a:b:c], each part optional
    EXPR_CALL,      // f(args)
    EXPR_METHOD,    // x.name(args)
    EXPR_ATTR,      // x.name
    EXPR_LAMBDA,    // lambda a, b=1: expr
    EXPR_COMP       // [v for x in xs if c] or {k: v for ...}, run in a scope of its own
} ExprKind;

typedef struct Expr Expr;
struct FuncDecl;

// One `for target in iterable if cond ...` clause of a comprehension
typedef struct {
    Expr  *target;
    Expr  *iterable;
    Expr **conds;
    int    cond_count;
} CompClause;
typedef struct Stmt Stmt;

// A piece of an f-string: literal text (value is NULL), or a field: f"{value!conversion:spec}"
typedef struct {
    const char       *text;
    size_t            len;
    size_t            length;      // characters in text
    Expr             *value;
    char              conversion;  // 'r', 's' or 0
    const FormatSpec *spec;        // NULL if there is none (or it's empty)
    const char       *spec_text;   // the spec as written: a time formats with it (f"{t:%H:%M}")
    size_t            spec_len;
    bool              time_only;   // spec_text is a strftime format but not a valid spec for anything else
} FPart;

// What running a statement leads to: on to the next one, or out of a loop or call
typedef enum { EXEC_NORMAL, EXEC_BREAK, EXEC_CONTINUE, EXEC_RETURN } ExecStatus;

// Every node runs through its own function (`fn`), picked by interp.c the first time the node runs: one made
// for that kind of node (a local in the current call, an int `+`, a `for` over a range, ...), or a generic one.
// The parser sets fn to eval_generic / exec_generic, which make the pick.
typedef Value (*EvalFn)(SabfState *S, struct Expr *e);

// A call's keyword arguments as parameter indexes of decl (-1: it has no such parameter): made by the parser,
// filled on the first call
typedef struct KwCache {
    struct FuncDecl *decl;
    int              index[];
} KwCache;

struct Expr {
    ExprKind kind;
    int      line;
    EvalFn   fn;
    union {
        int64_t i;
        double  f;
        struct { const char *chars; size_t len, length; int constant; } str; // STRING, BYTES (decoded);
                                                                     // constant: S->constants index + 1, 0 = not made yet
        struct { FPart *parts; int count; } fstr;
        struct { Expr **items; int count; } list;
        struct { Expr **keys; Expr **values; int count; } dict;
        struct { const char *name; int slot; int depth; int index; } var; // VAR, GLOBAL, LOCAL
        struct { int op; Expr *operand; } unary;                         // op is a TokenType
        struct { int op; Expr *left, *right; } binary;                   // BINARY, LOGICAL
        struct { int count; int *ops; Expr **operands; } compare;        // count operands, count-1 ops;
                                                                         // TOK_NOT means "not in"
        struct { Expr *object, *index; } index;
        struct { Expr *object, *start, *end, *step; } slice;             // start/end/step may be NULL
        struct { Expr *cond, *then, *otherwise; } ternary;
        // args holds argc positional arguments, then the values of kwcount keyword arguments,
        // whose names are in kwnames. kwcache (interp.c): their parameter indexes in the function last called.
        struct { Expr *callee; Expr **args; int argc; const char **kwnames; int kwcount;
                 struct KwCache *kwcache; } call;
        struct { Expr *object; const char *name; Expr **args; int argc; const char **kwnames; int kwcount;
                 uint8_t cache_type; int16_t cache_index; } method;  // cache: ev_method (type + 1, 0 = none)
        struct { Expr *object; const char *name; } attr;
        struct FuncDecl *lambda;
        // key is NULL for a list. local_count is set by resolve.c: the names the clauses bind.
        struct { Expr *key, *value; CompClause **clauses; int count; int local_count; } comp;
    } as;
};

typedef struct {
    Stmt **stmts;
    int    count;
} Block;

typedef struct FuncDecl {
    const char  *name;
    int          line;
    const char **params;
    int          param_count;
    int          required;     // parameters without a default
    Expr       **defaults;     // param_count - required of them, evaluated when `def` runs
    Block        body;
    const char **local_names;  // filled by resolve.c: parameters first, then other locals
    int          local_count;
    bool         inner;        // resolve.c: a def or lambda inside it could keep a call's environment alive,
                               // so its calls can't reuse environments (interp.c, call_function)
} FuncDecl;

typedef enum {
    STMT_EXPR, STMT_ASSIGN, STMT_AUGASSIGN, STMT_IF, STMT_WHILE, STMT_FOR,
    STMT_BREAK, STMT_CONTINUE, STMT_PASS, STMT_RETURN, STMT_DEF, STMT_GLOBAL, STMT_NONLOCAL,
    STMT_TRY, STMT_RAISE, STMT_DEL, STMT_IMPORT
} StmtKind;

// One name an import statement binds: `import m [as t]` (member NULL) or `from m import member [as t]`
typedef struct {
    const char *module;   // dotted ("lib.nginx")
    const char *member;   // NULL for `import m`
    Expr       *target;   // EXPR_VAR, resolved like any assignment target
    ObjModule  *mod;      // set by the loader: the module, or NULL for a built-in namespace ...
    Value       builtin;  // ... which is this (always rooted: S->builtins holds it)
} ImportName;

typedef struct {
    Expr *kind;    // NULL for a bare `except:`
    Expr *target;  // the name after `as`, or NULL
    Block body;
    int   line;
} ExceptClause;

typedef ExecStatus (*ExecFn)(SabfState *S, struct Stmt *st);

struct Stmt {
    StmtKind kind;
    int      line;
    ExecFn   fn;
    union {
        Expr *expr;                                                       // EXPR, RETURN, RAISE (NULL: bare)
        struct { Expr *target; Expr *value; int op; } assign;              // ASSIGN, AUGASSIGN (op)
        struct { int count; Expr **conds; Block *blocks; Block *else_block; } if_;  // if/elif chain
        struct { Expr *cond; Block body; Block *else_block; } while_;     // else_block: NULL if none
        struct { Expr *target; Expr *iterable; Block body; Block *else_block; } for_;
        struct { Expr *target; FuncDecl *decl; } def;
        struct { const char **names; int count; } names;                  // GLOBAL, NONLOCAL
        struct { Expr **targets; int count; } del;
        struct { ImportName *names; int count; bool from; } import;  // IMPORT
        struct { Block body; ExceptClause *handlers; int handler_count; Block *finally_block; } try_;
    } as;
};

typedef struct Program {
    Block body;
} Program;

// file: the index in S->files, which goes into the high bits of every line (FILE_SHIFT)
Program *parse_program(SabfState *S, const char *source, int file);
// module.c: finds, parses and resolves every module the program imports, before anything runs; dir is
// where its imports are looked for first (NULL: only SABF_PATH and sabf_set_path())
void     load_imports(SabfState *S, Program *program, const char *dir);
void     resolve_module(SabfState *S, ObjModule *m);  // resolve.c
void        set_main_file(SabfState *S, const char *path);       // module.c: file 0 (NULL: no path)
const char *source_dir(SabfState *S, const char *path);          // where a file's imports are looked for
char       *read_source(const char *path, bool resolved);        // malloc'd text, or NULL with errno; resolved:
                                                                  // path has no symlinks, and one put in fails
void     resolve_program(SabfState *S, Program *program);
// Templates (template.c): a tag's contents, and the names of all of a template's expressions
Expr        *parse_template_tag(SabfState *S, const char *start, const char *end, int line, int kind, Expr **target);
const char **resolve_template(SabfState *S, Expr **exprs, int count, int *nnames, bool *lambda);
Value        eval_expr(SabfState *S, Expr *e);                              // interp.c
Value        eval_generic(SabfState *S, Expr *e);       // interp.c: the first run of a node (see Expr.fn)
ExecStatus   exec_generic(SabfState *S, Stmt *st);
void         assign_target(SabfState *S, Expr *target, Value value, int line);  // value rooted
#define TEMPLATE_NAME (-2)  // var.slot of a template's own name (EXPR_LOCAL), for its error message
#define MODULE_NAME (-3)    // var.slot of a module's top-level name (EXPR_LOCAL), for its error message
void     exec_program(SabfState *S, Program *program);

#endif // SABF_AST_H
