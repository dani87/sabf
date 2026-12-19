// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Name resolution with Python's scoping rules. Runs after parsing, before anything executes:
//   - At module level every name is a global.
//   - In a function, a name that is assigned anywhere in the body (=, +=, for, def, del, or as a
//     parameter) is local to that function, unless declared `global` or `nonlocal`.
//   - Other names are looked up in the enclosing functions (closures), then globals.
// Each EXPR_VAR becomes EXPR_GLOBAL (slot) or EXPR_LOCAL (depth, index); at runtime `depth` is
// how many environments to walk up the closure chain.

#include <string.h>
#include "ast.h"

typedef struct {
    const char **items;
    int          count;
    int          capacity;
} Names;

typedef struct Scope {
    struct Scope *parent;   // enclosing function, or NULL for a top-level function
    FuncDecl     *decl;     // the function, or NULL for a comprehension, template or module
    Names         locals;
    Names         globals;
    Names         nonlocals;
    bool          tmpl;     // a template's scope: every name nothing else binds is one of its locals
    bool          lambda;   // a template's scope: a lambda in it (its function may outlive the render)
    bool          module;   // a module's top level: its locals are the module's variables, and so are
                            // the names its functions declare global and the names nothing binds
    Names         free;     // module: the locals it only reads (built-ins, or undefined)
} Scope;

static int names_find(const Names *n, const char *name) {
    for (int i = 0; i < n->count; ++i)
        if (strcmp(n->items[i], name) == 0) return i;
    return -1;
}

static void names_add(SabfState *S, Names *n, const char *name) {
    if (names_find(n, name) >= 0) return;
    if (n->count == n->capacity) {
        int capacity = n->capacity ? n->capacity * 2 : 8;
        const char **items = arena_alloc(S, sizeof(char *) * capacity);
        if (n->count) memcpy(items, n->items, sizeof(char *) * n->count);
        n->items = items;
        n->capacity = capacity;
    }
    n->items[n->count++] = name;
}

// ---- pass 1: which names does a function body declare and assign? ----

static void collect_declarations(SabfState *S, Scope *scope, Block *block) {
    for (int i = 0; i < block->count; ++i) {
        Stmt *st = block->stmts[i];
        switch (st->kind) {
            case STMT_GLOBAL:
            case STMT_NONLOCAL:
                for (int j = 0; j < st->as.names.count; ++j) {
                    const char *name = st->as.names.names[j];
                    Names *own = st->kind == STMT_GLOBAL ? &scope->globals : &scope->nonlocals;
                    Names *other = st->kind == STMT_GLOBAL ? &scope->nonlocals : &scope->globals;
                    if (names_find(other, name) >= 0)
                        sabf_raise(S, ERR_SYNTAX, st->line, "'%s' is declared both global and nonlocal", name);
                    names_add(S, own, name);
                }
                break;
            case STMT_IF:
                for (int j = 0; j < st->as.if_.count; ++j)
                    collect_declarations(S, scope, &st->as.if_.blocks[j]);
                if (st->as.if_.else_block) collect_declarations(S, scope, st->as.if_.else_block);
                break;
            case STMT_WHILE:
                collect_declarations(S, scope, &st->as.while_.body);
                if (st->as.while_.else_block) collect_declarations(S, scope, st->as.while_.else_block);
                break;
            case STMT_FOR:
                collect_declarations(S, scope, &st->as.for_.body);
                if (st->as.for_.else_block) collect_declarations(S, scope, st->as.for_.else_block);
                break;
            case STMT_TRY:
                collect_declarations(S, scope, &st->as.try_.body);
                for (int j = 0; j < st->as.try_.handler_count; ++j)
                    collect_declarations(S, scope, &st->as.try_.handlers[j].body);
                if (st->as.try_.finally_block) collect_declarations(S, scope, st->as.try_.finally_block);
                break;
            default:         break;
        }
    }
}

static void add_assigned(SabfState *S, Scope *scope, Expr *target) {
    if (target->kind == EXPR_LIST) {  // a, b = ...
        for (int i = 0; i < target->as.list.count; ++i) add_assigned(S, scope, target->as.list.items[i]);
        return;
    }
    if (target->kind != EXPR_VAR) return;  // x[i] = ... doesn't bind a name
    const char *name = target->as.var.name;
    if (names_find(&scope->globals, name) >= 0 || names_find(&scope->nonlocals, name) >= 0) return;
    names_add(S, &scope->locals, name);
}

static void collect_assignments(SabfState *S, Scope *scope, Block *block) {
    for (int i = 0; i < block->count; ++i) {
        Stmt *st = block->stmts[i];
        switch (st->kind) {
            case STMT_ASSIGN:
            case STMT_AUGASSIGN: add_assigned(S, scope, st->as.assign.target); break;
            case STMT_DEF:       add_assigned(S, scope, st->as.def.target); break;
            case STMT_IMPORT:
                for (int j = 0; j < st->as.import.count; ++j) add_assigned(S, scope, st->as.import.names[j].target);
                break;
            case STMT_DEL:
                for (int j = 0; j < st->as.del.count; ++j) add_assigned(S, scope, st->as.del.targets[j]);
                break;
            case STMT_FOR:
                add_assigned(S, scope, st->as.for_.target);
                collect_assignments(S, scope, &st->as.for_.body);
                if (st->as.for_.else_block) collect_assignments(S, scope, st->as.for_.else_block);
                break;
            case STMT_WHILE:
                collect_assignments(S, scope, &st->as.while_.body);
                if (st->as.while_.else_block) collect_assignments(S, scope, st->as.while_.else_block);
                break;
            case STMT_IF:
                for (int j = 0; j < st->as.if_.count; ++j)
                    collect_assignments(S, scope, &st->as.if_.blocks[j]);
                if (st->as.if_.else_block) collect_assignments(S, scope, st->as.if_.else_block);
                break;
            case STMT_TRY:
                collect_assignments(S, scope, &st->as.try_.body);
                for (int j = 0; j < st->as.try_.handler_count; ++j) {
                    ExceptClause *h = &st->as.try_.handlers[j];
                    if (h->target) add_assigned(S, scope, h->target);
                    collect_assignments(S, scope, &h->body);
                }
                if (st->as.try_.finally_block) collect_assignments(S, scope, st->as.try_.finally_block);
                break;
            default:
                break;
        }
    }
}

// ---- pass 2: rewrite every name reference ----

static void resolve_function(SabfState *S, Scope *parent, FuncDecl *decl);

static void names_remove(Names *n, const char *name) {
    int i = names_find(n, name);
    if (i >= 0) n->items[i] = n->items[--n->count];
}

static void module_local(Expr *e, int depth, int index) {
    e->kind = EXPR_LOCAL;
    e->as.var.depth = depth;
    e->as.var.index = index;
    e->as.var.slot = MODULE_NAME;
}

static void resolve_name(SabfState *S, Scope *scope, Expr *e) {
    const char *name = e->as.var.name;
    int depth = 0;
    Scope *outer = NULL;
    bool global = false;
    for (Scope *s = scope; s; s = s->parent, depth++) {
        outer = s;
        if (names_find(&s->globals, name) >= 0) {
            global = true;
            break;
        }
        int index = names_find(&s->locals, name);
        if (index >= 0) {
            e->kind = EXPR_LOCAL;
            e->as.var.depth = depth;
            e->as.var.index = index;
            if (s->tmpl) e->as.var.slot = TEMPLATE_NAME;
            if (s->module) e->as.var.slot = MODULE_NAME;
            return;
        }
    }
    if (global) {  // in a module, `global x` is the module's x: one of its own variables from now on
        while (outer->parent) {
            outer = outer->parent;
            depth++;
        }
        if (outer->module) {
            int index = names_find(&outer->locals, name);
            if (index < 0) {
                names_add(S, &outer->locals, name);
                index = outer->locals.count - 1;
            }
            names_remove(&outer->free, name);
            module_local(e, depth, index);
            return;
        }
    } else if (outer && outer->module) {  // a name the module never binds: a built-in, or undefined
        names_add(S, &outer->locals, name);
        names_add(S, &outer->free, name);
        module_local(e, depth - 1, outer->locals.count - 1);
        return;
    }
    if (outer && outer->tmpl) {
        names_add(S, &outer->locals, name);
        e->kind = EXPR_LOCAL;
        e->as.var.depth = depth - 1;
        e->as.var.index = outer->locals.count - 1;
        e->as.var.slot = TEMPLATE_NAME;
        return;
    }
    e->kind = EXPR_GLOBAL;
    e->as.var.slot = global_slot(S, name, strlen(name));
}

static void resolve_expr(SabfState *S, Scope *scope, Expr *e);

// Whether object is the `re` (or `net`) namespace whose literal arguments are checked: the global in
// slot `slot`, or in a module (slot MODULE_NAME) the built-in it never rebinds
static bool checked(int slot, const Expr *object, const char *name) {
    if (slot >= 0) return object->kind == EXPR_GLOBAL && object->as.var.slot == slot;
    return slot == MODULE_NAME && object->kind == EXPR_LOCAL && object->as.var.slot == MODULE_NAME &&
           strcmp(object->as.var.name, name) == 0;
}

// A comprehension runs in a scope of its own, as in Python 3, so its loop variables don't leak
// into (or overwrite) the enclosing function's or the module's. The first iterable is evaluated
// outside that scope, before it starts.
static void resolve_comprehension(SabfState *S, Scope *parent, Expr *e) {
    Scope scope;
    memset(&scope, 0, sizeof(scope));
    scope.parent = parent;
    for (int i = 0; i < e->as.comp.count; ++i) add_assigned(S, &scope, e->as.comp.clauses[i]->target);

    for (int i = 0; i < e->as.comp.count; ++i) {
        CompClause *c = e->as.comp.clauses[i];
        resolve_expr(S, i == 0 ? parent : &scope, c->iterable);
        resolve_expr(S, &scope, c->target);
        for (int j = 0; j < c->cond_count; ++j) resolve_expr(S, &scope, c->conds[j]);
    }
    resolve_expr(S, &scope, e->as.comp.key);
    resolve_expr(S, &scope, e->as.comp.value);
    e->as.comp.local_count = scope.locals.count;
}

static void resolve_expr(SabfState *S, Scope *scope, Expr *e) {
    if (!e) return;
    switch (e->kind) {
        case EXPR_VAR:
            resolve_name(S, scope, e);
            break;
        case EXPR_LIST:
        case EXPR_TUPLE:
            for (int i = 0; i < e->as.list.count; ++i) resolve_expr(S, scope, e->as.list.items[i]);
            break;
        case EXPR_FSTRING:
            for (int i = 0; i < e->as.fstr.count; ++i)
                if (e->as.fstr.parts[i].value) resolve_expr(S, scope, e->as.fstr.parts[i].value);
            break;
        case EXPR_DICT:
            for (int i = 0; i < e->as.dict.count; ++i) {
                resolve_expr(S, scope, e->as.dict.keys[i]);
                resolve_expr(S, scope, e->as.dict.values[i]);
            }
            break;
        case EXPR_UNARY:
            resolve_expr(S, scope, e->as.unary.operand);
            break;
        case EXPR_BINARY:
        case EXPR_LOGICAL:
            resolve_expr(S, scope, e->as.binary.left);
            resolve_expr(S, scope, e->as.binary.right);
            break;
        case EXPR_COMPARE:
            for (int i = 0; i < e->as.compare.count; ++i)
                resolve_expr(S, scope, e->as.compare.operands[i]);
            break;
        case EXPR_INDEX:
            resolve_expr(S, scope, e->as.index.object);
            resolve_expr(S, scope, e->as.index.index);
            break;
        case EXPR_SLICE:
            resolve_expr(S, scope, e->as.slice.object);
            resolve_expr(S, scope, e->as.slice.start);
            resolve_expr(S, scope, e->as.slice.end);
            resolve_expr(S, scope, e->as.slice.step);
            break;
        case EXPR_TERNARY:
            resolve_expr(S, scope, e->as.ternary.cond);
            resolve_expr(S, scope, e->as.ternary.then);
            resolve_expr(S, scope, e->as.ternary.otherwise);
            break;
        case EXPR_CALL:
            resolve_expr(S, scope, e->as.call.callee);
            for (int i = 0; i < e->as.call.argc + e->as.call.kwcount; ++i) resolve_expr(S, scope, e->as.call.args[i]);
            break;
        case EXPR_METHOD:
            resolve_expr(S, scope, e->as.method.object);
            for (int i = 0; i < e->as.method.argc + e->as.method.kwcount; ++i)
                resolve_expr(S, scope, e->as.method.args[i]);
            if (checked(S->re_check_slot, e->as.method.object, "re")) re_check_call(S, e, S->re_check_slot);
            if (checked(S->net_check_slot, e->as.method.object, "net")) net_check_call(S, e);
            break;
        case EXPR_ATTR:
            resolve_expr(S, scope, e->as.attr.object);
            break;
        case EXPR_LAMBDA: {
            FuncDecl *decl = e->as.lambda;
            for (Scope *s = scope; s; s = s->parent)
                if (s->tmpl) s->lambda = true;
            for (int i = 0; i < decl->param_count - decl->required; ++i) resolve_expr(S, scope, decl->defaults[i]);
            resolve_function(S, scope, decl);
            break;
        }
        case EXPR_COMP:
            resolve_comprehension(S, scope, e);
            break;
        default:
            break;  // literals, already-resolved names
    }
}

static void resolve_block(SabfState *S, Scope *scope, Block *block) {
    for (int i = 0; i < block->count; ++i) {
        Stmt *st = block->stmts[i];
        switch (st->kind) {
            case STMT_EXPR:
            case STMT_RETURN:
            case STMT_RAISE:
                resolve_expr(S, scope, st->as.expr);
                break;
            case STMT_DEL:
                for (int j = 0; j < st->as.del.count; ++j) resolve_expr(S, scope, st->as.del.targets[j]);
                break;
            case STMT_TRY:
                resolve_block(S, scope, &st->as.try_.body);
                for (int j = 0; j < st->as.try_.handler_count; ++j) {
                    ExceptClause *h = &st->as.try_.handlers[j];
                    resolve_expr(S, scope, h->kind);
                    resolve_expr(S, scope, h->target);
                    resolve_block(S, scope, &h->body);
                }
                if (st->as.try_.finally_block) resolve_block(S, scope, st->as.try_.finally_block);
                break;
            case STMT_ASSIGN:
            case STMT_AUGASSIGN:
                resolve_expr(S, scope, st->as.assign.value);
                resolve_expr(S, scope, st->as.assign.target);
                break;
            case STMT_IF:
                for (int j = 0; j < st->as.if_.count; ++j) {
                    resolve_expr(S, scope, st->as.if_.conds[j]);
                    resolve_block(S, scope, &st->as.if_.blocks[j]);
                }
                if (st->as.if_.else_block) resolve_block(S, scope, st->as.if_.else_block);
                break;
            case STMT_WHILE:
                resolve_expr(S, scope, st->as.while_.cond);
                resolve_block(S, scope, &st->as.while_.body);
                if (st->as.while_.else_block) resolve_block(S, scope, st->as.while_.else_block);
                break;
            case STMT_FOR:
                resolve_expr(S, scope, st->as.for_.iterable);
                resolve_expr(S, scope, st->as.for_.target);
                resolve_block(S, scope, &st->as.for_.body);
                if (st->as.for_.else_block) resolve_block(S, scope, st->as.for_.else_block);
                break;
            case STMT_DEF: {
                FuncDecl *decl = st->as.def.decl;
                int defaults = decl->param_count - decl->required;
                for (int j = 0; j < defaults; ++j) resolve_expr(S, scope, decl->defaults[j]);
                resolve_expr(S, scope, st->as.def.target);
                resolve_function(S, scope, decl);
                break;
            }
            case STMT_IMPORT:
                for (int j = 0; j < st->as.import.count; ++j) resolve_expr(S, scope, st->as.import.names[j].target);
                break;
            case STMT_NONLOCAL:
                if (!scope || scope->module)
                    sabf_raise(S, ERR_SYNTAX, st->line, "'nonlocal' is only allowed inside a function");
                for (int j = 0; j < st->as.names.count; ++j) {
                    const char *name = st->as.names.names[j];
                    bool found = false;
                    for (Scope *s = scope->parent; s && !s->module && !found; s = s->parent)
                        found = names_find(&s->locals, name) >= 0;
                    if (!found)
                        sabf_raise(S, ERR_SYNTAX, st->line, "No variable '%s' in an enclosing function for 'nonlocal'",
                                   name);
                }
                break;
            default:
                break;  // pass, break, continue, global
        }
    }
}

// parent is the enclosing function's scope, or NULL when the function is defined at module level.
static void resolve_function(SabfState *S, Scope *parent, FuncDecl *decl) {
    // A function defined inside another one keeps that call's environment as its closure (through
    // comprehensions, whose own environment has the call's as its parent)
    for (Scope *s = parent; s && !s->module && !s->tmpl; s = s->parent) {
        if (s->decl) {
            s->decl->inner = true;
            break;
        }
    }
    Scope scope;
    memset(&scope, 0, sizeof(scope));
    scope.parent = parent;
    scope.decl = decl;

    collect_declarations(S, &scope, &decl->body);
    for (int i = 0; i < decl->param_count; ++i) {
        const char *param = decl->params[i];
        if (names_find(&scope.globals, param) >= 0 || names_find(&scope.nonlocals, param) >= 0)
            sabf_raise(S, ERR_SYNTAX, decl->line, "Parameter '%s' can't also be global or nonlocal", param);
        names_add(S, &scope.locals, param);
    }
    collect_assignments(S, &scope, &decl->body);

    resolve_block(S, &scope, &decl->body);
    decl->local_names = scope.locals.items;
    decl->local_count = scope.locals.count;
}

// Whether the script might rebind the global `re` or `net` (conservatively: any assignment to that
// name, anywhere, or `global re`), in which case re.f("literal") can't be checked in advance.
static bool target_is(const Expr *target, const char *name) {
    if (target->kind == EXPR_LIST) {
        for (int i = 0; i < target->as.list.count; ++i)
            if (target_is(target->as.list.items[i], name)) return true;
        return false;
    }
    return target->kind == EXPR_VAR && strcmp(target->as.var.name, name) == 0;
}

static bool assigns(const Block *block, const char *name) {
    for (int i = 0; i < block->count; ++i) {
        const Stmt *st = block->stmts[i];
        switch (st->kind) {
            case STMT_ASSIGN:
            case STMT_AUGASSIGN:
                if (target_is(st->as.assign.target, name)) return true;
                break;
            case STMT_DEF:
                if (target_is(st->as.def.target, name) || assigns(&st->as.def.decl->body, name)) return true;
                break;
            case STMT_DEL:
                for (int j = 0; j < st->as.del.count; ++j)
                    if (target_is(st->as.del.targets[j], name)) return true;
                break;
            case STMT_IMPORT:
                for (int j = 0; j < st->as.import.count; ++j) {
                    const ImportName *n = &st->as.import.names[j];
                    if (!n->mod && !n->member && strcmp(n->module, name) == 0) continue;  // import re: the same
                    if (target_is(n->target, name)) return true;
                }
                break;
            case STMT_GLOBAL:
                for (int j = 0; j < st->as.names.count; ++j)
                    if (strcmp(st->as.names.names[j], name) == 0) return true;
                break;
            case STMT_FOR:
                if (target_is(st->as.for_.target, name) || assigns(&st->as.for_.body, name)) return true;
                if (st->as.for_.else_block && assigns(st->as.for_.else_block, name)) return true;
                break;
            case STMT_WHILE:
                if (assigns(&st->as.while_.body, name)) return true;
                if (st->as.while_.else_block && assigns(st->as.while_.else_block, name)) return true;
                break;
            case STMT_IF:
                for (int j = 0; j < st->as.if_.count; ++j)
                    if (assigns(&st->as.if_.blocks[j], name)) return true;
                if (st->as.if_.else_block && assigns(st->as.if_.else_block, name)) return true;
                break;
            case STMT_TRY:
                if (assigns(&st->as.try_.body, name)) return true;
                for (int j = 0; j < st->as.try_.handler_count; ++j) {
                    const ExceptClause *h = &st->as.try_.handlers[j];
                    if ((h->target && target_is(h->target, name)) || assigns(&h->body, name)) return true;
                }
                if (st->as.try_.finally_block && assigns(st->as.try_.finally_block, name)) return true;
                break;
            default:
                break;
        }
    }
    return false;
}

// Whether the built-in `name` is the namespace of that name, and the code never rebinds it
static bool can_check(const Value *v, const char *name, const Block *body) {
    return v && v->type == VAL_NAMESPACE && strcmp(AS_NAMESPACE(*v)->name, name) == 0 && !assigns(body, name);
}

// A module: its top level is a scope of its own (the module's env), not the globals
void resolve_module(SabfState *S, ObjModule *m) {
    Scope scope;
    memset(&scope, 0, sizeof(scope));
    scope.module = true;
    names_add(S, &scope.locals, "__name__");
    names_add(S, &scope.locals, "__file__");
    Block *body = &m->program->body;
    collect_assignments(S, &scope, body);
    int re = builtin_index(S, "re"), net = builtin_index(S, "net");
    S->re_check_slot = can_check(re >= 0 ? &S->builtins[re] : NULL, "re", body) ? MODULE_NAME : -1;
    S->net_check_slot = can_check(net >= 0 ? &S->builtins[net] : NULL, "net", body) ? MODULE_NAME : -1;
    resolve_block(S, &scope, body);
    S->re_check_slot = S->net_check_slot = -1;

    int n = scope.locals.count;
    m->names = scope.locals.items;
    m->own = arena_alloc(S, (size_t)n);
    m->builtin = arena_alloc(S, sizeof(short) * (size_t)n);
    for (int i = 0; i < n; ++i) {
        m->own[i] = names_find(&scope.free, m->names[i]) < 0;
        m->builtin[i] = (short)builtin_index(S, m->names[i]);
    }
    m->count = n;
}

void resolve_program(SabfState *S, Program *program) {
    int slot = global_slot(S, "re", 2);
    Value re = S->globals[slot];
    bool check = re.type == VAL_NAMESPACE && strcmp(AS_NAMESPACE(re)->name, "re") == 0 && !assigns(&program->body, "re");
    S->re_check_slot = check ? slot : -1;
    slot = global_slot(S, "net", 3);
    Value net = S->globals[slot];
    check = net.type == VAL_NAMESPACE && strcmp(AS_NAMESPACE(net)->name, "net") == 0 && !assigns(&program->body, "net");
    S->net_check_slot = check ? slot : -1;
    resolve_block(S, NULL, &program->body);
    S->re_check_slot = S->net_check_slot = -1;
}

// A template's expressions (and its for/set targets) run in one environment of their own, with a slot
// for every name they use that a lambda or comprehension inside them doesn't bind. Returns those names,
// in slot order; *lambda tells whether there is a lambda among them.
const char **resolve_template(SabfState *S, Expr **exprs, int count, int *nnames, bool *lambda) {
    Scope scope;
    memset(&scope, 0, sizeof(scope));
    scope.tmpl = true;
    for (int i = 0; i < count; ++i) resolve_expr(S, &scope, exprs[i]);
    *nnames = scope.locals.count;
    *lambda = scope.lambda;
    return scope.locals.items;
}
