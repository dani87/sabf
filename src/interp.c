// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Tree-walking evaluator for the AST in ast.h.
//
// GC rule: a Value held only in a C local is invisible to the collector. Before evaluating
// anything else (which may allocate), push() it, and pop() it once it's no longer needed.

#include <limits.h>
#include <math.h>
#include <string.h>
#include "ast.h"
#include "lexer.h"
#include "utils.h"

static Value eval(SabfState *S, Expr *e);

static Value int_result(SabfState *S, bool overflow, int64_t value, int line) {
    if (overflow) sabf_raise(S, line, "Integer overflow");
    return make_int(value);
}

static Value int_add(SabfState *S, int64_t a, int64_t b, int line) {
    int64_t r;
    bool overflow = __builtin_add_overflow(a, b, &r);
    return int_result(S, overflow, r, line);
}

static Value int_sub(SabfState *S, int64_t a, int64_t b, int line) {
    int64_t r;
    bool overflow = __builtin_sub_overflow(a, b, &r);
    return int_result(S, overflow, r, line);
}

static Value int_mul(SabfState *S, int64_t a, int64_t b, int line) {
    int64_t r;
    bool overflow = __builtin_mul_overflow(a, b, &r);
    return int_result(S, overflow, r, line);
}

// Floor division and modulo, as in Python: the quotient rounds down and the remainder takes the
// divisor's sign, so -7 // 2 == -4 and -1 % 24 == 23. b must not be 0.
static Value int_floordiv(SabfState *S, int64_t a, int64_t b, int line) {
    if (a == INT64_MIN && b == -1) sabf_raise(S, line, "Integer overflow");
    int64_t q = a / b;
    if (a % b != 0 && ((a < 0) != (b < 0))) q--;
    return make_int(q);
}

static int64_t int_mod(int64_t a, int64_t b) {
    if (b == -1) return 0;  // INT64_MIN % -1 is undefined in C
    int64_t r = a % b;
    if (r != 0 && ((r < 0) != (b < 0))) r += b;
    return r;
}

// Python's float divmod: accurate floor quotient and a remainder with the divisor's sign.
static void float_divmod(double a, double b, double *floordiv, double *mod) {
    double m = fmod(a, b);
    double div = (a - m) / b;
    if (m != 0.0) {
        if ((b < 0) != (m < 0)) {
            m += b;
            div -= 1.0;
        }
    } else {
        m = copysign(0.0, b);
    }
    double fd;
    if (div != 0.0) {
        fd = floor(div);
        if (div - fd > 0.5) fd += 1.0;
    } else {
        fd = copysign(0.0, a / b);
    }
    *floordiv = fd;
    *mod = m;
}

static const char *op_name(int op) {
    switch (op) {
        case TOK_PLUS:      return "+";
        case TOK_MINUS:     return "-";
        case TOK_STAR:      return "*";
        case TOK_SLASH:     return "/";
        case TOK_FLOORDIV:  return "//";
        case TOK_PERCENT:   return "%";
        case TOK_POW:       return "**";
        case TOK_AMPERSAND: return "&";
        case TOK_PIPE:      return "|";
        case TOK_CARET:     return "^";
        case TOK_SHL:       return "<<";
        case TOK_SHR:       return ">>";
        case TOK_BITNOT:    return "~";
        default:            return "?";
    }
}

static void SABF_NORETURN unsupported(SabfState *S, int op, Value l, Value r, int line) {
    sabf_raise(S, line, "Unsupported '%s' between types %s and %s", op_name(op),
               value_type_to_string(l.type), value_type_to_string(r.type));
}

static Value eval_power(SabfState *S, Value left, Value right, int line) {
    if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
        if (as_float(left) == 0.0 && as_float(right) < 0)
            sabf_raise(S, line, "Zero cannot be raised to a negative power");
        return make_float(pow(as_float(left), as_float(right)));
    }

    if (right.as.i < 0) {
        if (left.as.i == 0) sabf_raise(S, line, "Zero cannot be raised to a negative power");
        return make_float(pow((double)left.as.i, (double)right.as.i));
    }

    // exponentiation by squaring, checking overflow at every step
    int64_t result = 1, base = left.as.i, exp = right.as.i;
    while (exp > 0) {
        if (exp & 1) result = int_mul(S, result, base, line).as.i;
        exp >>= 1;
        if (exp > 0) base = int_mul(S, base, base, line).as.i;
    }
    return make_int(result);
}

static Value eval_shift(SabfState *S, int op, int64_t a, int64_t count, int line) {
    if (count < 0) sabf_raise(S, line, "Negative shift count");
    if (op == TOK_SHR) return make_int(a >> (count > 63 ? 63 : count));  // rounds down, like Python
    if (a == 0) return make_int(0);
    if (count > 63) sabf_raise(S, line, "Integer overflow");
    if (count == 63) {
        if (a == -1) return make_int(INT64_MIN);
        sabf_raise(S, line, "Integer overflow");
    }
    // multiply rather than shift: left-shifting a negative number is undefined in C
    return int_mul(S, a, (int64_t)1 << count, line);
}

// Both operands are rooted by the caller.
static Value eval_binary(SabfState *S, int op, Value left, Value right, int line) {
    if (op == TOK_PLUS) {
        if (left.type == VAL_BYTES && right.type == VAL_BYTES)
            return concat_strings(S, VAL_BYTES, AS_STRING(left), AS_STRING(right));
        if (left.type == VAL_STRING && right.type == VAL_STRING)
            return concat_strings(S, VAL_STRING, AS_STRING(left), AS_STRING(right));
    }
    if (!is_number(left) || !is_number(right)) unsupported(S, op, left, right, line);

    bool is_float = left.type == VAL_FLOAT || right.type == VAL_FLOAT;
    double lf = as_float(left), rf = as_float(right);
    int64_t li = left.as.i, ri = right.as.i;
    double fd, fm;

    switch (op) {
        case TOK_PLUS:
            return is_float ? make_float(lf + rf) : int_add(S, li, ri, line);
        case TOK_MINUS:
            return is_float ? make_float(lf - rf) : int_sub(S, li, ri, line);
        case TOK_STAR:
            return is_float ? make_float(lf * rf) : int_mul(S, li, ri, line);
        case TOK_SLASH:
            if (rf == 0.0) sabf_raise(S, line, "Division by zero");
            return make_float(lf / rf);
        case TOK_PERCENT:
            if (rf == 0.0) sabf_raise(S, line, "Modulo by zero");
            if (!is_float) return make_int(int_mod(li, ri));
            float_divmod(lf, rf, &fd, &fm);
            return make_float(fm);
        case TOK_FLOORDIV:
            if (rf == 0.0) sabf_raise(S, line, "Floor division by zero");
            if (!is_float) return int_floordiv(S, li, ri, line);
            float_divmod(lf, rf, &fd, &fm);
            return make_float(fd);
        case TOK_POW:
            return eval_power(S, left, right, line);
        case TOK_SHL:
        case TOK_SHR:
            if (is_float) sabf_raise(S, line, "Bitwise shift not supported on floats");
            return eval_shift(S, op, li, ri, line);
        default:  // & | ^
            if (is_float) sabf_raise(S, line, "Bitwise operations not supported on floats");
            if (op == TOK_AMPERSAND) return make_int(li & ri);
            if (op == TOK_PIPE)      return make_int(li | ri);
            return make_int(li ^ ri);
    }
}

static Value eval_unary(SabfState *S, int op, Value v, int line) {
    if (op == TOK_NOT) return make_bool(!is_truthy(v));
    if (!is_number(v))
        sabf_raise(S, line, "Unsupported unary '%s' for type %s",
                   op == TOK_MINUS ? "-" : op == TOK_PLUS ? "+" : "~", value_type_to_string(v.type));
    if (op == TOK_PLUS) return v;
    if (op == TOK_MINUS) {
        if (v.type == VAL_FLOAT) return make_float(-v.as.f);
        return int_sub(S, 0, v.as.i, line);
    }
    if (v.type == VAL_FLOAT) sabf_raise(S, line, "Bitwise operations not supported on floats");
    return make_int(~v.as.i);
}

static int contains(SabfState *S, Value item, Value container, int line) {
    if (container.type == VAL_LIST) {
        ObjList *lst = AS_LIST(container);
        for (int i = 0; i < lst->count; ++i)
            if (values_equal(item, lst->items[i])) return 1;
        return 0;
    }
    if ((container.type == VAL_STRING && item.type == VAL_STRING) ||
        (container.type == VAL_BYTES && item.type == VAL_BYTES)) {
        ObjString *hay = AS_STRING(container), *needle = AS_STRING(item);
        return sabf_memmem(hay->chars, hay->len, needle->chars, needle->len) != NULL;
    }
    sabf_raise(S, line, "Unsupported containment operation");
}

// Evaluates `left op right` for == != < > <= >= in, and "not in" (TOK_NOT).
static int compare_values(SabfState *S, int op, Value left, Value right, int line) {
    if (op == TOK_IN)   return contains(S, left, right, line);
    if (op == TOK_NOT)  return !contains(S, left, right, line);
    if (op == TOK_EQEQ) return values_equal(left, right);
    if (op == TOK_NEQ)  return !values_equal(left, right);

    int c;
    if (is_number(left) && is_number(right)) {
        if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
            double l = as_float(left), r = as_float(right);
            switch (op) {
                case TOK_LT: return l < r;
                case TOK_GT: return l > r;
                case TOK_LE: return l < r || FLOAT_EQ(l, r);
                default:     return l > r || FLOAT_EQ(l, r);  // TOK_GE
            }
        }
        c = (left.as.i > right.as.i) - (left.as.i < right.as.i);
    } else if ((left.type == VAL_STRING && right.type == VAL_STRING) ||
               (left.type == VAL_BYTES && right.type == VAL_BYTES)) {
        ObjString *a = AS_STRING(left), *b = AS_STRING(right);
        size_t n = a->len < b->len ? a->len : b->len;
        c = memcmp(a->chars, b->chars, n);
        if (c == 0) c = (a->len > b->len) - (a->len < b->len);
    } else {
        sabf_raise(S, line, "Cannot order %s and %s",
                   value_type_to_string(left.type), value_type_to_string(right.type));
    }

    switch (op) {
        case TOK_LT: return c < 0;
        case TOK_GT: return c > 0;
        case TOK_LE: return c <= 0;
        default:     return c >= 0;  // TOK_GE
    }
}

static void expect_argc(SabfState *S, const char *name, int argc, int min, int max, int line) {
    if (argc < min || argc > max) {
        if (min == max)
            sabf_raise(S, line, "%s() takes %d argument(s), got %d", name, min, argc);
        sabf_raise(S, line, "%s() takes %d to %d arguments, got %d", name, min, max, argc);
    }
}

static int64_t expect_int_arg(SabfState *S, const char *name, Value v, int line) {
    if (v.type != VAL_INT) sabf_raise(S, line, "%s() index must be int", name);
    return v.as.i;
}

// target and args are rooted by the caller.
static Value call_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                         int line) {
    if (target.type != VAL_LIST)
        sabf_raise(S, line, "Unknown method '%s' for type %s", name,
                   value_type_to_string(target.type));
    ObjList *lst = AS_LIST(target);

    if (strcmp(name, "append") == 0) {
        expect_argc(S, name, argc, 1, 1, line);
        list_append(S, lst, args[0]);
    } else if (strcmp(name, "remove") == 0) {
        expect_argc(S, name, argc, 1, 1, line);
        list_remove(S, lst, args[0], line);
    } else if (strcmp(name, "insert") == 0) {
        expect_argc(S, name, argc, 2, 2, line);
        list_insert(S, lst, expect_int_arg(S, name, args[0], line), args[1]);
    } else if (strcmp(name, "pop") == 0) {
        expect_argc(S, name, argc, 0, 1, line);
        return list_pop(S, lst, argc ? expect_int_arg(S, name, args[0], line) : -1, line);
    } else if (strcmp(name, "clear") == 0) {
        expect_argc(S, name, argc, 0, 0, line);
        list_clear(lst);
    } else if (strcmp(name, "sort") == 0) {
        expect_argc(S, name, argc, 0, 0, line);
        list_sort(S, lst, line);
    } else if (strcmp(name, "copy") == 0) {
        expect_argc(S, name, argc, 0, 0, line);
        return list_copy(S, lst);
    } else {
        sabf_raise(S, line, "Unknown list method '%s'", name);
    }
    return make_nil();
}

// Evaluates args onto the stack and returns a pointer to the first one. Caller pops argc.
static Value *eval_args(SabfState *S, Expr **args, int argc) {
    int base = S->sp;
    for (int i = 0; i < argc; ++i) push(S, eval(S, args[i]));
    return &S->stack[base];
}

static Value eval_list_index(SabfState *S, Value object, Value index, int line) {
    if (object.type != VAL_LIST) sabf_raise(S, line, "Indexing only supported on lists");
    if (index.type != VAL_INT) sabf_raise(S, line, "List index must be an integer");
    return list_get(S, AS_LIST(object), index.as.i, line);
}

static Value eval_inner(SabfState *S, Expr *e) {
    switch (e->kind) {
        case EXPR_INT:   return make_int(e->as.i);
        case EXPR_FLOAT: return make_float(e->as.f);
        case EXPR_BOOL:  return make_bool(e->as.i);
        case EXPR_NIL:   return make_nil();
        case EXPR_STRING:
            return make_string(S, e->as.str.chars, e->as.str.len);
        case EXPR_BYTES:
            return make_bytes(S, (const unsigned char *)e->as.str.chars, e->as.str.len);

        case EXPR_LIST: {
            Value v = new_list(S, e->as.list.count);
            push(S, v);
            for (int i = 0; i < e->as.list.count; ++i) {
                push(S, eval(S, e->as.list.items[i]));
                list_append(S, AS_LIST(v), S->stack[S->sp - 1]);
                pop(S, 1);
            }
            pop(S, 1);
            return v;
        }

        case EXPR_VAR: {
            Value v = S->globals[e->as.var.slot];
            if (v.type == VAL_UNDEF) sabf_raise(S, e->line, "Undefined variable: %s", e->as.var.name);
            return v;
        }

        case EXPR_UNARY:
            return eval_unary(S, e->as.unary.op, eval(S, e->as.unary.operand), e->line);

        case EXPR_BINARY: {
            push(S, eval(S, e->as.binary.left));
            push(S, eval(S, e->as.binary.right));
            Value result = eval_binary(S, e->as.binary.op, S->stack[S->sp - 2],
                                       S->stack[S->sp - 1], e->line);
            pop(S, 2);
            return result;
        }

        case EXPR_COMPARE: {
            // a < b < c means a < b and b < c, evaluating b once and stopping at the first false
            push(S, eval(S, e->as.compare.operands[0]));
            for (int i = 1; i < e->as.compare.count; ++i) {
                push(S, eval(S, e->as.compare.operands[i]));
                int ok = compare_values(S, e->as.compare.ops[i - 1], S->stack[S->sp - 2],
                                        S->stack[S->sp - 1], e->line);
                S->stack[S->sp - 2] = S->stack[S->sp - 1];
                pop(S, 1);
                if (!ok) {
                    pop(S, 1);
                    return make_bool(0);
                }
            }
            pop(S, 1);
            return make_bool(1);
        }

        case EXPR_LOGICAL: {
            int left = is_truthy(eval(S, e->as.binary.left));
            if (e->as.binary.op == TOK_AND && !left) return make_bool(0);
            if (e->as.binary.op == TOK_OR && left)   return make_bool(1);
            return make_bool(is_truthy(eval(S, e->as.binary.right)));
        }

        case EXPR_INDEX: {
            push(S, eval(S, e->as.index.object));
            Value index = eval(S, e->as.index.index);
            Value result = eval_list_index(S, S->stack[S->sp - 1], index, e->line);
            pop(S, 1);
            return result;
        }

        case EXPR_SLICE: {
            Value object = eval(S, e->as.slice.object);
            push(S, object);
            if (object.type != VAL_LIST) sabf_raise(S, e->line, "Indexing only supported on lists");
            Value start = make_int(0);
            Value end = make_int(AS_LIST(object)->count);
            if (e->as.slice.start) start = eval(S, e->as.slice.start);
            if (e->as.slice.end) end = eval(S, e->as.slice.end);
            if (start.type != VAL_INT || end.type != VAL_INT)
                sabf_raise(S, e->line, "Slice bounds must be integers");
            Value result = list_slice(S, AS_LIST(object), start.as.i, end.as.i);
            pop(S, 1);
            return result;
        }

        case EXPR_METHOD: {
            push(S, eval(S, e->as.method.object));
            Value *args = eval_args(S, e->as.method.args, e->as.method.argc);
            Value result = call_method(S, args[-1], e->as.method.name, args, e->as.method.argc,
                                       e->line);
            pop(S, e->as.method.argc + 1);
            return result;
        }

        case EXPR_CALL: {
            Value callee = eval(S, e->as.call.callee);
            push(S, callee);
            if (callee.type != VAL_NATIVE)
                sabf_raise(S, e->line, "'%s' is not callable", value_type_to_string(callee.type));
            Value *args = eval_args(S, e->as.call.args, e->as.call.argc);
            Value result = AS_NATIVE(callee)->fn(S, e->as.call.argc, args, e->line);
            pop(S, e->as.call.argc + 1);
            return result;
        }
    }
    return make_nil();
}

static Value eval(SabfState *S, Expr *e) {
    if (++S->depth > DEPTH_MAX) sabf_raise(S, e->line, "Expression nested too deeply");
    Value v = eval_inner(S, e);
    S->depth--;
    return v;
}

static void exec_stmt(SabfState *S, Stmt *s) {
    S->line = s->line;
    if (s->kind == STMT_EXPR) {
        eval(S, s->value);
        return;
    }

    // Assignment: evaluate the value first, then the target, as Python does.
    Value value = eval(S, s->value);
    if (s->target->kind == EXPR_VAR) {
        S->globals[s->target->as.var.slot] = value;
        return;
    }

    push(S, value);
    push(S, eval(S, s->target->as.index.object));
    Value index = eval(S, s->target->as.index.index);
    Value object = S->stack[S->sp - 1];
    if (object.type != VAL_LIST) sabf_raise(S, s->line, "Indexing only supported on lists");
    if (index.type != VAL_INT) sabf_raise(S, s->line, "List index must be an integer");
    list_set(S, AS_LIST(object), index.as.i, value, s->line);
    pop(S, 2);
}

void exec_program(SabfState *S, Program *program) {
    for (int i = 0; i < program->count; ++i) exec_stmt(S, program->stmts[i]);
}

// ---- built-in functions ----

static Value native_print(SabfState *S, int argc, Value *args, int line) {
    (void)S;
    (void)line;
    print_values(argc, args);
    return make_nil();
}

static Value native_len(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "len", argc, 1, 1, line);
    Value arg = args[0];
    if (arg.type == VAL_STRING || arg.type == VAL_BYTES) return make_int((int64_t)AS_STRING(arg)->len);
    if (arg.type == VAL_LIST) return make_int(AS_LIST(arg)->count);
    sabf_raise(S, line, "len() only supports strings, bytes and lists");
}

static void define_native(SabfState *S, const char *name, NativeFn fn) {
    ObjNative *native = (ObjNative *)alloc_obj(S, sizeof(ObjNative), VAL_NATIVE);
    native->name = name;
    native->fn = fn;
    Value v;
    v.type = VAL_NATIVE;
    v.as.obj = &native->obj;
    int slot = global_slot(S, name, strlen(name));  // may move S->globals
    S->globals[slot] = v;
}

void define_builtins(SabfState *S) {
    define_native(S, "print", native_print);
    define_native(S, "len", native_len);
}
