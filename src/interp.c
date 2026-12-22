// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Tree-walking evaluator for the AST in ast.h.
//
// GC rule: a Value held only in a C local is invisible to the collector. Before evaluating
// anything else (which may allocate), push() it, and pop() it once it's no longer needed.

#include <ctype.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "lexer.h"
#include "unicode.h"
#include "utils.h"

// Every node runs through its own function (see "Node functions" below)
static inline Value eval(SabfState *S, Expr *e) { return e->fn(S, e); }
static void  push_slice_bounds(SabfState *S, Expr *e);
static Value get_slice(SabfState *S, Value object, const Value *bounds, int line);
static ExecStatus exec_block(SabfState *S, Block *block);
static Value make_function(SabfState *S, FuncDecl *decl);
static Value eval_comprehension(SabfState *S, Expr *e);

static Value int_result(SabfState *S, bool overflow, int64_t value, int line) {
    if (overflow) sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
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
    if (a == INT64_MIN && b == -1) sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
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

// a / b for ints, correctly rounded as Python's: dividing the doubles would round a and b past 2^53 first
// (2081918845191089988 / 484 is 4301485217336963.0, not ...962.5). Long division by bits gives the quotient's
// first 54 significant bits (53 + a rounding bit) and whether anything is left over (sticky). b is not 0.
static double int_true_divide(int64_t a, int64_t b) {
    const int64_t exact = (int64_t)1 << 53;
    if (FAST(a >= -exact && a <= exact && b >= -exact && b <= exact)) return (double)a / (double)b;
    bool negative = (a < 0) != (b < 0);
    uint64_t x = a < 0 ? 0 - (uint64_t)a : (uint64_t)a, y = b < 0 ? 0 - (uint64_t)b : (uint64_t)b;
    if (x == 0) return negative ? -0.0 : 0.0;  // 0 / -b is -0.0, as in Python
    uint64_t q = x / y, r = x % y, top = (uint64_t)1 << 54;  // q ends in [2^53, 2^54)
    int exp = 0;
    bool sticky = false;
    while (q >= top) {
        sticky |= q & 1;
        q >>= 1;
        ++exp;
    }
    while (q < top / 2) {  // bring down bits of the remainder: r < y <= 2^63, so 2r fits
        r *= 2;
        q = 2 * q + (r >= y);
        if (r >= y) r -= y;
        --exp;
    }
    sticky |= r != 0;
    bool round = q & 1;
    q >>= 1;
    ++exp;
    if (round && (sticky || (q & 1))) ++q;
    double d = ldexp((double)q, exp);
    return negative ? -d : d;
}

static void SABF_NORETURN unsupported(SabfState *S, int op, Value l, Value r, int line) {
    sabf_raise(S, ERR_TYPE, line, "Unsupported '%s' between types %s and %s", op_name(op),
               value_type_to_string(l.type), value_type_to_string(r.type));
}

// x ** y on floats, as Python's: zero to a finite negative power is a ZeroDivisionError (0.0 ** -inf is inf), a
// finite result too large for a float an OverflowError, and a negative number to a fractional power a ValueError
// (Python gives a complex number; there are none here).
static Value float_power(SabfState *S, double x, double y, int line) {
    if (x == 0.0 && y < 0 && isfinite(y))
        sabf_raise(S, ERR_ZERO_DIVISION, line, "Zero cannot be raised to a negative power");
    if (x < 0 && isfinite(x) && isfinite(y) && y != floor(y))
        sabf_raise(S, ERR_VALUE, line, "Negative number cannot be raised to a fractional power");
    double result = pow(x, y);
    if (isinf(result) && isfinite(x) && isfinite(y))
        sabf_raise(S, ERR_OVERFLOW, line, "Result of '**' is too large for a float");
    return make_float(result);
}

static Value eval_power(SabfState *S, Value left, Value right, int line) {
    if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) return float_power(S, as_float(left), as_float(right), line);

    if (right.as.i < 0) {
        if (left.as.i == 0) sabf_raise(S, ERR_ZERO_DIVISION, line, "Zero cannot be raised to a negative power");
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
    if (count < 0) sabf_raise(S, ERR_VALUE, line, "Negative shift count");
    if (op == TOK_SHR) return make_int(a >> (count > 63 ? 63 : count));  // rounds down, like Python
    if (a == 0) return make_int(0);
    if (count > 63) sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
    if (count == 63) {
        if (a == -1) return make_int(INT64_MIN);
        sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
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
        if (left.type == VAL_LIST && right.type == VAL_LIST)
            return list_concat(S, AS_LIST(left), AS_LIST(right));
        if (left.type == VAL_TUPLE && right.type == VAL_TUPLE)
            return make_tuple(list_concat(S, AS_LIST(left), AS_LIST(right)));
    }
    if (op == TOK_STAR) {  // "-" * 40, 3 * [0]
        bool seq_left = left.type == VAL_STRING || left.type == VAL_BYTES || IS_SEQ(left);
        bool seq_right = right.type == VAL_STRING || right.type == VAL_BYTES || IS_SEQ(right);
        bool int_left = left.type == VAL_INT || left.type == VAL_BOOL;
        bool int_right = right.type == VAL_INT || right.type == VAL_BOOL;
        if (seq_left && int_right) return repeat_value(S, left, right.as.i, line);
        if (int_left && seq_right) return repeat_value(S, right, left.as.i, line);
    }
    if (left.type == VAL_TIME || right.type == VAL_TIME) {
        Value out;
        if (time_binary(S, op, left, right, &out, line)) return out;
    }
    if (left.type == VAL_IP || right.type == VAL_IP) {
        Value out;
        if (addr_binary(S, op, left, right, &out, line)) return out;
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
            if (rf == 0.0) sabf_raise(S, ERR_ZERO_DIVISION, line, "Division by zero");
            return make_float(is_float ? lf / rf : int_true_divide(li, ri));
        case TOK_PERCENT:
            if (rf == 0.0) sabf_raise(S, ERR_ZERO_DIVISION, line, "Modulo by zero");
            if (!is_float) return make_int(int_mod(li, ri));
            float_divmod(lf, rf, &fd, &fm);
            return make_float(fm);
        case TOK_FLOORDIV:
            if (rf == 0.0) sabf_raise(S, ERR_ZERO_DIVISION, line, "Floor division by zero");
            if (!is_float) return int_floordiv(S, li, ri, line);
            float_divmod(lf, rf, &fd, &fm);
            return make_float(fd);
        case TOK_POW:
            return eval_power(S, left, right, line);
        case TOK_SHL:
        case TOK_SHR:
            if (is_float) sabf_raise(S, ERR_TYPE, line, "Bitwise shift not supported on floats");
            return eval_shift(S, op, li, ri, line);
        default:  // & | ^
            if (is_float) sabf_raise(S, ERR_TYPE, line, "Bitwise operations not supported on floats");
            {
                int64_t bits = op == TOK_AMPERSAND ? li & ri : op == TOK_PIPE ? li | ri : li ^ ri;
                // two bools give a bool, as in Python (true | false is true); anything else an int
                return left.type == VAL_BOOL && right.type == VAL_BOOL ? make_bool(bits != 0) : make_int(bits);
            }
    }
}

static Value eval_unary(SabfState *S, int op, Value v, int line) {
    if (op == TOK_NOT) return make_bool(!is_truthy(v));
    if (!is_number(v))
        sabf_raise(S, ERR_TYPE, line, "Unsupported unary '%s' for type %s",
                   op == TOK_MINUS ? "-" : op == TOK_PLUS ? "+" : "~", value_type_to_string(v.type));
    if (op == TOK_PLUS) return v.type == VAL_BOOL ? make_int(v.as.i) : v;  // +true is 1, as in Python
    if (op == TOK_MINUS) {
        if (v.type == VAL_FLOAT) return make_float(-v.as.f);
        return int_sub(S, 0, v.as.i, line);
    }
    if (v.type == VAL_FLOAT) sabf_raise(S, ERR_TYPE, line, "Bitwise operations not supported on floats");
    return make_int(~v.as.i);
}

// A float is in a range when an item == it (approximately, as values_equal): the items nearest to it are the
// best candidates, found in exact integer arithmetic from floor(f) clamped to the range.
static int float_in_range(const ObjRange *r, double f) {
    uint64_t n = range_length(r);
    if (n == 0 || isnan(f)) return 0;
    int64_t last = range_item(r, n - 1);
    int64_t lo = r->step > 0 ? r->start : last, hi = r->step > 0 ? last : r->start;
    double whole = floor(f);
    int64_t t = whole < -9223372036854775808.0 ? INT64_MIN : whole >= 9223372036854775808.0 ? INT64_MAX : (int64_t)whole;
    if (t < lo) t = lo;
    if (t > hi) t = hi;
    uint64_t step = r->step > 0 ? (uint64_t)r->step : 0 - (uint64_t)r->step;
    int64_t below = (int64_t)((uint64_t)lo + ((uint64_t)t - (uint64_t)lo) / step * step);
    return FLOAT_EQ((double)below, f) || (below < hi && FLOAT_EQ((double)(int64_t)((uint64_t)below + step), f));
}

static int contains(SabfState *S, Value item, Value container, int line) {
    if (container.type == VAL_RANGE) {
        ObjRange *r = AS_RANGE(container);
        if (item.type == VAL_FLOAT) return float_in_range(r, item.as.f);
        if (!int_like(item)) return 0;
        int64_t x = item.as.i;
        if (r->step > 0 ? (x < r->start || x >= r->stop) : (x > r->start || x <= r->stop)) return 0;
        uint64_t distance = r->step > 0 ? (uint64_t)x - (uint64_t)r->start : (uint64_t)r->start - (uint64_t)x;
        uint64_t step = r->step > 0 ? (uint64_t)r->step : 0 - (uint64_t)r->step;
        return distance % step == 0;
    }
    if (IS_SEQ(container)) {
        return list_find(S, AS_LIST(container), item, 0, AS_LIST(container)->count) >= 0;
    }
    if (container.type == VAL_DICT) {
        check_key(S, item, line);
        Value ignored;
        return dict_get(S, AS_DICT(container), item, &ignored);
    }
    if (container.type == VAL_STRING || container.type == VAL_BYTES) return string_contains(S, item, container, line);
    if (container.type == VAL_NET) return addr_contains(item, container);
    if (container.type == VAL_SHARED) return shared_contains(S, container, item, line);
    sabf_raise(S, ERR_TYPE, line, "A %s doesn't support 'in'", value_type_to_string(container.type));
}

// Evaluates `left op right` for == != < > <= >= in, and "not in" (TOK_NOT).
// The order of an int and a float, exactly, as Python compares them: -1, 0 or 1, or -2 / 2 if f is nan (so that
// negating keeps it unordered). Converting i to a double would round it past 2^53: 9007199254740993 >
// 9007199254740992.0 is true.
static int int_float_order(int64_t i, double f) {
    if (isnan(f)) return 2;
    if (FAST(i >= -((int64_t)1 << 53) && i <= (int64_t)1 << 53)) return ((double)i > f) - ((double)i < f);
    if (f >= 9223372036854775808.0) return -1;
    if (f < -9223372036854775808.0) return 1;
    double whole = trunc(f);
    int64_t fi = (int64_t)whole;
    if (i != fi) return i < fi ? -1 : 1;
    return (f < whole) - (f > whole);  // i == trunc(f): f's fraction decides
}

static int compare_values(SabfState *S, int op, Value left, Value right, int line) {
    if (op == TOK_IN)   return contains(S, left, right, line);
    if (op == TOK_NOT)  return !contains(S, left, right, line);
    if (op == TOK_EQEQ) return values_equal(S, left, right);
    if (op == TOK_NEQ)  return !values_equal(S, left, right);

    int c;
    if (is_number(left) && is_number(right)) {
        if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
            double l = as_float(left), r = as_float(right);
            int o;  // the exact order: -1, 0, 1, or 2 if a nan makes them unordered
            if (left.type == VAL_FLOAT && right.type == VAL_FLOAT) o = l < r ? -1 : l > r ? 1 : l == r ? 0 : 2;
            else if (left.type == VAL_FLOAT) o = -int_float_order(right.as.i, l);
            else o = int_float_order(left.as.i, r);
            switch (op) {
                case TOK_LT: return o == -1;
                case TOK_GT: return o == 1;
                case TOK_LE: return o == -1 || FLOAT_EQ(l, r);
                default:     return o == 1 || FLOAT_EQ(l, r);  // TOK_GE
            }
        }
        c = (left.as.i > right.as.i) - (left.as.i < right.as.i);
    } else if ((left.type == VAL_STRING && right.type == VAL_STRING) ||
               (left.type == VAL_BYTES && right.type == VAL_BYTES)) {
        ObjString *a = AS_STRING(left), *b = AS_STRING(right);
        size_t n = a->len < b->len ? a->len : b->len;
        c = bytes_compare(a->chars, b->chars, n);
        if (c == 0) c = (a->len > b->len) - (a->len < b->len);
    } else if (IS_SEQ(left) && right.type == left.type) {
        // As in Python: by the first items that differ, else the shorter one comes first (a list and a tuple don't
        // compare)
        ObjList *a = AS_LIST(left), *b = AS_LIST(right);
        for (int i = 0; i < a->count && i < b->count; ++i) {
            Value x = a->items[i], y = b->items[i];
            if (FAST(x.type == VAL_INT && y.type == VAL_INT)) {  // the common items in one step: equal, or the order
                if (x.as.i == y.as.i) continue;
                c = x.as.i < y.as.i ? -1 : 1;
                goto ordered;
            }
            if (FAST(x.type == VAL_STRING && y.type == VAL_STRING)) {
                ObjString *p = AS_STRING(x), *q = AS_STRING(y);
                c = bytes_compare(p->chars, q->chars, p->len < q->len ? p->len : q->len);
                if (c == 0) c = (p->len > q->len) - (p->len < q->len);
                if (c == 0) continue;
                goto ordered;
            }
            if (values_equal(S, x, y)) continue;
            if (++S->depth > EVAL_DEPTH_MAX) sabf_raise(S, ERR_RECURSION, line, "Maximum recursion depth exceeded");
            int result = compare_values(S, op, a->items[i], b->items[i], line);
            S->depth--;
            return result;
        }
        c = (a->count > b->count) - (a->count < b->count);
    } else if (left.type == VAL_TIME && right.type == VAL_TIME) {
        c = time_compare(left, right);
    } else if ((left.type == VAL_IP || left.type == VAL_NET) && right.type == left.type) {
        c = addr_compare(left, right);
    } else {
        sabf_raise(S, ERR_TYPE, line, "Cannot order %s and %s",
                   value_type_to_string(left.type), value_type_to_string(right.type));
    }

ordered:
    switch (op) {
        case TOK_LT: return c < 0;
        case TOK_GT: return c > 0;
        case TOK_LE: return c <= 0;
        default:     return c >= 0;  // TOK_GE
    }
}

void expect_argc(SabfState *S, const char *name, int argc, int min, int max, int line) {
    if (argc < min || argc > max) {
        if (min == max)
            sabf_raise(S, ERR_TYPE, line, "%s() takes %d argument(s), got %d", name, min, argc);
        sabf_raise(S, ERR_TYPE, line, "%s() takes %d to %d arguments, got %d", name, min, max, argc);
    }
}

int64_t expect_int_arg(SabfState *S, const char *name, Value v, int line) {
    if (!int_like(v)) sabf_raise(S, ERR_TYPE, line, "%s() index must be int", name);
    return v.as.i;
}

#define KEYWORDS_MAX 16  // keyword parameters of one built-in

// Moves the keyword arguments of a call to a built-in into the slots of their parameters.
// args[0..argc) are the positional arguments and args[argc..argc+kwcount) the keyword values,
// which must be at the top of the stack. names[k] is the parameter in slot k (NULL for one
// that can only be given by position), or in slot argc + k for a `variadic` built-in, whose
// parameters are all keyword-only (print(*values, sep, end)). Slots not given hold nil. The
// stack may grow, so callers restore S->sp afterwards. Returns the new argc; for a variadic
// built-in it's the positional count, and the n keyword slots follow.
int bind_keywords(SabfState *S, const char *fname, const char *const *names, int n, bool variadic,
                  Value *args, int argc, const char *const *kwnames, int kwcount, int line) {
    Value values[KEYWORDS_MAX];
    int slots[KEYWORDS_MAX];
    int total = variadic ? argc + n : argc;
    for (int j = 0; j < kwcount; ++j) {
        int k = 0;
        while (k < n && !(names[k] && strcmp(names[k], kwnames[j]) == 0)) k++;
        if (k == n) {
            if (n == 0) sabf_raise(S, ERR_TYPE, line, "%s() takes no keyword arguments", fname);
            sabf_raise(S, ERR_TYPE, line, "%s() got an unexpected keyword argument '%s'", fname, kwnames[j]);
        }
        if (!variadic && k < argc)
            sabf_raise(S, ERR_TYPE, line, "%s() got multiple values for argument '%s'", fname, kwnames[j]);
        // The names differ (the parser checks), so j < n <= KEYWORDS_MAX here.
        values[j] = args[argc + j];
        slots[j] = variadic ? argc + k : k;
        if (slots[j] + 1 > total) total = slots[j] + 1;
    }
    S->sp = (int)(args - S->stack) + argc;
    while (S->sp < (int)(args - S->stack) + total) push(S, make_nil());
    for (int j = 0; j < kwcount; ++j) args[slots[j]] = values[j];
    return variadic ? argc : total;
}

static Value call_value(SabfState *S, Value callee, Value *args, int argc, const char *const *kwnames,
                        int kwcount, int line);

// m.x: a module's own variable, as it is now
static Value module_attribute(SabfState *S, ObjModule *m, const char *name, int line) {
    for (int i = 0; i < m->count; ++i) {
        if (!m->own[i] || strcmp(m->names[i], name) != 0) continue;
        if (m->env && m->env->slots[i].type != VAL_UNDEF) return m->env->slots[i];
        break;
    }
    sabf_raise(S, ERR_ATTRIBUTE, line, "module '%s' has no attribute '%s'", m->name, name);
}

// x.name for namespaces (sys.args), errors (e.message, e.line, e.kind) and error kinds (k.name).
static Value get_attribute(SabfState *S, Value object, const char *name, int line) {
    if (object.type == VAL_MODULE) return module_attribute(S, AS_MODULE(object), name, line);
    if (object.type == VAL_NAMESPACE) {
        ObjNamespace *ns = AS_NAMESPACE(object);
        for (int i = 0; i < ns->count; ++i)
            if (strcmp(ns->names[i], name) == 0) return ns->values[i];
        check_built(S, ns, name, line);
        sabf_raise(S, ERR_ATTRIBUTE, line, "%s has no member '%s'", ns->name, name);
    }
    if (object.type == VAL_ERROR) {
        ObjError *err = AS_ERROR(object);
        if (strcmp(name, "message") == 0) return err->message;
        if (strcmp(name, "line") == 0) return make_int(LINE_NUMBER(err->line));
        if (strcmp(name, "file") == 0) {  // nil in the main script
            const char *file = line_file(S, err->line);
            return file ? make_string(S, file, strlen(file)) : make_nil();
        }
        if (err->details.type == VAL_NAMESPACE) {
            ObjNamespace *ns = AS_NAMESPACE(err->details);
            for (int i = 0; i < ns->count; ++i)
                if (strcmp(ns->names[i], name) == 0) return ns->values[i];
        }
        if (strcmp(name, "kind") == 0) {
            Value v;
            v.type = VAL_KIND;
            v.as.obj = &err->kind->obj;
            return v;
        }
    }
    if (object.type == VAL_PATTERN || object.type == VAL_MATCH) {
        Value v;
        if (re_attribute(S, object, name, &v)) return v;
    }
    if (object.type == VAL_TIME) {
        Value v;
        if (time_attribute(S, object, name, &v)) return v;
    }
    if (object.type == VAL_IP || object.type == VAL_NET) {
        Value v;
        if (addr_attribute(S, object, name, &v)) return v;
    }
    if (object.type == VAL_FILE) {
        Value v;
        if (file_attribute(S, object, name, &v)) return v;
    }
    if (object.type == VAL_WINDOW) {
        Value v;
        if (window_attribute(S, object, name, &v)) return v;
    }
    if (object.type == VAL_SHARED) {
        Value v;
        if (shared_attribute(S, object, name, &v)) return v;
    }
    if (object.type == VAL_STREAM) {
        Value v;
        if (stream_attribute(S, object, name, &v)) return v;
    }
    if (object.type == VAL_NATIVE && AS_NATIVE(object)->members.type == VAL_NAMESPACE)
        return get_attribute(S, AS_NATIVE(object)->members, name, line);
    if (object.type == VAL_KIND && strcmp(name, "name") == 0) {
        const char *kind_name = AS_KIND(object)->name;
        return make_string(S, kind_name, strlen(kind_name));
    }
    sabf_raise(S, ERR_ATTRIBUTE, line, "'%s' has no attribute '%s'",
               value_type_to_string(object.type), name);
}

// KeyError: "web3" -- the key as it would appear in a dict. key must be rooted.
static void SABF_NORETURN key_error(SabfState *S, Value key, int line) {
    scratch_reset(S);
    format_value(S, key, true);
    sabf_raise(S, ERR_KEY, line, "%s", S->scratch);
}

// "an int", "a string": a value's type name with its article, for error messages
static const char *a_type(Value v, char *buf, size_t size) {
    const char *name = value_type_to_string(v.type);
    snprintf(buf, size, "%s %s", strchr("aeiou", name[0]) ? "an" : "a", name);
    return buf;
}

// Adds other's pairs to d: another dict, or a list of [key, value] pairs. Both must be rooted.
static void dict_update(SabfState *S, ObjDict *d, Value other, int line) {
    if (other.type == VAL_DICT) {
        ObjDict *src = AS_DICT(other);
        for (int i = 0; i < src->used; ++i)
            if (src->entries[i].key.type != VAL_UNDEF)
                dict_set(S, d, src->entries[i].key, src->entries[i].value, line);
        return;
    }
    if (!IS_SEQ(other)) {
        char what[32];
        sabf_raise(S, ERR_TYPE, line, "Can't make a dict from %s", a_type(other, what, sizeof(what)));
    }
    ObjList *lst = AS_LIST(other);
    for (int i = 0; i < lst->count; ++i) {
        Value pair = lst->items[i];
        if (!IS_SEQ(pair))  // as Python: TypeError for an item that isn't a pair, ValueError for a wrong length
            sabf_raise(S, ERR_TYPE, line, "Dict item %d must be a [key, value] list, not %s", i,
                       value_type_to_string(pair.type));
        if (AS_LIST(pair)->count != 2)
            sabf_raise(S, ERR_VALUE, line, "Dict item %d has %d item%s; a [key, value] pair needs 2", i,
                       AS_LIST(pair)->count, AS_LIST(pair)->count == 1 ? "" : "s");
        dict_set(S, d, AS_LIST(pair)->items[0], AS_LIST(pair)->items[1], line);
    }
}

enum { DICT_KEYS, DICT_VALUES, DICT_ITEMS };

// d.keys(), d.values() or d.items() as a new list; items are [key, value] lists. d must be rooted.
static Value dict_list(SabfState *S, ObjDict *d, int what) {
    Value result = new_list(S, d->count);
    push(S, result);
    ObjList *lst = AS_LIST(result);
    for (int i = 0; i < d->used; ++i) {
        DictEntry *entry = &d->entries[i];
        if (entry->key.type == VAL_UNDEF) continue;
        if (what == DICT_ITEMS) {
            Value pair = new_list(S, 2);  // may collect: result and d are rooted, entry stays put
            AS_LIST(pair)->items[0] = d->entries[i].key;
            AS_LIST(pair)->items[1] = d->entries[i].value;
            AS_LIST(pair)->count = 2;
            lst->items[lst->count++] = pair;
        } else {
            lst->items[lst->count++] = what == DICT_KEYS ? entry->key : entry->value;
        }
    }
    pop(S, 1);
    return result;
}

// a < b for sort(), with the common cases first
static bool key_less(SabfState *S, Value a, Value b, int line) {
    if (a.type == VAL_INT && b.type == VAL_INT) return a.as.i < b.as.i;
    if (a.type == VAL_FLOAT && b.type == VAL_FLOAT) return a.as.f < b.as.f;
    if (a.type == VAL_STRING && b.type == VAL_STRING) {
        ObjString *x = AS_STRING(a), *y = AS_STRING(b);
        int c = bytes_compare(x->chars, y->chars, x->len < y->len ? x->len : y->len);
        return c < 0 || (c == 0 && x->len < y->len);
    }
    return compare_values(S, TOK_LT, a, b, line);
}

// target and args are rooted by the caller.
// lst.sort(key=nil, reverse=false). Stable, like Python's, also when reversed. Keys are compared with
// `<` only, as in Python, so anything `<` can order sorts: numbers of any kind together, strings,
// bytes, lists. key(item) is called once per item, on a copy of the list, so a key function that
// changes the list can't break the sort, and the list is unchanged if a comparison fails. lst and key
// must be rooted.
static void sort_list(SabfState *S, ObjList *lst, Value key, bool reverse, int line) {
    int n = lst->count;
    if (n == 0) return;
    int base = S->sp;
    push(S, list_copy(S, lst));
    ObjList *items = AS_LIST(S->stack[base]);
    ObjList *keys = items;
    if (key.type != VAL_NIL) {
        push(S, new_list(S, n));
        keys = AS_LIST(S->stack[base + 1]);
        for (int i = 0; i < n; ++i) {
            push(S, items->items[i]);
            Value k = call_value(S, key, &S->stack[S->sp - 1], 1, NULL, 0, line);
            S->sp = base + 2;
            keys->items[i] = k;
            keys->count = i + 1;
        }
    }
    // Bottom-up merge sort of item positions; order holds them, then scratch space.
    push(S, new_list(S, 2 * n));
    Value *order = AS_LIST(S->stack[S->sp - 1])->items, *from = order, *to = order + n;
    for (int i = 0; i < n; ++i) from[i] = make_int(i);
    for (int width = 1; width < n; width *= 2) {
        for (int lo = 0; lo < n; lo += 2 * width) {
            int mid = lo + width < n ? lo + width : n, hi = lo + 2 * width < n ? lo + 2 * width : n;
            int a = lo, b = mid, out = lo;
            while (a < mid && b < hi) {
                // Take from the right run only when its key comes strictly first, which keeps equal keys
                // in their original order both ways
                Value ka = keys->items[from[a].as.i], kb = keys->items[from[b].as.i];
                bool right_first = reverse ? key_less(S, ka, kb, line) : key_less(S, kb, ka, line);
                to[out++] = right_first ? from[b++] : from[a++];
            }
            while (a < mid) to[out++] = from[a++];
            while (b < hi) to[out++] = from[b++];
        }
        Value *t = from;
        from = to;
        to = t;
    }
    if (lst->count != n) sabf_raise(S, ERR_VALUE, line, "List changed size during sort()");
    for (int i = 0; i < n; ++i) lst->items[i] = items->items[from[i].as.i];
    S->sp = base;
}

// List and dict methods by index, so that a call site can keep the index it found (ev_method). The order of
// each names table is that of its enum.
enum { LM_APPEND, LM_REMOVE, LM_EXTEND, LM_INSERT, LM_POP, LM_CLEAR, LM_COPY, LM_INDEX, LM_COUNT, LM_REVERSE,
       LM_SORT, LM_COUNT_ALL };
static const char *const list_methods[] = {"append", "remove", "extend", "insert", "pop", "clear", "copy",
                                           "index", "count", "reverse", "sort"};
enum { DM_GET, DM_KEYS, DM_VALUES, DM_ITEMS, DM_POP, DM_SETDEFAULT, DM_UPDATE, DM_CLEAR, DM_COPY, DM_COUNT_ALL };
static const char *const dict_methods[] = {"get", "keys", "values", "items", "pop", "setdefault", "update",
                                           "clear", "copy"};
static const char *const sort_params[] = {"key", "reverse"};  // lst.sort() and sorted()

static int name_index(const char *const *names, int count, const char *name) {
    for (int i = 0; i < count; ++i)
        if (strcmp(names[i], name) == 0) return i;
    return -1;
}

// The method's index for target's type (string, bytes, list or dict), or -1: no such method, or another type.
static int method_index(Value target, const char *name) {
    switch (target.type) {
        case VAL_STRING: return string_method_index(name, false);
        case VAL_BYTES:  return string_method_index(name, true);
        case VAL_LIST:   return name_index(list_methods, LM_COUNT_ALL, name);
        case VAL_TUPLE: {  // only the list methods that don't change it
            int i = name_index(list_methods, LM_COUNT_ALL, name);
            return i == LM_INDEX || i == LM_COUNT ? i : -1;
        }
        case VAL_DICT:   return name_index(dict_methods, DM_COUNT_ALL, name);
        default:         return -1;
    }
}

static Value call_dict_method(SabfState *S, ObjDict *d, int index, Value *args, int argc, int line) {
    const char *name = dict_methods[index];
    Value v;
    switch (index) {
        case DM_GET:
            expect_argc(S, name, argc, 1, 2, line);
            check_key(S, args[0], line);
            if (dict_get(S, d, args[0], &v)) return v;
            return argc == 2 ? args[1] : make_nil();
        case DM_KEYS:
        case DM_VALUES:
        case DM_ITEMS:
            expect_argc(S, name, argc, 0, 0, line);
            return dict_list(S, d, index == DM_KEYS ? DICT_KEYS : index == DM_VALUES ? DICT_VALUES : DICT_ITEMS);
        case DM_POP:
            expect_argc(S, name, argc, 1, 2, line);
            check_key(S, args[0], line);
            if (dict_remove(S, d, args[0], &v)) return v;
            if (argc == 2) return args[1];
            key_error(S, args[0], line);
        case DM_SETDEFAULT:
            expect_argc(S, name, argc, 1, 2, line);
            check_key(S, args[0], line);
            if (dict_get(S, d, args[0], &v)) return v;
            v = argc == 2 ? args[1] : make_nil();
            dict_set(S, d, args[0], v, line);
            return v;
        case DM_UPDATE:
            expect_argc(S, name, argc, 1, 1, line);
            dict_update(S, d, args[0], line);
            return make_nil();
        case DM_CLEAR:
            expect_argc(S, name, argc, 0, 0, line);
            dict_clear(S, d);
            return make_nil();
        default:  // DM_COPY
            expect_argc(S, name, argc, 0, 0, line);
            return dict_copy(S, d);
    }
}

static Value call_list_method(SabfState *S, ObjList *lst, int index, Value *args, int argc,
                              const char *const *kwnames, int kwcount, int line) {
    const char *name = list_methods[index];
    if (index == LM_SORT) {
        bind_keywords(S, name, sort_params, 2, true, args, argc, kwnames, kwcount, line);
        expect_argc(S, name, argc, 0, 0, line);
        sort_list(S, lst, args[0], is_truthy(args[1]), line);
        return make_nil();
    }
    if (kwcount > 0) sabf_raise(S, ERR_TYPE, line, "%s() takes no keyword arguments", name);
    switch (index) {
        case LM_APPEND:
            expect_argc(S, name, argc, 1, 1, line);
            list_append(S, lst, args[0]);
            break;
        case LM_REMOVE:
            expect_argc(S, name, argc, 1, 1, line);
            list_remove(S, lst, args[0], line);
            break;
        case LM_EXTEND:
            expect_argc(S, name, argc, 1, 1, line);
            list_extend(S, lst, args[0], line);
            break;
        case LM_INSERT:
            expect_argc(S, name, argc, 2, 2, line);
            list_insert(S, lst, expect_int_arg(S, name, args[0], line), args[1]);
            break;
        case LM_POP:
            expect_argc(S, name, argc, 0, 1, line);
            return list_pop(S, lst, argc ? expect_int_arg(S, name, args[0], line) : -1, line);
        case LM_CLEAR:
            expect_argc(S, name, argc, 0, 0, line);
            list_clear(lst);
            break;
        case LM_COPY:
            expect_argc(S, name, argc, 0, 0, line);
            return list_copy(S, lst);
        case LM_INDEX: {
            expect_argc(S, name, argc, 1, 3, line);
            int64_t start = argc > 1 ? expect_int_arg(S, name, args[1], line) : 0;
            int64_t stop = argc > 2 ? expect_int_arg(S, name, args[2], line) : INT64_MAX;
            return make_int(list_index(S, lst, args[0], start, stop, line));
        }
        case LM_COUNT:
            expect_argc(S, name, argc, 1, 1, line);
            return make_int(list_count(S, lst, args[0]));
        default:  // LM_REVERSE
            expect_argc(S, name, argc, 0, 0, line);
            list_reverse(lst);
            break;
    }
    return make_nil();
}

// Calls the method method_index() found for target's type. Arguments as for call_method.
static Value call_method_at(SabfState *S, Value target, int index, Value *args, int argc,
                            const char *const *kwnames, int kwcount, int line) {
    if (IS_SEQ(target)) return call_list_method(S, AS_LIST(target), index, args, argc, kwnames, kwcount, line);
    if (target.type == VAL_DICT) {
        if (kwcount > 0) sabf_raise(S, ERR_TYPE, line, "%s() takes no keyword arguments", dict_methods[index]);
        return call_dict_method(S, AS_DICT(target), index, args, argc, line);
    }
    return call_string_method_at(S, index, target, args, argc, kwnames, kwcount, line);
}

// target and args are rooted by the caller.
// Keyword values follow the positional args, as for call_value.
static Value call_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                         const char *const *kwnames, int kwcount, int line) {
    if (target.type == VAL_NAMESPACE) {
        if (strcmp(name, "json") == 0 && kwcount == 0 && http_is_response(target))
            return http_response_json(S, target, argc, line);
        if (strcmp(name, "reply") == 0 && serve_is_request(target))
            return serve_request_reply(S, target, args, argc, kwnames, kwcount, line);
        Value member = get_attribute(S, target, name, line);
        return call_value(S, member, args, argc, kwnames, kwcount, line);
    }
    if ((target.type == VAL_NATIVE && AS_NATIVE(target)->members.type == VAL_NAMESPACE) || target.type == VAL_MODULE)
        return call_value(S, get_attribute(S, target, name, line), args, argc, kwnames, kwcount, line);
    if (target.type == VAL_INT || target.type == VAL_BOOL)
        return call_int_method(S, target, name, args, argc, kwnames, kwcount, line);
    if (target.type == VAL_STRING || target.type == VAL_BYTES)
        return call_string_method(S, target, name, args, argc, kwnames, kwcount, line);
    if (target.type == VAL_PATTERN || target.type == VAL_MATCH)
        return call_re_method(S, target, name, args, argc, kwnames, kwcount, line);
    if (target.type == VAL_IP || target.type == VAL_NET)
        return call_addr_method(S, target, name, args, argc, kwnames, kwcount, line);
    if (target.type == VAL_TIME) return call_time_method(S, target, name, args, argc, kwnames, kwcount, line);
    if (target.type == VAL_FILE) return call_file_method(S, target, name, args, argc, kwnames, kwcount, line);
    if (target.type == VAL_WINDOW) return call_window_method(S, target, name, args, argc, kwnames, kwcount, line);
    if (target.type == VAL_SHARED) return call_shared_method(S, target, name, args, argc, kwnames, kwcount, line);
    if (target.type == VAL_STREAM) return call_stream_method(S, target, name, args, argc, kwnames, kwcount, line);
    if (!IS_SEQ(target) && target.type != VAL_DICT)
        sabf_raise(S, ERR_ATTRIBUTE, line, "Unknown method '%s' for type %s", name,
                   value_type_to_string(target.type));
    int index = method_index(target, name);
    if (index < 0)
        sabf_raise(S, ERR_ATTRIBUTE, line, "Unknown %s method '%s'", value_type_to_string(target.type), name);
    return call_method_at(S, target, index, args, argc, kwnames, kwcount, line);
}

// Evaluates args onto the stack and returns a pointer to the first one. Caller pops argc.
static Value *eval_args(SabfState *S, Expr **args, int argc) {
    int base = S->sp;
    for (int i = 0; i < argc; ++i) push(S, eval(S, args[i]));
    return &S->stack[base];
}

// object[index] for lists and dicts. Both must be rooted.
static Value eval_index(SabfState *S, Value object, Value index, int line) {
    if (IS_SEQ(object)) {
        if (!int_like(index))
            sabf_raise(S, ERR_TYPE, line, "%s index must be an integer", object.type == VAL_LIST ? "List" : "Tuple");
        return list_get(S, AS_LIST(object), index.as.i, line);
    }
    if (object.type == VAL_STRING || object.type == VAL_BYTES) {
        if (!int_like(index)) sabf_raise(S, ERR_TYPE, line, "%s index must be an integer",
                                              object.type == VAL_STRING ? "String" : "Bytes");
        return string_index(S, object, index.as.i, line);
    }
    if (object.type == VAL_DICT) {
        check_key(S, index, line);
        Value v;
        if (!dict_get(S, AS_DICT(object), index, &v)) key_error(S, index, line);
        return v;
    }
    if (object.type == VAL_MATCH) return re_match_index(S, object, index, line);
    if (object.type == VAL_SHARED) return shared_get(S, object, index, line);
    if (object.type == VAL_NET) {
        if (!int_like(index)) sabf_raise(S, ERR_TYPE, line, "Network index must be an integer");
        return net_item(S, object, index.as.i, line);
    }
    sabf_raise(S, ERR_TYPE, line, "A %s can't be indexed", value_type_to_string(object.type));
}

// object[index] = value. All three must be rooted.
static void store_index(SabfState *S, Value object, Value index, Value value, int line) {
    if (object.type == VAL_LIST) {
        if (!int_like(index)) sabf_raise(S, ERR_TYPE, line, "List index must be an integer");
        list_set(S, AS_LIST(object), index.as.i, value, line);
    } else if (object.type == VAL_DICT) {
        dict_set(S, AS_DICT(object), index, value, line);
    } else if (object.type == VAL_SHARED) {
        shared_set(S, object, index, value, line);
    } else {
        sabf_raise(S, ERR_TYPE, line, "A %s doesn't support item assignment", value_type_to_string(object.type));
    }
}

// The environment that holds an EXPR_LOCAL variable: the current call's, or an enclosing one's.
static ObjEnv *local_env(SabfState *S, Expr *e) {
    ObjEnv *env = S->frames[S->frame_count - 1];
    for (int i = 0; i < e->as.var.depth; ++i) env = env->parent;
    return env;
}

static int param_index(const FuncDecl *decl, const char *name) {
    for (int k = 0; k < decl->param_count; ++k)
        if (strcmp(decl->params[k], name) == 0) return k;
    return -1;
}

// fn and args are rooted by the caller. Keyword values follow the positional args; kwindex, if not NULL, holds
// their parameter indexes (param_index()).
static Value call_function(SabfState *S, ObjFunction *fn, Value *args, int argc, const char *const *kwnames,
                           int kwcount, const int *kwindex, int line) {
    FuncDecl *decl = fn->decl;
    if (argc > decl->param_count || (kwcount == 0 && argc < decl->required)) {
        if (decl->required == decl->param_count)
            sabf_raise(S, ERR_TYPE, line, "%s() takes %d argument(s), got %d", decl->name, decl->param_count, argc);
        sabf_raise(S, ERR_TYPE, line, "%s() takes %d to %d arguments, got %d", decl->name, decl->required,
                   decl->param_count, argc);
    }
    if (S->frame_count == FRAMES_MAX) sabf_raise(S, ERR_RECURSION, line, "Maximum recursion depth exceeded");

    // A new environment, its slots VAL_UNDEF. One from a finished call of a function without a def or lambda
    // inside: nothing can hold on to those once the call returns.
    bool reuse = FAST(!decl->inner && decl->local_count <= SPARE_ENV_SLOTS);
    ObjEnv *env = reuse ? S->spare_envs[decl->local_count] : NULL;
    if (env) {
        S->spare_envs[decl->local_count] = env->parent;
        env->parent = fn->closure;
        for (int i = 0; i < env->count; ++i) env->slots[i].type = VAL_UNDEF;
    } else {
        env = new_env(S, decl->local_count, fn->closure);
    }
    for (int i = 0; i < argc; ++i) env->slots[i] = args[i];
    for (int j = 0; j < kwcount; ++j) {
        int k = kwindex ? kwindex[j] : param_index(decl, kwnames[j]);
        if (k < 0)
            sabf_raise(S, ERR_TYPE, line, "%s() got an unexpected keyword argument '%s'", decl->name, kwnames[j]);
        if (k < argc)
            sabf_raise(S, ERR_TYPE, line, "%s() got multiple values for argument '%s'", decl->name, kwnames[j]);
        env->slots[k] = args[argc + j];
    }
    for (int i = argc; i < decl->param_count; ++i) {
        if (env->slots[i].type != VAL_UNDEF) continue;
        if (i < decl->required)
            sabf_raise(S, ERR_TYPE, line, "%s() missing required argument '%s'", decl->name, decl->params[i]);
        env->slots[i] = fn->defaults[i - decl->required];
    }

    int saved_line = S->line;
    S->frames[S->frame_count++] = env;
    ExecStatus status = exec_block(S, &decl->body);
    S->frame_count--;
    S->line = saved_line;
    if (reuse) {  // not after an error: the environment is then left to the collector
        env->parent = S->spare_envs[decl->local_count];
        S->spare_envs[decl->local_count] = env;
    }

    Value result = status == EXEC_RETURN ? S->return_value : make_nil();
    S->return_value = make_nil();
    return result;
}

// Makes an error value whose message is message (a string, which needn't be rooted)
static Value error_from(SabfState *S, ObjKind *kind, Value message, int line) {
    push(S, message);
    ObjError *err = (ObjError *)alloc_obj(S, sizeof(ObjError), VAL_ERROR);
    err->kind = kind;
    err->message = S->stack[S->sp - 1];
    err->line = line;
    err->details = make_nil();
    pop(S, 1);
    Value v;
    v.type = VAL_ERROR;
    v.as.obj = &err->obj;
    return v;
}

// Makes an error value. The message is copied, so it may point anywhere.
static Value make_error(SabfState *S, ObjKind *kind, const char *message, size_t len, int line) {
    return error_from(S, kind, make_string(S, message, len), line);
}

// The message of the error being raised, as a string: err_text, whole, when it's set
static Value err_message_value(SabfState *S) {
    return S->err_text.type == VAL_STRING ? S->err_text : make_string(S, S->err_message, strlen(S->err_message));
}

// callee and args are rooted by the caller: args[0..argc) are the positional arguments and
// args[argc..argc+kwcount) the values of the keyword arguments named in kwnames, at the top of
// the stack. A call to a built-in may leave more on the stack, so callers restore S->sp.
static Value call_value(SabfState *S, Value callee, Value *args, int argc, const char *const *kwnames,
                        int kwcount, int line) {
    switch (callee.type) {
        case VAL_NATIVE: {
            ObjNative *native = AS_NATIVE(callee);
            if (native->params || kwcount > 0)
                argc = bind_keywords(S, native->name, native->params, native->nparams, native->variadic, args,
                                     argc, kwnames, kwcount, line);
            if (native->unset_undef) {  // keyword-only parameters not given are VAL_UNDEF, not nil
                for (int k = 0; k < native->nparams; ++k) {
                    bool given = false;
                    for (int j = 0; j < kwcount && !given; ++j) given = strcmp(kwnames[j], native->params[k]) == 0;
                    if (!given) args[argc + k].type = VAL_UNDEF;
                }
            }
            return native->fn(S, argc, args, line);
        }
        case VAL_FUNCTION:
            return call_function(S, AS_FUNCTION(callee), args, argc, kwnames, kwcount, NULL, line);
        case VAL_KIND: {  // ValueError("message") makes an error to raise
            ObjKind *kind = AS_KIND(callee);
            if (kwcount > 0) sabf_raise(S, ERR_TYPE, line, "%s() takes no keyword arguments", kind->name);
            expect_argc(S, kind->name, argc, 0, 1, line);
            if (argc == 0 || args[0].type == VAL_NIL) return make_error(S, kind, "", 0, line);
            push(S, value_to_string(S, args[0]));  // ValueError(42) has the message "42"
            ObjString *message = AS_STRING(S->stack[S->sp - 1]);
            Value err = make_error(S, kind, message->chars, message->len, line);
            pop(S, 1);
            return err;
        }
        default:
            sabf_raise(S, ERR_TYPE, line, "'%s' is not callable", value_type_to_string(callee.type));
    }
}

Value sabf_call(SabfState *S, Value callee, Value *args, int argc, int line) {
    return call_value(S, callee, args, argc, NULL, 0, line);
}

// A field that's written straight into the result: no spec or !r, and a type whose text format_value()
// writes without running anything else.
static bool plain_field(const FPart *part, Value v) {
    return !part->spec && part->conversion != 'r' &&
           (v.type == VAL_STRING || v.type == VAL_INT || v.type == VAL_FLOAT || v.type == VAL_BOOL || v.type == VAL_NIL);
}

// f"..." : each field is evaluated and kept on the stack (formatted there unless plain_field()), then the
// pieces are written into S->scratch in one go: nothing that runs a field can see it.
static Value eval_fstring(SabfState *S, Expr *e) {
    int base = S->sp;
    for (int i = 0; i < e->as.fstr.count; ++i) {
        FPart *part = &e->as.fstr.parts[i];
        if (!part->value) continue;
        push(S, eval(S, part->value));
        Value v = S->stack[S->sp - 1];
        if (v.type == VAL_TIME && !part->conversion && part->spec_text && memchr(part->spec_text, '%', part->spec_len)) {
            scratch_reset(S);
            time_strftime(S, v, part->spec_text, part->spec_len, part->value->line);
            S->stack[S->sp - 1] = make_string(S, S->scratch, S->scratch_len);
            continue;
        }
        if (part->time_only)
            sabf_raise(S, ERR_VALUE, part->value->line, "Format spec '%s' is for times, not %s", part->spec_text,
                       part->conversion ? "string" : value_type_to_string(v.type));
        if (FAST(plain_field(part, v))) continue;
        if (part->conversion == 'r') {
            scratch_reset(S);
            format_value(S, v, true);
            v = make_string(S, S->scratch, S->scratch_len);
        } else if (part->conversion == 's' || !part->spec) {
            v = value_to_string(S, v);
        }
        S->stack[S->sp - 1] = v;
        if (part->spec) S->stack[S->sp - 1] = format_with_spec(S, v, part->spec, part->value->line);
    }

    scratch_reset(S);
    size_t length = 0;
    int field = base;
    for (int i = 0; i < e->as.fstr.count; ++i) {
        FPart *part = &e->as.fstr.parts[i];
        if (!part->value) {
            scratch_add(S, part->text, part->len);
            length += part->length;
            continue;
        }
        Value v = S->stack[field++];
        if (v.type == VAL_STRING) {
            scratch_add(S, AS_STRING(v)->chars, AS_STRING(v)->len);
            length += AS_STRING(v)->length;
        } else {  // a plain number, bool or nil: ASCII
            size_t before = S->scratch_len;
            format_value(S, v, false);
            length += S->scratch_len - before;
        }
    }
    pop(S, S->sp - base);
    return make_text(S, S->scratch, S->scratch_len, length);
}

// A string or bytes literal. Strings are immutable, so each literal is made once, on its first
// evaluation, and kept in S->constants (GC roots) for as long as the AST lives. A template's literals
// are made each time: a template can be dropped from the cache, and S->constants never shrinks.
static Value literal_value(SabfState *S, Expr *e) {
    if (e->as.str.constant) return S->constants[e->as.str.constant - 1];
    Value v = e->kind == EXPR_STRING ? make_text(S, e->as.str.chars, e->as.str.len, e->as.str.length)
                                     : make_bytes(S, (const unsigned char *)e->as.str.chars, e->as.str.len);
    if (e->line >= LINE_BASE) return v;
    if (S->constant_count == S->constant_capacity) {
        int capacity = S->constant_capacity ? S->constant_capacity * 2 : 64;
        Value *constants = realloc(S->constants, sizeof(Value) * (size_t)capacity);
        if (!constants) sabf_raise(S, ERR_MEMORY, e->line, "Out of memory");
        S->constants = constants;
        S->constant_capacity = capacity;
    }
    S->constants[S->constant_count++] = v;
    e->as.str.constant = S->constant_count;
    return v;
}

// The kinds without a node function of their own (eval_generic picks one for the others)
static Value eval_inner(SabfState *S, Expr *e) {
    switch (e->kind) {
        case EXPR_COMP:
            return eval_comprehension(S, e);

        case EXPR_LAMBDA:
            return make_function(S, e->as.lambda);

        case EXPR_VAR:
            sabf_raise(S, ERR_ERROR, e->line, "Internal error: unresolved name '%s'", e->as.var.name);

        case EXPR_COMPARE: {  // a chain: a single comparison has its own function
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

        case EXPR_SLICE: {
            push(S, eval(S, e->as.slice.object));
            push_slice_bounds(S, e);
            Value result = get_slice(S, S->stack[S->sp - 4], S->stack + S->sp - 3, e->line);
            pop(S, 4);
            return result;
        }

        default:  // has a node function of its own
            sabf_raise(S, ERR_ERROR, e->line, "Internal error: no evaluator for node kind %d", (int)e->kind);
    }
}

static Value eval_slow(SabfState *S, Expr *e) {
    if (++S->depth > EVAL_DEPTH_MAX) sabf_raise(S, ERR_RECURSION, e->line, "Maximum recursion depth exceeded");
    Value v = eval_inner(S, e);
    S->depth--;
    return v;
}

// ---- slices ----

// Evaluates the parts of x[start:stop:step] onto the stack, nil for those left out.
static void push_slice_bounds(SabfState *S, Expr *e) {
    push(S, e->as.slice.start ? eval(S, e->as.slice.start) : make_nil());
    push(S, e->as.slice.end ? eval(S, e->as.slice.end) : make_nil());
    push(S, e->as.slice.step ? eval(S, e->as.slice.step) : make_nil());
}

// The items a slice selects: first index, step and count (Python's slice.indices()).
typedef struct {
    int64_t start, step, count;
} SliceRange;

static bool slice_part(SabfState *S, Value v, int64_t *out, int line) {
    if (v.type == VAL_NIL) return false;
    if (v.type != VAL_INT && v.type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "Slice indices must be integers or nil, not %s", value_type_to_string(v.type));
    *out = v.as.i;
    return true;
}

static int64_t slice_bound(int64_t i, int64_t length, int64_t step) {
    if (i < 0) {
        i += length;
        if (i < 0) i = step < 0 ? -1 : 0;
    } else if (i >= length) {
        i = step < 0 ? length - 1 : length;
    }
    return i;
}

static SliceRange slice_range(SabfState *S, const Value *bounds, int64_t length, int line) {
    SliceRange r = {0, 1, 0};
    int64_t start, stop;
    if (slice_part(S, bounds[2], &r.step, line) && r.step == 0) sabf_raise(S, ERR_VALUE, line, "Slice step can't be zero");
    if (r.step < -INT64_MAX) r.step = -INT64_MAX;
    start = slice_part(S, bounds[0], &start, line) ? slice_bound(start, length, r.step) : r.step < 0 ? length - 1 : 0;
    stop = slice_part(S, bounds[1], &stop, line) ? slice_bound(stop, length, r.step) : r.step < 0 ? -1 : length;
    if (r.step < 0) r.count = stop < start ? (start - stop - 1) / -r.step + 1 : 0;
    else r.count = start < stop ? (stop - start - 1) / r.step + 1 : 0;
    r.start = start;
    return r;
}

// object[bounds]; object and bounds must be rooted.
static Value get_slice(SabfState *S, Value object, const Value *bounds, int line) {
    if (IS_SEQ(object)) {
        SliceRange r = slice_range(S, bounds, AS_LIST(object)->count, line);
        Value v = list_slice(S, AS_LIST(object), r.start, r.step, r.count);
        return object.type == VAL_TUPLE ? make_tuple(v) : v;
    }
    if (object.type == VAL_STRING || object.type == VAL_BYTES) {
        SliceRange r = slice_range(S, bounds, (int64_t)AS_STRING(object)->length, line);
        return string_slice(S, object, r.start, r.step, r.count);
    }
    sabf_raise(S, ERR_TYPE, line, "A %s can't be sliced", value_type_to_string(object.type));
}

// object[bounds] = value; all rooted.
static void set_slice(SabfState *S, Value object, const Value *bounds, Value value, int line) {
    if (object.type != VAL_LIST)
        sabf_raise(S, ERR_TYPE, line, "A %s doesn't support slice assignment", value_type_to_string(object.type));
    ObjList *lst = AS_LIST(object);
    SliceRange r = slice_range(S, bounds, lst->count, line);  // first, as Python: lst[::0] = 5 is about the step
    push(S, iterable_to_list(S, value, line));  // a new list, so lst[:] = lst works (no script code runs here)
    list_assign_slice(S, lst, r.start, r.step, r.count, AS_LIST(S->stack[S->sp - 1]), line);
    pop(S, 1);
}

// Stores into a name, an x[i] target, or a list of targets to unpack into (a, b = ...).
// The value must be rooted if the target needs evaluating.
static void assign(SabfState *S, Expr *target, Value value, int line) {
    switch (target->kind) {
        case EXPR_GLOBAL:
            S->globals[target->as.var.slot] = value;
            return;
        case EXPR_LOCAL:
            local_env(S, target)->slots[target->as.var.index] = value;
            return;
        case EXPR_LIST: {  // the values go onto the stack first: a target like x[0] may change the list itself
            int base = S->sp;
            if (!IS_SEQ(value)) push(S, value = iterable_to_list(S, value, line));
            ObjList *items = AS_LIST(value);
            int expected = target->as.list.count;
            if (items->count < expected)
                sabf_raise(S, ERR_VALUE, line, "Not enough values to unpack (expected %d, got %d)", expected,
                           items->count);
            if (items->count > expected)
                sabf_raise(S, ERR_VALUE, line, "Too many values to unpack (expected %d, got %d)", expected,
                           items->count);
            int first = S->sp;
            for (int i = 0; i < expected; ++i) push(S, items->items[i]);
            for (int i = 0; i < expected; ++i) assign(S, target->as.list.items[i], S->stack[first + i], line);
            S->sp = base;
            return;
        }
        case EXPR_SLICE:
            push(S, eval(S, target->as.slice.object));
            push_slice_bounds(S, target);
            set_slice(S, S->stack[S->sp - 4], S->stack + S->sp - 3, value, line);
            pop(S, 4);
            return;
        default: {  // EXPR_INDEX
            push(S, eval(S, target->as.index.object));
            push(S, eval(S, target->as.index.index));
            store_index(S, S->stack[S->sp - 2], S->stack[S->sp - 1], value, line);
            pop(S, 2);
        }
    }
}

// x op= y's operation: as x op y, except that on a list += and *= change it in place, as in Python, so other
// names for the list see the change: += extends it with any iterable, *= repeats it. Both rooted.
static Value augmented(SabfState *S, int op, Value left, Value right, int line) {
    if (left.type != VAL_LIST || (op != TOK_PLUS && op != TOK_STAR)) return eval_binary(S, op, left, right, line);
    ObjList *lst = AS_LIST(left);
    if (op == TOK_PLUS) {
        list_extend(S, lst, right, line);
    } else {  // lst * n checks n and makes the new contents, which then replace the old ones
        push(S, eval_binary(S, op, left, right, line));
        list_assign_slice(S, lst, 0, 1, lst->count, AS_LIST(S->stack[S->sp - 1]), line);
        pop(S, 1);
    }
    return left;
}

// x op= value: the target (and for x[i], its list and index) is evaluated once.
static void exec_augassign(SabfState *S, Stmt *st) {
    Expr *target = st->as.assign.target;
    int line = st->line;
    if (target->kind == EXPR_SLICE) {  // lst[a:b] += [x]: the list and bounds are evaluated once
        push(S, eval(S, target->as.slice.object));
        push_slice_bounds(S, target);
        push(S, get_slice(S, S->stack[S->sp - 4], S->stack + S->sp - 3, line));
        push(S, eval(S, st->as.assign.value));
        Value result = augmented(S, st->as.assign.op, S->stack[S->sp - 2], S->stack[S->sp - 1], line);
        S->stack[S->sp - 1] = result;
        set_slice(S, S->stack[S->sp - 6], S->stack + S->sp - 5, result, line);
        pop(S, 6);
        return;
    }
    if (target->kind != EXPR_INDEX) {
        push(S, eval(S, target));
        push(S, eval(S, st->as.assign.value));
        Value result = augmented(S, st->as.assign.op, S->stack[S->sp - 2], S->stack[S->sp - 1], line);
        assign(S, target, result, line);
        pop(S, 2);
        return;
    }

    push(S, eval(S, target->as.index.object));
    push(S, eval(S, target->as.index.index));
    push(S, eval_index(S, S->stack[S->sp - 2], S->stack[S->sp - 1], line));
    push(S, eval(S, st->as.assign.value));
    Value result = augmented(S, st->as.assign.op, S->stack[S->sp - 2], S->stack[S->sp - 1], line);
    S->stack[S->sp - 1] = result;  // keep it rooted: storing into a dict may allocate
    store_index(S, S->stack[S->sp - 4], S->stack[S->sp - 3], result, line);
    pop(S, 4);
}

// Walks what a `for` loop or a comprehension iterates over: list items (by index, so items appended
// during the loop are visited too, as in Python), dict keys, string characters, byte values or a
// range. *root is where the iterable is rooted, for as long as the Iter is used; a shared table is replaced
// there by a snapshot of its keys.
typedef struct {
    Value    v;
    int64_t  i;     // list, dict, string, bytes
    uint64_t k, n;  // range, network: item k of n
    uint32_t version;
} Iter;

static void iter_start(SabfState *S, Iter *it, Value *root, int line) {
    if (root->type == VAL_SHARED) *root = shared_keys(S, *root, line);
    Value v = *root;
    it->v = v;
    it->i = 0;
    it->k = 0;
    if (v.type == VAL_DICT) it->version = AS_DICT(v)->version;
    else if (v.type == VAL_RANGE) it->n = range_length(AS_RANGE(v));
    else if (v.type == VAL_NET) it->n = (uint64_t)net_count(v);
    else if (!IS_SEQ(v) && v.type != VAL_STRING && v.type != VAL_BYTES && v.type != VAL_FILE &&
             v.type != VAL_STREAM)
        sabf_raise(S, ERR_TYPE, line, "'%s' is not iterable", value_type_to_string(v.type));
}

// Sets *item to the next item and returns true, or returns false at the end. A string's character
// is a new string, so root it before allocating anything else.
static bool iter_next(SabfState *S, Iter *it, Value *item, int line) {
    DEADLINE_TICK(S, line);
    switch (it->v.type) {
        case VAL_LIST:
        case VAL_TUPLE:
            if (it->i >= AS_LIST(it->v)->count) return false;
            *item = AS_LIST(it->v)->items[it->i++];
            return true;
        case VAL_DICT: {
            // As in Python, adding or removing keys during the loop is an error
            ObjDict *d = AS_DICT(it->v);
            if (d->version != it->version) sabf_raise(S, ERR_RUNTIME, line, "Dict changed size during iteration");
            while (it->i < d->used && d->entries[it->i].key.type == VAL_UNDEF) it->i++;
            if (it->i >= d->used) return false;
            *item = d->entries[it->i++].key;
            return true;
        }
        case VAL_FILE:
            *item = file_readline(S, it->v, line);
            return item->type != VAL_NIL;
        case VAL_STREAM:  // a new value: root it before allocating anything else
            *item = stream_next(S, it->v, line);
            return item->type != VAL_NIL;
        case VAL_RANGE:
            if (it->k >= it->n) return false;
            *item = make_int(range_item(AS_RANGE(it->v), it->k++));
            return true;
        case VAL_NET:  // a new IP: root it before allocating anything else
            if (it->k >= it->n) return false;
            *item = net_item(S, it->v, (int64_t)it->k++, line);
            return true;
        default: {  // strings can't change, so the offset in it->i stays valid
            ObjString *str = AS_STRING(it->v);
            if ((size_t)it->i >= str->len) return false;
            const char *p = str->chars + it->i;
            if (it->v.type == VAL_BYTES) {
                *item = make_int((unsigned char)*p);
                it->i++;
                return true;
            }
            utf8_next(&p);
            size_t n = (size_t)(p - (str->chars + it->i));
            *item = make_text(S, str->chars + it->i, n, 1);
            it->i += (int64_t)n;
            return true;
        }
    }
}

// For template.c, which runs expressions and assignments itself
Value eval_expr(SabfState *S, Expr *e) {
    return eval(S, e);
}

void assign_target(SabfState *S, Expr *target, Value value, int line) {
    assign(S, target, value, line);
}

// A `for` statement. A loop variable that is a name in the current call or a global is stored directly, and a
// range then needs no Iter: its ints need no rooting.
static ExecStatus exec_for(SabfState *S, Stmt *st) {
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    Expr *target = st->as.for_.target;
    Value iterable = eval(S, st->as.for_.iterable);
    push(S, iterable);
    bool local0 = FAST(target->kind == EXPR_LOCAL && target->as.var.depth == 0);
    ObjEnv *env = local0 ? S->frames[S->frame_count - 1] : NULL;
    bool global = FAST(target->kind == EXPR_GLOBAL);
    int slot = env ? target->as.var.index : global ? target->as.var.slot : -1;
    ExecStatus result = EXEC_NORMAL;
    if (iterable.type == VAL_RANGE && (env || global)) {
        ObjRange *r = AS_RANGE(iterable);
        uint64_t n = range_length(r);
        for (uint64_t i = 0; i < n; ++i) {
            DEADLINE_TICK(S, st->line);
            Value v = make_int(range_item(r, i));
            if (env) env->slots[slot] = v;
            else S->globals[slot] = v;
            ExecStatus status = exec_block(S, &st->as.for_.body);
            if (status == EXEC_BREAK || status == EXEC_RETURN) { result = status; break; }
        }
    } else {
        Iter it;
        iter_start(S, &it, &S->stack[S->sp - 1], st->line);
        Value item;
        while (iter_next(S, &it, &item, st->line)) {
            if (env) {
                env->slots[slot] = item;
            } else if (global) {
                S->globals[slot] = item;
            } else {
                push(S, item);
                assign(S, target, item, st->line);
                pop(S, 1);
            }
            ExecStatus status = exec_block(S, &st->as.for_.body);
            if (status == EXEC_BREAK || status == EXEC_RETURN) { result = status; break; }
        }
    }
    pop(S, 1);
    if (result == EXEC_BREAK) return EXEC_NORMAL;
    if (result == EXEC_NORMAL && st->as.for_.else_block) return exec_block(S, st->as.for_.else_block);
    return result;
}

// Runs clause k of a comprehension over *iterable (the slot where it is rooted), adding to the result at stack[result].
static void comprehension_loop(SabfState *S, Expr *e, int k, Value *iterable, int result) {
    CompClause *c = e->as.comp.clauses[k];
    Iter it;
    iter_start(S, &it, iterable, e->line);
    Value item;
    while (iter_next(S, &it, &item, e->line)) {
        push(S, item);
        assign(S, c->target, item, e->line);
        pop(S, 1);
        bool keep = true;
        for (int j = 0; j < c->cond_count && keep; ++j) keep = is_truthy(eval(S, c->conds[j]));
        if (!keep) continue;
        if (k + 1 < e->as.comp.count) {
            push(S, eval(S, e->as.comp.clauses[k + 1]->iterable));
            comprehension_loop(S, e, k + 1, &S->stack[S->sp - 1], result);
            pop(S, 1);
        } else if (e->as.comp.key) {  // the key is evaluated first, as in Python 3.8+
            push(S, eval(S, e->as.comp.key));
            push(S, eval(S, e->as.comp.value));
            dict_set(S, AS_DICT(S->stack[result]), S->stack[S->sp - 2], S->stack[S->sp - 1], e->line);
            pop(S, 2);
        } else {
            push(S, eval(S, e->as.comp.value));
            list_append(S, AS_LIST(S->stack[result]), S->stack[S->sp - 1]);
            pop(S, 1);
        }
    }
}

// [v for ...] or {k: v for ...}: the first iterable is evaluated here, the rest runs in a new
// environment (like a call's) that holds the loop variables.
static Value eval_comprehension(SabfState *S, Expr *e) {
    int base = S->sp;
    push(S, eval(S, e->as.comp.clauses[0]->iterable));
    if (S->frame_count == FRAMES_MAX) sabf_raise(S, ERR_RECURSION, e->line, "Maximum recursion depth exceeded");
    ObjEnv *env = new_env(S, e->as.comp.local_count, S->frame_count ? S->frames[S->frame_count - 1] : NULL);
    S->frames[S->frame_count++] = env;  // a GC root from here on
    push(S, e->as.comp.key ? new_dict(S) : new_list(S, 0));
    comprehension_loop(S, e, 0, &S->stack[base], base + 1);
    S->frame_count--;
    Value result = S->stack[base + 1];
    S->sp = base;
    return result;
}

static void exec_del(SabfState *S, Stmt *st) {
    int line = st->line;
    for (int i = 0; i < st->as.del.count; ++i) {
        Expr *target = st->as.del.targets[i];
        if (target->kind == EXPR_GLOBAL || target->kind == EXPR_LOCAL) {
            eval(S, target);  // NameError if it isn't set
            Value undef;
            undef.type = VAL_UNDEF;
            undef.as.i = 0;
            if (target->kind == EXPR_GLOBAL) S->globals[target->as.var.slot] = undef;
            else local_env(S, target)->slots[target->as.var.index] = undef;
            continue;
        }

        Expr *object_expr = target->kind == EXPR_INDEX ? target->as.index.object : target->as.slice.object;
        push(S, eval(S, object_expr));
        Value object = S->stack[S->sp - 1];
        if (target->kind == EXPR_SLICE) {  // del lst[a:b:c]
            push_slice_bounds(S, target);
            if (object.type != VAL_LIST) sabf_raise(S, ERR_TYPE, line, "Only lists support deleting a slice");
            SliceRange r = slice_range(S, S->stack + S->sp - 3, AS_LIST(object)->count, line);
            list_delete_slice(AS_LIST(object), r.start, r.step, r.count);
            pop(S, 4);
            continue;
        }

        push(S, eval(S, target->as.index.index));
        Value index = S->stack[S->sp - 1];
        if (object.type == VAL_LIST) {
            if (!int_like(index)) sabf_raise(S, ERR_TYPE, line, "List index must be an integer");
            ObjList *lst = AS_LIST(object);
            list_get(S, lst, index.as.i, line);  // IndexError if out of range
            int64_t pos = index.as.i < 0 ? index.as.i + lst->count : index.as.i;
            list_delete(lst, pos, pos + 1);
        } else if (object.type == VAL_DICT) {
            check_key(S, index, line);
            if (!dict_remove(S, AS_DICT(object), index, NULL)) key_error(S, index, line);
        } else if (object.type == VAL_SHARED) {
            shared_delete(S, object, index, line);
        } else {
            sabf_raise(S, ERR_TYPE, line, "A %s doesn't support item deletion", value_type_to_string(object.type));
        }
        pop(S, 2);
    }
}

// A function value for `def` or `lambda`: evaluates the defaults and captures the current environment
static Value make_function(SabfState *S, FuncDecl *decl) {
    int count = decl->param_count - decl->required;
    int base = S->sp;
    for (int i = 0; i < count; ++i) push(S, eval(S, decl->defaults[i]));

    ObjFunction *fn = (ObjFunction *)alloc_obj(S, sizeof(ObjFunction) + sizeof(Value) * count,
                                               VAL_FUNCTION);
    fn->decl = decl;
    fn->closure = S->frame_count ? S->frames[S->frame_count - 1] : NULL;
    fn->default_count = count;
    for (int i = 0; i < count; ++i) fn->defaults[i] = S->stack[base + i];

    Value v;
    v.type = VAL_FUNCTION;
    v.as.obj = &fn->obj;
    pop(S, count);
    return v;
}

static void exec_def(SabfState *S, Stmt *st) {
    push(S, make_function(S, st->as.def.decl));
    assign(S, st->as.def.target, S->stack[S->sp - 1], st->line);
    pop(S, 1);
}

static bool kind_matches(ObjKind *kind, ObjKind *target) {
    for (; kind; kind = kind->parent)
        if (kind == target) return true;
    return false;
}

// Runs a block with errors caught. Returns true if one was raised (it's recorded in S->err_*),
// after putting the evaluator back the way it was when the block started.
static bool protected_block(SabfState *S, Block *block, ExecStatus *status) {
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    volatile int sp = S->sp, depth = S->depth, frames = S->frame_count, line = S->line;

    S->error_jmp = &on_error;
    if (setjmp(on_error) == 0) {
        *status = exec_block(S, block);
        S->error_jmp = outer;
        return false;
    }
    S->error_jmp = outer;
    S->sp = sp;
    S->depth = depth;
    S->frame_count = frames;
    S->line = line;
    return true;
}

// The value for `except MemoryError as e`. Making it can run out of memory too, while whatever filled memory is
// still held; then the one made at startup is used (message "Out of memory", this error's line), so that except
// always catches a MemoryError, as in Python, which keeps MemoryErrors ready for this.
static Value memory_error_value(SabfState *S) {
    jmp_buf on_error, *outer = S->error_jmp;
    push(S, S->err_details);  // sabf_raise sets these to nil
    push(S, S->err_text);
    int sp = S->sp, depth = S->depth, line = S->err_line;
    char message[ERROR_MAX];
    memcpy(message, S->err_message, ERROR_MAX);
    Value err;
    S->error_jmp = &on_error;
    if (setjmp(on_error) == 0) {
        err = error_from(S, S->err_kind, err_message_value(S), line);
    } else {  // the second MemoryError is dropped: the first is the one being caught
        S->sp = sp;
        S->depth = depth;
        S->err_kind = S->kinds[ERR_MEMORY];
        memcpy(S->err_message, message, ERROR_MAX);
        S->err_line = line;
        S->err_details = S->stack[sp - 2];
        S->err_text = S->stack[sp - 1];
        err = S->memory_error;
        AS_ERROR(err)->line = line;
    }
    S->error_jmp = outer;
    S->sp = sp - 2;
    return err;
}

// Whether an except clause's expression can run script code: a name or a name's attribute (ValueError,
// mod.Kind) can't, a call can.
static bool runs_code(const Expr *e) {
    while (e->kind == EXPR_ATTR) e = e->as.attr.object;
    return e->kind != EXPR_GLOBAL && e->kind != EXPR_LOCAL;
}

// Evaluates an except clause's expression with the error being handled kept aside: code it runs may raise and
// catch errors of its own (except f(): with a try inside f), which overwrite S->err_*.
static SABF_NOINLINE Value eval_except_kind(SabfState *S, Expr *e) {
    ObjKind *kind = S->err_kind;
    int line = S->err_line;
    char message[ERROR_MAX];
    memcpy(message, S->err_message, ERROR_MAX);
    push(S, S->err_details);
    push(S, S->err_text);
    Value v = eval(S, e);
    S->err_details = S->stack[S->sp - 2];
    S->err_text = S->stack[S->sp - 1];
    pop(S, 2);
    S->err_kind = kind;
    S->err_line = line;
    memcpy(S->err_message, message, ERROR_MAX);
    return v;
}

// The except clauses of a try whose body raised: the first that matches runs. Returns whether an error is
// still pending (none matched, or the clause raised its own).
static bool run_handlers(SabfState *S, Stmt *st, ExecStatus *status) {
    for (int i = 0; i < st->as.try_.handler_count; ++i) {
        ExceptClause *h = &st->as.try_.handlers[i];
        if (h->kind) {
            Value kind = FAST(!runs_code(h->kind)) ? eval(S, h->kind) : eval_except_kind(S, h->kind);
            if (kind.type != VAL_KIND)
                sabf_raise(S, ERR_TYPE, h->line, "except needs an error kind, such as ValueError");
            if (!kind_matches(S->err_kind, AS_KIND(kind))) continue;
        }

        Value err = S->err_kind == S->kinds[ERR_MEMORY] ? memory_error_value(S)
                  : error_from(S, S->err_kind, err_message_value(S), S->err_line);
        AS_ERROR(err)->details = S->err_details;
        push(S, err);
        if (h->target) assign(S, h->target, err, h->line);
        Value outer_handling = S->handling;
        S->handling = err;
        *status = EXEC_NORMAL;
        bool pending = protected_block(S, &h->body, status);  // an error here replaces the old one
        S->handling = outer_handling;
        pop(S, 1);
        return pending;
    }
    return true;
}

// run_handlers, where an error in an except expression itself (except f():) also replaces the old one, so
// that finally still runs.
static bool protected_handlers(SabfState *S, Stmt *st, ExecStatus *status) {
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    volatile int sp = S->sp, depth = S->depth, frames = S->frame_count, line = S->line;

    S->error_jmp = &on_error;
    if (setjmp(on_error) == 0) {
        bool pending = run_handlers(S, st, status);
        S->error_jmp = outer;
        return pending;
    }
    S->error_jmp = outer;
    S->sp = sp;
    S->depth = depth;
    S->frame_count = frames;
    S->line = line;
    return true;
}

static ExecStatus exec_try(SabfState *S, Stmt *st) {
    ExecStatus status = EXEC_NORMAL;
    bool pending = protected_block(S, &st->as.try_.body, &status);

    // sys.exit() isn't an error, and a serve hook past its time limit must stop: no except clause catches them
    if (pending && !S->exiting && !(S->deadline < 0)) pending = protected_handlers(S, st, &status);

    if (st->as.try_.finally_block) {
        // Keep the pending error (or exit) aside while finally runs its own code.
        ObjKind *kind = S->err_kind;
        char message[ERROR_MAX];
        memcpy(message, S->err_message, ERROR_MAX);
        int line = S->err_line;
        bool exiting = S->exiting;
        S->exiting = false;
        push(S, S->err_details);
        push(S, S->err_text);
        push(S, S->return_value);  // a return from the body or a clause: calls in finally set their own

        ExecStatus finally_status = exec_block(S, st->as.try_.finally_block);
        if (finally_status != EXEC_RETURN) S->return_value = S->stack[S->sp - 1];
        S->err_details = S->stack[S->sp - 3];
        S->err_text = S->stack[S->sp - 2];
        pop(S, 3);
        if (finally_status != EXEC_NORMAL) return finally_status;  // as in Python, this drops the error

        S->err_kind = kind;
        memcpy(S->err_message, message, ERROR_MAX);
        S->err_line = line;
        S->exiting = exiting;
    }

    if (pending) sabf_rethrow(S);
    return status;
}

static void SABF_NORETURN exec_raise(SabfState *S, Stmt *st) {
    Value v;
    int line = st->line;
    if (!st->as.expr) {  // bare raise: re-raise the error being handled, keeping its line
        if (S->handling.type != VAL_ERROR)
            sabf_raise(S, ERR_ERROR, line, "'raise' with no error is only allowed inside 'except'");
        v = S->handling;
        line = AS_ERROR(v)->line;
    } else {
        v = eval(S, st->as.expr);
    }

    if (v.type == VAL_KIND) {
        S->err_kind = AS_KIND(v);
        S->err_message[0] = '\0';
        S->err_text = make_nil();
        S->err_details = make_nil();
    } else if (v.type == VAL_ERROR) {
        S->err_kind = AS_ERROR(v)->kind;
        S->err_details = AS_ERROR(v)->details;
        set_err_text(S, AS_ERROR(v)->message);
    } else {
        sabf_raise(S, ERR_TYPE, line, "raise needs an error, such as raise ValueError(\"...\")");
    }
    S->err_line = line;
    sabf_rethrow(S);
}

// A module's body, the first time it's imported, in an env of its own (its top-level variables, the
// built-ins it reads, __name__ and __file__). If it raises, it runs again the next time it's imported.
static void run_module(SabfState *S, ObjModule *m, int line) {
    if (m->state == MODULE_DONE) return;
    if (m->state != MODULE_LOADED)  // can't happen: imports have no cycles
        sabf_raise(S, ERR_IMPORT, line, "Module '%s' imported while it's being run", m->name);
    if (S->frame_count == FRAMES_MAX) sabf_raise(S, ERR_RECURSION, line, "Maximum recursion depth exceeded");
    ObjEnv *env = new_env(S, m->count, NULL);
    S->frames[S->frame_count++] = env;  // a GC root from here on
    for (int i = 0; i < m->count; ++i)
        if (m->builtin[i] >= 0) env->slots[i] = S->builtins[m->builtin[i]];
    env->slots[0] = make_string(S, m->name, strlen(m->name));  // __name__
    env->slots[1] = make_string(S, m->path, strlen(m->path));  // __file__
    m->env = env;
    m->state = MODULE_RUNNING;

    jmp_buf on_error;
    jmp_buf *outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        m->state = MODULE_LOADED;
        sabf_rethrow(S);
    }
    exec_block(S, &m->program->body);
    S->error_jmp = outer;
    S->frame_count--;
    m->state = MODULE_DONE;
}

// import m [as t], from m import x [as t]: runs each module's body if it hasn't run, then binds the names
static void exec_import(SabfState *S, Stmt *st) {
    for (int i = 0; i < st->as.import.count; ++i) {
        ImportName *n = &st->as.import.names[i];
        Value v;
        if (n->mod) {
            ObjModule *m = n->mod;
            run_module(S, m, st->line);
            if (n->member) {
                int k = 0;
                while (k < m->count && (!m->own[k] || strcmp(m->names[k], n->member) != 0)) k++;
                v = m->env->slots[k];  // the loader checked that m binds it
                if (v.type == VAL_UNDEF)
                    sabf_raise(S, ERR_IMPORT, st->line, "Cannot import name '%s' from '%s' (%.300s didn't set it)",
                               n->member, n->module, m->path);
            } else {
                v.type = VAL_MODULE;
                v.as.obj = &m->obj;
            }
        } else {
            v = n->member ? get_attribute(S, n->builtin, n->member, st->line) : n->builtin;
        }
        assign(S, n->target, v, st->line);  // a name: nothing to root
    }
}

// The statements without a node function of their own (exec_generic picks one for the others), and the
// assignments those fall back to
static ExecStatus exec_stmt(SabfState *S, Stmt *st) {
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    switch (st->kind) {
        case STMT_AUGASSIGN:
            exec_augassign(S, st);
            return EXEC_NORMAL;

        case STMT_DEF:
            exec_def(S, st);
            return EXEC_NORMAL;

        case STMT_TRY:
            return exec_try(S, st);

        case STMT_RAISE:
            exec_raise(S, st);

        case STMT_DEL:
            exec_del(S, st);
            return EXEC_NORMAL;

        case STMT_IMPORT:
            exec_import(S, st);
            return EXEC_NORMAL;

        case STMT_BREAK:    return EXEC_BREAK;
        case STMT_CONTINUE: return EXEC_CONTINUE;
        case STMT_PASS:
        case STMT_GLOBAL:
        case STMT_NONLOCAL: return EXEC_NORMAL;
        default:  // has a node function of its own
            sabf_raise(S, ERR_ERROR, st->line, "Internal error: no executor for statement kind %d", (int)st->kind);
    }
}

static ExecStatus exec_block(SabfState *S, Block *block) {
    for (int i = 0; i < block->count; ++i) {
        Stmt *st = block->stmts[i];
        ExecStatus status = st->fn(S, st);
        if (status != EXEC_NORMAL) return status;
    }
    return EXEC_NORMAL;
}

// ---- node functions ----
//
// Each Expr and Stmt runs through its `fn`. The parser sets it to eval_generic / exec_generic, which pick the
// function for the node on its first run and store it there. Common kinds get a function of their own, which
// skips the big switches and, for ints, the stack: an int isn't on the heap, so it needs no rooting. The rest
// get eval_slow / exec_stmt.
//
// Recursion depth (S->depth, EVAL_DEPTH_MAX) is counted by every node that evaluates other nodes, as eval_slow
// does, so only leaves (literals, variables) skip it. Statements tick the hook deadline as exec_stmt does.

#define UNLIKELY(x) __builtin_expect(!!(x), 0)

static inline void depth_in(SabfState *S, Expr *e) {
    if (UNLIKELY(++S->depth > EVAL_DEPTH_MAX))
        sabf_raise(S, ERR_RECURSION, e->line, "Maximum recursion depth exceeded");
}

static inline ObjEnv *current_env(SabfState *S) { return S->frames[S->frame_count - 1]; }

static Value ev_int(SabfState *S, Expr *e) { (void)S; return make_int(e->as.i); }
static Value ev_float(SabfState *S, Expr *e) { (void)S; return make_float(e->as.f); }
static Value ev_bool(SabfState *S, Expr *e) { (void)S; return make_bool((int)e->as.i); }
static Value ev_nil(SabfState *S, Expr *e) { (void)S; (void)e; return make_nil(); }
static Value ev_literal(SabfState *S, Expr *e) { return literal_value(S, e); }

static Value SABF_NORETURN unset_local(SabfState *S, Expr *e) {
    if (e->as.var.slot == TEMPLATE_NAME)
        sabf_raise(S, ERR_NAME, e->line, "'%s' isn't defined (templates see only vars and built-ins)", e->as.var.name);
    if (e->as.var.slot == MODULE_NAME) sabf_raise(S, ERR_NAME, e->line, "Undefined variable: %s", e->as.var.name);
    sabf_raise(S, ERR_NAME, e->line, "Local variable '%s' used before it was assigned", e->as.var.name);
}

static Value ev_local0(SabfState *S, Expr *e) {  // a name in the current call
    Value v = current_env(S)->slots[e->as.var.index];
    if (UNLIKELY(v.type == VAL_UNDEF)) unset_local(S, e);
    return v;
}

static Value ev_local(SabfState *S, Expr *e) {  // a name in an enclosing function
    Value v = local_env(S, e)->slots[e->as.var.index];
    if (UNLIKELY(v.type == VAL_UNDEF)) unset_local(S, e);
    return v;
}

static Value ev_global(SabfState *S, Expr *e) {
    Value v = S->globals[e->as.var.slot];
    if (UNLIKELY(v.type == VAL_UNDEF)) sabf_raise(S, ERR_NAME, e->line, "Undefined variable: %s", e->as.var.name);
    return v;
}

// int op int, done here when it can't fail in a way eval_binary words differently; false: use eval_binary
static inline bool int_op(SabfState *S, int op, int64_t a, int64_t b, int line, Value *out) {
    switch (op) {
        case TOK_PLUS:      *out = int_add(S, a, b, line); return true;
        case TOK_MINUS:     *out = int_sub(S, a, b, line); return true;
        case TOK_STAR:      *out = int_mul(S, a, b, line); return true;
        case TOK_PERCENT:   if (b == 0) return false; *out = make_int(int_mod(a, b)); return true;
        case TOK_FLOORDIV:  if (b == 0) return false; *out = int_floordiv(S, a, b, line); return true;
        case TOK_AMPERSAND: *out = make_int(a & b); return true;
        case TOK_PIPE:      *out = make_int(a | b); return true;
        case TOK_CARET:     *out = make_int(a ^ b); return true;
        default:            return false;
    }
}

// eval_binary with both operands rooted
static Value rooted_binary(SabfState *S, int op, Value left, Value right, int line) {
    push(S, left);
    push(S, right);
    Value result = eval_binary(S, op, left, right, line);
    pop(S, 2);
    return result;
}

static Value ev_binary(SabfState *S, Expr *e) {
    depth_in(S, e);
    int op = e->as.binary.op;
    Value left = eval(S, e->as.binary.left), result;
    if (FAST(left.type == VAL_INT)) {  // nothing to root while the right side runs
        Value right = eval(S, e->as.binary.right);
        if (right.type != VAL_INT || !int_op(S, op, left.as.i, right.as.i, e->line, &result))
            result = rooted_binary(S, op, left, right, e->line);
    } else {
        push(S, left);
        push(S, eval(S, e->as.binary.right));
        result = eval_binary(S, op, S->stack[S->sp - 2], S->stack[S->sp - 1], e->line);
        pop(S, 2);
    }
    S->depth--;
    return result;
}

// A single comparison (not a chain) as a C truth value
static int compare_test(SabfState *S, Expr *e) {
    depth_in(S, e);
    int op = e->as.compare.ops[0];
    Value left = eval(S, e->as.compare.operands[0]), right;
    if (left.type == VAL_INT) {
        right = eval(S, e->as.compare.operands[1]);
        if (right.type == VAL_INT) {
            int64_t a = left.as.i, b = right.as.i;
            int ok = -1;
            switch (op) {
                case TOK_LT:   ok = a < b; break;
                case TOK_GT:   ok = a > b; break;
                case TOK_LE:   ok = a <= b; break;
                case TOK_GE:   ok = a >= b; break;
                case TOK_EQEQ: ok = a == b; break;
                case TOK_NEQ:  ok = a != b; break;
                default:       break;  // in, not in
            }
            if (ok >= 0) {
                S->depth--;
                return ok;
            }
        }
        push(S, left);
        push(S, right);
    } else {
        push(S, left);
        push(S, eval(S, e->as.compare.operands[1]));
    }
    int ok = compare_values(S, op, S->stack[S->sp - 2], S->stack[S->sp - 1], e->line);
    pop(S, 2);
    S->depth--;
    return ok;
}

static Value ev_compare(SabfState *S, Expr *e) { return make_bool(compare_test(S, e)); }
static Value ev_logical(SabfState *S, Expr *e);
static Value ev_not(SabfState *S, Expr *e);

// A condition's truth (if, while, the ternary), without making a bool for a comparison
static bool test_logical(SabfState *S, Expr *e);

static inline bool test(SabfState *S, Expr *e) {
    if (FAST(e->fn == ev_compare)) return compare_test(S, e);
    if (FAST(e->fn == ev_logical || e->fn == ev_not)) return test_logical(S, e);
    Value v = eval(S, e);
    if (FAST(v.type == VAL_BOOL || v.type == VAL_INT)) return v.as.i != 0;
    return is_truthy(v);
}

static Value ev_ternary(SabfState *S, Expr *e) {
    depth_in(S, e);
    Value v = eval(S, test(S, e->as.ternary.cond) ? e->as.ternary.then : e->as.ternary.otherwise);
    S->depth--;
    return v;
}

// The parameter indexes of a call's keyword arguments in fn, worked out once per call site and function.
// Not inlined: it would double ev_call's stack frame, which every recursive call goes through.
static SABF_NOINLINE const int *keyword_indexes(Expr *e, ObjFunction *fn) {
    KwCache *c = e->as.call.kwcache;  // made by the parser, in the arena of the call's own AST
    if (c->decl == fn->decl) return c->index;
    c->decl = fn->decl;
    for (int j = 0; j < e->as.call.kwcount; ++j) c->index[j] = param_index(fn->decl, e->as.call.kwnames[j]);
    return c->index;
}

static Value ev_call(SabfState *S, Expr *e) {
    depth_in(S, e);
    int base = S->sp;
    push(S, eval(S, e->as.call.callee));
    int argc = e->as.call.argc, kwcount = e->as.call.kwcount;
    Value *args = eval_args(S, e->as.call.args, argc + kwcount), result;
    if (FAST(args[-1].type == VAL_FUNCTION)) {
        ObjFunction *fn = AS_FUNCTION(args[-1]);
        result = call_function(S, fn, args, argc, e->as.call.kwnames, kwcount,
                               kwcount ? keyword_indexes(e, fn) : NULL, e->line);
    } else {
        result = call_value(S, args[-1], args, argc, e->as.call.kwnames, kwcount, e->line);
    }
    S->sp = base;
    S->depth--;
    return result;
}

// As a condition, `and` / `or` / `not` only need the truth of their operands
static SABF_NOINLINE bool test_logical(SabfState *S, Expr *e) {
    depth_in(S, e);
    bool result;
    if (e->fn == ev_not) result = !test(S, e->as.unary.operand);
    else if (e->as.binary.op == TOK_AND) result = test(S, e->as.binary.left) && test(S, e->as.binary.right);
    else result = test(S, e->as.binary.left) || test(S, e->as.binary.right);
    S->depth--;
    return result;
}

static Value ev_logical(SabfState *S, Expr *e) {
    // As in Python, the result is the operand that decided it: "" or "default" is "default"
    depth_in(S, e);
    Value v = eval(S, e->as.binary.left);
    bool truthy = FAST(v.type == VAL_BOOL) ? v.as.i != 0 : is_truthy(v);
    if (e->as.binary.op == TOK_AND ? truthy : !truthy) v = eval(S, e->as.binary.right);
    S->depth--;
    return v;
}

static Value ev_not(SabfState *S, Expr *e) {
    depth_in(S, e);
    Value v = make_bool(!test(S, e->as.unary.operand));
    S->depth--;
    return v;
}

static Value ev_unary(SabfState *S, Expr *e) {  // - + ~
    depth_in(S, e);
    Value v = eval(S, e->as.unary.operand);
    if (FAST(e->as.unary.op == TOK_MINUS && v.type == VAL_INT && v.as.i != INT64_MIN)) v.as.i = -v.as.i;
    else v = eval_unary(S, e->as.unary.op, v, e->line);
    S->depth--;
    return v;
}

static Value ev_index(SabfState *S, Expr *e) {
    depth_in(S, e);
    push(S, eval(S, e->as.index.object));
    Value object = S->stack[S->sp - 1], index = eval(S, e->as.index.index), result;
    if (FAST(IS_SEQ(object) && index.type == VAL_INT)) {
        result = list_get(S, AS_LIST(object), index.as.i, e->line);
    } else {
        push(S, index);
        result = eval_index(S, object, index, e->line);
        pop(S, 1);
    }
    pop(S, 1);
    S->depth--;
    return result;
}

static Value ev_attr(SabfState *S, Expr *e) {
    depth_in(S, e);
    push(S, eval(S, e->as.attr.object));
    Value result = get_attribute(S, S->stack[S->sp - 1], e->as.attr.name, e->line);
    pop(S, 1);
    S->depth--;
    return result;
}

// The methods of the types without a method_index() table, which look them up by name in their call_*_method.
static const char *const int_methods[] = {"to_bytes", NULL};
static const char *const pattern_methods[] = {"search", "match", "fullmatch", "findall", "finditer", "sub", "subn",
                                              "split", NULL};
static const char *const match_methods[] = {"group", "groups", "groupdict", "start", "end", "span", "expand", NULL};
static const char *const net_methods[] = {"overlaps", "subnets", "supernet", NULL};
static const char *const time_methods[] = {"replace", "format", "utc", "local", "in_zone", NULL};
static const char *const file_methods[] = {"readline", "read", "write", "close", NULL};
static const char *const window_methods[] = {"add", "count", "reset", "keys", NULL};
static const char *const shared_methods[] = {"add", "get", "keys", "values", "items", "clear", NULL};
static const char *const stream_methods[] = {"close", "send", NULL};  // send: workers() pools
static const struct {
    ValueType          type;
    const char        *what;  // the type's name for tools/inventory.c
    const char *const *names;
} named_methods[] = {
    {VAL_INT, "int", int_methods},          {VAL_PATTERN, "Pattern", pattern_methods},
    {VAL_MATCH, "Match", match_methods},    {VAL_NET, "network", net_methods},
    {VAL_TIME, "Time", time_methods},       {VAL_FILE, "file", file_methods},
    {VAL_WINDOW, "window", window_methods}, {VAL_STREAM, "stream", stream_methods},
    {VAL_SHARED, "shared", shared_methods},
};

// The namespaces with a method of their own: an http response's r.json(), a serve.http() request's req.reply()
static bool namespace_method(Value target, const char *name) {
    return (strcmp(name, "json") == 0 && http_is_response(target)) ||
           (strcmp(name, "reply") == 0 && serve_is_request(target));
}

// Whether target has a method called name. Keep named_methods in step with the call_*_method functions: a name
// missing there makes that method unreachable, which any test of it shows.
static bool has_method(Value target, const char *name) {
    if (IS_SEQ(target) || target.type == VAL_DICT || target.type == VAL_STRING || target.type == VAL_BYTES)
        return method_index(target, name) >= 0;
    if (target.type == VAL_NAMESPACE) return namespace_method(target, name);
    ValueType type = target.type == VAL_BOOL ? VAL_INT : target.type;
    for (size_t i = 0; i < sizeof(named_methods) / sizeof(named_methods[0]); ++i)
        if (named_methods[i].type == type) {
            for (const char *const *names = named_methods[i].names; *names; ++names)
                if (strcmp(*names, name) == 0) return true;
            return false;
        }
    return false;
}

// Every method of every type, for tools/inventory.c: fn(ctx, type, name, params, nparams) with the keyword
// parameters, or nparams -1 where they aren't in a table (the method binds them itself).
void each_method(MethodFn fn, void *ctx) {
    for (int i = 0; i < LM_COUNT_ALL; ++i)
        fn(ctx, "list", list_methods[i], i == LM_SORT ? sort_params : NULL, i == LM_SORT ? 2 : 0);
    fn(ctx, "tuple", list_methods[LM_INDEX], NULL, 0);
    fn(ctx, "tuple", list_methods[LM_COUNT], NULL, 0);
    for (int i = 0; i < DM_COUNT_ALL; ++i) fn(ctx, "dict", dict_methods[i], NULL, 0);
    each_string_method(fn, ctx);
    for (size_t i = 0; i < sizeof(named_methods) / sizeof(named_methods[0]); ++i)
        for (const char *const *names = named_methods[i].names; *names; ++names)
            fn(ctx, named_methods[i].what, *names, NULL, -1);
#ifndef SABF_CORE
    static const char *const reply_params[] = {"body", "status", "headers"};
    fn(ctx, "request", "reply", reply_params, 3);
#endif
}

// x.name(args). As in Python, the method is found before the arguments are evaluated: a missing one raises
// AttributeError without running them, and a namespace or module member is fetched first, then called.
static Value ev_method(SabfState *S, Expr *e) {
    depth_in(S, e);
    int base = S->sp;
    const char *name = e->as.method.name;
    push(S, eval(S, e->as.method.object));
    Value target = S->stack[base], result;
    bool member = false;
    if (target.type + 1 != e->as.method.cache_type) {
        if ((target.type == VAL_NAMESPACE && !namespace_method(target, name)) ||
            (target.type == VAL_NATIVE && AS_NATIVE(target)->members.type == VAL_NAMESPACE) ||
            target.type == VAL_MODULE) {
            S->stack[base] = get_attribute(S, target, name, e->line);
            member = true;
        } else if (!has_method(target, name)) {  // the type's own error, before any argument runs
            call_method(S, target, name, NULL, 0, NULL, 0, e->line);
        }
    }
    Value *args = eval_args(S, e->as.method.args, e->as.method.argc + e->as.method.kwcount);
    if (member) {
        result = call_value(S, args[-1], args, e->as.method.argc, e->as.method.kwnames, e->as.method.kwcount, e->line);
        goto done;
    }
    target = args[-1];
    if (target.type + 1 != e->as.method.cache_type) {  // find the method by name, and keep its index if any
        int index = method_index(target, name);
        // Any other type that gets here has the method (has_method() above), and keeps index -1: its calls go by
        // name, but the check isn't made again. Not a namespace: the next one at this call site may not be a response.
        if (!FAST(index >= 0 || target.type != VAL_NAMESPACE)) {
            result = call_method(S, target, name, args, e->as.method.argc, e->as.method.kwnames,
                                 e->as.method.kwcount, e->line);
            goto done;
        }
        e->as.method.cache_type = (uint8_t)(target.type + 1);
        e->as.method.cache_index = (int16_t)index;
    }
    if (e->as.method.cache_index < 0)
        result = call_method(S, target, name, args, e->as.method.argc, e->as.method.kwnames, e->as.method.kwcount,
                             e->line);
    else
        result = call_method_at(S, target, e->as.method.cache_index, args, e->as.method.argc,
                                e->as.method.kwnames, e->as.method.kwcount, e->line);
done:
    S->sp = base;
    S->depth--;
    return result;
}

static Value ev_fstring(SabfState *S, Expr *e) {
    depth_in(S, e);
    Value v = eval_fstring(S, e);
    S->depth--;
    return v;
}

// The list is made first and each item stored as soon as it's evaluated, so a literal of any length takes one
// stack slot (items on the stack made more than STACK_MAX items "too complex").
static Value ev_list(SabfState *S, Expr *e) {
    depth_in(S, e);
    int count = e->as.list.count;
    Expr **items = e->as.list.items;
    Value v = new_list(S, count);
    push(S, v);
    ObjList *lst = AS_LIST(v);
    for (int i = 0; i < count; ++i) {
        Value item = eval(S, items[i]);
        lst->items[lst->count++] = item;
    }
    pop(S, 1);
    S->depth--;
    return v;
}

// (a, b): made as a list, which nothing else has seen yet, then turned into a tuple
static Value ev_tuple(SabfState *S, Expr *e) {
    return make_tuple(ev_list(S, e));
}

static Value ev_dict(SabfState *S, Expr *e) {
    depth_in(S, e);
    Value v = new_dict(S);
    push(S, v);
    for (int i = 0; i < e->as.dict.count; ++i) {
        push(S, eval(S, e->as.dict.keys[i]));
        push(S, eval(S, e->as.dict.values[i]));
        dict_set(S, AS_DICT(v), S->stack[S->sp - 2], S->stack[S->sp - 1], e->as.dict.keys[i]->line);
        pop(S, 2);
    }
    pop(S, 1);
    S->depth--;
    return v;
}

Value eval_generic(SabfState *S, Expr *e) {
    EvalFn fn = eval_slow;
    switch (e->kind) {
        case EXPR_INT:     fn = ev_int; break;
        case EXPR_FLOAT:   fn = ev_float; break;
        case EXPR_FSTRING: fn = ev_fstring; break;
        case EXPR_BOOL:    fn = ev_bool; break;
        case EXPR_NIL:     fn = ev_nil; break;
        case EXPR_STRING:
        case EXPR_BYTES:   fn = ev_literal; break;
        case EXPR_LOCAL:   fn = FAST(e->as.var.depth == 0) ? ev_local0 : ev_local; break;
        case EXPR_GLOBAL:  fn = ev_global; break;
        case EXPR_BINARY:  fn = ev_binary; break;
        case EXPR_COMPARE: if (FAST(e->as.compare.count == 2)) fn = ev_compare; break;
        case EXPR_TERNARY: fn = ev_ternary; break;
        case EXPR_CALL:    fn = ev_call; break;
        case EXPR_LOGICAL: fn = ev_logical; break;
        case EXPR_UNARY:   fn = e->as.unary.op == TOK_NOT ? ev_not : ev_unary; break;
        case EXPR_INDEX:   fn = ev_index; break;
        case EXPR_ATTR:    fn = ev_attr; break;
        case EXPR_METHOD:  fn = ev_method; break;
        case EXPR_LIST:    fn = ev_list; break;
        case EXPR_TUPLE:   fn = ev_tuple; break;
        case EXPR_DICT:    fn = ev_dict; break;
        default:           break;
    }
    e->fn = fn;
    return fn(S, e);
}

static ExecStatus st_expr(SabfState *S, Stmt *st) {
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    eval(S, st->as.expr);
    return EXEC_NORMAL;
}

static ExecStatus st_assign_local(SabfState *S, Stmt *st) {  // to a name in the current call
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    Value v = eval(S, st->as.assign.value);
    current_env(S)->slots[st->as.assign.target->as.var.index] = v;
    return EXEC_NORMAL;
}

static ExecStatus st_assign_global(SabfState *S, Stmt *st) {
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    Value v = eval(S, st->as.assign.value);
    S->globals[st->as.assign.target->as.var.slot] = v;
    return EXEC_NORMAL;
}

// x op= value for a name x in the current call that holds an int; anything else goes to exec_stmt
static ExecStatus st_assign(SabfState *S, Stmt *st) {  // to x[i], x.a[b:c], a list of targets, ...
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    push(S, eval(S, st->as.assign.value));  // the value first, then the target, as in Python
    assign(S, st->as.assign.target, S->stack[S->sp - 1], st->line);
    pop(S, 1);
    return EXEC_NORMAL;
}

static inline Value *name_slot(SabfState *S, Expr *e) {  // where an EXPR_LOCAL or EXPR_GLOBAL lives
    if (e->kind == EXPR_GLOBAL) return &S->globals[e->as.var.slot];
    return &(e->as.var.depth == 0 ? current_env(S) : local_env(S, e))->slots[e->as.var.index];
}

// name op= value for a name holding an int; anything else (an unset name too) goes to exec_augassign.
// st_augassign_local is the same for a name in the current call.
static ExecStatus st_augassign_local(SabfState *S, Stmt *st) {
    int index = st->as.assign.target->as.var.index;
    Value current = current_env(S)->slots[index];
    if (current.type != VAL_INT) return exec_stmt(S, st);
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    Value right = eval(S, st->as.assign.value), result;
    if (right.type != VAL_INT || !int_op(S, st->as.assign.op, current.as.i, right.as.i, st->line, &result))
        result = rooted_binary(S, st->as.assign.op, current, right, st->line);
    current_env(S)->slots[index] = result;
    return EXEC_NORMAL;
}

static ExecStatus st_augassign_name(SabfState *S, Stmt *st) {
    Expr *target = st->as.assign.target;
    Value current = *name_slot(S, target);
    if (current.type != VAL_INT) return exec_stmt(S, st);
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    Value right = eval(S, st->as.assign.value), result;
    if (right.type != VAL_INT || !int_op(S, st->as.assign.op, current.as.i, right.as.i, st->line, &result))
        result = rooted_binary(S, st->as.assign.op, current, right, st->line);
    *name_slot(S, target) = result;
    return EXEC_NORMAL;
}

static ExecStatus st_if(SabfState *S, Stmt *st) {
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    for (int i = 0; i < st->as.if_.count; ++i)
        if (test(S, st->as.if_.conds[i])) return exec_block(S, &st->as.if_.blocks[i]);
    if (st->as.if_.else_block) return exec_block(S, st->as.if_.else_block);
    return EXEC_NORMAL;
}

static ExecStatus st_while(SabfState *S, Stmt *st) {
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    while (test(S, st->as.while_.cond)) {
        ExecStatus status = exec_block(S, &st->as.while_.body);
        if (status == EXEC_BREAK) return EXEC_NORMAL;  // skips the else block
        if (status == EXEC_RETURN) return status;
        S->line = st->line;
    }
    if (st->as.while_.else_block) return exec_block(S, st->as.while_.else_block);
    return EXEC_NORMAL;
}

static ExecStatus st_return(SabfState *S, Stmt *st) {
    S->line = st->line;
    DEADLINE_TICK(S, st->line);
    S->return_value = st->as.expr ? eval(S, st->as.expr) : make_nil();
    return EXEC_RETURN;
}

static bool current_name(const Expr *e) { return e->kind == EXPR_LOCAL && e->as.var.depth == 0; }

ExecStatus exec_generic(SabfState *S, Stmt *st) {
    ExecFn fn = exec_stmt;
    switch (st->kind) {
        case STMT_EXPR: fn = st_expr; break;
        case STMT_ASSIGN:
            if (FAST(current_name(st->as.assign.target))) fn = st_assign_local;
            else if (FAST(st->as.assign.target->kind == EXPR_GLOBAL)) fn = st_assign_global;
            else fn = st_assign;
            break;
        case STMT_AUGASSIGN:
            if (FAST(current_name(st->as.assign.target))) fn = st_augassign_local;
            else if (FAST(st->as.assign.target->kind == EXPR_LOCAL || st->as.assign.target->kind == EXPR_GLOBAL))
                fn = st_augassign_name;
            break;
        case STMT_IF:     fn = st_if; break;
        case STMT_WHILE:  fn = st_while; break;
        case STMT_FOR:    fn = exec_for; break;
        case STMT_RETURN: fn = st_return; break;
        default:          break;
    }
    st->fn = fn;
    return fn(S, st);
}

void exec_program(SabfState *S, Program *program) {
    exec_block(S, &program->body);
}

// ---- built-in functions ----

// print(*values, sep=" ", end="\n"): the keyword slots follow the values.
static Value native_print(SabfState *S, int argc, Value *args, int line) {
    for (int k = 0; k < 2; ++k) {
        Value v = args[argc + k];
        if (v.type != VAL_NIL && v.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "print() %s must be a string, not %s", k ? "end" : "sep",
                       value_type_to_string(v.type));
    }
    ObjString *sep = args[argc].type == VAL_STRING ? AS_STRING(args[argc]) : NULL;
    ObjString *end = args[argc + 1].type == VAL_STRING ? AS_STRING(args[argc + 1]) : NULL;
    scratch_reset(S);
    for (int i = 0; i < argc; ++i) {
        if (i > 0) scratch_append(S, sep ? sep->chars : " ", sep ? sep->len : 1);
        format_value(S, args[i], false);
    }
    scratch_append(S, end ? end->chars : "\n", end ? end->len : 1);
    fwrite(S->scratch, 1, S->scratch_len, stdout);
    return make_nil();
}

static Value native_len(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "len", argc, 1, 1, line);
    Value arg = args[0];
    if (arg.type == VAL_STRING || arg.type == VAL_BYTES) return make_int((int64_t)AS_STRING(arg)->length);
    if (IS_SEQ(arg)) return make_int(AS_LIST(arg)->count);
    if (arg.type == VAL_DICT) return make_int(AS_DICT(arg)->count);
    if (arg.type == VAL_RANGE) {  // range(-2**63, 2**63 - 1) works, but its length doesn't fit, as in Python
        uint64_t n = range_length(AS_RANGE(arg));
        if (n > INT64_MAX) sabf_raise(S, ERR_OVERFLOW, line, "len() of this range is too large");
        return make_int((int64_t)n);
    }
    if (arg.type == VAL_NET) return make_int(net_length(S, arg, line));
    if (arg.type == VAL_WINDOW) return make_int(window_length(S, arg));
    if (arg.type == VAL_SHARED) return make_int(shared_length(S, arg, line));
    sabf_raise(S, ERR_TYPE, line,
               "len() only supports strings, bytes, lists, tuples, dicts, ranges, networks, windows and shared tables");
}

static Value native_str(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "str", argc, 0, 1, line);
    return argc ? value_to_string(S, args[0]) : make_string(S, "", 0);
}

static Value native_bool(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "bool", argc, 0, 1, line);
    return make_bool(argc && is_truthy(args[0]));
}

static Value native_list(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "list", argc, 0, 1, line);
    return argc ? iterable_to_list(S, args[0], line) : new_list(S, 0);
}

// tuple(iterable): a tuple of the items `for` would visit; a tuple is returned as it is, as in Python
static Value native_tuple(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "tuple", argc, 0, 1, line);
    if (argc && args[0].type == VAL_TUPLE) return args[0];
    return make_tuple(argc ? iterable_to_list(S, args[0], line) : new_list(S, 0));
}

static Value native_dict(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "dict", argc, 0, 1, line);
    Value d = new_dict(S);
    if (argc) {
        push(S, d);
        dict_update(S, AS_DICT(d), args[0], line);
        pop(S, 1);
    }
    return d;
}

static void SABF_NORETURN invalid_text(SabfState *S, const char *what, Value text, int line) {
    scratch_reset(S);
    format_value(S, text, true);
    sabf_raise(S, ERR_VALUE, line, "%s: %s", what, S->scratch);
}

static int digit_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    return 99;
}

static bool equals_ignore_case(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    return true;
}

// int("42"), int(" -0x1f ", 16), int("0o755", 0): Python's rules, including _ between digits.
// Base 0 reads the prefix like a literal, so a decimal can't have leading zeros.
static void SABF_NORETURN invalid_int(SabfState *S, int base, Value text, int line) {
    char what[64];  // made only on an error: int() is called in loops
    snprintf(what, sizeof(what), "Invalid literal for int() with base %d", base);
    invalid_text(S, what, text, line);
}

static Value int_from_text(SabfState *S, Value text, int base, int line) {
    int given = base;
    number_text(S, text);  // trimmed, with digits from any script as ASCII
    const char *p = S->scratch, *end = p + S->scratch_len;

    bool negative = false;
    if (p < end && (*p == '+' || *p == '-')) negative = *p++ == '-';
    if (end - p >= 2 && p[0] == '0') {
        char c = (char)tolower((unsigned char)p[1]);
        int prefix = c == 'x' ? 16 : c == 'o' ? 8 : c == 'b' ? 2 : 0;
        if (prefix && (base == 0 || base == prefix)) {
            base = prefix;
            p += 2;
            if (p < end && *p == '_') p++;  // 0x_ff
        }
    }
    if (base == 0) {
        base = 10;
        if (p < end && *p == '0')
            for (const char *q = p; q < end; ++q)
                if (*q != '0' && *q != '_') invalid_int(S, given, text, line);
    }

    uint64_t limit = negative ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX;
    uint64_t value = 0;
    int digits = 0;
    bool overflow = false;  // reported once the whole text is known to be a number: int("9" * 20 + "x") is a ValueError
    for (; p < end; ++p) {
        if (*p == '_' && digits > 0 && p + 1 < end && p[1] != '_') continue;
        int d = digit_value(*p);
        if (d >= base) invalid_int(S, given, text, line);
        if (value > (limit - d) / base) overflow = true;
        else value = value * base + d;
        digits++;
    }
    if (digits == 0) invalid_int(S, given, text, line);
    if (overflow) sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
    if (!negative) return make_int((int64_t)value);
    return make_int(value == (uint64_t)INT64_MAX + 1 ? INT64_MIN : -(int64_t)value);
}

static Value native_int(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "int", argc, 0, 2, line);
    if (argc == 0) return make_int(0);
    Value x = args[0];
    if (argc == 2) {
        if (!int_like(args[1])) sabf_raise(S, ERR_TYPE, line, "int() base must be an int");
        int64_t base = args[1].as.i;
        if (base != 0 && (base < 2 || base > 36)) sabf_raise(S, ERR_VALUE, line, "int() base must be 0 or 2 to 36");
        if (x.type != VAL_STRING) sabf_raise(S, ERR_TYPE, line, "int() with a base needs a string");
        return int_from_text(S, x, (int)base, line);
    }
    switch (x.type) {
        case VAL_INT:
            return x;
        case VAL_BOOL:
            return make_int(x.as.i);
        case VAL_FLOAT:  // rounds toward zero, as in Python
            if (isnan(x.as.f)) sabf_raise(S, ERR_VALUE, line, "Cannot convert nan to int");
            if (isinf(x.as.f)) sabf_raise(S, ERR_OVERFLOW, line, "Cannot convert infinity to int");
            if (!(x.as.f >= -0x1p63 && x.as.f < 0x1p63)) sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
            return make_int((int64_t)x.as.f);
        case VAL_STRING:
            return int_from_text(S, x, 10, line);
        default: {
            char what[32];
            sabf_raise(S, ERR_TYPE, line, "int() can't convert %s", a_type(x, what, sizeof(what)));
        }
    }
}

// float("1.5"), float(" 1e-3 "), float("inf"), float("-nan"), float("1_000.5")
static Value float_from_text(SabfState *S, Value text, int line) {
    const char *what = "Could not convert string to float";
    number_text(S, text);  // trimmed, with digits from any script as ASCII
    char *p = S->scratch, *end = p + S->scratch_len;

    const char *word = p;
    if (word < end && (*word == '+' || *word == '-')) word++;
    size_t n = (size_t)(end - word);
    double sign = *p == '-' ? -1.0 : 1.0;
    if ((n == 3 || n == 8) && equals_ignore_case(word, "infinity", n)) return make_float(sign * INFINITY);
    if (n == 3 && equals_ignore_case(word, "nan", 3)) return make_float(NAN);

    // drop the underscores (only allowed between digits), in place
    char *w = p, prev = 0;
    for (char *q = p; q < end; ++q) {
        char c = *q;
        if (c == '_') {
            bool between = isdigit((unsigned char)prev) && q + 1 < end && isdigit((unsigned char)q[1]);
            if (!between) invalid_text(S, what, text, line);
        } else {
            bool ok = (c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-';
            if (!ok) invalid_text(S, what, text, line);
            *w++ = c;
        }
        prev = c;
    }
    *w = '\0';
    char *stop;
    double d = w > p ? fast_strtod(p, &stop) : 0.0;
    if (w == p || stop != w) invalid_text(S, what, text, line);
    return make_float(d);
}

static Value native_float(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "float", argc, 0, 1, line);
    if (argc == 0) return make_float(0.0);
    Value x = args[0];
    switch (x.type) {
        case VAL_FLOAT:  return x;
        case VAL_INT:
        case VAL_BOOL:   return make_float((double)x.as.i);
        case VAL_STRING: return float_from_text(S, x, line);
        default: {
            char what[32];
            sabf_raise(S, ERR_TYPE, line, "float() can't convert %s", a_type(x, what, sizeof(what)));
        }
    }
}

// range(stop), range(start, stop) or range(start, stop, step), computed lazily
static Value native_range(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "range", argc, 1, 3, line);
    for (int i = 0; i < argc; ++i)
        if (!int_like(args[i])) sabf_raise(S, ERR_TYPE, line, "range() arguments must be integers");
    ObjRange *r = (ObjRange *)alloc_obj(S, sizeof(ObjRange), VAL_RANGE);
    r->start = argc == 1 ? 0 : args[0].as.i;
    r->stop = argc == 1 ? args[0].as.i : args[1].as.i;
    r->step = argc == 3 ? args[2].as.i : 1;
    if (r->step == 0) sabf_raise(S, ERR_VALUE, line, "range() step must not be zero");
    Value v;
    v.type = VAL_RANGE;
    v.as.obj = &r->obj;
    return v;
}

// sys.exit(), sys.exit(code) or sys.exit("message"): stops the script; not catchable by except.
// ---- min max sum sorted reversed enumerate zip any all abs round repr ----
// As in Python, except that the ones Python gives iterators (reversed, enumerate, zip) return lists.

// min() and max(): the smallest or largest of one iterable, or of several arguments, compared by
// key(item) when a key is given. The first of equal items wins, as in Python. key= and default=
// are at args[argc] and args[argc + 1]; default is VAL_UNDEF when not given, since nil is a
// valid default (max(files, default=nil)).
static Value min_max(SabfState *S, const char *name, int op, int argc, Value *args, int line) {
    Value key = args[argc], fallback = args[argc + 1];
    if (key.type == VAL_UNDEF) key = make_nil();
    if (argc == 0) sabf_raise(S, ERR_TYPE, line, "%s() expected at least 1 argument, got 0", name);
    if (argc > 1 && fallback.type != VAL_UNDEF)
        sabf_raise(S, ERR_TYPE, line, "Cannot specify a default for %s() with multiple positional arguments", name);
    int base = S->sp;
    if (argc == 1) {
        push(S, args[0]);
    } else {
        push(S, new_list(S, argc));
        memcpy(AS_LIST(S->stack[base])->items, args, sizeof(Value) * argc);
        AS_LIST(S->stack[base])->count = argc;
    }
    push(S, make_nil());  // base + 1: the best item so far
    push(S, make_nil());  // base + 2: its key
    Iter it;
    iter_start(S, &it, &S->stack[base], line);
    bool found = false;
    Value item;
    while (iter_next(S, &it, &item, line)) {
        S->sp = base + 3;
        push(S, item);
        Value k = item;
        if (key.type != VAL_NIL) {
            k = call_value(S, key, &S->stack[base + 3], 1, NULL, 0, line);
            S->sp = base + 4;
            push(S, k);
        }
        if (!found || compare_values(S, op, k, S->stack[base + 2], line)) {
            S->stack[base + 1] = S->stack[base + 3];
            S->stack[base + 2] = k;
            found = true;
        }
    }
    Value best = S->stack[base + 1];
    S->sp = base;
    if (found) return best;
    if (fallback.type != VAL_UNDEF) return fallback;
    sabf_raise(S, ERR_VALUE, line, "%s() iterable argument is empty", name);
}

static Value native_min(SabfState *S, int argc, Value *args, int line) {
    return min_max(S, "min", TOK_LT, argc, args, line);
}

static Value native_max(SabfState *S, int argc, Value *args, int line) {
    return min_max(S, "max", TOK_GT, argc, args, line);
}

// sum(iterable, start=0), with Python's algorithm: ints are added as ints, and floats with
// Neumaier's compensated summation (so sum([0.1] * 10) is 1.0), until an item of another type
// turns the rest into plain `+`.
static Value native_sum(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "sum", argc, 1, 2, line);
    Value start = argc > 1 && args[1].type != VAL_NIL ? args[1] : make_int(0);
    if (start.type == VAL_STRING) sabf_raise(S, ERR_TYPE, line, "sum() can't add strings; use \"\".join(items)");
    if (start.type == VAL_BYTES) sabf_raise(S, ERR_TYPE, line, "sum() can't add bytes; use b\"\".join(items)");
    int base = S->sp;
    push(S, args[0]);
    push(S, start);  // base + 1: the result, when it isn't held in i_result or f_result
    enum { SUM_INT, SUM_FLOAT, SUM_ANY } mode = start.type == VAL_INT ? SUM_INT : start.type == VAL_FLOAT ? SUM_FLOAT : SUM_ANY;
    int64_t i_result = start.type == VAL_INT ? start.as.i : 0;
    double f_result = start.type == VAL_FLOAT ? start.as.f : 0, c = 0;
    Iter it;
    iter_start(S, &it, &args[0], line);
    Value item;
    while (iter_next(S, &it, &item, line)) {
        bool is_int = item.type == VAL_INT || item.type == VAL_BOOL;
        if (mode == SUM_INT && is_int) {
            i_result = int_add(S, i_result, item.as.i, line).as.i;
            continue;
        }
        if (mode == SUM_FLOAT && (item.type == VAL_FLOAT || is_int)) {
            double x = item.type == VAL_FLOAT ? item.as.f : (double)item.as.i, t = f_result + x;
            c += fabs(f_result) >= fabs(x) ? (f_result - t) + x : (x - t) + f_result;
            f_result = t;
            continue;
        }
        if (mode == SUM_INT) S->stack[base + 1] = make_int(i_result);
        if (mode == SUM_FLOAT) S->stack[base + 1] = make_float(c != 0 && isfinite(c) ? f_result + c : f_result);
        push(S, item);
        Value r = eval_binary(S, TOK_PLUS, S->stack[base + 1], item, line);
        S->stack[base + 1] = r;
        S->sp = base + 2;
        if (mode == SUM_INT && r.type == VAL_FLOAT) {  // an int sum meeting a float carries on as floats
            mode = SUM_FLOAT;
            f_result = r.as.f;
            c = 0;
        } else {
            mode = SUM_ANY;
        }
    }
    S->sp = base;
    if (mode == SUM_INT) return make_int(i_result);
    if (mode == SUM_FLOAT) return make_float(c != 0 && isfinite(c) ? f_result + c : f_result);
    return S->stack[base + 1];
}

// sorted(iterable, key=nil, reverse=false): a new sorted list
static Value native_sorted(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "sorted", argc, 1, 1, line);
    push(S, iterable_to_list(S, args[0], line));
    sort_list(S, AS_LIST(S->stack[S->sp - 1]), args[1], is_truthy(args[2]), line);
    return S->stack[S->sp - 1];
}

// reversed(seq): a new list, in reverse order, of a list's items, a dict's keys, a string's
// characters, a bytes value's ints or a range's numbers
static Value native_reversed(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "reversed", argc, 1, 1, line);
    ValueType t = args[0].type;
    if (t != VAL_LIST && t != VAL_TUPLE && t != VAL_DICT && t != VAL_STRING && t != VAL_BYTES && t != VAL_RANGE)
        sabf_raise(S, ERR_TYPE, line, "'%s' is not reversible", value_type_to_string(t));
    Value v = iterable_to_list(S, args[0], line);
    ObjList *lst = AS_LIST(v);
    for (int i = 0, j = lst->count - 1; i < j; ++i, --j) {
        Value tmp = lst->items[i];
        lst->items[i] = lst->items[j];
        lst->items[j] = tmp;
    }
    return v;
}

// enumerate(iterable, start=0): a list of [index, item] pairs
static Value native_enumerate(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "enumerate", argc, 1, 2, line);
    Value start = argc > 1 ? args[1] : make_nil();
    if (start.type != VAL_NIL && start.type != VAL_INT && start.type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "enumerate() start must be an int, not %s", value_type_to_string(start.type));
    int64_t i = start.type == VAL_NIL ? 0 : start.as.i;
    int base = S->sp;
    push(S, args[0]);
    push(S, new_list(S, 0));
    Iter it;
    iter_start(S, &it, &args[0], line);
    Value item;
    bool first = true;
    while (iter_next(S, &it, &item, line)) {
        if (!first) i = int_add(S, i, 1, line).as.i;
        first = false;
        push(S, item);
        Value pair = new_list(S, 2);
        AS_LIST(pair)->items[0] = make_int(i);
        AS_LIST(pair)->items[1] = item;
        AS_LIST(pair)->count = 2;
        push(S, pair);
        list_append(S, AS_LIST(S->stack[base + 1]), pair);
        S->sp = base + 2;
    }
    Value result = S->stack[base + 1];
    S->sp = base;
    return result;
}

// zip(*iterables, strict=false): a list of lists, one per position, as long as the shortest
// iterable. With strict=true, iterables of different lengths are a ValueError.
static Value native_zip(SabfState *S, int argc, Value *args, int line) {
    int base = S->sp;
    int n = INT_MAX;
    for (int k = 0; k < argc; ++k) {  // stack[base + k]: each iterable as a list
        push(S, IS_SEQ(args[k]) ? args[k] : iterable_to_list(S, args[k], line));
        int count = AS_LIST(S->stack[base + k])->count;
        if (count < n) n = count;
    }
    if (argc == 0) n = 0;
    if (argc > 0 && is_truthy(args[argc])) {
        int shortest = 0;
        while (AS_LIST(S->stack[base + shortest])->count != n) shortest++;
        int k = shortest;
        if (shortest == 0) {  // which one is longer than the first?
            k = 1;
            while (k < argc && AS_LIST(S->stack[base + k])->count == n) k++;
        }
        if (k < argc) {
            char before[32];
            snprintf(before, sizeof(before), k == 1 ? "argument 1" : "arguments 1-%d", k);
            sabf_raise(S, ERR_VALUE, line, "zip() argument %d is %s than %s", k + 1,
                       shortest == 0 ? "longer" : "shorter", before);
        }
    }
    push(S, new_list(S, n));
    for (int i = 0; i < n; ++i) {
        Value row = new_list(S, argc);
        for (int k = 0; k < argc; ++k) AS_LIST(row)->items[k] = AS_LIST(S->stack[base + k])->items[i];
        AS_LIST(row)->count = argc;
        ObjList *result = AS_LIST(S->stack[base + argc]);
        result->items[i] = row;
        result->count = i + 1;
    }
    Value result = S->stack[base + argc];
    S->sp = base;
    return result;
}

static Value any_all(SabfState *S, const char *name, bool want, int argc, Value *args, int line) {
    expect_argc(S, name, argc, 1, 1, line);
    Iter it;
    iter_start(S, &it, &args[0], line);
    Value item;
    while (iter_next(S, &it, &item, line))
        if (is_truthy(item) == want) return make_bool(want);
    return make_bool(!want);
}

static Value native_any(SabfState *S, int argc, Value *args, int line) {
    return any_all(S, "any", true, argc, args, line);
}

static Value native_all(SabfState *S, int argc, Value *args, int line) {
    return any_all(S, "all", false, argc, args, line);
}

static Value native_abs(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "abs", argc, 1, 1, line);
    Value x = args[0];
    if (x.type == VAL_FLOAT) return make_float(fabs(x.as.f));
    if (x.type == VAL_INT || x.type == VAL_BOOL) return x.as.i < 0 ? int_sub(S, 0, x.as.i, line) : make_int(x.as.i);
    sabf_raise(S, ERR_TYPE, line, "abs() needs a number, not %s", value_type_to_string(x.type));
}

// round(int, ndigits) for ndigits < 0: to a multiple of 10^-ndigits, halves to even
static Value round_int(SabfState *S, int64_t x, int64_t ndigits, int line) {
    uint64_t ax = x < 0 ? -(uint64_t)x : (uint64_t)x, result;
    if (ndigits < -19) return make_int(0);
    if (ndigits == -19) {  // 10^19 is more than any int64
        if (ax > 5000000000000000000u) sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
        return make_int(0);
    }
    uint64_t p = 1;
    for (int64_t i = 0; i < -ndigits; ++i) p *= 10;
    uint64_t q = ax / p, r = ax % p;
    if (2 * r > p || (2 * r == p && q % 2 == 1)) q++;
    result = q * p;
    if (result > (x < 0 ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX))
        sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
    return make_int(x < 0 ? (int64_t)(0 - result) : (int64_t)result);
}

// round(float, ndigits): the decimal value nearest to x with ndigits digits after the point (before
// it, when negative), halves to even, computed exactly from x's binary value as Python does: so
// round(2.675, 2) is 2.67, because 2.675 is really 2.67499999999999982236431605997495353221893310546875.
static Value round_float(SabfState *S, double x, int64_t ndigits, int line) {
    if (!isfinite(x) || x == 0 || ndigits > 323) return make_float(x);
    if (ndigits < -308) return make_float(0.0 * x);
    char buf[720];
    if (ndigits >= 0) {
        snprintf(buf, sizeof(buf), "%.*f", (int)ndigits, x);  // printf rounds the exact value, halves to even
        return make_float(strtod(buf, NULL));
    }
    // The integer part's exact digits, rounded at position -ndigits from the right; the fraction
    // only matters for a tie
    double ip = trunc(fabs(x));
    bool has_fraction = fabs(x) != ip;
    int drop = (int)-ndigits;
    char *digits = buf + 1;
    int len = snprintf(digits, sizeof(buf) - 1 - drop, "%.0f", ip);
    if (len <= drop) {  // pad with leading zeros so at least one digit is kept
        memmove(digits + (drop + 1 - len), digits, (size_t)len + 1);
        memset(digits, '0', (size_t)(drop + 1 - len));
        len = drop + 1;
    }
    int keep = len - drop;
    bool rest = has_fraction;
    for (int i = keep + 1; i < len && !rest; ++i) rest = digits[i] != '0';
    char d = digits[keep];
    bool up = d > '5' || (d == '5' && (rest || (digits[keep - 1] - '0') % 2 == 1));
    for (int i = keep; i < len; ++i) digits[i] = '0';
    if (up) {
        int i = keep - 1;
        while (i >= 0 && digits[i] == '9') digits[i--] = '0';
        if (i >= 0) {
            digits[i]++;
        } else {
            digits--;
            digits[0] = '1';
        }
    }
    double result = strtod(digits, NULL);
    if (isinf(result)) sabf_raise(S, ERR_OVERFLOW, line, "round() result is too large for a float");
    return make_float(x < 0 ? -result : result);
}

// round(number, ndigits=nil): to an int without ndigits, else to the same type. Halves go to the
// even neighbour, as in Python (round(2.5) is 2).
static Value native_round(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "round", argc, 1, 2, line);
    Value x = args[0], nd = argc > 1 ? args[1] : make_nil();
    if (x.type != VAL_INT && x.type != VAL_BOOL && x.type != VAL_FLOAT)
        sabf_raise(S, ERR_TYPE, line, "round() needs a number, not %s", value_type_to_string(x.type));
    if (nd.type != VAL_NIL && nd.type != VAL_INT && nd.type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "round() ndigits must be an int, not %s", value_type_to_string(nd.type));
    if (x.type != VAL_FLOAT) {
        if (nd.type == VAL_NIL || nd.as.i >= 0) return make_int(x.as.i);
        return round_int(S, x.as.i, nd.as.i, line);
    }
    if (nd.type != VAL_NIL) return round_float(S, x.as.f, nd.as.i, line);
    if (isnan(x.as.f)) sabf_raise(S, ERR_VALUE, line, "Cannot convert nan to int");
    if (isinf(x.as.f)) sabf_raise(S, ERR_OVERFLOW, line, "Cannot convert infinity to int");
    double r = rint(x.as.f);  // the default rounding mode sends halves to even
    if (!(r >= -0x1p63 && r < 0x1p63)) sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
    return make_int((int64_t)r);
}

// repr(x): the text x has inside a list, so strings get quotes and escapes
static Value native_repr(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "repr", argc, 1, 1, line);
    scratch_reset(S);
    format_value(S, args[0], true);
    return make_string(S, S->scratch, S->scratch_len);
}

// type(x): the name of x's type, as error messages give it ("int", "string", "nil", "time")
static Value native_type(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "type", argc, 1, 1, line);
    const char *name = value_type_to_string(args[0].type);
    return make_text(S, name, strlen(name), strlen(name));
}

// A number of seconds as it would be written: 2m, 90s, 1.5s, 500ms
void format_duration(char *buf, size_t size, double s) {
    if (s == floor(s) && s >= 3600 && fmod(s, 3600) == 0) snprintf(buf, size, "%.0fh", s / 3600);
    else if (s == floor(s) && s >= 60 && fmod(s, 60) == 0) snprintf(buf, size, "%.0fm", s / 60);
    else if (s < 1 && s * 1000 == floor(s * 1000)) snprintf(buf, size, "%.0fms", s * 1000);
    else snprintf(buf, size, "%.15gs", s);
}

static double seconds_param(SabfState *S, const char *what, Value v, double fallback, bool zero_ok, int line) {
    if (v.type == VAL_NIL) return fallback;
    if (v.type != VAL_INT && v.type != VAL_FLOAT)
        sabf_raise(S, ERR_TYPE, line, "wait_for() %s must be a number of seconds, not %s", what,
                   value_type_to_string(v.type));
    double s = as_float(v);
    if (!(zero_ok ? s >= 0 : s > 0) || s > 1e9)
        sabf_raise(S, ERR_VALUE, line, "wait_for() %s must be %s 0 and at most 1e9 seconds", what,
                   zero_ok ? "at least" : "more than");
    return s;
}

// wait_for(fn, timeout=60s, interval=1s, what=nil): calls fn() now and then every interval until it
// returns something truthy, and returns that. At the deadline it raises TimeoutError. An error
// from fn stops the wait.
// ---- Modules left out of this build (make MODULES=core) ----

#ifdef SABF_CORE
static const char *not_built[1];  // the names of a left-out namespace: marks one
static const char *const net_not_built[] = {
    "conntrack", "conntrack_drop", "links", "link", "addresses", "routes", "route_to", "neighbors", "sockets",
    "link_set", "addr_add", "addr_del", "route_add", "route_del", "link_add", "link_del", "neighbor_add",
    "neighbor_del", "confirm", "rollback"};

void define_missing(SabfState *S, const char *name) {
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace), VAL_NAMESPACE);
    ns->name = name;
    ns->count = 0;
    ns->extra = 0;
    ns->names = not_built;
    Value v;
    v.type = VAL_NAMESPACE;
    v.as.obj = &ns->obj;
    define_global(S, name, v);
}

void check_built(SabfState *S, const ObjNamespace *ns, const char *name, int line) {
    if (ns->names == not_built)
        sabf_raise(S, ERR_IMPORT, line, "%s isn't in this build of sabf (built with MODULES=core)", ns->name);
    if (strcmp(ns->name, "net") != 0) return;
    for (size_t i = 0; i < sizeof(net_not_built) / sizeof(net_not_built[0]); ++i)
        if (strcmp(name, net_not_built[i]) == 0)
            sabf_raise(S, ERR_IMPORT, line, "net.%s isn't in this build of sabf (built with MODULES=core)", name);
}
#endif

static Value native_wait_for(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "wait_for", argc, 1, 4, line);
    double timeout = seconds_param(S, "timeout", argc > 1 ? args[1] : make_nil(), 60, true, line);
    double interval = seconds_param(S, "interval", argc > 2 ? args[2] : make_nil(), 1, false, line);
    Value what = argc > 3 ? args[3] : make_nil();
    if (what.type != VAL_NIL && what.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "wait_for() what must be a string, not %s", value_type_to_string(what.type));
    double deadline = monotonic_seconds() + timeout;
    int base = S->sp;
    for (long checks = 1;; ++checks) {
        Value v = call_value(S, args[0], &S->stack[base], 0, NULL, 0, line);
        S->sp = base;
        if (is_truthy(v)) return v;
        double left = deadline - monotonic_seconds();
        if (left <= 0) {
            char took[32];
            format_duration(took, sizeof(took), timeout);
            if (what.type == VAL_STRING)
                sabf_raise(S, ERR_TIMEOUT, line, "Timed out after %s waiting for %.300s (%ld checks)", took,
                           AS_STRING(what)->chars, checks);
            sabf_raise(S, ERR_TIMEOUT, line, "wait_for() timed out after %s (%ld checks)", took, checks);
        }
        sleep_seconds(limit_seconds(S, interval < left ? interval : left, line));
        if (S->deadline != 0) deadline_check(S, line);
    }
}

static Value native_exit(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "exit", argc, 0, 1, line);
    S->exit_code = 0;
    S->err_message[0] = '\0';
    S->err_text = make_nil();
    if (argc == 1 && int_like(args[0])) {
        S->exit_code = (int)args[0].as.i;
    } else if (argc == 1 && args[0].type == VAL_STRING) {
        S->exit_code = 1;
        set_err_text(S, args[0]);
    } else if (argc == 1 && args[0].type != VAL_NIL) {
        sabf_raise(S, ERR_TYPE, line, "exit() takes an int or a string");
    }
    S->exiting = true;
    sabf_rethrow(S);
}

static Value make_native(SabfState *S, const char *name, NativeFn fn) {
    ObjNative *native = (ObjNative *)alloc_obj(S, sizeof(ObjNative), VAL_NATIVE);
    native->name = name;
    native->fn = fn;
    native->params = NULL;
    native->nparams = 0;
    native->variadic = false;
    native->unset_undef = false;
    native->members = make_nil();
    Value v;
    v.type = VAL_NATIVE;
    v.as.obj = &native->obj;
    return v;
}

static void define_native(SabfState *S, const char *name, NativeFn fn) {
    define_global(S, name, make_native(S, name, fn));
}

// A global namespace of built-ins, such as fs: fs.read is the spec named "read", and its
// error messages call it "fs.read". The names live in the arena, which lasts as long as S.
void define_namespace(SabfState *S, const char *name, const BuiltinSpec *specs, int count,
                      const NamedInt *constants, int nconstants) {
    int base = S->sp;
    const char **names = arena_alloc(S, sizeof(char *) * (size_t)(count + nconstants));
    for (int i = 0; i < count; ++i) {
        size_t n = strlen(name) + strlen(specs[i].name) + 2;
        char *full = arena_alloc(S, n);
        snprintf(full, n, "%s.%s", name, specs[i].name);
        names[i] = specs[i].name;
        push(S, make_native(S, full, specs[i].fn));
        ObjNative *native = AS_NATIVE(S->stack[S->sp - 1]);
        native->params = specs[i].params;
        native->nparams = specs[i].nparams;
        native->variadic = specs[i].variadic;
        native->unset_undef = false;
    }
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(
        S, sizeof(ObjNamespace) + sizeof(Value) * (size_t)(count + nconstants), VAL_NAMESPACE);
    ns->name = name;
    ns->count = count + nconstants;
    ns->extra = 0;
    ns->names = names;
    for (int i = 0; i < count; ++i) ns->values[i] = S->stack[base + i];
    for (int i = 0; i < nconstants; ++i) {
        names[count + i] = constants[i].name;
        ns->values[count + i] = make_int(constants[i].value);
    }
    S->sp = base;
    Value v;
    v.type = VAL_NAMESPACE;
    v.as.obj = &ns->obj;
    define_global(S, name, v);
}

// A built-in with keyword parameters (see bind_keywords), or none when params is NULL.
ObjNative *define_builtin(SabfState *S, const char *name, NativeFn fn, const char *const *params, int nparams,
                          bool variadic) {
    Value v = make_native(S, name, fn);
    AS_NATIVE(v)->params = params;
    AS_NATIVE(v)->nparams = nparams;
    AS_NATIVE(v)->variadic = variadic;
    define_global(S, name, v);
    return AS_NATIVE(v);
}

static void define_kinds(SabfState *S) {
    static const char *const names[ERR_COUNT] = {
        "Error", "TypeError", "ValueError", "IndexError", "KeyError", "AttributeError", "NameError",
        "ZeroDivisionError", "OverflowError", "RecursionError", "MemoryError", "RuntimeError", "CommandError",
        "TimeoutError", "NotAllowedError", "HTTPError", "ImportError", "OSError", "FileNotFoundError", "PermissionError", "FileExistsError", "IsADirectoryError",
        "NotADirectoryError", "SyntaxError",
    };
    for (int i = 0; i < ERR_COUNT; ++i) {
        ObjKind *kind = (ObjKind *)alloc_obj(S, sizeof(ObjKind), VAL_KIND);
        kind->name = names[i];
        kind->parent = i == ERR_ERROR ? NULL : S->kinds[i > ERR_OS && i <= ERR_NOT_A_DIRECTORY ? ERR_OS : ERR_ERROR];
        S->kinds[i] = kind;  // rooted from here on
        Value v;
        v.type = VAL_KIND;
        v.as.obj = &kind->obj;
        define_global(S, names[i], v);
    }
    S->memory_error = make_error(S, S->kinds[ERR_MEMORY], "Out of memory", 13, 0);
}

static void define_sys(SabfState *S) {
    static const char *const names[] = {"args", "exit", "dry_run"};
    push(S, make_native(S, "exit", native_exit));
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * 3,
                                                 VAL_NAMESPACE);
    ns->name = "sys";
    ns->count = 3;
    ns->extra = 0;
    ns->names = (const char **)names;
    ns->values[0] = S->args;
    ns->values[1] = S->stack[S->sp - 1];
    ns->values[2] = make_bool(false);
    pop(S, 1);
    Value v;
    v.type = VAL_NAMESPACE;
    v.as.obj = &ns->obj;
    define_global(S, "sys", v);
}

void define_builtins(SabfState *S) {
    define_kinds(S);
    define_sys(S);
    static const char *const print_params[] = {"sep", "end"};
    static const char *const int_params[] = {NULL, "base"};  // int(x, base=10): x is positional-only
    define_builtin(S, "print", native_print, print_params, 2, true);
    define_native(S, "len", native_len);
    define_native(S, "range", native_range);
    define_native(S, "str", native_str);
    define_builtin(S, "int", native_int, int_params, 2, false);
    define_native(S, "float", native_float);
    define_native(S, "bool", native_bool);
    define_native(S, "list", native_list);
    define_native(S, "tuple", native_tuple);
    define_native(S, "dict", native_dict);
    static const char *const min_params[] = {"key", "default"};
    static const char *const start_params[] = {NULL, "start"};
    static const char *const zip_params[] = {"strict"};
    static const char *const round_params[] = {NULL, "ndigits"};
    define_builtin(S, "min", native_min, min_params, 2, true)->unset_undef = true;
    define_builtin(S, "max", native_max, min_params, 2, true)->unset_undef = true;
    define_builtin(S, "sum", native_sum, start_params, 2, false);
    define_builtin(S, "sorted", native_sorted, sort_params, 2, true);
    define_native(S, "reversed", native_reversed);
    define_builtin(S, "enumerate", native_enumerate, start_params, 2, false);
    define_builtin(S, "zip", native_zip, zip_params, 1, true);
    define_native(S, "any", native_any);
    define_native(S, "all", native_all);
    define_native(S, "abs", native_abs);
    define_builtin(S, "round", native_round, round_params, 2, false);
    static const char *const wait_params[] = {NULL, "timeout", "interval", "what"};
    define_builtin(S, "wait_for", native_wait_for, wait_params, 4, false);
    define_native(S, "repr", native_repr);
    define_native(S, "type", native_type);
    define_process(S);
    define_parallel(S);
    define_fs(S);
    define_json(S);
    define_re(S);
    define_time(S);
    define_net(S);
    define_binary(S);
    define_crypto(S);
    define_http(S);
    define_systemd(S);
    define_journal(S);
    define_args(S);
    define_template(S);
    define_serve(S);
    define_fw(S);
    define_window(S);
    define_shared(S);
    define_events(S);
}
