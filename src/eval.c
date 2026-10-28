// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "lang.h"
#include "lexer.h"
#include "utils.h"
#include "variable_table.h"

static Token current_token;

static void advance() {
    current_token = next_token();
}

static Value parse_expression();  // Forward declaration
static Value parse_postfix(Value left);

const char* value_type_to_string(ValueType type) {
    switch (type) {
        case VAL_INT: return "int";
        case VAL_FLOAT: return "float";
        case VAL_BYTES: return "bytes";
        case VAL_STRING: return "string";
        case VAL_LIST: return "list";
        case VAL_BOOL: return "bool";
        case VAL_NIL: return "nil";
        default: return "unknown";
    }
}

static Value make_checked_int(long long value) {
    if (value > INT_MAX || value < INT_MIN) {
        fprintf(stderr, "Integer overflow on line %d\n", current_token.line);
        exit(1);
    }
    return make_int((int)value);
}

static Value make_checked_float(float value) {
    return make_float(value);
}

static Value parse_primary() {
    // --- support len(...) as a first-class expression ---
    if (current_token.type == TOK_LEN) {
        advance();  // consume 'len'
        if (current_token.type != TOK_LPAREN) {
            fprintf(stderr, "Expected '(' after len on line %d\n", current_token.line);
            exit(1);
        }
        advance();  // consume '('

        Value arg = parse_expression();

        if (current_token.type != TOK_RPAREN) {
            fprintf(stderr, "Expected ')' after len(...) on line %d\n", current_token.line);
            exit(1);
        }
        advance();  // consume ')'

        if (arg.type == VAL_STRING) {
            return make_int((int)strlen(arg.as.s));
        }
        if (arg.type == VAL_LIST) {
            return make_int(arg.as.list->count);
        }
        if (arg.type == VAL_BYTES) {
            return make_int((int)arg.as.b.len);
        }
        fprintf(stderr, "len() only supports strings, bytes and lists on line %d\n", current_token.line);
        exit(1);
    }

    // ... rest of your existing parse_primary() code ...
    if (strcmp(current_token.text, "not") == 0) {
        advance();
        Value val = parse_primary();
        return make_bool(!is_truthy(val));
    }

    if (current_token.type == TOK_PLUS || current_token.type == TOK_MINUS || current_token.type == TOK_BITNOT) {
        int unary_op = current_token.type;
        advance();
        Value val = parse_primary();
        if (unary_op == TOK_MINUS) {
            if (val.type == VAL_FLOAT) return make_checked_float(-val.as.f);
            return make_checked_int(-(long long)val.as.i);
        } else if (unary_op == TOK_BITNOT) {
            return make_checked_int(~val.as.i);
        } else {
            return val;
        }
    }

    if (current_token.type == TOK_LPAREN) {
        advance();
        Value val = parse_expression();
        if (current_token.type != TOK_RPAREN) {
            fprintf(stderr, "Expected ')' on line %d\n", current_token.line);
            exit(1);
        }
        advance();
        return val;
    }

    if (current_token.type == TOK_NIL) {
        // Consume the 'nil' token and return a Value representing nil
        advance();
        return make_nil();
    }

    if (current_token.type == TOK_LBRACKET) {
        advance();
        // build a dynamic List
        List *lst = malloc(sizeof(List));
        lst->count    = 0;
        lst->capacity = 4;
        lst->items    = malloc(sizeof(Value) * lst->capacity);

        // if not empty
        if (current_token.type != TOK_RBRACKET) {
            do {
                Value item = parse_expression();
                if (lst->count == lst->capacity) {
                    lst->capacity *= 2;
                    lst->items = realloc(lst->items, sizeof(Value) * lst->capacity);
                }
                lst->items[lst->count++] = item;
                if (current_token.type == TOK_COMMA) advance();
                else break;
            } while (1);
        }

        if (current_token.type != TOK_RBRACKET) {
            fprintf(stderr, "Expected ']' on line %d\n", current_token.line);
            exit(1);
        }
        advance();  // consume ]
        Value v;
        v.type     = VAL_LIST;
        v.as.list  = lst;
        return v;
    }

    if (current_token.type == TOK_STRING) {
        Value val = make_string(current_token.str);
        advance();
        return val;
    }

    if (current_token.type == TOK_BYTES) {
        Value val = make_bytes((unsigned char *)current_token.str, current_token.str_len);
        advance();
        return val;
    }

    if (current_token.type == TOK_NUMBER) {
        if (strchr(current_token.text, '.')) {
            float parsed = atof(current_token.text);
            Value val = make_checked_float(parsed);
            advance();
            return val;
        } else {
            long long parsed = atoll(current_token.text);
            Value val = make_checked_int(parsed);
            advance();
            return val;
        }
    } else if (current_token.type == TOK_IDENTIFIER) {
      Value val = get_var(current_token.text);
      advance();
      return parse_postfix(val);
    } else {
        fprintf(stderr, "Expected number or variable in expression on line %d\n", current_token.line);
        exit(1);
    }
}

static Value parse_power() {
    Value left = parse_primary();

    while (current_token.type == TOK_POW) {
        advance();
        Value right = parse_primary();

        if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
            float result = powf((left.type == VAL_FLOAT ? left.as.f : left.as.i),
                                (right.type == VAL_FLOAT ? right.as.f : right.as.i));
            left = make_checked_float(result);
        } else if (right.as.i < 0) {
            if (left.as.i == 0) {
                fprintf(stderr, "Zero cannot be raised to a negative power on line %d\n", current_token.line);
                exit(1);
            }
            left = make_checked_float(powf((float)left.as.i, (float)right.as.i));
        } else {
            // exponentiation by squaring, checking overflow at every step
            long long result = 1, base = left.as.i;
            int exp = right.as.i;
            while (exp > 0) {
                if (exp & 1) result = make_checked_int(result * base).as.i;
                exp >>= 1;
                if (exp > 0) base = make_checked_int(base * base).as.i;
            }
            left = make_int((int)result);
        }
    }

    return left;
}

static Value parse_factor() {
    Value left = parse_power();

    while (current_token.type == TOK_STAR || current_token.type == TOK_SLASH ||
           current_token.type == TOK_PERCENT || current_token.type == TOK_FLOORDIV) {
        int op = current_token.type;
        advance();
        Value right = parse_power();

        if (op == TOK_STAR) {
            if (left.type == VAL_FLOAT || right.type == VAL_FLOAT)
                left = make_checked_float((left.type == VAL_FLOAT ? left.as.f : left.as.i) *
                                          (right.type == VAL_FLOAT ? right.as.f : right.as.i));
            else
                left = make_checked_int((long long)left.as.i * right.as.i);
        } else if (op == TOK_SLASH) {
            float divisor = (right.type == VAL_FLOAT ? right.as.f : right.as.i);
            if (divisor == 0.0f) {
                fprintf(stderr, "Division by zero on line %d\n", current_token.line);
                exit(1);
            }
            left = make_checked_float((left.type == VAL_FLOAT ? left.as.f : left.as.i) / divisor);
        } else if (op == TOK_PERCENT) {
            if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
                fprintf(stderr, "Modulo not supported on floats on line %d\n", current_token.line);
                exit(1);
            }
            if (right.as.i == 0) {
                fprintf(stderr, "Modulo by zero on line %d\n", current_token.line);
                exit(1);
            }
            left = make_checked_int(left.as.i % right.as.i);
        } else if (op == TOK_FLOORDIV) {
            if (right.as.i == 0) {
                fprintf(stderr, "Floor division by zero on line %d\n", current_token.line);
                exit(1);
            }
            if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
                float lhs = (left.type == VAL_FLOAT ? left.as.f : left.as.i);
                float rhs = (right.type == VAL_FLOAT ? right.as.f : right.as.i);
                left = make_checked_float(floorf(lhs / rhs));
            } else {
                left = make_checked_int(left.as.i / right.as.i);
            }
        }
    }

    return left;
}

static Value parse_term() {
    Value left = parse_factor();

    while (current_token.type == TOK_PLUS || current_token.type == TOK_MINUS) {
        int op = current_token.type;
        advance();
        Value right = parse_factor();

        if (op == TOK_PLUS) {
            // --- 1) byte‐string concat ---
            if (left.type == VAL_BYTES && right.type == VAL_BYTES) {
                size_t L = left.as.b.len;
                size_t R = right.as.b.len;
                unsigned char *buf = malloc(L + R);
                memcpy(buf,         left.as.b.data, L);
                memcpy(buf + L,     right.as.b.data, R);
                Value v = make_bytes(buf, L + R);
                free(buf);
                left = v;
                continue;
            }
            // --- 2) UTF-8 string concat ---
            if (left.type == VAL_STRING && right.type == VAL_STRING) {
                size_t A = strlen(left.as.s);
                size_t B = strlen(right.as.s);
                char *buf = malloc(A + B + 1);
                memcpy(buf,            left.as.s, A);
                memcpy(buf + A,        right.as.s, B + 1); // copy trailing NUL
                Value v = make_string(buf);
                free(buf);
                left = v;
                continue;
            }
            // --- specifically check mixed-type unsupported cases ---
            if ((left.type == VAL_STRING || right.type == VAL_STRING) ||
                (left.type == VAL_BYTES || right.type == VAL_BYTES) ||
                (left.type == VAL_LIST || right.type == VAL_LIST)) {
                fprintf(stderr, "Unsupported '+' between types %s and %s on line %d\n",
                        value_type_to_string(left.type), value_type_to_string(right.type), current_token.line);
                exit(1);
            }
            // --- fall back to numeric/fallback cases ---
            if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
                float l = (left.type==VAL_FLOAT?left.as.f:left.as.i);
                float r = (right.type==VAL_FLOAT?right.as.f:right.as.i);
                left = make_checked_float(l + r);
            } else if (left.type == VAL_INT && right.type == VAL_INT) {
                left = make_checked_int((long long)left.as.i + right.as.i);
            } else {
                fprintf(stderr, "Unsupported '+' between types %s and %s on line %d\n",
                        value_type_to_string(left.type), value_type_to_string(right.type), current_token.line);
                exit(1);
            }
        } else {
            if (left.type == VAL_FLOAT || right.type == VAL_FLOAT)
                left = make_checked_float((left.type == VAL_FLOAT ? left.as.f : left.as.i) -
                                          (right.type == VAL_FLOAT ? right.as.f : right.as.i));
            else
                left = make_checked_int((long long)left.as.i - right.as.i);
        }
    }

    return left;
}

static void expect_argc(const char *method, int argc, int min, int max, int line) {
    if (argc < min || argc > max) {
        if (min == max)
            fprintf(stderr, "%s() takes %d argument(s), got %d on line %d\n", method, min, argc, line);
        else
            fprintf(stderr, "%s() takes %d to %d arguments, got %d on line %d\n", method, min, max, argc, line);
        exit(1);
    }
}

static int expect_int_arg(const char *method, Value v, int line) {
    if (v.type != VAL_INT) {
        fprintf(stderr, "%s() index must be int on line %d\n", method, line);
        exit(1);
    }
    return v.as.i;
}

static Value call_method(Value target, const char *name, Value *args, int argc, int line) {
    if (target.type != VAL_LIST) {
        fprintf(stderr, "Unknown method '%s' for type %s on line %d\n",
                name, value_type_to_string(target.type), line);
        exit(1);
    }
    List *lst = target.as.list;

    if (strcmp(name, "append") == 0) {
        expect_argc(name, argc, 1, 1, line);
        list_append(lst, args[0]);
    } else if (strcmp(name, "remove") == 0) {
        expect_argc(name, argc, 1, 1, line);
        list_remove(lst, args[0]);
    } else if (strcmp(name, "insert") == 0) {
        expect_argc(name, argc, 2, 2, line);
        list_insert(lst, expect_int_arg(name, args[0], line), args[1]);
    } else if (strcmp(name, "pop") == 0) {
        expect_argc(name, argc, 0, 1, line);
        return list_pop(lst, argc ? expect_int_arg(name, args[0], line) : -1);
    } else if (strcmp(name, "clear") == 0) {
        expect_argc(name, argc, 0, 0, line);
        list_clear(lst);
    } else if (strcmp(name, "sort") == 0) {
        expect_argc(name, argc, 0, 0, line);
        list_sort(lst);
    } else if (strcmp(name, "copy") == 0) {
        expect_argc(name, argc, 0, 0, line);
        return list_copy(lst);
    } else {
        fprintf(stderr, "Unknown list method '%s' on line %d\n", name, line);
        exit(1);
    }
    return make_nil();
}

#define MAX_ARGS 8

static Value parse_postfix(Value left) {
    // handles chained indexing, slicing and method calls: left[...][a:b].method(...)
    while (current_token.type == TOK_LBRACKET || current_token.type == TOK_DOT) {
        if (current_token.type == TOK_DOT) {
            advance();  // consume '.'
            if (current_token.type != TOK_IDENTIFIER) {
                fprintf(stderr, "Expected method name after '.' on line %d\n", current_token.line);
                exit(1);
            }
            char name[MAX_TOK_LEN];
            strcpy(name, current_token.text);
            int line = current_token.line;
            advance();  // consume method name

            if (current_token.type != TOK_LPAREN) {
                fprintf(stderr, "Expected '(' after %s on line %d\n", name, line);
                exit(1);
            }
            advance();  // consume '('

            Value args[MAX_ARGS];
            int argc = 0;
            if (current_token.type != TOK_RPAREN) {
                do {
                    if (argc == MAX_ARGS) {
                        fprintf(stderr, "Too many arguments to %s() on line %d\n", name, line);
                        exit(1);
                    }
                    args[argc++] = parse_expression();
                    if (current_token.type != TOK_COMMA) break;
                    advance();  // consume ','
                } while (1);
            }
            if (current_token.type != TOK_RPAREN) {
                fprintf(stderr, "Expected ')' after %s arguments on line %d\n", name, line);
                exit(1);
            }
            advance();  // consume ')'

            left = call_method(left, name, args, argc, line);
            continue;
        }

        // 1) ensure we're indexing/slicing a list
        if (left.type != VAL_LIST) {
            fprintf(stderr, "Indexing only supported on lists on line %d\n",
                    current_token.line);
            exit(1);
        }

        advance();  // consume '['
        // slice bounds default to the whole list: [:b], [a:], [:]
        Value first = make_int(0);
        int is_slice = 0;
        if (current_token.type != TOK_COLON) first = parse_expression();

        if (current_token.type == TOK_COLON) {
            is_slice = 1;
            advance();  // consume ':'
            Value second = make_int(left.as.list->count);
            if (current_token.type != TOK_RBRACKET) second = parse_expression();

            if (first.type != VAL_INT || second.type != VAL_INT) {
                fprintf(stderr, "Slice bounds must be integers on line %d\n",
                        current_token.line);
                exit(1);
            }
            if (current_token.type != TOK_RBRACKET) {
                fprintf(stderr, "Expected ']' after slice on line %d\n",
                        current_token.line);
                exit(1);
            }
            advance();  // consume ']'

            left = list_slice(left.as.list, first.as.i, second.as.i);
        }

        if (!is_slice) {
            // simple index: [i]
            if (first.type != VAL_INT) {
                fprintf(stderr, "List index must be an integer on line %d\n",
                        current_token.line);
                exit(1);
            }
            if (current_token.type != TOK_RBRACKET) {
                fprintf(stderr, "Expected ']' after list index on line %d\n",
                        current_token.line);
                exit(1);
            }
            advance();  // consume ']'

            left = list_get(left.as.list, first.as.i);
        }
    }

    return left;
}

static Value parse_shifts() {
    Value left = parse_term();

    while (current_token.type == TOK_SHL || current_token.type == TOK_SHR) {
        int op = current_token.type;
        advance();
        Value right = parse_term();

        if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
            fprintf(stderr, "Bitwise shift not supported on floats on line %d\n", current_token.line);
            exit(1);
        }
        if (right.as.i < 0 || right.as.i > 31) {
            fprintf(stderr, "Shift count must be between 0 and 31 on line %d\n", current_token.line);
            exit(1);
        }

        if (op == TOK_SHL) {
            left = make_checked_int((long long)left.as.i << right.as.i);
        } else if (op == TOK_SHR) {
            left = make_checked_int((long long)left.as.i >> right.as.i);
        }
    }

    return left;
}

static Value parse_bitwise() {
    Value left = parse_shifts();

    while (current_token.type == TOK_AMPERSAND || current_token.type == TOK_PIPE || current_token.type == TOK_CARET) {
        int op = current_token.type;
        advance();
        Value right = parse_shifts();

        if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
            fprintf(stderr, "Bitwise operations not supported on floats on line %d\n", current_token.line);
            exit(1);
        }

        if (op == TOK_AMPERSAND) {
            left = make_checked_int((long long)left.as.i & right.as.i);
        } else if (op == TOK_PIPE) {
            left = make_checked_int((long long)left.as.i | right.as.i);
        } else if (op == TOK_CARET) {
            left = make_checked_int((long long)left.as.i ^ right.as.i);
        }
    }

    return left;
}

// Evaluates `left op right` for == != < > <= >=.
static int compare_values(int op, Value left, Value right) {
    if (op == TOK_EQEQ) return values_equal(left, right);
    if (op == TOK_NEQ)  return !values_equal(left, right);

    int c;
    if (is_number(left) && is_number(right)) {
        if (left.type == VAL_FLOAT || right.type == VAL_FLOAT) {
            float l = as_float(left), r = as_float(right);
            switch (op) {
                case TOK_LT: return l < r;
                case TOK_GT: return l > r;
                case TOK_LE: return l < r || FLOAT_EQ(l, r);
                default:     return l > r || FLOAT_EQ(l, r);  // TOK_GE
            }
        }
        c = (left.as.i > right.as.i) - (left.as.i < right.as.i);
    } else if (left.type == VAL_STRING && right.type == VAL_STRING) {
        c = strcmp(left.as.s, right.as.s);
    } else if (left.type == VAL_BYTES && right.type == VAL_BYTES) {
        size_t n = left.as.b.len < right.as.b.len ? left.as.b.len : right.as.b.len;
        c = memcmp(left.as.b.data, right.as.b.data, n);
        if (c == 0) c = (left.as.b.len > right.as.b.len) - (left.as.b.len < right.as.b.len);
    } else {
        fprintf(stderr, "Cannot order %s and %s on line %d\n",
                value_type_to_string(left.type), value_type_to_string(right.type), current_token.line);
        exit(1);
    }

    switch (op) {
        case TOK_LT: return c < 0;
        case TOK_GT: return c > 0;
        case TOK_LE: return c <= 0;
        default:     return c >= 0;  // TOK_GE
    }
}

static Value parse_comparison() {
    Value left = parse_bitwise();

    if (current_token.type == TOK_EQEQ || current_token.type == TOK_LT ||
        current_token.type == TOK_GT || current_token.type == TOK_NEQ ||
        current_token.type == TOK_LE || current_token.type == TOK_GE) {

        while (current_token.type == TOK_EQEQ || current_token.type == TOK_LT ||
               current_token.type == TOK_GT || current_token.type == TOK_NEQ ||
               current_token.type == TOK_LE || current_token.type == TOK_GE) {

            int op = current_token.type;
            advance();
            Value right = parse_bitwise();

            if (!compare_values(op, left, right)) return make_bool(0);

            left = right;
        }

        return make_bool(1);
    }

    return left;
}

static Value parse_logical() {
    Value left = parse_comparison();

    while (strcmp(current_token.text, "and") == 0 || strcmp(current_token.text, "or") == 0) {
        int is_and = strcmp(current_token.text, "and") == 0;
        advance();
        Value right = parse_comparison();

        int lval = is_truthy(left);
        int rval = is_truthy(right);
        left = make_bool(is_and ? (lval && rval) : (lval || rval));
    }

    return left;
}

static Value parse_containment() {
    Value left = parse_logical();

    while (current_token.type == TOK_IN || current_token.type == TOK_NOTIN) {
        int is_not = (current_token.type == TOK_NOTIN);
        advance();
        Value container = parse_logical();

        int result = 0;

        // Basic containment check logic for string and list
        if (container.type == VAL_STRING && left.type == VAL_STRING) {
            result = strstr(container.as.s, left.as.s) != NULL;
        } else if (container.type == VAL_LIST) {
            for (int i = 0; i < container.as.list->count; ++i) {
                if (values_equal(left, container.as.list->items[i])) {
                    result = 1;
                    break;
                }
            }
        } else if (container.type == VAL_BYTES && left.type == VAL_BYTES) {
            // byte‐string containment
            result = sabf_memmem(
                         container.as.b.data, container.as.b.len,
                         left.as.b.data,      left.as.b.len
                     ) != NULL;
        } else {
            fprintf(stderr, "Unsupported containment operation on line %d\n", current_token.line);
            exit(1);
        }

        // Change from make_checked_int to make_bool
        left = make_bool(is_not ? !result : result);
    }

    return left;
}

static Value parse_expression() {
    return parse_containment();
}

void interpret(const char *source) {
    set_source((char *)source);
    advance();
    while (current_token.type != TOK_EOF) {
        if (current_token.type == TOK_NEWLINE) {
            advance();
            continue;
        }
        if (current_token.type == TOK_PRINT) {
          advance();
          if (current_token.type != TOK_LPAREN) {
            fprintf(stderr, "Expected '(' on line %d\n", current_token.line);
            exit(1);
          }
          advance();
          Value val = parse_expression();
          if (current_token.type != TOK_RPAREN) {
            fprintf(stderr, "Expected ')' on line %d\n", current_token.line);
            exit(1);
          }
          advance();
          print_value(val);
        } else if (current_token.type == TOK_LEN) {
          advance();
          if (current_token.type != TOK_LPAREN) {
            fprintf(stderr, "Expected '(' after len on line %d\n",
                    current_token.line);
            exit(1);
          }
          advance();
          Value val = parse_expression();
          if (current_token.type != TOK_RPAREN) {
            fprintf(stderr, "Expected ')' after len argument on line %d\n",
                    current_token.line);
            exit(1);
          }
          advance();

          // Return length based on type
          if (val.type == VAL_STRING) {
            print_value(make_int(strlen(val.as.s)));
          } else if (val.type == VAL_LIST) {
            print_value(make_int(val.as.list->count));
          } else if (val.type == VAL_BYTES) {
            print_value(make_int((int)val.as.b.len));
          } else {
            fprintf(stderr,
                    "len() only supports strings, bytes and lists on line %d\n",
                    current_token.line);
            exit(1);
          }
        } else if (current_token.type == TOK_IDENTIFIER) {
          // capture the variable name
          char var_name[64];
          strncpy(var_name, current_token.text, sizeof(var_name) - 1);
          var_name[sizeof(var_name) - 1] = '\0';
          advance(); // consume identifier

          // case: method call as a statement:  lst.append(item)
          if (current_token.type == TOK_DOT) {
            parse_postfix(get_var(var_name));
            if (current_token.type == TOK_NEWLINE)
              advance();
            continue;
          }

          if (current_token.type == TOK_LBRACKET) {
            Value list_val = get_var(var_name);
            if (list_val.type != VAL_LIST) {
              fprintf(stderr, "Indexing only supported on lists on line %d\n",
                      current_token.line);
              exit(1);
            }
            advance(); // Consume '['
            Value index_val = parse_expression();
            if (index_val.type != VAL_INT) {
              fprintf(stderr, "List index must be an integer on line %d\n",
                      current_token.line);
              exit(1);
            }
            if (current_token.type != TOK_RBRACKET) {
              fprintf(stderr, "Expected ']' after list index on line %d\n",
                      current_token.line);
              exit(1);
            }
            advance(); // Consume ']'

            if (current_token.type != TOK_ASSIGN) {
              fprintf(stderr, "Expected '=' after list indexing on line %d\n",
                      current_token.line);
              exit(1);
            }
            advance(); // Consume '='

            Value new_val = parse_expression();
            list_set(list_val.as.list, index_val.as.i, new_val);
            continue;
          }

          // normal assignment case:  x = expr
          if (current_token.type == TOK_ASSIGN) {
            advance(); // consume '='
            Value val = parse_expression();
            set_var(var_name, val);
            // swallow optional newline
            if (current_token.type == TOK_NEWLINE)
              advance();
            continue;
          }

          fprintf(stderr, "Expected '.' or '=' after identifier on line %d\n",
                  current_token.line);
          exit(1);
        } else {
          if (strlen(current_token.text) == 0)
            fprintf(stderr, "Unexpected token of type %d on line %d\n",
                    current_token.type, current_token.line);
          else
            fprintf(stderr, "Unexpected token: %s on line %d\n",
                    current_token.text, current_token.line);
          exit(1);
        }
    }
}
