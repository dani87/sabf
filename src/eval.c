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
        fprintf(stderr, "len() only supports strings and lists on line %d\n", current_token.line);
        exit(1);
    }

    // ... rest of your existing parse_primary() code ...
    if (strcmp(current_token.text, "not") == 0) {
        advance();
        Value val = parse_primary();  // Correctly call parse_primary for the next value

        // Convert to a boolean
        int boolean = (val.type == VAL_FLOAT) ? (val.as.f != 0.0f) : (val.as.i != 0);
        return make_bool(!boolean);
    }

    if (current_token.type == TOK_PLUS || current_token.type == TOK_MINUS || current_token.type == TOK_BITNOT) {
        int unary_op = current_token.type;
        advance();
        Value val = parse_primary();
        if (unary_op == TOK_MINUS) {
            if (val.type == VAL_FLOAT) return make_checked_float(-val.as.f);
            return make_checked_int(-val.as.i);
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
        Value val = make_string(current_token.text);
        advance();
        return val;
    }

    if (current_token.type == TOK_BYTES) {
        Value val = make_bytes(current_token.bytes, current_token.byte_len);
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
        } else {
            long long result = 1;
            for (int i = 0; i < right.as.i; ++i) {
                result *= left.as.i;
            }
            left = make_checked_int(result);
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

static Value parse_postfix(Value left) {
    // handles repeated indexing/slicing: left = left[...][...]
    while (current_token.type == TOK_LBRACKET) {
        // 1) ensure we’re indexing/slicing a list
        if (left.type != VAL_LIST) {
            fprintf(stderr, "Indexing only supported on lists on line %d\n",
                    current_token.line);
            exit(1);
        }

        advance();  // consume '['
        Value first = parse_expression();

        if (current_token.type == TOK_COLON) {
            // slice: [start:end]
            advance();  // consume ':'
            Value second = parse_expression();

            if (current_token.type != TOK_RBRACKET) {
                fprintf(stderr, "Expected ']' after slice on line %d\n",
                        current_token.line);
                exit(1);
            }
            advance();  // consume ']'

            left = list_slice(left.as.list, first.as.i, second.as.i);

        } else {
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

            int cmp_result = 0;
            float l = (left.type == VAL_FLOAT ? left.as.f : left.as.i);
            float r = (right.type == VAL_FLOAT ? right.as.f : right.as.i);

            switch (op) {
                case TOK_EQEQ: cmp_result = FLOAT_EQ(l, r); break;
                case TOK_NEQ:  cmp_result = !FLOAT_EQ(l, r); break;
                case TOK_LT:   cmp_result = l <  r; break;
                case TOK_GT:   cmp_result = l >  r; break;
                case TOK_LE:   cmp_result = l < r || FLOAT_EQ(l, r); break;
                case TOK_GE:   cmp_result = l > r || FLOAT_EQ(l, r); break;
            }

            if (!cmp_result) return make_bool(0);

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

        int lval = (left.type == VAL_FLOAT) ? (left.as.f != 0.0f) : (left.as.i != 0);
        int rval = (right.type == VAL_FLOAT) ? (right.as.f != 0.0f) : (right.as.i != 0);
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
                if (container.as.list->items[i].type == left.type) {
                    if (left.type == VAL_FLOAT) {
                        if (FLOAT_EQ(left.as.f, container.as.list->items[i].as.f)) {
                            result = 1;
                            break;
                        }
                    } else if (left.type == VAL_INT) {
                        if (left.as.i == container.as.list->items[i].as.i) {
                            result = 1;
                            break;
                        }
                    } else if (left.type == VAL_STRING) {
                        if (strcmp(left.as.s, container.as.list->items[i].as.s) == 0) {
                            result = 1;
                            break;
                        }
                    }
                }
            }
        } else if (container.type == VAL_BYTES && left.type == VAL_BYTES) {
            // byte‐string containment
            result = memmem(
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

void handle_append() {
    // we expect the identifier to be the list variable from context
    Value list_value = get_var(current_token.text);
    if (list_value.type != VAL_LIST) {
        fprintf(stderr, "'append' called on non-list type on line %d\n", current_token.line);
        exit(1);
    }

    advance();  // Move past identifier

    if (strcmp(current_token.text, "append") != 0) {
        fprintf(stderr, "Expected 'append' after list identifier on line %d\n", current_token.line);
        exit(1);
    }

    advance();  // Move past 'append'

    if (current_token.type != TOK_LPAREN) {
        fprintf(stderr, "Expected '(' after 'append' on line %d\n", current_token.line);
        exit(1);
    }

    advance();  // Consume '('

    // Evaluate the expression for the item
    Value item_to_append = parse_expression();

    if (current_token.type != TOK_RPAREN) {
        fprintf(stderr, "Expected ')' after append argument on line %d\n", current_token.line);
        exit(1);
    }
    advance();  // Consume ')'

    // Call list_append using the list from the variable and the evaluated item
    list_append(list_value.as.list, item_to_append);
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
          } else {
            fprintf(stderr,
                    "len() only supports strings and lists on line %d\n",
                    current_token.line);
            exit(1);
          }
        } else if (current_token.type == TOK_IDENTIFIER) {
          // capture the variable name
          char var_name[64];
          strncpy(var_name, current_token.text, sizeof(var_name) - 1);
          var_name[sizeof(var_name) - 1] = '\0';
          advance(); // consume identifier

          // case: method call on a list:  lst.append(item)
          if (current_token.type == TOK_DOT) {
            advance(); // consume '.'
            if (current_token.type == TOK_IDENTIFIER &&
                strcmp(current_token.text, "append") == 0) {
              advance(); // consume 'append'
              if (current_token.type != TOK_LPAREN) {
                fprintf(stderr, "Expected '(' after append on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume '('

              // parse the single argument expression
              Value item = parse_expression();

              if (current_token.type != TOK_RPAREN) {
                fprintf(stderr,
                        "Expected ')' after append argument on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume ')'

              // perform the append
              Value list_val = get_var(var_name);
              if (list_val.type != VAL_LIST) {
                fprintf(stderr, "append called on non-list on line %d\n",
                        current_token.line);
                exit(1);
              }
              list_append(list_val.as.list, item);

              // optionally consume a trailing newline before next statement
              if (current_token.type == TOK_NEWLINE)
                advance();
              continue; // go back to top of interpret loop
            } else if (strcmp(current_token.text, "remove") == 0) {
              advance(); // consume 'remove'
              if (current_token.type != TOK_LPAREN) {
                fprintf(stderr, "Expected '(' after remove on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume '('

              // parse the argument to remove()
              Value item = parse_expression();

              if (current_token.type != TOK_RPAREN) {
                fprintf(stderr,
                        "Expected ')' after remove argument on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume ')'

              // lookup & remove
              Value list_val = get_var(var_name);
              if (list_val.type != VAL_LIST) {
                fprintf(stderr, "remove called on non-list on line %d\n",
                        current_token.line);
                exit(1);
              }
              list_remove(list_val.as.list, item);

              // consume optional newline, then loop
              if (current_token.type == TOK_NEWLINE)
                advance();
              continue;
            }  else if (strcmp(current_token.text, "insert") == 0) {
              advance(); // consume 'insert'
              if (current_token.type != TOK_LPAREN) {
                fprintf(stderr, "Expected '(' after insert on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume '('

              // parse index
              Value idx = parse_expression();
              if (idx.type != VAL_INT) {
                fprintf(stderr, "insert index must be int on line %d\n",
                        current_token.line);
                exit(1);
              }

              if (current_token.type != TOK_COMMA) {
                fprintf(stderr, "Expected ',' after insert index on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume ','

              // parse item
              Value item = parse_expression();

              if (current_token.type != TOK_RPAREN) {
                fprintf(stderr, "Expected ')' after insert args on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume ')'

              // call insert
              Value list_val = get_var(var_name);
              if (list_val.type != VAL_LIST) {
                fprintf(stderr, "insert called on non-list on line %d\n",
                        current_token.line);
                exit(1);
              }
              list_insert(list_val.as.list, idx.as.i, item);

              if (current_token.type == TOK_NEWLINE)
                advance();
              continue;
            } else if (strcmp(current_token.text, "pop") == 0) {
              advance(); // consume 'pop'
              if (current_token.type != TOK_LPAREN) {
                fprintf(stderr, "Expected '(' after pop on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume '('

              int index = -1;
              // if not immediately ')', parse index
              if (current_token.type != TOK_RPAREN) {
                Value idxv = parse_expression();
                if (idxv.type != VAL_INT) {
                  fprintf(stderr, "pop index must be int on line %d\n",
                          current_token.line);
                  exit(1);
                }
                index = idxv.as.i;
              }

              if (current_token.type != TOK_RPAREN) {
                fprintf(stderr, "Expected ')' after pop on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume ')'

              // call pop
              Value lv = get_var(var_name);
              if (lv.type != VAL_LIST) {
                fprintf(stderr, "pop called on non-list on line %d\n",
                        current_token.line);
                exit(1);
              }
              list_pop(lv.as.list, index);

              if (current_token.type == TOK_NEWLINE)
                advance();
              continue;
            } else if (strcmp(current_token.text, "clear") == 0) {
              advance(); // consume 'clear'

              if (current_token.type != TOK_LPAREN) {
                fprintf(stderr, "Expected '(' after clear on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume '('

              if (current_token.type != TOK_RPAREN) {
                fprintf(stderr, "Expected ')' after clear on line %d\n",
                        current_token.line);
                exit(1);
              }
              advance(); // consume ')'

              // lookup the list variable
              Value lv = get_var(var_name);
              if (lv.type != VAL_LIST) {
                fprintf(stderr, "clear called on non-list on line %d\n",
                        current_token.line);
                exit(1);
              }

              list_clear(lv.as.list);

              // consume optional newline and loop
              if (current_token.type == TOK_NEWLINE)
                advance();
              continue;
            } else {
              fprintf(stderr, "Unexpected method '%s' on line %d\n",
                      current_token.text, current_token.line);
              exit(1);
            }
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
