#ifndef SABF_LANG_H
#define SABF_LANG_H

typedef enum { VAL_INT, VAL_FLOAT, VAL_STRING, VAL_NIL } ValueType;

typedef struct {
    ValueType type;
    union {
        int i;
        double f;
        char *s;
    } as;
} Value;

Value make_int(int i);
Value make_float(double f);
Value make_string(const char *s);
Value make_nil();
void print_value(Value v);

#endif // SABF_LANG_H
