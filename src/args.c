// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The args namespace: command-line parsing in the style of Python's argparse.
//
//   a = args.parse("Deploy the app.", [
//       args.positional("hosts", many=true, help="where to deploy"),
//       args.option("port", "-p", default=22, help="SSH port"),
//       args.flag("verbose", "-v"),
//   ])
//
// args.positional / option / flag return a spec (a dict); args.parse reads sys.args (or argv=)
// and returns a namespace with one member per spec. Option values are typed by the default: a
// number default takes a number literal, units included (--timeout 90s). --help prints the help and
// exits 0; a bad command line prints the usage and the problem to stderr and exits 2.

#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "lang.h"

#define SPECS_MAX 100
#define NAME_MAX_LEN 64

static Value str(SabfState *S, const char *s) {
    return make_string(S, s, strlen(s));
}

// d[name], or VAL_UNDEF; no allocation
static Value field(Value dict, const char *name) {
    ObjDict *d = AS_DICT(dict);
    for (int i = 0; i < d->used; ++i) {
        Value k = d->entries[i].key;
        if (k.type == VAL_STRING && strcmp(AS_STRING(k)->chars, name) == 0) return d->entries[i].value;
    }
    Value undef;
    undef.type = VAL_UNDEF;
    return undef;
}

// Sets spec[key] = value; the spec (on top of the stack) and value must be rooted
static void set_field(SabfState *S, const char *key, Value value, int line) {
    push(S, value);
    push(S, str(S, key));
    dict_set(S, AS_DICT(S->stack[S->sp - 3]), S->stack[S->sp - 1], S->stack[S->sp - 2], line);
    pop(S, 2);
}

static bool is_identifier(const char *s) {
    if (!(*s == '_' || (*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z'))) return false;
    for (; *s; ++s)
        if (!(*s == '_' || (*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9')))
            return false;
    return true;
}

static void check_name(SabfState *S, const char *fname, Value v, int line) {
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() name must be a string, not %s", fname, value_type_to_string(v.type));
    const char *name = AS_STRING(v)->chars;
    if (!is_identifier(name) || AS_STRING(v)->len > NAME_MAX_LEN || strlen(name) != AS_STRING(v)->len)
        sabf_raise(S, ERR_VALUE, line, "%s() name must be a name like \"dry_run\" (it becomes --dry-run and a.dry_run), "
                                       "not \"%.80s\"", fname, name);
    if (strcmp(name, "help") == 0)
        sabf_raise(S, ERR_VALUE, line, "%s(): --help is built in", fname);
}

static void check_short(SabfState *S, const char *fname, Value v, int line) {
    if (v.type == VAL_UNDEF || v.type == VAL_NIL) return;
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() short name must be a string like \"-p\", not %s", fname,
                   value_type_to_string(v.type));
    const char *s = AS_STRING(v)->chars;
    bool ok = AS_STRING(v)->len == 2 && s[0] == '-' &&
              ((s[1] >= 'a' && s[1] <= 'z') || (s[1] >= 'A' && s[1] <= 'Z'));
    if (!ok) sabf_raise(S, ERR_VALUE, line, "%s() short name must be a dash and a letter, like \"-p\", not \"%.20s\"",
                        fname, s);
    if (s[1] == 'h') sabf_raise(S, ERR_VALUE, line, "%s(): -h is built in (it shows the help)", fname);
}

static bool flag_value(SabfState *S, const char *fname, const char *what, Value v, int line) {
    if (v.type == VAL_UNDEF || v.type == VAL_NIL) return false;
    if (v.type != VAL_BOOL) sabf_raise(S, ERR_TYPE, line, "%s() %s must be true or false, not %s", fname, what,
                                       value_type_to_string(v.type));
    return v.as.i != 0;
}

static void check_help(SabfState *S, const char *fname, Value v, int line) {
    if (v.type != VAL_UNDEF && v.type != VAL_NIL && v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() help must be a string, not %s", fname, value_type_to_string(v.type));
}

static bool typed_value(Value v) {
    return v.type == VAL_STRING || v.type == VAL_INT || v.type == VAL_FLOAT;
}

// The default of a positional or option: nil, a string, int or float, or for many=true a list of them
static void check_default(SabfState *S, const char *fname, Value def, bool many, int line) {
    if (def.type == VAL_UNDEF || def.type == VAL_NIL) return;
    if (def.type == VAL_BOOL) sabf_raise(S, ERR_TYPE, line, "%s(): for true/false, use args.flag()", fname);
    if (many) {
        if (def.type != VAL_LIST)
            sabf_raise(S, ERR_TYPE, line, "%s() default must be a list with many=true, not %s", fname,
                       value_type_to_string(def.type));
        ObjList *l = AS_LIST(def);
        for (int i = 0; i < l->count; ++i)
            if (!typed_value(l->items[i]) || l->items[i].type != l->items[0].type)
                sabf_raise(S, ERR_TYPE, line, "%s() default must hold strings, ints or floats, all of one type", fname);
    } else if (!typed_value(def)) {
        sabf_raise(S, ERR_TYPE, line, "%s() default must be a string, int or float, not %s", fname,
                   value_type_to_string(def.type));
    }
}

// Common start of the three spec builders: args[0] is the name, args[1] (option, flag) may be the
// short name; keyword values follow at args[argc + k].
static Value new_spec(SabfState *S, const char *kind, Value name, int line) {
    push(S, new_dict(S));
    set_field(S, "kind", str(S, kind), line);
    set_field(S, "name", name, line);
    return S->stack[S->sp - 1];
}

static void set_if_given(SabfState *S, const char *key, Value v, int line) {
    if (v.type != VAL_UNDEF && v.type != VAL_NIL) set_field(S, key, v, line);
}

// args.positional(name, help=nil, many=false, default=<required>)
static Value args_positional(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "args.positional", argc, 1, 1, line);
    Value help = args[1], many = args[2], def = args[3];
    check_name(S, "args.positional", args[0], line);
    check_help(S, "args.positional", help, line);
    bool is_many = flag_value(S, "args.positional", "many", many, line);
    check_default(S, "args.positional", def, is_many, line);
    new_spec(S, "positional", args[0], line);
    set_if_given(S, "help", help, line);
    set_field(S, "many", make_bool(is_many), line);
    if (def.type != VAL_UNDEF) set_field(S, "default", def, line);
    Value spec = S->stack[S->sp - 1];
    pop(S, 1);
    return spec;
}

// args.option(name, short=nil, default=nil, help=nil, many=false, required=false, choices=nil)
static Value args_option(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "args.option", argc, 1, 2, line);
    Value *kw = args + argc;
    Value short_name = kw[0], def = kw[1], help = kw[2], many = kw[3], required = kw[4], choices = kw[5];
    if (argc == 2) {
        if (short_name.type != VAL_UNDEF) sabf_raise(S, ERR_TYPE, line, "args.option() got the short name twice");
        short_name = args[1];
    }
    check_name(S, "args.option", args[0], line);
    check_short(S, "args.option", short_name, line);
    check_help(S, "args.option", help, line);
    bool is_many = flag_value(S, "args.option", "many", many, line);
    bool is_required = flag_value(S, "args.option", "required", required, line);
    check_default(S, "args.option", def, is_many, line);
    if (choices.type != VAL_UNDEF && choices.type != VAL_NIL) {
        if (choices.type != VAL_LIST || AS_LIST(choices)->count == 0)
            sabf_raise(S, ERR_TYPE, line, "args.option() choices must be a non-empty list");
        ObjList *l = AS_LIST(choices);
        for (int i = 0; i < l->count; ++i)
            if (!typed_value(l->items[i]))
                sabf_raise(S, ERR_TYPE, line, "args.option() choices must be strings or numbers");
        ObjList *defaults = def.type == VAL_LIST ? AS_LIST(def) : NULL;
        int n = defaults ? defaults->count : def.type == VAL_UNDEF || def.type == VAL_NIL ? 0 : 1;
        for (int d = 0; d < n; ++d) {
            Value v = defaults ? defaults->items[d] : def;
            bool found = false;
            for (int i = 0; i < l->count && !found; ++i) found = values_equal(S, l->items[i], v);
            if (!found) sabf_raise(S, ERR_VALUE, line, "args.option() default must be one of the choices");
        }
    }
    new_spec(S, "option", args[0], line);
    set_if_given(S, "short", short_name, line);
    set_if_given(S, "help", help, line);
    set_field(S, "many", make_bool(is_many), line);
    set_field(S, "required", make_bool(is_required), line);
    set_if_given(S, "choices", choices, line);
    if (def.type != VAL_UNDEF && def.type != VAL_NIL) set_field(S, "default", def, line);
    Value spec = S->stack[S->sp - 1];
    pop(S, 1);
    return spec;
}

// args.flag(name, short=nil, help=nil, default=false): --name sets it to true, --no-name to false
static Value args_flag(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "args.flag", argc, 1, 2, line);
    Value *kw = args + argc;
    Value short_name = kw[0], help = kw[1], def = kw[2];
    if (argc == 2) {
        if (short_name.type != VAL_UNDEF) sabf_raise(S, ERR_TYPE, line, "args.flag() got the short name twice");
        short_name = args[1];
    }
    check_name(S, "args.flag", args[0], line);
    check_short(S, "args.flag", short_name, line);
    check_help(S, "args.flag", help, line);
    bool on = flag_value(S, "args.flag", "default", def, line);
    new_spec(S, "flag", args[0], line);
    set_if_given(S, "short", short_name, line);
    set_if_given(S, "help", help, line);
    set_field(S, "default", make_bool(on), line);
    Value spec = S->stack[S->sp - 1];
    pop(S, 1);
    return spec;
}

// ---- parsing ----

typedef struct {
    char        kind;  // 'p'ositional, 'o'ption, 'f'lag
    const char *name;
    char        dashed[NAME_MAX_LEN + 3];  // --dry-run
    char        short_name;                // 'p' or 0
    const char *help;
    bool        many, required, has_default, seen;
    Value       def, choices;
    ValueType   type;  // what values become: VAL_STRING, VAL_INT or VAL_FLOAT
} Arg;

typedef struct {
    SabfState  *S;
    const char *prog;
    const char *description;
    Arg         arg[SPECS_MAX];
    int         count;
    int         results;  // stack index of the results list (one slot per arg)
    int         line;
} Parser;

static void append(SabfState *S, const char *s) {
    scratch_append(S, s, strlen(s));
}

static void metavar(SabfState *S, const Arg *a) {
    char upper[NAME_MAX_LEN + 1];
    size_t i = 0;
    for (; a->name[i]; ++i) upper[i] = (char)(a->name[i] >= 'a' && a->name[i] <= 'z' ? a->name[i] - 32 : a->name[i]);
    upper[i] = 0;
    append(S, upper);
}

// The usage line, without "usage: ", appended to the scratch buffer
static void usage(Parser *p) {
    SabfState *S = p->S;
    append(S, p->prog);
    append(S, " [-h]");
    for (int i = 0; i < p->count; ++i) {
        const Arg *a = &p->arg[i];
        if (a->kind == 'p') continue;
        append(S, a->required ? " " : " [");
        if (a->short_name) {
            char s[3] = {'-', a->short_name, 0};
            append(S, s);
        } else {
            append(S, a->dashed);
        }
        if (a->kind == 'o') {
            append(S, " ");
            metavar(S, a);
        }
        if (!a->required) append(S, "]");
        if (a->many) append(S, "...");
    }
    for (int i = 0; i < p->count; ++i) {
        const Arg *a = &p->arg[i];
        if (a->kind != 'p') continue;
        append(S, " ");
        if (a->has_default) append(S, "[");
        append(S, a->name);
        if (a->many && !a->has_default) {
            append(S, " [");
            append(S, a->name);
            append(S, " ...]");
        } else if (a->many) {
            append(S, " ...");
        }
        if (a->has_default) append(S, "]");
    }
}

static void SABF_NORETURN finish(SabfState *S, int code) {
    S->exit_code = code;
    S->exiting = true;
    sabf_rethrow(S);
}

static void SABF_NORETURN usage_error(Parser *p, const char *fmt, ...) SABF_PRINTF(2, 3);
static void SABF_NORETURN usage_error(Parser *p, const char *fmt, ...) {
    SabfState *S = p->S;
    scratch_reset(S);
    append(S, "usage: ");
    usage(p);
    char what[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(what, sizeof(what), fmt, ap);
    va_end(ap);
    snprintf(S->err_message, ERROR_MAX, "%.*s\n%s: error: %s", (int)(ERROR_MAX - 700 > S->scratch_len
                                                                         ? S->scratch_len : ERROR_MAX - 700),
             S->scratch, p->prog, what);
    S->err_text = make_nil();
    finish(S, 2);
}

static void left_column(Parser *p, const Arg *a) {
    SabfState *S = p->S;
    if (a->kind == 'p') {
        append(S, a->name);
        return;
    }
    if (a->short_name) {
        char s[5] = {'-', a->short_name, ',', ' ', 0};
        append(S, s);
    }
    append(S, a->dashed);
    if (a->kind == 'o') {
        append(S, " ");
        metavar(S, a);
    }
}

static void help_line(Parser *p, const Arg *a, int width) {
    SabfState *S = p->S;
    size_t start = S->scratch_len;
    append(S, "  ");
    if (a) left_column(p, a);
    else append(S, "-h, --help");
    size_t used = S->scratch_len - start;
    const char *help = a ? a->help : "show this help and exit";
    bool show_default = a && a->kind != 'f' && a->has_default && a->def.type != VAL_NIL &&
                        !(a->def.type == VAL_LIST && AS_LIST(a->def)->count == 0);
    if (!help && !show_default && !(a && a->choices.type == VAL_LIST)) {
        append(S, "\n");
        return;
    }
    if (used + 2 > (size_t)width + 4) {
        append(S, "\n");
        used = 0;
    }
    for (size_t i = used; i < (size_t)width + 4; ++i) append(S, " ");
    if (help) append(S, help);
    if (a && a->choices.type == VAL_LIST) {
        append(S, help ? " (one of: " : "(one of: ");
        ObjList *l = AS_LIST(a->choices);
        for (int i = 0; i < l->count; ++i) {
            if (i) append(S, ", ");
            format_value(S, l->items[i], false);
        }
        append(S, ")");
        help = "";
    }
    if (show_default) {
        append(S, help ? " (default: " : "(default: ");
        format_value(S, a->def, false);
        append(S, ")");
    }
    append(S, "\n");
}

static void SABF_NORETURN show_help(Parser *p) {
    SabfState *S = p->S;
    scratch_reset(S);
    append(S, "usage: ");
    usage(p);
    append(S, "\n");
    if (p->description) {
        append(S, "\n");
        append(S, p->description);
        append(S, "\n");
    }
    int width = 10;  // "-h, --help"
    bool any_positional = false;
    for (int i = 0; i < p->count; ++i) {
        size_t start = S->scratch_len;
        left_column(p, &p->arg[i]);
        int w = (int)(S->scratch_len - start);
        S->scratch_len = start;
        if (w > width && w <= 24) width = w;
        any_positional |= p->arg[i].kind == 'p';
    }
    if (any_positional) {
        append(S, "\narguments:\n");
        for (int i = 0; i < p->count; ++i)
            if (p->arg[i].kind == 'p') help_line(p, &p->arg[i], width);
    }
    append(S, "\noptions:\n");
    help_line(p, NULL, width);
    for (int i = 0; i < p->count; ++i)
        if (p->arg[i].kind != 'p') help_line(p, &p->arg[i], width);
    fwrite(S->scratch, 1, S->scratch_len, stdout);
    fflush(stdout);
    S->err_message[0] = 0;
    S->err_text = make_nil();
    finish(S, 0);
}

// The text of a command-line value as its argument's type
static Value convert(Parser *p, const Arg *a, Value text) {
    SabfState *S = p->S;
    Value v = text;
    const char *who = a->kind == 'p' ? a->name : a->dashed;
    if (a->type != VAL_STRING) {
        char err[ERROR_MAX];
        ObjString *s = AS_STRING(text);
        if (!parse_number_text(s->chars, s->len, &v, err, sizeof(err))) {
            if (!err[0]) sabf_raise(S, ERR_MEMORY, p->line, "Out of memory");
            usage_error(p, "%s: expected a number, not \"%.100s\"", who, s->chars);
        }
        if (a->type == VAL_INT && v.type == VAL_FLOAT) {
            // the range first: converting a float outside int64 (or nan) is undefined
            if (!(v.as.f > -9.2e18 && v.as.f < 9.2e18) || v.as.f != (double)(int64_t)v.as.f)
                usage_error(p, "%s: expected a whole number, not \"%.100s\"", who, s->chars);
            v = make_int((int64_t)v.as.f);
        } else if (a->type == VAL_FLOAT && v.type == VAL_INT) {
            v = make_float((double)v.as.i);
        }
    }
    if (a->choices.type == VAL_LIST) {
        ObjList *l = AS_LIST(a->choices);
        bool found = false;
        for (int i = 0; i < l->count && !found; ++i) found = values_equal(S, l->items[i], v);
        if (!found) {
            char list[300] = "";
            for (int i = 0; i < l->count; ++i) {
                scratch_reset(S);
                format_value(S, l->items[i], false);
                size_t used = strlen(list);
                snprintf(list + used, sizeof(list) - used, "%s%.*s", i ? ", " : "", (int)S->scratch_len, S->scratch);
            }
            usage_error(p, "%s: \"%.100s\" isn't one of: %s", who, AS_STRING(text)->chars, list);
        }
    }
    return v;
}

// Stores a value for arg i (appending when it takes many); v must be rooted or not need it
static void store(Parser *p, int i, Value v) {
    SabfState *S = p->S;
    Arg *a = &p->arg[i];
    ObjList *results = AS_LIST(S->stack[p->results]);
    if (a->many) {
        if (!a->seen) {  // the first value replaces the default
            push(S, v);
            results->items[i] = new_list(S, 0);
            pop(S, 1);
        }
        push(S, v);
        list_append(S, AS_LIST(results->items[i]), v);
        pop(S, 1);
    } else {
        results->items[i] = v;
    }
    a->seen = true;
}

static int find_long(Parser *p, const char *name, size_t len) {
    for (int i = 0; i < p->count; ++i)
        if (p->arg[i].kind != 'p' && strlen(p->arg[i].dashed) == len && memcmp(p->arg[i].dashed, name, len) == 0)
            return i;
    return -1;
}

static void read_spec(Parser *p, Value spec, int index) {
    SabfState *S = p->S;
    int line = p->line;
    if (spec.type != VAL_DICT || field(spec, "kind").type != VAL_STRING || field(spec, "name").type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "args.parse() needs a list of args.positional(), args.option() and args.flag(), "
                                      "but item %d is %s", index, value_type_to_string(spec.type));
    Arg *a = &p->arg[p->count];
    memset(a, 0, sizeof(*a));
    const char *kind = AS_STRING(field(spec, "kind"))->chars;
    a->kind = strcmp(kind, "positional") == 0 ? 'p' : strcmp(kind, "option") == 0 ? 'o' : 'f';
    a->name = AS_STRING(field(spec, "name"))->chars;
    if (!is_identifier(a->name) || strlen(a->name) > NAME_MAX_LEN)
        sabf_raise(S, ERR_VALUE, line, "args.parse(): item %d has a bad name", index);
    snprintf(a->dashed, sizeof(a->dashed), "--%s", a->name);
    for (char *c = a->dashed + 2; *c; ++c)
        if (*c == '_') *c = '-';
    Value v = field(spec, "short");
    if (v.type == VAL_STRING && AS_STRING(v)->len == 2) a->short_name = AS_STRING(v)->chars[1];
    v = field(spec, "help");
    if (v.type == VAL_STRING) a->help = AS_STRING(v)->chars;
    a->many = field(spec, "many").type == VAL_BOOL && field(spec, "many").as.i;
    a->required = field(spec, "required").type == VAL_BOOL && field(spec, "required").as.i;
    a->def = field(spec, "default");
    a->has_default = a->def.type != VAL_UNDEF;
    if (!a->has_default) a->def = make_nil();
    a->choices = field(spec, "choices");
    if (a->choices.type != VAL_LIST) a->choices = make_nil();
    // The type comes from the default (or its items, or the choices)
    Value sample = a->def.type == VAL_LIST ? (AS_LIST(a->def)->count ? AS_LIST(a->def)->items[0] : make_nil()) : a->def;
    if (sample.type == VAL_NIL && a->choices.type == VAL_LIST) sample = AS_LIST(a->choices)->items[0];
    a->type = sample.type == VAL_INT || sample.type == VAL_FLOAT ? sample.type : VAL_STRING;
    for (int i = 0; i < p->count; ++i) {
        if (strcmp(p->arg[i].name, a->name) == 0)
            sabf_raise(S, ERR_VALUE, line, "args.parse(): \"%s\" is given twice", a->name);
        if (a->short_name && p->arg[i].short_name == a->short_name)
            sabf_raise(S, ERR_VALUE, line, "args.parse(): -%c is given twice", a->short_name);
        if (a->kind == 'p' && a->many && p->arg[i].kind == 'p' && p->arg[i].many)
            sabf_raise(S, ERR_VALUE, line, "args.parse(): only one positional argument can take many values");
    }
    if (a->kind == 'f') {
        for (int i = 0; i < p->count; ++i)
            if (p->arg[i].kind != 'p' && strncmp(p->arg[i].dashed, "--no-", 5) == 0 &&
                strcmp(p->arg[i].dashed + 5, a->dashed + 2) == 0)
                sabf_raise(S, ERR_VALUE, line, "args.parse(): %s clashes with flag %s", p->arg[i].dashed, a->dashed);
    }
    p->count++;
}

// args.parse(description, specs, argv=nil): argv is sys.args unless given
// "-", "-5", "-.5" and "-5abc" are values; "--" and anything else starting with '-' is an option. A word after an
// option that takes a value must not look like one (as argparse: a forgotten value fails instead of eating the
// next option); --name=--x and -p-x pass such text
static bool looks_like_option(const char *s, size_t len) {
    return s[0] == '-' && len > 1 && !(s[1] >= '0' && s[1] <= '9') && s[1] != '.';
}

static Value args_parse(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "args.parse", argc, 2, 3, line);
    if (args[0].type != VAL_NIL && args[0].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "args.parse() description must be a string, not %s",
                   value_type_to_string(args[0].type));
    if (args[1].type != VAL_LIST)
        sabf_raise(S, ERR_TYPE, line, "args.parse() specs must be a list, not %s", value_type_to_string(args[1].type));
    Value argv = argc > 2 && args[2].type != VAL_NIL ? args[2] : S->args;
    if (argv.type != VAL_LIST)
        sabf_raise(S, ERR_TYPE, line, "args.parse() argv must be a list of strings, not %s",
                   value_type_to_string(argv.type));
    ObjList *specs = AS_LIST(args[1]);
    if (specs->count > SPECS_MAX) sabf_raise(S, ERR_VALUE, line, "args.parse() takes at most %d specs", SPECS_MAX);
    // Copy argv: nothing the script can reach changes while we work, but keep our own anyway
    push(S, iterable_to_list(S, argv, line));
    ObjList *words = AS_LIST(S->stack[S->sp - 1]);
    for (int i = 0; i < words->count; ++i)
        if (words->items[i].type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "args.parse() argv must hold strings, but item %d is %s", i,
                       value_type_to_string(words->items[i].type));

    Parser *p = sabf_realloc(S, NULL, 0, sizeof(Parser));  // too big for the C stack; freed below
    p->S = S;
    p->line = line;
    p->count = 0;
    p->description = args[0].type == VAL_STRING ? AS_STRING(args[0])->chars : NULL;
    const char *script = S->guard.script ? S->guard.script : "script";
    const char *slash = strrchr(script, '/');
    p->prog = slash ? slash + 1 : script;
    // From here, errors must free p: run the rest in a protected block of our own
    jmp_buf on_error, *outer = S->error_jmp;
    int sp = S->sp, depth = S->depth;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = sp;
        S->depth = depth;
        sabf_realloc(S, p, sizeof(Parser), 0);
        sabf_rethrow(S);
    }

    for (int i = 0; i < specs->count; ++i) read_spec(p, specs->items[i], i);

    // One result per arg, starting with its default (lists copied, so appends don't change the spec)
    Value results = new_list(S, p->count);
    p->results = S->sp;
    push(S, results);
    for (int i = 0; i < p->count; ++i) {
        Arg *a = &p->arg[i];
        Value v = a->def;
        if (a->kind == 'f') v = make_bool(a->has_default && a->def.type == VAL_BOOL && a->def.as.i);
        else if (a->many) v = v.type == VAL_LIST ? list_copy(S, AS_LIST(v)) : new_list(S, 0);
        AS_LIST(results)->items[i] = v;
        AS_LIST(results)->count = i + 1;
    }

    int positional_values = S->sp;  // the words that are positional arguments get pushed from here
    bool options_done = false;
    for (int w = 0; w < words->count; ++w) {
        Value word = words->items[w];
        const char *s = AS_STRING(word)->chars;
        size_t len = AS_STRING(word)->len;
        if (options_done || !looks_like_option(s, len)) {
            push(S, word);
            continue;
        }
        if (strcmp(s, "--") == 0) {
            options_done = true;
            continue;
        }
        if (strcmp(s, "--help") == 0 || strcmp(s, "-h") == 0) show_help(p);
        if (s[1] == '-') {  // --name, --name=value, --no-name
            const char *eq = strchr(s, '=');
            size_t name_len = eq ? (size_t)(eq - s) : len;
            int i = find_long(p, s, name_len);
            bool negated = false;
            if (i < 0 && name_len > 5 && strncmp(s, "--no-", 5) == 0) {
                char positive[NAME_MAX_LEN + 3];
                if (name_len - 3 < sizeof(positive)) {
                    snprintf(positive, sizeof(positive), "--%.*s", (int)(name_len - 5), s + 5);
                    i = find_long(p, positive, name_len - 3);
                    negated = i >= 0 && p->arg[i].kind == 'f';
                    if (!negated) i = -1;
                }
            }
            if (i < 0) usage_error(p, "unknown option %.*s", (int)(name_len > 100 ? 100 : name_len), s);
            Arg *a = &p->arg[i];
            if (a->kind == 'f') {
                if (eq) usage_error(p, "%s takes no value", a->dashed);
                store(p, i, make_bool(!negated));
                continue;
            }
            Value text;
            if (eq) {
                text = make_string(S, eq + 1, len - (size_t)(eq + 1 - s));
            } else {
                if (w + 1 >= words->count) usage_error(p, "%s needs a value", a->dashed);
                Value next = words->items[w + 1];
                if (looks_like_option(AS_STRING(next)->chars, AS_STRING(next)->len))
                    usage_error(p, "%s needs a value (write %s=%.100s to pass that text)", a->dashed, a->dashed,
                                AS_STRING(next)->chars);
                text = words->items[++w];
            }
            push(S, text);
            store(p, i, convert(p, a, text));
            pop(S, 1);
            continue;
        }
        for (size_t k = 1; k < len; ++k) {  // -v, -vq, -p 22, -p22, -vp22
            int i = 0;
            while (i < p->count && !(p->arg[i].kind != 'p' && p->arg[i].short_name == s[k])) i++;
            if (i == p->count) usage_error(p, "unknown option -%c", s[k] ? s[k] : '?');
            Arg *a = &p->arg[i];
            if (a->kind == 'f') {
                if (s[k + 1] == '=') usage_error(p, "-%c takes no value", s[k]);
                store(p, i, make_bool(true));
                continue;
            }
            Value text;
            if (k + 1 < len) {  // -p22, -p=22 (as argparse: one '=' goes)
                size_t at = k + 1 + (s[k + 1] == '=');
                text = make_string(S, s + at, len - at);
            } else {
                if (w + 1 >= words->count) usage_error(p, "-%c needs a value", s[k]);
                Value next = words->items[w + 1];
                if (looks_like_option(AS_STRING(next)->chars, AS_STRING(next)->len))
                    usage_error(p, "-%c needs a value (write -%c%.100s to pass that text)", s[k], s[k],
                                AS_STRING(next)->chars);
                text = words->items[++w];
            }
            push(S, text);
            store(p, i, convert(p, a, text));
            pop(S, 1);
            break;
        }
    }

    // Positional arguments: each takes one value (or none if it has a default); the one with
    // many=true takes what's left over after the ones after it have theirs
    int n = S->sp - positional_values, next = positional_values;
    for (int i = 0; i < p->count; ++i) {
        Arg *a = &p->arg[i];
        if (a->kind != 'p') continue;
        int need_after = 0;
        for (int j = i + 1; j < p->count; ++j)
            if (p->arg[j].kind == 'p' && !p->arg[j].has_default) need_after++;
        int left = positional_values + n - next;
        int take = a->many ? left - need_after : (left - need_after > 0 || (!a->has_default && left > 0));
        if (take < 0) take = 0;
        if (take == 0 && !a->has_default) usage_error(p, "missing argument: %s", a->name);
        for (int k = 0; k < take; ++k) store(p, i, convert(p, a, S->stack[next++]));
    }
    if (next < positional_values + n)
        usage_error(p, "unexpected argument \"%.100s\"", AS_STRING(S->stack[next])->chars);
    for (int i = 0; i < p->count; ++i)
        if (p->arg[i].kind == 'o' && p->arg[i].required && !p->arg[i].seen)
            usage_error(p, "%s is required", p->arg[i].dashed);
    S->sp = positional_values;

    // The result: a namespace whose member names live in the same allocation
    size_t names_size = sizeof(const char *) * (size_t)p->count;
    for (int i = 0; i < p->count; ++i) names_size += strlen(p->arg[i].name) + 1;
    size_t base = sizeof(ObjNamespace) + sizeof(Value) * (size_t)p->count;
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, base + names_size, VAL_NAMESPACE);
    ns->name = "args";
    ns->count = p->count;
    ns->extra = names_size;
    const char **names = (const char **)((char *)ns + base);
    char *text = (char *)(names + p->count);
    for (int i = 0; i < p->count; ++i) {
        size_t l = strlen(p->arg[i].name) + 1;
        memcpy(text, p->arg[i].name, l);
        names[i] = text;
        text += l;
        ns->values[i] = AS_LIST(results)->items[i];
    }
    ns->names = names;

    S->error_jmp = outer;
    sabf_realloc(S, p, sizeof(Parser), 0);
    S->sp = sp;
    Value v;
    v.type = VAL_NAMESPACE;
    v.as.obj = &ns->obj;
    return v;
}

void define_args(SabfState *S) {
    static const char *const positional_params[] = {NULL, "help", "many", "default"};
    static const char *const option_params[] = {"short", "default", "help", "many", "required", "choices"};
    static const char *const flag_params[] = {"short", "help", "default"};
    static const char *const parse_params[] = {NULL, NULL, "argv"};
    static const BuiltinSpec specs[] = {
        {"parse", args_parse, parse_params, 3, false},
        {"positional", args_positional, positional_params + 1, 3, true},
        {"option", args_option, option_params, 6, true},
        {"flag", args_flag, flag_params, 3, true},
    };
    define_namespace(S, "args", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
    // Keywords not given are VAL_UNDEF, so default=nil can be told from no default
    ObjNamespace *ns = AS_NAMESPACE(S->globals[global_slot(S, "args", 4)]);
    for (int i = 1; i < 4; ++i) AS_NATIVE(ns->values[i])->unset_undef = true;
}
