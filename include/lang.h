// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#ifndef SABF_LANG_H
#define SABF_LANG_H

#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "sabf.h"

#if defined(__GNUC__)
#define SABF_NORETURN __attribute__((noreturn))
#define SABF_PRINTF(fmt, args) __attribute__((format(printf, fmt, args)))
#define SABF_NOINLINE __attribute__((noinline))
#else
#define SABF_NORETURN
#define SABF_PRINTF(fmt, args)
#define SABF_NOINLINE
#endif

// VAL_UNDEF marks variables that were never assigned, and VAL_ENV is a function call's
// environment; scripts can't see either.
typedef enum {
    VAL_INT, VAL_FLOAT, VAL_BYTES, VAL_STRING, VAL_LIST, VAL_BOOL, VAL_NIL,
    VAL_NATIVE, VAL_FUNCTION, VAL_RANGE, VAL_KIND, VAL_ERROR, VAL_NAMESPACE, VAL_DICT, VAL_PATTERN, VAL_MATCH,
    VAL_TIME, VAL_FILE, VAL_IP, VAL_NET, VAL_WINDOW, VAL_STREAM, VAL_MODULE,
    VAL_TUPLE,  // an ObjList that never changes after it's made
    VAL_SHARED, // a table in memory shared with forked workers (shared.c)
    VAL_ENV, VAL_UNDEF
} ValueType;

// Built-in error kinds. Error is the parent of all the others, so `except Error` catches everything.
typedef enum {
    ERR_ERROR, ERR_TYPE, ERR_VALUE, ERR_INDEX, ERR_KEY, ERR_ATTRIBUTE, ERR_NAME,
    ERR_ZERO_DIVISION, ERR_OVERFLOW, ERR_RECURSION, ERR_MEMORY, ERR_RUNTIME, ERR_COMMAND, ERR_TIMEOUT,
    ERR_NOT_ALLOWED,  // a permission the state wasn't given (guard.c)
    ERR_HTTP,         // an HTTP response with a status that isn't 2xx (http.c)
    ERR_IMPORT,       // a module that can't be found or loaded, or a name it doesn't have (module.c)
    ERR_OS, ERR_FILE_NOT_FOUND, ERR_PERMISSION, ERR_FILE_EXISTS, ERR_IS_A_DIRECTORY, ERR_NOT_A_DIRECTORY,  // OSError and its children
    ERR_SYNTAX, ERR_COUNT
} ErrorKind;

// Every heap value starts with this header. `next` links all objects for the sweep phase. `type` is a ValueType
// in one byte, so that `hash` fits in what would be padding: a string's or bytes' dict hash, kept because they
// never change after they're made (0 = not computed yet; a computed 0 is stored as 1). 16 bytes on 64-bit.
typedef struct Obj {
    uint8_t     type;
    bool        marked;
    uint32_t    hash;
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
// A string's chars are always valid UTF-8 (make_string() replaces invalid bytes with U+FFFD),
// and length is its number of characters (code points). For bytes, length == len.
typedef struct {
    Obj    obj;
    size_t len;
    size_t length;
    char   chars[];
} ObjString;

typedef struct {
    Obj    obj;
    Value *items;
    int    count;
    int    capacity;
} ObjList;

typedef Value (*NativeFn)(SabfState *S, int argc, Value *args, int line);

// A built-in function. `params` names the parameters that can be passed by keyword (see
// bind_keywords); it's NULL for built-ins that take no keyword arguments.
typedef struct {
    Obj                obj;
    const char        *name;
    NativeFn           fn;
    const char *const *params;
    int                nparams;
    bool               variadic;  // any number of positional arguments, then keyword-only params
    bool               unset_undef;  // variadic only: keyword parameters not given are VAL_UNDEF, not nil
    Value              members;      // a namespace of attributes (int.from_bytes, bytes.fromhex), or nil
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

// An error kind such as ValueError. Calling it, ValueError("msg"), makes an ObjError.
typedef struct ObjKind {
    Obj             obj;
    const char     *name;
    struct ObjKind *parent;   // NULL only for Error
} ObjKind;

// A caught or raised error: `e` in `except ValueError as e`.
typedef struct {
    Obj      obj;
    ObjKind *kind;
    Value    message;  // string
    int      line;
    Value    details;  // nil, or a namespace: its members are the error's too (CommandError's e.code)
} ObjError;

// A fixed set of named members, such as sys (sys.args, sys.exit).
typedef struct {
    Obj          obj;
    const char  *name;
    int          count;
    const char **names;   // static strings, or in the extra bytes after values[]
    size_t       extra;   // bytes allocated after values[] (args.parse keeps its names there)
    Value        values[];
} ObjNamespace;

// An imported .sab file (module.c): its own top-level variables, in env. `import m` binds one.
enum { MODULE_LOADING, MODULE_LOADED, MODULE_RUNNING, MODULE_DONE };
typedef struct ObjModule {
    Obj             obj;
    const char     *name;     // dotted, as imported ("lib.nginx"); these strings are in the arena
    const char     *path;     // as found ("lib/nginx.sab"): messages, __file__
    const char     *real;     // realpath(): one module per file, however it's reached
    const char     *dir;      // where the module's own imports are looked for first
    int             file;     // index in S->files (the high bits of its lines)
    int             state;    // MODULE_*: loading (parsing its imports), loaded, running its body, done
    struct Program *program;
    const char    **names;    // its variables, in slot order (resolve.c)
    signed char    *own;      // per slot: the module binds it (an attribute); else only read
    short          *builtin;  // per slot: the built-in it starts as (index in S->builtins), or -1
    int             count;
    ObjEnv         *env;      // NULL until its body first runs
} ObjModule;

// A dict entry. Removed entries keep their place (key.type == VAL_UNDEF) until the next resize.
typedef struct {
    Value    key;
    Value    value;
    uint32_t hash;
} DictEntry;

// Insertion-ordered hash table, like Python's: `entries` in insertion order, plus an
// open-addressing table of entry positions (2 * capacity slots, -1 = empty) right after them.
typedef struct {
    Obj        obj;
    DictEntry *entries;
    int32_t   *slots;
    int        count;      // live entries
    int        used;       // entries filled, including removed ones
    int        capacity;   // entries allocated
    uint32_t   version;    // changes when a key is added or removed, to catch changes during a loop
} ObjDict;

// A compiled regular expression (re.compile); the engine's program (regex.h) follows the struct.
typedef struct {
    Obj    obj;
    Value  source;        // the pattern's text: string or bytes
    Value  work;          // re.c: the engine's work memory between searches (bytes), or nil
    int    given_flags;   // the flags it was compiled with, for the cache
    size_t size;          // bytes of program after the struct
} ObjPattern;

// A match: byte offsets of each group in `string`, (size_t)-1 for one that didn't take part.
typedef struct {
    Obj    obj;
    Value  string;
    Value  pattern;
    int    ncap;
    size_t caps[];
} ObjMatch;

// A point in time (time.c): seconds since 1970-01-01T00:00:00Z plus nanoseconds, shown in `zone`
// (a zone file's data, owned by the state), or at the fixed offset `fixed` when zone is NULL (0 is UTC).
typedef struct Zone Zone;

// A file from fs.open (fs.c). Reading keeps unread bytes in buf[start..end).
typedef struct {
    Obj     obj;
    Value   path;     // the string it was opened with
    int     fd;       // -1 once closed, at the end of the file, or in a dry run
    bool    binary;
    bool    append;   // mode "a"; otherwise "r"
    bool    open;     // false after close() or at the end of the file
    bool    eof;      // reached the end: reads give nil / "" instead of an error
    bool    follow;   // fs.follow: waits at the end for more, and reopens the path when it's replaced
    bool    inherited;  // a worker's copy of a file the script had open: closed there, and using it says why
    double  idle;     // fs.follow(timeout=): seconds without new data before it ends (0: never)
    uint64_t dev, ino;  // fs.follow: the file being read, and the bytes read from it
    int64_t off;
    char   *buf;
    size_t  start, end, cap;
} ObjFile;
typedef struct {
    Obj      obj;
    int64_t  sec;
    int32_t  nsec;
    int32_t  fixed;
    Zone    *zone;
} ObjTime;

// An IP address (VAL_IP, prefix 32 or 128) or a network (VAL_NET, host bits zero): ip.c
typedef struct {
    Obj      obj;
    uint8_t  version;  // 4 or 6
    uint8_t  prefix;
    uint64_t hi, lo;   // the address, big-endian as a 128-bit number; IPv4 in the low 32 bits
} ObjAddr;

// A sliding-window counter from window(span) (window.c)
typedef struct {
    Obj     obj;
    double  span;   // seconds
    double  swept;  // when every key's old hits were last dropped (monotonic seconds)
    Value   hits;   // a dict: key -> list of its hits' monotonic times, oldest first
} ObjWindow;

// A table from shared(capacity) (shared.c): the mapping it lives in, which forked processes share
typedef struct SharedMap SharedMap;
typedef struct {
    Obj        obj;
    SharedMap *map;      // NULL once unmapped
    size_t     size;     // of the mapping
    size_t     charged;  // counted against the memory limit
} ObjShared;

// An endless source of items read from an fd, such as fw.packets() (value.c has the generic part): `for`,
// list() and close(). It ends when next gives nil, after `idle` seconds without an item, or on close().
// events() (events.c) watches fd and fd2 and asks next not to wait.
typedef struct ObjStream ObjStream;
// What a kind of stream adds to the generic part (NULL for none; workers() pools in parallel.c)
typedef struct {
    bool (*attribute)(ObjStream *s, const char *name, Value *out);  // its own attributes; false for none
    // its own methods (close() too, if it has more to do); false for a name it doesn't know
    bool (*method)(SabfState *S, Value target, const char *name, Value *args, int argc, const char *const *kwnames,
                   int kwcount, int line, Value *out);
    void (*format)(ObjStream *s, char *text, size_t size);  // what print shows
    void (*drop)(ObjStream *s);  // in a forked worker: closes this process's copies of its other fds, nothing more
    bool stays_open;   // a nil from next ends a `for` but doesn't close it (a pool with nothing pending)
    bool item_errors;  // an error from next belongs to one item: events() keeps asking the stream
} StreamOps;
struct ObjStream {
    Obj         obj;
    const char *name;   // what made it, for printing ("fw.packets")
    int64_t     num;    // printed after the name (fw.packets: the group)
    int         fd;     // -1 once closed
    int         fd2;    // another fd to watch for it, or -1 (journal.follow: journalctl's stderr)
    bool        inherited;  // a worker's copy of a stream the script had open: closed there, using it says why
    const StreamOps *ops;   // NULL for a plain stream
    double      idle;   // seconds without an item before it ends (0: never)
    // The next item, nil at the end, or VAL_UNDEF when there's none by `until` (monotonic seconds; 0: no limit;
    // < 0: don't wait at all). VAL_UNDEF only once fd and fd2 have nothing left to read, or events() would spin.
    // s is rooted.
    Value     (*next)(SabfState *S, ObjStream *s, double until, int line);
    void      (*close)(ObjStream *s);  // closes fd and frees data; may run during a collection
    void       *data;   // the source's own state
    Value       keep;   // a value the source needs, marked by the collector (journal.follow: its grep pattern)
};

#define IS_OBJ(v)      ((v).type == VAL_STRING || (v).type == VAL_BYTES || (v).type == VAL_LIST || \
                        (v).type == VAL_NATIVE || (v).type == VAL_FUNCTION || (v).type == VAL_RANGE || \
                        (v).type == VAL_KIND || (v).type == VAL_ERROR || (v).type == VAL_NAMESPACE || \
                        (v).type == VAL_DICT || (v).type == VAL_PATTERN || (v).type == VAL_MATCH || \
                        (v).type == VAL_TIME || (v).type == VAL_FILE || (v).type == VAL_IP || (v).type == VAL_NET || \
                        (v).type == VAL_WINDOW || (v).type == VAL_STREAM || (v).type == VAL_MODULE || \
                        (v).type == VAL_TUPLE || (v).type == VAL_SHARED || (v).type == VAL_ENV)
#define AS_STRING(v)   ((ObjString *)(v).as.obj)
#define AS_LIST(v)     ((ObjList *)(v).as.obj)  // a list or a tuple
#define IS_SEQ(v)      ((v).type == VAL_LIST || (v).type == VAL_TUPLE)  // read the same way through AS_LIST
#define AS_NATIVE(v)   ((ObjNative *)(v).as.obj)
#define AS_FUNCTION(v) ((ObjFunction *)(v).as.obj)
#define AS_RANGE(v)    ((ObjRange *)(v).as.obj)
#define AS_KIND(v)     ((ObjKind *)(v).as.obj)
#define AS_ERROR(v)    ((ObjError *)(v).as.obj)
#define AS_NAMESPACE(v) ((ObjNamespace *)(v).as.obj)
#define AS_DICT(v)     ((ObjDict *)(v).as.obj)
#define AS_PATTERN(v)  ((ObjPattern *)(v).as.obj)
#define AS_MATCH(v)    ((ObjMatch *)(v).as.obj)
#define AS_TIME(v)     ((ObjTime *)(v).as.obj)
#define AS_ADDR(v)     ((ObjAddr *)(v).as.obj)
#define AS_FILE(v)     ((ObjFile *)(v).as.obj)
#define AS_STREAM(v)   ((ObjStream *)(v).as.obj)
#define AS_WINDOW(v)   ((ObjWindow *)(v).as.obj)
#define AS_SHARED(v)   ((ObjShared *)(v).as.obj)
#define AS_MODULE(v)   ((ObjModule *)(v).as.obj)

#define STACK_MAX      8192   // temporaries alive during evaluation, across all active calls
#define DEPTH_MAX      200    // nesting limit for parsing (protects the C stack)
#define EVAL_DEPTH_MAX 3000   // nesting limit for evaluation, across calls (protects the C stack)
#define FRAMES_MAX     1000   // function call depth
#define SPARE_ENV_SLOTS 16    // calls with up to this many locals reuse environments (S->spare_envs)
#define ERROR_MAX      1024
#define RE_CACHE_SIZE  32     // compiled patterns kept by re.*("...") calls
#define TEMPLATE_BUILTINS 22  // the built-ins templates see (template.c)
// A line number carries its file in the high bits: (file index << FILE_SHIFT) + line. File 0 is the main
// script, so its lines are plain numbers. A template expression's line is LINE_BASE + its template line
// (template.c), above every file's.
#define FILE_SHIFT     20
#define FILES_MAX      1024   // the main script and up to 1023 modules
#define LINE_BASE      (1 << 30)
#define TEMPLATE_CACHE 64     // parsed templates kept (template.c); those with a lambda are kept for good
#define LINE_NUMBER(line) ((line) & ((1 << FILE_SHIFT) - 1))

typedef struct ArenaBlock ArenaBlock;
typedef struct PoolPage PoolPage;
#define POOL_CLASSES 32  // small-block size classes (memory.c), 16 bytes apart
#define LARGE_CLASSES 88  // larger blocks' size classes (memory.c): 8 per power of two from 512 B to 1 MB

// What a script may do (guard.c): permissions, --dry-run and the audit log.
enum { GUARD_RUN, GUARD_READ, GUARD_WRITE, GUARD_ENV, GUARD_NET, GUARD_FW, GUARD_SYS, GUARD_NETCFG, GUARD_SYSTEMD, GUARD_KINDS };
typedef struct {
    bool    restricted;           // only what's allowed below is permitted
    bool    all[GUARD_KINDS];     // allowed without a list
    char   *items[GUARD_KINDS];   // allowed commands, paths or names: resolved, NUL-separated
                                  // (net: "PORT HOST", PORT 0 for any; fw: "name" or "family name")
    size_t  items_len[GUARD_KINDS];
    bool    dry_run;              // commands and file changes are recorded instead of done
    int     audit_fd;             // where records go: -1 for nowhere
    bool    audit_owned;          // audit_fd was opened by sabf_set_audit() and is closed with the state
    char   *audit_path;           // the log, resolved, when it's a file: kept out of --allow-write (S-20)
    char   *script;               // the script's name in records
    char   *record;               // the record being built (RECORD_MAX bytes), NULL until needed
    size_t  record_len;
    bool    pending;              // an operation has begun and its outcome isn't written yet
    bool    ahead;                // its record is written, the outcome goes in a line of its own (S-18)
    bool    small;                // the log isn't a regular file: records fit in PIPE_BUF (S-19)
    bool    args_cut;             // the record had no room for more arguments
    int     nargs;
    unsigned long long seq;       // the number of this record, once written ahead
    unsigned long long last_seq;  // the last number given out
    double  started;
} Guard;

struct SabfState {
    // Garbage-collected heap
    Obj    *objects;
    size_t  bytes_allocated;
    size_t  next_gc;
    size_t  memory_limit;     // 0 = unlimited
    bool    setting_up;       // a run's set-up or sabf_set_args: the limit refuses nothing (protected_call clears it)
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
    // Environments of finished calls, to reuse: one list per slot count, linked through `parent`. The
    // collector empties the lists before marking, so their environments get freed then.
    ObjEnv *spare_envs[SPARE_ENV_SLOTS + 1];

    // Globals: names are resolved to slots before the script runs
    char  **global_names;
    Value  *globals;
    int     global_count;
    int     global_capacity;

    // AST memory: kept until sabf_free(), since functions can outlive the run that defined them
    ArenaBlock *arena;

    // Error handling: sabf_raise() records the error and longjmps to the innermost handler
    // (a try statement, or sabf_run()).
    int      line;            // line of the statement being executed, for errors without one
    jmp_buf *error_jmp;
    ObjKind *kinds[ERR_COUNT];
    ObjKind *err_kind;        // the error being raised (one of `kinds`, so always rooted)
    char     err_message[ERROR_MAX];  // the message as C text; err_text's first bytes when that is set
    int      err_line;
    Value    err_details;     // nil, or a namespace whose members the error value gets (e.code, e.out)
    Value    err_text;        // nil, or the whole message as a string (raise of an error value, sys.exit(text),
                              // parallel()): it can be longer than err_message and hold NUL. See set_err_text()
    Value    handling;        // the error an except block is handling, for a bare `raise`
    Value    memory_error;    // a MemoryError made at startup, for except when making one runs out of memory
    bool     exiting;         // sys.exit() is unwinding: try/except doesn't catch it
    int      exit_code;
    char     error[ERROR_MAX + 512];  // text for sabf_error(): "Kind: message on line N [in PATH]"; see set_error()
    char    *error_long;      // malloc'd, used instead of error for a text too long for it (protected_call)
    size_t   error_len;       // the text's length: it can hold NUL (sys.exit("a\0b"))
    Value    args;            // sys.args, set by sabf_set_args()
    Value    env;             // the env dict, which run() passes to commands
    Value    re_cache[RE_CACHE_SIZE];  // recently compiled patterns (re.c), replaced in turn
    Value    template_builtins[TEMPLATE_BUILTINS];  // what templates see of the built-ins (template.c)
    struct TemplateCache *templates;   // parsed templates by text (template.c; each in an arena of its own)
    ObjModule **modules;      // every module loaded (module.c; GC roots)
    int      module_count, module_capacity;
    const char **files;       // path of each file by index (see FILE_SHIFT; in the arena); [0] the main script's or NULL
    int      file_count;
    char    *sabf_path;       // SABF_PATH, read by sabf_new(): directories searched for modules
    char    *embed_path;      // sabf_set_path(): searched after SABF_PATH
    Value   *builtins;        // every global sabf_new() defined, as it was then (modules see these)
    int      builtin_count;   // their names are global_names[0..builtin_count)
    int      re_cache_next;
    Value   *constants;               // string and bytes literals, made once each (GC roots)
    int      constant_count, constant_capacity;
    int      re_check_slot;
    int      net_check_slot;  // the global `net`, while resolving, if net.ip("...") literals can be checked
    Zone    *zones;           // time zones loaded so far (time.c), freed by sabf_free()
    Zone    *local_zone;      // NULL for UTC
    bool     local_zone_loaded;   // while resolving: the global slot of `re` if literal patterns are checked
    Guard    guard;
    struct Fw *fw;            // fw.c's working memory and netlink socket, NULL until used
    struct HttpCa *http_ca;   // http.c: CA certificates loaded so far, NULL until used
    bool     worker;          // this process is a parallel() worker (parallel.c)
    double   deadline;        // serve.c: when the running hook must end (monotonic; 0 = none, -1 = past it)
    double   deadline_limit;  // the hook's time limit, for the error
    unsigned deadline_ticks;  // statements and loop steps since the clock was last read
    struct Serve *serve;      // serve.c: the server while serve.auth() / serve.spoe() runs, NULL otherwise
    uint32_t sig_taken;       // events.c: the signals open signals() streams have taken (bit n: signal n)
    uint32_t sig_unblock;     // those of them signals() blocked (the others were blocked already)
    uint32_t sig_ignored;     // those of them that were ignored before, and are again once given back
    struct Http *http;        // serve.c: the open serve.http() streams, newest first
    uint64_t http_ids;        // the number of serve.http() streams opened so far (each one's id)
    int      net_watcher;     // netcfg.c: the pid of the watcher for this run's network change (confirm=), or 0
    int      net_watch_line;  // the line that started it or last set its deadline
    double   net_watch_seconds;
    struct PoolPage *pool_avail[POOL_CLASSES];  // memory.c: pages of each size class with a free block
    struct PoolPage *pool_pages;                // pool pages in use
    struct PoolPage *pool_empty;                // empty pages kept for reuse
    int      pool_empty_count;
    void    *large_free[LARGE_CLASSES];         // memory.c: freed larger blocks kept for reuse, by size class
    size_t   large_cached;                      // their bytes

    // Text being built by format_value() for print, str() and error messages
    char    *scratch;
    size_t   scratch_len;
    size_t   scratch_cap;

    uint64_t hash_seed[2];    // per-state key for dict hashing, so colliding keys can't be precomputed
};

// errors (api.c)
void sabf_raise(SabfState *S, ErrorKind kind, int line, const char *fmt, ...)
    SABF_NORETURN SABF_PRINTF(4, 5);
void set_err_text(SabfState *S, Value text);  // the error's message is text (a string), kept whole
void set_error(SabfState *S, const char *fmt, ...) SABF_PRINTF(2, 3);  // sets sabf_error()'s text
size_t error_text_length(const SabfState *S);  // sabf_error()'s length (main.c writes NUL characters too)
void sabf_raise_details(SabfState *S, Value details, ErrorKind kind, int line, const char *fmt, va_list args)
    SABF_NORETURN;  // as sabf_raise, with S->err_details set to details
void sabf_rethrow(SabfState *S) SABF_NORETURN;   // re-raise the error recorded in S

// memory.c
void *sabf_realloc(SabfState *S, void *ptr, size_t old_size, size_t new_size);
Obj  *alloc_obj(SabfState *S, size_t size, ValueType type);
void  sabf_collect(SabfState *S);
void  free_objects(SabfState *S);
void  pool_destroy(SabfState *S);
void *arena_alloc(SabfState *S, size_t size);
void  arena_free(SabfState *S);
size_t arena_size(const ArenaBlock *block);
void  arena_release(ArenaBlock *block);
void  memory_charge(SabfState *S, size_t n);
bool  memory_try_charge(SabfState *S, size_t n);
void  memory_release(SabfState *S, size_t n);
// The value stack (GC roots). Inline: every evaluation step uses them.
static inline void push(SabfState *S, Value v) {
    if (S->sp >= STACK_MAX) sabf_raise(S, ERR_RECURSION, S->line, "Expression too complex");
    S->stack[S->sp++] = v;
}
static inline void pop(SabfState *S, int n) { S->sp -= n; }

// globals (api.c), built-in functions (interp.c)
int  global_slot(SabfState *S, const char *name, size_t len);
void define_global(SabfState *S, const char *name, Value value);
void define_builtins(SabfState *S);
ObjNative *define_builtin(SabfState *S, const char *name, NativeFn fn, const char *const *params, int nparams,
                          bool variadic);
void define_process(SabfState *S);  // process.c: run(), sleep(), env
void define_parallel(SabfState *S); // parallel.c: parallel()
void format_duration(char *buf, size_t size, double s);  // interp.c: 2m, 90s, 1.5s, 500ms
void define_fs(SabfState *S);       // fs.c: the fs namespace
void define_json(SabfState *S);     // json.c: the json namespace
Value json_parse_text(SabfState *S, const char *text, size_t len, const char *what, int line);
void  json_encode(SabfState *S, const char *fname, Value v, int line);  // one line of JSON to S->scratch
#ifndef SABF_CORE
void  define_http(SabfState *S);     // http.c: the http namespace
void  http_free(SabfState *S);
bool  http_is_response(Value v);     // a response namespace, which has r.json()
Value http_response_json(SabfState *S, Value v, int argc, int line);  // r.json(); v rooted
bool  serve_is_request(Value v);     // a serve.http() request, which has req.reply()
Value serve_request_reply(SabfState *S, Value v, Value *args, int argc, const char *const *kwnames, int kwcount,
                          int line);  // req.reply(); v and args rooted
#endif
void define_re(SabfState *S);       // re.c: the re namespace
void define_net(SabfState *S);      // net.c: the net namespace
void define_args(SabfState *S);     // args.c: the args namespace
#ifndef SABF_CORE
void define_fw(SabfState *S);       // fw.c: the fw namespace
void define_systemd(SabfState *S);  // systemd.c: the systemd namespace
void define_journal(SabfState *S);  // journal.c: the journal namespace
#endif
void unified_diff(SabfState *S, const char *from, const char *to, const char *a, size_t alen, const char *b,
                  size_t blen);     // diff.c: appends to S->scratch; nothing if a and b are the same
void define_binary(SabfState *S);   // binary.c: bytes() chr ord hex bin oct, int.from_bytes, bytes.fromhex, struct
size_t base64_encode(const unsigned char *in, size_t n, char *out, bool urlsafe, bool pad);  // binary.c
size_t base64_length(size_t n, bool pad);  // what base64_encode writes for n bytes
void define_crypto(SabfState *S);   // crypto.c: the crypto namespace
int  crypto_random(unsigned char *out, size_t size);  // crypto.c: getrandom(), blocking; 0 or an errno
Value call_int_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                      const char *const *kwnames, int kwcount, int line);  // n.to_bytes()
#ifndef SABF_CORE
void define_serve(SabfState *S);     // serve.c: the serve namespace (serve.auth, serve.spoe)
#endif
// module.c: where a line is ("line 7", or "line 7 in lib/m.sab" outside the main script), and its file
// (NULL for the main script)
void        line_text(const SabfState *S, int line, char *buf, size_t size);
const char *line_file(const SabfState *S, int line);
int         builtin_index(const SabfState *S, const char *name);  // in S->builtins, or -1
void        set_builtin(SabfState *S, const char *name, Value v);  // a built-in global and its snapshot
void deadline_check(SabfState *S, int line);  // process.c: TimeoutError once a hook is past its time limit
// process.c: for a long loop in C that can't raise as it goes: past_deadline() says to stop; the loop lets go of what
// it holds, then calls deadline_stop(), which always raises the TimeoutError
bool past_deadline(const SabfState *S);
void deadline_stop(SabfState *S, int line) SABF_NORETURN;
double limit_seconds(SabfState *S, double seconds, int line);  // a wait (0 = unlimited) cut to the hook's time left
double limit_deadline(SabfState *S, double deadline, int line);  // a monotonic deadline (0 = none), the same way
bool   until_ms(SabfState *S, double until, int *ms, int line);  // poll()'s timeout for a stream's `until`
#ifndef SABF_CORE
void serve_child(const SabfState *S);  // serve.c: in a child, the mask from before serve.auth(), its fds closed
#endif
Value ip_from_text(SabfState *S, const char *s, size_t len);  // ip.c: an address, or nil if s isn't one
// Between statements and loop steps: a hook past its time limit stops (cheap while no hook runs)
#define DEADLINE_TICK(S, line) \
    do { \
        if ((S)->deadline != 0 && ++(S)->deadline_ticks >= 64) deadline_check(S, line); \
    } while (0)
void define_template(SabfState *S); // template.c: the template namespace (after the built-ins it shows)
void free_templates(SabfState *S);  // template.c: the cached templates' arenas (sabf_free)
Value journal_tail(SabfState *S, const char *unit, bool user, double since, int n, char *own, size_t size, int line);
// systemd.c: name as systemd takes it into out (256 bytes; ".service" added if it has no type); NULL or the problem
const char *systemd_unit_name(const char *name, bool glob, char *out);
#ifndef SABF_CORE
void fw_free(SabfState *S);
#endif

// `make MODULES=core` (SABF_CORE) leaves out fw, systemd, journal, http, serve and net's netlink members. Their
// names stay, as namespaces whose every use raises ImportError "fw isn't in this build of sabf", so a script
// fails where it uses one, with a reason.
#ifdef SABF_CORE
void define_missing(SabfState *S, const char *name);  // interp.c: a namespace left out of this build
// interp.c: raises that ImportError if ns is a left-out namespace, or name a left-out member of it
void check_built(SabfState *S, const ObjNamespace *ns, const char *name, int line);
static inline void define_http(SabfState *S) { define_missing(S, "http"); }
static inline void define_fw(SabfState *S) { define_missing(S, "fw"); }
static inline void define_systemd(SabfState *S) { define_missing(S, "systemd"); }
static inline void define_journal(SabfState *S) { define_missing(S, "journal"); }
static inline void define_serve(SabfState *S) { define_missing(S, "serve"); }
static inline void http_free(SabfState *S) { (void)S; }
static inline void fw_free(SabfState *S) { (void)S; }
static inline void serve_child(const SabfState *S) { (void)S; }
static inline bool http_is_response(Value v) { (void)v; return false; }
static inline Value http_response_json(SabfState *S, Value v, int argc, int line) {
    (void)S, (void)argc, (void)line;
    return v;
}
static inline bool serve_is_request(Value v) { (void)v; return false; }
static inline Value serve_request_reply(SabfState *S, Value v, Value *args, int argc, const char *const *kwnames,
                                        int kwcount, int line) {
    (void)S, (void)args, (void)argc, (void)kwnames, (void)kwcount, (void)line;
    return v;
}
#else
static inline void check_built(SabfState *S, const ObjNamespace *ns, const char *name, int line) {
    (void)S, (void)ns, (void)name, (void)line;
}
#endif
// ip.c: IP addresses and networks
Value   native_net_ip(SabfState *S, int argc, Value *args, int line);
Value   native_net_cidr(SabfState *S, int argc, Value *args, int line);
ValueType addr_from_text(const char *s, size_t len, ObjAddr *a, char *err, size_t size);  // VAL_IP, VAL_NET or VAL_NIL
Value addr_from_bytes(SabfState *S, bool net, int version, int prefix, const uint8_t *p);
size_t  addr_text(const ObjAddr *a, char *buf);  // the address without a prefix; buf has 46 bytes
void    format_addr(SabfState *S, Value v);      // to S->scratch
bool    addr_equal(Value a, Value b);
int     addr_compare(Value a, Value b);          // same type; -1, 0, 1
uint64_t addr_hash_bits(Value v);
bool    addr_contains(Value item, Value net);
int64_t net_count(Value net);                    // capped at INT64_MAX
int64_t net_length(SabfState *S, Value net, int line);
Value   net_item(SabfState *S, Value net, int64_t i, int line);
bool    addr_binary(SabfState *S, int op, Value a, Value b, Value *out, int line);  // a, b rooted
bool    addr_attribute(SabfState *S, Value v, const char *name, Value *out);
Value   call_addr_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                         const char *const *kwnames, int kwcount, int line);
// parser.c: a number literal (units and a leading sign allowed) as an int or float; false with a message
bool parse_number_text(const char *text, size_t len, Value *out, char *err, size_t err_size);
double monotonic_seconds(void);      // time.c: CLOCK_MONOTONIC
void   sleep_seconds(double seconds);  // process.c: flushes stdout, then sleeps (0 to 1e9 seconds)
Value  run_list(SabfState *S, Value cmd, int line);  // process.c: run(cmd) with the defaults; cmd rooted
// process.c: count NUL-terminated args, one after the other, as shell-quoted text; cut off with ... to fit size
void   command_text(const char *args, int count, char *out, size_t size);
int    spawn_reader(SabfState *S, const char *program, char **argv, int *out, int *err, int line);  // process.c
// re.c: patterns and matches
bool  re_attribute(SabfState *S, Value object, const char *name, Value *out);
Value call_re_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                     const char *const *kwnames, int kwcount, int line);
Value re_match_index(SabfState *S, Value match, Value index, int line);  // m[g]; both rooted
Value re_pattern(SabfState *S, const char *fname, Value v, int line);     // a string or pattern, compiled
bool  re_found(SabfState *S, const char *fname, Value pattern, Value text, int line);  // search; both rooted
void  format_regex(SabfState *S, Value v);                               // appends to S->scratch
// time.c: the time namespace and Time values
void  define_time(SabfState *S);
void  time_free(SabfState *S);
Value time_from_unix(SabfState *S, int64_t sec, int64_t nsec, int line);  // in the local zone
void  civil_from_days(int64_t days, int *year, int *month, int *day);
bool  time_attribute(SabfState *S, Value v, const char *name, Value *out);
// parallel.c: a Time as parts a forked copy of this state can send back, and the Time made from them again
void  time_parts(SabfState *S, Value v, int64_t *sec, int32_t *nsec, int32_t *fixed, const char **zone, bool *local);
Value time_from_parts(SabfState *S, int64_t sec, int32_t nsec, int32_t fixed, const char *zone, bool local, int line);
Value call_time_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                       const char *const *kwnames, int kwcount, int line);
bool  time_binary(SabfState *S, int op, Value a, Value b, Value *out, int line);  // a, b rooted
int   time_compare(Value a, Value b);                                            // -1, 0, 1
void  format_time(SabfState *S, Value v);                                        // ISO 8601, to S->scratch
void  time_strftime(SabfState *S, Value v, const char *fmt, size_t len, int line);  // to S->scratch
const char *time_format_error(const char *fmt, size_t len);  // NULL if fmt is a valid strftime format
struct Expr;
void  re_check_call(SabfState *S, const struct Expr *e, int re_slot);    // re.f("literal") in the resolver
void  net_check_call(SabfState *S, const struct Expr *e);                // net.ip("literal") in the resolver
// Calls a function value with args already on the stack; callers restore S->sp afterwards.
Value sabf_call(SabfState *S, Value callee, Value *args, int argc, int line);
// guard.c: permissions, dry-run and audit records. An operation that changes something calls
// audit_begin(), audit_arg*() for what it acts on, the permission checks, then skips itself if
// dry_run_skip() says so, and calls audit_end() once done. An error in between is recorded by
// sabf_rethrow(). Outside a dry run, dry_run_skip() writes the record before the change, and the outcome
// follows as a line of its own; a record that can't be written stops the change (S-18).
void guard_read(SabfState *S, const char *path, bool follow, int line);
void guard_write(SabfState *S, const char *path, bool follow, int line);
// A file to act on with the *at() calls (S-8). In a restricted run path_at() resolves path, checks it for kind
// (GUARD_READ / GUARD_WRITE; NotAllowedError) and opens its parent O_PATH with no symlinks on the way, so a
// symlink put in after the check can't lead the call elsewhere: use dir and name, with nofollow in open
// flags and at_flags in fstatat() / fchownat() / fchmodat(). Unrestricted: dir is AT_FDCWD, name the path,
// at_flags AT_SYMLINK_NOFOLLOW only when !follow. Returns 0, or the errno of a parent that can't be opened
// (dir then needs no path_done). path_fail() closes it and raises: NotAllowedError for a symlink found
// where there was none (ELOOP), else an OSError naming path.
typedef struct {
    int         dir, nofollow, at_flags, kind, line;
    bool        restricted;
    const char *name, *path;
    char        real[4096];
} PathAt;
int  path_at(SabfState *S, int kind, const char *path, bool follow, PathAt *p, int line);
// path_at() for a second path while held is open: a refusal closes held before it raises
int  path_at_also(SabfState *S, PathAt *held, int kind, const char *path, bool follow, PathAt *p, int line);
void path_done(PathAt *p);
void SABF_NORETURN path_fail(SabfState *S, PathAt *p, int err);
int  path_chmod(PathAt *p, unsigned mode);  // fchmodat() with p's flags: 0, or -1 with errno
int  open_no_symlinks(const char *path, int flags);  // openat2() refusing any symlink (ELOOP): for a resolved path
// A unix socket path (http unix=, serve listen=), checked for --allow-net as path_at() checks a file (what: "connect
// to" or "listen on", for the refusal). unix_addr() then gives the path for sockaddr_un: the path itself when
// unrestricted; in a sandbox "/proc/self/fd/N/name" through p->dir (bind; keep p open until bound) or, to connect,
// "/proc/self/fd/M" of an O_PATH fd of the socket (*fd: close it once connected; -1 if none). Both return 0 or an
// errno, and raise NotAllowedError for a symlink put in since the check and, in a sandbox, without /proc.
int  unix_at(SabfState *S, const char *path, const char *what, PathAt *p, int line);
int  unix_addr(SabfState *S, PathAt *p, bool connect, const char *what, char *addr, size_t size, int *fd);
bool guard_read_allowed(SabfState *S, const char *path, bool follow);   // whether guard_read lets it through
bool guard_write_allowed(SabfState *S, const char *path, bool follow);  // whether guard_write lets it through
// Checks run() may start argv0, found with the child's PATH and cwd. Returns 0 when commands aren't
// restricted, -1 when it can't be found, and 1 when it's allowed, with exec_path (PATH_MAX bytes) set
// to the program, which the child then runs (so changing PATH can't swap it for another).
void guard_net(SabfState *S, const char *host, int port, int line);  // port 0: a DNS lookup
void guard_net_unix(SabfState *S, const char *path, int line);  // a unix socket: --allow-net=/path
void guard_listen(SabfState *S, const char *host, int port, const char *path, int line);  // serve.auth()
void guard_fw(SabfState *S, const char *family, const char *name, int line);  // reading or changing a firewall table
void guard_fw_log(SabfState *S, int group, int line);  // reading an NFLOG group (fw.packets)
void guard_fw_conntrack(SabfState *S, int line);       // reading or dropping conntrack entries
void guard_sys(SabfState *S, const char *item, const char *what, int line);  // --allow-sys=item
void guard_netcfg(SabfState *S, const char *link, int line);  // --allow-netcfg=link (NULL: needs all)
void guard_systemd(SabfState *S, const char *unit, int line);  // --allow-systemd=unit (NULL: needs all)
int  guard_run(SabfState *S, const char *argv0, const char *path_var, const char *cwd, char *exec_path, int line);
bool guard_sys_allowed(SabfState *S, const char *item);  // whether guard_sys would let item through
bool guard_env_allowed(SabfState *S, const char *name);  // whether --allow-env gave the script this variable
void  guard_run_env(SabfState *S, const char *cmd, const char *env_text, int count, int line);  // S-24
bool find_program(const char *name, const char *path_var, char *out);  // execvp's lookup; out: PATH_MAX
void audit_begin(SabfState *S, const char *action, int line);
void audit_arg(SabfState *S, const char *text, size_t len);
void audit_arg_value(SabfState *S, Value v);
bool dry_run_skip(SabfState *S);          // not a dry run: writes the record before the change (audit_ahead)
void audit_ahead(SabfState *S);           // for a change made without asking dry_run_skip() (readonly=true)
void audit_unchanged(SabfState *S);       // ends the record of a change with nothing to change
// A record written ahead whose outcome waits while another change is recorded (fs.update's validate= runs a
// command): audit_hold() before that one begins, audit_resume() once it's done or failed.
typedef struct {
    bool pending, ahead;
    unsigned long long seq;
    double started;
} AuditHeld;
AuditHeld audit_hold(SabfState *S);
void audit_resume(SabfState *S, AuditHeld held);
void audit_end(SabfState *S, int code);   // code: the exit code of a command, or AUDIT_NO_CODE
void audit_failed(SabfState *S);          // the pending operation failed with the error in S
void guard_free(SabfState *S);
// api.c, process.c helpers for it
int  protected_call(SabfState *S, void (*fn)(SabfState *, const void *), const void *arg);
void set_sys_member(SabfState *S, const char *name, Value v);
void env_load(SabfState *S, const char *name);   // one variable into env, or all of them (NULL)
#define AUDIT_NO_CODE (-100000)
// fs.c helpers shared with json.c
const char *fs_path_arg(SabfState *S, const char *fname, Value v, int line);
Value       file_readline(SabfState *S, Value file, int line);  // nil at the end; file rooted
Value       file_readline_until(SabfState *S, Value file, double until, int line);  // VAL_UNDEF: none by until
bool        file_attribute(SabfState *S, Value v, const char *name, Value *out);
Value       call_file_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                             const char *const *kwnames, int kwcount, int line);
void        free_file(SabfState *S, ObjFile *f);  // closes it; for the collector
void        define_window(SabfState *S);  // window.c: window()
void        define_events(SabfState *S);  // events.c: events(), every(), signals()
void        signals_child(const SabfState *S);  // events.c: in a new process, what signals() took, given back
bool        window_attribute(SabfState *S, Value v, const char *name, Value *out);
int64_t     window_length(SabfState *S, Value v);  // the keys with recent hits; v rooted
Value       call_window_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                               const char *const *kwnames, int kwcount, int line);
void        define_shared(SabfState *S);  // shared.c: shared()
// A shared table's operations (shared.c); t and the other values rooted. A missing key raises KeyError.
bool        shared_attribute(SabfState *S, Value t, const char *name, Value *out);
int64_t     shared_length(SabfState *S, Value t, int line);
int64_t     shared_count(Value t);  // without the lock: for truthiness and printing
int64_t     shared_capacity(Value t);
Value       shared_get(SabfState *S, Value t, Value key, int line);
void        shared_set(SabfState *S, Value t, Value key, Value value, int line);
void        shared_delete(SabfState *S, Value t, Value key, int line);
bool        shared_contains(SabfState *S, Value t, Value key, int line);
Value       shared_keys(SabfState *S, Value t, int line);  // a new list: a snapshot taken under the lock
void        shared_free(SabfState *S, ObjShared *t);
Value       call_shared_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                               const char *const *kwnames, int kwcount, int line);
ObjStream  *new_stream(SabfState *S, const char *name);  // value.c: fd -1, no callbacks yet
Value       stream_next(SabfState *S, Value v, int line);   // the next item, or nil at the end; v rooted
Value       stream_take(SabfState *S, Value v, double until, int line);  // as next: VAL_UNDEF for none by until
void        stream_close(ObjStream *s);
void        raise_inherited(SabfState *S, Obj *o, int line) SABF_NORETURN;  // a worker used a file or stream it inherited
bool        stream_attribute(SabfState *S, Value v, const char *name, Value *out);
Value       call_stream_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                               const char *const *kwnames, int kwcount, int line);
Value       fw_packets(SabfState *S, int argc, Value *args, int line);  // nflog.c
const char *ip_proto_name(int proto);  // nflog.c: 6 -> "tcp"; NULL if it has no name
Value       net_conntrack(SabfState *S, int argc, Value *args, int line);       // conntrack.c
Value       net_conntrack_drop(SabfState *S, int argc, Value *args, int line);
extern const char *const conntrack_params[8];  // keyword-only: family proto src dst sport dport state all
// conntrack.c, shared with netinfo.c: netlink attributes p[0..len) by type (types above max skipped), and
// the src= / dst= / port filters
void nl_attrs(const uint8_t *p, size_t len, const uint8_t **at, size_t *alen, int max);
bool net_addr_in(const ObjAddr *net, int family, const uint8_t *p);  // family 2 or 10, p the address bytes
void net_addr_filter(SabfState *S, const char *fname, const char *what, Value v, ObjAddr *out, int line);
int  net_port_filter(SabfState *S, const char *fname, const char *what, Value v, int line);
// confirm.c: commit-confirmed watchers (fw.apply(confirm=), the net changes). Functions that fail leave
// the error kind and text in err_kind / err for the caller to raise.
typedef struct {
    const char *kind, *noun;  // "fw" / "firewall", "net" / "network"
    char        dir[200], sock[260], last[260];
    ErrorKind   err_kind;
    char        err[400];
} Confirm;
typedef struct {
    // in the watcher process: put things back; false (and why in error) if that failed. why is NULL when asked
    // to, else "deadline" (the time ran out), "SIGTERM" (the watcher was told to end) or "retry" (after a failure)
    bool (*rollback)(void *ctx, const char *why, char *error, size_t size);
    // in the watcher process: a command of the kind's own; writes the reply, may move *deadline; false if unknown
    bool (*command)(void *ctx, const char *cmd, char *reply, size_t size, double *deadline);
    const char *(*what)(void *ctx);  // what the change covers, for status
    void (*prepare)(void *ctx);      // in the watcher process, before it closes every other fd (may be NULL)
    void *ctx;
    int   keep_fd;                   // an fd the watcher keeps (the audit log), or -1
} WatchOps;
bool confirm_init(Confirm *c, const char *kind, const char *noun, bool create);  // create: make the directory
int  confirm_ask(Confirm *c, const char *cmd, char *answer, size_t size, bool quiet);  // 1 answered, 0 no watcher, -1 error
int  confirm_status(Confirm *c, double *left, int *pid, char *what, size_t size, bool quiet);  // 1 pending, 2 rollback failing, 0 none, -1 error
bool confirm_outcome(const Confirm *c, int pid, char *outcome, size_t size);  // what pid's watcher wrote last; false if not it
int  confirm_start(Confirm *c, double seconds, const WatchOps *ops);  // the watcher's pid, or -1

// netinfo.c: reading network state over rtnetlink and sock_diag
Value net_links(SabfState *S, int argc, Value *args, int line);
Value net_link(SabfState *S, int argc, Value *args, int line);
Value net_addresses(SabfState *S, int argc, Value *args, int line);
Value net_routes(SabfState *S, int argc, Value *args, int line);
Value net_route_to(SabfState *S, int argc, Value *args, int line);
Value net_neighbors(SabfState *S, int argc, Value *args, int line);
Value net_sockets(SabfState *S, int argc, Value *args, int line);
extern const char *const sockets_params[8];  // keyword-only: family proto state src dst sport dport processes

// netcfg.c: changing network links, addresses, routes and neighbors over rtnetlink (keyword-only parameters below)
Value net_link_set(SabfState *S, int argc, Value *args, int line);
Value net_link_add(SabfState *S, int argc, Value *args, int line);
Value net_link_del(SabfState *S, int argc, Value *args, int line);
Value net_neighbor_add(SabfState *S, int argc, Value *args, int line);
Value net_neighbor_del(SabfState *S, int argc, Value *args, int line);
Value net_addr_add(SabfState *S, int argc, Value *args, int line);
Value net_addr_del(SabfState *S, int argc, Value *args, int line);
Value net_route_add(SabfState *S, int argc, Value *args, int line);
Value net_route_del(SabfState *S, int argc, Value *args, int line);
Value net_confirm(SabfState *S, int argc, Value *args, int line);
Value net_rollback(SabfState *S, int argc, Value *args, int line);
extern const char *const link_set_params[6];   // up mtu mac master rename confirm
extern const char *const addr_add_params[2];   // peer confirm
extern const char *const addr_del_params[1];   // confirm
extern const char *const route_add_params[7];  // gateway link metric table src type confirm
extern const char *const route_del_params[6];  // gateway link metric table type confirm
extern const char *const link_add_params[12];  // parent id protocol peer mode miimon stp up mtu mac master confirm
extern const char *const link_del_params[1];   // confirm
extern const char *const neighbor_add_params[1];  // confirm
extern const char *const neighbor_del_params[1];  // confirm
ObjString  *fs_read_file(SabfState *S, const char *path, size_t *used, int line);  // pushes the buffer
int         fs_open_read(SabfState *S, const char *path, int line);  // read-checked; the caller closes it
void        fs_write_atomic(SabfState *S, const char *path, ObjString *data, int mode, int line);  // mode -1: keep
int         fs_mode_arg(SabfState *S, const char *fname, Value v, int fallback, int line);  // mode= (nil: fallback)
// An OSError (or the child errno picks) "<what>: <strerror>"
void SABF_NORETURN os_error(SabfState *S, int line, int err, const char *fmt, ...) SABF_PRINTF(4, 5);
// An atomic write in progress (fs.c): fs_atomic_open, writes to fd, then fs_atomic_commit or fs_atomic_abort
typedef struct {
    int      fd;            // -1: none open
    int      dir;           // what target and tmp are relative to: AT_FDCWD, or (restricted) their directory
    size_t   name_at;       // where the names relative to dir start in target and tmp (0 with AT_FDCWD)
    bool     exists;        // the target was there: its owner is kept (as root)
    unsigned mode, uid, gid;
    bool     chown;         // set uid and gid even when not root ((unsigned)-1: leave that one)
    char     target[4096];  // the path, or where its symlink points (resolved when restricted)
    char     tmp[4096 + 32];
} FsAtomic;
void fs_atomic_open(SabfState *S, const char *path, int mode, FsAtomic *a, int line);  // mode -1: keep
int  fs_atomic_write(FsAtomic *a, const char *data, size_t len);  // 0 or errno
void fs_atomic_commit(SabfState *S, FsAtomic *a, const char *path, int line);
void fs_atomic_abort(FsAtomic *a);

typedef struct {
    const char        *name;
    NativeFn           fn;
    const char *const *params;   // as for define_builtin
    int                nparams;
    bool               variadic;
} BuiltinSpec;
typedef struct {
    const char *name;
    int64_t     value;
} NamedInt;
// A namespace of built-ins and int constants (re.I).
void define_namespace(SabfState *S, const char *name, const BuiltinSpec *specs, int count,
                      const NamedInt *constants, int nconstants);
#define AGE_SPECS 5
extern const BuiltinSpec age_specs[AGE_SPECS];  // age.c: crypto.encrypt, decrypt, ... (the age format)

// value.c
static inline Value make_int(int64_t i) { Value v; v.type = VAL_INT; v.as.i = i; return v; }
static inline Value make_float(double f) { Value v; v.type = VAL_FLOAT; v.as.f = f; return v; }
static inline Value make_bool(int boolean) { Value v; v.type = VAL_BOOL; v.as.i = boolean ? 1 : 0; return v; }
static inline Value make_nil(void) { Value v; v.type = VAL_NIL; v.as.i = 0; return v; }
static inline Value make_undef(void) { Value v; v.type = VAL_UNDEF; v.as.i = 0; return v; }
Value make_string(SabfState *S, const char *s, size_t len);
Value make_bytes(SabfState *S, const unsigned char *data, size_t len);
Value make_text(SabfState *S, const char *s, size_t len, size_t length);  // s is valid UTF-8 of `length` chars
ObjString *new_string(SabfState *S, ValueType type, size_t len, size_t length);  // chars left to fill in
Value string_value(ObjString *str);
Value concat_strings(SabfState *S, ValueType type, ObjString *a, ObjString *b);
Value repeat_value(SabfState *S, Value v, int64_t count, int line);  // "-" * 40, [0] * 8; v must be rooted
Value new_list(SabfState *S, int capacity);
Value make_tuple(Value list);  // turns a new list nothing else has seen yet into a tuple
Value list_concat(SabfState *S, ObjList *a, ObjList *b);
ObjEnv *new_env(SabfState *S, int count, ObjEnv *parent);
uint64_t range_length(const ObjRange *r);  // can pass INT64_MAX: range(-2**63, 2**63 - 1), as in Python
// Item i of a range (i < range_length), in uint64 arithmetic: i * step can pass int64 when the item doesn't.
static inline int64_t range_item(const ObjRange *r, uint64_t i) {
    return (int64_t)((uint64_t)r->start + i * (uint64_t)r->step);
}
const char *value_type_to_string(ValueType type);
static inline int is_number(Value v) { return v.type == VAL_INT || v.type == VAL_FLOAT || v.type == VAL_BOOL; }
static inline double as_float(Value v) { return v.type == VAL_FLOAT ? v.as.f : (double)v.as.i; }
// An int, or a bool (which counts as 0 / 1 wherever an int is taken, as in Python: lst[true], range(true))
static inline bool int_like(Value v) { return v.type == VAL_INT || v.type == VAL_BOOL; }
int   is_truthy(Value v);
int   values_equal(SabfState *S, Value a, Value b);
void  format_float(double d, char *buf, size_t size);
#define FIXED_TEXT 103  // format_fixed()'s buf
int   format_fixed(double a, int decimals, bool point, char *buf);  // "%.*f" or -1: use snprintf
int   int_to_text(int64_t n, char *buf);  // decimal, buf >= 21 bytes; returns the length
double fast_strtod(const char *s, char **end);  // strtod, faster for common decimals
void  scratch_reset(SabfState *S);
void  scratch_append(SabfState *S, const char *s, size_t len);
// scratch_append inlined for hot loops (json, format_value): a piece that fits is copied right here.
static inline void scratch_add(SabfState *S, const char *s, size_t len) {
    if (len < S->scratch_cap - S->scratch_len) {
        memcpy(S->scratch + S->scratch_len, s, len);
        S->scratch_len += len;
        S->scratch[S->scratch_len] = '\0';
    } else {
        scratch_append(S, s, len);
    }
}
char *scratch_extend(SabfState *S, size_t len);  // appends len bytes to fill in; moves S->scratch
void  format_value(SabfState *S, Value v, bool repr);  // appends to S->scratch; v must be rooted
void  append_quoted(SabfState *S, const char *s, size_t len, bool bytes);  // "a\n", b"\xff" to S->scratch
// Text from elsewhere (a server's reason, a request header) for a log line or error message: control characters
// as \x1b, cut to fit out (size >= 1); returns out
char *safe_text(char *out, size_t size, const char *in, size_t len);
Value value_to_string(SabfState *S, Value v);           // str(v); v must be rooted
Value iterable_to_list(SabfState *S, Value v, int line); // a new list of v's items; v must be rooted

void  list_append(SabfState *S, ObjList *lst, Value item);
int   list_find(SabfState *S, ObjList *lst, Value item, int start, int stop);
// s as a C string for a name handed to the OS or a library (a link, zone, unit, user): a NUL inside is a ValueError
// "<fname>() <what> contains a NUL character", since everything after it would be silently dropped.
const char *c_text(SabfState *S, Value s, const char *fname, const char *what, int line);
int   list_index(SabfState *S, ObjList *lst, Value item, int64_t start, int64_t stop, int line);
int   list_count(SabfState *S, ObjList *lst, Value item);
void  list_reverse(ObjList *lst);
void  list_remove(SabfState *S, ObjList *lst, Value item, int line);
void  list_insert(SabfState *S, ObjList *lst, int64_t index, Value item);
Value list_pop(SabfState *S, ObjList *lst, int64_t index, int line);
Value list_get(SabfState *S, ObjList *lst, int64_t index, int line);
void  list_set(SabfState *S, ObjList *lst, int64_t index, Value value, int line);
Value list_slice(SabfState *S, ObjList *lst, int64_t start, int64_t step, int64_t count);  // lst rooted
void  list_delete_slice(ObjList *lst, int64_t start, int64_t step, int64_t count);
void  list_assign_slice(SabfState *S, ObjList *lst, int64_t start, int64_t step, int64_t count, ObjList *items,
                        int line);  // both rooted; items isn't lst
void  list_clear(ObjList *lst);
Value list_copy(SabfState *S, ObjList *lst);
void  list_extend(SabfState *S, ObjList *lst, Value items, int line);  // any iterable; both rooted
void  list_delete(ObjList *lst, int64_t start, int64_t end);  // del lst[start:end]

// strings.c: string and bytes methods, indexing, f-string formatting, encode/decode.
// Targets and arguments must be rooted.
typedef struct FormatSpec {
    uint32_t fill;       // a character
    char     align;      // '<' '>' '^' '=' or 0 for the type's default
    char     sign;       // '+' '-' ' ' or 0
    bool     alternate;  // '#': 0x / 0o / 0b prefixes, keep the point in 'g'
    bool     zero;       // '0' before the width
    char     grouping;   // ',' or '_' or 0
    char     type;       // s d b o x X e E f F g G % or 0
    bool     fill_given;
    int      width;      // 0 if not given
    int      precision;  // -1 if not given
} FormatSpec;

#define FORMAT_NUMBER_MAX 100000  // largest width or precision in a format spec

const char *parse_format_spec(const char *spec, size_t len, FormatSpec *out);  // NULL or an error
Value format_with_spec(SabfState *S, Value v, const FormatSpec *spec, int line);
Value call_string_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                         const char *const *kwnames, int kwcount, int line);
int   string_method_index(const char *name, bool bytes);
// For tools/inventory.c: each_method() calls fn for every method of every type (interp.c, strings.c)
typedef void (*MethodFn)(void *ctx, const char *type, const char *name, const char *const *params, int nparams);
void  each_method(MethodFn fn, void *ctx);
void  each_string_method(MethodFn fn, void *ctx);
Value call_string_method_at(SabfState *S, int index, Value target, Value *args, int argc,
                            const char *const *kwnames, int kwcount, int line);
Value string_index(SabfState *S, Value str, int64_t index, int line);
Value string_slice(SabfState *S, Value str, int64_t start, int64_t step, int64_t count);  // str rooted
bool  string_contains(SabfState *S, Value item, Value container, int line);
void  number_text(SabfState *S, Value text);  // int()/float(): trimmed text, digits as ASCII, into scratch

// helpers shared by the built-ins (interp.c)
void    expect_argc(SabfState *S, const char *name, int argc, int min, int max, int line);
int64_t expect_int_arg(SabfState *S, const char *name, Value v, int line);
int     bind_keywords(SabfState *S, const char *fname, const char *const *names, int n, bool variadic,
                      Value *args, int argc, const char *const *kwnames, int kwcount, int line);

// dict.c. Functions that add keys may allocate, so the dict, key and value must be rooted.
void  seed_hash(SabfState *S);
Value new_dict(SabfState *S);
void  check_key(SabfState *S, Value key, int line);  // TypeError unless key can be a dict key
uint64_t siphash13(const uint64_t key[2], const unsigned char *in, size_t len);  // dict.c
bool  dict_get(SabfState *S, ObjDict *d, Value key, Value *out);  // key must already be checked
void  dict_set(SabfState *S, ObjDict *d, Value key, Value value, int line);
bool  dict_remove(SabfState *S, ObjDict *d, Value key, Value *out);  // out may be NULL
void  dict_clear(SabfState *S, ObjDict *d);
Value dict_copy(SabfState *S, ObjDict *d);
bool  dicts_equal(SabfState *S, ObjDict *a, ObjDict *b);
size_t dict_alloc_size(int capacity);

#endif // SABF_LANG_H
