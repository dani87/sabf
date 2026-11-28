// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Modules: `import lib.nginx as nginx` loads lib/nginx.sab. Every import in the program is found, parsed and
// resolved before anything runs (imports are only allowed at the top level of a file), so a missing module
// or a syntax error anywhere stops the script before it changes anything. A module's body runs once, the
// first time an import of it executes (interp.c). Modules are found in the importing file's directory, then
// in SABF_PATH, then in the directories given to sabf_set_path(), and are kept by real path, so a file
// reached through two names is one module. Built-in namespaces (json, fs, ...) can be imported too, and a
// json.sab never shadows one. Each file gets an index in S->files, which goes into the high bits of its
// lines (FILE_SHIFT), so an error can say where it happened.

#define _XOPEN_SOURCE 700
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ast.h"

#define IMPORT_DEPTH_MAX 100  // a module importing a module importing ...

// ---- lines and files ----

const char *line_file(const SabfState *S, int line) {
    int file = line >> FILE_SHIFT;
    if (line <= 0 || file <= 0 || file >= S->file_count) return NULL;
    return S->files[file];
}

void line_text(const SabfState *S, int line, char *buf, size_t size) {
    const char *file = line_file(S, line);
    if (file) snprintf(buf, size, "line %d in %.300s", LINE_NUMBER(line), file);
    else snprintf(buf, size, "line %d", LINE_NUMBER(line));
}

static char *arena_text(SabfState *S, const char *s, size_t len) {
    char *copy = arena_alloc(S, len + 1);
    memcpy(copy, s, len);
    copy[len] = '\0';
    return copy;
}

static void files_init(SabfState *S) {
    if (S->files) return;
    S->files = calloc(FILES_MAX, sizeof(char *));
    if (!S->files) sabf_raise(S, ERR_MEMORY, 0, "Out of memory");
    S->file_count = 1;
}

// The main script's path (NULL for source without one), for its lines' file index 0
void set_main_file(SabfState *S, const char *path) {
    files_init(S);
    S->files[0] = path ? arena_text(S, path, strlen(path)) : NULL;
}

// Where a file's imports are looked for: its directory, or the real file's when it's a symlink (a script
// linked into /usr/local/bin finds the modules next to it)
const char *source_dir(SabfState *S, const char *path) {
    struct stat st;
    char real[PATH_MAX];
    if (lstat(path, &st) == 0 && S_ISLNK(st.st_mode) && realpath(path, real)) path = real;
    const char *slash = strrchr(path, '/');
    if (!slash) return ".";
    if (slash == path) return "/";
    return arena_text(S, path, (size_t)(slash - path));
}

// The text of a file, malloc'd and NUL-terminated, or NULL with errno set
char *read_source(const char *path, bool resolved) {
    int fd = resolved ? open_no_symlinks(path, O_RDONLY) : open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    int err = fstat(fd, &st) != 0 ? errno : S_ISDIR(st.st_mode) ? EISDIR : !S_ISREG(st.st_mode) ? EINVAL : 0;
    if (err) {
        close(fd);
        errno = err;
        return NULL;
    }
    size_t cap = (size_t)st.st_size + 1, len = 0;
    char *buf = malloc(cap);
    for (;;) {
        if (!buf) {
            close(fd);
            errno = ENOMEM;
            return NULL;
        }
        if (len + 1 == cap) {  // it grew since fstat
            char *bigger = realloc(buf, cap * 2);
            if (!bigger) free(buf);
            buf = bigger;
            cap *= 2;
            continue;
        }
        ssize_t n = read(fd, buf + len, cap - 1 - len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            int err = errno;
            free(buf);
            close(fd);
            errno = err;
            return NULL;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    close(fd);
    buf[len] = '\0';
    return buf;
}

// ---- built-ins ----

int builtin_index(const SabfState *S, const char *name) {
    for (int i = 0; i < S->builtin_count; ++i)
        if (strcmp(S->global_names[i], name) == 0) return i;
    return -1;
}

void set_builtin(SabfState *S, const char *name, Value v) {
    define_global(S, name, v);
    int i = builtin_index(S, name);
    if (i >= 0) S->builtins[i] = v;
}

// ---- finding modules ----

// Each directory in a colon-separated list, in order; empty entries are skipped
static const char *next_dir(const char **list, size_t *len) {
    const char *p = *list;
    while (p && *p == ':') p++;
    if (!p || !*p) return NULL;
    const char *end = strchr(p, ':');
    *len = end ? (size_t)(end - p) : strlen(p);
    *list = p + *len;
    return p;
}

// In a sandbox, whether real (resolved) lies inside the directory dir (dlen bytes) once that is resolved too: a
// module found there can't be a symlink planted to lead to a file outside it (S-10)
static bool stays_in(const char *dir, size_t dlen, const char *real) {
    char d[PATH_MAX], rdir[PATH_MAX];
    if (dlen >= sizeof(d)) return false;
    memcpy(d, dir, dlen);
    d[dlen] = '\0';
    if (!realpath(d, rdir)) return false;
    size_t n = strlen(rdir);
    if (n == 1) return real[0] == '/';  // "/"
    return strncmp(real, rdir, n) == 0 && real[n] == '/';
}

// dir/rel.sab into out if it's a file (rel.sab for the directory ".")
static bool try_dir(const char *dir, size_t dlen, const char *rel, char *out, size_t size) {
    int n = dlen == 1 && dir[0] == '.' ? snprintf(out, size, "%s.sab", rel)
                                       : snprintf(out, size, "%.*s/%s.sab", (int)dlen, dir, rel);
    if (n < 0 || (size_t)n >= size) return false;
    struct stat st;
    return stat(out, &st) == 0 && S_ISREG(st.st_mode);
}

static void add_text(char *buf, size_t size, size_t *len, const char *s, size_t n) {
    if (*len >= size) return;
    int w = snprintf(buf + *len, size - *len, "%s%.*s", *len ? ", " : "", (int)n, s);
    if (w > 0) *len += (size_t)w;
}

// The path of the module `name` ("lib.nginx" is lib/nginx.sab) into found, and the directory it was found in
// (*where, *wlen bytes), or an ImportError
static void find_module(SabfState *S, const char *name, const char *dir, char *found, size_t size,
                        const char **where, size_t *wlen, int line) {
    char rel[256];
    snprintf(rel, sizeof(rel), "%s", name);
    for (char *p = rel; *p; ++p)
        if (*p == '.') *p = '/';
    *where = dir;
    *wlen = dir ? strlen(dir) : 0;
    if (dir && try_dir(dir, *wlen, rel, found, size)) return;
    const char *lists[2] = {S->sabf_path, S->embed_path};
    char searched[400];
    size_t slen = 0;
    if (dir) add_text(searched, sizeof(searched), &slen, dir, strlen(dir));
    for (int k = 0; k < 2; ++k) {
        const char *list = lists[k], *d;
        size_t dlen;
        while ((d = next_dir(&list, &dlen))) {
            if (try_dir(d, dlen, rel, found, size)) {
                *where = d;
                *wlen = dlen;
                return;
            }
            add_text(searched, sizeof(searched), &slen, d, dlen);
        }
    }
    // my_lib next to a my-lib.sab: the file needs a name that can be imported
    char dashed[256];
    snprintf(dashed, sizeof(dashed), "%s", rel);
    bool changed = false;
    for (char *p = dashed; *p; ++p)
        if (*p == '_') *p = '-', changed = true;
    if (changed && dir && try_dir(dir, strlen(dir), dashed, found, size))
        sabf_raise(S, ERR_IMPORT, line, "No module named '%s': %.300s is there, but a module's file name can't "
                   "contain '-' (rename it to %s.sab)", name, found, rel);
    if (!slen)
        sabf_raise(S, ERR_IMPORT, line, "No module named '%s' (no directory to look in: set SABF_PATH)", name);
    sabf_raise(S, ERR_IMPORT, line, "No module named '%s' (looked for %s.sab in %s)", name, rel, searched);
}

// The modules being loaded, from the main script up: for "Import cycle: a.sab -> b.sab -> a.sab"
typedef struct Chain {
    const char         *path;
    ObjModule          *mod;  // NULL for the main script
    const struct Chain *up;
    int                 depth;
} Chain;

static void SABF_NORETURN cycle_error(SabfState *S, ObjModule *m, const Chain *chain, int line) {
    const Chain *items[IMPORT_DEPTH_MAX + 2];
    int n = 0;
    for (const Chain *c = chain; c; c = c->up) {
        items[n++] = c;
        if (c->mod == m) break;
    }
    char text[600];
    size_t len = 0;
    for (int i = n - 1; i >= 0 && len < sizeof(text); --i) {
        int w = snprintf(text + len, sizeof(text) - len, "%.200s -> ", items[i]->path);
        if (w > 0) len += (size_t)w;
    }
    sabf_raise(S, ERR_IMPORT, line, "Import cycle: %s%.200s", text, m->path);
}

// The module for `name`: one loaded before (the same real file), or a new one, not loaded yet
static ObjModule *find_or_new(SabfState *S, const char *name, const char *dir, const Chain *chain, int line) {
    char found[PATH_MAX], real[PATH_MAX];
    const char *where;
    size_t wlen;
    find_module(S, name, dir, found, sizeof(found), &where, &wlen, line);
    if (!realpath(found, real))
        sabf_raise(S, ERR_IMPORT, line, "Can't load module '%s' from %.300s: %s", name, found, strerror(errno));
    if (S->guard.restricted && !stays_in(where, wlen, real))
        sabf_raise(S, ERR_IMPORT, line, "Can't load module '%s' from %.300s: in a sandbox a module can't lead outside "
                   "the directory it was found in (%.*s)", name, found, (int)(wlen > 300 ? 300 : wlen), where);
    for (int i = 0; i < S->module_count; ++i) {
        ObjModule *m = S->modules[i];
        if (strcmp(m->real, real) != 0) continue;
        if (m->state == MODULE_LOADING) cycle_error(S, m, chain, line);
        return m;
    }
    if (S->file_count >= FILES_MAX)
        sabf_raise(S, ERR_IMPORT, line, "Too many modules (more than %d)", FILES_MAX - 1);
    if (S->module_count == S->module_capacity) {
        int capacity = S->module_capacity ? S->module_capacity * 2 : 8;
        ObjModule **modules = realloc(S->modules, sizeof(ObjModule *) * (size_t)capacity);
        if (!modules) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
        S->modules = modules;
        S->module_capacity = capacity;
    }
    const char *name_c = arena_text(S, name, strlen(name));
    const char *path_c = arena_text(S, found, strlen(found));
    const char *real_c = arena_text(S, real, strlen(real));
    const char *dir_c = source_dir(S, found);
    ObjModule *m = (ObjModule *)alloc_obj(S, sizeof(ObjModule), VAL_MODULE);
    m->name = name_c;
    m->path = path_c;
    m->real = real_c;
    m->dir = dir_c;
    m->state = MODULE_LOADING;
    m->program = NULL;
    m->names = NULL;
    m->own = NULL;
    m->builtin = NULL;
    m->count = 0;
    m->env = NULL;
    S->modules[S->module_count++] = m;  // rooted from here on
    m->file = S->file_count;
    S->files[S->file_count++] = path_c;
    return m;
}

static bool module_binds(const ObjModule *m, const char *name) {
    for (int i = 0; i < m->count; ++i)
        if (m->own[i] && strcmp(m->names[i], name) == 0) return true;
    return false;
}

static void load_block(SabfState *S, Block *body, const char *dir, const Chain *chain);

static ObjModule *load_module(SabfState *S, const char *name, const char *dir, const Chain *chain, int line) {
    if (chain->depth >= IMPORT_DEPTH_MAX)
        sabf_raise(S, ERR_IMPORT, line, "Imports nested too deeply (more than %d levels)", IMPORT_DEPTH_MAX);
    ObjModule *m = find_or_new(S, name, dir, chain, line);
    if (m->program) return m;  // loaded before

    char *volatile source = read_source(S->guard.restricted ? m->real : m->path, S->guard.restricted);
    if (!source && errno == ENOMEM) sabf_raise(S, ERR_MEMORY, line, "Out of memory");  // as sabf_run_file()
    if (!source)
        sabf_raise(S, ERR_IMPORT, line, "Can't read module '%s' from %.300s: %s", name, m->path, strerror(errno));
    jmp_buf on_error;
    jmp_buf *outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        free(source);
        sabf_rethrow(S);
    }
    m->program = parse_program(S, source, m->file);
    S->error_jmp = outer;
    free(source);

    Chain here = {m->path, m, chain, chain->depth + 1};
    load_block(S, &m->program->body, m->dir, &here);
    resolve_module(S, m);
    m->state = MODULE_LOADED;
    return m;
}

static void load_block(SabfState *S, Block *body, const char *dir, const Chain *chain) {
    for (int i = 0; i < body->count; ++i) {
        Stmt *st = body->stmts[i];
        if (st->kind != STMT_IMPORT) continue;  // imports are only allowed at the top level
        for (int j = 0; j < st->as.import.count; ++j) {
            ImportName *n = &st->as.import.names[j];
            int b = strchr(n->module, '.') ? -1 : builtin_index(S, n->module);
            if (b >= 0 && S->builtins[b].type == VAL_NAMESPACE) {  // import json
                n->mod = NULL;
                n->builtin = S->builtins[b];
                if (!n->member) continue;
                ObjNamespace *ns = AS_NAMESPACE(n->builtin);
                bool has = false;
                for (int k = 0; k < ns->count && !has; ++k) has = strcmp(ns->names[k], n->member) == 0;
                if (!has) check_built(S, ns, n->member, st->line);
                if (!has)
                    sabf_raise(S, ERR_IMPORT, st->line, "Cannot import name '%s' from '%s' (a built-in namespace)",
                               n->member, n->module);
                continue;
            }
            n->mod = load_module(S, n->module, dir, chain, st->line);
            if (n->member && !module_binds(n->mod, n->member))
                sabf_raise(S, ERR_IMPORT, st->line, "Cannot import name '%s' from '%s' (%.300s)", n->member,
                           n->module, n->mod->path);
        }
    }
}

// Modules that failed to load are forgotten, so a later sabf_run() tries them again
static void forget_failed(SabfState *S) {
    int kept = 0;
    for (int i = 0; i < S->module_count; ++i)
        if (S->modules[i]->state != MODULE_LOADING) S->modules[kept++] = S->modules[i];
    S->module_count = kept;
}

void load_imports(SabfState *S, Program *program, const char *dir) {
    files_init(S);
    Chain top = {S->files[0] ? S->files[0] : "<script>", NULL, NULL, 0};
    jmp_buf on_error;
    jmp_buf *outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        forget_failed(S);
        sabf_rethrow(S);
    }
    load_block(S, &program->body, dir, &top);
    S->error_jmp = outer;
}
