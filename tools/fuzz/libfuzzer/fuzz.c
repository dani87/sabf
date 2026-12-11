// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// libFuzzer driver (built by tools/fuzz/libfuzzer/build.sh). SABF_FUZZ picks the target:
//
//   parse        the input is a script: lexer, parser and resolver only, nothing runs
//   script       the input is a script, run under sabf_restrict() with nothing allowed, a memory limit and a
//                time limit (parallel, journal, sleep, wait_for and serve are set to nil first)
//   tzif         the input is a TZif file, zone "Fuzz" in a TZDIR of its own; a fresh state per input (zones are
//                cached by name) runs tzif_script on it
//   FILE.sab     FILE defines target(data); each input is passed to it as bytes
//
// In the last mode the driver also listens on a unix socket, whose path the script finds in FUZZ_SOCKET and may
// connect to (http's unix=, or a D-Bus address). For each connection it reads once (the request), sends what
// follows the input's first NUL byte (all of it when there is none), ends its side and waits for the client to
// close, so the input plays the server.
// The session bus address points there too, and reading systemd units is allowed: systemd.unit(name, user=true)
// talks to the input.
//
// An error the script raises is an ordinary outcome. A target reports a broken property with
// sys.exit("FUZZ: what"), which aborts, as do crashes, sanitizer reports and memory past the limit outside the
// heap SABF counts.

#define _GNU_SOURCE  // setenv, SOCK_CLOEXEC, MSG_NOSIGNAL
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "ast.h"
#include "lang.h"
#include "sabf.h"

#define MEMORY_LIMIT (32u << 20)  // small enough that one built-in call on all of it stays under -timeout=10
#define TIME_LIMIT   2.0  // seconds; the TimeoutError is an ordinary outcome

enum { MODE_CALL, MODE_PARSE, MODE_SCRIPT, MODE_TZIF };
static int mode;
static SabfState *T;  // MODE_CALL: the state that holds target(), kept between inputs
static int target_slot;

// The server: reply holds what the next connections get (a copy, as libFuzzer's data lasts one call)
static char            sock_path[64];
static int             listen_fd = -1;
static pthread_mutex_t reply_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t        *reply;
static size_t          reply_len, reply_cap;

static void set_reply(const uint8_t *data, size_t size) {
    const uint8_t *nul = memchr(data, 0, size);
    if (nul) {
        size -= (size_t)(nul + 1 - data);
        data = nul + 1;
    }
    pthread_mutex_lock(&reply_lock);
    if (size > reply_cap) {
        uint8_t *p = realloc(reply, size);
        if (!p) abort();
        reply = p;
        reply_cap = size;
    }
    if (size) memcpy(reply, data, size);
    reply_len = size;
    pthread_mutex_unlock(&reply_lock);
}

static void *serve(void *arg) {
    (void)arg;
    uint8_t *out = NULL;
    for (;;) {
        int c = accept(listen_fd, NULL, NULL);
        if (c < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            return NULL;
        }
        // Read the request (one read: a client that waits for more gets EOF), then send the reply
        char buf[65536];
        struct pollfd p = {c, POLLIN, 0};
        if (poll(&p, 1, 1000) > 0) (void)!read(c, buf, sizeof buf);
        pthread_mutex_lock(&reply_lock);
        size_t n = reply_len;
        if (n) {
            uint8_t *o = realloc(out, n);
            if (!o) abort();
            out = o;
            memcpy(out, reply, n);
        }
        pthread_mutex_unlock(&reply_lock);
        for (size_t done = 0; done < n;) {
            ssize_t k = send(c, out + done, n - done, MSG_NOSIGNAL);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) break;  // the client gave up
            done += (size_t)k;
        }
        // End of reply, but stay until the client closes: it may still write (D-Bus sends Hello after AUTH), and
        // writing to a closed unix socket fails even though the reply is waiting to be read
        shutdown(c, SHUT_WR);
        while (poll(&p, 1, 5000) > 0 && read(c, buf, sizeof buf) > 0) {}
        close(c);
    }
}

static void remove_socket(void) {
    unlink(sock_path);
}

static void start_server(SabfState *S) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(sock_path, sizeof sock_path, "/tmp/sabf-fuzz-%ld.sock", (long)getpid());
    memcpy(a.sun_path, sock_path, strlen(sock_path) + 1);
    unlink(sock_path);
    listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd < 0 || bind(listen_fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(listen_fd, 16) != 0) {
        perror(sock_path);
        exit(2);
    }
    atexit(remove_socket);
    pthread_t t;
    if (pthread_create(&t, NULL, serve, NULL) != 0) abort();
    pthread_detach(t);
    char line[128];
    snprintf(line, sizeof line, "unix:path=%s", sock_path);
    setenv("DBUS_SESSION_BUS_ADDRESS", line, 1);
    setenv("XDG_RUNTIME_DIR", "/nonexistent", 1);  // no direct connection to a user manager
    snprintf(line, sizeof line, "FUZZ_SOCKET = \"%s\"\n", sock_path);
    if (sabf_allow(S, SABF_ALLOW_NET, sock_path) != SABF_OK || sabf_allow(S, SABF_ALLOW_SYS, "systemd") != SABF_OK ||
        sabf_run(S, line) != SABF_OK) {
        fprintf(stderr, "%s\n", sabf_error(S));
        exit(2);
    }
}

static const char *const prelude = "parallel = nil\njournal = nil\nsleep = nil\nwait_for = nil\nserve = nil\n";

static SabfState *new_state(void) {
    SabfState *S = sabf_new();
    if (!S || sabf_restrict(S) != SABF_OK) abort();
    sabf_set_memory_limit(S, MEMORY_LIMIT);
    return S;
}

static void check_exit(SabfState *S, int status) {
    if (status == SABF_EXIT && strncmp(sabf_error(S), "FUZZ:", 5) == 0) {
        fprintf(stderr, "%s\n", sabf_error(S));
        abort();
    }
}

// Times far back, around now, past 2038 (the footer's rule) and near year 9999; local times in and around the
// usual DST changes; each step on its own, as the zone may fail any of them
static const char *const tzif_script =
    "def each(f, xs):\n"
    "    for x in xs:\n"
    "        try:\n"
    "            f(x)\n"
    "        except Error:\n"
    "            pass\n"
    "def instant(s):\n"
    "    t = time.unix(s, zone=\"Fuzz\")\n"
    "    str(t)\n"
    "    t.format(\"%Z %z %c\")\n"
    "    (t + 3600).offset\n"
    "    t.replace(hour=2)\n"
    "def local(ymdh):\n"
    "    t = time.at(ymdh[0], ymdh[1], ymdh[2], ymdh[3], 30, zone=\"Fuzz\")\n"
    "    str(t)\n"
    "    t.utc().in_zone(\"Fuzz\").offset\n"
    "each(instant, [-62135596800, -2208988800, -1, 0, 1000000000, 1774746000, 1792890000, 2500000000, 4102444800,"
    " 253402300799])\n"
    "each(local, [[2026, 3, 29, 2], [2026, 10, 25, 2], [2026, 3, 8, 2], [2026, 11, 1, 1], [1900, 1, 1, 0],"
    " [2100, 7, 1, 12], [9999, 12, 31, 23]])\n"
    "each(lambda s: time.parse(s, \"%Y-%m-%d %H:%M\", zone=\"Fuzz\"), [\"2026-03-29 02:30\", \"2040-10-28 02:30\"])\n";
static char tz_dir[64], tz_file[96];

static void remove_tz_dir(void) {
    unlink(tz_file);
    rmdir(tz_dir);
}

static void tzif_input(const uint8_t *data, size_t size) {
    int fd = open(tz_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) abort();
    for (size_t done = 0; done < size;) {
        ssize_t k = write(fd, data + done, size - done);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) abort();
        done += (size_t)k;
    }
    close(fd);
    SabfState *S = new_state();
    if (sabf_allow(S, SABF_ALLOW_READ, tz_dir) != SABF_OK) abort();
    S->deadline = monotonic_seconds() + TIME_LIMIT;
    S->deadline_limit = TIME_LIMIT;
    check_exit(S, sabf_run(S, tzif_script));
    sabf_free(S);
}

typedef struct {
    const uint8_t *data;
    size_t         size;
} Input;

static void call_target(SabfState *S, const void *arg) {
    const Input *in = arg;
    S->deadline = monotonic_seconds() + TIME_LIMIT;
    S->deadline_limit = TIME_LIMIT;
    S->deadline_ticks = 0;
    push(S, make_bytes(S, in->data, in->size));
    sabf_call(S, S->globals[target_slot], &S->stack[S->sp - 1], 1, 0);
}

// As serve_protected() in serve.c: what an error part way through a call leaves behind is put back, so the
// state can take the next input
static int protected_target(SabfState *S, const Input *in) {
    int sp = S->sp, depth = S->depth, frames = S->frame_count, line = S->line;
    Value handling = S->handling;
    int status = protected_call(S, call_target, in);
    S->deadline = 0;
    S->sp = sp;
    S->depth = depth;
    S->frame_count = frames;
    S->line = line;
    S->handling = handling;
    S->return_value = make_nil();
    S->err_details = make_nil();
    S->err_text = make_nil();
    return status;
}

static void parse_only(SabfState *S, const void *arg) {
    resolve_program(S, parse_program(S, arg, 0));
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    const char *what = getenv("SABF_FUZZ");
    if (!what || !*what) {
        fprintf(stderr, "set SABF_FUZZ to parse, script or a target file\n");
        exit(2);
    }
    if (strcmp(what, "parse") == 0) mode = MODE_PARSE;
    else if (strcmp(what, "script") == 0) mode = MODE_SCRIPT;
    else if (strcmp(what, "tzif") == 0) {
        mode = MODE_TZIF;
        snprintf(tz_dir, sizeof tz_dir, "/tmp/sabf-fuzz-tz-XXXXXX");
        if (!mkdtemp(tz_dir)) {
            perror(tz_dir);
            exit(2);
        }
        snprintf(tz_file, sizeof tz_file, "%s/Fuzz", tz_dir);
        atexit(remove_tz_dir);
        setenv("TZDIR", tz_dir, 1);
    }
    else {
        mode = MODE_CALL;
        T = new_state();
        start_server(T);
        if (sabf_run_file(T, what) != SABF_OK) {
            fprintf(stderr, "%s\n", sabf_error(T));
            exit(2);
        }
        target_slot = global_slot(T, "target", 6);
        if (T->globals[target_slot].type != VAL_FUNCTION) {
            fprintf(stderr, "%s doesn't define target(data)\n", what);
            exit(2);
        }
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (mode == MODE_CALL) {
        Input in = {data, size};
        set_reply(data, size);
        check_exit(T, protected_target(T, &in));
        return 0;
    }
    if (mode == MODE_TZIF) {
        tzif_input(data, size);
        return 0;
    }
    char *source = malloc(size + 1);
    if (!source) return 0;
    memcpy(source, data, size);
    source[size] = '\0';
    SabfState *S = new_state();
    if (mode == MODE_PARSE) {
        protected_call(S, parse_only, source);
    } else if (sabf_run(S, prelude) == SABF_OK) {
        S->deadline = monotonic_seconds() + TIME_LIMIT;
        S->deadline_limit = TIME_LIMIT;
        sabf_run(S, source);
    }
    sabf_free(S);
    free(source);
    return 0;
}
