// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Internal: the server shared by serve.auth() and serve.http() (serve.c, HTTP) and serve.spoe() (spoe.c, HAProxy's
// SPOP): listening sockets, the poll() loop, connections, the stop signals and hook calls.

#ifndef SABF_SERVE_H
#define SABF_SERVE_H

#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include "lang.h"

enum {
    LISTEN_MAX = 16,        // sockets (addresses a name resolves to, or systemd's)
    CONN_MAX = 1024,        // connections at once; more wait in the backlog
    HEAD_MAX = 64 * 1024,   // request line + headers (431 past it)
    HEADERS_MAX = 100,      // header lines (431 past it)
    BODY_MAX = 1024 * 1024  // request body (413 past it)
};
#define PARTIAL_SECONDS 10.0  // a request (or frame) must arrive within this, once it began
#define IDLE_SECONDS 60.0     // a kept-alive HTTP connection with nothing to do is closed after this
#define WRITE_SECONDS 10.0    // a response must be taken within this
#define PASS_REQUESTS 16      // serve.auth: pipelined requests one connection gets handled per pass
#define PASS_OUT (64 * 1024)  // serve.auth: no more are handled while this much of the answers is unsent

typedef struct {
    int      fd;
    char    *in;          // what arrived and wasn't handled yet: in[0..len)
    size_t   len, cap;
    char    *out;         // what's left to send: out[off..out_len)
    size_t   out_len, out_off, out_cap;
    double   until;       // monotonic: closed if nothing happens by then; 0 = never (an SPOP connection)
    double   started;     // spoe.c: when the frame in `in` (or the connection) began
    uint32_t frame_max;   // spoe.c: the max-frame-size agreed on; 0 = no HELLO yet
    bool     close_after; // close once out is sent
    bool     more;        // serve.auth: complete requests may be waiting in `in` (polled for POLLOUT, ready at once)
    bool     ended;       // serve.http: the client shut down its side; the requests that came in full are answered
    short    watched;     // serve.http: the poll events its epoll fd watches this connection for
    unsigned char peer[16];  // the client's address (IPv4: the first 4 bytes), for serve.http's req.client
    int      peer_family;    // AF_INET or AF_INET6; 0 for a unix socket
} Conn;

struct Serve {
    const char *name;  // "serve.auth", "serve.spoe" or "serve.http", for messages
    bool     spoe;
    sigset_t old_mask;
    int      sfd;  // signalfd for SIGTERM / SIGINT
    int      listen[LISTEN_MAX];
    int      nlisten;
    char     unix_path[sizeof(((struct sockaddr_un *)0)->sun_path)];  // our socket file, removed at the end
    char     unix_name[sizeof(((struct sockaddr_un *)0)->sun_path)];  // the same, relative to unix_dir
    int      unix_dir;  // AT_FDCWD, or in a sandbox the socket's checked directory (unix_at), held to the end
    dev_t    unix_dev;
    ino_t    unix_ino;
    Conn    *conns;
    int      nconns;
    struct pollfd *fds;
    short   *revents;  // what poll() said about each connection
    char    *buf;      // a response being built
    size_t   buf_len, buf_cap;
    double   accept_after;  // out of file descriptors: accept() again from then on
    bool     stopping;
};
typedef struct Serve Serve;

typedef struct {
    Value  fn;       // serve.auth: a function; serve.spoe: a function or a dict of them
    double timeout;  // seconds a hook may take
    bool   allow_on_error;
    int    line;
} ServeOptions;

bool  serve_grow(char **p, size_t *cap, size_t need);  // false if out of memory
void  serve_queue(Conn *c, const char *data, size_t len);
bool  serve_flush(Conn *c);  // sends what it can; false if the connection broke
void  serve_buf(SabfState *S, Serve *sv, const void *data, size_t len);  // appends to sv->buf
// Runs body(S, ctx) under its own error handler: 1 = it finished, 0 = it raised (S->err_* hold the error,
// the interpreter's state is as before), -1 = sys.exit() (the server ends)
int   serve_protected(SabfState *S, void (*body)(SabfState *, void *), void *ctx);
// Calls a hook with its time limit; the result must be rooted by the caller
Value serve_call(SabfState *S, const ServeOptions *o, Value fn, Value *arg);
void  serve_error_text(SabfState *S, char *buf, size_t size);  // "Kind: message on line N"

// spoe.c
bool  spoe_conn(SabfState *S, Serve *sv, Conn *c, const ServeOptions *o, bool readable, bool *exiting);
void  spoe_stop(Conn *c);  // queues AGENT-DISCONNECT ("agent is stopping") and closes after it

#endif
