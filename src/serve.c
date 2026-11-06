// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// serve.auth(fn, listen=, timeout=1s, on_error="deny", mode=): a forward-auth endpoint for reverse proxies
// (nginx auth_request, Traefik ForwardAuth, Caddy forward_auth, Envoy ext_authz in HTTP mode, ingress-nginx
// auth-url). Every request becomes a "request" namespace for fn, whose answer (true, false, a status or a
// dict) becomes the response. One process, one interpreter: connections are non-blocking and polled, and
// hooks run one at a time, so globals and window() counters are shared between requests.
//
// A hook gets `timeout` seconds. The interpreter checks the time between statements and loop steps
// (DEADLINE_TICK), and blocking built-ins (sleep, run, wait_for, http, net.tcp_check, fs.follow,
// fw.packets) wait no longer than the time left (limit_seconds / limit_deadline). Once past, a
// TimeoutError is raised that no except clause catches. An error or a timeout denies the request (500),
// or allows it (200) with on_error="allow", and is reported on stderr; the server carries on.
//
// SIGTERM and SIGINT are blocked and read from a signalfd (no handlers, no globals): the server stops
// accepting, finishes the requests it has, and serve.auth() returns nil. Children started meanwhile get
// the old signal mask back (serve_child). With listen=nil the sockets come from systemd socket activation.

#define _GNU_SOURCE  // accept4, SOCK_NONBLOCK, signalfd, strcasecmp
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netdb.h>
#include <poll.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include "lang.h"

enum {
    LISTEN_MAX = 16,        // sockets (addresses a name resolves to, or systemd's)
    CONN_MAX = 1024,        // connections at once; more wait in the backlog
    HEAD_MAX = 64 * 1024,   // request line + headers (431 past it)
    HEADERS_MAX = 100,      // header lines (431 past it)
    BODY_MAX = 1024 * 1024  // request body (413 past it)
};
#define PARTIAL_SECONDS 10.0  // a request must arrive within this, once it began
#define IDLE_SECONDS 60.0     // a kept-alive connection with nothing to do is closed after this
#define WRITE_SECONDS 10.0    // a response must be taken within this

typedef struct {
    int    fd;
    char  *in;          // what arrived and wasn't handled yet: in[0..len)
    size_t len, cap;
    char  *out;         // what's left to send: out[off..out_len)
    size_t out_len, out_off, out_cap;
    double until;       // monotonic: closed if nothing happens by then
    bool   close_after; // close once out is sent
} Conn;

struct Serve {
    sigset_t old_mask;
    int      sfd;  // signalfd for SIGTERM / SIGINT
    int      listen[LISTEN_MAX];
    int      nlisten;
    char     unix_path[sizeof(((struct sockaddr_un *)0)->sun_path)];  // our socket file, removed at the end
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

// ---- Hook time limits (used by interp.c, process.c, http.c, ...) ----

void deadline_check(SabfState *S, int line) {
    S->deadline_ticks = 0;
    if (S->deadline == 0) return;
    if (S->deadline > 0 && monotonic_seconds() < S->deadline) return;
    S->deadline = -1;  // past it: every later check raises again, and except can't catch it
    char limit[32];
    format_duration(limit, sizeof(limit), S->deadline_limit);
    sabf_raise(S, ERR_TIMEOUT, line, "the serve.auth() hook ran past its time limit (%s)", limit);
}

double limit_seconds(SabfState *S, double seconds, int line) {
    if (S->deadline == 0) return seconds;
    deadline_check(S, line);
    double left = S->deadline - monotonic_seconds();
    if (left < 0.001) left = 0.001;
    return seconds <= 0 || left < seconds ? left : seconds;
}

double limit_deadline(SabfState *S, double deadline, int line) {
    if (S->deadline == 0) return deadline;
    deadline_check(S, line);
    return deadline == 0 || S->deadline < deadline ? S->deadline : deadline;
}

// In a forked child (async-signal-safe only): the signal mask from before serve.auth(), and none of the
// server's sockets, so a command neither ignores SIGTERM nor keeps a port open after the server ends
void serve_child(SabfState *S) {
    Serve *sv = S->serve;
    if (!sv) return;
    sigprocmask(SIG_SETMASK, &sv->old_mask, NULL);
    if (sv->sfd >= 0) close(sv->sfd);
    for (int i = 0; i < sv->nlisten; ++i) close(sv->listen[i]);
    for (int i = 0; i < sv->nconns; ++i) close(sv->conns[i].fd);
    S->serve = NULL;
}

// ---- Setting up and tearing down ----

static void free_serve(SabfState *S, Serve *sv) {
    if (!sv) return;
    S->serve = NULL;
    S->deadline = 0;
    for (int i = 0; i < sv->nconns; ++i) {
        close(sv->conns[i].fd);
        free(sv->conns[i].in);
        free(sv->conns[i].out);
    }
    for (int i = 0; i < sv->nlisten; ++i) close(sv->listen[i]);
    struct stat st;
    if (sv->unix_path[0] && lstat(sv->unix_path, &st) == 0 && st.st_dev == sv->unix_dev && st.st_ino == sv->unix_ino)
        unlink(sv->unix_path);  // ours, not one a later server made
    if (sv->sfd >= 0) {
        // Once stopping, later SIGTERMs are taken too, so serve.auth() returns; otherwise a signal that came
        // meanwhile stays pending and acts once unblocked, as it would have
        struct signalfd_siginfo si;
        while (sv->stopping && read(sv->sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {}
        close(sv->sfd);
        sigprocmask(SIG_SETMASK, &sv->old_mask, NULL);
    }
    free(sv->conns);
    free(sv->fds);
    free(sv->revents);
    free(sv->buf);
    free(sv);
}

static void add_listener(SabfState *S, Serve *sv, int fd, const char *what, int line) {
    if (sv->nlisten == LISTEN_MAX) {
        close(fd);
        sabf_raise(S, ERR_VALUE, line, "serve.auth(): more than %d sockets to listen on (%s)", LISTEN_MAX, what);
    }
    sv->listen[sv->nlisten++] = fd;
}

// "/path": a unix socket; a stale one (nobody accepts) is replaced, a live one is an error
static void listen_unix(SabfState *S, Serve *sv, const char *path, Value mode, int line) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path))
        sabf_raise(S, ERR_VALUE, line, "serve.auth(): the socket path is too long (at most %zu bytes)",
                   sizeof(addr.sun_path) - 1);
    if (sv->unix_path[0]) sabf_raise(S, ERR_VALUE, line, "serve.auth(): only one unix socket can be given");
    guard_listen(S, NULL, 0, path, line);
    memcpy(addr.sun_path, path, strlen(path));

    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) os_error(S, line, EEXIST, "serve.auth(): %s isn't a socket", path);
        int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (probe < 0) os_error(S, line, errno, "serve.auth(): %s", path);
        bool live = connect(probe, (struct sockaddr *)&addr, sizeof(addr)) == 0;
        int err = errno;
        close(probe);
        if (live) os_error(S, line, EADDRINUSE, "serve.auth(): another server is listening on %s", path);
        if (err != ECONNREFUSED) os_error(S, line, err, "serve.auth(): %s", path);
        if (unlink(path) != 0 && errno != ENOENT) os_error(S, line, errno, "serve.auth(): can't remove the old %s", path);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) os_error(S, line, errno, "serve.auth(): %s", path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = errno;
        close(fd);
        os_error(S, line, err, "serve.auth(): can't listen on %s", path);
    }
    if (lstat(path, &st) == 0) {
        memcpy(sv->unix_path, path, strlen(path) + 1);
        sv->unix_dev = st.st_dev;
        sv->unix_ino = st.st_ino;
    }
    if (mode.type == VAL_INT && chmod(path, (mode_t)mode.as.i) != 0) {
        int err = errno;
        close(fd);
        os_error(S, line, err, "serve.auth(): can't set the mode of %s", path);
    }
    if (listen(fd, SOMAXCONN) != 0) {
        int err = errno;
        close(fd);
        os_error(S, line, err, "serve.auth(): can't listen on %s", path);
    }
    add_listener(S, sv, fd, path, line);
}

// "host:port" or "[v6]:port": every address the host resolves to
static void listen_tcp(SabfState *S, Serve *sv, const char *text, int line) {
    char host[256];
    const char *colon = strrchr(text, ':');
    const char *h = text;
    size_t hlen = colon ? (size_t)(colon - text) : 0;
    if (hlen >= 2 && h[0] == '[' && h[hlen - 1] == ']') {
        ++h;
        hlen -= 2;
    } else if (colon && memchr(text, ':', hlen)) {
        colon = NULL;  // a bare IPv6 address: needs brackets
    }
    char *end = NULL;
    long port = colon ? strtol(colon + 1, &end, 10) : 0;
    if (!colon || hlen == 0 || hlen >= sizeof(host) || colon[1] < '0' || colon[1] > '9' || *end || port < 1 ||
        port > 65535)
        sabf_raise(S, ERR_VALUE, line,
                   "serve.auth() listen must be \"host:port\", \"[ipv6]:port\" or a unix socket \"/path\", not \"%.200s\"",
                   text);
    memcpy(host, h, hlen);
    host[hlen] = '\0';
    guard_listen(S, host, (int)port, NULL, line);

    struct addrinfo hints, *list = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    char service[8];
    snprintf(service, sizeof(service), "%ld", port);
    fflush(stdout);
    int status = getaddrinfo(host, service, &hints, &list);
    if (status != 0)
        sabf_raise(S, ERR_OS, line, "serve.auth(): can't resolve \"%s\": %s", host,
                   status == EAI_SYSTEM ? strerror(errno) : gai_strerror(status));
    // Every address it resolves to; one the system can't have (no IPv6) is skipped if another works
    int err = 0, bound = 0;
    for (struct addrinfo *ai = list; ai; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, ai->ai_protocol);
        if (fd < 0) {
            err = errno;
            continue;
        }
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (ai->ai_family == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) != 0 || listen(fd, SOMAXCONN) != 0) {
            err = errno;
            close(fd);
            if (err == EADDRNOTAVAIL || err == EAFNOSUPPORT) continue;
            bound = 0;
            break;
        }
        if (sv->nlisten == LISTEN_MAX) {
            close(fd);
            err = EMFILE;
            bound = 0;
            break;
        }
        sv->listen[sv->nlisten++] = fd;
        bound++;
    }
    freeaddrinfo(list);
    if (!bound) os_error(S, line, err ? err : EADDRNOTAVAIL, "serve.auth(): can't listen on %s", text);
}

// systemd socket activation: LISTEN_PID is us, LISTEN_FDS sockets from fd 3 on. The variables are removed
// from env, so commands started later don't take the sockets for theirs.
static void listen_systemd(SabfState *S, Serve *sv, int line) {
    const char *pid = getenv("LISTEN_PID"), *fds = getenv("LISTEN_FDS");
    if (!pid || !fds || atol(pid) != (long)getpid() || atoi(fds) < 1)
        sabf_raise(S, ERR_VALUE, line, "serve.auth() needs listen= (or sockets from systemd socket activation)");
    int n = atoi(fds);
    for (int fd = 3; fd < 3 + n; ++fd) {
        int listening = 0;
        socklen_t size = sizeof(listening);
        if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &size) != 0 || !listening)
            sabf_raise(S, ERR_VALUE, line, "serve.auth(): systemd's fd %d isn't a listening socket", fd);
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
        add_listener(S, sv, fd, "systemd's sockets", line);
    }
    static const char *const names[] = {"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"};
    for (int i = 0; i < 3; ++i) {
        unsetenv(names[i]);
        push(S, make_string(S, names[i], strlen(names[i])));
        dict_remove(S, AS_DICT(S->env), S->stack[S->sp - 1], NULL);
        pop(S, 1);
    }
}

// sd_notify(): READY=1 once listening, STOPPING=1 when asked to stop (Type=notify services)
static void notify_systemd(const char *state) {
    const char *path = getenv("NOTIFY_SOCKET");
    if (!path || (path[0] != '/' && path[0] != '@')) return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t len = strlen(path);
    if (len >= sizeof(addr.sun_path)) return;
    memcpy(addr.sun_path, path, len);
    if (path[0] == '@') addr.sun_path[0] = '\0';  // abstract
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    sendto(fd, state, strlen(state), MSG_NOSIGNAL, (struct sockaddr *)&addr,
           (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len));
    close(fd);
}

// ---- Connections ----

static void close_conn(Serve *sv, int i) {
    close(sv->conns[i].fd);
    free(sv->conns[i].in);
    free(sv->conns[i].out);
    sv->conns[i] = sv->conns[--sv->nconns];
}

static void accept_all(Serve *sv, int lfd) {
    while (sv->nconns < CONN_MAX) {
        int fd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0 && errno == EINTR) continue;
        if (fd < 0 && (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM))
            sv->accept_after = monotonic_seconds() + 0.1;  // rather than poll() saying "ready" over and over
        if (fd < 0) return;  // EAGAIN, or a connection that went away
        Conn *c = &sv->conns[sv->nconns++];
        memset(c, 0, sizeof(*c));
        c->fd = fd;
        c->until = monotonic_seconds() + IDLE_SECONDS;
    }
}

static bool grow(char **p, size_t *cap, size_t need) {
    if (need <= *cap) return true;
    size_t n = *cap ? *cap : 4096;
    while (n < need) n *= 2;
    char *q = realloc(*p, n);
    if (!q) return false;
    *p = q;
    *cap = n;
    return true;
}

// Sends what it can; false if the connection broke
static bool flush_conn(Conn *c) {
    while (c->out_off < c->out_len) {
        ssize_t n = send(c->fd, c->out + c->out_off, c->out_len - c->out_off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
        if (n <= 0) return false;
        c->out_off += (size_t)n;
        c->until = monotonic_seconds() + WRITE_SECONDS;
    }
    c->out_off = c->out_len = 0;
    c->until = monotonic_seconds() + IDLE_SECONDS;
    return true;
}

static void queue(Conn *c, const char *data, size_t len) {
    if (!grow(&c->out, &c->out_cap, c->out_len + len)) {
        c->close_after = true;  // nothing more can be sent
        return;
    }
    memcpy(c->out + c->out_len, data, len);
    c->out_len += len;
}

static const char *reason(int status) {
    static const struct {
        int         code;
        const char *text;
    } reasons[] = {
        {200, "OK"}, {201, "Created"}, {202, "Accepted"}, {204, "No Content"}, {301, "Moved Permanently"},
        {302, "Found"}, {303, "See Other"}, {304, "Not Modified"}, {307, "Temporary Redirect"},
        {308, "Permanent Redirect"}, {400, "Bad Request"}, {401, "Unauthorized"}, {403, "Forbidden"},
        {404, "Not Found"}, {405, "Method Not Allowed"}, {407, "Proxy Authentication Required"},
        {408, "Request Timeout"}, {409, "Conflict"}, {410, "Gone"}, {413, "Content Too Large"},
        {418, "I'm a teapot"}, {429, "Too Many Requests"}, {431, "Request Header Fields Too Large"},
        {451, "Unavailable For Legal Reasons"}, {500, "Internal Server Error"}, {501, "Not Implemented"},
        {502, "Bad Gateway"}, {503, "Service Unavailable"}, {504, "Gateway Timeout"}, {505, "HTTP Version Not Supported"},
    };
    for (size_t i = 0; i < sizeof(reasons) / sizeof(reasons[0]); ++i)
        if (reasons[i].code == status) return reasons[i].text;
    return "Status";
}

// A response of our own (a bad request), and the connection closes after it
static void plain_response(Conn *c, int status) {
    char head[160];
    int n = snprintf(head, sizeof(head), "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status,
                     reason(status));
    queue(c, head, (size_t)n);
    c->close_after = true;
    c->len = 0;
}

// ---- Requests ----

typedef struct {
    const char *method, *target;
    size_t      method_len, target_len;
    int         minor;  // HTTP/1.x
    const char *names[HEADERS_MAX], *values[HEADERS_MAX];
    size_t      name_lens[HEADERS_MAX], value_lens[HEADERS_MAX];
    int         nheaders;
    size_t      head_len, body_len;
    bool        keep_alive;
} Request;

static bool is_token_char(unsigned char ch) {
    return ch > 32 && ch < 127 && !strchr("\"(),/:;<=>?@[\\]{}", ch);
}

static bool name_is(const Request *rq, int i, const char *name) {
    size_t len = strlen(name);
    if (rq->name_lens[i] != len) return false;
    for (size_t k = 0; k < len; ++k)
        if ((rq->names[i][k] | 0x20) != name[k] && rq->names[i][k] != name[k]) return false;
    return true;
}

// The last value of a header, or NULL
static const char *header(const Request *rq, const char *name, size_t *len) {
    for (int i = rq->nheaders - 1; i >= 0; --i)
        if (name_is(rq, i, name)) {
            *len = rq->value_lens[i];
            return rq->values[i];
        }
    return NULL;
}

static bool has_token(const char *v, size_t len, const char *token) {
    size_t t = strlen(token);
    for (size_t i = 0; i + t <= len; ++i) {
        if (strncasecmp(v + i, token, t) != 0) continue;
        bool start = i == 0 || v[i - 1] == ',' || v[i - 1] == ' ' || v[i - 1] == '\t';
        size_t e = i + t;
        bool stop = e == len || v[e] == ',' || v[e] == ' ' || v[e] == '\t';
        if (start && stop) return true;
    }
    return false;
}

// Parses a request at c->in. Returns 1 when it's all there, 0 if more is needed, or an HTTP status to
// refuse it with.
static int parse_request(Conn *c, Request *rq) {
    const char *p = c->in, *end = c->in + c->len;
    while (p < end && (*p == '\r' || *p == '\n')) ++p;  // blank lines before a request are allowed
    if (p > c->in) {
        memmove(c->in, p, (size_t)(end - p));
        c->len = (size_t)(end - p);
        p = c->in;
        end = c->in + c->len;
    }
    // the end of the head: an empty line
    const char *head_end = NULL;
    for (const char *q = p; q < end; ++q) {
        q = memchr(q, '\n', (size_t)(end - q));
        if (!q) break;
        if (q + 1 < end && q[1] == '\n') {
            head_end = q + 2;
            break;
        }
        if (q + 2 < end && q[1] == '\r' && q[2] == '\n') {
            head_end = q + 3;
            break;
        }
    }
    if (!head_end) return c->len > HEAD_MAX ? 431 : 0;
    if ((size_t)(head_end - p) > HEAD_MAX) return 431;

    memset(rq, 0, sizeof(*rq));
    rq->head_len = (size_t)(head_end - p);
    // request line: METHOD SP target SP HTTP/1.x
    const char *eol = memchr(p, '\n', (size_t)(head_end - p));
    const char *line_end = eol > p && eol[-1] == '\r' ? eol - 1 : eol;
    const char *sp1 = memchr(p, ' ', (size_t)(line_end - p));
    if (!sp1 || sp1 == p) return 400;
    const char *sp2 = memchr(sp1 + 1, ' ', (size_t)(line_end - sp1 - 1));
    if (!sp2 || sp2 == sp1 + 1 || line_end - sp2 != 9 || memcmp(sp2 + 1, "HTTP/1.", 7) != 0 || sp2[8] < '0' ||
        sp2[8] > '9')
        return sp2 && line_end - sp2 > 5 && memcmp(sp2 + 1, "HTTP/", 5) == 0 ? 505 : 400;
    for (const char *q = p; q < sp1; ++q)
        if (!is_token_char((unsigned char)*q)) return 400;
    for (const char *q = sp1 + 1; q < sp2; ++q)
        if ((unsigned char)*q <= 32 || *q == 127) return 400;
    rq->method = p;
    rq->method_len = (size_t)(sp1 - p);
    rq->target = sp1 + 1;
    rq->target_len = (size_t)(sp2 - sp1 - 1);
    rq->minor = sp2[8] - '0';

    for (const char *q = eol + 1; q < head_end;) {
        const char *nl = memchr(q, '\n', (size_t)(head_end - q));
        const char *le = nl > q && nl[-1] == '\r' ? nl - 1 : nl;
        if (le == q) break;  // the empty line
        if (*q == ' ' || *q == '\t') return 400;  // obsolete line folding
        const char *colon = memchr(q, ':', (size_t)(le - q));
        if (!colon || colon == q) return 400;
        for (const char *k = q; k < colon; ++k)
            if (!is_token_char((unsigned char)*k)) return 400;
        const char *v = colon + 1, *ve = le;
        while (v < ve && (*v == ' ' || *v == '\t')) ++v;
        while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) --ve;
        for (const char *k = v; k < ve; ++k)
            if (*k == '\0' || *k == '\r') return 400;
        if (rq->nheaders == HEADERS_MAX) return 431;
        rq->names[rq->nheaders] = q;
        rq->name_lens[rq->nheaders] = (size_t)(colon - q);
        rq->values[rq->nheaders] = v;
        rq->value_lens[rq->nheaders] = (size_t)(ve - v);
        rq->nheaders++;
        q = nl + 1;
    }

    size_t len;
    const char *v;
    if (header(rq, "transfer-encoding", &len)) return 501;  // chunked request bodies aren't supported
    bool seen = false;
    for (int i = 0; i < rq->nheaders; ++i) {
        if (!name_is(rq, i, "content-length")) continue;
        size_t n = 0;
        if (rq->value_lens[i] == 0) return 400;
        for (size_t k = 0; k < rq->value_lens[i]; ++k) {
            char ch = rq->values[i][k];
            if (ch < '0' || ch > '9') return 400;
            if (n > BODY_MAX) return 413;
            n = n * 10 + (size_t)(ch - '0');
        }
        if (n > BODY_MAX) return 413;
        if (seen && n != rq->body_len) return 400;
        rq->body_len = n;
        seen = true;
    }
    v = header(rq, "connection", &len);
    rq->keep_alive = rq->minor >= 1 ? !(v && has_token(v, len, "close")) : v && has_token(v, len, "keep-alive");
    if (c->len < rq->head_len + rq->body_len) return 0;
    return 1;
}

static int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if ((ch | 0x20) >= 'a' && (ch | 0x20) <= 'f') return (ch | 0x20) - 'a' + 10;
    return -1;
}

// Percent-decodes s into the scratch buffer (plus: '+' is a space, for query strings)
static void decode_into_scratch(SabfState *S, const char *s, size_t len, bool plus) {
    scratch_reset(S);
    for (size_t i = 0; i < len; ++i) {
        char ch = s[i];
        if (ch == '%' && i + 2 < len && hex_value(s[i + 1]) >= 0 && hex_value(s[i + 2]) >= 0) {
            ch = (char)(hex_value(s[i + 1]) * 16 + hex_value(s[i + 2]));
            i += 2;
        } else if (ch == '+' && plus) {
            ch = ' ';
        }
        scratch_append(S, &ch, 1);
    }
}

static Value decoded(SabfState *S, const char *s, size_t len, bool plus) {
    decode_into_scratch(S, s, len, plus);
    return make_string(S, S->scratch, S->scratch_len);
}

// The path for matching: decoded, "." and ".." segments resolved, repeated slashes merged; it starts with '/'
static Value clean_path(SabfState *S, const char *s, size_t len) {
    decode_into_scratch(S, s, len, false);
    size_t n = S->scratch_len;
    char *d = malloc(n + 2);
    if (!d) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    memcpy(d, S->scratch, n);
    char *out = malloc(n + 2);
    if (!out) {
        free(d);
        sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    }
    size_t o = 0;
    bool trailing = false;
    for (size_t i = 0; i < n;) {
        while (i < n && d[i] == '/') ++i;
        size_t start = i;
        while (i < n && d[i] != '/') ++i;
        size_t seg = i - start;
        trailing = seg == 0 || (seg == 1 && d[start] == '.') || (seg == 2 && d[start] == '.' && d[start + 1] == '.');
        if (seg == 0 || (seg == 1 && d[start] == '.')) continue;
        if (seg == 2 && d[start] == '.' && d[start + 1] == '.') {
            while (o > 0 && out[o - 1] != '/') --o;
            if (o > 0) --o;  // the slash before it
            continue;
        }
        out[o++] = '/';
        memcpy(out + o, d + start, seg);
        o += seg;
    }
    if (o == 0 || (trailing && n > 0)) out[o++] = '/';
    if (o > 1 && out[o - 1] == '/' && out[o - 2] == '/') --o;
    Value v = make_string(S, out, o);
    free(d);
    free(out);
    return v;
}

// name=value&... → {name: first value}
static Value query_dict(SabfState *S, const char *s, size_t len) {
    int base = S->sp;
    push(S, new_dict(S));
    const char *end = s + len;
    while (s < end) {
        const char *amp = memchr(s, '&', (size_t)(end - s));
        if (!amp) amp = end;
        if (amp > s) {
            const char *eq = memchr(s, '=', (size_t)(amp - s));
            push(S, decoded(S, s, (size_t)((eq ? eq : amp) - s), true));
            Value old;
            if (!dict_get(S, AS_DICT(S->stack[base]), S->stack[S->sp - 1], &old)) {
                push(S, eq ? decoded(S, eq + 1, (size_t)(amp - eq - 1), true) : make_string(S, "", 0));
                dict_set(S, AS_DICT(S->stack[base]), S->stack[S->sp - 2], S->stack[S->sp - 1], S->line);
                pop(S, 1);
            }
            pop(S, 1);
        }
        s = amp + 1;
    }
    Value d = S->stack[base];
    S->sp = base;
    return d;
}

static Value object_value(Obj *o, ValueType type) {
    Value v;
    v.type = type;
    v.as.obj = o;
    return v;
}

static const char *const request_names[] = {"method", "uri", "path", "query", "host", "proto", "client", "headers", "body"};
enum { REQUEST_MEMBERS = 9 };

// The original request, as the proxy describes it in its X-Forwarded-* / X-Original-* headers
static Value make_request(SabfState *S, Conn *c, const Request *rq) {
    int base = S->sp;
    size_t len;
    const char *v;

    // headers: lower-cased names, repeats joined with ", " ("; " for cookies)
    push(S, new_dict(S));
    for (int i = 0; i < rq->nheaders; ++i) {
        scratch_reset(S);
        for (size_t k = 0; k < rq->name_lens[i]; ++k) {
            char ch = rq->names[i][k];
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
            scratch_append(S, &ch, 1);
        }
        push(S, make_string(S, S->scratch, S->scratch_len));
        Value old;
        if (dict_get(S, AS_DICT(S->stack[base]), S->stack[S->sp - 1], &old)) {
            scratch_reset(S);
            scratch_append(S, AS_STRING(old)->chars, AS_STRING(old)->len);
            scratch_append(S, name_is(rq, i, "cookie") ? "; " : ", ", 2);
            scratch_append(S, rq->values[i], rq->value_lens[i]);
            push(S, make_string(S, S->scratch, S->scratch_len));
        } else {
            push(S, make_string(S, rq->values[i], rq->value_lens[i]));
        }
        dict_set(S, AS_DICT(S->stack[base]), S->stack[S->sp - 2], S->stack[S->sp - 1], S->line);
        S->sp -= 2;
    }

    // method, uri
    if ((v = header(rq, "x-forwarded-method", &len)) || (v = header(rq, "x-original-method", &len)))
        push(S, make_string(S, v, len));
    else
        push(S, make_string(S, rq->method, rq->method_len));
    if (!(v = header(rq, "x-forwarded-uri", &len)) && !(v = header(rq, "x-original-uri", &len))) {
        v = rq->target;
        len = rq->target_len;
    }
    if (len > 7 && (strncasecmp(v, "http://", 7) == 0 || strncasecmp(v, "https://", 8) == 0)) {  // absolute form
        const char *slash = memchr(v + 8, '/', len - 8);
        len = slash ? len - (size_t)(slash - v) : 0;
        v = slash ? slash : v;
    }
    if (len == 0) {
        v = "/";
        len = 1;
    }
    push(S, make_string(S, v, len));  // uri: base + 2
    const char *qm = memchr(v, '?', len);
    size_t path_len = qm ? (size_t)(qm - v) : len;
    push(S, clean_path(S, v, path_len));
    // the query may hold a '#'? Proxies drop fragments; one left is part of the last value
    push(S, query_dict(S, qm ? qm + 1 : "", qm ? len - path_len - 1 : 0));

    // host, proto, client
    if ((v = header(rq, "x-forwarded-host", &len)) || (v = header(rq, "host", &len))) push(S, make_string(S, v, len));
    else push(S, make_nil());
    if ((v = header(rq, "x-forwarded-proto", &len))) push(S, make_string(S, v, len));
    else push(S, make_string(S, "http", 4));
    Value client = make_nil();
    if ((v = header(rq, "x-forwarded-for", &len))) {  // the last entry: what our proxy saw
        const char *e = v + len, *s = e;
        while (s > v && s[-1] != ',') --s;
        while (s < e && (*s == ' ' || *s == '\t')) ++s;
        client = ip_from_text(S, s, (size_t)(e - s));
    }
    if (client.type == VAL_NIL && (v = header(rq, "x-real-ip", &len))) client = ip_from_text(S, v, len);
    push(S, client);
    push(S, make_bytes(S, (const unsigned char *)c->in + rq->head_len, rq->body_len));

    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * REQUEST_MEMBERS,
                                                 VAL_NAMESPACE);
    ns->name = "request";
    ns->count = REQUEST_MEMBERS;
    ns->names = (const char **)request_names;
    ns->extra = 0;
    for (int i = 0; i < 7; ++i) ns->values[i] = S->stack[base + 1 + i];  // method ... client
    ns->values[7] = S->stack[base];       // headers
    ns->values[8] = S->stack[base + 8];   // body
    S->sp = base;
    return object_value(&ns->obj, VAL_NAMESPACE);
}

// ---- Responses ----

static void buf_add(SabfState *S, Serve *sv, const char *s, size_t len) {
    if (!grow(&sv->buf, &sv->buf_cap, sv->buf_len + len)) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    memcpy(sv->buf + sv->buf_len, s, len);
    sv->buf_len += len;
}

static void buf_text(SabfState *S, Serve *sv, const char *s) { buf_add(S, sv, s, strlen(s)); }

static void header_value(SabfState *S, Serve *sv, const char *name, Value v, int line) {
    char num[32];
    const char *s;
    size_t len;
    if (v.type == VAL_STRING) {
        s = AS_STRING(v)->chars;
        len = AS_STRING(v)->len;
    } else if (v.type == VAL_INT) {
        len = (size_t)snprintf(num, sizeof(num), "%lld", (long long)v.as.i);
        s = num;
    } else {
        sabf_raise(S, ERR_TYPE, line, "serve.auth(): header \"%s\" must be a string, an int or a list of them, not %s",
                   name, value_type_to_string(v.type));
    }
    for (size_t i = 0; i < len; ++i)
        if (s[i] == '\r' || s[i] == '\n' || s[i] == '\0')
            sabf_raise(S, ERR_VALUE, line, "serve.auth(): header \"%s\" has a line break or NUL in its value", name);
    buf_text(S, sv, name);
    buf_add(S, sv, ": ", 2);
    buf_add(S, sv, s, len);
    buf_add(S, sv, "\r\n", 2);
}

// The hook's answer (rooted) as a response in sv->buf: true 200, false 403, an int status, or a dict
// {"status": 200, "headers": {...}, "body": text or bytes}
static int build_response(SabfState *S, Serve *sv, Value v, bool head_only, bool closing, int line) {
    int status = 200;
    Value headers = make_nil(), body = make_nil();
    if (v.type == VAL_BOOL) {
        status = v.as.i ? 200 : 403;
    } else if (v.type == VAL_INT) {
        if (v.as.i < 200 || v.as.i > 599)
            sabf_raise(S, ERR_VALUE, line, "serve.auth(): the hook returned status %lld; it must be 200 to 599",
                       (long long)v.as.i);
        status = (int)v.as.i;
    } else if (v.type == VAL_DICT) {
        ObjDict *d = AS_DICT(v);
        for (int i = 0; i < d->used; ++i) {
            DictEntry *e = &d->entries[i];
            if (e->key.type == VAL_UNDEF) continue;
            const char *k = e->key.type == VAL_STRING ? AS_STRING(e->key)->chars : NULL;
            if (k && strcmp(k, "status") == 0) {
                if (e->value.type != VAL_INT)
                    sabf_raise(S, ERR_TYPE, line, "serve.auth(): status must be an int, not %s",
                               value_type_to_string(e->value.type));
                if (e->value.as.i < 200 || e->value.as.i > 599)
                    sabf_raise(S, ERR_VALUE, line, "serve.auth(): the hook returned status %lld; it must be 200 to 599",
                               (long long)e->value.as.i);
                status = (int)e->value.as.i;
            } else if (k && strcmp(k, "headers") == 0) {
                if (e->value.type != VAL_DICT && e->value.type != VAL_NIL)
                    sabf_raise(S, ERR_TYPE, line, "serve.auth(): headers must be a dict, not %s",
                               value_type_to_string(e->value.type));
                headers = e->value;
            } else if (k && strcmp(k, "body") == 0) {
                if (e->value.type != VAL_STRING && e->value.type != VAL_BYTES && e->value.type != VAL_NIL)
                    sabf_raise(S, ERR_TYPE, line, "serve.auth(): body must be a string or bytes, not %s",
                               value_type_to_string(e->value.type));
                body = e->value;
            } else {
                scratch_reset(S);
                format_value(S, e->key, true);
                sabf_raise(S, ERR_VALUE, line,
                           "serve.auth(): the hook's dict has an unknown key %.100s (status, headers and body are known)",
                           S->scratch);
            }
        }
    } else {
        sabf_raise(S, ERR_TYPE, line,
                   "serve.auth(): the hook must return true, false, a status or a dict, not %s",
                   value_type_to_string(v.type));
    }

    sv->buf_len = 0;
    char line_text[128];
    snprintf(line_text, sizeof(line_text), "HTTP/1.1 %d %s\r\n", status, reason(status));
    buf_text(S, sv, line_text);
    bool has_type = false;
    if (headers.type == VAL_DICT) {
        ObjDict *d = AS_DICT(headers);
        for (int i = 0; i < d->used; ++i) {
            DictEntry *e = &d->entries[i];
            if (e->key.type == VAL_UNDEF) continue;
            if (e->key.type != VAL_STRING)
                sabf_raise(S, ERR_TYPE, line, "serve.auth(): header names must be strings, not %s",
                           value_type_to_string(e->key.type));
            const char *name = AS_STRING(e->key)->chars;
            size_t nlen = AS_STRING(e->key)->len;
            for (size_t k = 0; k < nlen; ++k)
                if (!is_token_char((unsigned char)name[k]))
                    sabf_raise(S, ERR_VALUE, line, "serve.auth(): \"%.100s\" isn't a valid header name", name);
            if (nlen == 0) sabf_raise(S, ERR_VALUE, line, "serve.auth(): a header name is empty");
            if (strcasecmp(name, "content-length") == 0 || strcasecmp(name, "connection") == 0 ||
                strcasecmp(name, "transfer-encoding") == 0)
                sabf_raise(S, ERR_VALUE, line, "serve.auth(): the server sets the %s header itself", name);
            if (strcasecmp(name, "content-type") == 0) has_type = true;
            if (e->value.type == VAL_LIST) {
                ObjList *l = AS_LIST(e->value);
                for (int k = 0; k < l->count; ++k) header_value(S, sv, name, l->items[k], line);
            } else {
                header_value(S, sv, name, e->value, line);
            }
        }
    }
    size_t blen = body.type == VAL_NIL ? 0 : AS_STRING(body)->len;
    if (blen && !has_type)
        buf_text(S, sv, body.type == VAL_STRING ? "Content-Type: text/plain; charset=utf-8\r\n"
                                                : "Content-Type: application/octet-stream\r\n");
    char tail[80];
    snprintf(tail, sizeof(tail), "Content-Length: %zu\r\n%s\r\n", blen, closing ? "Connection: close\r\n" : "");
    buf_text(S, sv, tail);
    if (blen && !head_only) buf_add(S, sv, AS_STRING(body)->chars, blen);
    return status;
}

// ---- The hook ----

typedef struct {
    Value fn;
    double timeout;
    bool allow_on_error;
    int line;
} Options;

static void report(SabfState *S, const Value *request, bool allowed) {
    if (request->type != VAL_NAMESPACE) {  // making it failed (out of memory)
        fflush(stdout);
        fprintf(stderr, "serve.auth: %s: %s (%s)\n", S->err_kind ? S->err_kind->name : "Error", S->err_message,
                allowed ? "allowed" : "denied");
        fflush(stderr);
        return;
    }
    ObjNamespace *rq = (ObjNamespace *)request->as.obj;
    const char *method = AS_STRING(rq->values[0])->chars, *uri = AS_STRING(rq->values[1])->chars;
    char client[64] = "";
    if (rq->values[6].type == VAL_IP) {
        scratch_reset(S);
        format_value(S, rq->values[6], false);
        snprintf(client, sizeof(client), " from %.50s", S->scratch);
    }
    const char *kind = S->err_kind ? S->err_kind->name : "Error";
    fflush(stdout);
    if (S->err_line > 0)
        fprintf(stderr, "serve.auth: %.20s %.300s%s: %s: %s on line %d (%s)\n", method, uri, client, kind,
                S->err_message, S->err_line, allowed ? "allowed" : "denied");
    else
        fprintf(stderr, "serve.auth: %.20s %.300s%s: %s: %s (%s)\n", method, uri, client, kind, S->err_message,
                allowed ? "allowed" : "denied");
    fflush(stderr);
}

// Runs the hook for one request and queues the response. sys.exit() in the hook ends the server: false.
static bool handle(SabfState *S, Serve *sv, Conn *c, const Request *rq, const Options *o) {
    bool head_only = rq->method_len == 4 && memcmp(rq->method, "HEAD", 4) == 0;
    bool closing = !rq->keep_alive || sv->stopping;
    int base = S->sp;
    push(S, make_nil());  // the request, once made

    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    volatile int depth = S->depth, frames = S->frame_count, line = S->line;
    Value handling = S->handling;
    S->error_jmp = &on_error;
    if (setjmp(on_error) == 0) {
        S->stack[base] = make_request(S, c, rq);
        S->deadline = monotonic_seconds() + o->timeout;
        S->deadline_limit = o->timeout;
        S->deadline_ticks = 0;
        Value result = sabf_call(S, o->fn, &S->stack[base], 1, o->line);
        S->sp = base + 1;
        push(S, result);
        deadline_check(S, o->line);  // a result that came too late still counts as a timeout
        S->deadline = 0;
        build_response(S, sv, result, head_only, closing, o->line);
        S->error_jmp = outer;
    } else {
        S->error_jmp = outer;
        S->deadline = 0;
        S->sp = base + 1;
        S->depth = depth;
        S->frame_count = frames;
        S->line = line;
        S->handling = handling;
        S->return_value = make_nil();
        S->err_details = make_nil();
        if (S->exiting) {
            S->sp = base;
            return false;
        }
        report(S, &S->stack[base], o->allow_on_error);
        build_response(S, sv, make_int(o->allow_on_error ? 200 : 500), head_only, closing, o->line);  // can't fail
    }
    fflush(stdout);  // what the hook printed, now rather than when a buffer fills
    S->sp = base;
    queue(c, sv->buf, sv->buf_len);
    if (closing) c->close_after = true;
    return true;
}

// ---- The loop ----

static double option_seconds(SabfState *S, Value v, double fallback, int line) {
    if (v.type == VAL_NIL) return fallback;
    if (!is_number(v) || v.type == VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "serve.auth() timeout must be a number of seconds, not %s",
                   value_type_to_string(v.type));
    double s = as_float(v);
    if (!(s > 0) || s > 3600) sabf_raise(S, ERR_VALUE, line, "serve.auth() timeout must be more than 0 and at most 1h");
    return s;
}

// Reads what the connection has and handles every request that's complete; false if it should close now
static bool serve_conn(SabfState *S, Serve *sv, Conn *c, const Options *o, bool readable, bool *exiting) {
    if (readable && !c->close_after) {
        for (;;) {
            if (!grow(&c->in, &c->cap, c->len + 16384 + 1)) return false;
            ssize_t n = recv(c->fd, c->in + c->len, c->cap - c->len - 1, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n <= 0) return false;  // the client closed (or broke) the connection
            if (c->len == 0) c->until = monotonic_seconds() + PARTIAL_SECONDS;
            c->len += (size_t)n;
            if (c->len > HEAD_MAX + BODY_MAX) break;
        }
    }
    while (!c->close_after && c->len > 0) {
        Request rq;
        int r = parse_request(c, &rq);
        if (r == 0) break;
        if (r != 1) {
            plain_response(c, r);
            break;
        }
        if (!handle(S, sv, c, &rq, o)) {
            *exiting = true;
            return true;
        }
        size_t used = rq.head_len + rq.body_len;
        memmove(c->in, c->in + used, c->len - used);
        c->len -= used;
        c->until = monotonic_seconds() + (c->len ? PARTIAL_SECONDS : IDLE_SECONDS);
    }
    if (!flush_conn(c)) return false;
    return !(c->close_after && c->out_len == 0);
}

static void serve_loop(SabfState *S, Serve *sv, const Options *o) {
    bool exiting = false;
    for (;;) {
        double now = monotonic_seconds();
        if (sv->stopping) {
            for (int i = sv->nconns - 1; i >= 0; --i)  // idle kept-alive connections: nothing in flight
                if (sv->conns[i].len == 0 && sv->conns[i].out_len == 0) close_conn(sv, i);
            if (sv->nconns == 0) return;
        }
        int n = 0;
        sv->fds[n++] = (struct pollfd){sv->sfd, POLLIN, 0};
        int first_listener = n;
        double wait = -1;  // none
        if (!sv->stopping && sv->nconns < CONN_MAX) {
            if (now >= sv->accept_after)
                for (int i = 0; i < sv->nlisten; ++i) sv->fds[n++] = (struct pollfd){sv->listen[i], POLLIN, 0};
            else
                wait = sv->accept_after - now;
        }
        int nl = n - first_listener;
        for (int i = 0; i < sv->nconns; ++i) {
            Conn *c = &sv->conns[i];
            short events = c->out_len > c->out_off ? POLLOUT : POLLIN;
            sv->fds[n++] = (struct pollfd){c->fd, events, 0};
            double left = c->until > now ? c->until - now : 0;
            if (wait < 0 || left < wait) wait = left;
        }
        int ms = wait < 0 ? -1 : wait > 3600 ? 3600000 : (int)(wait * 1000) + 1;
        if (poll(sv->fds, (nfds_t)n, ms) < 0 && errno != EINTR)
            sabf_raise(S, ERR_OS, o->line, "serve.auth(): %s", strerror(errno));

        if (sv->fds[0].revents) {
            struct signalfd_siginfo si;
            while (read(sv->sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {}
            if (!sv->stopping) {
                sv->stopping = true;
                notify_systemd("STOPPING=1");
                for (int i = 0; i < sv->nlisten; ++i) close(sv->listen[i]);
                sv->nlisten = 0;
                nl = 0;
            }
        }
        // the connections polled are the first nconns now; accept() only appends after them
        int polled = sv->nconns;
        short *revents = sv->revents;
        for (int i = 0; i < polled; ++i) revents[i] = sv->fds[first_listener + nl + i].revents;
        for (int i = 0; i < nl; ++i)
            if (sv->fds[first_listener + i].revents) accept_all(sv, sv->fds[first_listener + i].fd);

        now = monotonic_seconds();
        // backwards, as close_conn moves the last connection into the hole
        for (int i = polled - 1; i >= 0 && !exiting; --i) {
            Conn *c = &sv->conns[i];
            bool keep;
            if (revents[i] & (POLLERR | POLLNVAL)) keep = false;
            else if (revents[i]) keep = serve_conn(S, sv, c, o, (revents[i] & (POLLIN | POLLHUP)) != 0, &exiting);
            else keep = now < c->until;
            if (!keep && !exiting) close_conn(sv, i);
        }
        if (exiting) sabf_rethrow(S);  // sys.exit() in a hook
    }
}

typedef struct {
    Value   listen, mode;  // rooted: serve.auth()'s arguments
    int     count;         // listen items; 0 = systemd's sockets
    Options o;
} Setup;

// Listens, blocks the stop signals, then serves until stopped
static void run_server(SabfState *S, Serve *sv, const Setup *u) {
    int line = u->o.line;
    for (int i = 0; i < u->count; ++i) {
        Value item = u->listen.type == VAL_LIST ? AS_LIST(u->listen)->items[i] : u->listen;
        const char *text = AS_STRING(item)->chars;
        if (text[0] == '/') listen_unix(S, sv, text, u->mode, line);
        else listen_tcp(S, sv, text, line);
    }
    if (u->count == 0) listen_systemd(S, sv, line);

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigprocmask(SIG_BLOCK, &mask, &sv->old_mask);
    sv->sfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    if (sv->sfd < 0) {
        int err = errno;
        sigprocmask(SIG_SETMASK, &sv->old_mask, NULL);
        os_error(S, line, err, "serve.auth(): signalfd");
    }
    S->serve = sv;
    audit_end(S, AUDIT_NO_CODE);
    notify_systemd("READY=1");
    serve_loop(S, sv, &u->o);
}

// serve.auth(fn, listen=nil, timeout=1s, on_error="deny", mode=nil)
static Value serve_auth(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "serve.auth", argc, 1, 5, line);
    Value listen = argc > 1 ? args[1] : make_nil(), on_error = argc > 3 ? args[3] : make_nil();
    Value mode = argc > 4 ? args[4] : make_nil();
    Options o = {args[0], option_seconds(S, argc > 2 ? args[2] : make_nil(), 1, line), false, line};
    if (args[0].type != VAL_FUNCTION && args[0].type != VAL_NATIVE)
        sabf_raise(S, ERR_TYPE, line, "serve.auth() needs a function, not %s", value_type_to_string(args[0].type));
    if (on_error.type != VAL_NIL) {
        if (on_error.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "serve.auth() on_error must be \"deny\" or \"allow\", not %s",
                       value_type_to_string(on_error.type));
        if (strcmp(AS_STRING(on_error)->chars, "allow") == 0) o.allow_on_error = true;
        else if (strcmp(AS_STRING(on_error)->chars, "deny") != 0)
            sabf_raise(S, ERR_VALUE, line, "serve.auth() on_error must be \"deny\" or \"allow\", not \"%.100s\"",
                       AS_STRING(on_error)->chars);
    }
    int count = 0;
    if (listen.type == VAL_STRING) count = 1;
    else if (listen.type == VAL_LIST) count = AS_LIST(listen)->count;
    else if (listen.type != VAL_NIL)
        sabf_raise(S, ERR_TYPE, line, "serve.auth() listen must be a string or a list of them, not %s",
                   value_type_to_string(listen.type));
    if (listen.type == VAL_LIST && count == 0) sabf_raise(S, ERR_VALUE, line, "serve.auth() listen is an empty list");
    bool unix_given = false;
    for (int i = 0; i < count; ++i) {
        Value item = listen.type == VAL_LIST ? AS_LIST(listen)->items[i] : listen;
        if (item.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "serve.auth() listen must be a string or a list of them, not a list holding %s",
                       value_type_to_string(item.type));
        if (memchr(AS_STRING(item)->chars, '\0', AS_STRING(item)->len) || AS_STRING(item)->len == 0)
            sabf_raise(S, ERR_VALUE, line, "serve.auth() listen is empty or holds a NUL character");
        if (AS_STRING(item)->chars[0] == '/') unix_given = true;
    }
    if (mode.type != VAL_NIL) {
        if (mode.type != VAL_INT)
            sabf_raise(S, ERR_TYPE, line, "serve.auth() mode must be an int (0o660), not %s", value_type_to_string(mode.type));
        if (mode.as.i < 0 || mode.as.i > 0777)
            sabf_raise(S, ERR_VALUE, line, "serve.auth() mode must be 0 to 0o777");
        if (!unix_given) sabf_raise(S, ERR_VALUE, line, "serve.auth() mode is for a unix socket (listen=\"/path\")");
    }
    if (S->serve || S->deadline != 0) sabf_raise(S, ERR_VALUE, line, "serve.auth() is already running");
    if (S->worker) sabf_raise(S, ERR_VALUE, line, "serve.auth() can't run inside parallel()");

    audit_begin(S, "serve.auth", line);
    for (int i = 0; i < count; ++i) {
        Value item = listen.type == VAL_LIST ? AS_LIST(listen)->items[i] : listen;
        audit_arg(S, AS_STRING(item)->chars, AS_STRING(item)->len);
    }
    if (count == 0) audit_arg(S, "systemd", 7);

    Serve *sv = calloc(1, sizeof(Serve));
    Conn *conns = calloc(CONN_MAX, sizeof(Conn));
    struct pollfd *fds = calloc(1 + LISTEN_MAX + CONN_MAX, sizeof(struct pollfd));
    short *revents = calloc(CONN_MAX, sizeof(short));
    if (!sv || !conns || !fds || !revents) {
        free(sv);
        free(conns);
        free(fds);
        free(revents);
        sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    }
    sv->conns = conns;
    sv->fds = fds;
    sv->revents = revents;
    sv->sfd = -1;

    // Everything after setjmp() goes through u (in memory), so longjmp can't clobber what it needs
    Setup u = {listen, mode, count, o};
    jmp_buf on_error_jmp;
    jmp_buf *volatile outer = S->error_jmp;
    Serve *volatile held = sv;
    S->error_jmp = &on_error_jmp;
    if (setjmp(on_error_jmp) != 0) {
        S->error_jmp = outer;
        free_serve(S, held);
        sabf_rethrow(S);
    }
    run_server(S, held, &u);
    S->error_jmp = outer;
    free_serve(S, held);
    return make_nil();
}

static const char *const auth_params[] = {NULL, "listen", "timeout", "on_error", "mode"};

void define_serve(SabfState *S) {
    static const BuiltinSpec specs[] = {
        {"auth", serve_auth, auth_params, 5, false},
    };
    define_namespace(S, "serve", specs, 1, NULL, 0);
}
