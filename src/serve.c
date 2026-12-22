// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// serve.auth(fn, listen=, timeout=1s, on_error="deny", mode=): a forward-auth endpoint for reverse proxies
// (nginx auth_request, Traefik ForwardAuth, Caddy forward_auth, Envoy ext_authz in HTTP mode, ingress-nginx
// auth-url). Every request becomes a "request" namespace for fn, whose answer (true, false, a status or a
// dict) becomes the response. One process, one interpreter: connections are non-blocking and polled, and
// hooks run one at a time, so globals and window() counters are shared between requests.
//
// A hook gets `timeout` seconds. The interpreter checks the time between statements and loop steps
// (DEADLINE_TICK) and between regex matches (re.c scan_next), and blocking built-ins (sleep, run, wait_for,
// http, net.tcp_check, fs.follow, fw.packets) wait no longer than the time left (limit_seconds /
// limit_deadline). Once past, a TimeoutError is raised that no except clause catches. An error or a timeout
// denies the request (500), or allows it (200) with on_error="allow", and is reported on stderr; the server
// carries on.
//
// SIGTERM and SIGINT are blocked and read from a signalfd (no handlers, no globals): the server stops
// accepting, finishes the requests it has, and serve.auth() returns nil. Children started meanwhile get
// the old signal mask back (serve_child). With listen=nil the sockets come from systemd socket activation.
//
// serve.spoe() (spoe.c, HAProxy's SPOP) shares all of this through include/serve.h: the listening, the loop
// (Serve.spoe picks the protocol per connection), the stop and the hook calls (serve_protected, serve_call).
//
// serve.http() (at the end) is a stream of requests instead, answered with req.reply(): no hook, no loop of its own
// and no signals; it shares the listening, the parser and the response writer.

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
#include <arpa/inet.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <unistd.h>
#include "serve.h"


// In a child: the signal mask from before serve.auth(), and none of the server's sockets, so a command neither
// ignores SIGTERM nor keeps a port open after the server ends. Async-signal-safe only, and it writes nothing:
// run()'s children share our memory until they exec.
void serve_child(const SabfState *S) {
    const Serve *sv = S->serve;
    if (!sv) return;
    sigprocmask(SIG_SETMASK, &sv->old_mask, NULL);
    if (sv->sfd >= 0) close(sv->sfd);
    for (int i = 0; i < sv->nlisten; ++i) close(sv->listen[i]);
    for (int i = 0; i < sv->nconns; ++i) close(sv->conns[i].fd);
}

// ---- Setting up and tearing down ----

// Closes the listeners and removes our unix socket file
static void close_listeners(Serve *sv) {
    for (int i = 0; i < sv->nlisten; ++i) close(sv->listen[i]);
    sv->nlisten = 0;
    struct stat st;
    if (sv->unix_path[0] && fstatat(sv->unix_dir, sv->unix_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
        st.st_dev == sv->unix_dev && st.st_ino == sv->unix_ino)
        unlinkat(sv->unix_dir, sv->unix_name, 0);  // ours, not one a later server made
    sv->unix_path[0] = '\0';
    if (sv->unix_dir >= 0) close(sv->unix_dir);
    sv->unix_dir = -1;
}

// Closes the connections and listeners, and removes our unix socket file
static void close_sockets(Serve *sv) {
    for (int i = 0; i < sv->nconns; ++i) {
        close(sv->conns[i].fd);
        free(sv->conns[i].in);
        free(sv->conns[i].out);
    }
    sv->nconns = 0;
    close_listeners(sv);
}

static void free_memory(Serve *sv) {
    free(sv->conns);
    free(sv->fds);
    free(sv->revents);
    free(sv->buf);
    free(sv);
}

// A Serve with room for every connection, or NULL if out of memory
static Serve *new_serve(const char *name) {
    Serve *sv = calloc(1, sizeof(Serve));
    Conn *conns = calloc(CONN_MAX, sizeof(Conn));
    struct pollfd *fds = calloc(1 + LISTEN_MAX + CONN_MAX, sizeof(struct pollfd));
    short *revents = calloc(CONN_MAX, sizeof(short));
    if (!sv || !conns || !fds || !revents) {
        free(sv);
        free(conns);
        free(fds);
        free(revents);
        return NULL;
    }
    sv->conns = conns;
    sv->fds = fds;
    sv->revents = revents;
    sv->sfd = -1;
    sv->unix_dir = AT_FDCWD;
    sv->name = name;
    return sv;
}

static void free_serve(SabfState *S, Serve *sv) {
    if (!sv) return;
    S->serve = NULL;
    S->deadline = 0;
    close_sockets(sv);
    if (sv->sfd >= 0) {
        // Once stopping, later SIGTERMs are taken too, so serve.auth() returns; otherwise a signal that came
        // meanwhile stays pending and acts once unblocked, as it would have
        struct signalfd_siginfo si;
        while (sv->stopping && read(sv->sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {}
        close(sv->sfd);
        pthread_sigmask(SIG_SETMASK, &sv->old_mask, NULL);
    }
    free_memory(sv);
}

static void add_listener(SabfState *S, Serve *sv, int fd, const char *what, int line) {
    if (sv->nlisten == LISTEN_MAX) {
        close(fd);
        sabf_raise(S, ERR_VALUE, line, "%s(): more than %d sockets to listen on (%s)", sv->name, LISTEN_MAX, what);
    }
    sv->listen[sv->nlisten++] = fd;
}

// Closes fd (if >= 0) and p's directory, then raises "<name>(): <before><path><after>"
static void SABF_NORETURN listen_fail(SabfState *S, Serve *sv, PathAt *p, int fd, int err, const char *before,
                                      const char *after, int line) {
    if (fd >= 0) close(fd);
    path_done(p);
    os_error(S, line, err, "%s(): %s%s%s", sv->name, before, p->path, after);
}

// "/path": a unix socket; a stale one (nobody accepts) is replaced, a live one is an error. Every call on the path
// goes through p (S-8): in a sandbox its checked directory, so a symlink put in since can't lead them elsewhere.
static void listen_unix(SabfState *S, Serve *sv, const char *path, Value mode, int line) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path))
        sabf_raise(S, ERR_VALUE, line, "%s(): the socket path is too long (at most %zu bytes)", sv->name,
                   sizeof(addr.sun_path) - 1);
    if (sv->unix_path[0]) sabf_raise(S, ERR_VALUE, line, "%s(): only one unix socket can be given", sv->name);
    guard_listen(S, NULL, 0, path, line);
    PathAt p;
    int none, err = unix_at(S, path, "listen on", &p, line);
    if (!err) err = unix_addr(S, &p, false, "listen on", addr.sun_path, sizeof(addr.sun_path), &none);
    if (err) listen_fail(S, sv, &p, -1, err, "can't listen on ", "", line);

    struct stat st;
    if (fstatat(p.dir, p.name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISSOCK(st.st_mode)) listen_fail(S, sv, &p, -1, EEXIST, "", " isn't a socket", line);
        struct sockaddr_un old;
        memset(&old, 0, sizeof(old));
        old.sun_family = AF_UNIX;
        int held;  // in a sandbox, the old socket itself
        if ((err = unix_addr(S, &p, true, "listen on", old.sun_path, sizeof(old.sun_path), &held)) != 0)
            listen_fail(S, sv, &p, -1, err, "", "", line);
        int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        bool live = probe >= 0 && connect(probe, (struct sockaddr *)&old, sizeof(old)) == 0;
        err = errno;
        if (probe >= 0) close(probe);
        if (held >= 0) close(held);
        if (live) listen_fail(S, sv, &p, -1, EADDRINUSE, "another server is listening on ", "", line);
        if (err != ECONNREFUSED) listen_fail(S, sv, &p, -1, err, "", "", line);
        if (unlinkat(p.dir, p.name, 0) != 0 && errno != ENOENT)
            listen_fail(S, sv, &p, -1, errno, "can't remove the old ", "", line);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) listen_fail(S, sv, &p, -1, errno, "", "", line);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) listen_fail(S, sv, &p, fd, errno, "can't listen on ", "", line);
    if (int_like(mode) && path_chmod(&p, (unsigned)mode.as.i) != 0) {
        err = errno;
        unlinkat(p.dir, p.name, 0);  // ours: made just now
        listen_fail(S, sv, &p, fd, err, "can't set the mode of ", "", line);
    }
    if (listen(fd, SOMAXCONN) != 0) {
        err = errno;
        unlinkat(p.dir, p.name, 0);
        listen_fail(S, sv, &p, fd, err, "can't listen on ", "", line);
    }
    if (fstatat(p.dir, p.name, &st, AT_SYMLINK_NOFOLLOW) == 0) {  // removed at the end, through the same directory
        memcpy(sv->unix_path, path, strlen(path) + 1);
        snprintf(sv->unix_name, sizeof(sv->unix_name), "%s", p.name);  // shorter than addr.sun_path
        sv->unix_dev = st.st_dev;
        sv->unix_ino = st.st_ino;
        sv->unix_dir = p.dir;
    } else {
        path_done(&p);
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
                   "%s() listen must be \"host:port\", \"[ipv6]:port\" or a unix socket \"/path\", not \"%.200s\"", sv->name,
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
        sabf_raise(S, ERR_OS, line, "%s(): can't resolve \"%s\": %s", sv->name, host,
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
    if (!bound) os_error(S, line, err ? err : EADDRNOTAVAIL, "%s(): can't listen on %s", sv->name, text);
}

// systemd socket activation: LISTEN_PID is us, LISTEN_FDS sockets from fd 3 on. The variables are removed
// from env, so commands started later don't take the sockets for theirs.
static void listen_systemd(SabfState *S, Serve *sv, int line) {
    const char *pid = getenv("LISTEN_PID"), *fds = getenv("LISTEN_FDS");
    if (!pid || !fds || atol(pid) != (long)getpid() || atoi(fds) < 1)
        sabf_raise(S, ERR_VALUE, line, "%s() needs listen= (or sockets from systemd socket activation)", sv->name);
    int n = atoi(fds);
    for (int fd = 3; fd < 3 + n; ++fd) {
        int listening = 0;
        socklen_t size = sizeof(listening);
        if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &size) != 0 || !listening)
            sabf_raise(S, ERR_VALUE, line, "%s(): systemd's fd %d isn't a listening socket", sv->name, fd);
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
    double now = monotonic_seconds();
    while (sv->nconns < CONN_MAX) {
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        int fd = accept4(lfd, (struct sockaddr *)&peer, &peer_len, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0 && errno == EINTR) continue;
        if (fd < 0 && (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM))
            sv->accept_after = monotonic_seconds() + 0.1;  // rather than poll() saying "ready" over and over
        if (fd < 0) return;  // EAGAIN, or a connection that went away
        Conn *c = &sv->conns[sv->nconns++];
        memset(c, 0, sizeof(*c));
        c->fd = fd;
        if (peer.ss_family == AF_INET) {
            c->peer_family = AF_INET;
            memcpy(c->peer, &((struct sockaddr_in *)&peer)->sin_addr, 4);
        } else if (peer.ss_family == AF_INET6) {
            c->peer_family = AF_INET6;
            memcpy(c->peer, &((struct sockaddr_in6 *)&peer)->sin6_addr, 16);
        }
        c->started = now;
        c->until = now + (sv->spoe ? PARTIAL_SECONDS : IDLE_SECONDS);
    }
}

bool serve_grow(char **p, size_t *cap, size_t need) {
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
bool serve_flush(Conn *c) {
    while (c->out_off < c->out_len) {
        ssize_t n = send(c->fd, c->out + c->out_off, c->out_len - c->out_off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
        if (n <= 0) return false;
        c->out_off += (size_t)n;
        c->until = monotonic_seconds() + WRITE_SECONDS;
    }
    if (c->out_len) {  // a partial request keeps the deadline it got when it began
        c->out_off = c->out_len = 0;
        c->until = monotonic_seconds() + (c->len ? PARTIAL_SECONDS : IDLE_SECONDS);
    }
    return true;
}

void serve_queue(Conn *c, const char *data, size_t len) {
    if (!serve_grow(&c->out, &c->out_cap, c->out_len + len)) {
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
    serve_queue(c, head, (size_t)n);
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

// The URI a hook sees (r.uri): with proxy, X-Forwarded-Uri, else X-Original-URI, else the request target; an absolute
// form is cut to its path and query, and an empty one is "/"
static const char *request_uri(const Request *rq, bool proxy, size_t *len) {
    const char *v;
    if (!proxy || (!(v = header(rq, "x-forwarded-uri", len)) && !(v = header(rq, "x-original-uri", len)))) {
        v = rq->target;
        *len = rq->target_len;
    }
    if (*len > 7 && (strncasecmp(v, "http://", 7) == 0 || strncasecmp(v, "https://", 8) == 0)) {  // absolute form
        size_t skip = (v[4] == ':') ? 7 : 8;
        const char *slash = *len > skip ? memchr(v + skip, '/', *len - skip) : NULL;
        *len = slash ? *len - (size_t)(slash - v) : 0;
        v = slash ? slash : v;
    }
    if (*len == 0) {
        v = "/";
        *len = 1;
    }
    return v;
}

// Whether the URI's path holds %00, which would decode to a NUL in r.path: a hook and the server behind the proxy
// could then read the path differently (one cuts it at the NUL, the other doesn't), so such a request is refused.
static bool path_has_nul(const char *uri, size_t len) {
    const char *qm = memchr(uri, '?', len);
    size_t n = qm ? (size_t)(qm - uri) : len;
    for (size_t i = 0; i + 2 < n; ++i)
        if (uri[i] == '%' && uri[i + 1] == '0' && uri[i + 2] == '0') return true;
    return false;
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

// Parses a request at c->in (proxy: the URI may come from X-Forwarded-Uri). Returns 1 when it's all there, 0 if more
// is needed, or an HTTP status to refuse it with.
static int parse_request(Conn *c, Request *rq, bool proxy) {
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
    v = request_uri(rq, proxy, &len);
    if (path_has_nul(v, len)) return 400;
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
    char *out = scratch_extend(S, n + 2);  // the result goes after the decoded path, in the same buffer
    const char *d = S->scratch;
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
    return make_string(S, out, o);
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

// serve.http(): which server and which of its requests a request is, kept after its members (ObjNamespace.extra).
// Plain numbers, not pointers: the request can outlive the server.
typedef struct {
    uint64_t server, serial;
    bool     replied;
} RequestLink;

static RequestLink *request_link(ObjNamespace *ns) { return (RequestLink *)(void *)&ns->values[ns->count]; }

// The request: with proxy, the original one as the proxy describes it in its X-Forwarded-* / X-Original-* headers;
// otherwise as it came, with the peer's address as the client. link: a serve.http() request's, or NULL.
static Value make_request(SabfState *S, Conn *c, const Request *rq, bool proxy, const RequestLink *link) {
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
    if (proxy && ((v = header(rq, "x-forwarded-method", &len)) || (v = header(rq, "x-original-method", &len))))
        push(S, make_string(S, v, len));
    else
        push(S, make_string(S, rq->method, rq->method_len));
    v = request_uri(rq, proxy, &len);
    push(S, make_string(S, v, len));  // uri: base + 2
    const char *qm = memchr(v, '?', len);
    size_t path_len = qm ? (size_t)(qm - v) : len;
    push(S, clean_path(S, v, path_len));
    // the query may hold a '#'? Proxies drop fragments; one left is part of the last value
    push(S, query_dict(S, qm ? qm + 1 : "", qm ? len - path_len - 1 : 0));

    // host, proto, client
    if ((proxy && (v = header(rq, "x-forwarded-host", &len))) || (v = header(rq, "host", &len)))
        push(S, make_string(S, v, len));
    else
        push(S, make_nil());
    if (proxy && (v = header(rq, "x-forwarded-proto", &len))) push(S, make_string(S, v, len));
    else push(S, make_string(S, "http", 4));
    Value client = make_nil();
    if (!proxy) {
        char text[INET6_ADDRSTRLEN];
        if (c->peer_family && inet_ntop(c->peer_family, c->peer, text, sizeof(text)))
            client = ip_from_text(S, text, strlen(text));
    } else if ((v = header(rq, "x-forwarded-for", &len))) {  // the last entry: what our proxy saw
        const char *e = v + len, *s = e;
        while (s > v && s[-1] != ',') --s;
        while (s < e && (*s == ' ' || *s == '\t')) ++s;
        client = ip_from_text(S, s, (size_t)(e - s));
    }
    if (proxy && client.type == VAL_NIL && (v = header(rq, "x-real-ip", &len))) client = ip_from_text(S, v, len);
    push(S, client);
    push(S, make_bytes(S, (const unsigned char *)c->in + rq->head_len, rq->body_len));

    size_t extra = link ? sizeof(RequestLink) : 0;
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * REQUEST_MEMBERS + extra,
                                                 VAL_NAMESPACE);
    ns->name = "request";
    ns->count = REQUEST_MEMBERS;
    ns->names = (const char **)request_names;
    ns->extra = extra;
    if (link) *request_link(ns) = *link;
    for (int i = 0; i < 7; ++i) ns->values[i] = S->stack[base + 1 + i];  // method ... client
    ns->values[7] = S->stack[base];       // headers
    ns->values[8] = S->stack[base + 8];   // body
    S->sp = base;
    return object_value(&ns->obj, VAL_NAMESPACE);
}

// ---- Responses ----

void serve_buf(SabfState *S, Serve *sv, const void *data, size_t len) {
    if (!serve_grow(&sv->buf, &sv->buf_cap, sv->buf_len + len)) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
    memcpy(sv->buf + sv->buf_len, data, len);
    sv->buf_len += len;
}

static void buf_add(SabfState *S, Serve *sv, const char *s, size_t len) { serve_buf(S, sv, s, len); }

static void buf_text(SabfState *S, Serve *sv, const char *s) { buf_add(S, sv, s, strlen(s)); }

// who: the call the messages name ("serve.auth()", "reply()")
static void header_value(SabfState *S, Serve *sv, const char *who, const char *name, Value v, int line) {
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
        sabf_raise(S, ERR_TYPE, line, "%s: header \"%s\" must be a string, an int or a list of them, not %s", who,
                   name, value_type_to_string(v.type));
    }
    for (size_t i = 0; i < len; ++i)
        if (s[i] == '\r' || s[i] == '\n' || s[i] == '\0')
            sabf_raise(S, ERR_VALUE, line, "%s: header \"%s\" has a line break or NUL in its value", who, name);
    buf_text(S, sv, name);
    buf_add(S, sv, ": ", 2);
    buf_add(S, sv, s, len);
    buf_add(S, sv, "\r\n", 2);
}

static int write_response(SabfState *S, Serve *sv, const char *who, int status, Value headers, Value body,
                          const char *type, bool head_only, bool closing, int line);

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
                if (!int_like(e->value))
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

    return write_response(S, sv, "serve.auth()", status, headers, body, NULL, head_only, closing, line);
}

// A response in sv->buf: headers nil or a dict (rooted), body nil, a string or bytes (rooted), type the Content-Type
// for a body when headers have none (NULL: text/plain for a string, application/octet-stream for bytes)
static int write_response(SabfState *S, Serve *sv, const char *who, int status, Value headers, Value body,
                          const char *type, bool head_only, bool closing, int line) {
    bool no_body = status == 204 || status == 304;  // RFC 9110: no content, and no Content-Length that says 0
    if (no_body && body.type != VAL_NIL && AS_STRING(body)->len)
        sabf_raise(S, ERR_VALUE, line, "%s: a %d response can't have a body", who, status);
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
                sabf_raise(S, ERR_TYPE, line, "%s: header names must be strings, not %s", who,
                           value_type_to_string(e->key.type));
            const char *name = AS_STRING(e->key)->chars;
            size_t nlen = AS_STRING(e->key)->len;
            for (size_t k = 0; k < nlen; ++k)
                if (!is_token_char((unsigned char)name[k]))
                    sabf_raise(S, ERR_VALUE, line, "%s: \"%.100s\" isn't a valid header name", who, name);
            if (nlen == 0) sabf_raise(S, ERR_VALUE, line, "%s: a header name is empty", who);
            if (strcasecmp(name, "content-length") == 0 || strcasecmp(name, "connection") == 0 ||
                strcasecmp(name, "transfer-encoding") == 0)
                sabf_raise(S, ERR_VALUE, line, "%s: the server sets the %s header itself", who, name);
            if (strcasecmp(name, "content-type") == 0) has_type = true;
            if (IS_SEQ(e->value)) {
                ObjList *l = AS_LIST(e->value);
                for (int k = 0; k < l->count; ++k) header_value(S, sv, who, name, l->items[k], line);
            } else {
                header_value(S, sv, who, name, e->value, line);
            }
        }
    }
    size_t blen = body.type == VAL_NIL ? 0 : AS_STRING(body)->len;
    if (blen && !has_type) {
        buf_text(S, sv, "Content-Type: ");
        buf_text(S, sv, type ? type : body.type == VAL_STRING ? "text/plain; charset=utf-8" : "application/octet-stream");
        buf_add(S, sv, "\r\n", 2);
    }
    char tail[80];
    if (no_body)
        snprintf(tail, sizeof(tail), "%s\r\n", closing ? "Connection: close\r\n" : "");
    else
        snprintf(tail, sizeof(tail), "Content-Length: %zu\r\n%s\r\n", blen, closing ? "Connection: close\r\n" : "");
    buf_text(S, sv, tail);
    if (blen && !head_only) buf_add(S, sv, AS_STRING(body)->chars, blen);
    return status;
}

// ---- The hook ----

static void report(SabfState *S, const Value *request, bool allowed) {
    if (request->type != VAL_NAMESPACE) {  // making it failed (out of memory)
        fflush(stdout);
        char message[2048];
        fprintf(stderr, "serve.auth: %s: %s (%s)\n", S->err_kind ? S->err_kind->name : "Error",
                safe_text(message, sizeof(message), S->err_message, strlen(S->err_message)), allowed ? "allowed" : "denied");
        fflush(stderr);
        return;
    }
    ObjNamespace *rq = (ObjNamespace *)request->as.obj;
    // the method and uri can come from the client's X-Forwarded-* headers, and the message can quote them
    char method[84], uri[1204], message[2048];
    safe_text(method, sizeof(method), AS_STRING(rq->values[0])->chars, AS_STRING(rq->values[0])->len < 20 ? AS_STRING(rq->values[0])->len : 20);
    safe_text(uri, sizeof(uri), AS_STRING(rq->values[1])->chars, AS_STRING(rq->values[1])->len < 300 ? AS_STRING(rq->values[1])->len : 300);
    safe_text(message, sizeof(message), S->err_message, strlen(S->err_message));
    char client[64] = "";
    if (rq->values[6].type == VAL_IP) {
        scratch_reset(S);
        format_value(S, rq->values[6], false);
        snprintf(client, sizeof(client), " from %.50s", S->scratch);
    }
    const char *kind = S->err_kind ? S->err_kind->name : "Error";
    fflush(stdout);
    char where[400];
    line_text(S, S->err_line, where, sizeof(where));
    if (S->err_line > 0)
        fprintf(stderr, "serve.auth: %s %s%s: %s: %s on %s (%s)\n", method, uri, client, kind, message, where,
                allowed ? "allowed" : "denied");
    else
        fprintf(stderr, "serve.auth: %s %s%s: %s: %s (%s)\n", method, uri, client, kind, message,
                allowed ? "allowed" : "denied");
    fflush(stderr);
}

// Runs body(S, ctx) under its own error handler (see serve.h)
int serve_protected(SabfState *S, void (*body)(SabfState *, void *), void *ctx) {
    volatile int base = S->sp, depth = S->depth, frames = S->frame_count, line = S->line;
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    Value handling = S->handling;
    S->error_jmp = &on_error;
    if (setjmp(on_error) == 0) {
        body(S, ctx);
        S->error_jmp = outer;
        S->sp = base;
        return 1;
    }
    S->error_jmp = outer;
    S->deadline = 0;
    S->sp = base;
    S->depth = depth;
    S->frame_count = frames;
    S->line = line;
    S->handling = handling;
    S->return_value = make_nil();
    S->err_details = make_nil();
    S->err_text = make_nil();
    return S->exiting ? -1 : 0;
}

Value serve_call(SabfState *S, const ServeOptions *o, Value fn, Value *arg) {
    S->deadline = monotonic_seconds() + o->timeout;
    S->deadline_limit = o->timeout;
    S->deadline_ticks = 0;
    Value result = sabf_call(S, fn, arg, 1, o->line);
    deadline_check(S, o->line);  // a result that came too late still counts as a timeout
    S->deadline = 0;
    return result;
}

void serve_error_text(SabfState *S, char *buf, size_t size) {
    const char *kind = S->err_kind ? S->err_kind->name : "Error";
    char where[400], message[2048];
    line_text(S, S->err_line, where, sizeof(where));
    safe_text(message, sizeof(message), S->err_message, strlen(S->err_message));
    if (S->err_line > 0) snprintf(buf, size, "%s: %s on %s", kind, message, where);
    else snprintf(buf, size, "%s: %s", kind, message);
}

typedef struct {
    Serve *sv;
    Conn *c;
    const Request *rq;
    const ServeOptions *o;
    int slot;  // the request's stack slot
    bool head_only, closing;
} Handling;

static void handle_body(SabfState *S, void *ctx) {
    Handling *h = ctx;
    S->stack[h->slot] = make_request(S, h->c, h->rq, true, NULL);
    Value result = serve_call(S, h->o, h->o->fn, &S->stack[h->slot]);
    push(S, result);
    build_response(S, h->sv, result, h->head_only, h->closing, h->o->line);
}

// Runs the hook for one request and queues the response. sys.exit() in the hook ends the server: false.
static bool handle(SabfState *S, Serve *sv, Conn *c, const Request *rq, const ServeOptions *o) {
    bool head_only = rq->method_len == 4 && memcmp(rq->method, "HEAD", 4) == 0;
    bool closing = !rq->keep_alive || sv->stopping;
    int base = S->sp;
    push(S, make_nil());  // the request, once made
    Handling h = {sv, c, rq, o, base, head_only, closing};
    int r = serve_protected(S, handle_body, &h);
    if (r < 0) {
        S->sp = base;
        return false;
    }
    if (r == 0) {
        report(S, &S->stack[base], o->allow_on_error);
        build_response(S, sv, make_int(o->allow_on_error ? 200 : 500), head_only, closing, o->line);  // can't fail
    }
    fflush(stdout);  // what the hook printed, now rather than when a buffer fills
    S->sp = base;
    serve_queue(c, sv->buf, sv->buf_len);
    if (closing) c->close_after = true;
    return true;
}

// ---- The loop ----

static double option_seconds(SabfState *S, const char *fname, Value v, double fallback, int line) {
    if (v.type == VAL_NIL) return fallback;
    if (!is_number(v) || v.type == VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "%s() timeout must be a number of seconds, not %s", fname,
                   value_type_to_string(v.type));
    double s = as_float(v);
    if (!(s > 0) || s > 3600) sabf_raise(S, ERR_VALUE, line, "%s() timeout must be more than 0 and at most 1h", fname);
    return s;
}

// Reads what the connection has and handles every request that's complete; false if it should close now
static bool serve_conn(SabfState *S, Serve *sv, Conn *c, const ServeOptions *o, bool readable, bool *exiting) {
    bool ended = false;  // the client shut down its side: the requests that came in full are still answered
    if (readable && !c->close_after) {
        for (;;) {
            if (!serve_grow(&c->in, &c->cap, c->len + 16384 + 1)) return false;
            ssize_t n = recv(c->fd, c->in + c->len, c->cap - c->len - 1, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n < 0) return false;  // the connection broke
            if (n == 0) {
                ended = true;
                break;
            }
            if (c->len == 0) c->until = monotonic_seconds() + PARTIAL_SECONDS;
            c->len += (size_t)n;
            if (c->len > HEAD_MAX + BODY_MAX) break;
        }
    }
    // Pipelined requests are handled a few at a time, and not while the client leaves answers unread: the
    // rest wait in `in`, and `more` gets this connection another pass once the others had theirs
    c->more = false;
    for (int handled = 0; !c->close_after && c->len > 0; ++handled) {
        if (handled == PASS_REQUESTS || c->out_len - c->out_off >= PASS_OUT) {
            c->more = true;
            break;
        }
        Request rq;
        int r = parse_request(c, &rq, true);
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
    if (ended) c->close_after = true;  // nothing more will come, so a partial request can't complete
    if (!serve_flush(c)) return false;
    return !(c->close_after && c->out_len == 0);
}

static void serve_loop(SabfState *S, Serve *sv, const ServeOptions *o) {
    bool exiting = false;
    for (;;) {
        double now = monotonic_seconds();
        if (sv->stopping) {
            for (int i = sv->nconns - 1; i >= 0; --i) {  // idle connections: nothing in flight
                Conn *c = &sv->conns[i];
                if (c->len || c->out_len) continue;
                if (sv->spoe && c->frame_max && !c->close_after) spoe_stop(c);  // HAProxy is told first
                else close_conn(sv, i);
            }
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
        int nl = n - first_listener, accepting = nl;  // accepting: 0 once a signal closed the listeners
        for (int i = 0; i < sv->nconns; ++i) {
            Conn *c = &sv->conns[i];
            short events = c->out_len > c->out_off || c->more ? POLLOUT : POLLIN;
            sv->fds[n++] = (struct pollfd){c->fd, events, 0};
            if (c->until == 0) continue;  // no time limit
            double left = c->until > now ? c->until - now : 0;
            if (wait < 0 || left < wait) wait = left;
        }
        int ms = wait < 0 ? -1 : wait > 3600 ? 3600000 : (int)(wait * 1000) + 1;
        if (poll(sv->fds, (nfds_t)n, ms) < 0 && errno != EINTR)
            sabf_raise(S, ERR_OS, o->line, "%s(): %s", sv->name, strerror(errno));

        if (sv->fds[0].revents) {
            struct signalfd_siginfo si;
            while (read(sv->sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {}
            if (!sv->stopping) {
                sv->stopping = true;
                notify_systemd("STOPPING=1");
                for (int i = 0; i < sv->nlisten; ++i) close(sv->listen[i]);
                sv->nlisten = 0;
                accepting = 0;
            }
        }
        // the connections polled are the first nconns now; accept() only appends after them
        int polled = sv->nconns;
        short *revents = sv->revents;
        for (int i = 0; i < polled; ++i) revents[i] = sv->fds[first_listener + nl + i].revents;
        for (int i = 0; i < accepting; ++i)
            if (sv->fds[first_listener + i].revents) accept_all(sv, sv->fds[first_listener + i].fd);

        now = monotonic_seconds();
        // backwards, as close_conn moves the last connection into the hole
        for (int i = polled - 1; i >= 0 && !exiting; --i) {
            Conn *c = &sv->conns[i];
            bool keep;
            if (revents[i] & (POLLERR | POLLNVAL)) keep = false;
            else if (revents[i]) {
                bool readable = (revents[i] & (POLLIN | POLLHUP)) != 0;
                keep = sv->spoe ? spoe_conn(S, sv, c, o, readable, &exiting) : serve_conn(S, sv, c, o, readable, &exiting);
            } else keep = c->until == 0 || now < c->until;
            if (!keep && !exiting) close_conn(sv, i);
        }
        if (exiting) sabf_rethrow(S);  // sys.exit() in a hook
    }
}

// listen= and mode= as fname() takes them; returns the number of listen items (0: systemd's sockets)
static int check_listen(SabfState *S, const char *fname, Value listen, Value mode, int line) {
    int count = 0;
    if (listen.type == VAL_STRING) count = 1;
    else if (IS_SEQ(listen)) count = AS_LIST(listen)->count;
    else if (listen.type != VAL_NIL)
        sabf_raise(S, ERR_TYPE, line, "%s() listen must be a string or a list of them, not %s", fname,
                   value_type_to_string(listen.type));
    if (IS_SEQ(listen) && count == 0) sabf_raise(S, ERR_VALUE, line, "%s() listen is an empty list", fname);
    bool unix_given = false;
    for (int i = 0; i < count; ++i) {
        Value item = IS_SEQ(listen) ? AS_LIST(listen)->items[i] : listen;
        if (item.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s() listen must be a string or a list of them, not a list holding %s", fname,
                       value_type_to_string(item.type));
        if (memchr(AS_STRING(item)->chars, '\0', AS_STRING(item)->len) || AS_STRING(item)->len == 0)
            sabf_raise(S, ERR_VALUE, line, "%s() listen is empty or holds a NUL character", fname);
        if (AS_STRING(item)->chars[0] == '/') unix_given = true;
    }
    if (mode.type != VAL_NIL) {
        if (!int_like(mode))
            sabf_raise(S, ERR_TYPE, line, "%s() mode must be an int (0o660), not %s", fname, value_type_to_string(mode.type));
        if (mode.as.i < 0 || mode.as.i > 0777)
            sabf_raise(S, ERR_VALUE, line, "%s() mode must be 0 to 0o777", fname);
        if (!unix_given) sabf_raise(S, ERR_VALUE, line, "%s() mode is for a unix socket (listen=\"/path\")", fname);
    }
    return count;
}

// The start is audited once, with what it listens on; never skipped in a dry run: listening is the point
static void audit_listen(SabfState *S, const char *fname, Value listen, int count, int line) {
    audit_begin(S, fname, line);
    for (int i = 0; i < count; ++i) {
        Value item = IS_SEQ(listen) ? AS_LIST(listen)->items[i] : listen;
        audit_arg(S, AS_STRING(item)->chars, AS_STRING(item)->len);
    }
    if (count == 0) audit_arg(S, "systemd", 7);
    audit_ahead(S);
}

typedef struct {
    Value   listen, mode;  // rooted: serve.auth()'s arguments
    int     count;         // listen items; 0 = systemd's sockets
    ServeOptions o;
} Setup;

// listen= (checked by check_listen): its `count` items, or systemd's sockets
static void listen_all(SabfState *S, Serve *sv, Value listen, Value mode, int count, int line) {
    for (int i = 0; i < count; ++i) {
        Value item = IS_SEQ(listen) ? AS_LIST(listen)->items[i] : listen;
        const char *text = AS_STRING(item)->chars;
        if (text[0] == '/') listen_unix(S, sv, text, mode, line);
        else listen_tcp(S, sv, text, line);
    }
    if (count == 0) listen_systemd(S, sv, line);
}

// Listens, blocks the stop signals, then serves until stopped
static void run_server(SabfState *S, Serve *sv, const Setup *u) {
    int line = u->o.line;
    listen_all(S, sv, u->listen, u->mode, u->count, line);

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    pthread_sigmask(SIG_BLOCK, &mask, &sv->old_mask);
    sv->sfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    if (sv->sfd < 0) {
        int err = errno;
        pthread_sigmask(SIG_SETMASK, &sv->old_mask, NULL);
        os_error(S, line, err, "%s(): signalfd", sv->name);
    }
    S->serve = sv;
    audit_end(S, AUDIT_NO_CODE);
    notify_systemd("READY=1");
    serve_loop(S, sv, &u->o);
}

static bool is_callable(Value v) { return v.type == VAL_FUNCTION || v.type == VAL_NATIVE; }

// serve.spoe's handlers: a function, or a dict of message name -> function
static void check_handlers(SabfState *S, Value fn, int line) {
    if (is_callable(fn)) return;
    if (fn.type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "serve.spoe() needs a function or a dict of message name -> function, not %s",
                   value_type_to_string(fn.type));
    ObjDict *d = AS_DICT(fn);
    if (d->count == 0) sabf_raise(S, ERR_VALUE, line, "serve.spoe() got an empty dict of handlers");
    for (int i = 0; i < d->used; ++i) {
        DictEntry *e = &d->entries[i];
        if (e->key.type == VAL_UNDEF) continue;
        if (e->key.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "serve.spoe() message names must be strings, not %s",
                       value_type_to_string(e->key.type));
        if (!is_callable(e->value))
            sabf_raise(S, ERR_TYPE, line, "serve.spoe() handler for \"%.100s\" must be a function, not %s",
                       AS_STRING(e->key)->chars, value_type_to_string(e->value.type));
    }
}

// serve.auth(fn, listen=nil, timeout=1s, on_error="deny", mode=nil) and
// serve.spoe(fn, listen=nil, timeout=1s, mode=nil), whose args come as serve.auth's (on_error nil)
static Value serve_start(SabfState *S, const char *fname, bool spoe, int argc, Value *args, int line) {
    Value listen = argc > 1 ? args[1] : make_nil(), on_error = argc > 3 ? args[3] : make_nil();
    Value mode = argc > 4 ? args[4] : make_nil();
    ServeOptions o = {args[0], option_seconds(S, fname, argc > 2 ? args[2] : make_nil(), 1, line), false, line};
    if (spoe) check_handlers(S, args[0], line);
    else if (!is_callable(args[0]))
        sabf_raise(S, ERR_TYPE, line, "%s() needs a function, not %s", fname, value_type_to_string(args[0].type));
    if (on_error.type != VAL_NIL) {
        if (on_error.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s() on_error must be \"deny\" or \"allow\", not %s", fname,
                       value_type_to_string(on_error.type));
        if (strcmp(AS_STRING(on_error)->chars, "allow") == 0) o.allow_on_error = true;
        else if (strcmp(AS_STRING(on_error)->chars, "deny") != 0)
            sabf_raise(S, ERR_VALUE, line, "%s() on_error must be \"deny\" or \"allow\", not \"%.100s\"", fname,
                       AS_STRING(on_error)->chars);
    }
    int count = check_listen(S, fname, listen, mode, line);
    if (S->serve || S->deadline != 0)
        sabf_raise(S, ERR_VALUE, line, "%s() is already running", S->serve ? S->serve->name : fname);
    if (S->worker) sabf_raise(S, ERR_VALUE, line, "%s() can't run in a parallel() or workers() worker", fname);
    if (S->sig_taken & (1u << SIGTERM | 1u << SIGINT))  // two readers would race for each signal
        sabf_raise(S, ERR_VALUE, line, "%s() stops on TERM and INT, but a signals() stream has taken %s; close it first",
                   fname, S->sig_taken & 1u << SIGTERM ? "TERM" : "INT");

    audit_listen(S, fname, listen, count, line);

    Serve *sv = new_serve(fname);
    if (!sv) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    sv->spoe = spoe;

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

static Value serve_auth(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "serve.auth", argc, 1, 5, line);
    return serve_start(S, "serve.auth", false, argc, args, line);
}

// serve.spoe(fn, listen=nil, timeout=1s, mode=nil): an agent for HAProxy's SPOE (spoe.c)
static Value serve_spoe(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "serve.spoe", argc, 1, 4, line);
    Value a[5] = {args[0], argc > 1 ? args[1] : make_nil(), argc > 2 ? args[2] : make_nil(), make_nil(),
                  argc > 3 ? args[3] : make_nil()};
    return serve_start(S, "serve.spoe", true, 5, a, line);
}

// ---- serve.http() ----
//
// serve.http(listen=nil, mode=nil, proxy=false): a stream of requests, each answered with req.reply(). The server's
// work happens inside next(), without blocking the script elsewhere: accepting, reading, sending replies and closing
// connections whose time is up (poll()). The stream's fd is an epoll fd that watches exactly what next() would act on
// (Conn.watched, the listeners while they accept, a timerfd set to the earliest deadline), so as an events() source
// it's readable only when next() has something to do. One request is out at a time (Http.held), and no I/O happens
// until it's answered, so its connection keeps its place in sv->conns. A request knows its stream by number
// (RequestLink), so one that outlives its stream finds it gone instead of following a stale pointer.

struct Http {
    struct Http *older;      // the next in S->http
    SabfState   *S;
    uint64_t     id;         // RequestLink.server
    uint64_t     serial;     // the last request handed out
    Serve       *sv;
    int          ep;         // the stream's fd: an epoll fd
    int          timer;      // a timerfd at the earliest deadline, in ep
    int          turn;       // the connection looked at first for the next request
    bool         proxy;
    bool         listening;  // the listeners are in ep
    bool         held;       // request `serial` is out and not answered yet
    bool         held_keep;  // ... its connection may stay open
    bool         held_head;  // ... it's a HEAD request
    bool         closing;    // being closed: answers close their connections
    bool         finished;   // closed down: no sockets left
    bool         dropped;    // a worker's copy
    int          held_conn;  // ... its index in sv->conns
    size_t       held_used;  // ... its bytes, at the start of the connection's `in`
    char         held_text[1360];  // ... "GET /x from 10.0.0.5", for the line on stderr
};
typedef struct Http Http;

static Http *find_http(SabfState *S, uint64_t id) {
    for (Http *h = S->http; h; h = h->older)
        if (h->id == id) return h;
    return NULL;
}

// What a connection waits for: to send, to read, or nothing (its request waits for the script, or it's done)
static short conn_interest(const Conn *c) {
    if (c->out_len > c->out_off) return POLLOUT;
    if (c->more || c->ended || c->close_after) return 0;
    return POLLIN;
}

// A complete request waits for the script, with nothing unsent: no time limit. One whose answers lie unread keeps
// the deadline of its writes, so a client that sends requests and reads nothing can't hold its place for good.
static bool waits_on_script(const Conn *c) { return c->more && c->out_len == c->out_off; }

static void http_close_conn(Http *h, int i) {
    if (h->sv->conns[i].watched) epoll_ctl(h->ep, EPOLL_CTL_DEL, h->sv->conns[i].fd, NULL);
    close_conn(h->sv, i);
}

// Whether a complete request waits at the start of c->in (Conn.more); a bad one is refused at once. A client that
// shut down its side gets the requests that came in full answered, and nothing more.
static void http_settle(const Http *h, Conn *c) {
    if (!c->more && !c->close_after && c->len > 0) {
        Request rq;
        int r = parse_request(c, &rq, h->proxy);
        if (r == 1) c->more = true;
        else if (r > 1) plain_response(c, r);
    }
    if (c->ended && !c->more) c->close_after = true;
}

// The request out was answered: its bytes go, and a pipelined one may be next
static void http_done(Http *h, Conn *c, bool closing) {
    memmove(c->in, c->in + h->held_used, c->len - h->held_used);
    c->len -= h->held_used;
    h->held = false;
    if (closing) {
        c->close_after = true;
        c->len = 0;
    }
    c->until = monotonic_seconds() + WRITE_SECONDS;  // serve_flush() moves it on once it's sent
    http_settle(h, c);
}

// The request out wasn't answered before the next was taken, or the stream closed: 500. Plain C (no values), so it
// can run during a collection.
static void http_unanswered(Http *h) {
    Conn *c = &h->sv->conns[h->held_conn];
    bool closing = !h->held_keep || h->closing;
    char head[128];
    int n = snprintf(head, sizeof(head), "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n%s\r\n",
                     closing ? "Connection: close\r\n" : "");
    serve_queue(c, head, (size_t)n);
    http_done(h, c, closing);
    fflush(stdout);
    fprintf(stderr, "serve.http: %s: not answered (500)\n", h->held_text);
    fflush(stderr);
}

// One connection after poll(): sends, reads, and says whether it stays open
static bool http_conn(Http *h, Conn *c, short re, double now) {
    if (re & (POLLERR | POLLNVAL)) return false;
    if ((re & (POLLOUT | POLLHUP)) && c->out_len > c->out_off && !serve_flush(c)) return false;
    if ((re & (POLLIN | POLLHUP)) && conn_interest(c) == POLLIN) {
        for (;;) {
            if (!serve_grow(&c->in, &c->cap, c->len + 16384 + 1)) return false;
            ssize_t n = recv(c->fd, c->in + c->len, c->cap - c->len - 1, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n < 0) return false;  // the connection broke
            if (n == 0) {
                c->ended = true;
                break;
            }
            if (c->len == 0) c->until = now + PARTIAL_SECONDS;
            c->len += (size_t)n;
            if (c->len > HEAD_MAX + BODY_MAX) break;  // the parser refuses it, or it's complete
        }
        http_settle(h, c);
    }
    if (c->close_after && c->out_len == 0) return false;
    return waits_on_script(c) || now < c->until;
}

// One round of I/O, waiting up to ms (-1: until something happens) or the earliest deadline
static void http_step(SabfState *S, Http *h, int ms, int line) {
    Serve *sv = h->sv;
    for (int i = sv->nconns - 1; i >= 0; --i)  // done since the last step (a reply sent in full, then closing)
        if (sv->conns[i].close_after && sv->conns[i].out_len == 0) http_close_conn(h, i);
    double now = monotonic_seconds(), wait = -1;
    int n = 0;
    if (sv->nlisten && sv->nconns < CONN_MAX) {
        if (now >= sv->accept_after)
            for (int i = 0; i < sv->nlisten; ++i) sv->fds[n++] = (struct pollfd){sv->listen[i], POLLIN, 0};
        else
            wait = sv->accept_after - now;
    }
    int nl = n;
    for (int i = 0; i < sv->nconns; ++i) {
        Conn *c = &sv->conns[i];
        sv->fds[n++] = (struct pollfd){c->fd, conn_interest(c), 0};
        if (waits_on_script(c)) continue;
        double left = c->until > now ? c->until - now : 0;
        if (wait < 0 || left < wait) wait = left;
    }
    int limit = wait < 0 ? -1 : wait > 3600 ? 3600000 : (int)(wait * 1000) + 1;
    if (ms < 0 || (limit >= 0 && limit < ms)) ms = limit;
    if (poll(sv->fds, (nfds_t)n, ms) < 0 && errno != EINTR)
        sabf_raise(S, ERR_OS, line, "serve.http(): %s", strerror(errno));
    uint64_t ticks;
    if (read(h->timer, &ticks, sizeof(ticks)) < 0) {}  // it fired, or not: the deadlines are looked at below
    int polled = sv->nconns;  // accept() only appends after them
    for (int i = 0; i < polled; ++i) sv->revents[i] = sv->fds[nl + i].revents;
    for (int i = 0; i < nl; ++i)
        if (sv->fds[i].revents) accept_all(sv, sv->fds[i].fd);
    now = monotonic_seconds();
    for (int i = polled - 1; i >= 0; --i)  // backwards: close_conn moves the last one into the hole
        if (!http_conn(h, &sv->conns[i], sv->revents[i], now)) http_close_conn(h, i);
}

// Before next() says "nothing yet": ep watches what the next step would act on, and the timer the earliest deadline
static void http_arm(Http *h) {
    Serve *sv = h->sv;
    double now = monotonic_seconds(), first = 0;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    bool accepting = sv->nlisten && sv->nconns < CONN_MAX && now >= sv->accept_after;
    if (accepting != h->listening) {
        ev.events = EPOLLIN;
        for (int i = 0; i < sv->nlisten; ++i)
            epoll_ctl(h->ep, accepting ? EPOLL_CTL_ADD : EPOLL_CTL_DEL, sv->listen[i], &ev);
        h->listening = accepting;
    }
    if (sv->nlisten && sv->nconns < CONN_MAX && now < sv->accept_after) first = sv->accept_after;
    for (int i = 0; i < sv->nconns; ++i) {
        Conn *c = &sv->conns[i];
        short want = conn_interest(c);
        if (want != c->watched) {
            ev.events = want == POLLOUT ? EPOLLOUT : EPOLLIN;
            int op = !want ? EPOLL_CTL_DEL : c->watched ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
            if (epoll_ctl(h->ep, op, c->fd, &ev) == 0 || !want) c->watched = want;
        }
        if (!waits_on_script(c) && c->until > 0 && (first == 0 || c->until < first)) first = c->until;
    }
    struct itimerspec at;
    memset(&at, 0, sizeof(at));
    if (first > 0) {
        at.it_value.tv_sec = (time_t)first;
        long ns = (long)((first - (double)at.it_value.tv_sec) * 1e9);
        at.it_value.tv_nsec = ns < 1 ? 1 : ns > 999999999 ? 999999999 : ns;
    }
    timerfd_settime(h->timer, TFD_TIMER_ABSTIME, &at, NULL);
}

// The next request waiting in full, round-robin over the connections; VAL_UNDEF if none
static Value http_take(SabfState *S, Http *h) {
    Serve *sv = h->sv;
    for (int k = 0; k < sv->nconns; ++k) {
        int i = (h->turn + k) % sv->nconns;
        Conn *c = &sv->conns[i];
        if (!c->more || c->out_len - c->out_off >= PASS_OUT) continue;  // a client that leaves answers unread waits
        Request rq;
        if (parse_request(c, &rq, h->proxy) != 1) {  // can't happen: `in` is as it was when checked
            c->more = false;
            continue;
        }
        RequestLink link = {h->id, h->serial + 1, false};
        Value req = make_request(S, c, &rq, h->proxy, &link);
        push(S, req);
        h->serial++;
        h->held = true;
        h->held_conn = i;
        h->held_used = rq.head_len + rq.body_len;
        h->held_keep = rq.keep_alive;
        h->held_head = rq.method_len == 4 && memcmp(rq.method, "HEAD", 4) == 0;
        h->turn = i + 1;
        c->more = false;
        // for the line on stderr if it isn't answered; the method and uri can come from the client
        ObjNamespace *ns = (ObjNamespace *)req.as.obj;
        char method[84], uri[1204], client[64] = "";
        const ObjString *m = AS_STRING(ns->values[0]), *u = AS_STRING(ns->values[1]);
        safe_text(method, sizeof(method), m->chars, m->len < 20 ? m->len : 20);
        safe_text(uri, sizeof(uri), u->chars, u->len < 300 ? u->len : 300);
        if (ns->values[6].type == VAL_IP) {
            scratch_reset(S);
            format_value(S, ns->values[6], false);
            snprintf(client, sizeof(client), " from %.50s", S->scratch);
        }
        snprintf(h->held_text, sizeof(h->held_text), "%s %s%s", method, uri, client);
        pop(S, 1);
        return req;
    }
    return make_undef();
}

// The next request; VAL_UNDEF when there's none by `until` (see ObjStream). The one before must have been answered.
static Value next_http(SabfState *S, ObjStream *s, double until, int line) {
    Http *h = s->data;
    if (h->held) http_unanswered(h);
    bool looked = false;
    for (;;) {
        Value req = http_take(S, h);
        if (req.type != VAL_UNDEF) return req;
        int ms;
        if (until < 0 || !until_ms(S, until, &ms, line)) {
            if (looked) {
                http_arm(h);
                return make_undef();
            }
            looked = true;
            ms = 0;
        }
        if (ms != 0) fflush(stdout);
        http_step(S, h, ms, line);
    }
}

// Stops accepting, answers the request out (500) and those read in full but not taken (503), then sends what's
// queued until `until` and closes everything. Plain C, so it can run during a collection.
static void http_finish(Http *h, double until) {
    if (h->finished) return;
    h->finished = true;
    h->closing = true;
    Serve *sv = h->sv;
    if (h->held) http_unanswered(h);
    close_listeners(sv);
    for (int i = sv->nconns - 1; i >= 0; --i) {
        Conn *c = &sv->conns[i];
        if (c->more) plain_response(c, 503);
        c->more = false;
        c->close_after = true;
        c->len = 0;
        if (c->out_len == 0) close_conn(sv, i);
    }
    while (sv->nconns > 0) {
        for (int i = sv->nconns - 1; i >= 0; --i)
            if (!serve_flush(&sv->conns[i]) || sv->conns[i].out_len == 0) close_conn(sv, i);
        double left = until - monotonic_seconds();
        if (sv->nconns == 0 || left <= 0) break;
        for (int i = 0; i < sv->nconns; ++i) sv->fds[i] = (struct pollfd){sv->conns[i].fd, POLLOUT, 0};
        fflush(stdout);
        if (poll(sv->fds, (nfds_t)sv->nconns, (int)(left * 1000) + 1) < 0 && errno != EINTR) break;
    }
    close_sockets(sv);
    if (h->timer >= 0) close(h->timer);
    h->timer = -1;
}

// close(), the end of the script, or the collector: closes down, sending what's queued for up to WRITE_SECONDS
static void close_http(ObjStream *s) {
    Http *h = s->data;
    if (!h) return;
    http_finish(h, monotonic_seconds() + WRITE_SECONDS);
    if (h->ep >= 0) close(h->ep);  // s->fd
    for (Http **p = &h->S->http; *p; p = &(*p)->older)
        if (*p == h) {
            *p = h->older;
            break;
        }
    free_memory(h->sv);
    free(h);
    s->data = NULL;
}

// In a forked worker: this process's copies of the sockets go, so it holds no port or client open. The unix
// socket file stays: it's the parent's. A request the worker inherited then can't be answered (reply_target).
static void drop_http(ObjStream *s) {
    Http *h = s->data;
    Serve *sv = h->sv;
    for (int i = 0; i < sv->nlisten; ++i) close(sv->listen[i]);
    for (int i = 0; i < sv->nconns; ++i) close(sv->conns[i].fd);
    if (sv->unix_dir >= 0) close(sv->unix_dir);
    if (h->timer >= 0) close(h->timer);
    h->dropped = true;
}

static void format_http(ObjStream *s, char *text, size_t size) {
    const char *on = AS_STRING(s->keep)->chars;
    if (s->fd < 0) snprintf(text, size, "<serve.http %.60s, closed>", on);
    else snprintf(text, size, "<serve.http %.70s>", on);
}

static const StreamOps http_ops = {NULL, NULL, format_http, drop_http, false, false};

// serve.http(listen=nil, mode=nil, proxy=false)
static Value serve_http(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "serve.http", argc, 0, 3, line);
    Value listen = argc > 0 ? args[0] : make_nil(), mode = argc > 1 ? args[1] : make_nil();
    Value proxy = argc > 2 ? args[2] : make_nil();
    if (proxy.type != VAL_NIL && proxy.type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "serve.http() proxy must be true or false, not %s", value_type_to_string(proxy.type));
    int count = check_listen(S, "serve.http", listen, mode, line);
    if (S->serve) sabf_raise(S, ERR_VALUE, line, "serve.http() can't be opened in a %s() hook", S->serve->name);
    if (S->worker) sabf_raise(S, ERR_VALUE, line, "serve.http() can't run in a parallel() or workers() worker");

    ObjStream *s = new_stream(S, "serve.http");
    Value v = object_value(&s->obj, VAL_STREAM);
    push(S, v);
    scratch_reset(S);  // what it listens on, for printing
    if (count == 0) scratch_append(S, "systemd", 7);
    for (int i = 0; i < count; ++i) {
        Value item = IS_SEQ(listen) ? AS_LIST(listen)->items[i] : listen;
        if (i) scratch_append(S, " ", 1);
        scratch_append(S, AS_STRING(item)->chars, AS_STRING(item)->len);
    }
    s->keep = make_string(S, S->scratch, S->scratch_len);
    audit_listen(S, "serve.http", listen, count, line);

    Http *h = calloc(1, sizeof(Http));
    Serve *sv = h ? new_serve("serve.http") : NULL;
    if (!sv) {
        free(h);
        sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    }
    h->S = S;
    h->sv = sv;
    h->proxy = proxy.type == VAL_BOOL && proxy.as.i;
    h->id = ++S->http_ids;
    h->ep = epoll_create1(EPOLL_CLOEXEC);
    h->timer = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    h->older = S->http;
    S->http = h;
    s->data = h;
    s->fd = h->ep;
    s->ops = &http_ops;
    s->next = next_http;
    s->close = close_http;  // from here on, closing frees all of it
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    if (h->ep < 0 || h->timer < 0 || epoll_ctl(h->ep, EPOLL_CTL_ADD, h->timer, &ev) != 0) {
        int err = errno;
        stream_close(s);
        os_error(S, line, err, "serve.http()");
    }

    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    ObjStream *volatile held = s;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {  // a socket it can't listen on: the ones opened before it close again
        S->error_jmp = outer;
        stream_close(held);
        sabf_rethrow(S);
    }
    listen_all(S, sv, listen, mode, count, line);
    S->error_jmp = outer;
    http_arm(h);
    audit_end(S, AUDIT_NO_CODE);
    pop(S, 1);
    return v;
}

bool serve_is_request(Value v) {
    if (v.type != VAL_NAMESPACE) return false;
    const ObjNamespace *ns = (const ObjNamespace *)v.as.obj;
    return ns->names == (const char **)request_names && ns->extra == sizeof(RequestLink);
}

// The stream a request came from, while it waits on that request; raises otherwise
static Http *reply_target(SabfState *S, const RequestLink *link, int line) {
    if (link->replied) sabf_raise(S, ERR_VALUE, line, "reply(): this request was answered already");
    Http *h = find_http(S, link->server);
    if (!h || h->finished) sabf_raise(S, ERR_VALUE, line, "reply(): the serve.http stream this request came from is closed");
    if (h->dropped)
        sabf_raise(S, ERR_VALUE, line,
                   "reply(): this request came before this worker started; answer it in the script that took it");
    if (!h->held || h->serial != link->serial)
        sabf_raise(S, ERR_VALUE, line,
                   "reply(): too late: the stream took the next request, so this one was answered with 500");
    return h;
}

static const char *const reply_names[] = {"body", "status", "headers"};

// req.reply(body=nil, status=200, headers=nil); v is rooted
Value serve_request_reply(SabfState *S, Value v, Value *args, int argc, const char *const *kwnames, int kwcount,
                          int line) {
    expect_argc(S, "reply", argc, 0, 3, line);
    argc = bind_keywords(S, "reply", reply_names, 3, false, args, argc, kwnames, kwcount, line);
    int base = S->sp;
    Value body = argc > 0 ? args[0] : make_nil(), st = argc > 1 ? args[1] : make_nil();
    Value headers = argc > 2 ? args[2] : make_nil();
    RequestLink *link = request_link((ObjNamespace *)v.as.obj);
    reply_target(S, link, line);
    int status = 200;
    if (st.type != VAL_NIL) {
        if (!int_like(st))
            sabf_raise(S, ERR_TYPE, line, "reply() status must be an int, not %s", value_type_to_string(st.type));
        if (st.as.i < 200 || st.as.i > 599)
            sabf_raise(S, ERR_VALUE, line, "reply() status must be 200 to 599, not %lld", (long long)st.as.i);
        status = (int)st.as.i;
    }
    if (headers.type != VAL_NIL && headers.type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "reply() headers must be a dict, not %s", value_type_to_string(headers.type));
    const char *type = NULL;
    if (body.type == VAL_DICT || IS_SEQ(body)) {
        json_encode(S, "reply", body, line);
        body = make_string(S, S->scratch, S->scratch_len);
        push(S, body);
        type = "application/json";
    } else if (body.type != VAL_NIL && body.type != VAL_STRING && body.type != VAL_BYTES) {
        sabf_raise(S, ERR_TYPE, line, "reply() body must be a string, bytes, a dict or a list, not %s",
                   value_type_to_string(body.type));
    }
    // Looked up again: making the body may have run the collector, and that may have closed an unreachable stream.
    // Nothing below makes a value.
    Http *h = reply_target(S, link, line);
    Serve *sv = h->sv;
    Conn *c = &sv->conns[h->held_conn];
    bool closing = !h->held_keep;
    write_response(S, sv, "reply()", status, headers, body, type, h->held_head, closing, line);
    fflush(stdout);  // what the script printed for this request, before the client has the answer (as serve.auth)
    serve_queue(c, sv->buf, sv->buf_len);
    link->replied = true;
    http_done(h, c, closing);
    // Sent in full and closing, or the client is gone: closed now, so a client reading to the end isn't kept waiting
    // until the script asks for the next request. Nothing is held now, so no index has to stay put.
    if (!serve_flush(c) || (c->close_after && c->out_len == 0)) http_close_conn(h, (int)(c - sv->conns));
    S->sp = base;
    return make_nil();
}

static const char *const auth_params[] = {NULL, "listen", "timeout", "on_error", "mode"};
static const char *const spoe_params[] = {NULL, "listen", "timeout", "mode"};
static const char *const http_params[] = {"listen", "mode", "proxy"};

void define_serve(SabfState *S) {
    static const BuiltinSpec specs[] = {
        {"auth", serve_auth, auth_params, 5, false},
        {"spoe", serve_spoe, spoe_params, 4, false},
        {"http", serve_http, http_params, 3, false},
    };
    define_namespace(S, "serve", specs, 3, NULL, 0);
}
