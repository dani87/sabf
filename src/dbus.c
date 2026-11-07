// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// A small D-Bus client, just enough to talk to systemd: a Unix socket connection, EXTERNAL authentication,
// method calls with a few argument types, and a reader for any reply (both byte orders, every type, checked
// against the message's bounds). As root it talks to systemd directly on /run/systemd/private, as
// systemctl does; otherwise through the bus daemon, which needs Hello first and AddMatch to see signals.
// Nothing here touches the GC heap or raises.

#define _XOPEN_SOURCE 700

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "dbus.h"

#define MSG_MAX      (64u << 20)  // the largest message we accept
#define DEPTH_MAX    64           // nested containers in one value
#define REPLY_WAIT   30000        // ms to wait for a method's reply
#define DONE_MAX     32           // finished jobs remembered from JobRemoved signals
#define DEST         "org.freedesktop.systemd1"
#define MANAGER      "org.freedesktop.systemd1.Manager"

enum { CALL = 1, RETURN, ERROR, SIGNAL };
enum { F_PATH = 1, F_INTERFACE, F_MEMBER, F_ERROR_NAME, F_REPLY_SERIAL, F_DESTINATION, F_SENDER, F_SIGNATURE };

struct Bus {
    int      fd;
    bool     direct;
    uint32_t serial;
    uint8_t *in;            // what was received: the message handed out last, then more
    size_t   inlen, incap, used;
    struct {
        char path[96];
        char result[32];
    } done[DONE_MAX];
    int      ndone;
};

static bool little_endian(void) {
    uint16_t x = 1;
    uint8_t b;
    memcpy(&b, &x, 1);
    return b == 1;
}

// ---- reading ----

static size_t align_of(char t) {
    switch (t) {
    case 'n': case 'q': return 2;
    case 'b': case 'i': case 'u': case 'h': case 's': case 'o': case 'a': return 4;
    case 'x': case 't': case 'd': case '(': case '{': return 8;
    default: return 1;
    }
}

static bool rd_align(DbusRd *r, size_t a) {
    size_t to = (r->pos + a - 1) & ~(a - 1);
    if (to > r->end) return r->bad = true, false;
    for (; r->pos < to; ++r->pos)
        if (r->p[r->pos]) return r->bad = true, false;  // padding must be zero
    return true;
}

static bool rd_fixed(DbusRd *r, void *out, size_t n) {
    if (r->bad || !rd_align(r, n) || r->end - r->pos < n) return r->bad = true, false;
    uint8_t *o = out;
    for (size_t i = 0; i < n; ++i) o[i] = r->p[r->pos + (r->swap ? n - 1 - i : i)];
    r->pos += n;
    return true;
}

bool rd_byte(DbusRd *r, uint8_t *v) {
    return rd_fixed(r, v, 1);
}

bool rd_u32(DbusRd *r, uint32_t *v) {
    return rd_fixed(r, v, 4);
}

bool rd_u64(DbusRd *r, uint64_t *v) {
    return rd_fixed(r, v, 8);
}

bool rd_bool(DbusRd *r, bool *v) {
    uint32_t u;
    if (!rd_u32(r, &u) || u > 1) return r->bad = true, false;
    *v = u == 1;
    return true;
}

static bool rd_text(DbusRd *r, size_t len, const char **s) {
    if (r->end - r->pos < len + 1 || r->p[r->pos + len] != 0 || memchr(r->p + r->pos, 0, len))
        return r->bad = true, false;
    *s = (const char *)r->p + r->pos;
    r->pos += len + 1;
    return true;
}

bool rd_str(DbusRd *r, const char **s) {
    uint32_t len;
    return rd_u32(r, &len) && rd_text(r, len, s);
}

bool rd_sig(DbusRd *r, const char **s) {
    uint8_t len;
    return rd_byte(r, &len) && rd_text(r, len, s);
}

bool rd_array(DbusRd *r, char elem, size_t *end) {
    uint32_t len;
    if (!rd_u32(r, &len) || !rd_align(r, align_of(elem)) || len > r->end - r->pos) return r->bad = true, false;
    *end = r->pos + len;
    return true;
}

bool rd_struct(DbusRd *r) {
    return !r->bad && rd_align(r, 8);
}

// The end of the complete type at sig, or NULL if it isn't one
static const char *type_end(const char *sig, int depth) {
    if (depth > DEPTH_MAX) return NULL;
    switch (*sig) {
    case 'y': case 'b': case 'n': case 'q': case 'i': case 'u': case 'x': case 't': case 'd': case 'h':
    case 's': case 'o': case 'g': case 'v': return sig + 1;
    case 'a': return type_end(sig + 1, depth + 1);
    case '(':
    case '{': {
        char close = *sig == '(' ? ')' : '}';
        const char *p = sig + 1;
        if (*p == close) return NULL;
        while (p && *p && *p != close) p = type_end(p, depth + 1);
        return p && *p == close ? p + 1 : NULL;
    }
    default: return NULL;
    }
}

bool rd_variant(DbusRd *r, const char **sig) {
    if (!rd_sig(r, sig)) return false;
    const char *end = type_end(*sig, 0);
    if (!end || *end) return r->bad = true, false;  // exactly one complete type
    return true;
}

static bool skip(DbusRd *r, const char **sig, int depth) {
    if (r->bad || depth > DEPTH_MAX) return r->bad = true, false;
    const char *s = *sig, *t;
    uint64_t u64;
    uint32_t u32;
    uint8_t u8;
    switch (*s) {
    case 'y': *sig = s + 1; return rd_byte(r, &u8);
    case 'n': case 'q':
        *sig = s + 1;
        if (!rd_align(r, 2) || r->end - r->pos < 2) return r->bad = true, false;
        r->pos += 2;
        return true;
    case 'b': case 'i': case 'u': case 'h': *sig = s + 1; return rd_u32(r, &u32);
    case 'x': case 't': case 'd': *sig = s + 1; return rd_u64(r, &u64);
    case 's': case 'o': *sig = s + 1; return rd_str(r, &t);
    case 'g': *sig = s + 1; return rd_sig(r, &t);
    case 'v': {
        *sig = s + 1;
        if (!rd_variant(r, &t)) return false;
        return skip(r, &t, depth + 1);
    }
    case 'a': {
        const char *end = type_end(s, depth);
        size_t stop;
        if (!end || !rd_array(r, s[1], &stop)) return r->bad = true, false;
        while (r->pos < stop) {
            const char *e = s + 1;
            if (!skip(r, &e, depth + 1)) return false;
        }
        if (r->pos != stop) return r->bad = true, false;
        *sig = end;
        return true;
    }
    case '(':
    case '{': {
        char close = *s == '(' ? ')' : '}';
        if (!rd_struct(r)) return false;
        const char *p = s + 1;
        while (*p && *p != close)
            if (!skip(r, &p, depth + 1)) return false;
        if (*p != close) return r->bad = true, false;
        *sig = p + 1;
        return true;
    }
    default: return r->bad = true, false;
    }
}

bool rd_skip(DbusRd *r, const char **sig) {
    return skip(r, sig, 0);
}

// ---- writing ----

typedef struct {
    uint8_t *b;
    size_t   len, cap;
    bool     oom;
} Wr;

static void w_bytes(Wr *w, const void *p, size_t n) {
    if (w->oom) return;
    if (w->cap - w->len < n) {
        size_t cap = w->cap ? w->cap * 2 : 256;
        while (cap - w->len < n) cap *= 2;
        uint8_t *q = realloc(w->b, cap);
        if (!q) {
            w->oom = true;
            return;
        }
        w->b = q;
        w->cap = cap;
    }
    memcpy(w->b + w->len, p, n);
    w->len += n;
}

static void w_pad(Wr *w, size_t a) {
    static const uint8_t zero[8];
    if (w->len % a) w_bytes(w, zero, a - w->len % a);
}

static void w_u32(Wr *w, uint32_t v) {
    w_pad(w, 4);
    w_bytes(w, &v, 4);  // our own byte order, which the message says
}

static void w_str(Wr *w, const char *s) {
    size_t n = strlen(s);
    w_u32(w, (uint32_t)n);
    w_bytes(w, s, n + 1);
}

static void w_sig(Wr *w, const char *s) {
    uint8_t n = (uint8_t)strlen(s);
    w_bytes(w, &n, 1);
    w_bytes(w, s, (size_t)n + 1);
}

static void w_field(Wr *w, uint8_t code, const char *type, const char *value) {
    w_pad(w, 8);
    w_bytes(w, &code, 1);
    w_sig(w, type);
    if (*type == 'g') w_sig(w, value);
    else w_str(w, value);
}

// ---- the connection ----

static int send_all(int fd, const void *p, size_t n) {
    const uint8_t *b = p;
    while (n) {
        ssize_t k = send(fd, b, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k < 0) return errno;
        b += k;
        n -= (size_t)k;
    }
    return 0;
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Waits until fd is readable, until deadline (ms, monotonic; -1 for none)
static int wait_readable(int fd, int64_t deadline) {
    for (;;) {
        int timeout = -1;
        if (deadline >= 0) {
            int64_t left = deadline - now_ms();
            if (left <= 0) return ETIMEDOUT;
            timeout = left > 60000 ? 60000 : (int)left;
        }
        struct pollfd pfd = {fd, POLLIN, 0};
        int r = poll(&pfd, 1, timeout);
        if (r > 0) return 0;
        if (r < 0 && errno != EINTR) return errno;
    }
}

// The next whole message: *msg and *len, valid until the next call
static int next_message(Bus *b, int64_t deadline, const uint8_t **msg, size_t *len) {
    if (b->used) {
        memmove(b->in, b->in + b->used, b->inlen - b->used);
        b->inlen -= b->used;
        b->used = 0;
    }
    for (;;) {
        size_t total = 0;
        if (b->inlen >= 16) {
            DbusRd r = {b->in, 4, 16, b->in[0] != (little_endian() ? 'l' : 'B'), false};
            uint32_t body, serial, fields;
            if ((b->in[0] != 'l' && b->in[0] != 'B') || b->in[3] != 1) return EPROTO;
            rd_u32(&r, &body);
            rd_u32(&r, &serial);
            rd_u32(&r, &fields);
            if (body > MSG_MAX || fields > MSG_MAX) return EPROTO;
            total = ((16 + (size_t)fields + 7) & ~(size_t)7) + body;
            if (total > MSG_MAX) return EPROTO;
            if (b->inlen >= total) {
                *msg = b->in;
                *len = total;
                b->used = total;
                return 0;
            }
        }
        size_t want = total > b->inlen + 4096 ? total : b->inlen + 4096;
        if (want > b->incap) {
            uint8_t *q = realloc(b->in, want);
            if (!q) return ENOMEM;
            b->in = q;
            b->incap = want;
        }
        int err = wait_readable(b->fd, deadline);
        if (err) return err;
        ssize_t n = recv(b->fd, b->in + b->inlen, b->incap - b->inlen, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return errno;
        if (n == 0) return ECONNRESET;
        b->inlen += (size_t)n;
    }
}

typedef struct {
    int         type;
    uint32_t    reply_serial;
    const char *member, *iface, *error, *sig;
    DbusRd      body;
} Header;

static bool parse_header(const uint8_t *msg, size_t len, Header *h) {
    memset(h, 0, sizeof(*h));
    h->type = msg[1];
    h->sig = "";
    bool swap = msg[0] != (little_endian() ? 'l' : 'B');
    DbusRd r = {msg, 12, len, swap, false};
    size_t end;
    if (!rd_array(&r, '(', &end)) return false;
    while (r.pos < end) {
        uint8_t code;
        const char *t, *s;
        if (!rd_struct(&r) || !rd_byte(&r, &code) || !rd_variant(&r, &t)) return false;
        if (code == F_REPLY_SERIAL && strcmp(t, "u") == 0) {
            if (!rd_u32(&r, &h->reply_serial)) return false;
        } else if (strcmp(t, "s") == 0 && (code == F_MEMBER || code == F_INTERFACE || code == F_ERROR_NAME)) {
            if (!rd_str(&r, &s)) return false;
            if (code == F_MEMBER) h->member = s;
            else if (code == F_INTERFACE) h->iface = s;
            else h->error = s;
        } else if (code == F_SIGNATURE && strcmp(t, "g") == 0) {
            if (!rd_sig(&r, &h->sig)) return false;
        } else if (!rd_skip(&r, &t)) {
            return false;
        }
    }
    h->body = (DbusRd){msg, (end + 7) & ~(size_t)7, len, swap, false};
    return h->body.pos <= len;
}

// Remembers a JobRemoved(u id, o job, s unit, s result) signal
static void note_signal(Bus *b, Header *h) {
    if (h->type != SIGNAL || !h->member || !h->iface || strcmp(h->member, "JobRemoved") != 0 ||
        strcmp(h->iface, MANAGER) != 0 || strcmp(h->sig, "uoss") != 0)
        return;
    uint32_t id;
    const char *job, *unit, *result;
    if (!rd_u32(&h->body, &id) || !rd_str(&h->body, &job) || !rd_str(&h->body, &unit) || !rd_str(&h->body, &result))
        return;
    int i = b->ndone++ % DONE_MAX;
    snprintf(b->done[i].path, sizeof(b->done[i].path), "%s", job);
    snprintf(b->done[i].result, sizeof(b->done[i].result), "%s", result);
}

static int add_args(Wr *w, const char *sig, va_list ap) {
    for (const char *p = sig; *p; ++p) {
        switch (*p) {
        case 's':
        case 'o': w_str(w, va_arg(ap, const char *)); break;
        case 'b': w_u32(w, va_arg(ap, int) != 0); break;
        case 'u': w_u32(w, va_arg(ap, uint32_t)); break;
        case 'a': {
            if (p[1] != 's') return EINVAL;
            const char *const *list = va_arg(ap, const char *const *);
            int n = va_arg(ap, int);
            w_u32(w, 0);
            size_t at = w->len, start = w->len;  // the length, then the strings (4-aligned already)
            for (int i = 0; i < n; ++i) w_str(w, list[i]);
            uint32_t bytes = (uint32_t)(w->len - start);
            if (!w->oom) memcpy(w->b + at - 4, &bytes, 4);
            ++p;
            break;
        }
        default: return EINVAL;
        }
    }
    return w->oom ? ENOMEM : 0;
}

static int vcall(Bus *b, const char *dest, const char *path, const char *iface, const char *member, DbusReply *r,
                 const char *sig, va_list ap) {
    Wr body = {0}, msg = {0};
    int err = add_args(&body, sig, ap);
    uint32_t serial = ++b->serial;
    if (!serial) serial = b->serial = 1;
    if (!err) {
        uint8_t fixed[4] = {little_endian() ? 'l' : 'B', CALL, 0, 1};
        w_bytes(&msg, fixed, 4);
        w_u32(&msg, (uint32_t)body.len);
        w_u32(&msg, serial);
        w_u32(&msg, 0);  // the fields' length, set below
        w_field(&msg, F_PATH, "o", path);
        if (iface) w_field(&msg, F_INTERFACE, "s", iface);
        w_field(&msg, F_MEMBER, "s", member);
        if (dest && !b->direct) w_field(&msg, F_DESTINATION, "s", dest);
        if (*sig) w_field(&msg, F_SIGNATURE, "g", sig);
        uint32_t fields = (uint32_t)(msg.len - 16);
        if (!msg.oom) memcpy(msg.b + 12, &fields, 4);
        w_pad(&msg, 8);
        if (body.len) w_bytes(&msg, body.b, body.len);
        err = msg.oom ? ENOMEM : send_all(b->fd, msg.b, msg.len);
    }
    free(body.b);
    free(msg.b);
    if (err) return err;
    int64_t deadline = now_ms() + REPLY_WAIT;
    for (;;) {
        const uint8_t *m;
        size_t len;
        Header h;
        if ((err = next_message(b, deadline, &m, &len))) return err;
        if (!parse_header(m, len, &h)) return EPROTO;
        if (h.type == SIGNAL) note_signal(b, &h);
        if ((h.type != RETURN && h.type != ERROR) || h.reply_serial != serial) continue;
        r->body = h.body;
        r->sig = h.sig;
        r->error = h.type == ERROR ? (h.error ? h.error : "org.freedesktop.DBus.Error.Failed") : NULL;
        r->message = "";
        if (r->error && h.sig[0] == 's') {
            DbusRd copy = h.body;
            const char *s;
            if (rd_str(&copy, &s)) r->message = s;
        }
        return 0;
    }
}

int bus_call(Bus *b, const char *path, const char *iface, const char *member, DbusReply *r, const char *sig, ...) {
    va_list ap;
    va_start(ap, sig);
    int err = vcall(b, DEST, path, iface, member, r, sig, ap);
    va_end(ap);
    return err;
}

static int call_bus(Bus *b, const char *member, DbusReply *r, const char *sig, ...) {  // the bus daemon itself
    va_list ap;
    va_start(ap, sig);
    int err = vcall(b, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", member, r, sig, ap);
    va_end(ap);
    return err;
}

int bus_subscribe(Bus *b) {
    if (b->direct) return 0;  // systemd sends its signals to every direct connection
    DbusReply r;
    int err = call_bus(b, "AddMatch", &r, "s", "type='signal',sender='" DEST "',path='/org/freedesktop/systemd1',"
                                                "interface='" MANAGER "',member='JobRemoved'");
    if (!err && r.error) return EPROTO;
    if (!err) err = bus_call(b, "/org/freedesktop/systemd1", MANAGER, "Subscribe", &r, "");
    return err ? err : r.error ? EPROTO : 0;
}

int bus_wait_job(Bus *b, const char *path, char *result, size_t size) {
    for (;;) {
        for (int i = 0; i < DONE_MAX && i < b->ndone; ++i)
            if (strcmp(b->done[i].path, path) == 0) {
                snprintf(result, size, "%s", b->done[i].result);
                b->done[i].path[0] = '\0';
                return 0;
            }
        const uint8_t *m;
        size_t len;
        Header h;
        int err = next_message(b, -1, &m, &len);
        if (err) return err;
        if (!parse_header(m, len, &h)) return EPROTO;
        note_signal(b, &h);
    }
}

// The path in a bus address ("unix:path=/run/dbus/system_bus_socket,guid=..."), the first that has one
static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool address_path(const char *address, char *out, size_t size) {
    for (const char *p = address; p && *p;) {
        const char *end = strchr(p, ';');
        size_t n = end ? (size_t)(end - p) : strlen(p);
        if (strncmp(p, "unix:", 5) == 0) {
            for (const char *k = p + 5; k < p + n;) {
                const char *comma = memchr(k, ',', (size_t)(p + n - k));
                const char *stop = comma ? comma : p + n;
                if (stop - k > 5 && strncmp(k, "path=", 5) == 0) {
                    size_t o = 0;
                    for (const char *c = k + 5; c < stop && o + 1 < size; ++c) {  // %XX escapes
                        if (*c == '%' && stop - c >= 3 && hex_value(c[1]) >= 0 && hex_value(c[2]) >= 0) {
                            out[o++] = (char)(hex_value(c[1]) << 4 | hex_value(c[2]));
                            c += 2;
                        } else {
                            out[o++] = *c;
                        }
                    }
                    out[o] = '\0';
                    return o > 0;
                }
                k = stop + 1;
            }
        }
        p = end ? end + 1 : NULL;
    }
    return false;
}

static int connect_to(const char *path, int *fd) {
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path)) return ENAMETOOLONG;
    memcpy(sa.sun_path, path, strlen(path));
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return errno;
    fcntl(s, F_SETFD, FD_CLOEXEC);
    while (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        if (errno == EINTR) continue;
        int err = errno;
        close(s);
        return err;
    }
    *fd = s;
    return 0;
}

// EXTERNAL authentication with our uid. BEGIN goes with it, as sd-bus sends it: systemd's own server (the
// private sockets) can miss a first message that arrives in the same read as a BEGIN sent on its own.
static int authenticate(int fd) {
    char line[128], uid[24];
    int n = snprintf(uid, sizeof(uid), "%u", (unsigned)geteuid());
    int k = snprintf(line, sizeof(line), "%cAUTH EXTERNAL ", 0);
    for (int i = 0; i < n; ++i) k += snprintf(line + k, sizeof(line) - (size_t)k, "%02x", (unsigned char)uid[i]);
    k += snprintf(line + k, sizeof(line) - (size_t)k, "\r\nBEGIN\r\n");
    int err = send_all(fd, line, (size_t)k);
    if (err) return err;
    size_t got = 0;
    int64_t deadline = now_ms() + REPLY_WAIT;
    while (got < 2 || line[got - 2] != '\r' || line[got - 1] != '\n') {
        if (got == sizeof(line) - 1) return EPROTO;
        if ((err = wait_readable(fd, deadline))) return err;
        ssize_t r = recv(fd, line + got, 1, 0);  // one byte at a time: nothing may be read past the line
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return r < 0 ? errno : ECONNRESET;
        got++;
    }
    return strncmp(line, "OK ", 3) == 0 ? 0 : EACCES;
}

int bus_open(Bus **out, bool user, char *where, size_t size) {
    char path[320];
    char runtime[200];
    const char *address = getenv(user ? "DBUS_SESSION_BUS_ADDRESS" : "DBUS_SYSTEM_BUS_ADDRESS");
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    struct stat st;
    bool direct = false;
    if (xdg && *xdg == '/') snprintf(runtime, sizeof(runtime), "%s", xdg);
    else snprintf(runtime, sizeof(runtime), "/run/user/%u", (unsigned)geteuid());
    if (!user && geteuid() == 0 && stat("/run/systemd/private", &st) == 0) {
        snprintf(path, sizeof(path), "/run/systemd/private");
        direct = true;
    } else if (user && snprintf(path, sizeof(path), "%s/systemd/private", runtime) > 0 && stat(path, &st) == 0 &&
               st.st_uid == geteuid()) {
        direct = true;
    } else if (!address || !address_path(address, path, sizeof(path))) {
        if (user) snprintf(path, sizeof(path), "%s/bus", runtime);
        else snprintf(path, sizeof(path), "/run/dbus/system_bus_socket");
    }
    snprintf(where, size, "%s", path);
    int fd = -1, err = connect_to(path, &fd);
    if (err) return err;
    if ((err = authenticate(fd))) {
        close(fd);
        return err;
    }
    Bus *b = calloc(1, sizeof(Bus));
    if (!b) {
        close(fd);
        return ENOMEM;
    }
    b->fd = fd;
    b->direct = direct;
    if (!direct) {
        DbusReply r;
        err = call_bus(b, "Hello", &r, "");
        if (!err && r.error) err = EACCES;
        if (err) {
            bus_free(b);
            return err;
        }
    }
    *out = b;
    return 0;
}

void bus_free(Bus *b) {
    if (!b) return;
    close(b->fd);
    free(b->in);
    free(b);
}

bool bus_direct(const Bus *b) {
    return b->direct;
}
