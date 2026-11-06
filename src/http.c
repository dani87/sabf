// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The http namespace: an HTTP/1.1 client over plain TCP or TLS (Mbed TLS, third_party/mbedtls).
//
// http.get/post/put/patch/delete/head(url, ...) and http.request(method, url, ...) take the keyword-only
// options headers= params= json= data= timeout=30s check=true ca= verify=true readonly=false proxy=, send one
// request (Connection: close, no compression, no cookies), follow up to 10 redirects and return a response
// namespace: status ok headers (names in lower case) text body url, plus r.json(). A status outside 2xx
// raises HTTPError (unless check=false) with the response's members as the error's; a failed connection or
// TLS handshake is an OSError, running out of time a TimeoutError. timeout= covers everything but the DNS
// lookups. http.check(url, status=200, timeout=5s, ...) is a health check: true if the final status is one
// of status, false if it isn't or the request failed.
//
// Every host connected to (each redirect, the proxy) is checked against --allow-net. Methods other than
// GET, HEAD and OPTIONS change something: they're audited and skipped under --dry-run (a 200 with an empty
// body) unless readonly=true. Proxies come from proxy= or from env's https_proxy / http_proxy (either case)
// and no_proxy; https goes through CONNECT. CA certificates: ca=, else env's SSL_CERT_FILE / SSL_CERT_DIR,
// else the distribution's bundle; loaded once per state. Randomness for TLS comes straight from getrandom(),
// so a forked parallel() worker shares no generator state with its parent.

#define _GNU_SOURCE  // getrandom, memmem, SOCK_NONBLOCK

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <netdb.h>
#include <poll.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include "mbedtls/base64.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"
#include "lang.h"

#define REDIRECTS_MAX 10
#define HEAD_MAX      (64 * 1024)  // the status line and headers of one response
#define HEADERS_MAX   256
#define URL_MAX       8192         // a URL's path and query, after percent-encoding
#define HOST_MAX      253
#define URL_TEXT_MAX  (URL_MAX + HOST_MAX + 32)
#define READ_MIN      16384
#define IO_FAILED     (-0x004C)    // a socket error (in io_errno); not an Mbed TLS error code

typedef struct {
    char  *p;
    size_t len, cap;
} Buf;

typedef struct {
    bool https;
    bool ipv6;                   // the host is an IPv6 address: brackets in URLs and Host
    bool has_user;
    int  port;
    char host[HOST_MAX + 1];     // lower case, without brackets
    char user[256];              // "user:password", percent-decoded
    char target[URL_MAX + 1];    // path and query, percent-encoded where needed
} Url;

enum { PROXY_ENV, PROXY_GIVEN, PROXY_NONE };

typedef struct {
    SabfState  *S;
    int         line;
    const char *fname;
    char        method[24];
    bool        body_method;    // POST PUT PATCH: Content-Length even without a body
    bool        head_only;      // http.check: the status is all it needs
    bool        verify;
    const char *ca;             // ca= (rooted), or NULL
    double      timeout, deadline;
    ObjDict    *headers;        // headers= (rooted), or NULL
    const char *body;           // rooted, or NULL
    size_t      body_len;
    const char *content_type;
    bool        same_origin;    // no redirect has left the first URL's scheme, host and port
    int         proxy_mode;
    bool        via_proxy;      // this hop goes through r->proxy
    Url         url, proxy, next;
    // the connection
    int         fd;
    bool        tls;            // TLS is up on fd
    bool        tls_ready;      // ssl and conf are initialized
    int         io_errno;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config  conf;
    Buf         out;            // the request head
    Buf         rx;             // received, from rx_pos on not yet used
    size_t      rx_pos;
    // the response
    int         status;
    char       *reason;
    int         nheaders;
    char       *names[HEADERS_MAX], *values[HEADERS_MAX];
    Buf         head;           // the response head, cut into NUL-terminated pieces
    Buf         chunks;         // a chunked body, decoded
    const char *resp;
    size_t      resp_len;
    char        tmp[2 * URL_TEXT_MAX];
} Req;

// CA certificates, kept for the state's lifetime: the default ones and the last ca= given
struct HttpCa {
    mbedtls_x509_crt chain[2];
    char             path[2][PATH_MAX];
};

// ---------------------------------------------------------------------------------------------------------
// Randomness

static bool random_bytes(unsigned char *out, size_t size) {
    while (size > 0) {
        ssize_t n = getrandom(out, size, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        out += n;
        size -= (size_t)n;
    }
    return true;
}

// Mbed TLS's PSA crypto takes its random numbers from here (MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG)
psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context, uint8_t *output,
                                             size_t output_size, size_t *output_length) {
    (void)context;
    if (!random_bytes(output, output_size)) return PSA_ERROR_INSUFFICIENT_ENTROPY;
    *output_length = output_size;
    return PSA_SUCCESS;
}

static int ssl_random(void *context, unsigned char *out, size_t size) {
    (void)context;
    return random_bytes(out, size) ? 0 : -1;
}

// ---------------------------------------------------------------------------------------------------------
// Errors and buffers

static void SABF_NORETURN fail(Req *r, ErrorKind kind, const char *fmt, ...) SABF_PRINTF(3, 4);
static void fail(Req *r, ErrorKind kind, const char *fmt, ...) {
    char message[ERROR_MAX];
    va_list args;
    va_start(args, fmt);
    vsnprintf(message, sizeof(message), fmt, args);
    va_end(args);
    sabf_raise(r->S, kind, r->line, "%s(): %s", r->fname, message);
}

static void buf_need(Req *r, Buf *b, size_t more) {
    if (more < b->cap && b->len < b->cap - more) return;  // room for more plus a NUL
    size_t cap = b->cap ? b->cap : 4096;
    while (cap <= b->len + more) {
        if (cap > SIZE_MAX / 4) sabf_raise(r->S, ERR_MEMORY, r->line, "Out of memory");
        cap *= 2;
    }
    SabfState *S = r->S;
    if (S->memory_limit && S->bytes_allocated + cap > S->memory_limit)
        sabf_raise(S, ERR_MEMORY, r->line, "Out of memory: the response exceeded the %zu byte limit", S->memory_limit);
    char *p = realloc(b->p, cap);
    if (!p) sabf_raise(S, ERR_MEMORY, r->line, "Out of memory");
    b->p = p;
    b->cap = cap;
}

static void buf_add(Req *r, Buf *b, const void *data, size_t len) {
    buf_need(r, b, len);
    memcpy(b->p + b->len, data, len);
    b->len += len;
    b->p[b->len] = 0;
}

static void buf_printf(Req *r, Buf *b, const char *fmt, ...) SABF_PRINTF(3, 4);
static void buf_printf(Req *r, Buf *b, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(NULL, 0, fmt, args);
    va_end(args);
    buf_need(r, b, (size_t)n);
    va_start(args, fmt);
    vsnprintf(b->p + b->len, (size_t)n + 1, fmt, args);
    va_end(args);
    b->len += (size_t)n;
}

static void close_conn(Req *r) {
    if (r->tls_ready) {
        mbedtls_ssl_free(&r->ssl);
        mbedtls_ssl_config_free(&r->conf);
        r->tls_ready = r->tls = false;
    }
    if (r->fd >= 0) close(r->fd);
    r->fd = -1;
    r->rx.len = r->rx_pos = 0;
}

static void free_req(Req *r) {
    close_conn(r);
    free(r->out.p);
    free(r->rx.p);
    free(r->head.p);
    free(r->chunks.p);
    free(r);
}

void http_free(SabfState *S) {
    if (!S->http_ca) return;
    mbedtls_x509_crt_free(&S->http_ca->chain[0]);
    mbedtls_x509_crt_free(&S->http_ca->chain[1]);
    free(S->http_ca);
    S->http_ca = NULL;
}

// A string from the env dict, or NULL
static const char *env_get(SabfState *S, const char *name) {
    if (S->env.type != VAL_DICT) return NULL;
    Value key = make_string(S, name, strlen(name)), v;
    if (!dict_get(S, AS_DICT(S->env), key, &v) || v.type != VAL_STRING) return NULL;
    return AS_STRING(v)->chars;
}

// ---------------------------------------------------------------------------------------------------------
// URLs

static int hex_digit(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Appends s to out (*n bytes used, URL_MAX at most), percent-encoding what can't appear in a URL as it is
static bool put_encoded(char *out, size_t *n, const char *s, size_t len) {
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool keep = c > 0x20 && c < 0x7f && !strchr("\"<>\\^`{|}", c);
        if (c == '%') keep = i + 2 < len && hex_digit(s[i + 1]) >= 0 && hex_digit(s[i + 2]) >= 0;
        if (*n + (keep ? 1 : 3) > URL_MAX) return false;
        if (keep) {
            out[(*n)++] = (char)c;
        } else {
            out[(*n)++] = '%';
            out[(*n)++] = hex[c >> 4];
            out[(*n)++] = hex[c & 15];
        }
    }
    out[*n] = 0;
    return true;
}

// Parses an http:// or https:// URL; NULL, or what's wrong with it
static const char *parse_url(const char *s, size_t len, Url *u) {
    u->https = u->ipv6 = u->has_user = false;
    u->user[0] = 0;
    while (len > 0 && isspace((unsigned char)s[0])) s++, len--;
    while (len > 0 && isspace((unsigned char)s[len - 1])) len--;
    const char *end = s + len, *sep = memmem(s, len, "://", 3);
    if (!sep) return "a URL starts with http:// or https://";
    size_t slen = (size_t)(sep - s);
    if (slen == 5 && strncasecmp(s, "https", 5) == 0) u->https = true;
    else if (!(slen == 4 && strncasecmp(s, "http", 4) == 0)) return "only http:// and https:// URLs are supported";

    const char *p = sep + 3, *auth_end = p;
    while (auth_end < end && !strchr("/?#", *auth_end)) auth_end++;
    const char *at = NULL;
    for (const char *q = p; q < auth_end; ++q)
        if (*q == '@') at = q;
    if (at) {
        size_t n = 0;
        for (const char *q = p; q < at; ++q) {
            if (n + 1 >= sizeof(u->user)) return "the user name and password are too long";
            if (*q == '%' && at - q > 2 && hex_digit(q[1]) >= 0 && hex_digit(q[2]) >= 0) {
                u->user[n++] = (char)(hex_digit(q[1]) * 16 + hex_digit(q[2]));
                q += 2;
            } else {
                u->user[n++] = *q;
            }
        }
        u->user[n] = 0;
        u->has_user = true;
        p = at + 1;
    }

    const char *h = p, *h_end;
    if (p < auth_end && *p == '[') {
        h = p + 1;
        h_end = memchr(h, ']', (size_t)(auth_end - h));
        if (!h_end) return "an IPv6 address in a URL needs a closing ]";
        p = h_end + 1;
        u->ipv6 = true;
    } else {
        h_end = p;
        while (h_end < auth_end && *h_end != ':') h_end++;
        p = h_end;
    }
    size_t hlen = (size_t)(h_end - h);
    if (hlen == 0) return "the URL has no host";
    if (hlen > HOST_MAX) return "the host name is too long";
    for (size_t i = 0; i < hlen; ++i) {
        unsigned char c = (unsigned char)h[i];
        if (c >= 0x80) return "international domain names aren't supported (use their xn-- form)";
        if (!(isalnum(c) || c == '.' || c == '-' || c == '_' || (u->ipv6 && c == ':')))
            return "the host has a character that isn't allowed";
        u->host[i] = (char)tolower(c);
    }
    u->host[hlen] = 0;
    unsigned char addr[16];
    if (u->ipv6 && inet_pton(AF_INET6, u->host, addr) != 1) return "the IPv6 address isn't valid";

    u->port = u->https ? 443 : 80;
    if (p < auth_end) {
        if (*p != ':') return "the host has a character that isn't allowed";
        if (++p < auth_end) {
            long port = 0;
            for (; p < auth_end; ++p) {
                if (!isdigit((unsigned char)*p) || port > 65535) return "the port must be 1 to 65535";
                port = port * 10 + (*p - '0');
            }
            if (port < 1 || port > 65535) return "the port must be 1 to 65535";
            u->port = (int)port;
        }
    }

    p = auth_end;
    const char *fragment = memchr(p, '#', (size_t)(end - p));
    if (fragment) end = fragment;
    size_t n = 0;
    if (p == end || *p == '?') u->target[n++] = '/';
    u->target[n] = 0;
    if (!put_encoded(u->target, &n, p, (size_t)(end - p))) return "the URL is too long";
    return NULL;
}

// host, in brackets for IPv6, and the port unless it's the scheme's default
static void authority(const Url *u, char *out, size_t size) {
    bool port = u->port != (u->https ? 443 : 80);
    snprintf(out, size, "%s%s%s%s%.0d", u->ipv6 ? "[" : "", u->host, u->ipv6 ? "]" : "", port ? ":" : "",
             port ? u->port : 0);
}

// The URL as shown: without the user name and password
static void url_text(const Url *u, char *out, size_t size) {
    char auth[HOST_MAX + 16];
    authority(u, auth, sizeof(auth));
    snprintf(out, size, "%s://%s%s", u->https ? "https" : "http", auth, u->target);
}

// A proxy URL: http:// only, the scheme optional
static const char *parse_proxy(const char *s, Url *u, char *tmp, size_t size) {
    const char *sep = strstr(s, "://");
    if (sep && !(sep - s == 4 && strncasecmp(s, "http", 4) == 0)) return "only http:// proxies are supported";
    if (!sep) {
        snprintf(tmp, size, "http://%s", s);
        s = tmp;
    }
    return parse_url(s, strlen(s), u);
}

// Where a redirect's Location points, made absolute
static const char *redirect_url(Req *r, const char *loc, Url *out) {
    const Url *base = &r->url;
    size_t size = sizeof(r->tmp);
    const char *p = loc;
    while (isalnum((unsigned char)*p) || *p == '+' || *p == '-' || *p == '.') p++;
    char auth[HOST_MAX + 16];
    authority(base, auth, sizeof(auth));
    const char *scheme = base->https ? "https" : "http";
    if (p > loc && *p == ':') {
        snprintf(r->tmp, size, "%s", loc);
    } else if (loc[0] == '/' && loc[1] == '/') {
        snprintf(r->tmp, size, "%s:%s", scheme, loc);
    } else if (loc[0] == '/') {
        snprintf(r->tmp, size, "%s://%s%s", scheme, auth, loc);
    } else {  // relative to the current path's directory
        size_t dir = strcspn(base->target, "?");
        while (dir > 0 && base->target[dir - 1] != '/') dir--;
        snprintf(r->tmp, size, "%s://%s%.*s%s", scheme, auth, (int)dir, base->target, loc);
    }
    const char *err = parse_url(r->tmp, strlen(r->tmp), out);
    if (err) return err;
    if (!out->has_user && base->has_user && out->https == base->https && out->port == base->port &&
        strcmp(out->host, base->host) == 0) {
        memcpy(out->user, base->user, sizeof(out->user));
        out->has_user = true;
    }
    return NULL;
}

// ---------------------------------------------------------------------------------------------------------
// Proxies

static bool parse_ip(const char *s, unsigned char addr[16], int *family) {
    if (inet_pton(AF_INET, s, addr) == 1) *family = AF_INET;
    else if (inet_pton(AF_INET6, s, addr) == 1) *family = AF_INET6;
    else return false;
    return true;
}

// host in network/prefix (both texts)
static bool in_network(const char *host, char *net, const char *prefix_text) {
    unsigned char a[16], b[16];
    int fa, fb;
    if (!parse_ip(host, a, &fa) || !parse_ip(net, b, &fb) || fa != fb) return false;
    char *end;
    long prefix = strtol(prefix_text, &end, 10);
    int bits = fa == AF_INET ? 32 : 128;
    if (*end || end == prefix_text || prefix < 0 || prefix > bits) return false;
    for (int i = 0; i < prefix; ++i)
        if (((a[i / 8] ^ b[i / 8]) >> (7 - i % 8)) & 1) return false;
    return true;
}

// Whether no_proxy says host goes direct: "*", names (a.example.com matches example.com and .example.com),
// addresses and networks (10.0.0.0/8); ports are ignored
static bool no_proxy(Req *r) {
    const char *v = env_get(r->S, "no_proxy");
    if (!v || !*v) v = env_get(r->S, "NO_PROXY");
    if (!v) return false;
    const char *host = r->url.host;
    size_t hl = strlen(host);
    while (*v) {
        size_t n = strcspn(v, ", \t");
        char tok[300];
        if (n > 0 && n < sizeof(tok)) {
            memcpy(tok, v, n);
            tok[n] = 0;
            char *t = tok;
            if (strcmp(t, "*") == 0) return true;
            if (t[0] == '*' && t[1] == '.') t += 2;
            else if (t[0] == '.') t++;
            if (t[0] == '[') {
                t++;
                char *close = strchr(t, ']');
                if (close) *close = 0;
            } else {
                char *colon = strchr(t, ':');
                if (colon && !strchr(colon + 1, ':')) *colon = 0;
            }
            for (char *c = t; *c; ++c) *c = (char)tolower((unsigned char)*c);
            char *slash = strchr(t, '/');
            if (slash) {
                *slash = 0;
                if (in_network(host, t, slash + 1)) return true;
            } else {
                size_t tl = strlen(t);
                if (tl > 0 && strcmp(host, t) == 0) return true;
                if (tl > 0 && hl > tl && host[hl - tl - 1] == '.' && strcmp(host + hl - tl, t) == 0) return true;
            }
        }
        v += n;
        while (*v && strchr(", \t", *v)) v++;
    }
    return false;
}

static void choose_proxy(Req *r) {
    r->via_proxy = r->proxy_mode == PROXY_GIVEN;
    if (r->proxy_mode != PROXY_ENV) return;
    const char *lower = r->url.https ? "https_proxy" : "http_proxy", *upper = r->url.https ? "HTTPS_PROXY" : "HTTP_PROXY";
    const char *name = lower, *v = env_get(r->S, lower);
    if (!v || !*v) {
        name = upper;
        v = env_get(r->S, upper);
    }
    if (!v || !*v || no_proxy(r)) return;
    const char *err = parse_proxy(v, &r->proxy, r->tmp, sizeof(r->tmp));
    if (err) fail(r, ERR_VALUE, "the proxy in env[\"%s\"] isn't valid: %s", name, err);
    r->via_proxy = true;
}

// ---------------------------------------------------------------------------------------------------------
// CA certificates

static void default_ca(Req *r, char *path) {
    static const char *const files[] = {
        "/etc/ssl/certs/ca-certificates.crt",                  // Debian, Ubuntu, Alpine, Arch
        "/etc/pki/tls/certs/ca-bundle.crt",                    // Fedora, RHEL
        "/etc/ssl/ca-bundle.pem",                              // openSUSE
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",   // RHEL
        "/etc/ssl/cert.pem",                                   // Alpine, others
        "/etc/pki/tls/cacert.pem",
    };
    const char *v = env_get(r->S, "SSL_CERT_FILE");
    if (!v || !*v) v = env_get(r->S, "SSL_CERT_DIR");
    if (v && *v) {
        snprintf(path, PATH_MAX, "%.*s", (int)strcspn(v, ":"), v);
        return;
    }
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        if (access(files[i], R_OK) == 0) {
            snprintf(path, PATH_MAX, "%s", files[i]);
            return;
        }
    }
    struct stat st;
    if (stat("/etc/ssl/certs", &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(path, PATH_MAX, "/etc/ssl/certs");
        return;
    }
    fail(r, ERR_OS, "no CA certificates found (set SSL_CERT_FILE, or pass ca= or verify=false)");
}

static mbedtls_x509_crt *ca_chain(Req *r) {
    SabfState *S = r->S;
    if (!S->http_ca) {
        S->http_ca = calloc(1, sizeof(struct HttpCa));
        if (!S->http_ca) sabf_raise(S, ERR_MEMORY, r->line, "Out of memory");
        mbedtls_x509_crt_init(&S->http_ca->chain[0]);
        mbedtls_x509_crt_init(&S->http_ca->chain[1]);
    }
    struct HttpCa *ca = S->http_ca;
    char path[PATH_MAX];
    int slot = r->ca ? 1 : 0;
    if (r->ca) snprintf(path, sizeof(path), "%s", r->ca);
    else default_ca(r, path);
    if (strcmp(ca->path[slot], path) == 0) return &ca->chain[slot];

    mbedtls_x509_crt_free(&ca->chain[slot]);
    mbedtls_x509_crt_init(&ca->chain[slot]);
    ca->path[slot][0] = 0;
    struct stat st;
    if (stat(path, &st) != 0) {
        int err = errno;
        fail(r, err == ENOENT ? ERR_FILE_NOT_FOUND : ERR_OS, "can't read CA certificates from %s: %s", path, strerror(err));
    }
    int rc = S_ISDIR(st.st_mode) ? mbedtls_x509_crt_parse_path(&ca->chain[slot], path)
                                 : mbedtls_x509_crt_parse_file(&ca->chain[slot], path);
    if (rc < 0 || !ca->chain[slot].raw.p) {  // > 0: some certificates couldn't be used, which is fine
        mbedtls_x509_crt_free(&ca->chain[slot]);
        mbedtls_x509_crt_init(&ca->chain[slot]);
        fail(r, ERR_OS, "no CA certificates could be read from %s", path);
    }
    snprintf(ca->path[slot], PATH_MAX, "%s", path);
    return &ca->chain[slot];
}

// ---------------------------------------------------------------------------------------------------------
// Connections

static void SABF_NORETURN timed_out(Req *r) {
    char url[URL_TEXT_MAX], duration[32];
    url_text(&r->url, url, sizeof(url));
    format_duration(duration, sizeof(duration), r->timeout);
    fail(r, ERR_TIMEOUT, "%.300s timed out after %s", url, duration);
}

// Waits until fd is ready for events, or raises TimeoutError at the deadline
static void wait_io(Req *r, short events) {
    for (;;) {
        double left = r->deadline - monotonic_seconds();
        if (left <= 0) timed_out(r);
        struct pollfd p = {r->fd, events, 0};
        int n = poll(&p, 1, (int)ceil(left * 1000));
        if (n > 0) return;
        if (n < 0 && errno != EINTR) fail(r, ERR_OS, "%s", strerror(errno));
    }
}

static void connect_to(Req *r, const char *host, int port, bool proxy) {
    char service[8];
    snprintf(service, sizeof(service), "%d", port);
    struct addrinfo hints, *list = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    fflush(stdout);
    int status = getaddrinfo(host, service, &hints, &list);
    if (status != 0) {
        int err = errno;
        fail(r, ERR_OS, "can't resolve %s\"%s\": %s", proxy ? "the proxy " : "", host,
             status == EAI_SYSTEM ? strerror(err) : gai_strerror(status));
    }
    int err = ECONNREFUSED;
    bool late = false;
    for (struct addrinfo *ai = list; ai && r->fd < 0 && !late; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, ai->ai_protocol);
        if (fd < 0) {
            err = errno;
            continue;
        }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            r->fd = fd;
            break;
        }
        err = errno;
        while (err == EINPROGRESS) {
            double left = r->deadline - monotonic_seconds();
            if (left <= 0) {
                late = true;
                break;
            }
            struct pollfd p = {fd, POLLOUT, 0};
            int n = poll(&p, 1, (int)ceil(left * 1000));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) {
                err = errno;
            } else if (n > 0) {
                socklen_t size = sizeof(err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &size) != 0) err = errno;
                if (err == 0) r->fd = fd;
            }
        }
        if (r->fd != fd) close(fd);
    }
    freeaddrinfo(list);
    if (r->fd >= 0) return;
    if (late) timed_out(r);
    fail(r, ERR_OS, "can't connect to %s%s port %d: %s", proxy ? "the proxy " : "", host, port, strerror(err));
}

static int bio_send(void *context, const unsigned char *data, size_t len) {
    Req *r = context;
    ssize_t n = send(r->fd, data, len, MSG_NOSIGNAL);
    if (n >= 0) return (int)n;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_WRITE;
    r->io_errno = errno;
    return IO_FAILED;
}

static int bio_recv(void *context, unsigned char *data, size_t len) {
    Req *r = context;
    ssize_t n = recv(r->fd, data, len, 0);
    if (n >= 0) return (int)n;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_READ;
    r->io_errno = errno;
    return IO_FAILED;
}

static const char *verify_problem(uint32_t flags) {
    if (flags & MBEDTLS_X509_BADCERT_EXPIRED) return "its certificate has expired";
    if (flags & MBEDTLS_X509_BADCERT_FUTURE) return "its certificate isn't valid yet";
    if (flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) return "its certificate is for another name";
    if (flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED)
        return "its certificate isn't signed by a trusted CA (self-signed, or a CA missing from the CA certificates?)";
    if (flags & MBEDTLS_X509_BADCERT_REVOKED) return "its certificate was revoked";
    if (flags & (MBEDTLS_X509_BADCERT_BAD_MD | MBEDTLS_X509_BADCERT_BAD_PK | MBEDTLS_X509_BADCERT_BAD_KEY))
        return "its certificate uses an algorithm or key size that isn't accepted";
    if (flags & (MBEDTLS_X509_BADCERT_KEY_USAGE | MBEDTLS_X509_BADCERT_EXT_KEY_USAGE))
        return "its certificate isn't meant for a TLS server";
    return "its certificate couldn't be verified";
}

static void SABF_NORETURN io_failed(Req *r, int code) {
    const char *host = r->url.host;
    if (code == IO_FAILED) fail(r, ERR_OS, "connection to %s failed: %s", host, strerror(r->io_errno));
    if (r->tls_ready && !r->tls) {  // during the handshake
        uint32_t flags = mbedtls_ssl_get_verify_result(&r->ssl);
        if (code == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || (r->verify && flags != 0 && flags != (uint32_t)-1))
            fail(r, ERR_OS, "TLS with %s failed: %s", host, verify_problem(flags));
    }
    const char *what;
    char other[32];
    switch (code) {
        case MBEDTLS_ERR_SSL_CONN_EOF: what = "the server closed the connection"; break;
        case MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE: what = "the server refused it (an alert)"; break;
        case MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE: what = "no TLS version or cipher in common with the server"; break;
        case MBEDTLS_ERR_SSL_BAD_PROTOCOL_VERSION: what = "the server only speaks TLS older than 1.2"; break;
        case MBEDTLS_ERR_SSL_INVALID_RECORD:
        case MBEDTLS_ERR_SSL_DECODE_ERROR:
        case MBEDTLS_ERR_SSL_UNSUPPORTED_EXTENSION: what = "the server didn't answer with TLS"; break;
        case MBEDTLS_ERR_SSL_ALLOC_FAILED: sabf_raise(r->S, ERR_MEMORY, r->line, "Out of memory");
        default:
            snprintf(other, sizeof(other), "Mbed TLS error -0x%04x", (unsigned)-code);
            what = other;
    }
    fail(r, ERR_OS, "TLS with %s failed: %s", host, what);
}

static void start_tls(Req *r) {
    mbedtls_x509_crt *chain = r->verify ? ca_chain(r) : NULL;
    if (psa_crypto_init() != PSA_SUCCESS) fail(r, ERR_OS, "TLS can't start (no randomness?)");
    mbedtls_ssl_init(&r->ssl);
    mbedtls_ssl_config_init(&r->conf);
    r->tls_ready = true;
    int rc = mbedtls_ssl_config_defaults(&r->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) io_failed(r, rc);
    mbedtls_ssl_conf_authmode(&r->conf, chain ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_NONE);
    if (chain) mbedtls_ssl_conf_ca_chain(&r->conf, chain, NULL);
    mbedtls_ssl_conf_rng(&r->conf, ssl_random, NULL);
    if ((rc = mbedtls_ssl_setup(&r->ssl, &r->conf)) != 0 || (rc = mbedtls_ssl_set_hostname(&r->ssl, r->url.host)) != 0)
        io_failed(r, rc);
    mbedtls_ssl_set_bio(&r->ssl, r, bio_send, bio_recv, NULL);
    while ((rc = mbedtls_ssl_handshake(&r->ssl)) != 0) {
        if (rc == MBEDTLS_ERR_SSL_WANT_READ) wait_io(r, POLLIN);
        else if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) wait_io(r, POLLOUT);
        else io_failed(r, rc);
    }
    r->tls = true;
}

static void send_all(Req *r, const char *data, size_t len) {
    while (len > 0) {
        int n = r->tls ? mbedtls_ssl_write(&r->ssl, (const unsigned char *)data, len)
                       : bio_send(r, (const unsigned char *)data, len);
        if (n > 0) {
            data += n;
            len -= (size_t)n;
        } else if (n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            wait_io(r, POLLOUT);
        } else if (n == MBEDTLS_ERR_SSL_WANT_READ) {
            wait_io(r, POLLIN);
        } else {
            io_failed(r, n);
        }
    }
}

// Reads more into rx; false at the end of the stream
static bool fill(Req *r) {
    if (r->rx_pos > 0 && r->rx_pos == r->rx.len) {
        r->rx.len = r->rx_pos = 0;
    } else if (r->rx_pos > 0 && r->rx.cap - r->rx.len < READ_MIN) {
        memmove(r->rx.p, r->rx.p + r->rx_pos, r->rx.len - r->rx_pos);
        r->rx.len -= r->rx_pos;
        r->rx_pos = 0;
    }
    size_t room = r->rx.cap - r->rx.len;
    if (r->rx.cap == 0 || room < READ_MIN) buf_need(r, &r->rx, READ_MIN);
    room = r->rx.cap - r->rx.len - 1;
    if (room > INT_MAX) room = INT_MAX;
    for (;;) {
        unsigned char *at = (unsigned char *)r->rx.p + r->rx.len;
        int n = r->tls ? mbedtls_ssl_read(&r->ssl, at, room) : bio_recv(r, at, room);
        if (n > 0) {
            r->rx.len += (size_t)n;
            return true;
        }
        if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || n == MBEDTLS_ERR_SSL_CONN_EOF) return false;
        if (n == MBEDTLS_ERR_SSL_WANT_READ) wait_io(r, POLLIN);
        else if (n == MBEDTLS_ERR_SSL_WANT_WRITE) wait_io(r, POLLOUT);
        else if (n != MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) io_failed(r, n);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Requests and responses

static bool user_has(Req *r, const char *name) {
    if (!r->headers) return false;
    for (int i = 0; i < r->headers->used; ++i) {
        DictEntry *e = &r->headers->entries[i];
        if (e->key.type == VAL_STRING && strcasecmp(AS_STRING(e->key)->chars, name) == 0) return true;
    }
    return false;
}

static void put_basic(Req *r, const char *header, const char *user) {
    unsigned char text[400];
    size_t n = 0;
    mbedtls_base64_encode(text, sizeof(text), &n, (const unsigned char *)user, strlen(user));
    text[n < sizeof(text) ? n : 0] = 0;
    buf_printf(r, &r->out, "%s: Basic %s\r\n", header, (char *)text);
}

static void build_request(Req *r, bool connect) {
    Buf *b = &r->out;
    b->len = 0;
    char auth[HOST_MAX + 16];
    authority(&r->url, auth, sizeof(auth));
    if (connect) {
        buf_printf(r, b, "CONNECT %s%s%s:%d HTTP/1.1\r\nHost: %s%s%s:%d\r\n", r->url.ipv6 ? "[" : "", r->url.host,
                   r->url.ipv6 ? "]" : "", r->url.port, r->url.ipv6 ? "[" : "", r->url.host, r->url.ipv6 ? "]" : "",
                   r->url.port);
        if (r->proxy.has_user) put_basic(r, "Proxy-Authorization", r->proxy.user);
        buf_add(r, b, "\r\n", 2);
        return;
    }
    if (r->via_proxy && !r->url.https) buf_printf(r, b, "%s http://%s%s HTTP/1.1\r\n", r->method, auth, r->url.target);
    else buf_printf(r, b, "%s %s HTTP/1.1\r\n", r->method, r->url.target);
    if (!user_has(r, "host")) buf_printf(r, b, "Host: %s\r\n", auth);
    if (!user_has(r, "user-agent")) buf_printf(r, b, "User-Agent: sabf\r\n");
    if (!user_has(r, "accept")) buf_printf(r, b, "Accept: */*\r\n");
    if (!user_has(r, "accept-encoding")) buf_printf(r, b, "Accept-Encoding: identity\r\n");
    buf_printf(r, b, "Connection: close\r\n");
    if (r->url.has_user && !user_has(r, "authorization")) put_basic(r, "Authorization", r->url.user);
    if (r->via_proxy && !r->url.https && r->proxy.has_user) put_basic(r, "Proxy-Authorization", r->proxy.user);
    if (r->content_type && !user_has(r, "content-type")) buf_printf(r, b, "Content-Type: %s\r\n", r->content_type);
    if (r->body || r->body_method) buf_printf(r, b, "Content-Length: %zu\r\n", r->body_len);
    for (int i = 0; r->headers && i < r->headers->used; ++i) {
        DictEntry *e = &r->headers->entries[i];
        if (e->key.type != VAL_STRING) continue;
        const char *name = AS_STRING(e->key)->chars;
        if (!r->same_origin && strcasecmp(name, "authorization") == 0) continue;  // not for another host
        if (e->value.type == VAL_INT) buf_printf(r, b, "%s: %lld\r\n", name, (long long)e->value.as.i);
        else buf_printf(r, b, "%s: %s\r\n", name, AS_STRING(e->value)->chars);
    }
    buf_add(r, b, "\r\n", 2);
}

static const char *find_header(Req *r, const char *name) {
    for (int i = 0; i < r->nheaders; ++i)
        if (strcmp(r->names[i], name) == 0) return r->values[i];
    return NULL;
}

static void SABF_NORETURN bad_response(Req *r, const char *what) {
    fail(r, ERR_OS, "bad response from %s: %s", r->via_proxy ? r->proxy.host : r->url.host, what);
}

// Cuts the head in r->head into the status and headers
static void parse_head(Req *r) {
    char *p = r->head.p, *end = p + r->head.len;
    r->nheaders = 0;
    bool first = true;
    while (p < end) {
        char *nl = memchr(p, '\n', (size_t)(end - p));
        if (!nl) nl = end;
        *nl = 0;
        if (nl > p && nl[-1] == '\r') nl[-1] = 0;
        char *line = p;
        p = nl + 1;
        if (first) {
            first = false;
            if (strncmp(line, "HTTP/1.", 7) != 0 || !isdigit((unsigned char)line[7]) || line[8] != ' ' ||
                !isdigit((unsigned char)line[9]) || !isdigit((unsigned char)line[10]) ||
                !isdigit((unsigned char)line[11]) || (line[12] && line[12] != ' '))
                bad_response(r, "it isn't HTTP");
            r->status = (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');
            r->reason = line[12] ? line + 13 : line + 12;
            continue;
        }
        if (!*line || *line == ' ' || *line == '\t') continue;  // the end, or an obsolete continuation line
        char *colon = strchr(line, ':');
        if (!colon || colon == line) bad_response(r, "a header line without a name");
        if (r->nheaders == HEADERS_MAX) bad_response(r, "too many headers");
        char *name_end = colon;
        while (name_end > line && (name_end[-1] == ' ' || name_end[-1] == '\t')) name_end--;
        *name_end = 0;
        for (char *c = line; *c; ++c) *c = (char)tolower((unsigned char)*c);
        char *value = colon + 1;
        while (*value == ' ' || *value == '\t') value++;
        char *value_end = value + strlen(value);
        while (value_end > value && (value_end[-1] == ' ' || value_end[-1] == '\t')) value_end--;
        *value_end = 0;
        r->names[r->nheaders] = line;
        r->values[r->nheaders++] = value;
    }
}

static void read_head(Req *r) {
    for (;;) {
        size_t len = 0;
        for (;;) {
            const char *start = r->rx.p ? r->rx.p + r->rx_pos : "";
            size_t avail = r->rx.len - r->rx_pos;
            for (size_t i = 0; i < avail && !len; ++i) {
                if (start[i] != '\n') continue;
                if (i + 1 < avail && start[i + 1] == '\n') len = i + 2;
                else if (i + 2 < avail && start[i + 1] == '\r' && start[i + 2] == '\n') len = i + 3;
            }
            if (len) break;
            if (avail > HEAD_MAX) bad_response(r, "the headers are too long");
            if (!fill(r)) {
                if (avail == 0) fail(r, ERR_OS, "%s closed the connection without answering", r->url.host);
                bad_response(r, "the connection closed in the middle of the headers");
            }
        }
        r->head.len = 0;
        buf_add(r, &r->head, r->rx.p + r->rx_pos, len);
        r->rx_pos += len;
        parse_head(r);
        if (r->status < 100 || r->status >= 200 || r->status == 101) return;  // skips 100 Continue and the like
    }
}

// Waits until rx holds at least n unread bytes
static void need(Req *r, size_t n, const char *what) {
    while (r->rx.len - r->rx_pos < n)
        if (!fill(r)) bad_response(r, what);
}

// One line of a chunked body, without its end; NULL at the end of the stream
static char *chunk_line(Req *r) {
    for (;;) {
        char *start = r->rx.p + r->rx_pos;
        char *nl = memchr(start, '\n', r->rx.len - r->rx_pos);
        if (nl) {
            *nl = 0;
            if (nl > start && nl[-1] == '\r') nl[-1] = 0;
            r->rx_pos = (size_t)(nl + 1 - r->rx.p);
            return start;
        }
        if (r->rx.len - r->rx_pos > 4096) bad_response(r, "a chunk header is too long");
        if (!fill(r)) return NULL;
    }
}

static void read_chunked(Req *r) {
    r->chunks.len = 0;
    buf_need(r, &r->chunks, 0);
    for (;;) {
        char *line = chunk_line(r);
        if (!line) bad_response(r, "the connection closed in the middle of the body");
        size_t size = 0;
        int digits = 0;
        for (; hex_digit(*line) >= 0; ++line, ++digits) {
            if (digits == 15) bad_response(r, "a chunk is too big");
            size = size * 16 + (size_t)hex_digit(*line);
        }
        if (digits == 0 || (*line && *line != ';' && *line != ' ' && *line != '\t'))
            bad_response(r, "bad chunked encoding");
        if (size == 0) break;
        need(r, size, "the connection closed in the middle of the body");
        buf_add(r, &r->chunks, r->rx.p + r->rx_pos, size);
        r->rx_pos += size;
        line = chunk_line(r);
        if (!line || *line) bad_response(r, "bad chunked encoding");
    }
    for (;;) {  // trailers, up to an empty line (or the end, which some servers send instead)
        char *line = chunk_line(r);
        if (!line || !*line) break;
    }
    r->resp = r->chunks.p;
    r->resp_len = r->chunks.len;
}

static void read_body(Req *r) {
    r->resp = "";
    r->resp_len = 0;
    if (strcmp(r->method, "HEAD") == 0 || r->status == 204 || r->status == 304) return;
    const char *te = find_header(r, "transfer-encoding");
    if (te) {
        size_t n = strlen(te);
        while (n > 0 && (te[n - 1] == ' ' || te[n - 1] == ',')) n--;
        if (n >= 7 && strncasecmp(te + n - 7, "chunked", 7) == 0) {
            read_chunked(r);
            return;
        }
    }
    const char *cl = NULL;
    for (int i = 0; i < r->nheaders && !te; ++i) {
        if (strcmp(r->names[i], "content-length") != 0) continue;
        if (cl && strcmp(cl, r->values[i]) != 0) bad_response(r, "two different Content-Length headers");
        cl = r->values[i];
    }
    if (cl) {
        uint64_t size = 0;
        const char *c = cl;
        for (; isdigit((unsigned char)*c) && c - cl < 18; ++c) size = size * 10 + (uint64_t)(*c - '0');
        if (*c || c == cl) bad_response(r, "a bad Content-Length");
        if (size > SIZE_MAX / 2) sabf_raise(r->S, ERR_MEMORY, r->line, "Out of memory");
        need(r, (size_t)size, "the connection closed before the end of the body");
        r->resp = r->rx.p + r->rx_pos;
        r->resp_len = (size_t)size;
        return;
    }
    while (fill(r)) continue;  // the body ends when the connection does
    r->resp = r->rx.p ? r->rx.p + r->rx_pos : "";
    r->resp_len = r->rx.len - r->rx_pos;
}

static void open_connection(Req *r) {
    if (r->via_proxy) connect_to(r, r->proxy.host, r->proxy.port, true);
    else connect_to(r, r->url.host, r->url.port, false);
    if (!r->url.https) return;
    if (r->via_proxy) {
        build_request(r, true);
        send_all(r, r->out.p, r->out.len);
        read_head(r);
        if (r->status / 100 != 2)
            fail(r, ERR_OS, "the proxy %s refused to connect to %s port %d: %d %.100s", r->proxy.host, r->url.host,
                 r->url.port, r->status, r->reason);
        r->rx.len = r->rx_pos = 0;
    }
    start_tls(r);
}

// Sends the request and reads the response, following redirects
static void perform(Req *r) {
    SabfState *S = r->S;
    for (int hops = 0;; ++hops) {
        choose_proxy(r);
        guard_net(S, r->url.host, r->url.port, r->line);
        if (r->via_proxy) guard_net(S, r->proxy.host, r->proxy.port, r->line);
        open_connection(r);
        build_request(r, false);
        send_all(r, r->out.p, r->out.len);
        if (r->body_len) send_all(r, r->body, r->body_len);
        read_head(r);
        int s = r->status;
        const char *loc = find_header(r, "location");
        if (loc && (s == 301 || s == 302 || s == 303 || s == 307 || s == 308)) {
            if (hops == REDIRECTS_MAX) fail(r, ERR_OS, "more than %d redirects, the last to %.300s", REDIRECTS_MAX, loc);
            const char *err = redirect_url(r, loc, &r->next);
            if (err) fail(r, ERR_OS, "bad redirect to \"%.300s\": %s", loc, err);
            if (r->next.https != r->url.https || r->next.port != r->url.port || strcmp(r->next.host, r->url.host) != 0)
                r->same_origin = false;
            bool head = strcmp(r->method, "HEAD") == 0;
            if (((s == 302 || s == 303) && !head) || (s == 301 && strcmp(r->method, "POST") == 0)) {
                strcpy(r->method, "GET");
                r->body = r->content_type = NULL;
                r->body_len = 0;
                r->body_method = false;
            }
            close_conn(r);
            memcpy(&r->url, &r->next, sizeof(Url));
            continue;
        }
        if (!r->head_only) read_body(r);
        return;
    }
}

static Value object_value(Obj *o, ValueType type) {
    Value v;
    v.type = type;
    v.as.obj = o;
    return v;
}

static const char *const response_names[] = {"status", "ok", "headers", "text", "body", "url"};

// The response namespace (r NULL: the empty 200 of a dry run)
static Value make_response(SabfState *S, Req *r, const char *url) {
    int base = S->sp;
    push(S, new_dict(S));
    ObjDict *d = AS_DICT(S->stack[base]);
    for (int i = 0; r && i < r->nheaders; ++i) {
        push(S, make_string(S, r->names[i], strlen(r->names[i])));
        Value old;
        if (dict_get(S, d, S->stack[S->sp - 1], &old)) {  // repeated: joined, as Python's http.client does
            scratch_reset(S);
            scratch_append(S, AS_STRING(old)->chars, AS_STRING(old)->len);
            scratch_append(S, ", ", 2);
            scratch_append(S, r->values[i], strlen(r->values[i]));
            push(S, make_string(S, S->scratch, S->scratch_len));
        } else {
            push(S, make_string(S, r->values[i], strlen(r->values[i])));
        }
        dict_set(S, d, S->stack[S->sp - 2], S->stack[S->sp - 1], r->line);
        S->sp -= 2;
    }
    const char *body = r ? r->resp : "";
    size_t len = r ? r->resp_len : 0;
    push(S, make_bytes(S, (const unsigned char *)body, len));
    push(S, make_string(S, body, len));
    push(S, make_string(S, url, strlen(url)));
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * 6, VAL_NAMESPACE);
    int status = r ? r->status : 200;
    ns->name = "response";
    ns->count = 6;
    ns->names = (const char **)response_names;
    ns->extra = 0;
    ns->values[0] = make_int(status);
    ns->values[1] = make_bool(status >= 200 && status < 300);
    ns->values[2] = S->stack[base];
    ns->values[3] = S->stack[base + 2];
    ns->values[4] = S->stack[base + 1];
    ns->values[5] = S->stack[base + 3];
    S->sp = base;
    return object_value(&ns->obj, VAL_NAMESPACE);
}

bool http_is_response(Value v) {
    return v.type == VAL_NAMESPACE && strcmp(AS_NAMESPACE(v)->name, "response") == 0;
}

// r.json(): the body parsed as JSON
Value http_response_json(SabfState *S, Value v, int argc, int line) {
    expect_argc(S, "json", argc, 0, 0, line);
    ObjNamespace *ns = AS_NAMESPACE(v);
    for (int i = 0; i < ns->count; ++i) {
        if (strcmp(ns->names[i], "text") == 0 && ns->values[i].type == VAL_STRING) {
            ObjString *text = AS_STRING(ns->values[i]);
            return json_parse_text(S, text->chars, text->len, "response", line);
        }
    }
    sabf_raise(S, ERR_ATTRIBUTE, line, "This response has no text to parse");
}

// ---------------------------------------------------------------------------------------------------------
// Arguments

enum { O_HEADERS, O_PARAMS, O_JSON, O_DATA, O_TIMEOUT, O_CHECK, O_CA, O_VERIFY, O_READONLY, O_PROXY, O_COUNT };
static const char *const request_params[O_COUNT] = {"headers", "params", "json", "data", "timeout",
                                                    "check", "ca", "verify", "readonly", "proxy"};
enum { C_STATUS, C_TIMEOUT, C_CA, C_VERIFY, C_PROXY, C_COUNT };
static const char *const check_params[C_COUNT] = {"status", "timeout", "ca", "verify", "proxy"};

static void form_escape(SabfState *S, const char *s, size_t len) {
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
            scratch_append(S, (const char *)&c, 1);
        } else if (c == ' ') {
            scratch_append(S, "+", 1);
        } else {
            char esc[3] = {'%', hex[c >> 4], hex[c & 15]};
            scratch_append(S, esc, 3);
        }
    }
}

static void form_pair(SabfState *S, const char *fname, const char *what, ObjString *key, Value v, bool *first,
                      int line) {
    char text[40];
    const char *s;
    size_t len;
    if (v.type == VAL_NIL) return;
    if (v.type == VAL_STRING) {
        s = AS_STRING(v)->chars;
        len = AS_STRING(v)->len;
    } else if (v.type == VAL_BOOL) {
        s = v.as.i ? "true" : "false";
        len = strlen(s);
    } else if (v.type == VAL_INT) {
        len = (size_t)snprintf(text, sizeof(text), "%lld", (long long)v.as.i);
        s = text;
    } else if (v.type == VAL_FLOAT) {
        format_float(v.as.f, text, sizeof(text));
        s = text;
        len = strlen(text);
    } else {
        sabf_raise(S, ERR_TYPE, line, "%s() %s values must be strings, numbers or lists of them, not %s", fname, what,
                   value_type_to_string(v.type));
    }
    if (!*first) scratch_append(S, "&", 1);
    *first = false;
    form_escape(S, key->chars, key->len);
    scratch_append(S, "=", 1);
    form_escape(S, s, len);
}

// A dict as application/x-www-form-urlencoded text, into S->scratch; a list value repeats the key
static void encode_form(SabfState *S, const char *fname, const char *what, Value v, int line) {
    if (v.type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "%s() %s must be a dict, not %s", fname, what, value_type_to_string(v.type));
    ObjDict *d = AS_DICT(v);
    scratch_reset(S);
    bool first = true;
    for (int i = 0; i < d->used; ++i) {
        DictEntry *e = &d->entries[i];
        if (e->key.type == VAL_UNDEF) continue;
        if (e->key.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s() %s keys must be strings, not %s", fname, what,
                       value_type_to_string(e->key.type));
        if (e->value.type == VAL_LIST) {
            ObjList *l = AS_LIST(e->value);
            for (int k = 0; k < l->count; ++k) form_pair(S, fname, what, AS_STRING(e->key), l->items[k], &first, line);
        } else {
            form_pair(S, fname, what, AS_STRING(e->key), e->value, &first, line);
        }
    }
}

static void check_headers(SabfState *S, const char *fname, Value v, int line) {
    if (v.type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "%s() headers must be a dict, not %s", fname, value_type_to_string(v.type));
    ObjDict *d = AS_DICT(v);
    for (int i = 0; i < d->used; ++i) {
        DictEntry *e = &d->entries[i];
        if (e->key.type == VAL_UNDEF) continue;
        if (e->key.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s() header names must be strings, not %s", fname,
                       value_type_to_string(e->key.type));
        ObjString *name = AS_STRING(e->key);
        bool ok = name->len > 0;
        for (size_t k = 0; k < name->len && ok; ++k) {
            unsigned char c = (unsigned char)name->chars[k];
            ok = c > 0x20 && c < 0x7f && !strchr("\"(),/:;<=>?@[\\]{}", c);
        }
        if (!ok) sabf_raise(S, ERR_VALUE, line, "%s() header name \"%.100s\" isn't valid", fname, name->chars);
        if (strcasecmp(name->chars, "content-length") == 0 || strcasecmp(name->chars, "transfer-encoding") == 0 ||
            strcasecmp(name->chars, "connection") == 0)
            sabf_raise(S, ERR_VALUE, line, "%s() sets the %s header itself", fname, name->chars);
        Value value = e->value;
        if (value.type == VAL_INT) continue;
        if (value.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s() header values must be strings or ints, not %s", fname,
                       value_type_to_string(value.type));
        ObjString *s = AS_STRING(value);
        if (memchr(s->chars, '\r', s->len) || memchr(s->chars, '\n', s->len) || memchr(s->chars, 0, s->len))
            sabf_raise(S, ERR_VALUE, line, "%s() header %s has a line break or NUL in its value", fname, name->chars);
    }
}

static double timeout_arg(SabfState *S, const char *fname, Value v, double fallback, int line) {
    if (v.type == VAL_NIL) return fallback;
    if (!is_number(v) || v.type == VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "%s() timeout must be a number of seconds, not %s", fname,
                   value_type_to_string(v.type));
    double t = as_float(v);
    if (!(t > 0) || t > 1e6) sabf_raise(S, ERR_VALUE, line, "%s() timeout must be more than 0 and at most 1000000 seconds", fname);
    return t;
}

static bool bool_arg(SabfState *S, const char *fname, const char *name, Value v, bool fallback, int line) {
    if (v.type == VAL_NIL) return fallback;
    if (v.type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "%s() %s must be true or false, not %s", fname, name, value_type_to_string(v.type));
    return v.as.i != 0;
}

static void url_arg(Req *r, Value v) {
    SabfState *S = r->S;
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, r->line, "%s() url must be a string, not %s", r->fname, value_type_to_string(v.type));
    ObjString *s = AS_STRING(v);
    const char *err = memchr(s->chars, 0, s->len) ? "it contains a NUL character" : parse_url(s->chars, s->len, &r->url);
    if (err) sabf_raise(S, ERR_VALUE, r->line, "%s(): %s: \"%.300s\"", r->fname, err, s->chars);
}

// ca= verify= proxy=, shared with http.check
static void tls_proxy_args(Req *r, Value ca, Value verify, Value proxy) {
    SabfState *S = r->S;
    r->verify = bool_arg(S, r->fname, "verify", verify, true, r->line);
    if (ca.type != VAL_NIL) {
        if (ca.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, r->line, "%s() ca must be a path, not %s", r->fname, value_type_to_string(ca.type));
        if (AS_STRING(ca)->len == 0 || AS_STRING(ca)->len >= PATH_MAX || memchr(AS_STRING(ca)->chars, 0, AS_STRING(ca)->len))
            sabf_raise(S, ERR_VALUE, r->line, "%s() ca isn't a valid path", r->fname);
        r->ca = AS_STRING(ca)->chars;
    }
    r->proxy_mode = PROXY_ENV;
    if (proxy.type == VAL_BOOL && !proxy.as.i) {
        r->proxy_mode = PROXY_NONE;
    } else if (proxy.type == VAL_STRING) {
        r->proxy_mode = AS_STRING(proxy)->len ? PROXY_GIVEN : PROXY_NONE;
        const char *err = memchr(AS_STRING(proxy)->chars, 0, AS_STRING(proxy)->len) ? "it contains a NUL character" : NULL;
        if (!err && r->proxy_mode == PROXY_GIVEN) err = parse_proxy(AS_STRING(proxy)->chars, &r->proxy, r->tmp, sizeof(r->tmp));
        if (err) sabf_raise(S, ERR_VALUE, r->line, "%s() proxy isn't valid: %s", r->fname, err);
    } else if (proxy.type != VAL_NIL) {
        sabf_raise(S, ERR_TYPE, r->line, "%s() proxy must be a URL or false, not %s", r->fname,
                   value_type_to_string(proxy.type));
    }
}

static void SABF_NORETURN raise_status(SabfState *S, Value details, int line, const char *fmt, ...) SABF_PRINTF(4, 5);
static void raise_status(SabfState *S, Value details, int line, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    sabf_raise_details(S, details, ERR_HTTP, line, fmt, args);
}

// ---------------------------------------------------------------------------------------------------------
// The functions

// Everything after the Req is made; any error frees it in run_request's handler
static Value request(Req *r, Value url, Value *opt, bool named_method) {
    SabfState *S = r->S;
    int line = r->line, base = S->sp;
    const char *fname = r->fname;
    if (opt[O_HEADERS].type != VAL_NIL) {
        check_headers(S, fname, opt[O_HEADERS], line);
        r->headers = AS_DICT(opt[O_HEADERS]);
    }
    url_arg(r, url);
    if (opt[O_PARAMS].type != VAL_NIL) {
        encode_form(S, fname, "params", opt[O_PARAMS], line);
        size_t n = strlen(r->url.target);
        if (S->scratch_len > 0) {
            if (n + 1 + S->scratch_len > URL_MAX) sabf_raise(S, ERR_VALUE, line, "%s(): the URL is too long", fname);
            r->url.target[n++] = strchr(r->url.target, '?') ? '&' : '?';
            memcpy(r->url.target + n, S->scratch, S->scratch_len);
            r->url.target[n + S->scratch_len] = 0;
        }
    }
    Value json = opt[O_JSON], data = opt[O_DATA];
    if (json.type != VAL_NIL && data.type != VAL_NIL)
        sabf_raise(S, ERR_VALUE, line, "%s() takes json= or data=, not both", fname);
    if (json.type != VAL_NIL) {
        json_encode(S, fname, json, line);
        push(S, make_string(S, S->scratch, S->scratch_len));
        r->content_type = "application/json";
    } else if (data.type == VAL_DICT) {
        encode_form(S, fname, "data", data, line);
        push(S, make_string(S, S->scratch, S->scratch_len));
        r->content_type = "application/x-www-form-urlencoded";
    } else if (data.type == VAL_STRING || data.type == VAL_BYTES) {
        push(S, data);
    } else if (data.type != VAL_NIL) {
        sabf_raise(S, ERR_TYPE, line, "%s() data must be a string, bytes or a dict, not %s", fname,
                   value_type_to_string(data.type));
    }
    if (S->sp > base) {
        r->body = AS_STRING(S->stack[S->sp - 1])->chars;
        r->body_len = AS_STRING(S->stack[S->sp - 1])->len;
    }
    r->timeout = timeout_arg(S, fname, opt[O_TIMEOUT], 30, line);
    bool check = bool_arg(S, fname, "check", opt[O_CHECK], true, line);
    bool readonly = bool_arg(S, fname, "readonly", opt[O_READONLY], false, line);
    tls_proxy_args(r, opt[O_CA], opt[O_VERIFY], opt[O_PROXY]);

    bool change = strcmp(r->method, "GET") != 0 && strcmp(r->method, "HEAD") != 0 && strcmp(r->method, "OPTIONS") != 0;
    r->body_method = strcmp(r->method, "POST") == 0 || strcmp(r->method, "PUT") == 0 || strcmp(r->method, "PATCH") == 0;
    char shown[URL_TEXT_MAX];
    url_text(&r->url, shown, sizeof(shown));
    if (change && !readonly) {
        audit_begin(S, fname, line);
        if (named_method) audit_arg(S, r->method, strlen(r->method));
        audit_arg(S, shown, strlen(shown));
    }
    if (r->ca) guard_read(S, r->ca, true, line);
    choose_proxy(r);
    guard_net(S, r->url.host, r->url.port, line);
    if (r->via_proxy) guard_net(S, r->proxy.host, r->proxy.port, line);
    if (change && !readonly && dry_run_skip(S)) {
        S->sp = base;
        return make_response(S, NULL, shown);
    }

    r->deadline = monotonic_seconds() + r->timeout;
    perform(r);
    url_text(&r->url, shown, sizeof(shown));
    Value response = make_response(S, r, shown);
    if (change && !readonly) audit_end(S, r->status);
    if (check && !(r->status >= 200 && r->status < 300)) {
        push(S, response);
        raise_status(S, response, line, "%s(): %d%s%.100s for %.300s", fname, r->status, *r->reason ? " " : "",
                     r->reason, shown);
    }
    S->sp = base;
    return response;
}

static Req *new_req(SabfState *S, const char *fname, int line) {
    Req *r = calloc(1, sizeof(Req));
    if (!r) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    r->S = S;
    r->line = line;
    r->fname = fname;
    r->fd = -1;
    r->same_origin = true;
    r->reason = "";
    return r;
}

static Value run_request(SabfState *S, Req *r, Value url, Value *opt, bool named_method) {
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    Req *volatile req = r;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        free_req(req);
        sabf_rethrow(S);
    }
    Value response = request(r, url, opt, named_method);
    S->error_jmp = outer;
    free_req(r);
    return response;
}

static Value http_call(SabfState *S, const char *fname, const char *method, int argc, Value *args, int line) {
    expect_argc(S, fname, argc, 1, 1, line);
    Req *r = new_req(S, fname, line);
    strcpy(r->method, method);
    return run_request(S, r, args[0], args + argc, false);
}

static Value http_get(SabfState *S, int argc, Value *args, int line) { return http_call(S, "http.get", "GET", argc, args, line); }
static Value http_post(SabfState *S, int argc, Value *args, int line) { return http_call(S, "http.post", "POST", argc, args, line); }
static Value http_put(SabfState *S, int argc, Value *args, int line) { return http_call(S, "http.put", "PUT", argc, args, line); }
static Value http_patch(SabfState *S, int argc, Value *args, int line) { return http_call(S, "http.patch", "PATCH", argc, args, line); }
static Value http_delete(SabfState *S, int argc, Value *args, int line) { return http_call(S, "http.delete", "DELETE", argc, args, line); }
static Value http_head(SabfState *S, int argc, Value *args, int line) { return http_call(S, "http.head", "HEAD", argc, args, line); }

// http.request(method, url, ...): any method (letters only, upper-cased)
static Value http_request(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "http.request", argc, 2, 2, line);
    if (args[0].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "http.request() method must be a string, not %s", value_type_to_string(args[0].type));
    ObjString *m = AS_STRING(args[0]);
    bool ok = m->len > 0 && m->len < 24;
    for (size_t i = 0; i < m->len && ok; ++i) ok = isalpha((unsigned char)m->chars[i]);
    if (!ok) sabf_raise(S, ERR_VALUE, line, "http.request() method \"%.30s\" isn't valid", m->chars);
    Req *r = new_req(S, "http.request", line);
    for (size_t i = 0; i <= m->len; ++i) r->method[i] = (char)toupper((unsigned char)m->chars[i]);
    return run_request(S, r, args[1], args + argc, true);
}

// The status http.check's request ended with, or 0 if it failed on the way (OSError, TimeoutError)
static int check_status(SabfState *S, Req *r, Value url, Value *opt) {
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    Req *volatile req = r;
    int base = S->sp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        free_req(req);
        S->sp = base;
        ObjKind *k = S->err_kind;
        while (k && k != S->kinds[ERR_OS] && k != S->kinds[ERR_TIMEOUT]) k = k->parent;
        if (!k) sabf_rethrow(S);  // bad arguments, not allowed, out of memory: not the server's answer
        return 0;
    }
    url_arg(r, url);
    r->timeout = timeout_arg(S, r->fname, opt[C_TIMEOUT], 5, r->line);
    tls_proxy_args(r, opt[C_CA], opt[C_VERIFY], opt[C_PROXY]);
    if (r->ca) guard_read(S, r->ca, true, r->line);
    r->deadline = monotonic_seconds() + r->timeout;
    perform(r);
    int status = r->status;
    S->error_jmp = outer;
    free_req(r);
    return status;
}

// http.check(url, status=200, timeout=5s, ca=nil, verify=true, proxy=nil): whether a GET of url ends (after
// redirects) with the status, or one of a list of them. Failing to connect or to get an answer in time is
// false; bad arguments and a host --allow-net doesn't allow raise.
static Value http_check(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "http.check", argc, 1, 1, line);
    Value *opt = args + argc, want = opt[C_STATUS];
    int wanted[64], count = 0;
    if (want.type == VAL_NIL) {
        wanted[count++] = 200;
    } else {
        int n = want.type == VAL_LIST ? AS_LIST(want)->count : 1;
        if (n > 64) sabf_raise(S, ERR_VALUE, line, "http.check() status takes at most 64 codes");
        for (int i = 0; i < n; ++i) {
            Value v = want.type == VAL_LIST ? AS_LIST(want)->items[i] : want;
            if (v.type != VAL_INT)
                sabf_raise(S, ERR_TYPE, line, "http.check() status must be an int or a list of ints, not %s",
                           value_type_to_string(v.type));
            if (v.as.i < 100 || v.as.i > 599) sabf_raise(S, ERR_VALUE, line, "http.check() status must be 100 to 599");
            wanted[count++] = (int)v.as.i;
        }
    }
    Req *r = new_req(S, "http.check", line);
    strcpy(r->method, "GET");
    r->head_only = true;
    int status = check_status(S, r, args[0], opt);
    for (int i = 0; i < count; ++i)
        if (status == wanted[i]) return make_bool(true);
    return make_bool(false);
}

void define_http(SabfState *S) {
    static const BuiltinSpec specs[] = {
        {"get", http_get, request_params, O_COUNT, true},
        {"post", http_post, request_params, O_COUNT, true},
        {"put", http_put, request_params, O_COUNT, true},
        {"patch", http_patch, request_params, O_COUNT, true},
        {"delete", http_delete, request_params, O_COUNT, true},
        {"head", http_head, request_params, O_COUNT, true},
        {"request", http_request, request_params, O_COUNT, true},
        {"check", http_check, check_params, C_COUNT, true},
    };
    define_namespace(S, "http", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}
