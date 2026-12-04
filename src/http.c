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
// of status, false if it isn't or the request failed. http.download(url, path, ...) streams a GET's body
// into a temporary file next to path, renamed over it once complete (and checked against sha256=); its
// timeout= is the longest wait for the connection or for more data, not a total.
//
// unix= sends the request over a unix socket instead (the URL still gives the Host header and the path),
// cert= and key= give a client certificate (PEM) for servers that ask for one.
//
// Every host connected to (each redirect, the proxy) is checked against --allow-net. Methods other than
// GET, HEAD and OPTIONS change something: they're audited and skipped under --dry-run (a 200 with an empty
// body) unless readonly=true; so is http.download, which needs --allow-write for its file. A unix socket
// needs --allow-net=/its/path. Proxies come from proxy= or from env's https_proxy / http_proxy (either case)
// and no_proxy; https goes through CONNECT. CA certificates: ca=, else env's SSL_CERT_FILE / SSL_CERT_DIR,
// else the distribution's bundle; loaded once per state. Randomness for TLS comes straight from getrandom(),
// so a forked parallel() worker shares no generator state with its parent.

#define _GNU_SOURCE  // getrandom, memmem, SOCK_NONBLOCK

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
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
#include <sys/un.h>
#include <unistd.h>
#include "mbedtls/base64.h"
#include "mbedtls/pem.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"
#include "lang.h"

#define REDIRECTS_MAX 10
#define HEAD_MAX      (64 * 1024)  // the status lines and headers of one response with its 1xx ones; its trailers
#define BODY_MAX      100000000    // a body kept in memory, unless max_size= is given (100MB)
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
    const char *unix_path;      // unix= (rooted), or NULL
    int         unix_fd;        // in a sandbox, while connecting: the checked socket (unix_addr), or -1
    bool        idle;           // timeout= is the longest wait for anything, not the total (http.download)
    Url         url, proxy, next;
    // the client certificate
    const char *cert, *key;     // cert= key= (rooted), or NULL
    bool        cert_ready;     // own_cert and own_key are initialized
    mbedtls_x509_crt   own_cert;
    mbedtls_pk_context own_key;
    uint64_t    max_size;       // max_size=, or 0
    uint64_t    body_max;       // a body kept in memory: max_size=, or BODY_MAX
    // http.download
    bool        download;
    const char *path;           // the file (rooted)
    int         mode;           // mode=, or -1
    uint64_t    written;
    bool        hashing;        // sha is initialized
    bool        sha_given;      // sha256= was given: want_sha
    unsigned char want_sha[32];
    mbedtls_sha256_context sha;
    FsAtomic    file;           // file.fd >= 0 while the body is being written
    // the connection
    int         fd;
    bool        tls;            // TLS is up on fd
    bool        tls_ready;      // ssl and conf are initialized
    int         io_errno;
    int         send_errno;  // EPIPE / ECONNRESET from a send: we go on reading, as the answer may say why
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
    Buf         content;        // the response body, decoded (not for http.download's file)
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
    if (r->unix_fd >= 0) close(r->unix_fd);
    r->unix_fd = -1;
    r->rx.len = r->rx_pos = 0;
    r->io_errno = r->send_errno = 0;  // the next connection (a redirect's) starts clean
}

static void free_req(Req *r) {
    close_conn(r);
    fs_atomic_abort(&r->file);
    if (r->hashing) mbedtls_sha256_free(&r->sha);
    if (r->cert_ready) {
        mbedtls_x509_crt_free(&r->own_cert);
        mbedtls_pk_free(&r->own_key);
    }
    free(r->out.p);
    free(r->rx.p);
    free(r->head.p);
    free(r->content.p);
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
    const char *name = "SSL_CERT_FILE", *v = env_get(r->S, name);
    if (!v || !*v) v = env_get(r->S, name = "SSL_CERT_DIR");
    if (v && *v) {
        snprintf(path, PATH_MAX, "%.*s", (int)strcspn(v, ":"), v);
        // One the script set itself is checked like ca=. The one it was started with and may see (--allow-env) is
        // trusted like the system's; one it may not see is checked too, or a guess of it would be told apart.
        const char *given = getenv(name);
        if (!given || strcmp(given, v) != 0 || !guard_env_allowed(r->S, name)) guard_read(r->S, path, true, r->line);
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

// Whether an Mbed TLS error from reading certificates or keys is a failed allocation: in its high-level part, or in
// a low-level part (MPI, ASN.1) added to it. Those are MemoryErrors, not a file that can't be read.
static bool alloc_failed(int rc) {
    if (rc >= 0) return false;
    int high = -(-rc & 0xFF80), low = -(-rc & 0x7F);
    return high == MBEDTLS_ERR_X509_ALLOC_FAILED || high == MBEDTLS_ERR_PK_ALLOC_FAILED ||
           high == MBEDTLS_ERR_ECP_ALLOC_FAILED || high == MBEDTLS_ERR_PEM_ALLOC_FAILED ||
           high == MBEDTLS_ERR_MD_ALLOC_FAILED || low == MBEDTLS_ERR_MPI_ALLOC_FAILED ||
           low == MBEDTLS_ERR_ASN1_ALLOC_FAILED;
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
        if (alloc_failed(rc)) fail(r, ERR_MEMORY, "Out of memory");
        fail(r, ERR_OS, "no CA certificates could be read from %s", path);
    }
    snprintf(ca->path[slot], PATH_MAX, "%s", path);
    return &ca->chain[slot];
}

// A PEM file's text, NUL-terminated (Mbed TLS wants the NUL counted), into a malloc'd buffer
static unsigned char *read_pem(Req *r, const char *what, const char *path, size_t *len) {
    PathAt p;  // checked (load_files) and opened as one: a symlink put in since can't lead elsewhere
    int err = path_at(r->S, GUARD_READ, path, true, &p, r->line);
    int fd = err ? -1 : openat(p.dir, p.name, O_RDONLY | O_CLOEXEC | p.nofollow);
    if (fd < 0) {
        if (!err) err = errno;
        if (p.restricted && err == ELOOP) path_fail(r->S, &p, err);  // NotAllowedError
        path_done(&p);
        os_error(r->S, r->line, err, "%s(): can't read the %s %s", r->fname, what, path);
    }
    path_done(&p);
    struct stat st;
    err = fstat(fd, &st) != 0 ? errno : S_ISDIR(st.st_mode) ? EISDIR : 0;
    if (err) {
        close(fd);
        os_error(r->S, r->line, err, "%s(): can't read the %s %s", r->fname, what, path);
    }
    if (!S_ISREG(st.st_mode) || st.st_size > 1024 * 1024) {
        close(fd);
        fail(r, ERR_VALUE, "the %s %s isn't a PEM file (too big, or not a file)", what, path);
    }
    unsigned char *text = malloc((size_t)st.st_size + 1);
    ssize_t n = text ? read(fd, text, (size_t)st.st_size) : 0;
    err = errno;
    close(fd);
    if (!text) sabf_raise(r->S, ERR_MEMORY, r->line, "Out of memory");
    if (n < 0) {
        free(text);
        os_error(r->S, r->line, err, "%s(): can't read the %s %s", r->fname, what, path);
    }
    text[n] = 0;
    *len = (size_t)n + 1;
    return text;
}

// cert= and key=: the client certificate (its chain may follow it) and its private key, which may be in
// the same file
static void load_client_cert(Req *r) {
    if (psa_crypto_init() != PSA_SUCCESS) fail(r, ERR_OS, "TLS can't start (no randomness?)");
    mbedtls_x509_crt_init(&r->own_cert);
    mbedtls_pk_init(&r->own_key);
    r->cert_ready = true;
    size_t len;
    unsigned char *text = read_pem(r, "certificate", r->cert, &len);
    int rc = mbedtls_x509_crt_parse(&r->own_cert, text, len);
    free(text);
    if (alloc_failed(rc)) fail(r, ERR_MEMORY, "Out of memory");
    if (rc != 0 || !r->own_cert.raw.p) fail(r, ERR_VALUE, "no certificate could be read from %s", r->cert);
    const char *key = r->key ? r->key : r->cert;
    text = read_pem(r, "key", key, &len);
    bool encrypted = strstr((char *)text, "ENCRYPTED") != NULL;
    rc = encrypted ? -1 : mbedtls_pk_parse_key(&r->own_key, text, len, NULL, 0, ssl_random, NULL);
    mbedtls_platform_zeroize(text, len);
    free(text);
    if (encrypted)
        fail(r, ERR_VALUE, "the key in %s is encrypted, which isn't supported (openssl pkey -in KEY -out PLAIN "
             "decrypts it)", key);
    if (alloc_failed(rc)) fail(r, ERR_MEMORY, "Out of memory");
    if (rc != 0) fail(r, ERR_VALUE, "no private key could be read from %s", key);
    rc = mbedtls_pk_check_pair(&r->own_cert.pk, &r->own_key, ssl_random, NULL);
    if (alloc_failed(rc)) fail(r, ERR_MEMORY, "Out of memory");
    if (rc != 0)
        fail(r, ERR_VALUE, "the key in %s doesn't belong to the certificate in %s", key, r->cert);
}

// ---------------------------------------------------------------------------------------------------------
// Connections

static void SABF_NORETURN timed_out(Req *r) {
    if (r->S->deadline != 0) deadline_check(r->S, r->line);  // a serve hook's time limit came first
    char url[URL_TEXT_MAX], duration[32];
    url_text(&r->url, url, sizeof(url));
    format_duration(duration, sizeof(duration), r->timeout);
    if (r->idle) fail(r, ERR_TIMEOUT, "%.300s timed out: nothing happened for %s", url, duration);
    fail(r, ERR_TIMEOUT, "%.300s timed out after %s", url, duration);
}

// Waits until fd is ready for events, or raises TimeoutError at the deadline
static void wait_io(Req *r, short events) {
    if (r->idle) r->deadline = limit_deadline(r->S, monotonic_seconds() + r->timeout, r->line);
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
    if (r->fd >= 0) {
        // TLS writes its handshake in several small records: with Nagle on, the second waits for the server's
        // delayed ACK (40 ms on Linux) on every connection
        int one = 1;
        setsockopt(r->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        return;
    }
    if (late) timed_out(r);
    fail(r, ERR_OS, "can't connect to %s%s port %d: %s", proxy ? "the proxy " : "", host, port, strerror(err));
}

static void connect_unix(Req *r) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    // checked again and connected as one (S-8): in a sandbox a symlink put in since can't lead elsewhere
    PathAt p;
    int err = unix_at(r->S, r->unix_path, "connect to", &p, r->line);
    if (!err) err = unix_addr(r->S, &p, true, "connect to", addr.sun_path, sizeof(addr.sun_path), &r->unix_fd);
    path_done(&p);
    if (err)
        fail(r, err == ENOENT ? ERR_FILE_NOT_FOUND : err == EACCES || err == EPERM ? ERR_PERMISSION : ERR_OS,
             "can't connect to %s: %s", r->unix_path, strerror(err));
    r->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (r->fd < 0) fail(r, ERR_OS, "%s", strerror(errno));
    while (connect(r->fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        err = errno;
        if (err == EINTR) continue;
        if (err == EAGAIN) {  // the server's backlog is full
            if (monotonic_seconds() >= r->deadline) timed_out(r);
            sleep_seconds(0.01);
            continue;
        }
        if (err == EINPROGRESS) {
            wait_io(r, POLLOUT);
            socklen_t size = sizeof(err);
            if (getsockopt(r->fd, SOL_SOCKET, SO_ERROR, &err, &size) != 0) err = errno;
            if (err == 0) return;
        }
        fail(r, err == ENOENT ? ERR_FILE_NOT_FOUND : err == EACCES || err == EPERM ? ERR_PERMISSION : ERR_OS,
             "can't connect to %s: %s", r->unix_path, strerror(err));
    }
}

static int bio_send(void *context, const unsigned char *data, size_t len) {
    Req *r = context;
    if (r->send_errno) return (int)len;
    ssize_t n = send(r->fd, data, len, MSG_NOSIGNAL);
    if (n >= 0) return (int)n;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_WRITE;
    // The server closed while we were still sending: it may have answered first (a TLS alert refusing our
    // certificate, a 413 for a body it won't take), so the rest is dropped and the reading goes on
    if (errno == EPIPE || errno == ECONNRESET) {
        r->send_errno = errno;
        return (int)len;
    }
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

// What a fatal alert from the server says (Mbed TLS leaves the record in in_msg)
static const char *alert_text(Req *r, char *other, size_t size) {
    const unsigned char *msg = r->ssl.MBEDTLS_PRIVATE(in_msg);
    int alert = msg ? msg[1] : -1;
    switch (alert) {
        case MBEDTLS_SSL_ALERT_MSG_CERT_REQUIRED: return "the server wants a client certificate (see cert=)";
        case MBEDTLS_SSL_ALERT_MSG_HANDSHAKE_FAILURE:
            return r->cert ? "the server refused it (a handshake failure)"
                           : "the server refused it (a handshake failure; does it want a client certificate? see cert=)";
        case MBEDTLS_SSL_ALERT_MSG_BAD_CERT:
        case MBEDTLS_SSL_ALERT_MSG_UNSUPPORTED_CERT:
        case MBEDTLS_SSL_ALERT_MSG_CERT_REVOKED:
        case MBEDTLS_SSL_ALERT_MSG_CERT_EXPIRED:
        case MBEDTLS_SSL_ALERT_MSG_CERT_UNKNOWN:
        case MBEDTLS_SSL_ALERT_MSG_UNKNOWN_CA:
            if (r->cert) return "the server didn't accept the client certificate";
            break;
        case MBEDTLS_SSL_ALERT_MSG_ACCESS_DENIED: return "the server denied access";
        case MBEDTLS_SSL_ALERT_MSG_UNRECOGNIZED_NAME: return "the server doesn't know this host name";
        case MBEDTLS_SSL_ALERT_MSG_PROTOCOL_VERSION: return "no TLS version in common with the server";
        default: break;
    }
    snprintf(other, size, "the server refused it (TLS alert %d)", alert);
    return other;
}

static void SABF_NORETURN io_failed(Req *r, int code) {
    const char *host = r->url.host;
    if (r->send_errno && (code == IO_FAILED || code == MBEDTLS_ERR_SSL_CONN_EOF)) {  // nothing told us why
        r->io_errno = r->send_errno;
        code = IO_FAILED;
    }
    if (code == IO_FAILED) fail(r, ERR_OS, "connection to %s failed: %s", host, strerror(r->io_errno));
    if (r->tls_ready && !r->tls) {  // during the handshake
        uint32_t flags = mbedtls_ssl_get_verify_result(&r->ssl);
        if (code == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || (r->verify && flags != 0 && flags != (uint32_t)-1))
            fail(r, ERR_OS, "TLS with %s failed: %s", host, verify_problem(flags));
    }
    const char *what;
    char other[48];
    switch (code) {
        case MBEDTLS_ERR_SSL_CONN_EOF: what = "the server closed the connection"; break;
        case MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE: what = alert_text(r, other, sizeof(other)); break;
        case MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE: what = "no TLS version or cipher in common with the server"; break;
        case MBEDTLS_ERR_SSL_BAD_PROTOCOL_VERSION: what = "the server didn't answer with TLS 1.2 or 1.3"; break;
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
    if (r->cert_ready && (rc = mbedtls_ssl_conf_own_cert(&r->conf, &r->own_cert, &r->own_key)) != 0) io_failed(r, rc);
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

// Whether a header from headers= goes with this request: after a redirect to another origin only the ones that say
// nothing about who asks do (S-16); tokens, cookies and the like stay with the origin they were given for
static bool user_sends(Req *r, const char *name) {
    return r->same_origin || strncasecmp(name, "accept", 6) == 0 || strcasecmp(name, "content-type") == 0 ||
           strcasecmp(name, "user-agent") == 0;
}

static bool user_has(Req *r, const char *name) {
    if (!r->headers) return false;
    for (int i = 0; i < r->headers->used; ++i) {
        DictEntry *e = &r->headers->entries[i];
        if (e->key.type == VAL_STRING && strcasecmp(AS_STRING(e->key)->chars, name) == 0) return user_sends(r, name);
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
        if (!user_sends(r, name)) continue;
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

// Cuts the head in r->head into the status and headers. An obsolete continuation line (obs-fold: one starting with
// a space or tab) joins the header before it with one space, as RFC 9112 section 5.2 asks of user agents; it's moved
// down in place, since it comes later in the buffer than the value it extends.
static void parse_head(Req *r) {
    char *p = r->head.p, *end = p + r->head.len;
    r->nheaders = 0;
    bool first = true;
    char *value_nul = NULL;  // the NUL ending the last header's value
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
            if (r->status < 100) bad_response(r, "its status is below 100");  // as Python's http.client
            r->reason = line[12] ? line + 13 : line + 12;
            continue;
        }
        if (!*line) continue;  // the end
        if (*line == ' ' || *line == '\t') {
            if (!value_nul) bad_response(r, "a continuation line before any header");
            while (*line == ' ' || *line == '\t') line++;
            size_t n = strlen(line);
            while (n > 0 && (line[n - 1] == ' ' || line[n - 1] == '\t')) n--;
            if (n == 0) continue;
            *value_nul = ' ';
            memmove(value_nul + 1, line, n);
            value_nul += 1 + n;
            *value_nul = 0;
            continue;
        }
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
        value_nul = value_end;
        r->names[r->nheaders] = line;
        r->values[r->nheaders++] = value;
    }
}

static void read_head(Req *r) {
    for (size_t used = 0;;) {  // used: by the 1xx heads before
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
            if (avail > HEAD_MAX - used) bad_response(r, "the headers are too long");
            if (!fill(r)) {
                if (avail == 0 && r->send_errno) io_failed(r, IO_FAILED);
                if (avail == 0) fail(r, ERR_OS, "%s closed the connection without answering", r->url.host);
                bad_response(r, "the connection closed in the middle of the headers");
            }
        }
        if (len > HEAD_MAX - used) bad_response(r, "the headers are too long");
        used += len;
        r->head.len = 0;
        buf_add(r, &r->head, r->rx.p + r->rx_pos, len);
        r->rx_pos += len;
        parse_head(r);
        if (r->status < 100 || r->status >= 200 || r->status == 101) return;  // skips 100 Continue and the like
    }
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

static void SABF_NORETURN too_big(Req *r) {
    char url[URL_TEXT_MAX];
    url_text(&r->url, url, sizeof(url));
    if (r->file.fd < 0 && !r->max_size)
        fail(r, ERR_VALUE, "%.300s is bigger than %d bytes, the limit for a body kept in memory (max_size= sets another)",
             url, BODY_MAX);
    fail(r, ERR_VALUE, "%.300s is bigger than max_size (%llu bytes)", url, (unsigned long long)r->max_size);
}

// Body bytes: into r->body, or into http.download's file
static void body_data(Req *r, const char *data, size_t len) {
    if (r->file.fd < 0) {
        if (len > r->body_max - r->content.len) too_big(r);
        buf_add(r, &r->content, data, len);
        return;
    }
    if (r->max_size && len > r->max_size - r->written) too_big(r);
    int err = fs_atomic_write(&r->file, data, len);
    if (err) os_error(r->S, r->line, err, "%s(): %s", r->fname, r->path);
    if (r->hashing) mbedtls_sha256_update(&r->sha, (const unsigned char *)data, len);
    r->written += len;
}

// Passes n bytes of the stream to body_data (n UINT64_MAX: up to the end of the stream)
static void body_take(Req *r, uint64_t n, const char *what) {
    while (n > 0) {
        if (r->rx_pos == r->rx.len && !fill(r)) {
            if (n == UINT64_MAX) return;
            bad_response(r, what);
        }
        size_t k = r->rx.len - r->rx_pos;
        if (k > n) k = (size_t)n;
        body_data(r, r->rx.p + r->rx_pos, k);
        r->rx_pos += k;
        if (n != UINT64_MAX) n -= k;
    }
}

static void read_chunked(Req *r) {
    for (;;) {
        char *line = chunk_line(r);
        if (!line) bad_response(r, "the connection closed in the middle of the body");
        uint64_t size = 0;
        int digits = 0;
        for (; hex_digit(*line) >= 0; ++line, ++digits) {
            if (digits == 15) bad_response(r, "a chunk is too big");
            size = size * 16 + (uint64_t)hex_digit(*line);
        }
        if (digits == 0 || (*line && *line != ';' && *line != ' ' && *line != '\t'))
            bad_response(r, "bad chunked encoding");
        if (size == 0) break;
        body_take(r, size, "the connection closed in the middle of the body");
        line = chunk_line(r);
        if (!line || *line) bad_response(r, "bad chunked encoding");
    }
    for (size_t used = 0;;) {  // trailers, up to an empty line (or the end, which some servers send instead)
        char *line = chunk_line(r);
        if (!line || !*line) break;
        used += strlen(line) + 2;
        if (used > HEAD_MAX) bad_response(r, "the trailers are too long");
    }
}

// http.download's file, once the response is known to be one to keep
static void start_file(Req *r) {
    fs_atomic_open(r->S, r->path, r->mode, &r->file, r->line);
    if (!r->sha_given) return;
    mbedtls_sha256_init(&r->sha);
    r->hashing = true;
    mbedtls_sha256_starts(&r->sha, 0);
}

static void read_body(Req *r) {
    r->content.len = 0;
    buf_need(r, &r->content, 0);
    r->resp = r->content.p;
    r->resp_len = 0;
    bool keep = r->download && r->status >= 200 && r->status < 300;
    bool none = strcmp(r->method, "HEAD") == 0 || r->status == 204 || r->status == 304;
    const char *te = none ? NULL : find_header(r, "transfer-encoding");
    bool chunked = false;
    if (te) {  // chunked as the last coding: "gzip, chunked"
        size_t n = strlen(te);
        while (n > 0 && (te[n - 1] == ' ' || te[n - 1] == '\t' || te[n - 1] == ',')) n--;
        chunked = n >= 7 && strncasecmp(te + n - 7, "chunked", 7) == 0 &&
                  (n == 7 || te[n - 8] == ',' || te[n - 8] == ' ' || te[n - 8] == '\t');
    }
    const char *cl = NULL;
    for (int i = 0; i < r->nheaders && !te && !none; ++i) {
        if (strcmp(r->names[i], "content-length") != 0) continue;
        if (cl && strcmp(cl, r->values[i]) != 0) bad_response(r, "two different Content-Length headers");
        cl = r->values[i];
    }
    uint64_t size = UINT64_MAX;
    if (cl) {
        const char *c = cl;
        for (size = 0; isdigit((unsigned char)*c) && c - cl < 18; ++c) size = size * 10 + (uint64_t)(*c - '0');
        if (*c || c == cl) bad_response(r, "a bad Content-Length");
        if (keep && r->max_size && size > r->max_size) too_big(r);
        if (!keep && size > r->body_max) too_big(r);
        if (!keep && size > SIZE_MAX / 2) sabf_raise(r->S, ERR_MEMORY, r->line, "Out of memory");
    }
    if (keep) start_file(r);
    if (none) return;
    if (chunked) read_chunked(r);
    else body_take(r, size, "the connection closed before the end of the body");  // to the end without a length
    r->resp = r->content.p;
    r->resp_len = r->content.len;
}

static void open_connection(Req *r) {
    if (r->idle) r->deadline = limit_deadline(r->S, monotonic_seconds() + r->timeout, r->line);
    if (r->unix_path) connect_unix(r);
    else if (r->via_proxy) connect_to(r, r->proxy.host, r->proxy.port, true);
    else connect_to(r, r->url.host, r->url.port, false);
    if (!r->url.https) return;
    if (r->via_proxy) {
        build_request(r, true);
        send_all(r, r->out.p, r->out.len);
        read_head(r);
        if (r->status / 100 != 2) {
            char reason[404];
            fail(r, ERR_OS, "the proxy %s refused to connect to %s port %d: %d %s", r->proxy.host, r->url.host,
                 r->url.port, r->status, safe_text(reason, sizeof(reason), r->reason, strnlen(r->reason, 100)));
        }
        r->rx.len = r->rx_pos = 0;
    }
    start_tls(r);
}

// Picks the proxy for r->url and checks that what will be connected to is allowed
static void guard_hosts(Req *r) {
    if (r->unix_path) {
        guard_net_unix(r->S, r->unix_path, r->line);  // every hop goes there
        return;
    }
    choose_proxy(r);
    guard_net(r->S, r->url.host, r->url.port, r->line);
    if (r->via_proxy) guard_net(r->S, r->proxy.host, r->proxy.port, r->line);
}

// Sends the request and reads the response, following redirects
static void perform(Req *r) {
    for (int hops = 0;; ++hops) {
        guard_hosts(r);
        open_connection(r);
        build_request(r, false);
        send_all(r, r->out.p, r->out.len);
        if (r->body_len) send_all(r, r->body, r->body_len);
        read_head(r);
        int s = r->status;
        const char *loc = find_header(r, "location");
        if (loc && (s == 301 || s == 302 || s == 303 || s == 307 || s == 308)) {
            char shown[URL_TEXT_MAX];  // the server's text, control characters escaped
            safe_text(shown, sizeof(shown), loc, strnlen(loc, 300));
            if (hops == REDIRECTS_MAX) fail(r, ERR_OS, "more than %d redirects, the last to %s", REDIRECTS_MAX, shown);
            const char *err = redirect_url(r, loc, &r->next);
            if (err) fail(r, ERR_OS, "bad redirect to \"%s\": %s", shown, err);
            if (r->url.https && !r->next.https) {  // S-16: what was asked over TLS isn't sent in the clear
                url_text(&r->next, shown, sizeof(shown));
                fail(r, ERR_OS, "won't follow a redirect from https to http (to %.300s)", shown);
            }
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

static const char *const response_names[] = {"status", "ok", "headers", "text", "body", "url", "size", "path"};

// The response namespace (r NULL: the empty 200 of a dry run); path: http.download's, which adds size and path
static Value make_response(SabfState *S, Req *r, const char *url, const char *path) {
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
    if (path) push(S, make_string(S, path, strlen(path)));
    int count = path ? 8 : 6;
    ObjNamespace *ns = (ObjNamespace *)alloc_obj(S, sizeof(ObjNamespace) + sizeof(Value) * (size_t)count, VAL_NAMESPACE);
    int status = r ? r->status : 200;
    ns->name = "response";
    ns->count = count;
    ns->names = (const char **)response_names;
    ns->extra = 0;
    ns->values[0] = make_int(status);
    ns->values[1] = make_bool(status >= 200 && status < 300);
    ns->values[2] = S->stack[base];
    ns->values[3] = S->stack[base + 2];
    ns->values[4] = S->stack[base + 1];
    ns->values[5] = S->stack[base + 3];
    if (path) {
        if (r && r->written > INT64_MAX) sabf_raise(S, ERR_OVERFLOW, r->line, "The file is too big");
        ns->values[6] = make_int(r ? (int64_t)r->written : 0);
        ns->values[7] = S->stack[base + 4];
    }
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

// Every option any of the functions takes; each function's own list is a selection of these names
enum { O_HEADERS, O_PARAMS, O_JSON, O_DATA, O_TIMEOUT, O_CHECK, O_CA, O_VERIFY, O_READONLY, O_PROXY, O_UNIX,
       O_CERT, O_KEY, O_STATUS, O_SHA256, O_MODE, O_MAX_SIZE, O_COUNT };
static const char *const option_names[O_COUNT] = {"headers", "params", "json", "data", "timeout", "check", "ca",
                                                  "verify", "readonly", "proxy", "unix", "cert", "key", "status",
                                                  "sha256", "mode", "max_size"};
static const char *const request_params[] = {"headers", "params", "json", "data", "timeout", "check", "ca",
                                             "verify", "readonly", "proxy", "unix", "cert", "key", "max_size"};
static const char *const check_params[] = {"status", "timeout", "ca", "verify", "proxy", "unix", "cert", "key"};
static const char *const download_params[] = {"headers", "params", "timeout", "ca", "verify", "proxy", "unix",
                                              "cert", "key", "sha256", "mode", "max_size"};
#define COUNT(a) ((int)(sizeof(a) / sizeof((a)[0])))

// The keyword values a function got (args + argc, in the order of its params), by option; nil if not taken
static void gather(const char *const *params, int nparams, const Value *given, Value *o) {
    for (int k = 0; k < O_COUNT; ++k) {
        o[k] = make_nil();
        for (int i = 0; i < nparams; ++i)
            if (strcmp(params[i], option_names[k]) == 0) o[k] = given[i];
    }
}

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

// A path option (ca= cert= key= unix=), or NULL if not given
static const char *path_option(Req *r, const char *name, Value v, size_t max) {
    if (v.type == VAL_NIL) return NULL;
    if (v.type != VAL_STRING)
        sabf_raise(r->S, ERR_TYPE, r->line, "%s() %s must be a path, not %s", r->fname, name, value_type_to_string(v.type));
    ObjString *s = AS_STRING(v);
    if (s->len == 0 || s->len >= max || memchr(s->chars, 0, s->len))
        sabf_raise(r->S, ERR_VALUE, r->line, "%s() %s isn't a valid path%s", r->fname, name,
                   s->len >= max && max < PATH_MAX ? " (unix socket paths are at most 107 bytes)" : "");
    return s->chars;
}

// ca= verify= proxy= unix= cert= key=, shared by every function
static void connection_args(Req *r, const Value *o) {
    SabfState *S = r->S;
    Value proxy = o[O_PROXY];
    r->verify = bool_arg(S, r->fname, "verify", o[O_VERIFY], true, r->line);
    r->ca = path_option(r, "ca", o[O_CA], PATH_MAX);
    r->unix_path = path_option(r, "unix", o[O_UNIX], sizeof(((struct sockaddr_un *)0)->sun_path));
    r->cert = path_option(r, "cert", o[O_CERT], PATH_MAX);
    r->key = path_option(r, "key", o[O_KEY], PATH_MAX);
    if (r->key && !r->cert) sabf_raise(S, ERR_VALUE, r->line, "%s() key= needs cert=", r->fname);
    if (r->unix_path && proxy.type != VAL_NIL && !(proxy.type == VAL_BOOL && !proxy.as.i))
        sabf_raise(S, ERR_VALUE, r->line, "%s() takes unix= or proxy=, not both", r->fname);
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

// The files the options name: checked against --allow-read, then the client certificate and the CA
// certificates an https URL needs are loaded (so a missing one raises even in http.check)
static void load_files(Req *r) {
    if (r->ca) guard_read(r->S, r->ca, true, r->line);
    if (r->cert) guard_read(r->S, r->cert, true, r->line);
    if (r->key) guard_read(r->S, r->key, true, r->line);
    if (r->cert) load_client_cert(r);
    if (r->verify && r->url.https) ca_chain(r);
}

// http.download's file: path, or the URL's last segment inside it if it's a directory (pushed)
static void download_path(Req *r, Value v) {
    SabfState *S = r->S;
    const char *path = fs_path_arg(S, r->fname, v, r->line);
    struct stat st;  // looked at only where it may write, so it can't tell what exists elsewhere
    if (!guard_write_allowed(S, path, true) || stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        r->path = path;
        return;
    }
    const char *t = r->url.target;
    size_t end = strcspn(t, "?"), start = end, n = 0;
    while (start > 0 && t[start - 1] != '/') start--;
    char name[256];
    bool ok = true;
    for (size_t i = start; i < end && ok; ++i) {
        int c = (unsigned char)t[i];
        if (c == '%' && i + 2 < end + 1 && hex_digit(t[i + 1]) >= 0 && hex_digit(t[i + 2]) >= 0) {
            c = hex_digit(t[i + 1]) * 16 + hex_digit(t[i + 2]);
            i += 2;
        }
        ok = c != 0 && c != '/' && n < sizeof(name) - 1;
        if (ok) name[n++] = (char)c;
    }
    name[n] = 0;
    if (!ok || n == 0 || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        sabf_raise(S, ERR_VALUE, r->line, "%s(): %s is a directory, and the URL has no file name to use in it",
                   r->fname, path);
    scratch_reset(S);
    scratch_append(S, path, strlen(path));
    if (path[strlen(path) - 1] != '/') scratch_append(S, "/", 1);
    scratch_append(S, name, n);
    push(S, make_string(S, S->scratch, S->scratch_len));
    r->path = AS_STRING(S->stack[S->sp - 1])->chars;
}

// max_size=: the body's limit, in memory (BODY_MAX if not given) or in download's file (none if not given)
static void max_size_arg(Req *r, Value max) {
    SabfState *S = r->S;
    if (max.type != VAL_NIL) {
        if (!int_like(max))
            sabf_raise(S, ERR_TYPE, r->line, "%s() max_size must be an int (bytes, like 500MB), not %s", r->fname,
                       value_type_to_string(max.type));
        if (max.as.i <= 0) sabf_raise(S, ERR_VALUE, r->line, "%s() max_size must be more than 0", r->fname);
        r->max_size = (uint64_t)max.as.i;
    }
    r->body_max = r->max_size ? r->max_size : BODY_MAX;
}

// sha256= mode=
static void download_args(Req *r, const Value *o) {
    SabfState *S = r->S;
    Value sha = o[O_SHA256];
    if (sha.type != VAL_NIL) {
        if (sha.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, r->line, "%s() sha256 must be a string of 64 hex digits, not %s", r->fname,
                       value_type_to_string(sha.type));
        ObjString *text = AS_STRING(sha);
        bool ok = text->len == 64;
        for (size_t i = 0; i < text->len && ok; ++i) ok = hex_digit(text->chars[i]) >= 0;
        if (!ok) sabf_raise(S, ERR_VALUE, r->line, "%s() sha256 must be 64 hex digits", r->fname);
        for (int i = 0; i < 32; ++i)
            r->want_sha[i] = (unsigned char)(hex_digit(text->chars[2 * i]) * 16 + hex_digit(text->chars[2 * i + 1]));
        r->sha_given = true;
    }
    r->mode = fs_mode_arg(S, r->fname, o[O_MODE], -1, r->line);
}

// The finished file: checked against sha256=, then put in place
static void finish_file(Req *r) {
    unsigned char got[32];
    if (r->hashing) mbedtls_sha256_finish(&r->sha, got);
    if (r->hashing && memcmp(got, r->want_sha, 32) != 0) {
        char url[URL_TEXT_MAX], hex[65];
        for (int i = 0; i < 32; ++i) snprintf(hex + 2 * i, 3, "%02x", got[i]);
        url_text(&r->url, url, sizeof(url));
        fs_atomic_abort(&r->file);
        fail(r, ERR_VALUE, "the SHA-256 of %.300s is %s, not the one expected", url, hex);
    }
    fs_atomic_commit(r->S, &r->file, r->path, r->line);
}

// Everything after the Req is made; any error frees it in run_request's handler. args: the url (and
// http.download's path), given: the keyword values, in the order of params.
static Value request(Req *r, const Value *args, const Value *given, const char *const *params, int nparams,
                     bool named_method) {
    SabfState *S = r->S;
    int line = r->line, base = S->sp;
    const char *fname = r->fname;
    Value o[O_COUNT];
    gather(params, nparams, given, o);
    if (o[O_HEADERS].type != VAL_NIL) {
        check_headers(S, fname, o[O_HEADERS], line);
        r->headers = AS_DICT(o[O_HEADERS]);
    }
    url_arg(r, args[0]);
    if (o[O_PARAMS].type != VAL_NIL) {
        encode_form(S, fname, "params", o[O_PARAMS], line);
        size_t n = strlen(r->url.target);
        if (S->scratch_len > 0) {
            if (n + 1 + S->scratch_len > URL_MAX) sabf_raise(S, ERR_VALUE, line, "%s(): the URL is too long", fname);
            r->url.target[n++] = strchr(r->url.target, '?') ? '&' : '?';
            memcpy(r->url.target + n, S->scratch, S->scratch_len);
            r->url.target[n + S->scratch_len] = 0;
        }
    }
    Value json = o[O_JSON], data = o[O_DATA];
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
    r->timeout = timeout_arg(S, fname, o[O_TIMEOUT], 30, line);
    bool check = r->download || bool_arg(S, fname, "check", o[O_CHECK], true, line);
    bool readonly = bool_arg(S, fname, "readonly", o[O_READONLY], false, line);
    connection_args(r, o);
    max_size_arg(r, o[O_MAX_SIZE]);
    if (r->download) {
        download_path(r, args[1]);
        download_args(r, o);
    }

    bool change = r->download || (strcmp(r->method, "GET") != 0 && strcmp(r->method, "HEAD") != 0 &&
                                  strcmp(r->method, "OPTIONS") != 0);
    r->body_method = strcmp(r->method, "POST") == 0 || strcmp(r->method, "PUT") == 0 || strcmp(r->method, "PATCH") == 0;
    char shown[URL_TEXT_MAX];
    url_text(&r->url, shown, sizeof(shown));
    if (change && !readonly) {
        audit_begin(S, fname, line);
        if (named_method) audit_arg(S, r->method, strlen(r->method));
        audit_arg(S, shown, strlen(shown));
        if (r->download) audit_arg(S, r->path, strlen(r->path));
    }
    guard_hosts(r);  // before any file is opened: a refused request touches nothing
    load_files(r);
    if (r->download) guard_write(S, r->path, true, line);
    if (change && !readonly && dry_run_skip(S)) {
        Value response = make_response(S, NULL, shown, r->download ? r->path : NULL);
        S->sp = base;
        return response;
    }

    r->deadline = limit_deadline(r->S, monotonic_seconds() + r->timeout, r->line);
    perform(r);
    bool ok = r->status >= 200 && r->status < 300;
    if (r->download && ok) finish_file(r);
    url_text(&r->url, shown, sizeof(shown));
    Value response = make_response(S, r, shown, r->download ? r->path : NULL);
    if (change && !readonly) audit_end(S, r->status);
    if (check && !ok) {
        push(S, response);
        char reason[404];  // the server's text, control characters escaped
        safe_text(reason, sizeof(reason), r->reason, strnlen(r->reason, 100));
        raise_status(S, response, line, "%s(): %d%s%s for %.300s", fname, r->status, *reason ? " " : "", reason, shown);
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
    r->unix_fd = -1;
    r->file.fd = -1;
    r->body_max = BODY_MAX;
    r->file.dir = AT_FDCWD;
    r->mode = -1;
    r->same_origin = true;
    r->reason = "";
    return r;
}

static Value run_request(SabfState *S, Req *r, const Value *args, const Value *given, const char *const *params,
                         int nparams, bool named_method) {
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    Req *volatile req = r;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        free_req(req);
        sabf_rethrow(S);
    }
    Value response = request(r, args, given, params, nparams, named_method);
    S->error_jmp = outer;
    free_req(r);
    return response;
}

static Value http_call(SabfState *S, const char *fname, const char *method, int argc, Value *args, int line) {
    expect_argc(S, fname, argc, 1, 1, line);
    Req *r = new_req(S, fname, line);
    strcpy(r->method, method);
    return run_request(S, r, args, args + argc, request_params, COUNT(request_params), false);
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
    return run_request(S, r, args + 1, args + argc, request_params, COUNT(request_params), true);
}

// http.download(url, path, headers= params= timeout=30s ca= verify= proxy= unix= cert= key= sha256= mode=
// max_size=): the body of a GET of url, streamed into the file path (or into the directory path, under the
// URL's last segment). It needs a 2xx status; the file only appears, complete, once everything is checked.
static Value http_download(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "http.download", argc, 2, 2, line);
    Req *r = new_req(S, "http.download", line);
    strcpy(r->method, "GET");
    r->download = r->idle = true;
    return run_request(S, r, args, args + argc, download_params, COUNT(download_params), false);
}

// The status http.check's request ended with, or 0 if it failed on the way (OSError, TimeoutError)
static int check_status(SabfState *S, Req *r, Value url, const Value *given) {
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    Req *volatile req = r;
    volatile bool started = false;
    int base = S->sp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        free_req(req);
        S->sp = base;
        ObjKind *k = S->err_kind;
        while (k && k != S->kinds[ERR_OS] && k != S->kinds[ERR_TIMEOUT]) k = k->parent;
        if (!k || !started) sabf_rethrow(S);  // bad arguments or files, not allowed, out of memory
        return 0;
    }
    Value o[O_COUNT];
    gather(check_params, COUNT(check_params), given, o);
    url_arg(r, url);
    r->timeout = timeout_arg(S, r->fname, o[O_TIMEOUT], 5, r->line);
    connection_args(r, o);
    guard_hosts(r);
    load_files(r);
    r->deadline = limit_deadline(r->S, monotonic_seconds() + r->timeout, r->line);
    started = true;
    perform(r);
    int status = r->status;
    S->error_jmp = outer;
    free_req(r);
    return status;
}

// http.check(url, status=200, timeout=5s, ca=nil, verify=true, proxy=nil, unix=nil, cert=nil, key=nil):
// whether a GET of url ends (after redirects) with the status, or one of a list of them. Failing to connect
// or to get an answer in time is false; bad arguments, unreadable files and a host --allow-net doesn't
// allow raise.
static Value http_check(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "http.check", argc, 1, 1, line);
    Value want = args[argc];  // status, first in check_params
    int wanted[64], count = 0;
    if (want.type == VAL_NIL) {
        wanted[count++] = 200;
    } else {
        int n = want.type == VAL_LIST ? AS_LIST(want)->count : 1;
        if (n > 64) sabf_raise(S, ERR_VALUE, line, "http.check() status takes at most 64 codes");
        for (int i = 0; i < n; ++i) {
            Value v = want.type == VAL_LIST ? AS_LIST(want)->items[i] : want;
            if (!int_like(v))
                sabf_raise(S, ERR_TYPE, line, "http.check() status must be an int or a list of ints, not %s",
                           value_type_to_string(v.type));
            if (v.as.i < 100 || v.as.i > 599) sabf_raise(S, ERR_VALUE, line, "http.check() status must be 100 to 599");
            wanted[count++] = (int)v.as.i;
        }
    }
    Req *r = new_req(S, "http.check", line);
    strcpy(r->method, "GET");
    r->head_only = true;
    int status = check_status(S, r, args[0], args + argc);
    for (int i = 0; i < count; ++i)
        if (status == wanted[i]) return make_bool(true);
    return make_bool(false);
}

void define_http(SabfState *S) {
    static const BuiltinSpec specs[] = {
        {"get", http_get, request_params, COUNT(request_params), true},
        {"post", http_post, request_params, COUNT(request_params), true},
        {"put", http_put, request_params, COUNT(request_params), true},
        {"patch", http_patch, request_params, COUNT(request_params), true},
        {"delete", http_delete, request_params, COUNT(request_params), true},
        {"head", http_head, request_params, COUNT(request_params), true},
        {"request", http_request, request_params, COUNT(request_params), true},
        {"download", http_download, download_params, COUNT(download_params), true},
        {"check", http_check, check_params, COUNT(check_params), true},
    };
    define_namespace(S, "http", specs, COUNT(specs), NULL, 0);
}
