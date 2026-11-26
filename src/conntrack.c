// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// net.conntrack(...) lists the kernel's tracked connections as dicts, and net.conntrack_drop(...) deletes
// them (so a banned address loses the connections it already has), both over ctnetlink. Keyword filters
// (family proto src dst sport dport state) match the original direction; we filter the dump ourselves.
// Dropping deletes each match by its original tuple and id, so a connection that has been replaced by a
// new one with the same addresses is left alone; all=true flushes the table. Both need CAP_NET_ADMIN and,
// in allow-list mode, --allow-fw=conntrack.

#define _XOPEN_SOURCE 700

#include <errno.h>
#include <poll.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "lang.h"

// From the kernel's uapi headers (linux/netfilter/nfnetlink_conntrack.h), which musl builds lack
#define NETLINK_NETFILTER_ 12
#define NL_REQUEST         0x1
#define NL_ACK             0x4
#define NL_DUMP            0x300
#define NL_ERROR           2
#define NL_DONE            3
#define NL_HDR             16
#define NFGEN_HDR          4
#define CT_MSG(t)          (1 << 8 | (t))  // NFNL_SUBSYS_CTNETLINK
#define CT_NEW             0
#define CT_GET             1
#define CT_DELETE          2
#define RECV_BUFFER        65536

enum { CTA_TUPLE_ORIG = 1, CTA_TUPLE_REPLY, CTA_STATUS, CTA_PROTOINFO, CTA_TIMEOUT = 7, CTA_MARK, CTA_COUNTERS_ORIG,
       CTA_COUNTERS_REPLY, CTA_ID = 12, CTA_ZONE = 18, CTA_LAST = CTA_ZONE };
#define STATUS_ASSURED (1u << 2)

static const char *const tcp_states[] = {"none", "syn_sent", "syn_recv", "established", "fin_wait", "close_wait",
                                         "last_ack", "time_wait", "close", "syn_sent2"};
#define TCP_STATES ((int)(sizeof(tcp_states) / sizeof(tcp_states[0])))

typedef struct {
    uint8_t src[16], dst[16];
    int     sport, dport;  // -1: none (not tcp, udp, sctp, dccp or udplite)
} Tuple;

typedef struct {
    int      family, proto, state;  // state: a TCP state, or -1
    Tuple    orig, reply;
    uint32_t status, mark, id;
    int64_t  timeout;               // -1: none
    bool     counted;               // packets and bytes are there (nf_conntrack_acct)
    uint64_t packets, bytes;
    uint8_t  key[160];              // the CTA_TUPLE_ORIG and CTA_ZONE attributes as the kernel sent them
    size_t   key_len;
} Conn;

typedef struct {
    int     family, proto, state;   // 0 / -1: any
    int     sport, dport;           // -1: any
    bool    src, dst;
    ObjAddr src_net, dst_net;
} Filter;

// What a call holds while it talks to the kernel; freed by its own error handler too
typedef struct {
    int      fd;
    uint32_t seq;
    Conn    *drops;  // conntrack_drop: the matches
    size_t   ndrops, cap;
    uint8_t  buf[RECV_BUFFER];
} Ct;

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t be64(const uint8_t *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

// The attributes in p[0..len) by type (types above max are skipped)
void nl_attrs(const uint8_t *p, size_t len, const uint8_t **at, size_t *alen, int max) {
    memset(at, 0, sizeof(*at) * (size_t)(max + 1));
    for (size_t off = 0; off + 4 <= len;) {
        uint16_t n, t;
        memcpy(&n, p + off, 2);
        memcpy(&t, p + off + 2, 2);
        t &= 0x3fff;
        if (n < 4 || off + n > len) return;
        if (t <= max) {
            at[t] = p + off + 4;
            alen[t] = n - 4u;
        }
        off += (n + 3u) & ~3u;
    }
}

static void parse_tuple(const uint8_t *p, size_t len, int family, Tuple *t, int *proto) {
    const uint8_t *at[5], *ip[5], *pr[4];
    size_t al[5], il[5], pl[4];
    nl_attrs(p, len, at, al, 2);
    t->sport = t->dport = -1;
    if (at[1]) {  // CTA_TUPLE_IP: V4_SRC V4_DST V6_SRC V6_DST
        nl_attrs(at[1], al[1], ip, il, 4);
        int s = family == 2 ? 1 : 3, n = family == 2 ? 4 : 16;
        if (ip[s] && il[s] == (size_t)n) memcpy(t->src, ip[s], (size_t)n);
        if (ip[s + 1] && il[s + 1] == (size_t)n) memcpy(t->dst, ip[s + 1], (size_t)n);
    }
    if (at[2]) {  // CTA_TUPLE_PROTO: NUM SRC_PORT DST_PORT
        nl_attrs(at[2], al[2], pr, pl, 3);
        if (pr[1] && pl[1] >= 1) *proto = pr[1][0];
        if (pr[2] && pl[2] >= 2) t->sport = be16(pr[2]);
        if (pr[3] && pl[3] >= 2) t->dport = be16(pr[3]);
    }
}

static bool parse_conn(const uint8_t *m, size_t mlen, Conn *c) {
    const uint8_t *at[CTA_LAST + 1];
    size_t al[CTA_LAST + 1];
    memset(c, 0, sizeof(*c));
    c->family = m[NL_HDR];
    if (c->family != 2 && c->family != 10) return false;
    nl_attrs(m + NL_HDR + NFGEN_HDR, mlen - NL_HDR - NFGEN_HDR, at, al, CTA_LAST);
    if (!at[CTA_TUPLE_ORIG]) return false;
    c->proto = -1;
    c->state = -1;
    c->timeout = -1;
    parse_tuple(at[CTA_TUPLE_ORIG], al[CTA_TUPLE_ORIG], c->family, &c->orig, &c->proto);
    int rproto = -1;
    if (at[CTA_TUPLE_REPLY]) parse_tuple(at[CTA_TUPLE_REPLY], al[CTA_TUPLE_REPLY], c->family, &c->reply, &rproto);
    else c->reply.sport = c->reply.dport = -1;
    if (at[CTA_STATUS] && al[CTA_STATUS] >= 4) c->status = be32(at[CTA_STATUS]);
    if (at[CTA_TIMEOUT] && al[CTA_TIMEOUT] >= 4) c->timeout = be32(at[CTA_TIMEOUT]);
    if (at[CTA_MARK] && al[CTA_MARK] >= 4) c->mark = be32(at[CTA_MARK]);
    if (at[CTA_ID] && al[CTA_ID] >= 4) c->id = be32(at[CTA_ID]);
    if (at[CTA_PROTOINFO]) {  // CTA_PROTOINFO_TCP { CTA_PROTOINFO_TCP_STATE }
        const uint8_t *pi[2], *tcp[2];
        size_t pil[2], tl[2];
        nl_attrs(at[CTA_PROTOINFO], al[CTA_PROTOINFO], pi, pil, 1);
        if (pi[1]) {
            nl_attrs(pi[1], pil[1], tcp, tl, 1);
            if (tcp[1] && tl[1] >= 1 && tcp[1][0] < TCP_STATES) c->state = tcp[1][0];
        }
    }
    for (int dir = 0; dir < 2; ++dir) {  // CTA_COUNTERS_*: PACKETS BYTES (both directions added up)
        const uint8_t *cnt = at[CTA_COUNTERS_ORIG + dir], *ca[3];
        size_t cl[3];
        if (!cnt) continue;
        nl_attrs(cnt, al[CTA_COUNTERS_ORIG + dir], ca, cl, 2);
        if (ca[1] && cl[1] == 8) c->packets += be64(ca[1]);
        if (ca[2] && cl[2] == 8) c->bytes += be64(ca[2]);
        c->counted = true;
    }
    // the key for deleting it: the original tuple and zone attributes, copied as they came
    const uint8_t *keys[2] = {at[CTA_TUPLE_ORIG], at[CTA_ZONE]};
    size_t lens[2] = {al[CTA_TUPLE_ORIG], al[CTA_ZONE]};
    for (int i = 0; i < 2; ++i) {
        if (!keys[i]) continue;
        size_t n = 4 + lens[i], padded = (n + 3) & ~(size_t)3;
        if (c->key_len + padded > sizeof(c->key)) return false;
        memcpy(c->key + c->key_len, keys[i] - 4, n);
        memset(c->key + c->key_len + n, 0, padded - n);
        c->key_len += padded;
    }
    return true;
}

bool net_addr_in(const ObjAddr *net, int family, const uint8_t *p) {
    int version = family == 2 ? 4 : 6;
    if (net->version != version) return false;
    uint64_t hi = 0, lo = 0;
    if (version == 4) {
        lo = be32(p);
    } else {
        hi = be64(p);
        lo = be64(p + 8);
    }
    int bits = net->prefix + (version == 4 ? 96 : 0);
    uint64_t mhi = bits >= 64 ? ~0ULL : bits == 0 ? 0 : ~0ULL << (64 - bits);
    uint64_t mlo = bits <= 64 ? 0 : bits >= 128 ? ~0ULL : ~0ULL << (128 - bits);
    return ((hi ^ net->hi) & mhi) == 0 && ((lo ^ net->lo) & mlo) == 0;
}

static bool matches(const Filter *f, const Conn *c) {
    return (!f->family || f->family == c->family) && (f->proto < 0 || f->proto == c->proto) &&
           (f->state < 0 || f->state == c->state) && (f->sport < 0 || f->sport == c->orig.sport) &&
           (f->dport < 0 || f->dport == c->orig.dport) && (!f->src || net_addr_in(&f->src_net, c->family, c->orig.src)) &&
           (!f->dst || net_addr_in(&f->dst_net, c->family, c->orig.dst));
}

// ---- reading the arguments ----

enum { K_FAMILY, K_PROTO, K_SRC, K_DST, K_SPORT, K_DPORT, K_STATE, K_ALL };
// net.c registers both functions with these (net.conntrack without "all")
const char *const conntrack_params[8] = {"family", "proto", "src", "dst", "sport", "dport", "state", "all"};

void net_addr_filter(SabfState *S, const char *fname, const char *what, Value v, ObjAddr *out, int line) {
    char err[300];
    if (v.type == VAL_IP || v.type == VAL_NET) {
        *out = *AS_ADDR(v);
    } else if (v.type == VAL_STRING) {
        if (addr_from_text(AS_STRING(v)->chars, AS_STRING(v)->len, out, err, sizeof(err)) == VAL_NIL)
            sabf_raise(S, ERR_VALUE, line, "%s(): %s: %s", fname, what, err);
    } else {
        sabf_raise(S, ERR_TYPE, line, "%s(): %s takes an address or network, not %s", fname, what, value_type_to_string(v.type));
    }
}

int net_port_filter(SabfState *S, const char *fname, const char *what, Value v, int line) {
    if (!int_like(v)) sabf_raise(S, ERR_TYPE, line, "%s(): %s takes a port number, not %s", fname, what, value_type_to_string(v.type));
    if (v.as.i < 0 || v.as.i > 65535) sabf_raise(S, ERR_VALUE, line, "%s(): %s must be from 0 to 65535", fname, what);
    return (int)v.as.i;
}

// The filters in kw (nil: not given); returns how many were given
static int read_filter(SabfState *S, const char *fname, int argc, Value *kw, Filter *f, int line) {
    if (argc) sabf_raise(S, ERR_TYPE, line, "%s() takes only keyword arguments (src=..., dport=...)", fname);
    memset(f, 0, sizeof(*f));
    f->proto = f->state = f->sport = f->dport = -1;
    int given = 0;
    for (int k = K_FAMILY; k <= K_STATE; ++k) given += kw[k].type != VAL_NIL;
    Value v = kw[K_FAMILY];
    if (v.type != VAL_NIL) {
        if (v.type != VAL_STRING) sabf_raise(S, ERR_TYPE, line, "%s(): family takes \"ip\" or \"ip6\", not %s", fname, value_type_to_string(v.type));
        const char *s = AS_STRING(v)->chars;
        if (strcmp(s, "ip") != 0 && strcmp(s, "ip6") != 0) sabf_raise(S, ERR_VALUE, line, "%s(): family must be \"ip\" or \"ip6\", not \"%.40s\"", fname, s);
        f->family = s[2] ? 10 : 2;
    }
    v = kw[K_PROTO];
    if (int_like(v)) {
        if (v.as.i < 0 || v.as.i > 255) sabf_raise(S, ERR_VALUE, line, "%s(): proto must be from 0 to 255", fname);
        f->proto = (int)v.as.i;
    } else if (v.type == VAL_STRING) {
        for (int p = 0; p < 256 && f->proto < 0; ++p)
            if (ip_proto_name(p) && strcmp(ip_proto_name(p), AS_STRING(v)->chars) == 0) f->proto = p;
        if (f->proto < 0)
            sabf_raise(S, ERR_VALUE, line, "%s(): unknown proto \"%.40s\" (tcp udp icmp icmpv6 sctp udplite gre esp ah igmp, or a number)",
                       fname, AS_STRING(v)->chars);
    } else if (v.type != VAL_NIL) {
        sabf_raise(S, ERR_TYPE, line, "%s(): proto takes a name or number, not %s", fname, value_type_to_string(v.type));
    }
    if ((f->src = kw[K_SRC].type != VAL_NIL)) net_addr_filter(S, fname, "src", kw[K_SRC], &f->src_net, line);
    if ((f->dst = kw[K_DST].type != VAL_NIL)) net_addr_filter(S, fname, "dst", kw[K_DST], &f->dst_net, line);
    if (f->src && f->dst && f->src_net.version != f->dst_net.version)
        sabf_raise(S, ERR_VALUE, line, "%s(): src is IPv%d but dst is IPv%d", fname, f->src_net.version, f->dst_net.version);
    if (kw[K_SPORT].type != VAL_NIL) f->sport = net_port_filter(S, fname, "sport", kw[K_SPORT], line);
    if (kw[K_DPORT].type != VAL_NIL) f->dport = net_port_filter(S, fname, "dport", kw[K_DPORT], line);
    v = kw[K_STATE];
    if (v.type != VAL_NIL) {
        if (v.type != VAL_STRING) sabf_raise(S, ERR_TYPE, line, "%s(): state takes a TCP state name, not %s", fname, value_type_to_string(v.type));
        for (int i = 0; i < TCP_STATES && f->state < 0; ++i)
            if (strcmp(tcp_states[i], AS_STRING(v)->chars) == 0) f->state = i;
        if (f->state < 0)
            sabf_raise(S, ERR_VALUE, line, "%s(): unknown state \"%.40s\" (established syn_sent syn_recv fin_wait close_wait last_ack time_wait close "
                       "syn_sent2 none)",
                       fname, AS_STRING(v)->chars);
    }
    return given;
}

// ---- talking to the kernel ----

static void ct_fail(SabfState *S, const char *fname, int err, int line) SABF_NORETURN;
static void ct_fail(SabfState *S, const char *fname, int err, int line) {
    if (err == EPERM || err == EACCES)
        sabf_raise(S, ERR_PERMISSION, line, "%s(): %s (conntrack needs root, or CAP_NET_ADMIN)", fname, strerror(err));
    sabf_raise(S, ERR_OS, line, "%s(): %s", fname, strerror(err));
}

static int send_msg(Ct *ct, int type, int flags, int family, const uint8_t *attrs, size_t alen) {
    uint8_t msg[NL_HDR + NFGEN_HDR + 192];
    uint32_t total = (uint32_t)(NL_HDR + NFGEN_HDR + alen), seq = ++ct->seq;
    uint16_t t = (uint16_t)type, fl = (uint16_t)flags;
    memset(msg, 0, NL_HDR + NFGEN_HDR);
    memcpy(msg, &total, 4);
    memcpy(msg + 4, &t, 2);
    memcpy(msg + 6, &fl, 2);
    memcpy(msg + 8, &seq, 4);
    msg[NL_HDR] = (uint8_t)family;
    if (alen) memcpy(msg + NL_HDR + NFGEN_HDR, attrs, alen);
    struct sockaddr_storage addr;  // a sockaddr_nl for the kernel
    memset(&addr, 0, sizeof(addr));
    addr.ss_family = AF_NETLINK;
    for (;;) {
        if (sendto(ct->fd, msg, total, 0, (struct sockaddr *)&addr, 12) >= 0) return 0;
        if (errno != EINTR) return errno;
    }
}

// Reads into ct->buf, waiting at most 10s; returns the length, or -errno
static ssize_t recv_msgs(Ct *ct) {
    for (;;) {
        struct pollfd pfd = {ct->fd, POLLIN, 0};
        int r = poll(&pfd, 1, 10000);
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) return -ETIMEDOUT;
        ssize_t n = r < 0 ? -1 : recv(ct->fd, ct->buf, sizeof(ct->buf), 0);
        if (n < 0 && errno == EINTR) continue;
        return n < 0 ? -errno : n;
    }
}

static void put(SabfState *S, int slot, const char *key, int line) {  // dict[key] = top of stack, popped
    push(S, make_string(S, key, strlen(key)));
    dict_set(S, AS_DICT(S->stack[slot]), S->stack[S->sp - 1], S->stack[S->sp - 2], line);
    pop(S, 2);
}

static void put_tuple(SabfState *S, int slot, const Conn *c, const Tuple *t, int line) {
    int version = c->family == 2 ? 4 : 6;
    push(S, addr_from_bytes(S, false, version, version == 4 ? 32 : 128, t->src));
    put(S, slot, "src", line);
    push(S, addr_from_bytes(S, false, version, version == 4 ? 32 : 128, t->dst));
    put(S, slot, "dst", line);
    push(S, t->sport >= 0 ? make_int(t->sport) : make_nil());
    put(S, slot, "sport", line);
    push(S, t->dport >= 0 ? make_int(t->dport) : make_nil());
    put(S, slot, "dport", line);
}

static Value conn_dict(SabfState *S, const Conn *c, int line) {
    int base = S->sp;
    push(S, new_dict(S));
    push(S, make_string(S, c->family == 2 ? "ip" : "ip6", c->family == 2 ? 2 : 3));
    put(S, base, "family", line);
    const char *proto = c->proto >= 0 ? ip_proto_name(c->proto) : NULL;
    push(S, proto ? make_string(S, proto, strlen(proto)) : c->proto >= 0 ? make_int(c->proto) : make_nil());
    put(S, base, "proto", line);
    put_tuple(S, base, c, &c->orig, line);
    push(S, c->state >= 0 ? make_string(S, tcp_states[c->state], strlen(tcp_states[c->state])) : make_nil());
    put(S, base, "state", line);
    push(S, c->timeout >= 0 ? make_int(c->timeout) : make_nil());
    put(S, base, "timeout", line);
    push(S, make_int(c->mark));
    put(S, base, "mark", line);
    push(S, make_bool((c->status & STATUS_ASSURED) != 0));
    put(S, base, "assured", line);
    push(S, make_int(c->id));
    put(S, base, "id", line);
    push(S, new_dict(S));
    put_tuple(S, S->sp - 1, c, &c->reply, line);
    put(S, base, "reply", line);
    push(S, c->counted && c->packets <= INT64_MAX ? make_int((int64_t)c->packets) : make_nil());
    put(S, base, "packets", line);
    push(S, c->counted && c->bytes <= INT64_MAX ? make_int((int64_t)c->bytes) : make_nil());
    put(S, base, "bytes", line);
    return S->stack[--S->sp];
}

enum { DUMP_LIST, DUMP_DROPS, DUMP_COUNT };

// Dumps the table: each connection that matches f goes into the list on top of the stack (as a dict), into
// ct->drops, or is only counted in ct->ndrops
static void dump(SabfState *S, const char *fname, Ct *ct, const Filter *f, int mode, int line) {
    int err = send_msg(ct, CT_MSG(CT_GET), NL_REQUEST | NL_DUMP, f->family, NULL, 0);
    if (err) ct_fail(S, fname, err, line);
    for (;;) {
        ssize_t n = recv_msgs(ct);
        if (n < 0) ct_fail(S, fname, (int)-n, line);
        for (size_t off = 0; off + NL_HDR <= (size_t)n;) {
            const uint8_t *m = ct->buf + off;
            uint32_t mlen;
            uint16_t type;
            memcpy(&mlen, m, 4);
            memcpy(&type, m + 4, 2);
            if (mlen < NL_HDR || mlen > (size_t)n - off) break;
            off += (mlen + 3u) & ~3u;
            if (type == NL_DONE) {  // a dump that failed partway says so here
                int32_t e = 0;
                if (mlen >= NL_HDR + 4) memcpy(&e, m + NL_HDR, 4);
                if (e < 0) ct_fail(S, fname, -e, line);
                return;
            }
            if (type == NL_ERROR && mlen >= NL_HDR + 4) {
                int32_t e;
                memcpy(&e, m + NL_HDR, 4);
                if (e) ct_fail(S, fname, -e, line);
                continue;
            }
            Conn c;
            if (type != CT_MSG(CT_NEW) || mlen < NL_HDR + NFGEN_HDR || !parse_conn(m, mlen, &c) || !matches(f, &c)) continue;
            if (mode == DUMP_COUNT) {
                ct->ndrops++;
            } else if (mode == DUMP_LIST) {
                Value d = conn_dict(S, &c, line);
                push(S, d);
                list_append(S, AS_LIST(S->stack[S->sp - 2]), d);
                pop(S, 1);
            } else {
                if (ct->ndrops == ct->cap) {
                    size_t cap = ct->cap ? ct->cap * 2 : 16;
                    Conn *more = realloc(ct->drops, cap * sizeof(Conn));
                    if (!more) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
                    ct->drops = more;
                    ct->cap = cap;
                }
                ct->drops[ct->ndrops++] = c;
            }
        }
    }
}

// Deletes one connection (key: its original tuple and zone; 0: flush the table); 0 or an errno
static int delete_conn(Ct *ct, const Conn *c) {
    uint8_t attrs[sizeof(c->key) + 8];
    size_t alen = 0;
    if (c) {
        memcpy(attrs, c->key, c->key_len);
        alen = c->key_len;
        uint16_t n = 8, t = CTA_ID;
        uint8_t id[4] = {(uint8_t)(c->id >> 24), (uint8_t)(c->id >> 16), (uint8_t)(c->id >> 8), (uint8_t)c->id};
        memcpy(attrs + alen, &n, 2);
        memcpy(attrs + alen + 2, &t, 2);
        memcpy(attrs + alen + 4, id, 4);
        alen += 8;
    }
    int err = send_msg(ct, CT_MSG(CT_DELETE), NL_REQUEST | NL_ACK, c ? c->family : 0, attrs, alen);
    if (err) return err;
    for (;;) {
        ssize_t n = recv_msgs(ct);
        if (n < 0) return (int)-n;
        uint16_t type;
        uint32_t seq;
        memcpy(&type, ct->buf + 4, 2);
        memcpy(&seq, ct->buf + 8, 4);
        if (n < NL_HDR + 4 || type != NL_ERROR || seq != ct->seq) continue;
        int32_t e;
        memcpy(&e, ct->buf + NL_HDR, 4);
        return -e;
    }
}

// Runs a listing or a drop with ct allocated and the socket open, freeing both on any error
static Value run_ct(SabfState *S, const char *fname, int argc, Value *args, int line, bool drop) {
    Filter f;
    Value *kw = args + argc;
    int given = read_filter(S, fname, argc, kw, &f, line);
    bool all = false;
    if (drop) {
        if (kw[K_ALL].type != VAL_NIL && kw[K_ALL].type != VAL_BOOL) sabf_raise(S, ERR_TYPE, line, "%s(): all must be true or false", fname);
        all = kw[K_ALL].type == VAL_BOOL && kw[K_ALL].as.i;
        if (all && given) sabf_raise(S, ERR_VALUE, line, "%s(): all=true drops every connection; leave out the filters", fname);
        if (!all && !given)
            sabf_raise(S, ERR_VALUE, line, "%s(): give a filter (src=..., dport=...), or all=true to drop every connection", fname);
        audit_begin(S, fname, line);
        for (int k = K_FAMILY; k <= K_ALL; ++k) {
            if (kw[k].type == VAL_NIL) continue;
            char text[96];
            int n;
            if ((k == K_SRC || k == K_DST)) {
                const ObjAddr *a = k == K_SRC ? &f.src_net : &f.dst_net;
                char addr[64];
                addr_text(a, addr);
                n = a->prefix == (a->version == 4 ? 32 : 128) ? snprintf(text, sizeof(text), "%s=%s", conntrack_params[k], addr)
                                                               : snprintf(text, sizeof(text), "%s=%s/%d", conntrack_params[k], addr, a->prefix);
            } else if (kw[k].type == VAL_STRING) {
                n = snprintf(text, sizeof(text), "%s=%.60s", conntrack_params[k], AS_STRING(kw[k])->chars);
            } else if (kw[k].type == VAL_BOOL) {
                n = snprintf(text, sizeof(text), "%s=%s", conntrack_params[k], kw[k].as.i ? "true" : "false");
            } else {
                n = snprintf(text, sizeof(text), "%s=%lld", conntrack_params[k], (long long)kw[k].as.i);
            }
            audit_arg(S, text, (size_t)(n < (int)sizeof(text) ? n : (int)sizeof(text) - 1));
        }
    }
    guard_fw_conntrack(S, line);
    Ct *ct = malloc(sizeof(Ct));
    if (!ct) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    ct->seq = 0;
    ct->drops = NULL;
    ct->ndrops = ct->cap = 0;
    ct->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER_);
    if (ct->fd < 0) {
        int err = errno;
        free(ct);
        ct_fail(S, fname, err, line);
    }
    jmp_buf on_error, *outer = S->error_jmp;
    int sp = S->sp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = sp;
        close(ct->fd);
        free(ct->drops);
        free(ct);
        sabf_rethrow(S);
    }
    Value result;
    if (!drop) {
        push(S, new_list(S, 0));
        dump(S, fname, ct, &f, DUMP_LIST, line);
        result = S->stack[--S->sp];
    } else {
        int64_t count = 0;
        if (all) {  // how many there are, then one flush
            Filter any;
            memset(&any, 0, sizeof(any));
            any.proto = any.state = any.sport = any.dport = -1;
            dump(S, fname, ct, &any, DUMP_COUNT, line);
            count = (int64_t)ct->ndrops;
            if (!dry_run_skip(S)) {
                int err = delete_conn(ct, NULL);
                if (err) ct_fail(S, fname, err, line);
                audit_end(S, AUDIT_NO_CODE);
            }
        } else {
            dump(S, fname, ct, &f, DUMP_DROPS, line);
            count = (int64_t)ct->ndrops;
            if (!dry_run_skip(S)) {
                count = 0;
                for (size_t i = 0; i < ct->ndrops; ++i) {
                    int err = delete_conn(ct, &ct->drops[i]);
                    if (err && err != ENOENT) ct_fail(S, fname, err, line);  // ENOENT: it ended meanwhile
                    count += err == 0;
                }
                audit_end(S, AUDIT_NO_CODE);
            }
        }
        result = make_int(count);
    }
    S->error_jmp = outer;
    close(ct->fd);
    free(ct->drops);
    free(ct);
    return result;
}

// net.conntrack(family=, proto=, src=, dst=, sport=, dport=, state=): the matching connections
Value net_conntrack(SabfState *S, int argc, Value *args, int line) {
    return run_ct(S, "net.conntrack", argc, args, line, false);
}

// net.conntrack_drop(the same filters, all=false): deletes the matching connections; returns how many
Value net_conntrack_drop(SabfState *S, int argc, Value *args, int line) {
    return run_ct(S, "net.conntrack_drop", argc, args, line, true);
}
