// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Reading the kernel's network state. net.links / link / addresses / routes / route_to / neighbors ask
// rtnetlink (what `ip link`, `ip addr`, `ip route`, `ip neigh` show), and net.sockets asks sock_diag for TCP
// and UDP sockets (what `ss -tuan` shows). Results are dicts with net.ip / net.cidr values. None of this
// needs privileges, but net.sockets(processes=true) only sees other users' processes as root. In allow-list
// mode every function needs --allow-sys=net.

#define _XOPEN_SOURCE 700

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include "rtnl.h"

// From the kernel's uapi headers (linux/neighbour.h, linux/inet_diag.h), which musl builds lack
#define NTF_ROUTER_   0x80
#define TCP_STATE_BITS 0xffe  // TCP_ESTABLISHED (1) to TCP_CLOSING (11), without TCP_NEW_SYN_RECV
#define UNCONN_BIT (1u << 31)  // "unconn": a UDP socket in TCP_CLOSE (7), which for TCP is "close"

typedef struct {
    int      value;
    const char *name;
} Named;

static const Named link_types[] = {{1, "ether"},      {32, "infiniband"}, {280, "can"},     {512, "ppp"},
                                   {768, "ipip"},     {769, "tunnel6"},   {772, "loopback"}, {776, "sit"},
                                   {778, "gre"},      {801, "ieee80211"}, {823, "ip6gre"},  {65534, "none"}};
static const Named protocols[] = {{0, "unspec"}, {1, "redirect"}, {2, "kernel"},  {3, "boot"},      {4, "static"}, {8, "gated"},
                                  {9, "ra"},       {10, "mrt"},    {11, "zebra"},    {12, "bird"},  {13, "dnrouted"},
                                  {14, "xorp"},    {15, "ntk"},    {16, "dhcp"},     {18, "keepalived"},
                                  {42, "babel"},   {186, "bgp"},   {187, "isis"},    {188, "ospf"}, {189, "rip"},
                                  {192, "eigrp"}};
static const Named tables[] = {{253, "default"}, {254, "main"}, {255, "local"}};
static const Named scopes[] = {{0, "global"}, {200, "site"}, {253, "link"}, {254, "host"}, {255, "nowhere"}};
static const char *const route_types[] = {"unspec", "unicast", "local", "broadcast", "anycast", "multicast", "blackhole",
                                          "unreachable", "prohibit", "throw", "nat", "xresolve"};
static const char *const operstates[] = {"unknown", "notpresent", "down", "lowerlayerdown", "testing", "dormant", "up"};
static const char *const neigh_states[] = {"incomplete", "reachable", "stale", "delay", "probe", "failed", "noarp",
                                           "permanent"};
static const char *const addr_flags[] = {"secondary", "nodad", "optimistic", "dadfailed", "homeaddress", "deprecated",
                                         "tentative", "permanent", "managetempaddr", "noprefixroute", "mcautojoin",
                                         "stable_privacy"};
static const char *const tcp_states[] = {"", "established", "syn_sent", "syn_recv", "fin_wait1", "fin_wait2",
                                         "time_wait", "close", "close_wait", "last_ack", "listen", "closing"};
static const char *const stat_names[] = {"rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors", "tx_errors",
                                         "rx_dropped", "tx_dropped"};
#define COUNT(a) ((int)(sizeof(a) / sizeof((a)[0])))

// The arguments, checked before anything is opened
typedef struct {
    const char *fname;
    int         family;     // 0 (any), 2 or 10
    int         proto;      // net.sockets: 0 (any), 6 or 17
    int64_t     table;      // net.routes: -1 for all
    uint32_t    states;     // net.sockets: kernel state bits
    int         sport, dport;  // -1: any
    bool        src, dst, processes;
    ObjAddr     src_net, dst_net;
    const char *link;       // a link name (in a rooted string), or NULL
    int         version;    // net.route_to
    uint8_t     ip[16];
} Opts;

static const char *named(const Named *t, int n, int value) {
    for (int i = 0; i < n; ++i)
        if (t[i].value == value) return t[i].name;
    return NULL;
}

// ---- talking to the kernel ----

void nl_fail(SabfState *S, const char *fname, int err, int line) {
    if (err == NL_KEPT_CHANGING)
        sabf_raise(S, ERR_OS, line, "%s(): the kernel's table changed while it was read, %d times in a row", fname,
                   NL_DUMP_TRIES);
    if (err == EPERM || err == EACCES) sabf_raise(S, ERR_PERMISSION, line, "%s(): %s", fname, strerror(err));
    sabf_raise(S, ERR_OS, line, "%s(): %s", fname, strerror(err));
}

void *nl_grow(SabfState *S, void *p, size_t *cap, size_t n, size_t size, int line) {
    if (n < *cap) return p;
    size_t more = *cap ? *cap * 2 : 32;
    void *q = realloc(p, more * size);
    if (!q) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    *cap = more;
    return q;
}

// Appends attribute type with data[0..len) to msg at *used (msg has room)
void put_attr(uint8_t *msg, size_t *used, int type, const void *data, size_t len) {
    uint16_t n = (uint16_t)(4 + len), t = (uint16_t)type;
    memcpy(msg + *used, &n, 2);
    memcpy(msg + *used + 2, &t, 2);
    memcpy(msg + *used + 4, data, len);
    *used += (n + 3u) & ~3u;
}

void nl_append(SabfState *S, Nl *nl, const void *p, size_t len, int line) {
    size_t padded = (len + 3u) & ~(size_t)3;
    while (nl->dcap - nl->dlen < padded) {
        size_t more = nl->dcap ? nl->dcap * 2 : 4096;
        uint8_t *q = realloc(nl->data, more);
        if (!q) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
        nl->data = q;
        nl->dcap = more;
    }
    memcpy(nl->data + nl->dlen, p, len);
    memset(nl->data + nl->dlen + len, 0, padded - len);
    nl->dlen += padded;
}

int nl_send(Nl *nl, int type, int flags, const uint8_t *body, size_t blen) {
    uint8_t hdr[NL_HDR];
    uint32_t total = (uint32_t)(NL_HDR + blen), seq = ++nl->seq;
    uint16_t t = (uint16_t)type, fl = (uint16_t)flags;
    memset(hdr, 0, NL_HDR);
    memcpy(hdr, &total, 4);
    memcpy(hdr + 4, &t, 2);
    memcpy(hdr + 6, &fl, 2);
    memcpy(hdr + 8, &seq, 4);
    struct sockaddr_storage addr;  // a sockaddr_nl for the kernel
    memset(&addr, 0, sizeof(addr));
    addr.ss_family = AF_NETLINK;
    struct iovec iov[2] = {{hdr, NL_HDR}, {(void *)body, blen}};
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_name = &addr;
    mh.msg_namelen = 12;
    mh.msg_iov = iov;
    mh.msg_iovlen = blen ? 2 : 1;
    for (;;) {
        if (sendmsg(nl->fd, &mh, 0) >= 0) return 0;
        if (errno != EINTR) return errno;
    }
}

// Reads into nl->buf, waiting at most 10s; returns the length, or -errno
static ssize_t nl_recv(Nl *nl) {
    for (;;) {
        struct pollfd pfd = {nl->fd, POLLIN, 0};
        int r = poll(&pfd, 1, 10000);
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) return -ETIMEDOUT;
        ssize_t n = r < 0 ? -1 : recv(nl->fd, nl->buf, sizeof(nl->buf), 0);
        if (n < 0 && errno == EINTR) continue;
        return n < 0 ? -errno : n;
    }
}

// A dump the kernel marks as interrupted (the table changed while it was read) is read again, so its
// messages are collected first and go to fn only once a whole dump came in unmarked
static int read_dump(Nl *nl, int type, int flags, const uint8_t *body, size_t blen, int want) {
    for (int tries = 0; tries < NL_DUMP_TRIES; ++tries) {
        int err = nl_send(nl, type, NL_REQUEST | flags, body, blen);
        if (err) return err;
        uint32_t seq = nl->seq;
        bool interrupted = false, done = false;
        nl->dumplen = 0;
        while (!done) {
            ssize_t n = nl_recv(nl);
            if (n < 0) return (int)-n;
            for (size_t off = 0; off + NL_HDR <= (size_t)n && !done;) {
                const uint8_t *m = nl->buf + off;
                uint32_t mlen = u32_at(m), mseq = u32_at(m + 8);
                uint16_t mtype, mflags;
                memcpy(&mtype, m + 4, 2);
                memcpy(&mflags, m + 6, 2);
                if (mlen < NL_HDR || mlen > (size_t)n - off) break;
                off += (mlen + 3u) & ~3u;
                if (mseq != seq) continue;
                if (mflags & NL_DUMP_INTR) interrupted = true;
                if (mtype == NL_DONE || mtype == NL_ERROR) {  // a dump that failed partway says so in DONE
                    int32_t e = 0;
                    if (mlen >= NL_HDR + 4) memcpy(&e, m + NL_HDR, 4);
                    if (e < 0) return -e;
                    done = mtype == NL_DONE;
                } else if (mtype == want) {
                    if (nl->dumpcap - nl->dumplen < mlen) {
                        size_t cap = nl->dumpcap ? nl->dumpcap : RECV_BUFFER;
                        while (cap - nl->dumplen < mlen) cap *= 2;
                        uint8_t *p = realloc(nl->dump, cap);
                        if (!p) return NL_NO_MEMORY;  // not the kernel's ENOMEM (an OSError)
                        nl->dump = p;
                        nl->dumpcap = cap;
                    }
                    memcpy(nl->dump + nl->dumplen, m, mlen);
                    nl->dumplen += (mlen + 3u) & ~3u;
                }
            }
        }
        if (!interrupted) return 0;
    }
    return NL_KEPT_CHANGING;
}

int nl_request(SabfState *S, Nl *nl, void *ctx, int type, int flags, const uint8_t *body, size_t blen, int want,
               OnMsg fn, int line) {
    if ((flags & NL_DUMP) == NL_DUMP) {
        int err = read_dump(nl, type, flags, body, blen, want);
        if (err == NL_NO_MEMORY) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
        if (err) return err;
        for (size_t off = 0; off < nl->dumplen;) {  // (no fn makes a request of its own)
            const uint8_t *m = nl->dump + off;
            uint32_t mlen = u32_at(m);
            off += (mlen + 3u) & ~3u;
            if (fn) fn(S, nl, ctx, m + NL_HDR, mlen - NL_HDR, line);
        }
        return 0;
    }
    int err = nl_send(nl, type, NL_REQUEST | flags, body, blen);
    if (err) return err;
    uint32_t seq = nl->seq;
    for (;;) {
        ssize_t n = nl_recv(nl);
        if (n < 0) return (int)-n;
        for (size_t off = 0; off + NL_HDR <= (size_t)n;) {
            const uint8_t *m = nl->buf + off;
            uint32_t mlen = u32_at(m), mseq = u32_at(m + 8);
            uint16_t mtype;
            memcpy(&mtype, m + 4, 2);
            if (mlen < NL_HDR || mlen > (size_t)n - off) break;
            off += (mlen + 3u) & ~3u;
            if (mseq != seq) continue;
            if (mtype == NL_ERROR && mlen >= NL_HDR + 4) {
                int32_t e;
                memcpy(&e, m + NL_HDR, 4);
                return e ? -e : 0;  // an error, or the ack
            }
            if (mtype != want) continue;
            if (fn) fn(S, nl, ctx, m + NL_HDR, mlen - NL_HDR, line);
            return 0;
        }
    }
}

// ---- building dicts ----

static void put(SabfState *S, int slot, const char *key, int line) {  // dict[key] = top of stack, popped
    push(S, make_string(S, key, strlen(key)));
    dict_set(S, AS_DICT(S->stack[slot]), S->stack[S->sp - 1], S->stack[S->sp - 2], line);
    pop(S, 2);
}

static void put_int(SabfState *S, int slot, const char *key, int64_t v, int line) {
    push(S, make_int(v));
    put(S, slot, key, line);
}

static void put_text(SabfState *S, int slot, const char *key, const char *text, int line) {  // NULL: nil
    push(S, text ? make_string(S, text, strlen(text)) : make_nil());
    put(S, slot, key, line);
}

static void put_named(SabfState *S, int slot, const char *key, const char *name, int64_t value, int line) {
    push(S, name ? make_string(S, name, strlen(name)) : make_int(value));
    put(S, slot, key, line);
}

static void put_addr(SabfState *S, int slot, const char *key, int family, const uint8_t *p, size_t len, int line) {
    size_t n = family == 2 ? 4 : 16;
    push(S, p && len >= n ? addr_from_bytes(S, false, family == 2 ? 4 : 6, 0, p) : make_nil());
    put(S, slot, key, line);
}

// The network family/prefix around p (host bits cleared)
static void put_net(SabfState *S, int slot, const char *key, int family, const uint8_t *p, size_t len, int prefix,
                    int line) {
    uint8_t bytes[16] = {0};
    int n = family == 2 ? 4 : 16;
    if (prefix > n * 8) prefix = n * 8;
    if (p && len >= (size_t)n) memcpy(bytes, p, (size_t)n);
    for (int bit = prefix; bit < n * 8; ++bit) bytes[bit / 8] &= (uint8_t) ~(0x80 >> (bit % 8));
    push(S, addr_from_bytes(S, true, family == 2 ? 4 : 6, prefix, bytes));
    put(S, slot, key, line);
}

static void append_top(SabfState *S, int list_slot) {  // list.append(top of stack), popped
    list_append(S, AS_LIST(S->stack[list_slot]), S->stack[S->sp - 1]);
    pop(S, 1);
}

const char *link_name(const Nl *nl, int index) {
    for (size_t i = 0; i < nl->nlinks; ++i)
        if (nl->links[i].index == index) return nl->links[i].name;
    return NULL;
}

const Link *find_link(const Nl *nl, const char *name) {
    for (size_t i = 0; i < nl->nlinks; ++i)
        if (strcmp(nl->links[i].name, name) == 0) return &nl->links[i];
    return NULL;
}

static void put_link(SabfState *S, int slot, const Nl *nl, int index, int line) {
    put_text(S, slot, "link", index ? link_name(nl, index) : NULL, line);
}

static void put_family(SabfState *S, int slot, int family, int line) {
    put_text(S, slot, "family", family == 2 ? "ip" : "ip6", line);
}

// ---- links ----

static void on_link(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    (void)ctx;
    if (len < 16) return;
    nl->links = nl_grow(S, nl->links, &nl->lcap, nl->nlinks, sizeof(Link), line);
    Link *l = &nl->links[nl->nlinks];
    memset(l, 0, sizeof(*l));
    uint16_t type;
    memcpy(&type, m + 2, 2);
    l->type = type;
    l->index = (int)u32_at(m + 4);
    l->flags = u32_at(m + 8);
    l->operstate = -1;
    l->vlan_id = l->vlan_proto = l->mode = l->miimon = l->stp = -1;
    const uint8_t *at[IFLA_MAX_ + 1];
    size_t al[IFLA_MAX_ + 1];
    nl_attrs(m + 16, len - 16, at, al, IFLA_MAX_);
    if (!at[IFLA_IFNAME]) return;
    size_t n = strnlen((const char *)at[IFLA_IFNAME], al[IFLA_IFNAME]);
    if (n >= sizeof(l->name)) n = sizeof(l->name) - 1;
    memcpy(l->name, at[IFLA_IFNAME], n);
    if (at[IFLA_ADDRESS] && al[IFLA_ADDRESS] <= sizeof(l->mac)) {
        l->mac_len = al[IFLA_ADDRESS];
        memcpy(l->mac, at[IFLA_ADDRESS], l->mac_len);
    }
    if (at[IFLA_MTU] && al[IFLA_MTU] >= 4) l->mtu = u32_at(at[IFLA_MTU]);
    if (at[IFLA_MASTER] && al[IFLA_MASTER] >= 4) l->master = (int)u32_at(at[IFLA_MASTER]);
    if (at[IFLA_OPERSTATE] && al[IFLA_OPERSTATE] >= 1) l->operstate = at[IFLA_OPERSTATE][0];
    if (at[IFLA_LINK] && al[IFLA_LINK] >= 4 && !at[IFLA_LINK_NETNSID]) l->parent = (int)u32_at(at[IFLA_LINK]);
    if (at[IFLA_LINKINFO]) {  // IFLA_INFO_KIND: "veth", "bridge", "vlan", ...
        const uint8_t *info[IFLA_INFO_DATA + 1];
        size_t il[IFLA_INFO_DATA + 1];
        nl_attrs(at[IFLA_LINKINFO], al[IFLA_LINKINFO], info, il, IFLA_INFO_DATA);
        if (info[IFLA_INFO_KIND]) {
            n = strnlen((const char *)info[IFLA_INFO_KIND], il[IFLA_INFO_KIND]);
            if (n >= sizeof(l->kind)) n = sizeof(l->kind) - 1;
            memcpy(l->kind, info[IFLA_INFO_KIND], n);
        }
        const uint8_t *d[LINK_DATA_MAX_ + 1];
        size_t dl[LINK_DATA_MAX_ + 1];
        nl_attrs(info[IFLA_INFO_DATA], info[IFLA_INFO_DATA] ? il[IFLA_INFO_DATA] : 0, d, dl, LINK_DATA_MAX_);
        if (strcmp(l->kind, "vlan") == 0) {
            uint16_t v;
            if (d[IFLA_VLAN_ID] && dl[IFLA_VLAN_ID] >= 2) {
                memcpy(&v, d[IFLA_VLAN_ID], 2);
                l->vlan_id = v;
            }
            if (d[IFLA_VLAN_PROTOCOL] && dl[IFLA_VLAN_PROTOCOL] >= 2)  // big-endian
                l->vlan_proto = d[IFLA_VLAN_PROTOCOL][0] << 8 | d[IFLA_VLAN_PROTOCOL][1];
        } else if (strcmp(l->kind, "macvlan") == 0) {
            if (d[IFLA_MACVLAN_MODE] && dl[IFLA_MACVLAN_MODE] >= 4) l->mode = (int)u32_at(d[IFLA_MACVLAN_MODE]);
        } else if (strcmp(l->kind, "bond") == 0) {
            if (d[IFLA_BOND_MODE] && dl[IFLA_BOND_MODE] >= 1) l->mode = d[IFLA_BOND_MODE][0];
            if (d[IFLA_BOND_MIIMON] && dl[IFLA_BOND_MIIMON] >= 4) l->miimon = (int)u32_at(d[IFLA_BOND_MIIMON]);
        } else if (strcmp(l->kind, "bridge") == 0) {
            if (d[IFLA_BR_STP_STATE] && dl[IFLA_BR_STP_STATE] >= 4) l->stp = u32_at(d[IFLA_BR_STP_STATE]) != 0;
        }
    }
    if (at[IFLA_STATS64] && al[IFLA_STATS64] >= sizeof(l->stats)) {
        memcpy(l->stats, at[IFLA_STATS64], sizeof(l->stats));
        l->has_stats = true;
    }
    nl->nlinks++;
}

void load_links(SabfState *S, Nl *nl, const char *fname, int line) {
    uint8_t ifi[16] = {0};
    nl->nlinks = 0;
    int err = nl_request(S, nl, NULL, RTM_GETLINK, NL_DUMP, ifi, sizeof(ifi), RTM_NEWLINK, on_link, line);
    if (err) nl_fail(S, fname, err, line);
}

// The index of the link named by o->link (0 without one); a ValueError if there is none
static int link_index(SabfState *S, const Nl *nl, const Opts *o, int line) {
    if (!o->link) return 0;
    for (size_t i = 0; i < nl->nlinks; ++i)
        if (strcmp(nl->links[i].name, o->link) == 0) return nl->links[i].index;
    sabf_raise(S, ERR_VALUE, line, "%s(): no link named \"%.40s\"", o->fname, o->link);
}

static Value link_dict(SabfState *S, const Nl *nl, const Link *l, int line) {
    int d = S->sp;
    push(S, new_dict(S));
    put_int(S, d, "index", l->index, line);
    put_text(S, d, "name", l->name, line);
    put_text(S, d, "kind", l->kind[0] ? l->kind : NULL, line);
    put_named(S, d, "type", named(link_types, COUNT(link_types), l->type), l->type, line);
    char mac[sizeof(l->mac) * 3];
    for (size_t i = 0; i < l->mac_len; ++i) snprintf(mac + i * 3, 4, i + 1 < l->mac_len ? "%02x:" : "%02x", l->mac[i]);
    put_text(S, d, "mac", l->mac_len ? mac : NULL, line);
    put_int(S, d, "mtu", l->mtu, line);
    push(S, make_bool((l->flags & IFF_UP_) != 0));
    put(S, d, "up", line);
    push(S, make_bool((l->flags & IFF_LOWER_UP_) != 0));
    put(S, d, "carrier", line);
    put_named(S, d, "state", l->operstate >= 0 && l->operstate < COUNT(operstates) ? operstates[l->operstate] : NULL,
              l->operstate, line);
    put_text(S, d, "master", l->master ? link_name(nl, l->master) : NULL, line);
    if (l->has_stats) {
        int s = S->sp;
        push(S, new_dict(S));
        for (int i = 0; i < COUNT(stat_names); ++i)
            put_int(S, s, stat_names[i], l->stats[i] <= INT64_MAX ? (int64_t)l->stats[i] : INT64_MAX, line);
    } else {
        push(S, make_nil());
    }
    put(S, d, "stats", line);
    return S->stack[--S->sp];
}

static Value body_links(SabfState *S, Nl *nl, const Opts *o, int line) {
    load_links(S, nl, o->fname, line);
    if (o->link) {  // net.link(name)
        for (size_t i = 0; i < nl->nlinks; ++i)
            if (strcmp(nl->links[i].name, o->link) == 0) return link_dict(S, nl, &nl->links[i], line);
        return make_nil();
    }
    int list = S->sp;
    push(S, new_list(S, 0));
    for (size_t i = 0; i < nl->nlinks; ++i) {
        push(S, link_dict(S, nl, &nl->links[i], line));
        append_top(S, list);
    }
    return S->stack[--S->sp];
}

// ---- addresses ----

static void on_addr(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    const Opts *o = ctx;
    if (len < 8) return;
    int family = m[0], prefix = m[1], scope = m[3], index = (int)u32_at(m + 4);
    uint32_t flags = m[2];
    if ((family != 2 && family != 10) || (o->family && family != o->family)) return;
    if (o->link && index != link_index(S, nl, o, line)) return;
    const uint8_t *at[IFA_MAX_ + 1];
    size_t al[IFA_MAX_ + 1];
    nl_attrs(m + 8, len - 8, at, al, IFA_MAX_);
    const uint8_t *local = at[IFA_LOCAL] ? at[IFA_LOCAL] : at[IFA_ADDRESS];
    size_t local_len = at[IFA_LOCAL] ? al[IFA_LOCAL] : al[IFA_ADDRESS], n = family == 2 ? 4 : 16;
    if (!local || local_len < n) return;
    bool peer = at[IFA_LOCAL] && at[IFA_ADDRESS] && al[IFA_ADDRESS] >= n && memcmp(at[IFA_LOCAL], at[IFA_ADDRESS], n) != 0;
    if (at[IFA_FLAGS] && al[IFA_FLAGS] >= 4) flags = u32_at(at[IFA_FLAGS]);
    int d = S->sp;
    push(S, new_dict(S));
    put_link(S, d, nl, index, line);
    put_family(S, d, family, line);
    put_addr(S, d, "ip", family, local, local_len, line);
    put_int(S, d, "prefix", prefix, line);
    put_net(S, d, "network", family, peer ? at[IFA_ADDRESS] : local, n, prefix, line);
    put_named(S, d, "scope", named(scopes, COUNT(scopes), scope), scope, line);
    put_addr(S, d, "broadcast", family, at[IFA_BROADCAST], al[IFA_BROADCAST], line);
    put_addr(S, d, "peer", family, peer ? at[IFA_ADDRESS] : NULL, n, line);
    int fl = S->sp;
    push(S, new_list(S, 0));
    for (int bit = 0; bit < COUNT(addr_flags); ++bit) {
        if (!(flags & (1u << bit))) continue;
        const char *name = bit == 0 && family == 10 ? "temporary" : addr_flags[bit];
        push(S, make_string(S, name, strlen(name)));
        append_top(S, fl);
    }
    put(S, d, "flags", line);
    // IFA_CACHEINFO: preferred and valid lifetimes in seconds, 0xffffffff for forever
    uint32_t preferred = UINT32_MAX, valid = UINT32_MAX;
    if (at[IFA_CACHEINFO] && al[IFA_CACHEINFO] >= 8) {
        preferred = u32_at(at[IFA_CACHEINFO]);
        valid = u32_at(at[IFA_CACHEINFO] + 4);
    }
    push(S, valid == UINT32_MAX ? make_nil() : make_int(valid));
    put(S, d, "valid", line);
    push(S, preferred == UINT32_MAX ? make_nil() : make_int(preferred));
    put(S, d, "preferred", line);
    append_top(S, d - 1);
}

static Value body_addresses(SabfState *S, Nl *nl, const Opts *o, int line) {
    load_links(S, nl, o->fname, line);
    link_index(S, nl, o, line);  // a link that isn't there is an error even with no addresses
    push(S, new_list(S, 0));
    uint8_t ifa[8] = {(uint8_t)o->family};
    int err = nl_request(S, nl, (void *)o, RTM_GETADDR, NL_DUMP, ifa, sizeof(ifa), RTM_NEWADDR, on_addr, line);
    if (err) nl_fail(S, o->fname, err, line);
    return S->stack[--S->sp];
}

// ---- routes ----

// The gateway of a route or nexthop: RTA_GATEWAY, or RTA_VIA (an IPv4 route through an IPv6 address)
static void put_gateway(SabfState *S, int slot, int family, const uint8_t *gw, size_t gw_len, const uint8_t *via,
                        size_t via_len, int line) {
    if (!gw && via && via_len >= 2 + 16) {
        uint16_t vf;
        memcpy(&vf, via, 2);
        if (vf == 10) {
            put_addr(S, slot, "gateway", 10, via + 2, via_len - 2, line);
            return;
        }
        if (vf == 2 && via_len >= 2 + 4) {
            put_addr(S, slot, "gateway", 2, via + 2, via_len - 2, line);
            return;
        }
    }
    put_addr(S, slot, "gateway", family, gw, gw_len, line);
}

// One route as a dict on the stack; to: from net.route_to (dst is the address asked about)
static void route_dict(SabfState *S, const Nl *nl, const uint8_t *m, size_t len, bool to, int line) {
    int family = m[0], dst_len = m[1], protocol = m[5], scope = m[6], type = m[7];
    int64_t table = m[4];
    const uint8_t *at[RTA_MAX_ + 1];
    size_t al[RTA_MAX_ + 1];
    nl_attrs(m + 12, len - 12, at, al, RTA_MAX_);
    if (at[RTA_TABLE] && al[RTA_TABLE] >= 4) table = u32_at(at[RTA_TABLE]);
    int d = S->sp;
    push(S, new_dict(S));
    if (to) put_addr(S, d, "dst", family, at[RTA_DST], al[RTA_DST], line);
    else put_net(S, d, "dst", family, at[RTA_DST], al[RTA_DST], dst_len, line);
    put_gateway(S, d, family, at[RTA_GATEWAY], al[RTA_GATEWAY], at[RTA_VIA], al[RTA_VIA], line);
    put_link(S, d, nl, at[RTA_OIF] && al[RTA_OIF] >= 4 ? (int)u32_at(at[RTA_OIF]) : 0, line);
    put_addr(S, d, "src", family, at[RTA_PREFSRC], al[RTA_PREFSRC], line);
    put_int(S, d, "metric", at[RTA_PRIORITY] && al[RTA_PRIORITY] >= 4 ? u32_at(at[RTA_PRIORITY]) : 0, line);
    put_named(S, d, "table", named(tables, COUNT(tables), (int)table), table, line);
    put_named(S, d, "protocol", named(protocols, COUNT(protocols), protocol), protocol, line);
    put_named(S, d, "scope", named(scopes, COUNT(scopes), scope), scope, line);
    put_named(S, d, "type", type < COUNT(route_types) ? route_types[type] : NULL, type, line);
    if (at[RTA_MULTIPATH]) {  // rtnexthop {len u16, flags u8, hops u8, ifindex int} + attributes
        int list = S->sp;
        push(S, new_list(S, 0));
        const uint8_t *p = at[RTA_MULTIPATH];
        for (size_t off = 0; off + 8 <= al[RTA_MULTIPATH];) {
            uint16_t n;
            memcpy(&n, p + off, 2);
            if (n < 8 || off + n > al[RTA_MULTIPATH]) break;
            const uint8_t *nh[RTA_MAX_ + 1];
            size_t nl_len[RTA_MAX_ + 1];
            nl_attrs(p + off + 8, n - 8u, nh, nl_len, RTA_MAX_);
            int h = S->sp;
            push(S, new_dict(S));
            put_gateway(S, h, family, nh[RTA_GATEWAY], nl_len[RTA_GATEWAY], nh[RTA_VIA], nl_len[RTA_VIA], line);
            put_link(S, h, nl, (int)u32_at(p + off + 4), line);
            put_int(S, h, "weight", p[off + 3] + 1, line);
            append_top(S, list);
            off += (n + 3u) & ~3u;
        }
    } else {
        push(S, make_nil());
    }
    put(S, d, "nexthops", line);
}

static void on_route(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    const Opts *o = ctx;
    if (len < 12) return;
    int family = m[0];
    if ((family != 2 && family != 10) || (o->family && family != o->family)) return;
    if (u32_at(m + 8) & RTM_F_CLONED_) return;  // cached routes, which `ip route` doesn't show either
    if (o->table >= 0) {
        int64_t table = m[4];
        const uint8_t *at[RTA_MAX_ + 1];
        size_t al[RTA_MAX_ + 1];
        nl_attrs(m + 12, len - 12, at, al, RTA_MAX_);
        if (at[RTA_TABLE] && al[RTA_TABLE] >= 4) table = u32_at(at[RTA_TABLE]);
        if (table != o->table) return;
    }
    int list = S->sp - 1;
    route_dict(S, nl, m, len, false, line);
    append_top(S, list);
}

static Value body_routes(SabfState *S, Nl *nl, const Opts *o, int line) {
    load_links(S, nl, o->fname, line);
    push(S, new_list(S, 0));
    uint8_t rtm[12] = {(uint8_t)o->family};
    int err = nl_request(S, nl, (void *)o, RTM_GETROUTE, NL_DUMP, rtm, sizeof(rtm), RTM_NEWROUTE, on_route, line);
    if (err) nl_fail(S, o->fname, err, line);
    return S->stack[--S->sp];
}

static void on_route_to(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    (void)ctx;
    if (len >= 12) route_dict(S, nl, m, len, true, line);
}

static Value body_route_to(SabfState *S, Nl *nl, const Opts *o, int line) {
    load_links(S, nl, o->fname, line);
    uint8_t req[12 + 4 + 16] = {0};
    size_t used = 12;
    req[0] = o->version == 4 ? 2 : 10;
    req[1] = o->version == 4 ? 32 : 128;
    put_attr(req, &used, RTA_DST, o->ip, o->version == 4 ? 4 : 16);
    int sp = S->sp;
    int err = nl_request(S, nl, (void *)o, RTM_GETROUTE, 0, req, used, RTM_NEWROUTE, on_route_to, line);
    // no route, or one that refuses: unreachable / prohibit / blackhole
    if (err == ENETUNREACH || err == EHOSTUNREACH || err == EACCES || err == EINVAL) return make_nil();
    if (err) nl_fail(S, o->fname, err, line);
    return S->sp > sp ? S->stack[--S->sp] : make_nil();
}

// ---- neighbors ----

static void on_neigh(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    const Opts *o = ctx;
    if (len < 12) return;
    int family = m[0], index = (int)u32_at(m + 4), flags = m[10];
    uint16_t state;
    memcpy(&state, m + 8, 2);
    if ((family != 2 && family != 10) || (o->family && family != o->family)) return;
    if (state == 0 || (state & NUD_NOARP_)) return;  // as `ip neigh` shows them
    if (o->link && index != link_index(S, nl, o, line)) return;
    const uint8_t *at[NDA_MAX_ + 1];
    size_t al[NDA_MAX_ + 1];
    nl_attrs(m + 12, len - 12, at, al, NDA_MAX_);
    if (!at[NDA_DST]) return;
    int d = S->sp;
    push(S, new_dict(S));
    put_link(S, d, nl, index, line);
    put_family(S, d, family, line);
    put_addr(S, d, "ip", family, at[NDA_DST], al[NDA_DST], line);
    char mac[32 * 3];
    size_t n = at[NDA_LLADDR] && al[NDA_LLADDR] <= 32 ? al[NDA_LLADDR] : 0;
    for (size_t i = 0; i < n; ++i) snprintf(mac + i * 3, 4, i + 1 < n ? "%02x:" : "%02x", at[NDA_LLADDR][i]);
    put_text(S, d, "mac", n ? mac : NULL, line);
    int bit = 0;
    while (bit < 7 && !(state & (1u << bit))) bit++;
    put_text(S, d, "state", neigh_states[bit], line);
    push(S, make_bool((flags & NTF_ROUTER_) != 0));
    put(S, d, "router", line);
    append_top(S, d - 1);
}

static Value body_neighbors(SabfState *S, Nl *nl, const Opts *o, int line) {
    load_links(S, nl, o->fname, line);
    link_index(S, nl, o, line);
    push(S, new_list(S, 0));
    uint8_t ndm[12] = {(uint8_t)o->family};
    int err = nl_request(S, nl, (void *)o, RTM_GETNEIGH, NL_DUMP, ndm, sizeof(ndm), RTM_NEWNEIGH, on_neigh, line);
    if (err) nl_fail(S, o->fname, err, line);
    return S->stack[--S->sp];
}

// ---- sockets ----

static int owner_cmp(const void *a, const void *b) {
    const Owner *x = a, *y = b;
    if (x->inode != y->inode) return x->inode < y->inode ? -1 : 1;
    return (x->pid > y->pid) - (x->pid < y->pid);
}

// Every process's open sockets from /proc/PID/fd, sorted by inode (then pid). What we can't read is skipped.
static void scan_owners(SabfState *S, Nl *nl, int line) {
    DIR *proc = opendir("/proc");
    if (!proc) return;
    struct dirent *e;
    while ((e = readdir(proc))) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9' || strspn(e->d_name, "0123456789") != strlen(e->d_name)) continue;
        char path[64];
        snprintf(path, sizeof(path), "/proc/%.20s/fd", e->d_name);
        DIR *fds = opendir(path);
        if (!fds) continue;
        int pid = atoi(e->d_name);
        struct dirent *f;
        while ((f = readdir(fds))) {
            char target[64];
            if (f->d_name[0] == '.') continue;
            ssize_t n = readlinkat(dirfd(fds), f->d_name, target, sizeof(target) - 1);
            if (n < 10 || memcmp(target, "socket:[", 8) != 0) continue;
            target[n] = '\0';
            if (nl->nowners == nl->ocap) {
                size_t cap = nl->ocap ? nl->ocap * 2 : 256;
                Owner *more = realloc(nl->owners, cap * sizeof(Owner));
                if (!more) {
                    closedir(fds);
                    closedir(proc);
                    sabf_raise(S, ERR_MEMORY, line, "Out of memory");
                }
                nl->owners = more;
                nl->ocap = cap;
            }
            nl->owners[nl->nowners].inode = (uint32_t)strtoul(target + 8, NULL, 10);
            nl->owners[nl->nowners++].pid = pid;
        }
        closedir(fds);
    }
    closedir(proc);
    if (nl->nowners) qsort(nl->owners, nl->nowners, sizeof(Owner), owner_cmp);
}

// The lowest pid holding the socket, or 0
static int owner_of(const Nl *nl, uint32_t inode) {
    size_t lo = 0, hi = nl->nowners;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (nl->owners[mid].inode < inode) lo = mid + 1;
        else hi = mid;
    }
    return lo < nl->nowners && nl->owners[lo].inode == inode ? nl->owners[lo].pid : 0;
}

static void put_process(SabfState *S, int slot, int pid, int line) {
    char path[64], comm[64];
    ssize_t n = -1;
    if (pid) {
        snprintf(path, sizeof(path), "/proc/%d/comm", pid);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            n = read(fd, comm, sizeof(comm) - 1);
            close(fd);
        }
    }
    while (n > 0 && comm[n - 1] == '\n') n--;
    push(S, pid ? make_int(pid) : make_nil());
    put(S, slot, "pid", line);
    push(S, n > 0 ? make_string(S, comm, (size_t)n) : make_nil());
    put(S, slot, "process", line);
}

// inet_diag_msg: family state timer retrans, sockid {sport dport (big-endian) src[16] dst[16] if cookie[8]},
// expires rqueue wqueue uid inode
static void on_socket(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    const Opts *o = ctx;
    if (len < 72) return;
    int family = m[0], state = m[1];
    int sport = m[4] << 8 | m[5], dport = m[6] << 8 | m[7];
    const uint8_t *src = m + 8, *dst = m + 24;
    if (o->sport >= 0 && sport != o->sport) return;
    if (o->dport >= 0 && dport != o->dport) return;
    if (o->src && !net_addr_in(&o->src_net, family, src)) return;
    if (o->dst && !net_addr_in(&o->dst_net, family, dst)) return;
    int proto = o->proto;  // set for each dump
    int d = S->sp;
    push(S, new_dict(S));
    put_family(S, d, family, line);
    put_text(S, d, "proto", proto == 6 ? "tcp" : "udp", line);
    const char *name = proto == 17 && state == 7 ? "unconn" : state < COUNT(tcp_states) ? tcp_states[state] : NULL;
    put_named(S, d, "state", name, state, line);
    put_addr(S, d, "src", family, src, 16, line);
    put_int(S, d, "sport", sport, line);
    put_addr(S, d, "dst", family, dst, 16, line);
    put_int(S, d, "dport", dport, line);
    put_int(S, d, "recv_q", u32_at(m + 56), line);
    put_int(S, d, "send_q", u32_at(m + 60), line);
    put_int(S, d, "uid", u32_at(m + 64), line);
    put_int(S, d, "inode", u32_at(m + 68), line);
    if (o->processes) put_process(S, d, owner_of(nl, u32_at(m + 68)), line);
    append_top(S, d - 1);
}

static Value body_sockets(SabfState *S, Nl *nl, const Opts *o, int line) {
    if (o->processes) scan_owners(S, nl, line);
    push(S, new_list(S, 0));
    static const int protos[] = {6, 17}, families[] = {2, 10};
    for (int p = 0; p < 2; ++p) {
        if (o->proto && o->proto != protos[p]) continue;
        for (int f = 0; f < 2; ++f) {
            if (o->family && o->family != families[f]) continue;
            // inet_diag_req_v2: family protocol ext pad states, then a sockid of zeros
            uint8_t req[56] = {(uint8_t)families[f], (uint8_t)protos[p]};
            uint32_t states = o->states & TCP_STATE_BITS;  // state 7 is "close" for TCP, "unconn" for UDP
            if (protos[p] == 17) states = (states & ~(1u << 7)) | (o->states & UNCONN_BIT ? 1u << 7 : 0);
            if (!states) continue;
            memcpy(req + 4, &states, 4);
            Opts each = *o;
            each.proto = protos[p];
            int err = nl_request(S, nl, &each, SOCK_DIAG_BY_FAMILY, NL_DUMP, req, sizeof(req), SOCK_DIAG_BY_FAMILY,
                                 on_socket, line);
            if (err == ENOENT && protos[p] == 17) continue;  // no udp_diag module
            if (err) nl_fail(S, o->fname, err, line);
        }
    }
    return S->stack[--S->sp];
}

// ---- the functions ----

// Runs body with a netlink socket open, closing it and freeing nl on any error
Value nl_with(SabfState *S, const char *fname, int proto, NlBody body, void *ctx, int line) {
    Nl *nl = malloc(sizeof(Nl));
    if (!nl) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    nl->seq = 0;
    nl->links = NULL;
    nl->owners = NULL;
    nl->data = NULL;
    nl->dump = NULL;
    nl->nlinks = nl->lcap = nl->nowners = nl->ocap = nl->dlen = nl->dcap = nl->dumplen = nl->dumpcap = 0;
    nl->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, proto);
    if (nl->fd < 0) {
        int err = errno;
        free(nl);
        nl_fail(S, fname, err, line);
    }
    jmp_buf on_error, *outer = S->error_jmp;
    int sp = S->sp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = sp;
        close(nl->fd);
        free(nl->links);
        free(nl->owners);
        free(nl->data);
        free(nl->dump);
        free(nl);
        sabf_rethrow(S);
    }
    Value result = body(S, nl, ctx, line);
    S->error_jmp = outer;
    close(nl->fd);
    free(nl->links);
    free(nl->owners);
    free(nl->data);
    free(nl->dump);
    free(nl);
    return result;
}

typedef Value (*Body)(SabfState *S, Nl *nl, const Opts *o, int line);
typedef struct {
    Body        body;
    const Opts *o;
} Call;

static Value call_body(SabfState *S, Nl *nl, void *ctx, int line) {
    Call *c = ctx;
    return c->body(S, nl, c->o, line);
}

// Runs body with a socket of protocol proto (NETLINK_ROUTE_ or NETLINK_SOCK_DIAG_)
static Value with_nl(SabfState *S, const Opts *o, int proto, Body body, int line) {
    guard_sys(S, "net", "read network state", line);
    Call c = {body, o};
    return nl_with(S, o->fname, proto, call_body, &c, line);
}

static Value arg(int argc, Value *args, int k) {
    return k < argc ? args[k] : make_nil();
}

static void init_opts(Opts *o, const char *fname) {
    memset(o, 0, sizeof(*o));
    o->fname = fname;
    o->table = 254;
    o->sport = o->dport = -1;
}

static int family_arg(SabfState *S, const char *fname, Value v, int line) {
    if (v.type == VAL_NIL) return 0;
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): family takes \"ip\" or \"ip6\", not %s", fname, value_type_to_string(v.type));
    const char *s = AS_STRING(v)->chars;
    if (strcmp(s, "ip") != 0 && strcmp(s, "ip6") != 0)
        sabf_raise(S, ERR_VALUE, line, "%s(): family must be \"ip\" or \"ip6\", not \"%.40s\"", fname, s);
    return s[2] ? 10 : 2;
}

static const char *link_arg(SabfState *S, const char *fname, Value v, int line) {
    if (v.type == VAL_NIL) return NULL;
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): link takes a link name, not %s", fname, value_type_to_string(v.type));
    return c_text(S, v, fname, "link", line);
}

// net.links(): every network interface
Value net_links(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    expect_argc(S, "net.links", argc, 0, 0, line);
    Opts o;
    init_opts(&o, "net.links");
    return with_nl(S, &o, NETLINK_ROUTE_, body_links, line);
}

// net.link(name): one interface, or nil if there is none by that name
Value net_link(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "net.link", argc, 1, 1, line);
    Opts o;
    init_opts(&o, "net.link");
    if (args[0].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "net.link() takes a link name, not %s", value_type_to_string(args[0].type));
    o.link = c_text(S, args[0], "net.link", "link", line);
    return with_nl(S, &o, NETLINK_ROUTE_, body_links, line);
}

// net.addresses(link=nil, family=nil)
Value net_addresses(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "net.addresses", argc, 0, 2, line);
    Opts o;
    init_opts(&o, "net.addresses");
    o.link = link_arg(S, o.fname, arg(argc, args, 0), line);
    o.family = family_arg(S, o.fname, arg(argc, args, 1), line);
    return with_nl(S, &o, NETLINK_ROUTE_, body_addresses, line);
}

// net.routes(family=nil, table="main"): table "main", "local", "default", a number, or "all"
Value net_routes(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "net.routes", argc, 0, 2, line);
    Opts o;
    init_opts(&o, "net.routes");
    o.family = family_arg(S, o.fname, arg(argc, args, 0), line);
    Value t = arg(argc, args, 1);
    if (t.type == VAL_STRING) {
        const char *s = AS_STRING(t)->chars;
        const char *name = NULL;
        o.table = strcmp(s, "all") == 0 ? -1 : 0;
        for (int i = 0; i < COUNT(tables) && !o.table; ++i)
            if (strcmp(tables[i].name, s) == 0) o.table = tables[i].value, name = s;
        if (!o.table && !name)
            sabf_raise(S, ERR_VALUE, line, "net.routes(): table must be \"main\", \"local\", \"default\", \"all\" or a number, not \"%.40s\"", s);
    } else if (int_like(t)) {
        if (t.as.i < 1 || t.as.i > UINT32_MAX) sabf_raise(S, ERR_VALUE, line, "net.routes(): table must be from 1 to 4294967295");
        o.table = t.as.i;
    } else if (t.type != VAL_NIL) {
        sabf_raise(S, ERR_TYPE, line, "net.routes(): table takes a name or number, not %s", value_type_to_string(t.type));
    }
    return with_nl(S, &o, NETLINK_ROUTE_, body_routes, line);
}

// net.route_to(ip): the route the kernel would use for ip, or nil if it can't be reached
Value net_route_to(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "net.route_to", argc, 1, 1, line);
    Opts o;
    init_opts(&o, "net.route_to");
    ObjAddr a;
    char err[300];
    if (args[0].type == VAL_IP) {
        a = *AS_ADDR(args[0]);
    } else if (args[0].type == VAL_STRING) {
        ValueType t = addr_from_text(AS_STRING(args[0])->chars, AS_STRING(args[0])->len, &a, err, sizeof(err));
        if (t == VAL_NIL) sabf_raise(S, ERR_VALUE, line, "net.route_to(): %s", err);
        if (t != VAL_IP) sabf_raise(S, ERR_VALUE, line, "net.route_to() takes an address, not a network");
    } else {
        sabf_raise(S, ERR_TYPE, line, "net.route_to() takes an address, not %s", value_type_to_string(args[0].type));
    }
    o.version = a.version;
    if (a.version == 4) {
        for (int i = 0; i < 4; ++i) o.ip[i] = (uint8_t)(a.lo >> (24 - 8 * i));
    } else {
        for (int i = 0; i < 8; ++i) o.ip[i] = (uint8_t)(a.hi >> (56 - 8 * i));
        for (int i = 0; i < 8; ++i) o.ip[8 + i] = (uint8_t)(a.lo >> (56 - 8 * i));
    }
    return with_nl(S, &o, NETLINK_ROUTE_, body_route_to, line);
}

// net.neighbors(link=nil, family=nil): the ARP and NDP caches
Value net_neighbors(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "net.neighbors", argc, 0, 2, line);
    Opts o;
    init_opts(&o, "net.neighbors");
    o.link = link_arg(S, o.fname, arg(argc, args, 0), line);
    o.family = family_arg(S, o.fname, arg(argc, args, 1), line);
    return with_nl(S, &o, NETLINK_ROUTE_, body_neighbors, line);
}

enum { K_FAMILY, K_PROTO, K_STATE, K_SRC, K_DST, K_SPORT, K_DPORT, K_PROCESSES };
const char *const sockets_params[8] = {"family", "proto", "state", "src", "dst", "sport", "dport", "processes"};

static uint32_t state_bits(SabfState *S, Value v, int line) {
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "net.sockets(): state takes a state name or a list of them, not %s",
                   value_type_to_string(v.type));
    const char *s = AS_STRING(v)->chars;
    if (strcmp(s, "unconn") == 0) return UNCONN_BIT;
    for (int i = 1; i < COUNT(tcp_states); ++i)
        if (strcmp(tcp_states[i], s) == 0) return 1u << i;
    sabf_raise(S, ERR_VALUE, line, "net.sockets(): unknown state \"%.40s\" (listen established syn_sent syn_recv fin_wait1 "
               "fin_wait2 time_wait close close_wait last_ack closing unconn)", s);
}

// net.sockets(family=, proto=, state=, src=, dst=, sport=, dport=, processes=false): TCP and UDP sockets
Value net_sockets(SabfState *S, int argc, Value *args, int line) {
    if (argc) sabf_raise(S, ERR_TYPE, line, "net.sockets() takes only keyword arguments (state=\"listen\", ...)");
    Value *kw = args;
    Opts o;
    init_opts(&o, "net.sockets");
    o.family = family_arg(S, o.fname, kw[K_FAMILY], line);
    Value v = kw[K_PROTO];
    if (v.type == VAL_STRING && (strcmp(AS_STRING(v)->chars, "tcp") == 0 || strcmp(AS_STRING(v)->chars, "udp") == 0))
        o.proto = AS_STRING(v)->chars[0] == 't' ? 6 : 17;
    else if (v.type == VAL_STRING)
        sabf_raise(S, ERR_VALUE, line, "net.sockets(): proto must be \"tcp\" or \"udp\", not \"%.40s\"", AS_STRING(v)->chars);
    else if (v.type != VAL_NIL)
        sabf_raise(S, ERR_TYPE, line, "net.sockets(): proto takes \"tcp\" or \"udp\", not %s", value_type_to_string(v.type));
    v = kw[K_STATE];
    if (v.type == VAL_LIST) {
        ObjList *l = AS_LIST(v);
        for (int i = 0; i < l->count; ++i) o.states |= state_bits(S, l->items[i], line);
    } else if (v.type != VAL_NIL) {
        o.states = state_bits(S, v, line);
    } else {
        o.states = TCP_STATE_BITS | UNCONN_BIT;
    }
    if ((o.src = kw[K_SRC].type != VAL_NIL)) net_addr_filter(S, o.fname, "src", kw[K_SRC], &o.src_net, line);
    if ((o.dst = kw[K_DST].type != VAL_NIL)) net_addr_filter(S, o.fname, "dst", kw[K_DST], &o.dst_net, line);
    if (kw[K_SPORT].type != VAL_NIL) o.sport = net_port_filter(S, o.fname, "sport", kw[K_SPORT], line);
    if (kw[K_DPORT].type != VAL_NIL) o.dport = net_port_filter(S, o.fname, "dport", kw[K_DPORT], line);
    v = kw[K_PROCESSES];
    if (v.type != VAL_NIL && v.type != VAL_BOOL) sabf_raise(S, ERR_TYPE, line, "net.sockets(): processes must be true or false");
    o.processes = v.type == VAL_BOOL && v.as.i;
    return with_nl(S, &o, NETLINK_SOCK_DIAG_, body_sockets, line);
}
