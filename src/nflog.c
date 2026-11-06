// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// fw.packets(group, timeout=nil, copy=256): the packets that rules send to an NFLOG group (log={"group": N}),
// read from the kernel's nfnetlink_log as dicts: prefix, time, family, iif, oif, src, dst, proto, sport,
// dport, len, mark, payload. The kernel copies the first `copy` bytes of each packet (COPY_RANGE by
// default, enough for the IP and transport headers); payload holds them, from the IP header on. Binding a
// group needs CAP_NET_ADMIN, and only one socket at a time can have a group. Closing the socket (close(),
// the end, or collection) unbinds it.

#define _XOPEN_SOURCE 700  // if_indextoname, strnlen

#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "lang.h"

// From the kernel's uapi headers (linux/netfilter/nfnetlink_log.h), which musl builds lack
#define NETLINK_NETFILTER_ 12
#define NL_REQUEST         0x1
#define NL_ACK             0x4
#define NL_ERROR           2
#define NL_HDR             16  // struct nlmsghdr
#define NFGEN_HDR          4   // struct nfgenmsg
#define ULOG_MSG(t)        (4 << 8 | (t))  // NFNL_SUBSYS_ULOG
#define ULOG_PACKET        0
#define ULOG_CONFIG        1
#define CFG_CMD            1
#define CFG_MODE           2
#define CFG_QTHRESH        5
#define CMD_BIND           1
#define CMD_PF_BIND        3
#define COPY_PACKET        2
#define COPY_RANGE         256
#define RECV_BUFFER        (128 * 1024)  // a whole 64 KB packet, with its attributes
#ifndef SO_RCVBUFFORCE
#define SO_RCVBUFFORCE 33
#endif

enum { PKT_HDR = 1, PKT_MARK, PKT_TIMESTAMP, PKT_INDEV, PKT_OUTDEV, PKT_PAYLOAD = 9, PKT_PREFIX, PKT_LAST = PKT_PREFIX };

typedef struct {
    size_t  len, off;  // the bytes received in buf, and where the next message starts
    uint8_t buf[RECV_BUFFER];
} Packets;

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t be64(const uint8_t *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

static uint32_t host32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static void close_packets(ObjStream *s) {
    if (s->fd >= 0) close(s->fd);
    free(s->data);
    s->data = NULL;
}

// dict[key] = the value on top of the stack, which it pops; the dict is at stack slot `slot`
static void put(SabfState *S, int slot, const char *key, int line) {
    push(S, make_string(S, key, strlen(key)));
    dict_set(S, AS_DICT(S->stack[slot]), S->stack[S->sp - 1], S->stack[S->sp - 2], line);
    pop(S, 2);
}

// The name of an IP protocol number (6: "tcp"), or NULL
const char *ip_proto_name(int proto) {
    switch (proto) {
    case 1: return "icmp";
    case 2: return "igmp";
    case 6: return "tcp";
    case 17: return "udp";
    case 47: return "gre";
    case 50: return "esp";
    case 51: return "ah";
    case 58: return "icmpv6";
    case 132: return "sctp";
    case 136: return "udplite";
    default: return NULL;
    }
}

// The IP header fields of a copied packet p[0..n): version 4 or 6 (0: not IP), the transport protocol,
// where its header starts (0: not there, e.g. a later fragment) and the packet's full length
typedef struct {
    int    version, proto;
    size_t l4;
    long   len;
} Ip;

static Ip parse_ip(const uint8_t *p, size_t n) {
    Ip ip = {0, -1, 0, 0};
    if (n >= 20 && p[0] >> 4 == 4 && (size_t)(p[0] & 15) * 4 >= 20) {
        ip.version = 4;
        ip.proto = p[9];
        ip.len = be16(p + 2);
        if ((be16(p + 6) & 0x1fff) == 0) ip.l4 = (size_t)(p[0] & 15) * 4;
    } else if (n >= 40 && p[0] >> 4 == 6) {
        ip.version = 6;
        ip.len = be16(p + 4) + 40L;
        int next = p[6];
        size_t off = 40;
        for (;;) {  // extension headers: hop-by-hop, routing, destination options, fragment, AH
            if (next != 0 && next != 43 && next != 60 && next != 44 && next != 51) break;
            if (off + 8 > n) {
                next = -1;
                break;
            }
            int after = p[off];
            if (next == 44 && (be16(p + off + 2) & 0xfff8) != 0) {  // a later fragment: no transport header
                ip.proto = after;
                return ip;
            }
            off += next == 44 ? 8 : next == 51 ? (size_t)(p[off + 1] + 2) * 4 : (size_t)(p[off + 1] + 1) * 8;
            next = after;
        }
        ip.proto = next;
        if (next >= 0) ip.l4 = off;
    }
    return ip;
}

// One NFULNL_MSG_PACKET message as a dict
static Value packet_dict(SabfState *S, const uint8_t *m, size_t mlen, int line) {
    const uint8_t *at[PKT_LAST + 1] = {0};
    size_t len[PKT_LAST + 1] = {0};
    const uint8_t *a = m + NL_HDR + NFGEN_HDR;
    size_t alen = mlen - NL_HDR - NFGEN_HDR;
    for (size_t off = 0; off + 4 <= alen;) {
        uint16_t n, t;
        memcpy(&n, a + off, 2);
        memcpy(&t, a + off + 2, 2);
        t &= 0x3fff;
        if (n < 4 || off + n > alen) break;
        if (t <= PKT_LAST) {
            at[t] = a + off + 4;
            len[t] = n - 4u;
        }
        off += (n + 3u) & ~3u;
    }
    const uint8_t *pkt = at[PKT_PAYLOAD];
    size_t plen = len[PKT_PAYLOAD];
    Ip ip = pkt ? parse_ip(pkt, plen) : (Ip){0, -1, 0, 0};
    int base = S->sp;
    push(S, new_dict(S));

    size_t n = at[PKT_PREFIX] ? strnlen((const char *)at[PKT_PREFIX], len[PKT_PREFIX]) : 0;
    push(S, make_string(S, n ? (const char *)at[PKT_PREFIX] : "", n));
    put(S, base, "prefix", line);

    int64_t sec, nsec;
    if (at[PKT_TIMESTAMP] && len[PKT_TIMESTAMP] >= 16) {
        sec = (int64_t)be64(at[PKT_TIMESTAMP]);
        nsec = (int64_t)(be64(at[PKT_TIMESTAMP] + 8) % 1000000) * 1000;
    } else {  // the kernel only stamps packets when something asked for timestamps
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        sec = ts.tv_sec;
        nsec = ts.tv_nsec;
    }
    push(S, time_from_unix(S, sec, nsec, line));
    put(S, base, "time", line);

    push(S, ip.version ? make_string(S, ip.version == 4 ? "ip" : "ip6", ip.version == 4 ? 2 : 3) : make_nil());
    put(S, base, "family", line);

    static const char *const devs[] = {"iif", "oif"};
    for (int i = 0; i < 2; ++i) {
        const uint8_t *dev = at[PKT_INDEV + i];
        char name[IF_NAMESIZE];
        if (dev && len[PKT_INDEV + i] >= 4 && if_indextoname(be32(dev), name)) push(S, make_string(S, name, strlen(name)));
        else push(S, make_nil());
        put(S, base, devs[i], line);
    }

    int alen_ip = ip.version == 4 ? 4 : 16, at_src = ip.version == 4 ? 12 : 8;
    for (int i = 0; i < 2; ++i) {
        if (ip.version) push(S, addr_from_bytes(S, false, ip.version, alen_ip * 8, pkt + at_src + i * alen_ip));
        else push(S, make_nil());
        put(S, base, i ? "dst" : "src", line);
    }

    const char *proto = ip.proto >= 0 ? ip_proto_name(ip.proto) : NULL;
    push(S, proto ? make_string(S, proto, strlen(proto)) : ip.proto >= 0 ? make_int(ip.proto) : make_nil());
    put(S, base, "proto", line);

    bool ports = ip.l4 && ip.l4 + 4 <= plen && (ip.proto == 6 || ip.proto == 17 || ip.proto == 132 || ip.proto == 136);
    push(S, ports ? make_int(be16(pkt + ip.l4)) : make_nil());
    put(S, base, "sport", line);
    push(S, ports ? make_int(be16(pkt + ip.l4 + 2)) : make_nil());
    put(S, base, "dport", line);

    push(S, make_int(ip.version ? ip.len : (int64_t)plen));
    put(S, base, "len", line);
    push(S, make_int(at[PKT_MARK] && len[PKT_MARK] >= 4 ? be32(at[PKT_MARK]) : 0));
    put(S, base, "mark", line);
    push(S, make_bytes(S, pkt ? pkt : (const uint8_t *)"", pkt ? plen : 0));
    put(S, base, "payload", line);
    return S->stack[--S->sp];
}

// The next logged packet, waiting for it; nil after s->idle seconds without one
static Value next_packet(SabfState *S, ObjStream *s, int line) {
    Packets *p = s->data;
    double deadline = s->idle > 0 ? monotonic_seconds() + s->idle : 0;
    for (;;) {
        while (p->off + NL_HDR <= p->len) {
            const uint8_t *m = p->buf + p->off;
            uint32_t mlen = host32(m);
            uint16_t type;
            memcpy(&type, m + 4, 2);
            if (mlen < NL_HDR || mlen > p->len - p->off) {
                p->off = p->len;
                break;
            }
            p->off += (mlen + 3u) & ~3u;
            if (type == ULOG_MSG(ULOG_PACKET) && mlen >= NL_HDR + NFGEN_HDR) return packet_dict(S, m, mlen, line);
        }
        int ms = -1;
        double until = limit_deadline(S, deadline, line);  // a serve hook's time limit
        if (until) {
            double left = until - monotonic_seconds();
            if (left <= 0) return make_nil();
            ms = left > 86400 ? 86400000 : (int)(left * 1000) + 1;
        }
        struct pollfd pfd = {s->fd, POLLIN, 0};
        int r = poll(&pfd, 1, ms);
        if (r < 0 && errno != EINTR) sabf_raise(S, ERR_OS, line, "fw.packets(): %s", strerror(errno));
        if (r <= 0) continue;
        ssize_t got = recv(s->fd, p->buf, sizeof(p->buf), MSG_DONTWAIT);
        // ENOBUFS: the kernel dropped packets because we didn't read fast enough; carry on with the next
        if (got < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) continue;
        if (got < 0) sabf_raise(S, ERR_OS, line, "fw.packets(): %s", strerror(errno));
        p->len = (size_t)got;
        p->off = 0;
    }
}

// Sends one NFULNL_MSG_CONFIG for the group (and protocol family) with the attributes in attrs[0..alen)
// and waits for the ack; returns 0 or an errno
static int configure(int fd, int family, int group, const uint8_t *attrs, size_t alen) {
    uint8_t msg[64];
    uint32_t total = (uint32_t)(NL_HDR + NFGEN_HDR + alen), seq = 1;
    uint16_t type = ULOG_MSG(ULOG_CONFIG), flags = NL_REQUEST | NL_ACK;
    memset(msg, 0, NL_HDR + NFGEN_HDR);
    memcpy(msg, &total, 4);
    memcpy(msg + 4, &type, 2);
    memcpy(msg + 6, &flags, 2);
    memcpy(msg + 8, &seq, 4);
    msg[NL_HDR] = (uint8_t)family;
    msg[NL_HDR + 2] = (uint8_t)(group >> 8);  // res_id, big-endian
    msg[NL_HDR + 3] = (uint8_t)group;
    memcpy(msg + NL_HDR + NFGEN_HDR, attrs, alen);
    struct sockaddr_storage addr;  // a sockaddr_nl: family AF_NETLINK, the rest zero (the kernel)
    memset(&addr, 0, sizeof(addr));
    addr.ss_family = AF_NETLINK;
    if (sendto(fd, msg, total, 0, (struct sockaddr *)&addr, 12) < 0) return errno;
    uint8_t buf[512];
    for (;;) {
        struct pollfd pfd = {fd, POLLIN, 0};
        int r = poll(&pfd, 1, 5000);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return r == 0 ? ETIMEDOUT : errno;
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return errno;
        if (n < NL_HDR + 4) continue;
        uint16_t t;
        memcpy(&t, buf + 4, 2);
        if (t != NL_ERROR) continue;  // a packet logged before the ack: dropped
        int32_t err;
        memcpy(&err, buf + NL_HDR, 4);
        return -err;
    }
}

static size_t add_attr(uint8_t *p, size_t off, int type, const void *data, size_t len) {
    uint16_t n = (uint16_t)(4 + len), t = (uint16_t)type;
    memcpy(p + off, &n, 2);
    memcpy(p + off + 2, &t, 2);
    memcpy(p + off + 4, data, len);
    memset(p + off + 4 + len, 0, ((len + 3) & ~(size_t)3) - len);
    return off + 4 + ((len + 3) & ~(size_t)3);
}

// fw.packets(group, timeout=nil, copy=256)
Value fw_packets(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.packets", argc, 1, 3, line);
    if (args[0].type != VAL_INT)
        sabf_raise(S, ERR_TYPE, line, "fw.packets() takes an NFLOG group number (log={\"group\": 5}), not %s",
                   value_type_to_string(args[0].type));
    if (args[0].as.i < 0 || args[0].as.i > 65535) sabf_raise(S, ERR_VALUE, line, "fw.packets(): the group must be from 0 to 65535");
    int group = (int)args[0].as.i;
    double idle = 0;
    if (argc > 1 && args[1].type != VAL_NIL) {
        if (args[1].type == VAL_BOOL || !is_number(args[1]))
            sabf_raise(S, ERR_TYPE, line, "fw.packets() timeout takes seconds (timeout=10m), not %s",
                       value_type_to_string(args[1].type));
        idle = as_float(args[1]);
        if (!(idle > 0 && idle <= 1e9)) sabf_raise(S, ERR_VALUE, line, "fw.packets() timeout must be more than 0");
    }
    int copy = COPY_RANGE;
    if (argc > 2 && args[2].type != VAL_NIL) {
        if (args[2].type != VAL_INT)
            sabf_raise(S, ERR_TYPE, line, "fw.packets() copy takes a number of bytes, not %s", value_type_to_string(args[2].type));
        if (args[2].as.i < 1 || args[2].as.i > 65535)
            sabf_raise(S, ERR_VALUE, line, "fw.packets() copy must be from 1 to 65535 bytes");
        copy = (int)args[2].as.i;
    }
    guard_fw_log(S, group, line);
    ObjStream *s = new_stream(S, "fw.packets");
    Value v;
    v.type = VAL_STREAM;
    v.as.obj = &s->obj;
    push(S, v);
    s->num = group;
    s->idle = idle;
    s->next = next_packet;
    s->close = close_packets;
    Packets *p = malloc(sizeof(Packets));
    if (!p) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    p->len = p->off = 0;
    s->data = p;
    s->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER_);
    int err = s->fd < 0 ? errno : 0;
    if (!err) {
        int size = 1 << 20;  // room for bursts
        if (setsockopt(s->fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)) < 0)
            setsockopt(s->fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
        uint8_t attrs[32];
        uint8_t cmd = CMD_BIND;
        err = configure(s->fd, 0, group, attrs, add_attr(attrs, 0, CFG_CMD, &cmd, 1));
        if (err == EPERM) {
            // Another socket has the group, or we lack CAP_NET_ADMIN. Binding the IPv4 family to
            // nfnetlink_log needs only the capability (a no-op since Linux 3.17; before, ulogd did it too)
            cmd = CMD_PF_BIND;
            if (configure(s->fd, 2, 0, attrs, add_attr(attrs, 0, CFG_CMD, &cmd, 1)) == 0) err = EBUSY;
        }
        if (!err) {
            // copy mode: the first `copy` bytes of each packet; queue threshold 1: send each one at once
            uint8_t mode[6] = {0, 0, (uint8_t)(copy >> 8), (uint8_t)(copy & 0xff), COPY_PACKET, 0};
            uint8_t one[4] = {0, 0, 0, 1};
            size_t n = add_attr(attrs, 0, CFG_MODE, mode, sizeof(mode));
            err = configure(s->fd, 0, group, attrs, add_attr(attrs, n, CFG_QTHRESH, one, 4));
        }
    }
    if (err) {
        stream_close(s);
        if (err == EPERM || err == EACCES)
            sabf_raise(S, ERR_PERMISSION, line, "fw.packets(): %s (reading NFLOG needs root, or CAP_NET_ADMIN)", strerror(err));
        if (err == EBUSY)
            sabf_raise(S, ERR_OS, line, "fw.packets(): NFLOG group %d is already being read (by another program, or another fw.packets())", group);
        sabf_raise(S, ERR_OS, line, "fw.packets(): can't read NFLOG group %d: %s", group, strerror(err));
    }
    pop(S, 1);
    return v;
}
