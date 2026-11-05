// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Internal: talking to rtnetlink and sock_diag, shared by netinfo.c (reading) and netcfg.c (changing).
#ifndef SABF_RTNL_H
#define SABF_RTNL_H

#include <string.h>
#include "lang.h"

// From the kernel's uapi headers (linux/netlink.h, linux/rtnetlink.h), which musl builds lack
#define NETLINK_ROUTE_     0
#define NETLINK_SOCK_DIAG_ 4
#define NL_REQUEST         0x1
#define NL_ACK             0x4
#define NL_REPLACE         0x100
#define NL_EXCL            0x200
#define NL_CREATE          0x400
#define NL_DUMP            0x300
#define NL_ERROR           2
#define NL_DONE            3
#define NL_HDR             16
#define RECV_BUFFER        65536

enum { RTM_NEWLINK = 16, RTM_GETLINK = 18, RTM_NEWADDR = 20, RTM_DELADDR, RTM_GETADDR, RTM_NEWROUTE = 24,
       RTM_DELROUTE, RTM_GETROUTE, RTM_NEWNEIGH = 28, RTM_GETNEIGH = 30, SOCK_DIAG_BY_FAMILY = 20 };
enum { IFLA_ADDRESS = 1, IFLA_IFNAME = 3, IFLA_MTU = 4, IFLA_MASTER = 10, IFLA_OPERSTATE = 16, IFLA_LINKINFO = 18,
       IFLA_STATS64 = 23, IFLA_MAX_ = 23 };
enum { IFA_ADDRESS = 1, IFA_LOCAL, IFA_LABEL, IFA_BROADCAST, IFA_ANYCAST, IFA_CACHEINFO, IFA_FLAGS = 8, IFA_MAX_ = 8 };
enum { RTA_DST = 1, RTA_SRC, RTA_IIF, RTA_OIF, RTA_GATEWAY, RTA_PRIORITY, RTA_PREFSRC, RTA_METRICS, RTA_MULTIPATH,
       RTA_FLOW = 11, RTA_CACHEINFO, RTA_TABLE = 15, RTA_VIA = 18, RTA_PREF = 20, RTA_ENCAP_TYPE, RTA_ENCAP,
       RTA_EXPIRES, RTA_NH_ID = 30, RTA_MAX_ = 30 };
#define IFF_UP_       0x1
#define IFF_LOWER_UP_ 0x10000
#define RTM_F_CLONED_ 0x200

typedef struct {
    int      index, master, type, operstate;
    unsigned flags, mtu;
    char     name[16], kind[24];
    uint8_t  mac[32];
    size_t   mac_len;
    bool     has_stats;
    uint64_t stats[8];
} Link;

typedef struct {
    uint32_t inode;
    int      pid;
} Owner;

// What a call holds while it talks to the kernel; nl_with's error handler frees it all
typedef struct {
    int      fd;
    uint32_t seq;
    Link    *links;
    size_t   nlinks, lcap;
    Owner   *owners;  // net.sockets(processes=true): socket inodes and the processes holding them
    size_t   nowners, ocap;
    uint8_t *data;    // the caller's own (netcfg.c: what it read and the messages it will send)
    size_t   dlen, dcap;
    uint8_t  buf[RECV_BUFFER];
} Nl;

typedef void (*OnMsg)(SabfState *S, Nl *nl, void *ctx, const uint8_t *body, size_t len, int line);
typedef Value (*NlBody)(SabfState *S, Nl *nl, void *ctx, int line);

static inline uint32_t u32_at(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

void  nl_fail(SabfState *S, const char *fname, int err, int line) SABF_NORETURN;  // OSError / PermissionError
void *nl_grow(SabfState *S, void *p, size_t *cap, size_t n, size_t size, int line);  // room for item n
void  nl_append(SabfState *S, Nl *nl, const void *p, size_t len, int line);  // to nl->data, padded to 4 bytes
void  put_attr(uint8_t *msg, size_t *used, int type, const void *data, size_t len);  // msg has room
int   nl_send(Nl *nl, int type, int flags, const uint8_t *body, size_t blen);  // 0 or errno
// Sends a request (flags: NL_DUMP, NL_ACK, NL_CREATE, ...) and calls fn for each reply of type want (a dump:
// until the end; else the first one, or the ack). Returns 0, or the errno the kernel or the socket gave.
int   nl_request(SabfState *S, Nl *nl, void *ctx, int type, int flags, const uint8_t *body, size_t blen, int want,
                 OnMsg fn, int line);
void  load_links(SabfState *S, Nl *nl, const char *fname, int line);  // into nl->links
const char *link_name(const Nl *nl, int index);   // NULL if there is none
const Link *find_link(const Nl *nl, const char *name);
// Opens a netlink socket of protocol proto and runs body; everything is freed afterwards, error or not
Value nl_with(SabfState *S, const char *fname, int proto, NlBody body, void *ctx, int line);

#endif
