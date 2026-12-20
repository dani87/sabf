// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Changing the network over rtnetlink: net.link_set, net.addr_add / addr_del, net.route_add / route_del.
// Each reads the current state, works out the messages that get from there to what was asked, and sends
// them one at a time, each acknowledged. It returns false when there is nothing to do (deleting something
// that isn't there included) and true once it changed something. In allow-list mode every link a change
// touches needs --allow-netcfg; routes without a link (blackhole) need it without items.
//
// confirm=secs makes a change commit-confirmed (see confirm.c). Before the first change a watcher starts,
// and before every change it is told the links the change touches ("touch 3 7 *": link indexes, * for
// routes without a link). It saves each link the first time it's touched: its settings, its addresses and
// the routes through it. At the deadline, or on net.rollback(), it puts exactly those links back as saved,
// whatever changed them, which also undoes what the kernel did by itself (routes that went with an
// address, routes flushed when a link went down). While this run's change waits, later changes join it
// (another confirm= restarts the deadline); a change waiting from another run makes them fail.

#define _XOPEN_SOURCE 700

#include <errno.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>
#include "rtnl.h"

#define SCOPE_LINK       253
#define SCOPE_HOST       254
#define PROTO_KERNEL     2
#define TABLE_LOCAL      255
#define TABLE_MAIN       254
#define PROTO_BOOT       3
#define RTN_UNICAST_     1
#define IFA_F_TEMPORARY_ 0x01   // for IPv6; IFA_F_SECONDARY for IPv4
#define IFA_SETTABLE     0x716  // nodad optimistic homeaddress managetempaddr noprefixroute mcautojoin
#define RTNH_SETTABLE    0x6    // onlink pervasive (not dead, linkdown, offload, ...)
#define CONFIRM_MAX      86400.0
#define TOUCH_MAX        32     // links one waiting change covers ("what" has to fit a status line)
#define LINKS_MAX        2048   // links one change touches (a bridge has up to 1024 ports)
#define CANON_MAX        4096   // a bigger route (hundreds of nexthops) isn't saved or compared
#define ADDR_MAX         512

enum { LINK_SET, ADDR_ADD, ADDR_DEL, ROUTE_ADD, ROUTE_DEL, LINK_ADD, LINK_DEL, NEIGH_ADD, NEIGH_DEL };

// The kinds of links net.link_add makes (and a rollback can make again)
enum { K_DUMMY, K_BRIDGE, K_VLAN, K_VETH, K_BOND, K_MACVLAN };
static const char *const kind_names[] = {"dummy", "bridge", "vlan", "veth", "bond", "macvlan"};
static const char *const bond_modes[] = {"balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad",
                                         "balance-tlb", "balance-alb"};  // by value
static const char *const macvlan_modes[] = {"private", "vepa", "bridge", "passthru", "source"};
static const int macvlan_values[] = {1, 2, 4, 8, 16};
#define VLAN_8021Q  0x8100
#define VLAN_8021AD 0x88a8
#define NTF_ROUTER_ 0x80
#define LINK_BODY_MAX 320
#define NLA_F_NESTED_ 0x8000

static const char *const type_names[] = {"unicast", "blackhole", "unreachable", "prohibit", "throw"};
static const int type_values[] = {1, 6, 7, 8, 9};
#define COUNT(a) ((int)(sizeof(a) / sizeof((a)[0])))

const char *const link_set_params[6] = {"up", "mtu", "mac", "master", "rename", "confirm"};
const char *const addr_add_params[2] = {"peer", "confirm"};
const char *const addr_del_params[1] = {"confirm"};
const char *const route_add_params[7] = {"gateway", "link", "metric", "table", "src", "type", "confirm"};
const char *const route_del_params[6] = {"gateway", "link", "metric", "table", "type", "confirm"};
const char *const link_add_params[12] = {"parent", "id", "protocol", "peer", "mode", "miimon", "stp", "up", "mtu", "mac",
                                         "master", "confirm"};
const char *const link_del_params[1] = {"confirm"};
const char *const neighbor_add_params[1] = {"confirm"};
const char *const neighbor_del_params[1] = {"confirm"};

// A change, from the arguments, and what planning it found
typedef struct {
    const char *fname;
    int         op;
    double      confirm;    // 0: not commit-confirmed
    const char *link;       // a link name (in a rooted string), or NULL
    int         index;      // its index, once read
    // net.link_set
    int         up;         // -1: as it is
    int64_t     mtu;        // -1: as it is
    uint8_t     mac[32];
    size_t      mac_len;    // 0: as it is
    const char *master;     // a link name, or NULL
    bool        nomaster;   // master=false
    const char *rename;
    // net.link_add and net.link_del
    int         kind;       // K_*
    const char *parent;     // vlan, macvlan
    const char *peer_name;  // veth
    int         vlan_id, vlan_proto, mode, miimon, stp;  // -1: not given (miimon in ms)
    const char *create[2];  // the links it makes: the name, and a veth's peer
    int         ncreate;
    char        lost[16];   // net.link_del: a link a rollback couldn't make again, or ""
    // addresses, routes and neighbors
    int         family;     // 2 or 10
    bool        is_default; // dst="default"
    uint8_t     ip[16];     // the address, or the route's destination
    int         prefix;     // -1: any (net.addr_del without one)
    bool        has_peer, has_gw, has_src;
    uint8_t     peer[16], gw[16], src[16];
    int64_t     metric;     // -1: the default (route_add) or any (route_del)
    uint32_t    table;
    int         type;       // 0: any (route_del)
    // planning
    bool        same;       // route_add: the route is there as asked
    int         touched[LINKS_MAX];
    int         ntouched;
    bool        noif;       // touches routes without a link
    int         nmsgs;
} Change;

// A planned message in Nl.data, followed by its body
typedef struct {
    uint32_t type, flags, len;
    int32_t  ignore;    // an errno meaning it's done already (deleting what's gone meanwhile), or 0
    char     what[96];  // for errors: "set the mtu of d0 to 9000"
} MsgHead;

static size_t pad4(size_t n) {
    return (n + 3u) & ~(size_t)3;
}

static size_t addr_len(int family) {
    return family == 2 ? 4 : 16;
}

static void addr_bytes(const ObjAddr *a, uint8_t *out) {
    if (a->version == 4) {
        for (int i = 0; i < 4; ++i) out[i] = (uint8_t)(a->lo >> (24 - 8 * i));
        return;
    }
    for (int i = 0; i < 8; ++i) out[i] = (uint8_t)(a->hi >> (56 - 8 * i));
    for (int i = 0; i < 8; ++i) out[8 + i] = (uint8_t)(a->lo >> (56 - 8 * i));
}

static void ip_text(int family, const uint8_t *p, char *out) {  // out: 46 bytes
    ObjAddr a;
    memset(&a, 0, sizeof(a));
    a.version = family == 2 ? 4 : 6;
    a.prefix = family == 2 ? 32 : 128;
    if (family == 2) {
        a.lo = (uint64_t)p[0] << 24 | (uint64_t)p[1] << 16 | (uint64_t)p[2] << 8 | p[3];
    } else {
        for (int i = 0; i < 8; ++i) a.hi = a.hi << 8 | p[i];
        for (int i = 0; i < 8; ++i) a.lo = a.lo << 8 | p[8 + i];
    }
    addr_text(&a, out);
}

static void dst_text(const Change *c, char *out, size_t size) {
    char ip[46];
    if (c->is_default) {
        snprintf(out, size, "default");
        return;
    }
    ip_text(c->family, c->ip, ip);
    snprintf(out, size, "%s/%d", ip, c->prefix);
}

// ---- arguments ----

static void check_confirm(SabfState *S, Change *c, Value v, int line) {
    if (v.type == VAL_NIL) return;
    if (!is_number(v) || v.type == VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "%s(): confirm takes seconds (confirm=60s), not %s", c->fname,
                   value_type_to_string(v.type));
    double secs = as_float(v);
    if (!(secs > 0 && secs <= CONFIRM_MAX))
        sabf_raise(S, ERR_VALUE, line, "%s(): confirm must be more than 0 and at most 1d", c->fname);
    if (S->worker)  // the change would wait for a process that's about to end
        sabf_raise(S, ERR_VALUE, line, "%s(): confirm= can't be used in a parallel() or workers() worker", c->fname);
    c->confirm = secs;
}

static const char *link_arg(SabfState *S, const Change *c, const char *what, Value v, int line) {
    if (v.type == VAL_NIL) return NULL;
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): %s takes a link name, not %s", c->fname, what, value_type_to_string(v.type));
    return c_text(S, v, c->fname, what, line);
}

// One address (net.ip or text) into out; returns its family
static int ip_arg(SabfState *S, const Change *c, const char *what, Value v, uint8_t *out, int line) {
    ObjAddr a;
    char err[300];
    if (v.type == VAL_IP) {
        a = *AS_ADDR(v);
    } else if (v.type == VAL_STRING) {
        ValueType t = addr_from_text(AS_STRING(v)->chars, AS_STRING(v)->len, &a, err, sizeof(err));
        if (t == VAL_NIL) sabf_raise(S, ERR_VALUE, line, "%s(): %s", c->fname, err);
        if (t != VAL_IP) sabf_raise(S, ERR_VALUE, line, "%s(): %s takes an address, not a network", c->fname, what);
    } else {
        sabf_raise(S, ERR_TYPE, line, "%s(): %s takes an address, not %s", c->fname, what, value_type_to_string(v.type));
    }
    addr_bytes(&a, out);
    return a.version == 4 ? 2 : 10;
}

// net.addr_add / addr_del: "10.0.0.1/24", or an address alone (/32 or /128 to add; any prefix to delete)
static void address_arg(SabfState *S, Change *c, Value v, int line) {
    if (v.type == VAL_IP) {
        c->family = ip_arg(S, c, "address", v, c->ip, line);
        c->prefix = c->op == ADDR_ADD ? (c->family == 2 ? 32 : 128) : -1;
        return;
    }
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): the address must be text like \"10.0.0.1/24\" or net.ip(), not %s", c->fname,
                   value_type_to_string(v.type));
    const ObjString *s = AS_STRING(v);
    const char *slash = memchr(s->chars, '/', s->len);
    size_t n = slash ? (size_t)(slash - s->chars) : s->len;
    ObjAddr a;
    char err[300];
    ValueType t = addr_from_text(s->chars, n, &a, err, sizeof(err));
    if (t == VAL_NIL) sabf_raise(S, ERR_VALUE, line, "%s(): %s", c->fname, err);
    addr_bytes(&a, c->ip);
    c->family = a.version == 4 ? 2 : 10;
    int max = a.version == 4 ? 32 : 128;
    c->prefix = c->op == ADDR_ADD ? max : -1;
    if (slash) {
        const char *d = slash + 1;
        size_t digits = strspn(d, "0123456789");
        if (!*d || digits != strlen(d) || digits > 3 || atoi(d) > max)
            sabf_raise(S, ERR_VALUE, line, "%s(): the prefix in \"%.100s\" must be from 0 to %d", c->fname, s->chars, max);
        c->prefix = atoi(d);
    }
}

// A route's destination: "default", a network ("10.0.0.0/8", net.cidr()) or one address
static void dst_arg(SabfState *S, Change *c, Value v, int line) {
    if (v.type == VAL_STRING && strcmp(AS_STRING(v)->chars, "default") == 0) {
        c->is_default = true;
        c->prefix = 0;
        return;
    }
    ObjAddr a;
    char err[300];
    if (v.type == VAL_IP || v.type == VAL_NET) {
        a = *AS_ADDR(v);
    } else if (v.type == VAL_STRING) {
        if (addr_from_text(AS_STRING(v)->chars, AS_STRING(v)->len, &a, err, sizeof(err)) == VAL_NIL) {
            char *hint = strstr(err, "; strict=false allows it");
            if (hint) strcpy(hint, ")");
            sabf_raise(S, ERR_VALUE, line, "%s(): %s", c->fname, err);
        }
    } else {
        sabf_raise(S, ERR_TYPE, line, "%s(): the destination must be \"default\", a network or an address, not %s",
                   c->fname, value_type_to_string(v.type));
    }
    addr_bytes(&a, c->ip);
    c->family = a.version == 4 ? 2 : 10;
    c->prefix = a.prefix;
}

static uint32_t table_arg(SabfState *S, const Change *c, Value v, int line) {
    if (v.type == VAL_NIL) return 254;
    if (v.type == VAL_STRING) {
        const char *s = AS_STRING(v)->chars;
        if (strcmp(s, "main") == 0) return 254;
        if (strcmp(s, "local") == 0) return 255;
        if (strcmp(s, "default") == 0) return 253;
        sabf_raise(S, ERR_VALUE, line, "%s(): table must be \"main\", \"local\", \"default\" or a number, not \"%.40s\"",
                   c->fname, s);
    }
    if (!int_like(v))
        sabf_raise(S, ERR_TYPE, line, "%s(): table takes a name or number, not %s", c->fname, value_type_to_string(v.type));
    if (v.as.i < 1 || v.as.i > UINT32_MAX) sabf_raise(S, ERR_VALUE, line, "%s(): table must be from 1 to 4294967295", c->fname);
    return (uint32_t)v.as.i;
}

static int64_t uint_arg(SabfState *S, const Change *c, const char *what, Value v, int64_t min, int64_t max, int line) {
    if (v.type == VAL_NIL) return -1;
    if (!int_like(v))
        sabf_raise(S, ERR_TYPE, line, "%s(): %s takes an int, not %s", c->fname, what, value_type_to_string(v.type));
    if (v.as.i < min || v.as.i > max)
        sabf_raise(S, ERR_VALUE, line, "%s(): %s must be from %lld to %lld", c->fname, what, (long long)min, (long long)max);
    return v.as.i;
}

static int type_arg(SabfState *S, const Change *c, Value v, int line) {
    if (v.type == VAL_NIL) return c->op == ROUTE_ADD ? RTN_UNICAST_ : 0;
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): type takes a name, not %s", c->fname, value_type_to_string(v.type));
    for (int i = 0; i < COUNT(type_names); ++i)
        if (strcmp(AS_STRING(v)->chars, type_names[i]) == 0) return type_values[i];
    sabf_raise(S, ERR_VALUE, line,
               "%s(): type must be \"unicast\", \"blackhole\", \"unreachable\", \"prohibit\" or \"throw\", not \"%.40s\"",
               c->fname, AS_STRING(v)->chars);
}

static int hex_digit(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static void mac_arg(SabfState *S, Change *c, Value v, int line) {
    if (v.type == VAL_NIL) return;
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): mac takes text like \"02:00:00:00:00:01\", not %s", c->fname,
                   value_type_to_string(v.type));
    const char *s = AS_STRING(v)->chars;
    size_t n = 0;
    for (const char *p = s;; p += 3) {
        int hi = hex_digit(p[0]), lo = hi < 0 ? -1 : hex_digit(p[1]);
        if (lo < 0 || n == sizeof(c->mac) || (p[2] && p[2] != ':' && p[2] != '-'))
            sabf_raise(S, ERR_VALUE, line, "%s(): mac must be hex bytes like \"02:00:00:00:00:01\", not \"%.60s\"",
                       c->fname, s);
        c->mac[n++] = (uint8_t)(hi * 16 + lo);
        if (!p[2]) break;
    }
    c->mac_len = n;
}

// A name for a link that may not exist yet, so it has to be one the kernel takes
static const char *new_name_arg(SabfState *S, const Change *c, const char *what, Value v, int line) {
    const char *name = link_arg(S, c, what, v, line);
    if (!name) return NULL;
    size_t n = strlen(name);
    if (n == 0 || n > 15 || strpbrk(name, "/: \t\n\r\v\f") || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        sabf_raise(S, ERR_VALUE, line, "%s(): a link name has 1 to 15 characters without /, : or spaces, not \"%.40s\"",
                   c->fname, name);
    return name;
}

static void rename_arg(SabfState *S, Change *c, Value v, int line) {
    c->rename = new_name_arg(S, c, "rename", v, line);
}

static int name_in(const char *s, const char *const *names, int n) {
    for (int i = 0; i < n; ++i)
        if (strcmp(s, names[i]) == 0) return i;
    return -1;
}

static int kind_of(const char *kind) {  // K_*, or -1
    return name_in(kind, kind_names, COUNT(kind_names));
}

// up=, mtu=, mac=, master= (net.link_set and net.link_add)
static void settings_args(SabfState *S, Change *c, const Value *kw, int line) {
    if (kw[0].type != VAL_NIL && kw[0].type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "%s(): up takes true or false, not %s", c->fname, value_type_to_string(kw[0].type));
    if (kw[0].type == VAL_BOOL) c->up = kw[0].as.i != 0;
    c->mtu = uint_arg(S, c, "mtu", kw[1], 1, INT32_MAX, line);
    mac_arg(S, c, kw[2], line);
    if (kw[3].type == VAL_BOOL && !kw[3].as.i) c->nomaster = true;
    else if (kw[3].type != VAL_NIL && kw[3].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): master takes a link name, or false to take the link out of its "
                   "master, not %s", c->fname, kw[3].type == VAL_BOOL ? "true" : value_type_to_string(kw[3].type));
    else c->master = link_arg(S, c, "master", kw[3], line);
}

static int mode_arg(SabfState *S, const Change *c, Value v, int line) {
    if (v.type == VAL_NIL) return -1;
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): mode takes a name, not %s", c->fname, value_type_to_string(v.type));
    const char *s = AS_STRING(v)->chars;
    if (c->kind == K_BOND) {
        int i = name_in(s, bond_modes, COUNT(bond_modes));
        if (i < 0)
            sabf_raise(S, ERR_VALUE, line, "%s(): a bond's mode must be \"balance-rr\", \"active-backup\", "
                       "\"balance-xor\", \"broadcast\", \"802.3ad\", \"balance-tlb\" or \"balance-alb\", not \"%.40s\"",
                       c->fname, s);
        return i;
    }
    int i = name_in(s, macvlan_modes, COUNT(macvlan_modes));
    if (i < 0)
        sabf_raise(S, ERR_VALUE, line, "%s(): a macvlan's mode must be \"private\", \"vepa\", \"bridge\", "
                   "\"passthru\" or \"source\", not \"%.40s\"", c->fname, s);
    return macvlan_values[i];
}

static void init_change(Change *c, const char *fname, int op) {
    memset(c, 0, sizeof(*c));
    c->fname = fname;
    c->op = op;
    c->up = -1;
    c->mtu = -1;
    c->metric = -1;
    c->table = 254;
    c->kind = c->vlan_id = c->vlan_proto = c->mode = c->miimon = c->stp = -1;
}

static void audit_kv(SabfState *S, const char *key, Value v) {
    char text[200], a[64];
    int n;
    switch (v.type) {
    case VAL_STRING: n = snprintf(text, sizeof(text), "%s=%.150s", key, AS_STRING(v)->chars); break;
    case VAL_BOOL: n = snprintf(text, sizeof(text), "%s=%s", key, v.as.i ? "true" : "false"); break;
    case VAL_INT: n = snprintf(text, sizeof(text), "%s=%lld", key, (long long)v.as.i); break;
    case VAL_FLOAT: n = snprintf(text, sizeof(text), "%s=%g", key, v.as.f); break;
    case VAL_IP:
        addr_text(AS_ADDR(v), a);
        n = snprintf(text, sizeof(text), "%s=%s", key, a);
        break;
    case VAL_NET:
        addr_text(AS_ADDR(v), a);
        n = snprintf(text, sizeof(text), "%s=%s/%d", key, a, AS_ADDR(v)->prefix);
        break;
    default: return;
    }
    audit_arg(S, text, (size_t)n);
}

// ---- planning ----

static void plan(SabfState *S, Nl *nl, Change *c, int type, int flags, int ignore, const uint8_t *body, size_t len,
                 const char *what, int line) {
    MsgHead h;
    memset(&h, 0, sizeof(h));
    h.type = (uint32_t)type;
    h.flags = (uint32_t)flags;
    h.len = (uint32_t)len;
    h.ignore = ignore;
    snprintf(h.what, sizeof(h.what), "%s", what);
    nl_append(S, nl, &h, sizeof(h), line);
    nl_append(S, nl, body, len, line);
    c->nmsgs++;
}

static void touch(SabfState *S, Change *c, int index, int line) {
    if (index == 0) {
        c->noif = true;
        return;
    }
    for (int i = 0; i < c->ntouched; ++i)
        if (c->touched[i] == index) return;
    if (c->ntouched == LINKS_MAX)
        sabf_raise(S, ERR_VALUE, line, "%s(): one change can touch at most %d links", c->fname, LINKS_MAX);
    c->touched[c->ntouched++] = index;
}

static const Link *need_link(SabfState *S, const Nl *nl, const Change *c, const char *name, int line) {
    const Link *l = find_link(nl, name);
    if (!l) sabf_raise(S, ERR_VALUE, line, "%s(): no link named \"%.40s\"", c->fname, name);
    return l;
}

// An RTM_NEWLINK body for link index: flags under change, and one attribute (attr 0: none)
static size_t link_body(uint8_t *body, int index, unsigned flags, unsigned change, int attr, const void *data,
                        size_t len) {
    memset(body, 0, 16);
    int32_t i = index;
    uint32_t f = flags, ch = change;
    memcpy(body + 4, &i, 4);
    memcpy(body + 8, &f, 4);
    memcpy(body + 12, &ch, 4);
    size_t used = 16;
    if (attr) put_attr(body, &used, attr, data, len);
    return used;
}

static const Link *link_at(const Nl *nl, int index) {  // NULL if there's none
    for (size_t i = 0; i < nl->nlinks; ++i)
        if (nl->links[i].index == index) return &nl->links[i];
    return NULL;
}

static bool is_bond(const Link *l) {
    return l && strcmp(l->kind, "bond") == 0;
}

static size_t nest_start(uint8_t *msg, size_t *used, int type) {
    size_t at = *used;
    uint16_t n = 4, t = (uint16_t)(type | NLA_F_NESTED_);
    memcpy(msg + at, &n, 2);
    memcpy(msg + at + 2, &t, 2);
    *used += 4;
    return at;
}

static void nest_end(uint8_t *msg, size_t used, size_t at) {
    uint16_t n = (uint16_t)(used - at);
    memcpy(msg + at, &n, 2);
}

// What makes a link the kind of link it is; -1: not given
typedef struct {
    int         kind;  // K_*
    int         vlan_id, vlan_proto, mode, miimon, stp;
    const char *peer;  // veth: the peer's name, and the index it gets (0: any)
    int         peer_index;
} KindInfo;

// IFLA_LINKINFO: the kind, and its data
static void put_linkinfo(uint8_t *msg, size_t *used, const KindInfo *k) {
    size_t info = nest_start(msg, used, IFLA_LINKINFO);
    put_attr(msg, used, IFLA_INFO_KIND, kind_names[k->kind], strlen(kind_names[k->kind]));
    size_t data = nest_start(msg, used, IFLA_INFO_DATA);
    if (k->kind == K_VLAN) {
        uint16_t id = (uint16_t)k->vlan_id;
        uint8_t proto[2] = {(uint8_t)(k->vlan_proto >> 8), (uint8_t)k->vlan_proto};  // big-endian
        put_attr(msg, used, IFLA_VLAN_ID, &id, 2);
        put_attr(msg, used, IFLA_VLAN_PROTOCOL, proto, 2);
    } else if (k->kind == K_MACVLAN && k->mode >= 0) {
        uint32_t mode = (uint32_t)k->mode;
        put_attr(msg, used, IFLA_MACVLAN_MODE, &mode, 4);
    } else if (k->kind == K_BOND) {
        uint8_t mode = (uint8_t)k->mode;
        uint32_t miimon = (uint32_t)k->miimon;
        if (k->mode >= 0) put_attr(msg, used, IFLA_BOND_MODE, &mode, 1);
        if (k->miimon >= 0) put_attr(msg, used, IFLA_BOND_MIIMON, &miimon, 4);
    } else if (k->kind == K_BRIDGE && k->stp >= 0) {
        uint32_t stp = (uint32_t)k->stp;
        put_attr(msg, used, IFLA_BR_STP_STATE, &stp, 4);
    } else if (k->kind == K_VETH) {
        size_t peer = nest_start(msg, used, VETH_INFO_PEER);
        uint8_t ifi[16] = {0};
        int32_t index = k->peer_index;
        memcpy(ifi + 4, &index, 4);
        memcpy(msg + *used, ifi, 16);
        *used += 16;
        put_attr(msg, used, IFLA_IFNAME, k->peer, strlen(k->peer) + 1);
        nest_end(msg, *used, peer);
    }
    if (*used == data + 4) *used = data;  // nothing in it
    else nest_end(msg, *used, data);
    nest_end(msg, *used, info);
}

static void plan_info(SabfState *S, Nl *nl, Change *c, const Link *l, const KindInfo *k, const char *what, int line) {
    uint8_t body[LINK_BODY_MAX];
    size_t used = link_body(body, l->index, 0, 0, 0, NULL, 0);
    put_linkinfo(body, &used, k);
    plan(S, nl, c, RTM_NEWLINK, 0, 0, body, used, what, line);
}

static const char *macvlan_mode_name(int mode) {
    for (int i = 0; i < COUNT(macvlan_values); ++i)
        if (macvlan_values[i] == mode) return macvlan_modes[i];
    return "?";
}

// net.link_add on a link that's there: the kind's settings that can change in place (up: whether the link
// will be up when these are sent)
static void plan_tunables(SabfState *S, Nl *nl, Change *c, const Link *l, bool up, int line) {
    KindInfo k = {c->kind, -1, -1, -1, -1, -1, NULL, 0};
    char what[96];
    if (c->kind == K_BOND && c->mode >= 0 && c->mode != l->mode) {
        if (up)
            sabf_raise(S, ERR_VALUE, line, "%s(): can't change the mode of %s while it's up (pass up=false too)", c->fname,
                       l->name);
        for (size_t i = 0; i < nl->nlinks; ++i)
            if (nl->links[i].master == l->index)
                sabf_raise(S, ERR_VALUE, line, "%s(): can't change the mode of %s while it has ports (%s is one)",
                           c->fname, l->name, nl->links[i].name);
        k.mode = c->mode;
        snprintf(what, sizeof(what), "set the mode of %s to %s", l->name, bond_modes[c->mode]);
        plan_info(S, nl, c, l, &k, what, line);
        k.mode = -1;
    }
    if (c->kind == K_BOND && c->miimon >= 0 && c->miimon != l->miimon) {
        k.miimon = c->miimon;
        snprintf(what, sizeof(what), "set miimon of %s to %dms", l->name, c->miimon);
        plan_info(S, nl, c, l, &k, what, line);
    }
    if (c->kind == K_MACVLAN && c->mode >= 0 && c->mode != l->mode) {
        k.mode = c->mode;
        snprintf(what, sizeof(what), "set the mode of %s to %s", l->name, macvlan_mode_name(c->mode));
        plan_info(S, nl, c, l, &k, what, line);
    }
    if (c->kind == K_BRIDGE && c->stp >= 0 && c->stp != l->stp) {
        k.stp = c->stp;
        snprintf(what, sizeof(what), "turn stp %s on %s", c->stp ? "on" : "off", l->name);
        plan_info(S, nl, c, l, &k, what, line);
    }
}

static void plan_link_set(SabfState *S, Nl *nl, Change *c, int line) {
    const Link *l = need_link(S, nl, c, c->link, line);
    uint8_t body[16 + 4 + 32];
    char what[96];
    bool up = (l->flags & IFF_UP_) != 0;  // as it will be after the messages planned so far
    int want = c->up >= 0 ? c->up : up;   // up=nil keeps it as it is
    touch(S, c, l->index, line);
    if (c->up == 0 && up) {
        snprintf(what, sizeof(what), "take %s down", l->name);
        plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, 0, IFF_UP_, 0, NULL, 0), what, line);
        up = false;
    }
    if (c->op == LINK_ADD) plan_tunables(S, nl, c, l, up, line);
    if (c->rename && strcmp(c->rename, l->name) != 0) {
        if (find_link(nl, c->rename))
            sabf_raise(S, ERR_VALUE, line, "%s(): there is a link named \"%s\" already", c->fname, c->rename);
        snprintf(what, sizeof(what), "rename %s to %s", l->name, c->rename);
        plan(S, nl, c, RTM_NEWLINK, 0, 0, body,
             link_body(body, l->index, 0, 0, IFLA_IFNAME, c->rename, strlen(c->rename) + 1), what, line);
    }
    if (c->mac_len) {
        if (c->mac_len != l->mac_len)
            sabf_raise(S, ERR_VALUE, line, "%s(): %s has a %d-byte address, not %d", c->fname, l->name, (int)l->mac_len,
                       (int)c->mac_len);
        if (memcmp(c->mac, l->mac, c->mac_len) != 0) {
            snprintf(what, sizeof(what), "set the mac of %s", l->name);
            plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, 0, 0, IFLA_ADDRESS, c->mac, c->mac_len),
                 what, line);
        }
    }
    if (c->mtu >= 0 && (unsigned)c->mtu != l->mtu) {
        uint32_t mtu = (uint32_t)c->mtu;
        snprintf(what, sizeof(what), "set the mtu of %s to %u", l->name, mtu);
        plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, 0, 0, IFLA_MTU, &mtu, 4), what, line);
    }
    if (c->master || (c->nomaster && l->master)) {
        const Link *m = c->master ? need_link(S, nl, c, c->master, line) : NULL;
        if (m && m->index == l->index) sabf_raise(S, ERR_VALUE, line, "%s(): a link can't be its own master", c->fname);
        uint32_t want_master = m ? (uint32_t)m->index : 0;
        if (want_master != (uint32_t)l->master) {
            bool from_bond = is_bond(link_at(nl, l->master));
            if (l->master) touch(S, c, l->master, line);
            if (m) touch(S, c, m->index, line);
            if (is_bond(m) && up) {  // a bond takes only links that are down, and brings them up itself
                snprintf(what, sizeof(what), "take %s down to add it to %s", l->name, m->name);
                plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, 0, IFF_UP_, 0, NULL, 0), what, line);
            }
            if (m) snprintf(what, sizeof(what), "make %s the master of %s", m->name, l->name);
            else snprintf(what, sizeof(what), "take %s out of its master", l->name);
            plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, 0, 0, IFLA_MASTER, &want_master, 4), what,
                 line);
            if (is_bond(m)) up = true;
            else if (from_bond) up = false;  // a bond takes the links it lets go down
            if (is_bond(m) && c->up < 0) want = 1;
        }
    }
    const char *name = c->rename ? c->rename : l->name;
    if (want == 1 && !up) {
        snprintf(what, sizeof(what), "bring %s up", name);
        plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, IFF_UP_, IFF_UP_, 0, NULL, 0), what, line);
    } else if (want == 0 && up) {
        snprintf(what, sizeof(what), "take %s down", name);
        plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, 0, IFF_UP_, 0, NULL, 0), what, line);
    }
}

static const char *proto_name(int proto) {
    return proto == VLAN_8021AD ? "802.1ad" : "802.1Q";
}

// net.link_add on a link that's there: it must be the link asked for
static void check_same_link(SabfState *S, const Nl *nl, const Change *c, const Link *l, const Link *parent, int line) {
    const char *kind = kind_names[c->kind];
    if (strcmp(l->kind, kind) != 0) {
        if (l->kind[0])
            sabf_raise(S, ERR_VALUE, line, "%s(): there is a link named \"%s\" already, of kind %s, not %s", c->fname,
                       l->name, l->kind, kind);
        sabf_raise(S, ERR_VALUE, line, "%s(): there is a link named \"%s\" already, not of kind %s", c->fname, l->name,
                   kind);
    }
    const char *now = l->parent ? link_name(nl, l->parent) : NULL;
    if (!now) now = "a link in another namespace";
    if (parent && l->parent != parent->index)
        sabf_raise(S, ERR_VALUE, line, "%s(): %s is a %s on %s already, not on %s", c->fname, l->name, kind, now,
                   parent->name);
    if (c->kind == K_VLAN && l->vlan_id != c->vlan_id)
        sabf_raise(S, ERR_VALUE, line, "%s(): %s has vlan id %d already, not %d", c->fname, l->name, l->vlan_id,
                   c->vlan_id);
    if (c->kind == K_VLAN && l->vlan_proto != c->vlan_proto)
        sabf_raise(S, ERR_VALUE, line, "%s(): %s uses %s already, not %s", c->fname, l->name, proto_name(l->vlan_proto),
                   proto_name(c->vlan_proto));
    if (c->kind == K_VETH && strcmp(now, c->peer_name) != 0)
        sabf_raise(S, ERR_VALUE, line, "%s(): %s is paired with %s already, not %s", c->fname, l->name, now,
                   c->peer_name);
}

static void plan_link_add(SabfState *S, Nl *nl, Change *c, int line) {
    const Link *l = find_link(nl, c->link);
    const Link *parent = c->parent ? need_link(S, nl, c, c->parent, line) : NULL;
    if (l) {
        check_same_link(S, nl, c, l, parent, line);
        plan_link_set(S, nl, c, line);
        return;
    }
    if (c->peer_name && find_link(nl, c->peer_name))
        sabf_raise(S, ERR_VALUE, line, "%s(): can't make the veth pair %s and %s: there is a link named \"%s\" already",
                   c->fname, c->link, c->peer_name, c->peer_name);
    const Link *m = c->master ? need_link(S, nl, c, c->master, line) : NULL;
    if (m) touch(S, c, m->index, line);
    uint8_t body[LINK_BODY_MAX];
    unsigned up = c->up == 1 && !is_bond(m) ? IFF_UP_ : 0;  // a bond brings its ports up itself
    size_t used = link_body(body, 0, up, up, IFLA_IFNAME, c->link, strlen(c->link) + 1);
    uint32_t u;
    if (parent) put_attr(body, &used, IFLA_LINK, (u = (uint32_t)parent->index, &u), 4);
    if (c->mtu >= 0) put_attr(body, &used, IFLA_MTU, (u = (uint32_t)c->mtu, &u), 4);
    if (c->mac_len) put_attr(body, &used, IFLA_ADDRESS, c->mac, c->mac_len);
    if (m) put_attr(body, &used, IFLA_MASTER, (u = (uint32_t)m->index, &u), 4);
    KindInfo k = {c->kind, c->vlan_id, c->vlan_proto, c->mode, c->miimon, c->stp, c->peer_name, 0};
    put_linkinfo(body, &used, &k);
    char what[96];
    if (c->peer_name) snprintf(what, sizeof(what), "make the veth pair %s and %s", c->link, c->peer_name);
    else snprintf(what, sizeof(what), "make the %s link %s", kind_names[c->kind], c->link);
    plan(S, nl, c, RTM_NEWLINK, NL_CREATE | NL_EXCL, 0, body, used, what, line);
    c->create[c->ncreate++] = c->link;
    if (c->peer_name) c->create[c->ncreate++] = c->peer_name;
    if (is_bond(m) && c->up == 0) {  // by name: its index isn't known yet
        snprintf(what, sizeof(what), "take %s down", c->link);
        plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, 0, 0, IFF_UP_, IFLA_IFNAME, c->link, strlen(c->link) + 1),
             what, line);
    }
}

static bool has_index(const int *list, int n, int index) {
    for (int i = 0; i < n; ++i)
        if (list[i] == index) return true;
    return false;
}

// The kernel deletes these with the link they're on
static bool goes_with_parent(const Link *l) {
    static const char *const kinds[] = {"vlan", "macvlan", "macvtap", "ipvlan", "ipvtap"};
    return l->parent && name_in(l->kind, kinds, COUNT(kinds)) >= 0;
}

// Whether a rollback could make the link again: one of our kinds, with its parent or peer here
static bool can_make_again(const Link *l) {
    int kind = kind_of(l->kind);
    return kind >= 0 && (l->parent || (kind != K_VLAN && kind != K_MACVLAN && kind != K_VETH));
}

static void plan_link_del(SabfState *S, Nl *nl, Change *c, int line) {
    const Link *l = find_link(nl, c->link);
    if (!l) return;
    int gone[LINKS_MAX], n = 0;  // what goes with it
    gone[n++] = l->index;
    if (strcmp(l->kind, "veth") == 0 && link_at(nl, l->parent)) gone[n++] = l->parent;
    for (bool more = true; more;) {
        more = false;
        for (size_t i = 0; i < nl->nlinks; ++i) {
            const Link *d = &nl->links[i];
            if (!goes_with_parent(d) || has_index(gone, n, d->index) || !has_index(gone, n, d->parent)) continue;
            if (n == LINKS_MAX)
                sabf_raise(S, ERR_VALUE, line, "%s(): one change can touch at most %d links", c->fname, LINKS_MAX);
            gone[n++] = d->index;
            more = true;
        }
    }
    for (int i = 0; i < n; ++i) {
        const Link *g = link_at(nl, gone[i]);
        touch(S, c, g->index, line);
        if (g->master) touch(S, c, g->master, line);
        if (!c->lost[0] && !can_make_again(g)) snprintf(c->lost, sizeof(c->lost), "%s", g->name);
    }
    for (size_t i = 0; i < nl->nlinks; ++i)  // its ports
        if (nl->links[i].master && has_index(gone, n, nl->links[i].master)) touch(S, c, nl->links[i].index, line);
    uint8_t body[16];
    char what[96];
    snprintf(what, sizeof(what), "delete %s", l->name);
    plan(S, nl, c, RTM_DELLINK, 0, ENODEV, body, link_body(body, l->index, 0, 0, 0, NULL, 0), what, line);
}

typedef struct {
    const Change *c;
    bool          found, same;
} NeighPlan;

static void on_neigh_plan(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    (void)S, (void)nl, (void)line;
    NeighPlan *p = ctx;
    const Change *c = p->c;
    uint16_t state;
    if (len < 12 || m[0] != c->family || (int)u32_at(m + 4) != c->index || (memcpy(&state, m + 8, 2), state == 0))
        return;
    const uint8_t *at[NDA_MAX_ + 1];
    size_t al[NDA_MAX_ + 1], n = addr_len(c->family);
    nl_attrs(m + 12, len - 12, at, al, NDA_MAX_);
    if (!at[NDA_DST] || al[NDA_DST] != n || memcmp(at[NDA_DST], c->ip, n) != 0) return;
    p->found = true;
    p->same = (state & NUD_PERMANENT_) && at[NDA_LLADDR] && al[NDA_LLADDR] == c->mac_len &&
              memcmp(at[NDA_LLADDR], c->mac, c->mac_len) == 0;
}

static void plan_neigh(SabfState *S, Nl *nl, Change *c, int line) {
    const Link *l = need_link(S, nl, c, c->link, line);
    touch(S, c, l->index, line);
    if (c->op == NEIGH_ADD && c->mac_len != l->mac_len)
        sabf_raise(S, ERR_VALUE, line, "%s(): %s has %d-byte addresses, not %d", c->fname, l->name, (int)l->mac_len,
                   (int)c->mac_len);
    NeighPlan p = {c, false, false};
    uint8_t body[12 + 20 + 36] = {0};
    body[0] = (uint8_t)c->family;
    int err = nl_request(S, nl, &p, RTM_GETNEIGH, NL_DUMP, body, 12, RTM_NEWNEIGH, on_neigh_plan, line);
    if (err) nl_fail(S, c->fname, err, line);
    if (c->op == NEIGH_ADD ? p.same : !p.found) return;
    int32_t index = l->index;
    uint16_t state = NUD_PERMANENT_;
    memcpy(body + 4, &index, 4);
    memcpy(body + 8, &state, 2);
    size_t used = 12;
    put_attr(body, &used, NDA_DST, c->ip, addr_len(c->family));
    char ip[46], what[96];
    ip_text(c->family, c->ip, ip);
    if (c->op == NEIGH_ADD) {
        put_attr(body, &used, NDA_LLADDR, c->mac, c->mac_len);
        snprintf(what, sizeof(what), "add the neighbor %s on %s", ip, l->name);
        plan(S, nl, c, RTM_NEWNEIGH, NL_CREATE | NL_REPLACE, 0, body, used, what, line);
    } else {
        snprintf(what, sizeof(what), "delete the neighbor %s on %s", ip, l->name);
        plan(S, nl, c, RTM_DELNEIGH, 0, ENOENT, body, used, what, line);
    }
}

typedef struct {
    int     family, prefix, index;
    uint8_t local[16], peer[16];
    bool    temporary;
    bool    kernel;   // made by the kernel (IFA_PROTO kernel_lo, kernel_ra or kernel_ll; Linux 6.3+)
} AddrKey;

static bool addr_key(const uint8_t *m, size_t len, AddrKey *k) {
    if (len < 8 || (m[0] != 2 && m[0] != 10)) return false;
    const uint8_t *at[IFA_MAX_ + 1];
    size_t al[IFA_MAX_ + 1];
    nl_attrs(m + 8, len - 8, at, al, IFA_MAX_);
    size_t n = addr_len(m[0]);
    const uint8_t *local = at[IFA_LOCAL] && al[IFA_LOCAL] >= n ? at[IFA_LOCAL] : at[IFA_ADDRESS];
    if (!local || (local == at[IFA_ADDRESS] && al[IFA_ADDRESS] < n)) return false;
    memset(k, 0, sizeof(*k));
    k->family = m[0];
    k->prefix = m[1];
    k->index = (int)u32_at(m + 4);
    memcpy(k->local, local, n);
    memcpy(k->peer, at[IFA_ADDRESS] && al[IFA_ADDRESS] >= n ? at[IFA_ADDRESS] : local, n);
    uint32_t flags = at[IFA_FLAGS] && al[IFA_FLAGS] >= 4 ? u32_at(at[IFA_FLAGS]) : m[2];
    k->temporary = k->family == 10 && (flags & IFA_F_TEMPORARY_);
    k->kernel = at[IFA_PROTO] && al[IFA_PROTO] >= 1 && at[IFA_PROTO][0] >= 1 && at[IFA_PROTO][0] <= 3;
    return true;
}

static bool same_key(const AddrKey *a, const AddrKey *b) {
    size_t n = addr_len(a->family);
    return a->family == b->family && a->prefix == b->prefix && a->index == b->index &&
           memcmp(a->local, b->local, n) == 0 && memcmp(a->peer, b->peer, n) == 0;
}

static void on_addr_plan(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    Change *c = ctx;
    AddrKey k;
    if (!addr_key(m, len, &k) || k.index != c->index || k.family != c->family) return;
    size_t n = addr_len(c->family);
    if (memcmp(k.local, c->ip, n) != 0) return;
    if (c->op == ADDR_ADD) {
        if (k.prefix == c->prefix && memcmp(k.peer, c->has_peer ? c->peer : c->ip, n) == 0) c->same = true;
        return;
    }
    if (c->prefix >= 0 && k.prefix != c->prefix) return;
    uint8_t body[8 + 2 * 20];
    size_t used = 8;
    memcpy(body, m, 8);
    body[2] = 0;
    put_attr(body, &used, IFA_LOCAL, k.local, n);
    put_attr(body, &used, IFA_ADDRESS, k.peer, n);
    char ip[64], what[96];
    ip_text(c->family, k.local, ip);
    snprintf(what, sizeof(what), "delete %s/%d from %s", ip, k.prefix, c->link);
    plan(S, nl, c, RTM_DELADDR, 0, EADDRNOTAVAIL, body, used, what, line);
}

static void plan_addr(SabfState *S, Nl *nl, Change *c, int line) {
    touch(S, c, c->index, line);
    uint8_t ifa[8] = {(uint8_t)c->family};
    int err = nl_request(S, nl, c, RTM_GETADDR, NL_DUMP, ifa, sizeof(ifa), RTM_NEWADDR, on_addr_plan, line);
    if (err) nl_fail(S, c->fname, err, line);
    if (c->op == ADDR_DEL || c->same) return;
    size_t n = addr_len(c->family);
    uint8_t body[8 + 3 * 20];
    size_t used = 8;
    memset(body, 0, 8);
    body[0] = (uint8_t)c->family;
    body[1] = (uint8_t)c->prefix;
    int32_t index = c->index;
    memcpy(body + 4, &index, 4);
    if (c->family == 2 && c->ip[0] == 127) body[3] = SCOPE_HOST;
    if (c->family == 10 && c->ip[0] == 0xfe && (c->ip[1] & 0xc0) == 0x80) body[3] = SCOPE_LINK;
    put_attr(body, &used, IFA_LOCAL, c->ip, n);
    put_attr(body, &used, IFA_ADDRESS, c->has_peer ? c->peer : c->ip, n);
    if (c->family == 2 && !c->has_peer && c->prefix <= 30) {  // the subnet's broadcast address, as `brd +` does
        uint8_t brd[4];
        for (int i = 0; i < 4; ++i) {
            int bits = c->prefix - 8 * i;
            uint8_t host = bits >= 8 ? 0 : bits <= 0 ? 0xff : (uint8_t)(0xff >> bits);
            brd[i] = c->ip[i] | host;
        }
        put_attr(body, &used, IFA_BROADCAST, brd, 4);
    }
    char ip[64], what[96];
    ip_text(c->family, c->ip, ip);
    snprintf(what, sizeof(what), "add %s/%d to %s", ip, c->prefix, c->link);
    plan(S, nl, c, RTM_NEWADDR, NL_CREATE | NL_EXCL, 0, body, used, what, line);
}

// The links a route goes through (its RTA_OIF, or its nexthops'); none for blackhole and the like
static int route_links(const uint8_t *m, size_t len, int *out, int max) {
    const uint8_t *at[RTA_MAX_ + 1];
    size_t al[RTA_MAX_ + 1];
    nl_attrs(m + 12, len - 12, at, al, RTA_MAX_);
    int n = 0;
    if (at[RTA_OIF] && al[RTA_OIF] >= 4 && u32_at(at[RTA_OIF])) out[n++] = (int)u32_at(at[RTA_OIF]);
    const uint8_t *p = at[RTA_MULTIPATH];
    for (size_t off = 0; p && off + 8 <= al[RTA_MULTIPATH] && n < max;) {  // rtnexthop: len, flags, hops, ifindex
        uint16_t hl;
        memcpy(&hl, p + off, 2);
        if (hl < 8 || off + hl > al[RTA_MULTIPATH]) break;
        int index = (int)u32_at(p + off + 4);
        if (index) out[n++] = index;
        off += pad4(hl);
    }
    return n;
}

static bool same_addr(const uint8_t *attr, size_t alen, const uint8_t *want, size_t n) {
    if (!want) return attr == NULL;
    return attr && alen >= n && memcmp(attr, want, n) == 0;
}

// The route m as a message that would add it back: the header without state flags, and the attributes
// that say what the route is (no cache info or expiry; nexthops without their state flags). del: for
// deleting it, without the nexthops, so a multipath route goes as a whole. 0 if it's too big.
static size_t canon_route(const uint8_t *m, size_t len, uint8_t *out, bool del) {
    static const bool keep[RTA_MAX_ + 1] = {
        [RTA_DST] = true,     [RTA_SRC] = true,       [RTA_OIF] = true,       [RTA_GATEWAY] = true,
        [RTA_PRIORITY] = true, [RTA_PREFSRC] = true,  [RTA_METRICS] = true,   [RTA_MULTIPATH] = true,
        [RTA_FLOW] = true,    [RTA_TABLE] = true,     [RTA_VIA] = true,       [RTA_PREF] = true,
        [RTA_ENCAP_TYPE] = true, [RTA_ENCAP] = true,  [RTA_NH_ID] = true};
    // a route through a nexthop object is listed with the object's gateway and link, which the kernel
    // refuses next to RTA_NH_ID
    static const bool by_nexthop[RTA_MAX_ + 1] = {
        [RTA_OIF] = true, [RTA_GATEWAY] = true, [RTA_MULTIPATH] = true, [RTA_FLOW] = true, [RTA_VIA] = true,
        [RTA_ENCAP_TYPE] = true, [RTA_ENCAP] = true};
    if (len < 12 || len > CANON_MAX) return 0;
    const uint8_t *at[RTA_MAX_ + 1];
    size_t al[RTA_MAX_ + 1];
    nl_attrs(m + 12, len - 12, at, al, RTA_MAX_);
    bool nhid = at[RTA_NH_ID] != NULL;
    memcpy(out, m, 12);
    uint32_t flags = u32_at(m + 8) & RTNH_SETTABLE;
    memcpy(out + 8, &flags, 4);
    size_t used = 12;
    for (size_t off = 12; off + 4 <= len;) {
        uint16_t alen, type;
        memcpy(&alen, m + off, 2);
        memcpy(&type, m + off + 2, 2);
        if (alen < 4 || off + alen > len) break;
        type &= 0x3fff;
        if (type <= RTA_MAX_ && keep[type] && !(del && type == RTA_MULTIPATH) && !(nhid && by_nexthop[type])) {
            memcpy(out + used, m + off, alen);
            memset(out + used + alen, 0, pad4(alen) - alen);
            for (size_t h = 4; type == RTA_MULTIPATH && h + 8 <= alen;) {
                uint16_t hl;
                memcpy(&hl, out + used + h, 2);
                if (hl < 8 || h + hl > alen) break;
                out[used + h + 2] &= RTNH_SETTABLE;
                h += pad4(hl);
            }
            used += pad4(alen);
        }
        off += pad4(alen);
    }
    return used;
}

static uint32_t route_table(const uint8_t *m, const uint8_t *const *at, const size_t *al) {
    return at[RTA_TABLE] && al[RTA_TABLE] >= 4 ? u32_at(at[RTA_TABLE]) : m[4];
}

static void on_route_plan(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    Change *c = ctx;
    if (len < 12 || m[0] != c->family || (u32_at(m + 8) & RTM_F_CLONED_)) return;
    const uint8_t *at[RTA_MAX_ + 1];
    size_t al[RTA_MAX_ + 1];
    nl_attrs(m + 12, len - 12, at, al, RTA_MAX_);
    size_t n = addr_len(c->family);
    if (route_table(m, at, al) != c->table || m[1] != c->prefix || m[2] != 0 || m[3] != 0) return;
    uint8_t dst[16] = {0};
    if (at[RTA_DST] && al[RTA_DST] >= n) memcpy(dst, at[RTA_DST], n);
    if (memcmp(dst, c->ip, n) != 0) return;
    int64_t metric = at[RTA_PRIORITY] && al[RTA_PRIORITY] >= 4 ? u32_at(at[RTA_PRIORITY]) : 0;
    int links[16], nlinks = route_links(m, len, links, 16);
    // IPv6 has no metric 0: the kernel stores 0 (and no metric) as 1024
    int64_t want = c->metric > 0 || (c->metric == 0 && c->family == 2) ? c->metric : c->family == 2 ? 0 : 1024;
    if (c->op == ROUTE_ADD) {
        if (metric != want) return;
        if (m[7] == c->type && !at[RTA_MULTIPATH] && same_addr(at[RTA_GATEWAY], al[RTA_GATEWAY], c->has_gw ? c->gw : NULL, n) &&
            same_addr(at[RTA_PREFSRC], al[RTA_PREFSRC], c->has_src ? c->src : NULL, n) &&
            nlinks == (c->index ? 1 : 0) && (!c->index || links[0] == c->index)) {
            c->same = true;
            return;
        }
        for (int i = 0; i < nlinks; ++i) touch(S, c, links[i], line);  // it's replaced, so it's touched too
        if (!nlinks) touch(S, c, 0, line);
        return;
    }
    if (c->metric >= 0 && metric != want) return;
    if (c->has_gw && !same_addr(at[RTA_GATEWAY], al[RTA_GATEWAY], c->gw, n)) return;
    if (c->type && m[7] != c->type) return;
    if (c->index) {
        bool through = false;
        for (int i = 0; i < nlinks; ++i) through = through || links[i] == c->index;
        if (!through) return;
    }
    uint8_t body[CANON_MAX + 4];
    size_t blen = canon_route(m, len, body, true);
    if (!blen) sabf_raise(S, ERR_VALUE, line, "%s(): the route to that destination is too big to delete", c->fname);
    for (int i = 0; i < nlinks; ++i) touch(S, c, links[i], line);
    if (!nlinks) touch(S, c, 0, line);
    char d[56], what[96];
    dst_text(c, d, sizeof(d));
    snprintf(what, sizeof(what), "delete the route to %s", d);
    plan(S, nl, c, RTM_DELROUTE, 0, ESRCH, body, blen, what, line);
}

static void on_gateway_route(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    (void)S, (void)nl, (void)line;
    Change *c = ctx;
    int links[1];
    if (len >= 12 && route_links(m, len, links, 1) == 1) c->index = links[0];
}

static void plan_route(SabfState *S, Nl *nl, Change *c, int line) {
    size_t n = addr_len(c->family);
    char gw[64];
    if (c->has_gw) ip_text(c->family, c->gw, gw);
    if (c->op == ROUTE_ADD && c->has_gw && !c->index) {  // the link the gateway is reached through
        uint8_t req[12 + 4 + 16] = {(uint8_t)c->family, (uint8_t)(n * 8)};
        size_t used = 12;
        put_attr(req, &used, RTA_DST, c->gw, n);
        int err = nl_request(S, nl, c, RTM_GETROUTE, 0, req, used, RTM_NEWROUTE, on_gateway_route, line);
        if (err && err != ENETUNREACH && err != EHOSTUNREACH && err != EACCES && err != EINVAL)
            nl_fail(S, c->fname, err, line);
        if (!c->index)
            sabf_raise(S, ERR_VALUE, line, "%s(): the gateway %s can't be reached through any link (pass link=)", c->fname, gw);
    }
    uint8_t rtm[12] = {(uint8_t)c->family};
    int err = nl_request(S, nl, c, RTM_GETROUTE, NL_DUMP, rtm, sizeof(rtm), RTM_NEWROUTE, on_route_plan, line);
    if (err) nl_fail(S, c->fname, err, line);
    if (c->op == ROUTE_DEL || c->same) return;
    touch(S, c, c->index, line);
    uint8_t body[12 + 5 * 20 + 8];
    size_t used = 12;
    memset(body, 0, 12);
    body[0] = (uint8_t)c->family;
    body[1] = (uint8_t)c->prefix;
    body[4] = c->table < 256 ? (uint8_t)c->table : 0;
    body[5] = PROTO_BOOT;
    body[6] = c->family == 2 && c->type == RTN_UNICAST_ && !c->has_gw ? SCOPE_LINK : 0;
    body[7] = (uint8_t)c->type;
    put_attr(body, &used, RTA_TABLE, &c->table, 4);
    if (c->prefix) put_attr(body, &used, RTA_DST, c->ip, n);
    if (c->has_gw) put_attr(body, &used, RTA_GATEWAY, c->gw, n);
    if (c->index) {
        uint32_t oif = (uint32_t)c->index;
        put_attr(body, &used, RTA_OIF, &oif, 4);
    }
    if (c->metric >= 0) {
        uint32_t metric = (uint32_t)c->metric;
        put_attr(body, &used, RTA_PRIORITY, &metric, 4);
    }
    if (c->has_src) put_attr(body, &used, RTA_PREFSRC, c->src, n);
    char d[56], what[96];
    dst_text(c, d, sizeof(d));
    snprintf(what, sizeof(what), "add the route to %s", d);
    plan(S, nl, c, RTM_NEWROUTE, NL_CREATE | NL_REPLACE, 0, body, used, what, line);
}

// ---- the watcher ----

typedef struct {
    SabfState *S;
    int        line;
    Link      *links;   // the touched links, as they were, and the links stacked on them
    size_t     nlinks, lcap;
    int        ntouched;  // how many of links a change named (the rest are stacked on those)
    bool       noif;    // routes without a link are touched too
    uint8_t   *addrs;   // what was saved: each a u32 length, then the message, padded
    uint8_t   *routes;
    size_t     alen, acap, rlen, rcap;
    Nl        *nl;      // open during a command
    size_t     newfrom; // while saving: links[newfrom..] are new
    bool       newnoif;
    uint8_t   *neighs;  // permanent neighbor entries
    size_t     nlen, ncap;
    char       created[TOUCH_MAX][16];  // links the change made, which a rollback deletes
    int        created_index[TOUCH_MAX];  // 0 until it's there
    int        ncreated;  // ntouched and ncreated share TOUCH_MAX
    char       what[600];  // the link names, and * for routes without a link
} Watch;

static void save(SabfState *S, uint8_t **buf, size_t *len, size_t *cap, const uint8_t *m, size_t n, int line) {
    size_t need = 4 + pad4(n);
    while (*cap - *len < need) {
        size_t more = *cap ? *cap * 2 : 8192;
        uint8_t *q = realloc(*buf, more);
        if (!q) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
        *buf = q;
        *cap = more;
    }
    uint32_t l = (uint32_t)n;
    memcpy(*buf + *len, &l, 4);
    memcpy(*buf + *len + 4, m, n);
    memset(*buf + *len + 4 + n, 0, pad4(n) - n);
    *len += need;
}

#define EACH_SAVED(buf, blen, m, mlen)                                                               \
    for (size_t off_ = 0, mlen = 0; off_ + 4 <= (blen) && (mlen = u32_at((buf) + off_), true);      \
         off_ += 4 + pad4(mlen))                                                                     \
        for (const uint8_t *m = (buf) + off_ + 4; m; m = NULL)

static bool saved_route(const uint8_t *buf, size_t blen, const uint8_t *r, size_t rlen) {
    EACH_SAVED(buf, blen, m, mlen)
    if (mlen == rlen && memcmp(m, r, rlen) == 0) return true;
    return false;
}

static bool saved_addr(const uint8_t *buf, size_t blen, const AddrKey *k) {
    EACH_SAVED(buf, blen, m, mlen) {
        AddrKey other;
        if (addr_key(m, mlen, &other) && same_key(&other, k)) return true;
    }
    return false;
}

static int touched_at(const Watch *w, int index) {  // its place in w->links, or -1
    for (size_t i = 0; i < w->nlinks; ++i)
        if (w->links[i].index == index) return (int)i;
    return -1;
}

static int created_at(const Watch *w, int index, const char *name) {  // by index, or by name if not NULL
    for (int i = 0; i < w->ncreated; ++i)
        if (name ? strcmp(w->created[i], name) == 0 : w->created_index[i] == index) return i;
    return -1;
}

// A permanent neighbor entry as a message that would add it back; 0 if it isn't one
static size_t canon_neigh(const uint8_t *m, size_t len, uint8_t *out) {
    uint16_t state;
    if (len < 12 || (m[0] != 2 && m[0] != 10) || (memcpy(&state, m + 8, 2), !(state & NUD_PERMANENT_))) return 0;
    const uint8_t *at[NDA_MAX_ + 1];
    size_t al[NDA_MAX_ + 1];
    nl_attrs(m + 12, len - 12, at, al, NDA_MAX_);
    if (!at[NDA_DST] || al[NDA_DST] != addr_len(m[0]) || !at[NDA_LLADDR] || al[NDA_LLADDR] > 32) return 0;
    memset(out, 0, 12);
    out[0] = m[0];
    memcpy(out + 4, m + 4, 4);
    memcpy(out + 8, &state, 2);
    out[8] = NUD_PERMANENT_;
    out[9] = 0;
    out[10] = m[10] & NTF_ROUTER_;
    size_t used = 12;
    put_attr(out, &used, NDA_DST, at[NDA_DST], al[NDA_DST]);
    put_attr(out, &used, NDA_LLADDR, at[NDA_LLADDR], al[NDA_LLADDR]);
    return used;
}

// Two canonical entries for the same address on the same link (full: and the same in every way)
static bool same_neigh(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, bool full) {
    if (full) return alen == blen && memcmp(a, b, alen) == 0;
    size_t n = addr_len(a[0]);
    return alen >= 16 + n && blen >= 16 + n && a[0] == b[0] && memcmp(a + 4, b + 4, 4) == 0 &&
           memcmp(a + 16, b + 16, n) == 0;
}

static bool saved_neigh(const uint8_t *buf, size_t blen, const uint8_t *n, size_t nlen, bool full) {
    EACH_SAVED(buf, blen, m, mlen)
    if (same_neigh(m, mlen, n, nlen, full)) return true;
    return false;
}

static void on_save_neigh(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    (void)nl;
    Watch *w = ctx;
    uint8_t out[80];
    size_t n = canon_neigh(m, len, out);
    if (n && touched_at(w, (int)u32_at(out + 4)) >= (int)w->newfrom) save(S, &w->neighs, &w->nlen, &w->ncap, out, n, line);
}

// An address message as one that would add it back; 0 if it's too big
static size_t canon_addr(const uint8_t *m, size_t len, uint8_t *out) {
    if (len < 8 || len > ADDR_MAX) return 0;
    memcpy(out, m, 8);
    out[2] &= IFA_SETTABLE & 0xff;
    size_t used = 8;
    const uint8_t *at[IFA_MAX_ + 1];
    size_t al[IFA_MAX_ + 1];
    nl_attrs(m + 8, len - 8, at, al, IFA_MAX_);
    static const int copy[] = {IFA_ADDRESS, IFA_LOCAL, IFA_LABEL, IFA_BROADCAST};
    for (int i = 0; i < COUNT(copy); ++i)
        if (at[copy[i]]) put_attr(out, &used, copy[i], at[copy[i]], al[copy[i]]);
    if (at[IFA_FLAGS] && al[IFA_FLAGS] >= 4) {
        uint32_t flags = u32_at(at[IFA_FLAGS]) & IFA_SETTABLE;
        put_attr(out, &used, IFA_FLAGS, &flags, 4);
    }
    if (at[IFA_CACHEINFO] && al[IFA_CACHEINFO] >= 16 && u32_at(at[IFA_CACHEINFO] + 4) != UINT32_MAX)
        put_attr(out, &used, IFA_CACHEINFO, at[IFA_CACHEINFO], 16);  // lifetimes left; the kernel ignores the rest
    return used;
}

static void on_save_addr(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    (void)nl;
    Watch *w = ctx;
    AddrKey k;
    int at;
    if (!addr_key(m, len, &k) || k.temporary || k.kernel || (at = touched_at(w, k.index)) < (int)w->newfrom) return;
    uint8_t out[ADDR_MAX];
    size_t n = canon_addr(m, len, out);
    if (n) save(S, &w->addrs, &w->alen, &w->acap, out, n, line);
}

// The place in w->links of the link with the saved address a, or -1
static int addr_owner(const Watch *w, int family, const uint8_t *a) {
    EACH_SAVED(w->addrs, w->alen, m, mlen) {
        AddrKey k;
        if (addr_key(m, mlen, &k) && k.family == family && memcmp(k.local, a, addr_len(family)) == 0)
            return touched_at(w, k.index);
    }
    return -1;
}

// Whether route m goes through a touched link (or has none and those are touched), or takes an address of
// one as its source (the kernel deletes it with the address). With fresh, only if it wasn't saved before:
// one of those links was touched just now and none earlier.
static bool route_touched(const Watch *w, const uint8_t *m, size_t len, bool fresh) {
    if (len < 12 || (m[0] != 2 && m[0] != 10) || (u32_at(m + 8) & RTM_F_CLONED_)) return false;
    int links[64], n = route_links(m, len, links, 64);
    const uint8_t *at[RTA_MAX_ + 1];
    size_t al[RTA_MAX_ + 1];
    nl_attrs(m + 12, len - 12, at, al, RTA_MAX_);
    bool now = false, before = false;
    if (n == 0) {
        now = fresh ? w->newnoif : w->noif;
        before = fresh && w->noif;
    }
    for (int i = 0; i < n; ++i) {
        int place = touched_at(w, links[i]);
        if (place >= (int)w->newfrom) now = true;
        else if (place >= 0) before = true;
    }
    int src = at[RTA_PREFSRC] && al[RTA_PREFSRC] >= addr_len(m[0]) ? addr_owner(w, m[0], at[RTA_PREFSRC]) : -1;
    if (src >= (int)w->newfrom) now = true;
    else if (src >= 0) before = true;
    return fresh ? now && !before : now || before;
}

static void on_save_route(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    (void)nl;
    Watch *w = ctx;
    if (!route_touched(w, m, len, true)) return;
    // IPv6 local routes come with an address once duplicate detection is done, at metric 0, which a route
    // added from outside can't have (the kernel makes it 1024): adding one back would race the kernel
    if (m[0] == 10 && m[4] == TABLE_LOCAL && m[5] == PROTO_KERNEL) return;
    uint8_t out[CANON_MAX + 4];
    size_t n = canon_route(m, len, out, false);
    if (n) save(S, &w->routes, &w->rlen, &w->rcap, out, n, line);
}

static void watch_close(Watch *w) {
    Nl *nl = w->nl;
    if (!nl) return;
    close(nl->fd);
    free(nl->links);
    free(nl->data);
    free(nl->dump);
    free(nl);
    w->nl = NULL;
}

// Runs fn in the watcher with a netlink socket and an error handler; false (with the message in
// S->err_message) if it failed
static bool guarded(Watch *w, void (*fn)(Watch *w, void *arg), void *arg) {
    SabfState *S = w->S;
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        watch_close(w);
        return false;
    }
    Nl *nl = calloc(1, sizeof(Nl));
    if (!nl) sabf_raise(S, ERR_MEMORY, w->line, "Out of memory");
    nl->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE_);
    if (nl->fd < 0) {
        int err = errno;
        free(nl);
        nl_fail(S, "net.rollback", err, w->line);
    }
    w->nl = nl;
    fn(w, arg);
    S->error_jmp = outer;
    watch_close(w);
    return true;
}

typedef struct {
    int  index[TOUCH_MAX];
    int  n;
    bool noif;
    char create[2][16];  // links the change will make
    int  ncreate;
} Touch;

static void do_touch(Watch *w, void *arg) {
    const Touch *t = arg;
    SabfState *S = w->S;
    Nl *nl = w->nl;
    int line = w->line;
    load_links(S, nl, "net.rollback", line);
    for (int i = 0; i < w->ncreated; ++i) {  // made by an earlier change, so they're there now
        const Link *l = w->created_index[i] ? NULL : find_link(nl, w->created[i]);
        if (l) w->created_index[i] = l->index;
    }
    for (int i = 0; i < t->ncreate; ++i) {
        if (find_link(nl, t->create[i])) continue;  // the change will fail
        int at = created_at(w, 0, t->create[i]);
        if (at >= 0) {  // made, deleted, and made again
            w->created_index[at] = 0;
            continue;
        }
        if (w->ntouched + w->ncreated >= TOUCH_MAX)
            sabf_raise(S, ERR_VALUE, line, "a waiting network change can touch at most %d links", TOUCH_MAX);
        snprintf(w->created[w->ncreated], sizeof(w->created[0]), "%s", t->create[i]);
        w->created_index[w->ncreated++] = 0;
    }
    for (int i = 0; i < t->n; ++i) {
        if (touched_at(w, t->index[i]) >= 0 || created_at(w, t->index[i], NULL) >= 0) continue;
        if (w->ntouched + w->ncreated >= TOUCH_MAX)
            sabf_raise(S, ERR_VALUE, line, "a waiting network change can touch at most %d links", TOUCH_MAX);
        const char *name = link_name(nl, t->index[i]);
        if (!name) sabf_raise(S, ERR_VALUE, line, "link %d is gone", t->index[i]);
        w->links = nl_grow(S, w->links, &w->lcap, w->nlinks, sizeof(Link), line);
        w->links[w->nlinks++] = *find_link(nl, name);
        ++w->ntouched;
    }
    // The links stacked on a saved one (vlans, macvlans and ipvlans on it, a veth's peer), and the ones on
    // those: the kernel changes their mtu and state with it, and flushes their IPv6 addresses
    for (bool more = true; more;) {
        more = false;
        for (size_t i = 0; i < nl->nlinks; ++i) {
            const Link *l = &nl->links[i];
            if (!l->parent || touched_at(w, l->parent) < 0 || touched_at(w, l->index) >= 0 ||
                created_at(w, l->index, NULL) >= 0)
                continue;
            w->links = nl_grow(S, w->links, &w->lcap, w->nlinks, sizeof(Link), line);
            w->links[w->nlinks++] = *l;
            more = true;
        }
    }
    w->newnoif = t->noif && !w->noif;
    if (w->nlinks > w->newfrom) {
        uint8_t ifa[8] = {0};
        int err = nl_request(S, nl, w, RTM_GETADDR, NL_DUMP, ifa, sizeof(ifa), RTM_NEWADDR, on_save_addr, line);
        if (err) nl_fail(S, "net.rollback", err, line);
        uint8_t ndm[12] = {0};
        err = nl_request(S, nl, w, RTM_GETNEIGH, NL_DUMP, ndm, sizeof(ndm), RTM_NEWNEIGH, on_save_neigh, line);
        if (err) nl_fail(S, "net.rollback", err, line);
    }
    if (w->nlinks > w->newfrom || w->newnoif) {
        uint8_t rtm[12] = {0};
        int err = nl_request(S, nl, w, RTM_GETROUTE, NL_DUMP, rtm, sizeof(rtm), RTM_NEWROUTE, on_save_route, line);
        if (err) nl_fail(S, "net.rollback", err, line);
    }
    w->noif = w->noif || t->noif;
}

// "touch 3 7 *": saves the links not saved yet; on failure nothing new stays saved
static void watch_touch(Watch *w, const char *args, char *reply, size_t size) {
    Touch t;
    memset(&t, 0, sizeof(t));
    for (const char *p = args; *p;) {
        while (*p == ' ' || *p == '\n') ++p;
        if (!*p) break;
        size_t n = strcspn(p, " \n");
        if (*p == '*') t.noif = true;
        else if (*p == '+' && t.ncreate < 2 && n - 1 < sizeof(t.create[0]))
            snprintf(t.create[t.ncreate++], sizeof(t.create[0]), "%.*s", (int)n - 1, p + 1);
        else if (*p != '+' && t.n < TOUCH_MAX) t.index[t.n++] = atoi(p);
        while (*p && *p != ' ' && *p != '\n') ++p;
    }
    size_t nlinks = w->nlinks, alen = w->alen, rlen = w->rlen, nlen = w->nlen;
    int ncreated = w->ncreated, ntouched = w->ntouched;
    w->newfrom = nlinks;
    if (!guarded(w, do_touch, &t)) {
        w->nlinks = nlinks;
        w->alen = alen;
        w->rlen = rlen;
        w->nlen = nlen;
        w->ncreated = ncreated;
        w->ntouched = ntouched;
        snprintf(reply, size, "error %s\n", w->S->err_message);
        return;
    }
    // the names that fit (with the links stacked on touched ones, there can be more than TOUCH_MAX)
    size_t used = 0, room = sizeof(w->what) - 3;  // " *" and the NUL
    w->what[0] = '\0';
    for (size_t i = 0; i < w->nlinks + (size_t)w->ncreated; ++i) {
        const char *name = i < w->nlinks ? w->links[i].name : w->created[i - w->nlinks];
        bool listed = false;
        for (size_t j = 0; i >= w->nlinks && j < w->nlinks; ++j) listed = listed || strcmp(w->links[j].name, name) == 0;
        if (listed || used + (used > 0) + strlen(name) > room) continue;
        used += (size_t)snprintf(w->what + used, sizeof(w->what) - used, "%s%s", used ? " " : "", name);
    }
    if (w->noif) snprintf(w->what + used, sizeof(w->what) - used, "%s*", used ? " " : "");
    snprintf(reply, size, "ok\n");
}

static bool watch_command(void *ctx, const char *cmd, char *reply, size_t size, double *deadline) {
    Watch *w = ctx;
    if (strncmp(cmd, "touch ", 6) == 0) {
        watch_touch(w, cmd + 6, reply, size);
        return true;
    }
    if (strncmp(cmd, "extend ", 7) == 0) {
        double secs = strtod(cmd + 7, NULL);
        if (secs > 0 && secs <= CONFIRM_MAX) *deadline = monotonic_seconds() + secs;
        snprintf(reply, size, "ok\n");
        return true;
    }
    return false;
}

static const char *watch_what(void *ctx) {
    return ((Watch *)ctx)->what;
}

// Sends one message while rolling back; the first failure is kept in problem. A delete of what's gone
// already, or an add of what's there already, isn't one; any other change to a link is.
static void undo(Watch *w, int type, int flags, const uint8_t *body, size_t len, const char *what, char *problem,
                 size_t size) {
    int err = nl_request(w->S, w->nl, NULL, type, flags | NL_ACK, body, len, -1, NULL, w->line);
    bool del = type == RTM_DELLINK || type == RTM_DELADDR || type == RTM_DELROUTE || type == RTM_DELNEIGH;
    if (!err || (del && (err == ENOENT || err == ESRCH || err == EADDRNOTAVAIL || err == ENODEV)) ||
        (!del && (flags & NL_CREATE) && err == EEXIST))
        return;
    if (!problem[0]) snprintf(problem, size, "can't %s: %s", what, strerror(err));
}

static void restore_link(Watch *w, const Link *was, char *problem, size_t size) {
    const Link *now = link_at(w->nl, was->index);
    char what[96];
    if (!now) {
        if (!problem[0]) snprintf(problem, size, "link %s is gone", was->name);
        return;
    }
    uint8_t body[LINK_BODY_MAX];
    const Link *master = link_at(w->nl, was->master);
    int kind = strcmp(was->kind, now->kind) == 0 ? kind_of(was->kind) : -1;
    KindInfo k = {kind, -1, -1, -1, -1, -1, NULL, 0};
    if ((kind == K_BOND || kind == K_MACVLAN) && was->mode >= 0 && was->mode != now->mode) k.mode = was->mode;
    if (kind == K_BOND && was->miimon >= 0 && was->miimon != now->miimon) k.miimon = was->miimon;
    if (kind == K_BRIDGE && was->stp >= 0 && was->stp != now->stp) k.stp = was->stp;
    bool up = (now->flags & IFF_UP_) != 0, rename = strcmp(now->name, was->name) != 0;
    bool to_bond = was->master != now->master && is_bond(master);
    bool from_bond = was->master != now->master && is_bond(link_at(w->nl, now->master));
    bool mac = !is_bond(master) && was->mac_len && was->mac_len == now->mac_len &&  // a bond sets its ports' addresses
               memcmp(was->mac, now->mac, was->mac_len) != 0;
    if ((rename || mac || to_bond || (kind == K_BOND && k.mode >= 0)) && up) {
        snprintf(what, sizeof(what), "take %s down", now->name);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, IFF_UP_, 0, NULL, 0), what, problem, size);
        up = false;
    }
    if (rename) {
        snprintf(what, sizeof(what), "rename %s back to %s", now->name, was->name);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, 0, IFLA_IFNAME, was->name, strlen(was->name) + 1), what,
             problem, size);
    }
    if (mac) {
        snprintf(what, sizeof(what), "set the mac of %s back", was->name);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, 0, IFLA_ADDRESS, was->mac, was->mac_len),
             what, problem, size);
    }
    if (was->mtu != now->mtu) {
        uint32_t mtu = was->mtu;
        snprintf(what, sizeof(what), "set the mtu of %s back to %u", was->name, mtu);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, 0, IFLA_MTU, &mtu, 4), what, problem, size);
    }
    if (k.mode >= 0 || k.miimon >= 0 || k.stp >= 0) {
        size_t used = link_body(body, was->index, 0, 0, 0, NULL, 0);
        put_linkinfo(body, &used, &k);
        snprintf(what, sizeof(what), "set the %s settings of %s back", was->kind, was->name);
        undo(w, RTM_NEWLINK, 0, body, used, what, problem, size);
    }
    if (was->master != now->master) {
        uint32_t index = (uint32_t)was->master;
        snprintf(what, sizeof(what), "set the master of %s back", was->name);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, 0, IFLA_MASTER, &index, 4), what, problem,
             size);
        if (to_bond) up = true;  // a bond brings its ports up, and takes the ones it lets go down
        else if (from_bond) up = false;
    }
    if (((was->flags & IFF_UP_) != 0) != up) {
        snprintf(what, sizeof(what), "bring %s %s", was->name, was->flags & IFF_UP_ ? "up" : "down");
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, was->flags & IFF_UP_, IFF_UP_, 0, NULL, 0), what,
             problem, size);
    }
}

// Links this change made go first (with what's on them)
static void delete_created(Watch *w, char *problem, size_t size) {
    uint8_t body[16];
    char what[96];
    for (int i = 0; i < w->ncreated; ++i) {
        const Link *l = w->created_index[i] ? link_at(w->nl, w->created_index[i]) : find_link(w->nl, w->created[i]);
        if (!l) continue;
        snprintf(what, sizeof(what), "delete %s", l->name);
        undo(w, RTM_DELLINK, 0, body, link_body(body, l->index, 0, 0, 0, NULL, 0), what, problem, size);
    }
}

static void renumber_route(uint8_t *m, size_t len, uint32_t from, uint32_t to) {
    for (size_t off = 12; off + 4 <= len;) {
        uint16_t alen, type;
        memcpy(&alen, m + off, 2);
        memcpy(&type, m + off + 2, 2);
        if (alen < 4 || off + alen > len) break;
        type &= 0x3fff;
        if (type == RTA_OIF && alen >= 8 && u32_at(m + off + 4) == from) memcpy(m + off + 4, &to, 4);
        for (size_t h = 4; type == RTA_MULTIPATH && h + 8 <= alen;) {  // rtnexthop: len, flags, hops, ifindex
            uint16_t hl;
            memcpy(&hl, m + off + h, 2);
            if (hl < 8 || h + hl > alen) break;
            if (u32_at(m + off + h + 4) == from) memcpy(m + off + h + 4, &to, 4);
            h += pad4(hl);
        }
        off += pad4(alen);
    }
}

// A link made again has another index: what was saved with the old one gets the new one
static void renumber(Watch *w, const char *name) {
    const Link *now = find_link(w->nl, name);
    int at = -1;
    for (size_t i = 0; i < w->nlinks; ++i)
        if (strcmp(w->links[i].name, name) == 0 && !link_at(w->nl, w->links[i].index)) at = (int)i;
    if (!now || at < 0) return;
    int from = w->links[at].index, to = now->index;
    for (size_t i = 0; i < w->nlinks; ++i) {
        Link *l = &w->links[i];
        if (l->index == from) l->index = to;
        if (l->master == from) l->master = to;
        if (l->parent == from) l->parent = to;
    }
    EACH_SAVED(w->addrs, w->alen, m, mlen)
    if (mlen >= 8 && (int)u32_at(m + 4) == from) memcpy((uint8_t *)m + 4, &to, 4);
    EACH_SAVED(w->neighs, w->nlen, m, mlen)
    if (mlen >= 8 && (int)u32_at(m + 4) == from) memcpy((uint8_t *)m + 4, &to, 4);
    EACH_SAVED(w->routes, w->rlen, m, mlen)
    renumber_route((uint8_t *)m, mlen, (uint32_t)from, (uint32_t)to);
}

// Makes a deleted link again as the kind of link it was, at its old index if that's free (restore_link
// puts back the rest); 0 or the errno
static int make_again(Watch *w, const Link *was, const Link *peer) {
    KindInfo k = {kind_of(was->kind), was->vlan_id, was->vlan_proto, was->mode, was->miimon, was->stp,
                  peer ? peer->name : NULL, peer ? peer->index : 0};
    uint8_t body[LINK_BODY_MAX];
    int err = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {  // EEXIST: the index is taken (the name isn't)
        size_t used = link_body(body, attempt ? 0 : was->index, 0, 0, IFLA_IFNAME, was->name, strlen(was->name) + 1);
        uint32_t parent = (uint32_t)was->parent;
        if (was->parent && k.kind != K_VETH) put_attr(body, &used, IFLA_LINK, &parent, 4);
        if (attempt) k.peer_index = 0;
        put_linkinfo(body, &used, &k);
        err = nl_request(w->S, w->nl, NULL, RTM_NEWLINK, NL_CREATE | NL_EXCL | NL_ACK, body, used, -1, NULL, w->line);
        if (err != EEXIST && err != EBUSY) break;
    }
    return err;
}

// Deleted links come back in rounds: a vlan after the link it's on
static void make_links_again(Watch *w, char *problem, size_t size) {
    SabfState *S = w->S;
    Nl *nl = w->nl;
    for (int round = 0; round < 8; ++round) {
        bool made = false;
        load_links(S, nl, "net.rollback", w->line);
        for (size_t i = 0; i < w->nlinks; ++i) {
            const Link *was = &w->links[i], *peer = NULL;
            if (link_at(nl, was->index) || !can_make_again(was)) continue;
            if (kind_of(was->kind) == K_VETH) {
                int at = touched_at(w, was->parent);
                if (at < 0 || link_at(nl, w->links[at].index)) continue;
                peer = &w->links[at];
            } else if (was->parent && !link_at(nl, was->parent)) {
                continue;  // its parent comes back first
            }
            const char *taken = find_link(nl, was->name) ? was->name : peer && find_link(nl, peer->name) ? peer->name : NULL;
            if (taken) {
                if (!problem[0]) snprintf(problem, size, "can't make %s again: there is another link named %s", was->name, taken);
                continue;
            }
            int err = make_again(w, was, peer);
            if (err) {
                if (!problem[0]) snprintf(problem, size, "can't make %s again: %s", was->name, strerror(err));
                continue;
            }
            made = true;
            char name[16], other[16] = "";
            snprintf(name, sizeof(name), "%s", was->name);
            if (peer) snprintf(other, sizeof(other), "%s", peer->name);
            load_links(S, nl, "net.rollback", w->line);
            renumber(w, name);
            if (other[0]) renumber(w, other);
        }
        if (!made) break;
    }
}

static void on_current_neigh(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    Watch *w = ctx;
    uint8_t out[80];
    size_t n = canon_neigh(m, len, out);
    if (n && touched_at(w, (int)u32_at(out + 4)) >= 0) save(S, &nl->data, &nl->dlen, &nl->dcap, out, n, line);
}

static void on_current_addr(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    Watch *w = ctx;
    AddrKey k;
    if (!addr_key(m, len, &k) || k.temporary || k.kernel || touched_at(w, k.index) < 0) return;
    uint8_t out[ADDR_MAX];
    size_t n = canon_addr(m, len, out);
    if (n) save(S, &nl->data, &nl->dlen, &nl->dcap, out, n, line);
}

static void on_current_route(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    Watch *w = ctx;
    if (!route_touched(w, m, len, false)) return;
    uint8_t out[CANON_MAX + 4];
    size_t n = canon_route(m, len, out, false);
    if (n) save(S, &nl->data, &nl->dlen, &nl->dcap, out, n, line);
}

static void read_current(Watch *w, int type, OnMsg fn) {
    w->nl->dlen = 0;
    uint8_t body[12] = {0};
    int reply = type == RTM_GETADDR ? RTM_NEWADDR : type == RTM_GETNEIGH ? RTM_NEWNEIGH : RTM_NEWROUTE;
    int err = nl_request(w->S, w->nl, w, type, NL_DUMP, body, type == RTM_GETADDR ? 8 : 12, reply, fn, w->line);
    if (err) nl_fail(w->S, "net.rollback", err, w->line);
}

// The nth IPv4 address of link index in buf, in the kernel's order (primaries before secondaries); NULL if
// there are fewer
static const uint8_t *nth_v4(const uint8_t *buf, size_t blen, int index, size_t n, AddrKey *k, size_t *len) {
    EACH_SAVED(buf, blen, m, mlen)
    if (addr_key(m, mlen, k) && k->family == 2 && k->index == index && n-- == 0) {
        *len = mlen;
        return m;
    }
    return NULL;
}

// Which IPv4 address is primary decides the source of the routes the kernel makes for a subnet, so where
// the order differs from the saved one, all of the link's IPv4 addresses go and come back in that order
static void restore_v4_order(Watch *w, int index, char *problem, size_t size) {
    Nl *nl = w->nl;
    AddrKey a, b;
    size_t alen, blen, n = 0;
    for (;; ++n) {
        const uint8_t *was = nth_v4(w->addrs, w->alen, index, n, &a, &alen);
        const uint8_t *now = nth_v4(nl->data, nl->dlen, index, n, &b, &blen);
        if (!was && !now) return;
        if (!was || !now || !same_key(&a, &b)) break;
    }
    for (n = 0; nth_v4(nl->data, nl->dlen, index, n, &b, &blen); ++n) {}
    while (n-- > 0) {  // secondaries first, so none is promoted on the way
        const uint8_t *m = nth_v4(nl->data, nl->dlen, index, n, &b, &blen);
        undo(w, RTM_DELADDR, 0, m, blen, "delete an address", problem, size);
    }
    for (n = 0;; ++n) {
        const uint8_t *m = nth_v4(w->addrs, w->alen, index, n, &a, &alen);
        if (!m) break;
        undo(w, RTM_NEWADDR, NL_CREATE | NL_REPLACE, m, alen, "add an address back", problem, size);
    }
}

// How deep link l is stacked on other saved links: 0 if it's on none of them (a veth's peer isn't below it)
static int stack_depth(const Watch *w, const Link *l) {
    int depth = 0, at;
    while (depth < 8 && l->parent && kind_of(l->kind) != K_VETH && (at = touched_at(w, l->parent)) >= 0) {
        l = &w->links[at];
        ++depth;
    }
    return depth;
}

// Each link after the ones it's stacked on (bringing a link up brings every vlan on it up), and each as
// it is at that moment
static void restore_links(Watch *w, char *problem, size_t size) {
    for (int depth = 0; depth <= 8; ++depth)
        for (size_t i = 0; i < w->nlinks; ++i) {
            if (stack_depth(w, &w->links[i]) != depth) continue;
            load_links(w->S, w->nl, "net.rollback", w->line);
            restore_link(w, &w->links[i], problem, size);
        }
}

static void route_text(const uint8_t *m, size_t len, char *out, size_t size) {  // "the route to 10.0.0.0/8"
    const uint8_t *at[RTA_MAX_ + 1];
    size_t al[RTA_MAX_ + 1];
    nl_attrs(m + 12, len - 12, at, al, RTA_MAX_);
    char ip[46] = "default";
    if (at[RTA_DST] && al[RTA_DST] >= addr_len(m[0])) ip_text(m[0], at[RTA_DST], ip);
    size_t used = (size_t)snprintf(out, size, "the route to %s", ip);
    if (at[RTA_DST] && used < size) used += (size_t)snprintf(out + used, size - used, "/%d", m[1]);
    uint32_t table = route_table(m, at, al);
    if (table != TABLE_MAIN && used < size) snprintf(out + used, size - used, " in table %u", table);
}

// The saved links as they are now against how they were saved: the first difference goes into problem
static void check_links(Watch *w, char *problem, size_t size) {
    Nl *nl = w->nl;
    load_links(w->S, nl, "net.rollback", w->line);
    for (size_t i = 0; i < w->nlinks && !problem[0]; ++i) {
        const Link *was = &w->links[i], *now = link_at(nl, was->index);
        if (!now) snprintf(problem, size, "link %s is gone", was->name);
        else if (strcmp(now->name, was->name) != 0) snprintf(problem, size, "%s is named %s", was->name, now->name);
        else if (now->mtu != was->mtu) snprintf(problem, size, "%s has mtu %u, saved %u", was->name, now->mtu, was->mtu);
        else if ((now->flags ^ was->flags) & IFF_UP_)
            snprintf(problem, size, "%s is %s, saved %s", was->name, now->flags & IFF_UP_ ? "up" : "down",
                     was->flags & IFF_UP_ ? "up" : "down");
        else if (now->master != was->master) snprintf(problem, size, "%s has another master than saved", was->name);
        else if (!is_bond(link_at(nl, was->master)) && was->mac_len &&
                 (now->mac_len != was->mac_len || memcmp(now->mac, was->mac, was->mac_len) != 0))
            snprintf(problem, size, "%s has another mac address than saved", was->name);
    }
}

// The kernel passes a link's state and mtu on to the vlans on it a moment later, from a work queue (newer
// kernels; up to a few ms here), and that work can undo what the rollback did to a vlan meanwhile: the
// links are read again until they stay as saved twice in a row, and put back again where they aren't
static void settle_links(Watch *w, char *problem, size_t size) {
    for (int round = 0, clean = 0; clean < 2 && round < 20; ++round) {
        sleep_seconds(0.02);
        char differs[300] = "";
        check_links(w, differs, sizeof(differs));
        if (differs[0]) restore_links(w, problem, size);
        clean = differs[0] ? 0 : clean + 1;
    }
}

// What's there after a rollback against what was saved: the first difference goes into problem, so a
// rollback that didn't put everything back never says it did. Routes and addresses the kernel makes
// itself aren't compared (see do_rollback).
static void check_rollback(Watch *w, char *problem, size_t size) {
    Nl *nl = w->nl;
    char ip[46];
    check_links(w, problem, size);
    if (problem[0]) return;
    read_current(w, RTM_GETADDR, on_current_addr);
    for (int pass = 0; pass < 2 && !problem[0]; ++pass)
        EACH_SAVED(pass ? w->addrs : nl->data, pass ? w->alen : nl->dlen, m, mlen) {
            AddrKey k;
            if (!addr_key(m, mlen, &k) || saved_addr(pass ? nl->data : w->addrs, pass ? nl->dlen : w->alen, &k)) continue;
            const char *name = link_name(nl, k.index);
            ip_text(k.family, k.local, ip);
            snprintf(problem, size, "%s %s the address %s/%d", name ? name : "a link", pass ? "is missing" : "has another",
                     ip, k.prefix);
            return;
        }
    read_current(w, RTM_GETNEIGH, on_current_neigh);
    for (int pass = 0; pass < 2 && !problem[0]; ++pass)
        EACH_SAVED(pass ? w->neighs : nl->data, pass ? w->nlen : nl->dlen, m, mlen) {
            if (saved_neigh(pass ? nl->data : w->neighs, pass ? nl->dlen : w->nlen, m, mlen, true)) continue;
            const char *name = link_name(nl, (int)u32_at(m + 4));
            ip_text(m[0], m + 16, ip);
            snprintf(problem, size, "the neighbor %s on %s %s", ip, name ? name : "a link",
                     pass ? "is missing" : "isn't as saved");
            return;
        }
    read_current(w, RTM_GETROUTE, on_current_route);
    for (int pass = 0; pass < 2 && !problem[0]; ++pass)
        EACH_SAVED(pass ? w->routes : nl->data, pass ? w->rlen : nl->dlen, m, mlen) {
            if (m[5] == PROTO_KERNEL || saved_route(pass ? nl->data : w->routes, pass ? nl->dlen : w->rlen, m, mlen))
                continue;
            char text[100];
            route_text(m, mlen, text, sizeof(text));
            snprintf(problem, size, "%s %s", text, pass ? "is missing" : "isn't as saved");
            return;
        }
}

// Deletes the links the change made, makes the deleted ones again, then puts the touched links back as
// saved: their settings, addresses, permanent neighbors and the routes through them (deleting what wasn't
// there first). Routes the kernel makes itself (proto kernel) come and go with the addresses and the
// links' state, so they're never deleted, and adding one back is best effort (IPv6 local ones aren't
// saved at all). Addresses the kernel makes itself (link-local, from router advertisements, loopback)
// are left to it: neither saved nor deleted.
static void do_rollback(Watch *w, void *arg) {
    (void)arg;
    SabfState *S = w->S;
    Nl *nl = w->nl;
    char problem[300] = "";
    load_links(S, nl, "net.rollback", w->line);
    delete_created(w, problem, sizeof(problem));
    make_links_again(w, problem, sizeof(problem));
    char once[300] = "";
    restore_links(w, once, sizeof(once));
    if (once[0]) restore_links(w, problem, sizeof(problem));  // a rename onto another one's old name (a swap)
    settle_links(w, problem, sizeof(problem));

    read_current(w, RTM_GETADDR, on_current_addr);
    EACH_SAVED(nl->data, nl->dlen, m, mlen) {
        AddrKey k;
        if (addr_key(m, mlen, &k) && !saved_addr(w->addrs, w->alen, &k))
            undo(w, RTM_DELADDR, 0, m, mlen, "delete an address", problem, sizeof(problem));
    }
    read_current(w, RTM_GETADDR, on_current_addr);
    EACH_SAVED(w->addrs, w->alen, m, mlen) {
        AddrKey k;
        if (addr_key(m, mlen, &k) && !saved_addr(nl->data, nl->dlen, &k))
            undo(w, RTM_NEWADDR, NL_CREATE | NL_REPLACE, m, mlen, "add an address back", problem, sizeof(problem));
    }
    read_current(w, RTM_GETADDR, on_current_addr);
    for (size_t i = 0; i < w->nlinks; ++i) restore_v4_order(w, w->links[i].index, problem, sizeof(problem));

    read_current(w, RTM_GETNEIGH, on_current_neigh);
    EACH_SAVED(nl->data, nl->dlen, m, mlen)
    if (!saved_neigh(w->neighs, w->nlen, m, mlen, false))
        undo(w, RTM_DELNEIGH, 0, m, mlen, "delete a neighbor", problem, sizeof(problem));
    EACH_SAVED(w->neighs, w->nlen, m, mlen)
    if (!saved_neigh(nl->data, nl->dlen, m, mlen, true))
        undo(w, RTM_NEWNEIGH, NL_CREATE | NL_REPLACE, m, mlen, "add a neighbor back", problem, sizeof(problem));

    read_current(w, RTM_GETROUTE, on_current_route);
    EACH_SAVED(nl->data, nl->dlen, m, mlen) {
        if (m[5] == PROTO_KERNEL || saved_route(w->routes, w->rlen, m, mlen)) continue;
        uint8_t del[CANON_MAX + 4];
        size_t n = canon_route(m, mlen, del, true);
        if (n) undo(w, RTM_DELROUTE, 0, del, n, "delete a route", problem, sizeof(problem));
    }
    // A route can need another one first (a gateway is reached through a subnet's route), so the missing
    // ones are added in rounds until a round adds none
    for (int round = 0;; ++round) {
        read_current(w, RTM_GETROUTE, on_current_route);
        bool added = false;
        char first[300] = "";
        EACH_SAVED(w->routes, w->rlen, m, mlen) {
            if (saved_route(nl->data, nl->dlen, m, mlen)) continue;
            int err = nl_request(S, nl, NULL, RTM_NEWROUTE, NL_CREATE | NL_EXCL | NL_ACK, m, mlen, -1, NULL, w->line);
            if (!err) added = true;
            else if (m[5] != PROTO_KERNEL && err != EEXIST && !first[0]) {
                const uint8_t *at[RTA_MAX_ + 1];
                size_t al[RTA_MAX_ + 1];
                nl_attrs(m + 12, mlen - 12, at, al, RTA_MAX_);
                char text[100], why[80];
                route_text(m, mlen, text, sizeof(text));
                if (err == EINVAL && at[RTA_NH_ID] && al[RTA_NH_ID] >= 4)  // the kernel deletes those with their link
                    snprintf(why, sizeof(why), "its nexthop object %u is gone", u32_at(at[RTA_NH_ID]));
                else
                    snprintf(why, sizeof(why), "%s", strerror(err));
                snprintf(first, sizeof(first), "can't add %s back: %s", text, why);
            }
        }
        if (!added || round == 8) {
            if (first[0] && !problem[0]) snprintf(problem, sizeof(problem), "%s", first);
            break;
        }
    }
    if (!problem[0]) check_rollback(w, problem, sizeof(problem));
    if (problem[0]) sabf_raise(S, ERR_OS, w->line, "%s", problem);
}

static void audit_what(SabfState *S, const char *what) {  // "d0 d1 *" as one argument each
    for (const char *p = what; *p;) {
        size_t n = strcspn(p, " ");
        if (n == 1 && *p == '*') audit_arg(S, "routes without a link", 21);
        else if (n) audit_arg(S, p, n);
        p += n;
        while (*p == ' ') ++p;
    }
}

static bool watch_rollback(void *ctx, const char *why, char *error, size_t size) {
    Watch *w = ctx;
    SabfState *S = w->S;
    if (why) {  // at the deadline, on SIGTERM or tried again; one asked for is audited by the caller
        audit_begin(S, "net.rollback", w->line);
        audit_arg(S, why, strlen(why));
        audit_what(S, w->what);
    }
    if (!guarded(w, do_rollback, NULL)) {
        if (S->guard.pending) audit_failed(S);
        snprintf(error, size, "%s", S->err_message);
        return false;
    }
    if (why) audit_end(S, AUDIT_NO_CODE);
    return true;
}

// "d0 d1 *" as "d0, d1 and routes without a link"
static void describe(const char *what, char *out, size_t size) {
    size_t used = 0;
    out[0] = '\0';
    for (const char *p = what; *p && used < size;) {
        size_t n = strcspn(p, " ");
        const char *next = p + n;
        while (*next == ' ') ++next;
        const char *sep = !used ? "" : *next ? ", " : " and ";
        if (n == 1 && *p == '*') used += (size_t)snprintf(out + used, size - used, "%sroutes without a link", sep);
        else used += (size_t)snprintf(out + used, size - used, "%s%.*s", sep, (int)n, p);
        p = next;
    }
    if (!out[0]) snprintf(out, size, "the network");
}

static void confirm_fail(SabfState *S, const Change *c, Confirm *P, int line) SABF_NORETURN;
static void confirm_fail(SabfState *S, const Change *c, Confirm *P, int line) {
    sabf_raise(S, P->err_kind, line, "%s(): %s", c->fname, P->err);
}

// Before a change: with confirm=, or while this run's change waits, the watcher (started now if there
// is none) saves the links the change touches. Returns true if it started the watcher just now.
static bool watch_change(SabfState *S, const Change *c, Confirm *P, int line) {
    if (!confirm_init(P, "net", "network", c->confirm > 0)) confirm_fail(S, c, P, line);
    double left = 0;
    int pid = 0;
    char what[600], answer[ERROR_MAX];
    int status = confirm_status(P, &left, &pid, what, sizeof(what), true);
    if (status == 2) {  // this run's own too: the watcher takes no more links then
        char text[700];
        describe(what, text, sizeof(text));
        sabf_raise(S, ERR_VALUE, line, "%s(): the rollback of a change to %s failed and is tried again; net.rollback() "
                   "tries now, sabf --confirm keeps the change as it is", c->fname, text);
    }
    if (status > 0 && (!S->net_watcher || pid != S->net_watcher)) {
        char text[700];
        describe(what, text, sizeof(text));
        sabf_raise(S, ERR_VALUE, line, "%s(): a change to %s is waiting for confirmation; net.confirm() or "
                   "net.rollback() it first (or run sabf --confirm)", c->fname, text);
    }
    if (status <= 0 && c->confirm <= 0) return false;
    if (c->ntouched > TOUCH_MAX)  // the watcher saves each one, and the list goes to it in one line
        sabf_raise(S, ERR_VALUE, line, "%s(): a change %s can touch at most %d links, and this one touches %d",
                   c->fname, c->confirm > 0 ? "with confirm=" : "while one waits for confirmation", TOUCH_MAX, c->ntouched);
    bool fresh = status <= 0;
    if (fresh) {
        Watch w;  // the watcher process runs inside confirm_start, so w stays valid there
        memset(&w, 0, sizeof(w));
        w.S = S;
        w.line = line;
        WatchOps ops = {watch_rollback, watch_command, watch_what, NULL, &w, S->guard.audit_fd};
        int started = confirm_start(P, c->confirm, &ops);
        if (started < 0) confirm_fail(S, c, P, line);
        S->net_watcher = started;
    }
    if (c->confirm > 0) {
        S->net_watch_line = line;
        S->net_watch_seconds = c->confirm;
    }
    char cmd[16 + TOUCH_MAX * 12 + 40];
    size_t used = (size_t)snprintf(cmd, sizeof(cmd), "touch");
    for (int i = 0; i < c->ntouched; ++i) used += (size_t)snprintf(cmd + used, sizeof(cmd) - used, " %d", c->touched[i]);
    for (int i = 0; i < c->ncreate; ++i) used += (size_t)snprintf(cmd + used, sizeof(cmd) - used, " +%s", c->create[i]);
    snprintf(cmd + used, sizeof(cmd) - used, "%s\n", c->noif ? " *" : "");
    int r = confirm_ask(P, cmd, answer, sizeof(answer), false);
    if (r > 0 && strcmp(answer, "ok") == 0 && !fresh && c->confirm > 0) {
        snprintf(cmd, sizeof(cmd), "extend %g\n", c->confirm);
        r = confirm_ask(P, cmd, answer, sizeof(answer), false);
    }
    if (r > 0 && strcmp(answer, "ok") == 0) return fresh;
    if (fresh) {
        char ignored[64];
        confirm_ask(P, "cancel\n", ignored, sizeof(ignored), true);
        S->net_watcher = 0;
    }
    if (r < 0) confirm_fail(S, c, P, line);
    sabf_raise(S, ERR_OS, line, "%s(): can't save the network's state for a rollback: %s", c->fname,
               r == 0 ? "the process that would roll it back is gone"
                      : strncmp(answer, "error ", 6) == 0 ? answer + 6 : answer);
}

// ---- making the change ----

static void change_error(SabfState *S, const Change *c, const MsgHead *h, int err, int line) SABF_NORETURN;
static void change_error(SabfState *S, const Change *c, const MsgHead *h, int err, int line) {
    if (err == EPERM || err == EACCES) sabf_raise(S, ERR_PERMISSION, line, "%s(): can't %s (%s)", c->fname, h->what, strerror(err));
    if (err == EBUSY && strncmp(h->what, "rename ", 7) == 0)
        sabf_raise(S, ERR_OS, line, "%s(): can't %s while it's up (pass up=false too)", c->fname, h->what);
    if (err == EEXIST)
        sabf_raise(S, ERR_FILE_EXISTS, line, "%s(): can't %s (one that conflicts with it is there)", c->fname, h->what);
    sabf_raise(S, ERR_OS, line, "%s(): can't %s (%s)", c->fname, h->what, strerror(err));
}

// Whether a change of this run waits for confirmation (later changes join it)
static bool waiting_here(SabfState *S) {
    Confirm P;
    double left = 0;
    int pid = 0;
    char what[600];
    return S->net_watcher && confirm_init(&P, "net", "network", false) &&
           confirm_status(&P, &left, &pid, what, sizeof(what), true) > 0 && pid == S->net_watcher;
}

static Value body_change(SabfState *S, Nl *nl, void *ctx, int line) {
    Change *c = ctx;
    load_links(S, nl, c->fname, line);
    if (c->link && c->op != LINK_ADD && c->op != LINK_DEL) c->index = need_link(S, nl, c, c->link, line)->index;
    if (c->is_default && !c->family) c->family = 2;
    switch (c->op) {
    case LINK_SET: plan_link_set(S, nl, c, line); break;
    case LINK_ADD: plan_link_add(S, nl, c, line); break;
    case LINK_DEL: plan_link_del(S, nl, c, line); break;
    case NEIGH_ADD:
    case NEIGH_DEL: plan_neigh(S, nl, c, line); break;
    case ADDR_ADD:
    case ADDR_DEL: plan_addr(S, nl, c, line); break;
    default: plan_route(S, nl, c, line);
    }
    for (int i = 0; i < c->ntouched; ++i) {
        const char *name = link_name(nl, c->touched[i]);
        guard_netcfg(S, name ? name : "", line);
    }
    if (c->noif) guard_netcfg(S, NULL, line);
    if (c->lost[0] && (c->confirm > 0 || waiting_here(S))) {
        const char *when = c->confirm > 0 ? "with confirm=" : "while a change waits for confirmation";
        if (strcmp(c->lost, c->link) == 0)
            sabf_raise(S, ERR_VALUE, line, "%s(): a rollback couldn't make %s again, so it can't be deleted %s (only "
                       "dummy, bridge, vlan, veth, bond and macvlan links can be)", c->fname, c->lost, when);
        sabf_raise(S, ERR_VALUE, line, "%s(): %s goes with %s, and a rollback couldn't make it again, so %s can't be "
                   "deleted %s (only dummy, bridge, vlan, veth, bond and macvlan links can be)", c->fname, c->lost,
                   c->link, c->link, when);
    }
    if (c->nmsgs == 0) {
        audit_unchanged(S);
        return make_bool(0);
    }
    if (dry_run_skip(S)) return make_bool(1);
    Confirm P;
    bool fresh = watch_change(S, c, &P, line);
    int sent = 0;
    for (size_t off = 0; off < nl->dlen; ++sent) {
        MsgHead h;
        memcpy(&h, nl->data + off, sizeof(h));
        const uint8_t *body = nl->data + off + sizeof(h);
        off += sizeof(h) + pad4(h.len);
        int err = nl_request(S, nl, NULL, (int)h.type, (int)h.flags | NL_ACK, body, h.len, -1, NULL, line);
        if (!err || err == h.ignore) continue;
        if (fresh) {  // nothing waits on this change any more: put back what was done
            char answer[ERROR_MAX];
            confirm_ask(&P, sent ? "rollback\n" : "cancel\n", answer, sizeof(answer), true);
            S->net_watcher = 0;
        }
        change_error(S, c, &h, err, line);
    }
    audit_end(S, AUDIT_NO_CODE);
    return make_bool(1);
}

static Value run_change(SabfState *S, Change *c, int line) {
    if (c->link) guard_netcfg(S, c->link, line);
    if (c->rename) guard_netcfg(S, c->rename, line);
    if (c->master) guard_netcfg(S, c->master, line);
    if (c->parent) guard_netcfg(S, c->parent, line);
    if (c->peer_name) guard_netcfg(S, c->peer_name, line);
    return nl_with(S, c->fname, NETLINK_ROUTE_, body_change, c, line);
}

// net.link_set(link, up=, mtu=, mac=, master=, rename=, confirm=)
Value net_link_set(SabfState *S, int argc, Value *args, int line) {
    Change c;
    init_change(&c, "net.link_set", LINK_SET);
    expect_argc(S, c.fname, argc, 1, 1, line);
    Value *kw = args + argc;
    c.link = link_arg(S, &c, "link", args[0], line);
    if (!c.link) sabf_raise(S, ERR_TYPE, line, "net.link_set() takes a link name, not nil");
    settings_args(S, &c, kw, line);
    rename_arg(S, &c, kw[4], line);
    check_confirm(S, &c, kw[5], line);
    audit_begin(S, c.fname, line);
    audit_arg_value(S, args[0]);
    for (int k = 0; k < 6; ++k)
        if (kw[k].type != VAL_NIL) audit_kv(S, link_set_params[k], kw[k]);
    return run_change(S, &c, line);
}

// Which of parent id protocol peer mode miimon stp (net.link_add's first keywords) each kind takes
static const unsigned kind_takes[] = {[K_DUMMY] = 0, [K_BRIDGE] = 1u << 6, [K_VLAN] = 7, [K_VETH] = 1u << 3,
                                      [K_BOND] = 3u << 4, [K_MACVLAN] = 1u | 1u << 4};

// net.link_add(name, kind, parent=, id=, protocol=, peer=, mode=, miimon=, stp=, up=, mtu=, mac=, master=,
// confirm=): makes the link if there's none by that name, then sets it up as net.link_set does
Value net_link_add(SabfState *S, int argc, Value *args, int line) {
    Change c;
    init_change(&c, "net.link_add", LINK_ADD);
    expect_argc(S, c.fname, argc, 2, 2, line);
    Value *kw = args + argc;
    c.link = new_name_arg(S, &c, "name", args[0], line);
    if (!c.link) sabf_raise(S, ERR_TYPE, line, "net.link_add() takes a link name, not nil");
    if (args[1].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "net.link_add(): kind takes a name like \"bridge\", not %s",
                   value_type_to_string(args[1].type));
    c.kind = kind_of(AS_STRING(args[1])->chars);
    if (c.kind < 0)
        sabf_raise(S, ERR_VALUE, line, "net.link_add(): kind must be \"dummy\", \"bridge\", \"vlan\", \"veth\", "
                   "\"bond\" or \"macvlan\", not \"%.40s\"", AS_STRING(args[1])->chars);
    const char *kind = kind_names[c.kind];
    for (int k = 0; k < 7; ++k)
        if (kw[k].type != VAL_NIL && !(kind_takes[c.kind] & 1u << k))
            sabf_raise(S, ERR_VALUE, line, "net.link_add(): a %s link takes no %s", kind, link_add_params[k]);
    c.parent = link_arg(S, &c, "parent", kw[0], line);
    if ((c.kind == K_VLAN || c.kind == K_MACVLAN) && !c.parent)
        sabf_raise(S, ERR_VALUE, line, "net.link_add(): a %s link needs parent=", kind);
    if (c.parent && strcmp(c.parent, c.link) == 0)
        sabf_raise(S, ERR_VALUE, line, "net.link_add(): a link can't be its own parent");
    if (c.kind == K_VLAN) {
        if (kw[1].type == VAL_NIL) sabf_raise(S, ERR_VALUE, line, "net.link_add(): a vlan link needs id=");
        c.vlan_id = (int)uint_arg(S, &c, "id", kw[1], 0, 4094, line);
        c.vlan_proto = VLAN_8021Q;
        if (kw[2].type != VAL_NIL && kw[2].type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "net.link_add(): protocol takes \"802.1Q\" or \"802.1ad\", not %s",
                       value_type_to_string(kw[2].type));
        if (kw[2].type == VAL_STRING) {
            const char *proto = AS_STRING(kw[2])->chars;
            if (strcasecmp(proto, "802.1ad") == 0) c.vlan_proto = VLAN_8021AD;
            else if (strcasecmp(proto, "802.1Q") != 0)
                sabf_raise(S, ERR_VALUE, line, "net.link_add(): protocol must be \"802.1Q\" or \"802.1ad\", not \"%.40s\"",
                           proto);
        }
    }
    c.peer_name = new_name_arg(S, &c, "peer", kw[3], line);
    if (c.kind == K_VETH && !c.peer_name) sabf_raise(S, ERR_VALUE, line, "net.link_add(): a veth link needs peer=");
    if (c.peer_name && strcmp(c.peer_name, c.link) == 0)
        sabf_raise(S, ERR_VALUE, line, "net.link_add(): a veth's peer needs a name of its own");
    c.mode = mode_arg(S, &c, kw[4], line);
    if (kw[5].type != VAL_NIL) {
        if (!is_number(kw[5]) || kw[5].type == VAL_BOOL)
            sabf_raise(S, ERR_TYPE, line, "net.link_add(): miimon takes seconds (miimon=100ms), not %s",
                       value_type_to_string(kw[5].type));
        double secs = as_float(kw[5]);
        if (!(secs >= 0 && secs <= 86400)) sabf_raise(S, ERR_VALUE, line, "net.link_add(): miimon must be from 0 to 1d");
        c.miimon = (int)(secs * 1000 + 0.5);
    }
    if (kw[6].type != VAL_NIL && kw[6].type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "net.link_add(): stp takes true or false, not %s", value_type_to_string(kw[6].type));
    if (kw[6].type == VAL_BOOL) c.stp = kw[6].as.i != 0;
    settings_args(S, &c, kw + 7, line);
    if (c.mac_len && c.mac_len != 6)
        sabf_raise(S, ERR_VALUE, line, "net.link_add(): a %s link has a 6-byte address, not %d", kind, (int)c.mac_len);
    if (c.master && (strcmp(c.master, c.link) == 0 || (c.peer_name && strcmp(c.master, c.peer_name) == 0)))
        sabf_raise(S, ERR_VALUE, line, "net.link_add(): a link can't be its own master");
    check_confirm(S, &c, kw[11], line);
    audit_begin(S, c.fname, line);
    audit_arg_value(S, args[0]);
    audit_arg_value(S, args[1]);
    for (int k = 0; k < 12; ++k)
        if (kw[k].type != VAL_NIL) audit_kv(S, link_add_params[k], kw[k]);
    return run_change(S, &c, line);
}

// net.link_del(name, confirm=): deletes the link (and what goes with it: a veth's peer, vlans and macvlans on
// it); false if there's none
Value net_link_del(SabfState *S, int argc, Value *args, int line) {
    Change c;
    init_change(&c, "net.link_del", LINK_DEL);
    expect_argc(S, c.fname, argc, 1, 1, line);
    c.link = link_arg(S, &c, "link", args[0], line);
    if (!c.link) sabf_raise(S, ERR_TYPE, line, "net.link_del() takes a link name, not nil");
    check_confirm(S, &c, args[argc], line);
    audit_begin(S, c.fname, line);
    audit_arg_value(S, args[0]);
    if (args[argc].type != VAL_NIL) audit_kv(S, "confirm", args[argc]);
    return run_change(S, &c, line);
}

static Value neighbor_change(SabfState *S, int argc, Value *args, int line, int op) {
    Change c;
    init_change(&c, op == NEIGH_ADD ? "net.neighbor_add" : "net.neighbor_del", op);
    int n = op == NEIGH_ADD ? 3 : 2;
    expect_argc(S, c.fname, argc, n, n, line);
    c.link = link_arg(S, &c, "link", args[0], line);
    if (!c.link) sabf_raise(S, ERR_TYPE, line, "%s() takes a link name, not nil", c.fname);
    c.family = ip_arg(S, &c, "ip", args[1], c.ip, line);
    if (op == NEIGH_ADD) {
        if (args[2].type == VAL_NIL) sabf_raise(S, ERR_TYPE, line, "net.neighbor_add() takes a mac, not nil");
        mac_arg(S, &c, args[2], line);
    }
    check_confirm(S, &c, args[argc], line);
    audit_begin(S, c.fname, line);
    for (int i = 0; i < n; ++i) audit_arg_value(S, args[i]);
    if (args[argc].type != VAL_NIL) audit_kv(S, "confirm", args[argc]);
    return run_change(S, &c, line);
}

// net.neighbor_add(link, ip, mac, confirm=): a permanent entry (one for that ip on the link is replaced)
Value net_neighbor_add(SabfState *S, int argc, Value *args, int line) {
    return neighbor_change(S, argc, args, line, NEIGH_ADD);
}

// net.neighbor_del(link, ip, confirm=): false if there's no entry
Value net_neighbor_del(SabfState *S, int argc, Value *args, int line) {
    return neighbor_change(S, argc, args, line, NEIGH_DEL);
}

static Value addr_change(SabfState *S, int argc, Value *args, int line, int op) {
    Change c;
    init_change(&c, op == ADDR_ADD ? "net.addr_add" : "net.addr_del", op);
    expect_argc(S, c.fname, argc, 2, 2, line);
    Value *kw = args + argc;
    c.link = link_arg(S, &c, "link", args[0], line);
    if (!c.link) sabf_raise(S, ERR_TYPE, line, "%s() takes a link name, not nil", c.fname);
    address_arg(S, &c, args[1], line);
    if (op == ADDR_ADD && kw[0].type != VAL_NIL) {
        c.has_peer = true;
        if (ip_arg(S, &c, "peer", kw[0], c.peer, line) != c.family)
            sabf_raise(S, ERR_VALUE, line, "%s(): the peer isn't an IPv%d address like the address", c.fname,
                       c.family == 2 ? 4 : 6);
    }
    check_confirm(S, &c, kw[op == ADDR_ADD ? 1 : 0], line);
    audit_begin(S, c.fname, line);
    audit_arg_value(S, args[0]);
    audit_arg_value(S, args[1]);
    const char *const *names = op == ADDR_ADD ? addr_add_params : addr_del_params;
    for (int k = 0; k < (op == ADDR_ADD ? 2 : 1); ++k)
        if (kw[k].type != VAL_NIL) audit_kv(S, names[k], kw[k]);
    return run_change(S, &c, line);
}

// net.addr_add(link, address, peer=, confirm=): address "10.0.0.1/24" (alone: /32 or /128)
Value net_addr_add(SabfState *S, int argc, Value *args, int line) {
    return addr_change(S, argc, args, line, ADDR_ADD);
}

// net.addr_del(link, address, confirm=): every address that matches (any prefix if it has none)
Value net_addr_del(SabfState *S, int argc, Value *args, int line) {
    return addr_change(S, argc, args, line, ADDR_DEL);
}

static Value route_change(SabfState *S, int argc, Value *args, int line, int op) {
    Change c;
    init_change(&c, op == ROUTE_ADD ? "net.route_add" : "net.route_del", op);
    expect_argc(S, c.fname, argc, 1, 1, line);
    Value *kw = args + argc;  // gateway link metric table [src] type confirm
    Value gateway = kw[0], link = kw[1], metric = kw[2], table = kw[3];
    Value src = op == ROUTE_ADD ? kw[4] : make_nil(), type = kw[op == ROUTE_ADD ? 5 : 4];
    Value confirm = kw[op == ROUTE_ADD ? 6 : 5];
    dst_arg(S, &c, args[0], line);
    int family = 0;
    if (gateway.type != VAL_NIL) {
        c.has_gw = true;
        family = ip_arg(S, &c, "gateway", gateway, c.gw, line);
    }
    if (src.type != VAL_NIL) {
        c.has_src = true;
        int f = ip_arg(S, &c, "src", src, c.src, line);
        if (family && f != family) sabf_raise(S, ERR_VALUE, line, "%s(): src and gateway are different IP versions", c.fname);
        family = f;
    }
    if (c.is_default) c.family = family;
    else if (family && family != c.family)
        sabf_raise(S, ERR_VALUE, line, "%s(): %s isn't an IPv%d address like the destination", c.fname,
                   c.has_gw ? "the gateway" : "src", c.family == 2 ? 4 : 6);
    c.link = link_arg(S, &c, "link", link, line);
    c.metric = uint_arg(S, &c, "metric", metric, 0, UINT32_MAX, line);
    c.table = table_arg(S, &c, table, line);
    c.type = type_arg(S, &c, type, line);
    if (op == ROUTE_ADD && c.type == RTN_UNICAST_ && !c.has_gw && !c.link)
        sabf_raise(S, ERR_VALUE, line, "net.route_add(): a unicast route needs gateway= or link=");
    if (op == ROUTE_ADD && c.type != RTN_UNICAST_ && (c.has_gw || c.link))
        sabf_raise(S, ERR_VALUE, line, "net.route_add(): a %s route takes no gateway or link", AS_STRING(type)->chars);
    check_confirm(S, &c, confirm, line);
    audit_begin(S, c.fname, line);
    audit_arg_value(S, args[0]);
    const char *const *names = op == ROUTE_ADD ? route_add_params : route_del_params;
    for (int k = 0; k < (op == ROUTE_ADD ? 7 : 6); ++k)
        if (kw[k].type != VAL_NIL) audit_kv(S, names[k], kw[k]);
    return run_change(S, &c, line);
}

// net.route_add(dst, gateway=, link=, metric=, table="main", src=, type="unicast", confirm=): adds the route,
// or replaces the one with the same destination and metric in that table
Value net_route_add(SabfState *S, int argc, Value *args, int line) {
    return route_change(S, argc, args, line, ROUTE_ADD);
}

// net.route_del(dst, gateway=, link=, metric=, table="main", type=, confirm=): every route that matches
Value net_route_del(SabfState *S, int argc, Value *args, int line) {
    return route_change(S, argc, args, line, ROUTE_DEL);
}

// net.confirm() and net.rollback(): true if a network change was waiting and is now kept or rolled back
static Value confirm_or_rollback(SabfState *S, int argc, int line, bool confirm) {
    const char *fname = confirm ? "net.confirm" : "net.rollback";
    expect_argc(S, fname, argc, 0, 0, line);
    Confirm P;
    if (!confirm_init(&P, "net", "network", false)) sabf_raise(S, P.err_kind, line, "%s(): %s", fname, P.err);
    double left = 0;
    int pid = 0;
    char what[600], answer[ERROR_MAX + 100];
    int status = confirm_status(&P, &left, &pid, what, sizeof(what), false);
    if (status < 0) sabf_raise(S, P.err_kind, line, "%s(): %s", fname, P.err);
    if (status == 0) {
        int mine = S->net_watcher;
        S->net_watcher = 0;
        if (!mine) return make_bool(0);
        char outcome[ERROR_MAX + 100];  // this run's change: say what happened to it
        if (!confirm_outcome(&P, mine, outcome, sizeof(outcome)))
            sabf_raise(S, ERR_OS, line, "%s(): the process that would roll back the change from line %d is gone, so "
                       "the change stays", fname, LINE_NUMBER(S->net_watch_line));
        if (strncmp(outcome, "rollback failed", 15) == 0)
            sabf_raise(S, ERR_OS, line, "%s(): the change from line %d: %s", fname, LINE_NUMBER(S->net_watch_line), outcome);
        if (confirm && strcmp(outcome, "rolled back at the deadline") == 0)
            sabf_raise(S, ERR_TIMEOUT, line, "%s(): the change from line %d wasn't confirmed within %gs and was rolled "
                       "back", fname, LINE_NUMBER(S->net_watch_line), S->net_watch_seconds);
        if (confirm && strncmp(outcome, "rolled back on ", 15) == 0)  // its watcher was told to end
            sabf_raise(S, ERR_OS, line, "%s(): the change from line %d was %s", fname, LINE_NUMBER(S->net_watch_line),
                       outcome);
        return make_bool(0);  // confirmed or rolled back by someone else
    }
    audit_begin(S, fname, line);
    audit_what(S, what);
    for (const char *p = what; *p;) {
        size_t n = strcspn(p, " ");
        char name[32];
        snprintf(name, sizeof(name), "%.*s", (int)(n < 31 ? n : 31), p);
        if (n) guard_netcfg(S, strcmp(name, "*") == 0 ? NULL : name, line);
        p += n;
        while (*p == ' ') ++p;
    }
    if (dry_run_skip(S)) return make_bool(1);
    if (confirm_ask(&P, confirm ? "confirm\n" : "rollback\n", answer, sizeof(answer), false) < 0)
        sabf_raise(S, P.err_kind, line, "%s(): %s", fname, P.err);
    if (strncmp(answer, "rollback failed", 15) == 0) sabf_raise(S, ERR_OS, line, "%s(): %s", fname, answer);  // tried again
    bool mine = pid == S->net_watcher;
    S->net_watcher = 0;
    if (status == 2 && confirm && mine && answer[0]) {  // stopped trying; its change wasn't simply confirmed
        char outcome[ERROR_MAX + 100];
        if (!confirm_outcome(&P, pid, outcome, sizeof(outcome))) snprintf(outcome, sizeof(outcome), "rollback failed");
        sabf_raise(S, ERR_OS, line, "%s(): the change from line %d: %s", fname, LINE_NUMBER(S->net_watch_line), outcome);
    }
    if (!answer[0] && !confirm) sabf_raise(S, ERR_OS, line, "%s(): no answer from the process rolling the network back", fname);
    if (!answer[0] && confirm)
        sabf_raise(S, ERR_TIMEOUT, line, "%s(): the change was rolled back at its deadline before it could be confirmed", fname);
    audit_end(S, AUDIT_NO_CODE);
    return make_bool(1);
}

Value net_confirm(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    return confirm_or_rollback(S, argc, line, true);
}

Value net_rollback(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    return confirm_or_rollback(S, argc, line, false);
}
