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
#include <sys/socket.h>
#include <unistd.h>
#include "rtnl.h"

#define SCOPE_LINK       253
#define SCOPE_HOST       254
#define PROTO_KERNEL     2
#define PROTO_BOOT       3
#define RTN_UNICAST_     1
#define IFA_F_TEMPORARY_ 0x01   // for IPv6; IFA_F_SECONDARY for IPv4
#define IFA_SETTABLE     0x716  // nodad optimistic homeaddress managetempaddr noprefixroute mcautojoin
#define RTNH_SETTABLE    0x6    // onlink pervasive (not dead, linkdown, offload, ...)
#define CONFIRM_MAX      86400.0
#define TOUCH_MAX        32     // links one waiting change covers ("what" has to fit a status line)
#define CANON_MAX        4096   // a bigger route (hundreds of nexthops) isn't saved or compared
#define ADDR_MAX         512

enum { LINK_SET, ADDR_ADD, ADDR_DEL, ROUTE_ADD, ROUTE_DEL };

static const char *const type_names[] = {"unicast", "blackhole", "unreachable", "prohibit", "throw"};
static const int type_values[] = {1, 6, 7, 8, 9};
#define COUNT(a) ((int)(sizeof(a) / sizeof((a)[0])))

const char *const link_set_params[6] = {"up", "mtu", "mac", "master", "rename", "confirm"};
const char *const addr_add_params[2] = {"peer", "confirm"};
const char *const addr_del_params[1] = {"confirm"};
const char *const route_add_params[7] = {"gateway", "link", "metric", "table", "src", "type", "confirm"};
const char *const route_del_params[6] = {"gateway", "link", "metric", "table", "type", "confirm"};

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
    // addresses and routes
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
    int         touched[TOUCH_MAX];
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
    c->confirm = secs;
}

static const char *link_arg(SabfState *S, const Change *c, const char *what, Value v, int line) {
    if (v.type == VAL_NIL) return NULL;
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s(): %s takes a link name, not %s", c->fname, what, value_type_to_string(v.type));
    return AS_STRING(v)->chars;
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
    if (v.type != VAL_INT)
        sabf_raise(S, ERR_TYPE, line, "%s(): table takes a name or number, not %s", c->fname, value_type_to_string(v.type));
    if (v.as.i < 1 || v.as.i > UINT32_MAX) sabf_raise(S, ERR_VALUE, line, "%s(): table must be from 1 to 4294967295", c->fname);
    return (uint32_t)v.as.i;
}

static int64_t uint_arg(SabfState *S, const Change *c, const char *what, Value v, int64_t min, int64_t max, int line) {
    if (v.type == VAL_NIL) return -1;
    if (v.type != VAL_INT)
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

static void rename_arg(SabfState *S, Change *c, Value v, int line) {
    c->rename = link_arg(S, c, "rename", v, line);
    if (!c->rename) return;
    size_t n = strlen(c->rename);
    if (n == 0 || n > 15 || strpbrk(c->rename, "/: \t\n\r\v\f") || strcmp(c->rename, ".") == 0 ||
        strcmp(c->rename, "..") == 0)
        sabf_raise(S, ERR_VALUE, line, "%s(): a link name has 1 to 15 characters without /, : or spaces, not \"%.40s\"",
                   c->fname, c->rename);
}

static void init_change(Change *c, const char *fname, int op) {
    memset(c, 0, sizeof(*c));
    c->fname = fname;
    c->op = op;
    c->up = -1;
    c->mtu = -1;
    c->metric = -1;
    c->table = 254;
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
    if (c->ntouched == TOUCH_MAX)
        sabf_raise(S, ERR_VALUE, line, "%s(): one change can touch at most %d links", c->fname, TOUCH_MAX);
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

static void plan_link_set(SabfState *S, Nl *nl, Change *c, int line) {
    const Link *l = need_link(S, nl, c, c->link, line);
    uint8_t body[16 + 4 + 32];
    char what[96];
    bool up = (l->flags & IFF_UP_) != 0;
    touch(S, c, l->index, line);
    if (c->up == 0 && up) {
        snprintf(what, sizeof(what), "take %s down", l->name);
        plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, 0, IFF_UP_, 0, NULL, 0), what, line);
    }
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
        uint32_t want = m ? (uint32_t)m->index : 0;
        if (want != (uint32_t)l->master) {
            if (l->master) touch(S, c, l->master, line);
            if (m) touch(S, c, m->index, line);
            if (m) snprintf(what, sizeof(what), "make %s the master of %s", m->name, l->name);
            else snprintf(what, sizeof(what), "take %s out of its master", l->name);
            plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, 0, 0, IFLA_MASTER, &want, 4), what, line);
        }
    }
    if (c->up == 1 && !up) {
        snprintf(what, sizeof(what), "bring %s up", c->rename ? c->rename : l->name);
        plan(S, nl, c, RTM_NEWLINK, 0, 0, body, link_body(body, l->index, IFF_UP_, IFF_UP_, 0, NULL, 0), what, line);
    }
}

typedef struct {
    int     family, prefix, index;
    uint8_t local[16], peer[16];
    bool    temporary;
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
    if (len < 12 || len > CANON_MAX) return 0;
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
        if (type <= RTA_MAX_ && keep[type] && !(del && type == RTA_MULTIPATH)) {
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
    if (c->op == ROUTE_ADD) {
        int64_t want = c->metric >= 0 ? c->metric : c->family == 2 ? 0 : 1024;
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
    if (c->metric >= 0 && metric != c->metric) return;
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
    Link      *links;   // the touched links, as they were
    size_t     nlinks, lcap;
    bool       noif;    // routes without a link are touched too
    uint8_t   *addrs;   // what was saved: each a u32 length, then the message, padded
    uint8_t   *routes;
    size_t     alen, acap, rlen, rcap;
    Nl        *nl;      // open during a command
    size_t     newfrom; // while saving: links[newfrom..] are new
    bool       newnoif;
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
    if (!addr_key(m, len, &k) || k.temporary || (at = touched_at(w, k.index)) < (int)w->newfrom) return;
    uint8_t out[ADDR_MAX];
    size_t n = canon_addr(m, len, out);
    if (n) save(S, &w->addrs, &w->alen, &w->acap, out, n, line);
}

// Whether route m goes through a touched link, or has none and those are touched. With fresh, only
// if it wasn't saved before: it goes through a link touched just now and none touched earlier.
static bool route_touched(const Watch *w, const uint8_t *m, size_t len, bool fresh) {
    if (len < 12 || (m[0] != 2 && m[0] != 10) || (u32_at(m + 8) & RTM_F_CLONED_)) return false;
    int links[64], n = route_links(m, len, links, 64);
    if (n == 0) return fresh ? w->newnoif : w->noif;
    bool now = false, before = false;
    for (int i = 0; i < n; ++i) {
        int at = touched_at(w, links[i]);
        if (at >= (int)w->newfrom) now = true;
        else if (at >= 0) before = true;
    }
    return fresh ? now && !before : now || before;
}

static void on_save_route(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    (void)nl;
    Watch *w = ctx;
    if (!route_touched(w, m, len, true)) return;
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
    free(nl);
    w->nl = NULL;
}

// Runs fn in the watcher with a netlink socket and an error handler; false (with the message in
// S->err_message) if it failed
static bool guarded(Watch *w, void (*fn)(Watch *w, void *arg), void *arg) {
    SabfState *S = w->S;
    jmp_buf on_error;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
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
    watch_close(w);
    return true;
}

typedef struct {
    int  index[TOUCH_MAX];
    int  n;
    bool noif;
} Touch;

static void do_touch(Watch *w, void *arg) {
    const Touch *t = arg;
    SabfState *S = w->S;
    Nl *nl = w->nl;
    int line = w->line;
    load_links(S, nl, "net.rollback", line);
    for (int i = 0; i < t->n; ++i) {
        if (touched_at(w, t->index[i]) >= 0) continue;
        if (w->nlinks == TOUCH_MAX)
            sabf_raise(S, ERR_VALUE, line, "a waiting network change can touch at most %d links", TOUCH_MAX);
        const char *name = link_name(nl, t->index[i]);
        if (!name) sabf_raise(S, ERR_VALUE, line, "link %d is gone", t->index[i]);
        w->links = nl_grow(S, w->links, &w->lcap, w->nlinks, sizeof(Link), line);
        w->links[w->nlinks++] = *find_link(nl, name);
    }
    w->newnoif = t->noif && !w->noif;
    if (w->nlinks > w->newfrom) {
        uint8_t ifa[8] = {0};
        int err = nl_request(S, nl, w, RTM_GETADDR, NL_DUMP, ifa, sizeof(ifa), RTM_NEWADDR, on_save_addr, line);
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
        if (*p == '*') t.noif = true;
        else if (t.n < TOUCH_MAX) t.index[t.n++] = atoi(p);
        while (*p && *p != ' ' && *p != '\n') ++p;
    }
    size_t nlinks = w->nlinks, alen = w->alen, rlen = w->rlen;
    w->newfrom = nlinks;
    if (!guarded(w, do_touch, &t)) {
        w->nlinks = nlinks;
        w->alen = alen;
        w->rlen = rlen;
        snprintf(reply, size, "error %s\n", w->S->err_message);
        return;
    }
    size_t used = 0;
    w->what[0] = '\0';
    for (size_t i = 0; i < w->nlinks; ++i)
        used += (size_t)snprintf(w->what + used, sizeof(w->what) - used, "%s%s", used ? " " : "", w->links[i].name);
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

// Sends one message while rolling back; the first failure is kept in problem
static void undo(Watch *w, int type, int flags, const uint8_t *body, size_t len, bool best_effort, const char *what,
                 char *problem, size_t size) {
    int err = nl_request(w->S, w->nl, NULL, type, flags | NL_ACK, body, len, -1, NULL, w->line);
    if (!err || best_effort || err == EEXIST || err == ESRCH || err == ENOENT || err == EADDRNOTAVAIL) return;
    if (!problem[0]) snprintf(problem, size, "can't %s: %s", what, strerror(err));
}

static void restore_link(Watch *w, const Link *was, char *problem, size_t size) {
    const Link *now = NULL;
    for (size_t i = 0; i < w->nl->nlinks; ++i)
        if (w->nl->links[i].index == was->index) now = &w->nl->links[i];
    char what[96];
    if (!now) {
        if (!problem[0]) snprintf(problem, size, "link %s is gone", was->name);
        return;
    }
    uint8_t body[16 + 4 + 32];
    bool up = (now->flags & IFF_UP_) != 0, rename = strcmp(now->name, was->name) != 0;
    bool mac = was->mac_len && was->mac_len == now->mac_len && memcmp(was->mac, now->mac, was->mac_len) != 0;
    if ((rename || mac) && up) {
        snprintf(what, sizeof(what), "take %s down", now->name);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, IFF_UP_, 0, NULL, 0), false, what, problem, size);
        up = false;
    }
    if (rename) {
        snprintf(what, sizeof(what), "rename %s back to %s", now->name, was->name);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, 0, IFLA_IFNAME, was->name, strlen(was->name) + 1),
             false, what, problem, size);
    }
    if (mac) {
        snprintf(what, sizeof(what), "set the mac of %s back", was->name);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, 0, IFLA_ADDRESS, was->mac, was->mac_len), false,
             what, problem, size);
    }
    if (was->mtu != now->mtu) {
        uint32_t mtu = was->mtu;
        snprintf(what, sizeof(what), "set the mtu of %s back to %u", was->name, mtu);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, 0, IFLA_MTU, &mtu, 4), false, what, problem, size);
    }
    if (was->master != now->master) {
        uint32_t master = (uint32_t)was->master;
        snprintf(what, sizeof(what), "set the master of %s back", was->name);
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, 0, 0, IFLA_MASTER, &master, 4), false, what, problem,
             size);
    }
    if (((was->flags & IFF_UP_) != 0) != up) {
        snprintf(what, sizeof(what), "bring %s %s", was->name, was->flags & IFF_UP_ ? "up" : "down");
        undo(w, RTM_NEWLINK, 0, body, link_body(body, was->index, was->flags & IFF_UP_, IFF_UP_, 0, NULL, 0), false, what,
             problem, size);
    }
}

static void on_current_addr(SabfState *S, Nl *nl, void *ctx, const uint8_t *m, size_t len, int line) {
    Watch *w = ctx;
    AddrKey k;
    if (!addr_key(m, len, &k) || k.temporary || touched_at(w, k.index) < 0) return;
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
    int err = nl_request(w->S, w->nl, w, type, NL_DUMP, body, type == RTM_GETADDR ? 8 : 12,
                         type == RTM_GETADDR ? RTM_NEWADDR : RTM_NEWROUTE, fn, w->line);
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
        undo(w, RTM_DELADDR, 0, m, blen, false, "delete an address", problem, size);
    }
    for (n = 0;; ++n) {
        const uint8_t *m = nth_v4(w->addrs, w->alen, index, n, &a, &alen);
        if (!m) break;
        undo(w, RTM_NEWADDR, NL_CREATE | NL_REPLACE, m, alen, false, "add an address back", problem, size);
    }
}

// Puts the touched links back as saved: their settings, then their addresses, then the routes through
// them (deleting what wasn't there first). Routes the kernel makes itself (proto kernel) come and go with
// the addresses and the links' state, so they're never deleted, and adding one back is best effort.
static void do_rollback(Watch *w, void *arg) {
    (void)arg;
    SabfState *S = w->S;
    Nl *nl = w->nl;
    char problem[300] = "";
    load_links(S, nl, "net.rollback", w->line);
    for (size_t i = 0; i < w->nlinks; ++i) restore_link(w, &w->links[i], problem, sizeof(problem));

    read_current(w, RTM_GETADDR, on_current_addr);
    EACH_SAVED(nl->data, nl->dlen, m, mlen) {
        AddrKey k;
        if (addr_key(m, mlen, &k) && !saved_addr(w->addrs, w->alen, &k))
            undo(w, RTM_DELADDR, 0, m, mlen, false, "delete an address", problem, sizeof(problem));
    }
    read_current(w, RTM_GETADDR, on_current_addr);
    EACH_SAVED(w->addrs, w->alen, m, mlen) {
        AddrKey k;
        if (addr_key(m, mlen, &k) && !saved_addr(nl->data, nl->dlen, &k))
            undo(w, RTM_NEWADDR, NL_CREATE | NL_REPLACE, m, mlen, false, "add an address back", problem, sizeof(problem));
    }
    read_current(w, RTM_GETADDR, on_current_addr);
    for (size_t i = 0; i < w->nlinks; ++i) restore_v4_order(w, w->links[i].index, problem, sizeof(problem));

    read_current(w, RTM_GETROUTE, on_current_route);
    EACH_SAVED(nl->data, nl->dlen, m, mlen) {
        if (m[5] == PROTO_KERNEL || saved_route(w->routes, w->rlen, m, mlen)) continue;
        uint8_t del[CANON_MAX + 4];
        size_t n = canon_route(m, mlen, del, true);
        if (n) undo(w, RTM_DELROUTE, 0, del, n, false, "delete a route", problem, sizeof(problem));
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
            else if (m[5] != PROTO_KERNEL && err != EEXIST && !first[0])
                snprintf(first, sizeof(first), "can't add a route back: %s", strerror(err));
        }
        if (!added || round == 8) {
            if (first[0] && !problem[0]) snprintf(problem, sizeof(problem), "%s", first);
            break;
        }
    }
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

static void watch_rollback(void *ctx, bool deadline, char *outcome, size_t size) {
    Watch *w = ctx;
    SabfState *S = w->S;
    if (deadline) {
        audit_begin(S, "net.rollback", w->line);
        audit_arg(S, "deadline", 8);
        audit_what(S, w->what);
    }
    if (!guarded(w, do_rollback, NULL)) {
        if (S->guard.pending) audit_failed(S);
        snprintf(outcome, size, "rollback failed: %s", S->err_message);
        return;
    }
    if (deadline) audit_end(S, AUDIT_NO_CODE);
    snprintf(outcome, size, deadline ? "rolled back at the deadline" : "rolled back");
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
    if (status > 0 && (!S->net_watcher || pid != S->net_watcher)) {
        char text[700];
        describe(what, text, sizeof(text));
        sabf_raise(S, ERR_VALUE, line, "%s(): a change to %s is waiting for confirmation; net.confirm() or "
                   "net.rollback() it first (or run sabf --confirm)", c->fname, text);
    }
    if (status <= 0 && c->confirm <= 0) return false;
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
    char cmd[16 + TOUCH_MAX * 12];
    size_t used = (size_t)snprintf(cmd, sizeof(cmd), "touch");
    for (int i = 0; i < c->ntouched; ++i) used += (size_t)snprintf(cmd + used, sizeof(cmd) - used, " %d", c->touched[i]);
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

static Value body_change(SabfState *S, Nl *nl, void *ctx, int line) {
    Change *c = ctx;
    load_links(S, nl, c->fname, line);
    if (c->link) c->index = need_link(S, nl, c, c->link, line)->index;
    if (c->is_default && !c->family) c->family = 2;
    if (c->op == LINK_SET) plan_link_set(S, nl, c, line);
    else if (c->op == ADDR_ADD || c->op == ADDR_DEL) plan_addr(S, nl, c, line);
    else plan_route(S, nl, c, line);
    for (int i = 0; i < c->ntouched; ++i) {
        const char *name = link_name(nl, c->touched[i]);
        guard_netcfg(S, name ? name : "", line);
    }
    if (c->noif) guard_netcfg(S, NULL, line);
    if (c->nmsgs == 0) {
        audit_arg(S, "unchanged", 9);
        if (dry_run_skip(S)) return make_bool(0);
        audit_end(S, AUDIT_NO_CODE);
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
    if (kw[0].type != VAL_NIL && kw[0].type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "net.link_set(): up takes true or false, not %s", value_type_to_string(kw[0].type));
    if (kw[0].type == VAL_BOOL) c.up = kw[0].as.i != 0;
    c.mtu = uint_arg(S, &c, "mtu", kw[1], 1, INT32_MAX, line);
    mac_arg(S, &c, kw[2], line);
    if (kw[3].type == VAL_BOOL && !kw[3].as.i) c.nomaster = true;
    else if (kw[3].type != VAL_NIL && kw[3].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "net.link_set(): master takes a link name, or false to take the link out of its "
                   "master, not %s", kw[3].type == VAL_BOOL ? "true" : value_type_to_string(kw[3].type));
    else c.master = link_arg(S, &c, "master", kw[3], line);
    rename_arg(S, &c, kw[4], line);
    check_confirm(S, &c, kw[5], line);
    audit_begin(S, c.fname, line);
    audit_arg_value(S, args[0]);
    for (int k = 0; k < 6; ++k)
        if (kw[k].type != VAL_NIL) audit_kv(S, link_set_params[k], kw[k]);
    return run_change(S, &c, line);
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
                       "the change stays", fname, S->net_watch_line);
        if (strncmp(outcome, "rollback failed", 15) == 0)
            sabf_raise(S, ERR_OS, line, "%s(): the change from line %d: %s", fname, S->net_watch_line, outcome);
        if (confirm && strcmp(outcome, "rolled back at the deadline") == 0)
            sabf_raise(S, ERR_TIMEOUT, line, "%s(): the change from line %d wasn't confirmed within %gs and was rolled "
                       "back", fname, S->net_watch_line, S->net_watch_seconds);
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
    S->net_watcher = 0;
    if (strncmp(answer, "rollback failed", 15) == 0) sabf_raise(S, ERR_OS, line, "%s(): %s", fname, answer);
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
