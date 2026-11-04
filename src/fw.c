// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The fw namespace: nftables firewalls as values. fw.accept(tcp=22) and friends build rules,
// fw.set / fw.chain / fw.table group them, fw.render() shows them as nft-style text, and
// fw.apply() loads them in one atomic netlink transaction (no nft binary).
//
// A rule is a dict {"exprs": [...], "comment": ...} whose expressions are small dicts at the level
// of nft's syntax ({"payload": "tcp dport", "eq": 22}, {"accept": true}); fw.raw() takes them as
// they are. Tables are checked and compiled into the internal form below (Stmt, Rule, Chain, FwSet,
// Table, kept in S->fw), which both the netlink encoder and the renderer work from. The encoding
// follows what nft itself sends (checked with nft --debug=netlink), dependencies included: "tcp
// dport" in an inet table also matches meta l4proto tcp, which the renderer leaves out as nft does.

#define _XOPEN_SOURCE 700

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "lang.h"

// ---- netlink and nf_tables constants (from the kernel's uapi headers, which musl builds lack) ----

#define NETLINK_NETFILTER_ 12
#define SOL_NETLINK_       270
#define NETLINK_CAP_ACK_   10
#define NETLINK_EXT_ACK_   11
#ifndef SO_SNDBUFFORCE
#define SO_SNDBUFFORCE 32
#endif

#define NL_REQUEST   0x1
#define NL_ACK       0x4
#define NL_DUMP      0x300
#define NL_EXCL      0x200
#define NL_CREATE    0x400
#define NL_APPEND    0x800
#define NL_ACK_TLVS  0x200  // in an error message: extended ack attributes follow
#define NL_ERROR     2
#define NL_DONE      3
#define NL_NESTED    0x8000
#define NL_HDR       16     // struct nlmsghdr
#define NFGEN_HDR    4      // struct nfgenmsg

#define SUBSYS_NFTABLES 10
#define BATCH_BEGIN     0x10
#define BATCH_END       0x11
#define BATCH_GENID     1

enum { MSG_NEWTABLE, MSG_GETTABLE, MSG_DELTABLE, MSG_NEWCHAIN, MSG_GETCHAIN, MSG_DELCHAIN, MSG_NEWRULE,
       MSG_GETRULE, MSG_DELRULE, MSG_NEWSET, MSG_GETSET, MSG_DELSET, MSG_NEWSETELEM, MSG_GETSETELEM,
       MSG_DELSETELEM, MSG_NEWGEN, MSG_GETGEN };
enum { MSG_NEWOBJ = 18, MSG_GETOBJ = 19, MSG_NEWFLOWTABLE = 22, MSG_GETFLOWTABLE = 23 };

enum { FAM_INET = 1, FAM_IP = 2, FAM_ARP = 3, FAM_NETDEV = 5, FAM_BRIDGE = 7, FAM_IP6 = 10 };

// attributes
#define TABLE_NAME 1
#define TABLE_USERDATA 6
#define CHAIN_TABLE 1
#define CHAIN_NAME 3
#define CHAIN_HOOK 4
#define CHAIN_POLICY 5
#define CHAIN_TYPE 7
#define HOOK_NUM 1
#define HOOK_PRIORITY 2
#define RULE_TABLE 1
#define RULE_CHAIN 2
#define RULE_EXPRESSIONS 4
#define RULE_USERDATA 7
#define SET_TABLE 1
#define SET_NAME 2
#define SET_FLAGS 3
#define SET_KEY_TYPE 4
#define SET_KEY_LEN 5
#define SET_ID 10
#define SET_TIMEOUT 11
#define SET_USERDATA 13
#define ELEMS_TABLE 1
#define ELEMS_SET 2
#define ELEMS_LIST 3
#define ELEMS_SET_ID 4
#define ELEM_KEY 1
#define ELEM_FLAGS 3
#define ELEM_TIMEOUT 4
#define ELEM_EXPIRATION 5
#define LIST_ELEM 1
#define EXPR_NAME 1
#define EXPR_DATA 2
#define DATA_VALUE 1
#define DATA_VERDICT 2
#define VERDICT_CODE 1
#define VERDICT_CHAIN 2
#define GEN_ID 1

#define SET_F_ANON 1
#define SET_F_CONST 2
#define SET_F_INTERVAL 4
#define SET_F_TIMEOUT 0x10
#define ELEM_F_END 1

enum { CMP_EQ, CMP_NE, CMP_LT, CMP_LE, CMP_GT, CMP_GE };
#define V_DROP 0
#define V_ACCEPT 1
#define V_CONTINUE (-1)
#define V_JUMP (-3)
#define V_GOTO (-4)
#define V_RETURN (-5)

#define MARK_TEXT "managed by sabf"  // the comment SABF puts on its tables
#define NAME_MAX_ 128
#define TEXT_MAX 128                 // comments and log prefixes
#define ELEMS_PER_MSG 1000

// ---- data types and fields ----

typedef struct {
    const char *name;
    uint32_t    value;
} Sym;

static const Sym proto_syms[] = {{"icmp", 1}, {"igmp", 2}, {"tcp", 6}, {"udp", 17}, {"gre", 47}, {"esp", 50},
                                 {"ah", 51}, {"ipv6-icmp", 58}, {"icmpv6", 58}, {"sctp", 132},
                                 {"udplite", 136}, {NULL, 0}};
static const Sym ctstate_syms[] = {{"invalid", 1}, {"established", 2}, {"related", 4}, {"new", 8},
                                   {"untracked", 64}, {NULL, 0}};
static const Sym ctstatus_syms[] = {{"expected", 1}, {"seen-reply", 2}, {"assured", 4}, {"confirmed", 8},
                                    {"snat", 16}, {"dnat", 32}, {"dying", 512}, {NULL, 0}};
static const Sym ctdir_syms[] = {{"original", 0}, {"reply", 1}, {NULL, 0}};
static const Sym tcpflag_syms[] = {{"fin", 1}, {"syn", 2}, {"rst", 4}, {"psh", 8}, {"ack", 16}, {"urg", 32},
                                   {"ecn", 64}, {"cwr", 128}, {NULL, 0}};
static const Sym nfproto_syms[] = {{"ipv4", 2}, {"ipv6", 10}, {NULL, 0}};
static const Sym pkttype_syms[] = {{"host", 0}, {"broadcast", 1}, {"multicast", 2}, {"other", 3}, {NULL, 0}};
static const Sym icmp_syms[] = {
    {"echo-reply", 0}, {"destination-unreachable", 3}, {"source-quench", 4}, {"redirect", 5},
    {"echo-request", 8}, {"router-advertisement", 9}, {"router-solicitation", 10}, {"time-exceeded", 11},
    {"parameter-problem", 12}, {"timestamp-request", 13}, {"timestamp-reply", 14}, {"info-request", 15},
    {"info-reply", 16}, {"address-mask-request", 17}, {"address-mask-reply", 18}, {NULL, 0}};
static const Sym icmp6_syms[] = {
    {"destination-unreachable", 1}, {"packet-too-big", 2}, {"time-exceeded", 3}, {"parameter-problem", 4},
    {"echo-request", 128}, {"echo-reply", 129}, {"mld-listener-query", 130}, {"mld-listener-report", 131},
    {"mld-listener-done", 132}, {"nd-router-solicit", 133}, {"nd-router-advert", 134},
    {"nd-neighbor-solicit", 135}, {"nd-neighbor-advert", 136}, {"nd-redirect", 137},
    {"router-renumbering", 138}, {"ind-neighbor-solicit", 141}, {"ind-neighbor-advert", 142},
    {"mld2-listener-report", 143}, {NULL, 0}};

enum { T_IFNAME, T_IP4, T_IP6, T_SERVICE, T_PROTO, T_MARK, T_HOST, T_INT, T_CTSTATE, T_CTSTATUS, T_CTDIR,
       T_TCPFLAGS, T_NFPROTO, T_ICMP, T_ICMP6, T_PKTTYPE, T_COUNT };

typedef struct {
    const char *name;     // nft's name, as in fw.set(type=...)
    const char *what;     // for messages
    uint8_t     id;       // nft's datatype number (a set's key type)
    uint8_t     len;      // bytes; 0: the field's length
    bool        host;     // host byte order
    bool        bitmask;  // flags: "eq" tests bits, "any" takes several
    const Sym  *syms;
} DataType;

static const DataType types[T_COUNT] = {
    {"ifname", "interface name", 41, 16, true, false, NULL},
    {"ipv4_addr", "IPv4 address", 7, 4, false, false, NULL},
    {"ipv6_addr", "IPv6 address", 8, 16, false, false, NULL},
    {"inet_service", "port", 13, 2, false, false, NULL},
    {"inet_proto", "protocol", 12, 1, false, false, proto_syms},
    {"mark", "mark", 19, 4, true, false, NULL},
    {NULL, "number", 4, 4, true, false, NULL},
    {NULL, "number", 4, 0, false, false, NULL},
    {"ct_state", "ct state", 26, 4, true, true, ctstate_syms},
    {"ct_status", "ct status", 28, 4, true, true, ctstatus_syms},
    {"ct_dir", "ct direction", 27, 1, true, false, ctdir_syms},
    {"tcp_flag", "tcp flag", 15, 1, false, true, tcpflag_syms},
    {"nf_proto", "nf protocol", 2, 1, true, false, nfproto_syms},
    {"icmp_type", "icmp type", 14, 1, false, false, icmp_syms},
    {"icmpv6_type", "icmpv6 type", 29, 1, false, false, icmp6_syms},
    {"pkt_type", "packet type", 31, 1, true, false, pkttype_syms},
};

enum { K_META, K_CT, K_PAYLOAD };
enum { D_NONE, D_IP4, D_IP6, D_TCP, D_UDP, D_ICMP, D_ICMP6 };

typedef struct {
    const char *name;   // as nft prints it
    const char *key;    // {"meta": key} / {"ct": key} / {"payload": key}
    uint8_t     kind;   // K_*
    uint8_t     code;   // meta or ct key, or payload base (1 network, 2 transport)
    uint8_t     offset, len, type, dep;
} Field;

static const Field fields[] = {
    {"iifname", "iifname", K_META, 6, 0, 16, T_IFNAME, D_NONE},
    {"oifname", "oifname", K_META, 7, 0, 16, T_IFNAME, D_NONE},
    {"meta l4proto", "l4proto", K_META, 16, 0, 1, T_PROTO, D_NONE},
    {"meta nfproto", "nfproto", K_META, 15, 0, 1, T_NFPROTO, D_NONE},
    {"meta mark", "mark", K_META, 3, 0, 4, T_MARK, D_NONE},
    {"meta length", "length", K_META, 0, 0, 4, T_HOST, D_NONE},
    {"meta pkttype", "pkttype", K_META, 19, 0, 1, T_PKTTYPE, D_NONE},
    {"meta cpu", "cpu", K_META, 20, 0, 4, T_HOST, D_NONE},
    {"ct state", "state", K_CT, 0, 0, 4, T_CTSTATE, D_NONE},
    {"ct direction", "direction", K_CT, 1, 0, 1, T_CTDIR, D_NONE},
    {"ct status", "status", K_CT, 2, 0, 4, T_CTSTATUS, D_NONE},
    {"ct mark", "mark", K_CT, 3, 0, 4, T_MARK, D_NONE},
    {"ip protocol", "ip protocol", K_PAYLOAD, 1, 9, 1, T_PROTO, D_IP4},
    {"ip ttl", "ip ttl", K_PAYLOAD, 1, 8, 1, T_INT, D_IP4},
    {"ip length", "ip length", K_PAYLOAD, 1, 2, 2, T_INT, D_IP4},
    {"ip id", "ip id", K_PAYLOAD, 1, 4, 2, T_INT, D_IP4},
    {"ip saddr", "ip saddr", K_PAYLOAD, 1, 12, 4, T_IP4, D_IP4},
    {"ip daddr", "ip daddr", K_PAYLOAD, 1, 16, 4, T_IP4, D_IP4},
    {"ip6 nexthdr", "ip6 nexthdr", K_PAYLOAD, 1, 6, 1, T_PROTO, D_IP6},
    {"ip6 hoplimit", "ip6 hoplimit", K_PAYLOAD, 1, 7, 1, T_INT, D_IP6},
    {"ip6 length", "ip6 length", K_PAYLOAD, 1, 4, 2, T_INT, D_IP6},
    {"ip6 saddr", "ip6 saddr", K_PAYLOAD, 1, 8, 16, T_IP6, D_IP6},
    {"ip6 daddr", "ip6 daddr", K_PAYLOAD, 1, 24, 16, T_IP6, D_IP6},
    {"tcp sport", "tcp sport", K_PAYLOAD, 2, 0, 2, T_SERVICE, D_TCP},
    {"tcp dport", "tcp dport", K_PAYLOAD, 2, 2, 2, T_SERVICE, D_TCP},
    {"tcp flags", "tcp flags", K_PAYLOAD, 2, 13, 1, T_TCPFLAGS, D_TCP},
    {"udp sport", "udp sport", K_PAYLOAD, 2, 0, 2, T_SERVICE, D_UDP},
    {"udp dport", "udp dport", K_PAYLOAD, 2, 2, 2, T_SERVICE, D_UDP},
    {"udp length", "udp length", K_PAYLOAD, 2, 4, 2, T_INT, D_UDP},
    {"th sport", "th sport", K_PAYLOAD, 2, 0, 2, T_SERVICE, D_NONE},
    {"th dport", "th dport", K_PAYLOAD, 2, 2, 2, T_SERVICE, D_NONE},
    {"icmp type", "icmp type", K_PAYLOAD, 2, 0, 1, T_ICMP, D_ICMP},
    {"icmp code", "icmp code", K_PAYLOAD, 2, 1, 1, T_INT, D_ICMP},
    {"icmpv6 type", "icmpv6 type", K_PAYLOAD, 2, 0, 1, T_ICMP6, D_ICMP6},
    {"icmpv6 code", "icmpv6 code", K_PAYLOAD, 2, 1, 1, T_INT, D_ICMP6},
};
#define NFIELDS ((int)(sizeof(fields) / sizeof(fields[0])))
#define F_NFPROTO 3
#define F_L4PROTO 2

static const char *const hook_names[] = {"prerouting", "input", "forward", "output", "postrouting"};
static const char *const chain_types[] = {"filter", "nat", "route"};
static const struct {
    const char *name;
    int         value;
    uint8_t     hooks;  // bit per hook number
} prios[] = {{"raw", -300, 0x1f}, {"mangle", -150, 0x1f}, {"dstnat", -100, 0x09},
             {"filter", 0, 0x1f}, {"security", 50, 0x1f}, {"srcnat", 100, 0x12}};

// ---- the compiled form ----

enum { S_MATCH, S_VERDICT, S_COUNTER, S_LOG, S_REJECT, S_MASQ, S_NAT, S_SET, S_NOTRACK, S_UNKNOWN };
enum { F_VALUE, F_PREFIX, F_RANGE, F_SET, F_ANY, F_MASK, F_WILD };

typedef struct {
    uint8_t     kind;      // S_*
    uint8_t     op;        // CMP_*
    uint8_t     form;      // F_* for a match
    uint8_t     len;       // bytes compared (a prefix's whole bytes, a wildcard's length)
    bool        implicit;  // a dependency the renderer leaves out
    int8_t      field;
    int16_t     prefix;
    int32_t     num, num2; // verdict code; reject type and code; nat type and family; port (num2 for nat)
    int         set;       // F_SET: index in Fw.sets
    const char *text;      // jump target, log prefix (NULL: none); S_UNKNOWN: the expression's name
    size_t      text_len;
    uint8_t     a[16], b[16];  // value (or range start), mask or range end; nat: the address
} Stmt;

typedef struct {
    int         first, count;  // in Fw.stmts
    int         chain;
    const char *comment;
    size_t      comment_len;
} Rule;

typedef struct {
    const char *name;
    size_t      name_len;
    int         table;
    int         hook;      // -1: a regular chain
    int         type, priority;
    int         policy;    // -1 none, else V_ACCEPT / V_DROP
    int         first, count;  // in Fw.rules
} Chain;

typedef struct {
    uint8_t  a[16], b[16];      // one key (a == b) or the range a..b
    uint64_t timeout, expires;  // milliseconds, in a set with a timeout (decoded; 0: none)
} Elem;

typedef struct {
    const char *name;      // NULL: anonymous (a list in a rule)
    size_t      name_len;
    const char *kname;     // decoded: the kernel's name (anonymous ones are __set%d)
    int         table, rule;  // rule: the rule an anonymous set belongs to
    int         type, len;  // type -1: one fw can't show (a map, a concatenation...)
    bool        interval;
    uint64_t    timeout;   // milliseconds: elements expire (fw.ban adds them); 0: none
    int         first, count;  // in Fw.elems
} FwSet;

typedef struct {
    int         family;
    const char *name;
    size_t      name_len;
    const char *comment;   // NULL: none (SABF's own tables carry MARK_TEXT)
    size_t      comment_len;
    int         first_set, nsets, first_chain, nchains;
    bool        exists;    // fw.apply: already in the kernel
    int         live;      // decoded from the kernel: index in Fw.live, else -1
    int         twin;      // a wanted table: its decoded live counterpart in Fw.tables, else -1
} Table;

typedef struct {
    int  family;
    char name[257];
    bool ours;    // carries SABF's comment
    bool remove;  // mode="ruleset": not wanted and not kept
    char comment[TEXT_MAX + 1];
} Live;

// Text decoded from the kernel, kept until the next fw call (blocks never move)
typedef struct Block {
    struct Block *next;
    size_t        used, cap;
    char          data[];
} Block;

enum { M_BEGIN, M_BATCH, M_TABLE, M_DELTABLE, M_DELLIVE, M_SET, M_CHAIN, M_RULE, M_SAVED };
typedef struct {
    uint8_t what;
    int     index;
} Msg;

struct Fw {
    Stmt  *stmts;  int nstmts, cstmts;
    Rule  *rules;  int nrules, crules;
    Chain *chains; int nchains, cchains;
    FwSet *sets;   int nsets, csets;
    Elem  *elems;  int nelems, celems;
    Table *tables; int ntables, ctables;
    Live  *live;   int nlive, clive;
    Msg   *msgs;   int nmsgs, cmsgs;
    char  *buf;    size_t len, cap;  // the netlink batch
    size_t last_msg;                 // offset of the last message begun
    uint8_t *rbuf;                   // replies (RBUF bytes)
    int    fd;                       // the netlink socket, -1 when closed
    bool   no_netlink;               // the last nl_open() found no nfnetlink (QEMU, gVisor, no module)
    uint32_t seq;
    uint32_t genid;  // the ruleset generation, from GETGEN
    Block   *pool;
    int      cur;    // decoding: the table being read
    // fw.apply(confirm=): the replaced tables as the kernel dumped them (see save_table), their set
    // names while saving, and the watcher started by this run (0 when none) with its line and time
    uint8_t *snap;   size_t snap_len, snap_cap;
    const char **snames; int nsnames, csnames;
    const char *snap_table;
    int      watcher, watch_line;
    double   watch_seconds;
};
#define RBUF 65536

typedef struct Fw Fw;

// Where compiling is, for messages, and what the current rule already matches.
typedef struct {
    SabfState  *S;
    Fw         *F;
    int         line;
    const char *fname;     // "fw.accept"
    int         family;    // of the table (FAM_INET when checking a lone rule)
    int         table;     // index in F->tables, -1 when checking a lone rule, set or chain
    int         chain;     // index in F->chains, -1 if none
    const char *chain_name;
    size_t      chain_len;
    int         rule, expr;  // 1-based, 0 if none
    bool        friendly;    // checking what fw.accept() built: no expression numbers in messages
    int         nfproto;     // 0, FAM_IP or FAM_IP6
    int         l4;          // -1, or the protocol number matched
    bool        l4set;       // matches a list of protocols
    bool        verdict;     // the rule has ended
} Ctx;

#define GROW(C, arr, n, cap)                                                     \
    do {                                                                         \
        if ((n) == (cap)) {                                                      \
            int c_ = (cap) ? (cap) * 2 : 16;                                     \
            void *p_ = realloc((arr), (size_t)c_ * sizeof(*(arr)));              \
            if (!p_) out_of_memory(C);                                           \
            (arr) = p_;                                                          \
            (cap) = c_;                                                          \
        }                                                                        \
    } while (0)

static void close_socket(Fw *F) {
    if (F->fd >= 0) close(F->fd);
    F->fd = -1;
}

static void free_pool(Fw *F) {
    while (F->pool) {
        Block *next = F->pool->next;
        free(F->pool);
        F->pool = next;
    }
}

static Fw *fw_state(SabfState *S) {
    if (!S->fw) {
        S->fw = calloc(1, sizeof(Fw));
        if (!S->fw) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory");
        S->fw->fd = -1;
    }
    Fw *F = S->fw;
    close_socket(F);
    F->nstmts = F->nrules = F->nchains = F->nsets = F->nelems = F->ntables = F->nlive = F->nmsgs = 0;
    F->len = 0;
    free_pool(F);
    return F;
}

void fw_free(SabfState *S) {
    Fw *F = S->fw;
    if (!F) return;
    close_socket(F);
    free(F->stmts);
    free(F->rules);
    free(F->chains);
    free(F->sets);
    free(F->elems);
    free(F->tables);
    free(F->live);
    free(F->msgs);
    free(F->buf);
    free(F->rbuf);
    free(F->snap);
    free(F->snames);
    free_pool(F);
    free(F);
    S->fw = NULL;
}

static void init_ctx(Ctx *C, SabfState *S, const char *fname, int line) {
    memset(C, 0, sizeof(*C));
    C->S = S;
    C->F = fw_state(S);
    C->line = line;
    C->fname = fname;
    C->family = FAM_INET;
    C->table = C->chain = -1;
    C->l4 = -1;
}

static const char *family_name(int family) {
    switch (family) {
    case FAM_INET: return "inet";
    case FAM_IP: return "ip";
    case FAM_IP6: return "ip6";
    case FAM_ARP: return "arp";
    case FAM_NETDEV: return "netdev";
    case FAM_BRIDGE: return "bridge";
    default: return "unknown";
    }
}

// ---- errors ----

static void appendf(char *buf, size_t size, size_t *n, const char *fmt, ...) SABF_PRINTF(4, 5);
static void appendf(char *buf, size_t size, size_t *n, const char *fmt, ...) {
    if (*n >= size) return;
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(buf + *n, size - *n, fmt, ap);
    va_end(ap);
    if (k > 0) *n += (size_t)k;
    if (*n >= size) *n = size - 1;
}

// Raises "fw.apply(): table inet sabf, chain input, rule 3: <message>", closing the socket first.
static void fail(Ctx *C, ErrorKind kind, const char *fmt, ...) SABF_NORETURN SABF_PRINTF(3, 4);
static void fail(Ctx *C, ErrorKind kind, const char *fmt, ...) {
    char msg[800], where[400];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    size_t n = 0;
    where[0] = 0;
    if (C->table >= 0) {
        const Table *t = &C->F->tables[C->table];
        appendf(where, sizeof(where), &n, "table %s %.*s, ", family_name(t->family), (int)t->name_len, t->name);
    }
    if (C->chain_name) appendf(where, sizeof(where), &n, "chain %.*s, ", (int)C->chain_len, C->chain_name);
    if (C->rule) appendf(where, sizeof(where), &n, "rule %d, ", C->rule);
    if (C->expr && !C->friendly) appendf(where, sizeof(where), &n, "expression %d, ", C->expr);
    if (n >= 2) {
        where[n - 2] = ':';
        where[n - 1] = ' ';
    }
    close_socket(C->F);
    sabf_raise(C->S, kind, C->line, "%s(): %s%s", C->fname, where, msg);
}

static void out_of_memory(Ctx *C) {
    fail(C, ERR_MEMORY, "out of memory");
}

// ---- reading dicts without allocating ----

static Value undef(void) {
    Value v;
    v.type = VAL_UNDEF;
    return v;
}

static bool is_key(Value k, const char *key) {
    return k.type == VAL_STRING && strlen(key) == AS_STRING(k)->len && memcmp(AS_STRING(k)->chars, key, AS_STRING(k)->len) == 0;
}

static Value member(Value d, const char *key) {
    ObjDict *dict = AS_DICT(d);
    for (int i = 0; i < dict->used; ++i)
        if (is_key(dict->entries[i].key, key)) return dict->entries[i].value;
    return undef();
}

static bool has(Value d, const char *key) {
    Value v = member(d, key);
    return v.type != VAL_UNDEF && v.type != VAL_NIL;
}

// Fails on a key that isn't in allowed (NULL-terminated): catches typos such as "eqq".
static void check_keys(Ctx *C, Value d, const char *what, const char *const *allowed) {
    ObjDict *dict = AS_DICT(d);
    for (int i = 0; i < dict->used; ++i) {
        Value k = dict->entries[i].key;
        if (k.type == VAL_UNDEF) continue;
        bool ok = false;
        for (int j = 0; allowed[j] && !ok; ++j) ok = is_key(k, allowed[j]);
        if (!ok) {
            if (k.type != VAL_STRING) fail(C, ERR_VALUE, "%s has a key that isn't a string", what);
            fail(C, ERR_VALUE, "%s has an unknown key \"%.60s\"", what, AS_STRING(k)->chars);
        }
    }
}

static bool valid_name(const char *s, size_t len) {
    if (len == 0 || len > NAME_MAX_) return false;
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z') || s[0] == '_')) return false;
    for (size_t i = 1; i < len; ++i) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
              c == '.'))
            return false;
    }
    return true;
}

// A table, chain or set name: letters, digits, _ - . (starting with a letter or _)
static ObjString *name_arg(Ctx *C, Value v, const char *what) {
    if (v.type != VAL_STRING) fail(C, ERR_TYPE, "%s name must be a string, not %s", what, value_type_to_string(v.type));
    ObjString *s = AS_STRING(v);
    if (!valid_name(s->chars, s->len))
        fail(C, ERR_VALUE, "invalid %s name \"%.60s\" (letters, digits, _ - and ., starting with a letter or _)",
             what, s->chars);
    return s;
}

// A comment or log prefix: printable, no quotes or backslashes, at most TEXT_MAX bytes
static ObjString *text_arg(Ctx *C, Value v, const char *what) {
    if (v.type != VAL_STRING) fail(C, ERR_TYPE, "%s must be a string, not %s", what, value_type_to_string(v.type));
    ObjString *s = AS_STRING(v);
    if (s->len > TEXT_MAX) fail(C, ERR_VALUE, "%s is longer than %d bytes", what, TEXT_MAX);
    for (size_t i = 0; i < s->len; ++i) {
        unsigned char c = (unsigned char)s->chars[i];
        if (c < 32 || c == 127 || c == '"' || c == '\\')
            fail(C, ERR_VALUE, "%s can't contain quotes, backslashes or control characters", what);
    }
    return s;
}

static bool is_true(Value v) {
    return v.type == VAL_BOOL && v.as.i;
}

// ---- values ----

typedef struct {
    uint8_t form;   // F_VALUE, F_PREFIX, F_RANGE or F_WILD
    uint8_t len;    // F_WILD: the bytes compared
    int     prefix;
    uint8_t a[16], b[16];
} Val;

static void put_int(uint8_t *p, int len, bool host, uint64_t v) {
    if (host) {
        if (len == 1) {
            p[0] = (uint8_t)v;
        } else if (len == 2) {
            uint16_t x = (uint16_t)v;
            memcpy(p, &x, 2);
        } else {
            uint32_t x = (uint32_t)v;
            memcpy(p, &x, 4);
        }
        return;
    }
    for (int i = len - 1; i >= 0; --i) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static uint64_t get_int(const uint8_t *p, int len, bool host) {
    if (host) {
        if (len == 1) return p[0];
        if (len == 2) {
            uint16_t x;
            memcpy(&x, p, 2);
            return x;
        }
        uint32_t x;
        memcpy(&x, p, 4);
        return x;
    }
    uint64_t v = 0;
    for (int i = 0; i < len; ++i) v = v << 8 | p[i];
    return v;
}

static void addr_bytes(const ObjAddr *a, uint8_t *out) {
    if (a->version == 4) {
        put_int(out, 4, false, a->lo & 0xffffffffu);
    } else {
        put_int(out, 8, false, a->hi);
        put_int(out + 8, 8, false, a->lo);
    }
}

// b = a with every bit after the first `prefix` set
static void host_bits(const uint8_t *a, uint8_t *b, int len, int prefix) {
    for (int i = 0; i < len; ++i) {
        int keep = prefix - i * 8;
        uint8_t mask = keep >= 8 ? 0xff : keep <= 0 ? 0 : (uint8_t)(0xff << (8 - keep));
        b[i] = (uint8_t)(a[i] | ~mask);
    }
}

static const Sym *sym_by_name(const Sym *syms, const char *name) {
    for (; syms && syms->name; ++syms)
        if (strcmp(syms->name, name) == 0) return syms;
    return NULL;
}

static const char *sym_name(const Sym *syms, uint32_t value) {
    for (; syms && syms->name; ++syms)
        if (syms->value == value) return syms->name;
    return NULL;
}

static uint64_t max_of(int len) {
    return len >= 8 ? UINT64_MAX : ((uint64_t)1 << (len * 8)) - 1;
}

static void describe(Value v, char *buf, size_t size) {
    if (v.type == VAL_STRING) snprintf(buf, size, "\"%.40s\"", AS_STRING(v)->chars);
    else if (v.type == VAL_INT) snprintf(buf, size, "%lld", (long long)v.as.i);
    else snprintf(buf, size, "a %s", value_type_to_string(v.type));
}

// One number of a numeric type: an int, or a name of the type's
static uint64_t parse_number(Ctx *C, const char *field, int type, int len, Value v) {
    const DataType *t = &types[type];
    if (v.type == VAL_INT) {
        if (v.as.i < 0 || (uint64_t)v.as.i > max_of(len))
            fail(C, ERR_VALUE, "%s: %lld is out of range for a %s (0 to %llu)", field, (long long)v.as.i, t->what,
                 (unsigned long long)max_of(len));
        return (uint64_t)v.as.i;
    }
    if (v.type == VAL_STRING && t->syms) {
        const Sym *s = sym_by_name(t->syms, AS_STRING(v)->chars);
        if (!s) fail(C, ERR_VALUE, "%s: unknown %s \"%.40s\"", field, t->what, AS_STRING(v)->chars);
        return s->value;
    }
    char d[64];
    describe(v, d, sizeof(d));
    fail(C, ERR_TYPE, "%s: expected a %s%s, not %s", field, t->what, t->syms ? " (a name or number)" : "", d);
}

// Bits for "any" and "mask": a name, a number or a list of them
static uint64_t parse_bits(Ctx *C, const char *field, int type, int len, Value v) {
    if (v.type != VAL_LIST) return parse_number(C, field, type, len, v);
    ObjList *l = AS_LIST(v);
    if (l->count == 0) fail(C, ERR_VALUE, "%s: empty list", field);
    uint64_t bits = 0;
    for (int i = 0; i < l->count; ++i) bits |= parse_number(C, field, type, len, l->items[i]);
    return bits;
}

static bool parse_digits(const char *s, size_t n, uint64_t *out) {
    if (n == 0 || n > 9) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10 + (uint64_t)(s[i] - '0');
    }
    *out = v;
    return true;
}

// One value of a field's type: a single value, a network (F_PREFIX), a range (F_RANGE) or an
// interface wildcard "eth*" (F_WILD, not in sets)
static void parse_val(Ctx *C, const char *field, int type, int len, Value v, Val *o, bool in_set) {
    const DataType *t = &types[type];
    memset(o, 0, sizeof(*o));
    o->form = F_VALUE;
    o->len = (uint8_t)len;
    char d[64];
    if (type == T_IFNAME) {
        if (v.type != VAL_STRING)
            fail(C, ERR_TYPE, "%s: an interface name must be a string, not %s", field, value_type_to_string(v.type));
        ObjString *s = AS_STRING(v);
        size_t n = s->len;
        bool wild = n > 0 && s->chars[n - 1] == '*';
        if (wild) n--;
        if (wild && in_set) fail(C, ERR_VALUE, "%s: \"%.40s\": a wildcard can't be in a list", field, s->chars);
        if (n == 0 || n > 15 || memchr(s->chars, 0, n))
            fail(C, ERR_VALUE, "%s: invalid interface name \"%.40s\" (1 to 15 bytes, or a prefix and *)", field, s->chars);
        memcpy(o->a, s->chars, n);
        if (wild) {
            o->form = F_WILD;
            o->len = (uint8_t)n;
        }
        return;
    }
    if (type == T_IP4 || type == T_IP6) {
        ObjAddr tmp;
        const ObjAddr *a;
        ValueType kind;
        if (v.type == VAL_IP || v.type == VAL_NET) {
            a = AS_ADDR(v);
            kind = v.type;
        } else if (v.type == VAL_STRING) {
            char err[300];
            kind = addr_from_text(AS_STRING(v)->chars, AS_STRING(v)->len, &tmp, err, sizeof(err));
            if (kind == VAL_NIL) fail(C, ERR_VALUE, "%s: %s", field, err);
            a = &tmp;
        } else {
            fail(C, ERR_TYPE, "%s: expected an IP address or network, not %s", field, value_type_to_string(v.type));
        }
        int want = type == T_IP4 ? 4 : 6;
        if (a->version != want) {
            char text[46];
            addr_text(a, text);
            fail(C, ERR_VALUE, "%s: expected an IPv%d address, not %s", field, want, text);
        }
        addr_bytes(a, o->a);
        if (kind == VAL_NET && a->prefix < (want == 4 ? 32 : 128)) {
            o->form = F_PREFIX;
            o->prefix = a->prefix;
            host_bits(o->a, o->b, len, a->prefix);
        }
        return;
    }
    if (v.type == VAL_RANGE || (v.type == VAL_STRING && type == T_SERVICE)) {
        if (t->host) fail(C, ERR_VALUE, "%s: ranges aren't supported for a %s", field, t->what);
        uint64_t first, last;
        if (v.type == VAL_RANGE) {
            const ObjRange *r = AS_RANGE(v);
            if (r->step != 1 || r->start >= r->stop)
                fail(C, ERR_VALUE, "%s: a range must be non-empty with step 1", field);
            if (r->start < 0 || (uint64_t)(r->stop - 1) > max_of(len))
                fail(C, ERR_VALUE, "%s: range is out of bounds for a %s (0 to %llu)", field, t->what,
                     (unsigned long long)max_of(len));
            first = (uint64_t)r->start;
            last = (uint64_t)(r->stop - 1);
        } else {
            ObjString *s = AS_STRING(v);
            const char *dash = memchr(s->chars, '-', s->len);
            size_t n1 = dash ? (size_t)(dash - s->chars) : s->len;
            if (!parse_digits(s->chars, n1, &first) ||
                (dash ? !parse_digits(dash + 1, s->len - n1 - 1, &last) : (last = first, false)) || first > last ||
                last > 65535)
                fail(C, ERR_VALUE, "%s: invalid port \"%.40s\" (a number, or \"first-last\")", field, s->chars);
        }
        put_int(o->a, len, false, first);
        put_int(o->b, len, false, last);
        if (first != last) o->form = F_RANGE;
        return;
    }
    if (v.type != VAL_INT && !(v.type == VAL_STRING && t->syms)) {
        describe(v, d, sizeof(d));
        fail(C, ERR_TYPE, "%s: expected a %s%s, not %s", field, t->what,
             type == T_SERVICE ? " (a number, range() or \"first-last\")" : t->syms ? " (a name or number)" : "", d);
    }
    put_int(o->a, len, t->host, parse_number(C, field, type, len, v));
}

// ---- sets ----

static int elem_cmp(const void *x, const void *y) {
    const Elem *a = x, *b = y;
    int c = memcmp(a->a, b->a, 16);
    return c ? c : memcmp(a->b, b->b, 16);
}

// Adds one to a big-endian number of len bytes; false if it wrapped around
static bool increment(uint8_t *p, int len) {
    for (int i = len - 1; i >= 0; --i)
        if (++p[i] != 0) return true;
    return false;
}

// Sorts the last set's elements, drops duplicates and, in an interval set, merges ranges that
// overlap or touch (as the kernel's interval sets need, and nft's listing shows)
static void finish_elems(Ctx *C, int set) {
    Fw *F = C->F;
    FwSet *s = &F->sets[set];
    Elem *e = F->elems + s->first;
    if (s->count == 0) return;  // (elems may still be NULL)
    qsort(e, (size_t)s->count, sizeof(Elem), elem_cmp);
    int out = 0;
    for (int i = 0; i < s->count; ++i) {
        if (out > 0) {
            Elem *last = &e[out - 1];
            if (s->interval) {
                uint8_t next[16];
                memcpy(next, last->b, 16);
                if (!increment(next, s->len) || memcmp(e[i].a, next, 16) <= 0) {
                    if (memcmp(e[i].b, last->b, 16) > 0) memcpy(last->b, e[i].b, 16);
                    continue;
                }
            } else if (memcmp(e[i].a, last->a, 16) == 0) {
                continue;
            }
        }
        e[out++] = e[i];
    }
    s->count = out;
    F->nelems = s->first + out;
}

// Parses a list into a new set's elements. interval < 0: decide from the elements (anonymous sets).
static int new_set(Ctx *C, const char *field, int type, int len, Value list, int interval) {
    Fw *F = C->F;
    GROW(C, F->sets, F->nsets, F->csets);
    int idx = F->nsets++;
    FwSet *s = &F->sets[idx];
    memset(s, 0, sizeof(*s));
    s->table = C->table;
    s->rule = -1;
    s->type = type;
    s->len = len;
    s->first = F->nelems;
    bool ranges = false;
    ObjList *l = AS_LIST(list);
    for (int i = 0; i < l->count; ++i) {
        Val v;
        parse_val(C, field, type, len, l->items[i], &v, true);
        if (v.form != F_VALUE) {
            ranges = true;
            if (interval == 0) {
                char d[64];
                describe(l->items[i], d, sizeof(d));
                fail(C, ERR_VALUE, "%s: %s is a range; the set needs interval=true", field, d);
            }
        }
        GROW(C, F->elems, F->nelems, F->celems);
        Elem *e = &F->elems[F->nelems++];
        memset(e, 0, sizeof(*e));
        memcpy(e->a, v.a, 16);
        memcpy(e->b, v.form == F_VALUE ? v.a : v.b, 16);
        F->sets[idx].count++;
    }
    F->sets[idx].interval = interval < 0 ? ranges : interval > 0;
    finish_elems(C, idx);
    return idx;
}

static int type_by_name(const char *name) {
    for (int t = 0; t < T_COUNT; ++t)
        if (types[t].name && strcmp(types[t].name, name) == 0) return t;
    return -1;
}

static bool same_set(const Fw *F, int x, int y) {
    const FwSet *a = &F->sets[x], *b = &F->sets[y];
    return a->type == b->type && a->interval == b->interval && a->timeout == b->timeout && a->count == b->count &&
           memcmp(F->elems + a->first, F->elems + b->first, sizeof(Elem) * (size_t)a->count) == 0;
}

#define TIMEOUT_MAX (3650.0 * 86400)

// A timeout in seconds (a number, not a bool) as milliseconds; what ("set a: ") starts the messages
static uint64_t timeout_ms(Ctx *C, Value v, const char *what) {
    if (v.type == VAL_BOOL || !is_number(v))
        fail(C, ERR_TYPE, "%stimeout takes seconds (timeout=1h), not %s", what, value_type_to_string(v.type));
    double secs = as_float(v);
    if (!(secs > 0 && secs <= TIMEOUT_MAX)) fail(C, ERR_VALUE, "%stimeout must be more than 0 and at most 3650d", what);
    uint64_t ms = (uint64_t)(secs * 1000 + 0.5);
    return ms ? ms : 1;
}

// A set dict from fw.set(): checked and added to the table being compiled. A set already in the
// table under that name is reused if it's the same, and an error if it isn't.
static int named_set(Ctx *C, Value d) {
    static const char *const keys[] = {"set", "type", "interval", "elements", "timeout", NULL};
    check_keys(C, d, "a set", keys);
    ObjString *name = name_arg(C, member(d, "set"), "set");
    Value tv = member(d, "type"), iv = member(d, "interval"), ev = member(d, "elements");
    if (tv.type != VAL_STRING || type_by_name(AS_STRING(tv)->chars) < 0)
        fail(C, ERR_VALUE, "set %s: invalid type (ipv4_addr, ipv6_addr, inet_service, ifname, mark, inet_proto...)",
             name->chars);
    int type = type_by_name(AS_STRING(tv)->chars);
    if (iv.type != VAL_BOOL) fail(C, ERR_TYPE, "set %s: interval must be true or false", name->chars);
    if (ev.type != VAL_LIST) fail(C, ERR_TYPE, "set %s: elements must be a list", name->chars);
    if (iv.as.i && types[type].host)
        fail(C, ERR_VALUE, "set %s: a set of %s can't be an interval set", name->chars, types[type].what);
    char field[NAME_MAX_ + 8];
    snprintf(field, sizeof(field), "set %s", name->chars);
    char what[NAME_MAX_ + 10];
    snprintf(what, sizeof(what), "%s: ", field);
    uint64_t timeout = has(d, "timeout") ? timeout_ms(C, member(d, "timeout"), what) : 0;
    if (timeout && AS_LIST(ev)->count)
        fail(C, ERR_VALUE, "set %s: a set with a timeout gets its elements from fw.ban(), not elements=", name->chars);
    int idx = new_set(C, field, type, types[type].len, ev, iv.as.i ? 1 : 0);
    Fw *F = C->F;
    F->sets[idx].timeout = timeout;
    F->sets[idx].name = name->chars;
    F->sets[idx].name_len = name->len;
    if (C->table < 0) return idx;
    const Table *t = &F->tables[C->table];
    for (int i = t->first_set; i < idx; ++i) {
        const FwSet *o = &F->sets[i];
        if (o->name && o->name_len == name->len && memcmp(o->name, name->chars, name->len) == 0) {
            if (!same_set(F, i, idx))
                fail(C, ERR_VALUE, "two different sets are named %s", name->chars);
            F->nelems = F->sets[idx].first;
            F->nsets--;
            return i;
        }
    }
    return idx;
}

// ---- matches ----

static int find_field(const char *kind_key, int kind, const char *key) {
    (void)kind_key;
    for (int i = 0; i < NFIELDS; ++i)
        if (fields[i].kind == kind && strcmp(fields[i].key, key) == 0) return i;
    return -1;
}

static Stmt *new_stmt(Ctx *C, int kind) {
    Fw *F = C->F;
    GROW(C, F->stmts, F->nstmts, F->cstmts);
    Stmt *st = &F->stmts[F->nstmts++];
    memset(st, 0, sizeof(*st));
    st->kind = (uint8_t)kind;
    st->field = -1;
    st->set = -1;
    return st;
}

static void implicit_match(Ctx *C, int field, uint32_t value) {
    Stmt *st = new_stmt(C, S_MATCH);
    st->field = (int8_t)field;
    st->op = CMP_EQ;
    st->form = F_VALUE;
    st->len = 1;
    st->implicit = true;
    st->a[0] = (uint8_t)value;
}

static void need_nfproto(Ctx *C, int family, const char *field) {
    if (C->family != FAM_INET && C->family != family)
        fail(C, ERR_VALUE, "%s can't match in an %s table", field, family_name(C->family));
    if (C->nfproto == family) return;
    if (C->nfproto) fail(C, ERR_VALUE, "%s: the rule already matches %s packets", field, family == FAM_IP ? "IPv6" : "IPv4");
    if (C->family == FAM_INET) implicit_match(C, F_NFPROTO, (uint32_t)family);
    C->nfproto = family;
}

static void need_l4(Ctx *C, int proto, const char *field) {
    if (C->l4 == proto) return;
    if (C->l4 >= 0) {
        const char *name = sym_name(proto_syms, (uint32_t)C->l4);
        fail(C, ERR_VALUE, "%s: the rule already matches protocol %s", field, name ? name : "other");
    }
    implicit_match(C, F_L4PROTO, (uint32_t)proto);
    C->l4 = proto;
}

static void add_deps(Ctx *C, const Field *f) {
    switch (f->dep) {
    case D_IP4: need_nfproto(C, FAM_IP, f->name); break;
    case D_IP6: need_nfproto(C, FAM_IP6, f->name); break;
    case D_TCP: need_l4(C, 6, f->name); break;
    case D_UDP: need_l4(C, 17, f->name); break;
    case D_ICMP: need_nfproto(C, FAM_IP, f->name); need_l4(C, 1, f->name); break;
    case D_ICMP6: need_nfproto(C, FAM_IP6, f->name); need_l4(C, 58, f->name); break;
    default: break;
    }
}

static const char *const op_keys[] = {"eq", "ne", "lt", "le", "gt", "ge", "any"};
static const uint8_t op_codes[] = {CMP_EQ, CMP_NE, CMP_LT, CMP_LE, CMP_GT, CMP_GE, CMP_EQ};

// {"payload": "tcp dport", "eq": 22}, {"ct": "state", "any": [...]}, {"meta": "mark", "mask": m, "eq": v}
static void compile_match(Ctx *C, Value d, int fi, const char *selector) {
    static const char *const keys[] = {"meta", "ct", "payload", "eq", "ne", "lt", "le", "gt", "ge", "any", "mask", NULL};
    check_keys(C, d, "a match", keys);
    (void)selector;
    const Field *f = &fields[fi];
    const DataType *t = &types[f->type];
    int which = -1;
    Value v = undef();
    for (int k = 0; k < 7; ++k) {
        Value x = member(d, op_keys[k]);
        if (x.type == VAL_UNDEF) continue;
        if (which >= 0) fail(C, ERR_VALUE, "%s: give one of eq, ne, lt, le, gt, ge, any", f->name);
        which = k;
        v = x;
    }
    if (which < 0) fail(C, ERR_VALUE, "%s: missing a comparison (eq, ne, lt, le, gt, ge or any)", f->name);
    Value mask = member(d, "mask");
    add_deps(C, f);
    Stmt st;
    memset(&st, 0, sizeof(st));
    st.kind = S_MATCH;
    st.field = (int8_t)fi;
    st.op = op_codes[which];
    st.set = -1;
    st.len = f->len;
    int len = f->len;
    if (which == 6 || (mask.type != VAL_UNDEF)) {
        if (which == 6) {
            if (!t->bitmask) fail(C, ERR_VALUE, "%s: any= needs a field of flags, such as ct state", f->name);
            if (mask.type != VAL_UNDEF) fail(C, ERR_VALUE, "%s: give any= or mask=, not both", f->name);
            st.form = F_ANY;
            put_int(st.a, len, t->host, parse_bits(C, f->name, f->type, len, v));
        } else {
            if (which > 1) fail(C, ERR_VALUE, "%s: mask= goes with eq= or ne=", f->name);
            if (f->type == T_IFNAME || f->type == T_IP4 || f->type == T_IP6)
                fail(C, ERR_VALUE, "%s: mask= needs a numeric field", f->name);
            st.form = F_MASK;
            put_int(st.a, len, t->host, parse_bits(C, f->name, f->type, len, v));
            put_int(st.b, len, t->host, parse_bits(C, f->name, f->type, len, mask));
        }
    } else if (v.type == VAL_LIST || v.type == VAL_DICT) {
        if (which > 1) fail(C, ERR_VALUE, "%s: a list or set can only be compared with eq or ne", f->name);
        st.form = F_SET;
        if (v.type == VAL_LIST) {
            if (AS_LIST(v)->count == 0) fail(C, ERR_VALUE, "%s: empty list", f->name);
            st.set = new_set(C, f->name, f->type, len, v, -1);
            C->F->sets[st.set].rule = C->F->nrules;
        } else {
            if (!has(v, "set")) fail(C, ERR_TYPE, "%s: expected a value, list or fw.set(), not a dict", f->name);
            st.set = named_set(C, v);
            if (C->F->sets[st.set].type != f->type)
                fail(C, ERR_VALUE, "%s: set %.*s holds %s values, not %s", f->name, (int)C->F->sets[st.set].name_len,
                     C->F->sets[st.set].name, types[C->F->sets[st.set].type].what, t->what);
        }
    } else {
        Val val;
        parse_val(C, f->name, f->type, len, v, &val, false);
        st.form = val.form;
        memcpy(st.a, val.a, 16);
        memcpy(st.b, val.b, 16);
        st.prefix = (int16_t)val.prefix;
        if (val.form == F_WILD) st.len = val.len;
        if (which > 1) {
            if (val.form != F_VALUE) fail(C, ERR_VALUE, "%s: lt, le, gt and ge need a single value", f->name);
            if (f->type == T_IFNAME || t->bitmask)
                fail(C, ERR_VALUE, "%s: can only be compared with eq or ne", f->name);
        } else if (t->bitmask && val.form == F_VALUE) {
            st.form = F_ANY;  // nft's meaning of "ct state established": that bit is set
        }
    }
    if (fi == F_L4PROTO && st.op == CMP_EQ) {
        if (st.form == F_VALUE) C->l4 = st.a[0];
        if (st.form == F_SET) C->l4set = true;
    }
    if (fi == F_NFPROTO && st.op == CMP_EQ && st.form == F_VALUE) {
        if (C->family != FAM_INET && st.a[0] != C->family)
            fail(C, ERR_VALUE, "meta nfproto: an %s table only sees %s packets", family_name(C->family),
                 C->family == FAM_IP ? "IPv4" : "IPv6");
        C->nfproto = st.a[0];
    }
    *new_stmt(C, S_MATCH) = st;
}

// ---- statements ----

static void verdict(Ctx *C, int code, Value target) {
    Stmt *st = new_stmt(C, S_VERDICT);
    st->num = code;
    if (code == V_JUMP || code == V_GOTO) {
        ObjString *s = name_arg(C, target, "chain");
        C->F->stmts[C->F->nstmts - 1].text = s->chars;
        C->F->stmts[C->F->nstmts - 1].text_len = s->len;
    }
    C->verdict = true;
}

static void check_true(Ctx *C, Value v, const char *key) {
    if (!is_true(v)) fail(C, ERR_VALUE, "{\"%s\": ...} takes true", key);
}

// The chain of the rule being compiled, if it's a base chain: for checks of nat statements
static const Chain *base_chain(Ctx *C) {
    if (C->chain < 0 || C->F->chains[C->chain].hook < 0) return NULL;
    return &C->F->chains[C->chain];
}

static void need_nat_chain(Ctx *C, const char *what, unsigned hooks) {
    const Chain *ch = base_chain(C);
    if (!ch) return;
    if (ch->type != 1) fail(C, ERR_VALUE, "%s needs a chain of type nat", what);
    if (!(hooks & (1u << ch->hook))) fail(C, ERR_VALUE, "%s doesn't work in a %s chain", what, hook_names[ch->hook]);
}

static void compile_nat(Ctx *C, Value d, bool snat) {
    static const char *const keys[] = {"snat", "dnat", "port", NULL};
    check_keys(C, d, "a nat statement", keys);
    const char *what = snat ? "snat" : "dnat";
    need_nat_chain(C, what, snat ? 0x12 : 0x09);
    Value to = member(d, what), port = member(d, "port");
    ObjAddr tmp;
    const ObjAddr *a;
    if (to.type == VAL_IP) {
        a = AS_ADDR(to);
    } else if (to.type == VAL_STRING) {
        char err[300];
        ValueType k = addr_from_text(AS_STRING(to)->chars, AS_STRING(to)->len, &tmp, err, sizeof(err));
        if (k == VAL_NIL) fail(C, ERR_VALUE, "%s: %s", what, err);
        if (k != VAL_IP) fail(C, ERR_VALUE, "%s: expected an address, not a network", what);
        a = &tmp;
    } else {
        fail(C, ERR_TYPE, "%s: expected an IP address, not %s", what, value_type_to_string(to.type));
    }
    int family = a->version == 4 ? FAM_IP : FAM_IP6;
    if (C->family != FAM_INET && C->family != family)
        fail(C, ERR_VALUE, "%s: an IPv%d address in an %s table", what, a->version, family_name(C->family));
    Stmt *st = new_stmt(C, S_NAT);
    st->num = snat ? 0 : 1;
    st->num2 = family;
    addr_bytes(a, st->a);
    st->len = a->version == 4 ? 4 : 16;
    st->prefix = -1;  // no port
    if (port.type != VAL_UNDEF && port.type != VAL_NIL) {
        if (port.type != VAL_INT || port.as.i < 1 || port.as.i > 65535)
            fail(C, ERR_VALUE, "%s: port must be a number from 1 to 65535", what);
        if (!C->l4set && C->l4 != 6 && C->l4 != 17 && C->l4 != 132 && C->l4 != 136)
            fail(C, ERR_VALUE, "%s: a port needs the rule to match tcp or udp (proto=, tcp= or udp=)", what);
        put_int(C->F->stmts[C->F->nstmts - 1].b, 2, false, (uint64_t)port.as.i);
        C->F->stmts[C->F->nstmts - 1].prefix = 1;
    }
}

// Reject codes: inet tables use icmpx (type 2), ip icmp and ip6 icmpv6 (type 0); port-unreachable is the default
static const Sym icmpx_codes[] = {{"no-route", 0}, {"port-unreachable", 1}, {"host-unreachable", 2},
                                  {"admin-prohibited", 3}, {NULL, 0}};
static const Sym icmp_codes[] = {{"net-unreachable", 0}, {"host-unreachable", 1}, {"prot-unreachable", 2},
                                 {"port-unreachable", 3}, {"net-prohibited", 9}, {"host-prohibited", 10},
                                 {"admin-prohibited", 13}, {NULL, 0}};
static const Sym icmp6_codes[] = {{"no-route", 0}, {"admin-prohibited", 1}, {"addr-unreachable", 3},
                                  {"port-unreachable", 4}, {"policy-fail", 5}, {"reject-route", 6}, {NULL, 0}};

static const Sym *reject_codes(int family, int type) {
    return type == 2 ? icmpx_codes : family == FAM_IP6 ? icmp6_codes : icmp_codes;
}

static void compile_reject(Ctx *C, Value v) {
    int type = C->family == FAM_INET ? 2 : 0;
    const Sym *codes = reject_codes(C->family, type);
    int code = (int)sym_by_name(codes, "port-unreachable")->value;
    const Sym *named = v.type == VAL_STRING ? sym_by_name(codes, AS_STRING(v)->chars) : NULL;
    // outside a table (fw.raw, fw.chain) the family isn't known yet: any family's name will do for now
    if (!named && C->table < 0 && v.type == VAL_STRING &&
        (sym_by_name(icmp_codes, AS_STRING(v)->chars) || sym_by_name(icmp6_codes, AS_STRING(v)->chars)))
        named = codes;
    if (v.type == VAL_STRING && strcmp(AS_STRING(v)->chars, "tcp reset") == 0) {
        // like nft, add the tcp match it needs; nft lists it in inet tables only
        bool had = C->l4 == 6;
        need_l4(C, 6, "reject with tcp reset");
        if (!had && C->family == FAM_INET) C->F->stmts[C->F->nstmts - 1].implicit = false;
        type = 1;
        code = 0;
    } else if (named) {
        code = (int)named->value;
    } else if (!is_true(v)) {
        char names[160] = "";
        for (const Sym *c = codes; c->name; ++c)
            snprintf(names + strlen(names), sizeof(names) - strlen(names), "%s%s", c == codes ? "" : ", ", c->name);
        fail(C, ERR_VALUE, "reject takes true, \"tcp reset\" or an %s code (%s)",
             type == 2 ? "icmpx" : C->family == FAM_IP6 ? "icmpv6" : "icmp", names);
    }
    Stmt *st = new_stmt(C, S_REJECT);
    st->num = type;
    st->num2 = code;
    C->verdict = true;
}

// log levels as nft names them; 4 (warn) is the kernel's default and isn't shown
static const char *const log_levels[] = {"emerg", "alert", "crit", "err", "warn", "notice", "info", "debug", "audit"};

static void compile_expr(Ctx *C, Value e) {
    if (e.type != VAL_DICT) fail(C, ERR_TYPE, "expected an expression dict, not %s", value_type_to_string(e.type));
    if (C->verdict) fail(C, ERR_VALUE, "nothing can come after a verdict (accept, drop, reject, jump...)");
    Value unsupported = member(e, "unsupported");
    if (unsupported.type == VAL_STRING) {  // from fw.list: shown by fw.render, refused by fw.apply
        Stmt *st = new_stmt(C, S_UNKNOWN);
        st->text = AS_STRING(unsupported)->chars;
        st->text_len = AS_STRING(unsupported)->len;
        return;
    }
    static const char *const selectors[] = {"meta", "ct", "payload"};
    for (int k = 0; k < 3; ++k) {
        Value sel = member(e, selectors[k]);
        if (sel.type == VAL_UNDEF) continue;
        if (sel.type != VAL_STRING) fail(C, ERR_TYPE, "{\"%s\": ...} takes a string", selectors[k]);
        int fi = find_field(selectors[k], k, AS_STRING(sel)->chars);
        if (fi < 0) fail(C, ERR_VALUE, "unknown field %s \"%.40s\"", selectors[k], AS_STRING(sel)->chars);
        Value setv = member(e, "set");
        if (setv.type == VAL_UNDEF) {
            compile_match(C, e, fi, selectors[k]);
            return;
        }
        static const char *const keys[] = {"meta", "ct", "set", NULL};
        check_keys(C, e, "a set statement", keys);
        if (fields[fi].type != T_MARK) fail(C, ERR_VALUE, "only meta mark and ct mark can be set");
        Stmt *st = new_stmt(C, S_SET);
        st->field = (int8_t)fi;
        uint64_t mark = parse_number(C, fields[fi].name, T_MARK, 4, setv);
        put_int(C->F->stmts[C->F->nstmts - 1].a, 4, true, mark);
        return;
    }
    ObjDict *dict = AS_DICT(e);
    Value key = undef(), v = undef();
    for (int i = 0; i < dict->used; ++i) {
        if (dict->entries[i].key.type == VAL_UNDEF || is_key(dict->entries[i].key, "port") ||
            is_key(dict->entries[i].key, "level"))
            continue;
        key = dict->entries[i].key;
        v = dict->entries[i].value;
        break;
    }
    if (key.type != VAL_STRING) fail(C, ERR_VALUE, "empty expression");
    const char *k = AS_STRING(key)->chars;
    if (strcmp(k, "snat") == 0 || strcmp(k, "dnat") == 0) {
        compile_nat(C, e, k[0] == 's');
        return;
    }
    Value level = member(e, "level"), group = member(e, "group");
    bool is_log = strcmp(k, "log") == 0;
    int extra = is_log ? (level.type != VAL_UNDEF) + (group.type != VAL_UNDEF) : 0;
    if (dict->count != 1 + extra)
        fail(C, ERR_VALUE, is_log ? "{\"log\": ...} takes only \"level\" or \"group\" as well" : "{\"%.40s\": ...} takes no other keys", k);
    if (strcmp(k, "accept") == 0 || strcmp(k, "drop") == 0 || strcmp(k, "continue") == 0 || strcmp(k, "return") == 0) {
        check_true(C, v, k);
        verdict(C, k[0] == 'a' ? V_ACCEPT : k[0] == 'd' ? V_DROP : k[0] == 'c' ? V_CONTINUE : V_RETURN, v);
    } else if (strcmp(k, "jump") == 0 || strcmp(k, "goto") == 0) {
        verdict(C, k[0] == 'j' ? V_JUMP : V_GOTO, v);
    } else if (strcmp(k, "reject") == 0) {
        compile_reject(C, v);
    } else if (strcmp(k, "counter") == 0 || strcmp(k, "notrack") == 0) {
        check_true(C, v, k);
        new_stmt(C, k[0] == 'c' ? S_COUNTER : S_NOTRACK);
    } else if (strcmp(k, "masquerade") == 0) {
        check_true(C, v, k);
        need_nat_chain(C, "masquerade", 0x10);
        new_stmt(C, S_MASQ);
    } else if (strcmp(k, "log") == 0) {
        ObjString *prefix = is_true(v) ? NULL : text_arg(C, v, "log prefix");
        Stmt *st = new_stmt(C, S_LOG);
        st->num = 4;
        st->num2 = -1;
        if (level.type != VAL_UNDEF && group.type != VAL_UNDEF)
            fail(C, ERR_VALUE, "a log takes a level or an NFLOG group, not both (a group's packets go to a program, not the kernel log)");
        if (group.type != VAL_UNDEF) {
            if (group.type != VAL_INT) fail(C, ERR_TYPE, "log group takes an int (0 to 65535), not %s", value_type_to_string(group.type));
            if (group.as.i < 0 || group.as.i > 65535) fail(C, ERR_VALUE, "log group must be from 0 to 65535");
            C->F->stmts[C->F->nstmts - 1].num2 = (int32_t)group.as.i;
        }
        if (level.type != VAL_UNDEF) {
            if (level.type != VAL_STRING) fail(C, ERR_TYPE, "log level takes a string");
            int n = 0;
            while (n < 9 && strcmp(log_levels[n], AS_STRING(level)->chars) != 0) ++n;
            if (n == 9) fail(C, ERR_VALUE, "unknown log level \"%.40s\" (emerg alert crit err warn notice info debug audit)", AS_STRING(level)->chars);
            C->F->stmts[C->F->nstmts - 1].num = n;
        }
        if (prefix) {
            st->text = prefix->chars;
            st->text_len = prefix->len;
        }
    } else {
        fail(C, ERR_VALUE, "unknown expression \"%.40s\"", k);
    }
}

// ---- rules, chains, tables ----

// nft leaves out a match that only serves as a later field's dependency (meta l4proto tcp before
// tcp dport), whether it was added for the field or written out; so does render, for compiled and
// decoded rules alike, so the two compare equal
// nft lists "tcp dport >= a tcp dport <= b" as tcp dport a-b, and so does render; r is the last rule
static void merge_ranges(Fw *F, Rule *r) {
    for (int i = r->first; i + 1 < r->first + r->count; ++i) {
        Stmt *a = &F->stmts[i], *b = &F->stmts[i + 1];
        if (a->kind != S_MATCH || b->kind != S_MATCH || a->field != b->field || a->form != F_VALUE ||
            b->form != F_VALUE || a->op != CMP_GE || b->op != CMP_LE || fields[a->field].kind != K_PAYLOAD)
            continue;
        a->form = F_RANGE;
        a->op = CMP_EQ;
        memcpy(a->b, b->a, sizeof(a->b));
        memmove(b, b + 1, (size_t)(F->nstmts - (i + 2)) * sizeof(Stmt));
        F->nstmts--;
        r->count--;
    }
}

static void hide_deps(Fw *F, const Rule *r, int family) {
    for (int i = r->first; i < r->first + r->count; ++i) {
        const Stmt *st = &F->stmts[i];
        // so does "reject with tcp reset" in an ip or ip6 table (not in inet)
        bool reset = st->kind == S_REJECT && st->num == 1 && family != FAM_INET;
        if (st->kind != S_MATCH && !reset && !(st->kind == S_UNKNOWN && st->field >= 0)) continue;
        int dep = reset ? D_TCP : fields[st->field].dep;
        int nf = dep == D_IP4 || dep == D_ICMP ? FAM_IP : dep == D_IP6 || dep == D_ICMP6 ? FAM_IP6 : 0;
        int l4 = dep == D_TCP ? 6 : dep == D_UDP ? 17 : dep == D_ICMP ? 1 : dep == D_ICMP6 ? 58 : -1;
        if (family != FAM_INET) nf = 0;
        for (int j = i - 1; j >= r->first && (nf || l4 >= 0); --j) {
            Stmt *d = &F->stmts[j];
            if (d->kind != S_MATCH || d->form != F_VALUE || d->op != CMP_EQ) continue;
            if (nf && d->field == F_NFPROTO && d->a[0] == nf) {
                d->implicit = true;
                nf = 0;
            } else if (l4 >= 0 && fields[d->field].type == T_PROTO && d->a[0] == l4) {
                d->implicit = true;
                l4 = -1;
            }
        }
    }
}

static void compile_rule(Ctx *C, Value rule) {
    if (rule.type != VAL_DICT || !has(rule, "exprs"))
        fail(C, ERR_TYPE, "expected a rule (from fw.accept(), fw.raw()...), not %s", value_type_to_string(rule.type));
    static const char *const keys[] = {"exprs", "comment", NULL};
    check_keys(C, rule, "a rule", keys);
    Value exprs = member(rule, "exprs"), comment = member(rule, "comment");
    if (exprs.type != VAL_LIST) fail(C, ERR_TYPE, "a rule's exprs must be a list");
    Fw *F = C->F;
    GROW(C, F->rules, F->nrules, F->crules);
    int r = F->nrules;
    memset(&F->rules[r], 0, sizeof(Rule));
    F->rules[r].first = F->nstmts;
    F->rules[r].chain = C->chain;
    if (comment.type != VAL_UNDEF && comment.type != VAL_NIL) {
        ObjString *c = text_arg(C, comment, "comment");
        F->rules[r].comment = c->chars;
        F->rules[r].comment_len = c->len;
    }
    C->nfproto = C->family == FAM_INET ? 0 : C->family;
    C->l4 = -1;
    C->l4set = C->verdict = false;
    ObjList *l = AS_LIST(exprs);
    for (int i = 0; i < l->count; ++i) {
        C->expr = i + 1;
        compile_expr(C, l->items[i]);
    }
    C->expr = 0;
    F->nrules++;
    F->rules[r].count = F->nstmts - F->rules[r].first;
    merge_ranges(F, &F->rules[r]);
    hide_deps(F, &F->rules[r], C->family);
}

static int hook_by_name(const char *name) {
    for (int i = 0; i < 5; ++i)
        if (strcmp(hook_names[i], name) == 0) return i;
    return -1;
}

static int default_priority(int type, int hook) {
    if (type == 1) return hook == 0 || hook == 3 ? -100 : 100;
    if (type == 2) return -150;
    return 0;
}

// A chain dict's name, hook, type, priority and policy into ch
static void chain_head(Ctx *C, Value d, Chain *ch) {
    static const char *const keys[] = {"chain", "rules", "hook", "type", "priority", "policy", NULL};
    if (d.type != VAL_DICT || !has(d, "chain"))
        fail(C, ERR_TYPE, "expected a chain (from fw.chain()), not %s", value_type_to_string(d.type));
    check_keys(C, d, "a chain", keys);
    ObjString *name = name_arg(C, member(d, "chain"), "chain");
    memset(ch, 0, sizeof(*ch));
    ch->name = name->chars;
    ch->name_len = name->len;
    ch->hook = ch->policy = -1;
    Value hook = member(d, "hook"), type = member(d, "type"), prio = member(d, "priority"), policy = member(d, "policy");
    Value rules = member(d, "rules");
    if (rules.type != VAL_UNDEF && rules.type != VAL_NIL && rules.type != VAL_LIST)
        fail(C, ERR_TYPE, "chain %s: rules must be a list", name->chars);
    if (hook.type == VAL_UNDEF || hook.type == VAL_NIL) {
        if (has(d, "type") || has(d, "priority") || has(d, "policy"))
            fail(C, ERR_VALUE, "chain %s: type, priority and policy need a hook", name->chars);
        return;
    }
    if (hook.type != VAL_STRING || (ch->hook = hook_by_name(AS_STRING(hook)->chars)) < 0)
        fail(C, ERR_VALUE, "chain %s: hook must be prerouting, input, forward, output or postrouting", name->chars);
    ch->type = 0;
    if (type.type != VAL_UNDEF && type.type != VAL_NIL) {
        ch->type = -1;
        for (int i = 0; i < 3; ++i)
            if (type.type == VAL_STRING && strcmp(AS_STRING(type)->chars, chain_types[i]) == 0) ch->type = i;
        if (ch->type < 0) fail(C, ERR_VALUE, "chain %s: type must be filter, nat or route", name->chars);
    }
    if (ch->type == 1 && ch->hook == 2) fail(C, ERR_VALUE, "chain %s: a nat chain can't use the forward hook", name->chars);
    if (ch->type == 2 && ch->hook != 3) fail(C, ERR_VALUE, "chain %s: a route chain needs the output hook", name->chars);
    ch->priority = default_priority(ch->type, ch->hook);
    if (prio.type == VAL_INT) {
        if (prio.as.i < -2147483647 || prio.as.i > 2147483647) fail(C, ERR_VALUE, "chain %s: priority out of range", name->chars);
        ch->priority = (int)prio.as.i;
    } else if (prio.type == VAL_STRING) {
        int i = 0;
        while (i < 6 && strcmp(prios[i].name, AS_STRING(prio)->chars) != 0) i++;
        if (i == 6 || !(prios[i].hooks & (1u << ch->hook)))
            fail(C, ERR_VALUE, "chain %s: unknown priority \"%.40s\" for the %s hook", name->chars,
                 AS_STRING(prio)->chars, hook_names[ch->hook]);
        ch->priority = prios[i].value;
    } else if (prio.type != VAL_UNDEF && prio.type != VAL_NIL) {
        fail(C, ERR_TYPE, "chain %s: priority must be a number or a name such as \"filter\"", name->chars);
    }
    if (policy.type == VAL_STRING && strcmp(AS_STRING(policy)->chars, "accept") == 0) ch->policy = V_ACCEPT;
    else if (policy.type == VAL_STRING && strcmp(AS_STRING(policy)->chars, "drop") == 0) ch->policy = V_DROP;
    else if (policy.type != VAL_UNDEF && policy.type != VAL_NIL)
        fail(C, ERR_VALUE, "chain %s: policy must be \"accept\" or \"drop\"", name->chars);
}

static void compile_chain_rules(Ctx *C, int ci, Value d) {
    Fw *F = C->F;
    C->chain = ci;
    C->chain_name = F->chains[ci].name;
    C->chain_len = F->chains[ci].name_len;
    F->chains[ci].first = F->nrules;
    Value rules = member(d, "rules");
    if (rules.type == VAL_LIST) {
        ObjList *l = AS_LIST(rules);
        for (int i = 0; i < l->count; ++i) {
            C->rule = i + 1;
            compile_rule(C, l->items[i]);
        }
    }
    F->chains[ci].count = F->nrules - F->chains[ci].first;
    C->rule = 0;
    C->chain = -1;
    C->chain_name = NULL;
}

static int family_by_name(const char *name) {
    if (strcmp(name, "inet") == 0) return FAM_INET;
    if (strcmp(name, "ip") == 0) return FAM_IP;
    if (strcmp(name, "ip6") == 0) return FAM_IP6;
    return -1;
}

static void compile_table(Ctx *C, Value d) {
    static const char *const keys[] = {"table", "family", "chains", "sets", NULL};
    if (d.type != VAL_DICT || !has(d, "table"))
        fail(C, ERR_TYPE, "expected a table (from fw.table()), not %s", value_type_to_string(d.type));
    check_keys(C, d, "a table", keys);
    Fw *F = C->F;
    ObjString *name = name_arg(C, member(d, "table"), "table");
    Value fam = member(d, "family"), chains = member(d, "chains"), sets = member(d, "sets");
    int family = fam.type == VAL_STRING ? family_by_name(AS_STRING(fam)->chars) : -1;
    if (family < 0) fail(C, ERR_VALUE, "table %s: family must be inet, ip or ip6", name->chars);
    for (int i = 0; i < F->ntables; ++i)
        if (F->tables[i].family == family && F->tables[i].name_len == name->len &&
            memcmp(F->tables[i].name, name->chars, name->len) == 0)
            fail(C, ERR_VALUE, "table %s %s is given twice", family_name(family), name->chars);
    if ((chains.type != VAL_LIST && chains.type != VAL_UNDEF) || (sets.type != VAL_LIST && sets.type != VAL_UNDEF))
        fail(C, ERR_TYPE, "table %s: chains and sets must be lists", name->chars);
    GROW(C, F->tables, F->ntables, F->ctables);
    int ti = F->ntables++;
    Table *t = &F->tables[ti];
    memset(t, 0, sizeof(*t));
    t->family = family;
    t->name = name->chars;
    t->name_len = name->len;
    t->comment = MARK_TEXT;
    t->comment_len = strlen(MARK_TEXT);
    t->live = t->twin = -1;
    t->first_set = F->nsets;
    t->first_chain = F->nchains;
    C->table = ti;
    C->family = family;
    if (sets.type == VAL_LIST)
        for (int i = 0; i < AS_LIST(sets)->count; ++i) {
            Value s = AS_LIST(sets)->items[i];
            if (s.type != VAL_DICT || !has(s, "set")) fail(C, ERR_TYPE, "expected a set (from fw.set())");
            named_set(C, s);
        }
    int nchains = chains.type == VAL_LIST ? AS_LIST(chains)->count : 0;
    for (int i = 0; i < nchains; ++i) {
        Chain ch;
        chain_head(C, AS_LIST(chains)->items[i], &ch);
        ch.table = ti;
        for (int j = F->tables[ti].first_chain; j < F->nchains; ++j)
            if (F->chains[j].name_len == ch.name_len && memcmp(F->chains[j].name, ch.name, ch.name_len) == 0)
                fail(C, ERR_VALUE, "two chains are named %.*s", (int)ch.name_len, ch.name);
        GROW(C, F->chains, F->nchains, F->cchains);
        F->chains[F->nchains++] = ch;
    }
    F->tables[ti].nchains = nchains;
    int first_stmt = F->nstmts;
    for (int i = 0; i < nchains; ++i) compile_chain_rules(C, F->tables[ti].first_chain + i, AS_LIST(chains)->items[i]);
    // jumps go to regular chains of this table
    for (int s = first_stmt; s < F->nstmts; ++s) {
        const Stmt *st = &F->stmts[s];
        if (st->kind != S_VERDICT || (st->num != V_JUMP && st->num != V_GOTO)) continue;
        int found = -1;
        for (int j = F->tables[ti].first_chain; j < F->nchains; ++j)
            if (F->chains[j].name_len == st->text_len && memcmp(F->chains[j].name, st->text, st->text_len) == 0)
                found = j;
        if (found < 0) fail(C, ERR_VALUE, "%s to %.*s: no such chain", st->num == V_JUMP ? "jump" : "goto",
                            (int)st->text_len, st->text);
        if (F->chains[found].hook >= 0)
            fail(C, ERR_VALUE, "can't %s to %.*s, a base chain (one with a hook)", st->num == V_JUMP ? "jump" : "goto",
                 (int)st->text_len, st->text);
    }
    F->tables[ti].nsets = F->nsets - F->tables[ti].first_set;
    C->table = -1;
    C->family = FAM_INET;
}

// A table dict or a list of them
static void compile_tables(Ctx *C, Value v) {
    if (v.type == VAL_DICT) {
        compile_table(C, v);
        return;
    }
    if (v.type != VAL_LIST) fail(C, ERR_TYPE, "expected a table or a list of tables, not %s", value_type_to_string(v.type));
    for (int i = 0; i < AS_LIST(v)->count; ++i) compile_table(C, AS_LIST(v)->items[i]);
}

// ---- rendering (nft's text form, as `nft list ruleset` prints it) ----

static void out(SabfState *S, const char *s) {
    scratch_append(S, s, strlen(s));
}

static void outf(SabfState *S, const char *fmt, ...) SABF_PRINTF(2, 3);
static void outf(SabfState *S, const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) scratch_append(S, buf, (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1);
}

static void out_addr(SabfState *S, int type, const uint8_t *p) {
    ObjAddr a;
    memset(&a, 0, sizeof(a));
    char text[46];
    if (type == T_IP4) {
        a.version = 4;
        a.prefix = 32;
        a.lo = get_int(p, 4, false);
    } else {
        a.version = 6;
        a.prefix = 128;
        a.hi = get_int(p, 8, false);
        a.lo = get_int(p + 8, 8, false);
    }
    addr_text(&a, text);
    out(S, text);
}

static void out_value(SabfState *S, int type, int len, const uint8_t *p) {
    const DataType *t = &types[type];
    if (type == T_IFNAME) {
        outf(S, "\"%.16s\"", (const char *)p);
    } else if (type == T_IP4 || type == T_IP6) {
        out_addr(S, type, p);
    } else if (type == T_MARK) {
        outf(S, "0x%08llx", (unsigned long long)get_int(p, 4, true));
    } else {
        uint64_t v = get_int(p, len, t->host);
        const char *name = t->bitmask ? NULL : sym_name(t->syms, (uint32_t)v);
        if (name) out(S, name);
        else outf(S, "%llu", (unsigned long long)v);
    }
}

// Flags as nft prints them: names joined by sep (unknown bits as a number)
static void out_bits(SabfState *S, int type, int len, const uint8_t *p, const char *sep) {
    const DataType *t = &types[type];
    uint64_t v = get_int(p, len, t->host);
    bool first = true;
    for (const Sym *s = t->syms; s && s->name && v; ++s)
        if (s->value && (v & s->value) == s->value) {
            outf(S, "%s%s", first ? "" : sep, s->name);
            v &= ~(uint64_t)s->value;
            first = false;
        }
    if (v || first) outf(S, "%s0x%llx", first ? "" : sep, (unsigned long long)v);
}

// The prefix length if a..b is exactly a network, else -1
static int range_prefix(const uint8_t *a, const uint8_t *b, int len) {
    int prefix = 0;
    while (prefix < len * 8 && ((a[prefix / 8] ^ b[prefix / 8]) & (0x80 >> (prefix % 8))) == 0) prefix++;
    uint8_t want[16];
    host_bits(a, want, len, prefix);
    for (int i = 0; i < len; ++i) {
        uint8_t mask = (uint8_t)(want[i] ^ a[i]);  // the host bits
        if ((a[i] & mask) || memcmp(want, b, (size_t)len) != 0) return -1;
    }
    return prefix;
}

static void out_elem(SabfState *S, int type, int len, const Elem *e) {
    out_value(S, type, len, e->a);
    if (memcmp(e->a, e->b, 16) == 0) return;
    int prefix = (type == T_IP4 || type == T_IP6) ? range_prefix(e->a, e->b, len) : -1;
    if (prefix >= 0) {
        outf(S, "/%d", prefix);
        return;
    }
    out(S, "-");
    out_value(S, type, len, e->b);
}

static void out_elems(SabfState *S, const Fw *F, const FwSet *s) {
    out(S, "{ ");
    for (int i = 0; i < s->count; ++i) {
        if (i) out(S, ", ");
        out_elem(S, s->type, s->len, &F->elems[s->first + i]);
    }
    out(S, " }");
}

static const char *const op_text[] = {"", "!= ", "< ", "<= ", "> ", ">= "};

static void out_match(SabfState *S, const Fw *F, const Stmt *st) {
    const Field *f = &fields[st->field];
    int len = f->len;
    outf(S, "%s ", f->name);
    switch (st->form) {
    case F_VALUE: out(S, op_text[st->op]); out_value(S, f->type, len, st->a); break;
    case F_PREFIX: out(S, op_text[st->op]); out_value(S, f->type, len, st->a); outf(S, "/%d", st->prefix); break;
    case F_RANGE:
        out(S, op_text[st->op]);
        out_value(S, f->type, len, st->a);
        out(S, "-");
        out_value(S, f->type, len, st->b);
        break;
    case F_WILD: out(S, op_text[st->op]); outf(S, "\"%.*s*\"", st->len, (const char *)st->a); break;
    case F_SET:
        out(S, op_text[st->op]);
        if (F->sets[st->set].name) outf(S, "@%.*s", (int)F->sets[st->set].name_len, F->sets[st->set].name);
        else out_elems(S, F, &F->sets[st->set]);
        break;
    case F_ANY: out(S, op_text[st->op]); out_bits(S, f->type, len, st->a, ","); break;
    case F_MASK: {
        uint64_t m = get_int(st->b, len, types[f->type].host);
        bool several = types[f->type].bitmask && (m & (m - 1));
        out(S, "& ");
        if (several) out(S, "(");
        if (types[f->type].bitmask) out_bits(S, f->type, len, st->b, " | ");
        else out_value(S, f->type, len, st->b);
        if (several) out(S, ")");
        out(S, st->op == CMP_EQ ? " == " : " != ");
        if (types[f->type].bitmask) out_bits(S, f->type, len, st->a, " | ");
        else out_value(S, f->type, len, st->a);
        break;
    }
    }
}

static void out_stmt(SabfState *S, const Fw *F, const Stmt *st, int family) {
    switch (st->kind) {
    case S_MATCH: out_match(S, F, st); break;
    case S_VERDICT:
        switch (st->num) {
        case V_ACCEPT: out(S, "accept"); break;
        case V_DROP: out(S, "drop"); break;
        case V_CONTINUE: out(S, "continue"); break;
        case V_RETURN: out(S, "return"); break;
        default: outf(S, "%s %.*s", st->num == V_JUMP ? "jump" : "goto", (int)st->text_len, st->text); break;
        }
        break;
    case S_COUNTER: out(S, "counter"); break;
    case S_NOTRACK: out(S, "notrack"); break;
    case S_MASQ: out(S, "masquerade"); break;
    case S_LOG:
        if (st->text) outf(S, "log prefix \"%.*s\"", (int)st->text_len, st->text);
        else out(S, "log");
        if (st->num != 4) outf(S, " level %s", log_levels[st->num]);
        if (st->num2 >= 0) outf(S, " group %d", (int)st->num2);
        break;
    case S_REJECT: {
        const Sym *codes = reject_codes(family, st->num);
        const char *name = sym_name(codes, (uint32_t)st->num2);
        if (st->num == 1) out(S, "reject with tcp reset");
        else if (name && strcmp(name, "port-unreachable") == 0 && (st->num == 2) == (family == FAM_INET)) out(S, "reject");
        else if (name) outf(S, "reject with %s %s", st->num == 2 ? "icmpx" : family == FAM_IP6 ? "icmpv6" : "icmp", name);
        else outf(S, "reject with %s %d", st->num == 2 ? "icmpx" : family == FAM_IP6 ? "icmpv6" : "icmp", st->num2);
        break;
    }
    case S_NAT: {
        bool v4 = st->num2 == FAM_IP;
        outf(S, "%s ", st->num == 0 ? "snat" : "dnat");
        if (family == FAM_INET) out(S, v4 ? "ip " : "ip6 ");
        out(S, "to ");
        if (!v4 && st->prefix > 0) out(S, "[");
        out_value(S, v4 ? T_IP4 : T_IP6, v4 ? 4 : 16, st->a);
        if (!v4 && st->prefix > 0) out(S, "]");
        if (st->prefix > 0) outf(S, ":%llu", (unsigned long long)get_int(st->b, 2, false));
        break;
    }
    case S_SET:
        outf(S, "%s set ", fields[st->field].name);
        out_value(S, T_MARK, 4, st->a);
        break;
    case S_UNKNOWN: outf(S, "[%.*s: not supported by fw]", (int)st->text_len, st->text); break;
    }
}

static void out_rule(SabfState *S, const Fw *F, const Rule *r, int family) {
    bool first = true;
    for (int i = r->first; i < r->first + r->count; ++i) {
        if (F->stmts[i].implicit) continue;
        if (!first) out(S, " ");
        out_stmt(S, F, &F->stmts[i], family);
        first = false;
    }
    if (r->comment) outf(S, "%scomment \"%.*s\"", first ? "" : " ", (int)r->comment_len, r->comment);
}

static void out_priority(SabfState *S, const Chain *ch) {
    int best = -1, dist = 11;
    for (int i = 0; i < 6; ++i) {
        int d = ch->priority - prios[i].value;
        if ((prios[i].hooks & (1u << ch->hook)) && abs(d) < dist) {
            best = i;
            dist = abs(d);
        }
    }
    if (best < 0) {
        outf(S, "%d", ch->priority);
        return;
    }
    int d = ch->priority - prios[best].value;
    out(S, prios[best].name);
    if (d) outf(S, " %c %d", d < 0 ? '-' : '+', abs(d));
}

// Milliseconds as nft prints them: 1h, 1d2h, 59m59s989ms
static void out_duration(SabfState *S, uint64_t ms) {
    static const struct { uint64_t ms; const char *unit; } units[] = {
        {86400000, "d"}, {3600000, "h"}, {60000, "m"}, {1000, "s"}, {1, "ms"}};
    for (size_t i = 0; i < sizeof(units) / sizeof(units[0]); ++i)
        if (ms >= units[i].ms) {
            outf(S, "%llu%s", (unsigned long long)(ms / units[i].ms), units[i].unit);
            ms %= units[i].ms;
        }
}

static void render_table(SabfState *S, const Fw *F, const Table *t) {
    outf(S, "table %s %.*s {\n", family_name(t->family), (int)t->name_len, t->name);
    if (t->comment) outf(S, "\tcomment \"%.*s\"\n", (int)t->comment_len, t->comment);
    bool block = false;
    for (int i = t->first_set; i < t->first_set + t->nsets; ++i) {
        const FwSet *s = &F->sets[i];
        if (!s->name) continue;
        if (block) out(S, "\n");
        block = true;
        outf(S, "\tset %.*s {\n\t\ttype %s\n", (int)s->name_len, s->name, s->type < 0 ? "(not supported by fw)" : types[s->type].name);
        if (s->interval) out(S, s->timeout ? "\t\tflags interval,timeout\n" : "\t\tflags interval\n");
        if (s->timeout) {  // its elements come and go by themselves (fw.ban), so they're left out
            out(S, "\t\ttimeout ");
            out_duration(S, s->timeout);
            out(S, "\n");
        } else if (s->count) {
            out(S, "\t\telements = ");
            out_elems(S, F, s);
            out(S, "\n");
        }
        out(S, "\t}\n");
    }
    for (int c = t->first_chain; c < t->first_chain + t->nchains; ++c) {
        const Chain *ch = &F->chains[c];
        if (block) out(S, "\n");
        block = true;
        outf(S, "\tchain %.*s {\n", (int)ch->name_len, ch->name);
        if (ch->hook >= 0) {
            outf(S, "\t\ttype %s hook %s priority ", chain_types[ch->type], hook_names[ch->hook]);
            out_priority(S, ch);
            outf(S, "; policy %s;\n", ch->policy == V_DROP ? "drop" : "accept");
        }
        for (int r = ch->first; r < ch->first + ch->count; ++r) {
            out(S, "\t\t");
            out_rule(S, F, &F->rules[r], t->family);
            out(S, "\n");
        }
        out(S, "\t}\n");
    }
    out(S, "}\n");
}

// ---- the netlink batch ----

static void need(Ctx *C, size_t n) {
    Fw *F = C->F;
    if (F->len + n <= F->cap) return;
    if (F->len + n > ((size_t)1 << 30)) fail(C, ERR_VALUE, "the ruleset is too large for one transaction");
    size_t cap = F->cap ? F->cap : 65536;
    while (cap < F->len + n) cap *= 2;
    char *p = realloc(F->buf, cap);
    if (!p) out_of_memory(C);
    F->buf = p;
    F->cap = cap;
}

static void put_u16(char *p, uint16_t v) { memcpy(p, &v, 2); }
static void put_u32(char *p, uint32_t v) { memcpy(p, &v, 4); }

// Starts a message; returns its offset (for msg_end)
static size_t msg_begin(Ctx *C, int type, int flags, int family, int what, int index) {
    Fw *F = C->F;
    need(C, NL_HDR + NFGEN_HDR);
    size_t off = F->len;
    F->last_msg = off;
    char *p = F->buf + off;
    memset(p, 0, NL_HDR + NFGEN_HDR);
    bool batch = what == M_BATCH;  // batch markers are not nf_tables messages (BATCH_BEGIN is GETGEN's number)
    put_u16(p + 4, (uint16_t)(batch ? type : (SUBSYS_NFTABLES << 8) | type));
    put_u16(p + 6, (uint16_t)(NL_REQUEST | flags));
    put_u32(p + 8, ++F->seq);
    p[NL_HDR] = (char)family;
    if (batch) put_u16(p + NL_HDR + 2, htons(SUBSYS_NFTABLES));
    F->len += NL_HDR + NFGEN_HDR;
    GROW(C, F->msgs, F->nmsgs, F->cmsgs);
    F->msgs[F->nmsgs].what = (uint8_t)what;
    F->msgs[F->nmsgs].index = index;
    F->nmsgs++;
    return off;
}

static void msg_end(Ctx *C, size_t off) {
    put_u32(C->F->buf + off, (uint32_t)(C->F->len - off));
}

static void attr(Ctx *C, int type, const void *data, size_t len, bool nul) {
    size_t total = 4 + len + (nul ? 1 : 0);
    if (total > 0xffff) fail(C, ERR_VALUE, "an attribute is too large for netlink");
    size_t padded = (total + 3) & ~(size_t)3;
    need(C, padded);
    char *p = C->F->buf + C->F->len;
    memset(p, 0, padded);
    put_u16(p, (uint16_t)total);
    put_u16(p + 2, (uint16_t)type);
    if (len) memcpy(p + 4, data, len);
    C->F->len += padded;
}

static void attr_str(Ctx *C, int type, const char *s, size_t len) { attr(C, type, s, len, true); }

static void attr_u32(Ctx *C, int type, uint32_t v) {
    uint32_t be = htonl(v);
    attr(C, type, &be, 4, false);
}

static size_t nest(Ctx *C, int type) {
    size_t off = C->F->len;
    attr(C, type | NL_NESTED, NULL, 0, false);
    return off;
}

static void nest_end(Ctx *C, size_t off) {
    size_t n = C->F->len - off;
    if (n > 0xffff) fail(C, ERR_VALUE, "a rule or set is too large for netlink");
    put_u16(C->F->buf + off, (uint16_t)n);
}

static void data_value(Ctx *C, int type, const uint8_t *p, size_t len) {
    size_t d = nest(C, type);
    attr(C, DATA_VALUE, p, len, false);
    nest_end(C, d);
}

// One expression: {name, data}. Returns the data nest (0 for none) for expr_end.
static size_t expr_begin(Ctx *C, const char *name, size_t *elem) {
    *elem = nest(C, LIST_ELEM);
    attr_str(C, EXPR_NAME, name, strlen(name));
    return nest(C, EXPR_DATA);
}

static void expr_end(Ctx *C, size_t data, size_t elem) {
    nest_end(C, data);
    nest_end(C, elem);
}

static void e_load(Ctx *C, const Field *f, int len) {
    size_t elem, d = expr_begin(C, f->kind == K_META ? "meta" : f->kind == K_CT ? "ct" : "payload", &elem);
    attr_u32(C, 1, 1);  // DREG: register 1
    if (f->kind == K_PAYLOAD) {
        attr_u32(C, 2, f->code);
        attr_u32(C, 3, f->offset);
        attr_u32(C, 4, (uint32_t)len);
    } else {
        attr_u32(C, 2, f->code);
    }
    expr_end(C, d, elem);
}

static void e_cmp(Ctx *C, int op, const uint8_t *p, int len) {
    size_t elem, d = expr_begin(C, "cmp", &elem);
    attr_u32(C, 1, 1);
    attr_u32(C, 2, (uint32_t)op);
    data_value(C, 3, p, (size_t)len);
    expr_end(C, d, elem);
}

static void e_bitwise(Ctx *C, const uint8_t *mask, int len) {
    static const uint8_t zero[16];
    size_t elem, d = expr_begin(C, "bitwise", &elem);
    attr_u32(C, 1, 1);
    attr_u32(C, 2, 1);
    attr_u32(C, 3, (uint32_t)len);
    data_value(C, 4, mask, (size_t)len);
    data_value(C, 5, zero, (size_t)len);
    expr_end(C, d, elem);
}

static void encode_match(Ctx *C, const Stmt *st) {
    static const uint8_t zero[16];
    const Field *f = &fields[st->field];
    const DataType *t = &types[f->type];
    int len = f->len;
    if (st->form == F_PREFIX && st->prefix % 8 == 0 && st->prefix > 0 && f->kind == K_PAYLOAD) {
        e_load(C, f, st->prefix / 8);  // a whole-byte prefix: load and compare only those bytes, as nft does
        e_cmp(C, st->op, st->a, st->prefix / 8);
        return;
    }
    e_load(C, f, len);
    size_t elem, d;
    switch (st->form) {
    case F_VALUE:
        if (t->host && len > 1 && st->op > CMP_NE) {
            d = expr_begin(C, "byteorder", &elem);
            attr_u32(C, 1, 1);
            attr_u32(C, 2, 1);
            attr_u32(C, 3, 1);  // hton
            attr_u32(C, 4, (uint32_t)len);
            attr_u32(C, 5, (uint32_t)len);
            expr_end(C, d, elem);
            uint8_t be[16];
            put_int(be, len, false, get_int(st->a, len, true));
            e_cmp(C, st->op, be, len);
        } else {
            e_cmp(C, st->op, st->a, len);
        }
        break;
    case F_WILD: e_cmp(C, st->op, st->a, st->len); break;
    case F_PREFIX: {
        uint8_t mask[16], ones[16];
        memset(ones, 0, sizeof(ones));
        host_bits(ones, mask, len, st->prefix);
        for (int i = 0; i < len; ++i) mask[i] = (uint8_t)~mask[i];
        e_bitwise(C, mask, len);
        e_cmp(C, st->op, st->a, len);
        break;
    }
    case F_RANGE:
        d = expr_begin(C, "range", &elem);
        attr_u32(C, 1, 1);
        attr_u32(C, 2, st->op == CMP_EQ ? 0 : 1);
        data_value(C, 3, st->a, (size_t)len);
        data_value(C, 4, st->b, (size_t)len);
        expr_end(C, d, elem);
        break;
    case F_SET: {
        const FwSet *s = &C->F->sets[st->set];
        d = expr_begin(C, "lookup", &elem);
        if (s->name) attr_str(C, 1, s->name, s->name_len);
        else attr_str(C, 1, "__set%d", 7);
        attr_u32(C, 2, 1);
        attr_u32(C, 4, (uint32_t)st->set + 1);
        if (st->op == CMP_NE) attr_u32(C, 5, 1);
        expr_end(C, d, elem);
        break;
    }
    case F_ANY:
        e_bitwise(C, st->a, len);
        e_cmp(C, st->op == CMP_EQ ? CMP_NE : CMP_EQ, zero, len);
        break;
    case F_MASK:
        e_bitwise(C, st->b, len);
        e_cmp(C, st->op, st->a, len);
        break;
    }
}

static void e_immediate(Ctx *C, int reg, const uint8_t *p, int len) {
    size_t elem, d = expr_begin(C, "immediate", &elem);
    attr_u32(C, 1, (uint32_t)reg);
    data_value(C, 2, p, (size_t)len);
    expr_end(C, d, elem);
}

static void encode_stmt(Ctx *C, const Stmt *st) {
    size_t elem, d;
    switch (st->kind) {
    case S_MATCH: encode_match(C, st); break;
    case S_VERDICT: {
        d = expr_begin(C, "immediate", &elem);
        attr_u32(C, 1, 0);
        size_t data = nest(C, 2);
        size_t v = nest(C, DATA_VERDICT);
        attr_u32(C, VERDICT_CODE, (uint32_t)st->num);
        if (st->text) attr_str(C, VERDICT_CHAIN, st->text, st->text_len);
        nest_end(C, v);
        nest_end(C, data);
        expr_end(C, d, elem);
        break;
    }
    case S_COUNTER: d = expr_begin(C, "counter", &elem); expr_end(C, d, elem); break;
    case S_NOTRACK: d = expr_begin(C, "notrack", &elem); expr_end(C, d, elem); break;
    case S_MASQ: d = expr_begin(C, "masq", &elem); expr_end(C, d, elem); break;
    case S_LOG:
        d = expr_begin(C, "log", &elem);
        if (st->num2 >= 0) {
            uint8_t g[2] = {(uint8_t)(st->num2 >> 8), (uint8_t)st->num2};
            attr(C, 1, g, 2, false);
        }
        if (st->text) attr_str(C, 2, st->text, st->text_len);
        if (st->num != 4) attr_u32(C, 5, (uint32_t)st->num);
        expr_end(C, d, elem);
        break;
    case S_REJECT: {
        d = expr_begin(C, "reject", &elem);
        attr_u32(C, 1, (uint32_t)st->num);
        uint8_t code = (uint8_t)st->num2;
        attr(C, 2, &code, 1, false);
        expr_end(C, d, elem);
        break;
    }
    case S_NAT:
        e_immediate(C, 1, st->a, st->len);
        if (st->prefix > 0) e_immediate(C, 2, st->b, 2);
        d = expr_begin(C, "nat", &elem);
        attr_u32(C, 1, (uint32_t)st->num);
        attr_u32(C, 2, (uint32_t)st->num2);
        attr_u32(C, 3, 1);
        if (st->prefix > 0) {
            attr_u32(C, 5, 2);
            attr_u32(C, 7, 2);  // NF_NAT_RANGE_PROTO_SPECIFIED
        }
        expr_end(C, d, elem);
        break;
    case S_SET:
        e_immediate(C, 1, st->a, 4);
        d = expr_begin(C, fields[st->field].kind == K_META ? "meta" : "ct", &elem);
        attr_u32(C, 2, fields[st->field].code);
        attr_u32(C, fields[st->field].kind == K_META ? 3 : 4, 1);  // SREG
        expr_end(C, d, elem);
        break;
    }
}

// The comment TLV nft stores in table and rule userdata (type 0, NUL-terminated)
static void attr_comment(Ctx *C, int type, const char *text, size_t len) {
    char buf[TEXT_MAX + 3];
    buf[0] = 0;
    buf[1] = (char)(len + 1);
    memcpy(buf + 2, text, len);
    buf[2 + len] = 0;
    attr(C, type, buf, len + 3, false);
}

typedef struct {
    size_t msg, list;  // the open NEWSETELEM message and its element list (msg 0: none)
    int    count, set;
    int    type, flags;  // of the messages, if not MSG_NEWSETELEM / NL_CREATE (flags -1: none)
    bool   began;        // an element was added (the first decides the end key 0)
} ElemMsg;

static void attr_u64(Ctx *C, int type, uint64_t v) {
    uint8_t b[8];
    for (int i = 7; i >= 0; --i, v >>= 8) b[i] = (uint8_t)v;
    attr(C, type, b, 8, false);
}

// Adds a key to the open element message (starting one when needed): an interval's end, or a key with
// its timeout and time left in milliseconds (0: the set's own)
static void add_key(Ctx *C, ElemMsg *em, const uint8_t *key, bool end, uint64_t timeout, uint64_t expires) {
    const FwSet *s = &C->F->sets[em->set];
    const Table *t = &C->F->tables[s->table];
    if (em->msg && em->count >= ELEMS_PER_MSG) {
        nest_end(C, em->list);
        msg_end(C, em->msg);
        em->msg = 0;
    }
    if (!em->msg) {
        em->msg = msg_begin(C, em->type ? em->type : MSG_NEWSETELEM, em->flags < 0 ? 0 : em->flags ? em->flags : NL_CREATE,
                            t->family, M_SET, em->set);
        attr_str(C, ELEMS_TABLE, t->name, t->name_len);
        if (s->name) attr_str(C, ELEMS_SET, s->name, s->name_len);
        else attr_str(C, ELEMS_SET, "__set%d", 7);
        attr_u32(C, ELEMS_SET_ID, (uint32_t)em->set + 1);
        em->list = nest(C, ELEMS_LIST);
        em->count = 0;
    }
    size_t el = nest(C, LIST_ELEM);
    data_value(C, ELEM_KEY, key, (size_t)s->len);
    if (end) attr_u32(C, ELEM_FLAGS, ELEM_F_END);
    if (timeout) attr_u64(C, ELEM_TIMEOUT, timeout);
    if (expires) attr_u64(C, ELEM_EXPIRATION, expires);
    nest_end(C, el);
    em->count++;
}

// One element: a key, or in an interval set a start key and the end key after it (b + 1), after a
// first end key 0 when it doesn't start at zero (as nft sends them; adding it again changes nothing)
static void add_elem(Ctx *C, ElemMsg *em, const Elem *e, uint64_t timeout, uint64_t expires) {
    static const uint8_t zero[16];
    const FwSet *s = &C->F->sets[em->set];
    bool interval = s->interval;
    int len = s->len;
    if (interval && !em->began && memcmp(e->a, zero, 16) != 0)
        add_key(C, em, zero, true, 0, 0);
    em->began = true;
    uint8_t key[16];
    memcpy(key, e->b, 16);
    add_key(C, em, e->a, false, timeout, expires);
    if (interval && increment(key, len)) add_key(C, em, key, true, 0, 0);
}

static void encode_set(Ctx *C, int si) {
    const Fw *F = C->F;
    const FwSet *s = &F->sets[si];
    const Table *t = &F->tables[s->table];
    size_t m = msg_begin(C, MSG_NEWSET, NL_CREATE | NL_EXCL, t->family, M_SET, si);
    attr_str(C, SET_TABLE, t->name, t->name_len);
    if (s->name) attr_str(C, SET_NAME, s->name, s->name_len);
    else attr_str(C, SET_NAME, "__set%d", 7);
    attr_u32(C, SET_FLAGS, (s->name ? 0 : SET_F_ANON | SET_F_CONST) | (s->interval ? SET_F_INTERVAL : 0) |
                               (s->timeout ? SET_F_TIMEOUT : 0));
    attr_u32(C, SET_KEY_TYPE, types[s->type].id);
    attr_u32(C, SET_KEY_LEN, (uint32_t)s->len);
    attr_u32(C, SET_ID, (uint32_t)si + 1);
    if (s->timeout) attr_u64(C, SET_TIMEOUT, s->timeout);
    if (types[s->type].host) {  // nft's NFTNL_UDATA_SET_KEYBYTEORDER: host byte order
        char ud[6] = {0, 4, 1, 0, 0, 0};
        uint32_t one = 1;
        memcpy(ud + 2, &one, 4);
        attr(C, SET_USERDATA, ud, 6, false);
    }
    msg_end(C, m);
    // elements, in chunks: an interval [a, b] is a start key a and an end key b + 1, after a first
    // end key 0 when the first range doesn't start at zero (as nft sends them)
    ElemMsg em = {.set = si};
    const FwSet *from = s;
    if (s->timeout) {  // fw.apply: the elements the live set of that name has, while they fit
        from = NULL;
        if (t->twin >= 0) {
            const Table *tw = &F->tables[t->twin];
            for (int i = tw->first_set; i < tw->first_set + tw->nsets; ++i) {
                const FwSet *o = &F->sets[i];
                if (o->name && o->timeout && o->type == s->type && o->len == s->len && o->name_len == s->name_len &&
                    memcmp(o->name, s->name, s->name_len) == 0)
                    from = o;
            }
        }
    }
    for (int i = 0; from && i < from->count; ++i) {
        const Elem *e = &C->F->elems[from->first + i];
        if (!C->F->sets[si].interval && memcmp(e->a, e->b, 16) != 0) continue;
        add_elem(C, &em, e, e->timeout, e->expires);
    }
    if (em.msg) {
        nest_end(C, em.list);
        msg_end(C, em.msg);
    }
}

static void encode_table(Ctx *C, int ti) {
    const Table *t = &C->F->tables[ti];
    size_t m;
    if (t->exists) {
        m = msg_begin(C, MSG_DELTABLE, 0, t->family, M_DELTABLE, ti);
        attr_str(C, TABLE_NAME, t->name, t->name_len);
        msg_end(C, m);
    }
    m = msg_begin(C, MSG_NEWTABLE, NL_CREATE | NL_EXCL, t->family, M_TABLE, ti);
    attr_str(C, TABLE_NAME, t->name, t->name_len);
    attr_comment(C, TABLE_USERDATA, MARK_TEXT, strlen(MARK_TEXT));
    msg_end(C, m);
    for (int i = t->first_set; i < t->first_set + t->nsets; ++i) encode_set(C, i);
    for (int c = t->first_chain; c < t->first_chain + t->nchains; ++c) {
        const Chain *ch = &C->F->chains[c];
        m = msg_begin(C, MSG_NEWCHAIN, NL_CREATE | NL_EXCL, t->family, M_CHAIN, c);
        attr_str(C, CHAIN_TABLE, t->name, t->name_len);
        attr_str(C, CHAIN_NAME, ch->name, ch->name_len);
        if (ch->hook >= 0) {
            size_t h = nest(C, CHAIN_HOOK);
            attr_u32(C, HOOK_NUM, (uint32_t)ch->hook);
            attr_u32(C, HOOK_PRIORITY, (uint32_t)ch->priority);
            nest_end(C, h);
            if (ch->policy >= 0) attr_u32(C, CHAIN_POLICY, (uint32_t)ch->policy);
            attr_str(C, CHAIN_TYPE, chain_types[ch->type], strlen(chain_types[ch->type]));
        }
        msg_end(C, m);
    }
    for (int c = t->first_chain; c < t->first_chain + t->nchains; ++c) {
        const Chain *ch = &C->F->chains[c];
        for (int r = ch->first; r < ch->first + ch->count; ++r) {
            const Rule *rule = &C->F->rules[r];
            m = msg_begin(C, MSG_NEWRULE, NL_CREATE | NL_APPEND, t->family, M_RULE, r);
            attr_str(C, RULE_TABLE, t->name, t->name_len);
            attr_str(C, RULE_CHAIN, ch->name, ch->name_len);
            size_t list = nest(C, RULE_EXPRESSIONS);
            for (int s = rule->first; s < rule->first + rule->count; ++s) encode_stmt(C, &C->F->stmts[s]);
            nest_end(C, list);
            if (rule->comment) attr_comment(C, RULE_USERDATA, rule->comment, rule->comment_len);
            msg_end(C, m);
        }
    }
}

// ---- talking to the kernel ----

#ifndef ERESTART
#define ERESTART 85
#endif

typedef struct {
    unsigned short family, pad;
    uint32_t       pid, groups;
} NlAddr;  // struct sockaddr_nl

static void kernel_fail(Ctx *C, int err, const char *what, const char *detail) SABF_NORETURN;
static void kernel_fail(Ctx *C, int err, const char *what, const char *detail) {
    ErrorKind kind = err == EPERM || err == EACCES ? ERR_PERMISSION : ERR_OS;
    if (err == EPERM)
        fail(C, kind, "%s: %s (changing the firewall needs root, or CAP_NET_ADMIN)", what, strerror(err));
    fail(C, kind, "%s: %s%s%s%s", what, strerror(err), detail && *detail ? " (" : "", detail ? detail : "",
         detail && *detail ? ")" : "");
}

static void nl_open(Ctx *C) {
    Fw *F = C->F;
    if (!F->rbuf && !(F->rbuf = malloc(RBUF))) out_of_memory(C);
    close_socket(F);
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER_);
    F->no_netlink = fd < 0 && (errno == EPROTONOSUPPORT || errno == EAFNOSUPPORT);
    if (fd < 0) kernel_fail(C, errno, "can't open a netlink socket", NULL);
    F->fd = fd;
    int one = 1;
    setsockopt(fd, SOL_NETLINK_, NETLINK_CAP_ACK_, &one, sizeof(one));
    setsockopt(fd, SOL_NETLINK_, NETLINK_EXT_ACK_, &one, sizeof(one));
    struct timeval tv = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

// After a failed read: a dry run can't tell what's there when it may not read the firewall, or when
// this system has no nfnetlink at all, so it says the change would be made.
static bool dry_run_cant_read(SabfState *S) {
    return S->guard.dry_run && (S->err_kind == S->kinds[ERR_PERMISSION] || (S->fw && S->fw->no_netlink));
}

static void nl_send(Ctx *C) {
    Fw *F = C->F;
    if (F->len > 100000) {  // room for a large batch (the force variant works for root in the first namespace)
        int size = (int)F->len + 65536;
        if (setsockopt(F->fd, SOL_SOCKET, SO_SNDBUFFORCE, &size, sizeof(size)) < 0)
            setsockopt(F->fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    }
    NlAddr addr;
    memset(&addr, 0, sizeof(addr));
    addr.family = AF_NETLINK;
    for (;;) {
        ssize_t n = sendto(F->fd, F->buf, F->len, 0, (const struct sockaddr *)(const void *)&addr, sizeof(addr));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EMSGSIZE)
            fail(C, ERR_OS, "the ruleset (%zu bytes) is larger than this system's netlink buffer allows", F->len);
        if (n < 0) kernel_fail(C, errno, "sending to the kernel", NULL);
        return;
    }
}

static size_t nl_recv(Ctx *C) {
    for (;;) {
        ssize_t n = recv(C->F->fd, C->F->rbuf, RBUF, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) fail(C, ERR_OS, "no answer from the kernel");
        if (n < 0) kernel_fail(C, errno, "reading from the kernel", NULL);
        return (size_t)n;
    }
}

static uint32_t get_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static uint16_t get_u16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, 2);
    return v;
}

// The attribute `type` among the attributes in p[0..len), or NULL
static const uint8_t *find_attr(const uint8_t *p, size_t len, int type, size_t *alen) {
    for (size_t off = 0; off + 4 <= len;) {
        uint16_t n = get_u16(p + off), t = get_u16(p + off + 2) & 0x3fff;
        if (n < 4 || off + n > len) return NULL;
        if (t == type) {
            *alen = n - 4u;
            return p + off + 4;
        }
        off += (n + 3u) & ~3u;
    }
    return NULL;
}

// Sends a request (GETGEN, or a dump of one family's tables, or of one table's sets, chains, rules or
// a set's elements) and passes each reply message to fn until the end
static void request(Ctx *C, int type, int flags, int family, const char *table, const char *set,
                    void (*fn)(Ctx *, const uint8_t *, size_t)) {
    Fw *F = C->F;
    F->len = 0;
    F->nmsgs = 0;
    size_t m = msg_begin(C, type, flags, family, M_BEGIN, 0);
    if (table) attr_str(C, 1, table, strlen(table));  // CHAIN_TABLE, RULE_TABLE, SET_TABLE, ELEMS_TABLE
    if (set) attr_str(C, ELEMS_SET, set, strlen(set));
    msg_end(C, m);
    uint32_t seq = F->seq;
    nl_send(C);
    for (;;) {
        size_t n = nl_recv(C);
        for (size_t off = 0; off + NL_HDR <= n;) {
            const uint8_t *p = F->rbuf + off;
            uint32_t len = get_u32(p);
            uint16_t t = get_u16(p + 4);
            if (len < NL_HDR || off + len > n) break;
            off += (len + 3u) & ~3u;
            if (get_u32(p + 8) != seq) continue;
            if (t == NL_DONE) return;
            if (t == NL_ERROR) {
                int err = (int)get_u32(p + NL_HDR);
                if (err) kernel_fail(C, -err, "reading the firewall", NULL);
                return;
            }
            fn(C, p, len);
            if (!(flags & NL_DUMP)) return;
        }
    }
}


static void take_gen(Ctx *C, const uint8_t *p, size_t len) {
    size_t alen;
    const uint8_t *a = find_attr(p + NL_HDR + NFGEN_HDR, len - NL_HDR - NFGEN_HDR, GEN_ID, &alen);
    if (a && alen == 4) C->F->genid = ntohl(get_u32(a));
}

static void take_table(Ctx *C, const uint8_t *p, size_t len) {
    Fw *F = C->F;
    size_t alen, ulen;
    const uint8_t *attrs = p + NL_HDR + NFGEN_HDR;
    size_t n = len - NL_HDR - NFGEN_HDR;
    const uint8_t *name = find_attr(attrs, n, TABLE_NAME, &alen);
    if (!name || alen == 0 || alen > 256) return;
    GROW(C, F->live, F->nlive, F->clive);
    Live *l = &F->live[F->nlive++];
    memset(l, 0, sizeof(*l));
    l->family = p[NL_HDR];
    memcpy(l->name, name, alen);
    l->name[alen] = 0;
    const uint8_t *ud = find_attr(attrs, n, TABLE_USERDATA, &ulen);
    for (size_t off = 0; ud && off + 2 <= ulen;) {  // TLVs: type, length, value
        uint8_t t = ud[off], vlen = ud[off + 1];
        if (off + 2 + vlen > ulen) break;
        if (t == 0 && vlen > 0 && vlen <= TEXT_MAX + 1) {
            memcpy(l->comment, ud + off + 2, vlen);
            l->comment[vlen - 1] = 0;
            l->ours = strcmp(l->comment, MARK_TEXT) == 0;
        }
        off += 2u + vlen;
    }
}

// ---- reading the ruleset back into the IR ----

// Memory that lasts until the next fw call (freed by fw_state)
static void *pool_alloc(Ctx *C, size_t size) {
    Fw *F = C->F;
    size = (size + 7) & ~(size_t)7;
    Block *b = F->pool;
    if (!b || b->used + size > b->cap) {
        size_t cap = size > 8192 ? size : 8192;
        if (!(b = malloc(sizeof(Block) + cap))) out_of_memory(C);
        b->next = F->pool;
        b->used = 0;
        b->cap = cap;
        F->pool = b;
    }
    void *out = b->data + b->used;
    b->used += size;
    return out;
}

static const char *keep_text(Ctx *C, const void *p, size_t len) {
    char *out = pool_alloc(C, len + 1);
    memcpy(out, p, len);
    out[len] = 0;
    return out;
}

typedef struct {
    const uint8_t *p;
    size_t         len, off;
} Attrs;

static Attrs attrs_of(const uint8_t *p, size_t len) {
    Attrs a = {p, len, 0};
    return a;
}

// The next attribute: its type (flags removed), data and length; false at the end
static bool next_attr(Attrs *it, int *type, const uint8_t **data, size_t *dlen) {
    if (it->off + 4 > it->len) return false;
    uint16_t n = get_u16(it->p + it->off);
    if (n < 4 || it->off + n > it->len) return false;
    *type = get_u16(it->p + it->off + 2) & 0x3fff;
    *data = it->p + it->off + 4;
    *dlen = n - 4u;
    it->off += (n + 3u) & ~3u;
    return true;
}

static uint64_t be64(const uint8_t *p, size_t len) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8 && len == 8; ++i) v = v << 8 | p[i];
    return v;
}

static uint32_t be32(const uint8_t *p, size_t len) {
    return len >= 4 ? ntohl(get_u32(p)) : 0;
}

// A NUL-terminated string attribute into the pool
static const char *keep_str(Ctx *C, const uint8_t *p, size_t len, size_t *out_len) {
    size_t n = strnlen((const char *)p, len);
    if (out_len) *out_len = n;
    return keep_text(C, p, n);
}

// The comment in nft userdata TLVs (type 0), or NULL
static const char *ud_comment(Ctx *C, const uint8_t *ud, size_t len, size_t *out_len) {
    for (size_t off = 0; ud && off + 2 <= len;) {
        uint8_t t = ud[off], vlen = ud[off + 1];
        if (off + 2 + vlen > len) break;
        if (t == 0 && vlen) return keep_str(C, ud + off + 2, vlen, out_len);
        off += 2u + vlen;
    }
    return NULL;
}

// The bytes inside a data nest's DATA_VALUE
static const uint8_t *data_of(const uint8_t *p, size_t len, size_t *dlen) {
    return find_attr(p, len, DATA_VALUE, dlen);
}

static int type_by_id(uint32_t id, uint32_t len) {
    for (int i = 0; i < T_COUNT; ++i)
        if (types[i].name && types[i].id == id && (uint32_t)types[i].len == len) return i;
    return -1;
}

// A dump message for a table other than the one being read: some kernels filter chain dumps by family only
static bool other_table(Ctx *C, const uint8_t *p, size_t len) {
    const Table *t = &C->F->tables[C->F->cur];
    size_t n;
    const uint8_t *name = find_attr(p + NL_HDR + NFGEN_HDR, len - NL_HDR - NFGEN_HDR, 1, &n);  // *_TABLE is 1 in all
    return !name || strnlen((const char *)name, n) != t->name_len || memcmp(name, t->name, t->name_len) != 0;
}

static void take_set(Ctx *C, const uint8_t *p, size_t len) {
    Fw *F = C->F;
    if (other_table(C, p, len)) return;
    Attrs it = attrs_of(p + NL_HDR + NFGEN_HDR, len - NL_HDR - NFGEN_HDR);
    int type;
    const uint8_t *d;
    size_t dlen;
    const char *name = NULL;
    size_t name_len = 0;
    uint32_t flags = 0, key_type = 0, key_len = 0;
    uint64_t timeout = 0;
    while (next_attr(&it, &type, &d, &dlen)) {
        if (type == SET_NAME) name = keep_str(C, d, dlen, &name_len);
        else if (type == SET_FLAGS) flags = be32(d, dlen);
        else if (type == SET_KEY_TYPE) key_type = be32(d, dlen);
        else if (type == SET_KEY_LEN) key_len = be32(d, dlen);
        else if (type == SET_TIMEOUT) timeout = be64(d, dlen);
    }
    if (!name) return;
    GROW(C, F->sets, F->nsets, F->csets);
    FwSet *s = &F->sets[F->nsets++];
    memset(s, 0, sizeof(*s));
    s->kname = name;
    if (!(flags & SET_F_ANON)) {
        s->name = name;
        s->name_len = name_len;
    }
    s->table = F->cur;
    s->rule = -1;
    // maps, objects, concatenations, and timeouts set only per element
    s->type = (flags & 0xc8) || key_len > 16 || ((flags & SET_F_TIMEOUT) && !timeout) ? -1 : type_by_id(key_type, key_len);
    s->len = (int)key_len;
    s->interval = (flags & SET_F_INTERVAL) != 0;
    s->timeout = flags & SET_F_TIMEOUT ? timeout : 0;
    s->first = F->nelems;
}

static void take_elems(Ctx *C, const uint8_t *p, size_t len) {
    Fw *F = C->F;
    uint64_t timeout = F->sets[F->cur].timeout;
    size_t llen;
    const uint8_t *list = find_attr(p + NL_HDR + NFGEN_HDR, len - NL_HDR - NFGEN_HDR, ELEMS_LIST, &llen);
    Attrs it = attrs_of(list, list ? llen : 0);
    int type;
    const uint8_t *d;
    size_t dlen;
    while (next_attr(&it, &type, &d, &dlen)) {
        size_t klen, flen;
        const uint8_t *key = find_attr(d, dlen, ELEM_KEY, &klen);
        const uint8_t *fl = find_attr(d, dlen, ELEM_FLAGS, &flen);
        size_t vlen = 0;
        const uint8_t *v = key ? data_of(key, klen, &vlen) : NULL;
        GROW(C, F->elems, F->nelems, F->celems);
        Elem *e = &F->elems[F->nelems++];
        memset(e, 0, sizeof(*e));
        if (v) memcpy(e->a, v, vlen < 16 ? vlen : 16);
        e->b[0] = fl && (be32(fl, flen) & ELEM_F_END) ? 1 : 0;  // sorted out in finish_set
        size_t tlen, xlen;
        const uint8_t *t = find_attr(d, dlen, ELEM_TIMEOUT, &tlen), *x = find_attr(d, dlen, ELEM_EXPIRATION, &xlen);
        if (timeout && !e->b[0]) {
            e->timeout = t ? be64(t, tlen) : timeout;
            e->expires = x ? be64(x, xlen) : 0;
        }
    }
}

static int key_end_cmp(const void *x, const void *y) {
    const Elem *a = x, *b = y;
    int c = memcmp(a->a, b->a, 16);
    return c ? c : (int)b->b[0] - (int)a->b[0];  // an end before a start at the same key
}

static void decrement(uint8_t *p, int len) {
    for (int i = len - 1; i >= 0; --i)
        if (p[i]-- != 0) return;
}

// The keys of set si as the IR keeps them: sorted, intervals as [a, b]
static void finish_set(Fw *F, int si) {
    FwSet *s = &F->sets[si];
    Elem *e = &F->elems[s->first];
    int n = F->nelems - s->first, out = 0;
    if (n == 0) {  // (elems may still be NULL)
        s->count = 0;
        return;
    }
    if (!s->interval) {
        for (int i = 0; i < n; ++i) memcpy(e[i].b, e[i].a, 16);
        qsort(e, (size_t)n, sizeof(Elem), elem_cmp);
        s->count = n;
        return;
    }
    qsort(e, (size_t)n, sizeof(Elem), key_end_cmp);
    int start = -1;
    Elem first;  // the open range's start key (with its timeout)
    memset(&first, 0, sizeof(first));
    for (int i = 0; i < n; ++i) {
        if (e[i].b[0]) {  // an end key closes the open range
            if (start < 0) continue;
            Elem *o = &e[out++];
            *o = first;
            memcpy(o->b, e[i].a, 16);
            decrement(o->b, s->len);
            start = -1;
        } else {
            if (start >= 0) {  // two starts in a row: the first was a single key
                Elem *o = &e[out++];
                *o = first;
                memcpy(o->b, first.a, 16);
            }
            first = e[i];
            start = i;
        }
    }
    if (start >= 0) {  // open to the end of the key space
        Elem *o = &e[out++];
        *o = first;
        memset(o->b, 0, 16);
        memset(o->b, 0xff, (size_t)s->len);
    }
    s->count = out;
    F->nelems = s->first + out;
}

static void take_chain(Ctx *C, const uint8_t *p, size_t len) {
    Fw *F = C->F;
    if (other_table(C, p, len)) return;
    Attrs it = attrs_of(p + NL_HDR + NFGEN_HDR, len - NL_HDR - NFGEN_HDR);
    int type;
    const uint8_t *d;
    size_t dlen;
    GROW(C, F->chains, F->nchains, F->cchains);
    Chain *ch = &F->chains[F->nchains];
    memset(ch, 0, sizeof(*ch));
    ch->table = F->cur;
    ch->hook = ch->policy = -1;
    while (next_attr(&it, &type, &d, &dlen)) {
        if (type == CHAIN_NAME) {
            ch->name = keep_str(C, d, dlen, &ch->name_len);
        } else if (type == CHAIN_HOOK) {
            size_t n;
            const uint8_t *h = find_attr(d, dlen, HOOK_NUM, &n);
            ch->hook = h ? (int)be32(h, n) : -1;
            h = find_attr(d, dlen, HOOK_PRIORITY, &n);
            ch->priority = h ? (int32_t)be32(h, n) : 0;
        } else if (type == CHAIN_POLICY) {
            ch->policy = (int)be32(d, dlen);
        } else if (type == CHAIN_TYPE) {
            for (int i = 0; i < 3; ++i)
                if (strncmp((const char *)d, chain_types[i], dlen) == 0 && strlen(chain_types[i]) + 1 == dlen) ch->type = i;
        }
    }
    if (ch->name) F->nchains++;
}


// What the expressions so far left in the registers
typedef struct {
    int     field, len;  // loaded into a register: index in fields (-1: nothing) and bytes
    bool    swapped, masked;
    uint8_t mask[16];
    uint8_t imm[32][16];  // immediate values by register
    int     nfproto, l4;  // what the rule has matched, to tell tcp dport from udp dport
    int     last;         // the field a cmp just used, still in its register (older nft: >= a, <= b on one load)
    int     family;
    char    pending[40];  // field -2: a load fw can't name ("@nh,8,8"); it and what uses it become one unknown
} Dec;

// An expression fw can't represent, named after it and the load it works on ("tcp dport lookup")
static Stmt *dec_unknown(Ctx *C, Dec *D, const char *name) {
    char buf[64];
    const char *what = D->field >= 0 ? fields[D->field].name : D->field == -2 ? D->pending : NULL;
    if (what && strcmp(name, "load") == 0) snprintf(buf, sizeof(buf), "%s", what);
    else if (what) snprintf(buf, sizeof(buf), "%s %s", what, name);
    else snprintf(buf, sizeof(buf), "%s", name);
    Stmt *st = new_stmt(C, S_UNKNOWN);
    st->text = keep_text(C, buf, strlen(buf));
    st->text_len = strlen(buf);
    st->field = (int8_t)(D->field >= 0 ? D->field : -1);  // so hide_deps sees what it depends on
    D->field = -1;
    D->masked = D->swapped = false;
    return st;
}

static int field_of(int kind, uint32_t code) {
    for (int i = 0; i < (int)(sizeof(fields) / sizeof(fields[0])); ++i)
        if (fields[i].kind == kind && fields[i].code == code) return i;
    return -1;
}

// The payload field at base / offset (len bytes, fewer for an address prefix), as the rule's context says
static int payload_field(const Dec *D, uint32_t base, uint32_t off, uint32_t len) {
    int best = -1, score = -1;
    for (int i = 0; i < (int)(sizeof(fields) / sizeof(fields[0])); ++i) {
        const Field *f = &fields[i];
        bool addr = f->type == T_IP4 || f->type == T_IP6;
        if (f->kind != K_PAYLOAD || f->code != base || f->offset != off || !(len == (uint32_t)f->len || (addr && len < (uint32_t)f->len)))
            continue;
        int d = f->dep;
        int nf = d == D_IP4 || d == D_ICMP ? FAM_IP : d == D_IP6 || d == D_ICMP6 ? FAM_IP6 : 0;
        int l4 = d == D_TCP ? 6 : d == D_UDP ? 17 : d == D_ICMP ? 1 : d == D_ICMP6 ? 58 : -1;
        bool ok = (!nf || D->nfproto == nf) && (l4 < 0 || D->l4 == l4);
        int sc = ok ? (d ? 2 : 1) : 0;
        if (sc > score) {
            best = i;
            score = sc;
        }
    }
    return best;
}

// The prefix length if mask is that many leading ones, else -1
static int mask_prefix(const uint8_t *mask, int len) {
    int n = 0;
    while (n < len * 8 && (mask[n / 8] & (0x80 >> (n % 8)))) n++;
    for (int i = n; i < len * 8; ++i)
        if (mask[i / 8] & (0x80 >> (i % 8))) return -1;
    return n;
}

static void dec_cmp(Ctx *C, Dec *D, int op, const uint8_t *v, size_t vlen) {
    if (D->field == -1 && D->last >= 0) {
        D->field = D->last;
        D->len = fields[D->last].len;
    }
    D->last = -1;
    if (D->field < 0 || vlen > 16) {
        dec_unknown(C, D, "cmp");
        return;
    }
    const Field *f = &fields[D->field];
    const DataType *t = &types[f->type];
    bool addr = f->type == T_IP4 || f->type == T_IP6;
    Stmt *st = new_stmt(C, S_MATCH);
    st->field = (int8_t)D->field;
    st->op = (uint8_t)op;
    memcpy(st->a, v, vlen);
    static const uint8_t zero[16];
    if (D->masked) {
        int prefix = addr ? mask_prefix(D->mask, f->len) : -1;
        if (t->bitmask && memcmp(v, zero, vlen) == 0 && (op == CMP_EQ || op == CMP_NE)) {
            st->form = F_ANY;
            st->op = op == CMP_NE ? CMP_EQ : CMP_NE;
            memcpy(st->a, D->mask, 16);
        } else if (prefix >= 0) {
            st->form = F_PREFIX;
            st->prefix = (int16_t)prefix;
        } else {
            st->form = F_MASK;
            memcpy(st->b, D->mask, 16);
        }
    } else if (D->len < f->len && addr) {
        st->form = F_PREFIX;
        st->prefix = (int16_t)(D->len * 8);
    } else if (f->type == T_IFNAME && vlen < 16 && memchr(v, 0, vlen) == NULL) {
        st->form = F_WILD;
        st->len = (uint8_t)vlen;
    } else {
        st->form = F_VALUE;
        if (D->swapped) put_int(st->a, f->len, true, get_int(v, f->len, false));
        if (op == CMP_EQ && t == &types[T_PROTO]) D->l4 = st->a[0];
        if (op == CMP_EQ && D->field == F_NFPROTO) D->nfproto = st->a[0];
        if (!D->swapped && D->len == f->len) D->last = D->field;
    }
    D->field = -1;
    D->masked = D->swapped = false;
}

static void dec_expr(Ctx *C, Dec *D, const char *name, const uint8_t *p, size_t len) {
    Fw *F = C->F;
    if (strcmp(name, "cmp") != 0) D->last = -1;
    size_t n1, n2, n3, n4;
    const uint8_t *a1 = find_attr(p, len, 1, &n1), *a2 = find_attr(p, len, 2, &n2);
    const uint8_t *a3 = find_attr(p, len, 3, &n3), *a4 = find_attr(p, len, 4, &n4);
    if (strcmp(name, "meta") == 0 || strcmp(name, "ct") == 0) {
        int kind = name[0] == 'm' ? K_META : K_CT;
        const uint8_t *sreg = kind == K_META ? a3 : a4;
        int fi = a2 ? field_of(kind, be32(a2, n2)) : -1;
        if (a1 && fi >= 0 && (kind == K_META || !a3)) {  // a load (ct with a direction: not supported)
            if (D->field != -1) dec_unknown(C, D, "load");
            D->field = fi;
            D->len = fields[fi].len;
        } else if (sreg && fi >= 0 && fields[fi].type == T_MARK && be32(sreg, 4) < 32) {
            Stmt *st = new_stmt(C, S_SET);
            st->field = (int8_t)fi;
            memcpy(st->a, D->imm[be32(sreg, 4)], 4);
        } else if (a1 && a2) {  // a load of a key fw doesn't know
            if (D->field != -1) dec_unknown(C, D, "load");
            snprintf(D->pending, sizeof(D->pending), "%s key %u", name, (unsigned)be32(a2, n2));
            D->field = -2;
        } else {
            if (D->field != -1) dec_unknown(C, D, "load");
            char what[32];
            if (a2 && sreg) snprintf(what, sizeof(what), "%s key %u set", name, (unsigned)be32(a2, n2));
            else snprintf(what, sizeof(what), "%s", name);
            dec_unknown(C, D, keep_text(C, what, strlen(what)));
        }
    } else if (strcmp(name, "payload") == 0) {
        int fi = a1 && a2 && a3 && a4 ? payload_field(D, be32(a2, n2), be32(a3, n3), be32(a4, n4)) : -1;
        if (D->field != -1) dec_unknown(C, D, "load");
        if (find_attr(p, len, 5, &n1) || !a1 || !a2 || !a3 || !a4) {  // payload writes aren't supported
            dec_unknown(C, D, "payload");
        } else if (fi < 0) {  // nft's raw syntax: @base,offset,length in bits
            static const char *const bases[] = {"ll", "nh", "th", "ih"};
            uint32_t base = be32(a2, n2);
            snprintf(D->pending, sizeof(D->pending), "@%s,%u,%u", base < 4 ? bases[base] : "?",
                     (unsigned)be32(a3, n3) * 8, (unsigned)be32(a4, n4) * 8);
            D->field = -2;
        } else {
            D->field = fi;
            D->len = (int)be32(a4, n4);
        }
    } else if (strcmp(name, "bitwise") == 0) {
        size_t ml, xl;
        const uint8_t *m = find_attr(p, len, 4, &n4) ? data_of(find_attr(p, len, 4, &n4), n4, &ml) : NULL;
        const uint8_t *x = find_attr(p, len, 5, &n3) ? data_of(find_attr(p, len, 5, &n3), n3, &xl) : NULL;
        static const uint8_t zero[16];
        size_t opl;
        const uint8_t *op = find_attr(p, len, 6, &opl);
        if (D->field == -2) {
            // stays with the pending load
        } else if (D->field < 0 || !m || ml > 16 || (x && (xl > 16 || memcmp(x, zero, xl) != 0)) || (op && be32(op, opl) != 0)) {
            dec_unknown(C, D, "bitwise");
        } else {
            memset(D->mask, 0, 16);
            memcpy(D->mask, m, ml);
            D->masked = true;
        }
    } else if (strcmp(name, "byteorder") == 0) {
        if (D->field == -1) dec_unknown(C, D, "byteorder");
        else D->swapped = true;
    } else if (strcmp(name, "cmp") == 0) {
        size_t vl;
        const uint8_t *v = a3 ? data_of(a3, n3, &vl) : NULL;
        if (!v || !a2) dec_unknown(C, D, "cmp");
        else dec_cmp(C, D, (int)be32(a2, n2), v, vl);
    } else if (strcmp(name, "range") == 0) {
        size_t fl, tl;
        const uint8_t *from = a3 ? data_of(a3, n3, &fl) : NULL, *to = a4 ? data_of(a4, n4, &tl) : NULL;
        if (D->field < 0 || D->masked || !from || !to || fl > 16 || tl > 16 || D->len != fields[D->field].len) {
            dec_unknown(C, D, "range");
            return;
        }
        Stmt *st = new_stmt(C, S_MATCH);
        st->field = (int8_t)D->field;
        st->form = F_RANGE;
        st->op = a2 && be32(a2, n2) ? CMP_NE : CMP_EQ;
        memcpy(st->a, from, fl);
        memcpy(st->b, to, tl);
        D->field = -1;
        D->swapped = false;
    } else if (strcmp(name, "lookup") == 0) {
        size_t fl;
        const uint8_t *flags = find_attr(p, len, 5, &fl);
        int si = -1;
        if (a1 && !a3) {  // a3: a map lookup, not supported
            for (int i = F->tables[F->cur].first_set; i < F->nsets; ++i)
                if (strncmp(F->sets[i].kname, (const char *)a1, n1) == 0 && strlen(F->sets[i].kname) == strnlen((const char *)a1, n1))
                    si = i;
        }
        if (D->field < 0 || D->masked || si < 0 || F->sets[si].type < 0) {
            dec_unknown(C, D, "lookup");
            return;
        }
        Stmt *st = new_stmt(C, S_MATCH);
        st->field = (int8_t)D->field;
        st->form = F_SET;
        st->set = si;
        st->op = flags && (be32(flags, fl) & 1) ? CMP_NE : CMP_EQ;
        D->field = -1;
        D->swapped = false;
    } else if (strcmp(name, "immediate") == 0) {
        uint32_t reg = a1 ? be32(a1, n1) : 99;
        if (reg == 0 && a2) {
            size_t vl, cl, chl;
            const uint8_t *v = find_attr(a2, n2, DATA_VERDICT, &vl);
            const uint8_t *code = v ? find_attr(v, vl, VERDICT_CODE, &cl) : NULL;
            const uint8_t *chain = v ? find_attr(v, vl, VERDICT_CHAIN, &chl) : NULL;
            if (!code) {
                dec_unknown(C, D, "immediate");
                return;
            }
            Stmt *st = new_stmt(C, S_VERDICT);
            st->num = (int32_t)be32(code, cl);
            if (chain) st->text = keep_str(C, chain, chl, &st->text_len);
        } else if (reg < 32 && a2) {
            size_t vl;
            const uint8_t *v = data_of(a2, n2, &vl);
            memset(D->imm[reg], 0, 16);
            if (v) memcpy(D->imm[reg], v, vl < 16 ? vl : 16);
        } else {
            dec_unknown(C, D, "immediate");
        }
    } else if (strcmp(name, "counter") == 0) {
        new_stmt(C, S_COUNTER);
    } else if (strcmp(name, "notrack") == 0) {
        new_stmt(C, S_NOTRACK);
    } else if (strcmp(name, "masq") == 0 && !a1 && !a2 && !a3) {
        new_stmt(C, S_MASQ);
    } else if (strcmp(name, "log") == 0 && (!a1 || n1 == 2) && !a3 && !a4 && !find_attr(p, len, 6, &n3) &&
               (!find_attr(p, len, 5, &n3) || (!a1 && be32(find_attr(p, len, 5, &n3), n3) < 8))) {
        const uint8_t *level = find_attr(p, len, 5, &n3);
        Stmt *st = new_stmt(C, S_LOG);
        st->num = level ? (int32_t)be32(level, n3) : 4;
        st->num2 = a1 ? (int32_t)(a1[0] << 8 | a1[1]) : -1;
        if (a2) st->text = keep_str(C, a2, n2, &st->text_len);
    } else if (strcmp(name, "reject") == 0 && a1) {
        Stmt *st = new_stmt(C, S_REJECT);
        st->num = (int32_t)be32(a1, n1);
        st->num2 = a2 && n2 ? a2[0] : 0;
    } else if (strcmp(name, "nat") == 0 && a1 && a2 && a3) {
        size_t n5, n6, n7;
        const uint8_t *pmin = find_attr(p, len, 5, &n5), *pmax = find_attr(p, len, 6, &n6), *fl = find_attr(p, len, 7, &n7);
        uint32_t reg = be32(a3, n3), family = be32(a2, n2), preg = pmin ? be32(pmin, n5) : 0;
        bool ok = reg < 32 && (!a4 || be32(a4, n4) == reg) && (!pmin || (preg < 32 && (!pmax || be32(pmax, n6) == preg))) &&
                  (!fl || (be32(fl, n7) & ~3u) == 0) && (family == FAM_IP || family == FAM_IP6);
        if (!ok) {
            dec_unknown(C, D, "nat");
            return;
        }
        Stmt *st = new_stmt(C, S_NAT);
        st->num = (int32_t)be32(a1, n1);
        st->num2 = (int32_t)family;
        st->len = family == FAM_IP ? 4 : 16;
        memcpy(st->a, D->imm[reg], 16);
        st->prefix = pmin ? 1 : -1;
        if (pmin) memcpy(st->b, D->imm[preg], 2);
    } else {
        dec_unknown(C, D, name);
    }
}

static void take_rule(Ctx *C, const uint8_t *p, size_t len) {
    Fw *F = C->F;
    if (other_table(C, p, len)) return;
    const Table *t = &F->tables[F->cur];
    const uint8_t *attrs = p + NL_HDR + NFGEN_HDR;
    size_t n = len - NL_HDR - NFGEN_HDR, cl, el, ul;
    const uint8_t *chain = find_attr(attrs, n, RULE_CHAIN, &cl), *exprs = find_attr(attrs, n, RULE_EXPRESSIONS, &el);
    const uint8_t *ud = find_attr(attrs, n, RULE_USERDATA, &ul);
    int ci = -1;
    for (int i = t->first_chain; chain && i < F->nchains; ++i)
        if (strlen(F->chains[i].name) == strnlen((const char *)chain, cl) && strncmp(F->chains[i].name, (const char *)chain, cl) == 0)
            ci = i;
    if (ci < 0) return;
    GROW(C, F->rules, F->nrules, F->crules);
    Rule *r = &F->rules[F->nrules];
    memset(r, 0, sizeof(*r));
    r->first = F->nstmts;
    r->chain = ci;
    if (ud) r->comment = ud_comment(C, ud, ul, &r->comment_len);
    Dec *D = calloc(1, sizeof(Dec));
    if (!D) out_of_memory(C);
    D->field = -1;
    D->last = -1;
    D->l4 = -1;
    D->family = t->family;
    D->nfproto = t->family == FAM_INET ? 0 : t->family;
    Attrs it = attrs_of(exprs, exprs ? el : 0);
    int type;
    const uint8_t *d;
    size_t dlen;
    while (next_attr(&it, &type, &d, &dlen)) {
        size_t nl, xl;
        const uint8_t *name = find_attr(d, dlen, EXPR_NAME, &nl), *data = find_attr(d, dlen, EXPR_DATA, &xl);
        char buf[32];
        snprintf(buf, sizeof(buf), "%.*s", name ? (int)strnlen((const char *)name, nl) : 0, name ? (const char *)name : "");
        dec_expr(C, D, keep_text(C, buf, strlen(buf)), data ? data : d, data ? xl : 0);
    }
    if (D->field != -1) dec_unknown(C, D, "load");
    free(D);
    r = &F->rules[F->nrules++];
    r->count = F->nstmts - r->first;
    merge_ranges(F, r);
    hide_deps(F, r, t->family);
}

// Reads live table j (in F->live) into the IR as a new Table; its rules are grouped by chain
static void read_table(Ctx *C, int j) {
    Fw *F = C->F;
    Live *l = &F->live[j];
    GROW(C, F->tables, F->ntables, F->ctables);
    int ti = F->ntables++;
    Table *t = &F->tables[ti];
    memset(t, 0, sizeof(*t));
    t->family = l->family;
    t->name = keep_str(C, (const uint8_t *)l->name, sizeof(l->name), &t->name_len);
    if (l->comment[0]) t->comment = keep_str(C, (const uint8_t *)l->comment, sizeof(l->comment), &t->comment_len);
    t->exists = true;
    t->live = j;
    t->twin = -1;
    t->first_set = F->nsets;
    F->cur = ti;
    request(C, MSG_GETSET, NL_DUMP, l->family, l->name, NULL, take_set);
    t = &F->tables[ti];
    t->nsets = F->nsets - t->first_set;
    for (int i = t->first_set; i < t->first_set + t->nsets; ++i) {
        F->cur = i;
        F->sets[i].first = F->nelems;
        request(C, MSG_GETSETELEM, NL_DUMP, l->family, l->name, F->sets[i].kname, take_elems);
        finish_set(F, i);
    }
    F->cur = ti;
    t->first_chain = F->nchains;
    request(C, MSG_GETCHAIN, NL_DUMP, l->family, l->name, NULL, take_chain);
    t->nchains = F->nchains - t->first_chain;
    int first = F->nrules;
    request(C, MSG_GETRULE, NL_DUMP, l->family, l->name, NULL, take_rule);
    int n = F->nrules - first;
    Rule *tmp = malloc((size_t)(n ? n : 1) * sizeof(Rule));
    if (!tmp) out_of_memory(C);
    memcpy(tmp, F->rules + first, (size_t)n * sizeof(Rule));
    int k = first;
    for (int c = t->first_chain; c < t->first_chain + t->nchains; ++c) {
        F->chains[c].first = k;
        for (int i = 0; i < n; ++i)
            if (tmp[i].chain == c) F->rules[k++] = tmp[i];
        F->chains[c].count = k - F->chains[c].first;
    }
    free(tmp);
}

static void describe_msg(const Fw *F, const Msg *m, char *buf, size_t size) {
    const Table *t;
    switch (m->what) {
    case M_TABLE:
    case M_DELTABLE:
        t = &F->tables[m->index];
        snprintf(buf, size, "%s table %s %.*s", m->what == M_TABLE ? "creating" : "replacing", family_name(t->family),
                 (int)t->name_len, t->name);
        return;
    case M_DELLIVE:
        snprintf(buf, size, "deleting table %s %s", family_name(F->live[m->index].family), F->live[m->index].name);
        return;
    case M_SET: {
        const FwSet *s = &F->sets[m->index];
        t = &F->tables[s->table];
        if (s->name) {
            snprintf(buf, size, "set %.*s in table %s %.*s", (int)s->name_len, s->name, family_name(t->family),
                     (int)t->name_len, t->name);
        } else {
            const Chain *ch = &F->chains[F->rules[s->rule].chain];
            snprintf(buf, size, "a list in rule %d of chain %.*s in table %s %.*s", s->rule - ch->first + 1,
                     (int)ch->name_len, ch->name, family_name(t->family), (int)t->name_len, t->name);
        }
        return;
    }
    case M_CHAIN: {
        const Chain *ch = &F->chains[m->index];
        t = &F->tables[ch->table];
        snprintf(buf, size, "chain %.*s in table %s %.*s", (int)ch->name_len, ch->name, family_name(t->family),
                 (int)t->name_len, t->name);
        return;
    }
    case M_RULE: {
        const Chain *ch = &F->chains[F->rules[m->index].chain];
        t = &F->tables[ch->table];
        snprintf(buf, size, "rule %d in chain %.*s of table %s %.*s", m->index - ch->first + 1, (int)ch->name_len,
                 ch->name, family_name(t->family), (int)t->name_len, t->name);
        return;
    }
    case M_SAVED: {  // a rollback: index is the record's offset in F->snap
        const uint8_t *r = F->snap + m->index;
        uint32_t rsize;
        uint16_t type, family;
        memcpy(&rsize, r, 4);
        memcpy(&type, r + 4, 2);
        memcpy(&family, r + 6, 2);
        static const char *const kinds[] = {[MSG_NEWTABLE] = "table", [MSG_DELTABLE] = "the new", [MSG_NEWCHAIN] = "chain",
                                            [MSG_NEWRULE] = "a rule in chain", [MSG_NEWSET] = "set",
                                            [MSG_NEWSETELEM] = "elements of set", [MSG_NEWOBJ] = "object",
                                            [MSG_NEWFLOWTABLE] = "flowtable"};
        size_t tl, nl;
        const uint8_t *table = find_attr(r + 8, rsize - 8, 1, &tl);
        int name_attr = type == MSG_NEWCHAIN ? CHAIN_NAME : type == MSG_NEWRULE ? RULE_CHAIN : 2;
        const uint8_t *name = type == MSG_NEWTABLE || type == MSG_DELTABLE ? NULL : find_attr(r + 8, rsize - 8, name_attr, &nl);
        const char *kind = type < sizeof(kinds) / sizeof(kinds[0]) && kinds[type] ? kinds[type] : "something";
        snprintf(buf, size, "%s %s %.*s%stable %s %.*s", type == MSG_DELTABLE ? "deleting" : "restoring", kind,
                 name ? (int)strnlen((const char *)name, nl) : 0, name ? (const char *)name : "", name ? " in " : "",
                 family_name(family), table ? (int)strnlen((const char *)table, tl) : 0, table ? (const char *)table : "");
        return;
    }
    default: snprintf(buf, size, "the transaction"); return;
    }
}

// Sends the batch in F->buf and reads the answers: only the last message asks for an ack, and the
// kernel reports every message that failed. Returns 0, or ERESTART if the ruleset changed since
// it was read (the batch carries that generation), or the error pass if that's the one.
static int run_batch(Ctx *C, uint32_t begin_seq, uint32_t last_seq, int pass) {
    Fw *F = C->F;
    nl_send(C);
    int first = 0;
    uint32_t first_seq = 0;
    char detail[300] = "";
    for (bool done = false; !done;) {
        size_t n = nl_recv(C);
        for (size_t off = 0; off + NL_HDR <= n;) {
            const uint8_t *p = F->rbuf + off;
            uint32_t len = get_u32(p);
            if (len < NL_HDR || off + len > n) break;
            off += (len + 3u) & ~3u;
            if (get_u16(p + 4) != NL_ERROR || len < NL_HDR + 4 + NL_HDR) continue;
            int err = -(int)get_u32(p + NL_HDR);
            uint32_t seq = get_u32(p + NL_HDR + 4 + 8);  // the failed message's own header
            if (err && !first) {
                first = err;
                first_seq = seq;
                size_t alen;
                const uint8_t *msg = (get_u16(p + 6) & NL_ACK_TLVS)
                    ? find_attr(p + NL_HDR * 2 + 4, len - NL_HDR * 2 - 4, 1, &alen) : NULL;
                if (msg && alen) snprintf(detail, sizeof(detail), "%.*s", (int)strnlen((const char *)msg, alen), msg);
            }
            if (seq == last_seq || (seq == begin_seq && err)) done = true;
        }
    }
    if (!first || first == ERESTART || first == pass) return first;
    char what[400];
    uint32_t i = first_seq - begin_seq;
    if (i < (uint32_t)F->nmsgs) describe_msg(F, &F->msgs[i], what, sizeof(what));
    else snprintf(what, sizeof(what), "the transaction");
    char prefix[460];
    snprintf(prefix, sizeof(prefix), "the kernel refused %s", what);
    if ((first == EMLINK || first == ELOOP) && !*detail) snprintf(detail, sizeof(detail), "chains jump to each other in a loop, or nest too deep");
    kernel_fail(C, first, prefix, detail);
}

// A keep= pattern: "family name" or just "name", with * and ?
static bool glob(const char *p, const char *s) {
    for (; *p; ++p, ++s) {
        if (*p == '*') {
            for (const char *t = s;; ++t) {
                if (glob(p + 1, t)) return true;
                if (!*t) return false;
            }
        }
        if (!*s || (*p != '?' && *p != *s)) return false;
    }
    return !*s;
}

static bool kept(Value keep, const Live *l) {
    if (keep.type != VAL_LIST) return false;
    char full[300];
    snprintf(full, sizeof(full), "%s %s", family_name(l->family), l->name);
    for (int i = 0; i < AS_LIST(keep)->count; ++i) {
        const char *p = AS_STRING(AS_LIST(keep)->items[i])->chars;
        if (glob(p, strchr(p, ' ') ? full : l->name)) return true;
    }
    return false;
}

// mode= and keep= (and takeover= for fw.apply), shared by fw.apply and fw.diff
typedef struct {
    bool  ruleset, takeover;
    Value keep;
} Opts;

static void parse_opts(Ctx *C, Value mode, Value keep, Value takeover, Opts *o) {
    o->ruleset = false;
    if (mode.type == VAL_STRING && strcmp(AS_STRING(mode)->chars, "ruleset") == 0) o->ruleset = true;
    else if (mode.type != VAL_NIL && !(mode.type == VAL_STRING && strcmp(AS_STRING(mode)->chars, "tables") == 0))
        fail(C, ERR_VALUE, "mode must be \"tables\" or \"ruleset\"");
    if (keep.type != VAL_NIL) {
        if (!o->ruleset) fail(C, ERR_VALUE, "keep= goes with mode=\"ruleset\"");
        if (keep.type != VAL_LIST) fail(C, ERR_TYPE, "keep must be a list of patterns (\"ip nat\", \"docker*\")");
        for (int i = 0; i < AS_LIST(keep)->count; ++i)
            if (AS_LIST(keep)->items[i].type != VAL_STRING) fail(C, ERR_TYPE, "keep must be a list of strings");
    }
    if (takeover.type != VAL_NIL && takeover.type != VAL_BOOL) fail(C, ERR_TYPE, "takeover must be true or false");
    o->keep = keep;
    o->takeover = is_true(takeover);
}

// Reads the live ruleset for wanted tables 0..nwant-1: which exist (each decoded as its twin), and
// in ruleset mode which go (decoded too if decode_removed). Returns the ruleset generation.
static uint32_t read_live(Ctx *C, int nwant, const Opts *o, bool decode_removed) {
    Fw *F = C->F;
    F->ntables = nwant;  // drop what an earlier attempt decoded
    nl_open(C);
    F->genid = 0;
    request(C, MSG_GETGEN, 0, 0, NULL, NULL, take_gen);
    uint32_t gen = F->genid;
    F->nlive = 0;
    request(C, MSG_GETTABLE, NL_DUMP, 0, NULL, NULL, take_table);
    for (int i = 0; i < nwant; ++i) {
        Table *t = &F->tables[i];
        t->exists = false;
        t->twin = -1;
        for (int j = 0; j < F->nlive; ++j) {
            const Live *l = &F->live[j];
            if (l->family != t->family || strlen(l->name) != t->name_len || memcmp(l->name, t->name, t->name_len) != 0)
                continue;
            t->exists = true;
            if (!l->ours && !o->ruleset && !o->takeover)
                fail(C, ERR_VALUE, "table %s %s exists and wasn't made by SABF; pass takeover=true to replace it",
                     family_name(t->family), l->name);
            read_table(C, j);
            F->tables[i].twin = F->ntables - 1;
        }
    }
    for (int j = 0; j < F->nlive; ++j) {
        Live *l = &F->live[j];
        bool listed = false;
        for (int i = 0; i < nwant; ++i)
            listed |= l->family == F->tables[i].family && strlen(l->name) == F->tables[i].name_len &&
                      memcmp(l->name, F->tables[i].name, F->tables[i].name_len) == 0;
        l->remove = o->ruleset && !listed && !kept(o->keep, l);
        if (!l->remove) continue;
        guard_fw(C->S, family_name(l->family), l->name, C->line);
        if (decode_removed) read_table(C, j);
    }
    close_socket(F);
    return gen;
}

typedef struct {
    int         nwant, family, si;
    const Opts *o;
    const char *table;
    const ObjString *name;
    uint32_t    gen;
} Attempt;

static void attempt_read_live(Ctx *C, Attempt *a) {
    a->gen = read_live(C, a->nwant, a->o, false);
}

static int ban_set(Ctx *C, int family, const char *table, const ObjString *name, bool elems);

static void attempt_ban(Ctx *C, Attempt *a) {
    a->si = ban_set(C, a->family, a->table, a->name, false);
}

// fn(C, a), but an error comes back as false (recorded in S) instead of being raised, and doesn't
// count as the change failing in the audit record
static bool attempt(Ctx *C, void (*fn)(Ctx *, Attempt *), Attempt *a) {
    SabfState *S = C->S;
    bool pending = S->guard.pending;
    jmp_buf on_error, *outer = S->error_jmp;
    int sp = S->sp, depth = S->depth;
    S->guard.pending = false;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = sp;
        S->depth = depth;
        S->guard.pending = pending;
        close_socket(C->F);
        return false;
    }
    fn(C, a);
    S->error_jmp = outer;
    S->guard.pending = pending;
    return true;
}

static bool try_read_live(Ctx *C, int nwant, const Opts *o, uint32_t *gen) {
    Attempt a = {.nwant = nwant, .o = o};
    bool ok = attempt(C, attempt_read_live, &a);
    *gen = a.gen;
    return ok;
}

// Table ti as fw.render shows it, kept in the pool ("" for -1)
static const char *table_text(Ctx *C, int ti, size_t *len) {
    if (ti < 0) {
        *len = 0;
        return "";
    }
    scratch_reset(C->S);
    render_table(C->S, C->F, &C->F->tables[ti]);
    *len = C->S->scratch_len;
    return keep_text(C, C->S->scratch, *len);
}

static bool same_table(Ctx *C, int a, int b) {
    size_t alen, blen;
    const char *x = table_text(C, a, &alen), *y = table_text(C, b, &blen);
    return alen == blen && memcmp(x, y, alen) == 0;
}

// ---- unified diffs ----

typedef struct {
    const char *p;
    int         n;
} Line;

static Line *split_lines(Ctx *C, const char *text, size_t len, int *count) {
    int n = 0;
    for (size_t i = 0; i < len; ++i) n += text[i] == '\n';
    Line *lines = pool_alloc(C, sizeof(Line) * (size_t)(n + 1));
    n = 0;
    for (size_t i = 0, start = 0; i < len; ++i)
        if (text[i] == '\n') {
            lines[n].p = text + start;
            lines[n++].n = (int)(i - start + 1);
            start = i + 1;
        }
    *count = n;
    return lines;
}

static bool same_line(const Line *a, const Line *b) {
    return a->n == b->n && memcmp(a->p, b->p, (size_t)a->n) == 0;
}

typedef struct {
    char op;     // ' ', '-' or '+'
    int  ai, bi; // the line in a and b this is, or comes before
} Op;

static const char *diff_range(char *buf, int start, int len) {  // as Python's difflib writes it
    if (len == 1) snprintf(buf, 32, "%d", start + 1);
    else snprintf(buf, 32, "%d,%d", len ? start + 1 : start, len);
    return buf;
}

// Appends to the scratch buffer a unified diff from a to b with 3 lines of context, if they differ
static void unified(Ctx *C, const char *label, const char *a, size_t alen, const char *b, size_t blen) {
    int na, nb;
    Line *A = split_lines(C, a, alen, &na), *B = split_lines(C, b, blen, &nb);
    int pre = 0, suf = 0;
    while (pre < na && pre < nb && same_line(&A[pre], &B[pre])) pre++;
    while (suf < na - pre && suf < nb - pre && same_line(&A[na - 1 - suf], &B[nb - 1 - suf])) suf++;
    int n = na - pre - suf, m = nb - pre - suf;
    if (n == 0 && m == 0) return;
    Op *ops = pool_alloc(C, sizeof(Op) * (size_t)(na + nb + 1));
    int nops = 0;
    for (int i = 0; i < pre; ++i) ops[nops++] = (Op){' ', i, i};
    if ((double)(n + 1) * (m + 1) <= 4e6) {  // the longest common subsequence of the middle
        int *L = pool_alloc(C, sizeof(int) * (size_t)(n + 1) * (size_t)(m + 1));
#define AT(i, j) L[(size_t)(i) * (size_t)(m + 1) + (size_t)(j)]
        for (int i = n; i >= 0; --i)
            for (int j = m; j >= 0; --j)
                AT(i, j) = i == n || j == m ? 0
                         : same_line(&A[pre + i], &B[pre + j]) ? AT(i + 1, j + 1) + 1
                         : AT(i + 1, j) > AT(i, j + 1) ? AT(i + 1, j) : AT(i, j + 1);
        int i = 0, j = 0;
        while (i < n || j < m) {
            if (i < n && j < m && same_line(&A[pre + i], &B[pre + j])) ops[nops++] = (Op){' ', pre + i++, pre + j++};
            else if (i < n && (j == m || AT(i + 1, j) >= AT(i, j + 1))) ops[nops++] = (Op){'-', pre + i++, pre + j};
            else ops[nops++] = (Op){'+', pre + i, pre + j++};
        }
#undef AT
    } else {  // too large to compare line by line: all of the middle changed
        for (int i = 0; i < n; ++i) ops[nops++] = (Op){'-', pre + i, pre};
        for (int j = 0; j < m; ++j) ops[nops++] = (Op){'+', pre + n, pre + j};
    }
    for (int i = 0; i < suf; ++i) ops[nops++] = (Op){' ', na - suf + i, nb - suf + i};
    SabfState *S = C->S;
    outf(S, "--- %s (live)\n+++ %s (wanted)\n", label, label);
    for (int i = 0; i < nops;) {
        if (ops[i].op == ' ') {
            i++;
            continue;
        }
        int start = i > 3 ? i - 3 : 0, last = i;
        for (int j = i; j < nops; ++j) {
            if (ops[j].op != ' ') last = j;
            else if (j - last > 6) break;
        }
        int stop = last + 4 < nops ? last + 4 : nops, ca = 0, cb = 0;
        for (int k = start; k < stop; ++k) {
            ca += ops[k].op != '+';
            cb += ops[k].op != '-';
        }
        char r1[32], r2[32];
        outf(S, "@@ -%s +%s @@\n", diff_range(r1, ops[start].ai, ca), diff_range(r2, ops[start].bi, cb));
        for (int k = start; k < stop; ++k) {
            const Line *l = ops[k].op == '+' ? &B[ops[k].bi] : &A[ops[k].ai];
            scratch_append(S, &ops[k].op, 1);
            scratch_append(S, l->p, (size_t)l->n);
        }
        i = stop;
    }
}

// fw.apply(tables, mode="tables", keep=nil, takeover=false): replaces the given tables in one
// atomic transaction, if they differ from what's live. mode="ruleset" also deletes every other
// table except those matching keep. Returns whether anything changed.
// ---- commit-confirmed: fw.apply(confirm=), fw.confirm(), fw.rollback() ----
//
// fw.apply(tables, confirm=60s) saves the tables it will replace or delete exactly as the kernel dumps
// them, starts a detached watcher process holding that copy, and then applies. Unless the watcher is
// told "confirm" in time (fw.confirm(), or sabf --fw-confirm from another session), it puts the saved
// tables back. It listens on a unix socket in SABF_RUNTIME_DIR (else /run/sabf, or
// $XDG_RUNTIME_DIR/sabf when not root) named after the network namespace, and writes how it ended to
// a .last file next to it.

#define CONFIRM_MAX 86400.0

// The saved form, in F->snap: records of [u32 size][u16 message type][u16 family] + attributes. A
// DELTABLE record (just the name) means "delete this table if it's there" when rolling back.
static void snap_put(Ctx *C, const void *data, size_t len) {
    Fw *F = C->F;
    if (F->snap_len + len > F->snap_cap) {
        size_t cap = F->snap_cap ? F->snap_cap * 2 : 65536;
        while (cap < F->snap_len + len) cap *= 2;
        uint8_t *p = realloc(F->snap, cap);
        if (!p) out_of_memory(C);
        F->snap = p;
        F->snap_cap = cap;
    }
    if (data) memcpy(F->snap + F->snap_len, data, len);
    else memset(F->snap + F->snap_len, 0, len);
    F->snap_len += len;
}

static size_t snap_open(Ctx *C, uint16_t type, uint16_t family) {  // a record; an attribute if family is 0xffff
    size_t off = C->F->snap_len;
    bool record = family != 0xffff;
    snap_put(C, NULL, record ? 8 : 4);
    memcpy(C->F->snap + off + (record ? 4 : 2), &type, 2);
    if (record) memcpy(C->F->snap + off + 6, &family, 2);
    return off;
}

static void snap_close(Ctx *C, size_t off, bool record) {
    uint32_t size = (uint32_t)(C->F->snap_len - off);
    if (record) {
        memcpy(C->F->snap + off, &size, 4);
    } else {
        uint16_t n = (uint16_t)size;
        memcpy(C->F->snap + off, &n, 2);
    }
}

// The attributes a create message takes; dumps add others (handles, use counts, owners, and newer
// kernels' read-only ones) that the kernel would refuse. Element attributes: at depth 2.
static bool taken(int msg, int a, int depth) {
    uint32_t bits = 0;
    switch (msg) {
    case MSG_NEWTABLE: bits = 1u << 1 | 1u << 2 | 1u << 6; break;
    case MSG_NEWCHAIN: bits = 1u << 1 | 1u << 3 | 1u << 4 | 1u << 5 | 1u << 7 | 1u << 8 | 1u << 10 | 1u << 12; break;
    case MSG_NEWRULE: bits = 1u << 1 | 1u << 2 | 1u << 4 | 1u << 5 | 1u << 7; break;
    case MSG_NEWSET: bits = 0x3feu | 1u << 11 | 1u << 12 | 1u << 13 | 1u << 15 | 1u << 17 | 1u << 18; break;
    case MSG_NEWSETELEM:  // the element list, then each element (its expiration: the time left when
        // saved), and depth 3 for an interval's end key, which takes no timeout or expiration
        bits = depth == 0 ? 1u << 1 | 1u << 2 | 1u << 3 : depth == 1 ? ~0u : depth == 2 ? 0x7feu : 0x7ceu;
        break;
    case MSG_NEWOBJ: bits = 1u << 1 | 1u << 2 | 1u << 3 | 1u << 4 | 1u << 8; break;
    case MSG_NEWFLOWTABLE: bits = 1u << 1 | 1u << 2 | 1u << 3 | 1u << 7; break;
    default: break;
    }
    return a < 32 && (bits >> a & 1);
}

// Copies the attributes in p[0..len), leaving out the ones a create message doesn't take
static void snap_attrs(Ctx *C, int msg, const uint8_t *p, size_t len, int depth) {
    for (size_t off = 0; off + 4 <= len;) {
        uint16_t n = get_u16(p + off), type = get_u16(p + off + 2);
        if (n < 4 || off + n > len) return;
        size_t padded = (n + 3u) & ~3u;
        if (padded > len - off) padded = len - off;
        int t = type & 0x3fff;
        if (!taken(msg, t, depth)) {
            // left out
        } else if (msg == MSG_NEWSETELEM && ((depth == 0 && t == ELEMS_LIST) || depth == 1)) {
            size_t a = snap_open(C, type, 0xffff), flen;
            const uint8_t *fl = depth == 1 ? find_attr(p + off + 4, n - 4u, ELEM_FLAGS, &flen) : NULL;
            snap_attrs(C, msg, p + off + 4, n - 4u, fl && (be32(fl, flen) & ELEM_F_END) ? 3 : depth + 1);
            snap_close(C, a, false);
        } else {
            snap_put(C, p + off, padded);
        }
        off += (n + 3u) & ~3u;
    }
}

static void take_snap(Ctx *C, const uint8_t *p, size_t len) {
    Fw *F = C->F;
    int msg = get_u16(p + 4) & 0xff;
    const uint8_t *a = p + NL_HDR + NFGEN_HDR;
    size_t n = len - NL_HDR - NFGEN_HDR, tl, fl;
    const uint8_t *table = find_attr(a, n, 1, &tl);  // the table's name: attribute 1 in every message kind
    if (!table || strnlen((const char *)table, tl) != strlen(F->snap_table) || memcmp(table, F->snap_table, strlen(F->snap_table)) != 0)
        return;
    const uint8_t *flags = find_attr(a, n, msg == MSG_NEWTABLE ? 2 : 10, &fl);
    if (msg == MSG_NEWTABLE && flags && (be32(flags, fl) & 2))
        fail(C, ERR_VALUE, "table %s %s belongs to another program, so it can't be saved for a rollback",
             family_name(p[NL_HDR]), F->snap_table);
    if (msg == MSG_NEWCHAIN && flags && (be32(flags, fl) & 4))
        fail(C, ERR_VALUE, "table %s %s has an anonymous chain (jump { ... }), which can't be saved for a rollback",
             family_name(p[NL_HDR]), F->snap_table);
    if (msg == MSG_NEWSET) {
        size_t sl;
        const uint8_t *name = find_attr(a, n, SET_NAME, &sl);
        if (name) {
            GROW(C, F->snames, F->nsnames, F->csnames);
            F->snames[F->nsnames++] = keep_str(C, name, sl, &sl);
        }
    }
    size_t el;
    const uint8_t *elems = find_attr(a, n, ELEMS_LIST, &el);
    if (msg == MSG_NEWSETELEM && (!elems || el == 0)) return;  // dumps can end with an empty list
    size_t r = snap_open(C, (uint16_t)msg, p[NL_HDR]);
    snap_attrs(C, msg, a, n, 0);
    if (msg == MSG_NEWSET) {  // the kernel wants a transaction id for a new set
        size_t id = snap_open(C, SET_ID, 0xffff);
        uint32_t v = htonl((uint32_t)r);  // unique in the batch
        snap_put(C, &v, 4);
        snap_close(C, id, false);
    }
    snap_close(C, r, true);
}

// Saves a table as it is now (or just that it should go, if it doesn't exist): the table, its
// objects, flowtables, chains, sets, their elements and the rules, in the order they can be recreated
static void save_table(Ctx *C, int family, const char *name, bool exists) {
    Fw *F = C->F;
    size_t r = snap_open(C, MSG_DELTABLE, (uint16_t)family);
    size_t a = snap_open(C, TABLE_NAME, 0xffff);
    snap_put(C, name, strlen(name) + 1);
    snap_close(C, a, false);
    snap_put(C, NULL, (4 - F->snap_len % 4) % 4);
    snap_close(C, r, true);
    if (!exists) return;
    F->snap_table = name;
    F->nsnames = 0;
    request(C, MSG_GETTABLE, 0, family, name, NULL, take_snap);
    request(C, MSG_GETOBJ, NL_DUMP, family, name, NULL, take_snap);
    request(C, MSG_GETFLOWTABLE, NL_DUMP, family, name, NULL, take_snap);
    request(C, MSG_GETCHAIN, NL_DUMP, family, name, NULL, take_snap);
    request(C, MSG_GETSET, NL_DUMP, family, name, NULL, take_snap);
    for (int i = 0, sets = F->nsnames; i < sets; ++i)
        request(C, MSG_GETSETELEM, NL_DUMP, family, name, F->snames[i], take_snap);
    request(C, MSG_GETRULE, NL_DUMP, family, name, NULL, take_snap);
}

// One attempt at putting the saved tables back; run_batch's answer (0, or ERESTART)
static int send_saved(Ctx *C) {
    Fw *F = C->F;
    nl_open(C);
    F->genid = 0;
    request(C, MSG_GETGEN, 0, 0, NULL, NULL, take_gen);
    uint32_t gen = F->genid;
    F->nlive = 0;
    request(C, MSG_GETTABLE, NL_DUMP, 0, NULL, NULL, take_table);
    F->len = 0;
    F->nmsgs = 0;
    size_t m = msg_begin(C, BATCH_BEGIN, 0, 0, M_BATCH, 0);
    attr_u32(C, BATCH_GENID, gen);
    msg_end(C, m);
    uint32_t begin_seq = F->seq;
    for (size_t off = 0; off + 8 <= F->snap_len;) {
        const uint8_t *r = F->snap + off;
        uint32_t size;
        uint16_t type, family;
        memcpy(&size, r, 4);
        memcpy(&type, r + 4, 2);
        memcpy(&family, r + 6, 2);
        off += size;
        if (type == MSG_DELTABLE) {
            size_t nl;
            const char *name = (const char *)find_attr(r + 8, size - 8, TABLE_NAME, &nl);
            bool there = false;
            for (int j = 0; name && j < F->nlive; ++j)
                there |= F->live[j].family == family && strcmp(F->live[j].name, name) == 0;
            if (!there) continue;
        }
        int flags = type == MSG_DELTABLE ? 0 : type == MSG_NEWRULE ? NL_CREATE | NL_APPEND
                  : type == MSG_NEWSETELEM ? NL_CREATE : NL_CREATE | NL_EXCL;
        m = msg_begin(C, type, flags, family, M_SAVED, (int)(off - size));
        need(C, size - 8);
        memcpy(F->buf + F->len, r + 8, size - 8);
        F->len += size - 8;
        msg_end(C, m);
    }
    if (F->nmsgs == 1) return 0;  // nothing to delete or recreate
    uint32_t last_seq = F->seq;
    put_u16(F->buf + F->last_msg + 6, (uint16_t)(get_u16((const uint8_t *)F->buf + F->last_msg + 6) | NL_ACK));
    m = msg_begin(C, BATCH_END, 0, 0, M_BATCH, 0);
    msg_end(C, m);
    return run_batch(C, begin_seq, last_seq, 0);
}

static void roll_back(Ctx *C) {
    for (int attempt = 0; attempt < 5; ++attempt) {
        int r = send_saved(C);
        close_socket(C->F);
        if (r == 0) return;
    }
    fail(C, ERR_OS, "the firewall kept changing while rolling back");
}

typedef struct {
    char dir[200], sock[260], last[260];
} Paths;

static void watcher_paths(Ctx *C, Paths *P, bool create) {
    const char *env = getenv("SABF_RUNTIME_DIR"), *xdg = getenv("XDG_RUNTIME_DIR");
    if (env && *env) snprintf(P->dir, sizeof(P->dir), "%s", env);
    else if (getuid() != 0 && xdg && *xdg) snprintf(P->dir, sizeof(P->dir), "%s/sabf", xdg);
    else snprintf(P->dir, sizeof(P->dir), "/run/sabf");
    struct stat st;
    unsigned long ns = stat("/proc/self/ns/net", &st) == 0 ? (unsigned long)st.st_ino : 0;
    snprintf(P->sock, sizeof(P->sock), "%s/fw-%lu.sock", P->dir, ns);
    snprintf(P->last, sizeof(P->last), "%s/fw-%lu.last", P->dir, ns);
    if (strlen(P->sock) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        if (create) fail(C, ERR_VALUE, "the runtime directory's path is too long for a socket: %s", P->dir);
        P->sock[0] = '\0';  // so no watcher can be there
    }
    if (create && mkdir(P->dir, 0700) < 0 && errno != EEXIST)
        fail(C, errno == EACCES ? ERR_PERMISSION : ERR_OS, "can't create %s: %s", P->dir, strerror(errno));
}

// Sends cmd to this network namespace's watcher and reads its answer into buf. False if no watcher
// is waiting (or, when quiet, it can't be reached at all).
static bool ask_watcher(Ctx *C, const Paths *P, const char *cmd, char *buf, size_t size, bool quiet) {
    buf[0] = '\0';
    if (!P->sock[0]) return false;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (quiet) return false;
        fail(C, ERR_OS, "can't open a socket: %s", strerror(errno));
    }
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    memcpy(a.sun_path, P->sock, strlen(P->sock) + 1);  // watcher_paths checked the length
    if (connect(fd, (const struct sockaddr *)(const void *)&a, sizeof(a)) < 0) {
        int err = errno;
        close(fd);
        if (err == ECONNREFUSED) unlink(P->sock);  // left by a watcher that was killed
        if (quiet || err == ENOENT || err == ECONNREFUSED || err == ENOTDIR) return false;
        fail(C, err == EACCES ? ERR_PERMISSION : ERR_OS, "can't reach the firewall watcher at %s: %s", P->sock, strerror(err));
    }
    struct timeval tv = {60, 0};  // a rollback can take a while
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (send(fd, cmd, strlen(cmd), MSG_NOSIGNAL) < 0) {
        close(fd);
        return false;
    }
    size_t got = 0;
    for (;;) {
        ssize_t n = recv(fd, buf + got, size - 1 - got, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += (size_t)n;
        if (got == size - 1) break;
    }
    close(fd);
    buf[got] = '\0';
    if (got && buf[got - 1] == '\n') buf[got - 1] = '\0';
    return got > 0;
}

static void write_last(const Paths *P, const char *outcome) {
    int fd = open(P->last, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return;
    char text[ERROR_MAX + 80];
    int n = snprintf(text, sizeof(text), "%ld %s\n", (long)getpid(), outcome);
    if (n > 0 && write(fd, text, (size_t)n) < 0) {
        // nothing more to do: it's only a note for fw.confirm()
    }
    close(fd);
}

// Rolls back in the watcher; on failure, outcome says why. A rollback at the deadline is audited
// here, one asked for by the caller.
static bool watcher_rollback(Ctx *C, int line, const char *tables, bool deadline, char *outcome, size_t size) {
    SabfState *S = C->S;
    jmp_buf on_error;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        if (S->guard.pending) audit_failed(S);
        snprintf(outcome, size, "rollback failed: %s", S->err_message);
        return false;
    }
    if (deadline) {
        audit_begin(S, "fw.rollback", line);
        audit_arg(S, "deadline", 8);
        audit_arg(S, tables, strlen(tables));
    }
    roll_back(C);
    if (deadline) audit_end(S, AUDIT_NO_CODE);
    snprintf(outcome, size, deadline ? "rolled back at the deadline" : "rolled back");
    return true;
}

static void watch(Ctx *C, int lfd, const Paths *P, double seconds, int line, const char *tables) {
    double deadline = monotonic_seconds() + seconds;
    C->fname = "fw.rollback";
    for (;;) {
        double left = deadline - monotonic_seconds();
        int client = -1;
        if (left > 0) {
            struct pollfd pf = {lfd, POLLIN, 0};
            if (poll(&pf, 1, (int)(left * 1000) + 1) <= 0) continue;
            client = accept(lfd, NULL, NULL);
            if (client < 0) continue;
            struct timeval tv = {2, 0};
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            char cmd[16];
            ssize_t n = recv(client, cmd, sizeof(cmd) - 1, 0);
            cmd[n > 0 ? n : 0] = '\0';
            char reply[600];
            if (strcmp(cmd, "status\n") == 0) {
                int len = snprintf(reply, sizeof(reply), "pending %.0f %s\n", left < 1 ? 1 : left, tables);
                if (send(client, reply, (size_t)len, MSG_NOSIGNAL) < 0) {
                    // the asker went away
                }
                close(client);
                continue;
            }
            if (strcmp(cmd, "confirm\n") == 0 || strcmp(cmd, "cancel\n") == 0) {
                unlink(P->sock);
                if (cmd[0] == 'c' && cmd[1] == 'o') write_last(P, "confirmed");
                if (send(client, "done\n", 5, MSG_NOSIGNAL) < 0) {
                    // the asker went away
                }
                _exit(0);
            }
            if (strcmp(cmd, "rollback\n") != 0) {
                close(client);
                continue;
            }
        }
        char outcome[ERROR_MAX + 40];
        watcher_rollback(C, line, tables, client < 0, outcome, sizeof(outcome));
        unlink(P->sock);
        write_last(P, outcome);
        if (client >= 0) {
            strcat(outcome, "\n");
            if (send(client, outcome, strlen(outcome), MSG_NOSIGNAL) < 0) {
                // the asker went away
            }
        }
        _exit(0);
    }
}

// Starts the watcher (detached: its own session, no terminal, survives SIGHUP and the script) and
// returns its pid. It listens before this returns, so a confirm can't come too early.
static int start_watcher(Ctx *C, const Paths *P, double seconds, int line, const char *tables) {
    SabfState *S = C->S;
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) fail(C, ERR_OS, "can't open a socket: %s", strerror(errno));
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    memcpy(a.sun_path, P->sock, strlen(P->sock) + 1);  // watcher_paths checked the length
    unlink(P->sock);
    int pfd[2] = {-1, -1};
    if (bind(lfd, (const struct sockaddr *)(const void *)&a, sizeof(a)) < 0 || listen(lfd, 8) < 0 || pipe(pfd) < 0) {
        int err = errno;
        close(lfd);
        fail(C, err == EACCES ? ERR_PERMISSION : ERR_OS, "can't listen on %s: %s", P->sock, strerror(err));
    }
    fflush(stdout);
    fflush(stderr);
    pid_t child = fork();
    if (child == 0) {
        close(pfd[0]);
        setsid();
        pid_t w = fork();
        if (w != 0) {
            int v = (int)w;
            if (write(pfd[1], &v, sizeof(v)) < 0) {
                // the parent then reports that the watcher didn't start
            }
            _exit(0);
        }
        close(pfd[1]);
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGQUIT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        int keep = S->guard.audit_fd, nul = open("/dev/null", O_RDWR);
        if (nul >= 0) {
            dup2(nul, 0);
            dup2(nul, 1);
            if (keep != 2) dup2(nul, 2);
            if (nul > 2) close(nul);
        }
        close_socket(C->F);
        long max = sysconf(_SC_OPEN_MAX);
        if (max < 0 || max > 65536) max = 65536;
        for (int fd = 3; fd < max; ++fd)
            if (fd != lfd && fd != keep) close(fd);
        if (chdir("/") < 0) {
            // stays where it was
        }
        watch(C, lfd, P, seconds, line, tables);
        _exit(0);
    }
    close(lfd);
    close(pfd[1]);
    int pid = -1;
    if (child > 0) {
        while (read(pfd[0], &pid, sizeof(pid)) < 0 && errno == EINTR) {}
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
    }
    close(pfd[0]);
    if (pid <= 0) {
        unlink(P->sock);
        fail(C, ERR_OS, "can't start the process that would roll the firewall back");
    }
    return pid;
}

// Sends the batch in F->buf; with a watcher, any failure tells it to stand down (nothing changed)
static int send_watched(Ctx *C, const Paths *P, uint32_t begin_seq, uint32_t last_seq, bool watched) {
    SabfState *S = C->S;
    jmp_buf on_error, *outer = S->error_jmp;
    int sp = S->sp, depth = S->depth;
    char answer[64];
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = sp;
        S->depth = depth;
        close_socket(C->F);
        if (watched) ask_watcher(C, P, "cancel\n", answer, sizeof(answer), true);
        sabf_rethrow(S);
    }
    nl_open(C);
    int r = run_batch(C, begin_seq, last_seq, 0);
    close_socket(C->F);
    S->error_jmp = outer;
    if (r && watched) ask_watcher(C, P, "cancel\n", answer, sizeof(answer), true);
    return r;
}

// fw.confirm() and fw.rollback(): true if a change was waiting and is now confirmed or rolled back
static Value confirm_or_rollback(SabfState *S, int argc, int line, bool confirm) {
    const char *fname = confirm ? "fw.confirm" : "fw.rollback";
    expect_argc(S, fname, argc, 0, 0, line);
    Ctx C;
    init_ctx(&C, S, fname, line);
    Fw *F = C.F;
    Paths P;
    watcher_paths(&C, &P, false);
    char answer[ERROR_MAX + 100];
    double left = 0;
    int skip = 0;
    if (!ask_watcher(&C, &P, "status\n", answer, sizeof(answer), false) ||
        sscanf(answer, "pending %lf %n", &left, &skip) < 1 || skip == 0) {
        int mine = F->watcher;
        F->watcher = 0;
        if (!mine) return make_bool(0);
        // this script's change: say what happened to it
        char last[ERROR_MAX + 100] = "";
        FILE *f = fopen(P.last, "r");
        if (f) {
            if (!fgets(last, sizeof(last), f)) last[0] = '\0';
            fclose(f);
        }
        last[strcspn(last, "\n")] = '\0';
        char *end;
        long pid = strtol(last, &end, 10);
        if (pid != mine || *end != ' ')
            fail(&C, ERR_OS, "the process that would roll back the change from line %d is gone, so the change stays",
                 F->watch_line);
        const char *outcome = end + 1;
        if (strncmp(outcome, "rollback failed", 15) == 0) fail(&C, ERR_OS, "the change from line %d: %s", F->watch_line, outcome);
        if (confirm && strcmp(outcome, "rolled back at the deadline") == 0)
            fail(&C, ERR_TIMEOUT, "the change from line %d wasn't confirmed within %gs and was rolled back",
                 F->watch_line, F->watch_seconds);
        return make_bool(0);  // confirmed or rolled back by someone else
    }
    char tables[600];
    snprintf(tables, sizeof(tables), "%s", answer + skip);
    audit_begin(S, fname, line);
    for (char *t = tables; *t;) {
        char *comma = strchr(t, ',');
        if (comma) *comma = '\0';
        audit_arg(S, t, strlen(t));
        char *space = strchr(t, ' ');
        if (space) {
            *space = '\0';
            guard_fw(S, t, space + 1, line);
            *space = ' ';
        }
        if (!comma) break;
        *comma = ',';
        t = comma + 1;
    }
    if (dry_run_skip(S)) return make_bool(1);
    ask_watcher(&C, &P, confirm ? "confirm\n" : "rollback\n", answer, sizeof(answer), false);
    F->watcher = 0;
    if (strncmp(answer, "rollback failed", 15) == 0) fail(&C, ERR_OS, "%s", answer);
    if (!answer[0] && !confirm) fail(&C, ERR_OS, "no answer from the process rolling the firewall back");
    if (!answer[0] && confirm)
        fail(&C, ERR_TIMEOUT, "the change was rolled back at its deadline before it could be confirmed");
    audit_end(S, AUDIT_NO_CODE);
    return make_bool(answer[0] != '\0');
}

static Value fw_confirm(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    return confirm_or_rollback(S, argc, line, true);
}

static Value fw_rollback(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    return confirm_or_rollback(S, argc, line, false);
}

static Value fw_apply(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.apply", argc, 1, 5, line);
    Ctx C;
    init_ctx(&C, S, "fw.apply", line);
    Opts o;
    parse_opts(&C, argc > 1 ? args[1] : make_nil(), argc > 2 ? args[2] : make_nil(), argc > 3 ? args[3] : make_nil(), &o);
    double confirm = 0;
    if (argc > 4 && args[4].type != VAL_NIL) {
        if (args[4].type == VAL_BOOL || !is_number(args[4]))
            fail(&C, ERR_TYPE, "confirm takes seconds (confirm=60s), not %s", value_type_to_string(args[4].type));
        confirm = as_float(args[4]);
        if (!(confirm > 0 && confirm <= CONFIRM_MAX)) fail(&C, ERR_VALUE, "confirm must be more than 0 and at most 1d");
    }
    compile_tables(&C, args[0]);
    Fw *F = C.F;
    int nwant = F->ntables;
    for (int r = 0; r < F->nrules; ++r)
        for (int i = F->rules[r].first; i < F->rules[r].first + F->rules[r].count; ++i)
            if (F->stmts[i].kind == S_UNKNOWN) {
                const Chain *ch = &F->chains[F->rules[r].chain];
                const Table *t = &F->tables[ch->table];
                fail(&C, ERR_VALUE, "table %s %.*s, chain %.*s, rule %d: fw can't apply \"%.*s\" (an expression fw.list couldn't read)",
                     family_name(t->family), (int)t->name_len, t->name, (int)ch->name_len, ch->name, r - ch->first + 1,
                     (int)F->stmts[i].text_len, F->stmts[i].text);
            }
    audit_begin(S, "fw.apply", line);
    audit_arg(S, o.ruleset ? "mode=ruleset" : "mode=tables", o.ruleset ? 12 : 11);
    char text[300];
    for (int i = 0; i < nwant; ++i) {
        int n = snprintf(text, sizeof(text), "%s %.*s", family_name(F->tables[i].family), (int)F->tables[i].name_len,
                         F->tables[i].name);
        audit_arg(S, text, (size_t)n);
    }
    if (confirm > 0) {
        int n = snprintf(text, sizeof(text), "confirm=%g", confirm);
        audit_arg(S, text, (size_t)n);
    }
    for (int i = 0; i < nwant; ++i) guard_fw(S, family_name(F->tables[i].family), F->tables[i].name, line);
    Paths P;
    watcher_paths(&C, &P, false);
    char answer[700];
    if (ask_watcher(&C, &P, "status\n", answer, sizeof(answer), true) && strncmp(answer, "pending ", 8) == 0) {
        const char *tables = strchr(answer + 8, ' ');
        fail(&C, ERR_VALUE, "a change to %s is waiting for confirmation; fw.confirm() or fw.rollback() it first "
             "(or run sabf --fw-confirm)", tables ? tables + 1 : "the firewall");
    }
    for (int attempt = 0;; ++attempt) {
        uint32_t gen = 0;
        if (!try_read_live(&C, nwant, &o, &gen)) {
            if (dry_run_cant_read(S) && dry_run_skip(S)) return make_bool(1);
            sabf_rethrow(S);
        }
        bool changed = false;
        for (int j = 0; j < F->nlive; ++j) {
            if (!F->live[j].remove) continue;
            changed = true;
            if (attempt) continue;
            int n = snprintf(text, sizeof(text), "delete %s %s", family_name(F->live[j].family), F->live[j].name);
            audit_arg(S, text, (size_t)n);
        }
        for (int i = 0; i < nwant; ++i) changed |= F->tables[i].twin < 0 || !same_table(&C, i, F->tables[i].twin);
        if (!changed) {
            audit_arg(S, "unchanged", 9);
            if (dry_run_skip(S)) return make_bool(0);
            audit_end(S, AUDIT_NO_CODE);
            return make_bool(0);
        }
        if (dry_run_skip(S)) return make_bool(1);
        int watcher = 0;
        char tables[600] = "";
        if (confirm > 0) {  // save what's there, then start the watcher before anything changes
            F->snap_len = 0;
            nl_open(&C);
            for (int i = 0; i < nwant + F->nlive; ++i) {
                char name[260];
                int family;
                if (i < nwant) {
                    snprintf(name, sizeof(name), "%.*s", (int)F->tables[i].name_len, F->tables[i].name);
                    family = F->tables[i].family;
                } else if (F->live[i - nwant].remove) {
                    snprintf(name, sizeof(name), "%s", F->live[i - nwant].name);
                    family = F->live[i - nwant].family;
                } else {
                    continue;
                }
                save_table(&C, family, name, i >= nwant || F->tables[i].exists);
                size_t used = strlen(tables);
                snprintf(tables + used, sizeof(tables) - used, "%s%s %s", used ? "," : "", family_name(family), name);
            }
            close_socket(F);
            watcher_paths(&C, &P, true);
            watcher = start_watcher(&C, &P, confirm, line, tables);
        }
        F->len = 0;
        F->nmsgs = 0;
        size_t m = msg_begin(&C, BATCH_BEGIN, 0, 0, M_BATCH, 0);
        attr_u32(&C, BATCH_GENID, gen);
        msg_end(&C, m);
        uint32_t begin_seq = F->seq;
        for (int j = 0; j < F->nlive; ++j) {
            if (!F->live[j].remove) continue;
            m = msg_begin(&C, MSG_DELTABLE, 0, F->live[j].family, M_DELLIVE, j);
            attr_str(&C, TABLE_NAME, F->live[j].name, strlen(F->live[j].name));
            msg_end(&C, m);
        }
        for (int i = 0; i < nwant; ++i) encode_table(&C, i);
        uint32_t last_seq = F->seq;
        put_u16(F->buf + F->last_msg + 6, (uint16_t)(get_u16((const uint8_t *)F->buf + F->last_msg + 6) | NL_ACK));
        m = msg_begin(&C, BATCH_END, 0, 0, M_BATCH, 0);
        msg_end(&C, m);
        int r = send_watched(&C, &P, begin_seq, last_seq, watcher > 0);
        if (r == 0) {
            if (watcher > 0) {
                F->watcher = watcher;
                F->watch_line = line;
                F->watch_seconds = confirm;
            }
            break;
        }
        if (attempt == 4) fail(&C, ERR_OS, "the firewall kept changing while applying; try again");
    }
    audit_end(S, AUDIT_NO_CODE);
    return make_bool(1);
}

// fw.diff(tables, mode="tables", keep=nil): what fw.apply would change, as a unified diff from the
// live tables to the given ones ("" if nothing)
static Value fw_diff(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.diff", argc, 1, 3, line);
    Ctx C;
    init_ctx(&C, S, "fw.diff", line);
    Opts o;
    parse_opts(&C, argc > 1 ? args[1] : make_nil(), argc > 2 ? args[2] : make_nil(), make_bool(1), &o);
    compile_tables(&C, args[0]);
    Fw *F = C.F;
    int nwant = F->ntables;
    for (int i = 0; i < nwant; ++i) guard_fw(S, family_name(F->tables[i].family), F->tables[i].name, line);
    read_live(&C, nwant, &o, true);
    int total = F->ntables;
    const char **texts = pool_alloc(&C, sizeof(char *) * (size_t)total * 2);
    size_t *lens = pool_alloc(&C, sizeof(size_t) * (size_t)total * 2);
    for (int i = 0; i < total; ++i) {  // wanted: [live twin, wanted]; removed: [live, ""]
        bool want = i < nwant;
        texts[2 * i] = table_text(&C, want ? F->tables[i].twin : i, &lens[2 * i]);
        texts[2 * i + 1] = table_text(&C, want ? i : -1, &lens[2 * i + 1]);
    }
    scratch_reset(S);
    for (int i = 0; i < total; ++i) {
        if (i >= nwant && F->tables[i].live >= 0 && !F->live[F->tables[i].live].remove) continue;  // a wanted table's twin
        char label[300];
        snprintf(label, sizeof(label), "%s %.*s", family_name(F->tables[i].family), (int)F->tables[i].name_len,
                 F->tables[i].name);
        unified(&C, label, texts[2 * i], lens[2 * i], texts[2 * i + 1], lens[2 * i + 1]);
    }
    return make_string(S, S->scratch, S->scratch_len);
}

// ---- building rules, sets, chains and tables ----

static void set_member(SabfState *S, Value d, const char *key, Value v) {
    push(S, make_string(S, key, strlen(key)));
    dict_set(S, AS_DICT(d), S->stack[S->sp - 1], v, S->line);
    pop(S, 1);
}

// Appends {k1: v1, k2: v2} to the list at stack slot `slot` (k2 NULL: one key). t1 / t2, if not
// NULL, are text to use instead of v1 / v2. Values must be rooted.
static void add_expr(SabfState *S, int slot, const char *k1, const char *t1, Value v1, const char *k2, const char *t2,
                     Value v2) {
    int base = S->sp;
    push(S, new_dict(S));
    if (t1) {
        push(S, make_string(S, t1, strlen(t1)));
        v1 = S->stack[S->sp - 1];
    }
    if (t2) {
        push(S, make_string(S, t2, strlen(t2)));
        v2 = S->stack[S->sp - 1];
    }
    set_member(S, S->stack[base], k1, v1);
    if (k2) set_member(S, S->stack[base], k2, v2);
    list_append(S, AS_LIST(S->stack[slot]), S->stack[base]);
    S->sp = base;
}

static int version_of(Ctx *C, const char *what, Value v) {
    char err[300];
    ObjAddr a;
    switch (v.type) {
    case VAL_IP:
    case VAL_NET: return AS_ADDR(v)->version;
    case VAL_STRING:
        if (addr_from_text(AS_STRING(v)->chars, AS_STRING(v)->len, &a, err, sizeof(err)) == VAL_NIL)
            fail(C, ERR_VALUE, "%s: %s", what, err);
        return a.version;
    case VAL_LIST: {
        ObjList *l = AS_LIST(v);
        if (l->count == 0) fail(C, ERR_VALUE, "%s: empty list", what);
        int first = version_of(C, what, l->items[0]);
        for (int i = 1; i < l->count; ++i)
            if (version_of(C, what, l->items[i]) != first)
                fail(C, ERR_VALUE, "%s: a list can't mix IPv4 and IPv6 (use one rule for each)", what);
        return first;
    }
    case VAL_DICT: {
        Value t = member(v, "type");
        if (has(v, "set") && t.type == VAL_STRING) {
            if (strcmp(AS_STRING(t)->chars, "ipv4_addr") == 0) return 4;
            if (strcmp(AS_STRING(t)->chars, "ipv6_addr") == 0) return 6;
        }
        fail(C, ERR_VALUE, "%s: expected a set of addresses", what);
    }
    default:
        fail(C, ERR_TYPE, "%s must be an address, network, list or fw.set(), not %s", what, value_type_to_string(v.type));
    }
}

enum { A_ACCEPT, A_DROP, A_REJECT, A_RULE, A_RETURN, A_JUMP, A_GOTO, A_MASQ, A_SNAT, A_DNAT };
enum { K_IIF, K_OIF, K_SRC, K_DST, K_PROTO, K_SPORT, K_DPORT, K_TCP, K_UDP, K_STATE, K_LOG, K_COUNTER, K_COMMENT,
       K_EXTRA };
static const char *const rule_params[] = {"iif", "oif", "src", "dst", "proto", "sport", "dport", "tcp",
                                          "udp", "state", "log", "counter", "comment", "reset"};
static const char *const nat_params[] = {"iif", "oif", "src", "dst", "proto", "sport", "dport", "tcp",
                                         "udp", "state", "log", "counter", "comment", "port"};

static bool text_is(Value v, const char *s) {
    return v.type == VAL_STRING && strcmp(AS_STRING(v)->chars, s) == 0;
}

// fw.accept(...), fw.drop(...) and the others: keyword matchers into a rule dict
static Value friendly(SabfState *S, int action, const char *fname, int npos, int argc, Value *args, int line) {
    if (argc != npos) {
        if (npos == 0) sabf_raise(S, ERR_TYPE, line, "%s() takes only keyword arguments (tcp=22, src=...)", fname);
        sabf_raise(S, ERR_TYPE, line, "%s() takes 1 positional argument (%d given)", fname, argc);
    }
    Ctx C;
    init_ctx(&C, S, fname, line);
    C.friendly = true;
    Value *kw = args + argc;
#define GIVEN(k) (kw[k].type != VAL_NIL)
    Value nil = make_nil(), yes = make_bool(1);
    int base = S->sp;
    push(S, new_list(S, 8));
    if (GIVEN(K_IIF)) add_expr(S, base, "meta", "iifname", nil, "eq", NULL, kw[K_IIF]);
    if (GIVEN(K_OIF)) add_expr(S, base, "meta", "oifname", nil, "eq", NULL, kw[K_OIF]);
    int sv = GIVEN(K_SRC) ? version_of(&C, "src", kw[K_SRC]) : 0;
    int dv = GIVEN(K_DST) ? version_of(&C, "dst", kw[K_DST]) : 0;
    if (sv && dv && sv != dv) fail(&C, ERR_VALUE, "src is IPv%d but dst is IPv%d", sv, dv);
    if (sv) add_expr(S, base, "payload", sv == 4 ? "ip saddr" : "ip6 saddr", nil, "eq", NULL, kw[K_SRC]);
    if (dv) add_expr(S, base, "payload", dv == 4 ? "ip daddr" : "ip6 daddr", nil, "eq", NULL, kw[K_DST]);
    const char *ports = NULL;  // "tcp", "udp" or "th" (a list of protocols)
    Value dport = kw[K_DPORT];
    if (GIVEN(K_TCP) || GIVEN(K_UDP)) {
        if (GIVEN(K_TCP) && GIVEN(K_UDP))
            fail(&C, ERR_VALUE, "give tcp= or udp=, not both (for both: proto=[\"tcp\", \"udp\"], dport=...)");
        if (GIVEN(K_PROTO) || GIVEN(K_DPORT))
            fail(&C, ERR_VALUE, "tcp= and udp= stand for proto= and dport=; don't combine them");
        ports = GIVEN(K_TCP) ? "tcp" : "udp";
        dport = GIVEN(K_TCP) ? kw[K_TCP] : kw[K_UDP];
    } else if (GIVEN(K_SPORT) || GIVEN(K_DPORT)) {
        if (text_is(kw[K_PROTO], "tcp") || text_is(kw[K_PROTO], "udp")) {
            ports = text_is(kw[K_PROTO], "tcp") ? "tcp" : "udp";
        } else if (kw[K_PROTO].type == VAL_LIST) {
            add_expr(S, base, "meta", "l4proto", nil, "eq", NULL, kw[K_PROTO]);
            ports = "th";
        } else {
            fail(&C, ERR_VALUE, "sport= and dport= need proto=\"tcp\" or \"udp\" (or use tcp= / udp=)");
        }
    } else if (GIVEN(K_PROTO)) {
        add_expr(S, base, "meta", "l4proto", nil, "eq", NULL, kw[K_PROTO]);
    }
    bool tcp = (ports && strcmp(ports, "tcp") == 0) || text_is(kw[K_PROTO], "tcp");
    char field[16];
    if (ports && GIVEN(K_SPORT)) {
        snprintf(field, sizeof(field), "%s sport", ports);
        add_expr(S, base, "payload", field, nil, "eq", NULL, kw[K_SPORT]);
    }
    if (ports && dport.type != VAL_NIL) {
        snprintf(field, sizeof(field), "%s dport", ports);
        add_expr(S, base, "payload", field, nil, "eq", NULL, dport);
    }
    if (GIVEN(K_STATE)) add_expr(S, base, "ct", "state", nil, kw[K_STATE].type == VAL_LIST ? "any" : "eq", NULL, kw[K_STATE]);
    if (GIVEN(K_COUNTER)) {
        if (kw[K_COUNTER].type != VAL_BOOL) fail(&C, ERR_TYPE, "counter must be true or false");
        if (kw[K_COUNTER].as.i) add_expr(S, base, "counter", NULL, yes, NULL, NULL, nil);
    }
    if (GIVEN(K_LOG) && kw[K_LOG].type == VAL_DICT) {  // log={"prefix": ..., "group": N, "level": ...}
        Value prefix = member(kw[K_LOG], "prefix"), group = member(kw[K_LOG], "group"), level = member(kw[K_LOG], "level");
        if (AS_DICT(kw[K_LOG])->count != (prefix.type != VAL_UNDEF) + (group.type != VAL_UNDEF) + (level.type != VAL_UNDEF))
            fail(&C, ERR_VALUE, "log={...} takes the keys \"prefix\", \"group\" and \"level\"");
        add_expr(S, base, "log", NULL, prefix.type != VAL_UNDEF ? prefix : yes, NULL, NULL, nil);
        ObjList *l = AS_LIST(S->stack[base]);
        if (group.type != VAL_UNDEF) set_member(S, l->items[l->count - 1], "group", group);  // rooted by the list
        if (level.type != VAL_UNDEF) set_member(S, l->items[l->count - 1], "level", level);
    } else if (GIVEN(K_LOG) && !(kw[K_LOG].type == VAL_BOOL && !kw[K_LOG].as.i)) {
        add_expr(S, base, "log", NULL, kw[K_LOG], NULL, NULL, nil);
    }
    switch (action) {
    case A_ACCEPT: add_expr(S, base, "accept", NULL, yes, NULL, NULL, nil); break;
    case A_DROP: add_expr(S, base, "drop", NULL, yes, NULL, NULL, nil); break;
    case A_RETURN: add_expr(S, base, "return", NULL, yes, NULL, NULL, nil); break;
    case A_MASQ: add_expr(S, base, "masquerade", NULL, yes, NULL, NULL, nil); break;
    case A_JUMP: add_expr(S, base, "jump", NULL, args[0], NULL, NULL, nil); break;
    case A_GOTO: add_expr(S, base, "goto", NULL, args[0], NULL, NULL, nil); break;
    case A_SNAT:
    case A_DNAT:
        add_expr(S, base, action == A_SNAT ? "snat" : "dnat", NULL, args[0], GIVEN(K_EXTRA) ? "port" : NULL, NULL,
                 kw[K_EXTRA]);
        break;
    case A_REJECT:
        if (GIVEN(K_EXTRA) && kw[K_EXTRA].type != VAL_BOOL) fail(&C, ERR_TYPE, "reset must be true or false");
        if (GIVEN(K_EXTRA) && kw[K_EXTRA].as.i) {
            if (!tcp && (ports || GIVEN(K_PROTO))) fail(&C, ERR_VALUE, "reset=true only works for tcp");
            if (!tcp) add_expr(S, base, "meta", "l4proto", nil, "eq", "tcp", nil);
            add_expr(S, base, "reject", NULL, nil, NULL, NULL, nil);
            // replace the placeholder with the text
            push(S, make_string(S, "tcp reset", 9));
            ObjList *l = AS_LIST(S->stack[base]);
            set_member(S, l->items[l->count - 1], "reject", S->stack[S->sp - 1]);
            pop(S, 1);
        } else {
            add_expr(S, base, "reject", NULL, yes, NULL, NULL, nil);
        }
        break;
    default: break;
    }
    push(S, new_dict(S));
    Value rule = S->stack[base + 1];
    set_member(S, rule, "exprs", S->stack[base]);
    if (GIVEN(K_COMMENT)) set_member(S, rule, "comment", kw[K_COMMENT]);
#undef GIVEN
    compile_rule(&C, rule);
    S->sp = base;
    return rule;
}

static Value fw_accept(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_ACCEPT, "fw.accept", 0, argc, args, line); }
static Value fw_drop(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_DROP, "fw.drop", 0, argc, args, line); }
static Value fw_reject(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_REJECT, "fw.reject", 0, argc, args, line); }
static Value fw_rule(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_RULE, "fw.rule", 0, argc, args, line); }
static Value fw_return(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_RETURN, "fw.return_", 0, argc, args, line); }
static Value fw_masquerade(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_MASQ, "fw.masquerade", 0, argc, args, line); }
static Value fw_jump(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_JUMP, "fw.jump", 1, argc, args, line); }
static Value fw_goto(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_GOTO, "fw.goto", 1, argc, args, line); }
static Value fw_snat(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_SNAT, "fw.snat", 1, argc, args, line); }
static Value fw_dnat(SabfState *S, int argc, Value *args, int line) { return friendly(S, A_DNAT, "fw.dnat", 1, argc, args, line); }

// fw.raw(exprs, comment=nil): a rule from low-level expression dicts
static Value fw_raw(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.raw", argc, 1, 2, line);
    Ctx C;
    init_ctx(&C, S, "fw.raw", line);
    if (args[0].type != VAL_LIST) fail(&C, ERR_TYPE, "expected a list of expressions, not %s", value_type_to_string(args[0].type));
    int base = S->sp;
    push(S, new_dict(S));
    set_member(S, S->stack[base], "exprs", args[0]);
    if (argc > 1 && args[1].type != VAL_NIL) set_member(S, S->stack[base], "comment", args[1]);
    compile_rule(&C, S->stack[base]);
    Value rule = S->stack[base];
    S->sp = base;
    return rule;
}

static int infer_type(Ctx *C, Value v) {
    ObjAddr a;
    char err[300];
    switch (v.type) {
    case VAL_IP:
    case VAL_NET: return AS_ADDR(v)->version == 4 ? T_IP4 : T_IP6;
    case VAL_INT:
    case VAL_RANGE: return T_SERVICE;
    case VAL_STRING: {
        ObjString *s = AS_STRING(v);
        if (addr_from_text(s->chars, s->len, &a, err, sizeof(err)) != VAL_NIL) return a.version == 4 ? T_IP4 : T_IP6;
        if (s->len && strspn(s->chars, "0123456789-") == s->len) return T_SERVICE;
        return T_IFNAME;
    }
    default: fail(C, ERR_TYPE, "can't tell the set's type from %s; give type=", value_type_to_string(v.type));
    }
}

// fw.set(name, elements=nil, type=nil, interval=nil, timeout=nil)
static Value fw_set(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.set", argc, 1, 5, line);
    Ctx C;
    init_ctx(&C, S, "fw.set", line);
    ObjString *name = name_arg(&C, args[0], "set");
    Value elems = argc > 1 ? args[1] : make_nil(), type = argc > 2 ? args[2] : make_nil();
    Value interval = argc > 3 ? args[3] : make_nil();
    if (elems.type != VAL_NIL && elems.type != VAL_LIST) fail(&C, ERR_TYPE, "elements must be a list");
    int count = elems.type == VAL_LIST ? AS_LIST(elems)->count : 0;
    int t;
    if (type.type != VAL_NIL) {
        if (type.type != VAL_STRING || (t = type_by_name(AS_STRING(type)->chars)) < 0)
            fail(&C, ERR_VALUE, "unknown type (ipv4_addr, ipv6_addr, inet_service, ifname, mark, inet_proto...)");
    } else {
        if (count == 0) fail(&C, ERR_VALUE, "set %s: an empty set needs type= (\"ipv4_addr\", \"inet_service\"...)", name->chars);
        t = infer_type(&C, AS_LIST(elems)->items[0]);
    }
    bool iv = false;
    if (interval.type == VAL_NIL) {
        for (int i = 0; i < count; ++i) {
            Val v;
            parse_val(&C, name->chars, t, types[t].len, AS_LIST(elems)->items[i], &v, true);
            iv |= v.form != F_VALUE;
        }
    } else if (interval.type == VAL_BOOL) {
        iv = interval.as.i != 0;
    } else {
        fail(&C, ERR_TYPE, "interval must be true or false");
    }
    int base = S->sp;
    push(S, new_dict(S));
    set_member(S, S->stack[base], "set", args[0]);
    push(S, make_string(S, types[t].name, strlen(types[t].name)));
    set_member(S, S->stack[base], "type", S->stack[base + 1]);
    set_member(S, S->stack[base], "interval", make_bool(iv));
    push(S, elems.type == VAL_LIST ? list_copy(S, AS_LIST(elems)) : new_list(S, 0));
    set_member(S, S->stack[base], "elements", S->stack[base + 2]);
    if (argc > 4 && args[4].type != VAL_NIL) set_member(S, S->stack[base], "timeout", args[4]);
    named_set(&C, S->stack[base]);
    Value set = S->stack[base];
    S->sp = base;
    return set;
}

// fw.chain(name, rules=nil, hook=nil, type=nil, priority=nil, policy=nil)
static Value fw_chain(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.chain", argc, 1, 6, line);
    static const char *const keys[] = {"rules", "hook", "type", "priority", "policy"};
    Ctx C;
    init_ctx(&C, S, "fw.chain", line);
    int base = S->sp;
    push(S, new_dict(S));
    set_member(S, S->stack[base], "chain", args[0]);
    if (argc > 1 && args[1].type != VAL_NIL) set_member(S, S->stack[base], "rules", args[1]);
    else {
        push(S, new_list(S, 0));
        set_member(S, S->stack[base], "rules", S->stack[S->sp - 1]);
        pop(S, 1);
    }
    for (int i = 2; i < argc; ++i)
        if (args[i].type != VAL_NIL) set_member(S, S->stack[base], keys[i - 1], args[i]);
    Chain ch;
    chain_head(&C, S->stack[base], &ch);
    if (ch.hook >= 0) {  // store the resolved type and priority
        push(S, make_string(S, chain_types[ch.type], strlen(chain_types[ch.type])));
        set_member(S, S->stack[base], "type", S->stack[S->sp - 1]);
        pop(S, 1);
        set_member(S, S->stack[base], "priority", make_int(ch.priority));
    }
    C.chain_name = ch.name;
    C.chain_len = ch.name_len;
    Value rules = member(S->stack[base], "rules");
    for (int i = 0; i < AS_LIST(rules)->count; ++i) {
        C.rule = i + 1;
        compile_rule(&C, AS_LIST(rules)->items[i]);
    }
    Value chain = S->stack[base];
    S->sp = base;
    return chain;
}

// fw.table(name, items=nil, family="inet"): items are chains and sets
static Value fw_table(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.table", argc, 1, 3, line);
    Ctx C;
    init_ctx(&C, S, "fw.table", line);
    Value items = argc > 1 ? args[1] : make_nil();
    if (items.type != VAL_NIL && items.type != VAL_LIST) fail(&C, ERR_TYPE, "items must be a list of chains and sets");
    int base = S->sp;
    push(S, new_dict(S));
    push(S, new_list(S, 0));
    push(S, new_list(S, 0));
    set_member(S, S->stack[base], "table", args[0]);
    if (argc > 2 && args[2].type != VAL_NIL) set_member(S, S->stack[base], "family", args[2]);
    else {
        push(S, make_string(S, "inet", 4));
        set_member(S, S->stack[base], "family", S->stack[S->sp - 1]);
        pop(S, 1);
    }
    set_member(S, S->stack[base], "chains", S->stack[base + 1]);
    set_member(S, S->stack[base], "sets", S->stack[base + 2]);
    for (int i = 0; items.type == VAL_LIST && i < AS_LIST(items)->count; ++i) {
        Value it = AS_LIST(items)->items[i];
        if (it.type == VAL_DICT && has(it, "chain")) list_append(S, AS_LIST(S->stack[base + 1]), it);
        else if (it.type == VAL_DICT && has(it, "set")) list_append(S, AS_LIST(S->stack[base + 2]), it);
        else fail(&C, ERR_TYPE, "items must be chains and sets (from fw.chain() and fw.set()), not %s",
                  value_type_to_string(it.type));
    }
    compile_table(&C, S->stack[base]);
    Value table = S->stack[base];
    S->sp = base;
    return table;
}

// fw.render(tables): the tables as nft would list them
static Value fw_render(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.render", argc, 1, 1, line);
    Ctx C;
    init_ctx(&C, S, "fw.render", line);
    compile_tables(&C, args[0]);
    scratch_reset(S);
    for (int i = 0; i < C.F->ntables; ++i) render_table(S, C.F, &C.F->tables[i]);
    return make_string(S, S->scratch, S->scratch_len);
}

// ---- the IR back into dicts (fw.list) ----
// Each push_* leaves one new value on the stack.

static void put_top(SabfState *S, int dict, const char *key) {  // pops the top value into dict[key]
    set_member(S, S->stack[dict], key, S->stack[S->sp - 1]);
    pop(S, 1);
}

static void append_top(SabfState *S, int list) {
    list_append(S, AS_LIST(S->stack[list]), S->stack[S->sp - 1]);
    pop(S, 1);
}

static void push_text(SabfState *S, const char *p, size_t len) {
    push(S, make_string(S, p, len));
}

static void push_value(SabfState *S, int type, int len, const uint8_t *p) {
    const DataType *t = &types[type];
    if (type == T_IFNAME) {
        push_text(S, (const char *)p, strnlen((const char *)p, 16));
    } else if (type == T_IP4 || type == T_IP6) {
        push(S, addr_from_bytes(S, false, type == T_IP4 ? 4 : 6, 0, p));
    } else {
        uint64_t v = get_int(p, len, t->host);
        const char *name = sym_name(t->syms, (uint32_t)v);
        if (name && (!t->bitmask || (v && !(v & (v - 1))))) push_text(S, name, strlen(name));
        else push(S, make_int((int64_t)v));
    }
}

// Flags as a list of names (and a number for bits without one)
static void push_bits(SabfState *S, int type, int len, const uint8_t *p) {
    const DataType *t = &types[type];
    uint64_t v = get_int(p, len, t->host);
    int list = S->sp;
    push(S, new_list(S, 4));
    for (const Sym *s = t->syms; s && s->name && v; ++s)
        if (s->value && (v & s->value) == s->value) {
            push_text(S, s->name, strlen(s->name));
            append_top(S, list);
            v &= ~(uint64_t)s->value;
        }
    if (v) {
        push(S, make_int((int64_t)v));
        append_top(S, list);
    }
}

static void push_range(SabfState *S, int64_t start, int64_t stop) {
    ObjRange *r = (ObjRange *)alloc_obj(S, sizeof(ObjRange), VAL_RANGE);
    r->start = start;
    r->stop = stop;
    r->step = 1;
    Value v;
    v.type = VAL_RANGE;
    v.as.obj = &r->obj;
    push(S, v);
}

// Appends a..b to the list at slot: a value, a network or range when it's one, else the networks covering it
static void append_span(SabfState *S, int list, int type, int len, const uint8_t *a, const uint8_t *b) {
    if (memcmp(a, b, (size_t)len) == 0) {
        push_value(S, type, len, a);
        append_top(S, list);
        return;
    }
    if (type != T_IP4 && type != T_IP6) {
        const DataType *t = &types[type];
        push_range(S, (int64_t)get_int(a, len, t->host), (int64_t)get_int(b, len, t->host) + 1);
        append_top(S, list);
        return;
    }
    int bits = len * 8, version = type == T_IP4 ? 4 : 6;
    uint8_t cur[16], end[16];
    memcpy(cur, a, 16);
    for (;;) {  // the largest aligned block at cur that ends by b, until b is covered
        int k = 0;
        for (; k < bits; ++k) {
            int bit = bits - 1 - k;
            if (cur[bit / 8] & (0x80 >> (bit % 8))) break;
            memcpy(end, cur, 16);
            for (int j = bits - 1 - k; j < bits; ++j) end[j / 8] |= (uint8_t)(0x80 >> (j % 8));
            if (memcmp(end, b, (size_t)len) > 0) break;
        }
        memcpy(end, cur, 16);
        for (int j = bits - k; j < bits; ++j) end[j / 8] |= (uint8_t)(0x80 >> (j % 8));
        push(S, k ? addr_from_bytes(S, true, version, bits - k, cur) : addr_from_bytes(S, false, version, 0, cur));
        append_top(S, list);
        if (memcmp(end, b, (size_t)len) >= 0) return;
        memcpy(cur, end, 16);
        increment(cur, len);
    }
}

// Milliseconds as seconds: an int when whole
static Value seconds_value(uint64_t ms) {
    return ms % 1000 == 0 ? make_int((int64_t)(ms / 1000)) : make_float((double)ms / 1000);
}

static void push_elems(SabfState *S, const Fw *F, const FwSet *s) {
    int list = S->sp;
    push(S, new_list(S, s->count));
    for (int i = 0; s->type >= 0 && i < s->count; ++i) {
        const Elem *e = &F->elems[s->first + i];
        append_span(S, list, s->type, s->len, e->a, e->b);
    }
}

static void push_true(SabfState *S, int d, const char *key) {
    push(S, make_bool(1));
    put_top(S, d, key);
}

// One statement as an expression dict; sets: a list with the table's set dicts (nil for anonymous ones)
static void push_stmt(SabfState *S, const Fw *F, const Table *t, const Stmt *st, int sets) {
    int d = S->sp;
    push(S, new_dict(S));
    switch (st->kind) {
    case S_MATCH: {
        const Field *f = &fields[st->field];
        const DataType *ty = &types[f->type];
        push_text(S, f->key, strlen(f->key));
        put_top(S, d, f->kind == K_META ? "meta" : f->kind == K_CT ? "ct" : "payload");
        const char *op = op_keys[st->op <= CMP_GE ? st->op : 0];
        switch (st->form) {
        case F_VALUE: push_value(S, f->type, f->len, st->a); break;
        case F_PREFIX: push(S, addr_from_bytes(S, true, f->type == T_IP4 ? 4 : 6, st->prefix, st->a)); break;
        case F_WILD: {
            char buf[17];
            snprintf(buf, sizeof(buf), "%.*s*", st->len < 15 ? st->len : 15, (const char *)st->a);
            push_text(S, buf, strlen(buf));
            break;
        }
        case F_RANGE: {
            if (f->type == T_IP4 || f->type == T_IP6) {
                int list = S->sp;
                push(S, new_list(S, 2));
                append_span(S, list, f->type, f->len, st->a, st->b);
            } else {
                push_range(S, (int64_t)get_int(st->a, f->len, ty->host), (int64_t)get_int(st->b, f->len, ty->host) + 1);
            }
            break;
        }
        case F_SET:
            if (F->sets[st->set].name) push(S, AS_LIST(S->stack[sets])->items[st->set - t->first_set]);
            else push_elems(S, F, &F->sets[st->set]);
            break;
        case F_ANY: {
            uint64_t v = get_int(st->a, f->len, ty->host);
            if (st->op == CMP_EQ && (v & (v - 1))) {
                op = "any";
                push_bits(S, f->type, f->len, st->a);
            } else {
                push_value(S, f->type, f->len, st->a);
            }
            break;
        }
        case F_MASK:
            push(S, make_int((int64_t)get_int(st->a, f->len, ty->host)));
            put_top(S, d, op);
            push(S, make_int((int64_t)get_int(st->b, f->len, ty->host)));
            op = "mask";
            break;
        }
        put_top(S, d, op);
        break;
    }
    case S_VERDICT: {
        static const char *const names[] = {"drop", "accept"};
        if (st->num == V_DROP || st->num == V_ACCEPT) push_true(S, d, names[st->num]);
        else if (st->num == V_CONTINUE) push_true(S, d, "continue");
        else if (st->num == V_RETURN) push_true(S, d, "return");
        else {
            push_text(S, st->text ? st->text : "", st->text ? st->text_len : 0);
            put_top(S, d, st->num == V_JUMP ? "jump" : "goto");
        }
        break;
    }
    case S_COUNTER: push_true(S, d, "counter"); break;
    case S_NOTRACK: push_true(S, d, "notrack"); break;
    case S_MASQ: push_true(S, d, "masquerade"); break;
    case S_LOG:
        if (st->text) push_text(S, st->text, st->text_len);
        else push(S, make_bool(1));
        put_top(S, d, "log");
        if (st->num != 4) {
            push_text(S, log_levels[st->num], strlen(log_levels[st->num]));
            put_top(S, d, "level");
        }
        if (st->num2 >= 0) {
            push(S, make_int(st->num2));
            put_top(S, d, "group");
        }
        break;
    case S_REJECT: {
        const char *name = sym_name(reject_codes(t->family, st->num), (uint32_t)st->num2);
        if (st->num == 1) push_text(S, "tcp reset", 9);
        else if (name && strcmp(name, "port-unreachable") != 0) push_text(S, name, strlen(name));
        else push(S, make_bool(1));
        put_top(S, d, "reject");
        break;
    }
    case S_NAT:
        push(S, addr_from_bytes(S, false, st->num2 == FAM_IP ? 4 : 6, 0, st->a));
        put_top(S, d, st->num == 0 ? "snat" : "dnat");
        if (st->prefix > 0) {
            push(S, make_int((int64_t)get_int(st->b, 2, false)));
            put_top(S, d, "port");
        }
        break;
    case S_SET:
        push_text(S, "mark", 4);
        put_top(S, d, fields[st->field].kind == K_META ? "meta" : "ct");
        push(S, make_int((int64_t)get_int(st->a, 4, true)));
        put_top(S, d, "set");
        break;
    default:
        push_text(S, st->text, st->text_len);
        put_top(S, d, "unsupported");
        break;
    }
}

static void push_table(SabfState *S, const Fw *F, int ti) {
    const Table *t = &F->tables[ti];
    int d = S->sp;
    push(S, new_dict(S));
    push_text(S, t->name, t->name_len);
    put_top(S, d, "table");
    const char *fam = family_name(t->family);
    push_text(S, fam, strlen(fam));
    put_top(S, d, "family");
    int sets = S->sp;  // every set of the table, nil for anonymous ones
    push(S, new_list(S, t->nsets));
    int named = S->sp;
    push(S, new_list(S, t->nsets));
    for (int i = t->first_set; i < t->first_set + t->nsets; ++i) {
        const FwSet *s = &F->sets[i];
        if (!s->name || s->type < 0) {  // anonymous, or a map or other set fw can't show (its rules say so)
            push(S, make_nil());
            append_top(S, sets);
            continue;
        }
        int sd = S->sp;
        push(S, new_dict(S));
        push_text(S, s->name, s->name_len);
        put_top(S, sd, "set");
        if (s->type >= 0) push_text(S, types[s->type].name, strlen(types[s->type].name));
        else push(S, make_nil());
        put_top(S, sd, "type");
        push(S, make_bool(s->interval));
        put_top(S, sd, "interval");
        if (s->timeout) {  // its elements are bans (fw.bans), not part of the table's definition
            push(S, new_list(S, 0));
            put_top(S, sd, "elements");
            push(S, seconds_value(s->timeout));
            put_top(S, sd, "timeout");
        } else {
            push_elems(S, F, s);
            put_top(S, sd, "elements");
        }
        push(S, S->stack[sd]);
        append_top(S, sets);
        append_top(S, named);
    }
    int chains = S->sp;
    push(S, new_list(S, t->nchains));
    for (int c = t->first_chain; c < t->first_chain + t->nchains; ++c) {
        const Chain *ch = &F->chains[c];
        int cd = S->sp;
        push(S, new_dict(S));
        push_text(S, ch->name, ch->name_len);
        put_top(S, cd, "chain");
        int rules = S->sp;
        push(S, new_list(S, ch->count));
        for (int r = ch->first; r < ch->first + ch->count; ++r) {
            const Rule *rule = &F->rules[r];
            int rd = S->sp;
            push(S, new_dict(S));
            int exprs = S->sp;
            push(S, new_list(S, rule->count));
            for (int i = rule->first; i < rule->first + rule->count; ++i) {
                if (F->stmts[i].implicit) continue;
                push_stmt(S, F, t, &F->stmts[i], sets);
                append_top(S, exprs);
            }
            put_top(S, rd, "exprs");
            if (rule->comment) {
                push_text(S, rule->comment, rule->comment_len);
                put_top(S, rd, "comment");
            }
            append_top(S, rules);
        }
        put_top(S, cd, "rules");
        if (ch->hook >= 0) {
            const char *hook = ch->hook < 5 ? hook_names[ch->hook] : "unknown";
            push_text(S, hook, strlen(hook));
            put_top(S, cd, "hook");
            push_text(S, chain_types[ch->type], strlen(chain_types[ch->type]));
            put_top(S, cd, "type");
            push(S, make_int(ch->priority));
            put_top(S, cd, "priority");
            push_text(S, ch->policy == V_DROP ? "drop" : "accept", ch->policy == V_DROP ? 4 : 6);
            put_top(S, cd, "policy");
        }
        append_top(S, chains);
    }
    put_top(S, d, "chains");
    put_top(S, d, "sets");  // the named ones
    pop(S, 1);               // the list of all sets
}

// fw.list(table=nil): the live tables as fw.table() builds them (all, or the one named "family
// name" / "family:name" / "name" for inet: nil if it doesn't exist)
// A table named as "inet filter", "inet:filter" or "filter" (inet): its family, and its name in name
static int table_arg(Ctx *C, Value v, char name[257]) {
    if (v.type != VAL_STRING) fail(C, ERR_TYPE, "expected a table name such as \"inet filter\", not %s", value_type_to_string(v.type));
    const char *text = AS_STRING(v)->chars, *sep = strpbrk(text, " :");
    char fam[16] = "inet";
    if (sep && (size_t)(sep - text) < sizeof(fam)) snprintf(fam, sizeof(fam), "%.*s", (int)(sep - text), text);
    snprintf(name, 257, "%s", sep ? sep + 1 : text);
    int family = family_by_name(fam);
    if (family < 0 || !valid_name(name, strlen(name))) fail(C, ERR_VALUE, "expected a table name such as \"inet filter\", not \"%s\"", text);
    return family;
}

static Value fw_list(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.list", argc, 0, 1, line);
    Ctx C;
    init_ctx(&C, S, "fw.list", line);
    Fw *F = C.F;
    int family = 0;
    char name[257] = "";
    if (argc && args[0].type != VAL_NIL) {
        family = table_arg(&C, args[0], name);
        guard_fw(S, family_name(family), name, line);
    } else if (S->guard.restricted && !S->guard.all[GUARD_FW]) {
        sabf_raise(S, ERR_NOT_ALLOWED, line, "Not allowed to list every firewall table (see --allow-fw), name one: fw.list(\"inet filter\")");
    }
    nl_open(&C);
    request(&C, MSG_GETTABLE, NL_DUMP, 0, NULL, NULL, take_table);
    for (int j = 0; j < F->nlive; ++j)
        if (!family || (F->live[j].family == family && strcmp(F->live[j].name, name) == 0)) read_table(&C, j);
    close_socket(F);
    if (family) {
        if (!F->ntables) return make_nil();
        push_table(S, F, 0);
        Value v = S->stack[S->sp - 1];
        pop(S, 1);
        return v;
    }
    int list = S->sp;
    push(S, new_list(S, F->ntables));
    for (int i = 0; i < F->ntables; ++i) {
        push_table(S, F, i);
        append_top(S, list);
    }
    Value v = S->stack[list];
    S->sp = list;
    return v;
}

// ---- bans: the elements of a set with a timeout, changed in place ----

// Reads set name of table family/name (as table 0) and, if elems, its elements; it must be a set with
// a timeout. -1 if the table or set isn't there. Leaves the socket open.
static int ban_set(Ctx *C, int family, const char *table, const ObjString *name, bool elems) {
    Fw *F = C->F;
    nl_open(C);
    request(C, MSG_GETTABLE, NL_DUMP, 0, NULL, NULL, take_table);
    int j = 0;
    while (j < F->nlive && (F->live[j].family != family || strcmp(F->live[j].name, table) != 0)) ++j;
    if (j == F->nlive) return -1;
    GROW(C, F->tables, F->ntables, F->ctables);
    Table *t = &F->tables[F->ntables++];
    memset(t, 0, sizeof(*t));
    t->family = family;
    t->name = F->live[j].name;
    t->name_len = strlen(t->name);
    t->live = j;
    t->twin = -1;
    F->cur = 0;
    request(C, MSG_GETSET, NL_DUMP, family, table, NULL, take_set);
    int si = 0;
    while (si < F->nsets && (!F->sets[si].name || F->sets[si].name_len != name->len ||
                             memcmp(F->sets[si].name, name->chars, name->len) != 0))
        ++si;
    if (si == F->nsets) return -1;
    F->tables[0].nsets = F->nsets;
    if (!F->sets[si].timeout)
        fail(C, ERR_VALUE, "set %s in table %s %s has no timeout; bans go in a set made with fw.set(..., timeout=)",
             name->chars, family_name(family), table);
    if (F->sets[si].type < 0) fail(C, ERR_VALUE, "set %s in table %s %s is a kind of set fw doesn't support", name->chars,
                                   family_name(family), table);
    if (elems) {
        F->cur = si;
        F->sets[si].first = F->nelems;
        request(C, MSG_GETSETELEM, NL_DUMP, family, table, F->sets[si].kname, take_elems);
        finish_set(F, si);
    }
    return si;
}

static void no_set(Ctx *C, int family, const char *table, const ObjString *name) {
    for (int j = 0; j < C->F->nlive; ++j)
        if (C->F->live[j].family == family && strcmp(C->F->live[j].name, table) == 0)
            fail(C, ERR_VALUE, "table %s %s has no set %s", family_name(family), table, name->chars);
    fail(C, ERR_VALUE, "there's no table %s %s", family_name(family), table);
}

enum { BAN_ADD, BAN_REPLACE, BAN_DELETE };

// One batch: adds element e to set si (an error if it's there), replaces it, or deletes it. Returns 0,
// or the error pass.
static int send_elem(Ctx *C, int si, const Elem *e, uint64_t timeout, int how, int pass) {
    static const uint8_t zero[16];
    Fw *F = C->F;
    F->len = 0;
    F->nmsgs = 0;
    size_t m = msg_begin(C, BATCH_BEGIN, 0, 0, M_BATCH, 0);
    msg_end(C, m);
    uint32_t begin_seq = F->seq;
    ElemMsg em = {.set = si, .type = MSG_DELSETELEM, .flags = -1, .began = true};
    if (how != BAN_ADD) add_elem(C, &em, e, 0, 0);
    if (em.msg) {
        nest_end(C, em.list);
        msg_end(C, em.msg);
    }
    if (how != BAN_DELETE) {
        // an interval set's end key 0 may be there already; the element itself may not (NL_EXCL)
        if (F->sets[si].interval && memcmp(e->a, zero, 16) != 0) {
            ElemMsg z = {.set = si};
            add_key(C, &z, zero, true, 0, 0);
            nest_end(C, z.list);
            msg_end(C, z.msg);
        }
        ElemMsg a = {.set = si, .flags = NL_CREATE | NL_EXCL, .began = true};
        add_elem(C, &a, e, timeout, 0);
        nest_end(C, a.list);
        msg_end(C, a.msg);
    }
    uint32_t last_seq = F->seq;
    put_u16(F->buf + F->last_msg + 6, (uint16_t)(get_u16((const uint8_t *)F->buf + F->last_msg + 6) | NL_ACK));
    m = msg_begin(C, BATCH_END, 0, 0, M_BATCH, 0);
    msg_end(C, m);
    return run_batch(C, begin_seq, last_seq, pass);
}

// fw.ban(table, set, elem, timeout=nil) / fw.unban(table, set, elem): elem into or out of a set with a
// timeout. fw.ban returns false if elem was there (its timeout starts again), fw.unban if it wasn't.
static Value change_ban(SabfState *S, int argc, Value *args, int line, bool ban) {
    const char *fname = ban ? "fw.ban" : "fw.unban";
    expect_argc(S, fname, argc, 3, ban ? 4 : 3, line);
    Ctx C;
    init_ctx(&C, S, fname, line);
    Fw *F = C.F;
    char table[257], text[300];
    int family = table_arg(&C, args[0], table);
    ObjString *name = name_arg(&C, args[1], "set");
    uint64_t timeout = ban && argc > 3 && args[3].type != VAL_NIL ? timeout_ms(&C, args[3], "") : 0;
    audit_begin(S, fname, line);
    int n = snprintf(text, sizeof(text), "%s %s", family_name(family), table);
    audit_arg(S, text, (size_t)n);
    audit_arg(S, name->chars, name->len);
    audit_arg_value(S, args[2]);
    if (timeout) {
        n = snprintf(text, sizeof(text), "timeout=%g", (double)timeout / 1000);
        audit_arg(S, text, (size_t)n);
    }
    guard_fw(S, family_name(family), table, line);
    int si = 0;
    Attempt at = {.family = family, .table = table, .name = name};
    bool read = attempt(&C, attempt_ban, &at);
    si = at.si;
    // a dry run that can't read the firewall, or where the set isn't there (the fw.apply making it was
    // skipped too), can't tell: it would change something
    if (!read && dry_run_cant_read(S) && dry_run_skip(S)) return make_bool(1);
    if (!read) sabf_rethrow(S);
    if (si < 0 && dry_run_skip(S)) {
        close_socket(F);
        return make_bool(1);
    }
    if (si < 0) no_set(&C, family, table, name);
    const FwSet *s = &F->sets[si];
    snprintf(text, sizeof(text), "set %s", name->chars);
    Val v;
    parse_val(&C, text, s->type, s->len, args[2], &v, true);
    if (v.form != F_VALUE && !s->interval) {
        char d[64];
        describe(args[2], d, sizeof(d));
        fail(&C, ERR_VALUE, "%s: %s is a range, and the set isn't an interval set", text, d);
    }
    Elem e;
    memset(&e, 0, sizeof(e));
    memcpy(e.a, v.a, 16);
    memcpy(e.b, v.form == F_VALUE ? v.a : v.b, 16);
    if (dry_run_skip(S)) {
        close_socket(F);
        return make_bool(1);
    }
    bool done;
    if (ban) {
        int r = send_elem(&C, si, &e, timeout, BAN_ADD, EEXIST);
        if (r == EEXIST && send_elem(&C, si, &e, timeout, BAN_REPLACE, ENOENT) == ENOENT) {
            char d[64];
            describe(args[2], d, sizeof(d));
            fail(&C, ERR_VALUE, "%s: %s overlaps an element that's there", text, d);
        }
        done = r == 0;
    } else {
        done = send_elem(&C, si, &e, 0, BAN_DELETE, ENOENT) == 0;
    }
    close_socket(F);
    audit_end(S, AUDIT_NO_CODE);
    return make_bool(done);
}

static Value fw_ban(SabfState *S, int argc, Value *args, int line) {
    return change_ban(S, argc, args, line, true);
}

static Value fw_unban(SabfState *S, int argc, Value *args, int line) {
    return change_ban(S, argc, args, line, false);
}

// fw.bans(table, set): the elements of a set with a timeout, as [{"elem", "timeout", "expires"}] (seconds)
static Value fw_bans(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "fw.bans", argc, 2, 2, line);
    Ctx C;
    init_ctx(&C, S, "fw.bans", line);
    Fw *F = C.F;
    char table[257];
    int family = table_arg(&C, args[0], table);
    ObjString *name = name_arg(&C, args[1], "set");
    guard_fw(S, family_name(family), table, line);
    int si = ban_set(&C, family, table, name, true);
    close_socket(F);
    if (si < 0) no_set(&C, family, table, name);
    const FwSet *s = &F->sets[si];
    int list = S->sp;
    push(S, new_list(S, s->count));
    for (int i = 0; i < s->count; ++i) {
        const Elem *e = &F->elems[s->first + i];
        int d = S->sp;
        push(S, new_dict(S));
        int span = S->sp;  // one value, or the networks covering a range that isn't one
        push(S, new_list(S, 1));
        append_span(S, span, s->type, s->len, e->a, e->b);
        if (AS_LIST(S->stack[span])->count == 1) S->stack[span] = AS_LIST(S->stack[span])->items[0];
        put_top(S, d, "elem");
        push(S, seconds_value(e->timeout));
        put_top(S, d, "timeout");
        push(S, seconds_value(e->expires));
        put_top(S, d, "expires");
        append_top(S, list);
    }
    Value v = S->stack[list];
    S->sp = list;
    return v;
}

void define_fw(SabfState *S) {
    static const char *const raw_params[] = {NULL, "comment"};
    static const char *const set_params[] = {NULL, "elements", "type", "interval", "timeout"};
    static const char *const chain_params[] = {NULL, "rules", "hook", "type", "priority", "policy"};
    static const char *const table_params[] = {NULL, "items", "family"};
    static const char *const apply_params[] = {NULL, "mode", "keep", "takeover", "confirm"};
    static const char *const diff_params[] = {NULL, "mode", "keep"};
    static const char *const ban_params[] = {NULL, NULL, NULL, "timeout"};
    static const char *const packets_params[] = {NULL, "timeout"};
    static const BuiltinSpec specs[] = {
        {"accept", fw_accept, rule_params, 13, true},
        {"drop", fw_drop, rule_params, 13, true},
        {"reject", fw_reject, rule_params, 14, true},
        {"rule", fw_rule, rule_params, 13, true},
        {"return_", fw_return, rule_params, 13, true},
        {"masquerade", fw_masquerade, rule_params, 13, true},
        {"jump", fw_jump, rule_params, 13, true},
        {"goto", fw_goto, rule_params, 13, true},
        {"snat", fw_snat, nat_params, 14, true},
        {"dnat", fw_dnat, nat_params, 14, true},
        {"raw", fw_raw, raw_params, 2, false},
        {"set", fw_set, set_params, 5, false},
        {"chain", fw_chain, chain_params, 6, false},
        {"table", fw_table, table_params, 3, false},
        {"render", fw_render, NULL, 0, false},
        {"apply", fw_apply, apply_params, 5, false},
        {"confirm", fw_confirm, NULL, 0, false},
        {"rollback", fw_rollback, NULL, 0, false},
        {"diff", fw_diff, diff_params, 3, false},
        {"list", fw_list, NULL, 0, false},
        {"ban", fw_ban, ban_params, 4, false},
        {"unban", fw_unban, NULL, 0, false},
        {"bans", fw_bans, NULL, 0, false},
        {"packets", fw_packets, packets_params, 2, false},
    };
    define_namespace(S, "fw", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}
