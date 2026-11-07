// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The net namespace: net.tcp_check(host, port, timeout=3s), which says whether something accepts
// TCP connections there, and net.resolve(host), the host's addresses. net.ip() and net.cidr() are
// in ip.c. Both are checked against
// --allow-net (guard_net), since even a DNS lookup can carry data out.

#define _XOPEN_SOURCE 700  // getaddrinfo

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "lang.h"

#define ADDRESSES_MAX 64
#define HOST_MAX 253

// The host argument, without the brackets of "[::1]", into buf (HOST_MAX + 1 bytes)
static const char *host_arg(SabfState *S, const char *fname, Value v, char *buf, int line) {
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() host must be a string, not %s", fname, value_type_to_string(v.type));
    ObjString *s = AS_STRING(v);
    const char *p = s->chars;
    size_t len = s->len;
    if (len >= 2 && p[0] == '[' && p[len - 1] == ']') {
        p++;
        len -= 2;
    }
    if (len == 0 || len > HOST_MAX || memchr(p, 0, len))
        sabf_raise(S, ERR_VALUE, line, "%s(): invalid host name \"%.300s\"", fname, s->chars);
    memcpy(buf, p, len);
    buf[len] = 0;
    return buf;
}

// Tries to connect to one address before the deadline; true if it accepted
static bool try_connect(const struct addrinfo *ai, double deadline) {
    int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) return false;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    bool ok = false;
    if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
        ok = true;
    } else if (errno == EINPROGRESS) {
        for (;;) {
            double left = deadline - monotonic_seconds();
            if (left <= 0) break;
            struct pollfd p = {fd, POLLOUT, 0};
            int n = poll(&p, 1, (int)ceil(left * 1000));
            if (n < 0 && errno == EINTR) continue;
            if (n > 0) {
                int err = 0;
                socklen_t len = sizeof(err);
                ok = getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0;
            }
            break;
        }
    }
    close(fd);
    return ok;
}

// net.tcp_check(host, port, timeout=3s): true if a TCP connection to host:port succeeds within the
// timeout (trying each of the host's addresses in turn), false if it's refused, times out, or the
// host is unknown. Nothing is sent. The DNS lookup itself can't be cut short by the timeout; the
// resolver has its own (see resolv.conf).
static Value net_tcp_check(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "net.tcp_check", argc, 2, 3, line);
    char name[HOST_MAX + 1];
    const char *host = host_arg(S, "net.tcp_check", args[0], name, line);
    if (args[1].type != VAL_INT)
        sabf_raise(S, ERR_TYPE, line, "net.tcp_check() port must be an int, not %s", value_type_to_string(args[1].type));
    if (args[1].as.i < 1 || args[1].as.i > 65535)
        sabf_raise(S, ERR_VALUE, line, "net.tcp_check() port must be 1 to 65535, not %lld", (long long)args[1].as.i);
    int port = (int)args[1].as.i;
    double timeout = 3;
    if (argc > 2 && args[2].type != VAL_NIL) {
        if (!is_number(args[2]) || args[2].type == VAL_BOOL)
            sabf_raise(S, ERR_TYPE, line, "net.tcp_check() timeout must be a number of seconds, not %s",
                       value_type_to_string(args[2].type));
        timeout = as_float(args[2]);
        if (!(timeout > 0) || timeout > 1e6)
            sabf_raise(S, ERR_VALUE, line, "net.tcp_check() timeout must be more than 0 and at most 1000000 seconds");
    }
    guard_net(S, host, port, line);

    double deadline = limit_deadline(S, monotonic_seconds() + timeout, line);  // cut to a serve hook's limit
    char service[8];
    snprintf(service, sizeof(service), "%d", port);
    struct addrinfo hints, *list = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    fflush(stdout);
    if (getaddrinfo(host, service, &hints, &list) != 0) return make_bool(false);
    bool ok = false;
    for (struct addrinfo *ai = list; ai && !ok && monotonic_seconds() < deadline; ai = ai->ai_next) ok = try_connect(ai, deadline);
    freeaddrinfo(list);
    if (!ok && S->deadline != 0) deadline_check(S, line);  // false because a serve hook ran out of time
    return make_bool(ok);
}

// net.resolve(host): the host's addresses as strings, IPv4 and IPv6, in the resolver's order of
// preference, without repeats. An unknown host is an OSError.
static Value net_resolve(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "net.resolve", argc, 1, 1, line);
    char name[HOST_MAX + 1];
    const char *host = host_arg(S, "net.resolve", args[0], name, line);
    guard_net(S, host, 0, line);

    struct addrinfo hints, *list = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;  // one entry per address, not one per socket type
    fflush(stdout);
    int status = getaddrinfo(host, NULL, &hints, &list);
    if (status != 0) {
        int err = errno;
        const char *what = status == EAI_SYSTEM ? strerror(err) : gai_strerror(status);
        sabf_raise(S, ERR_OS, line, "net.resolve(): can't resolve \"%.300s\": %s", host, what);
    }
    // Copy the addresses out first: nothing may raise while the list is held
    char found[ADDRESSES_MAX][INET6_ADDRSTRLEN];
    int count = 0;
    for (struct addrinfo *ai = list; ai && count < ADDRESSES_MAX; ai = ai->ai_next) {
        const void *addr;
        if (ai->ai_family == AF_INET) addr = &((struct sockaddr_in *)ai->ai_addr)->sin_addr;
        else if (ai->ai_family == AF_INET6) addr = &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
        else continue;
        if (!inet_ntop(ai->ai_family, addr, found[count], INET6_ADDRSTRLEN)) continue;
        bool repeat = false;
        for (int i = 0; i < count && !repeat; ++i) repeat = strcmp(found[i], found[count]) == 0;
        if (!repeat) count++;
    }
    freeaddrinfo(list);

    Value result = new_list(S, count);
    push(S, result);
    for (int i = 0; i < count; ++i) {
        push(S, make_string(S, found[i], strlen(found[i])));
        list_append(S, AS_LIST(result), S->stack[S->sp - 1]);
        pop(S, 1);
    }
    pop(S, 1);
    return result;
}

void define_net(SabfState *S) {
    static const char *const check_params[] = {"host", "port", "timeout"};
    static const char *const cidr_params[] = {NULL, "strict"};
#ifndef SABF_CORE
    static const char *const link_params[] = {"link", "family"};
    static const char *const route_params[] = {"family", "table"};
#endif
    static const BuiltinSpec specs[] = {
        {"tcp_check", net_tcp_check, check_params, 3, false},
        {"resolve", net_resolve, NULL, 0, false},
        {"ip", native_net_ip, NULL, 0, false},
        {"cidr", native_net_cidr, cidr_params, 2, false},
#ifndef SABF_CORE  // the netlink ones: check_built() names them in a core build
        {"conntrack", net_conntrack, conntrack_params, 7, true},
        {"conntrack_drop", net_conntrack_drop, conntrack_params, 8, true},
        {"links", net_links, NULL, 0, false},
        {"link", net_link, NULL, 0, false},
        {"addresses", net_addresses, link_params, 2, false},
        {"routes", net_routes, route_params, 2, false},
        {"route_to", net_route_to, NULL, 0, false},
        {"neighbors", net_neighbors, link_params, 2, false},
        {"sockets", net_sockets, sockets_params, 8, true},
        {"link_set", net_link_set, link_set_params, 6, true},
        {"addr_add", net_addr_add, addr_add_params, 2, true},
        {"addr_del", net_addr_del, addr_del_params, 1, true},
        {"route_add", net_route_add, route_add_params, 7, true},
        {"route_del", net_route_del, route_del_params, 6, true},
        {"link_add", net_link_add, link_add_params, 12, true},
        {"link_del", net_link_del, link_del_params, 1, true},
        {"neighbor_add", net_neighbor_add, neighbor_add_params, 1, true},
        {"neighbor_del", net_neighbor_del, neighbor_del_params, 1, true},
        {"confirm", net_confirm, NULL, 0, false},
        {"rollback", net_rollback, NULL, 0, false},
#endif
    };
    define_namespace(S, "net", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}
