# net: reaching hosts and reading the network

The `net` namespace checks whether hosts can be reached, and reads the machine's network state from the kernel:
links, addresses, routes, neighbors, sockets and tracked connections. It talks to the kernel over netlink, as `ip`
and `ss` do, so it needs neither of them and gives dicts instead of text to parse. IP address and network values,
from `net.ip()` and `net.cidr()`, have [their own page](ip.md), and the functions that change the network are in
[Changing the network](netcfg.md).

Reading the network state needs no privileges, apart from [`net.conntrack()`](#netconntrack). The functions that
read it aren't in a core build (`make MODULES=core`): there they raise an ImportError. Under `--sandbox`,
`net.tcp_check()` and `net.resolve()` need `--allow-net` for the host, and reading the state needs
`--allow-sys=net`.

Addresses in the results are [IP values](ip.md), so `addr in net.cidr("10.0.0.0/8")` works on them, and a
`family` is `"ip"` for IPv4 or `"ip6"` for IPv6, as in nftables. A function that takes `family=` gives both
families without it. Names are the kernel's, written as `ip` writes them: `"up"`, `"global"`, `"permanent"`.

The examples that read the network state run in an empty network namespace, which they first fill with a dummy
link and an address, so their output is the same everywhere. On a real machine you would only read.

Signatures are written as in [Built-in functions](builtins.md): `name=value` can also be given by name.

## Reaching hosts

### net.tcp_check

`net.tcp_check(host, port, timeout=3s)`

`true` if a TCP connection to the port can be made within the timeout, else `false`: a refused connection, a
timeout, an unreachable network and an unknown host are all `false`, and only wrong arguments raise. It tries
each address the host name resolves to, until one answers or the time is up. The connection is closed straight
away and nothing is sent, so this checks that something listens, not that it works. The name lookup itself isn't
bounded by the timeout. Every argument can also be given by name: `net.tcp_check(host="db1", port=5432)`.
Together with [`wait_for()`](run.md#wait_for), this waits for a service to come up.

```sabf
print(net.tcp_check("127.0.0.1", 1, timeout=1s), net.tcp_check("no-such-host.invalid", 80))
```

```output
false false
```

### net.resolve

`net.resolve(host)`

The host's addresses, as a list of strings without repeats, from the system's resolver: `/etc/hosts` and DNS, as
the machine is set up. An address is given back as it is, and an IPv6 address may be in brackets. A host that
can't be resolved is an OSError.

```sabf
print(net.resolve("127.0.0.1"), net.resolve("[::1]"), "127.0.0.1" in net.resolve("localhost"))
net.resolve("no-such-host.invalid")
```

```output
["127.0.0.1"] ["::1"] true
[stderr]
OSError: net.resolve(): can't resolve "no-such-host.invalid": ... on line 2
[exit 1]
```

## Reading the network state

### net.links

`net.links()`

Every network link (interface), as a list of dicts:

| Key | Holds |
|---|---|
| `index` | the kernel's number for the link |
| `name` | its name, such as `"eth0"` |
| `kind` | the kind of a virtual link (`"dummy"`, `"bridge"`, `"vlan"`, `"veth"`, `"bond"`, ...), else `nil` |
| `type` | the hardware type: `"ether"`, `"loopback"`, ... |
| `mac` | the hardware address as text, or `nil` |
| `mtu` | the MTU |
| `up` | `true` if the link is set up |
| `carrier` | `true` if it has a carrier: a cable is plugged in, or the virtual link is ready |
| `state` | the operational state: `"up"`, `"down"`, `"lowerlayerdown"`, `"dormant"`, `"unknown"` and so on |
| `master` | the name of the bridge or bond the link belongs to, or `nil` |
| `stats` | counters: `rx_packets`, `rx_bytes`, `rx_errors`, `rx_dropped`, and the same with `tx_` for sending |

<!-- needs: full, netns -->
```sabf
net.link_set("lo", up=true)
net.link_add("dummy0", "dummy", mac="02:00:00:00:00:10", up=true)
for link in net.links():
    print(link["index"], link["name"], link["kind"], link["type"], link["mac"], link["mtu"], link["up"])
```

```output
1 lo nil loopback 00:00:00:00:00:00 65536 true
2 dummy0 dummy ether 02:00:00:00:00:10 1500 true
```

### net.link

`net.link(name)`

The link with that name, as a dict like those of [`net.links()`](#netlinks), or `nil` if there is none.

<!-- needs: full, netns -->
```sabf
lo = net.link("lo")
print(lo["type"], lo["up"], lo["stats"]["rx_bytes"], net.link("eth9"))
```

```output
loopback false 0 nil
```

### net.addresses

`net.addresses(link=nil, family=nil)`

The addresses on every link, or on one link, as a list of dicts. An unknown link name is a ValueError.

| Key | Holds |
|---|---|
| `link` | the link's name |
| `family` | `"ip"` or `"ip6"` |
| `ip` | the address |
| `prefix` | the prefix length |
| `network` | the network the address is in, such as `192.0.2.0/24` |
| `scope` | `"global"`, `"link"`, `"host"`, ... |
| `broadcast`, `peer` | the broadcast address and the peer of a point-to-point address, or `nil` |
| `flags` | a list such as `["permanent"]`, or `["tentative"]` for an IPv6 address still being checked |
| `valid`, `preferred` | the seconds left for a temporary address, or `nil` for one that stays |

<!-- needs: full, netns -->
```sabf
net.link_set("lo", up=true)
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24")
for a in net.addresses(family="ip"):
    print(a["link"], a["ip"], a["prefix"], a["network"], a["scope"], a["broadcast"])
print(net.addresses("dummy0", family="ip")[0]["flags"])
net.addresses("eth9")
```

```output
lo 127.0.0.1 8 127.0.0.0/8 host nil
dummy0 192.0.2.10 24 192.0.2.0/24 global 192.0.2.255
["permanent"]
[stderr]
ValueError: net.addresses(): no link named "eth9" on line 7
[exit 1]
```

### net.routes

`net.routes(family=nil, table="main")`

The routes in a routing table, as a list of dicts. `table` is `"main"`, `"local"`, `"default"`, a table's number,
or `"all"` for every table. Routes the kernel has cached are left out, as `ip route` does.

| Key | Holds |
|---|---|
| `dst` | the destination network; `0.0.0.0/0` or `::/0` for the default route |
| `gateway` | the next router, or `nil` for a network on the link itself |
| `link` | the name of the link the route goes out of |
| `src` | the source address the kernel prefers for it, or `nil` |
| `metric` | the metric: the lowest one wins among routes to the same network |
| `table` | `"main"`, `"local"`, `"default"`, or the table's number |
| `protocol` | who added it: `"kernel"`, `"boot"`, `"static"`, `"dhcp"`, ... |
| `scope` | `"global"`, `"link"` or `"host"` |
| `type` | `"unicast"`, `"local"`, `"broadcast"`, `"blackhole"`, `"unreachable"`, ... |
| `nexthops` | for a route over several routers, a list of dicts with `gateway`, `link` and `weight`; else `nil` |

<!-- needs: full, netns -->
```sabf
net.link_set("lo", up=true)
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24")
net.route_add("0.0.0.0/0", gateway="192.0.2.1")
for r in net.routes(family="ip"):
    print(r["dst"], r["gateway"], r["link"], r["src"], r["protocol"], r["scope"])
print(len(net.routes(table="local", family="ip")), net.routes(table="all") != [])
```

```output
0.0.0.0/0 192.0.2.1 dummy0 nil boot global
192.0.2.0/24 nil dummy0 192.0.2.10 kernel link
5 true
```

### net.route_to

`net.route_to(ip)`

The route the kernel would use for an address, as a dict like those of [`net.routes()`](#netroutes), with
`dst` being the address itself, or `nil` if the address can't be reached: no route, or one that refuses it. This
is what `ip route get` answers. `src` is the address the machine would send from.

<!-- needs: full, netns -->
```sabf
net.link_set("lo", up=true)
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24")
net.route_add("198.51.100.0/24", gateway="192.0.2.1")
r = net.route_to("198.51.100.7")
print(r["dst"], r["gateway"], r["link"], r["src"])
print(net.route_to("127.0.0.5")["type"], net.route_to("8.8.8.8"))
```

```output
198.51.100.7 192.0.2.1 dummy0 192.0.2.10
local nil
```

### net.neighbors

`net.neighbors(link=nil, family=nil)`

The neighbor table: the hardware addresses the machine knows for addresses on its links, from ARP for IPv4 and
neighbor discovery for IPv6. A list of dicts with `link`, `family`, `ip`, `mac` (`nil` while it isn't known),
`state` (`"reachable"`, `"stale"`, `"failed"`, `"permanent"`, ...) and `router` (`true` for an IPv6 router).
Entries that are only placeholders are left out, as `ip neigh` does. An unknown link name is a ValueError.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24")
net.neighbor_add("dummy0", "192.0.2.1", "02:00:00:00:00:01")
print(net.neighbors("dummy0", family="ip"))
```

```output
[{"link": "dummy0", "family": "ip", "ip": 192.0.2.1, "mac": "02:00:00:00:00:01", "state": "permanent", "router": false}]
```

### net.sockets

`net.sockets(family=nil, proto=nil, state=nil, src=nil, dst=nil, sport=nil, dport=nil, processes=false)`

The machine's TCP and UDP sockets, as `ss -tuan` lists them, as a list of dicts. Every argument goes by name only,
and each one that is given filters the list:

| Argument | Keeps sockets |
|---|---|
| `family=` | of `"ip"` or `"ip6"` |
| `proto=` | of `"tcp"` or `"udp"` |
| `state=` | in a state, or in one of a list: `"listen"`, `"established"`, `"time_wait"`, ..., `"unconn"` (UDP) |
| `src=`, `dst=` | with the local or remote address in a network, or equal to an address: `"10.0.0.0/8"`, `"::1"` |
| `sport=`, `dport=` | with that local or remote port |
| `processes=true` | doesn't filter: adds `pid` and `process` (the command name) of the process the socket belongs to |

Each dict has `family`, `proto`, `state`, `src`, `sport`, `dst`, `dport`, `recv_q` and `send_q` (bytes waiting
to be read and to be sent, or for a listening socket the connections waiting and the most that may wait), `uid`
(the owner) and `inode`. With `processes=true`, `pid` and `process` are `nil` for a socket whose process can't be
seen: one of another user's, without root.

<!-- needs: full, netns, python3 -->
```sabf
net.link_set("lo", up=true)
listener = "import socket, time; s = socket.socket(); s.bind(('127.0.0.1', 8080)); s.listen(); time.sleep(3)"
run("sh", "-c", f"python3 -c \"{listener}\" >/dev/null 2>&1 &")  # a server listening on port 8080
wait_for(lambda: net.sockets(sport=8080), timeout=5s)
for s in net.sockets(proto="tcp", state="listen", processes=true):
    print(s["family"], s["proto"], s["state"], s["src"], s["sport"], s["process"])
print(net.sockets(state="established"))
```

```output
ip tcp listen 127.0.0.1 8080 python3
[]
```

### net.conntrack

`net.conntrack(family=nil, proto=nil, src=nil, dst=nil, sport=nil, dport=nil, state=nil)`

The connections the kernel's connection tracking follows, as `conntrack -L` lists them, as a list of dicts. It
needs root or `CAP_NET_ADMIN`, and under `--sandbox` it needs `--allow-fw=conntrack`. The arguments go by name
only and filter on the connection's original direction, as for [`net.sockets()`](#netsockets), except that
`proto=` also takes a protocol number and `state=` takes one TCP state, not a list.

| Key | Holds |
|---|---|
| `family`, `proto` | `"ip"` or `"ip6"`, and `"tcp"`, `"udp"`, `"icmp"`, ... |
| `src`, `dst`, `sport`, `dport` | the original direction: who started the connection, and to where |
| `reply` | the reply direction, a dict with `src`, `dst`, `sport` and `dport`; it differs from the original with NAT |
| `state` | the TCP state, such as `"established"`, or `nil` for other protocols |
| `timeout` | the seconds until the entry expires if nothing more is seen |
| `mark` | the connection mark |
| `assured` | `true` once traffic has been seen both ways |
| `id` | the kernel's id for the entry |
| `packets`, `bytes` | counted over both directions, or `nil` if the kernel doesn't count (`nf_conntrack_acct`) |

Nothing is tracked until a firewall rule uses connection tracking. Here a rule drops the reply-less SYN of a
connection to port 9, which then stays in the table:

<!-- needs: full, netns -->
```sabf
net.link_set("lo", up=true)
fw.apply([fw.table("filter", [fw.chain("input", hook="input", rules=[
    fw.accept(state=["established", "related"]), fw.drop(proto="tcp", dport=9)])])])
net.tcp_check("127.0.0.1", 9, timeout=200ms)
for c in net.conntrack(proto="tcp", dport=9):
    print(c["family"], c["proto"], c["src"], c["dst"], c["dport"], c["state"], c["assured"], c["timeout"] > 0)
print(net.conntrack(state="established"))
```

```output
ip tcp 127.0.0.1 127.0.0.1 9 syn_sent false true
[]
```

### net.conntrack_drop

`net.conntrack_drop(family=nil, proto=nil, src=nil, dst=nil, sport=nil, dport=nil, state=nil, all=false)`

Deletes the tracked connections that match the filters, which are those of [`net.conntrack()`](#netconntrack), and
returns how many it deleted. Without a filter it's a ValueError, unless `all=true`, which empties the whole table.
After a firewall change, this makes connections that are already open meet the new rules. It's a change: recorded
by `--audit`, and under `--dry-run` it deletes nothing and returns how many it would delete. Like `net.conntrack()`,
it needs root or `CAP_NET_ADMIN`, and `--allow-fw=conntrack` under `--sandbox`.

<!-- needs: full, netns -->
```sabf
net.link_set("lo", up=true)
fw.apply([fw.table("filter", [fw.chain("input", hook="input", rules=[
    fw.accept(state=["established", "related"]), fw.drop(proto="tcp", dport=[9, 10])])])])
for port in [9, 10]:
    net.tcp_check("127.0.0.1", port, timeout=200ms)
print(net.conntrack_drop(dport=9), len(net.conntrack()), net.conntrack_drop(all=true), net.conntrack())
net.conntrack_drop()
```

```output
1 1 1 []
[stderr]
ValueError: net.conntrack_drop(): give a filter (src=..., dport=...), or all=true to drop every connection on line 7
[exit 1]
```
