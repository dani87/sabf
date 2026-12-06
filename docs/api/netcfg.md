# net: changing the network

These functions of the `net` namespace change the machine's network: they make and delete links, set them up or
down, and add or delete addresses, routes and neighbor entries. They talk to the kernel over netlink, as `ip` does.
[Reading the network](net.md) has the functions that only read, and their results are what these change.

Each change says what should be, not what to do: `net.addr_add("eth0", "192.0.2.10/24")` makes sure the address
is there. A function first reads the state, does only what's missing, and returns `true` if it changed something or
`false` if everything already was as asked. A script can run again and again, and changes only what differs.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
print(net.addr_add("dummy0", "192.0.2.10/24"), net.addr_add("dummy0", "192.0.2.10/24"))
print(net.link_set("dummy0", mtu=1400), net.link_set("dummy0", mtu=1400), net.link("dummy0")["mtu"])
```

```output
true false
true false 1400
```

**What they need.** Changing the network needs root, or `CAP_NET_ADMIN`. These functions aren't in a core build
(`make MODULES=core`): there they raise an ImportError. Under `--sandbox`, a change needs `--allow-netcfg` for each
link it touches (`--allow-netcfg=eth0,br0`); a route without a link, such as a blackhole, needs `--allow-netcfg`
for all links. Every change is recorded by `--audit` and skipped under `--dry-run`, where it returns what it would
have returned. A link name that doesn't exist is a ValueError, as are arguments that don't fit; a change the kernel
refuses is an OSError.

**Commit-confirmed.** Every function takes `confirm=seconds`, for changes that might cut the machine off, such as
a new address or route on the link you are logged in through. The change is made, and is rolled back by itself
unless [`net.confirm()`](#netconfirm) is called within that time: from the same script once it has checked that
the network still works, or by hand with `sabf --confirm` from a new login. Further changes the script makes while
one waits join it, and are rolled back with it. A rollback puts back the links, addresses, routes and permanent
neighbors that the change touched, as they were before. `confirm` must be more than 0 and at most `1d`.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24")
net.addr_add("dummy0", "198.51.100.10/24", confirm=1s)
net.link_set("dummy0", mtu=1400)
print([str(a["ip"]) for a in net.addresses("dummy0", family="ip")], net.link("dummy0")["mtu"])
sleep(2s)  # nobody confirms
print([str(a["ip"]) for a in net.addresses("dummy0", family="ip")], net.link("dummy0")["mtu"])
net.confirm()
```

```output
["192.0.2.10", "198.51.100.10"] 1400
["192.0.2.10"] 1500
[stderr]
TimeoutError: net.confirm(): the change from line 3 wasn't confirmed within 1s and was rolled back on line 8
[exit 1]
```

The rollback is done by a small process of its own, which goes on after the script has ended, so a script that
dies, or a lost connection, still leads to the rollback. A new change, from any script, is refused while another
script's change waits.

Signatures are written as in [Built-in functions](builtins.md). Apart from the first arguments shown without a
value, every argument goes by name only. In `net.link_add()`, `...` stands for the options of each kind.

## Links

### net.link_add

`net.link_add(name, kind, up=nil, mtu=nil, mac=nil, master=nil, confirm=nil, ...)`

Makes a virtual link of a kind, or checks that the link is there: a link with that name must then be of that kind
and have the same parent, vlan id or peer, or it's a ValueError. Settings that can change in place, such as a
bond's mode, are changed. `up=`, `mtu=`, `mac=` and `master=` are as for [`net.link_set()`](#netlink_set).

| Kind | Is | Its options |
|---|---|---|
| `"dummy"` | a link that drops what it's sent, for addresses that belong to the machine | |
| `"bridge"` | a switch for the links that have it as their master | `stp=true` turns on the spanning tree protocol |
| `"vlan"` | a VLAN on another link | `parent=link` and `id=10` are needed; `protocol="802.1ad"` for QinQ |
| `"veth"` | a pair of links joined to each other, as a cable | `peer=name` names the other end, which is made too |
| `"bond"` | links joined into one | `mode="active-backup"` or another, `miimon=100ms` |
| `"macvlan"` | a link with its own MAC address on another link | `parent=link` is needed; `mode="bridge"` or another |

A vlan's `protocol` is `"802.1Q"` by default, or `"802.1ad"` for QinQ. A bond's `mode` is `"balance-rr"`,
`"active-backup"`, `"balance-xor"`, `"broadcast"`, `"802.3ad"`, `"balance-tlb"` or `"balance-alb"`, and `miimon`
is how often it checks that its links have a carrier. A macvlan's `mode` is `"private"`, `"vepa"`, `"bridge"`,
`"passthru"` or `"source"`.

<!-- needs: full, netns -->
```sabf
net.link_add("eth0", "dummy", up=true)
net.link_add("eth0.10", "vlan", parent="eth0", id=10, up=true)
net.link_add("br0", "bridge", up=true)
net.link_add("veth0", "veth", peer="veth1", master="br0", up=true)
print(net.link_add("br0", "bridge"))
for link in net.links():
    print(link["name"], link["kind"], link["master"], link["up"])
net.link_add("br0", "dummy")
```

```output
false
lo nil nil false
eth0 dummy nil true
eth0.10 vlan nil true
br0 bridge nil true
veth1 veth nil false
veth0 veth br0 true
[stderr]
ValueError: net.link_add(): there is a link named "br0" already, of kind bridge, not dummy on line 8
[exit 1]
```

### net.link_set

`net.link_set(link, up=nil, mtu=nil, mac=nil, master=nil, rename=nil, confirm=nil)`

Changes a link's settings. Only those given are changed.

- `up=true` sets the link up, `up=false` down.
- `mtu=1400` sets its MTU.
- `mac="02:00:00:00:00:01"` sets its hardware address.
- `master="br0"` puts it into a bridge or bond, and `master=false` takes it out.
- `rename="uplink"` gives it a new name.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy")
net.link_add("br0", "bridge")
print(net.link_set("dummy0", up=true, mtu=9000, master="br0", rename="uplink"))
link = net.link("uplink")
print(link["up"], link["mtu"], link["master"])
print(net.link_set("uplink", master=false), net.link("uplink")["master"])
net.link_set("eth9", up=true)
```

```output
true
true 9000 br0
true nil
[stderr]
ValueError: net.link_set(): no link named "eth9" on line 7
[exit 1]
```

### net.link_del

`net.link_del(name, confirm=nil)`

Deletes a virtual link, and with it what can't be without it: a veth's peer, and the vlans and macvlans on it.
Returns `false` if there's no such link.

<!-- needs: full, netns -->
```sabf
net.link_add("eth0", "dummy")
net.link_add("eth0.10", "vlan", parent="eth0", id=10)
print(net.link_del("eth0"), net.link_del("eth0"), net.link("eth0.10"))
```

```output
true false nil
```

## Addresses

### net.addr_add

`net.addr_add(link, addr, peer=nil, confirm=nil)`

Adds an address with its prefix, such as `"192.0.2.10/24"` or `"2001:db8::10/64"`, to a link; an address alone gets
`/32` or `/128`. `peer=` gives the other end of a point-to-point address. As with `ip addr add`, the kernel adds the
route to the address's network.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
print(net.addr_add("dummy0", "192.0.2.10/24"), net.addr_add("dummy0", "10.9.9.1", peer="10.9.9.2"))
for a in net.addresses("dummy0", family="ip"):
    print(a["ip"], a["prefix"], a["peer"])
print(net.routes(family="ip")[0]["dst"])
```

```output
true true
192.0.2.10 24 nil
10.9.9.1 32 10.9.9.2
10.9.9.2/32
```

### net.addr_del

`net.addr_del(link, addr, confirm=nil)`

Deletes an address from a link: with a prefix, only that one; without, the address with any prefix. Returns `false`
if the link has no such address.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24")
print(net.addr_del("dummy0", "192.0.2.10"), net.addr_del("dummy0", "192.0.2.10"))
```

```output
true false
```

## Routes

### net.route_add

`net.route_add(dst, gateway=nil, link=nil, metric=nil, table=nil, src=nil, type=nil, confirm=nil)`

Adds a route to a network, an address, or `"default"`, or replaces the route with the same destination and metric
in that table. Options:

- `gateway="192.0.2.1"`: the router to send through. The link is found from it if `link=` isn't given; an IPv6
  gateway is usually a link-local address, which needs `link=`.
- `link="eth0"`: the link to send out of.
- `metric=100`: among routes to the same network, the lowest metric wins; the default is 0, or 1024 for IPv6.
- `table=100`: the routing table, a number or `"main"` (the default), `"local"` or `"default"`.
- `src="192.0.2.10"`: the source address for connections the machine starts.
- `type="blackhole"`: `"unicast"` (the default), `"blackhole"` (drops), `"unreachable"` and `"prohibit"` (refuse
  with an ICMP error), or `"throw"`.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24")
print(net.route_add("default", gateway="192.0.2.1"), net.route_add("default", gateway="192.0.2.1"))
net.route_add("203.0.113.0/24", type="blackhole")
net.route_add("198.51.100.0/24", link="dummy0", metric=50, table=100)
for r in net.routes(table="all", family="ip"):
    if r["table"] != "local":
        print(r["dst"], r["gateway"], r["link"], r["metric"], r["table"], r["type"])
net.route_add("10.0.0.0/8", gateway="172.16.0.1")
```

```output
true false
198.51.100.0/24 nil dummy0 50 100 unicast
0.0.0.0/0 192.0.2.1 dummy0 0 main unicast
192.0.2.0/24 nil dummy0 0 main unicast
203.0.113.0/24 nil nil 0 main blackhole
[stderr]
OSError: net.route_add(): can't add the route to 10.0.0.0/8 (...) on line 9
[exit 1]
```

### net.route_del

`net.route_del(dst, gateway=nil, link=nil, metric=nil, table=nil, type=nil, confirm=nil)`

Deletes every route to `dst` in the table (`"main"` by default) that also matches the options given. Returns `false`
if there was none.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24")
net.route_add("198.51.100.0/24", gateway="192.0.2.1")
net.route_add("198.51.100.0/24", gateway="192.0.2.2", metric=100)
print(net.route_del("198.51.100.0/24", metric=100), net.route_del("198.51.100.0/24"), net.route_del("198.51.100.0/24"))
```

```output
true true false
```

## Neighbors

### net.neighbor_add

`net.neighbor_add(link, ip, mac, confirm=nil)`

Adds a permanent neighbor entry: the hardware address to use for an IP address on the link, as
`ip neigh replace ... nud permanent` does. An entry for that address is replaced.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24")
mac = "02:00:00:00:00:01"
print(net.neighbor_add("dummy0", "192.0.2.1", mac), net.neighbor_add("dummy0", "192.0.2.1", mac))
print(net.neighbors("dummy0")[0]["state"])
```

```output
true false
permanent
```

### net.neighbor_del

`net.neighbor_del(link, ip, confirm=nil)`

Deletes the neighbor entry for an IP address on the link, whatever its state. Returns `false` if there was none.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
net.neighbor_add("dummy0", "192.0.2.1", "02:00:00:00:00:01")
print(net.neighbor_del("dummy0", "192.0.2.1"), net.neighbor_del("dummy0", "192.0.2.1"))
```

```output
true false
```

## Confirming

### net.confirm

`net.confirm()`

Keeps the change that waits for confirmation, and returns `true`, or `false` if none waits. It's a TimeoutError if
this script's own change has already been rolled back at its deadline. `sabf --confirm` does the same from the
command line, for the firewall too.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24", confirm=5m)
if net.route_to("192.0.2.1") != nil:  # check that what matters can still be reached
    print(net.confirm())
print(net.confirm(), [str(a["ip"]) for a in net.addresses("dummy0", family="ip")])
```

```output
true
false ["192.0.2.10"]
```

### net.rollback

`net.rollback()`

Rolls back the change that waits for confirmation now, without waiting for its deadline, and returns `true`, or
`false` if none waits. `sabf --rollback` does the same from the command line.

<!-- needs: full, netns -->
```sabf
net.link_add("dummy0", "dummy", up=true)
net.addr_add("dummy0", "192.0.2.10/24", confirm=5m)
net.route_add("198.51.100.0/24", gateway="192.0.2.1")
print(net.rollback(), net.addresses("dummy0", family="ip"), net.routes(family="ip"))
```

```output
true [] []
```
