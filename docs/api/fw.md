# fw: firewall rules as code

The `fw` namespace writes nftables firewalls as SABF values: rules, sets and chains are dicts, built with functions
such as `fw.accept(tcp=22)`, and a table is a dict that holds them. [`fw.apply()`](#fwapply) puts tables into the
kernel in one step, over netlink, without the `nft` command. A firewall is then a script under version control,
which can be checked with [`fw.diff()`](#fwdiff) before it's applied and rolled back by itself if it locks you out.

<!-- needs: full -->
```sabf
admins = fw.set("admins", ["192.0.2.10", "198.51.100.0/24"])
table = fw.table("filter", [
    fw.chain("input", hook="input", policy="drop", rules=[
        fw.accept(state=["established", "related"]),
        fw.accept(iif="lo"),
        fw.accept(tcp=22, src=admins),
        fw.accept(tcp=[80, 443], counter=true),
        fw.accept(proto="icmp"),
    ]),
])
print(fw.render([table]))
```

```output
table inet filter {
	comment "managed by sabf"
	set admins {
		type ipv4_addr
		flags interval
		elements = { 192.0.2.10, 198.51.100.0/24 }
	}

	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iifname "lo" accept
		ip saddr @admins tcp dport 22 accept
		tcp dport { 80, 443 } counter accept
		meta l4proto icmp accept
	}
}

```

**Whole tables.** `fw.apply()` replaces each table it's given as a whole, in one transaction: the kernel switches
from the old rules to the new ones at once, and a table that fails to load leaves everything as it was. Tables it
isn't given are left alone, unless `mode="ruleset"`. A table made by SABF carries the comment `managed by sabf`;
replacing a table made some other way (by `nft`, firewalld or Docker) needs `takeover=true`.

**What they need.** Building and rendering rules needs nothing; applying, reading, bans and packets need root, or
`CAP_NET_ADMIN`. The `fw` namespace isn't in a core build (`make MODULES=core`): there it raises an ImportError.
Under `--sandbox`, a table needs `--allow-fw` with its name (`--allow-fw=filter`, or `inet:filter` for one
family), and [`fw.packets()`](#fwpackets) needs `--allow-fw=log:5` for group 5. `fw.apply()`, `fw.ban()` and
`fw.unban()` are recorded by `--audit` and skipped under `--dry-run`, where they still read the kernel and return
what they would have returned.

Signatures are written as in [Built-in functions](builtins.md): `[x]` can be left out but only goes by position,
`name=value` can also be given by name, and in the rule functions `...` stands for the [matchers](#rules).

## Rules

A rule is a dict made by one of the functions below, which take the same matchers by name. A packet must match all
of a rule's matchers for the rule to act on it. A list matches any of its items, and a [set](#fwset) any of its
elements.

| Matcher | Matches |
|---|---|
| `iif="eth0"`, `oif="eth0"` | the link the packet came in on, or goes out of; a name or a list of names |
| `src="10.0.0.0/8"`, `dst=...` | the source or destination: an address, a network, a list or a set, IPv4 or IPv6 |
| `proto="tcp"` | the protocol: `"tcp"`, `"udp"`, `"icmp"`, `"icmpv6"`, ..., or a list of them |
| `sport=1234`, `dport=80` | the source or destination port: an int, a `range()`, a list or a set; needs `proto=` |
| `tcp=22`, `udp=53` | short for `proto="tcp", dport=22`: a port, a `range()`, a list or a set |
| `state="new"` | the connection tracking state: `"new"`, `"established"`, `"related"`, `"invalid"`, or a list |
| `counter=true` | doesn't match: counts the packets and bytes that reach it |
| `log="prefix: "` | doesn't match: logs the packet, with a prefix; `log=true` without one |
| `comment="text"` | doesn't match: a comment the rule carries |

`log=` also takes a dict: `log={"prefix": "ssh ", "level": "info"}` logs to the kernel log at a level (`"warn"`
by default), and `log={"prefix": "ssh ", "group": 5}` sends the packet to NFLOG group 5, for
[`fw.packets()`](#fwpackets), instead.

<!-- needs: full -->
```sabf
rules = [
    fw.accept(tcp=range(8000, 8100)),
    fw.accept(proto=["tcp", "udp"], dport=53),
    fw.accept(iif=["eth0", "eth1"], src=["192.0.2.0/24", "198.51.100.7"]),
    fw.drop(src=net.cidr("10.0.0.0/8"), state="invalid"),
    fw.drop(dst="2001:db8::/32", log={"prefix": "doc-net ", "level": "info"}),
    fw.accept(proto="icmp", comment="ping"),
]
print(fw.render([fw.table("t", [fw.chain("c", hook="forward", rules=rules)])]))
fw.accept(dport=22)
```

```output
table inet t {
	comment "managed by sabf"
	chain c {
		type filter hook forward priority filter; policy accept;
		tcp dport 8000-8099 accept
		meta l4proto { tcp, udp } th dport 53 accept
		iifname { "eth0", "eth1" } ip saddr { 192.0.2.0/24, 198.51.100.7 } accept
		ip saddr 10.0.0.0/8 ct state invalid drop
		ip6 daddr 2001:db8::/32 log prefix "doc-net " level info drop
		meta l4proto icmp accept comment "ping"
	}
}

[stderr]
ValueError: fw.accept(): sport= and dport= need proto="tcp" or "udp" (or use tcp= / udp=) on line 10
[exit 1]
```

### fw.accept, fw.drop, fw.rule

- `fw.accept(...)`
- `fw.drop(...)`
- `fw.rule(...)`

A rule that lets the packet through, drops it, or only counts or logs it and goes on with the next rule.

<!-- needs: full -->
```sabf
print(fw.accept(tcp=22))
print(fw.rule(udp=514, counter=true))
```

```output
{"exprs": [{"payload": "tcp dport", "eq": 22}, {"accept": true}]}
{"exprs": [{"payload": "udp dport", "eq": 514}, {"counter": true}]}
```

### fw.reject

`fw.reject(reset=false, ...)`

A rule that refuses the packet with an ICMP "port unreachable", or with a TCP reset if `reset=true`, which needs
TCP. Unlike a drop, the other side learns at once that nobody answers.

<!-- needs: full -->
```sabf
r = fw.reject(tcp=23, reset=true)
print(fw.render([fw.table("t", [fw.chain("c", hook="input", rules=[r, fw.reject(udp=69)])])]))
```

```output
table inet t {
	comment "managed by sabf"
	chain c {
		type filter hook input priority filter; policy accept;
		tcp dport 23 reject with tcp reset
		udp dport 69 reject
	}
}

```

### fw.jump, fw.goto, fw.return_

- `fw.jump(chain, ...)`
- `fw.goto(chain, ...)`
- `fw.return_(...)`

`fw.jump()` goes on in another chain of the table, and comes back to the next rule when that chain ends.
`fw.goto()` goes on in the other chain without coming back. `fw.return_()` ends the chain it's in: back to the
rule after the jump, or the base chain's policy. It's spelled with `_` because `return` is a keyword.

<!-- needs: full -->
```sabf
table = fw.table("filter", [
    fw.chain("input", hook="input", policy="drop", rules=[fw.jump("web", iif="eth0")]),
    fw.chain("web", rules=[fw.return_(src="192.0.2.66"), fw.accept(tcp=[80, 443])]),
])
print(fw.render([table]))
fw.render([fw.table("t", [fw.chain("c", rules=[fw.jump("nope")])])])
```

```output
table inet filter {
	comment "managed by sabf"
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "eth0" jump web
	}

	chain web {
		ip saddr 192.0.2.66 return
		tcp dport { 80, 443 } accept
	}
}

[stderr]
ValueError: fw.table(): table inet t: jump to nope: no such chain on line 6
[exit 1]
```

### fw.masquerade, fw.snat, fw.dnat

- `fw.masquerade(...)`
- `fw.snat(addr, port=nil, ...)`
- `fw.dnat(addr, port=nil, ...)`

Address translation, in a chain of `type="nat"`. `fw.masquerade()` gives packets going out the address of the link
they leave by, for a router in front of a private network. `fw.snat()` gives them a fixed source address, and
`fw.dnat()` sends them to another destination, such as a server behind the router; `port=` changes the port too.

<!-- needs: full -->
```sabf
nat = fw.table("nat", family="ip", items=[
    fw.chain("post", hook="postrouting", type="nat", priority="srcnat", rules=[fw.masquerade(oif="eth0")]),
    fw.chain("pre", hook="prerouting", type="nat", priority="dstnat", rules=[
        fw.dnat("10.0.0.5", iif="eth0", tcp=80, port=8080)]),
])
print(fw.render([nat]))
```

```output
table ip nat {
	comment "managed by sabf"
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "eth0" masquerade
	}

	chain pre {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "eth0" tcp dport 80 dnat to 10.0.0.5:8080
	}
}

```

### fw.raw

`fw.raw(exprs, comment=nil)`

A rule from low-level expressions, for what the matchers can't say. These are the dicts a rule holds under
`"exprs"`, as the other rule functions and [`fw.list()`](#fwlist) show them: a match such as
`{"meta": "mark", "eq": 1}` or `{"payload": "tcp dport", "eq": 22}` (with `"ne"`, `"lt"`, `"le"`, `"gt"`, `"ge"` or
`"any"` for a list), a statement such as `{"counter": true}`, and a verdict such as `{"drop": true}` or
`{"reject": "host-unreachable"}`.

<!-- needs: full -->
```sabf
r = fw.raw([{"meta": "mark", "eq": 1}, {"reject": "host-unreachable"}], comment="marked")
print(fw.render([fw.table("t", [fw.chain("c", hook="input", rules=[r])])]))
```

```output
table inet t {
	comment "managed by sabf"
	chain c {
		type filter hook input priority filter; policy accept;
		meta mark 0x00000001 reject with icmpx host-unreachable comment "marked"
	}
}

```

## Sets, chains and tables

### fw.set

`fw.set(name, elements=nil, type=nil, interval=nil, timeout=nil)`

A named set of addresses, networks, ports or link names, which a matcher can be given instead of a list. A rule
then tests a packet against the set in one step, however many elements it has. The type and whether the set
holds ranges (`interval`) are worked out from the elements; an empty set needs `type=`: `"ipv4_addr"`,
`"ipv6_addr"`, `"inet_service"` (ports) or `"ifname"`. A set a rule uses is added to the table if the table
doesn't list it. `timeout=1h` makes a set whose elements expire, for [bans](#bans).

<!-- needs: full -->
```sabf
print(fw.set("admins", ["192.0.2.10", "198.51.100.0/24"]))
print(fw.set("ports", [22, range(8000, 8100)]))
print(fw.set("banned", type="ipv4_addr", timeout=1h))
```

```output
{"set": "admins", "type": "ipv4_addr", "interval": true, "elements": ["192.0.2.10", "198.51.100.0/24"]}
{"set": "ports", "type": "inet_service", "interval": true, "elements": [22, range(8000, 8100)]}
{"set": "banned", "type": "ipv4_addr", "interval": false, "elements": [], "timeout": 3600}
```

### fw.chain

`fw.chain(name, rules=nil, hook=nil, type=nil, priority=nil, policy=nil)`

A chain: a list of rules, tried in order. A base chain has a `hook`, where the kernel sends packets into it:
`"prerouting"`, `"input"`, `"forward"`, `"output"` or `"postrouting"`. Its `type` is `"filter"` (the default),
`"nat"` or `"route"`; its `priority` orders it among chains on the same hook, as a number or a name such as
`"filter"`, `"srcnat"`, `"dstnat"`, `"mangle"` or `"raw"`; its `policy`, `"accept"` (the default) or `"drop"`,
decides what happens to a packet no rule took. A chain without a hook is reached only by
[`fw.jump()`](#fwjump-fwgoto-fwreturn_) and `fw.goto()`.

<!-- needs: full -->
```sabf
print(fw.chain("input", hook="input", policy="drop", rules=[fw.accept(tcp=22)]))
fw.chain("input", hook="inbound")
```

```output
{"chain": "input", "rules": [{"exprs": [{"payload": "tcp dport", "eq": 22}, {"accept": true}]}], "hook": "input", "policy": "drop", "type": "filter", "priority": 0}
[stderr]
ValueError: fw.chain(): chain input: hook must be prerouting, input, forward, output or postrouting on line 2
[exit 1]
```

### fw.table

`fw.table(name, items=nil, family="inet")`

A table of chains and sets, as a dict. `family` is `"inet"` for IPv4 and IPv6 together, or `"ip"` or `"ip6"` for
one of them. The table is checked when it's made: a jump to a chain it doesn't have, or a set whose elements don't
fit its type, is a ValueError then, not when it's applied.

<!-- needs: full -->
```sabf
t = fw.table("filter", [fw.chain("input", hook="input")], family="ip")
print(t["table"], t["family"], len(t["chains"]))
fw.table("filter", family="bridge")
```

```output
filter ip 1
[stderr]
ValueError: fw.table(): table filter: family must be inet, ip or ip6 on line 3
[exit 1]
```

## Applying

The examples from here on run in an empty network namespace, so they start without any firewall.

### fw.render

`fw.render(tables)`

The tables as text, exactly as `nft list ruleset` would print them once applied. For reading, reviewing and
`nft -c -f`; nothing is sent to the kernel.

<!-- needs: full -->
```sabf
print(fw.render([fw.table("empty")]))
```

```output
table inet empty {
	comment "managed by sabf"
}

```

### fw.diff

`fw.diff(tables, mode="tables", keep=nil)`

What [`fw.apply()`](#fwapply) with the same arguments would change, as a unified diff of the rendered text,
live against wanted; `""` if nothing would change. With `mode="ruleset"`, tables that would be deleted show as
removed.

<!-- needs: full, netns -->
```sabf
rules = [fw.accept(state=["established", "related"]), fw.accept(tcp=22)]
fw.apply([fw.table("filter", [fw.chain("input", hook="input", policy="drop", rules=rules)])])
wanted = fw.table("filter", [fw.chain("input", hook="input", policy="drop", rules=rules + [fw.accept(tcp=443)])])
print(fw.diff([wanted]))
```

```output
--- inet filter (live)
+++ inet filter (wanted)
@@ -4,5 +4,6 @@
 		type filter hook input priority filter; policy drop;
 		ct state established,related accept
 		tcp dport 22 accept
+		tcp dport 443 accept
 	}
 }

```

### fw.apply

`fw.apply(tables, mode="tables", keep=nil, takeover=false, confirm=nil)`

Puts the tables into the kernel in one transaction, and returns `true`, or `false` if every table already was as
given and nothing was sent.

- `mode="tables"` replaces only the tables given. `mode="ruleset"` makes them the whole firewall: every other
  table is deleted, apart from those `keep=` names, such as `keep=["ip docker*", "inet f2b-*"]` (`*` and `?` match
  in `"family name"` or the name alone).
- `takeover=true` allows replacing a table SABF didn't make.
- `confirm=seconds` (at most `1d`) rolls the change back by itself unless [`fw.confirm()`](#fwconfirm) is called
  within that time, as for [network changes](netcfg.md): the old tables are saved first, and a small process of its
  own restores them, even if the script dies or the connection is lost. Another `fw.apply()` is refused while a
  change waits.

<!-- needs: full, netns -->
```sabf
table = fw.table("filter", [fw.chain("input", hook="input", rules=[fw.accept(tcp=22)])])
print(fw.apply([table]), fw.apply([table]))
run("nft", "add table ip legacy")
print(fw.apply([table], mode="ruleset", keep=["ip legacy"]), [t["family"] + " " + t["table"] for t in fw.list()])
fw.apply([fw.table("legacy", family="ip")])
```

```output
true false
false ["inet filter", "ip legacy"]
[stderr]
ValueError: fw.apply(): table ip legacy exists and wasn't made by SABF; pass takeover=true to replace it on line 5
[exit 1]
```

### fw.list

`fw.list([table])`

The tables in the kernel, as dicts like those of [`fw.table()`](#fwtable), so they can be changed and applied
again; or one table, named `"filter"` or `"inet filter"`, or `nil` if there's no such table. Rules nft can write
but fw has no syntax for show up as `{"unsupported": ...}`, and such a table can't be applied back. Listing every
table under `--sandbox` needs `--allow-fw` for all of them.

<!-- needs: full, netns -->
```sabf
fw.apply([fw.table("filter", [fw.chain("input", hook="input", rules=[fw.accept(tcp=22)])])])
t = fw.list("filter")
print(t["family"], t["chains"][0]["hook"], t["chains"][0]["rules"])
print(fw.list("nat"))
```

```output
inet input [{"exprs": [{"payload": "tcp dport", "eq": 22}, {"accept": true}]}]
nil
```

### fw.confirm

`fw.confirm()`

Keeps the firewall change that waits for confirmation, and returns `true`, or `false` if none waits. It's a
TimeoutError if this script's own change was rolled back at its deadline. `sabf --confirm` does the same from the
command line, for network changes too.

<!-- needs: full, netns -->
```sabf
net.link_set("lo", up=true)
fw.apply([fw.table("filter", [fw.chain("input", hook="input", policy="drop", rules=[
    fw.accept(state=["established", "related"]), fw.accept(iif="lo")])])], confirm=5m)
# here the script checks that what matters still works, such as http.check() of its own services
print(fw.confirm(), fw.confirm())
```

```output
true false
```

### fw.rollback

`fw.rollback()`

Rolls back the firewall change that waits for confirmation now, and returns `true`, or `false` if none waits.
`sabf --rollback` does the same from the command line.

<!-- needs: full, netns -->
```sabf
fw.apply([fw.table("filter", [fw.chain("input", hook="input", policy="drop")])], confirm=5m)
print(fw.rollback(), fw.list())
```

```output
true []
```

## Bans

A ban puts an address into a set with a timeout, which a rule drops, and the kernel takes it out again when its time
is up: for blocking an address that fails to log in too often, without a cleanup job. The set is made with
`fw.set(..., timeout=...)` and applied once; bans then change only its elements, so they don't replace the table.

### fw.ban

`fw.ban(table, set, elem, timeout=nil)`

Puts an address or network into the set, for `timeout` seconds or the set's own timeout, and returns `true`; if
it's there already, its timeout starts again, and the result is `false`.

<!-- needs: full, netns -->
```sabf
banned = fw.set("banned", type="ipv4_addr", timeout=1h)
fw.apply([fw.table("filter", [fw.chain("input", hook="input", rules=[fw.drop(src=banned)])])])
print(fw.ban("filter", "banned", "192.0.2.7"), fw.ban("filter", "banned", "192.0.2.7", timeout=10m))
fw.ban("filter", "banned", "2001:db8::1")
```

```output
true false
[stderr]
ValueError: fw.ban(): set banned: expected an IPv4 address, not 2001:db8::1 on line 4
[exit 1]
```

### fw.unban

`fw.unban(table, set, elem)`

Takes an address or network out of the set before its time, and returns `true`, or `false` if it wasn't there.

<!-- needs: full, netns -->
```sabf
fw.apply([fw.table("filter", [fw.set("banned", type="ipv4_addr", timeout=1h)])])
fw.ban("filter", "banned", "192.0.2.7")
print(fw.unban("filter", "banned", "192.0.2.7"), fw.unban("filter", "banned", "192.0.2.7"))
```

```output
true false
```

### fw.bans

`fw.bans(table, set)`

The set's elements, as a list of dicts with `elem`, `timeout` (the seconds it was banned for) and `expires` (the
seconds left).

<!-- needs: full, netns -->
```sabf
fw.apply([fw.table("filter", [fw.set("banned", type="ipv4_addr", timeout=1h)])])
fw.ban("filter", "banned", "192.0.2.7", timeout=10m)
for b in fw.bans("filter", "banned"):
    print(b["elem"], b["timeout"], b["expires"] > 590)
```

```output
192.0.2.7 600 true
```

## Packets

### fw.packets

`fw.packets(group, timeout=nil, copy=256)`

The packets that rules with `log={"group": N}` send to NFLOG group `group`, as a stream: a `for` loop gets each
packet as it comes, and waits for the next. With `timeout=`, the stream ends once no packet has come for that long.
`copy` is how many bytes of each packet to keep. A packet is a dict:

| Key | Holds |
|---|---|
| `prefix` | the log prefix of the rule |
| `time` | when it was seen, a [Time](time.md) |
| `family`, `proto` | `"ip"` or `"ip6"`, and `"tcp"`, `"udp"`, `"icmp"`, ... |
| `iif`, `oif` | the links it came in on and goes out of, or `nil` |
| `src`, `dst`, `sport`, `dport` | its addresses and ports (`nil` without ports) |
| `len`, `mark` | its length and its mark |
| `payload` | its first `copy` bytes, from the IP header on |

<!-- needs: full, netns -->
```sabf
net.link_set("lo", up=true)
fw.apply([fw.table("filter", [fw.chain("input", hook="input", rules=[
    fw.accept(tcp=9, log={"prefix": "port9 ", "group": 5})])])])
packets = fw.packets(5, timeout=2s)
net.tcp_check("127.0.0.1", 9, timeout=200ms)
for p in packets:
    print(p["prefix"], p["iif"], p["src"], p["dst"], p["proto"], p["dport"], p["len"])
    break
packets.close()
```

```output
port9  lo 127.0.0.1 127.0.0.1 tcp 9 60
```

### stream.close

`s.close()`

Stops a stream, such as that of [`fw.packets()`](#fwpackets), [`journal.follow()`](journal.md#journalfollow),
[`every()`](events.md#every), [`events()`](events.md#events) or [`workers()`](run.md#workers), and frees what it
holds. `s.closed` is `true` once
it's closed, or once it has ended, as at its timeout. A stream is also closed when it's no longer used, but closing
that of `fw.packets()` frees the NFLOG group at once for another program.

<!-- needs: full, netns -->
```sabf
s = fw.packets(7)
print(s, s.closed)
s.close()
print(s.closed, list(fw.packets(7, timeout=100ms)))
```

```output
<fw.packets 7> false
true []
```
