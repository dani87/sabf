# IP addresses and networks

`net.ip()` and `net.cidr()` turn text into IP address and network values, for IPv4 and IPv6 alike. They follow
Python's `ipaddress` module: the same parsing, the same printing and the same answers to `is_private` and the other
checks. Use them to check that input is a valid address, to ask whether an address is in a network, and to split
or count networks.

```sabf
allowed = net.cidr("10.0.0.0/8")
for text in ["10.1.2.3", "192.168.1.10", "2001:db8::1"]:
    addr = net.ip(text)
    print(addr, addr.version, addr in allowed, addr.is_private)
```

```output
10.1.2.3 4 true true
192.168.1.10 4 false true
2001:db8::1 6 false true
```

An address or a network prints as its text, and [`json.text()`](json.md) writes it as a string. Two addresses are
equal if they are the same address, and an address is never equal to a string, as in Python: compare with
`str(addr)` or with `net.ip(text)`. Addresses and networks can be dict keys, and they sort: IPv4 before IPv6, then
by address, then networks by prefix length. Python refuses to sort IPv4 and IPv6 together. An address and a
network can't be ordered against each other.

```sabf
addrs = [net.ip("10.0.0.2"), net.ip("::1"), net.ip("10.0.0.1")]
print(sorted(addrs), json.text(addrs))
print(net.ip("10.0.0.1") == "10.0.0.1", str(net.ip("10.0.0.1")) == "10.0.0.1")
seen = {net.ip("10.0.0.1"): "web1"}
print(seen[net.ip("10.0.0.1")])
```

```output
[10.0.0.1, 10.0.0.2, ::1] ["10.0.0.2", "::1", "10.0.0.1"]
false true
web1
```

**Checked before the script runs.** When `net.ip()` or `net.cidr()` gets a string literal, the text is checked
when the script is loaded, so a typo in an address is a SyntaxError and nothing runs:

```sabf
print("starting")
gateway = net.ip("10.0.0.256")
```

```output
[stderr]
SyntaxError: net.ip(): "10.0.0.256" is not a valid IP address on line 2
[exit 1]
```

Signatures are written as in [Built-in functions](builtins.md): `name=value` can also be given by name.

### net.ip

`net.ip(value)`

The IP address in a string, such as `"192.168.1.10"` or `"2001:db8::1"`, or in bytes: 4 bytes for IPv4, 16 for
IPv6, in network order. An address is returned as it is. IPv4 addresses with leading zeros (`"010.0.0.1"`) and
IPv6 zone ids (`"fe80::1%eth0"`) are ValueErrors, as is any other text that isn't an address.

```sabf
print(net.ip("192.168.1.10"), net.ip("2001:db8:0:0:0:0:0:1"), net.ip(b"\x0a\x00\x00\x01"))
text = "10.0.0.256"
net.ip(text)
```

```output
192.168.1.10 2001:db8::1 10.0.0.1
[stderr]
ValueError: net.ip(): "10.0.0.256" is not a valid IP address on line 3
[exit 1]
```

An address has these attributes:

| Attribute | Holds |
|---|---|
| `a.version` | 4 or 6 |
| `a.packed` | the address as bytes, in network order |
| `a.ipv4_mapped` | for an IPv4-mapped IPv6 address (`::ffff:10.0.0.1`), the IPv4 address in it; else `nil` |
| `a.is_private` | `true` for private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7 and others |
| `a.is_global` | `true` for addresses reachable on the internet |
| `a.is_loopback` | `true` for 127.0.0.0/8 and ::1 |
| `a.is_link_local` | `true` for 169.254.0.0/16 and fe80::/10 |
| `a.is_multicast` | `true` for 224.0.0.0/4 and ff00::/8 |
| `a.is_unspecified` | `true` for 0.0.0.0 and :: |
| `a.is_reserved` | `true` for ranges reserved by the IETF, such as 240.0.0.0/4 |

The ranges are Python's, from the IANA registries. Adding or subtracting an int gives the address that many
further on or back; going past the first or last address is a ValueError.

```sabf
a = net.ip("192.168.1.10")
print(a.is_private, a.is_global, a.packed, a + 5, a - 10)
print(net.ip("127.0.0.1").is_loopback, net.ip("::ffff:10.0.0.1").ipv4_mapped, a.ipv4_mapped)
net.ip("255.255.255.255") + 1
```

```output
true false b"\xc0\xa8\x01\n" 192.168.1.15 192.168.1.0
true 10.0.0.1 nil
[stderr]
ValueError: IP address out of range: 255.255.255.255 + 1 on line 4
[exit 1]
```

### net.cidr

`net.cidr(text, strict=true)`

The network in text such as `"10.0.0.0/24"` or `"2001:db8::/32"`. The prefix can also be a netmask
(`"10.0.0.0/255.255.255.0"`), and an address without a prefix is a network of one address (`/32` or `/128`).
An address or a network is accepted too. With `strict=true`, an address with host bits set, such as
`"10.0.0.5/24"`, is a ValueError; `strict=false` clears them and gives the network the address is in.

```sabf
print(net.cidr("10.0.0.0/255.255.255.0"), net.cidr("10.0.0.1"), net.cidr("10.0.0.5/24", strict=false))
text = "10.0.0.5/24"
net.cidr(text)
```

```output
10.0.0.0/24 10.0.0.1/32 10.0.0.0/24
[stderr]
ValueError: net.cidr(): 10.0.0.5/24 has host bits set (the network is 10.0.0.0/24; strict=false allows it) on line 3
[exit 1]
```

A network has these attributes, and the `is_` checks of an address:

| Attribute | Holds |
|---|---|
| `n.version` | 4 or 6 |
| `n.prefix` | the prefix length, such as `24` |
| `n.netmask`, `n.hostmask` | the masks as addresses: `255.255.255.0` and `0.0.0.255` for a /24 |
| `n.first`, `n.last` | the first and last address in the network |
| `n.size` | how many addresses the network has; an OverflowError if that doesn't fit in an int |

`addr in n` asks whether an address is in the network, and `other in n` whether a network is inside it (Python says
`false` for a network). A string is never in a network: turn it into an address with `net.ip()` first. `len(n)`
is `n.size`, `n[i]` is the address at that index (negative ones count from the end), and a `for` loop goes through
every address, without making a list of them first.

```sabf
n = net.cidr("10.0.0.0/24")
print(n.prefix, n.netmask, n.hostmask, n.first, n.last, n.size)
print(net.ip("10.0.0.7") in n, net.cidr("10.0.0.128/25") in n, n[1], n[-2])
for addr in net.cidr("192.168.1.0/30"):
    print(addr)
print(net.cidr("::/0").size)
```

```output
24 255.255.255.0 0.0.0.255 10.0.0.0 10.0.0.255 256
true true 10.0.0.1 10.0.0.254
192.168.1.0
192.168.1.1
192.168.1.2
192.168.1.3
[stderr]
OverflowError: A /0 network has 2**128 addresses, too many for an int on line 6
[exit 1]
```

### network.overlaps

`n.overlaps(other)`

`true` if the two networks have any address in common: one is inside the other, or they are the same.

```sabf
n = net.cidr("10.0.0.0/24")
print(n.overlaps(net.cidr("10.0.0.128/25")), n.overlaps(net.cidr("10.0.0.0/8")), n.overlaps(net.cidr("10.0.1.0/24")))
```

```output
true true false
```

### network.subnets

`n.subnets(new_prefix=n.prefix + 1)`

The network split into smaller networks with the longer prefix `new_prefix`, as a list: by default the two halves.
A list of more than 65536 networks is a ValueError. Python returns an iterator here.

```sabf
n = net.cidr("10.0.0.0/24")
print(n.subnets())
print(n.subnets(26), len(n.subnets(new_prefix=28)))
```

```output
[10.0.0.0/25, 10.0.0.128/25]
[10.0.0.0/26, 10.0.0.64/26, 10.0.0.128/26, 10.0.0.192/26] 16
```

### network.supernet

`n.supernet(new_prefix=n.prefix - 1)`

The bigger network with the shorter prefix `new_prefix` that holds this one: by default the one twice its size.
A /0 is its own supernet.

```sabf
n = net.cidr("10.0.0.0/24")
print(n.supernet(), n.supernet(16), n.supernet(new_prefix=8))
```

```output
10.0.0.0/23 10.0.0.0/16 10.0.0.0/8
```
