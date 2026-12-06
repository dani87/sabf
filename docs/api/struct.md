# struct: binary data

The `struct` namespace packs numbers into bytes and unpacks them, for binary file formats, network packets and
protocols. It follows Python's `struct` module, with one difference: every format must start with its byte order.

A format is a byte order followed by codes, each with an optional count in front: `">HHI"` is two 2-byte unsigned
ints and one 4-byte unsigned int, big-endian, and `"<4sB"` is 4 bytes and one unsigned byte, little-endian. Spaces
between codes are allowed.

| Byte order | Means |
|---|---|
| `>` or `!` | big-endian, the network order |
| `<` | little-endian |
| `=` | this machine's order, standard sizes, no padding |
| `@` | this machine's order, C sizes and alignment, as in a C struct |

| Code | Value | Size |
|---|---|---|
| `x` | a padding byte (no value) | 1 |
| `c` | bytes of length 1 | 1 |
| `b`, `B` | signed and unsigned int | 1 |
| `?` | bool | 1 |
| `h`, `H` | signed and unsigned int | 2 |
| `i`, `I`, `l`, `L` | signed and unsigned int | 4 (`l` and `L` are 8 with `@`) |
| `q`, `Q` | signed and unsigned int | 8 |
| `e`, `f`, `d` | float | 2, 4, 8 |
| `s` | bytes: `4s` is 4 bytes, padded with zeros when packing | count |
| `p` | a Pascal string: a length byte, then the bytes | count |
| `n`, `N`, `P` | `ssize_t`, `size_t`, a pointer (only with `@`) | 8 |

A value that doesn't fit its code, a wrong count of values and a buffer of the wrong size are ValueErrors. A
format without a byte order is a ValueError too: Python would use the machine's order and C alignment, which
silently gives different bytes on different machines.

Signatures are written as in [Built-in functions](builtins.md): `name=value` can also be given by name.

### struct.pack

`struct.pack(format, *values)`

The values packed into bytes, as the format says.

```sabf
header = struct.pack(">HHI", 80, 443, 7)
print(header, len(header))
print(struct.pack("<i", -2), struct.pack("!4sB", b"ab", 9))
struct.pack(">B", 256)
```

```output
b"\x00P\x01\xbb\x00\x00\x00\x07" 8
b"\xfe\xff\xff\xff" b"ab\x00\x00\t"
[stderr]
ValueError: struct.pack(): 'B' format requires 0 <= number <= 255 on line 4
[exit 1]
```

### struct.unpack

`struct.unpack(format, data)`

The values in bytes, as a list. The bytes must be exactly as long as the format: [`struct.calcsize()`](#structcalcsize)
says how long that is.

```sabf
src_port, dst_port, seq = struct.unpack(">HHI", b"\x00P\x01\xbb\x00\x00\x00\x07")
print(src_port, dst_port, seq)
struct.unpack(">I", b"\x00\x01")
```

```output
80 443 7
[stderr]
ValueError: struct.unpack() requires a buffer of 4 bytes, not 2 on line 3
[exit 1]
```

### struct.unpack_from

`struct.unpack_from(format, data, offset=0)`

The values at `offset` in bytes, which may go on past them. For reading one field out of a bigger header.

```sabf
packet = b"\x45\x00\x00\x54\x00\x00\x40\x00\x40\x01"
total_length = struct.unpack_from(">H", packet, offset=2)[0]
ttl, protocol = struct.unpack_from(">BB", packet, offset=8)
print(total_length, ttl, protocol)
```

```output
84 64 1
```

### struct.iter_unpack

`struct.iter_unpack(format, data)`

Unpacks the same format again and again, through all of the data, and returns a list of lists. The data's length
must be a whole multiple of the format's size. Python returns an iterator here; SABF returns a list.

```sabf
counters = struct.pack("<3I", 10, 20, 30)
print(struct.iter_unpack("<I", counters))
print(sum([c[0] for c in struct.iter_unpack("<I", counters)]))
```

```output
[[10], [20], [30]]
60
```

### struct.calcsize

`struct.calcsize(format)`

How many bytes the format packs into. With `@`, that includes the padding C would put in.

```sabf
print(struct.calcsize(">HHI"), struct.calcsize("=ci"), struct.calcsize("@ci"))
```

```output
8 5 8
```
