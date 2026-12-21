# Built-in functions

These functions are always there, without an import. They follow Python 3 where Python has the same function. The
differences are noted under each one, and listed together in [Coming from Python](../language/python.md).

How to read a signature:

| Written | Means |
|---|---|
| `round(number, ndigits=nil)` | `ndigits` can be left out, or given by name: `round(2.567, ndigits=1)` |
| `range(start, stop[, step])` | `step` can be left out, but only goes by position |
| `print(*values, ...)` | any number of values |

`run`, `parallel`, `sleep` and `wait_for` are in [Running commands](run.md). `window` is in [window](window.md),
`shared` in [shared](shared.md).

## Output

### print

`print(*values, sep=" ", end="\n")`

Writes the values to stdout, each as `str()` would show it, with `sep` between them and `end` after the last.
Returns `nil`.

```sabf
print("disk", 93, "%")
print("a", "b", "c", sep=", ", end=".\n")
print()
print("done")
```

```output
disk 93 %
a, b, c.

done
```

There's no `file=` or `flush=`. Output is flushed before `run()` starts a command, so a script's output and the
command's appear in order.

### repr

`repr(value)`

The value as text that shows its type: strings and bytes in quotes, with escapes for special characters. This is how
values inside a list or a dict are printed.

```sabf
print(repr("two\nlines"), repr(b"\x00"), repr(1.0), repr(nil))
```

```output
"two\nlines" b"\x00" 1.0 nil
```

### type

`type(value)`

The name of the value's type, as a string: `"nil"`, `"bool"`, `"int"`, `"float"`, `"string"`, `"bytes"`, `"list"`,
`"dict"`, `"range"`, `"function"`, and for the library's types `"time"`, `"ip"`, `"network"`, `"pattern"`,
`"match"`, `"file"`, `"stream"`, `"window"`, `"error"`, `"error kind"`, `"module"` and `"namespace"`. These are the
names error messages use. Python's `type()` returns a class instead; compare SABF's with a string.

```sabf
def describe(value):
    if type(value) == "list":
        return f"a list of {len(value)}"
    return type(value)

print(describe([1, 2]), describe("x"), describe(nil), describe(time.now()))
```

```output
a list of 2 string nil time
```

## Converting values

### str

`str(value)`

The value as text, as `print()` shows it. `str()` with no argument is `""`. To turn bytes into text, use
`b.decode()`: Python's `str(b, encoding)` doesn't exist.

```sabf
print(str(42) + "%", str(2.50), str(nil), str([1, "a"]), str(true))
```

```output
42% 2.5 nil [1, "a"] true
```

### int

`int(value, base=10)`

An int from a number, a bool or a string. A float is cut towards zero. A string may have spaces around it, a sign, and
`_` between digits. With `base` (2 to 36, or 0 to read a `0x`/`0o`/`0b` prefix), the value must be a string. `int()`
with no argument is `0`.

Errors: a ValueError for a string that isn't a whole number, or for nan; an OverflowError for a float outside 64 bits
or infinity; a TypeError for other types.

```sabf
print(int("42"), int(" -7 "), int(3.9), int(-3.9), int(true), int("ff", 16), int("0o755", 0))
print(int("80a"))
```

```output
42 -7 3 -3 1 255 493
[stderr]
ValueError: Invalid literal for int() with base 10: "80a" on line 2
[exit 1]
```

### int.from_bytes

`int.from_bytes(data, byteorder="big", signed=false)`

The int that the bytes (or a list of ints from 0 to 255) encode, in `"big"` or `"little"` byte order, read as
two's complement with `signed=true`. A value past 64 bits is an OverflowError.

```sabf
print(int.from_bytes(b"\x01\x00"), int.from_bytes(b"\x01\x00", "little"), int.from_bytes(b"\xff", signed=true))
```

```output
256 1 -1
```

### int.to_bytes

`n.to_bytes(length=1, byteorder="big", signed=false)`

The int as `length` bytes, in `"big"` or `"little"` byte order. `signed` can only be given by name. A value that
doesn't fit is an OverflowError.

```sabf
port = 8080
print(port.to_bytes(2), port.to_bytes(2, "little"), (-1).to_bytes(2, signed=true))
```

```output
b"\x1f\x90" b"\x90\x1f" b"\xff\xff"
```

### float

`float(value)`

A float from a number, a bool or a string. A string may have spaces around it, and may be `"inf"`, `"-inf"` or
`"nan"`. `float()` with no argument is `0.0`. A string that isn't a number is a ValueError.

```sabf
print(float("1.5"), float(" -2 "), float(3), float("1e3"), float("inf"))
```

```output
1.5 -2.0 3.0 1000.0 inf
```

### bool

`bool(value)`

`true` or `false`, by the rules in [Values](../language/values.md#truth): `false`, `nil`, zero and empty values are
false, everything else is true, including the string `"false"`.

```sabf
print(bool(0), bool(""), bool([]), bool("0"), bool("false"), bool([0]))
```

```output
false false false true true true
```

### list

`list(iterable)`

A new list of the items of a list, string (its characters), bytes (ints), range, dict (its keys), or anything else a
`for` loop accepts. `list()` with no argument is `[]`. `list(other_list)` is a shallow copy.

```sabf
print(list("abc"), list(range(3)), list({"a": 1, "b": 2}), list(b"AB"))
```

```output
["a", "b", "c"] [0, 1, 2] ["a", "b"] [65, 66]
```

### tuple

`tuple(iterable)`

A new tuple of the items of a list, string, bytes, range, dict (its keys), or anything else a `for` loop accepts.
`tuple()` with no argument is `()`, and a tuple comes back as it is: it can't change, so a copy would be the same.
[Values](../language/values.md#tuples) describes tuples.

```sabf
print(tuple([1, 2]), tuple("ab"), tuple(), tuple(range(3)))
```

```output
(1, 2) ("a", "b") () (0, 1, 2)
```

### dict

`dict(items)`

A new dict from another dict, or from a list of `[key, value]` lists or `(key, value)` tuples. `dict()` with no argument is `{}`. Keyword
arguments (`dict(a=1)`) aren't supported: write `{"a": 1}`.

```sabf
pairs = [["web1", 80], ["db1", 5432]]
print(dict(pairs), dict({"a": 1}))
print(dict(zip(["x", "y"], [1, 2])))
```

```output
{"web1": 80, "db1": 5432} {"a": 1}
{"x": 1, "y": 2}
```

An item that isn't a list or a tuple is a TypeError, and one that isn't two long is a ValueError.

### bytes

`bytes(value, encoding="utf-8", errors="strict")`

New bytes from a list (or any iterable) of ints from 0 to 255, a count of zero bytes, other bytes, or a string with
an encoding. `encoding` and `errors` work as in [`str.encode`](strings.md#strencode). A string without an encoding is a
TypeError, as in Python.

```sabf
print(bytes([72, 105]), bytes(3), bytes("é", "utf-8"), bytes("é", encoding="latin-1"))
```

```output
b"Hi" b"\x00\x00\x00" b"\xc3\xa9" b"\xe9"
```

### bytes.fromhex

`bytes.fromhex(text)`

The bytes that a string (or bytes) of hex digits spells. Spaces between pairs of digits are allowed.

```sabf
print(bytes.fromhex("de ad be ef"), bytes.fromhex("00ff"))
```

```output
b"\xde\xad\xbe\xef" b"\x00\xff"
```

### bytes.frombase64

`bytes.frombase64(text, urlsafe=false)`

The bytes that base64 text (a string, or bytes) holds. Whitespace anywhere in it is skipped, so text wrapped over
lines, or taken from between PEM `-----BEGIN` lines, reads as it is. Any other character outside the base64
alphabet, and padding (`=`) that's missing, misplaced or too long, is a ValueError that says where. (Python's
`b64decode` skips the wrong characters too, unless given `validate=True`, which refuses even a newline.)
`urlsafe=true` takes `-` and `_` instead of `+` and `/`, and lets the padding be left out, as in a JWT.

```sabf
print(bytes.frombase64("YWRtaW46\nczNjcmV0\n"))
print(bytes.frombase64("eyJhbGciOiJIUzI1NiJ9", urlsafe=true).decode())
bytes.frombase64("YWRt*W46")
```

```output
b"admin:s3cret"
{"alg":"HS256"}
[stderr]
ValueError: bytes.frombase64(): '*' at position 4 is not base64 on line 3
[exit 1]
```

### chr

`chr(code)`

The one-character string with that Unicode code point. A surrogate (U+D800 to U+DFFF) is a ValueError, since
strings are always valid UTF-8.

```sabf
print(chr(65), chr(233), chr(0x1F600))
```

```output
A é 😀
```

### ord

`ord(char)`

The code point of a one-character string, or the value of one byte.

```sabf
print(ord("A"), ord("é"), ord(b"\xff"))
```

```output
65 233 255
```

### hex

`hex(n)`

The int as a string of hex digits, with `0x` in front. `f"{n:x}"` gives the digits without it.

```sabf
print(hex(255), hex(-1), f"{255:x}", f"{255:04X}")
```

```output
0xff -0x1 ff 00FF
```

### bin

`bin(n)`

The int in binary, with `0b` in front.

```sabf
print(bin(5), bin(0), f"{5:08b}")
```

```output
0b101 0b0 00000101
```

### oct

`oct(n)`

The int in octal, with `0o` in front. Handy for showing file modes.

```sabf
print(oct(0o755), oct(8), f"{420:o}")
```

```output
0o755 0o10 644
```

## Numbers

### abs

`abs(number)`

The absolute value. `abs(-9223372036854775808)` doesn't fit in 64 bits, so it's an OverflowError.

```sabf
print(abs(-3), abs(2.5), abs(-0.0))
```

```output
3 2.5 0.0
```

### round

`round(number, ndigits=nil)`

Rounds to the nearest int, or with `ndigits` to that many digits after the point (before it, if negative). A tie
goes to the even neighbour, as in Python. Without `ndigits` the result is an int. With `ndigits` it's the same type
as `number`.

```sabf
print(round(2.5), round(3.5), round(2.567, 1), round(1234, -2), round(7.0, 0))
```

```output
2 4 2.6 1200 7.0
```

`round(2.675, 2)` gives `2.67`, because 2.675 can't be stored exactly and is a little less than it looks.

### sum

`sum(iterable, start=0)`

`start` plus all the items. Floats are added with compensation, so `sum([0.1] * 10)` is exactly `1.0`, as in
Python. Lists can be summed with `start=[]`. Strings can't: use `"".join(items)`.

```sabf
print(sum([1, 2, 3]), sum([0.1] * 10), sum([[1], [2, 3]], []), sum([], start=10))
```

```output
6 1.0 [1, 2, 3] 10
```

### min

`min(iterable, key=nil, default=...)`

The smallest item, or the smallest of several arguments: `min(a, b, c)`. With `key`, items are compared by
`key(item)`. Of equal items, the first one wins. An empty iterable is a ValueError, unless `default` is given, which is
then returned. `default` has no default of its own, and can't be combined with several arguments.

```sabf
loads = {"web1": 0.7, "web2": 0.2, "web3": 0.4}
print(min(3, 1, 2), min("hello"), min(loads, key=lambda h: loads[h]), min([], default=0))
```

```output
1 e web2 0
```

### max

`max(iterable, key=nil, default=...)`

The largest item, by the same rules as [`min`](#min).

```sabf
print(max([3, 1, 2]), max(["bb", "a", "ccc"], key=len), max([], default=nil))
```

```output
3 ccc nil
```

## Sequences

### len

`len(value)`

The number of characters of a string, bytes in bytes, items in a list, keys in a dict, or ints in a range. Networks
(`net.cidr`) and windows have a length too, described on their pages. Anything else is a TypeError.

```sabf
print(len("héllo"), len("héllo".encode()), len([1, 2]), len({"a": 1}), len(range(0, 10, 3)))
```

```output
5 6 2 1 4
```

### range

`range(stop)`, `range(start, stop[, step])`

The ints from `start` (0 if left out) up to, but not including, `stop`, counting by `step` (1 if left out; it can be
negative, but not 0). A range makes its numbers as a loop asks for them, so `range(10**9)` takes no memory. It works
with `for`, `in`, `len()`, `==` and `list()`. Unlike in Python, it can't be indexed or sliced: use
`list(range(...))` for that.

```sabf
print(list(range(4)), list(range(2, 5)), list(range(10, 0, -3)))
print(len(range(0, 100, 7)), 49 in range(0, 100, 7))
```

```output
[0, 1, 2, 3] [2, 3, 4] [10, 7, 4, 1]
15 true
```

### sorted

`sorted(iterable, key=nil, reverse=false)`

A new sorted list of the items. With `key`, items are sorted by `key(item)`. The sort is stable: equal items keep their
order. Items that can't be compared with each other, such as an int and a string, are a TypeError.
[`list.sort`](lists-dicts.md#listsort) sorts a list in place.

```sabf
hosts = ["web10", "db1", "web2"]
print(sorted(hosts), sorted(hosts, key=len), sorted(hosts, reverse=true))
print(sorted({"b": 1, "a": 2}), sorted("cab"))
```

```output
["db1", "web10", "web2"] ["db1", "web2", "web10"] ["web2", "web10", "db1"]
["a", "b"] ["a", "b", "c"]
```

### reversed

`reversed(iterable)`

A new list of the items in reverse order. Python returns an iterator here; SABF returns a list.

```sabf
print(reversed([1, 2, 3]), reversed("abc"), reversed(range(3)))
```

```output
[3, 2, 1] ["c", "b", "a"] [2, 1, 0]
```

### enumerate

`enumerate(iterable, start=0)`

A list of `[index, item]` pairs, counting from `start`. Python returns an iterator here; SABF returns a list. It's
mostly used in a `for` loop that unpacks each pair:

```sabf
for n, host in enumerate(["web1", "web2"], start=1):
    print(n, host)
print(enumerate("ab"))
```

```output
1 web1
2 web2
[[0, "a"], [1, "b"]]
```

### zip

`zip(*iterables, strict=false)`

A list of lists: the first items of each iterable, then the second items, and so on, stopping at the shortest one.
With `strict=true`, iterables of different lengths are a ValueError instead. Python returns an iterator here; SABF
returns a list.

```sabf
names = ["web1", "web2", "web3"]
ips = ["10.0.0.1", "10.0.0.2"]
print(zip(names, ips))
print(dict(zip(names, [80, 443, 8080])))
print(zip(names, ips, strict=true))
```

```output
[["web1", "10.0.0.1"], ["web2", "10.0.0.2"]]
{"web1": 80, "web2": 443, "web3": 8080}
[stderr]
ValueError: zip() argument 2 is shorter than argument 1 on line 5
[exit 1]
```

### any

`any(iterable)`

`true` if any item is true, `false` otherwise (also for an empty iterable). It stops at the first true item.

```sabf
disks = [0.42, 0.97, 0.61]
print(any([d > 0.9 for d in disks]), any([]))
```

```output
true false
```

### all

`all(iterable)`

`true` if every item is true (also for an empty iterable), `false` otherwise. It stops at the first false item.

```sabf
results = {"disk": true, "load": true, "dns": false}
print(all(results.values()), all([]))
```

```output
false true
```
