# Values and types

Every value has one of these types:

| Type | Examples | Notes |
|---|---|---|
| nil | `nil` | "no value", like Python's `None` |
| bool | `true`, `false` | counts as the int 1 or 0 in arithmetic |
| int | `42`, `-7`, `0x1f`, `0o755`, `30s`, `5GB` | 64-bit; going past that range is an error ([Numbers](numbers.md)) |
| float | `2.5`, `1e-3`, `500ms` | 64-bit IEEE 754 |
| string | `"web1"`, `'single'`, `f"{n} hosts"` | Unicode text, always valid UTF-8 ([Strings](strings.md)) |
| bytes | `b"\x00\x01"` | raw bytes |
| list | `[1, "a", nil]` | ordered, any mix of values, can be changed in place |
| tuple | `(1, "a")`, `(1,)`, `()` | like a list, but never changes, so it can be a dict key ([Tuples](#tuples)) |
| dict | `{"port": 22, "user": "root"}` | key-value pairs, in insertion order |
| range | `range(10)` | a lazy sequence of ints |
| function | `def` and `lambda`, and the built-ins | can be stored and passed around |

The standard library adds its own types: times (`time.now()`), IP addresses and networks (`net.ip`, `net.cidr`),
compiled patterns and matches (`re`), open files (`fs.open`), HTTP responses, errors and error kinds. Their pages in
the API reference describe them.

There are no classes. A dict does what a small class would.

`type(x)` gives the name of a value's type as a string, the same name error messages use:

```sabf
print(type(42), type("web1"), type([]), type(nil), type(time.now()))
config = ["port", 80]
if type(config) != "dict":
    print("config must be a dict, not a " + type(config))
```

```output
int string list nil time
config must be a dict, not a list
```

Compare with the name in quotes: `type(x) == int` is always false, because `int` is the conversion function.

## Printing: str and repr

`print()` and `str()` show a string as its plain text. Inside a list or a dict, and with `repr()`, a string is shown
in quotes, so you can see where it starts and ends:

```sabf
print("web1", 22, 2.5, nil, true)
print(["web1", 22, nil], {"port": 22})
print(repr("web1"), repr(b"\x01"))
print(str([1, "a"]), range(3))
```

```output
web1 22 2.5 nil true
["web1", 22, nil] {"port": 22}
"web1" b"\x01"
[1, "a"] range(0, 3)
```

A float always prints with a `.0` or an exponent, so you can tell it from an int: `print(4 / 2)` prints `2.0`.

## Truth

`if`, `while`, `and`, `or` and `not` accept any value. These count as false: `false`, `nil`, `0`, `0.0`, and
anything empty: `""`, `b""`, `[]`, `{}`, `range(0)`. Everything else is true, including `"0"`, `"false"` and `[0]`.

```sabf
for v in [0, "", [], nil, "0", [0], "false"]:
    print(repr(v), "is", bool(v))
```

```output
0 is false
"" is false
[] is false
nil is false
"0" is true
[0] is true
"false" is true
```

## Equality and order

`==` and `!=` work between any two values. Numbers compare by value (`1 == 1.0` and `1 == true` are both true),
strings, bytes, lists and dicts by their contents, and values of different kinds are simply not equal
(`"1" == 1` is false, not an error). Float equality allows for rounding error: `0.1 + 0.2 == 0.3` is true (see
[Numbers](numbers.md#float-equality)).

`<`, `>`, `<=` and `>=` order numbers, strings (by code point), bytes, and lists (item by item, as words in a
dictionary). Ordering values that can't be ordered against each other is an error, not a guess:

```sabf
print([1, 2] < [1, 3], "apple" < "banana", 2 < 2.5)
print(1 < "2")
```

```output
true true true
[stderr]
TypeError: Cannot order int and string on line 2
[exit 1]
```

## Lists and dicts are shared, not copied

Assigning a list or a dict to another name, passing it to a function, or putting it into another list doesn't copy
it. Both names refer to the same list, and a change through one is seen through the other. `copy()` makes a new,
shallow copy:

```sabf
servers = ["web1", "web2"]
same = servers
same.append("web3")
print(servers)

copy = servers.copy()
copy.append("web4")
print(servers, copy)
```

```output
["web1", "web2", "web3"]
["web1", "web2", "web3"] ["web1", "web2", "web3", "web4"]
```

Strings, bytes and numbers can't be changed in place, so sharing them never matters: every operation on a string
makes a new one.

## Tuples

A tuple is a fixed list: it's written with round brackets, and nothing can be added, removed or replaced once it's
made. One item needs a trailing comma, `(1,)`, because `(1)` is just `1` in brackets. A bare comma list makes a tuple
too, so `x = 1, 2` and `return host, port` give tuples. Tuples index, slice, loop, unpack, add (`+`) and repeat
(`*`) like lists, and have the two list methods that don't change anything, `index()` and `count()`
([Tuple methods](../api/lists-dicts.md#tuples)).

```sabf
def endpoint():
    return "10.0.0.1", 443
host, port = endpoint()
flow = (host, port, "tcp")
print(flow, flow[0], flow[1:], len(flow), (1,) + (2, 3))
hits = {}
hits[flow] = hits.get(flow, 0) + 1
print(hits, hits[("10.0.0.1", 443, "tcp")])
flow[0] = "10.0.0.2"
```

```output
("10.0.0.1", 443, "tcp") 10.0.0.1 (443, "tcp") 3 (1, 2, 3)
{("10.0.0.1", 443, "tcp"): 1} 1
[stderr]
TypeError: A tuple doesn't support item assignment on line 9
[exit 1]
```

As in Python, a tuple is never equal to a list, even with the same items (`(1, 2) == [1, 2]` is false), and tuples
order only against tuples. `tuple(x)` makes a tuple from a list or anything else a `for` loop accepts. JSON has no
tuples: `json.text()` writes one as an array. Built-in functions that return several values, such as `enumerate()`,
`zip()`, `partition()` or a dict's `items()`, still return lists. Wherever a built-in takes a list of things (the
arguments of `run()`, `startswith()`'s choices, `args.option(choices=)`), a tuple works too.

## Dict keys

A dict key can be a string, bytes, an int, a float, a bool, nil, an IP address, or a tuple of those (tuples inside
included). A list, a dict, a time, or a tuple holding one of them can't be a key. Numbers that are equal are the same key, so `1`, `1.0` and `true` all find the same entry. Dicts keep
their keys in the order they were first added:

```sabf
ports = {"ssh": 22, "http": 80}
ports["https"] = 443
ports["ssh"] = 2222        # replacing a value keeps its place
print(ports)
print(list(ports), ports.get("ftp"), ports.get("ftp", 21))
print(ports["ftp"])
```

```output
{"ssh": 2222, "http": 80, "https": 443}
["ssh", "http", "https"] nil 21
[stderr]
KeyError: "ftp" on line 6
[exit 1]
```

## Converting between types

`str()`, `int()`, `float()`, `bool()`, `list()`, `tuple()` and `dict()` convert values. Nothing converts on its own:
`"n=" + 5` is an error, so write `"n=" + str(5)` or use an f-string (`f"n={5}"`).

```sabf
print(int("42") + 1, int(3.9), int(-3.9), float("1e3"), str(42) + "!")
print(list("abc"), list(range(3)), dict([["a", 1], ["b", 2]]))
print("n=" + 5)
```

```output
43 3 -3 1000.0 42!
["a", "b", "c"] [0, 1, 2] {"a": 1, "b": 2}
[stderr]
TypeError: Unsupported '+' between types string and int on line 3
[exit 1]
```

`int(3.9)` cuts towards zero, as in Python. `round()` rounds to the nearest value, and a tie goes to the even
one (`round(2.5)` is `2`).
