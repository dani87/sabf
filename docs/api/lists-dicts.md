# List and dict methods

Lists and dicts can be changed in place, and most of their methods do that: they change the value and return `nil`,
as in Python. So `hosts = hosts.sort()` leaves `hosts` as `nil`; write `hosts.sort()`, or `hosts = sorted(hosts)`.
[Values](../language/values.md#lists-and-dicts-are-shared-not-copied) explains why a change is seen through every
name that refers to the same list.

Signatures are written as in [Built-in functions](builtins.md): `[x]` can be left out but only goes by position, and
`name=value` can also be given by name.

## Lists

### list.append

`lst.append(item)`

Adds one item at the end.

```sabf
failed = []
for host in ["web1", "web2", "db1"]:
    if host != "web2":
        failed.append(host)
print(failed)
```

```output
["web1", "db1"]
```

### list.extend

`lst.extend(iterable)`

Adds every item of a list, range, string or other iterable at the end. `lst += other` does the same.

```sabf
hosts = ["web1"]
hosts.extend(["web2", "web3"])
hosts.extend(range(2))
print(hosts)
```

```output
["web1", "web2", "web3", 0, 1]
```

### list.insert

`lst.insert(index, item)`

Puts the item before position `index`. A negative index counts from the end, and an index past either end puts the
item at that end.

```sabf
steps = ["build", "deploy"]
steps.insert(1, "test")
steps.insert(0, "lint")
steps.insert(99, "notify")
print(steps)
```

```output
["lint", "build", "test", "deploy", "notify"]
```

### list.remove

`lst.remove(item)`

Removes the first item equal to `item`. If there's none, it's a ValueError.

```sabf
hosts = ["web1", "web2", "web1"]
hosts.remove("web1")
print(hosts)
hosts.remove("db1")
```

```output
["web2", "web1"]
[stderr]
ValueError: list.remove(x): x not in list on line 4
[exit 1]
```

### list.pop

`lst.pop([index])`

Removes the item at `index` (the last one if left out) and returns it. An empty list or an index out of range is an
IndexError.

```sabf
queue = ["a", "b", "c"]
print(queue.pop(), queue.pop(0), queue)
```

```output
c a ["b"]
```

### list.clear

`lst.clear()`

Removes every item.

```sabf
batch = [1, 2, 3]
same = batch
batch.clear()
print(batch, same)
```

```output
[] []
```

### list.copy

`lst.copy()`

A new list with the same items. It's shallow: lists inside are shared, not copied.

```sabf
base = ["web1", "web2"]
extra = base.copy()
extra.append("web3")
print(base, extra)
```

```output
["web1", "web2"] ["web1", "web2", "web3"]
```

### list.index

`lst.index(item[, start[, end]])`

The position of the first item equal to `item`, searching from `start` up to `end`. If there's none, it's a ValueError;
`item in lst` tests without an error.

```sabf
levels = ["debug", "info", "warning", "error"]
print(levels.index("warning"), [1, 2, 1].index(1, 1))
```

```output
2 2
```

### list.count

`lst.count(item)`

How many items are equal to `item`. Equal numbers count as the same: `[1.0].count(1)` is 1.

```sabf
codes = [200, 500, 200, 404, 200]
print(codes.count(200), codes.count(301))
```

```output
3 0
```

### list.reverse

`lst.reverse()`

Reverses the list in place. `reversed(lst)` and `lst[::-1]` give a reversed copy instead.

```sabf
stack = [1, 2, 3]
stack.reverse()
print(stack)
```

```output
[3, 2, 1]
```

### list.sort

`lst.sort(key=nil, reverse=false)`

Sorts the list in place. With `key`, items are sorted by `key(item)`. The sort is stable: equal items keep their order,
so sorting by one key and then by another sorts by both. Items that can't be compared with each other are a
TypeError. [`sorted()`](builtins.md#sorted) returns a sorted copy instead.

```sabf
disks = [["/", 0.71], ["/var", 0.93], ["/home", 0.42]]
disks.sort(key=lambda d: d[1], reverse=true)
print(disks)
names = ["web10", "web2", "db1"]
names.sort()
print(names)
```

```output
[["/var", 0.93], ["/", 0.71], ["/home", 0.42]]
["db1", "web10", "web2"]
```

## Dicts

### dict.get

`d.get(key[, default])`

The value for `key`, or `default` (`nil` if left out) if the key isn't there. `d[key]` is a KeyError instead.

```sabf
config = {"port": 8080}
print(config.get("port"), config.get("host"), config.get("host", "localhost"))
```

```output
8080 nil localhost
```

### dict.keys

`d.keys()`

A new list of the keys, in insertion order. Python returns a view here; SABF returns a list. A `for` loop over the
dict itself gives the keys too.

```sabf
ports = {"ssh": 22, "http": 80}
print(ports.keys(), list(ports))
```

```output
["ssh", "http"] ["ssh", "http"]
```

### dict.values

`d.values()`

A new list of the values, in insertion order.

```sabf
loads = {"web1": 0.4, "web2": 0.9}
print(loads.values(), max(loads.values()))
```

```output
[0.4, 0.9] 0.9
```

### dict.items

`d.items()`

A new list of `[key, value]` pairs, in insertion order, mostly for a `for` loop that unpacks them.

```sabf
for name, port in {"ssh": 22, "http": 80}.items():
    print(f"{name:<5} {port}")
```

```output
ssh   22
http  80
```

### dict.pop

`d.pop(key[, default])`

Removes `key` and returns its value. If the key isn't there, returns `default`, or is a KeyError without one.

```sabf
opts = {"verbose": true, "port": 22}
print(opts.pop("verbose"), opts.pop("debug", false), opts)
opts.pop("debug")
```

```output
true false {"port": 22}
[stderr]
KeyError: "debug" on line 3
[exit 1]
```

### dict.setdefault

`d.setdefault(key[, default])`

The value for `key`. If the key isn't there, it's first set to `default` (`nil` if left out). That makes it handy for
grouping:

```sabf
by_role = {}
for host in ["web1", "db1", "web2"]:
    role = host.rstrip("0123456789")
    by_role.setdefault(role, []).append(host)
print(by_role)
```

```output
{"web": ["web1", "web2"], "db": ["db1"]}
```

### dict.update

`d.update(other)`

Sets every key of another dict, or of a list of `[key, value]` lists, replacing the values of keys that are already
there. Keyword arguments (`d.update(port=80)`) aren't supported.

```sabf
defaults = {"port": 80, "workers": 4}
defaults.update({"port": 8080})
defaults.update([["debug", true]])
print(defaults)
```

```output
{"port": 8080, "workers": 4, "debug": true}
```

### dict.clear

`d.clear()`

Removes every key.

```sabf
cache = {"a": 1}
cache.clear()
print(cache, len(cache))
```

```output
{} 0
```

### dict.copy

`d.copy()`

A new dict with the same keys and values. It's shallow: lists and dicts inside are shared.

```sabf
defaults = {"port": 80}
site = defaults.copy()
site["port"] = 8080
print(defaults, site)
```

```output
{"port": 80} {"port": 8080}
```

Python's `popitem()` and `fromkeys()` don't exist. Write `{k: nil for k in keys}` for the second.

## Tuples

A tuple can't be changed, so it has only the two methods that read: `index()` and `count()`, the same as a list's.
[Values](../language/values.md#tuples) describes tuples.

### tuple.index

`t.index(item[, start[, end]])`

The position of the first item equal to `item`, searching from `start` up to `end`. If there's none, it's a ValueError;
`item in t` tests without an error.

```sabf
print(("tcp", "udp", "icmp").index("udp"), (1, 2, 1).index(1, 1))
```

```output
1 2
```

### tuple.count

`t.count(item)`

How many items are equal to `item`. Equal numbers count as the same: `(1.0,).count(1)` is 1.

```sabf
print((22, 80, 22).count(22), (1.0,).count(1))
```

```output
2 1
```
