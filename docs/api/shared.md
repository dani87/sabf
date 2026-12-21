# shared: counting across processes

A [`parallel()`](run.md#parallel) call and a [`workers()`](run.md#workers) worker each run in a process of their
own, so a global one of them changes isn't seen by the script or the others. A shared table is the exception:
`shared(capacity)` makes a table of numbers in memory the script shares with the processes it starts afterwards, and
every one of them reads and changes the same table. `t.add(key)` adds to a key atomically, however many workers do
it at once, so no count is lost.

```sabf
seen = shared(1000)
def check(host):
    seen.add("checked")
    if host.startswith("db"):
        seen.add(("down", host))
    return host

parallel(check, ["web1", "web2", "db1", "db2"])
print(seen["checked"], seen[("down", "db1")], seen.get(("down", "web1"), 0), len(seen))
```

```output
4 1 0 3
```

**Keys** are strings, bytes, numbers, bools, `nil`, IP addresses and networks, and tuples of those, up to 64 bytes
once encoded: a string of up to 62 bytes, or a tuple of a short name and an IP address. A longer key is a
ValueError, and a key of another kind (a list, a dict) is a TypeError. Keys equal as dict keys are one key: `1`,
`1.0` and `true` are the same key, and it's listed as `1` whichever way it was stored. **Values** are ints and
floats: anything else is a TypeError. `t[key]` reads a key, `t[key] = value` sets one, `del t[key]` removes one (a
key that isn't there is a KeyError), and `key in t` and `len(t)` work as for a dict.

**Atomic operations.** Each operation on its own is atomic, but `t[key] += 1` is two of them, a read and a write:
two workers can read the same value, and one of the additions is lost. `t.add(key)` does both at once, and is the
way to count.

**Who shares it.** The processes started after `shared()`: the calls of a later `parallel()`, and the workers of a
pool made later with `workers()`. A pool made before the table doesn't have it. Other scripts and other runs of the
same script don't see it, and it's gone when the last process using it ends. A table can't be returned from a call or
a worker, or sent as an item, which is a TypeError, and `json` can't encode it.

**Its size is fixed.** A table holds up to `capacity` keys. Adding a new key to a full table is a ValueError; the
keys already in it can still change, and `del` makes room. Each key takes a 96-byte slot, and there are 1.33 to 2.67
slots per key of capacity, so `shared(100000)` takes about 12 MB, and up to twice that for a moment while it's
rebuilt. Under a memory limit ([embedding](../embedding.md)), the table counts at that larger size from the start.

**Rebuilds.** A removed key leaves a marker in its slot, so that keys after it are still found. When markers fill a
quarter of the slots, or keys and markers together leave less than an eighth of them free, the next change rebuilds
the table without the markers, and every process waits for it. On a laptop, that takes about 25 ms for
`shared(100000)` and about 1.5 s for `shared(10000000)`. A table whose keys are only added and changed is never
rebuilt.

**A worker killed mid-change.** A worker that ends while changing the table (killed by its `timeout=`, say) leaves
the table as it was before that change or as it is after it, never in between, and the next process to use the table
carries on. A rebuild it didn't finish is as if it never started.

`for key in t` goes over a copy of the keys taken when the loop starts, and the keys come in no particular order.
A table is true when it has keys, equal only to itself, and printed with its size:

```sabf
t = shared(100)
print(t, bool(t), type(t))
t["a"] = 1
for key in t:
    t.add(key)
print(t, t == shared(100))
```

```output
<shared: 0 of 100 keys> false shared table
<shared: 1 of 100 keys> false
```

Signatures are written as in [Built-in functions](builtins.md): `[x]` can be left out but only goes by position, and
`name=value` can also be given by name.

### shared

`shared(capacity)`

A new, empty table for up to `capacity` keys (1 to 10,000,000). `t.capacity` is that number.

```sabf
t = shared(10)
print(t, t.capacity)
shared(0)
```

```output
<shared: 0 of 10 keys> 10
[stderr]
ValueError: shared() capacity must be 1 to 10000000 on line 3
[exit 1]
```

### shared.add

`t.add(key, n=1)`

Adds `n` to the key's value and returns the new value, in one step no other process can come between. A key that
isn't there starts at 0. As with `+`, an int plus a float is a float, and an int that overflows is an OverflowError
that leaves the value as it was.

```sabf
t = shared(10)
print(t.add("errors"), t.add("errors"), t.add("errors", 5))
print(t.add("load", 0.5), t.add("errors", n=0.5))
```

```output
1 2 7
0.5 7.5
```

### shared.get

`t.get(key, default=nil)`

The key's value, or `default` if it isn't there.

```sabf
t = shared(10)
t["web1"] = 3
print(t.get("web1"), t.get("web2"), t.get("web2", 0))
```

```output
3 nil 0
```

### shared.keys

`t.keys()`

A list of the keys, copied in one step, in no particular order.

```sabf
t = shared(10)
for host in ["web1", "web2", "web1"]:
    t.add(host)
print(sorted(t.keys()))
```

```output
["web1", "web2"]
```

### shared.values

`t.values()`

A list of the values, copied in one step, in no particular order.

```sabf
t = shared(10)
t["a"] = 2
t["b"] = 3
print(sum(t.values()))
```

```output
5
```

### shared.items

`t.items()`

A list of `(key, value)` tuples, copied in one step, so each value goes with its key even while workers change the
table. They come in no particular order.

```sabf
t = shared(10)
for host in ["web1", "web2", "web1"]:
    t.add(host)
for host, n in sorted(t.items()):
    print(host, n)
```

```output
web1 2
web2 1
```

### shared.clear

`t.clear()`

Removes every key, at once for every process.

```sabf
t = shared(10)
t.add("a")
t.clear()
print(len(t), "a" in t)
```

```output
0 false
```
