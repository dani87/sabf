# window: counting events over time

`window(span)` makes a sliding-window counter: it counts how often each key was seen in the last `span` seconds. It
answers questions such as "has this IP failed to log in 5 times in the last 10 minutes?" or "has this service
restarted 3 times in an hour?". Each key's old hits drop out as they get older than the span.

```sabf
failures = window(10m)
for ip in ["10.0.0.7", "10.0.0.9", "10.0.0.7", "10.0.0.7"]:
    if failures.add(ip) >= 3:
        print("too many failures from", ip)
print(failures.count("10.0.0.7"), failures.keys())
```

```output
too many failures from 10.0.0.7
3 ["10.0.0.7", "10.0.0.9"]
```

A key can be a string, a number, a bool, `nil` or an IP address, like a dict key. `len(w)` is the number of keys
that have hits in the span, and `w.span` is the span in seconds. Hits are timed with a clock that only goes
forward, so changing the system time doesn't affect them.

Signatures are written as in [Built-in functions](builtins.md): `[x]` can be left out but only goes by position, and
`name=value` can also be given by name.

### window

`window(span)`

A new, empty window that counts over the last `span` seconds. Units work: `window(30s)`, `window(1h)`. The span must
be more than 0 and at most 3650 days.

```sabf
w = window(1m)
print(w, w.span, len(w))
window(0)
```

```output
<window 60s> 60 0
[stderr]
ValueError: window() span must be more than 0 and at most 3650d on line 3
[exit 1]
```

### window.add

`w.add(key)`

Records one hit for the key now, and returns how many hits the key has in the span, this one included.

```sabf
restarts = window(1h)
print(restarts.add("nginx"), restarts.add("nginx"), restarts.add("redis"))
```

```output
1 2 1
```

### window.count

`w.count(key)`

How many hits the key has in the span, without adding one. A key never seen has 0.

```sabf
w = window(100ms)
w.add("a")
print(w.count("a"), w.count("b"))
sleep(150ms)
print(w.count("a"))
```

```output
1 0
0
```

### window.reset

`w.reset([key])`

Forgets the key's hits, or every key's without an argument. For example, after a successful login.

```sabf
w = window(10m)
w.add("alice")
w.add("bob")
w.reset("alice")
print(w.keys())
w.reset()
print(len(w))
```

```output
["bob"]
0
```

### window.keys

`w.keys()`

A list of the keys that have hits in the span.

```sabf
w = window(1m)
for user in ["root", "admin", "root"]:
    w.add(user)
print(w.keys(), [[k, w.count(k)] for k in w.keys()])
```

```output
["root", "admin"] [["root", 2], ["admin", 1]]
```
