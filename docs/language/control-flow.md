# Control flow

## if, elif, else

```sabf
disk = 0.93
if disk > 0.95:
    print("critical")
elif disk > 0.9:
    print("warning")
else:
    print("ok")
```

```output
warning
```

The condition can be any value. [Values](values.md#truth) lists what counts as false.

## for

`for` loops over a list, a range, a string (by character), bytes (by byte, as ints), a dict (its keys), a file
opened with `fs.open()` (by line), and the streams some functions return. `enumerate()` adds a counter, `zip()`
walks several lists side by side, and `items()` gives a dict's keys and values:

```sabf
for i in range(2):
    print("round", i)
for n, host in enumerate(["web1", "web2"], start=1):
    print(n, host)
for host, port in {"web1": 80, "db1": 5432}.items():
    print(host, port)
for name, ip in zip(["web1", "web2"], ["10.0.0.1", "10.0.0.2"]):
    print(name, ip)
```

```output
round 0
round 1
1 web1
2 web2
web1 80
db1 5432
web1 10.0.0.1
web2 10.0.0.2
```

Adding or removing keys of a dict while a `for` loops over it is a RuntimeError. Changing the values is fine. To
change the keys, loop over `list(d)`, a copy of them.

## while

```sabf
attempt = 0
while attempt < 5:
    attempt += 1
    if attempt % 2:
        continue        # skip odd attempts
    if attempt > 3:
        break           # leave the loop
    print("attempt", attempt)
```

```output
attempt 2
```

For "retry until it works", [`wait_for()`](../api/run.md#wait_for) already does the counting, the sleeping and the
timeout.

## break, continue and else on loops

`break` leaves the innermost loop, and `continue` goes on with its next round. A loop can have an `else:` block,
which runs when the loop ends without a `break`. That's the place for "searched everything, found nothing":

```sabf
for port in [8080, 8081, 8082]:
    if port not in [8080, 8081]:
        print("free:", port)
        break
else:
    print("no free port")
```

```output
free: 8082
```

`pass` is a statement that does nothing, for a block that needs one.

## Comprehensions

A list comprehension builds a list from a loop, with an optional condition. A dict comprehension builds a dict.
Several `for` and `if` clauses can follow each other:

```sabf
print([n * n for n in range(6) if n % 2 == 0])
print({host: len(host) for host in ["web1", "db"]})
print([[x, y] for x in [1, 2] for y in "ab"])
```

```output
[0, 4, 16]
{"web1": 4, "db": 2}
[[1, "a"], [1, "b"], [2, "a"], [2, "b"]]
```

The loop variables of a comprehension belong to it, and aren't visible after it. Set comprehensions (`{x for ...}`)
and generator expressions (`f(x for x in xs)`) don't exist yet. Use a list comprehension.

## Unpacking

A list on the left of `=`, or after `for`, unpacks a list on the right into several names. The brackets can be left
out when the right side is a list of values written right there. So swapping two values is one line:

```sabf
a, b = 1, 2
a, b = b, a
print(a, b)
[host, [ip, port]] = ["web1", ["10.0.0.1", 80]]
print(host, ip, port)
user, domain = "root@example.com".split("@")
print(user, domain)
```

```output
2 1
web1 10.0.0.1 80
root example.com
```

The number of names must match the number of items. Anything else is a ValueError ("Too many values to unpack"), not
a silent partial assignment.

There are no tuples. A bare comma list is only allowed where it is unpacked straight away, so `x = 1, 2` and
`return a, b` are syntax errors. Write `x = [1, 2]` and `return [a, b]`, and unpack the result:
`total, count = stats()`.

## del

`del` removes a name, a list item or slice, or a dict key:

```sabf
config = {"user": "root", "debug": true}
del config["debug"]
ports = [22, 80, 443, 8080]
del ports[0], ports[-1]
print(config, ports)
```

```output
{"user": "root"} [80, 443]
```

Several targets are removed one after the other, from left to right, as in Python.
