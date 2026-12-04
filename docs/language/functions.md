# Functions

## def

`def` makes a function. Parameters can have defaults, and a call can pass arguments by position or by name.
Arguments by name come after the ones by position:

```sabf
def connect(host, port=22, user="root"):
    return f"{user}@{host}:{port}"

print(connect("web1"))
print(connect("web1", 2222))
print(connect("web1", user="deploy"))
print(connect(port=2222, host="web2"))
```

```output
root@web1:22
root@web1:2222
deploy@web1:22
root@web2:2222
```

A function without a `return`, or with a bare `return`, gives `nil`. To give back several values, return a list
and unpack it:

```sabf
def bounds(values):
    return [min(values), max(values)]

low, high = bounds([3, 1, 2])
print(low, high)
```

```output
1 3
```

Calling a function with too few or too many arguments, or with a name it doesn't have, is a TypeError:

```sabf
def restart(unit, wait=true):
    pass

restart("nginx", wiat=false)
```

```output
[stderr]
TypeError: restart() got an unexpected keyword argument 'wiat' on line 4
[exit 1]
```

A default is evaluated once, when `def` runs, as in Python. A list or a dict used as a default is therefore shared
by every call that doesn't pass its own. Use `nil` as the default and make the list inside:

```sabf
def collect(item, into=nil):
    if into == nil:
        into = []
    into.append(item)
    return into

print(collect(1), collect(2))
```

```output
[1] [2]
```

Parameters with defaults come after those without. There are no `*args`, `**kwargs` or keyword-only parameters
yet.

## lambda

`lambda params: expression` makes a small function in place. It's mostly for `key=` arguments and callbacks:

```sabf
hosts = ["web10", "web2", "db1"]
print(sorted(hosts, key=len))
print(sorted(hosts, key=lambda h: int(h[-1])))
square = lambda x: x * x
print(square(7))
```

```output
["db1", "web2", "web10"]
["web10", "db1", "web2"]
49
```

## Functions are values

A function can be stored in a variable, a list or a dict, passed to another function, and returned from one:

```sabf
def check_disk():
    return true

def check_load():
    return false

checks = {"disk": check_disk, "load": check_load}
for name, check in checks.items():
    print(name, "ok" if check() else "FAILED")
```

```output
disk ok
load FAILED
```

## Scope

Scoping follows Python's rules. A name that a function assigns to anywhere in its body (with `=`, `+=`, a `for`
target, a `def` or a parameter) is local to that function. Every other name it uses comes from the functions around
it, then from the top level of the file:

```sabf
limit = 10
def over(values):
    count = 0                    # local
    for v in values:             # v is local too
        if v > limit:            # limit comes from the top level
            count += 1
    return count

print(over([5, 15, 25]))
```

```output
2
```

Assigning to a name inside a function never changes the top-level one. `global name` makes the function's
assignments go to the top-level variable, and `nonlocal name` to the variable of the enclosing function:

```sabf
runs = 0
def run_once():
    global runs
    runs += 1

def counter():
    n = 0
    def next():
        nonlocal n
        n += 1
        return n
    return next

run_once()
run_once()
tick = counter()
print(runs, tick(), tick(), tick())
```

```output
2 1 2 3
```

A function that reads a local name before assigning it is an error that names the variable. It never falls back
to the top-level variable of the same name:

```sabf
total = 100
def report():
    print(total)
    total = 0

report()
```

```output
[stderr]
NameError: Local variable 'total' used before it was assigned on line 3
[exit 1]
```

## Recursion

A function can call itself, up to 1000 calls deep. Deeper is a RecursionError, which a script can catch like any
other error.
