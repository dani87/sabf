# Coming from Python

SABF reads like Python and follows Python 3 wherever it can: the same indentation, the same scoping, the same
`for`, `def`, `try` and comprehensions, the same string methods and format specs. This page lists where it differs.
Most differences are on purpose: where Python guesses or carries on, SABF stops with an error, because a script
that runs as root should fail loudly rather than do half a job.

## Spelled differently

| Python | SABF |
|---|---|
| `None`, `True`, `False` | `nil`, `true`, `false` |
| `['a', True, None]` when printed | `["a", true, nil]` |
| `sys.argv[1:]` | `sys.args` (without the script's name) |
| `except (ValueError, KeyError):` | two clauses, or `except Error:` |
| `s.startswith(("a", "b"))` | `s.startswith(["a", "b"])` (a list, since there are no tuples) |
| `"%s=%d" % (k, v)`, `"{}".format(v)` | `f"{k}={v}"` |
| `isinstance(x, dict)`, `type(x) == dict` | `type(x) == "dict"` (a name, see [Values](values.md)) |

```sabf
print(["web1", true, nil], "web1".startswith(["web", "db"]))
```

```output
["web1", true, nil] true
```

## Not in SABF

| Python | Use instead |
|---|---|
| classes | dicts, and functions that take them |
| tuples, `x = 1, 2`, `return a, b` | lists: `return [a, b]`, then `a, b = f()` |
| sets | a dict with the items as keys, or `x in list` |
| generators, `yield`, generator expressions | list comprehensions |
| `with` | `try` / `finally`; `fs.write()` and `fs.read()` open and close the file themselves |
| `is`, `is not` | `==` and `!=` (`x == nil`) |
| `assert` | `if not cond: raise ValueError("...")` |
| `*args`, `**kwargs`, `a, *rest = ...`, `f(*xs)` | pass a list or a dict |
| `:=`, `match` | an assignment before the `if`; `if` / `elif` |
| `;` between statements, `\` at the end of a line | one statement per line; break lines inside `()` |
| `"a" "b"` (implicit concatenation) | `"a" + "b"`, across lines inside `()` if it's long |

`assert`, `class`, `is`, `with`, `yield`, `async` and `await` are reserved, so a script that uses them is a syntax
error and never runs.

## Lists where Python has iterators, tuples and views

`reversed()`, `enumerate()` and `zip()` return lists, `partition()` and `rpartition()` return lists of three, and a
dict's `keys()`, `values()` and `items()` return new lists. They work the same in a `for` loop, and print as what
they hold. A `range` is lazy, as in Python, but can't be indexed or sliced: `list(range(10))[2]`.

```sabf
print(enumerate(["a", "b"]), "k=v".partition("="), {"a": 1}.items())
```

```output
[[0, "a"], [1, "b"]] ["k", "=", "v"] [["a", 1]]
```

A few calls take less than Python's: `dict()` and `d.update()` take no keyword arguments, there's no
`str(b, encoding)` (use `b.decode()`), and the only encodings are UTF-8, ASCII and Latin-1. The
[built-in functions](../api/builtins.md), [string methods](../api/strings.md) and [list and dict
methods](../api/lists-dicts.md) note the differences one by one.

## Stricter than Python

**Ints are 64-bit.** Python's ints grow without limit. A SABF result outside -2⁶³ … 2⁶³-1 is an OverflowError, never
a wrong number:

```sabf
print(2 ** 62)
print(2 ** 63)
```

```output
4611686018427387904
[stderr]
OverflowError: Integer overflow on line 2
[exit 1]
```

**An unknown escape is an error.** In Python, `"\d"` is a warning and keeps the backslash. In SABF it's a syntax
error, so a regex or a Windows path can't lose a backslash by accident. Write `r"\d"` or `"\\d"`:

```sabf
print(re.findall(r"\d+", "web12 db3"))
print("\d")
```

```output
[stderr]
SyntaxError: Invalid escape '\d'; write '\\d' for a backslash, or use a raw string r"..." on line 2
[exit 1]
```

Nothing is printed, not even the first line: a syntax error stops the script before it starts.

**Format specs are checked before the script runs.** `f"{x:zz}"` is a syntax error even in a branch that never
runs. Python only fails when the line is reached.

**JSON is strict.** `json.parse()` refuses `NaN`, `Infinity` and duplicate keys, which Python's `json` accepts
(the last duplicate wins there):

```sabf
print(json.parse('{"port": 80, "port": 8080}'))
```

```output
[stderr]
ValueError: json.parse: duplicate key "port" (JSON line 1, column 14) on line 1
[exit 1]
```

**`sys.exit()` can't be caught.** In Python, `sys.exit()` raises SystemExit, which a bare `except:` swallows. In SABF,
no `except` stops it, and only `finally` blocks run on the way out (see [Errors](errors.md#sysexit)).

**Imports are checked before anything runs**, and only allowed at the top level of a file. Python loads a module
when the `import` line runs, and allows imports inside functions. See [Modules](modules.md).

## Floats compare with a tolerance

`==` on floats allows for rounding error, so `0.1 + 0.2 == 0.3` is true in SABF and false in Python. An int and a
float compare as floats. [Numbers](numbers.md#float-equality) gives the exact rule.

```sabf
print(0.1 + 0.2 == 0.3, 0.1 + 0.2 < 0.3)
```

```output
true false
```

## Units

Durations and sizes can be written with a unit: `30s`, `500ms`, `5m`, `2h`, `10MB`, `1GiB`. A duration is in
seconds, a size in bytes:

```sabf
print(5m, 500ms, 10MB, 1GiB)
```

```output
300 0.5 10000000 1073741824
```

[Numbers](numbers.md#units-durations-and-sizes) lists all of them.

## Modules work differently

- The standard library needs no import. `fs`, `json`, `re`, `time`, `net` and the rest are always there.
  `import json` is allowed and changes nothing.
- A module is found in the directory of the file that imports it, then in `SABF_PATH`. Python looks in the
  directory of the script that was started and in `sys.path`, but never in the importing file's own directory.
- `import a.b` needs `as`: `import a.b as b`.
- A module's variables can't be assigned from outside (`m.x = 1` is a syntax error).

## The standard library has its own names

The standard library isn't Python's. These are the closest matches for common jobs:

| Python | SABF |
|---|---|
| `open(p).read()`, `open(p, "w").write(s)` | `fs.read(p)`, `fs.write(p, s)` |
| `os.path.exists`, `os.path.join`, `glob.glob` | `fs.exists`, `fs.join`, `fs.glob` |
| `os.remove`, `shutil.rmtree` | `fs.rm(p)`, `fs.rm(p, recursive=true)` |
| `subprocess.run([...], check=True, capture_output=True)` | `run(...)` (checked and captured by default) |
| `json.loads`, `json.dumps` | `json.parse`, `json.text` |
| `json.load(open(p))`, `json.dump(x, open(p, "w"))` | `json.read(p)`, `json.write(p, x)` |
| `os.environ` | `env` |
| `time.sleep(5)` | `sleep(5s)` |
| `datetime.now()` | `time.now()` |

```sabf
json.write("app.json", {"port": 8080})
config = json.read("app.json")
r = run("echo", "listening on", config["port"])
print(r.out.strip(), r.code)
```

```output
listening on 8080 0
```

`run()` never goes through a shell. Each argument is one argument of the command, so a file name with spaces or a
`;` in it can't break the command line.
