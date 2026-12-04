# Errors

When something fails, SABF raises an error. It never returns a special value that's easy to miss. An error that
isn't caught stops the script: sabf prints its kind, its message and its line to stderr, and exits with status 1.

```sabf
print(int("80a"))
```

```output
[stderr]
ValueError: Invalid literal for int() with base 10: "80a" on line 1
[exit 1]
```

## try and except

`try` runs a block. If an error happens there, the first `except` clause whose kind matches it runs:

```sabf
def read_config(path):
    try:
        return json.read(path)
    except FileNotFoundError:
        return {}
    except ValueError as e:
        print("broken config:", e)
        return {}

fs.write("bad.json", "{,}")
print(read_config("missing.json"))
print(read_config("bad.json"))
```

```output
{}
broken config: bad.json: expected a key in quotes, got ',' (JSON line 1, column 2)
{}
```

- `except Kind:` matches that kind and its children. `except OSError` catches a FileNotFoundError, and
  `except Error` catches everything.
- `except Kind as e:` gives the error value a name.
- A bare `except:` catches every error, and must be the last clause.
- Each clause names one kind. For two kinds, write two clauses, or catch their parent.

Catch the narrowest kind you can handle. `except Error` around a whole script hides typos (a NameError) along with
the failures you meant to catch.

## finally

A `finally:` block runs however the `try` block ends: normally, by an error (caught or not), by `return`, `break` or
`continue`, or by `sys.exit()`. It's the place for cleanup that must happen:

```sabf
lock = "deploy.lock"
fs.write(lock, "")
try:
    print("deploying")
    raise CommandError("rsync failed")
finally:
    fs.rm(lock)
    print("lock removed:", not fs.exists(lock))
```

```output
deploying
lock removed: true
[stderr]
CommandError: rsync failed on line 5
[exit 1]
```

## The error value

An error caught with `as e` has these members:

| Member | What it is |
|---|---|
| `e.message` | the message, a string (`str(e)` and `print(e)` give the same) |
| `e.kind` | the error kind, such as `FileNotFoundError`; `e.kind.name` is its name as a string |
| `e.line` | the line it was raised on |
| `e.file` | the module it was raised in, or `nil` in the main script |

Some errors carry more. A CommandError from `run()` has `e.code`, `e.out` and `e.err`, and an HTTPError has
`e.status`, `e.text` and `e.headers`. Each function's page lists what its errors hold.

```sabf
try:
    run("ls", "/no/such/dir")
except CommandError as e:
    print(e.kind.name, e.code, e.line)
    print(e.err.strip())
```

```output
CommandError 2 2
ls: cannot access '/no/such/dir': No such file or directory
```

## raise

`raise Kind("message")` raises a new error. `raise Kind` raises one with an empty message. A bare `raise` inside an
`except` block raises the error being handled again, for when you only want to log it on the way:

```sabf
def check_port(port):
    if not (1 <= port <= 65535):
        raise ValueError(f"bad port: {port}")
    return port

try:
    check_port(70000)
except ValueError as e:
    print("logged:", e)
    raise
```

```output
logged: bad port: 70000
[stderr]
ValueError: bad port: 70000 on line 3
[exit 1]
```

An error value can also be made without raising it (`err = ValueError("x")`), and raised later with `raise err`.

## The error kinds

`Error` is the parent of every kind. `OSError` is the parent of the kinds for files and the system.

| Kind | Raised when |
|---|---|
| `Error` | the parent of all; catches anything |
| `TypeError` | a value of the wrong type: `"n=" + 5`, a wrong number of arguments |
| `ValueError` | the right type but a bad value: `int("80a")`, broken JSON, a bad regex |
| `IndexError` | a list, string or bytes index out of range |
| `KeyError` | a dict key that isn't there |
| `AttributeError` | a member that a value or namespace doesn't have |
| `NameError` | a name that isn't defined, or a local read before it's assigned |
| `ZeroDivisionError` | dividing by zero |
| `OverflowError` | an int result outside 64 bits, a float `**` too large |
| `RecursionError` | calls nested deeper than 1000, or values nested too deep |
| `MemoryError` | the script's memory limit is reached |
| `RuntimeError` | a dict changed size while a loop went over it |
| `CommandError` | a command failed or couldn't be started, or a systemd job failed |
| `TimeoutError` | a `timeout=` ran out |
| `NotAllowedError` | the script wasn't given a permission it needed (`--sandbox`, `--allow-*`) |
| `HTTPError` | an HTTP response with a status outside 2xx |
| `ImportError` | a module can't be found or loaded |
| `SyntaxError` | a script, module or template that can't be parsed |
| `OSError` | a failure from the system, with these children for the common cases: |
| `FileNotFoundError` | no such file or directory |
| `PermissionError` | permission denied |
| `FileExistsError` | the file already exists |
| `IsADirectoryError` | a directory where a file was expected |
| `NotADirectoryError` | a file where a directory was expected |

NotAllowedError isn't an OSError, so `except OSError` can't swallow a sandbox refusal by accident.

A syntax error in the script itself or in a module stops everything before the script starts, so a script can only
catch the SyntaxErrors that arise while it runs, such as from `template.render()`.

## sys.exit

`sys.exit()` ends the script at once, with exit status 0. `sys.exit(code)` uses that status. `sys.exit("message")`
prints the message to stderr and exits with status 1. `except` doesn't catch it, even a bare `except:`, but
`finally` blocks still run on the way out:

```sabf
try:
    if not fs.exists("app.conf"):
        sys.exit("app.conf is missing")
except:
    print("never printed")
finally:
    print("cleaning up")
```

```output
cleaning up
[stderr]
app.conf is missing
[exit 1]
```
