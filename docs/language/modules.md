# Modules

A program can be split into several files. Each `.sab` file is a module, and `import` loads one by its name. Take
a file `checks.sab`:

<!-- file: checks.sab -->
```sabf
# checks.sab
limit = 90

def disk_ok(percent):
    return percent < limit
```

A script next to it imports it and uses its names through the module:

```sabf
import checks

print(checks.disk_ok(50), checks.disk_ok(95), checks.limit)
```

```output
true false 90
```

## import and from

| Statement | Gives |
|---|---|
| `import checks` | the module `checks.sab` as `checks` |
| `import checks as c` | the same module as `c` |
| `import lib.nginx as nginx` | `lib/nginx.sab`; a dotted name needs `as` |
| `from checks import disk_ok` | the module's `disk_ok` as `disk_ok` |
| `from checks import disk_ok, limit as max_percent` | several names, renamed with `as` |

<!-- file: lib/nginx.sab -->
```sabf
# lib/nginx.sab
port = 80

def url(host):
    return f"http://{host}:{port}"
```

```sabf
import lib.nginx as nginx
from lib.nginx import url

print(nginx.url("web1"), url("web2"), nginx.port)
```

```output
http://web1:80 http://web2:80 80
```

Imports go at the top level of a file, not inside a function, an `if`, a loop or a `try`. `from m import *` and
relative imports (`from . import x`) don't exist.

## Where modules are found

A module is looked up in this order:

1. the directory of the file that imports it (not the current directory), so a program finds its own modules
   wherever it's run from. For a script started through a symlink, that's the directory of the real file;
2. each directory in the environment variable `SABF_PATH`, separated by `:`;
3. the directories an embedding program adds with `sabf_set_path()`.

The names of the built-in namespaces (`fs`, `json`, `re` and the others) always mean the built-in, so
`import json` works and can't be shadowed by a `json.sab`.

## Everything is checked before anything runs

Every import in the whole program, including imports inside modules, is found and parsed before the first line
runs. A missing module, a syntax error in any file, or an import cycle (a imports b, b imports a) stops the program
before it has done anything. Here `starting` is never printed:

```sabf
print("starting")
import nosuch
```

```output
[stderr]
ImportError: No module named 'nosuch' (looked for nosuch.sab in .) on line 2
[exit 1]
```

## A module has its own names

Each module has its own top-level variables. A module doesn't see the variables of the script that imports it,
and the script sees the module's only through the module (`checks.limit`). Names can't leak from one file into
another by accident. A module's variables can be read from outside but not assigned (`checks.limit = 10` is a
syntax error). Give the module a function that changes them, if it should be changeable.

`checks.limit` always reads the variable as it is now. `from checks import limit` copies its value once, when the
import runs.

A module's code runs once, the first time it's imported, however many files import it. Its `print()` calls and
other top-level statements run at that point.

## `__name__` and `__file__`

`__name__` is `"__main__"` in the script that was started, and the module's name (`"checks"`, `"lib.nginx"`) in a
module. `if __name__ == "__main__":` lets a library file run as a script too, for example to test itself.

`__file__` is the path of the current file, as it was given or found. `fs.join(fs.dirname(__file__), "data.json")`
finds a file that ships next to the module.

<!-- file: tool.sab -->
```sabf
def greet():
    return "hello from " + __name__

if __name__ == "__main__":
    print("started directly:", __file__)
```

```sabf
import tool
print(tool.greet(), __name__, __file__)
```

```output
hello from tool __main__ example.sab
```

An error inside a module names the file it comes from (`ValueError: bad port on line 12 in lib/nginx.sab`), and
`e.file` holds that path.
