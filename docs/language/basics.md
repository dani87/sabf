# Basics

A SABF script is a text file, usually named `*.sab`, that `sabf` runs from top to bottom:

```sh
sabf backup.sab
sabf deploy.sab web1 web2     # arguments for the script are in sys.args
```

With `#!/usr/bin/env sabf` as its first line and the execute bit set, a script runs as a command of its own.
[Running sabf](../cli.md) has sabf's options, such as `--sandbox` and `--dry-run`.

```sabf
#!/usr/bin/env sabf
# Counts the lines of each log file in the current directory.
fs.write("app.log", "started\nready\n")
for path in fs.glob("*.log"):
    print(path, len(fs.lines(path)))
```

```output
app.log 2
```

## The whole script is checked before it runs

SABF reads and checks the whole script, and every module it imports, before it runs any of it. A syntax error
anywhere stops the script before it has done anything, so a typo near the end can't leave a job half done:

```sabf
print("deleting old backups")
fs.rm("/var/backups/old", recursive=true)
print("done"
```

```output
[stderr]
SyntaxError: '(' was never closed on line 3
[exit 1]
```

Nothing was printed and nothing was deleted. An error that happens while the script runs, such as a missing file,
stops it at that point. That error can be caught and handled (see [Errors](errors.md)). If it isn't caught, sabf
prints its kind, its message and the line to stderr, and exits with status 1:

```sabf
print("before")
print(fs.read("/no/such/file"))
print("after")
```

```output
before
[stderr]
FileNotFoundError: /no/such/file: No such file or directory on line 2
[exit 1]
```

## Lines and indentation

Each statement goes on a line of its own. Blocks (the body of an `if`, a loop or a function) are indented under a
line that ends in `:`, as in Python. Use four spaces per level. A block that is a single simple statement can
follow the `:` on the same line:

```sabf
load = 0.4
if load > 0.9:
    print("busy")
    print("check the workers")
else:
    print("ok")
if load < 0.5: print("quiet")
```

```output
ok
quiet
```

Inside `()`, `[]` and `{}`, line breaks don't end a statement, so a long call or list can go over several lines:

```sabf
hosts = [
    "web1",
    "web2",   # a trailing comma is fine
]
print(len(hosts), ", ".join(hosts))
```

```output
2 web1, web2
```

There's no `;` between statements on one line, and no `\` to continue a line.

`#` starts a comment, which runs to the end of the line.

## Names and keywords

Names are made of letters, digits and `_`, and don't start with a digit. They are case-sensitive. These words are
keywords and can't be used as names:

```text
and  as  break  continue  def  del  elif  else  except  false  finally  for  from  global  if  import  in
lambda  nil  nonlocal  not  or  pass  raise  return  true  try  while
```

`true`, `false` and `nil` are written in lower case. `nil` means "no value", like Python's `None`.

These words are reserved for later versions, and using them is a syntax error today:

```text
assert  async  await  class  is  with  yield
```

## What's built in

Everything a script needs is there without an import:

- **functions** such as `print`, `len`, `range`, `str`, `int`, `sorted` and `run`
  (see [Built-in functions](../api/builtins.md));
- **namespaces** that group related functions: `fs`, `json`, `re`, `time`, `net`, `http`, `template`, `args`,
  `struct`, `fw`, `systemd`, `journal`, `serve` and `sys`;
- **the `env` dict**, which holds the environment variables that commands get;
- **the error kinds** such as `ValueError` and `FileNotFoundError` (see [Errors](errors.md)).

```sabf
data = json.parse('{"web1": "up", "db1": "down"}')
down = [name for name, state in data.items() if state != "up"]
print(down)
```

```output
["db1"]
```

`import json`, written out of habit, works and does nothing more. `import` is for loading your own
[modules](modules.md).

## Where to go next

- [Values and types](values.md): the types, truth and equality.
- [Numbers](numbers.md): ints, floats, units such as `30s` and `5GB`.
- [Strings and bytes](strings.md): literals, escapes, f-strings.
- [Operators](operators.md): precedence and what each operator does.
- [Control flow](control-flow.md): `if`, loops, comprehensions, unpacking.
- [Functions](functions.md): `def`, `lambda`, keyword arguments, scoping.
- [Errors](errors.md): `try`, `raise`, the error kinds, `sys.exit`.
- [Modules](modules.md): splitting a program into files.
- [Differences from Python](python.md).
