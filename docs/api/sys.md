# sys and env

`sys` holds what the script knows about how it was started: its arguments and whether it's a dry run. It also
holds `sys.exit()`. `env` holds the environment variables that commands get.

## sys

### sys.args

`sys.args`

The arguments the script was started with, as a list of strings, without the script's own name (Python's
`sys.argv[1:]`). For options and help text, [`args.parse()`](args.md) does the parsing.

<!-- args: web1 "db 2" --force -->
```sabf
print(sys.args, len(sys.args))
for host in sys.args:
    if not host.startswith("-"):
        print("deploying to", host)
```

```output
["web1", "db 2", "--force"] 3
deploying to web1
deploying to db 2
```

### sys.exit

`sys.exit([status])`

Ends the script. Without an argument the exit status is 0. With an int it's that status, and with a string the
string is printed to stderr and the status is 1. No `except` stops it, but `finally` blocks run on the way out.
[Errors](../language/errors.md#sysexit) has the details.

```sabf
try:
    if not fs.exists("app.conf"):
        sys.exit("app.conf is missing")
finally:
    print("cleaning up")
```

```output
cleaning up
[stderr]
app.conf is missing
[exit 1]
```

### sys.dry_run

`sys.dry_run`

`true` when the script runs under `sabf --dry-run`. Then commands and file changes are recorded on stderr instead of
done: `run()` returns a result with code 0 and no output, and `fs.write()` and the like change nothing. A script
reads `sys.dry_run` to skip steps that depend on a real result, or to say what it would do.

<!-- flags: --dry-run -->
```sabf
r = run("systemctl", "restart", "nginx")
print(sys.dry_run, r.code, repr(r.out))
if sys.dry_run:
    print("would wait for nginx here")
```

```output
true 0 ""
would wait for nginx here
[stderr]
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":1,"action":"run","args":["systemctl","restart","nginx"],"dry_run":true,"ms":0}
```

A command run with `readonly=true` runs under `--dry-run` too, since it changes nothing.

## env

### env

`env`

A dict of the environment variables, loaded when the script starts. Every `run()` passes the dict's current
contents to the command, so a change to `env` applies to every command after it. `run(env={...})` adds variables
for one command only.

```sabf
print(type(env), "PATH" in env, env.get("NO_SUCH_VAR", "unset"))
env["STAGE"] = "test"
print(run("sh", "-c", "echo stage=$STAGE").out, end="")
del env["STAGE"]
print(run("sh", "-c", "echo stage=${STAGE-unset}").out, end="")
```

```output
dict true unset
stage=test
stage=unset
```

The keys and values must be strings. Any other value is a TypeError at the next `run()`:

```sabf
env["WORKERS"] = 4
run("true")
```

```output
[stderr]
TypeError: env["WORKERS"] must be a string, not int on line 2
[exit 1]
```

Change `env` in place, with `env[k] = v`, `del env[k]`, `env.update()` or `env.clear()`. `env = {...}` makes the
name `env` point to a new dict, and commands still get the old one.
