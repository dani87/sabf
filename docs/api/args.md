# args: command-line arguments

The `args` namespace parses a script's command line, in the style of Python's `argparse` and GNU tools. A script
lists what it takes with `args.positional()`, `args.option()` and `args.flag()`, and `args.parse()` reads
[`sys.args`](sys.md#sysargs) against that list. It returns the values, or prints help or a usage error and ends the
script.

<!-- args: web1 web2 --release 2.1 -n -->
```sabf
opts = args.parse("Deploy a release to some hosts.", [
    args.positional("hosts", many=true, help="the hosts to deploy to"),
    args.option("release", "-r", default="latest", help="the release to deploy"),
    args.option("workers", "-w", default=4, help="how many hosts at a time"),
    args.flag("dry_run", "-n", help="only show what would happen"),
])
print(opts.hosts, opts.release, opts.workers, opts.dry_run)
```

```output
["web1", "web2"] 2.1 4 true
```

The same script started with `--help` prints:

<!-- args: --help -->
```sabf
opts = args.parse("Deploy a release to some hosts.", [
    args.positional("hosts", many=true, help="the hosts to deploy to"),
    args.option("release", "-r", default="latest", help="the release to deploy"),
    args.option("workers", "-w", default=4, help="how many hosts at a time"),
    args.flag("dry_run", "-n", help="only show what would happen"),
])
```

```output
usage: example.sab [-h] [-r RELEASE] [-w WORKERS] [-n] hosts [hosts ...]

Deploy a release to some hosts.

arguments:
  hosts                  the hosts to deploy to

options:
  -h, --help             show this help and exit
  -r, --release RELEASE  the release to deploy (default: latest)
  -w, --workers WORKERS  how many hosts at a time (default: 4)
  -n, --dry-run          only show what would happen
```

**How the command line is read:**

- Options can come before, after or between positional arguments. `--` ends the options: every word after it is a
  positional argument, even one that starts with `-`.
- An option's value can be written `--release 2.1`, `--release=2.1`, `-r 2.1` or `-r2.1`.
- Short flags can be combined: `-nv` is `-n -v`.
- `_` in a name is `-` on the command line: `dry_run` is `--dry-run`.
- A flag can be turned off with `--no-` in front: `--no-dry-run`.
- `-5` and `-` are values, not options.

**Errors on the command line**, such as an unknown option, a missing argument or a bad value, print the usage line
and the error to stderr, and end the script with exit status 2, as `argparse` does. `-h` and `--help` print the help
and end it with status 0. Neither can be caught with `except`.

Signatures are written as in [Built-in functions](builtins.md): `[x]` can be left out but only goes by position, and
`name=value` can also be given by name.

### args.parse

`args.parse(description, specs, argv=nil)`

Parses the command line against a list of specs, made by the three functions below, and returns the values. Each
value is an attribute named after its spec: `opts.hosts`, `opts.dry_run`. `description` is shown in the help.
`argv` is a list of words to parse instead of `sys.args`, which is handy for trying a spec out.

```sabf
specs = [args.option("port", "-p", default=22), args.flag("verbose", "-v")]
opts = args.parse("Check a port.", specs, argv=["-vp", "2222"])
print(opts.port, opts.verbose, type(opts.port))
opts = args.parse("Check a port.", specs, argv=["--port", "ssh"])
```

```output
2222 true int
[stderr]
usage: example.sab [-h] [-p PORT] [-v]
example.sab: error: --port: expected a number, not "ssh"
[exit 2]
```

A spec that's written wrong, such as a short name without its `-`, is a ValueError when the spec is made, not a
usage error.

### args.positional

`args.positional(name, help=nil, many=false, default=...)`

A positional argument: a word on the command line that isn't an option. Positional arguments are filled in the
order the specs list them. One is required, unless it has a `default`. With `many=true` it takes one or more words
and its value is a list, or with `default=[]` zero or more. At most one positional argument can have `many=true`.

```sabf
specs = [args.positional("action"), args.positional("files", many=true, default=[])]
print(args.parse("", specs, argv=["check"]).files)
opts = args.parse("", specs, argv=["copy", "a.txt", "b.txt"])
print(opts.action, opts.files)
args.parse("", specs, argv=[])
```

```output
[]
copy ["a.txt", "b.txt"]
[stderr]
usage: example.sab [-h] action [files ...]
example.sab: error: missing argument: action
[exit 2]
```

### args.option

`args.option(name, short=nil, default=..., help=nil, many=false, required=false, choices=nil)`

An option that takes a value: `--name VALUE`, or `-x VALUE` with a short name such as `"-x"`. Without a default and
without `required=true`, an option that isn't given is `nil`.

The value's type comes from the default: with `default=4` the value must be a whole number and becomes an int, with
`default=0.5` any number becomes a float, and otherwise it stays a string. Numbers may have units, as in a script:
`--timeout 30s` is `30`, and `--max-size 10MB` is `10000000`.

| Option | Does |
|---|---|
| `required=true` | the option must be given |
| `choices=["a", "b"]` | the value must be one of these; the type comes from the first choice if there's no default |
| `many=true` | the option can be given more than once, and its value is a list (the first value replaces the default) |

```sabf
specs = [
    args.option("env", "-e", choices=["prod", "staging"], required=true),
    args.option("timeout", default=10.0),
    args.option("tag", "-t", many=true, default=[]),
]
opts = args.parse("", specs, argv=["-e", "prod", "--timeout", "2m", "-t", "web", "-t", "eu"])
print(opts.env, opts.timeout, opts.tag)
args.parse("", specs, argv=["--env", "dev"])
```

```output
prod 120.0 ["web", "eu"]
[stderr]
usage: example.sab [-h] -e ENV [--timeout TIMEOUT] [-t TAG]...
example.sab: error: --env: "dev" isn't one of: prod, staging
[exit 2]
```

### args.flag

`args.flag(name, short=nil, help=nil, default=false)`

An option without a value, that's `true` when it's given. `--no-NAME` sets it to `false`, which is how a flag with
`default=true` is turned off.

```sabf
specs = [args.flag("verbose", "-v"), args.flag("color", default=true)]
opts = args.parse("", specs, argv=["-v", "--no-color"])
print(opts.verbose, opts.color)
opts = args.parse("", specs, argv=[])
print(opts.verbose, opts.color)
```

```output
true false
false true
```
