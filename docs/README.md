# SABF documentation

SABF is a scripting language for system administrators: one static binary, Python-like syntax, commands without
shell quoting, and a standard library for files, processes, the network, firewalls, systemd and the journal.

```sabf
for name in ["web1", "web2", "db1"]:
    role = "database" if name.startswith("db") else "web"
    print(f"{name:<6} {role}")
```

```output
web1   web
web2   web
db1    database
```

The pages are being written one area at a time. The [README](../README.md) gives an overview of every feature, and
[SECURITY.md](../SECURITY.md) says what the sandbox promises; the [security model](security.md) explains it.

New to SABF? [Getting started](getting-started.md) goes from installing `sabf` to a script that checks a server's
health: a first script, running commands, reading files, and trying a script safely.

## Cookbook

[Whole scripts](cookbook/README.md) for everyday jobs: alerting on a log, waiting for dependencies, a config file
from a template, checking many servers at once, keeping services running; and for the network: a firewall as code,
moving the uplink into a bridge, forward auth for nginx and Traefik, banning login floods from HAProxy.

## The language

- [Basics](language/basics.md): running a script, the layout of a file, what's built in
- [Values](language/values.md): the types, truth, equality, copies, conversions
- [Numbers](language/numbers.md): ints, floats, units, overflow
- [Strings](language/strings.md): literals, escapes, f-strings, bytes
- [Operators](language/operators.md): precedence, `and`/`or`, comparisons, assignment
- [Control flow](language/control-flow.md): `if`, loops, comprehensions, unpacking, `del`
- [Functions](language/functions.md): `def`, defaults, `lambda`, scope, recursion
- [Errors](language/errors.md): `try`, `raise`, the error kinds, `sys.exit`
- [Modules](language/modules.md): `import`, where modules are found, `__name__`
- [Coming from Python](language/python.md): what's different, and why

## Running sabf

- [Running sabf](cli.md): the command line, exit status, `--sandbox` and `--allow-*`, `--dry-run`, `--audit`,
  `--confirm`, environment variables; also as the man page [sabf(1)](../man/sabf.1)
- [Embedding SABF](embedding.md): running scripts from a C program through `include/sabf.h`
- [Security model](security.md): what sabf protects against, and how to use the sandbox, `--dry-run`, `--audit` and
  `confirm=` for scripts you didn't write, for root jobs and for changes that could lock you out

## API reference

- [Built-in functions](api/builtins.md): `print`, `len`, `range`, `str`, `int`, `sorted`, `type` and the rest
- [String and bytes methods](api/strings.md): `split`, `strip`, `replace`, `find`, `encode` and the rest
- [List and dict methods](api/lists-dicts.md): `append`, `sort`, `get`, `items`, `setdefault` and the rest
- [Running commands](api/run.md): `run`, `parallel`, `sleep`, `wait_for`
- [sys and env](api/sys.md): `sys.args`, `sys.exit`, `sys.dry_run`, the `env` dict
- [fs: files and directories](api/fs.md): `fs.read`, `fs.write`, `fs.update`, `fs.glob`, `fs.follow` and the rest
- [json](api/json.md): `json.parse`, `json.text`, `json.read`, `json.write`
- [args: command-line arguments](api/args.md): `args.parse`, `args.positional`, `args.option`, `args.flag`
- [struct: binary data](api/struct.md): `struct.pack`, `struct.unpack` and the rest
- [crypto: hashes, HMAC, passwords, random values and encryption](api/crypto.md): `crypto.sha256`,
  `crypto.hash_file`, `crypto.hmac`, `crypto.equal`, `crypto.password_hash`, `crypto.token`, `crypto.encrypt`,
  `crypto.decrypt_file` and the rest
- [template: text from templates](api/template.md): `template.render`, `template.file`
- [re: regular expressions](api/re.md): `re.search`, `re.findall`, `re.sub`, patterns, matches and flags
- [time: dates, times and zones](api/time.md): `time.now`, `time.at`, `time.parse`, Time values
- [window: counting events over time](api/window.md): `window()` and its methods
- [shared: counting across processes](api/shared.md): `shared()` and its methods
- [events: waiting on several sources at once](api/events.md): `events()`, `every()`
- [net: reaching hosts and reading the network](api/net.md): `tcp_check`, `resolve`, links, addresses, routes,
  neighbors, sockets, conntrack
- [IP addresses and networks](api/ip.md): `net.ip()`, `net.cidr()` and their attributes and methods
- [net: changing the network](api/netcfg.md): links, addresses, routes and neighbors, commit-confirmed
- [fw: firewall rules as code](api/fw.md): rules, sets, chains and tables, `fw.apply`, bans, NFLOG packets
- [http: web requests](api/http.md): `http.get`, `http.post`, the other methods, `http.download`, `http.check`
- [serve: deciding for a reverse proxy](api/serve.md): `serve.auth` for forward auth, `serve.spoe` for HAProxy
- [systemd: services and other units](api/systemd.md): `systemd.unit`, `systemd.start`, `systemd.enable` and the rest
- [journal: systemd's log](api/journal.md): `journal.read`, `journal.follow`, `journal.send`

## How the examples are checked

Every example in these pages runs in `make test` (`tools/doctest.py`), and its output must match the block that
follows it, so an example can't drift away from what SABF does. An example is a ` ```sabf ` block. The
` ```output ` block after it holds what the script prints, in the format of the tests' expected files:

- stdout;
- then `[stderr]` and what went to stderr, if anything did;
- then `[exit N]` if the exit code isn't 0.

An example with no output block must print nothing. In an output block, `...` stands for any text within a line,
and a line holding only `...` stands for any number of lines. That covers times, pids and sizes that differ from
run to run.

Each example runs on its own in a new empty directory, so it can write files there. It uses `TZ=Europe/Berlin` and
the time zone files in `test/zoneinfo`. An HTML comment just before the example gives sabf options, the script's
arguments, or what the example needs, as the first lines of a test do:

````markdown
<!-- flags: --sandbox --allow-read=. -->
<!-- args: web1 "two words" -->
<!-- needs: full, root -->
```sabf
...
```
````

Needs are `full` (not in a `MODULES=core` build), `core`, `netns`, `root`, `systemd`, `python3`, `http` and
`proxy`. An example whose needs aren't met is skipped, the same way as a test. `http` runs the example in a network
namespace of its own, with `tools/doc_server.py` serving HTTP on `localhost:8080`, HTTPS on `localhost:8443` (its CA
in `ca.pem`) and HTTP on the unix socket `http.sock`; the server's comment lists its paths. `proxy` runs a
[`serve.auth()`](api/serve.md#serveauth) or [`serve.spoe()`](api/serve.md#servespoe) example in a network namespace
of its own, under `tools/doc_proxy.py`, which asks it as a reverse proxy would and then stops it.

A ` ```c ` block is an example of the [embedding API](embedding.md): it's compiled into a program, which runs as a
script would and takes the arguments of `<!-- args: -->`. `make test` passes the compiler command and what to
link in `SABF_EMBED_CC` and `SABF_EMBED_LIBS`; without them, C examples are skipped.

A block after `<!-- file: NAME -->`, in any language, isn't run. It's saved as `NAME`, a relative path, in the
directory of the next example, for the modules, config files and templates that example reads:

````markdown
<!-- file: lib/checks.sab -->
```sabf
limit = 90
```
````

`<!-- before: NAME -->` on an example runs such a file, a script, with sabf first, in the same network namespace:
it sets the stage, such as a link and routes that a script for a real server expects to find.

`python3 -I tools/doctest.py --update` rewrites the output block of every failing example from what it prints now,
or adds a missing block. It leaves blocks that hold `...` alone. Review the diff afterwards.
