# Getting started

This page goes from installing `sabf` to a script that checks a server's health. It assumes you write shell
scripts and have seen some Python; [Coming from Python](language/python.md) lists where SABF differs from it.

## Install

Each [release](https://github.com/dani87/sabf/releases) has a static binary for Linux on x86_64 and aarch64, with
no dependencies, the man page `sabf.1`, and a `SHA256SUMS` file. Download them into one directory, then (on
aarch64, the binary is `sabf-linux-aarch64`):

```sh
sha256sum --check --ignore-missing SHA256SUMS
install -m 755 sabf-linux-x86_64 /usr/local/bin/sabf
install -D -m 644 sabf.1 /usr/local/share/man/man1/sabf.1
sabf --version
```

To build it from source instead, you need gcc or clang and make:

```sh
git clone https://github.com/dani87/sabf.git
cd sabf
make -j8
make test
```

That leaves the binary as `./sabf`. [SECURITY.md](../SECURITY.md) says how to check that a release binary was
built from its tag.

## A first script

A script is a text file that `sabf` runs from top to bottom. Save this as `hello.sab`, then run it with
`sabf hello.sab web1 "db 1"`, or make it executable with `chmod +x hello.sab` and run `./hello.sab web1 "db 1"`:

<!-- args: web1 "db 1" -->
```sabf
#!/usr/bin/env sabf
# Greets each name on the command line.
if not sys.args:
    sys.exit("usage: hello.sab NAME...")
for name in sys.args:
    print(f"hello, {name}")
```

```output
hello, web1
hello, db 1
```

The arguments are in the list `sys.args`, without the script's name. Without any, `sys.exit("usage: ...")`
prints the message to stderr and ends the script with exit status 1. Blocks are indented as in Python,
`f"..."` strings fill in `{expressions}`, and `true`, `false` and `nil` are written in lower case.
[Basics](language/basics.md) covers the layout of a script.

## Running commands

`run()` starts a program and waits for it. There is no shell in between: each argument reaches the program as
exactly one argument, whatever spaces or quotes it holds, and a list adds one argument per item:

```sabf
files = ["servers.txt", "notes for monday.txt"]
fs.write(files[0], "web1\nweb2\n")
fs.write(files[1], "patch web2\n")
r = run("cat", files)
print(r.out, end="")
print(r.code)
```

```output
web1
web2
patch web2
0
```

The result holds the exit status in `r.code` and what the program wrote in `r.out` and `r.err`. A program that
fails raises a `CommandError`, so a script never carries on past a step that went wrong without saying so:

```sabf
run("sh", "-c", "echo disk full >&2; exit 3")
print("not reached")
```

```output
[stderr]
CommandError: "sh -c 'echo disk full >&2; exit 3'" failed with exit code 3: disk full on line 1
[exit 1]
```

Pass `check=false` to look at the result yourself, or catch the error with `try`. `timeout=` stops a program
that takes too long, along with everything it started:

```sabf
r = run("sh", "-c", "exit 3", check=false)
print("exit code", r.code)

try:
    run("sleep", "10", timeout=1s)
except TimeoutError as e:
    print("gave up:", e.message)
```

```output
exit code 3
gave up: "sleep 10" timed out after 1s
```

`1s` is a number of seconds: `500ms`, `5m`, `2h` and `7d` work too, and sizes such as `10MB` or `4GiB` are
numbers of bytes. [Running commands](api/run.md) has the rest of `run()`, such as `input=`, `cwd=` and `env=`,
and `parallel()` for running on many hosts at once.

## Files

`fs.read()` reads a whole file and `fs.write()` replaces one. `for line in fs.open(path):` reads a file of any
size line by line, without the line endings. This counts the errors in a log:

```sabf
fs.write("app.log", "09:00 INFO started\n09:05 ERROR disk full\n09:06 WARN slow request\n" +
         "09:07 ERROR disk full\n09:08 ERROR no route to db1\n")

errors = {}
for line in fs.open("app.log"):
    clock, level, message = line.split(" ", 2)
    if level == "ERROR":
        errors[message] = errors.get(message, 0) + 1

for message, count in errors.items():
    print(f"{count:>3}  {message}")
```

```output
  2  disk full
  1  no route to db1
```

`fs.write()` writes to a temporary file and renames it into place, so a crash or a full disk never leaves half a
file behind. A file that isn't there raises `FileNotFoundError`, naming the path, and stops the script:

```sabf
settings = fs.read("/etc/myapp/settings.conf")
```

```output
[stderr]
FileNotFoundError: /etc/myapp/settings.conf: No such file or directory on line 1
[exit 1]
```

`fs.exists(path)` checks first, and `json.read()` reads a JSON file into dicts and lists. The
[fs page](api/fs.md) has every file function, and [Errors](language/errors.md) shows how to catch errors and what
kinds there are.

## Trying a script safely

`sabf --dry-run` runs a script but only records what it would change: commands and file changes are written to
stderr as JSON lines instead of being done, and `sys.dry_run` is `true`. Reading still works, so the script can
look around:

<!-- file: old.log -->
```text
started
```

<!-- flags: --dry-run -->
```sabf
for path in fs.glob("*.log"):
    print("removing", path)
    fs.rm(path)
print("still there:", fs.exists("old.log"))
```

```output
removing old.log
still there: true
[stderr]
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":3,"action":"fs.rm","args":["old.log"],"dry_run":true,"ms":0}
```

`sabf --sandbox` lets a script do nothing that touches the system beyond computing, printing and reading the
time, and the `--allow-*` options give back what it needs. Here it may read the current directory, but not
write anywhere:

<!-- file: servers.txt -->
```text
web1
web2
```

<!-- flags: --sandbox --allow-read=. -->
```sabf
servers = fs.lines("servers.txt")
print(len(servers), "servers")
fs.write("/tmp/servers.bak", "\n".join(servers))
```

```output
2 servers
[stderr]
NotAllowedError: Not allowed to write /tmp/servers.bak (see --allow-write) on line 3
[exit 1]
```

[Running sabf](cli.md) lists the options, and `--audit=FILE` keeps a log of every change a script makes.

## A health check

This puts the pieces together: a script that checks the app on a host and exits with status 1 if something is
wrong, so cron, a systemd timer or a monitoring agent can act on it. The app here answers on port 8080; nothing
listens on port 9100:

<!-- needs: full, http -->
```sabf
#!/usr/bin/env sabf
# Checks the app on this host. Exits 1 and names the problems if anything is wrong.
problems = []

def check(what, ok):
    print(f"{'ok' if ok else 'FAIL':<6}{what}")
    if not ok:
        problems.append(what)

check("port 8080 is open", net.tcp_check("localhost", 8080, timeout=2s))
check("/health answers", http.check("http://localhost:8080/health", timeout=5s))
health = http.get("http://localhost:8080/health").json()
check("version is 1.4.x", health["version"].startswith("1.4."))
check("metrics on port 9100", net.tcp_check("localhost", 9100, timeout=2s))

fs.write("last-backup", "")    # here, a file the backup job would touch
check("backup is under a day old", time.now() - fs.stat("last-backup").mtime < 1d)

if problems:
    sys.exit(f"{len(problems)} problem(s): {', '.join(problems)}")
```

```output
ok    port 8080 is open
ok    /health answers
ok    version is 1.4.x
FAIL  metrics on port 9100
ok    backup is under a day old
[stderr]
1 problem(s): metrics on port 9100
[exit 1]
```

`net.tcp_check()` says whether something accepts connections, and `http.check()` whether a URL answers with a
2xx status; both return `true` or `false` instead of raising. `time.now() - mtime` is the file's age in seconds.
To wait for a service instead of failing at once, `wait_for(lambda: net.tcp_check("db1", 5432), timeout=2m)`
tries again until the check passes.

## Where to go next

- [The language](README.md#the-language): values, strings, control flow, functions, errors and modules.
- [The API reference](README.md#api-reference): every function, one page per area, with examples.
- [Running sabf](cli.md): the command line, permissions, `--dry-run`, `--audit` and exit statuses.
