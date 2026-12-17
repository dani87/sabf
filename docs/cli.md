# Running sabf

```
sabf [options] file.sab [args...]
sabf [options] --confirm
sabf [options] --rollback
```

`sabf file.sab` runs a script. sabf's own options come before the file's name. Everything after the name goes to
the script, in [`sys.args`](api/sys.md#sysargs), even when it looks like an option of sabf's:

<!-- args: web1 --dry-run -->
```sabf
print(sys.args, sys.dry_run)
```

```output
["web1", "--dry-run"] false
```

`--` ends sabf's options, for a script whose name starts with `-`. With `#!/usr/bin/env sabf` as its first line and
the execute bit set, a script runs as a command of its own. The [`sabf(1)` man page](../man/sabf.1) holds this
page in short.

| Option | Does |
|---|---|
| [`--sandbox`](#--sandbox) | allows only what the `--allow-*` options grant |
| [`--allow-run`, `--allow-read`, ...](#the---allow-options) | grant one kind of access, all of it or a list |
| [`--dry-run`](#--dry-run) | records commands and changes instead of making them |
| [`--audit=PATH`](#--audit) | appends a JSON line for each command and change to a file, or `-` for stderr |
| [`--confirm`, `--rollback`](#--confirm---rollback) | keep, or undo now, a change waiting for confirmation |
| `--version` | prints the version, with `(core)` for a core build |
| `--help` | prints the options |

## Exit status

| Status | When |
|---|---|
| 0 | the script ran to its end, or called `sys.exit()` or `sys.exit(0)` |
| 1 | an error the script didn't catch, a syntax error, `sys.exit("message")`, or a bad option or argument of sabf's |
| N | the script called `sys.exit(N)` |

An uncaught error prints its kind, message and line to stderr; `sys.exit("message")` prints the message. A syntax
error anywhere in the script, or in a module it imports, stops it before any of it runs. See
[Errors](language/errors.md) for the error kinds and `sys.exit`.

<!-- args: /etc/no-such.conf -->
```sabf
path = sys.args[0]
if not fs.exists(path):
    sys.exit(f"{path} is missing")
```

```output
[stderr]
/etc/no-such.conf is missing
[exit 1]
```

sabf refuses to run setuid or setgid: whoever may run it could then run any script with its owner's rights. Use
sudo, or a file capability (`setcap`) for a narrow grant, such as `cap_net_admin` for network changes.

## Permissions

By default a script may do whatever the user who runs it may do, as a shell script may. `--sandbox`, or any
`--allow-*` option, turns that around: the script may then do only what the `--allow-*` options grant, and
anything else raises a `NotAllowedError` before it happens. It is a child of `Error` but not of `OSError`, so an
`except OSError` doesn't catch it. The script can't widen its own permissions, and the limits hold in
[`parallel()`](api/run.md#parallel) workers, templates and imported modules too. [SECURITY.md](../SECURITY.md)
says what the sandbox promises and what it doesn't.

<!-- flags: --allow-read=. --allow-run=ls -->
```sabf
fs.write("app.conf", "port = 8080\n")
```

```output
[stderr]
NotAllowedError: Not allowed to write app.conf (see --allow-write) on line 1
[exit 1]
```

### --sandbox

Allows nothing but what doesn't touch the system: computing, printing, reading the time, and reading the
script's own modules, the time zone files and the system's CA certificates. The [`env`](api/sys.md#env) dict is
empty, and commands get an empty environment. `--sandbox` is implied by every `--allow-*` option, so it's only
needed on its own, or for clarity. It needs Linux 5.6 or later (`openat2()`), and is refused on an older kernel.

Unless `--allow-run` or `--allow-sys=journal` is given, the kernel is also told to refuse to start any program, as a
[second layer](security.md#running-a-script-you-didnt-write) under the permissions.

### The --allow options

Each `--allow-*` option grants one kind of access. Without a list it grants all of that kind:
`--allow-read` lets the script read any file. With a list, separated by commas, it grants only what the list
names: `--allow-read=/etc/nginx,/var/log`. An option may be given more than once, and the lists add up. An empty
list, `--allow-read=`, is an error rather than nothing.

- `--allow-read`: reading files and directories. Items are paths; a directory covers everything below it.
- `--allow-write`: changing files and directories: writing, making, deleting, moving, `chmod`, `chown`. Items are
  paths, as for `--allow-read`.
- `--allow-run`: running commands, with [`run()`](api/run.md#run) and the like. Items are command names, looked up
  in `PATH` when sabf starts, or paths.
- `--allow-env`: environment variables, in `env` and for commands. Items are variable names.
- `--allow-net`: connecting, with [http](api/http.md) and [`net.tcp_check()`](api/net.md#nettcp_check), resolving
  names, and listening, for [serve](api/serve.md). Items are `host`, `host:port`, `[ipv6]:port`, or a unix
  socket's `/path`.
- `--allow-sys`: reading system state. Items are `net` (links, addresses, routes, sockets, neighbors), `systemd`
  (units) and `journal`.
- `--allow-netcfg`: changing the network with the [net functions](api/netcfg.md). Items are link names.
- `--allow-fw`: changing firewall tables with [fw](api/fw.md), reading NFLOG groups, and conntrack. Items are table
  names, `family:name`, `log:N` for an NFLOG group, and `conntrack`.
- `--allow-systemd`: starting, stopping, enabling and so on [systemd](api/systemd.md) units, and without a list also
  `systemd.daemon_reload()`. Items are unit names; `nginx` is `nginx.service`.

What each function needs is on its page, under "What they need". A few things hold for all of them:

- Paths are resolved when sabf starts, so a symlink put in later can't widen the list. A path that is checked is
  then used exactly as checked: a symlink swapped in between is refused.
- A command is allowed by the program it is, not by its name: `--allow-run=ls` doesn't allow `rm` even where both
  are links to the same busybox. The script can't run an allowed command with loader variables (`LD_PRELOAD`,
  `LD_LIBRARY_PATH` and the other `LD_*`, `GCONV_PATH`) other than those sabf itself got.
- `--allow-net=example.com` allows every port of that host, `example.com:443` only that port. A host is compared by
  its name or address as written, so allow the name the script uses.
- `--allow-env=HOME,LANG` gives the script and its commands those variables from sabf's own environment; a variable
  the script sets in `env` goes to its commands in any case.

## --dry-run

Records each command and each change instead of making it, and makes [`sys.dry_run`](api/sys.md#sysdry_run) `true`.
Commands run with `run(..., readonly=true)` still run, and so does everything that only reads. A function that is
skipped returns what it would have returned: `run()` a result with exit code 0 and no output, a change `true` if it
would have changed something. The records go to stderr, or to the `--audit` log if there is one, as JSON lines
marked `"dry_run":true`. [`fs.update()`](api/fs.md#fsupdate) also prints a diff of what it would change.

<!-- flags: --dry-run -->
```sabf
fs.write("app.conf", "port = 8080\n")
r = run("systemctl", "reload", "nginx")
print(r.code, fs.exists("app.conf"))
```

```output
0 false
[stderr]
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":1,"action":"fs.write","args":["app.conf"],"dry_run":true,"ms":0}
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":2,"action":"run","args":["systemctl","reload","nginx"],"dry_run":true,"ms":0}
```

(The times, pids, uids and durations of these lines are masked on this page.)

## --audit

`--audit=PATH` appends a JSON line for each command and change to the file `PATH`, or to stderr for `--audit=-`.
The line is written before the change; if it can't be written, the change isn't made and the script stops with an
OSError. A second line, after the change, says how it ended. The two lines share `pid` and `seq`:

<!-- flags: --audit=- -->
```sabf
fs.write("app.conf", "port = 8080\n")
run("true")
run("false", check=false)
```

```output
[stderr]
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":1,"action":"fs.write","args":["app.conf"],"seq":1}
{"time":"T","pid":0,"seq":1,"ms":0}
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":2,"action":"run","args":["true"],"seq":2}
{"time":"T","pid":0,"seq":2,"code":0,"ms":0}
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":3,"action":"run","args":["false"],"seq":3}
{"time":"T","pid":0,"seq":3,"code":1,"ms":0}
```

| Key | Holds |
|---|---|
| `time` | when, in UTC, to the millisecond |
| `pid`, `uid` | the process and the user it runs as |
| `script`, `line` | where in the script the change was asked for |
| `action` | the function, such as `"fs.write"`, `"run"`, `"fw.apply"` |
| `args` | its arguments, without file contents or request bodies |
| `seq` | the change's number in this process, to join the two lines |
| `code` | a command's exit code |
| `error` | the error, if the change failed |
| `dry_run` | `true` under `--dry-run`, where there is one line only |
| `ms` | how long it took |

A line with neither `code` nor `error` means the change was made. Reading isn't recorded. A change that turns out
not to be needed, such as `fs.update()` of a file that is already right, gets one line, with `"unchanged"` in its
args. [`parallel()`](api/run.md#parallel) workers write to the same log, each line whole. With an `--allow-write`
list, the log may not be inside the paths it allows, so the script can't change its own log.

## --confirm, --rollback

[`fw.apply()`](api/fw.md#fwapply) and the [network changes](api/netcfg.md) take `confirm=seconds`: the change is
rolled back by itself unless it is confirmed in time. `sabf --confirm` confirms it from outside the script, such
as from a new SSH session that shows the machine is still reachable, and `sabf --rollback` rolls it back now. They
print what they did, or exit with status 1 and `sabf: no change is waiting for confirmation`.

## Environment

- `SABF_PATH`: directories, separated by `:`, where `import` looks for modules after the importing file's own
  (see [Modules](language/modules.md)).
- `SABF_RUNTIME_DIR`: where commit-confirmed changes keep their state; else `/run/sabf` for root, and
  `$XDG_RUNTIME_DIR/sabf` for other users.
- `TZ`, `TZDIR`: the local time zone, and where the zone files are instead of `/usr/share/zoneinfo` (see
  [time](api/time.md)).
- `SSL_CERT_FILE`, `SSL_CERT_DIR`: the CA certificates for https, instead of the system's (see
  [http](api/http.md#options)).
- `https_proxy`, `http_proxy`, `no_proxy`, also in upper case: the proxy for http (see
  [http](api/http.md#options)).
- `PATH`: where commands are looked for: the one in `env` for `run()`, sabf's own for `--allow-run`.
- `LISTEN_PID`, `LISTEN_FDS`, `NOTIFY_SOCKET`: systemd socket activation and readiness, for
  [serve](api/serve.md#listening).
- `DBUS_SYSTEM_BUS_ADDRESS`, `DBUS_SESSION_BUS_ADDRESS`: where [systemd](api/systemd.md) is reached when sabf isn't
  root, or with `user=true`.

The certificate and proxy variables, and `PATH` for `run()`, are read from the script's [`env`](api/sys.md#env)
dict, so a script can set them; the others are read from the environment sabf was started with.
