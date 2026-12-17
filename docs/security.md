# Security model

What sabf protects against, and how to use it so it does. [SECURITY.md](../SECURITY.md) lists the promises and the
known gaps in short, and how to report a vulnerability. [Running sabf](cli.md#permissions) has the options' syntax.
This page explains what they're for and how to put them together.

sabf runs a script in one of two modes:

- **Trusted** (the default): the script may do whatever the user who runs it may do, as a shell script may. sabf
  still guards against bad *data*: input that would crash a parser, a planted symlink in `/tmp`, a server that
  sends a body of 10 GB.
- **Restricted** (`--sandbox` or any `--allow-*`): the script may do only what the options grant. This is for
  scripts you don't fully trust, and for trusted scripts that should only do what they're meant to.

On top of both, three tools guard against your own mistakes: [`--dry-run`](cli.md#--dry-run) shows what a script
would change, [`--audit`](cli.md#--audit) records what it changed, and `confirm=` undoes a network or firewall change
that cuts the machine off.

## Who is protected from what

- **Data from outside** (HTTP responses, JSON, logs, files, netlink and D-Bus replies) is malformed or hostile:
  sabf parses it without memory errors, and bad input is an error of a documented kind that stops the script.
  The HTTP, JSON, template, regex and D-Bus parsers, among others, are fuzzed. See
  [Data from outside](#data-from-outside).
- **A script you didn't write** does more than it should: a restricted run refuses everything the options don't
  grant, before it happens. See [Running a script you didn't write](#running-a-script-you-didnt-write).
- **A local user** tries to make a root job write where they choose: sabf refuses to write through their links in
  shared directories, and keeps root's runtime state to root. See [Running as root](#running-as-root).
- **Your own change locks you out** of the machine: `confirm=` rolls it back unless it's confirmed in time. See
  [Changes that could lock you out](#changes-that-could-lock-you-out).
- **A change isn't on record:** `--audit` writes the record first, and doesn't make a change it can't record. See
  [Trusting the record](#trusting-the-record).
- **A release binary was tampered with:** each release has checksums and build attestations, and can be built again
  byte for byte. See [SECURITY.md](../SECURITY.md#verifying-a-release).

## Running a script you didn't write

Under `--sandbox`, a script can compute and print, and read its own modules, the time zone files and the system's
CA certificates, but nothing else: it can't read another file, run a command, reach the network or see the
environment. Each `--allow-*` option then grants one kind of access, best with a list. Anything
else is a `NotAllowedError`, raised before sabf touches the thing, so the error doesn't even tell whether a file
exists. It isn't an `OSError`, so a script that catches those doesn't catch it by accident:

<!-- flags: --sandbox --allow-read=. -->
```sabf
try:
    print(fs.read("/etc/shadow"))
except OSError as e:
    print("no shadow file here:", e)
```

```output
[stderr]
NotAllowedError: Not allowed to read /etc/shadow (see --allow-read) on line 2
[exit 1]
```

The quickest way to find what a script needs is to run it under `--sandbox --dry-run` and add a permission for each
refusal, as narrow as it can be. `--dry-run` alone is not a sandbox: it skips changes, but the script still reads
what it likes and still makes requests that only ask, so it can send what it read to anyone:

<!-- file: token.txt -->
```text
s3cret
```

<!-- needs: full, http -->
<!-- flags: --dry-run -->
```sabf
r = http.get("http://localhost:8080/echo?leak=" + fs.read("token.txt").strip())
print("the server got:", r.json()["args"])
```

```output
the server got: {"leak": "s3cret"}
```

What to keep in mind when choosing the permissions:

- **A command does what it can.** Once [`run()`](api/run.md#run) has started an allowed command, sabf no longer
  sees what it does: `--allow-run=sh` is the same as allowing everything the user can do. Many commands run others:
  shells, `env`, `xargs`, `find` (`-exec`), `awk` (`system()`), GNU `sed` (`e`), GNU `tar`
  (`--to-command`), `git` (hooks, aliases), `ssh`, `sudo`, `busybox` itself. Allow the commands that do the job,
  not the tools that run anything. A command is allowed by the program it is, so `--allow-run=ls` doesn't allow
  `rm` through a busybox link, and the script can't hand it `LD_PRELOAD` or another loader variable:

<!-- flags: --allow-run=true -->
```sabf
run("true", env={"LD_PRELOAD": "./hook.so"})
```

```output
[stderr]
NotAllowedError: Not allowed to run "true" with LD_PRELOAD set (see --allow-run) on line 1
[exit 1]
```

- **Writing where code lives is running it.** A script that may write to the directory of an allowed command, or
  of the modules it imports, can put its own code there. Keep `--allow-write` away from both.
- **Reading and the network add up.** A script that may read a secret and reach a host may send the secret there.
  Grant `--allow-net` only for the hosts the script must reach, with their ports: `example.com:443`.
- **Names are names.** `--allow-net` compares the host as the script writes it, not the address it resolves to.
  Whoever controls a name's DNS can point it anywhere, also at an internal address: where that matters, allow
  addresses rather than names.
- **The environment holds secrets.** A restricted script sees none of sabf's environment variables unless
  `--allow-env` names them, and its commands get only those and the ones the script sets itself.
- **Limits.** sabf doesn't limit CPU time, processes, open files or disk use: give an untrusted script those limits
  from outside, with `systemd-run -p CPUQuota=50% -p TasksMax=32 -p MemoryMax=256M ...` or `ulimit`.

A script with neither `--allow-run` nor `--allow-sys=journal` has no way to start a program, so `sabf` also has the
kernel refuse to start any, with a seccomp filter. The filter blocks calls that sabf has no use for and attacks do as
well, such as `ptrace`, `mount`, `bpf` and `io_uring`. This is a second layer, for a bug in sabf itself: whoever
got past the permissions through one still couldn't start a shell. They could still use files and the network as the
user who runs sabf. The filter is there on x86_64 and aarch64, if the kernel and the container allow it; without
it, the permissions hold as they do otherwise. Programs that [embed](embedding.md) sabf don't get it.

The restrictions hold in everything the script reaches: [`parallel()`](api/run.md#parallel) workers,
[templates](api/template.md) and imported modules, and the script can't widen them. A module is part of the
program and needs no `--allow-read`, but in a restricted run it can't lead outside the directory it was found in.

Paths are compared after resolving symlinks, and then used exactly as checked: a symlink swapped in between the
check and the use is refused rather than followed. This needs Linux 5.6 or later; on an older kernel a restricted
run is refused. A hard link or a bind mount isn't a path: a hard link inside an allowed directory to a file outside
it is that file.

## Running as root

A job that runs as root, from cron, systemd or a deploy tool, is what a local user would like to steer. sabf
guards the places where they could:

- **Shared directories.** In a directory anyone may write to with the sticky bit, such as `/tmp`, `fs.write()`,
  `fs.update()` and `http.download()` as root refuse to write through a symlink another user put there, or into a
  file another user owns, with a PermissionError: they apply the kernel's `protected_symlinks` and
  `protected_regular` rules themselves, whatever the system's settings. Better still, root's files don't belong in
  `/tmp`: use a directory of the job's own, such as systemd's `RuntimeDirectory=`.
- **Runtime state.** The state of a change waiting for confirmation lives in `/run/sabf` (or `SABF_RUNTIME_DIR`).
  sabf refuses to use it if another user could change any directory on the way, and only the change's owner, and
  root, may confirm or roll it back.
- **Setuid.** sabf refuses to run setuid or setgid: whoever may run it could then run any script as its owner. For
  one privilege, give the job that capability instead (below).

A job that needs root for one thing shouldn't have all of it. Give it what it needs, both from systemd and from
sabf:

```ini
[Service]
# the login guard of the cookbook: it bans addresses in a firewall table of its own
ExecStart=/usr/local/bin/sabf --sandbox --allow-net=127.0.0.1:12345 --allow-fw=login-guard \
    /usr/local/bin/login-guard.sab
DynamicUser=yes
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
```

Firewall and network changes need `CAP_NET_ADMIN`; reading the logs in `/var/log` needs, on Debian and Ubuntu,
only the `adm` group (`SupplementaryGroups=adm`); managing systemd units needs root, or a polkit rule. The two
layers check different things: systemd what the process may do in the kernel, sabf what the script may ask for.

## Changes that could lock you out

[`fw.apply()`](api/fw.md#fwapply) and the [network changes](api/netcfg.md) take `confirm=seconds`. The old state is
saved first, and a small process of its own, the watcher, puts it back when the time is up, unless the change is
confirmed with [`fw.confirm()`](api/fw.md#fwconfirm), [`net.confirm()`](api/netcfg.md#netconfirm) or
`sabf --confirm`. The watcher doesn't depend on the script or the session:

- If the script dies, or the SSH session that ran it drops, the watcher still rolls back at the deadline.
- `SIGTERM` to the watcher, as when systemd stops the unit or the login session it runs in, rolls back at once.
  Only `SIGKILL` ends it without a rollback, and as root it asks the kernel's OOM killer to spare it.
- A rollback that fails, because something else changed the same table or route meanwhile, is tried again for up
  to an hour, and logged to syslog.
- While one change waits, a new one is refused, so two scripts can't each save the other's half-done state.

The watcher runs beside the script, in the same systemd unit or login session. A script started as a systemd
service that ends with a change still waiting has it rolled back at once: systemd stops what's left of the service
with `SIGTERM`. Such a script confirms or rolls back before it ends, as the bridge recipe does; one that leaves the
confirming to a person runs from a shell, or in a service with `KillMode=process`.

The saved state lives in the watcher's memory, so a reboot loses it: the machine then starts from its
configuration on disk, which these changes don't touch. [A firewall from a script](cookbook/firewall.md) and
[Moving the uplink into a bridge](cookbook/bridge.md) show both ways of confirming: by hand from a new login, and
by the script once it has checked that the network works.

## Trusting the record

`--audit=PATH` writes a JSON line for each command and change *before* making it, and a second one with the outcome.
If the first can't be written, because the disk is full or the log was taken away, the change isn't made. Data in
a record can't break its JSON, so a file name with a newline can't forge a line.

A restricted script can't change its own log: with an `--allow-write` list, a log inside the paths it allows is
refused before the script starts:

<!-- flags: --allow-write=. --audit=audit.log -->
```sabf
fs.write("notes.txt", "x")
```

```output
[stderr]
sabf: The audit log .../audit.log is inside --allow-write=..., where the script could change it
[exit 1]
```

What the log doesn't hold:

- **Reads.** Only changes and commands are recorded.
- **What commands do.** A record says that `run()` started a command and how it exited, not what the command did.
  An allowed command can also write to the log, if the script's user may: for a log you rely on, keep it in a file
  that user can't write, or copy it off the machine as it grows.
- **Trusted runs.** A trusted script, or one with a bare `--allow-write`, may write anywhere its user may, the log
  included. For a log you can rely on, restrict the script.

## Data from outside

A trusted script that reads untrusted data, such as a request to [serve.auth()](api/serve.md#serveauth), a
response from an API or a line of a log, is safe from memory errors, but its decisions are still its own. sabf helps
by failing loudly: data that isn't what it should be stops the script with an error instead of turning into a wrong
value.

- Text is always valid UTF-8, an integer that overflows is an error, and [JSON](api/json.md) is parsed strictly.
- A [regular expression](api/re.md) search runs in linear time: the line's length times the pattern's size, never
  exponential, so a crafted line can't make it backtrack for hours. A counted repeat such as `x{1,30000}` makes a
  pattern large, and finding every match (`findall()`, `sub()`, `split()`) can take time quadratic in the text's
  length with some patterns, so limit the length of a line from outside.
  [serve hooks](api/serve.md#errors-and-time-limits) stop a search at their time limit.
- HTTP responses have a size limit (`max_size=`, 100 MB by default) and a time limit (`timeout=`, 30 seconds). A
  redirect to another host doesn't take tokens and passwords along, and one from https to http is refused.
- In [serve.auth()](api/serve.md#serveauth), `r.client` is the address the proxy added, not one the client wrote,
  and `r.path` is already decoded and resolved, so `/%61dmin/` and `/x/../admin/` count as `/admin/`.

A program that embeds sabf can also cap the memory a script uses, with
[`sabf_set_memory_limit()`](embedding.md#sabf_set_memory_limit), and restrict it with
[`sabf_restrict()`](embedding.md#sabf_restrict), which gives the same guarantees as `--sandbox`.
