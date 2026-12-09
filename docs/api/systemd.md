# systemd: services and other units

The `systemd` namespace reads and changes systemd units: whether a service runs, whether it starts at boot, and
what state it is in. It talks to systemd over D-Bus, as `systemctl` does, and needs neither `systemctl` nor
libsystemd. A name without a type is a service: `"nginx"` means `"nginx.service"`, while `"backup.timer"` and
`"data.mount"` stay as they are.

Each change says what should be, not what to do: `systemd.start("nginx")` makes sure nginx runs. It returns `true`
if it changed something, and `false` if the unit already was as asked, so a script can run again and again. Put
together with [`fs.update()`](fs.md#fsupdate), which says whether a file changed, a script can install a service:

<!-- needs: full, systemd -->
```sabf
unit = """[Unit]
Description=Demo web server
[Service]
ExecStart=/bin/sleep infinity
[Install]
WantedBy=multi-user.target
"""
if fs.update("/etc/systemd/system/demo-web.service", unit):
    systemd.daemon_reload()
print(systemd.enable("demo-web", now=true))
print(systemd.enable("demo-web", now=true))
u = systemd.unit("demo-web")
print(u["active"], u["sub"], u["enabled"])
```

```output
true
false
active running enabled
```

**What they need.** The machine must run systemd as its init: otherwise every function raises an OSError
`systemd isn't running here`. These functions aren't in a core build (`make MODULES=core`): there they raise an
ImportError. Any user may read units; a change needs root, and is a PermissionError otherwise. Each function takes
`user=true` to work on the user's own units instead, as `systemctl --user` does, which needs no root.

Under `--sandbox`, reading needs `--allow-sys=systemd`, and a change needs `--allow-systemd` for the units it
touches (`--allow-systemd=nginx,backup.timer`); `systemd.daemon_reload()` needs `--allow-systemd` for all units.
Every change is recorded by `--audit`. Under `--dry-run` a change is skipped, but the unit's state is still read,
so it returns what it would have returned. A unit that doesn't exist, or a change systemd refuses, is a
CommandError.

Signatures are written as in [Built-in functions](builtins.md). Apart from the first argument, every argument goes by
name only, except in `systemd.units()`.

## Reading units

### systemd.unit

`systemd.unit(name, user=false)`

Returns a unit's state as a dict, or `nil` if systemd knows no unit of that name.

| Key | Holds |
|---|---|
| `name` | the full name, such as `"nginx.service"` |
| `description` | the unit's `Description=` |
| `load` | `"loaded"`, `"masked"`, `"error"`, ... |
| `active` | `"active"`, `"inactive"`, `"failed"`, `"activating"`, `"deactivating"`, ... |
| `sub` | the state in more detail, for a service `"running"`, `"exited"`, `"dead"`, ... |
| `enabled` | `"enabled"`, `"disabled"`, `"static"`, `"masked"`, ..., or `nil` for a unit without a file |
| `since` | when the unit last changed state, as a [Time](time.md), or `nil` |
| `path` | the unit file, or `nil` |
| `result` | how the unit last ended, such as `"success"` or `"exit-code"`, or `nil` for a type without one |
| `pid` | the main process of a running service, else `nil` |
| `restarts` | how often systemd has restarted the service by itself, for `Restart=`, else `nil` |
| `memory` | the memory the unit uses, in bytes, if systemd counts it, else `nil` |

<!-- needs: full, systemd -->
```sabf
fs.write("/etc/systemd/system/demo-api.service", "[Service]\nExecStart=/bin/sleep infinity\n")
systemd.daemon_reload()
systemd.start("demo-api")
u = systemd.unit("demo-api")
print(u["name"], u["load"], u["active"], u["sub"], u["enabled"], u["path"], u["result"])
print(u["pid"] > 0, u["since"] <= time.now())
print(systemd.unit("nope"))
```

```output
demo-api.service loaded active running static /etc/systemd/system/demo-api.service success
true true
nil
```

### systemd.units

`systemd.units(pattern=nil, state=nil, user=false)`

Returns the units systemd has loaded, sorted by name, as dicts with the keys `name`, `description`, `load`,
`active` and `sub` of [`systemd.unit()`](#systemdunit). `pattern` picks units by name, with `*`, `?` and `[...]`
as in the shell, and `state` by their `load`, `active` or `sub` state; each takes a string or a list. A unit that
isn't running and isn't needed by another may not be loaded, so it doesn't show up here, but
[`systemd.unit()`](#systemdunit) still finds it.

<!-- needs: full, systemd -->
```sabf
for name in ["queue-a", "queue-b", "queue-c"]:
    fs.write(f"/etc/systemd/system/{name}.service", "[Service]\nExecStart=/bin/sleep infinity\n")
systemd.daemon_reload()
systemd.start("queue-a")
systemd.start("queue-c")
for u in systemd.units("queue-*", state="running"):
    print(u["name"], u["active"], u["sub"])
print(len(systemd.units(["queue-a", "queue-b"])))
```

```output
queue-a.service active running
queue-c.service active running
1
```

## Starting and stopping

### systemd.start, systemd.stop, systemd.restart

- `systemd.start(name, user=false)`
- `systemd.stop(name, user=false)`
- `systemd.restart(name, user=false)`

### systemd.reload, systemd.try_restart, systemd.reload_or_restart

- `systemd.reload(name, user=false)`
- `systemd.try_restart(name, user=false)`
- `systemd.reload_or_restart(name, user=false)`

These ask systemd to start, stop, restart or reload a unit, as `systemctl` does, and wait until it is done.

| Function | Does | Returns `false` when |
|---|---|---|
| `systemd.start()` | starts the unit | it is already active |
| `systemd.stop()` | stops the unit | it is already inactive or failed |
| `systemd.restart()` | stops the unit if it runs, then starts it | never |
| `systemd.reload()` | has the unit reload its configuration (`ExecReload=`) | never |
| `systemd.try_restart()` | restarts the unit only if it runs | it doesn't run |
| `systemd.reload_or_restart()` | reloads the unit if it can, else restarts it | never |

A unit that fails to start is a CommandError, which says how it failed and, if the unit logged something, the last
line of its log. The error's `unit`, `job` and `result` give the unit's name, `"failed"`, and systemd's word for how
it ended. `journal` is a list of the messages logged about the unit since the start began, its own and systemd's:
up to the last 10, oldest first, one string each. It is `nil` when the journal can't be read here: without
journalctl, or under restrictions without `--allow-sys=journal`.

<!-- needs: full, systemd -->
```sabf
fs.write("/etc/systemd/system/demo-broken.service",
         "[Service]\nType=oneshot\nExecStart=/bin/sh -c 'echo cannot open /etc/demo.conf >&2; exit 3'\n")
systemd.daemon_reload()
try:
    systemd.start("demo-broken")
except CommandError as e:
    print(e.unit, e.job, e.result, "cannot open /etc/demo.conf" in e.journal)
    print(systemd.unit("demo-broken")["active"])
    raise
```

```output
demo-broken.service failed exit-code true
failed
[stderr]
CommandError: systemd.start(): starting demo-broken.service failed: exit-code (last log: cannot open /etc/demo.conf) on line 5
[exit 1]
```

A unit that can't do what is asked, such as a reload of a service without `ExecReload=`, is a CommandError with
systemd's own message:

<!-- needs: full, systemd -->
```sabf
fs.write("/etc/systemd/system/demo-worker.service", "[Service]\nExecStart=/bin/sleep infinity\n")
systemd.daemon_reload()
print(systemd.start("demo-worker"), systemd.start("demo-worker"))
print(systemd.try_restart("demo-worker"), systemd.unit("demo-worker")["restarts"])
print(systemd.stop("demo-worker"), systemd.try_restart("demo-worker"))
print(systemd.reload_or_restart("demo-worker"), systemd.unit("demo-worker")["active"])
systemd.reload("demo-worker")
```

```output
true false
true 0
true false
true active
[stderr]
CommandError: systemd.reload(): Job type reload is not applicable for unit demo-worker.service. on line 7
[exit 1]
```

## Starting at boot

### systemd.enable, systemd.disable

- `systemd.enable(name, now=false, user=false)`
- `systemd.disable(name, now=false, user=false)`

Make a unit start at boot, or not, by its `[Install]` section, as `systemctl enable` and `disable` do, and reload
systemd's configuration if that changed anything. With `now=true` they also start or stop the unit. They return
`true` if they changed the links or, with `now=true`, started or stopped the unit. A unit without an `[Install]`
section can't be enabled, and is a ValueError:

<!-- needs: full, systemd -->
```sabf
fs.write("/etc/systemd/system/demo-cache.service",
         "[Service]\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n")
fs.write("/etc/systemd/system/demo-static.service", "[Service]\nExecStart=/bin/sleep infinity\n")
systemd.daemon_reload()
print(systemd.enable("demo-cache"), systemd.enable("demo-cache"), systemd.unit("demo-cache")["active"])
print(systemd.disable("demo-cache"), systemd.unit("demo-cache")["enabled"])
systemd.enable("demo-static")
```

```output
true false inactive
true disabled
[stderr]
ValueError: systemd.enable(): demo-static.service has no [Install] section, so it can't be enabled on line 7
[exit 1]
```

### systemd.mask, systemd.unmask

- `systemd.mask(name, user=false)`
- `systemd.unmask(name, user=false)`

`systemd.mask()` makes a unit impossible to start, by hand or as another unit's dependency, as `systemctl mask`
does; `systemd.unmask()` undoes that. A unit file in /etc/systemd/system can't be masked, since the mask takes its
place there: masking is for units that packages install, in /usr/lib/systemd/system.

<!-- needs: full, systemd -->
```sabf
fs.write("/usr/lib/systemd/system/demo-legacy.service", "[Service]\nExecStart=/bin/sleep infinity\n")
systemd.daemon_reload()
print(systemd.mask("demo-legacy"), systemd.mask("demo-legacy"), systemd.unit("demo-legacy")["enabled"])
try:
    systemd.start("demo-legacy")
except CommandError as e:
    print(e)
print(systemd.unmask("demo-legacy"), systemd.unit("demo-legacy")["enabled"])
```

```output
true false masked
systemd.start(): Unit demo-legacy.service is masked.
true static
```

### systemd.daemon_reload

`systemd.daemon_reload(user=false)`

Has systemd read its unit files again, as `systemctl daemon-reload` does, and returns `nil`. Call it after writing
or changing a unit file; the other functions don't do it for you, apart from `enable`, `disable`, `mask` and
`unmask`.
