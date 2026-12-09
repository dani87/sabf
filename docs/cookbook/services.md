# Keeping services running

A script that makes sure a list of systemd services is enabled and running, says what it had to change, and shows
the last log lines of a service that won't start. It changes only what's wrong, so it can run every few minutes,
and it exits with status 1 while a service is down, so the timer that runs it shows as failed.

To try it, two demo units stand in for real ones: `demo-web` runs, and `demo-migrate`, a job that migrates a
database at boot, fails because it can't reach the database. Installing them needs root:

<!-- needs: full, systemd -->
```sabf
install = "\n[Install]\nWantedBy=multi-user.target\n"
fs.write("/etc/systemd/system/demo-web.service",
         "[Unit]\nDescription=Demo web server\n[Service]\nExecStart=/bin/sleep infinity\n" + install)
fs.write("/etc/systemd/system/demo-migrate.service",
         "[Unit]\nDescription=Demo database migration\n[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
         "ExecStart=/bin/sh -c 'echo migrating db1:5432; echo db1:5432: connection refused >&2; exit 3'\n" +
         install)
systemd.daemon_reload()
```

The script, `services.sab`:

<!-- needs: full, systemd -->
```sabf
#!/usr/bin/env sabf
# Makes sure each service is enabled and running. Exits 1, naming them, if any won't run.
SERVICES = ["demo-web", "demo-migrate", "demo-cache"]

down = []
for name in SERVICES:
    u = systemd.unit(name)
    if u == nil or u["load"] != "loaded":
        print(f"{name}: not installed")
        down.append(name)
        continue
    try:
        enabled = systemd.enable(name)
        started = systemd.start(name)
    except CommandError as e:
        print(f"{name}: won't start ({e.result}):")
        for message in e.journal or []:
            print("   ", message)
        down.append(name)
        continue
    done = [what for what, did in [["enabled", enabled], ["started", started]] if did]
    if done and not sys.dry_run:
        journal.send(f"{name} {' and '.join(done)}", priority="notice")
    print(f"{name}: {' and '.join(done) if done else 'ok'}")

if down:
    sys.exit(f"not running: {', '.join(down)}")
```

```output
demo-web: enabled and started
demo-migrate: won't start (exit-code):
    Starting demo-migrate.service - Demo database migration...
    migrating db1:5432
    db1:5432: connection refused
    demo-migrate.service: Main process exited, code=exited, status=3/NOTIMPLEMENTED
    demo-migrate.service: Failed with result 'exit-code'.
    Failed to start demo-migrate.service - Demo database migration.
demo-cache: not installed
[stderr]
not running: demo-migrate, demo-cache
[exit 1]
```

Run again, it prints `demo-web: ok`: it was already enabled and running. `demo-migrate` is tried again, and fails
again, until its database is up.

## How it works

- [`systemd.unit(name)`](../api/systemd.md#systemdunit) returns the unit's state as a dict, or `nil` if systemd
  knows no unit of that name. A name without a type is a service: `"demo-web"` is `demo-web.service`.
- [`systemd.enable()`](../api/systemd.md#systemdenable-systemddisable) and
  [`systemd.start()`](../api/systemd.md#systemdstart-systemdstop-systemdrestart) say what should be, not what to
  do: each returns `true` if it changed something and `false` if the unit already was so. That's how the script
  reports only what it changed.
- `systemd.start()` waits until systemd has started the unit, and a unit that fails to start is a `CommandError`.
  `e.result` is systemd's word for how it ended, and `e.journal` is the list of messages logged about the unit
  since the start began: its own output and systemd's. It is `nil` when the script may not read the journal, hence
  the `or []`.
- [`journal.send()`](../api/journal.md#journalsend) logs each change to the journal under the script's name, so
  `journalctl -t services.sab` shows what the script did and when. A dry run still writes to the journal, so the
  script skips that when `sys.dry_run` is true.
- A service of the usual `Type=simple` counts as started as soon as its process runs: one that exits a moment later
  isn't an error here, but shows up as `failed` on the next run, which starts it again.

## Running it

As root, from a systemd timer, every five minutes:

```ini
# /etc/systemd/system/services-check.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/sabf --allow-sys=systemd,journal --allow-systemd=demo-web,demo-migrate,demo-cache \
    /usr/local/bin/services.sab

# /etc/systemd/system/services-check.timer
[Timer]
OnBootSec=2min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
```

Then `systemctl enable --now services-check.timer`. `systemctl status services-check` shows the last run's output,
and the service shows as failed while something is down.

## Variations

- To see what it would change without changing it, run it with `sabf --dry-run`: the unit states are read as
  usual, and each enable and start is recorded instead of done and returns whether it would change something. A
  dry run can't know that a start would fail, so `demo-migrate` shows as started.
- To restart a service that runs but misbehaves, combine it with a check:
  `if not http.check("http://localhost:8080/health"): systemd.restart("demo-web")`.
- `user=true` on every `systemd` call manages your own user units instead, without root.
