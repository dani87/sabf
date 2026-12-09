# Waiting for what a service needs

A script that waits until everything an app depends on is up (a port that accepts connections, a health endpoint
that answers) and fails, naming what isn't there, if something takes too long. Run before the app starts, as a
systemd `ExecStartPre=` or a container's entrypoint, it turns "the app crashed at boot because the database
wasn't up yet" into a clear message and a retry.

Here the web server on port 8080 is up, and nothing listens on port 9100 yet:

<!-- needs: full, http -->
<!-- flags: --allow-net=localhost:8080,localhost:9100 -->
```sabf
#!/usr/bin/env sabf
# Waits for the app's dependencies. Exits 1, naming the first one that isn't up in time.
deps = [
    ["web server on :8080", lambda: net.tcp_check("localhost", 8080, timeout=1s)],
    ["health endpoint", lambda: http.check("http://localhost:8080/health", timeout=2s)],
    ["metrics exporter on :9100", lambda: net.tcp_check("localhost", 9100, timeout=1s)],
]

for name, ready in deps:
    started = time.now()
    wait_for(ready, timeout=3s, interval=500ms, what=name)
    print(f"{name}: up after {time.now() - started:.1f}s")
print("all dependencies are up")
```

```output
web server on :8080: up after ...s
health endpoint: up after ...s
[stderr]
TimeoutError: Timed out after 3s waiting for metrics exporter on :9100 (...) on line 11
[exit 1]
```

## How it works

- [`wait_for(fn, timeout=, interval=, what=)`](../api/run.md#wait_for) calls `fn` right away and then every
  `interval` until it returns something true, and raises a `TimeoutError` naming `what` when `timeout` passes
  first. The error isn't caught, so the script ends with exit status 1 and the message on stderr, which is what
  systemd and container runtimes act on.
- The checks are functions that return `true` or `false`:
  [`net.tcp_check()`](../api/net.md#nettcp_check) and [`http.check()`](../api/http.md#httpcheck) never raise for a
  service that's down. A check that raises an error stops the waiting at once, so use these rather than
  `http.get()`, which raises when nothing answers.
- Each entry is a name and a `lambda`, so adding a dependency is one line. The dependencies are waited for in
  order: a later check only starts once the earlier ones pass.
- `time.now() - started` is a number of seconds, here formatted with one decimal.

## Running it

In the app's unit, so systemd doesn't start the app until the script passes, and tries again later when it fails:

```ini
[Service]
ExecStartPre=/usr/local/bin/sabf --allow-net=localhost:8080,localhost:9100 /usr/local/bin/wait-deps.sab
ExecStart=/opt/app/bin/server
Restart=on-failure
RestartSec=15s
```

As a container's entrypoint, wait and then start the app in its place:

```sh
#!/bin/sh
sabf /usr/local/bin/wait-deps.sab && exec /opt/app/bin/server "$@"
```

## Variations

- A database: `lambda: run("pg_isready", "-h", "db1", check=false).ok` waits until PostgreSQL accepts
  connections, without a password.
- A file another job writes when it's done: `lambda: fs.exists("/run/app/migrated")`.
- To wait for all of them at once instead of one after another, run the loop body for each entry with
  [`parallel()`](../api/run.md#parallel): the total wait is then that of the slowest.
