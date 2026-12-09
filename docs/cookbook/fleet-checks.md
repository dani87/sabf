# Checking many servers at once

A script that asks every service's health endpoint at the same time, prints one line per service, and exits with
status 1 if any is down, so a whole fleet takes as long to check as its slowest member.

Here the services' URLs all lead to the test server, which answers `/health` with
`{"status": "ok", "version": "1.4.2"}`, `/status/503` with that status, and `/slow` after 2 seconds:

<!-- needs: full, http -->
<!-- flags: --allow-net=localhost:8080 -->
```sabf
#!/usr/bin/env sabf
# Checks every service's health endpoint at once. Exits 1 if any of them isn't healthy.
SERVICES = {
    "shop": "http://localhost:8080/health",
    "blog": "http://localhost:8080/status/503",
    "search": "http://localhost:8080/slow",
    "api": "http://localhost:8080/health",
}

def probe(url):
    r = http.get(url, timeout=1s, check=false)
    if not r.ok:
        return f"HTTP {r.status}"
    health = r.json()
    return f"{health['status']} {health['version']}"

results = parallel(probe, list(SERVICES.values()), workers=16, errors="collect")

down = 0
for name, result in zip(SERVICES.keys(), results):
    if type(result) == "error":
        result = f"failed: {result.message}"
    if not result.startswith("ok "):
        down += 1
    print(f"{name:<8} {result}")

if down:
    sys.exit(f"{down} of {len(SERVICES)} services are not healthy")
```

```output
shop     ok 1.4.2
blog     HTTP 503
search   failed: http.get(): http://localhost:8080/slow timed out after 1s
api      ok 1.4.2
[stderr]
2 of 4 services are not healthy
[exit 1]
```

## How it works

- [`parallel(fn, items, workers=16)`](../api/run.md#parallel) calls `probe(url)` for every URL, up to 16 at a
  time, each in a process of its own, and returns the results in the order of the items, whatever order they
  finish in. The four checks above take about a second, the time of the slowest one.
- `errors="collect"` puts an error in its item's place in the list instead of stopping everything at the first
  one; `type(result) == "error"` tells them apart, and `result.message` is the text. Here `search` timed out.
- `check=false` makes [`http.get()`](../api/http.md#httpget) return a response with a 5xx status instead of
  raising an `HTTPError`, so the script can report the status; `r.ok` is true for a 2xx one.
- `timeout=1s` bounds the whole request, so a hung server can't hold up the report.
- Dicts keep the order their keys were added in, so `zip(SERVICES.keys(), results)` pairs each name with its
  result.

## Running it

From cron or a systemd timer, with an alert on failure, or by hand before and after a deploy. With
`--allow-net=localhost:8080` (one item per host and port the URLs lead to) it can reach nothing else.

## Variations

- Over SSH, a command on every host: `parallel(lambda h: run("ssh", h, "uptime").out.strip(), hosts,
  timeout=10s, errors="collect")`. Each call is a separate `ssh` process, and `timeout=` kills the ones that hang.
- What a call prints is held back and printed in one piece when it ends, so a probe that prints several lines
  doesn't mix them with another's.
- To check ports rather than URLs, return `net.tcp_check(host, port, timeout=2s)` from the probe.
