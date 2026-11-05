# SABF: A Lightweight Python-Inspired Scripting Language

SABF is a dynamic, interpreted programming language designed for speed, simplicity, and extensibility. Its syntax and behavior are inspired by Python, but it is built from scratch in C for minimal overhead and easy embedding into systems where performance and control matter.

---

## Features

- **Dynamic typing**: Supports `int` (64-bit, overflow is an error), `float`, `string`, `bytes`, `list`, `dict` (insertion-ordered), `bool` and `nil`, with `str()`, `int()`, `float()`, `bool()`, `list()` and `dict()` conversions. Python's built-ins work as in Python: `min`, `max`, `sum`, `sorted`, `reversed`, `enumerate`, `zip`, `any`, `all`, `abs`, `round` and `repr`, with `key=`, `default=`, `start=` and `strict=`.
- **Python-like syntax**: Indented blocks, `if`/`while`/`for`, functions with Python's scoping rules and keyword arguments (`connect(host, port=2222)`, `names.sort(key=len, reverse=true)`), unpacking (`for name, port in ports.items():`), conditional expressions (`"busy" if load > 0.9 else "ok"`), list and dict comprehensions (`[h for h in hosts if h.startswith("web")]`), `lambda` (`names.sort(key=lambda n: len(n))`), slices with steps (`lines[::-1]`), `else:` on loops, `del`, and Python's operator precedence and floor division.
- **Unicode strings**: Strings are UTF-8 text, indexed, sliced and looped over by character, with Python's string methods (`split`, `strip`, `replace`, `find`, `startswith`, `upper`/`lower` with full Unicode case mapping, `encode`/`decode`, padding and more), f-strings with format specs (`f"{name:<12}{load:>6.1%}"`), raw and triple-quoted strings, and `"-" * 40`.
- **Commands without shell pitfalls**: `run("tar", "czf", backup, files)` passes each argument as exactly one argv entry, with no shell, so spaces and quotes in values can't split or inject anything. Output is captured (`r.out`, `r.err`, `r.code`), a failed command raises `CommandError` unless you pass `check=false` (`e.code`, `e.out` and `e.err` say what happened), and `timeout=30s` stops a hung command along with everything it started: SIGTERM first, then SIGKILL two seconds later. `env` is a dict that commands inherit.
- **Files without surprises**: `fs.read`, `fs.write`, `fs.lines`, `fs.glob`, `fs.copy`, `fs.rm` and friends. `for line in fs.open("/var/log/syslog"):` streams a file of any size line by line, and `fs.open(path, "a")` adds to a log. `fs.write` is atomic (a temporary file renamed into place, keeping the old file's mode), so a crash or a full disk never leaves a half-written config. `fs.rm` won't delete a directory without `recursive=true` and refuses `/`. Failures raise `FileNotFoundError`, `PermissionError` and the rest of the `OSError` family, naming the path.
- **Strict JSON**: `json.read("app.json")`, `json.parse(text)`, `json.text(value)` and `json.write(path, value)` (atomic, indented, with a trailing newline). A duplicate key, a trailing comma or an integer too big for 64 bits is an error that points at the line and column, instead of a silent guess.
- **Regular expressions that can't hang**: `re.search`, `re.findall`, `re.sub`, `re.split` and compiled patterns, with Python's syntax, flags and Unicode rules. Matching takes time linear in the text, so a pattern like `(a*)*b` can't stall a script on a long log line; backreferences and lookaround, which need backtracking, are reported as unsupported. A bad pattern written as a literal is a syntax error before the script runs.
- **See before you change**: `sabf --dry-run deploy.sab` runs the script but records each command and file change instead of doing it (commands marked `run(..., readonly=true)` still run, so the script can look around). `sys.dry_run` tells a script which mode it's in.
- **Sandboxing and an audit trail**: `--allow-run=systemctl,nginx --allow-read=/etc/nginx --allow-write=/var/www --allow-net=db:5432 --allow-fw=inet:filter --allow-sys=net --allow-netcfg=eth1` lets a script do only that; anything else raises `NotAllowedError`, and symlinks or `..` can't get around it. `--audit=/var/log/sabf.jsonl` appends a JSON line for every command, file change, firewall update and network change, with its time, line, arguments, exit code or error.
- **Times and time zones**: `time.now()`, `time.parse("2026-11-04T09:30:00Z")`, `time.parse(line, "%d/%b/%Y:%H:%M:%S %z")` and `time.at(2026, 11, 4, 9, 30, zone="Europe/Berlin")` give exact instants that print as ISO 8601, compare and subtract (`time.now() - started > 5m`), and format with strftime codes (`t.format("%Y-%m-%d")`, `f"{t:%H:%M}"`). Zones come from the system's tz database, read by SABF itself, so `t.in_zone("America/New_York")` and daylight saving work the same everywhere. `fs.stat(path).mtime` is a time.
- **Health checks and waiting**: `net.tcp_check("db", 5432, timeout=2s)` says whether something accepts connections, `net.resolve(host)` lists a host's addresses, and `wait_for(lambda: net.tcp_check("db", 5432), timeout=2m, what="postgres")` retries until a check passes, then raises `TimeoutError` naming what it waited for.
- **Network state without parsing `ip` output**: `net.links()`, `net.addresses("eth0")`, `net.routes()`, `net.neighbors()` and `net.route_to("10.1.2.3")` read interfaces, addresses, routes and the ARP/NDP cache straight from the kernel over netlink, as dicts whose addresses are `net.ip` / `net.cidr` values (`[a["ip"] for a in net.addresses(family="ip") if a["ip"].is_global]`, `net.link("eth0")["carrier"]`, `net.route_to(db)["gateway"]`). `net.sockets(state="listen", processes=true)` lists TCP and UDP sockets like `ss -tulpn`, with the process holding each one. `--allow-sys=net` allows all of this in a sandbox.
- **Changing the network, with an undo**: `net.link_set("eth1", up=true, mtu=9000)`, `net.addr_add("eth1", "10.0.0.5/24")`, `net.route_add("default", gateway="10.0.0.1")` and their `addr_del` / `route_del` counterparts talk to the kernel over netlink like `ip` does. They're idempotent: each returns whether it changed anything, so a script can run again and again and report what it did. Add `confirm=60s` and the change is commit-confirmed: unless `net.confirm()` (or `sabf --confirm` from another session) follows in time, a detached process puts every link the change touched back as it was (settings, addresses and routes, including the routes the kernel dropped along the way). Later changes in the same run join the waiting one, so a whole reconfiguration rolls back as one. `--allow-netcfg=eth1` limits which links a script may change.
- **IP addresses and networks**: `net.ip("10.0.0.1")` and `net.cidr("10.0.0.0/8")` are values you can test (`ip in net.cidr("10.0.0.0/8")`, `ip.is_private`), sort, use as dict keys, loop over lazily (`for ip in net.cidr("192.168.1.0/24"):`) and split (`n.subnets(26)`). IPv4 and IPv6 are parsed and printed exactly as Python's `ipaddress` module does it, and a mistyped address in the script is a syntax error before anything runs.
- **Firewall rules as code**: build nftables tables from values (`fw.table("filter", [fw.chain("input", hook="input", policy="drop", rules=[fw.accept(state=["established", "related"]), fw.accept(tcp=22, src=admins)])])`, with `fw.raw([...])` for anything the shorthand doesn't cover) and `fw.apply([...])` them in one atomic kernel transaction over netlink, with no `nft` binary needed. Only the listed tables are replaced (or the whole ruleset with `mode="ruleset", keep=["inet docker*"]`), tables SABF didn't create aren't touched without `takeover=true`, and nothing is sent when the kernel already has exactly that (`fw.apply` returns whether it changed anything). `fw.diff([...])` shows what an apply would change as a unified diff, `fw.list()` reads the live tables back as the same values (including ones written with `nft`; what it can't represent is marked and won't be applied), `fw.render()` shows tables as `nft list ruleset` would, and `--allow-fw=filter` limits which tables a script may read or change. `fw.apply(tables, confirm=60s)` is commit-confirmed: unless `fw.confirm()` (or `sabf --confirm` from another session) follows in time, a detached process puts the old tables back exactly as they were, so a rule that locks you out of SSH undoes itself.
- **Bans**: a set made with `fw.set("banned", type="ipv4_addr", timeout=1h)` holds bans that expire by themselves. `fw.ban("filter", "banned", ip)` adds one in place (or restarts its timeout; `timeout=` per ban, networks in an `interval=true` set), `fw.unban()` takes it out and `fw.bans()` lists them with the time left. Re-applying the table keeps them, `fw.diff` ignores them, and every ban is in the audit log. A ban only stops new connections, so `net.conntrack_drop(src=ip)` also cuts the ones the address already has; `net.conntrack(dport=443, state="established")` lists tracked connections as dicts, with both directions (so NAT shows), timeouts and counters.
- **Watching logs**: `for line in fs.follow("/var/log/auth.log"):` works like `tail -F`: it waits for new lines, follows the file when logrotate replaces it, and starts again from the top when it's truncated (`timeout=5m` ends it after that long without new data, `from_start=true` reads what's already there first). `w = window(10m)` counts hits per key over a sliding window, so `if w.add(ip) >= 5: fw.ban("filter", "banned", ip)` bans an address after five failures in ten minutes. Rules can also hand packets straight to a script: with `fw.drop(tcp=22, log={"group": 5})`, `for p in fw.packets(5):` gives each dropped packet as a dict (`p["src"]`, `p["dport"]`, `p["iif"]`, `p["prefix"]`), with no ulogd or log parsing in between.
- **Command-line arguments**: `a = args.parse("Deploy the app.", [args.positional("hosts", many=true), args.option("port", "-p", default=22), args.option("timeout", default=30s), args.flag("verbose", "-v")])` gives `a.hosts`, `a.port` and so on, with GNU-style options (`-vp2222`, `--timeout=2m`, `--no-verbose`, `--`). Values take the type of the default, units included, `choices=` and `required=true` are checked, `--help` prints generated help, and a bad command line prints the usage and exits with status 2.
- **Units for time and sizes**: `30s`, `500ms`, `7d`, `5GB` and `512MiB` are plain numbers of seconds and bytes, so `sleep(2m)` and `if size > 1GiB:` read the way you'd say them.
- **Errors you can handle**: `try`/`except`/`finally` with Python-style error kinds (`except KeyError as e:`), and uncaught errors that name their kind and line.
- **Parse first, then run**: A script with a syntax error doesn't run at all, so a typo on line 50 can't leave a half-finished job behind.
- **Garbage-collected memory**: A mark-and-sweep collector frees unused values, with an optional per-script memory limit.
- **Embeddable**: A small C API (`include/sabf.h`) runs scripts inside other programs, with errors returned to the host instead of exiting.
- **Precision-aware floating point**: Comparison logic accounts for float imprecision with relative and absolute tolerance.
- **Custom event loop (upcoming)**: Designed for coroutine-style async execution in a minimal C environment.

---

## Install

Each release has a static binary for Linux on x86_64 and aarch64 (about 600 and 660 KB, no dependencies), with a `SHA256SUMS` file:

```sh
sha256sum --check --ignore-missing SHA256SUMS
install -m 755 sabf-linux-x86_64 /usr/local/bin/sabf
sabf --version
```

To build from source, run `make` (any C99 compiler) and then `make test`.

---

## How It’s Built

SABF is developed through a collaborative process where Daniel Smilevski defines the behavior, architecture, and feature requirements of the language, and AI models are used as implementation assistants. Daniel directs development by reviewing AI-generated suggestions, validating correctness, and integrating working solutions into the codebase. 

The process is iterative and feedback-driven, where each feature is refined until it passes custom-written test cases. All architectural, performance, and stylistic decisions are ultimately authored and curated by Daniel Smilevski.

---

## License

SABF is dual-licensed.

- **Open source:** [GNU General Public License v3.0 only](LICENSE) (`GPL-3.0-only`). You can use SABF to write and run scripts of any kind, including commercial and proprietary ones. Scripts run by the interpreter are not affected by the GPL. If you distribute SABF itself, or a modified version of it, you must do so under the GPL.
- **Commercial:** if you want to embed SABF in, or ship it with, a proprietary product (for example closed-source software, appliances or firmware) without the GPL's obligations, a commercial license is available from ByteFlowTech. Contact Daniel Smilevski at [daniel.smilevski@byteflowtech.com](mailto:daniel.smilevski@byteflowtech.com).

Copyright (C) 2025-2026 Daniel Smilevski.
