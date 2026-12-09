# Banning login floods from HAProxy

Bots try passwords against a site's login form from a few addresses, many times a minute. HAProxy asks an agent
about every login attempt through SPOE; the agent counts attempts per address, and an address that makes more than
5 in a minute is banned for an hour at the firewall, where the kernel drops its new connections before HAProxy sees
them.

What HAProxy sends here (the test tool plays HAProxy, configured as [below](#running-it)): seven login attempts from
one address, one after another.

<!-- file: messages.txt -->
```text
check-login src=203.0.113.9
check-login src=203.0.113.9
check-login src=203.0.113.9
check-login src=203.0.113.9
check-login src=203.0.113.9
check-login src=203.0.113.9
check-login src=203.0.113.9
```

The agent, `login-guard.sab`, run with only the permissions it needs. When HAProxy is done, the test tool stops
it, and it prints the bans it left in the kernel:

<!-- needs: full, proxy -->
<!-- flags: --sandbox --allow-net=127.0.0.1:12345 --allow-fw=login-guard -->
```sabf
#!/usr/bin/env sabf
# An SPOE agent for HAProxy: bans an address at the firewall after too many login attempts.
LIMIT = 5                               # login attempts per address ...
attempts = window(1m)                   # ... in a minute
BAN = 1h
NEVER = [net.cidr("192.0.2.0/24")]      # the office: never banned

# The table for the bans: new connections from a banned address are dropped by the kernel
banned4 = fw.set("banned4", type="ipv4_addr", timeout=BAN)
banned6 = fw.set("banned6", type="ipv6_addr", timeout=BAN)
fw.apply([fw.table("login-guard", [
    fw.chain("input", hook="input", rules=[fw.drop(src=banned4), fw.drop(src=banned6)]),
])])

def check_login(m):
    ip = m.args["src"]
    if any([ip in n for n in NEVER]):
        return nil
    n = attempts.add(ip)
    if n <= LIMIT:
        return nil
    if fw.ban("login-guard", f"banned{ip.version}", ip):
        print(f"banned {ip} for {BAN // 60} minutes: {n} login attempts in a minute")
    return {"blocked": true}    # this attempt too: it came over a connection that was open already

serve.spoe({"check-login": check_login}, listen="127.0.0.1:12345")
for b in fw.bans("login-guard", "banned4"):
    print(b["elem"], "banned for", b["timeout"], "seconds")
```

```output
check-login -> nothing
check-login -> nothing
check-login -> nothing
check-login -> nothing
check-login -> nothing
banned 203.0.113.9 for 60 minutes: 6 login attempts in a minute
check-login -> set-var(txn.sabf.blocked) true
check-login -> set-var(txn.sabf.blocked) true
203.0.113.9 banned for 3600 seconds
```

## How it works

- [`serve.spoe()`](../api/serve.md#servespoe) answers HAProxy's SPOE messages: HAProxy sends `check-login`
  with the client's address for each login attempt, and the function returns the variables to set, or `nil` for
  none. `{"blocked": true}` becomes `txn.sabf.blocked`, on which HAProxy denies the request with 429.
- [`window(1m)`](../api/window.md) counts attempts per address over the last minute: `attempts.add(ip)` records
  one and returns how many there were. The sixth attempt within a minute is over the limit.
- [`fw.ban()`](../api/fw.md#fwban) puts the address into the set for an hour, and returns `true` the first time,
  so the ban is printed once; a later attempt over an open connection only starts the hour again. The kernel
  forgets the address when the hour is up, without the agent.
- The address arrives as an [IP](../api/ip.md) value: `ip.version` picks the set of its family, and
  `ip in n` the networks in `NEVER`, whose addresses are never counted.
- [`fw.apply()`](../api/fw.md#fwapply) makes the table when the agent starts. A restart replaces the table, but
  keeps the elements of a set with a timeout: the bans stay. The table is the agent's own, beside any other
  firewall, which [`mode="ruleset"`](firewall.md) scripts should list in `keep=`.
- Every message is handled in one process, one at a time, so the window's counts need no locks. The function has
  a time limit of 1 second by default.

## Running it

The agent changes the firewall, so it needs `CAP_NET_ADMIN`, and nothing else of root's:

```ini
# /etc/systemd/system/login-guard.service
[Service]
ExecStart=/usr/local/bin/sabf --sandbox --allow-net=127.0.0.1:12345 --allow-fw=login-guard \
    /usr/local/bin/login-guard.sab
DynamicUser=yes
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
Restart=always
```

HAProxy sends a message for each `POST` to `/login`, and denies the request when the agent sets `blocked`:

```haproxy
# /etc/haproxy/login-guard.conf
[login-guard]
spoe-agent login-guard
    messages check-login
    option var-prefix sabf
    register-var-names blocked
    timeout processing 500ms
    use-backend login-guard

spoe-message check-login
    args src=src
    event on-frontend-http-request if { path /login } { method POST }
```

```haproxy
# in haproxy.cfg
frontend www
    filter spoe engine login-guard config /etc/haproxy/login-guard.conf
    http-request deny deny_status 429 if { var(txn.sabf.blocked) -m bool }

backend login-guard
    mode tcp
    timeout connect 5s
    timeout server 3m
    server agent 127.0.0.1:12345
```

This fails open: when the agent is down or slow, logins go on without the guard rather than not at all. To fail
closed instead, add `option set-on-error error` to the agent and
`http-request deny deny_status 503 if { var(txn.sabf.error) -m found }` to the frontend, as
[examples/haproxy-spoe](../../examples/haproxy-spoe) does.

## Variations

- Behind a CDN or another proxy, `src` is that proxy's address: send the client's instead, with
  `args src=req.hdr_ip(X-Forwarded-For,-1)` when only that proxy can reach HAProxy.
- Ban a whole IPv6 /64, since one machine often has many addresses in it: a set with `interval=true` takes
  networks, `fw.ban("login-guard", "banned6", net.cidr(f"{ip}/64", strict=false))`.
- An alert as well as the ban: post to a webhook with [`http.post()`](../api/http.md#httppost), as
  [Watching a log and alerting](log-alerts.md) does. A slow webhook counts against the 1-second time limit; give
  `serve.spoe()` a larger `timeout=` or the post a shorter one.
