# Internal sites by network, for nginx and Traefik

Grafana, the CI server and other internal sites sit behind a reverse proxy, which should let them be reached
only from the networks that need them: the office, the VPN, and now and then a contractor's address for a few
weeks. One small server answers the proxy's forward-auth requests from one file, `access.json`, for every site and
every proxy. It reads the file again when it changes, so a change needs no proxy reload, and access that was given
until a date ends by itself.

The file, `/etc/sabf/access.json`, lists for each site the networks that may reach it:

<!-- file: access.json -->
```json
{
  "grafana.example.org": [
    {"from": "192.0.2.0/24", "note": "office"},
    {"from": "10.8.0.0/16", "note": "VPN"}
  ],
  "ci.example.org": [
    {"from": "10.8.0.0/16", "note": "VPN"},
    {"from": "203.0.113.50", "until": "2026-11-30T18:00:00Z", "note": "contractor, for the migration"}
  ]
}
```

What nginx asks here (the test tool plays nginx, configured as [below](#running-it)): someone in the office opens
Grafana and then the CI server, the contractor tries the CI server after their time ended, and someone on the
VPN opens it.

<!-- file: requests.txt -->
```text
GET /sabf-auth
X-Forwarded-Host: grafana.example.org
X-Original-URI: /d/node-exporter
X-Forwarded-For: 192.0.2.44
GET /sabf-auth
X-Forwarded-Host: ci.example.org
X-Original-URI: /job/deploy/
X-Forwarded-For: 192.0.2.44
GET /sabf-auth
X-Forwarded-Host: ci.example.org
X-Original-URI: /job/deploy/
X-Forwarded-For: 203.0.113.50
GET /sabf-auth
X-Forwarded-Host: ci.example.org
X-Original-URI: /job/deploy/
X-Forwarded-For: 10.8.3.7
```

The script, `access.sab`, run with only the permissions it needs:

<!-- needs: full, proxy -->
<!-- flags: --sandbox --allow-read=access.json --allow-net=127.0.0.1:9000 -->
```sabf
#!/usr/bin/env sabf
# Forward auth for nginx and Traefik: which networks may reach which internal site, from access.json.
ACCESS = "access.json"      # /etc/sabf/access.json; read again when it changes

rules = {}
loaded = nil

def load():
    global rules, loaded
    st = fs.stat(ACCESS)
    if st.mtime == loaded:
        return
    new = {}
    for site, entries in json.read(ACCESS).items():
        new[site] = [{"from": net.cidr(e["from"]), "note": e["note"],
                      "until": time.parse(e["until"]) if "until" in e else nil} for e in entries]
    rules, loaded = new, st.mtime
    print(f"loaded {ACCESS}: rules for {len(rules)} sites")

def check(r):
    load()
    why = "not from a network it allows"
    for e in rules.get(r.host, []):
        if r.client != nil and r.client in e["from"]:
            if e["until"] == nil or time.now() < e["until"]:
                return {"headers": {"X-Access": e["note"]}}
            why = f"{e['note']}: access ended {e['until']}"
    print(f"denied {r.client} -> {r.host}{r.uri}: {why}")
    return false

load()
serve.auth(check, listen="127.0.0.1:9000")
```

```output
loaded access.json: rules for 2 sites
GET /sabf-auth -> 200
  X-Access: office
denied 192.0.2.44 -> ci.example.org/job/deploy/: not from a network it allows
GET /sabf-auth -> 403
denied 203.0.113.50 -> ci.example.org/job/deploy/: contractor, for the migration: access ended 2026-11-30T18:00:00Z
GET /sabf-auth -> 403
GET /sabf-auth -> 200
  X-Access: VPN
```

## How it works

- [`serve.auth()`](../api/serve.md#serveauth) calls `check(r)` for each request the proxy asks about. `true` or a
  dict lets the request through, with the dict's headers for the proxy to pass on; `false` is a 403, which the
  proxy sends to the client.
- `r.host` is the site, from `X-Forwarded-Host`, and `r.client` the client's address, from the last entry of
  `X-Forwarded-For`: the one the proxy added itself, which the client can't forge. A request without it has no
  client, and is denied.
- `net.cidr()` turns each `from` into a network, and `r.client in e["from"]` asks whether the client is in it. A
  single address is a network of one, and IPv6 networks work the same way; an address is never in a network of the
  other family.
- `fs.stat()` before each request tells whether the file changed since it was read, and only then is it read
  again: an edit takes effect with the next request. A file that doesn't parse, or an entry with a wrong address
  or date, makes every request fail with 500 and the reason on stderr until it's fixed: it fails closed.
- `until` is read with [`time.parse()`](../api/time.md#timeparse) and compared with the time of each request, so
  the contractor's access ends at 18:00 UTC on November 30 without anyone changing the file.
- The `X-Access` header says which entry let the request in. The proxy can write it to its access log, and the
  denials are in the script's output, with the reason.

## Running it

As a systemd service, with the same permissions as above:

```ini
# /etc/systemd/system/sabf-access.service
[Service]
ExecStart=/usr/local/bin/sabf --sandbox --allow-read=/etc/sabf/access.json --allow-net=127.0.0.1:9000 \
    /usr/local/bin/access.sab
DynamicUser=yes
Restart=always
```

with `ACCESS = "/etc/sabf/access.json"` in the script. In nginx, each internal site includes a snippet that asks the
server and logs what it answered:

```nginx
# /etc/nginx/snippets/sabf-access.conf
auth_request /sabf-auth;
auth_request_set $access $upstream_http_x_access;

location = /sabf-auth {
    internal;
    auth_request off;
    proxy_pass http://127.0.0.1:9000;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Forwarded-For $remote_addr;
}

# in each internal site's server block:  include snippets/sabf-access.conf;
# and in a log_format, $access shows which entry let a request in
```

In Traefik, a `forwardAuth` middleware on each internal router; Traefik sends `X-Forwarded-Host`,
`X-Forwarded-Uri` and `X-Forwarded-For` by itself:

```yaml
# a file of Traefik's file provider
http:
  middlewares:
    by-network:
      forwardAuth:
        address: "http://127.0.0.1:9000"
  routers:
    grafana:
      rule: "Host(`grafana.example.org`)"
      middlewares: ["by-network"]
      service: grafana
```

With Docker labels, the same is `traefik.http.middlewares.by-network.forwardauth.address=http://...:9000` on one
container and `traefik.http.routers.grafana.middlewares=by-network` on the site's.

## Variations

- Parts of a site: only `/admin/` from the office, the rest from anywhere. Check `r.path.startswith("/admin/")`
  before the loop, and `return true` for the other paths. `r.path` is already decoded and resolved, so
  `/%61dmin/` and `/x/../admin/` count as `/admin/` too.
- A rate limit as well, per client: `n = hits.add(r.client)` with `hits = window(1m)`, and `return 429` above a
  limit.
- For HAProxy, the same check fits [`serve.spoe()`](../api/serve.md#servespoe): see the
  [login guard](login-guard.md), which is an SPOE agent.
