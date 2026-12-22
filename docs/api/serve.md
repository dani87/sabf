# serve: servers for reverse proxies and small HTTP endpoints

The `serve` namespace turns a function into a server that a reverse proxy asks before it passes a request on.
[`serve.auth()`](#serveauth) answers forward-auth requests over HTTP, as nginx's `auth_request`, Traefik's
`ForwardAuth`, Caddy's `forward_auth`, Envoy's `ext_authz` (HTTP mode) and ingress-nginx's `auth-url` send them.
[`serve.spoe()`](#servespoe) is an agent for HAProxy's Stream Processing Offload Engine (SPOE). The proxy keeps
the traffic; the function only decides. [`serve.http()`](#servehttp) is a small HTTP server of its own instead,
for a status page or a JSON API: a stream of requests that the script answers in its own loop.

<!-- file: requests.txt -->
```text
GET /app/
GET /admin/
GET /admin/?token=s3cret
```

<!-- needs: full, proxy -->
```sabf
def check(r):
    if r.path.startswith("/admin/"):
        return r.query.get("token") == "s3cret"
    return true

serve.auth(check, listen="127.0.0.1:9000")
print("stopped")
```

```output
GET /app/ -> 200
GET /admin/ -> 403
GET /admin/?token=s3cret -> 200
stopped
```

**How the examples on this page run.** A server runs until it's stopped, so these examples need someone to ask it
and then stop it. The docs' test tool (`tools/doc_proxy.py`, not part of SABF) plays the proxy, or for `serve.http()` the client. It sends what the
`requests.txt` or `messages.txt` block above the example lists, prints a line for each answer (`GET /admin/ ->
403`), and then stops the server with SIGTERM. Anything else in the output is what the script printed.

**One process, one call at a time.** The server is a single process with one `poll()` loop, and it calls the
function for one request at a time, in the same interpreter as the rest of the script. Globals and
[`window()`](window.md) counters are therefore shared between calls, without locks. Each call has a time limit,
`timeout=1s` by default; see [Errors and time limits](#errors-and-time-limits).

**Stopping.** SIGTERM or SIGINT (Ctrl-C) stops `serve.auth()` and `serve.spoe()`: it stops accepting, finishes the requests already in
progress, closes its connections, and then the call returns `nil` and the script goes on. `sys.exit()` in the
function ends the script at once. Neither starts while a [`signals()`](events.md#signals) stream has TERM or INT
(a ValueError), and the function can't call `signals()`. `serve.http()` takes no signals: see
[its section](#servehttp).

## Listening

All three functions take the same `listen=` and `mode=`:

| `listen=` | Listens on |
|---|---|
| `"127.0.0.1:9000"`, `"localhost:9000"` | TCP: every address the name has |
| `"[::1]:9000"` | TCP on an IPv6 address |
| `"/run/sabf/auth.sock"` | a unix socket, at an absolute path; `mode=0o660` sets its permission bits |
| a list of these | all of them |
| `nil` (left out) | the sockets systemd passes by socket activation |

A unix socket that is left over from a server that has gone is replaced; one that a running server still uses is
an OSError. The socket is removed when the server stops. A unix socket is the safer choice when the proxy runs on
the same machine: its permission bits decide who may ask.

With `listen=` left out, the server takes its sockets from systemd's socket activation. systemd then holds the port,
so the service can restart without the proxy seeing refused connections, and the service can run without the right
to bind it. `serve.auth()` and `serve.spoe()` tell systemd when they're ready and when they stop, so `Type=notify`
works too; `serve.http()` doesn't, since the script goes on after it:

```ini
# /etc/systemd/system/sabf-auth.socket
[Socket]
ListenStream=/run/sabf-auth.sock
SocketMode=0660
SocketGroup=www-data

[Install]
WantedBy=sockets.target

# /etc/systemd/system/sabf-auth.service
[Service]
Type=notify
ExecStart=/usr/local/bin/sabf /etc/sabf/auth.sab
DynamicUser=yes
```

**What they need.** These functions aren't in a core build (`make MODULES=core`): there they raise an ImportError.
Under `--sandbox`, listening needs `--allow-net` for each address (`--allow-net=127.0.0.1:9000`, or the socket's
path); sockets from socket activation need nothing, since systemd has chosen them. The start of a server is
recorded once by `--audit`. A server runs under `--dry-run` too, and what its function changes is skipped as
everywhere else. A server can't start inside another server's function, or inside a [`parallel()`](run.md#parallel) or
[`workers()`](run.md#workers) worker: that is a ValueError.

## serve.auth

### serve.auth

`serve.auth(fn, listen=nil, timeout=1s, on_error="deny", mode=nil)`

Answers forward-auth requests: for each one, the proxy sends the original request's method, URI and headers, and
`fn(r)` decides whether it may go on. Its answer:

| `fn` returns | The proxy gets |
|---|---|
| `true` | 200: the request goes on |
| `false` | 403 |
| an int, 200 to 599 | that status, such as `401` or `429` |
| a dict | `status` (200 if left out), `headers` (a dict), `body` (a string or bytes) |

The proxy turns a 401 or 403 into its answer to the client, and passes a 2xx request on. With a 2xx answer, headers
such as `X-User` can reach the application, if the proxy is set to pass them on (`auth_request_set` in nginx,
`authResponseHeaders` in Traefik). A header value may be a string, an int or a list of them for a header that
repeats; Content-Length, Connection and Transfer-Encoding are the server's to set.

<!-- file: requests.txt -->
```text
GET /api/orders
Authorization: Bearer 7f3a
GET /api/orders
Authorization: Bearer nope
GET /api/orders
```

<!-- needs: full, proxy -->
```sabf
tokens = {"7f3a": "alice", "c41d": "bob"}

def check(r):
    auth = r.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return {"status": 401, "headers": {"WWW-Authenticate": "Bearer"}, "body": "log in first\n"}
    user = tokens.get(auth[7:])
    if user == nil:
        return 403
    return {"headers": {"X-User": user}}

serve.auth(check, listen="127.0.0.1:9000")
```

```output
GET /api/orders -> 200
  X-User: alice
GET /api/orders -> 403
GET /api/orders -> 401
  WWW-Authenticate: Bearer
  Content-Type: text/plain; charset=utf-8
  'log in first\n'
```

`fn` gets the request as `r`. A proxy asks with its own request line, and passes the original method and URI in
headers, which take precedence:

| Attribute | Holds |
|---|---|
| `r.method` | `X-Forwarded-Method`, else `X-Original-Method`, else the method of the request line |
| `r.uri` | `X-Forwarded-Uri`, else `X-Original-URI`, else the request line's target, as sent: path and query |
| `r.path` | the path of `r.uri`, decoded (`%41` is `A`), with `.` and `..` resolved and `//` merged: for matching |
| `r.query` | the query of `r.uri` as a dict, with the first value of each name (`+` is a space) |
| `r.host` | `X-Forwarded-Host`, else `Host` |
| `r.proto` | `X-Forwarded-Proto`, else `"http"` |
| `r.client` | the [IP](ip.md) of the client: the last address in `X-Forwarded-For`, else `X-Real-IP`, else `nil` |
| `r.headers` | every header, by its name in lower case; a repeated one's values joined by `, ` (`; ` for `cookie`) |
| `r.body` | the body, as bytes; proxies send none, unless set to |

Matching on `r.path` rather than `r.uri` closes the usual holes: `/admin/../app`, `/%61dmin/` and `//admin/` are
all paths an application may serve as `/admin/`, and `r.path` already is what they resolve to. A `%00` in the path
is refused with 400 before `fn` is called.

<!-- file: requests.txt -->
```text
GET /auth
X-Forwarded-Method: POST
X-Forwarded-Uri: /app/../%61dmin//users?id=7&id=8&q=a+b
X-Forwarded-Host: example.org
X-Forwarded-Proto: https
X-Forwarded-For: 203.0.113.9, 10.0.0.2
```

<!-- needs: full, proxy -->
```sabf
def check(r):
    print(r.method, r.uri, r.path, r.query, r.host, r.proto, r.client)
    return true

serve.auth(check, listen="127.0.0.1:9000")
```

```output
POST /app/../%61dmin//users?id=7&id=8&q=a+b /admin/users {"id": "7", "q": "a b"} example.org https 10.0.0.2
GET /auth -> 200
```

`r.client` is the last address of `X-Forwarded-For`, the one the proxy added itself: the addresses before it come
from the client, which can write anything there.

This is how nginx asks a server on `127.0.0.1:9000`:

```nginx
location / {
    auth_request /auth;
    auth_request_set $user $upstream_http_x_user;
    proxy_set_header X-User $user;
    proxy_pass http://app;
}

location = /auth {
    internal;
    proxy_pass http://127.0.0.1:9000;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

The server speaks HTTP/1.1 with keep-alive. A request whose head is over 64 KB or 100 headers gets 431, a body over
1 MiB 413, and a request that isn't HTTP/1.x 505, all without calling `fn`. It serves up to 1024 connections at
once.

### Errors and time limits

A function that raises, returns something that isn't an answer, or runs past `timeout` denies the request with
500. The reason goes to stderr, with the request, and the server carries on. With `on_error="allow"`, such a
request gets 200 instead: for checks that should fail open, such as a rate limit.

<!-- file: requests.txt -->
```text
GET /a
GET /b
GET /c
```

<!-- needs: full, proxy -->
```sabf
def check(r):
    if r.path == "/a":
        return {"stauts": 200}
    if r.path == "/b":
        while true:
            pass
    return true

serve.auth(check, listen="127.0.0.1:9000", timeout=0.2s)
```

```output
GET /a -> 500
GET /b -> 500
GET /c -> 200
[stderr]
serve.auth: GET /a: ValueError: serve.auth(): the hook's dict has an unknown key "stauts" (status, headers and body are known) on line 9 (denied)
serve.auth: GET /b: TimeoutError: the serve.auth() hook ran past its time limit (200ms) on line 6 (denied)
```

The time limit can't be caught: a `try` in the function doesn't stop it, and a `finally` runs but its result
doesn't count. It's checked between statements and loop steps, during a [regex](re.md) search, and between the
matches that [`re.findall()`](re.md#refindall), `re.finditer()`, `re.sub()` and `re.split()` find, which can take
time quadratic in the length of the text. [`crypto.hash_file()`](crypto.md#cryptohash_file) checks it between the
pieces it reads, and [`crypto.password_hash()`](crypto.md#cryptopassword_hash) and `crypto.password_verify()` between
their rounds. [`crypto.encrypt()`](crypto.md#cryptoencrypt), `crypto.decrypt()` and their file forms check it between
keys, between 64 KiB chunks and during scrypt. Waits that SABF does itself end at the limit: [`sleep()`](run.md#sleep),
[`run()`](run.md#run), [`wait_for()`](run.md#wait_for), [`net.tcp_check()`](net.md#nettcp_check), [http](http.md)
requests, [`fs.follow()`](fs.md#fsfollow) and [`fw.packets()`](fw.md#fwpackets). A call to systemd, the journal, DNS or
[`parallel()`](run.md#parallel) can't be cut short: the request still waits for it, and is then denied as too late.

## serve.spoe

### serve.spoe

`serve.spoe(fn, listen=nil, timeout=1s, mode=nil)`

Answers HAProxy's SPOE: HAProxy sends a message about each request (or response) it handles, as its `spoe-message`
sections say, and the function returns variables that HAProxy's rules then act on. `fn` is a function for every
message, or a dict of a function for each message name; messages that the dict lacks are answered with no
variables.

`fn` gets the message as `m`: `m.name` is the message's name and `m.args` a dict of its arguments, by the names
the `args` line gives them. Values arrive as SABF values: an address as an [IP](ip.md), a string as a string, an
int as an int, a boolean as a bool, binary data as bytes.

`fn` returns `nil` or a dict of variables. HAProxy sets each one under the agent's `option var-prefix`, in the scope
`txn` unless the name starts with another: `"blocked"` becomes `txn.sabf.blocked`, `"sess.user"` `sess.sabf.user`.
The scopes are `proc`, `sess`, `txn`, `req` and `res`. A name has letters, digits, `.` and `_`, and a value is a
bool, an int, a string, bytes or an IP; `nil` unsets the variable.

<!-- file: messages.txt -->
```text
check-request src=203.0.113.9 path=/admin/
check-request src=192.0.2.10 path=/admin/
check-request src=192.0.2.10 path=/
```

<!-- needs: full, proxy -->
```sabf
office = net.cidr("192.0.2.0/24")
hits = window(1m)

def check(m):
    client = m.args["src"]
    n = hits.add(str(client))
    return {"hits": n, "blocked": m.args["path"].startswith("/admin/") and client not in office}

serve.spoe({"check-request": check}, listen="127.0.0.1:12345")
```

```output
check-request -> set-var(txn.sabf.hits) 1, set-var(txn.sabf.blocked) true
check-request -> set-var(txn.sabf.hits) 1, set-var(txn.sabf.blocked) false
check-request -> set-var(txn.sabf.hits) 2, set-var(txn.sabf.blocked) false
```

A function that raises, returns something that isn't a dict of variables, or runs past `timeout` sets the variable
`error` to 1 instead, and the reason goes to stderr. Time limits work as for [`serve.auth()`](#errors-and-time-limits).

<!-- file: messages.txt -->
```text
check-request path=/
```

<!-- needs: full, proxy -->
```sabf
serve.spoe(lambda m: {"user": m.args["user"]}, listen="127.0.0.1:12345")
```

```output
check-request -> set-var(txn.sabf.error) 1
[stderr]
serve.spoe: message check-request: KeyError: "user" on line 1 (error set)
```

On HAProxy's side, `spoe.conf` says what to send, and the rules act on the variables. With
`option set-on-error error`, HAProxy also sets `error` when the agent can't be reached or doesn't answer in time,
so one rule fails closed in every case:

```haproxy
# /etc/haproxy/spoe.conf
[sabf]
spoe-agent sabf-agent
    messages check-request
    option var-prefix sabf
    option set-on-error error
    register-var-names hits blocked
    timeout processing 1s
    use-backend sabf-agents

spoe-message check-request
    args src=src path=path
    event on-frontend-http-request
```

```haproxy
# in haproxy.cfg
frontend www
    filter spoe engine sabf config /etc/haproxy/spoe.conf
    http-request deny deny_status 503 if { var(txn.sabf.error) -m found }
    http-request deny if { var(txn.sabf.blocked) -m bool }

backend sabf-agents
    mode tcp
    timeout connect 5s
    timeout server 3m
    server agent1 127.0.0.1:12345
```

HAProxy only sets the variables that `register-var-names` lists. [examples/haproxy-spoe](../../examples/haproxy-spoe)
has a complete configuration, tested with HAProxy 3.2.

## serve.http

### serve.http

`serve.http(listen=nil, mode=nil, proxy=false)`

Opens an HTTP server and returns it as a stream of requests, each answered with [`req.reply()`](#requestreply): a
status page, a JSON API that another tool polls, a webhook. A `for` loop takes the requests one by one; as a source
of [`events()`](events.md#events) they come next to timers, signals and other streams, in one loop and one
interpreter, with no callbacks and no threads.

<!-- file: requests.txt -->
```text
GET /status
GET /
GET /missing
```

<!-- needs: full, proxy -->
```sabf
web = serve.http(listen="127.0.0.1:9000")
seen = 0
for name, item in events({"web": web, "stop": signals("TERM")}):
    if name == "stop":
        break
    seen += 1
    if item.path == "/status":
        item.reply({"requests": seen, "ok": true})
    elif item.path == "/":
        item.reply("<h1>up</h1>", headers={"Content-Type": "text/html; charset=utf-8"})
    else:
        item.reply("not found\n", status=404)
web.close()
print("stopped after", seen, "requests")
```

```output
GET /status -> 200
  Content-Type: application/json
  '{"requests": 1, "ok": true}'
GET / -> 200
  Content-Type: text/html; charset=utf-8
  '<h1>up</h1>'
GET /missing -> 404
  Content-Type: text/plain; charset=utf-8
  'not found\n'
stopped after 3 requests
```

**One request at a time.** The server does its work while the script waits for the next request: it accepts
connections, reads requests and sends the replies. While the loop body runs, the server waits too: new connections
wait in the kernel's backlog, and requests in their sockets. A request must be answered before the next one is
taken from the same stream. One that isn't gets a 500 when the next one is taken (or the stream closes), and a line
on stderr says so:

<!-- file: requests.txt -->
```text
GET /a
GET /b
```

<!-- needs: full, proxy -->
```sabf
web = serve.http(listen="127.0.0.1:9000")
for name, item in events({"web": web, "stop": signals("TERM")}):
    if name == "stop":
        break
    if item.path == "/b":
        item.reply("b")
```

```output
GET /a -> 500
GET /b -> 200
  Content-Type: text/plain; charset=utf-8
  'b'
[stderr]
serve.http: GET /a from 127.0.0.1: not answered (500)
```

The server so never holds more than one request per stream, and the replies on one keep-alive connection stay in
order, even when the client pipelines its requests. It can't keep a request open to answer later (a long poll, or
server-sent events): a page polls the JSON every few seconds instead. An error in the loop body is the script's
error like any other, since there's no hook to catch it; wrap the body in `try` to keep serving through one.

**The request** has the attributes of [`serve.auth()`](#serveauth)'s, but they come from the request itself:

| Attribute | Holds |
|---|---|
| `req.method`, `req.uri` | the method and the target of the request line: path and query, as sent |
| `req.path`, `req.query` | as for `serve.auth()`: the path decoded and resolved, for matching, and the query as a dict |
| `req.host` | the `Host` header, or `nil` |
| `req.proto` | `"http"` |
| `req.client` | the [IP](ip.md) of the client; `nil` on a unix socket |
| `req.headers`, `req.body` | as for `serve.auth()`; the body as bytes |

<!-- file: requests.txt -->
```text
GET /app/../%61dmin//users?id=7&q=a+b
X-Forwarded-For: 203.0.113.9
```

<!-- needs: full, proxy -->
```sabf
web = serve.http(listen="127.0.0.1:9000")
for name, req in events({"web": web, "stop": signals("TERM")}):
    if name == "stop":
        break
    print(req.method, req.uri, req.path, req.query, req.host, req.proto, req.client)
    print(req.headers["x-forwarded-for"])
    req.reply()
```

```output
GET /app/../%61dmin//users?id=7&q=a+b /admin/users {"id": "7", "q": "a b"} auth http 127.0.0.1
203.0.113.9
GET /app/../%61dmin//users?id=7&q=a+b -> 200
```

`X-Forwarded-*` headers aren't trusted, since a client that reaches the server directly can send any it likes; they
stay readable in `req.headers`. Behind a proxy you control, `proxy=true` takes the method, URI, host, scheme and
client from them, as `serve.auth()` does.

The limits are `serve.auth()`'s: a head over 64 KB or 100 headers gets 431, a body over 1 MiB 413, a
`Transfer-Encoding` 501, and a request that isn't HTTP/1.x 505, all without reaching the script. Up to 1024
connections are served at once. A request must arrive within 10 seconds once it begins, a client that takes none of
a reply for 10 seconds is closed, and an idle connection is closed after 60.

**Closing.** `close()`, or the end of the script, stops accepting connections, answers the request in hand with 500
and the requests read in full but not yet taken with 503, sends the replies already given for up to 10 seconds, and
closes everything, the unix socket file included. A stream nothing refers to any more does the same when it's
collected.

**Signals and the rest.** `serve.http()` doesn't take SIGTERM or SIGINT, unlike `serve.auth()`, so without a
[`signals()`](events.md#signals) stream SIGTERM ends the script as usual; for a clean stop, take it as the examples
do. Several streams can be open at once, such as a public one and an admin one on a unix socket. A worker started
while a stream is open closes its copies of the stream's sockets, so it holds no port or connection open, and a
request it inherited can't be answered there.

### request.reply

`req.reply(body=nil, status=200, headers=nil)`

Answers the request. The body says what it's sent as:

| `body` | Sent as |
|---|---|
| a string | `text/plain; charset=utf-8` |
| bytes | `application/octet-stream` |
| a dict, a list or a tuple | JSON, `application/json`, encoded as by [`json.text()`](json.md#jsontext) |
| `nil` | an empty body |

`status` is 200 to 599. `headers` is checked as `serve.auth()`'s are: a value is a string, an int or a list of them
for a header that repeats, with no line breaks; Content-Length, Connection and Transfer-Encoding are the server's to
set, and a Content-Type given here wins over the body's. A reply to `HEAD` sends the headers only, and a 204 or 304
can't have a body.

A request is answered once: a second reply, a reply after the stream took the next request, and a reply after the
stream closed are ValueErrors. A bad status, header or body raises too, and the request then stays unanswered, so
the script can still answer it:

<!-- file: requests.txt -->
```text
GET /first
GET /second
```

<!-- needs: full, proxy -->
```sabf
web = serve.http(listen="127.0.0.1:9000")
first = nil
for name, req in events({"web": web, "stop": signals("TERM")}):
    if name == "stop":
        break
    if first == nil:
        first = req
        try:
            req.reply("ok", headers={"X-Note": "a\nb"})
        except ValueError as e:
            print(e)
            req.reply("ok", status=202)
    else:
        try:
            first.reply("again")
        except ValueError as e:
            print(e)
        req.reply("second")
```

```output
reply(): header "X-Note" has a line break or NUL in its value
GET /first -> 202
  Content-Type: text/plain; charset=utf-8
  'ok'
reply(): this request was answered already
GET /second -> 200
  Content-Type: text/plain; charset=utf-8
  'second'
```
