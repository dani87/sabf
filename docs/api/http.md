# http: web requests

The `http` namespace is an HTTP/1.1 client with TLS built in, for health checks, REST APIs, webhooks and downloads.
It needs neither `curl` nor any library on the machine, only the system's CA certificates for https. A status
outside 2xx is an error unless asked otherwise, so a failed API call stops the script instead of passing on an error
page.

<!-- needs: full, http -->
```sabf
health = http.get("http://localhost:8080/health").json()
print(health["status"], health["version"])
r = http.post("http://localhost:8080/echo", json={"host": "web1", "action": "drain"})
print(r.status, r.json()["json"])
```

```output
ok 1.4.2
200 {"host": "web1", "action": "drain"}
```

The examples on this page talk to a small test server on `localhost`: port 8080 for HTTP and 8443 for HTTPS, with
a certificate signed by the test CA in `ca.pem`. `/echo` answers with the request it got, as JSON, `/status/404`
answers with that status, and `/slow` takes two seconds.

The `http` namespace isn't in a core build (`make MODULES=core`): there it raises an ImportError.

## Requests and responses

A request goes to one URL, `http://` or `https://`, which may hold `user:password@` for basic authentication. Every
request says `Connection: close` and `User-Agent: sabf`, and asks for the body without compression. Redirects are
followed, up to 10 of them: after a 302 or 303 the request goes on as a GET (a HEAD stays a HEAD), and after a 301
a POST does, as browsers do. A redirect from https to http is an OSError. Once a redirect goes to another host, of
the `headers=` given only the `Accept` ones, `Content-Type` and `User-Agent` go with it, so a token isn't sent to a
server it wasn't meant for.

A response has these attributes:

| Attribute | Holds |
|---|---|
| `r.status` | the status code, such as `200` |
| `r.ok` | `true` if the status is 2xx |
| `r.headers` | a dict of the headers, with lower-case names; a header sent twice has its values joined with `", "` |
| `r.text` | the body as a string (invalid UTF-8 replaced) |
| `r.body` | the body as bytes |
| `r.url` | the URL of the final response, after redirects |
| `r.json()` | the body parsed as JSON; a ValueError if it isn't JSON |
| `r.size`, `r.path` | only from [`http.download()`](#httpdownload): the bytes written and the file's path |

<!-- needs: full, http -->
```sabf
r = http.get("http://localhost:8080/redirect")
print(r.status, r.ok, r.url, r.headers["content-type"], repr(r.text), r.body)
```

```output
200 true http://localhost:8080/hello text/plain "hello\n" b"hello\n"
```

## Options

Every function takes the URL (and `http.request()` the method) by position, and these options by name only. [`http.download()`](#httpdownload) and
[`http.check()`](#httpcheck) take most of them.

| Option | Does |
|---|---|
| `headers={...}` | headers to send, such as `{"Authorization": "Bearer " + token}` |
| `params={...}` | query parameters added to the URL, encoded; a list value repeats the name, `nil` leaves it out |
| `json=value` | sends the value as JSON, with `Content-Type: application/json` |
| `data=...` | sends a string or bytes as it is, or a dict as a form (`application/x-www-form-urlencoded`) |
| `timeout=30s` | the time for the whole request, redirects included (not the name lookup); then a TimeoutError |
| `check=true` | a status outside 2xx is an HTTPError; `check=false` returns the response instead |
| `ca=path` | trusts the CA certificates in that PEM file instead of the system's |
| `verify=true` | `verify=false` accepts any certificate, for a test machine; never on a network you don't trust |
| `cert=path`, `key=path` | a client certificate and its key (PEM, not encrypted), for servers that ask for one |
| `proxy=url` | goes through an `http://` proxy; `proxy=false` goes direct even if the environment names a proxy |
| `unix=path` | connects to a unix socket instead of the URL's host, as `curl --unix-socket` does |
| `max_size=100MB` | a body bigger than this is a ValueError, before any more of it is read |
| `readonly=true` | runs a request that changes something under `--dry-run` too: for a POST that only asks |

**Certificates.** Without `ca=`, the CA certificates come from `SSL_CERT_FILE` or `SSL_CERT_DIR` if set, else from
the usual system bundles (`/etc/ssl/certs/ca-certificates.crt` and the like).

**Proxies.** Without `proxy=`, the proxy comes from `https_proxy` or `HTTPS_PROXY` for https URLs and `http_proxy`
or `HTTP_PROXY` for http ones, minus the hosts in `no_proxy` (names, `.domain` suffixes, addresses, networks or
`*`), as curl reads them. HTTPS goes through the proxy with `CONNECT`, so the proxy sees only the host name.

**Errors.** A status outside 2xx is an HTTPError, whose `e.status`, `e.text` and `e.headers` are those of the
response. A failed connection, name lookup or TLS handshake is an OSError, running out of time a TimeoutError.

<!-- needs: full, http -->
```sabf
try:
    http.get("http://localhost:8080/status/404")
except HTTPError as e:
    print(e)
    print(e.status, repr(e.text), e.headers["content-type"])
print(http.get("http://localhost:8080/status/404", check=false).status)
http.get("http://localhost:8080/slow", timeout=500ms)
```

```output
http.get(): 404 Not Found for http://localhost:8080/status/404
404 "status 404\n" text/plain
404
[stderr]
TimeoutError: http.get(): http://localhost:8080/slow timed out after 500ms on line 7
[exit 1]
```

**Dry runs and permissions.** A request with a method other than GET, HEAD and OPTIONS counts as a change: it's
recorded by `--audit`, and under `--dry-run` it isn't sent, and returns an empty response with status 200, unless
`readonly=true`. [`http.download()`](#httpdownload) counts as a change too. Under `--sandbox`, a request needs
`--allow-net` for its host (`--allow-net=api.example.com` or `api.example.com:443`), and for every host it's
redirected to; `unix=` needs the socket's path in `--allow-net`.

<!-- flags: --dry-run -->
<!-- needs: full, http -->
```sabf
r = http.post("http://localhost:8080/echo", json={"deploy": "web1"})
print(r.status, repr(r.text))
print(http.get("http://localhost:8080/hello").text.strip())
```

```output
200 ""
hello
[stderr]
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":1,"action":"http.post","args":["http://localhost:8080/echo"],"dry_run":true,"ms":0}
```

Signatures are written as in [Built-in functions](builtins.md): `name=value` can also be given by name, and `...`
stands for the [options](#options).

## Functions

### http.get

`http.get(url, ...)`

Gets the URL and returns the response.

<!-- needs: full, http -->
```sabf
r = http.get("https://localhost:8443/echo", params={"q": "disk usage", "page": 2}, headers={"X-Token": "abc"},
             ca="ca.pem")
print(r.json()["args"], r.json()["headers"]["x-token"])
http.get("https://localhost:8443/hello")
```

```output
{"q": "disk usage", "page": "2"} abc
[stderr]
OSError: http.get(): TLS with localhost failed: its certificate isn't signed by a trusted CA (self-signed, or a CA missing from the CA certificates?) on line 4
[exit 1]
```

### http.post

`http.post(url, ...)`

Posts to the URL, usually with `json=` or `data=`, and returns the response.

<!-- needs: full, http -->
```sabf
r = http.post("http://localhost:8080/echo", data={"user": "alice", "role": ["admin", "ops"]})
print(r.json()["headers"]["content-type"], r.json()["form"])
r = http.post("http://alice:s3cret@localhost:8080/echo", data="raw text")
print(r.json()["headers"]["authorization"], r.json()["data"])
```

```output
application/x-www-form-urlencoded {"user": "alice", "role": ["admin", "ops"]}
Basic YWxpY2U6czNjcmV0 raw text
```

### http.put

`http.put(url, ...)`

Sends a PUT request, which usually replaces what's at the URL, and returns the response.

<!-- needs: full, http -->
```sabf
print(http.put("http://localhost:8080/echo", json={"replicas": 3}).json()["method"])
```

```output
PUT
```

### http.patch

`http.patch(url, ...)`

Sends a PATCH request, which usually changes part of what's at the URL, and returns the response.

<!-- needs: full, http -->
```sabf
print(http.patch("http://localhost:8080/echo", json={"enabled": false}).json()["json"])
```

```output
{"enabled": false}
```

### http.delete

`http.delete(url, ...)`

Sends a DELETE request and returns the response.

<!-- needs: full, http -->
```sabf
print(http.delete("http://localhost:8080/echo", params={"id": 7}).json()["args"])
```

```output
{"id": "7"}
```

### http.head

`http.head(url, ...)`

Sends a HEAD request: the response has the headers but no body.

<!-- needs: full, http -->
```sabf
r = http.head("http://localhost:8080/hello")
print(r.status, r.headers["content-length"], repr(r.text))
```

```output
200 6 ""
```

### http.request

`http.request(method, url, ...)`

Sends a request with any method, such as `"OPTIONS"` or `"PURGE"`, and returns the response.

<!-- needs: full, http -->
```sabf
print(http.request("OPTIONS", "http://localhost:8080/echo").json()["method"])
print(http.get("http://localhost/hello", unix="http.sock").text.strip())
```

```output
OPTIONS
hello
```

### http.download

`http.download(url, path, sha256=nil, mode=nil, max_size=nil, ...)`

Gets the URL into a file and returns the response, with `r.size` and `r.path`. If `path` is a directory, the file
gets the last part of the URL's path as its name. The body goes straight to disk, so the file can be bigger than
memory, and the file is written atomically, as [`fs.write()`](fs.md#fswrite) does: it appears whole or not at all,
and an error leaves an existing file as it was. A status outside 2xx is always an HTTPError, and nothing is
written.

- `sha256="..."`: the SHA-256 the file must have, in hex; a different one is a ValueError, and nothing is written.
- `mode=0o644`: the new file's permission bits, as for `fs.write()`.
- `max_size=1GB`: the most the file may hold; there's no limit without it.
- `timeout=` here is how long the transfer may stall, not how long it may take: each piece that arrives restarts it.

It takes the [options](#options) apart from `json=`, `data=`, `check=` and `readonly=`.

<!-- needs: full, http -->
```sabf
r = http.download("http://localhost:8080/files/app-1.4.2.tar.gz", ".", mode=0o600)
print(r.path, r.size, fs.read(r.path).strip())
http.download("http://localhost:8080/files/app-1.4.2.tar.gz", "app.tar.gz", sha256="0123" * 16)
```

```output
./app-1.4.2.tar.gz 29 contents of app-1.4.2.tar.gz
[stderr]
ValueError: http.download(): the SHA-256 of http://localhost:8080/files/app-1.4.2.tar.gz is ... on line 3
[exit 1]
```

### http.check

`http.check(url, status=200, timeout=5s, ca=nil, verify=true, proxy=nil, unix=nil, cert=nil, key=nil)`

`true` if a GET of the URL answers with the status, or with one in a list of them, within the timeout, else
`false`: a failed connection, a time-out and any other status are all `false`. Only wrong arguments and a URL the
sandbox doesn't allow raise. It reads only the response's headers, not its body. Together with
[`wait_for()`](run.md#wait_for), this waits for a service to be ready.

<!-- needs: full, http -->
```sabf
print(http.check("http://localhost:8080/health"), http.check("http://localhost:8080/status/503"))
print(http.check("http://localhost:8080/status/503", status=[200, 503]), http.check("http://localhost:8081/"))
print(wait_for(lambda: http.check("http://localhost:8080/health"), timeout=10s))
```

```output
true false
true false
true
```
