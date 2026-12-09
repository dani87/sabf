# A config file from a template

A script that renders nginx's config from a list of sites, installs it only if it changed, checks it with
`nginx -t` before it's used, and reloads nginx only then. Run it after every change to the list, or from cron:
when nothing changed, it changes nothing.

The sites, in `sites.json`. `api.example.com` is new:

<!-- file: sites.json -->
```json
{
    "sites": [
        {"name": "shop.example.com", "port": 8001, "tls": true},
        {"name": "blog.example.com", "port": 8002, "tls": false},
        {"name": "api.example.com", "port": 8003, "tls": true}
    ]
}
```

The template, `nginx.conf.tmpl`. `{% for %}` and `{% if %}` are tags, and `{{ ... }}` is an expression; a line
that holds only a tag leaves no blank line behind:

<!-- file: nginx.conf.tmpl -->
```jinja
# Written by render-nginx.sab from sites.json: edit those, not this file.
events {}
http {
{% for site in sites %}
    server {
{% if site["tls"] %}
        listen 443 ssl;
        ssl_certificate     /etc/ssl/{{ site["name"] }}.pem;
        ssl_certificate_key /etc/ssl/{{ site["name"] }}.key;
{% else %}
        listen 80;
{% endif %}
        server_name {{ site["name"] }};
        location / {
            proxy_pass http://127.0.0.1:{{ site["port"] }};
        }
    }
{% endfor %}
}
```

<!-- file: nginx.conf -->
```nginx
# Written by render-nginx.sab from sites.json: edit those, not this file.
events {}
http {
    server {
        listen 443 ssl;
        ssl_certificate     /etc/ssl/shop.example.com.pem;
        ssl_certificate_key /etc/ssl/shop.example.com.key;
        server_name shop.example.com;
        location / {
            proxy_pass http://127.0.0.1:8001;
        }
    }
    server {
        listen 80;
        server_name blog.example.com;
        location / {
            proxy_pass http://127.0.0.1:8002;
        }
    }
}
```

The script, `render-nginx.sab`, tried first with `--dry-run`, which shows what it would change and does nothing:

<!-- flags: --dry-run -->
```sabf
#!/usr/bin/env sabf
# Renders nginx.conf from sites.json; checks and reloads nginx if it changed.
CONF = "nginx.conf"                           # /etc/nginx/nginx.conf on a real host

sites = json.read("sites.json")["sites"]
text = template.file("nginx.conf.tmpl", {"sites": sites})
if fs.update(CONF, text, mode=0o644, validate=["nginx", "-t", "-q", "-c", "{}"], backup=true):
    run("nginx", "-s", "reload")
    print(CONF, "changed: nginx reloaded")
else:
    print(CONF, "is up to date")
```

```output
nginx.conf changed: nginx reloaded
[stderr]
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":7,"action":"fs.update","args":["nginx.conf","content"],"dry_run":true,"ms":0}
--- nginx.conf
+++ nginx.conf (new)
@@ -17,4 +17,13 @@
             proxy_pass http://127.0.0.1:8002;
         }
     }
+    server {
+        listen 443 ssl;
+        ssl_certificate     /etc/ssl/api.example.com.pem;
+        ssl_certificate_key /etc/ssl/api.example.com.key;
+        server_name api.example.com;
+        location / {
+            proxy_pass http://127.0.0.1:8003;
+        }
+    }
 }
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":8,"action":"run","args":["nginx","-s","reload"],"dry_run":true,"ms":0}
```

Without `--dry-run`, it writes the new `nginx.conf`, keeps the old one as `nginx.conf.YYYYMMDDTHHMMSS.bak`, and
reloads nginx. Run again, it prints `nginx.conf is up to date` and touches nothing.

## How it works

- [`template.file(path, vars)`](../api/template.md#templatefile) renders the template with only the variables it's
  given. Expressions are SABF expressions, so `site["name"]`, `", ".join(names)` and `port + 1` work, and an error
  names the template's line.
- [`fs.update(path, text, ...)`](../api/fs.md#fsupdate) changes the file only if its content or mode differ, and
  returns whether it changed anything: that's what decides the reload, so nginx isn't reloaded for nothing.
- `validate=["nginx", "-t", "-q", "-c", "{}"]` checks the new file before it takes the old one's place: `{}` is
  the path of the new file, written next to the old one. If nginx refuses it, the old file stays as it was and the
  script stops with a `CommandError` that holds nginx's message, so a broken config never reaches the server.
- `backup=true` keeps the replaced file, named with the time it was replaced.
- Under `--dry-run`, `fs.update()` prints the diff to stderr instead of writing, skips the validation, and returns
  `true` if there would be a change. `run()` only records the reload. That's why the script prints that nginx was
  reloaded: it went the way a real run would.

## Running it

After each edit of `sites.json`, or every few minutes from a systemd timer or cron:

```sh
sabf --dry-run render-nginx.sab   # look first
sabf render-nginx.sab
```

## Variations

- On a host where nginx runs under systemd, reload it with `systemd.reload("nginx")`
  (see [systemd](../api/systemd.md)) instead of `nginx -s reload`; it waits for the reload and raises if it fails.
- For several files, keep one flag: `changed = fs.update(a, ...) or changed`, then reload once at the end. Put the
  call first, so `or` doesn't skip it.
- `owner="root", group="www-data", mode=0o640` makes `fs.update()` also fix who owns the file, for a config with
  secrets in it.
