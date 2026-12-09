# Watching a log and alerting

A script that follows the SSH log as it's written, counts failed logins per address over the last 10 minutes,
and posts an alert to a chat webhook when an address reaches 5. It runs as a service and never ends on its own.

The log it reads here:

<!-- file: auth.log -->
```text
Dec  9 08:00:01 web1 sshd[811]: Accepted publickey for deploy from 10.0.0.5 port 50522 ssh2
Dec  9 08:00:07 web1 sshd[812]: Failed password for root from 203.0.113.7 port 40100 ssh2
Dec  9 08:00:09 web1 sshd[812]: Failed password for root from 203.0.113.7 port 40100 ssh2
Dec  9 08:00:12 web1 sshd[813]: Failed password for invalid user admin from 203.0.113.7 port 40102 ssh2
Dec  9 08:00:15 web1 sshd[814]: Failed password for alice from 198.51.100.20 port 61000 ssh2
Dec  9 08:00:16 web1 sshd[813]: Failed password for invalid user admin from 203.0.113.7 port 40102 ssh2
Dec  9 08:00:19 web1 sshd[815]: Failed password for invalid user oracle from 203.0.113.7 port 40104 ssh2
Dec  9 08:00:23 web1 sshd[815]: Failed password for invalid user test from 203.0.113.7 port 40104 ssh2
```

The script, `ssh-alerts.sab`:

<!-- needs: full, http -->
<!-- flags: --allow-read=auth.log --allow-net=localhost:8080 -->
```sabf
#!/usr/bin/env sabf
# Alerts when an address fails to log in over SSH 5 times within 10 minutes.
LOG = "auth.log"                              # /var/log/auth.log on Debian, /var/log/secure on RHEL
WEBHOOK = "http://localhost:8080/echo"        # where the alerts go
LIMIT = 5

failed = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")
failures = window(10m)                        # failed logins per address, over the last 10 minutes
alerted = window(1h)                          # alerts per address, so one comes at most every hour

# from_start and timeout let this example read the log above and end; leave them out to watch for good
for line in fs.follow(LOG, from_start=true, timeout=1s):
    m = failed.search(line)
    if not m:
        continue
    user, ip = m.group(1), net.ip(m.group(2))
    if failures.add(ip) >= LIMIT and alerted.add(ip) == 1:
        text = f"{ip} failed to log in {LIMIT} times in 10 minutes (last try as {user})"
        r = http.post(WEBHOOK, json={"text": text}, timeout=5s)
        print("sent:", r.json()["json"]["text"])
```

```output
sent: 203.0.113.7 failed to log in 5 times in 10 minutes (last try as oracle)
```

## How it works

- [`fs.follow()`](../api/fs.md#fsfollow) works like `tail -F`: the loop waits for new lines, carries on with the
  new file when logrotate replaces the old one, and starts from the top when the file is truncated. Without
  `from_start=true` it begins at the end of the file, so an old attack doesn't alert again after a restart.
- [`window(10m)`](../api/window.md) counts hits per key over a sliding window: `failures.add(ip)` records one and
  returns how many that address has had in the last 10 minutes. Old ones drop out by themselves, so the script's
  memory doesn't grow with the log.
- The second window, `alerted`, lets one alert through per address per hour: `alerted.add(ip) == 1` only for the
  first in that hour. The sixth failure from 203.0.113.7 above doesn't alert again.
- `net.ip()` makes the key an IP address. A line with something else in that place, such as a host name, stops the
  script with a ValueError instead of being counted under a key nobody expects.
- [`http.post(url, json=...)`](../api/http.md#httppost) sends the alert. A webhook that answers with an error
  status raises an `HTTPError`, which stops the script, so the service manager restarts it and the failure is in
  its log. The test webhook here sends the request back, which is how the script prints what it sent.

## Running it

As a systemd service, restarted if it stops, with only what it needs allowed. The example above ran with the same
two permissions, `--allow-read` for the log and `--allow-net` for the webhook:

```ini
[Unit]
Description=Alert on repeated SSH login failures

[Service]
ExecStart=/usr/local/bin/sabf --allow-read=/var/log/auth.log --allow-net=chat.example.com:443 \
    /usr/local/bin/ssh-alerts.sab
Restart=always
RestartSec=10s

[Install]
WantedBy=multi-user.target
```

## Variations

- On a host where sshd logs only to the journal, read it with
  [`journal.follow(unit="ssh", timeout=...)`](../api/journal.md) instead, and match on `e["message"]`.
- To block the address as well as report it, add it to a firewall set with a timeout:
  `fw.ban("filter", "banned", ip, timeout=1h)` (see [fw](../api/fw.md)), and drop its open connections with
  `net.conntrack_drop(src=ip)`.
- For a chat service that wants another shape of message, change the `json=` dict; for mail, pipe the text to
  `run("sendmail", "-t", input=...)`.
