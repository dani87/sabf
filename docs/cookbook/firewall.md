# A firewall from a script

The firewall of a web server as a script under version control: SSH from the admin networks, the web from anywhere,
everything else dropped. Run, it shows what it would change, applies the change in one step, and rolls it back
by itself unless you confirm it from a new SSH login within 5 minutes. A mistake that locks you out undoes itself.

This example's machine already has a firewall made by hand with `nft`, and Docker's table. `setup.sab` makes them,
and runs before the example:

<!-- file: setup.sab -->
```sabf
run("nft", "add table inet firewall")
run("nft", "add chain inet firewall input { type filter hook input priority 0; policy accept; }")
run("nft", "add table ip docker-bridges")
```

The script, `firewall.sab`, tried first with `--dry-run`, which shows what it would change and does nothing:

<!-- needs: full, netns -->
<!-- before: setup.sab -->
<!-- flags: --dry-run -->
```sabf
#!/usr/bin/env sabf
# The firewall of web1: SSH from the admin networks, the web from anywhere, everything else dropped.
ADMINS = ["192.0.2.0/24", "198.51.100.10"]                  # the office and the VPN gateway
KEEP = ["ip docker-bridges", "ip6 docker-bridges",   # tables that others manage: Docker's, fail2ban's and
        "inet f2b-table", "inet login-guard"]        # the login guard's, left alone

banned = fw.set("banned", type="ipv4_addr", timeout=1d)     # fw.ban() fills it; its elements outlive an apply
admins = fw.set("admins", ADMINS)
tables = [
    fw.table("filter", [
        fw.chain("input", hook="input", policy="drop", rules=[
            fw.accept(state=["established", "related"]),
            fw.accept(iif="lo"),
            fw.drop(src=banned),
            fw.accept(tcp=22, src=admins),
            fw.accept(tcp=[80, 443]),
            fw.accept(proto="icmp"),
            fw.accept(proto="ipv6-icmp"),
        ]),
    ]),
]

changes = fw.diff(tables, mode="ruleset", keep=KEEP)
if changes == "":
    print("the firewall is as written")
    sys.exit()
print(changes, end="")
fw.apply(tables, mode="ruleset", keep=KEEP, confirm=5m)
if not sys.dry_run:
    print("applied: from a new SSH login, run 'sabf --confirm' within 5 minutes, or it's rolled back")
```

```output
--- inet filter (live)
+++ inet filter (wanted)
@@ -0,0 +1,24 @@
+table inet filter {
+	comment "managed by sabf"
+	set banned {
+		type ipv4_addr
+		timeout 1d
+	}
+
+	set admins {
+		type ipv4_addr
+		flags interval
+		elements = { 192.0.2.0/24, 198.51.100.10 }
+	}
+
+	chain input {
+		type filter hook input priority filter; policy drop;
+		ct state established,related accept
+		iifname "lo" accept
+		ip saddr @banned drop
+		ip saddr @admins tcp dport 22 accept
+		tcp dport { 80, 443 } accept
+		meta l4proto icmp accept
+		meta l4proto ipv6-icmp accept
+	}
+}
--- inet firewall (live)
+++ inet firewall (wanted)
@@ -1,5 +0,0 @@
-table inet firewall {
-	chain input {
-		type filter hook input priority filter; policy accept;
-	}
-}
[stderr]
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":28,"action":"fw.apply","args":["mode=ruleset","inet filter","confirm=300","delete inet firewall"],"dry_run":true,"ms":0}
```

## How it works

- [`fw.set()`](../api/fw.md#fwset), [`fw.chain()`](../api/fw.md#fwchain) and [`fw.table()`](../api/fw.md#fwtable)
  build the firewall as values, and [`fw.accept()`](../api/fw.md#fwaccept-fwdrop-fwrule) and
  [`fw.drop()`](../api/fw.md#fwaccept-fwdrop-fwrule) its rules, so a wrong port or address is an error before
  anything reaches the kernel.
- [`fw.diff()`](../api/fw.md#fwdiff) compares them with what the kernel has, as `nft list ruleset` would print
  both, and returns `""` when they're the same: a second run says so and changes nothing.
- `mode="ruleset"` makes these tables the whole firewall: the old hand-made `inet firewall` table is deleted, so
  no forgotten rule stays behind. The tables `KEEP` names are left alone, so Docker, fail2ban and the
  [login guard](login-guard.md) keep theirs.
- [`fw.apply()`](../api/fw.md#fwapply) replaces the tables in one transaction: there is no moment with half the
  rules. With `confirm=5m` it first saves the old tables, and a small process of its own restores them after 5
  minutes unless the change is confirmed. It does so even if the script is killed or your SSH session drops.
- The script doesn't confirm the change itself. From the server it can't tell whether a new SSH login from outside
  still gets in, and that is what a firewall mistake breaks. Logging in again does tell, and `sabf --confirm` there
  keeps the change.
- `banned` is a set with a timeout, for [`fw.ban()`](../api/fw.md#fwban): another script puts addresses in it,
  such as one that [watches the SSH log](log-alerts.md). `fw.apply()` keeps the elements of such a set when it
  replaces the table, so applying the firewall again doesn't lift the bans.
- Under `--dry-run`, `fw.apply()` reads the kernel but changes nothing, and `--dry-run` shows the call it skipped
  on stderr.

## Running it

As root, from an SSH session, with a second one ready:

```sh
sabf --dry-run firewall.sab     # look first
sabf firewall.sab               # the diff, then: applied: from a new SSH login, run 'sabf --confirm' ...
```

Then log in again from a new terminal. If that works, `sabf --confirm` there prints `Confirmed the firewall
change.` If it doesn't, wait: after 5 minutes the old firewall is back. `sabf --rollback` brings it back at once.

To give the script no more than it needs, run it with `--sandbox --allow-fw`. Since `mode="ruleset"` may delete
any table that isn't kept, it needs every table; with `--allow-fw=filter` instead, it stops with a NotAllowedError
rather than delete a table it doesn't know.

## Variations

- IPv6 admin networks go into a set of their own, `fw.set("admins6", ["2001:db8:10::/48"])`, with a rule
  `fw.accept(tcp=22, src=admins6)`: a set holds one family.
- One script for several servers: put the common rules in a list, and add the web rules only on the hosts that
  serve the web, `if fs.read("/etc/hostname").strip() in WEB`.
- From a configuration management run, without anyone to confirm: check what the server can check itself, such
  as `http.check()` of its own services, then call [`fw.confirm()`](../api/fw.md#fwconfirm) or
  [`fw.rollback()`](../api/fw.md#fwrollback) from the script.
