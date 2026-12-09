# Moving the uplink into a bridge

Virtual machines and containers that should sit on the same network as the host need a bridge, with the host's
uplink in it, and the host's address and routes moved from the uplink to the bridge. Done by hand over SSH, this is
the classic way to lock yourself out: once `eth0` joins the bridge, its address stops working, and the session
hangs before the next command. The script makes the whole move in one go, checks that the network still works,
and rolls everything back if it doesn't.

This example's machine has a stand-in for its uplink: a dummy `eth0` with an address and a default route, which
`setup.sab` makes before the example runs. Nothing answers on it, so the example shows the rollback:

<!-- file: setup.sab -->
```sabf
net.link_add("eth0", "dummy", up=true)
net.addr_add("eth0", "192.0.2.10/24")
net.route_add("default", gateway="192.0.2.1")
```

The script, `bridge.sab`:

<!-- needs: full, netns -->
<!-- before: setup.sab -->
```sabf
#!/usr/bin/env sabf
# Moves the uplink into a bridge, with its addresses and routes, so that VMs or containers can join the bridge.
# The change is rolled back unless the network still works afterwards.
UPLINK = "eth0"
BRIDGE = "br0"
MUST_ANSWER = [["192.0.2.1", 53], ["192.0.2.53", 53]]   # host and port: the gateway, the DNS server, ...

uplink = net.link(UPLINK)
addresses = [a for a in net.addresses(UPLINK) if a["scope"] == "global"]
routes = [r for r in net.routes() if r["link"] == UPLINK and r["gateway"] != nil]

# The first change starts the 2-minute countdown; the ones after it join it and are rolled back with it
changed = net.link_add(BRIDGE, "bridge", mac=uplink["mac"], up=true, confirm=2m)
changed = net.link_set(UPLINK, master=BRIDGE) or changed
for a in addresses:
    address = f"{a['ip']}/{a['prefix']}"
    net.addr_add(BRIDGE, address)
    net.addr_del(UPLINK, address)
    print(f"moved {address} to {BRIDGE}")
    changed = true
for r in routes:
    changed = net.route_add(r["dst"], gateway=r["gateway"], link=BRIDGE, metric=r["metric"]) or changed
    print(f"moved the route to {r['dst']} via {r['gateway']} to {BRIDGE}")
if not changed:
    print(f"{UPLINK} is in {BRIDGE} already")
    sys.exit()

failed = [f"{host} port {port}" for host, port in MUST_ANSWER if not net.tcp_check(host, port, timeout=3s)]
if failed:
    net.rollback()
    sys.exit(f"no answer from {', '.join(failed)}: rolled back, {UPLINK} is as it was")
net.confirm()
print(f"{UPLINK} is in {BRIDGE} now")
```

```output
moved 192.0.2.10/24 to br0
moved the route to 0.0.0.0/0 via 192.0.2.1 to br0
[stderr]
no answer from 192.0.2.1 port 53, 192.0.2.53 port 53: rolled back, eth0 is as it was
[exit 1]
```

On a network where the gateway and the DNS server answer, the last line is instead `eth0 is in br0 now`, and a
second run prints `eth0 is in br0 already` and changes nothing.

## How it works

- The script reads what it moves before it changes anything:
  [`net.addresses()`](../api/net.md#netaddresses) gives the uplink's addresses, of which it moves the global
  ones (an IPv6 link-local address belongs to each link), and [`net.routes()`](../api/net.md#netroutes) the
  routes through a gateway on it, such as the default route.
- `confirm=2m` on the first change starts the countdown: the changes after it join that one, and
  [`net.rollback()`](../api/netcfg.md#netrollback) or the deadline undoes them all. The rollback puts the links,
  addresses and routes back as they were, and deletes the bridge, which didn't exist before.
- The bridge gets the uplink's MAC address (`mac=uplink["mac"]`), so the DHCP server, the switch and the
  neighbors' ARP caches see the same machine as before.
- Each change says what should be, and returns `false` when it already is so. That's how the second run knows
  there's nothing to do, and doesn't leave a change waiting for confirmation.
- [`net.tcp_check()`](../api/net.md#nettcp_check) asks whether the hosts that matter still answer, through the
  new bridge. If one doesn't, the script rolls back at once instead of waiting out the 2 minutes, and exits with
  status 1 and the reason on stderr.
- If the script itself is cut off, for example when it runs in the SSH session that the change breaks, the
  rollback still comes after 2 minutes: a small process of its own waits for the deadline.

## Running it

As root, as a unit of its own, so it goes on if the SSH session drops:

```sh
systemd-run --unit=move-to-bridge sabf --sandbox --allow-sys=net --allow-netcfg=eth0,br0 \
    --allow-net=192.0.2.1:53,192.0.2.53:53 /root/bridge.sab
journalctl -u move-to-bridge -f     # what it prints
```

The options give it what it needs, and no more: `--allow-sys=net` to read the network, `--allow-netcfg` to change
those two links, and `--allow-net` to reach the hosts it checks.

The move changes the running system only. Once it works, write the bridge into the distribution's network
configuration (netplan, `/etc/network/interfaces`, NetworkManager or systemd-networkd), or the next boot brings
the old setup back.

## Variations

- A VLAN for the VMs instead of the untagged network: make `eth0.20` with
  `net.link_add("eth0.20", "vlan", parent="eth0", id=20)` and put that into the bridge.
- Two uplinks in a bond: make the bond with `net.link_add("bond0", "bond", mode="active-backup",
  miimon=100ms, confirm=2m)`, set both links' `master="bond0"`, and move the addresses and routes to the bond in
  the same way.
- A check other than a port: `run("ping", "-c", "1", "-W", "2", host, check=false).ok`, for a gateway that
  answers ICMP but listens on no TCP port.
