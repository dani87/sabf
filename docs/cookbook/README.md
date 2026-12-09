# Cookbook

Whole scripts for jobs a system administrator does, each with what it prints, how it works, how to run it for real,
and variations. Like every example in these docs, each script is run by `make test`, against test files and test
servers that stand in for the real ones.

- [Watching a log and alerting](log-alerts.md): follow the SSH log, count failed logins per address over 10 minutes,
  post an alert to a webhook.
- [Waiting for what a service needs](wait-for-dependencies.md): wait for ports and health endpoints before an app
  starts, and fail with a clear message if one doesn't come up.
- [A config file from a template](config-from-template.md): render nginx's config from a list of sites, check it
  with `nginx -t`, install it and reload only if it changed.
- [Checking many servers at once](fleet-checks.md): ask every service's health endpoint in parallel and report the
  ones that are down.
- [Keeping services running](services.md): make sure systemd services are enabled and running, and show the log of
  one that won't start.

For the network, the firewall and reverse proxies:

- [A firewall from a script](firewall.md): the firewall as code, shown as a diff, applied in one step and rolled
  back by itself unless confirmed from a new login.
- [Moving the uplink into a bridge](bridge.md): move a server's address and routes to a bridge for VMs, and roll
  back at once if the gateway stops answering.
- [Internal sites by network](forward-auth.md): forward auth for nginx and Traefik, from one file of which networks
  may reach which site, with access that ends by itself.
- [Banning login floods from HAProxy](login-guard.md): an SPOE agent that counts login attempts per address and
  bans floods at the firewall.
