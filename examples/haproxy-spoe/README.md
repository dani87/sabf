# HAProxy SPOE agent

`agent.sab` counts requests per client address with `window()` and blocks `/admin` from outside an office
network; HAProxy asks it about every request through SPOE and acts on the variables it returns.

```sh
sabf --allow-net=127.0.0.1:12345 agent.sab      # the agent
haproxy -f haproxy.cfg                           # spoe.conf in /etc/haproxy/, or change the path
```

- `spoe.conf` sends the message `check-request` with the client address and the path. `register-var-names`
  lists the variables the agent returns, since HAProxy only sets variables it knows of (or use
  `option force-set-var`).
- The agent's answer `{"hits": n, "blocked": ..., "limited": ...}` becomes `txn.sabf.hits` and so on;
  `haproxy.cfg` denies on `blocked` (403) and `limited` (429).
- `option set-on-error error` plus the `var(txn.sabf.error) -m found` rule fail closed: the agent sets
  `error` when its function raises or runs past its time limit, and HAProxy sets it when the agent can't be
  reached or doesn't answer within `timeout processing`.
- For systemd socket activation, leave out `listen=` and use a `.socket` unit with `ListenStream=127.0.0.1:12345`.
