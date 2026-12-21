# events: waiting on several sources at once

A monitor usually waits on more than one thing: packets from the firewall, lines in a log, entries in the journal,
and a timer for the periodic checks. `events(sources)` turns several of them into one stream, so one plain `for` loop
handles them all. `every(span)` is the timer, and `signals(names)` turns signals such as TERM into items.

```sabf
tmp = run("mktemp", "-d").out.strip()
log = fs.join(tmp, "app.log")
fs.write(log, "")
lines = fs.follow(log, timeout=300ms)
tick = every(100ms)
ticks = 0
for kind, item in events({"log": lines, "tick": tick}):
    if kind == "tick" and item != nil:
        ticks += 1
        if ticks == 2:
            fs.append(log, "disk full\n")
        if lines.closed:
            tick.close()
    elif kind == "log":
        print("log:", item)
run("rm", "-r", tmp)
```

```output
log: disk full
log: nil
```

Each item is a tuple `(name, item)`: the name is the source's key in the dict, and the item is what that source gives
in its own `for` loop. The loop body runs to its end before the next item is read, as in any other loop, so there are
no callbacks and no threads to think about. While the body runs, the sources keep what arrives (NFLOG drops packets
when its buffer is full, as it does without `events()`).

Signatures are written as in [Built-in functions](builtins.md): `[x]` can be left out but only goes by position, and
`name=value` can also be given by name.

### events

`events(sources, timeout=nil)`

A stream of `(name, item)` tuples from the sources in the dict `sources`, whichever has an item first. A source can be
any stream ([`fw.packets()`](fw.md#fwpackets), [`journal.follow()`](journal.md#journalfollow), [`every()`](#every),
a [`workers()`](run.md#workers) pool or another `events()`) or a file from [`fs.follow()`](fs.md#fsfollow). The keys are the names, and can be any dict
key.

- **A source that ends** gives `(name, nil)` once and is then left out. A source ends at its own `timeout=`, counted
  from its last item, when its program exits (`journal.follow()`), or when the script closes it. `events()` ends once
  all of its sources have.
- **A source that raises** raises out of the `for`, and is left out from then on: a script can catch the error and
  go on looping over the same `events()` stream with the other sources. A `workers()` pool stays in: its error is
  one item's, and the next items' results still come.
- **`timeout=`** ends the stream after that many seconds without an item from any source.
- **Taking turns:** when several sources have items, each gives one in turn, so a busy source can't hold up the
  others. One source's items keep their order.

`e.close()` stops the stream but leaves its sources open: they belong to the script. A source that isn't a stream or
an `fs.follow()` file is a TypeError, the same source under two names is a ValueError, and so is an empty dict.

```sabf
tmp = run("mktemp", "-d").out.strip()
fs.write(tmp + "/a", "a1\na2\na3\n")
fs.write(tmp + "/b", "b1\nb2\n")
a = fs.follow(tmp + "/a", from_start=true, timeout=200ms)
b = fs.follow(tmp + "/b", from_start=true, timeout=200ms)
ev = events({"a": a, "b": b})
print(ev)
for name, line in ev:
    print(name, line)
run("rm", "-r", tmp)
events({"a": every(1), "b": [1, 2]})
```

```output
<events 2>
a a1
b b1
a a2
b b2
a a3
b nil
a nil
[stderr]
TypeError: events(): source "b" is a list, not a stream or an fs.follow() file on line 11
[exit 1]
```

### every

`every(span)`

A stream that gives the current [Time](time.md) once every `span` seconds, counted from the call: with `every(10s)`,
at 10 s, 20 s, 30 s and so on, without the drift a `sleep()` in a loop has. When the script falls behind, the ticks
it missed become one. Units work: `every(30s)`, `every(5m)`. The span must be more than 0 and at most 1e9 seconds.
On its own it replaces the `while true:` ... `sleep(10)` loop: `for now in every(10s):`.

```sabf
start = time.monotonic()
n = 0
for now in every(50ms):
    n += 1
    if n == 3:
        break
print(type(now), time.monotonic() - start >= 0.15)
print(every(10s))
every(0)
```

```output
time true
<every 10>
[stderr]
ValueError: every() span must be more than 0 and at most 1e9 seconds on line 9
[exit 1]
```

### signals

`signals(*names)`

A stream of the names of the signals that arrive: `"TERM"`, `"INT"`, `"HUP"`, `"USR1"` or `"USR2"`. Give the
names with or without `SIG` (`signals("TERM", "SIGHUP")`); the items are always without. While the stream is open,
those signals no longer end the script: they wait for it, so the script decides what to do. As a source of
`events()` this gives a monitor a clean shutdown (`systemctl stop` and `docker stop` send TERM, Ctrl-C sends INT)
and a reload on HUP, between two items and never in the middle of one.

```sabf
me = fs.read("/proc/self/stat").split()[0]
stop = signals("TERM", "INT")
n = 0
for kind, item in events({"tick": every(50ms), "signal": stop}):
    if kind == "tick":
        n += 1
        if n == 2:
            run("kill", "-TERM", me)  # what systemctl stop sends
    else:
        print("got", item, "after", n, "ticks: saving the state")
        break
stop.close()
print(stop)
```

```output
got TERM after 2 ticks: saving the state
<signals TERM INT>
```

- A signal that comes again before the first is read is seen once, as with any signal that waits.
- Each signal has one reader: taking one that another open `signals()` stream has is a ValueError, and so is
  [`serve.auth()` or `serve.spoe()`](serve.md) while a stream has TERM or INT, as they stop on those. A
  `serve` hook can't call `signals()`.
- QUIT can't be taken: Ctrl-\ always ends the script. KILL and STOP can't be caught by any program.
- While a command runs, a signal the script has taken waits, and the stream gives it once `run()` returns. The
  command itself gets nothing blocked, and neither do `parallel()` and `workers()` workers, which can take their
  own.
- A signal that was ignored when the script started (as under `nohup`) arrives while it's taken, and is ignored
  again afterwards.
- Closing the stream, or dropping it, gives the signals back as they were. One that came and wasn't read then acts
  as it would have: TERM ends the script there, after its output is flushed.

```sabf
signals("QUIT")
```

```output
[stderr]
ValueError: signals(): QUIT can't be taken: it's how a stuck script is ended (Ctrl-\) on line 1
[exit 1]
```
