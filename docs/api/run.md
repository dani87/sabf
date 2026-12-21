# Running commands

`run()` starts a command and waits for it, `parallel()` runs a function for many items at once, `workers()` keeps
a pool of processes running a function for items as they come, and `sleep()` and `wait_for()` wait. Commands get the variables in [`env`](sys.md#env), and `--dry-run` records commands instead of
running them (see [`sys.dry_run`](sys.md#sysdry_run)).

Signatures are written as in [Built-in functions](builtins.md): `name=value` can also be given by name.

### run

`run(*args, check=true, stream=false, input=nil, cwd=nil, env=nil, timeout=nil, readonly=false, binary=false)`

Runs a command and returns its result once it has ended. There's no shell: the first argument is the program,
looked up in `PATH`, and each other argument reaches it as exactly one argument, whatever spaces, quotes or `;` it
holds. Strings, bytes, ints and floats can be arguments, and a list argument adds each of its items, so a list of
file names can be passed as it is.

```sabf
files = ["notes 2026.txt", "app.log"]
r = run("echo", "-n", "archiving", files, 3)
print(r.out)
print(r.cmd)
```

```output
archiving notes 2026.txt app.log 3
["echo", "-n", "archiving", "notes 2026.txt", "app.log", "3"]
```

The result has these attributes:

| Attribute | Holds |
|---|---|
| `r.out` | what the command wrote to stdout, with the final newline kept, as in Python |
| `r.err` | what it wrote to stderr |
| `r.code` | the exit code, or minus the signal number if a signal killed it |
| `r.ok` | `true` if the exit code is 0 |
| `r.cmd` | the arguments, as a list of strings |

`r.out` and `r.err` are strings, with bad UTF-8 replaced by `�`. With `binary=true` they're bytes, exactly as the
command wrote them. A result prints as the command and how it ended.

**Errors.** A command that exits with a non-zero code is a CommandError, whose message holds the command, the exit
code and the last line of stderr. With `check=false`, it isn't an error, and the script looks at `r.code` or
`r.ok` itself. A command that can't be found or started is a CommandError either way.

```sabf
r = run("sh", "-c", "echo disk full >&2; exit 3", check=false)
print(r.ok, r.code, repr(r.err), r)
run("sh", "-c", "echo disk full >&2; exit 3")
```

```output
false 3 "disk full\n" <run sh -c 'echo disk full >&2; exit 3': exit 3>
[stderr]
CommandError: "sh -c 'echo disk full >&2; exit 3'" failed with exit code 3: disk full on line 3
[exit 1]
```

A caught CommandError has the result's attributes too: `e.code`, `e.out`, `e.err` and `e.cmd`. `e.code` is `nil`
if the command couldn't be started. See [Errors](../language/errors.md).

**Options:**

| Option | Does |
|---|---|
| `check=false` | a non-zero exit code isn't an error |
| `input=text` | sends a string or bytes to the command's stdin; without it, stdin is `/dev/null` |
| `cwd=path` | runs the command in that directory |
| `env={...}` | variables to set for this command only, on top of [`env`](sys.md#env); `nil` removes one |
| `timeout=seconds` | stops the command if it takes longer, and raises a TimeoutError, even with `check=false` |
| `stream=true` | doesn't capture: the command reads and writes the script's own stdin, stdout and stderr |
| `binary=true` | `r.out` and `r.err` are bytes |
| `readonly=true` | runs the command under `--dry-run` too, for commands that only read |

```sabf
print(run("tr", "a-z", "A-Z", input="hello\n").out, end="")
print(run("pwd", cwd="/").out, end="")
print(run("sh", "-c", "echo $STAGE", env={"STAGE": "test"}).out, end="")
print(run("printf", "\\377", binary=true).out)
```

```output
HELLO
/
test
b"\xff"
```

**Timeouts.** On a timeout the command and everything it started get SIGTERM, then SIGKILL two seconds later if
they're still there. The TimeoutError has `e.out` and `e.err` with what was captured until then, and `e.code` is
`nil`.

```sabf
try:
    run("sh", "-c", "echo started; sleep 10", timeout=200ms)
except TimeoutError as e:
    print(e)
    print(repr(e.out), e.code)
```

```output
"sh -c 'echo started; sleep 10'" timed out after 0.2s
"started\n" nil
```

**Streaming.** With `stream=true` the command's output goes straight to the terminal or log as it's written, which
suits long jobs such as a package upgrade. `r.out` and `r.err` are then empty. The script's own output is always
flushed before a command starts, so the two appear in order.

```sabf
print("upgrading")
r = run("sh", "-c", "echo step 1; echo step 2", stream=true)
print("done", repr(r.out))
```

```output
upgrading
step 1
step 2
done ""
```

A command gets only stdin, stdout and stderr: no other open files of the script. If the script itself gets SIGINT,
SIGTERM, SIGHUP or SIGQUIT while a command runs, the signal goes to the command first, and then ends the script.
A signal the script has taken with [`signals()`](events.md#signals) instead waits: the command keeps running, and
the script sees the signal once `run()` returns.

### parallel

`parallel(fn, items, workers=8, timeout=nil, errors="raise")`

Calls `fn(item)` for every item, `workers` at a time (1 to 1024), and returns the results as a list, in the order of
the items. Each call runs in a copy of the script process, so commands, waits and lookups overlap:

```sabf
def is_dir(path):
    return run("test", "-d", path, check=false).ok

print(parallel(is_dir, ["/etc", "/usr/bin", "/nonexistent"], workers=3))
```

```output
[true, true, false]
```

Since each call runs in its own process, nothing it changes is seen by the script or the other calls: a global
it assigns stays as it was. Only the return value comes back, and it can be any value made of `nil`, bools,
numbers, strings, bytes, lists, dicts, errors, ranges, times and IP values. A function, a file or a pattern can't
be returned, and is a TypeError. To count across calls, use a [shared table](shared.md).

```sabf
count = 0
def bump(item):
    global count
    count += 1
    return count

print(parallel(bump, ["a", "b", "c"]), count)
```

```output
[1, 1, 1] 0
```

**Open files and streams.** A call can't use a file or stream the script has open, from `fs.open()`, `fs.follow()`,
`fw.packets()`, `journal.follow()`, `every()`, `signals()` or `events()`: it would share the file's read position with
the script, or take the stream's items. Using one in `fn` is a ValueError; open what the call needs inside `fn`.

```sabf
users = fs.open("/etc/passwd")
def first_line(item):
    return users.readline()

print(parallel(lambda item: fs.open("/etc/passwd").readline() != "", [1, 2]))
parallel(first_line, [1])
```

```output
[true, true]
[stderr]
ValueError: /etc/passwd was opened before this worker started; open it in the worker's function on line 3
[exit 1]
```

**Output.** What a call prints is held back and printed in one piece when the call ends, so lines of different
items never mix. The pieces come in the order the calls end, which isn't always the order of the items. stderr isn't
held back.

```sabf
def check(host):
    print("checking", host)
    print("  ok")

parallel(check, ["web1", "web2"], workers=1)
```

```output
checking web1
  ok
checking web2
  ok
```

**Errors.** With `errors="raise"`, an error in a call stops new calls from starting, the running ones finish, and
the error of the first failed item is raised, with `e.item` and `e.index` added. With `errors="collect"`, every
item runs, and a failed item's error value takes its place in the list. `timeout=` limits each call: one that takes
longer is killed, with the commands it started, and is a TimeoutError.

```sabf
def port(host):
    if host == "db1":
        raise ValueError(f"no port for {host}")
    return 443

results = parallel(port, ["web1", "db1"], errors="collect")
for r in results:
    print(type(r), r)
try:
    parallel(port, ["web1", "db1"])
except ValueError as e:
    print(e, "|", e.item, e.index)
```

```output
int 443
error no port for db1
no port for db1 | db1 1
```

`sys.exit()` in a call lets the running calls finish, then ends the script. `parallel()` can't be used inside a
call, which is a ValueError.

### workers

`workers(fn, count=4, queue=10000, timeout=nil, errors="raise")`

Starts `count` workers (1 to 1024) that call `fn(item)` for the items the script sends them, and returns the pool.
`parallel()` runs a list it's given and ends; a pool keeps running while the script does other work, takes items as
they come (addresses to look up while the script watches the firewall, say), and hands back each result as soon as
it's ready.

```sabf
def has_lines(path):
    return len(fs.read(path).splitlines()) > 0

pool = workers(has_lines, count=2)
for path in ["/etc/passwd", "/etc/group"]:
    pool.send(path)
print(pool)
for path, ok in sorted(list(pool)):
    print(path, ok)
```

```output
<workers: 2, 2 pending, 0 dropped>
/etc/group true
/etc/passwd true
```

**Results.** [`pool.send(item)`](#streamsend) returns at once: a free worker takes the item, or it waits in the
pool's queue. The pool is a stream of `(item, result)` tuples, in the order the items finish, so the item comes
with its result. `pool.pending` counts the items sent whose results haven't been read: queued, running or finished.
A `for` loop over the pool ends once nothing is pending, and the pool stays open for more; `list(pool)` takes
everything pending. As a source of [`events()`](events.md#events), the pool never ends by itself: its results
arrive as events, next to the timer and the other sources.

```sabf
def double(n):
    sleep(20ms)
    return n * 2

pool = workers(double, count=1)
for n in range(3):
    pool.send(n)
done = 0
for name, item in events({"pool": pool, "tick": every(10s)}):
    if name == "pool":
        print(item)
        done += 1
        if done == 3:
            break
print(pool.pending)
```

```output
(0, 0)
(1, 2)
(2, 4)
0
```

**The workers.** Each worker is a copy of the script as it was when `workers()` was called: what was defined before
is there, later changes aren't, and neither is a file or stream the script opens later. One opened before can't be
used in `fn`, as in [`parallel()`](#parallel). An item and a result can be any value `parallel()` can return; an
item that has a function in it is a TypeError at `send()`. A worker runs one item at a time and then waits for the
next, so a global that `fn` changes stays changed in that worker, for the next items it runs; a
[shared table](shared.md) made before the pool is seen and changed by all of them. What a worker prints
is held and printed when its result is read. Output of a command a worker started in the background (`&`) and left
running is printed with whichever of its items is read next.

**Errors and timeouts.** With `errors="raise"`, an error in `fn` is raised from the loop that reads its result, with
`e.item` added. The pool goes on working, so a script can catch the error and loop again. With `errors="collect"`,
the error value is the result. `timeout=` limits each item: a worker that takes longer is killed, with the commands it
started, and its item's result is a TimeoutError. A worker that dies another way gives its item a RuntimeError.
Either way a new worker takes its place.

```sabf
def lookup(name):
    if name == "slow":
        sleep(10s)
    if name == "bad":
        raise ValueError("no such host")
    return len(name)

pool = workers(lookup, count=3, timeout=200ms, errors="collect")
for name in ["web", "slow", "bad"]:
    pool.send(name)
for name, r in sorted(list(pool), key=lambda t: t[0]):
    print(name, type(r), r)

pool = workers(lookup, count=1)
pool.send("bad")
pool.send("web")
try:
    for name, r in pool:
        print(name, r)
except ValueError as e:
    print("failed:", e.item, e)
print(list(pool))
```

```output
bad error no such host
slow error workers(): the item timed out after 200ms
web int 3
failed: bad no such host
[("web", 3)]
```

**A full queue.** `queue=` limits the items waiting for a free worker. When it's full, `send()` returns `false` and
`pool.dropped` counts the item, so a script that falls behind keeps going and can report how much it skipped;
`send(item, wait=true)` waits for a worker to take one instead. Results that finished but haven't been read aren't
limited: reading them is the script's job.

**Closing.** `pool.close()` kills the workers and drops what's queued or unread. A pool is also closed when it's no
longer used, and its workers end with the script. A helper process starts and replaces the workers (it shows as
`sabf: workers` in `ps`, the workers as `sabf: worker`); if it's killed, the pool closes with a RuntimeError.
`sys.exit()` in `fn` ends the script when that item's result is read. `workers()` can't be used in a `parallel()` or
`workers()` worker, or in a serve hook, which is a ValueError.

### stream.send

`pool.send(item, wait=false)`

Gives `item` to a [`workers()`](#workers) pool: `true` once a free worker has it or it's queued. With the queue full
it returns `false` and adds one to `pool.dropped`, or with `wait=true` waits for a worker to take an item. An item
that can't be sent (a function in it) is a TypeError, and a closed pool a ValueError.

```sabf
pool = workers(lambda x: sleep(100ms), count=1, queue=1)
print([pool.send(i) for i in range(4)], pool.dropped)
print(pool.send(9, wait=true), pool.pending)
pool.close()
pool.send(10)
```

```output
[true, true, false, false] 2
true 3
[stderr]
ValueError: send(): the workers pool is closed on line 5
[exit 1]
```

### sleep

`sleep(seconds)`

Waits that long. Fractions work, and so do units: `sleep(500ms)`, `sleep(2m)`. A negative time is a ValueError,
and a bool is a TypeError rather than one second.

```sabf
sleep(50ms)
sleep(0.1)
print("done")
sleep(-1)
```

```output
done
[stderr]
ValueError: sleep() length must be non-negative on line 4
[exit 1]
```

### wait_for

`wait_for(fn, timeout=60s, interval=1s, what=nil)`

Calls `fn()` right away and then every `interval` until it returns a true value, and returns that value. If
`timeout` passes first, it's a TimeoutError that names `what`. An error raised by `fn` isn't caught: it stops the
waiting. It's the loop for "wait until the service is up":

```sabf
attempts = 0
def ready():
    global attempts
    attempts += 1
    return attempts >= 3 and f"up after {attempts} checks"

print(wait_for(ready, timeout=5s, interval=10ms))
wait_for(lambda: fs.exists("app.ready"), timeout=100ms, interval=20ms, what="app.ready")
```

```output
up after 3 checks
[stderr]
TimeoutError: Timed out after 100ms waiting for app.ready (...) on line 8
[exit 1]
```
