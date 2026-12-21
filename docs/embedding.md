# Embedding SABF

A C program can run SABF scripts in its own process, through the API in [include/sabf.h](../include/sabf.h). A
state holds one interpreter: its globals, its heap, its modules and what its scripts may do. The program makes a
state, runs scripts in it, reads the error if one failed, and frees it:

<!-- args: web1 web2 -->
```c
#include <stdio.h>
#include "sabf.h"

int main(int argc, char **argv) {
    SabfState *S = sabf_new();
    if (!S) {
        fputs("out of memory\n", stderr);
        return 1;
    }
    sabf_set_args(S, argc - 1, (const char *const *)argv + 1);
    int status = sabf_run(S,
        "for host in sys.args:\n"
        "    print(f\"checking {host}\")\n"
        "print(len(sys.args), \"hosts\")\n");
    if (status == SABF_ERROR)
        fprintf(stderr, "%s\n", sabf_error(S));
    sabf_free(S);
    return status == SABF_OK ? 0 : 1;
}
```

```output
checking web1
checking web2
2 hosts
```

A script runs as it would under `sabf`, with the whole language and library: `print()` writes to the program's
`stdout`, through the same stdio buffer as the program's own `printf()`, and `env` starts as its environment.
The API has no calls to read or set a script's variables from C: data goes in through
[`sys.args`](api/sys.md#sysargs), the environment and files, and comes back through the exit code of
[`sys.exit()`](#sabf_exit_code), the output and files.

The examples on this page are tested: `make test` compiles each one, runs it and compares what it prints.

## Building

`make libsabf.a` builds the interpreter as a static library, and a program links it with `-lm`:

```sh
make -j8 libsabf.a
gcc -Iinclude -O2 -Wl,--gc-sections -o check check.c libsabf.a -lm
```

The library holds one object, with the link-time optimization already done, so any C compiler and linker can use
it. Only the functions of `include/sabf.h` are visible to the program, so the interpreter's own names can't clash
with the program's. `-Wl,--gc-sections` leaves out the parts of the interpreter the program never reaches.

`make MODULES=core` leaves out the modules that only a system administration tool needs (`fw`, `net`'s netlink
functions, `systemd`, `journal`, `http`, `serve`) and Mbed TLS's TLS code, keeping only the parts of Mbed TLS that
`crypto` uses, for a library a little over half the size. A script that
uses one of them gets an `ImportError`. Run `make clean` before switching between the two builds.

SABF is free under the GPL 3. To embed it in a program that isn't, see the commercial license in the
[README](../README.md#license).

## The state

### sabf_new

`SabfState *sabf_new(void)` makes a state with its own globals and heap, or returns `NULL` if there isn't memory
for it. It reads `SABF_PATH` from the environment for [imports](#sabf_set_path); everything else starts as it does
for `sabf` with no options: no memory limit, and a script may do whatever the program's user may do, until
[`sabf_restrict()`](#sabf_restrict) or [`sabf_allow()`](#sabf_allow) says otherwise.

### sabf_free

`void sabf_free(SabfState *S)` frees the state and every value its scripts made. The state can't be used after it.

### sabf_set_memory_limit

`void sabf_set_memory_limit(SabfState *S, size_t bytes)` caps the memory the scripts' values may use, in bytes;
`0`, the default, means no cap. It can be changed between runs. A script that goes over it gets a `MemoryError`,
which it may catch. Some memory held outside the values counts too, while it's in use:

- the output of a command run with `run()`, which is stopped before its output is past the cap;
- a file read whole, such as by `fs.read()` or as an armored file by `crypto.decrypt_file()`, and an http
  response;
- the templates `template` keeps parsed;
- scrypt's table for a `crypto` passphrase: 256 MiB to encrypt, and up to 4 GiB to decrypt, as the file asks.

The state stays usable, and once the script's globals let go of what filled it, the next run has room again:

```c
#include <stdio.h>
#include "sabf.h"

int main(void) {
    SabfState *S = sabf_new();
    if (!S) return 1;
    sabf_set_memory_limit(S, 1024 * 1024);
    if (sabf_run(S, "log = \"x\" * 1000\nwhile true:\n    log = log + log\n") == SABF_ERROR)
        printf("%s\n", sabf_error(S));
    if (sabf_run(S, "print(len(log))\nlog = nil\n") == SABF_ERROR)
        printf("%s\n", sabf_error(S));
    sabf_free(S);
    return 0;
}
```

```output
MemoryError: Out of memory: script exceeded the 1048576 byte limit on line 3
512000
```

A run that leaves the memory full to its last bytes doesn't stop the next one from starting: the values the
interpreter makes before the script's first line runs, such as `__name__` and `__file__`, and the `sys.args` list
`sabf_set_args` makes are never refused. So a run such as `big = nil`, which needs no memory of its own, can always
let go of what fills it. The interpreter's own memory, such as the parsed code of every script the state has run,
isn't counted.

A run has no time limit; a script can use `timeout=` on the commands it runs.

## Running scripts

### sabf_run

`int sabf_run(SabfState *S, const char *source)` parses the script `source` and runs it, and returns one of:

| Value | When |
|---|---|
| `SABF_OK` | the script ran to its end |
| `SABF_ERROR` | an error the script didn't catch, or a syntax error: see [`sabf_error()`](#sabf_error) |
| `SABF_EXIT` | the script called `sys.exit()`: see [`sabf_exit_code()`](#sabf_exit_code) |

Nothing is printed: the program decides what to do with the error. A syntax or scoping error stops the script
before any of it runs. `source` has no file of its own, so `__file__` is `nil`, an
error names only its line, and `import` looks in `SABF_PATH` and the [path](#sabf_set_path) only.

The state keeps its globals from one run to the next, and its functions, so a script can use what an earlier one
defined. A failed run keeps whatever it did before the error. The parsed code of every script stays in memory
until [`sabf_free()`](#sabf_free); to run many unrelated scripts, give each a state of its own, which also keeps
one from seeing another's globals.

```c
#include <stdio.h>
#include "sabf.h"

int main(void) {
    SabfState *S = sabf_new();
    if (!S) return 1;
    sabf_run(S, "seen = []\ndef note(host):\n    seen.append(host)\n");
    sabf_run(S, "note(\"web1\")\nnote(\"web2\")\n");
    if (sabf_run(S, "note(\"db1\")\nprint(seen[5])\n") == SABF_ERROR)
        printf("%s\n", sabf_error(S));
    sabf_run(S, "print(seen)\n");
    sabf_free(S);
    return 0;
}
```

```output
IndexError: List index out of range: 5 (size: 3) on line 2
["web1", "web2", "db1"]
```

### sabf_run_file

`int sabf_run_file(SabfState *S, const char *path)` reads the file `path` and runs it, as `sabf path` would. It
returns as [`sabf_run()`](#sabf_run) does, or `SABF_ERROR` if the file can't be read, with an error such as
`FileNotFoundError: Can't read deploy.sab: No such file or directory`. `__file__` is `path`, and an error in a
module the script imports names the module's file.

A state keeps the modules it has imported: a later run that imports one again gets the same module, without
running its code again.

### sabf_set_path

`int sabf_set_path(SabfState *S, const char *dirs)` sets the directories, separated by `:`, where `import` looks
for modules. They come after the importing file's own directory and after `SABF_PATH`; `NULL` clears them. It
returns `SABF_OK`, or `SABF_ERROR` if there isn't memory for them. See [Modules](language/modules.md) for how
`import` works.

<!-- file: lib/checks.sab -->
```sabf
print("loading checks")

def port_ok(port):
    return 0 < port < 65536
```

<!-- file: deploy.sab -->
```sabf
import checks

for port in [443, 70000]:
    print(port, checks.port_ok(port))
```

```c
#include <stdio.h>
#include "sabf.h"

int main(void) {
    SabfState *S = sabf_new();
    if (!S) return 1;
    sabf_set_path(S, "lib");
    sabf_run_file(S, "deploy.sab");
    sabf_run_file(S, "deploy.sab");
    if (sabf_run(S, "checks.port_ok(\"80\")") == SABF_ERROR)
        printf("%s\n", sabf_error(S));
    if (sabf_run_file(S, "missing.sab") == SABF_ERROR)
        printf("%s\n", sabf_error(S));
    sabf_free(S);
    return 0;
}
```

```output
loading checks
443 true
70000 false
443 true
70000 false
TypeError: Cannot order int and string on line 4 in lib/checks.sab
FileNotFoundError: Can't read missing.sab: No such file or directory
```

### sabf_set_args

`int sabf_set_args(SabfState *S, int argc, const char *const *argv)` sets [`sys.args`](api/sys.md#sysargs) to the
`argc` strings in `argv`. They are copied, so `argv` needn't outlive the call. It returns `SABF_OK`, or
`SABF_ERROR` if there isn't memory for them. Without it, `sys.args` is empty.

## Errors and sys.exit

### sabf_error

`const char *sabf_error(const SabfState *S)` is the text of the last error: its kind, message and line, as `sabf`
prints it, such as `KeyError: "port" on line 2`. After `SABF_EXIT` it is the message given to
`sys.exit("...")`, or empty, and after a run that ended without an error it is empty. After a call of
`sabf_allow()` or `sabf_set_audit()` that fails, it says why. The text belongs to the state and is valid until the
next call on it. A message that holds a NUL character ends there.

### sabf_error_kind

`const char *sabf_error_kind(const SabfState *S)` is the kind of the error that ended the last run, such as
`"KeyError"`, or `NULL` after a run that ended without one: one that succeeded, called `sys.exit()`, or caught
every error it had. See [Errors](language/errors.md) for the kinds.

### sabf_exit_code

`int sabf_exit_code(const SabfState *S)` is the exit code the script gave `sys.exit()`, after a run that returned
`SABF_EXIT`: `0` for `sys.exit()`, `1` for `sys.exit("message")`. `sys.exit()` never ends the program: it ends
the run, after the script's `finally` blocks, and the program decides what it means.

```c
#include <stdio.h>
#include "sabf.h"

static void report(SabfState *S, const char *source) {
    int status = sabf_run(S, source);
    const char *kind = sabf_error_kind(S);
    printf("%d %s [%s]", status, kind ? kind : "NULL", sabf_error(S));
    if (status == SABF_EXIT)
        printf(" exit %d", sabf_exit_code(S));
    printf("\n");
}

int main(void) {
    SabfState *S = sabf_new();
    if (!S) return 1;
    report(S, "config = {}\nprint(config[\"port\"])\n");
    report(S, "x = (1 +\n");
    report(S, "try:\n    int(\"eighty\")\nexcept ValueError:\n    pass\n");
    report(S, "sys.exit(3)\n");
    report(S, "sys.exit(\"nginx is not running\")\n");
    sabf_free(S);
    return 0;
}
```

```output
1 KeyError [KeyError: "port" on line 2]
1 SyntaxError [SyntaxError: '(' was never closed on line 1]
0 NULL []
2 NULL [] exit 3
2 NULL [nginx is not running] exit 1
```

## What a script may do

By default a script may do whatever the program's user may do, as with `sabf` and no options. These calls set what
it may do instead, as `sabf`'s [permission options](cli.md#permissions) do, with the same rules. Call them before
the run they should hold for. The program can widen them again between runs; a script never can.

### sabf_restrict

`int sabf_restrict(SabfState *S)` turns the default around, as [`--sandbox`](cli.md#--sandbox) does: from then on
the scripts may do only what [`sabf_allow()`](#sabf_allow) grants, anything else raises a `NotAllowedError`, and
`env` holds only the variables that are allowed. It returns `SABF_OK`, or `SABF_ERROR` on a kernel older
than Linux 5.6, which lacks the `openat2()` it needs. The seccomp filter that the `sabf` command adds isn't part of
it: a filter holds for the whole process and can't be taken off again, so that is the program's to decide.

### sabf_allow

`int sabf_allow(SabfState *S, int what, const char *item)` allows one item of one kind, or with `item` `NULL`
everything of that kind, as an [`--allow-*` option](cli.md#the---allow-options) does. It calls
[`sabf_restrict()`](#sabf_restrict) itself. Each call adds to what the earlier ones allowed.

| `what` | Option | `item` |
|---|---|---|
| `SABF_ALLOW_RUN` | `--allow-run` | a command, looked up in `PATH` now, or a path to a program |
| `SABF_ALLOW_READ` | `--allow-read` | a file, or a directory and everything below it |
| `SABF_ALLOW_WRITE` | `--allow-write` | as for `SABF_ALLOW_READ` |
| `SABF_ALLOW_ENV` | `--allow-env` | the name of an environment variable |
| `SABF_ALLOW_NET` | `--allow-net` | `host`, `host:port`, `[ipv6]:port`, or a unix socket's `/path` |
| `SABF_ALLOW_SYS` | `--allow-sys` | `net`, `systemd` or `journal` |
| `SABF_ALLOW_NETCFG` | `--allow-netcfg` | a network link's name |
| `SABF_ALLOW_FW` | `--allow-fw` | a table's name or `family:name`, `log:N` for an NFLOG group, or `conntrack` |
| `SABF_ALLOW_SYSTEMD` | `--allow-systemd` | a systemd unit; `nginx` is `nginx.service` |

It returns `SABF_OK`, or `SABF_ERROR` with the reason in [`sabf_error()`](#sabf_error): a command that isn't
found, a path that can't be resolved (one that doesn't exist yet is fine), an item that isn't of the kind's form,
a write path that covers the [audit log](#sabf_set_audit), or a `what` that isn't one of these. Paths and commands
are resolved when it is called, relative to the current directory.

```c
#include <stdio.h>
#include "sabf.h"

int main(void) {
    SabfState *S = sabf_new();
    if (!S) return 1;
    if (sabf_allow(S, SABF_ALLOW_RUN, "no-such-tool") == SABF_ERROR)
        printf("%s\n", sabf_error(S));
    sabf_allow(S, SABF_ALLOW_READ, ".");
    sabf_allow(S, SABF_ALLOW_WRITE, ".");
    sabf_allow(S, SABF_ALLOW_RUN, "echo");
    int status = sabf_run(S,
        "fs.write(\"report.txt\", \"ok\\n\")\n"
        "print(run(\"echo\", fs.read(\"report.txt\").strip()).out.strip())\n"
        "print(len(env))\n"
        "run(\"rm\", \"report.txt\")\n");
    if (status == SABF_ERROR)
        printf("%s\n", sabf_error(S));
    sabf_free(S);
    return 0;
}
```

```output
--allow-run: command not found: no-such-tool
ok
0
NotAllowedError: Not allowed to run "rm" (see --allow-run) on line 4
```

### sabf_set_dry_run

`void sabf_set_dry_run(SabfState *S, int on)` turns a dry run on (`on` not 0) or off, as
[`--dry-run`](cli.md#--dry-run) does: commands and changes are recorded instead of made, and `sys.dry_run` is
`true`. The records go to the [audit log](#sabf_set_audit), or to `stderr` if there is none.

### sabf_set_audit

`int sabf_set_audit(SabfState *S, const char *path, const char *script)` appends a JSON line for each command and
change to the file `path`, or to `stderr` for `"-"`, as [`--audit`](cli.md#--audit) does; `NULL` turns it off.
Each line names `script` as the script; with `NULL` the lines have no `script`. It returns `SABF_OK`, or
`SABF_ERROR` if the file can't be opened, or if it is inside the paths that [`sabf_allow()`](#sabf_allow) let the
scripts write to.

```c
#include <stdio.h>
#include "sabf.h"

int main(void) {
    SabfState *S = sabf_new();
    if (!S) return 1;
    sabf_set_audit(S, "-", "nightly");
    sabf_run(S, "fs.write(\"app.conf\", \"port = 8080\\n\")\n");
    sabf_set_dry_run(S, 1);
    sabf_run(S, "run(\"systemctl\", \"reload\", \"nginx\")\nprint(sys.dry_run)\n");
    sabf_free(S);
    return 0;
}
```

```output
true
[stderr]
{"time":"T","pid":0,"uid":0,"script":"nightly","line":1,"action":"fs.write","args":["app.conf"],"seq":1}
{"time":"T","pid":0,"seq":1,"ms":0}
{"time":"T","pid":0,"uid":0,"script":"nightly","line":1,"action":"run","args":["systemctl","reload","nginx"],"dry_run":true,"ms":0}
```

(The times, pids, uids and durations of these lines are masked on this page.)

## Threads, stack and signals

States share nothing, so a program may run scripts in several threads at once, each with a state of its own. One
state must not be used by two threads at the same time.

The interpreter recurses on the C stack. At the deepest it allows (1000 nested calls), an optimized build needs
under 512 KB of stack, and one built without optimization up to 2 MB. The main thread usually has 8 MB, but other
threads may have far less (musl gives them 128 KB), so give a thread that runs scripts a stack of its own:

```c
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include "sabf.h"

static void *check(void *source) {
    SabfState *S = sabf_new();
    long code = -1;
    if (S && sabf_run(S, source) == SABF_EXIT)
        code = sabf_exit_code(S);
    sabf_free(S);
    return (void *)code;
}

int main(void) {
    const char *scripts[] = {
        "def depth(n):\n    return 0 if n == 0 else 1 + depth(n - 1)\nsys.exit(depth(900) // 100)\n",
        "sys.exit(len([n for n in range(100) if n % 7 == 0]))\n",
    };
    pthread_t threads[2];
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 2 * 1024 * 1024);
    for (int i = 0; i < 2; i++)
        pthread_create(&threads[i], &attr, check, (void *)scripts[i]);
    for (int i = 0; i < 2; i++) {
        void *code;
        pthread_join(threads[i], &code);
        printf("script %d: exit %ld\n", i, (long)code);
    }
    pthread_attr_destroy(&attr);
    return 0;
}
```

```output
script 0: exit 9
script 1: exit 15
```

A few things a script does are the whole process's, not its thread's:

- The umask and the current directory: scripts read them, and nothing changes them.
- [`serve.auth()` and `serve.spoe()`](api/serve.md) block `SIGTERM` and `SIGINT` in their thread and read them
  from a signalfd, which sees a signal sent to the process only if every other thread blocks it too. Under systemd
  socket activation they remove `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` from the process's environment.
- [`signals()`](api/events.md#signals) blocks its signals in its thread and reads them from a signalfd, which
  sees a signal sent to the process only if every other thread blocks it too. One that was ignored is set to its
  default action while the stream is open, for the whole process: a thread that doesn't block it would then die
  of it.
- A change made with `confirm=` ([`fw.apply()`](api/fw.md#fwapply), the [network changes](api/netcfg.md)) starts a
  watcher process, a `fork()` of the program, and there is one change waiting for confirmation per kind and
  network namespace on the host, whichever process or thread made it.

While a command runs, `run()` takes `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` if they would kill the program
(their default action, and not blocked), so that it can stop the command before the program dies of the signal,
as it would have. A program that handles or blocks those signals itself keeps them. `SIGPIPE` is blocked only in
the thread that writes to a command, while it writes. The command itself starts with the program's signal
handlers reset to their defaults.
