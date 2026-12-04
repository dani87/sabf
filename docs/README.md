# SABF documentation

SABF is a scripting language for system administrators: one static binary, Python-like syntax, commands without
shell quoting, and a standard library for files, processes, the network, firewalls, systemd and the journal.

```sabf
for name in ["web1", "web2", "db1"]:
    role = "database" if name.startswith("db") else "web"
    print(f"{name:<6} {role}")
```

```output
web1   web
web2   web
db1    database
```

The pages are being written one area at a time. The [README](../README.md) gives an overview of every feature, and
[SECURITY.md](../SECURITY.md) says what the sandbox promises.

## How the examples are checked

Every example in these pages runs in `make test` (`tools/doctest.py`), and its output must match the block that
follows it, so an example can't drift away from what SABF does. An example is a ` ```sabf ` block. The
` ```output ` block after it holds what the script prints, in the format of the tests' expected files:

- stdout;
- then `[stderr]` and what went to stderr, if anything did;
- then `[exit N]` if the exit code isn't 0.

An example with no output block must print nothing. In an output block, `...` stands for any text within a line,
and a line holding only `...` stands for any number of lines. That covers times, pids and sizes that differ from
run to run.

Each example runs on its own in a new empty directory, so it can write files there. It uses `TZ=Europe/Berlin` and
the time zone files in `test/zoneinfo`. An HTML comment just before the example gives sabf options, or says what
the example needs, as the first lines of a test do:

````markdown
<!-- flags: --sandbox --allow-read=. -->
<!-- needs: full, root -->
```sabf
...
```
````

Needs are `full` (not in a `MODULES=core` build), `core`, `netns`, `root`, `systemd` and `python3`. An example
whose needs aren't met is skipped, the same way as a test.

`python3 -I tools/doctest.py --update` rewrites the output block of every failing example from what it prints now,
or adds a missing block. It leaves blocks that hold `...` alone. Review the diff afterwards.
