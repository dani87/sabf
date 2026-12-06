# journal: systemd's log

The `journal` namespace reads systemd's journal and writes to it. [`journal.read()`](#journalread) returns the
entries that match, [`journal.follow()`](#journalfollow) gives them as they come, and
[`journal.send()`](#journalsend) logs a message with fields of its own. Each entry is a dict, so a script can
pick out what it needs without parsing text:

<!-- needs: full, systemd -->
```sabf
journal.send("backup of /srv done", fields={"BACKUP_BYTES": 52428800, "BACKUP_TARGET": "/srv"})
wait_for(lambda: journal.read(match={"BACKUP_TARGET": "/srv"}), timeout=5s, interval=0.1s, what="the entry")
for e in journal.read(match={"BACKUP_TARGET": "/srv"}):
    print(e["message"], e["priority"], e["ident"], int(e["fields"]["BACKUP_BYTES"]) // 1MiB)
```

```output
backup of /srv done 6 example.sab 50
```

journald stores an entry a moment after it gets it, hence the [`wait_for()`](run.md#wait_for) here.

**What they need.** Reading runs `journalctl --output=json`, so it needs `journalctl` on the machine; without it, it
is an OSError. A user who may not read the journal (outside the `systemd-journal` or `adm` group) gets a
PermissionError; any other failure of journalctl is a CommandError with its message. `journal.send()` writes to
journald's socket directly and needs no program. These functions aren't in a core build (`make MODULES=core`): there
they raise an ImportError. Under `--sandbox`, each of them needs `--allow-sys=journal`. None of them is recorded by
`--audit`, and all of them run under `--dry-run`: a dry run still reads the journal, and still logs to it.

Signatures are written as in [Built-in functions](builtins.md). Every argument of `journal.read()` and
`journal.follow()` can be given by position too, but by name reads better.

## Reading

### journal.read

`journal.read(unit=nil, since=nil, until=nil, priority=nil, grep=nil, lines=nil, boot=nil, user=false, match=nil)`

Returns the entries that match every argument given, oldest first, as a list of dicts:

| Key | Holds |
|---|---|
| `time` | when the entry was logged, as a [Time](time.md) |
| `message` | the message |
| `priority` | its level as an int, 0 (`emerg`) to 7 (`debug`), or `nil` |
| `unit` | the systemd unit that logged it, such as `"nginx.service"`, or `nil` |
| `ident` | the program's name (`SYSLOG_IDENTIFIER`, else the command's name), or `nil` |
| `pid` | the process that logged it, or `nil` |
| `host` | the host name |
| `boot` | the boot's id, 32 hex digits |
| `fields` | every field by its journal name: a string, `bytes` for a binary value, a list for a repeated field |

| Argument | Picks |
|---|---|
| `unit` | the entries of a unit, or of several in a list; names may have `*` and `?` as in the shell |
| `since`, `until` | entries from or up to a [Time](time.md), seconds ago (`since=1h`), or a journalctl text |
| `priority` | entries of that level or more urgent: a name (`"warning"`) or 0 to 7 |
| `grep` | entries whose message matches a [regular expression](re.md) |
| `lines` | only the last that many of the entries that match |
| `boot` | `true` for the current boot, 0 for it, -1 for the one before and so on, or a boot id |
| `user` | `true` for the user's own units, as `journalctl --user-unit` |
| `match` | entries whose fields have the values given, as `{"FIELD": value}`; a list of values matches any of them |

The levels, from the most urgent, are `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info` and `debug`.
A journalctl text for `since` and `until` is one such as `"yesterday"`, `"today"` or `"2026-12-01 08:00:00"`.
Without arguments, `journal.read()` returns the whole journal, which may be large: give it `lines=`, `since=`
or `unit=`.

<!-- needs: full, systemd -->
```sabf
fs.write("/etc/systemd/system/demo-job.service",
         "[Service]\nType=oneshot\nExecStart=/bin/sh -c 'echo step 1; echo step 2; echo disk almost full >&2'\n")
systemd.daemon_reload()
systemd.start("demo-job")
wait_for(lambda: len(journal.read(unit="demo-job", grep="^step|disk")) == 3, timeout=5s, interval=0.1s)
for e in journal.read(unit="demo-job", grep="^step|disk"):
    print(e["unit"], e["ident"], repr(e["message"]))
print([e["message"] for e in journal.read(unit="demo-job", grep="^step", lines=1, since=1m)])
journal.read(unit="demo-job", priority="loud")
```

```output
demo-job.service sh "step 1"
demo-job.service sh "step 2"
demo-job.service sh "disk almost full"
["step 2"]
[stderr]
ValueError: journal.read(): "loud" isn't a level (emerg alert crit err warning notice info debug) on line 9
[exit 1]
```

### journal.follow

`journal.follow(unit=nil, since=nil, priority=nil, grep=nil, lines=nil, boot=nil, user=false, match=nil, timeout=nil)`

Returns a stream of the entries that match, as they are logged, in the form of [`journal.read()`](#journalread).
It takes the same arguments apart from `until`. It starts with the entries already there that `since=` or
`lines=` ask for, and without them with the entries logged from the call on. A `for` loop over it waits for each
next entry. The stream ends when no entry has come for `timeout` seconds, or never without it; `break` ends the
loop, and [`s.close()`](fw.md#streamclose) ends the stream and journalctl.

<!-- needs: full, systemd -->
```sabf
s = journal.follow(match={"DEMO": "follow"}, timeout=2s)
journal.send("disk almost full", priority="warning", fields={"DEMO": "follow"})
journal.send("done", fields={"DEMO": "follow"})
for e in s:
    print(e["priority"], e["message"])
print(s.closed)
```

```output
4 disk almost full
6 done
true
```

## Writing

### journal.send

`journal.send(message, priority="info", fields=nil)`

Logs `message` to the journal, as `logger` does, and returns `nil`; the message may be given by name too
(`journal.send(message=text)`). `priority` is a level name or 0 to 7, and `fields` a dict of fields of your own.
Their names are capital letters, digits and `_`, not starting with a digit, and their values strings, numbers,
`bytes`, or lists of these for a field that repeats. The entry's `SYSLOG_IDENTIFIER` is the script's file name. A
message or value may hold newlines, and may be of any size.

<!-- needs: full, systemd -->
```sabf
journal.send("certificate for example.org expires in 9 days", priority="warning",
             fields={"CERT_HOST": "example.org", "CERT_DAYS": 9})
wait_for(lambda: journal.read(match={"CERT_HOST": "example.org"}), timeout=5s, interval=0.1s)
e = journal.read(match={"CERT_HOST": "example.org"})[0]
print(e["priority"], e["fields"]["CERT_DAYS"], e["fields"]["PRIORITY"])
journal.send("x", priority="loud")
```

```output
4 9 4
[stderr]
ValueError: journal.send(): "loud" isn't a level (emerg alert crit err warning notice info debug) on line 6
[exit 1]
```
