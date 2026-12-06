# fs: files and directories

The `fs` namespace reads, writes, lists and changes files. Paths are strings, relative to the directory the script
was started in, unless they begin with `/`. A call that fails raises the error kind Python would, with the path in
the message: FileNotFoundError, FileExistsError, PermissionError, IsADirectoryError, NotADirectoryError, or OSError
for the rest.

Files are text unless a call says otherwise. Text is read as UTF-8, with bad bytes replaced by `�`. `read_bytes()`
and `binary=true` give bytes exactly as they are on disk.

Every call that changes something (`write`, `append`, `update`, `mkdir`, `copy`, `move`, `rm`, `symlink`, `chmod`,
`chown`, and `open` in mode `"a"`) is recorded and skipped under `--dry-run` (see
[`sys.dry_run`](sys.md#sysdry_run)). Under `--sandbox`, a path must be allowed with `--allow-read` or
`--allow-write`.

Signatures are written as in [Built-in functions](builtins.md): `[x]` can be left out but only goes by position, and
`name=value` can also be given by name.

## Reading

### fs.read

`fs.read(path)`

The whole file as a string.

```sabf
fs.write("motd", "Welcome to web1\n")
print(repr(fs.read("motd")))
fs.read("missing.conf")
```

```output
"Welcome to web1\n"
[stderr]
FileNotFoundError: missing.conf: No such file or directory on line 3
[exit 1]
```

### fs.read_bytes

`fs.read_bytes(path)`

The whole file as bytes, exactly as stored.

```sabf
fs.write("blob", b"\x89PNG\r\n")
data = fs.read_bytes("blob")
print(data, len(data), data.startswith(b"\x89PNG"))
```

```output
b"\x89PNG\r\n" 6 true
```

### fs.lines

`fs.lines(path)`

The file's lines as a list of strings, without their line endings. `\n` and `\r\n` both end a line, and a last line
without one counts too. For a big file, [`fs.open()`](#fsopen) reads one line at a time instead.

```sabf
fs.write("hosts.txt", "web1\r\nweb2\n\ndb1")
print(fs.lines("hosts.txt"))
hosts = [h for h in fs.lines("hosts.txt") if h]
print(hosts)
```

```output
["web1", "web2", "", "db1"]
["web1", "web2", "db1"]
```

### fs.open

`fs.open(path, mode="r", binary=false)`

Opens a file and returns a file value, for reading a big file line by line, or adding to one bit by bit. Mode `"r"`
reads, and mode `"a"` adds to the end, creating the file if needed. There's no mode `"w"`: to replace a file, use
[`fs.write()`](#fswrite). With `binary=true`, reads give bytes and writes take bytes.

A `for` loop over a file gives its lines, as [`fs.lines()`](#fslines) would, and `list(f)` gives all of them. A file
has the attributes `f.path`, `f.mode`, `f.binary` and `f.closed`, and the methods below. It closes itself when it
reaches the end, and when the script no longer holds it, but `f.close()` closes it at once.

```sabf
fs.write("access.log", "GET /\nPOST /login\nGET /health\n")
f = fs.open("access.log")
print(f.readline())
for line in f:
    if line.startswith("GET"):
        print("get:", line)
print(f.closed)
```

```output
GET /
get: GET /health
true
```

### file.readline

`f.readline()`

The next line, without its line ending, or `nil` at the end of the file.

```sabf
fs.write("queue", "job1\njob2\n")
f = fs.open("queue")
print(f.readline(), f.readline(), f.readline())
```

```output
job1 job2 nil
```

### file.read

`f.read([n])`

The rest of the file, or at most `n` characters (`n` bytes with `binary=true`). At the end it returns `""` (or
`b""`). Reading a file that was closed with `close()` is a ValueError.

```sabf
fs.write("data.bin", b"\x01\x02\x03\x04")
f = fs.open("data.bin", binary=true)
print(f.read(2), f.read(), f.read())
```

```output
b"\x01\x02" b"\x03\x04" b""
```

### file.write

`f.write(data)`

Adds a string (bytes with `binary=true`) to the end of a file opened in mode `"a"`. Each write goes to the file at
once, so a log written this way is complete even if the script is killed.

```sabf
log = fs.open("deploy.log", "a")
log.write("started\n")
log.write("finished\n")
log.close()
print(fs.lines("deploy.log"))
```

```output
["started", "finished"]
```

### file.close

`f.close()`

Closes the file. Closing it again does nothing.

```sabf
fs.write("f", "x\n")
f = fs.open("f")
f.close()
print(f.closed)
f.read()
```

```output
true
[stderr]
ValueError: f is closed on line 5
[exit 1]
```

### fs.follow

`fs.follow(path, from_start=false, timeout=nil)`

Follows a growing file, like `tail -F`: a `for` loop over it gives each new line as it's written, and waits for more
at the end. It starts at the end of the file, or at the start with `from_start=true`. When the file is rotated
(replaced by a new file with the same name) it goes on with the new file, and when the file is truncated it starts
again from the top. With `timeout`, the loop ends after that many seconds without a new line. Without it, the loop
only ends with `break`.

```sabf
fs.write("app.log", "booting\nready\n")
for line in fs.follow("app.log", from_start=true, timeout=200ms):
    print("seen:", line)
    if "error" in line:
        break
print("quiet for 200ms")
```

```output
seen: booting
seen: ready
quiet for 200ms
```

The value is a file, so `close()` and the attributes work as for [`fs.open()`](#fsopen).

## Writing

### fs.write

`fs.write(path, data, atomic=true, mode=nil)`

Replaces the file's contents with a string or bytes, creating the file if needed. Returns `nil`.

It writes atomically: the data goes to a new file next to the target, which is synced to disk and then renamed over
the target. A reader sees the old contents or the new, never half a file, and a crash or a full disk leaves the old
file as it was. The file keeps its permission bits (and, as root, its owner). A new file gets `0o666` minus the
umask, or `mode`. `mode` also changes an existing file's bits. A symlink is followed, and the file it points to is
replaced. `atomic=false` writes into the file in place, which keeps its inode, for the rare file that must not be
replaced.

```sabf
fs.write("app.conf", "port = 80\n")
fs.write("app.conf", "port = 8080\n")
fs.write("secret", "s3cr3t\n", mode=0o600)
print(repr(fs.read("app.conf")), oct(fs.stat("secret").mode))
fs.write("no/such/dir/file", "x")
```

```output
"port = 8080\n" 0o600
[stderr]
FileNotFoundError: no/such/dir/file: No such file or directory on line 5
[exit 1]
```

The directory must exist: [`fs.mkdir()`](#fsmkdir) creates it.

### fs.append

`fs.append(path, data)`

Adds a string or bytes to the end of the file, creating it if needed. To add many pieces, open the file once with
[`fs.open(path, "a")`](#fsopen).

```sabf
fs.append("audit.log", "first\n")
fs.append("audit.log", "second\n")
print(fs.lines("audit.log"))
```

```output
["first", "second"]
```

### fs.update

`fs.update(path, data, mode=nil, owner=nil, group=nil, validate=nil, backup=false)`

Makes a file hold `data`, with the given permission bits and owner, changing only what differs. Returns `true` if it
changed anything, and `false` if the file was already right. That makes a config script safe to run again and
again, and tells it when to reload a service:

```sabf
fs.write("nginx.conf", "worker_processes 2;\n")
if fs.update("nginx.conf", "worker_processes 4;\n"):
    print("changed, reloading")
if not fs.update("nginx.conf", "worker_processes 4;\n"):
    print("already up to date")
```

```output
changed, reloading
already up to date
```

A new file's contents are written atomically, as with [`fs.write()`](#fswrite). `owner` and `group` take a name or
a numeric id. The options:

| Option | Does |
|---|---|
| `mode=0o640` | the permission bits the file must have |
| `owner="www-data"`, `group="adm"` | the owner and group it must have |
| `validate=["nginx", "-t", "-c", "{}"]` | a command that checks the new file before it's used; `{}` is its path |
| `backup=true` | keeps the old file as `PATH.YYYYMMDDTHHMMSS.bak` before replacing it |

If the validation command fails, the file isn't touched and it's a CommandError:

```sabf
fs.write("app.conf", "port = 80\n")
fs.update("app.conf", "prot = 80\n", validate=["grep", "-q", "^port", "{}"])
```

```output
[stderr]
CommandError: fs.update(): the new app.conf didn't pass validation: "grep -q '^port' {}" failed with exit code 1 on line 2
[exit 1]
```

Under `--dry-run`, `fs.update()` changes nothing but prints a diff of what it would change to stderr, and returns
`true` if there is a change:

<!-- flags: --dry-run -->
```sabf
print(fs.update("/etc/hostname-example", "web1\n"))
```

```output
true
[stderr]
{"time":"T","pid":0,"uid":0,"script":"example.sab","line":1,"action":"fs.update","args":["/etc/hostname-example","new"],"dry_run":true,"ms":0}
--- /dev/null
+++ /etc/hostname-example (new)
@@ -0,0 +1 @@
+web1
```

### fs.diff

`fs.diff(a, b, from_name="a", to_name="b")`

A unified diff between two strings, as `diff -u` prints it, or `""` if they're the same. It compares texts, not
files: read the files first.

```sabf
old = "listen 80;\nroot /srv;\n"
new = "listen 443 ssl;\nroot /srv;\n"
print(fs.diff(old, new, from_name="site.conf", to_name="site.conf (new)"), end="")
print(repr(fs.diff(old, old)))
```

```output
--- site.conf
+++ site.conf (new)
@@ -1,2 +1,2 @@
-listen 80;
+listen 443 ssl;
 root /srv;
""
```

## Checking and listing

### fs.exists

`fs.exists(path)`

`true` if something is at the path: a file, a directory or anything else. A symlink counts if what it points to
exists.

```sabf
fs.write("present", "")
print(fs.exists("present"), fs.exists("absent"), fs.exists("/"))
```

```output
true false true
```

### fs.isfile

`fs.isfile(path)`

`true` if the path is a regular file, or a symlink to one.

```sabf
print(fs.isfile("/etc/passwd"), fs.isfile("/etc"), fs.isfile("/nonexistent"))
```

```output
true false false
```

### fs.isdir

`fs.isdir(path)`

`true` if the path is a directory, or a symlink to one.

```sabf
print(fs.isdir("/etc"), fs.isdir("/etc/passwd"))
```

```output
true false
```

### fs.listdir

`fs.listdir(path)`

The names in a directory, sorted, including hidden ones, but without `.` and `..`. The names are just names: join
them to the directory with [`fs.join()`](#fsjoin) to get paths.

```sabf
fs.mkdir("conf.d")
for name in ["b.conf", "a.conf", ".hidden"]:
    fs.write(fs.join("conf.d", name), "")
print(fs.listdir("conf.d"))
```

```output
[".hidden", "a.conf", "b.conf"]
```

### fs.glob

`fs.glob(pattern)`

The paths that match a shell pattern, sorted, or `[]` if none do. `*` matches any characters within one name, `?`
one character, `[abc]` and `[a-z]` one of a set, `[!abc]` one not in it, and `\` makes the next character plain.
As in the shell, `*` and `?` don't match a leading `.`. `**` is the same as `*`: it doesn't match into
subdirectories.

```sabf
fs.mkdir("logs/old")
for name in ["app.log", "app.log.1", "web.log", ".hidden.log", "old/app.log"]:
    fs.write(fs.join("logs", name), "")
print(fs.glob("logs/*.log"))
print(fs.glob("logs/app.log*"), fs.glob("logs/*/*.log"), fs.glob("logs/*.gz"))
```

```output
["logs/app.log", "logs/web.log"]
["logs/app.log", "logs/app.log.1"] ["logs/old/app.log"] []
```

### fs.stat

`fs.stat(path)`

Facts about a file, following symlinks:

| Attribute | Holds |
|---|---|
| `st.size` | the size in bytes |
| `st.mode` | the permission bits, an int: `oct(st.mode)` shows `0o644` |
| `st.mtime` | when the contents last changed, a [Time](time.md#time-values) in the local zone |
| `st.uid`, `st.gid` | the numeric owner and group |
| `st.isfile`, `st.isdir` | what it is |
| `st.islink` | `true` if the path itself is a symlink |

```sabf
fs.write("report.csv", "a,b\n1,2\n")
fs.chmod("report.csv", 0o640)
st = fs.stat("report.csv")
print(st.size, oct(st.mode), st.isfile, st.isdir, st.islink, type(st.mtime))
```

```output
8 0o640 true false false time
```

## Changing

### fs.mkdir

`fs.mkdir(path, mode=0o777)`

Creates a directory and any missing parents, like `mkdir -p`. A directory that's already there is fine. `mode` is
reduced by the umask, as with `mkdir`.

```sabf
fs.mkdir("backup/2026/12")
fs.mkdir("backup/2026/12")
fs.mkdir("private", mode=0o700)
print(fs.isdir("backup/2026/12"), oct(fs.stat("private").mode))
```

```output
true 0o700
```

### fs.copy

`fs.copy(src, dst, recursive=false)`

Copies a file, keeping its permission bits. If `dst` is an existing directory, the copy goes inside it, as with
`cp`. A directory needs `recursive=true`, and then the whole tree is copied.

```sabf
fs.mkdir("site/css")
fs.write("site/index.html", "<h1>hi</h1>\n")
fs.write("site/css/main.css", "")
fs.copy("site/index.html", "index.bak")
fs.copy("site", "site-backup", recursive=true)
print(fs.read("index.bak"), end="")
print(fs.listdir("site-backup"), fs.listdir("site-backup/css"))
fs.copy("site", "site2")
```

```output
<h1>hi</h1>
["css", "index.html"] ["main.css"]
[stderr]
IsADirectoryError: site is a directory; use recursive=true to copy it on line 8
[exit 1]
```

### fs.move

`fs.move(src, dst)`

Moves or renames a file or directory. If `dst` is an existing directory, `src` goes inside it, as with `mv`. Across
filesystems it copies and then removes the original.

```sabf
fs.write("report.tmp", "done\n")
fs.move("report.tmp", "report.txt")
fs.mkdir("archive")
fs.move("report.txt", "archive")
print(fs.exists("report.tmp"), fs.listdir("archive"))
```

```output
false ["report.txt"]
```

### fs.rm

`fs.rm(path, recursive=false, missing_ok=false)`

Removes a file, or a directory with everything in it when `recursive=true`. A path that isn't there is a
FileNotFoundError unless `missing_ok=true`. It never follows a symlink: it removes the link, not what it points to.
It refuses to remove `/`, `.` and `..`.

```sabf
fs.mkdir("build/obj")
fs.write("build/obj/main.o", "")
fs.write("stale.pid", "123\n")
fs.rm("stale.pid")
fs.rm("stale.pid", missing_ok=true)
fs.rm("build", recursive=true)
print(fs.exists("build"))
fs.mkdir("cache")
fs.rm("cache")
```

```output
false
[stderr]
IsADirectoryError: cache is a directory; use recursive=true to remove it on line 9
[exit 1]
```

### fs.symlink

`fs.symlink(target, link)`

Creates a symlink at `link` that points to `target`, like `ln -s target link`. `target` is stored as written, so a
relative target is relative to the link's directory. A `link` that already exists is a FileExistsError.

```sabf
fs.mkdir("releases/v2")
fs.symlink("releases/v2", "current")
print(fs.readlink("current"), fs.isdir("current"), fs.stat("current").islink)
fs.symlink("releases/v2", "current")
```

```output
releases/v2 true true
[stderr]
FileExistsError: current: File exists on line 4
[exit 1]
```

### fs.readlink

`fs.readlink(path)`

The target a symlink points to, as it was written. A path that isn't a symlink is an OSError.

```sabf
fs.symlink("/etc/os-release", "osr")
print(fs.readlink("osr"))
```

```output
/etc/os-release
```

### fs.chmod

`fs.chmod(path, mode)`

Sets the permission bits. `mode` is an int, usually written in octal: `0o644`, `0o755`. A string such as `"644"` is
a TypeError, so a mode can't be misread as decimal.

```sabf
fs.write("deploy.sh", "#!/bin/sh\n")
fs.chmod("deploy.sh", 0o755)
print(oct(fs.stat("deploy.sh").mode))
fs.chmod("deploy.sh", "755")
```

```output
0o755
[stderr]
TypeError: fs.chmod() mode must be an int, like 0o644 on line 4
[exit 1]
```

### fs.chown

`fs.chown(path, user=nil, group=nil)`

Sets the owner, the group, or both, each given as a name or a numeric id. `nil` leaves it as it is. Changing the
owner needs root. An unknown name is a ValueError.

```sabf
fs.write("app.conf", "")
fs.chown("app.conf", user="no-such-user")
```

```output
[stderr]
ValueError: Unknown user "no-such-user" on line 2
[exit 1]
```

## Paths

These work on the text of a path only. They don't look at the disk.

### fs.join

`fs.join(*parts)`

Joins parts with `/`. An absolute part starts the path over, as in Python's `os.path.join`.

```sabf
print(fs.join("/etc", "nginx", "sites-enabled"), fs.join("/srv", "/var/www"), fs.join("logs", "app.log"))
```

```output
/etc/nginx/sites-enabled /var/www logs/app.log
```

### fs.basename

`fs.basename(path)`

The last part of the path. A path ending in `/` has an empty last part, as in Python.

```sabf
print(fs.basename("/var/log/nginx/access.log"), repr(fs.basename("/var/log/")))
```

```output
access.log ""
```

### fs.dirname

`fs.dirname(path)`

Everything before the last part.

```sabf
print(fs.dirname("/var/log/nginx/access.log"), repr(fs.dirname("access.log")))
```

```output
/var/log/nginx ""
```

### fs.abspath

`fs.abspath(path)`

The path made absolute from the current directory, with `.` and `..` worked out. Symlinks aren't resolved.

```sabf
print(fs.abspath("/srv/app/../www/./index.html"))
print(fs.abspath("x") == fs.join(fs.abspath("."), "x"))
```

```output
/srv/www/index.html
true
```
