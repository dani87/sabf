# re: regular expressions

The `re` namespace searches text with regular expressions. It follows Python's `re` module: the same pattern syntax,
the same functions, flags and match methods, and the same results. Write patterns as raw strings, `r"\d+"`, so that
backslashes reach the pattern as they're written.

```sabf
line = "2026-12-06 10:15:02 ERROR [db] connection refused"
m = re.search(r"(?P<level>[A-Z]+) \[(?P<service>\w+)\]", line)
if m:
    print(m.group("level"), m.group("service"))
print(re.findall(r"\d+", "web1 db12 cache3"))
```

```output
ERROR db
["1", "12", "3"]
```

## What's different from Python

**Linear time.** SABF's regex engine never backtracks without limit, so the time one search takes grows only with
the length of the text, whatever the text: it's the text's length times the size of the pattern, where a counted
repeat such as `[a-z]{1,30000}` counts as 30,000 copies. A pattern such as `(a+)+$` can't hang a script on a crafted
log line, as it can in Python. The calls that find every match (`findall()`, `finditer()`, `sub()`, `split()`) run
one search after another, each from the end of the last match, so their time can grow with the length of the text
times the number of matches: quadratic at worst, never exponential. That happens when a pattern matches almost
everywhere but has to look ahead to the end of the text first, as `x.*y|x` does on a long run of `x`s. If a text from
outside may meet such a pattern, or a pattern from outside, limit the text's length before finding every match in it.
In a [serve hook](serve.md#errors-and-time-limits), the time limit is checked during a search and between matches.

The price of linear time is that the few features that need backtracking aren't there:
backreferences (`\1`, `(?P=name)`), lookahead and lookbehind (`(?=...)`, `(?!...)`, `(?<=...)`, `(?<!...)`), atomic
groups, possessive quantifiers and conditionals. Using one is an error that says so.

**Patterns are checked early.** A pattern written as a string literal in the call, such as `re.search(r"(\d+", s)`,
is checked before the script starts, and a mistake in it is a SyntaxError, so nothing has run yet. A pattern made
while the script runs is checked when it's used, and a mistake is a ValueError:

```sabf
print("starting")
re.search(r"(?<=user=)\w+", "user=root")
```

```output
[stderr]
SyntaxError: re: lookbehind (?<=...) isn't supported (SABF regexes run in linear time) at position 0 in "(?<=user=)\w+" on line 2
[exit 1]
```

A capturing group often does the job of a lookbehind: `re.search(r"user=(\w+)", s).group(1)`.

**Lists instead of tuples and iterators.** `findall()` gives a list of lists when the pattern has several groups,
`finditer()` returns a list of matches, and `span()` is a list.

**Text and bytes.** A string pattern searches strings, and a bytes pattern (`rb"..."`) searches bytes. Mixing them
is a TypeError. In strings, `\d`, `\w`, `\s` and case-insensitive matching follow Unicode, as in Python. In bytes, and
with `re.A`, they're ASCII only.

Signatures are written as in [Built-in functions](builtins.md): `[x]` can be left out but only goes by position, and
`name=value` can also be given by name.

## Functions

### re.search

`re.search(pattern, text, flags=0)`

The first match anywhere in the text, or `nil`. A match is true in an `if`, and `nil` is false, so the usual form is
to keep the result and test it:

```sabf
m = re.search(r"(\d+)% used", "disk /var: 93% used")
if m:
    print(int(m.group(1)) > 90)
print(re.search(r"\d+% used", "disk /var: full"))
```

```output
true
nil
```

### re.match

`re.match(pattern, text, flags=0)`

A match at the start of the text, or `nil`. The match doesn't have to reach the end: [`re.fullmatch()`](#refullmatch)
checks the whole text.

```sabf
print(re.match(r"\d+", "42 requests"), re.match(r"\d+", "requests: 42"))
```

```output
<match [0, 2] "42"> nil
```

### re.fullmatch

`re.fullmatch(pattern, text, flags=0)`

A match of the whole text, or `nil`: the check for "is this a valid ...".

```sabf
for name in ["web-01", "web_01", "-web"]:
    print(name, re.fullmatch(r"[a-z][a-z0-9-]*", name) != nil)
```

```output
web-01 true
web_01 false
-web false
```

### re.findall

`re.findall(pattern, text, flags=0)`

Every match, as a list. Without groups each item is the matched text, with one group it's that group's text, and with
several groups it's a list of their texts.

```sabf
log = "GET /a 200\nPOST /b 500\nGET /c 404"
print(re.findall(r"\d{3}$", log, re.M))
print(re.findall(r"^(\w+) (\S+)", log, re.M))
```

```output
["200", "500", "404"]
[["GET", "/a"], ["POST", "/b"], ["GET", "/c"]]
```

### re.finditer

`re.finditer(pattern, text, flags=0)`

Every match, as a list of match values, for when the positions or named groups are needed too. Python returns an
iterator here; SABF returns a list.

```sabf
for m in re.finditer(r"(?P<key>\w+)=(?P<value>\S+)", "user=root uid=0 shell=/bin/sh"):
    print(m.start(), m.groupdict())
```

```output
0 {"key": "user", "value": "root"}
10 {"key": "uid", "value": "0"}
16 {"key": "shell", "value": "/bin/sh"}
```

### re.sub

`re.sub(pattern, replacement, text, count=0, flags=0)`

The text with each match replaced, or only the first `count` of them. In the replacement, `\1` and `\g<1>` stand for
a group's text, `\g<name>` for a named group's, and `\g<0>` for the whole match. The replacement can also be a
function that gets the match and returns the text to put in its place.

```sabf
print(re.sub(r"\s+", " ", "too   many \t spaces"))
print(re.sub(r"(\w+)@([\w.]+)", r"\2: \1", "root@web1.example.com"))
print(re.sub(r"password=\S+", "password=***", "user=bob password=hunter2"))
print(re.sub(r"\d+", lambda m: str(int(m.group()) * 1024), "limit 4 KiB, 8 KiB"))
```

```output
too many spaces
web1.example.com: root
user=bob password=***
limit 4096 KiB, 8192 KiB
```

### re.subn

`re.subn(pattern, replacement, text, count=0, flags=0)`

Like [`re.sub()`](#resub), but returns a list of the new text and the number of replacements.

```sabf
text, n = re.subn(r"\bfoo\b", "bar", "foo food foo")
print(text, n)
```

```output
bar food bar 2
```

### re.split

`re.split(pattern, text, maxsplit=0, flags=0)`

The text split at each match. Groups in the pattern are kept in the list, between the parts. With `maxsplit`, it
splits at most that many times.

```sabf
print(re.split(r"[,;]\s*", "web1, web2;web3"))
print(re.split(r"(=)", "key=value"), re.split(r"\s+", "a b c d", maxsplit=2))
```

```output
["web1", "web2", "web3"]
["key", "=", "value"] ["a", "b", "c d"]
```

### re.escape

`re.escape(text)`

The text with a backslash before each character that has a meaning in a pattern, to search for it as it's written.

```sabf
version = "1.2.3"
print(re.escape(version))
print(re.search(re.escape(version), "nginx 1.2.3"), re.search(version, "nginx 1x2y3"))
```

```output
1\.2\.3
<match [6, 11] "1.2.3"> <match [6, 11] "1x2y3">
```

### re.compile

`re.compile(pattern, flags=0)`

A compiled pattern, with the same methods as the functions above, without the pattern argument. SABF keeps the last
32 patterns it compiled anyway, so `re.compile()` makes little difference to speed, but it gives a pattern a name,
and holds its flags. A pattern has the attributes `p.pattern` (its text), `p.flags`, `p.groups` (how many groups it
has) and `p.groupindex` (a dict of group names to numbers).

```sabf
setting = re.compile(r"^(\w+)\s*=\s*(.*)$", re.M)
print(setting.findall("port = 8080\nhost=web1\n# comment\n"))
print(setting.groups, setting.pattern)
```

```output
[["port", "8080"], ["host", "web1"]]
2 ^(\w+)\s*=\s*(.*)$
```

### Pattern.search, Pattern.match, Pattern.fullmatch, Pattern.findall, Pattern.finditer

- `p.search(text, pos=0, endpos=nil)`
- `p.match(text, pos=0, endpos=nil)`
- `p.fullmatch(text, pos=0, endpos=nil)`
- `p.findall(text, pos=0, endpos=nil)`
- `p.finditer(text, pos=0, endpos=nil)`

These work as the functions of the same name, with the pattern's own flags: `p.search(text)` is
`re.search(p.pattern, text, p.flags)`. With `pos` and `endpos`, only that part of the text is searched, as in
Python. `^` still matches only at the real start of the text, not at `pos`.

```sabf
digit = re.compile(r"\d")
print(digit.search("a1b2", 2), digit.findall("a1b2c3", 0, 4))
```

```output
<match [3, 4] "2"> ["1", "2"]
```

### Pattern.sub, Pattern.subn, Pattern.split

- `p.sub(replacement, text, count=0)`
- `p.subn(replacement, text, count=0)`
- `p.split(text, maxsplit=0)`

These work as [`re.sub()`](#resub), [`re.subn()`](#resubn) and [`re.split()`](#resplit), with the pattern's own
flags.

```sabf
spaces = re.compile(r"\s+")
print(spaces.sub(" ", "a   b"), spaces.subn("", "a b c"), spaces.split("a b  c", maxsplit=1))
```

```output
a b ["abc", 2] ["a", "b  c"]
```

## Matches

A match prints as its span and its text. `m.string` is the text that was searched, and `m.re` the pattern.

### Match.group

`m.group([group, ...])`

The text a group matched, by number or by name. `m.group()` and `m.group(0)` are the whole match. With several
arguments it returns a list. A group that didn't take part in the match is `nil`, and a group that doesn't exist is
an IndexError.

```sabf
m = re.search(r"(?P<user>\w+)@(?P<host>[\w.]+)(:(\d+))?", "ssh root@web1:2222")
print(m.group(), m.group(1), m.group("host"), m.group(4), m.group("user", "host"))
m = re.search(r"(\w+)@([\w.]+)(:(\d+))?", "ssh root@web1")
print(m.group(4))
```

```output
root@web1:2222 root web1 2222 ["root", "web1"]
nil
```

### Match.groups

`m.groups(default=nil)`

The texts of all groups, as a list. A group that didn't take part is `default`.

```sabf
m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", "version 3.14")
print(m.groups(), m.groups("0"))
```

```output
["3", "14", nil] ["3", "14", "0"]
```

### Match.groupdict

`m.groupdict(default=nil)`

A dict of the named groups' texts.

```sabf
m = re.match(r"(?P<method>\w+) (?P<path>\S+)", "GET /health HTTP/1.1")
print(m.groupdict())
```

```output
{"method": "GET", "path": "/health"}
```

### Match.start

`m.start([group])`

Where the match (or a group) starts in the text, counted in characters. A group that didn't take part gives -1.

```sabf
m = re.search(r"=(\w+)", "key=value")
print(m.start(), m.start(1))
```

```output
3 4
```

### Match.end

`m.end([group])`

Where the match (or a group) ends: the index just past its last character.

```sabf
m = re.search(r"\d+", "abc 123 def")
print(m.end(), "abc 123 def"[m.end():])
```

```output
7  def
```

### Match.span

`m.span([group])`

`[start, end]` of the match or a group, as a list.

```sabf
m = re.search(r"(é+)", "café")
print(m.span(), m.span(1))
```

```output
[3, 4] [3, 4]
```

### Match.expand

`m.expand(template)`

The template with `\1`, `\g<name>` and the like filled in from this match, as in a [`re.sub()`](#resub)
replacement.

```sabf
m = re.search(r"(?P<y>\d{4})-(?P<m>\d\d)-(?P<d>\d\d)", "date: 2026-12-06")
print(m.expand(r"\g<d>.\g<m>.\g<y>"))
```

```output
06.12.2026
```

## Flags

Flags change how a pattern matches. They're ints, combined with `|`: `re.I | re.M`. A flag can also be written in the
pattern itself, as in Python: `(?i)`, `(?m)`, `(?s)`, `(?x)`.

### re.I, re.IGNORECASE

`re.I`

Upper and lower case match each other.

```sabf
print(re.findall(r"error", "Error ERROR error", re.I))
```

```output
["Error", "ERROR", "error"]
```

### re.M, re.MULTILINE

`re.M`

`^` and `$` match at the start and end of each line, not only of the whole text.

```sabf
print(re.findall(r"^\w+", "web1 up\nweb2 down"), re.findall(r"^\w+", "web1 up\nweb2 down", re.M))
```

```output
["web1"] ["web1", "web2"]
```

### re.S, re.DOTALL

`re.S`

`.` matches a newline too.

```sabf
print(re.search(r"BEGIN.*END", "BEGIN\nkey\nEND"), re.search(r"BEGIN.*END", "BEGIN\nkey\nEND", re.S) != nil)
```

```output
nil true
```

### re.X, re.VERBOSE

`re.X`

Whitespace in the pattern is ignored, and `#` starts a comment, so a long pattern can be laid out over several lines.

```sabf
size = re.compile(r"""
    (\d+)         # the number
    \s*
    (KB|MB|GB)    # the unit
""", re.X | re.I)
print(size.search("disk: 512 mb").groups())
```

```output
["512", "mb"]
```

### re.A, re.ASCII

`re.A`

`\d`, `\w`, `\s` and `\b` match only ASCII characters, and case-insensitive matching only folds ASCII letters.

```sabf
print(re.findall(r"\w+", "café 42"), re.findall(r"\w+", "café 42", re.A))
```

```output
["café", "42"] ["caf", "42"]
```

### re.U, re.UNICODE

`re.U`

Unicode matching, the default for string patterns. It's there for code written for Python, and changes nothing.

```sabf
print(re.findall(r"\w+", "naïve", re.U))
```

```output
["naïve"]
```

### re.NOFLAG

`re.NOFLAG`

No flags: 0. Handy as a starting value when flags are added one by one.

```sabf
flags = re.NOFLAG
ignore_case = true
if ignore_case:
    flags = flags | re.I
print(re.search("warn", "WARNING", flags) != nil)
```

```output
true
```
