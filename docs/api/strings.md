# String and bytes methods

A method is called on a value: `"web1".upper()`. Strings and bytes never change, so every method returns a new
value and leaves the original as it was. Indexing, slicing, `in`, `+` and f-strings are in
[Strings](../language/strings.md).

Bytes have the same methods as strings, except `encode` (strings only), and `decode` and `hex` (bytes only). On bytes
they take bytes arguments and give bytes results. Mixing the two is a TypeError: `b"a,b".split(",")` needs `b","`.
Case and character classes (`upper`, `isalpha` and the like) follow Unicode for strings and ASCII for bytes.

Signatures are written as in [Built-in functions](builtins.md): `[x]` can be left out but only goes by position, and
`name=value` can also be given by name.

## Splitting and joining

### str.split, bytes.split

`s.split(sep=nil, maxsplit=-1)`

The parts of the string between each `sep`. Without `sep`, splits on runs of whitespace and drops empty parts, so
`" a  b ".split()` is `["a", "b"]`. With `maxsplit`, splits at most that many times, from the left. An empty `sep` is
a ValueError.

```sabf
print("a,b,,c".split(","), "  web1   web2 ".split(), "k=v=w".split("=", 1), "".split(","))
```

```output
["a", "b", "", "c"] ["web1", "web2"] ["k", "v=w"] [""]
```

### str.rsplit, bytes.rsplit

`s.rsplit(sep=nil, maxsplit=-1)`

Like [`split`](#strsplit-bytessplit), but `maxsplit` counts from the right.

```sabf
print("/var/log/nginx/access.log".rsplit("/", maxsplit=1))
```

```output
["/var/log/nginx", "access.log"]
```

### str.splitlines, bytes.splitlines

`s.splitlines(keepends=false)`

The lines of the text, without their line endings unless `keepends=true`. `\n`, `\r\n` and `\r` end a line, and for
strings also the other Unicode line breaks, as in Python. Unlike `split("\n")`, a final line ending doesn't make an
empty last line.

```sabf
text = "first\r\nsecond\nthird\n"
print(text.splitlines(), text.split("\n"), "a\nb\n".splitlines(keepends=true))
```

```output
["first", "second", "third"] ["first\r", "second", "third", ""] ["a\n", "b\n"]
```

### str.partition, bytes.partition

`s.partition(sep)`

A list of three: the part before the first `sep`, `sep` itself, and the part after it. If `sep` isn't there, the
list is the whole string and two empty strings. Python returns a tuple here; SABF returns a list.

```sabf
key, _, value = "timeout = 30s = default".partition(" = ")
print(key, "|", value)
print("no-separator".partition("="))
```

```output
timeout | 30s = default
["no-separator", "", ""]
```

### str.rpartition, bytes.rpartition

`s.rpartition(sep)`

Like [`partition`](#strpartition-bytespartition), but at the last `sep`. If `sep` isn't there, the whole string comes
last.

```sabf
print("archive.tar.gz".rpartition("."), "README".rpartition("."))
```

```output
["archive.tar", ".", "gz"] ["", "", "README"]
```

### str.join, bytes.join

`sep.join(iterable)`

The items, which must all be strings (bytes for bytes), with `sep` between them. To join other values, convert them
first: `", ".join([str(p) for p in ports])`.

```sabf
ports = [22, 80, 443]
print(", ".join(["web1", "web2"]), "-".join("abc"), ",".join([str(p) for p in ports]))
print(",".join(ports))
```

```output
web1, web2 a-b-c 22,80,443
[stderr]
TypeError: join() needs string items, but item 0 is an int on line 3
[exit 1]
```

## Trimming and replacing

### str.strip, bytes.strip

`s.strip([chars])`

The string without whitespace at either end, or without any of the characters in `chars`. `chars` is a set of
characters, not a prefix: `"www.example.com".strip("cmowz.")` is `"example"`.

```sabf
print("[" + "  ok \n".strip() + "]", "xxhixx".strip("x"), "www.example.com".strip("cmowz."))
```

```output
[ok] hi example
```

### str.lstrip, bytes.lstrip

`s.lstrip([chars])`

Like [`strip`](#strstrip-bytesstrip), at the start only.

```sabf
print("[" + "  indented".lstrip() + "]", "0042".lstrip("0"))
```

```output
[indented] 42
```

### str.rstrip, bytes.rstrip

`s.rstrip([chars])`

Like [`strip`](#strstrip-bytesstrip), at the end only. `line.rstrip("\n")` takes off a line ending.

```sabf
print(repr("line\n".rstrip("\n")), "1.500".rstrip("0"))
```

```output
"line" 1.5
```

### str.removeprefix, bytes.removeprefix

`s.removeprefix(prefix)`

The string without `prefix` at its start, or unchanged if it doesn't start with it. Unlike `lstrip`, it removes the
exact text, once.

```sabf
print("v1.2.0".removeprefix("v"), "1.2.0".removeprefix("v"), "eth0".removeprefix("e"))
```

```output
1.2.0 1.2.0 th0
```

### str.removesuffix, bytes.removesuffix

`s.removesuffix(suffix)`

The string without `suffix` at its end, or unchanged.

```sabf
print("app.log".removesuffix(".log"), "app.log.1".removesuffix(".log"))
```

```output
app app.log.1
```

### str.replace, bytes.replace

`s.replace(old, new[, count])`

The string with every `old` replaced by `new`, or only the first `count` of them.

```sabf
print("a-b-c".replace("-", "/"), "a-b-c".replace("-", "/", 1), "listen 80".replace("80", "8080"))
```

```output
a/b/c a/b-c listen 8080
```

## Searching

### str.startswith, bytes.startswith

`s.startswith(prefix[, start[, end]])`

`true` if the string starts with `prefix`. `prefix` can be a list of strings, and then any of them will do (Python
takes a tuple here). With `start` and `end`, only that slice of the string is checked.

```sabf
print("web1".startswith("web"), "db1".startswith(["web", "db"]), "web1".startswith("eb", 1))
```

```output
true true true
```

### str.endswith, bytes.endswith

`s.endswith(suffix[, start[, end]])`

`true` if the string ends with `suffix`, or with any of a list of them.

```sabf
logs = ["app.log", "app.log.1", "app.log.gz"]
print([f for f in logs if f.endswith([".log", ".1"])])
```

```output
["app.log", "app.log.1"]
```

### str.find, bytes.find

`s.find(sub[, start[, end]])`

The index of the first `sub`, or -1 if it isn't there. With `start` and `end`, it searches only that slice (negative
values count from the end), but the index is still counted from the start of the string. To test whether `sub` is
there at all, `sub in s` is clearer. On bytes, `sub` must be bytes; Python also takes an int there.

```sabf
line = "GET /index.html HTTP/1.1"
print(line.find(" "), line.find(" ", 4), line.find("POST"))
```

```output
3 15 -1
```

### str.rfind, bytes.rfind

`s.rfind(sub[, start[, end]])`

The index of the last `sub`, or -1.

```sabf
print("/var/log/app.log".rfind("/"), "abc".rfind("z"))
```

```output
8 -1
```

### str.index, bytes.index

`s.index(sub[, start[, end]])`

Like [`find`](#strfind-bytesfind), but a missing `sub` is a ValueError instead of -1.

```sabf
print("key=value".index("="))
print("no equals sign".index("="))
```

```output
3
[stderr]
ValueError: Substring not found on line 2
[exit 1]
```

### str.rindex, bytes.rindex

`s.rindex(sub[, start[, end]])`

Like [`rfind`](#strrfind-bytesrfind), but a missing `sub` is a ValueError.

```sabf
print("a.b.c".rindex("."))
```

```output
3
```

### str.count, bytes.count

`s.count(sub[, start[, end]])`

How many times `sub` occurs, without overlaps: `"aaaa".count("aa")` is 2.

```sabf
print("error warning error".count("error"), "aaaa".count("aa"), "abc".count(""))
```

```output
2 2 4
```

## Case and character classes

### str.upper, bytes.upper

`s.upper()`

The string in upper case. Strings use the full Unicode case mapping, so one character can become several
(`"ß"` becomes `"SS"`). Bytes change only ASCII letters.

```sabf
print("Straße".upper(), b"abc\xe9".upper())
```

```output
STRASSE b"ABC\xe9"
```

### str.lower, bytes.lower

`s.lower()`

The string in lower case, by the same rules. A Greek capital sigma at the end of a word becomes the final form `ς`.

```sabf
print("Hello World".lower(), "ΣΑΣ".lower())
```

```output
hello world σας
```

### str.isdigit, bytes.isdigit

`s.isdigit()`

`true` if the string isn't empty and every character is a digit: `0`-`9` and the digits of other scripts. It's no
check that `int()` will work: `"²"` is a digit to Unicode. For bytes, only `0`-`9`.

```sabf
print("8080".isdigit(), "80a".isdigit(), "".isdigit(), "-1".isdigit())
```

```output
true false false false
```

### str.isalpha, bytes.isalpha

`s.isalpha()`

`true` if the string isn't empty and every character is a letter.

```sabf
print("abc".isalpha(), "é".isalpha(), "a1".isalpha(), b"\xc3\xa9".isalpha())
```

```output
true true false false
```

### str.isalnum, bytes.isalnum

`s.isalnum()`

`true` if the string isn't empty and every character is a letter or a digit.

```sabf
print("web1".isalnum(), "web-1".isalnum())
```

```output
true false
```

### str.isspace, bytes.isspace

`s.isspace()`

`true` if the string isn't empty and every character is whitespace.

```sabf
print(" \t\n".isspace(), "".isspace(), " x ".isspace())
```

```output
true false false
```

### str.isupper, bytes.isupper

`s.isupper()`

`true` if the string has at least one cased letter and all of them are upper case. Digits and punctuation don't
count either way.

```sabf
print("HTTP2".isupper(), "Http".isupper(), "123".isupper())
```

```output
true false false
```

### str.islower, bytes.islower

`s.islower()`

`true` if the string has at least one cased letter and all of them are lower case.

```sabf
print("web1".islower(), "Web1".islower())
```

```output
true false
```

## Padding

### str.ljust, bytes.ljust

`s.ljust(width[, fillchar])`

The string padded on the right to `width` characters, with spaces or `fillchar` (exactly one character). A string
that's already as long is returned as it is. An f-string does the same with `f"{s:<10}"`.

```sabf
for name, state in [["web1", "up"], ["database", "down"]]:
    print(name.ljust(10, ".") + state)
```

```output
web1......up
database..down
```

### str.rjust, bytes.rjust

`s.rjust(width[, fillchar])`

The string padded on the left.

```sabf
print("[" + "42".rjust(6) + "]", "7".rjust(3, "0"))
```

```output
[    42] 007
```

### str.center, bytes.center

`s.center(width[, fillchar])`

The string padded on both sides. When the padding can't be split evenly, the side that gets the extra character
follows Python's rule:

```sabf
print("[" + "ok".center(6) + "]", "[" + "ok".center(7, "*") + "]", "[" + "odd".center(6, "-") + "]")
```

```output
[  ok  ] [***ok**] [-odd--]
```

### str.zfill, bytes.zfill

`s.zfill(width)`

The string padded with zeros on the left to `width`, after a leading `+` or `-`.

```sabf
print("42".zfill(5), "-42".zfill(5), "12345".zfill(3))
```

```output
00042 -0042 12345
```

## Encoding

### str.encode

`s.encode(encoding="utf-8", errors="strict")`

The string as bytes. `encoding` is `"utf-8"`, `"ascii"` or `"latin-1"` (Python's other spellings, like `"utf8"` and
`"iso-8859-1"`, work too). A character the encoding can't hold is a ValueError with `errors="strict"`, a `?` with
`"replace"`, and left out with `"ignore"`.

```sabf
print("é".encode(), "é".encode("latin-1"), "50€".encode("ascii", errors="replace"), "50€".encode("ascii", "ignore"))
print("50€".encode("ascii"))
```

```output
b"\xc3\xa9" b"\xe9" b"50?" b"50"
[stderr]
ValueError: 'ascii' codec can't encode character '€' at position 2 on line 2
[exit 1]
```

### bytes.decode

`b.decode(encoding="utf-8", errors="strict")`

The bytes as a string, with the same encodings. A byte sequence the encoding doesn't allow is a ValueError with
`errors="strict"`, the replacement character `�` with `"replace"`, and left out with `"ignore"`. Output of
commands and files read with `fs.read()` is already decoded, with `"replace"`.

```sabf
print(b"caf\xc3\xa9".decode(), b"caf\xe9".decode("latin-1"), b"caf\xe9".decode(errors="replace"))
print(b"caf\xe9".decode())
```

```output
café café caf�
[stderr]
ValueError: 'utf-8' codec can't decode byte 0xe9 at position 3 on line 2
[exit 1]
```

### bytes.hex

`b.hex(sep=nil, bytes_per_sep=1)`

The bytes as two hex digits each. With `sep` (one ASCII character), the digits are grouped by `bytes_per_sep`
bytes, counted from the right, or from the left if it's negative. `bytes.fromhex()` reads it back.

```sabf
mac = b"\x52\x54\x00\x12\x34\x56"
print(mac.hex(), mac.hex(":"), mac.hex(" ", 2))
```

```output
525400123456 52:54:00:12:34:56 5254 0012 3456
```

### bytes.base64

`b.base64(urlsafe=false, pad=true)`

The bytes as base64 text ([RFC 4648](https://www.rfc-editor.org/rfc/rfc4648)), a string. `urlsafe=true` uses `-`
and `_` instead of `+` and `/`, as URLs, file names and JWTs need; `pad=false` leaves out the `=` at the end.
[`bytes.frombase64()`](builtins.md#bytesfrombase64) reads it back. A string has no `base64()`: encode it first, which
says which encoding the bytes are in.

```sabf
print(b"\xfb\xff\xfe".base64(), b"\xfb\xff\xfe".base64(urlsafe=true), b"ab".base64(), b"ab".base64(pad=false))
auth = "Basic " + "admin:s3cret".encode().base64()
print(auth)
```

```output
+//+ -__- YWI= YWI
Basic YWRtaW46czNjcmV0
```
