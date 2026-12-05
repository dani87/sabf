# Strings and bytes

A **string** is Unicode text. It is always valid UTF-8: text that comes from outside (a file, a command's output)
and isn't valid UTF-8 has each bad byte replaced with U+FFFD (`�`). **Bytes** are raw bytes, for binary data and
for text whose encoding you handle yourself.

Neither can be changed in place. Every method that seems to change a string, such as `replace()` or `upper()`,
returns a new one.

## String literals

A string is written between `"` or `'`, which mean the same. Three quotes (`"""` or `'''`) let it run over several
lines:

```sabf
print("double", 'single', "it's", 'say "hi"')
motd = """Welcome to web1.
Maintenance on Sunday."""
print(motd)
```

```output
double single it's say "hi"
Welcome to web1.
Maintenance on Sunday.
```

Escapes start with a backslash:

| Escape | Means |
|---|---|
| `\n` `\t` `\r` `\0` | newline, tab, carriage return, NUL |
| `\\` `\'` `\"` | a backslash, a quote |
| `\xNN` | the character with that hex code, 00 to FF |
| `\uNNNN` `\UNNNNNNNN` | a Unicode character by code point |
| backslash at the end of a line | the line break is left out |

Any other backslash sequence is a syntax error. So a regex or Windows path written without `r` fails loudly,
instead of losing its backslashes:

```sabf
pattern = "\d+ errors"
```

```output
[stderr]
SyntaxError: Invalid escape '\d'; write '\\d' for a backslash, or use a raw string r"..." on line 1
[exit 1]
```

A **raw string**, `r"..."`, keeps every backslash as it is. Use it for regular expressions:

```sabf
print(r"\d+ errors", r"C:\new\dir")
```

```output
\d+ errors C:\new\dir
```

Two literals next to each other are not joined (`"a" "b"` is a syntax error). Use `+`.

## f-strings

An f-string, `f"..."`, puts the value of each `{expression}` into the text. After a `:` comes a format spec,
Python's own mini-language: `[[fill]align][sign][#][0][width][,][.precision][type]`.

```sabf
name = "web1"
load = 0.873
free = 1234567
print(f"{name}: load {load:.1%}, {free:,} KB free")
print(f"[{name:<8}] [{name:>8}] [{name:^8}]")
print(f"{255:x} {255:#x} {5:03d} {3.14159:.2f} {1e-5:e}")
print(f"{name!r} {load=} {{braces}}")
```

```output
web1: load 87.3%, 1,234,567 KB free
[web1    ] [    web1] [  web1  ]
ff 0xff 005 3.14 1.000000e-05
"web1" load=0.873 {braces}
```

- `{x!r}` uses `repr(x)`, so a string appears in quotes.
- `{x=}` shows the expression itself and then its value, which helps when debugging.
- `{{` and `}}` are literal braces.

A format spec is checked when the script is read, so a mistyped spec is a syntax error before anything runs.

## Characters, indexing and slicing

Indexing, slicing, `len()` and `for` work by character, not by byte:

```sabf
s = "héllo wörld"
print(len(s), s[1], s[-1], s[0:5], s[6:], s[::-1])
for ch in "añ":
    print(ch, ord(ch))
print(chr(9731), "wör" in s, s.find("w"))
```

```output
11 é d héllo wörld dlröw olléh
a 97
ñ 241
☃ true 6
```

An index past the end is an IndexError. A slice past the end is simply shorter, as in Python.

## String methods

Strings have Python's methods, with full Unicode rules for case:

```sabf
line = "  ERROR disk /dev/sda1 full  "
print(line.strip().lower())
print(line.split(), "a,b,,c".split(","))
print("-".join(["2026", "12", "04"]), "web1".upper(), "Straße".upper())
print("web1.example.com".startswith(["web", "db"]), "app.log".endswith(".log"))
print("a-b-c".replace("-", "+"), "x".center(5, "*"), "42".zfill(5), "abc" * 2)
```

```output
error disk /dev/sda1 full
["ERROR", "disk", "/dev/sda1", "full"] ["a", "b", "", "c"]
2026-12-04 WEB1 STRASSE
true true
a+b+c **x** 00042 abcabc
```

`startswith()` and `endswith()` take a list of choices, where Python takes a tuple.
[String and bytes methods](../api/strings.md) lists every method.

## Bytes

A bytes literal is `b"..."`, with ASCII characters and `\x` escapes. Indexing a bytes value gives an int, and
slicing gives bytes. `encode()` and `decode()` convert between strings and bytes. The encodings are `utf-8` (the
default), `ascii` and `latin-1`, and the error modes are `strict` (the default), `replace` and `ignore`.

```sabf
data = "héllo".encode()
print(data, len(data), data[0], data[1:3])
print(data.decode(), b"\xff".decode("latin-1"), b"\xff".decode(errors="replace"))
print(bytes([104, 105]), list(b"hi"), b"ab" + b"cd", data.hex())
```

```output
b"h\xc3\xa9llo" 6 104 b"\xc3\xa9"
héllo ÿ �
b"hi" [104, 105] b"abcd" 68c3a96c6c6f
```

Bytes always print with `b"..."`, also inside `print()`, so you can tell them from text. Commands and files give
strings by default. Ask for bytes with `binary=true` or `fs.read_bytes()`.
