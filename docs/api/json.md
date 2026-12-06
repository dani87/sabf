# json

The `json` namespace turns JSON text into SABF values and back. JSON objects become dicts, arrays become lists,
`null` becomes `nil`, and numbers become ints or floats, as they're written.

The parser is strict ([RFC 8259](https://www.rfc-editor.org/rfc/rfc8259)): no comments, no trailing commas, no
`NaN` or `Infinity`, and no key twice in one object. Python's `json` accepts the last three. A config file with a
mistake in it stops the script with the line and column of the mistake, instead of being read wrong.

Signatures are written as in [Built-in functions](builtins.md): `name=value` can also be given by name.

### json.parse

`json.parse(text)`

The value that JSON text (a string, or UTF-8 bytes) holds. A mistake is a ValueError that gives the line and column
in the JSON text. An integer past 64 bits is an OverflowError.

```sabf
status = json.parse('{"host": "web1", "ports": [80, 443], "tls": true, "owner": null}')
print(status["ports"][1], status["tls"], status["owner"])
print(json.parse(run("echo", '[1, 2.5, "x"]').out))
json.parse('{"workers": 4,}')
```

```output
443 true nil
[1, 2.5, "x"]
[stderr]
ValueError: json.parse: expected a key (no trailing commas in JSON), got '}' (JSON line 1, column 15) on line 4
[exit 1]
```

### json.text

`json.text(value, indent=nil, sort_keys=false)`

The value as JSON text. Without `indent` it's on one line, with Python's spacing. With `indent=2`, each item is on a
line of its own, indented by that many spaces per level. `sort_keys=true` writes each dict's keys in sorted order.

Strings are written as UTF-8, not as `\u` escapes. Int dict keys become strings, as in Python. Bytes, functions and
other values JSON has no form for are a TypeError, and `nan` and `inf` are a ValueError.

```sabf
check = {"host": "web1", "ok": true, "load": [0.5, 0.25], "note": nil, "city": "Zürich"}
print(json.text(check))
print(json.text({"b": 1, "a": [1, 2]}, indent=2, sort_keys=true))
json.text({"data": b"\x00"})
```

```output
{"host": "web1", "ok": true, "load": [0.5, 0.25], "note": null, "city": "Zürich"}
{
  "a": [
    1,
    2
  ],
  "b": 1
}
[stderr]
TypeError: json.text() can't encode a value of type bytes on line 4
[exit 1]
```

### json.read

`json.read(path)`

Reads a JSON file and parses it. A mistake names the file, with the line and column in it.

<!-- file: app.json -->
```json
{
  "port": 8080
  "workers": 4
}
```

```sabf
fs.write("ok.json", '{"port": 8080}')
print(json.read("ok.json")["port"])
config = json.read("app.json")
```

```output
8080
[stderr]
ValueError: app.json: expected ',' or '}', got '"' (JSON line 3, column 3) on line 3
[exit 1]
```

### json.write

`json.write(path, value, indent=2, sort_keys=false)`

Writes a value to a file as JSON, indented by 2 spaces unless `indent` says otherwise, with a newline at the end.
The file is replaced atomically, as by [`fs.write()`](fs.md#fswrite), so a reader never sees half of it. For a file
on one line, write `fs.write(path, json.text(value))`.

```sabf
json.write("state.json", {"release": "2.1", "hosts": ["web1", "web2"]})
print(fs.read("state.json"), end="")
print(json.read("state.json")["hosts"])
```

```output
{
  "release": "2.1",
  "hosts": [
    "web1",
    "web2"
  ]
}
["web1", "web2"]
```
