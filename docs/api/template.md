# template: text from templates

The `template` namespace fills in templates, for config files, unit files and reports. The syntax is a small part of
Jinja's: `{{ expression }}` puts a value in the text, and `{% ... %}` tags make decisions and loops. The expressions
are SABF expressions.

```sabf
conf = template.render("""upstream app {
{% for host in hosts %}
    server {{ host }}:{{ port }};
{% endfor %}
}
""", {"hosts": ["web1", "web2"], "port": 8080})
print(conf, end="")
```

```output
upstream app {
    server web1:8080;
    server web2:8080;
}
```

## Tags

| Tag | Does |
|---|---|
| `{{ expr }}` | the value of `expr`, as `str()` shows it |
| `{% if expr %}` … `{% elif expr %}` … `{% else %}` … `{% endif %}` | one branch, as an `if` statement |
| `{% for name in expr %}` … `{% else %}` … `{% endfor %}` | the body for each item; `else` if there were none |
| `{% set name = expr %}` | sets a variable for the rest of the template |
| `{% raw %}` … `{% endraw %}` | text that's kept as written, tags and all |
| `{# ... #}` | a comment, left out of the output |

Inside a `for` loop, `loop` holds `loop.index` (counting from 1), `loop.index0` (from 0), `loop.revindex`,
`loop.revindex0`, `loop.first`, `loop.last` and `loop.length`.

```sabf
text = """{# a comment #}
{% set total = len(checks) %}
{% for name, ok in checks.items() %}
{{ loop.index }}/{{ total }} {{ name }}: {{ "ok" if ok else "FAILED" }}
{% else %}
no checks
{% endfor %}
{% raw %}{{ not a tag }}{% endraw %}
"""
print(template.render(text, {"checks": {"disk": true, "dns": false}}), end="")
print(template.render(text, {"checks": {}}), end="")
```

```output
1/2 disk: ok
2/2 dns: FAILED
{{ not a tag }}
no checks
{{ not a tag }}
```

## Whitespace

A line that holds only `{% %}` tags and comments, and blanks, leaves nothing in the output, not even its line break.
That's why the loops above print no empty lines. Beyond that:

- `{%-` or `{{-` removes all whitespace before the tag, line breaks included, and `-%}` or `-}}` all whitespace after
  it.
- `+%}` keeps the line of a tag that would otherwise disappear.

```sabf
print(repr(template.render("{% for x in [1, 2, 3] -%}\n  {{ x }}\n{%- endfor %}")))
print(repr(template.render("a\n{% if true +%}\nb\n{% endif %}")))
```

```output
"123"
"a\n\nb\n"
```

## What a template can use

A template sees only the variables it's given and these built-ins: `len`, `str`, `int`, `float`, `bool`, `list`,
`dict`, `range`, `min`, `max`, `sum`, `sorted`, `reversed`, `enumerate`, `zip`, `any`, `all`, `abs`, `round`, `repr`,
and the `json` and `re` namespaces. It can't see the script's other variables, run commands or touch files, so a
template can't do more than fill in text. Methods work as in a script: `{{ name.upper() }}`.

Two differences from Jinja: a dict's values are read with `d["key"]`, not `d.key`, and there are no filters, so
`{{ name | upper }}` is `{{ name.upper() }}`, and `{{ items | join(", ") }}` is `{{ ", ".join(items) }}`.

An error in a template gives its line in the template, and the line of the call in the script:

```sabf
hosts = [{"name": "web1"}]
print(template.render("{% for h in hosts %}\n{{ h.name }}\n{% endfor %}", {"hosts": hosts}))
```

```output
[stderr]
AttributeError: template line 2: 'dict' has no attribute 'name' on line 2
[exit 1]
```

Signatures are written as in [Built-in functions](builtins.md): `name=value` can also be given by name.

### template.render

`template.render(text, vars=nil)`

The template text filled in with `vars`, a dict whose keys are strings: each key becomes a variable in the template.
A variable the template uses but `vars` doesn't have is a NameError.

```sabf
print(template.render("Hello {{ user }}, {{ len(alerts) }} alerts", {"user": "ops", "alerts": ["disk"]}))
print(template.render("{{ missing }}"))
```

```output
Hello ops, 1 alerts
[stderr]
NameError: template line 1: 'missing' isn't defined (templates see only vars and built-ins) on line 2
[exit 1]
```

### template.file

`template.file(path, vars=nil)`

Reads a template from a file and fills it in. Errors name the file. With [`fs.update()`](fs.md#fsupdate), a config
file is only rewritten when the result differs:

<!-- file: app.service.tmpl -->
```ini
[Service]
ExecStart=/usr/bin/app --port {{ port }}
{% for key, value in sorted(environment.items()) %}
Environment={{ key }}={{ value }}
{% endfor %}
```

```sabf
unit = template.file("app.service.tmpl", {"port": 8080, "environment": {"MODE": "prod", "LANG": "C"}})
print(unit, end="")
print(fs.update("app.service", unit), fs.update("app.service", unit))
```

```output
[Service]
ExecStart=/usr/bin/app --port 8080
Environment=LANG=C
Environment=MODE=prod
true false
```
