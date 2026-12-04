# Operators

## Precedence

Operators bind as in Python. From loosest to tightest:

| Operators | Meaning |
|---|---|
| `x if cond else y` | conditional expression |
| `or` | either |
| `and` | both |
| `not` | not |
| `==` `!=` `<` `>` `<=` `>=` `in` `not in` | comparison, membership |
| `\|` | bitwise or |
| `^` | bitwise exclusive or |
| `&` | bitwise and |
| `<<` `>>` | shifts |
| `+` `-` | add, subtract, join |
| `*` `/` `//` `%` | multiply, divide, floor divide, remainder |
| `-x` `+x` `~x` | negate, plus, bitwise not |
| `**` | power |
| `x[i]` `x[a:b]` `x.name` `f(...)` | index, slice, member, call |

`**` groups from the right and binds tighter than a minus in front of it: `2 ** 3 ** 2` is `2 ** 9`, and `-2 ** 2`
is `-4`. Use parentheses wherever the order isn't obvious to a reader.

```sabf
print(2 + 3 * 4 ** 2, (2 + 3) * 4, -2 ** 2, 2 ** 3 ** 2)
print(not 1 == 2, 1 + 2 == 3 and 4 > 3)
```

```output
50 20 -4 512
true true
```

## and, or, not

`and` and `or` stop as soon as the answer is known, and give back the operand that decided it, not just `true` or
`false`. That makes `or` handy for defaults:

```sabf
print("" or "default", "set" or "default", 0 or nil, 3 and 4, nil and 1)
config = {"port": nil}
print(config["port"] or 8080)
```

```output
default set nil 4 nil
8080
```

`not` always gives a bool.

## Comparisons

Comparisons can be chained: `1 < x < 10` means `1 < x and x < 10`, with `x` evaluated once. `in` and `not in` test
membership in a list, a dict (its keys), a range, a string (a substring) or bytes:

```sabf
x = 5
print(1 < x < 10, x in [1, 5], 2 in range(5), "k" in {"k": 1}, "db" not in "web1")
```

```output
true true true true true
```

[Values](values.md#equality-and-order) explains what `==` and `<` do with each type, and
[Numbers](numbers.md#float-equality) how floats compare. There is no `is`. Compare with `== nil` to test for nil.

## Arithmetic and joining

`+` adds numbers and joins strings, bytes and lists. `*` with an int repeats a string, bytes or a list. The other
arithmetic operators are for numbers only:

```sabf
print([1] + [2, 3], "ab" + "cd", "-" * 10, [0] * 3)
print(7 // 2, 7 % 2, 6 & 3, 6 | 3, 6 ^ 3, ~5, 1 << 4, 256 >> 2)
```

```output
[1, 2, 3] abcd ---------- [0, 0, 0]
3 1 2 7 5 -6 16 64
```

Mixing types without a conversion, such as `"n=" + 5`, is a TypeError. [Numbers](numbers.md#arithmetic) has the
rules for `/`, `//`, `%` and `**`.

## The conditional expression

`a if condition else b` gives `a` when the condition is true, and `b` otherwise. Only the chosen side is evaluated:

```sabf
load = 0.95
print("busy" if load > 0.9 else "ok")
```

```output
busy
```

## Assignment

`=` binds a name, or sets an item or a slice (`lst[0] = x`, `d["key"] = x`, `lst[1:3] = [a, b]`). The augmented
forms `+= -= *= /= //= %= **= &= |= ^= <<= >>=` combine an operator with assignment.

On a list, `+=` extends that same list in place, as in Python, so every name that refers to the list sees the
change. On a string or a number, it makes a new value:

```sabf
hosts = ["web1"]
same = hosts
hosts += ["web2"]
print(same)
n = 10
n //= 4
n **= 2
print(n)
```

```output
["web1", "web2"]
4
```

Assignment is a statement, not an expression: `if (x = f()):` is a syntax error. Unpacking (`a, b = b, a`) is in
[Control flow](control-flow.md#unpacking).
