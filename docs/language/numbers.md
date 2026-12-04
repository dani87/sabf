# Numbers

SABF has two kinds of numbers: **ints**, which are 64-bit integers, and **floats**, which are 64-bit IEEE 754
floating point numbers. A bool counts as the int 1 or 0 in arithmetic.

## Writing numbers

```sabf
print(42, -7, 0x1f, 0o755, 0b101)
print(2.5, 1e6, 2.5e-3)
print(1_000_000, 0xffff_ffff)
```

```output
42 -7 31 493 5
2.5 1000000.0 0.0025
1000000 4294967295
```

A `_` between two digits groups them, as in Python, and is ignored.

A decimal number can't start with a `0`. In shell tools `0755` means octal, but in Python 2 it meant decimal, so
SABF refuses it rather than guess. Write `0o755` for file permissions:

```sabf
fs.chmod("deploy.sh", 0755)
```

```output
[stderr]
SyntaxError: Leading zeros are not allowed in numbers; use 0o for octal (0o755) on line 1
[exit 1]
```

## Units: durations and sizes

A unit written straight after a number turns it into seconds or bytes. These are plain numbers, so they work
anywhere a number does, such as `sleep(2m)`, `timeout=30s` or `if size > 1GiB:`:

| Unit | Means | Example |
|---|---|---|
| `ms` | milliseconds | `500ms` is `0.5` |
| `s` | seconds | `30s` is `30` |
| `m` | minutes | `5m` is `300` |
| `h` | hours | `1.5h` is `5400.0` |
| `d` | days | `1d` is `86400` |
| `w` | weeks | `1w` is `604800` |
| `B` | bytes | `0B` is `0` |
| `KB` `MB` `GB` `TB` | powers of 1000 | `5GB` is `5000000000` |
| `KiB` `MiB` `GiB` `TiB` | powers of 1024 | `512MiB` is `536870912` |

```sabf
print(30s, 500ms, 2h, 1.5h)
print(1KB, 1KiB, 5GB)
print(f"{3GiB / 1GB:.2f} GB")
```

```output
30 0.5 7200 5400.0
1000 1024 5000000000
3.22 GB
```

A duration is an int, or a float when the number is written with a decimal point or the unit is `ms`. A size is
always a whole number of bytes, so `0.3KiB` is a syntax error. Units are case-sensitive: `30S` is an error, not 30
seconds, and `5mb` is an error, not 5 megabytes.

Where SABF takes a number of seconds (`sleep()`, every `timeout=`), it refuses a bool: `timeout=true` is more
likely a mistake than one second.

## Arithmetic

`+`, `-` and `*` on two ints give an int, and with a float involved they give a float. `/` always gives a float.
`//` divides and rounds down (towards minus infinity, not towards zero), and `%` gives the remainder that goes with
it, so its sign follows the right operand. This is Python's rule, and it makes `%` useful for wrapping around:

```sabf
print(7 / 2, 6 / 3, 7 // 2, -7 // 2)
print(7 % 3, -1 % 24, 7.5 // 2)
print(2 ** 10, 2 ** -1, -2 ** 2)
```

```output
3.5 2.0 3 -4
1 23 3.0
1024 0.5 -4
```

`**` binds tighter than a unary minus, so `-2 ** 2` is `-(2 ** 2)`. An int to a negative power gives a float.

## Ints don't overflow silently

An int is 64 bits: from -9223372036854775808 to 9223372036854775807. A result outside that range is an
OverflowError, never a wrapped-around number or a silent switch to a float:

```sabf
print(2 ** 62)
print(2 ** 64)
```

```output
4611686018427387904
[stderr]
OverflowError: Integer overflow on line 2
[exit 1]
```

Dividing by zero, with `/`, `//` or `%`, is a ZeroDivisionError.

Float arithmetic follows IEEE 754: a result too large for a float is `inf` (`1e308 * 10`), and `float("nan")`
exists. Two cases are errors instead: `**` with a result too large for a float (an OverflowError), and a negative
number to a fractional power (a ValueError, since SABF has no complex numbers).

## Float equality

Floats can't represent most decimal fractions exactly, so `0.1 + 0.2` is `0.30000000000000004`. A script that
compares such results with `==` is almost always meant to ask "are these the same number?", so in SABF `==`
between floats allows for rounding error: two numbers are equal when they differ by less than one part in 10⁹
(relative), or by less than 10⁻¹² (absolute, for numbers near zero).

```sabf
print(0.1 + 0.2, 0.1 + 0.2 == 0.3)
print(1.0000000001 == 1.0, 1.000001 == 1.0)
print(0.1 + 0.2 > 0.3, 0.1 + 0.2 >= 0.3)
```

```output
0.30000000000000004 true
true false
true true
```

`<` and `>` are exact, and `<=` and `>=` include the same tolerance as `==`. So `0.1 + 0.2` is both `== 0.3` and
`> 0.3`. When the exact difference matters, compare with `<` and `>`.

Two ints always compare exactly. An int and a float compare as two floats would, so `10**12 + 1 == 1e12` is true,
while `10**12 + 1 == 10**12` is false.

## Printing floats

A float prints as the shortest text that reads back as the same number, always with a `.0` or an exponent:

```sabf
print(1 / 3, 2.0, 1e20, 1e-7, 2 ** 0.5)
print(float("inf"), -float("inf"), float("nan"))
print(f"{2 / 3:.2f}", f"{1234567.891:,.1f}", f"{0.256:.1%}")
```

```output
0.3333333333333333 2.0 1e+20 1e-07 1.4142135623730951
inf -inf nan
0.67 1,234,567.9 25.6%
```

f-strings and `format()` take Python's format specs for numbers (see [Strings](strings.md#f-strings)).

## Number functions

`abs`, `round`, `min`, `max`, `sum`, `int`, `float`, `hex`, `oct` and `bin` work as in Python. `round()` rounds a
tie to the even number. `int(text, base)` parses other bases:

```sabf
print(abs(-3), round(2.5), round(3.5), round(2.675, 2), round(1234, -2))
print(min(3, 1, 2), max([1, 5]), sum([1, 2, 3]))
print(int("ff", 16), int("0x1f", 0), hex(255), oct(8), bin(5))
```

```output
3 2 4 2.67 1200
1 5 6
255 31 0xff 0o10 0b101
```

`round(2.675, 2)` is `2.67`, because the float nearest 2.675 is a little below it. Python gives the same result.
