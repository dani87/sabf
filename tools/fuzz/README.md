# Fuzzers

Differential fuzzers. Each one generates random input, runs it through SABF and through a reference
(Python 3.14 unless noted), and reports every place where the two disagree. Run them from the repository root
after a build. Python must run with `-I`, so that nothing in the current directory is imported.

## progfuzz.py: the language core

```sh
python3 -I tools/fuzz/progfuzz.py run 1-1000                    # 1000 programs against ./sabf
python3 -I tools/fuzz/progfuzz.py run --sabf build-x/sabf 1-1000
python3 -I tools/fuzz/progfuzz.py run --other ./sabf-slow 1-1000 # a second build must print exactly the same
python3 -I tools/fuzz/progfuzz.py gen 42 /tmp/p42               # just write /tmp/p42/prog.sab and prog.py
```

Each seed gives one program. A program has globals, a few helper functions, and 40 test functions. Each test runs
inside `try` / `except Error`, so an error ends only that test and is compared by its kind. The generator knows
each expression's type (int, float, bool, str, lists, dicts). Most expressions therefore run and reach real
results. 2% of operands get a random type to exercise the type errors.

The programs cover:

- ints near the int64 limits, floats, strings with non-ASCII text;
- lists and dicts, slicing with steps;
- comprehensions, lambdas, nested functions with `nonlocal`, `global`;
- defaults and keyword arguments;
- augmented assignment, unpacking, `del`;
- `if` / `while` / `for` with `else`, `break` / `continue`, `try` / `except` / `finally`;
- f-strings with format specs;
- string, list and dict methods, and the built-ins.

The `.py` side runs on a small runtime (`PRELUDE` in the script). It gives Python SABF's documented semantics
where the two differ on purpose:

- int64 overflow is an OverflowError;
- float `==` is approximate;
- values print the SABF way;
- `reversed` / `enumerate` / `zip` / `items()` give lists;
- `startswith` takes a list;
- a negative number to a fractional power is a ValueError (no complex numbers);
- every nan is one dict key;
- there's no `dict | dict`.

Differences that are still undecided are emulated there too, marked `pending`, so that one known difference
doesn't hide everything else. Any other difference is a finding: a bug in SABF, or a difference to document and
then teach to the runtime.

Options:

| Option | Meaning |
| --- | --- |
| `--sabf PATH` | the interpreter to test (default `./sabf`) |
| `--other PATH` | a second build whose output must match byte for byte, such as one built with `CFLAGS="... -DSABF_SLOW_PATHS"` |
| `--out DIR` | where reports go (default `fuzz-out/`) |
| `--tests N` | tests per program (default 40) |
| `-j N` | programs run at once (default: one per CPU) |

Each differing test is written to `DIR/seedN-TK.txt`. The report holds:

- both outputs;
- SABF's output again, with error messages and line numbers;
- the source lines those name;
- the test's `.sab` and `.py` source.

The exit code is 1 if anything differed. Each run gets 10 seconds and 1 GiB of address space:

- a program that runs longer on either side is reported as a timeout and skipped (rare: a loop that makes a list
  grow exponentially);
- a test that ran out of memory on either side isn't compared, since the two run out at different points.
