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
- adding or removing a key while a `for` loops over the dict is a RuntimeError (Python only checks the size);
- floats from 1e15 to 1e17 formatted with a spec that has no type or precision use SABF's float text (`1.5e+15`);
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

- a program that runs longer on either side, or in the `--other` build, is reported as a timeout and skipped
  (rare: a loop that makes a list grow exponentially);
- nothing is compared from the first test that ran out of memory on either side (or in the `--other` build) on,
  since the runs stop at different points and what that test leaves behind (a list that kept doubling) differs.

## difffuzz.py: the subsystems checked against Python

```sh
python3 -I tools/fuzz/difffuzz.py                         # every area, 2000 cases each, seed 1
python3 -I tools/fuzz/difffuzz.py -n 20000 --seed 7 re ip  # some areas, more cases
python3 -I tools/fuzz/difffuzz.py --sabf build-x/sabf tables casefold
```

Each area generates random cases. Every case is one SABF expression plus the Python code that should give the same
result. All of an area's cases run in one SABF script. Both results are reduced to the same JSON form before
they're compared:

- floats as their 64 bits;
- bytes as hex;
- an error as its kind, with Python's `struct.error`, `re.error` and `JSONDecodeError` counted as ValueError;
- a Python int past int64 as an OverflowError, as SABF raises.

| Area | What it compares |
| --- | --- |
| `re` | random patterns and texts (str and bytes, the flags): search, match, fullmatch, findall, finditer, sub, subn, split |
| `ip` | `net.ip` / `net.cidr` from valid and mutated text against `ipaddress`: text, `is_*`, packed, masks, size, subnets, supernet, `in`, `+`, overlaps |
| `struct` | pack, unpack, unpack_from, iter_unpack, calcsize with every code and byte order; `to_bytes`, `int.from_bytes`, `bytes.fromhex`, `hex(sep)` |
| `time` | `time.unix` fields and `time.at(...).unix` in many zones against `zoneinfo`; `format` against `strftime`; `parse` against `strptime` |
| `json` | `json.text` against `json.dumps(ensure_ascii=False)`; `json.parse` on valid and mutated text against a strict `json.loads` |
| `format` | f-string format specs on ints, floats, strings and bools |
| `float` | `str(float)`, `.Nf` / `e` / `g` precision, `float(text)`, `round(x, n)` |
| `number` | `/ // % * + -` and comparisons near the int64 limits, `sum`, `round(int, n)`, `int` / `float` / `abs` |
| `unicode` | `upper` / `lower` / `is*` on tricky strings, `decode` / `encode` with every error mode |
| `strings` | every str and bytes method in `strings.c`'s table, plus indexing, slicing, `in`, `*`, `+`, ordering, `len`, `list`, `reversed`, `sorted`, on text made of awkward pieces (every kind of whitespace and line break, combining marks, non-ASCII digits, final sigma, emoji, `\xff` bytes) |
| `hash` | `crypto.md5` ... `crypto.sha512` and `crypto.hmac` (every algo, `binary=`) on str and bytes of lengths around the block sizes, against `hashlib` and `hmac` |
| `base64` | `b.base64(urlsafe, pad)` against `b64encode` / `urlsafe_b64encode`; `bytes.frombase64` on valid and mutated text (whitespace, padding, stray characters, cuts) against `b64decode(validate=True)` after taking out whitespace |
| `password` | `crypto.password_verify` against libxcrypt's `crypt()` (through ctypes; skipped without libcrypt): bcrypt ($2a$, $2b$, $2y$) and SHA-crypt ($5$, $6$) hashes it made, with the right password, a wrong one, a changed hash character, or a cost or rounds it refuses (a ValueError) |
| `tuples` | tuples (nested, holding lists, ints at the int64 limits, bools, nil, exact floats, str, bytes) against Python's: `==` / `!=` / ordering against a tuple that shares a prefix or swaps `1` for `1.0` / `True`, or a list; dict keys (merging and lookups); `+`, `*`, `in`, `count`, `index`, indexing, slicing, `sorted` / `min` / `max` / `len` / `tuple` / `list`, `repr`. A tuple compares as `{"t": [...]}`, so a list can't pass for one |
| `tables` | every code point: case maps, `is*` and `int()` of digits (not random) |
| `casefold` | every pair of code points related by case: does `re.I` match one with the other, as a literal and in a class (not random) |

The generators leave out the documented differences:

- float `==` is approximate;
- NaN inside a tuple or list (Python's `(x,) == (x,)` is true for the same NaN object; SABF's floats aren't objects);
- lone surrogates, since SABF strings are always UTF-8;
- the `z` format flag and `n` type;
- strftime codes outside Python's documented set;
- possessive quantifiers;
- floats from 1e15 to 1e17 in `json.text` (SABF writes `11438753425908126.0`, Python `1.1438753425908126e+16`);
- day 366 from strptime's `%j` in a year that isn't a leap year (Python rolls over to the next year, SABF raises);
- names in mutated strptime text (SABF's `%b` takes `June` and `%B` takes `Jun`; Python's don't);
- in text that isn't JSON at all, which error comes first when it also holds a number past int64;
- adjacent numeric strptime fields with nothing between them (Python's strptime is a regex that backtracks, SABF
  reads each field greedily);
- `subnets()` of a /32 or `supernet()` of a /0 with an explicit `new_prefix`. Python returns the network itself
  whatever the number says.

Each area writes its differences to `DIR/AREA-SEED.txt` (default `fuzz-out/`): the SABF expression and both
results. A case SABF can't parse is reported as `syntax` and the rest still run. A case that stops the script is
reported as `stopped` with the exit code and stderr. A case Python needs over 2 seconds for is skipped and counted
("too slow in Python"): Python's re backtracks, so a pattern like `(a*)*b` can take exponential time there. The exit
code is 1 if anything differed.

## libfuzzer/: coverage-guided fuzzing with sanitizers

`fuzz.c` is a libFuzzer driver; `build.sh` builds it with clang, ASan and UBSan in a copy of the tree (needs
clang and libFuzzer, e.g. Debian/Ubuntu `clang libclang-rt-dev`). `SABF_FUZZ` picks the target:

```sh
tools/fuzz/libfuzzer/build.sh                                    # fuzz-out/libfuzzer/sabf-fuzz
tools/fuzz/libfuzzer/build.sh fuzz-out/gc -DSABF_GC_STRESS        # a second build that collects on every allocation
                                                                 # (until the 2 s time limit, then as usual)
mkdir -p corpus/json
SABF_FUZZ=tools/fuzz/libfuzzer/targets/json.sab fuzz-out/libfuzzer/sabf-fuzz -max_total_time=60 corpus/json
SABF_FUZZ=script fuzz-out/libfuzzer/sabf-fuzz -max_total_time=60 corpus/script test/   # seeds from the tests
python3 -I tools/fuzz/libfuzzer/seeds.py seeds        # seeds/http, seeds/dbus, seeds/tzif (from the system's zones)
SABF_FUZZ=tzif fuzz-out/libfuzzer/sabf-fuzz -max_total_time=60 corpus/tzif seeds/tzif
```

`run.sh SECONDS BIN CORPUS OUT [TARGET...]` runs every target (or those named) for SECONDS each, as many at once as
there are CPUs, with the seeds, and exits 1 if one failed; OUT gets each target's log and the inputs that failed:

```sh
tools/fuzz/libfuzzer/run.sh 60 fuzz-out/libfuzzer/sabf-fuzz fuzz-out/corpus fuzz-out/logs
```

CI (`.github/workflows/fuzz.yml`) runs it for 60 s per target on every pull request, and every Monday for 10 minutes
per target plus 5 on the GC-stress build, keeping the corpus in the Actions cache. A failed run uploads the logs and
inputs as the `fuzz-failures` artifact. To reproduce one, run `sabf-fuzz INPUT` with `SABF_FUZZ` set as for its target
(`parse`, `script`, `tzif` or `tools/fuzz/libfuzzer/targets/NAME.sab`).

- `parse`: the input is a script; lexer, parser and resolver only.
- `script`: the input is a script, run under `sabf_restrict()` with nothing allowed, a 256 MB memory limit and a
  2 s time limit; `parallel`, `journal`, `sleep`, `wait_for` and `serve` are set to nil first.
- `tzif`: the input is a zone file, zone `Fuzz` in a `TZDIR` of the driver's own; a fresh state per input (zones
  are cached by name) shows times in it from year 1 to 9999 and converts local times around DST changes.
- `targets/NAME.sab`: defines `target(data)`, which gets each input as bytes: json, re, template, struct (and
  int.from_bytes), time, ip, args, hex, base64, password, age (crypto.decrypt, and encrypt round trips), http, dbus.

For the targets the driver also plays a server on a unix socket (`FUZZ_SOCKET` in the script): each connection
gets what follows the input's first NUL byte (all of it when there is none). `http` sends a GET for the URL before
the NUL with `unix=FUZZ_SOCKET`, so every redirect comes back to the input. `dbus` runs `systemd.unit()` or
`systemd.units()` with `user=true` against it: the driver points `DBUS_SESSION_BUS_ADDRESS` there and allows
reading units. These two and tzif need the seeds from `seeds.py`; random bytes rarely make a D-Bus reply.
`password` gets seeds there too: a password, a NUL, then a bcrypt or SHA-crypt hash. `age` gets the age files of
the CCTV vectors in `test/age_vectors`, and decrypts with their keys.

An error the script raises is an ordinary outcome. A target reports a broken property (a round trip that
changes the value) with `sys.exit("FUZZ: ...")`, which aborts like a crash. Use `-close_fd_mask=3` to keep
output that targets print (args' help) out of the way.
