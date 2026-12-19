#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Differential fuzzers for the subsystems SABF checks against Python: random cases, each computed by SABF and by
# Python, results compared after both are reduced to the same JSON form. See tools/fuzz/README.md.
#
#   python3 -I tools/fuzz/difffuzz.py [--sabf PATH] [--seed N] [-n CASES] [--out DIR] [AREA...]

import base64
import ctypes
import ctypes.util
import datetime
import hashlib
import hmac
import ipaddress
import json
import math
import os
import random
import re
import signal
import struct
import subprocess
import sys
import tempfile
import warnings
import zoneinfo

warnings.filterwarnings("ignore", category=DeprecationWarning)  # strptime without a year

INT64_MIN, INT64_MAX = -(1 << 63), (1 << 63) - 1
KINDS = {"ValueError", "TypeError", "OverflowError", "IndexError", "KeyError", "ZeroDivisionError"}

# ---- the SABF side ----

PRELUDE = r'''
def _c(v):  # a value in the JSON form both sides are compared in
    r = repr(v)
    if r.startswith("b\""):
        return {"b": v.hex()}
    if r.startswith("["):
        return [_c(x) for x in v]
    if r.startswith("{"):
        return {str(k): _c(x) for k, x in v.items()}
    if r.startswith("\"") or r == "true" or r == "false" or r == "nil":
        return v
    if "." in r or "e" in r or "n" in r:  # a float: 1.0, 1e+16, inf, nan
        return {"f": struct.pack(">d", v).hex()}
    return v
def _run(f):
    try:
        r = _c(f())
    except Error as e:
        print(json.text(["err", e.kind.name]))
        return
    print(json.text(["ok", r]))
'''


def lit(v):
    """v as a SABF literal."""
    if v is None:
        return "nil"
    if v is True or v is False:
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if math.isnan(v):
            if fbits(v) not in ("7ff8000000000000", "fff8000000000000"):  # a payload: build it from its bits
                return 'struct.unpack(">d", bytes.fromhex("%s"))[0]' % fbits(v)
            return '(-float("nan"))' if math.copysign(1, v) < 0 else 'float("nan")'
        if math.isinf(v):
            return 'float("inf")' if v > 0 else '(-float("inf"))'
        return repr(v)
    if isinstance(v, str):
        out = []
        for ch in v:
            o = ord(ch)
            if ch == "\\" or ch == '"':
                out.append("\\" + ch)
            elif ch == "\n":
                out.append("\\n")
            elif ch == "\t":
                out.append("\\t")
            elif ch == "\r":
                out.append("\\r")
            elif o < 0x20 or o == 0x7f or (o >= 0x80 and not ch.isprintable()):
                out.append("\\u%04x" % o if o < 0x10000 else "\\U%08x" % o)
            else:
                out.append(ch)
        return '"' + "".join(out) + '"'
    if isinstance(v, (bytes, bytearray)):
        out = []
        for b in v:
            c = chr(b)
            if c == "\\" or c == '"':
                out.append("\\" + c)
            elif 0x20 <= b < 0x7f:
                out.append(c)
            else:
                out.append("\\x%02x" % b)
        return 'b"' + "".join(out) + '"'
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(lit(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(lit(k) + ": " + lit(x) for k, x in v.items()) + "}"
    raise TypeError(type(v))


def fbits(x):
    return struct.pack(">d", x).hex()


def norm(v):
    """A Python result in the JSON form; ints past int64 make it an OverflowError, as SABF raises."""
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return v
    if isinstance(v, int):
        if not INT64_MIN <= v <= INT64_MAX:
            raise OverflowError("past int64")
        return v
    if isinstance(v, float):
        return {"f": fbits(v)}
    if isinstance(v, (bytes, bytearray)):
        return {"b": bytes(v).hex()}
    if isinstance(v, (list, tuple)):
        return [norm(x) for x in v]
    if isinstance(v, dict):
        return {str(k): norm(x) for k, x in v.items()}
    raise TypeError("can't compare a %s" % type(v).__name__)


def kind_of(e):
    if isinstance(e, struct.error) or isinstance(e, re.error):
        return "ValueError"
    for cls in type(e).__mro__:
        if cls.__name__ in KINDS:
            return cls.__name__
    return "!" + type(e).__name__


class Slow(BaseException):
    pass


def on_alarm(signum, frame):
    raise Slow()


def expect(fn):
    """Python's result, or None when it takes over 2 seconds (Python's re backtracks: (a*)*b can be exponential)."""
    signal.setitimer(signal.ITIMER_REAL, 2)
    try:
        return ["ok", norm(fn())]
    except Slow:
        return None
    except Exception as e:  # noqa: BLE001 - every error is compared by its kind
        return ["err", kind_of(e)]
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


class Case:
    def __init__(self, sabf, py, also=None):
        self.sabf, self.py = sabf, py  # a SABF expression, and a function giving Python's result
        self.also = also  # another result that counts as the same


def run_batch(sabf, cases, prelude, env):
    """Runs every case in one script. Returns one parsed result (or None) per case, and stderr."""
    results = [None] * len(cases)
    todo = list(range(len(cases)))
    stderr = ""
    while todo:
        lines = [PRELUDE, prelude]
        first = len("\n".join(lines).split("\n")) + 1
        for i in todo:
            lines.append("_run(lambda: %s)" % cases[i].sabf)
        with tempfile.NamedTemporaryFile("w", suffix=".sab", delete=False, encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
            path = f.name
        try:
            p = subprocess.run([sabf, path], capture_output=True, env=env, timeout=600)
        finally:
            os.unlink(path)
        out = p.stdout.decode("utf-8", "replace").split("\n")[:-1]  # not splitlines(): U+2028 is in the data
        stderr = p.stderr.decode("utf-8", "replace")
        m = re.match(r"SyntaxError: (.*) on line (\d+)", stderr)
        if not out and m and int(m.group(2)) >= first:  # one case doesn't parse: record it, run the rest
            k = todo[int(m.group(2)) - first]
            results[k] = ["syntax", m.group(1)]
            todo.remove(k)
            continue
        for i, line in zip(todo, out):
            try:
                results[i] = json.loads(line)
            except ValueError:
                results[i] = ["bad output", line]
        if len(out) < len(todo):  # crashed or stopped: the case after the last line gets the blame
            k = todo[len(out)]
            results[k] = ["stopped", "exit %d: %s" % (p.returncode, stderr.strip()[-300:])]
            todo = todo[len(out) + 1:]
        else:
            todo = []
    return results


# ---- generators: each returns (prelude, cases) ----

def gen_re(R, n):
    atoms = ["a", "b", "c", "x", "A", ".", r"\d", r"\w", r"\s", r"\S", r"\W", r"\D", "[ab]", "[^a]", "[a-c]", "[A-Z]",
             " ", "é", "-", r"\.", "/", r"\?", "σ", "Σ", "ς", "s", "K", "k", "ſ", "K", r"[\w-]", r"[^\s]",
             r"\b", r"\B", "^", "$", r"\A", r"\Z", "[.]", r"\n", "(?:)"]

    def g(d):
        k = R.random()
        if d > 3 or k < 0.35:
            return R.choice(atoms)
        if k < 0.55:
            return g(d + 1) + g(d + 1)
        if k < 0.63:
            return "(" + g(d + 1) + ")"
        if k < 0.66:
            return "(?P<n%d>" % R.randint(0, 9) + g(d + 1) + ")"
        if k < 0.72:
            return "(?:" + g(d + 1) + "|" + g(d + 1) + ")"
        if k < 0.76:
            return "(" + g(d + 1) + "|" + R.choice(["", g(d + 1)]) + ")"
        q = R.choice(["*", "+", "?", "*?", "+?", "??", "{2}", "{1,3}", "{0,2}?", "{2,}", "{,2}", "{0}"])
        a = g(d + 1)
        if len(a) > 1 and not (a.startswith("(") and a.endswith(")")) and not (a.startswith("[") and a.endswith("]")):
            a = "(?:" + a + ")"
        return a + q

    chars = "abcxAB .-1é/?\n9_σΣςsSkKſKİı"
    prelude = r'''
def _m(m):
    return nil if m == nil else [m.span(), m.groups(), m.groupdict()]
def _re(P, T, F):
    p = re.compile(P, F)
    rep = b"<\\g<0>>" if repr(P).startswith("b") else "<\\g<0>>"
    return [_m(p.search(T)), _m(p.match(T)), _m(p.fullmatch(T)), p.findall(T), p.sub(rep, T), p.split(T),
            [m.span() for m in p.finditer(T)], p.subn(rep, T, count=2), p.split(T, maxsplit=1)]
'''

    def py(P, T, F):
        p = re.compile(P, F)
        rep = b"<\\g<0>>" if isinstance(P, bytes) else "<\\g<0>>"
        mm = lambda m: None if m is None else [m.span(), m.groups(), m.groupdict()]
        return [mm(p.search(T)), mm(p.match(T)), mm(p.fullmatch(T)), p.findall(T), p.sub(rep, T), p.split(T),
                [m.span() for m in p.finditer(T)], p.subn(rep, T, count=2), p.split(T, maxsplit=1)]

    cases = []
    for _ in range(n):
        P = g(0)
        T = "".join(R.choice(chars) for _ in range(R.randint(0, 30)))
        F = R.choice([0, 0, 0, re.I, re.M, re.S, re.I | re.M, re.I | re.S, re.A, re.I | re.A])
        if R.random() < 0.15:  # bytes: ASCII rules
            P = P.encode("utf-8", "replace")
            T = T.encode("utf-8")
        if isinstance(P, bytes) and any(b > 127 for b in P):
            continue  # bytes patterns are ASCII (dropping the bytes could leave "a{2}+", a possessive quantifier)
        cases.append(Case("_re(%s, %s, %d)" % (lit(P), lit(T), F), lambda P=P, T=T, F=F: py(P, T, F)))
    return prelude, cases


def gen_ip(R, n):
    specials = ["0.0.0.0", "10.0.0.0", "100.64.0.0", "127.0.0.1", "169.254.1.1", "172.16.0.0", "192.0.0.0",
                "192.0.0.9", "192.0.0.170", "192.0.2.1", "192.31.196.1", "192.52.193.1", "192.88.99.1",
                "192.168.1.1", "192.175.48.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
                "240.0.0.1", "255.255.255.255", "::", "::1", "::ffff:10.0.0.1", "::ffff:8.8.8.8", "64:ff9b::1",
                "64:ff9b:1::1", "100::1", "2001::1", "2001:1::1", "2001:2::1", "2001:3::1", "2001:4:112::1",
                "2001:10::1", "2001:20::1", "2001:30::1", "2001:db8::1", "2002::1", "2620:4f:8000::1",
                "3fff::1", "5f00::1", "fc00::1", "fd12:3456::1", "fe80::1", "fec0::1", "ff02::1", "ff0e::1",
                "8.8.8.8", "2606:4700::1111", "1.1.1.1", "::1.2.3.4", "1::", "1:2:3:4:5:6:7:8"]

    def rand_addr():
        k = R.random()
        if k < 0.3:
            return R.choice(specials)
        if k < 0.6:
            return ".".join(str(R.choice([0, 1, 10, 127, 168, 192, 255, R.randint(0, 255)])) for _ in range(4))
        groups = ["%x" % R.choice([0, 0, 1, 0xffff, 0xfe80, 0x2001, R.randint(0, 0xffff)]) for _ in range(8)]
        a = str(ipaddress.IPv6Address(":".join(groups)))
        return a if R.random() < 0.7 else ":".join(groups)

    def mutate(s):
        for _ in range(R.choice([0, 0, 0, 1, 1, 2])):
            i = R.randint(0, len(s))
            op = R.random()
            c = R.choice("0123456789abcdef.:/f0x ")
            if op < 0.4:
                s = s[:i] + c + s[i:]
            elif op < 0.7:
                s = s[:i] + s[i + 1:]
            else:
                s = s[:i] + c + s[i + 1:]
        return s

    prelude = r'''
def _flags(x):
    return [x.version, x.is_private, x.is_global, x.is_loopback, x.is_multicast, x.is_link_local, x.is_unspecified,
            x.is_reserved]
def _ip(S):
    x = net.ip(S)
    m = x.ipv4_mapped
    return [str(x), x.packed, nil if m == nil else str(m)] + _flags(x)
def _net(S, strict):
    n = net.cidr(S, strict=strict)
    return [str(n), n.prefix, str(n.netmask), str(n.hostmask), str(n.first), str(n.last)] + _flags(n)
def _size(S):
    return net.cidr(S, strict=false).size
def _sub(S, k):
    n = net.cidr(S, strict=false)
    return [str(s) for s in n.subnets(new_prefix=n.prefix + k)]
def _super(S, k):
    n = net.cidr(S, strict=false)
    return str(n.supernet(new_prefix=n.prefix - k))
def _in(A, S):
    return net.ip(A) in net.cidr(S, strict=false)
def _add(A, k):
    return str(net.ip(A) + k)
def _overlaps(S, T):
    return net.cidr(S, strict=false).overlaps(net.cidr(T, strict=false))
'''

    def flags(x):
        return [x.version, x.is_private, x.is_global, x.is_loopback, x.is_multicast, x.is_link_local,
                x.is_unspecified, x.is_reserved]

    def py_ip(S):
        x = ipaddress.ip_address(S)
        m = getattr(x, "ipv4_mapped", None)
        return [str(x), x.packed, None if m is None else str(m)] + flags(x)

    def py_net(S, strict):
        nn = ipaddress.ip_network(S, strict=strict)
        return [str(nn), nn.prefixlen, str(nn.netmask), str(nn.hostmask), str(nn.network_address),
                str(nn.broadcast_address)] + flags(nn)

    def is_edge(S, zero):
        try:
            nn = ipaddress.ip_network(S, strict=False)
        except ValueError:
            return False
        return nn.prefixlen == (0 if zero else nn.max_prefixlen)

    cases = []
    for _ in range(n):
        a = rand_addr()
        k = R.random()
        if k < 0.3:
            S = mutate(a)
            cases.append(Case("_ip(%s)" % lit(S), lambda S=S: py_ip(S)))
            continue
        bits = 32 if ":" not in a else 128
        suffix = R.choice(["/%d" % R.randint(0, bits), "/%d" % R.randint(0, bits), "",
                           "/" + str(ipaddress.IPv4Address((0xffffffff << (32 - R.randint(0, 32))) & 0xffffffff)),
                           "/0.0.0.%d" % R.choice([0, 1, 3, 255]), "/0%d" % R.randint(0, 9)])
        S = mutate(a + suffix) if R.random() < 0.3 else a + suffix
        if k < 0.6:
            strict = R.random() < 0.5
            cases.append(Case("_net(%s, %s)" % (lit(S), lit(strict)), lambda S=S, st=strict: py_net(S, st)))
        elif k < 0.67:
            cases.append(Case("_size(%s)" % lit(S),
                              lambda S=S: ipaddress.ip_network(S, strict=False).num_addresses))
        elif k < 0.74:
            j = R.randint(0, 4)
            if j and is_edge(S, 0):
                continue  # Python's quirk: a /32 (/128) gives itself whatever new_prefix says; SABF raises
            cases.append(Case("_sub(%s, %d)" % (lit(S), j), lambda S=S, j=j: [
                str(s) for s in ipaddress.ip_network(S, strict=False).subnets(
                    new_prefix=ipaddress.ip_network(S, strict=False).prefixlen + j)]))
        elif k < 0.8:
            j = R.randint(0, 5)
            if j and is_edge(S, 1):
                continue  # and a /0 gives itself from supernet()
            cases.append(Case("_super(%s, %d)" % (lit(S), j), lambda S=S, j=j: str(
                ipaddress.ip_network(S, strict=False).supernet(
                    new_prefix=ipaddress.ip_network(S, strict=False).prefixlen - j))))
        elif k < 0.87:
            A = rand_addr()
            cases.append(Case("_in(%s, %s)" % (lit(A), lit(S)),
                              lambda A=A, S=S: ipaddress.ip_address(A) in ipaddress.ip_network(S, strict=False)))
        elif k < 0.94:
            j = R.choice([1, -1, 255, -256, 1 << 32, -(1 << 40), R.randint(-1000, 1000), INT64_MAX])
            cases.append(Case("_add(%s, %d)" % (lit(a), j), lambda A=a, j=j: str(ipaddress.ip_address(A) + j)))
        else:
            T = rand_addr() + R.choice(["/8", "/16", "/24", "/64", "/120", ""])

            def ov(S=S, T=T):
                x, y = ipaddress.ip_network(S, strict=False), ipaddress.ip_network(T, strict=False)
                if x.version != y.version:
                    return False
                return x.overlaps(y)
            cases.append(Case("_overlaps(%s, %s)" % (lit(S), lit(T)), ov))
    return prelude, cases


def gen_struct(R, n):
    ranges = {"b": (-128, 127), "B": (0, 255), "h": (-32768, 32767), "H": (0, 65535), "i": (-2**31, 2**31 - 1),
              "I": (0, 2**32 - 1), "l": (-2**31, 2**31 - 1), "L": (0, 2**32 - 1), "q": (INT64_MIN, INT64_MAX),
              "Q": (0, INT64_MAX), "n": (INT64_MIN, INT64_MAX), "N": (0, INT64_MAX), "P": (0, INT64_MAX)}

    def rfloat():
        k = R.random()
        if k < 0.3:
            return R.choice([0.0, -0.0, 1.0, -1.5, 65504.0, 65520.0, 65519.99, 6e-8, 3e-8, 1e-45, 3.4e38, 3.5e38,
                             float("inf"), -float("inf"), float("nan"), 1e300, 2.0**-149, 2.0**-24, 0.1])
        if k < 0.6:
            return struct.unpack(">d", R.getrandbits(64).to_bytes(8, "big"))[0]
        return R.uniform(-1e6, 1e6)

    def rint(c, native):
        lo, hi = ranges[c]
        if not native and c in "lL":
            lo, hi = ranges["i" if c == "l" else "I"]
        if c in "lL" and native:
            lo, hi = ranges["q" if c == "l" else "Q"]
        k = R.random()
        if k < 0.05:
            return R.choice([lo - 1, hi + 1]) if INT64_MIN <= lo - 1 and hi + 1 <= INT64_MAX else lo
        if k < 0.3:
            return R.choice([lo, hi, 0, -1 if lo < 0 else 1])
        return R.randint(lo, hi)

    def gen_fmt():
        order = R.choice("<>!=@")
        codes = "xcbB?hHiIlLqQefdsp" + ("nNP" if order == "@" else "")
        items, vals = [], []
        for _ in range(R.randint(1, 4)):
            c = R.choice(codes)
            cnt = R.choice([None, None, 0, 1, 2, 3])
            items.append(("" if cnt is None else str(cnt)) + c + R.choice(["", "", " "]))
            k = 1 if cnt is None else cnt
            if c in "sp":
                vals.append(bytes(R.getrandbits(8) for _ in range(R.randint(0, 5))))
            elif c == "x":
                pass
            else:
                for _ in range(k):
                    if c == "c":
                        vals.append(bytes([R.getrandbits(8)]))
                    elif c == "?":
                        vals.append(R.choice([True, False, 0, 1, 5]))
                    elif c in "efd":
                        vals.append(rfloat())
                    else:
                        vals.append(rint(c, order == "@"))
        return order + "".join(items), vals

    cases = []
    for _ in range(n):
        k = R.random()
        if k < 0.35:
            F, vals = gen_fmt()
            cases.append(Case("struct.pack(%s)" % ", ".join([lit(F)] + [lit(v) for v in vals]),
                              lambda F=F, v=vals: struct.pack(F, *v)))
        elif k < 0.6:
            F, _ = gen_fmt()
            try:
                size = struct.calcsize(F)
            except struct.error:
                size = 4
            data = bytes(R.getrandbits(8) for _ in range(size + R.choice([0, 0, 0, 0, 1, -1])))
            cases.append(Case("struct.unpack(%s, %s)" % (lit(F), lit(data)), lambda F=F, d=data: struct.unpack(F, d)))
        elif k < 0.65:
            F, _ = gen_fmt()
            cases.append(Case("struct.calcsize(%s)" % lit(F), lambda F=F: struct.calcsize(F)))
        elif k < 0.7:
            F, _ = gen_fmt()
            try:
                size = struct.calcsize(F)
            except struct.error:
                size = 4
            off = R.randint(-3, 4)
            data = bytes(R.getrandbits(8) for _ in range(size + R.randint(0, 6)))
            cases.append(Case("struct.unpack_from(%s, %s, offset=%d)" % (lit(F), lit(data), off),
                              lambda F=F, d=data, o=off: struct.unpack_from(F, d, offset=o)))
        elif k < 0.75:
            F, _ = gen_fmt()
            try:
                size = struct.calcsize(F)
            except struct.error:
                size = 4
            data = bytes(R.getrandbits(8) for _ in range(size * R.randint(0, 3) + R.choice([0, 0, 1])))
            cases.append(Case("struct.iter_unpack(%s, %s)" % (lit(F), lit(data)),
                              lambda F=F, d=data: list(struct.iter_unpack(F, d))))
        elif k < 0.83:
            v = R.choice([0, 1, -1, 255, 256, -129, INT64_MAX, INT64_MIN, R.randint(INT64_MIN, INT64_MAX),
                          R.randint(-70000, 70000)])
            L = R.randint(0, 9)
            B = R.choice(["big", "little"])
            sg = R.random() < 0.5
            cases.append(Case("%s.to_bytes(%d, %s, signed=%s)" % ("(%d)" % v, L, lit(B), lit(sg)),
                              lambda v=v, L=L, B=B, s=sg: v.to_bytes(L, B, signed=s)))
        elif k < 0.9:
            data = bytes(R.getrandbits(8) for _ in range(R.randint(0, 9)))
            B = R.choice(["big", "little"])
            sg = R.random() < 0.5
            cases.append(Case("int.from_bytes(%s, %s, signed=%s)" % (lit(data), lit(B), lit(sg)),
                              lambda d=data, B=B, s=sg: int.from_bytes(d, B, signed=s)))
        elif k < 0.95:
            s = "".join(R.choice("0123456789abcdefABCDEF  \tg\n") for _ in range(R.randint(0, 10)))
            cases.append(Case("bytes.fromhex(%s)" % lit(s), lambda s=s: bytes.fromhex(s)))
        else:
            data = bytes(R.getrandbits(8) for _ in range(R.randint(0, 9)))
            sep = R.choice(["-", ":", " ", b"_"])
            bps = R.choice([1, 2, 3, -1, -2, 0])
            cases.append(Case("%s.hex(%s, %d)" % (lit(data), lit(sep), bps), lambda d=data, s=sep, b=bps: d.hex(s, b)))
    return "", cases


ZONES = ["UTC", "Europe/Berlin", "America/New_York", "Asia/Kolkata", "Australia/Lord_Howe", "America/St_Johns",
         "Pacific/Chatham", "Africa/Casablanca", "America/Sao_Paulo", "Asia/Tehran", "Pacific/Apia", "Europe/Dublin",
         "Antarctica/Troll", "America/Godthab", "Asia/Kathmandu", "Europe/London", "Pacific/Kiritimati"]


def gen_time(R, n):
    UTC = datetime.timezone.utc
    epoch = datetime.datetime(1970, 1, 1, tzinfo=UTC)
    prelude = r'''
def _fields(t):
    return [t.year, t.month, t.day, t.hour, t.minute, t.second, t.nanosecond, t.weekday, t.yearday, t.offset]
def _parsed(t):
    return [t.year, t.month, t.day, t.hour, t.minute, t.second, t.nanosecond, t.offset]
'''

    def fields(d):
        return [d.year, d.month, d.day, d.hour, d.minute, d.second, d.microsecond * 1000, d.weekday(),
                d.timetuple().tm_yday, int(d.utcoffset().total_seconds())]

    def rand_secs():
        k = R.random()
        if k < 0.5:
            return R.randint(-2208988800, 4102444800)  # 1900..2100
        if k < 0.8:
            return R.randint(-62135596800 - 86400, 253402300799 + 86400)
        return R.randint(1700000000, 1800000000)

    def at_python(y, mo, d, h, mi, s, Z):
        return datetime.datetime(y, mo, d, h, mi, s, tzinfo=zoneinfo.ZoneInfo(Z)).timestamp()

    codes_f = ["%a", "%A", "%b", "%B", "%d", "%H", "%I", "%j", "%m", "%M", "%p", "%S", "%U", "%w", "%W", "%y", "%Y",
               "%z", "%Z", "%%", "%G", "%V", "%u", "%F", "%T", "%D", "%R", "%e", "%f", "%:z", "%c", "%x", "%X"]
    codes_p = ["%a", "%A", "%b", "%B", "%d", "%H", "%I", "%j", "%m", "%M", "%p", "%S", "%y", "%Y", "%z", "%%", "%f"]
    cases = []
    for _ in range(n):
        k = R.random()
        Z = R.choice(ZONES)
        if k < 0.35:
            s = rand_secs()
            ns = R.choice([0, 0, R.randint(0, 999999) * 1000])

            def py(s=s, ns=ns, Z=Z):
                d = (epoch + datetime.timedelta(seconds=s, microseconds=ns // 1000)).astimezone(zoneinfo.ZoneInfo(Z))
                return fields(d)
            expr = "_fields(time.unix(%d, zone=%s))" % (s, lit(Z))
            if ns:  # replace(): a float of seconds would round the fraction
                expr = "_fields(time.unix(%d, zone=%s).replace(nanosecond=%d))" % (s, lit(Z), ns)
            cases.append(Case(expr, py))
        elif k < 0.65:
            y = R.choice([R.randint(1900, 2100), R.randint(1, 9999), R.randint(2020, 2030)])
            mo = R.choice([3, 4, 10, 11, R.randint(1, 12)])
            d = R.choice([R.randint(1, 28), R.randint(25, 31)])
            h = R.choice([0, 1, 2, 3, R.randint(0, 23)])
            mi = R.choice([0, 30, R.randint(0, 59)])
            s = R.randint(0, 59)
            cases.append(Case("time.at(%d, %d, %d, %d, %d, %d, zone=%s).unix" % (y, mo, d, h, mi, s, lit(Z)),
                              lambda a=(y, mo, d, h, mi, s, Z): at_python(*a)))
        elif k < 0.85:
            s = R.randint(-30610224000, 253402300799 - 86400)  # years 1000..9999: glibc's %Y doesn't pad below
            F = "".join(R.choice(codes_f) + R.choice(["", " ", "-", "x"]) for _ in range(R.randint(1, 5)))

            def py(s=s, F=F, Z=Z):
                d = (epoch + datetime.timedelta(seconds=s)).astimezone(zoneinfo.ZoneInfo(Z))
                return d.strftime(F)
            cases.append(Case("time.unix(%d, zone=%s).format(%s)" % (s, lit(Z), lit(F)), py))
        else:
            s = R.randint(-30610224000, 253402300799 - 86400)
            used = R.sample(codes_p, R.randint(1, 6))
            # Fields need something between them: Python's strptime is a regex that backtracks between adjacent
            # numbers ("%f%H" on "83403520"), SABF reads each field greedily
            F = R.choice([" ", "-", "/"]).join(used)
            d = (epoch + datetime.timedelta(seconds=s, microseconds=R.randint(0, 999999))).astimezone(
                zoneinfo.ZoneInfo(Z))
            text = d.strftime(F)
            if "%j" in F and "%Y" not in F and "%y" not in F and d.timetuple().tm_yday == 366:
                continue  # day 366 in 1900: Python rolls over to 1901-01-01, SABF raises
            spots = [i for i, ch in enumerate(text) if not ch.isalpha()]  # names: SABF takes "Jun" for %B too
            if R.random() < 0.15 and spots:
                i = R.choice(spots)
                text = text[:i] + R.choice("0x :") + text[i + 1:]

            def py(text=text, F=F):
                p = datetime.datetime.strptime(text, F)
                off = p.utcoffset()
                return [p.year, p.month, p.day, p.hour, p.minute, p.second, p.microsecond * 1000,
                        0 if off is None else int(off.total_seconds())]
            cases.append(Case("_parsed(time.parse(%s, %s, zone=\"UTC\"))" % (lit(text), lit(F)), py))
    return prelude, cases


def gen_json(R, n):
    def rstr():
        pool = "ab \"\\/\n\t\x01\x1f\x7féΣ€😀  ﻿"
        return "".join(R.choice(pool) for _ in range(R.randint(0, 6)))

    def rnum():
        k = R.random()
        if k < 0.4:
            return R.choice([0, 1, -1, INT64_MAX, INT64_MIN, R.randint(-1000, 1000), R.randint(INT64_MIN, INT64_MAX)])
        if k < 0.6:
            return R.choice([0.0, -0.0, 0.5, 1e16, 1e-7, 1.5e300, 5e-324, 123.456, 1e22, 1e21])
        x = struct.unpack(">d", R.getrandbits(64).to_bytes(8, "big"))[0]
        return x if math.isfinite(x) else 2.5

    def rval(d):
        k = R.random()
        if d > 3 or k < 0.5:
            return R.choice([None, True, False, rnum(), rnum(), rstr(), rstr()])
        if k < 0.75:
            return [rval(d + 1) for _ in range(R.randint(0, 4))]
        return {rstr(): rval(d + 1) for _ in range(R.randint(0, 4))}

    def no_dup(pairs):
        keys = [k for k, _ in pairs]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate key")
        return dict(pairs)

    def bad_const(c):
        raise ValueError(c)

    def ref_parse(t):
        return json.loads(t, object_pairs_hook=no_dup, parse_constant=bad_const,
                          parse_float=lambda s: check_float(float(s)), parse_int=check_int)

    def check_int(s):  # at the number, as SABF: an error later in the text doesn't come first
        v = int(s)
        if not INT64_MIN <= v <= INT64_MAX:
            raise OverflowError("past int64")
        return v

    def has_surrogate(v):
        if isinstance(v, str):
            return any(0xD800 <= ord(ch) < 0xE000 for ch in v)
        if isinstance(v, list):
            return any(has_surrogate(x) for x in v)
        if isinstance(v, dict):
            return any(has_surrogate(k) or has_surrogate(x) for k, x in v.items())
        return False

    def check_float(x):
        if math.isinf(x):
            raise OverflowError("past the double range")
        return x

    def floats(v):
        if isinstance(v, float):
            yield v
        elif isinstance(v, list):
            for x in v:
                yield from floats(x)
        elif isinstance(v, dict):
            for x in v.values():
                yield from floats(x)

    cases = []
    for _ in range(n):
        v = rval(0)
        k = R.random()
        if k < 0.45:
            ind = R.choice([None, None, 0, 1, 2, 4])
            sk = R.random() < 0.3
            if any(sabf_float_text(x) != repr(x) for x in floats(v)):
                continue  # floats from 1e15 to 1e17: SABF writes 11438753425908126.0, Python 1.1438753425908126e+16
            cases.append(Case("json.text(%s, indent=%s, sort_keys=%s)" % (lit(v), lit(ind), lit(sk)),
                              lambda v=v, i=ind, s=sk: json.dumps(v, ensure_ascii=False, indent=i, sort_keys=s)))
        else:
            t = json.dumps(v, ensure_ascii=R.random() < 0.3)
            for _ in range(R.choice([0, 0, 1, 1, 2])):
                i = R.randint(0, len(t))
                op = R.random()
                c = R.choice(["{", "}", "[", "]", ",", ":", '"', "\\", "1", "-", ".", "e", " ", "\x00", "t", "n",
                              "0", "\\u00e9", "\\ud83d\\ude00", "1e400", "NaN", "99999999999999999999"])
                t = t[:i] + c + t[i:] if op < 0.5 else t[:i] + t[i + 1:] if op < 0.75 else t[:i] + c + t[i + 1:]
            try:
                if has_surrogate(ref_parse(t)):
                    continue  # a lone surrogate escape: SABF strings are always UTF-8 (a documented difference)
            except Exception:  # noqa: BLE001 - the error is compared later
                pass
            # Text that isn't JSON at all may hold a number past int64 too: which error comes first differs (SABF
            # reads "99999999999999999999e" as one bad number, Python's scanner as an int and then "e")
            try:
                json.loads(t, object_pairs_hook=lambda pairs: None, parse_constant=lambda c: None)
                also = None
            except json.JSONDecodeError:
                also = ["err", "OverflowError"] if expect(lambda t=t: ref_parse(t)) == ["err", "ValueError"] \
                    else ["err", "ValueError"]
            cases.append(Case("json.parse(%s)" % lit(t), lambda t=t: ref_parse(t), also))
    return "", cases


def gen_format(R, n):
    def spec():
        s = ""
        if R.random() < 0.3:
            s += R.choice(["", "*", "0", "x", "é", "{", "}"]) + R.choice("<>=^")
        elif R.random() < 0.3:
            s += R.choice("<>=^")
        if R.random() < 0.3:
            s += R.choice("+- ")
        if R.random() < 0.2:
            s += "#"
        if R.random() < 0.2:
            s += "0"
        if R.random() < 0.5:
            s += str(R.randint(0, 25))
        if R.random() < 0.2:
            s += R.choice([",", "_"])
        if R.random() < 0.4:
            s += "." + str(R.randint(0, 20))
        if R.random() < 0.7:
            s += R.choice("sdbBoxXeEfFgG%n")
        return s

    def value():
        k = R.random()
        if k < 0.35:
            return R.choice([0, 1, -1, 42, -12345678, INT64_MAX, INT64_MIN, R.randint(-10**12, 10**12)])
        if k < 0.7:
            return R.choice([0.0, -0.0, 1.5, -2.5, 0.125, 1e16, 1e-5, 123456.789, float("inf"), -float("inf"),
                             float("nan"), 1e300, 5e-324, 0.1, 2.675, R.uniform(-1e6, 1e6),
                             struct.unpack(">d", R.getrandbits(64).to_bytes(8, "big"))[0]])
        if k < 0.85:
            return R.choice(["", "abc", "é€", "a" * 30, "Σσ"])
        return R.choice([True, False])

    cases = []
    while len(cases) < n:
        v, sp = value(), spec()
        if "{" in sp or "}" in sp or sp.endswith("n"):  # braces end the field; 'n' uses the locale
            continue
        try:
            format(v, sp)
        except (ValueError, TypeError):
            continue  # only specs Python takes: a bad spec is a SyntaxError in SABF
        cases.append(Case('f"{%s:%s}"' % (lit(v), sp), lambda v=v, sp=sp: format(v, sp) if sp or not isinstance(v, bool)
                          else str(v).lower()))  # SABF spells them true / false
    return "", cases


def sabf_float_text(x):
    """What SABF's str(float) prints: the shortest digits, %g notation with 15 significant digits (more when needed)."""
    if math.isnan(x):
        return "nan"
    if math.isinf(x):
        return "inf" if x > 0 else "-inf"
    r = repr(x)
    neg = r.startswith("-")
    r = r.lstrip("-")
    if "e" in r:
        mant, e = r.split("e")
        e = int(e)
    else:
        mant, e = r, 0
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    digits = (ip + fp).lstrip("0")
    lead = len(ip + fp) - len((ip + fp).lstrip("0"))
    point = len(ip) - lead + e  # the decimal point is after this many digits of `digits`
    digits = digits.rstrip("0") or "0"
    if digits == "0":
        return ("-" if neg else "") + "0.0"
    exp = point - 1
    P = max(15, len(digits))
    if -4 <= exp < P:
        if point <= 0:
            s = "0." + "0" * (-point) + digits
        elif point >= len(digits):
            s = digits + "0" * (point - len(digits)) + ".0"
        else:
            s = digits[:point] + "." + digits[point:]
    else:
        s = digits[0] + ("." + digits[1:] if len(digits) > 1 else "") + "e%s%02d" % ("-" if exp < 0 else "+", abs(exp))
    return ("-" if neg else "") + s


def gen_float(R, n):
    def rfloat():
        k = R.random()
        if k < 0.3:
            return struct.unpack(">d", R.getrandbits(64).to_bytes(8, "big"))[0]
        if k < 0.5:
            return float("%de%d" % (R.randint(1, 99999), R.randint(-330, 310)))
        if k < 0.65:
            return R.choice([1.0, -1.0]) * 2.0 ** R.randint(-1074, 1023)
        if k < 0.75:
            return float(10 ** R.randint(0, 22)) * R.choice([1, -1, 3, 7])
        if k < 0.85:
            return R.uniform(-1e18, 1e18)
        return R.choice([0.0, -0.0, 5e-324, 2.2250738585072014e-308, 1.7976931348623157e308, 0.1, 0.2 + 0.1,
                         9007199254740993.0, 1e15, 1e16, 1e17, 123456789012345.6, 0.5, 2.5, 1.005, float("inf"),
                         float("nan")])

    def rtext():
        k = R.random()
        if k < 0.6:
            d = "".join(R.choice("0123456789") for _ in range(R.randint(1, 40)))
            if R.random() < 0.7:
                i = R.randint(0, len(d))
                d = d[:i] + "." + d[i:]
            if R.random() < 0.6:
                d += R.choice("eE") + R.choice(["", "+", "-"]) + str(R.randint(0, 400))
            return R.choice(["", "-", "+", " "]) + d + R.choice(["", "", " ", "\n"])
        return R.choice(["inf", "-Infinity", "nan", "NaN", "1e", ".", "1.2.3", "0x10", "1_000.5", "١٢٣.٤", "  7  ",
                         "1e-400", "1e400", "4.9e-324", "2.4703282292062327e-324", "2.4703282292062328e-324"])

    cases = []
    for _ in range(n):
        x = rfloat()
        k = R.random()
        if k < 0.4:
            cases.append(Case("str(%s)" % lit(x), lambda x=x: sabf_float_text(x)))
        elif k < 0.55:
            p = R.randint(0, 25)
            t = R.choice("feEgG")
            cases.append(Case('f"{%s:.%d%s}"' % (lit(x), p, t), lambda x=x, p=p, t=t: format(x, ".%d%s" % (p, t))))
        elif k < 0.8:
            t = rtext()
            cases.append(Case("float(%s)" % lit(t), lambda t=t: float(t)))
        else:
            nd = R.choice([None, 0, 1, 2, 5, -1, -3, R.randint(-330, 330)])
            if nd is None:
                cases.append(Case("round(%s)" % lit(x), lambda x=x: round(x)))
            else:
                cases.append(Case("round(%s, %d)" % (lit(x), nd), lambda x=x, nd=nd: round(x, nd)))
    return "", cases


def gen_number(R, n):
    def rint():
        return R.choice([0, 1, -1, 2, -7, 3, INT64_MAX, INT64_MIN, 2**53 + 1, -(2**53) - 1, R.randint(-1000, 1000),
                         R.randint(INT64_MIN, INT64_MAX), R.randint(-2**60, 2**60)])

    def rfloat():
        return R.choice([0.0, -0.0, 1.5, -2.5, 1e300, -1e-300, float("inf"), float("nan"), R.uniform(-100, 100),
                         struct.unpack(">d", R.getrandbits(64).to_bytes(8, "big"))[0], 9.2233720368547758e18])

    cases = []
    for _ in range(n):
        k = R.random()
        a, b = (rint() if R.random() < 0.6 else rfloat()), (rint() if R.random() < 0.6 else rfloat())
        if k < 0.5:
            op = R.choice(["/", "//", "%", "*", "+", "-", "<", "<=", "==", ">"])
            py = {"/": lambda a, b: a / b, "//": lambda a, b: a // b, "%": lambda a, b: a % b,
                  "*": lambda a, b: a * b, "+": lambda a, b: a + b, "-": lambda a, b: a - b,
                  "<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
                  "==": lambda a, b: a == b}[op]
            if op in ("==", "<=") and (isinstance(a, float) or isinstance(b, float)):
                continue  # float == is approximate in SABF (documented)
            cases.append(Case("%s %s %s" % (lit(a), op, lit(b)), lambda a=a, b=b, f=py: f(a, b)))
        elif k < 0.7:
            L = [rint() if R.random() < 0.4 else R.choice([rfloat(), R.uniform(-1e20, 1e20), 1e16, -1e16, 0.1])
                 for _ in range(R.randint(0, 8))]
            cases.append(Case("sum(%s)" % lit(L), lambda L=L: sum_like_sabf(L)))
        elif k < 0.85:
            x = rint()
            nd = R.choice([-1, -2, -5, -18, -19, -20, 0, 2])
            cases.append(Case("round(%d, %d)" % (x, nd), lambda x=x, nd=nd: round(x, nd)))
        else:
            x = rfloat() if R.random() < 0.5 else rint()
            f = R.choice(["int", "float", "abs"])
            cases.append(Case("%s(%s)" % (f, lit(x)), lambda x=x, f=f: {"int": int, "float": float, "abs": abs}[f](x)))
    return "", cases


def sum_like_sabf(L):
    """sum() with int overflow as an error at the point it happens, as SABF's int fast path does."""
    total = 0
    for x in L:
        if not isinstance(x, int):
            break
        total += x
        if not INT64_MIN <= total <= INT64_MAX:
            raise OverflowError
    return sum(L)


def gen_unicode(R, n):
    pool = "aAzZ ΣσςſsSkKKßŉİıǅǆǄﬁᾳῼ̇́ͅ'.ΩωΩÅÅµΜμς\U00010400\U00010428" \
           "ẞŉǰᾀΐⅠⒶªʰႠⴀꭰ\U0001e900"
    prelude = r'''
def _case(s):
    return [s.upper(), s.lower(), s.isupper(), s.islower(), s.isalpha(), s.isdigit(), s.isalnum(), s.isspace()]
'''
    cases = []
    for _ in range(n):
        k = R.random()
        if k < 0.5:
            s = "".join(R.choice(pool) for _ in range(R.randint(0, 8)))
            cases.append(Case("_case(%s)" % lit(s), lambda s=s: [s.upper(), s.lower(), s.isupper(), s.islower(),
                                                               s.isalpha(), s.isdigit(), s.isalnum(), s.isspace()]))
        elif k < 0.85:
            parts = [R.choice([b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82", b"\xf0\x9f\x98",
                               b"\x80", b"\xbf", b"\xfe", b"\xff", b"a", "é".encode(), "€".encode(),
                               "😀".encode(), b"\xe0\x80\xaf", b"\xf0\x80\x80\xaf", b"\xc2", b"\xef\xbb\xbf"])
                     for _ in range(R.randint(0, 6))]
            data = b"".join(parts)
            enc = R.choice(["utf-8", "utf-8", "ascii", "latin-1", "UTF8", "utf_8", "latin1"])
            err = R.choice(["strict", "replace", "ignore"])
            cases.append(Case("%s.decode(%s, %s)" % (lit(data), lit(enc), lit(err)),
                              lambda d=data, e=enc, r=err: d.decode(e, r)))
        else:
            s = "".join(R.choice(pool) for _ in range(R.randint(0, 6)))
            enc = R.choice(["utf-8", "ascii", "latin-1"])
            err = R.choice(["strict", "replace", "ignore"])
            cases.append(Case("%s.encode(%s, %s)" % (lit(s), lit(enc), lit(err)),
                              lambda s=s, e=enc, r=err: s.encode(e, r)))
    return prelude, cases


STR_TOKENS = ["a", "b", "ab", "A", "x", " ", "  ", "\t", "\n", "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e",
              "\x1f", "\x85", "\xa0", " ", " ", "　", "​", "é", "é", "ß", "Σ", "ς", "İ", "ı", "ﬁ",
              "€", "😀", ",", ",,", "-", "+", "0", "9", "١", "²", "Ⅻ", ".", "aé", "Σa", ""]
BYTES_TOKENS = [b"a", b"b", b"ab", b"A", b"x", b" ", b"\t", b"\n", b"\r", b"\r\n", b"\x0b", b"\x0c", b"\x1c", b"\x1d",
                b"\x1e", b"\x1f", b"\x85", b"\xa0", b"\xff", b"\x00", b",", b"-", b"+", b"0", b"9", b".", b"\xc3\xa9", b""]


def gen_strings(R, n):
    """Every str and bytes method in strings.c's table (base64: its own area), plus indexing, slicing, in, *, +, ordering, len, list."""
    def text(tokens, most=8):
        return tokens[0][:0].join(R.choice(tokens) for _ in range(R.randint(0, most)))

    def pos():  # a start/end or index: often past either end, sometimes nil
        return R.choice([None, 0, 1, 2, -1, -2, -3, 5, 20, -20, R.randint(-10, 10)])

    cases = []
    for _ in range(n):
        tokens = STR_TOKENS if R.random() < 0.65 else BYTES_TOKENS
        s = text(tokens)
        if R.random() < 0.25:  # a piece of s, so searches find something
            i = R.randint(0, len(s))
            sub = s[i:i + R.randint(0, 3)]
        else:
            sub = text(tokens, 2)
        other = sub if R.random() < 0.95 else (sub.decode("latin-1") if isinstance(sub, bytes) else sub.encode())
        m = R.choice(["split", "rsplit", "splitlines", "join", "strip", "lstrip", "rstrip", "replace", "startswith",
                      "endswith", "find", "rfind", "index", "rindex", "count", "upper", "lower", "removeprefix",
                      "removesuffix", "partition", "rpartition", "isdigit", "isalpha", "isalnum", "isspace", "isupper",
                      "islower", "ljust", "rjust", "center", "zfill", "op", "op", "op", "op"])
        args, kw = [], {}
        if m in ("split", "rsplit"):
            if R.random() < 0.6:
                args.append(other if R.random() < 0.7 else None)
                if R.random() < 0.5:
                    args.append(R.choice([-1, 0, 1, 2, 5]))
            elif R.random() < 0.5:
                kw["maxsplit"] = R.choice([-1, 0, 1, 2])
        elif m == "splitlines":
            if R.random() < 0.5:
                kw["keepends"] = R.random() < 0.5
            elif R.random() < 0.5:
                args.append(R.random() < 0.5)
        elif m == "join":
            args.append([text(tokens, 2) for _ in range(R.randint(0, 4))] + ([other] if R.random() < 0.1 else []))
        elif m in ("strip", "lstrip", "rstrip"):
            if R.random() < 0.7:
                args.append(other if R.random() < 0.8 else None)
        elif m == "replace":
            args += [other, text(tokens, 2)]
            if R.random() < 0.4:
                args.append(R.choice([-1, 0, 1, 2]))
        elif m in ("startswith", "endswith"):
            if R.random() < 0.3:
                args.append(tuple(text(tokens, 2) for _ in range(R.randint(1, 3))))
            else:
                args.append(other)
            if R.random() < 0.5:
                args.append(pos())
                if R.random() < 0.5:
                    args.append(pos())
        elif m in ("find", "rfind", "index", "rindex", "count"):
            args.append(other)
            if R.random() < 0.5:
                args.append(pos())
                if R.random() < 0.5:
                    args.append(pos())
        elif m in ("removeprefix", "removesuffix", "partition", "rpartition"):
            args.append(other)
        elif m in ("ljust", "rjust", "center"):
            args.append(R.randint(-2, 14))
            if R.random() < 0.5:
                fill = R.choice(tokens[:9] + tokens[22:24]) or tokens[0]
                args.append(fill[:1] if R.random() < 0.9 else fill * 2)
        elif m == "zfill":
            args.append(R.randint(-1, 12))
        if m != "op":
            call = ", ".join([lit(list(a) if isinstance(a, tuple) else a) for a in args] +
                             ["%s=%s" % (k, lit(v)) for k, v in kw.items()])
            cases.append(Case("%s.%s(%s)" % (lit(s), m, call),
                              lambda s=s, m=m, args=args, kw=kw: getattr(s, m)(*args, **kw)))
            continue
        t = text(tokens, 3)
        op = R.choice(["index", "slice", "in", "mul", "add", "lt", "le", "eq", "len", "list", "reversed", "sorted"])
        if op == "index":
            i = pos() or 0
            cases.append(Case("%s[%d]" % (lit(s), i), lambda s=s, i=i: s[i]))
        elif op == "slice":
            a, b, c = pos(), pos(), R.choice([None, None, 1, 2, -1, -2, 3, 0])
            cases.append(Case("%s[%s:%s:%s]" % (lit(s), lit(a), lit(b), lit(c)), lambda s=s, a=a, b=b, c=c: s[a:b:c]))
        elif op == "in":
            cases.append(Case("%s in %s" % (lit(other), lit(s)), lambda s=s, o=other: o in s))
        elif op == "mul":
            k = R.choice([-1, 0, 1, 2, 3])
            cases.append(Case("%s * %d" % (lit(s), k), lambda s=s, k=k: s * k))
        else:
            sym = {"add": "+", "lt": "<", "le": "<=", "eq": "=="}.get(op)
            if sym:
                cases.append(Case("%s %s %s" % (lit(s), sym, lit(t)),
                                  lambda s=s, t=t, f={"+": lambda a, b: a + b, "<": lambda a, b: a < b,
                                                      "<=": lambda a, b: a <= b, "==": lambda a, b: a == b}[sym]: f(s, t)))
            else:
                f = {"len": len, "list": list, "reversed": lambda x: list(reversed(x)), "sorted": sorted}[op]
                cases.append(Case("%s(%s)" % (op, lit(s)), lambda s=s, f=f: f(s)))
    return "", cases


HASHES = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"]


def gen_hash(R, n):
    """crypto's hashes and hmac against hashlib and hmac: str (as UTF-8) and bytes, lengths around the block sizes."""
    def data():
        k = R.random()
        size = R.choice([0, 1, 3, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 200, R.randint(0, 1000)])
        if k < 0.4:
            return R.getrandbits(8 * size).to_bytes(size, "big") if size else b""
        if k < 0.7:
            return "".join(R.choice(["a", "é", "😀", "\x00", " ", "Z"]) for _ in range(size))
        return R.choice(["", "abc", "Hi There", "what do ya want for nothing?", "a" * 1000])

    def raw(v):
        return v.encode() if isinstance(v, str) else v

    cases = []
    for _ in range(n):
        algo, binary = R.choice(HASHES), R.random() < 0.3
        flag = ", binary=true" if binary else (", binary=false" if R.random() < 0.1 else "")
        out = (lambda d: d.digest()) if binary else (lambda d: d.hexdigest())
        if R.random() < 0.5:
            d = data()
            cases.append(Case("crypto.%s(%s%s)" % (algo, lit(d), flag),
                              lambda d=d, a=algo, o=out: o(hashlib.new(a, raw(d)))))
        else:
            key, d = data(), data()
            given = ", algo=%s" % lit(algo) if algo != "sha256" or R.random() < 0.5 else ""
            cases.append(Case("crypto.hmac(%s, %s%s%s)" % (lit(key), lit(d), given, flag),
                              lambda k=key, d=d, a=algo, o=out: o(hmac.new(raw(k), raw(d), a))))
    return "", cases


B64_SPACE = re.compile(rb"[ \t\n\r\x0b\x0c]")


def b64_python(text, urlsafe):
    """bytes.frombase64's rules from Python's: b64decode(validate=True) after taking out ASCII whitespace; with
    urlsafe, - and _ instead of + and /, and the padding may be left out."""
    t = text.encode("ascii") if isinstance(text, str) else text  # non-ASCII text: UnicodeEncodeError, a ValueError
    t = B64_SPACE.sub(b"", t)
    if urlsafe:
        if b"+" in t or b"/" in t:
            raise ValueError("not URL-safe")
        t = t.translate(bytes.maketrans(b"-_", b"+/"))
        if b"=" not in t and len(t) % 4 in (2, 3):
            t += b"=" * (4 - len(t) % 4)
    return base64.b64decode(t, validate=True)


def gen_base64(R, n):
    """b.base64(urlsafe, pad) against b64encode / urlsafe_b64encode; bytes.frombase64 on valid and mutated text."""
    cases = []
    for _ in range(n):
        size = R.choice([0, 1, 2, 3, 4, 5, R.randint(0, 40)])
        b = R.getrandbits(8 * size).to_bytes(size, "big") if size else b""
        urlsafe = R.random() < 0.4
        if R.random() < 0.35:
            pad = R.random() < 0.7
            kw = ([("urlsafe", urlsafe)] if urlsafe or R.random() < 0.2 else []) + \
                 ([("pad", pad)] if not pad or R.random() < 0.2 else [])
            call = ", ".join("%s=%s" % (k, lit(v)) for k, v in kw)
            cases.append(Case("%s.base64(%s)" % (lit(b), call),
                              lambda b=b, u=urlsafe, p=pad: (base64.urlsafe_b64encode(b) if u else base64.b64encode(b))
                              .decode().rstrip("" if p else "=")))
            continue
        t = (base64.urlsafe_b64encode(b) if urlsafe else base64.b64encode(b)).decode()
        for _ in range(R.choice([0, 0, 1, 1, 2, 3])):  # mutations
            i = R.randint(0, len(t))
            m = R.random()
            if m < 0.3:
                t = t[:i] + R.choice([" ", "\n", "\r\n", "\t", "\x0b", "\x0c", "  \n"]) + t[i:]
            elif m < 0.45:
                t = t.rstrip("=") if R.random() < 0.7 else t + "="
            elif m < 0.6:
                t = t[:i] + "=" + t[i:]
            elif m < 0.75:
                t = t[:i] + R.choice(["*", "+", "/", "-", "_", ".", "é", "\x00", "\xa0", "A", "Ag=="]) + t[i:]
            elif m < 0.9:
                t = t[:i] + t[i + 1:]
            else:
                t = t[:i]
        text = t.encode("utf-8") if R.random() < 0.3 else t
        flag = ", urlsafe=true" if urlsafe else (", urlsafe=false" if R.random() < 0.1 else "")
        cases.append(Case("bytes.frombase64(%s%s)" % (lit(text), flag),
                          lambda t=text, u=urlsafe: b64_python(t, u)))
    return "", cases


def libxcrypt():
    """The system's crypt() (libxcrypt) through ctypes, or None: Python no longer has a crypt module."""
    name = ctypes.util.find_library("crypt")
    if not name:
        return None
    lib = ctypes.CDLL(name)
    lib.crypt.restype, lib.crypt.argtypes = ctypes.c_char_p, [ctypes.c_char_p, ctypes.c_char_p]

    def crypt(password, setting):
        r = lib.crypt(password, setting.encode())
        if not r or r.startswith(b"*"):
            raise ValueError("crypt() refused %r" % setting)
        return r.decode()
    return crypt


def gen_password(R, n):
    """crypto.password_verify against libxcrypt's crypt(): hashes it made, checked with the right password, a wrong one
    and a mutated hash (a ValueError where crypt() refuses the setting)."""
    crypt = libxcrypt()
    if not crypt:
        print("password: no libcrypt here, skipped", flush=True)
        return "", []
    bc = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    sha = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

    def password():
        size = R.choice([0, 1, 8, 31, 32, 63, 64, 65, 71, 72, 73, 100, R.randint(0, 150)])
        if R.random() < 0.5:
            return bytes(R.randint(1, 255) for _ in range(size))
        return "".join(R.choice(["a", "Z", "7", " ", "é", "😀", "$"]) for _ in range(size))

    def raw(v):
        return v.encode() if isinstance(v, str) else v

    cases = []
    while len(cases) < n:
        pw = password()
        if R.random() < 0.5:
            setting = "$2%s$%02d$%s" % (R.choice("aby"), R.choice([4, 4, 5]),
                                         "".join(R.choice(bc) for _ in range(21)) + R.choice(".Oeu"))
        else:
            rounds = R.choice([None, None, 1000, 5000, R.randint(1000, 2000)])
            setting = "$%s$%s%s" % (R.choice("56"), "" if rounds is None else "rounds=%d$" % rounds,
                                    "".join(R.choice(sha) for _ in range(R.randint(0, 16))))
        try:
            h = crypt(raw(pw), setting)
        except ValueError:
            continue
        k = R.random()
        if k < 0.2:  # a wrong password
            pw = raw(pw)[:-1] if pw and R.random() < 0.5 else raw(pw) + b"x"
        elif k < 0.4:  # a changed hash character
            i = R.randrange(len(h) - 10, len(h))
            h = h[:i] + R.choice(bc) + h[i + 1:]
        elif k < 0.5:  # a changed cost or rounds
            h = re.sub(r"^(\$2.\$)\d\d", lambda m: m.group(1) + R.choice(["03", "32", "4", "x5"]), h)
            h = re.sub(r"rounds=\d+", lambda m: R.choice(["rounds=999", "rounds=01000", "rounds=", "rounds=1e3"]), h)
        cases.append(Case("crypto.password_verify(%s, %s)" % (lit(pw), lit(h)),
                          lambda pw=raw(pw), h=h: crypt(pw, h) == h))
    return "", cases


def tlit(v):
    """v as a SABF literal, tuples as tuples (lit() writes them as lists, as other areas need)."""
    if isinstance(v, tuple):
        return "(" + tlit(v[0]) + ",)" if len(v) == 1 else "(" + ", ".join(tlit(x) for x in v) + ")"
    if isinstance(v, list):
        return "[" + ", ".join(tlit(x) for x in v) + "]"
    return lit(v)


def tnorm(v):
    """Tuples as {"t": [...]}, so a result that should be a tuple can't pass as a list."""
    if isinstance(v, tuple):
        return {"t": [tnorm(x) for x in v]}
    if isinstance(v, list):
        return [tnorm(x) for x in v]
    return v


def gen_tuples(R, n):
    """Tuple equality, order, hashing (dict keys), +, *, in, count, index, indexing, slicing, sorted/min/max, repr."""
    prelude = r"""
def _t(v):
    if type(v) == "tuple":
        return {"t": [_t(x) for x in v]}
    if type(v) == "list":
        return [_t(x) for x in v]
    return v
"""
    # floats only where == is exact in SABF too (it is approximate there: documented); no nan (x == x by identity)
    atoms = [0, 1, -1, 2, 7, INT64_MAX, INT64_MIN, True, False, None, 0.0, -0.0, 1.0, 2.5, 1e300, "", "a", "b", "ab",
             "é", b"a"]

    def elem(depth):
        k = R.random()
        if depth < 3 and k < 0.25:
            return tup(depth + 1)
        if depth < 3 and k < 0.3:
            return [elem(depth + 1) for _ in range(R.randint(0, 2))]
        return R.choice(atoms)

    def tup(depth=0):
        return tuple(elem(depth) for _ in range(R.choice([0, 1, 1, 2, 2, 3, 4])))

    def near(t):  # another tuple, often equal or sharing a prefix, so comparisons reach the interesting items
        k = R.random()
        if k < 0.2:
            return t
        if k < 0.35:  # the same values with other number types: (1,) and (1.0,) and (True,)
            swap = {1: R.choice([1.0, True]), 0: R.choice([0.0, -0.0, False]), True: 1, False: 0, 1.0: 1}
            return tuple(swap.get(x, x) if isinstance(x, (int, float)) else x for x in t)
        if k < 0.6 and t:
            cut = R.randint(0, len(t))
            return t[:cut] + tup()[:R.randint(0, 2)]
        if k < 0.7:
            return list(t)
        return tup()

    def rkey():
        t = tup(1)
        return t if R.random() < 0.85 else R.choice([1, "a", None, 1.0])

    cases = []
    for _ in range(n):
        k = R.random()
        a = tup()
        if k < 0.3:
            b = near(a)
            op = R.choice(["==", "!=", "<", "<=", ">", ">="])
            cases.append(Case("%s %s %s" % (tlit(a), op, tlit(b)), lambda e="a %s b" % op, a=a, b=b: eval(e)))
        elif k < 0.45:
            keys = [rkey() for _ in range(R.randint(1, 4))]
            keys += [near(x) if isinstance(x, tuple) else x for x in keys[:R.randint(0, len(keys))]]
            R.shuffle(keys)
            src = "{" + ", ".join("%s: %d" % (tlit(x), i) for i, x in enumerate(keys)) + "}"
            probe = near(keys[0]) if isinstance(keys[0], tuple) else keys[0]

            def py(keys=keys, probe=probe):
                d = {x: i for i, x in enumerate(keys)}
                return tnorm([[x, v] for x, v in d.items()] + [probe in d, d.get(probe)])
            cases.append(Case("_t(list(%s.items()) + [%s in %s, %s.get(%s)])" % (src, tlit(probe), src, src,
                                                                                tlit(probe)), py))
        elif k < 0.6:
            b = near(a) if R.random() < 0.8 else R.choice([[1], 1, "a"])
            m = R.choice([-1, 0, 1, 2, 3])
            op = R.choice(["{A} + {B}", "{A} * {M}", "{M} * {A}", "{A} + {A}"])
            cases.append(Case("_t(%s)" % op.format(A=tlit(a), B=tlit(b), M=m),
                              lambda op=op, a=a, b=b, m=m: tnorm(eval(op.format(A="a", B="b", M="m")))))
        elif k < 0.75:
            x = R.choice(list(a) + atoms[:12] + [tup(2)]) if a else R.choice(atoms)
            f = R.choice(["{X} in {A}", "{X} not in {A}", "{A}.count({X})", "{A}.index({X})"])
            cases.append(Case("_t(%s)" % f.format(A=tlit(a), X=tlit(x)),
                              lambda f=f, a=a, x=x: tnorm(eval(f.format(A="a", X="x")))))
        elif k < 0.88:
            i, j, st = R.randint(-5, 5), R.randint(-5, 5), R.choice([None, 1, 2, -1, -2, 0])
            if R.random() < 0.4:
                cases.append(Case("_t(%s[%d])" % (tlit(a), i), lambda a=a, i=i: tnorm(a[i])))
            else:
                sl = "%d:%d%s" % (i, j, "" if st is None else ":%d" % st)
                cases.append(Case("_t(%s[%s])" % (tlit(a), sl), lambda a=a, sl=sl: tnorm(eval("a[%s]" % sl))))
        elif k < 0.96:
            L = [near(a) if R.random() < 0.5 else tup() for _ in range(R.randint(1, 4))]
            f = R.choice(["sorted", "min", "max", "len", "tuple", "list"])
            arg = L if f in ("sorted", "min", "max") else a
            cases.append(Case("_t(%s(%s))" % (f, tlit(arg)), lambda f=f, arg=arg: tnorm(eval(f)(arg))))
        else:  # repr where both print alike: ints, nesting
            def ints(d):
                return tuple(ints(d + 1) if d < 2 and R.random() < 0.3 else R.randint(-9, 99)
                             for _ in range(R.choice([0, 1, 2, 3])))
            t = ints(0)
            cases.append(Case("repr(%s)" % tlit(t), lambda t=t: repr(t)))
    return prelude, cases


AREAS = {"re": gen_re, "ip": gen_ip, "struct": gen_struct, "time": gen_time, "json": gen_json,
         "format": gen_format, "float": gen_float, "number": gen_number, "unicode": gen_unicode,
         "strings": gen_strings, "hash": gen_hash, "base64": gen_base64, "password": gen_password,
         "tuples": gen_tuples}

# Every code point at once, outside the batch machinery: properties and case maps from SABF's tables against Python's.
TABLES_SAB = r'''
def b(x):
    return "1" if x else "0"
for i in range(0x110000):
    if 0xd800 <= i and i < 0xe000:
        continue
    c = chr(i)
    u, l = c.upper(), c.lower()
    f = b(c.isalpha()) + b(c.isdigit()) + b(c.isalnum()) + b(c.isspace()) + b(c.isupper()) + b(c.islower())
    n = ""
    if c.isdigit():
        try:
            n = str(int(c))
        except ValueError:
            n = "E"
    if u != c or l != c or f != "000000" or n != "":
        print(i, [ord(x) for x in u], [ord(x) for x in l], f, n)
'''


def tables_python():
    out = []
    for i in range(0x110000):
        if 0xd800 <= i < 0xe000:
            continue
        c = chr(i)
        u, ll = c.upper(), c.lower()
        f = "".join("1" if x else "0" for x in (c.isalpha(), c.isdigit(), c.isalnum(), c.isspace(), c.isupper(),
                                                 c.islower()))
        nn = ""
        if c.isdigit():
            try:
                nn = str(int(c))
            except ValueError:
                nn = "E"
        if u != c or ll != c or f != "000000" or nn != "":
            out.append("%d %s %s %s %s" % (i, [ord(x) for x in u], [ord(x) for x in ll], f, nn))
    return out


def run_tables(sabf, env, out_dir):
    with tempfile.NamedTemporaryFile("w", suffix=".sab", delete=False, encoding="utf-8") as f:
        f.write(TABLES_SAB)
        path = f.name
    try:
        p = subprocess.run([sabf, path], capture_output=True, env=env, timeout=600)
    finally:
        os.unlink(path)
    got = p.stdout.decode("utf-8", "replace").split("\n")
    if got and got[-1] == "":
        got.pop()
    want = tables_python()
    diffs = [(w, g) for w, g in zip(want, got) if w != g]
    if len(want) != len(got):
        diffs.append(("%d lines" % len(want), "%d lines" % len(got)))
    with open(os.path.join(out_dir, "tables.txt"), "w", encoding="utf-8") as f:
        for w, g in diffs:
            f.write("python: %s\nsabf:   %s\n\n" % (w, g))
    print("tables: %d code points with properties, %d differ" % (len(want), len(diffs)))
    return len(diffs)


def run_casefold(sabf, env, out_dir):
    """Every pair of code points related by case: does re.I match one with the other, as a literal and in a class."""
    pairs = set()
    for c in range(0x110000):
        if 0xD800 <= c < 0xE000:
            continue
        ch = chr(c)
        for d in {ch.lower(), ch.upper(), ch.upper().lower(), ch.lower().upper(), ch.casefold(), ch.swapcase(),
                  ch.lower()[:1], ch.upper()[:1], ch.casefold()[:1], ch.lower()[:1].upper(), ch.upper()[:1].lower()}:
            if len(d) == 1 and d != ch:
                pairs.update({(ch, d), (d, ch)})
    pairs = sorted(pairs)
    want = ["%d %d %d %d" % (ord(a), ord(b), bool(re.fullmatch(re.escape(a), b, re.I)),
                             bool(re.fullmatch("[" + re.escape(a) + "]", b, re.I))) for a, b in pairs]
    src = "pairs = " + json.dumps([[ord(a), ord(b)] for a, b in pairs]) + """
for p in pairs:
    a = chr(p[0])
    b = chr(p[1])
    x = re.fullmatch(re.escape(a), b, re.I) != nil
    y = re.fullmatch("[" + re.escape(a) + "]", b, re.I) != nil
    print(p[0], p[1], 1 if x else 0, 1 if y else 0)
"""
    with tempfile.NamedTemporaryFile("w", suffix=".sab", delete=False, encoding="utf-8") as f:
        f.write(src)
        path = f.name
    try:
        got = subprocess.run([sabf, path], capture_output=True, env=env, timeout=600).stdout.decode().split("\n")[:-1]
    finally:
        os.unlink(path)
    diffs = [(w, g) for w, g in zip(want, got) if w != g]
    if len(want) != len(got):
        diffs.append(("%d lines" % len(want), "%d lines" % len(got)))
    with open(os.path.join(out_dir, "casefold.txt"), "w", encoding="utf-8") as f:
        for w, g in diffs:
            f.write("python: %s\nsabf:   %s\n\n" % (w, g))
    print("casefold: %d pairs, %d differ" % (len(want), len(diffs)))
    return len(diffs)


EXHAUSTIVE = {"tables": run_tables, "casefold": run_casefold}


def main():
    argv = sys.argv[1:]
    sabf, seed, count, out_dir = "./sabf", 1, 2000, "fuzz-out"
    areas = []
    while argv:
        a = argv.pop(0)
        if a == "--sabf":
            sabf = argv.pop(0)
        elif a == "--seed":
            seed = int(argv.pop(0))
        elif a == "-n":
            count = int(argv.pop(0))
        elif a == "--out":
            out_dir = argv.pop(0)
        elif a in AREAS or a in EXHAUSTIVE:
            areas.append(a)
        else:
            sys.exit("unknown area or option %r (areas: %s)" % (a, " ".join(list(AREAS) + list(EXHAUSTIVE))))
    areas = areas or list(AREAS) + list(EXHAUSTIVE)
    os.makedirs(out_dir, exist_ok=True)
    signal.signal(signal.SIGALRM, on_alarm)
    env = dict(os.environ, TZ="UTC")
    env.pop("TZDIR", None)
    total_diff = 0
    for area in areas:
        if area in EXHAUSTIVE:
            total_diff += EXHAUSTIVE[area](sabf, env, out_dir)
            continue
        R = random.Random("%s-%d" % (area, seed))
        prelude, cases = AREAS[area](R, count)
        want = [expect(c.py) for c in cases]
        slow = sum(w is None for w in want)
        cases = [c for c, w in zip(cases, want) if w is not None]
        want = [w for w in want if w is not None]
        got = run_batch(sabf, cases, prelude, env)
        diffs = [(c, w, g) for c, w, g in zip(cases, want, got) if w != g and g != c.also]
        with open(os.path.join(out_dir, "%s-%d.txt" % (area, seed)), "w", encoding="utf-8", errors="backslashreplace") as f:
            for c, w, g in diffs:
                f.write("%s\n  python: %s\n  sabf:   %s\n\n" % (c.sabf, json.dumps(w, ensure_ascii=False),
                                                              json.dumps(g, ensure_ascii=False)))
        print("%s seed %d: %d cases, %d differ%s" % (area, seed, len(cases), len(diffs),
                                                    ", %d too slow in Python" % slow if slow else ""), flush=True)
        total_diff += len(diffs)
    return 1 if total_diff else 0


if __name__ == "__main__":
    sys.exit(main())
