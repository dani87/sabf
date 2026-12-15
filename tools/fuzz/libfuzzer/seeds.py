#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
"""Writes seed inputs for the libFuzzer targets that need a shape random bytes rarely hit.

    python3 -I tools/fuzz/libfuzzer/seeds.py DIR      # DIR/http, DIR/dbus, DIR/tzif, DIR/password, DIR/age

Each input is what the target expects: for http and dbus, what the driver's server sends follows the first NUL; for
password, the hash string does. The age seeds are the age files of the CCTV vectors in test/age_vectors.
"""
import os
import struct
import sys

# ---- http: URL NUL response ----

HTTP = {
    "length": b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nContent-Type: application/json\r\n\r\n{\"a\": [1, 2]}",
    "chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\nT: v\r\n\r\n",
    "redirect": b"http://fuzz/a?b=1\0HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n",
    "close": b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 404 Not Found\r\nX: a\r\nX: b\r\n\r\nbody until close",
    "url": b"https://user:pw@fuzz:8443/p%20q#f\0HTTP/1.1 200 OK\r\n\r\n",
    "elsewhere": b"http://[::1]:80/\0HTTP/1.1 301 Moved\r\nLocation: https://other.example/x\r\n\r\n",
}

# ---- password: password NUL hash (low costs: the target skips high ones) ----

PASSWORD = {
    "bcrypt": b"\0$2b$04$abcdefghijklmnopqrstuubyCG3zY1GIXMyxfivm.ClDiInHzxjiq",
    "bcrypt-2y": b"aaaaaaaa\0$2y$04$abcdefghijklmnopqrstuuBzzIgyKkz7xMWYSzkIjUSnxEQFQ0WNe",
    "sha512": b"secret\0$6$rounds=1000$$ItXvd09GbF48UthMn1jgF27i.UiFK6lQrMQFgQ..At.nPPv1mKG8frk6rDmddXVUHVAV"
              b".2.X7lBqxtKoTwrXx0",
    "sha256": b"secret\0$5$saltstring$C3o4O1TC6aRHF4FI.QSZMXtHbaj2gSXr4sUc/3NcUi.",
    "yescrypt": b"x\0$y$j9T$abcdefgh$9WNEpu8Mx2S4KNGvbVWKM6clOSoY6.YEl7AYF4DGV04",
}

# ---- dbus: WHAT NUL bus bytes ----


class W:
    """D-Bus marshalling; offsets count from the start of the buffer (header and body both start 8-aligned)."""

    def __init__(self, big=False):
        self.b = bytearray()
        self.e = ">" if big else "<"

    def pad(self, a):
        self.b += b"\0" * (-len(self.b) % a)

    def y(self, v):
        self.b.append(v)

    def u(self, v):
        self.pad(4)
        self.b += struct.pack(self.e + "I", v)

    def t(self, v):
        self.pad(8)
        self.b += struct.pack(self.e + "Q", v)

    def s(self, v):
        e = v.encode()
        self.u(len(e))
        self.b += e + b"\0"

    def g(self, v):
        e = v.encode()
        self.y(len(e))
        self.b += e + b"\0"

    def array(self, align, items):  # items: callables writing one element each
        self.u(0)
        at = len(self.b)
        self.pad(align)
        start = len(self.b)
        for f in items:
            f()
        self.b[at - 4:at] = struct.pack(self.e + "I", len(self.b) - start)

    def variant(self, sig, f):
        self.g(sig)
        f()


def value(w, sig, v):
    {"s": w.s, "o": w.s, "u": w.u, "t": w.t, "g": w.g}[sig](v)


def message(kind, reply_serial, sig, body, big=False, error=None):
    """kind: 2 method return, 3 error, 4 signal; body: a function writing it to a W."""
    bw = W(big)
    if body:
        body(bw)
    h = W(big)
    h.y(ord("B" if big else "l"))
    h.y(kind)
    h.y(1)  # flags: no reply expected
    h.y(1)  # version
    h.u(len(bw.b))
    h.u(1000 + reply_serial)  # our serial
    fields = [(5, "u", reply_serial), (7, "s", "org.freedesktop.systemd1")]
    if sig:
        fields.append((8, "g", sig))
    if error:
        fields.append((4, "s", error))
    if kind == 4:
        fields = [(1, "o", "/org/freedesktop/systemd1"), (2, "s", "org.freedesktop.systemd1.Manager"),
                  (3, "s", "UnitNew")] + fields[1:]
    h.array(8, [lambda c=c, s_=s_, v=v: (h.pad(8), h.y(c), h.variant(s_, lambda: value(h, s_, v)))
                for c, s_, v in fields])
    h.pad(8)
    return bytes(h.b + bw.b)


AUTH = b"OK 0123456789abcdef0123456789abcdef\r\n"


def hello(big=False):
    return message(2, 1, "s", lambda w: w.s(":1.42"), big)


def get_reply(serial, sig, v, big=False):
    return message(2, serial, "v", lambda w: w.variant(sig, lambda: value(w, sig, v)), big)


def unit_props(w):
    props = [("Id", "s", "fuzz.service"), ("Description", "s", "Fuzz"), ("LoadState", "s", "loaded"),
             ("ActiveState", "s", "active"), ("SubState", "s", "running"), ("UnitFileState", "s", "enabled"),
             ("StateChangeTimestamp", "t", 1700000000123456), ("FragmentPath", "s", "/etc/systemd/x.service")]
    items = [lambda n=n, s_=s_, v=v: (w.pad(8), w.s(n), w.variant(s_, lambda: value(w, s_, v)))
             for n, s_, v in props]
    # one the reader skips: an array of strings
    items.append(lambda: (w.pad(8), w.s("Names"), w.variant("as", lambda: w.array(4, [lambda: w.s("a"),
                                                                                       lambda: w.s("b")]))))
    w.array(8, items)


def unit_stream(big=False, signal=False):
    out = AUTH + hello(big)
    if signal:
        out += message(4, 0, "so", lambda w: (w.s("x.service"), w.s("/x")), big)
    out += message(2, 2, "o", lambda w: w.s("/org/freedesktop/systemd1/unit/fuzz_2eservice"), big)
    out += message(2, 3, "a{sv}", unit_props, big)
    out += get_reply(4, "s", "success", big)
    out += get_reply(5, "u", 1234, big)
    out += get_reply(6, "u", 2, big)
    out += get_reply(7, "t", 123456, big)
    return out


def units_stream():
    def rows(w):
        def row(name):
            return lambda: (w.pad(8), w.s(name), w.s("desc"), w.s("loaded"), w.s("active"), w.s("running"),
                            w.s(""), w.s("/u/" + name.replace(".", "_")), w.u(0), w.s(""), w.s("/"))
        w.array(8, [row("b.service"), row("a.socket")])
    return AUTH + hello() + message(2, 2, "a(ssssssouso)", rows)


DBUS = {
    "unit": b"unit\0" + unit_stream(),
    "unit-big": b"unit\0" + unit_stream(big=True),
    "unit-signal": b"unit\0" + unit_stream(signal=True),
    "unit-missing": b"unit\0" + AUTH + hello() + message(
        3, 2, "s", lambda w: w.s("Unit fuzz.service not found."), error="org.freedesktop.systemd1.NoSuchUnit"),
    "units": b"units\0" + units_stream(),
}


# ---- tzif: zone files from the system (skipped where there are none) ----

ZONES = ["Europe/Berlin", "America/New_York", "Australia/Lord_Howe", "Asia/Kolkata", "America/Sao_Paulo",
         "Pacific/Chatham", "Africa/Casablanca", "Etc/GMT+5", "UTC"]


def tzif():
    out = {}
    for z in ZONES:
        path = os.path.join(os.environ.get("TZDIR") or "/usr/share/zoneinfo", z)
        if os.path.isfile(path):
            with open(path, "rb") as f:
                out[z.replace("/", "-")] = f.read()
    return out


def age():
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "test", "age_vectors")
    seeds = {}
    for name in sorted(os.listdir(d)):
        if name != "README.md":
            with open(os.path.join(d, name), "rb") as f:
                seeds[name] = f.read().partition(b"\n\n")[2]
    return seeds


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: seeds.py DIR")
    for target, seeds in (("http", HTTP), ("dbus", DBUS), ("tzif", tzif()), ("password", PASSWORD), ("age", age())):
        d = os.path.join(sys.argv[1], target)
        os.makedirs(d, exist_ok=True)
        for name, data in seeds.items():
            with open(os.path.join(d, "seed-" + name), "wb") as f:
                f.write(data)


if __name__ == "__main__":
    main()
