# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# The proxy for docs examples marked <!-- needs: proxy -->: python3 -I tools/doc_proxy.py COMMAND...
# Run by tools/doctest.py in the example's directory, inside a new network namespace, so the ports are always free.
# It brings lo up, starts COMMAND (a serve.auth(), serve.spoe() or serve.http() script), plays the reverse proxy (for
# serve.http() the client) that asks it, sends it SIGTERM and exits with its exit code. COMMAND shares our stdout
# and stderr, and sabf writes each print at once, so what a hook prints comes before the line for its answer.
#
# ./requests.txt: serve.auth() or serve.http() on 127.0.0.1:9000 gets the requests, as nginx's auth_request would send
# them. A line "METHOD TARGET" starts a request, and the "Name: value" lines after it are its headers. Printed for
# each: "METHOD TARGET -> STATUS", then the answer's headers (but Content-Length and Connection) and its body, indented.
#
# ./messages.txt: serve.spoe() on 127.0.0.1:12345 gets one NOTIFY frame per line, as HAProxy would send it, after a
# HELLO. A line is "MESSAGE name=value ...", split as the shell would: a value that is an IP address goes as
# one, an integer as an int64, true/false as a bool, anything else as a string. Printed for each: "MESSAGE ->"
# and the ACK's actions, set-var(scope.sabf.NAME) VALUE or unset-var(scope.sabf.NAME), as HAProxy would name
# the variables with "option var-prefix sabf".
import fcntl, ipaddress, os, shlex, signal, socket, struct, subprocess, sys, time

NULL, BOOL, INT32, UINT32, INT64, UINT64, IPV4, IPV6, STR, BIN = range(10)
SCOPES = ["proc", "sess", "txn", "req", "res"]


AUTH, SPOE = ("127.0.0.1", 9000), ("127.0.0.1", 12345)


def connect(addr):
    s = socket.socket(socket.AF_INET)
    s.settimeout(10)
    s.connect(addr)
    return s


def lo_up():
    """Sets lo up, as `ip link set lo up` does (SIOCGIFFLAGS, SIOCSIFFLAGS)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, struct.pack("16sH", b"lo", 0)))[1]
        fcntl.ioctl(s, 0x8914, struct.pack("16sH", b"lo", flags | 1))


def listening(addr):
    try:
        connect(addr).close()
        return True
    except OSError:
        return False


# ---- serve.auth ----

def requests(text):
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if ": " in line and out and not line.split(": ", 1)[0].count(" "):
            out[-1][2].append(line.split(": ", 1))
        else:
            method, target = line.split()
            out.append((method, target, []))
    return out


def ask(method, target, headers):
    s = connect(AUTH)
    head = "%s %s HTTP/1.1\r\nHost: auth\r\n" % (method, target)
    head += "".join("%s: %s\r\n" % (n, v) for n, v in headers) + "Connection: close\r\n\r\n"
    s.sendall(head.encode())
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    print("%s %s -> %s" % (method, target, lines[0].split()[1]), flush=True)
    for line in lines[1:]:
        if line.split(":")[0].lower() not in ("content-length", "connection"):
            print("  " + line, flush=True)
    if body:
        print("  " + repr(body.decode("utf-8", "replace")), flush=True)


# ---- serve.spoe ----

def varint(v):
    if v < 240:
        return bytes([v])
    out = [(v | 240) & 0xFF]
    v = (v - 240) >> 4
    while v >= 128:
        out.append((v | 128) & 0xFF)
        v = (v - 128) >> 7
    out.append(v)
    return bytes(out)


def text(s):
    b = s.encode()
    return varint(len(b)) + b


def typed(v):
    if isinstance(v, bool):
        return bytes([BOOL | (0x10 if v else 0)])
    if isinstance(v, int):
        return bytes([INT64]) + varint(v & 0xFFFFFFFFFFFFFFFF)
    if isinstance(v, ipaddress.IPv4Address):
        return bytes([IPV4]) + v.packed
    if isinstance(v, ipaddress.IPv6Address):
        return bytes([IPV6]) + v.packed
    return bytes([STR]) + text(v)


def value(s):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        pass
    if s in ("true", "false"):
        return s == "true"
    try:
        return int(s)
    except ValueError:
        return s


def frame(ftype, payload, stream=0, fid=0):
    body = bytes([ftype]) + struct.pack(">I", 1) + varint(stream) + varint(fid) + payload
    return struct.pack(">I", len(body)) + body


class Frames:
    def __init__(self, s):
        self.s, self.pending = s, b""

    def next(self):
        while len(self.pending) < 4 or len(self.pending) < 4 + struct.unpack(">I", self.pending[:4])[0]:
            chunk = self.s.recv(65536)
            if not chunk:
                raise SystemExit("doc_proxy: the agent closed the connection")
            self.pending += chunk
        n = struct.unpack(">I", self.pending[:4])[0]
        body, self.pending = self.pending[4:4 + n], self.pending[4 + n:]
        return Reader(body)


class Reader:
    def __init__(self, data):
        self.d, self.i = data, 0

    def byte(self):
        self.i += 1
        return self.d[self.i - 1]

    def varint(self):
        v = self.byte()
        if v < 240:
            return v
        shift = 4
        while True:
            b = self.byte()
            v += b << shift
            shift += 7
            if b < 128:
                return v

    def raw(self):
        n = self.varint()
        self.i += n
        return self.d[self.i - n:self.i]

    def typed(self):
        t = self.byte()
        kind = t & 15
        if kind == NULL:
            return "nil"
        if kind == BOOL:
            return "true" if t & 0x10 else "false"
        if kind in (INT32, UINT32, INT64, UINT64):
            v = self.varint()
            return str(v - (1 << 64) if kind == INT64 and v >= 1 << 63 else v)
        if kind in (IPV4, IPV6):
            n = 4 if kind == IPV4 else 16
            self.i += n
            return str(ipaddress.ip_address(self.d[self.i - n:self.i]))
        if kind == STR:
            return '"%s"' % self.raw().decode()
        return "bytes " + self.raw().hex()


def notify(s, frames, line, fid):
    words = shlex.split(line)
    args = [w.split("=", 1) for w in words[1:]]
    msg = text(words[0]) + bytes([len(args)]) + b"".join(text(n) + typed(value(v)) for n, v in args)
    s.sendall(frame(3, msg, 1, fid))
    r = frames.next()
    ftype = r.byte()
    r.i += 4
    r.varint()
    r.varint()
    if ftype != 103:
        raise SystemExit("doc_proxy: frame type %d instead of an ACK" % ftype)
    actions = []
    while r.i < len(r.d):
        action, nargs = r.byte(), r.byte()
        scope = SCOPES[r.byte()]
        name = r.raw().decode()
        if action == 1 and nargs == 3:
            actions.append("set-var(%s.sabf.%s) %s" % (scope, name, r.typed()))
        else:
            actions.append("unset-var(%s.sabf.%s)" % (scope, name))
    print(words[0] + " -> " + (", ".join(actions) or "nothing"), flush=True)


def spoe(lines):
    s = connect(SPOE)
    frames = Frames(s)
    s.sendall(frame(1, text("supported-versions") + typed("2.0") + text("max-frame-size") +
                    bytes([UINT32]) + varint(16380) + text("capabilities") + typed("pipelining")))
    if frames.next().byte() != 101:
        raise SystemExit("doc_proxy: no AGENT-HELLO")
    for fid, line in enumerate(lines, 1):
        notify(s, frames, line, fid)
    s.sendall(frame(2, text("status-code") + bytes([UINT32]) + varint(0) + text("message") + typed("")))
    s.close()


def main():
    if os.path.exists("requests.txt"):
        addr, work = AUTH, lambda: [ask(*r) for r in requests(open("requests.txt").read())]
    elif os.path.exists("messages.txt"):
        lines = [l for l in open("messages.txt").read().splitlines() if l.strip()]
        addr, work = SPOE, lambda: spoe(lines)
    else:
        raise SystemExit("doc_proxy: neither requests.txt nor messages.txt")
    lo_up()
    child = subprocess.Popen(sys.argv[1:])
    deadline = time.monotonic() + 20
    while not listening(addr):
        if child.poll() is not None:
            sys.exit(child.returncode if child.returncode >= 0 else 128 - child.returncode)
        if time.monotonic() > deadline:
            child.kill()
            raise SystemExit("doc_proxy: nothing listens on %s:%d" % addr)
        time.sleep(0.02)
    try:
        work()
    finally:
        if child.poll() is None:
            child.send_signal(signal.SIGTERM)
        code = child.wait(30)
    sys.exit(code if code >= 0 else 128 - code)


main()
