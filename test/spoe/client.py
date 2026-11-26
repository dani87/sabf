# HAProxy's side of SPOP for test/spoe.sab: connects to serve.spoe() on a unix socket, sends HELLO / NOTIFY /
# DISCONNECT frames and prints what comes back, decoded. Arguments: socket path, the server's pid, and the
# part to run ("dict" or "fn"); it sends the server SIGTERM at the end.
import os, signal, socket, struct, sys, time

sock_path, server, part = sys.argv[1], int(sys.argv[2]), sys.argv[3]

NULL, BOOL, INT32, UINT32, INT64, UINT64, IPV4, IPV6, STR, BIN = range(10)
NAMES = {101: "AGENT-HELLO", 102: "AGENT-DISCONNECT", 103: "ACK"}
SCOPES = ["proc", "sess", "txn", "req", "res"]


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
    b = s if isinstance(s, bytes) else s.encode()
    return varint(len(b)) + b


def typed(kind, v=None):
    if kind == NULL:
        return bytes([NULL])
    if kind == BOOL:
        return bytes([BOOL | (0x10 if v else 0)])
    if kind in (INT32, UINT32, INT64, UINT64):
        return bytes([kind]) + varint(v & 0xFFFFFFFFFFFFFFFF)
    if kind in (IPV4, IPV6):
        return bytes([kind]) + socket.inet_pton(socket.AF_INET if kind == IPV4 else socket.AF_INET6, v)
    return bytes([kind]) + text(v)


def frame(ftype, payload, stream=0, fid=0, flags=1):
    body = bytes([ftype]) + struct.pack(">I", flags) + varint(stream) + varint(fid) + payload
    return struct.pack(">I", len(body)) + body


def hello(size=16380, versions="2.0", healthcheck=False):
    kv = text("supported-versions") + typed(STR, versions) + text("max-frame-size") + typed(UINT32, size)
    kv += text("capabilities") + typed(STR, "pipelining")
    if healthcheck:
        kv += text("healthcheck") + typed(BOOL, True)
    return frame(1, kv)


def message(name, args):
    out = text(name) + bytes([len(args)])
    for arg_name, kind, v in args:
        out += text(arg_name) + typed(kind, v)
    return out


def notify(messages, stream=1, fid=1):
    return frame(3, b"".join(message(n, a) for n, a in messages), stream, fid)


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

    def bytes(self):
        n = self.varint()
        self.i += n
        return self.d[self.i - n:self.i]

    def typed(self):
        t = self.byte()
        kind = t & 15
        if kind == NULL:
            return None
        if kind == BOOL:
            return bool(t & 0x10)
        if kind in (INT32, UINT32, INT64, UINT64):
            v = self.varint()
            return v - (1 << 64) if kind == INT64 and v >= 1 << 63 else v
        if kind == IPV4:
            self.i += 4
            return "ip " + socket.inet_ntop(socket.AF_INET, self.d[self.i - 4:self.i])
        if kind == IPV6:
            self.i += 16
            return "ip " + socket.inet_ntop(socket.AF_INET6, self.d[self.i - 16:self.i])
        if kind == STR:
            return self.bytes().decode()
        return self.bytes()


class Conn(socket.socket):
    pending = b""


def connect():
    for _ in range(1000):
        try:
            s = Conn(socket.AF_UNIX)
            s.connect(sock_path)
            s.settimeout(10)
            return s
        except OSError:
            time.sleep(0.02)
    raise SystemExit("no server")


def recv_frame(s):
    while len(s.pending) < 4 or len(s.pending) < 4 + struct.unpack(">I", s.pending[:4])[0]:
        chunk = s.recv(65536)
        if not chunk:
            return None
        s.pending += chunk
    n = struct.unpack(">I", s.pending[:4])[0]
    body, s.pending = s.pending[4:4 + n], s.pending[4 + n:]
    return body


def show(s):
    body = recv_frame(s)
    if body is None:
        print("  closed")
        return
    r = Reader(body)
    ftype = r.byte()
    flags = struct.unpack(">I", body[1:5])[0]
    r.i = 5
    stream, fid = r.varint(), r.varint()
    parts = [NAMES.get(ftype, str(ftype))]
    if flags != 1:
        parts.append("flags=%d" % flags)
    if ftype == 103:
        parts.append("%d/%d" % (stream, fid))
        while r.i < len(body):
            action, nargs = r.byte(), r.byte()
            scope = SCOPES[r.byte()]
            name = r.bytes().decode()
            if action == 1 and nargs == 3:
                parts.append("set %s.%s=%r" % (scope, name, r.typed()))
            elif action == 2 and nargs == 2:
                parts.append("unset %s.%s" % (scope, name))
            else:
                parts.append("?action %d/%d" % (action, nargs))
        if len(parts) == 2:
            parts.append("(no actions)")
    else:
        while r.i < len(body):
            key = r.bytes().decode()
            parts.append("%s=%r" % (key, r.typed()))
    print("  " + " ".join(parts))


def session(size=16380):
    s = connect()
    s.sendall(hello(size))
    recv_frame(s)  # AGENT-HELLO
    return s


def closed(s):
    try:
        return s.recv(1) == b""
    except OSError:
        return True


if part == "dict":
    print("health check: AGENT-HELLO, then closed")
    s = connect()
    s.sendall(hello(healthcheck=True))
    show(s)
    show(s)

    print("hello with a larger max-frame-size: capped at 1 MiB")
    s = connect()
    s.sendall(hello(size=100000000))
    show(s)

    print("every type of argument")
    s.sendall(notify([("check", [
        ("ip", IPV4, "10.1.2.3"), ("v6", IPV6, "2001:db8::1"), ("path", STR, "/admin"), ("n", INT64, -5),
        ("u", UINT32, 7), ("i", INT32, (1 << 32) - 3), ("yes", BOOL, True), ("no", BOOL, False),
        ("blob", BIN, b"\x00\xff"), ("nothing", NULL, None), ("", STR, "unnamed"), ("big", INT64, 1 << 40)])],
        stream=7, fid=300))
    show(s)

    print("every type of answer, scopes, unset")
    s.sendall(notify([("answers", [])], stream=8, fid=1))
    show(s)

    print("nil and {}: no actions; a message without a handler: ignored")
    s.sendall(notify([("nothing", []), ("unknown", [("x", INT32, 1)]), ("empty", [])], stream=9, fid=2))
    show(s)

    print("several messages in one frame, one failing: its variables dropped, error set")
    s.sendall(notify([("check", [("ip", IPV4, "192.168.0.1")]), ("fail", []), ("answers", [])], stream=10, fid=3))
    show(s)

    print("wrong answers: error")
    for name in ["float", "badname", "badkey", "list", "timeout"]:
        s.sendall(notify([(name, [])], stream=11, fid=4))
        show(s)
    s.sendall(notify([("check", [("u", UINT64, 1 << 63)])], stream=11, fid=5))
    show(s)

    print("pipelined: two frames sent before reading; answered in order")
    s.sendall(notify([("count", [])], stream=12, fid=1) + notify([("count", [])], stream=13, fid=1))
    show(s)
    show(s)

    print("an answer past max-frame-size: error")
    small = session(size=300)
    small.sendall(notify([("large", [])], stream=1, fid=1))
    show(small)
    small.close()

    print("protocol errors: AGENT-DISCONNECT, then closed")
    for name, data in [
            ("NOTIFY first", notify([("check", [])])),
            ("version 1.0 only", hello(versions="1.0")),
            ("versions offered", hello(versions=" 2.0x, 3.0")),
            ("no FIN (fragmented)", frame(1, b"", flags=0)),
            ("max-frame-size 100", hello(size=100)),
            ("HTTP", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")]:
        print(" ", name)
        t = connect()
        t.sendall(data)
        show(t)
        show(t)
        t.close()
    t = session()
    print("  a frame past max-frame-size")
    t.sendall(struct.pack(">I", 20000) + b"\x03" * 100)
    show(t)
    t.close()
    t = session()
    print("  a broken NOTIFY")
    t.sendall(frame(3, text("check") + bytes([2]) + text("a") + bytes([STR, 50]) + b"short"))
    show(t)
    t.close()
    t = session()
    print("  unknown frame types are ignored")
    t.sendall(frame(50, b"\x01\x02") + notify([("nothing", [])]))
    show(t)
    t.close()

    print("HAPROXY-DISCONNECT: answered and closed; an error is reported")
    t = session()
    t.sendall(frame(2, text("status-code") + typed(UINT32, 0) + text("message") + typed(STR, "")))
    show(t)
    show(t)
    t = session()
    t.sendall(frame(2, text("status-code") + typed(UINT32, 2) + text("message") + typed(STR, "time\x1bout")))  # its control character is escaped in the log
    show(t)
    show(t)

    print("half-close: the complete frames are answered, the partial one dropped, then closed")
    t = session()
    t.sendall(notify([("timeout", [])], stream=20, fid=1))  # keeps the agent busy until the rest and the end are in
    time.sleep(0.1)
    t.sendall(notify([("nothing", [])], stream=21, fid=1) + notify([("nothing", [])], stream=22, fid=1)[:9])
    t.shutdown(socket.SHUT_WR)
    show(t)
    show(t)
    show(t)

    print("stop: idle connections get AGENT-DISCONNECT")
    os.kill(server, signal.SIGTERM)
    show(s)
    show(s)
else:
    print("one function for every message")
    s = session()
    s.sendall(notify([("first", [("a", INT32, 1)]), ("second", [("", STR, "x"), ("", STR, "y")])]))
    show(s)
    os.kill(server, signal.SIGTERM)
    show(s)
