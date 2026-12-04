# SPDX-License-Identifier: GPL-3.0-only
# A fake TLS server for test/tls_bad_hello.sab: python3 test/http/bad_hello.py DIR
# Listens on 127.0.0.1 and answers a ClientHello with a TLS 1.2 ServerHello (no supported_versions extension) whose
# legacy_version is 0x0304, TLS 1.3's number. A client must refuse that with a protocol_version alert (Mbed TLS before
# 3.6.8 went on with the handshake: CVE-2026-115490). Writes its port to DIR/port, what the client sent after the
# ServerHello to DIR/reply as "alert LEVEL DESCRIPTION", "closed", "nothing" (it waited for the rest of the handshake:
# the old behaviour) or "other TYPE", and exits after one connection or 60 seconds.
import os, socket, struct, sys

DIR = sys.argv[1]


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            return None
        data += part
    return data


def read_record(conn):
    head = read_exact(conn, 5)
    if head is None:
        return None, None
    body = read_exact(conn, struct.unpack(">H", head[3:5])[0])
    return head[0], body


def server_hello(client_hello):
    # ClientHello: type(1) length(3) version(2) random(32) session_id(1+n) cipher_suites(2+n) ...
    pos = 4 + 2 + 32
    sid_len = client_hello[pos]
    session_id = client_hello[pos + 1:pos + 1 + sid_len]
    pos += 1 + sid_len
    suites_len = struct.unpack(">H", client_hello[pos:pos + 2])[0]
    suites = [client_hello[i:i + 2] for i in range(pos + 2, pos + 2 + suites_len, 2)]
    suite = next(s for s in suites if s[0] == 0x13)  # a TLS 1.3 suite: the attack goes on as TLS 1.3
    random = bytes(range(32))  # not the TLS 1.3 downgrade sentinel
    body = b"\x03\x04" + random + bytes([len(session_id)]) + session_id + suite + b"\x00"
    handshake = b"\x02" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack(">H", len(handshake)) + handshake


sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", 0))
sock.listen(1)
sock.settimeout(60)
with open(os.path.join(DIR, "port.tmp"), "w") as f:
    f.write(str(sock.getsockname()[1]))
os.rename(os.path.join(DIR, "port.tmp"), os.path.join(DIR, "port"))

conn, _ = sock.accept()
conn.settimeout(20)
kind, hello = read_record(conn)
conn.sendall(server_hello(hello))
conn.settimeout(3)
try:
    kind, body = read_record(conn)
except socket.timeout:
    kind = "nothing"
except OSError:
    kind = None
if kind == "nothing":
    reply = "nothing"
elif kind is None:
    reply = "closed"
elif kind == 0x15:
    reply = "alert %d %d" % (body[0], body[1])
else:
    reply = "other %d" % kind
with open(os.path.join(DIR, "reply.tmp"), "w") as f:
    f.write(reply)
os.rename(os.path.join(DIR, "reply.tmp"), os.path.join(DIR, "reply"))
conn.close()
