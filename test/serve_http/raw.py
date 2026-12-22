# The client for test/serve_http_raw.sab: raw HTTP over TCP to 127.0.0.1:argv[1], then to test/serve_http/end.sab
import socket, subprocess, sys, time

port, port2 = int(sys.argv[1]), int(sys.argv[2])

def connect(p=port, small=False):
    for _ in range(500):
        s = socket.socket()
        if small:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # a slow reader: the server can't send it all at once
        try:
            s.connect(("127.0.0.1", p))
            s.settimeout(20)
            return s
        except OSError:
            s.close()
            time.sleep(0.02)
    sys.exit("no server on %d" % p)

class Reader:
    def __init__(self, s):
        self.s, self.buf = s, bytearray()  # not bytes: += on bytes copies it all each time
    def more(self):
        b = self.s.recv(65536)
        self.buf += b
        return b
    def response(self):  # (head lines, body), or None at the end
        while b"\r\n\r\n" not in self.buf:
            if not self.more():
                return None
        head, rest = self.buf.split(b"\r\n\r\n", 1)
        self.buf = bytearray(rest)
        lines = head.decode().split("\r\n")
        size = 0
        for l in lines[1:]:
            if l.lower().startswith("content-length:"):
                size = int(l.split(":")[1])
        if lines[0].split()[1] in ("204", "304") or self.head:
            size = 0
        while len(self.buf) < size:
            if not self.more():
                break
        body, self.buf = bytes(self.buf[:size]), self.buf[size:]
        return lines, body
    head = False

def show(r, note=""):
    if r is None:
        print("  (closed)", note)
        return
    lines, body = r
    hs = [l for l in lines[1:] if not l.lower().startswith("content-type")]
    print(" ", lines[0], hs, body if len(body) < 80 else "%d bytes of %r" % (len(body), body[:1]), note)

def exchange(title, data, count, shut=False):
    print(title)
    s = connect()
    s.sendall(data)
    if shut:
        s.shutdown(socket.SHUT_WR)
    r = Reader(s)
    for _ in range(count):
        show(r.response())
    show(r.response(), "<- the end")
    s.close()

# Sends requests and reads nothing: once its first answer lies unread, the others wait, and it's closed when the
# write time (10 s) is up instead of holding its place for good. Looked at near the end, so the wait overlaps the rest.
stuck = connect(small=True)
stuck.sendall(b"GET /big HTTP/1.1\r\n\r\nGET /stuck1 HTTP/1.1\r\n\r\nGET /stuck2 HTTP/1.1\r\n\r\n")
stuck_at = time.monotonic()
time.sleep(0.2)

print("pipelined, the second not answered:")
s = connect()
s.sendall(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /skip HTTP/1.1\r\n\r\nPOST /b HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")
r = Reader(s)
for _ in range(3):
    show(r.response())
print("HEAD, then a GET on the same connection:")
s.sendall(b"HEAD /h HTTP/1.1\r\n\r\n")
r.head = True
show(r.response())
r.head = False
s.sendall(b"GET /after-head HTTP/1.1\r\n\r\n")
show(r.response())
s.close()

exchange("HTTP/1.0:", b"GET /old HTTP/1.0\r\n\r\n", 1)
exchange("a client that shut down its side after two requests:", b"GET /half1 HTTP/1.1\r\n\r\nGET /half2 HTTP/1.1\r\n\r\n", 2, shut=True)
exchange("HTTP/2.0:", b"GET /x HTTP/2.0\r\n\r\n", 1)
exchange("a bad request line:", b"G E T\r\n\r\n", 1)
exchange("%00 in the path:", b"GET /a%00b HTTP/1.1\r\n\r\n", 1)
exchange("chunked:", b"POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 1)
exchange("a body too big:", b"POST /c HTTP/1.1\r\nContent-Length: 2000000\r\n\r\n", 1)
exchange("headers too big:", b"GET /c HTTP/1.1\r\nX-A: " + b"a" * 70000 + b"\r\n\r\n", 1)

print("a big reply to a slow reader, while another client is served:")
a = connect(small=True)
a.sendall(b"GET /big HTTP/1.1\r\n\r\nGET /after-big HTTP/1.1\r\n\r\n")
time.sleep(0.2)
b = connect()
b.sendall(b"GET /other HTTP/1.1\r\n\r\n")
show(Reader(b).response(), "<- while the big one waits")
b.close()
ra = Reader(a)
show(ra.response())
show(ra.response())
a.close()

print("a client that reads nothing:")
time.sleep(max(0, stuck_at + 11 - time.monotonic()))
got = 0
while True:
    b = stuck.recv(1 << 20)
    if not b:
        break
    got += len(b)
print("  closed with part of the first answer unread:", got < 3000000, "after 10 to 14 s:",
      10 <= time.monotonic() - stuck_at < 14)
stuck.close()

print("close() with a request read in full but not taken, and an idle connection:")
idle = connect()
idle.sendall(b"GET /idle HTTP/1.1\r\n\r\n")
Reader(idle).response()
c = connect()
c.sendall(b"GET /close HTTP/1.1\r\n\r\nGET /waiting HTTP/1.1\r\n\r\n")
rc = Reader(c)
show(rc.response())
show(rc.response())
show(rc.response(), "<- the end")
show(Reader(idle).response(), "<- the idle one")

print("a reply still being sent as the script ends:")
p = subprocess.Popen(["./sabf", "test/serve_http/end.sab", str(port2)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
e = connect(port2, small=True)
e.sendall(b"GET / HTTP/1.1\r\n\r\n")
time.sleep(0.3)
re_ = Reader(e)
show(re_.response())
show(re_.response(), "<- the end")
print(" ", p.communicate()[0], p.returncode)
