# The client for test/serve_raw.sab: raw HTTP to serve.auth() on a unix socket and a TCP port, then a
# graceful stop with a request in flight. Prints one line per response: the status line and the headers
# that matter. Arguments: socket path, TCP port, the server's pid.
import os, signal, socket, sys, threading, time

sock_path, port, server = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])

def connect():
    for _ in range(1000):
        try:
            s = socket.socket(socket.AF_UNIX)
            s.connect(sock_path)
            s.settimeout(10)
            return s
        except OSError:
            time.sleep(0.02)
    raise SystemExit("no server")

def read_response(s, head_only=False):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(65536)
        if not chunk:
            return None if not data else data
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    length = 0
    shown = [lines[0]]
    for line in lines[1:]:
        name, _, value = line.partition(": ")
        if name.lower() == "content-length":
            length = int(value)
        if name.lower() in ("connection", "content-length", "x-n"):
            shown.append(line)
    if head_only:
        length = 0
    while len(rest) < length:
        rest += s.recv(65536)
    s.leftover = rest[length:]
    return " | ".join(shown) + (" | body " + repr(rest[:length].decode()) if length else "")

class Sock:
    def __init__(self, s):
        self.s, self.buf = s, b""
    def send(self, data):
        self.s.sendall(data)
    def response(self, head_only=False):
        data = self.buf
        while b"\r\n\r\n" not in data:
            chunk = self.s.recv(65536)
            if not chunk:
                self.buf = b""
                return "(closed)" if not data else "(partial) " + repr(data)
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        length, shown = 0, [lines[0]]
        for line in lines[1:]:
            name, _, value = line.partition(": ")
            if name.lower() == "content-length":
                length = int(value)
            if name.lower() in ("connection", "content-length", "x-n"):
                shown.append(line)
        if head_only:
            length = 0
        while len(rest) < length:
            rest += self.s.recv(65536)
        self.buf = rest[length:]
        return " | ".join(shown) + (" | body " + repr(rest[:length].decode()) if length else "")
    def closed(self):
        try:
            return self.s.recv(1) == b""
        except OSError:
            return True

def one(data, n=1, head_only=False):
    c = Sock(connect())
    c.send(data)
    for _ in range(n):
        print(c.response(head_only))
    print("  closed after" if c.closed() else "  kept open")
    c.s.close()

dropped = []
def trickle():  # one header line a second: the request must still be complete 10 s after it began
    c = Sock(connect())
    start = time.time()
    c.send(b"GET /n HTTP/1.1\r\nHost: a\r\n")
    c.s.settimeout(1)
    while time.time() - start < 20:
        try:
            if c.s.recv(1) == b"":
                break
        except socket.timeout:
            c.send(b"X-A: b\r\n")
        except OSError:
            break
    dropped.append(time.time() - start)
    c.s.close()
trickler = threading.Thread(target=trickle)
trickler.start()

print("keep-alive: two requests, one connection")
c = Sock(connect())
c.send(b"GET /n HTTP/1.1\r\nHost: a\r\n\r\n")
print(c.response())
c.send(b"GET /n HTTP/1.1\r\nHost: a\r\n\r\n")
print(c.response())
c.s.close()
print("pipelined")
one(b"GET /n HTTP/1.1\r\nHost: a\r\n\r\nGET /n HTTP/1.1\r\nHost: a\r\n\r\nGET /n HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", 3)
print("HTTP/1.0, with and without keep-alive")
one(b"GET /n HTTP/1.0\r\n\r\n")
c = Sock(connect())
c.send(b"GET /n HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
print(c.response())
c.s.close()
print("bare LF line ends, blank lines first")
one(b"\r\n\nGET /n HTTP/1.1\nHost: a\nConnection: close\n\n")
print("HEAD: no body")
one(b"HEAD /body HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", head_only=True)
print("a body in two pieces")
c = Sock(connect())
c.send(b"POST /echo HTTP/1.1\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello")
time.sleep(0.1)
c.send(b"world")
print(c.response())
print("an error, with on_error=\"allow\"")
one(b"GET /error HTTP/1.1\r\nConnection: close\r\n\r\n")
print("refused")
one(b"GARBAGE\r\n\r\n")
one(b"GET / HTTP/2.0\r\n\r\n")
one(b"GET /\x01 HTTP/1.1\r\n\r\n")
one(b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n")
one(b"GET / HTTP/1.1\r\nX: a\r\n folded\r\n\r\n")
one(b"GET / HTTP/1.1\r\nX: " + b"a" * 70000 + b"\r\n\r\n")
one(b"GET / HTTP/1.1\r\n" + b"X: a\r\n" * 101 + b"\r\n")
one(b"POST / HTTP/1.1\r\nContent-Length: 2000000\r\n\r\n")
one(b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab")
one(b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n")
one(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
one(b"GET /a%00b HTTP/1.1\r\n\r\n")  # %00 in the path: a NUL a hook and the backend could read differently
one(b"GET / HTTP/1.1\r\nX-Forwarded-Uri: /public%00/../admin\r\n\r\n")
print("%00 in a query value is data: accepted")
one(b"GET /body?x=%00 HTTP/1.1\r\nConnection: close\r\n\r\n")

print("half-close: the complete requests are answered, the partial one dropped, then the connection closes")
c = Sock(connect())
c.send(b"GET /slow HTTP/1.1\r\nHost: a\r\n\r\n")  # keeps the server busy until the rest and the end are in
time.sleep(0.1)
c.send(b"GET /n HTTP/1.1\r\nHost: a\r\n\r\nGET /n HTTP/1.1\r\nHo")
c.s.shutdown(socket.SHUT_WR)
print(c.response())
print(c.response())
print(c.response())

print("TCP")
t = socket.create_connection(("127.0.0.1", port), timeout=10)
t.sendall(b"GET /n HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
print(Sock(t).response())
t.close()

print("pipelined answers the client doesn't read: the server stops running the hook until it reads them")
def hook_runs():
    probe = Sock(connect())
    probe.send(b"GET /n HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    return int(probe.response().split("X-N: ")[1].split(" ")[0])
before = hook_runs()
c = Sock(connect())
c.send(b"GET /big HTTP/1.1\r\nHost: a\r\n\r\n" * 300)  # 300 answers of 16 KiB: ~5 MB
time.sleep(0.5)
ran = hook_runs() - before - 1
print("  hook runs so far well under 300:", ran < 100)
print("  all 300 answered once read:", sum(c.response().startswith("HTTP/1.1 200") for _ in range(300)) == 300)
c.s.close()

trickler.join()
print("a request trickling in is dropped after 10 s:", 9.5 < dropped[0] < 13)
print("graceful stop: a request in flight finishes, idle connections close")
idle = Sock(connect())
idle.send(b"GET /n HTTP/1.1\r\n\r\n")
print(idle.response())
busy = Sock(connect())
busy.send(b"GET /n HTTP/1.1\r\nHost: a\r\n")
time.sleep(0.1)
os.kill(server, signal.SIGTERM)
time.sleep(0.3)
print("idle connection closed:", idle.closed())
try:
    connect_once = socket.socket(socket.AF_UNIX)
    connect_once.connect(sock_path)
    print("new connection: accepted")
except OSError:
    print("new connection: refused")
busy.send(b"\r\n")
print(busy.response())
print("  closed after" if busy.closed() else "  kept open")
