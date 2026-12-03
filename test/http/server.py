# SPDX-License-Identifier: GPL-3.0-only
# A test server for test/http*.sab: python3 test/http/server.py DIR
# Listens on 127.0.0.1, on ports it picks: plain HTTP, HTTPS with test/http/localhost.pem (signed by
# test/http/ca.pem), HTTPS with an expired certificate, HTTPS with a self-signed one, HTTPS that wants a
# client certificate signed by test/http/client-ca.pem, and a proxy (CONNECT and absolute-form requests);
# plus plain HTTP on the unix socket DIR/http.sock. Writes the ports to DIR/ports as JSON, logs each request
# the proxy gets to DIR/proxy.log, writes its pid to DIR/pid, and exits after 120 seconds.
import http.server, json, os, select, socket, socketserver, ssl, sys, threading, time, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
DIR = sys.argv[1]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send(self, status, body=b"", headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        if not any(name.lower() == "content-length" for name, _ in headers):
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_any(self):
        url = urllib.parse.urlsplit(self.path)
        path, query = url.path, urllib.parse.parse_qs(url.query)
        if path == "/early":  # answers before taking the body, then closes: the client's sending fails
            self.send(307, b"", [("Location", "/status/200"), ("Connection", "close")])
            self.close_connection = True
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if path.startswith("/echo"):
            echo = {"method": self.command, "path": self.path, "body": body.decode("utf-8", "replace"),
                    "headers": {k.lower(): v for k, v in self.headers.items()}}
            peer = self.connection.getpeercert() if hasattr(self.connection, "getpeercert") else None
            if peer:
                echo["client"] = dict(x[0] for x in peer["subject"])["commonName"]
            text = json.dumps(echo, sort_keys=True)
            self.send(200, text.encode(), [("Content-Type", "application/json")])
        elif path.startswith("/status/"):
            code = int(path[8:])
            self.send(code, b"status %d\n" % code, [("Content-Type", "text/plain"), ("X-Test", "a"), ("X-Test", "b")])
        elif path.startswith("/redirect/"):
            n = int(path[10:])
            self.send(302, b"", [("Location", "/echo" if n <= 1 else "/redirect/%d" % (n - 1))])
        elif path == "/to":
            location = [("Location", query["url"][0])] if "url" in query else []
            self.send(int(query.get("code", ["302"])[0]), b"", location)
        elif path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in [b"one\n", b"two\n", b"three\n"]:
                self.wfile.write(b"%x;ext=1\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\nX-Trailer: yes\r\n\r\n")
        elif path == "/close":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"until the end\n")
            self.close_connection = True
        elif path == "/slow":
            time.sleep(3)
            self.send(200, b"late\n")
        elif path.startswith("/file/"):
            self.send(200, b"file " + path[6:].encode() + b"\n")
        elif path == "/stall":
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b"x" * 10)
            self.wfile.flush()
            time.sleep(3)
        elif path == "/trickle":
            self.send_response(200)
            self.send_header("Content-Length", "6")
            self.end_headers()
            for c in b"slowly":
                self.wfile.write(bytes([c]))
                self.wfile.flush()
                time.sleep(0.3)
        elif path == "/bytes":
            self.send(200, b"ab\xff\x00cd", [("Content-Type", "application/octet-stream")])
        elif path == "/big":
            self.send(200, b"x" * (3 * 1024 * 1024))
        elif path == "/bad-json":
            self.send(200, b"{not json", [("Content-Type", "application/json")])
        elif path == "/nothing":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
        elif path == "/folded":  # obsolete line folding (obs-fold) in a header
            self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Folded: one\r\n two\r\n\t three \r\nContent-Length: 3\r\n\r\nok\n")
        elif path == "/garbage":
            self.wfile.write(b"hello there\r\n\r\n")
            self.close_connection = True
        elif path == "/zero":  # a status below 100
            self.wfile.write(b"HTTP/1.1 000 Zero\r\nContent-Length: 0\r\n\r\n")
            self.close_connection = True
        elif path == "/esc-reason":  # a reason with a terminal escape sequence
            self.wfile.write(b"HTTP/1.1 503 Down\x1b[31m red\x7f\r\nContent-Length: 0\r\n\r\n")
        elif path == "/esc-location":  # a redirect that can't be followed, with a terminal escape sequence
            self.wfile.write(b"HTTP/1.1 302 Found\r\nLocation: ftp://x/\x1b[31m\r\nContent-Length: 0\r\n\r\n")
        elif path == "/interim":  # n 103 Early Hints before the answer
            for _ in range(int(query["n"][0])):
                self.wfile.write(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\n")
            self.send(200, b"ok\n")
        elif path == "/trailers":  # a chunked body, then n trailer lines
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"3\r\nok\n\r\n0\r\n" + b"X-Trailer: %s\r\n" % (b"t" * 30) * int(query["n"][0]) + b"\r\n")
        elif path == "/te":  # a chunked body under the Transfer-Encoding value v, then the end
            self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: %s\r\n\r\n3\r\nok\n\r\n0\r\n\r\n" % query["v"][0].encode())
            self.close_connection = True
        elif path == "/huge-length":  # says it is 100MB + 1 and sends nothing
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100000001\r\n\r\n")
            self.close_connection = True
        else:
            self.send(404, b"not found\n")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = do_PURGE = handle_any


def pipe(a, b):
    try:
        while True:
            ready, _, _ = select.select([a, b], [], [], 30)
            if not ready:
                return
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        pass
    finally:
        a.close()
        b.close()


class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def note(self):
        line = self.requestline
        auth = self.headers.get("Proxy-Authorization")
        with open(os.path.join(DIR, "proxy.log"), "a") as f:
            f.write(line + (" auth=" + auth if auth else "") + "\n")

    def do_CONNECT(self):
        self.note()
        host, port = self.path.rsplit(":", 1)
        if host == "refused.test":
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        upstream = socket.create_connection(("127.0.0.1", int(port)))
        self.send_response(200)
        self.end_headers()
        self.close_connection = True
        pipe(self.connection, upstream)

    def forward(self):
        self.note()
        url = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        upstream = socket.create_connection(("127.0.0.1", url.port))
        head = "%s %s HTTP/1.1\r\n" % (self.command, url.path + ("?" + url.query if url.query else ""))
        for k, v in self.headers.items():
            if k.lower() not in ("proxy-authorization", "connection"):
                head += "%s: %s\r\n" % (k, v)
        upstream.sendall(head.encode() + b"Connection: close\r\n\r\n" + body)
        reply = b""
        while True:
            data = upstream.recv(65536)
            if not data:
                break
            reply += data
        upstream.close()
        self.wfile.write(reply)
        self.close_connection = True

    do_GET = do_POST = do_HEAD = forward


def serve(handler, context=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def tls(name, client_ca=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.path.join(HERE, name))
    if client_ca:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(os.path.join(HERE, client_ca))
    return context


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class UnixHandler(Handler):
    def address_string(self):
        return "unix"


unix = UnixServer(os.path.join(DIR, "http.sock"), UnixHandler)
threading.Thread(target=unix.serve_forever, daemon=True).start()
ports = {"http": serve(Handler), "https": serve(Handler, tls("localhost.pem")),
         "expired": serve(Handler, tls("expired.pem")), "self": serve(Handler, tls("self.pem")),
         "mtls": serve(Handler, tls("localhost.pem", "client-ca.pem")), "proxy": serve(Proxy)}
with open(os.path.join(DIR, "pid"), "w") as f:
    f.write(str(os.getpid()))
with open(os.path.join(DIR, "ports.tmp"), "w") as f:
    json.dump(ports, f)
os.rename(os.path.join(DIR, "ports.tmp"), os.path.join(DIR, "ports"))
time.sleep(120)
