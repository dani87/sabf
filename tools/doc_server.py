# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# The server for docs examples marked <!-- needs: http -->: python3 -I tools/doc_server.py COMMAND...
# Run by tools/doctest.py inside a new network namespace, so the ports are always free. Brings lo up, serves
# HTTP on 127.0.0.1:8080, HTTPS on 127.0.0.1:8443 (test/http/localhost.pem, signed by test/http/ca.pem, which is
# copied to ./ca.pem) and HTTP on the unix socket ./http.sock, runs COMMAND and exits with its exit code.
#
#   /hello            "hello\n" as text/plain
#   /echo             the request as JSON: method, path, args (query), headers (a few), json, form or data
#   /status/N         status N, body "status N\n"
#   /redirect         302 to /hello
#   /slow             answers after 2 seconds
#   /health           {"status": "ok", "version": "1.4.2"}
#   /files/NAME       a small text file
#   anything else     404
import fcntl, http.server, json, os, shutil, socket, socketserver, ssl, struct, subprocess, sys, threading, time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
CERTS = os.path.join(HERE, "..", "test", "http")
SHOWN_HEADERS = ("accept", "authorization", "content-type", "user-agent")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def version_string(self):
        return "doc-server"

    def date_time_string(self, timestamp=None):
        return "Sun, 06 Dec 2026 12:00:00 GMT"

    def address_string(self):  # a unix socket has no host and port
        return "local"

    def send(self, status, body=b"", headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, value, status=200):
        self.send(status, (json.dumps(value, indent=2) + "\n").encode(), [("Content-Type", "application/json")])

    def handle_any(self):
        url = urllib.parse.urlsplit(self.path)
        path = url.path
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if path == "/hello":
            self.send(200, b"hello\n", [("Content-Type", "text/plain")])
        elif path == "/echo":
            echo = {"method": self.command, "path": url.path,
                    "args": dict(urllib.parse.parse_qsl(url.query)),
                    "headers": {k.lower(): v for k, v in self.headers.items()
                                if k.lower() in SHOWN_HEADERS or k.lower().startswith("x-")}}
            kind = self.headers.get("Content-Type", "")
            if kind == "application/json":
                echo["json"] = json.loads(body)
            elif kind == "application/x-www-form-urlencoded":
                form = urllib.parse.parse_qs(body.decode())
                echo["form"] = {k: v[0] if len(v) == 1 else v for k, v in form.items()}
            elif body:
                echo["data"] = body.decode("utf-8", "replace")
            self.send_json(echo)
        elif path.startswith("/status/"):
            code = int(path[8:])
            self.send(code, b"status %d\n" % code, [("Content-Type", "text/plain")])
        elif path == "/redirect":
            self.send(302, b"", [("Location", "/hello")])
        elif path == "/slow":
            time.sleep(2)
            self.send(200, b"late\n", [("Content-Type", "text/plain")])
        elif path == "/health":
            self.send_json({"status": "ok", "version": "1.4.2"})
        elif path.startswith("/files/"):
            self.send(200, b"contents of " + path[7:].encode() + b"\n", [("Content-Type", "text/plain")])
        else:
            self.send(404, b"not found\n", [("Content-Type", "text/plain")])

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = handle_any


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # a refused TLS handshake isn't the example's output
        pass


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def loopback_up():
    """Sets lo up, as `ip link set lo up` does (SIOCGIFFLAGS, SIOCSIFFLAGS)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, struct.pack("16sH", b"lo", 0)))[1]
        fcntl.ioctl(s, 0x8914, struct.pack("16sH", b"lo", flags | 1))


def main():
    loopback_up()
    plain = Server(("127.0.0.1", 8080), Handler)
    tls = Server(("127.0.0.1", 8443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.path.join(CERTS, "localhost.pem"))
    tls.socket = context.wrap_socket(tls.socket, server_side=True)
    unix = UnixServer("http.sock", Handler)
    shutil.copy(os.path.join(CERTS, "ca.pem"), "ca.pem")
    for server in (plain, tls, unix):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    code = subprocess.run(sys.argv[1:]).returncode
    os.unlink("http.sock")
    os.unlink("ca.pem")
    sys.exit(code if code >= 0 else 128 - code)


main()
