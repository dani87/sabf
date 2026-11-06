# For test/serve_activate.sab: systemd-style socket activation. Listens on the unix socket argv[1], starts
# sabf on argv[2] with it as fd 3 (LISTEN_PID, LISTEN_FDS), sends two requests, then SIGTERM.
import os, signal, socket, sys, time

path, script = sys.argv[1], sys.argv[2]
lsock = socket.socket(socket.AF_UNIX)
lsock.bind(path)
lsock.listen(8)
pid = os.fork()
if pid == 0:
    if lsock.fileno() != 3:
        os.dup2(lsock.fileno(), 3)
    os.set_inheritable(3, True)
    os.environ["LISTEN_PID"] = str(os.getpid())
    os.environ["LISTEN_FDS"] = "1"
    os.environ["LISTEN_FDNAMES"] = "auth"
    os.execv("./sabf", ["./sabf", script])
lsock.close()
for p in ["/first", "/second"]:
    c = socket.socket(socket.AF_UNIX)
    c.connect(path)  # works before sabf even started: the socket is already listening
    c.sendall(("GET " + p + " HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").encode())
    data = b""
    while True:
        chunk = c.recv(4096)
        if not chunk:
            break
        data += chunk
    print(data.split(b"\r\n")[0].decode(), data.split(b"\r\n\r\n", 1)[1].decode())
    sys.stdout.flush()
os.kill(pid, signal.SIGTERM)
_, status = os.waitpid(pid, 0)
print("sabf exited with", os.waitstatus_to_exitcode(status), "and the socket is still there:", os.path.exists(path))
