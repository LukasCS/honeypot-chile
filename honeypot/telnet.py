"""The Telnet door: the login prompt of a cheap router, which is what IoT botnets look for.

It answers no Telnet option negotiation beyond refusing it, asks for a login and a password,
accepts the same weak pairs as the SSH door plus a few router defaults, and then gives the fake shell.
"""

import socket
import threading

from . import events
from .shell import Session, respond

ACCEPTED = {("admin", "admin"), ("root", "admin"), ("support", "support"), ("root", "vizxv")}
IAC, DONT, DO, WONT, WILL = 255, 254, 253, 252, 251


def _read_line(conn, state):
    """Read one line. A line ends at CR or LF; the LF or NUL that follows a CR is skipped."""
    data = bytearray()
    while True:
        byte = conn.recv(1)
        if not byte:
            return None
        b = byte[0]
        after_cr, state["cr"] = state.get("cr", False), False
        if b == IAC:  # refuse every option: read the command and its option, answer no
            cmd, opt = conn.recv(1), conn.recv(1)
            if cmd and opt and cmd[0] in (DO, WILL):
                conn.sendall(bytes([IAC, WONT if cmd[0] == DO else DONT, opt[0]]))
            continue
        if b in (10, 0) and after_cr and not data:
            continue
        if b in (10, 13):
            state["cr"] = b == 13
            return data.decode("utf-8", "replace")
        if b == 0:
            continue
        data.append(b)
        if len(data) > 4096:
            return data.decode("utf-8", "replace")


def handle(conn, peer, port):
    session = events.new_session()
    state = {}
    seen = events.emit("telnet", "connect", session, peer, port) is not None
    try:
        for _ in range(3):
            conn.sendall(b"\r\nlogin: ")
            user = _read_line(conn, state)
            if user is None:
                return
            conn.sendall(b"Password: ")
            password = _read_line(conn, state)
            if password is None:
                return
            user = user.strip()
            ok = (user, password) in ACCEPTED
            events.emit("telnet", "login_success" if ok else "login_failed", session, peer, port, username=user, password=password)
            if ok:
                break
            conn.sendall(b"\r\nLogin incorrect")
        else:
            return
        shell = Session(user)
        conn.sendall(b"\r\n\r\nBusyBox v1.19.4 built-in shell (ash)\r\n# ")
        while True:
            line = _read_line(conn, state)
            if line is None:
                break
            if line.strip():
                events.emit("telnet", "command", session, peer, port, username=user, command=line.strip())
            text, closed = respond(line, shell)
            conn.sendall(text.replace("\n", "\r\n").encode())
            if closed:
                break
            conn.sendall(b"# ")
    except OSError:
        pass
    finally:
        if seen:
            events.emit("telnet", "disconnect", session, peer, port)
        conn.close()


def serve(port, bind="0.0.0.0"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.listen(64)
    while True:
        conn, peer = sock.accept()
        conn.settimeout(60)
        threading.Thread(target=handle, args=(conn, peer, port), daemon=True).start()
