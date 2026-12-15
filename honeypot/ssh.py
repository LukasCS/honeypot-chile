"""The SSH door: a real SSH handshake (paramiko), password logins, and the fake shell behind it.

A few weak passwords are accepted on purpose (ACCEPTED below): a bot that gets in shows what it
came to do. Every attempt, every typed line and every exec request becomes an event.
"""

import socket
import threading

import paramiko

from . import events
from .shell import Session, respond

BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
ACCEPTED = {("root", "admin"), ("root", "123456"), ("admin", "admin"), ("pi", "raspberry"), ("ubnt", "ubnt")}
MAX_TRIES = 6  # per connection, like OpenSSH's MaxAuthTries


class _Server(paramiko.ServerInterface):
    def __init__(self, session, peer, port):
        self.session, self.peer, self.port = session, peer, port
        self.user = None
        self.tries = 0
        self.shell_wanted = threading.Event()
        self.exec_command = None

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.tries += 1
        ok = (username, password) in ACCEPTED
        events.emit("ssh", "login_success" if ok else "login_failed", self.session, self.peer, self.port,
                    username=username, password=password)
        if ok:
            self.user = username
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        events.emit("ssh", "login_failed", self.session, self.peer, self.port, username=username,
                    key_type=key.get_name(), key_fingerprint=key.fingerprint)
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.shell_wanted.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.exec_command = command.decode("utf-8", "replace")
        self.shell_wanted.set()
        return True


def _read_line(chan):
    """Read one line, echoing what is typed. Returns None when the client is gone."""
    data = b""
    while True:
        byte = chan.recv(1)
        if not byte:
            return None
        if byte in (b"\r", b"\n"):
            chan.send(b"\r\n")
            return data.decode("utf-8", "replace")
        if byte in (b"\x7f", b"\x08"):
            data = data[:-1]
            continue
        if byte == b"\x03":
            return ""
        data += byte
        chan.send(byte)
        if len(data) > 4096:
            return data.decode("utf-8", "replace")


def handle(client, peer, port, host_key):
    session = events.new_session()
    seen = events.emit("ssh", "connect", session, peer, port) is not None
    transport = paramiko.Transport(client)
    transport.local_version = BANNER
    transport.add_server_key(host_key)
    server = _Server(session, peer, port)
    try:
        transport.start_server(server=server)
        events.emit("ssh", "client_version", session, peer, port, client=transport.remote_version)
        chan = transport.accept(30)
        if chan is None or not server.shell_wanted.wait(10):
            return
        shell = Session(server.user)
        if server.exec_command is not None:
            events.emit("ssh", "command", session, peer, port, username=server.user, command=server.exec_command)
            text, _ = respond(server.exec_command, shell)
            chan.send(text.replace("\n", "\r\n").encode())
            chan.send_exit_status(0)
            return
        chan.send(f"Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\r\n\r\n{shell.prompt}".encode())
        while True:
            line = _read_line(chan)
            if line is None:
                break
            if line.strip():
                events.emit("ssh", "command", session, peer, port, username=server.user, command=line.strip())
            text, closed = respond(line, shell)
            chan.send(text.replace("\n", "\r\n").encode())
            if closed:
                break
            chan.send(shell.prompt.encode())
    except (paramiko.SSHException, EOFError, OSError, socket.timeout):
        pass
    finally:
        if seen:
            events.emit("ssh", "disconnect", session, peer, port)
        transport.close()


def serve(port, host_key, bind="0.0.0.0"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.listen(64)
    while True:
        client, peer = sock.accept()
        client.settimeout(60)
        threading.Thread(target=handle, args=(client, peer, port, host_key), daemon=True).start()
