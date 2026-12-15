"""Start the three doors: python -m honeypot

Ports inside the container are above 1024, so it runs without root. A real server maps
22, 23 and 80 on the host to 2222, 2323 and 8080.
"""

import argparse
import logging
import os
import socket
import threading
import time

import paramiko

from . import events, ssh, telnet, web


def _wait_for(*ports):
    """Return once all three doors accept connections (a test connection is not an attacker,
    so it is made before the event log is opened)."""
    for port in ports:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.05)


def _health(port=9100):
    """A door for the container health check only: on 127.0.0.1, never logged."""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(4)
    while True:
        conn, _ = sock.accept()
        conn.sendall(b"ok\n")
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", type=int, default=int(os.environ.get("HP_SSH_PORT", 2222)))
    parser.add_argument("--telnet", type=int, default=int(os.environ.get("HP_TELNET_PORT", 2323)))
    parser.add_argument("--http", type=int, default=int(os.environ.get("HP_HTTP_PORT", 8080)))
    parser.add_argument("--log", default=os.environ.get("HP_LOG", ""), help="also append events to this file")
    args = parser.parse_args()
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)  # a scanner that hangs up is not an error
    host_key = paramiko.RSAKey.generate(2048)  # a new key each start; nothing secret is stored
    threads = [
        threading.Thread(target=ssh.serve, args=(args.ssh, host_key), daemon=True),
        threading.Thread(target=telnet.serve, args=(args.telnet,), daemon=True),
        threading.Thread(target=web.serve, args=(args.http,), daemon=True),
    ]
    for thread in threads:
        thread.start()
    _wait_for(args.ssh, args.telnet, args.http)
    threading.Thread(target=_health, daemon=True).start()
    events.open_log(args.log)
    events.ready = True
    events.emit("sensor", "started", "-", ("0.0.0.0", 0), 0, ports={"ssh": args.ssh, "telnet": args.telnet, "http": args.http})
    threads[0].join()


if __name__ == "__main__":
    main()
