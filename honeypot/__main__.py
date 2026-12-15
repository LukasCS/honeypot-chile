"""Start the three doors: python -m honeypot

Ports inside the container are above 1024, so it runs without root. A real server maps
22, 23 and 80 on the host to 2222, 2323 and 8080.
"""

import argparse
import os
import threading

import paramiko

from . import events, ssh, telnet, web


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", type=int, default=int(os.environ.get("HP_SSH_PORT", 2222)))
    parser.add_argument("--telnet", type=int, default=int(os.environ.get("HP_TELNET_PORT", 2323)))
    parser.add_argument("--http", type=int, default=int(os.environ.get("HP_HTTP_PORT", 8080)))
    parser.add_argument("--log", default=os.environ.get("HP_LOG", ""), help="also append events to this file")
    args = parser.parse_args()
    events.open_log(args.log)
    host_key = paramiko.RSAKey.generate(2048)  # a new key each start; nothing secret is stored
    threads = [
        threading.Thread(target=ssh.serve, args=(args.ssh, host_key), daemon=True),
        threading.Thread(target=telnet.serve, args=(args.telnet,), daemon=True),
        threading.Thread(target=web.serve, args=(args.http,), daemon=True),
    ]
    for thread in threads:
        thread.start()
    events.emit("sensor", "started", "-", ("0.0.0.0", 0), 0, ports={"ssh": args.ssh, "telnet": args.telnet, "http": args.http})
    threads[0].join()


if __name__ == "__main__":
    main()
