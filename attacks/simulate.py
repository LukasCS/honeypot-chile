"""Play one simulated attacker against the honeypot: python -m attacks.simulate a3

The attacker is read from attacks/scenarios.yaml. It only talks to the honeypot's address, and
it refuses to start if that address is not a private one, so it cannot be pointed at anyone else.
Exit code 0 means every step got the answer the scenario expects from a honeypot.
"""

import ipaddress
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import paramiko
import yaml

SSH_PORT, TELNET_PORT, HTTP_PORT = 2222, 2323, 8080


def log(attacker, text):
    print(f"[{attacker['id']}] {text}", flush=True)


def _transport(target):
    sock = socket.create_connection((target, SSH_PORT), timeout=10)
    transport = paramiko.Transport(sock)
    transport.start_client(timeout=10)
    return transport


def ssh_try(target, pairs, per_connection, pause, attacker):
    """Try user/password pairs, a few per connection, like a bot. Returns how many got in.

    SSH servers drop a connection whose client changes the username mid-way (OpenSSH and
    paramiko both do), so a new username always gets a new connection.
    """
    got_in = 0
    batches, batch = [], []
    for user, password in pairs:
        if batch and (len(batch) == per_connection or batch[-1][0] != user):
            batches.append(batch)
            batch = []
        batch.append((user, password))
    batches.append(batch)
    for batch in batches:
        transport = _transport(target)
        try:
            for user, password in batch:
                try:
                    transport.auth_password(user, str(password))
                    got_in += 1
                    log(attacker, f"ssh {user}:{password} accepted")
                    break
                except paramiko.AuthenticationException:
                    log(attacker, f"ssh {user}:{password} refused")
                time.sleep(pause)
        finally:
            transport.close()
    return got_in


def ssh_shell(target, user, password, lines, attacker):
    transport = _transport(target)
    transport.auth_password(user, password)
    chan = transport.open_session()
    chan.get_pty()
    chan.invoke_shell()
    chan.settimeout(5)
    seen = b""

    def read_until(mark):
        nonlocal seen
        buf = b""
        while not buf.endswith(mark):
            chunk = chan.recv(4096)
            if not chunk:
                break
            buf += chunk
        seen += buf
        return buf

    read_until(b"# " if user == "root" else b"$ ")
    for line in lines:
        chan.send(line.encode() + b"\n")
        if line.strip() == "exit":
            time.sleep(0.3)
            break
        read_until(b"# " if user == "root" else b"$ ")
        log(attacker, f"ssh shell: {line}")
        time.sleep(0.4)
    transport.close()
    return seen


def telnet_session(target, pairs, lines, attacker):
    sock = socket.create_connection((target, TELNET_PORT), timeout=10)

    def read_until(mark):
        buf = b""
        while mark not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf

    got_in = False
    for user, password in pairs:
        read_until(b"login: ")
        sock.sendall(f"{user}\r\n".encode())
        read_until(b"Password: ")
        sock.sendall(f"{password}\r\n".encode())
        answer = sock.recv(4096)
        while b"incorrect" not in answer and b"# " not in answer:
            answer += sock.recv(4096)
        if b"# " in answer:
            got_in = True
            log(attacker, f"telnet {user}:{password} accepted")
            break
        log(attacker, f"telnet {user}:{password} refused")
        time.sleep(0.5)
    if got_in:
        for line in lines:
            sock.sendall(line.encode() + b"\r\n")
            if line.strip() == "exit":
                break
            read_until(b"# ")
            log(attacker, f"telnet shell: {line}")
            time.sleep(0.4)
    sock.close()
    return got_in


def http_steps(target, step, attacker):
    statuses = []
    base = f"http://{target}:{HTTP_PORT}"
    headers = {"User-Agent": step.get("user_agent", "python")}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # straight to the honeypot, never a proxy
    requests = [urllib.request.Request(base + path, headers=headers) for path in step.get("get", [])]
    if "post" in step:
        body = urllib.parse.urlencode(step["post"]["form"]).encode()
        requests.append(urllib.request.Request(base + step["post"]["path"], data=body, headers=headers))
    for request in requests:
        try:
            with opener.open(request, timeout=10) as answer:
                statuses.append(answer.status)
        except urllib.error.HTTPError as error:
            statuses.append(error.code)
        log(attacker, f"http {request.get_method()} {request.selector} -> {statuses[-1]}")
        time.sleep(step.get("pause", 0.3))
    return statuses


def run(attacker, target):
    ok = True
    for step in attacker["steps"]:
        (kind, spec), = step.items()
        if kind == "ssh_guess":
            pairs = [(u, p) for u in spec["users"] for p in spec["passwords"]]
            ok &= ssh_try(target, pairs, spec["per_connection"], spec["pause"], attacker) == 0
        elif kind == "ssh_pairs":
            ok &= ssh_try(target, spec["pairs"], spec["per_connection"], spec["pause"], attacker) == 0
        elif kind == "ssh_login":
            login = spec
        elif kind == "shell" and "login" in locals():
            ok &= b"Welcome to Ubuntu" in ssh_shell(target, login["user"], str(login["password"]), spec, attacker)
            del login
        elif kind == "telnet":
            telnet_spec = spec
        elif kind == "shell":
            ok &= telnet_session(target, telnet_spec["pairs"], spec, attacker)
        elif kind == "http":
            ok &= all(status in (200, 401, 404) for status in http_steps(target, spec, attacker))
        else:
            raise SystemExit(f"unknown step {kind}")
    return ok


def main():
    plan = yaml.safe_load(Path(__file__).with_name("scenarios.yaml").read_text())
    wanted = sys.argv[1]
    attacker = next(a for a in plan["attackers"] if a["id"] == wanted)
    target = sys.argv[2] if len(sys.argv) > 2 else plan["target"]
    if not ipaddress.ip_address(target).is_private:
        raise SystemExit(f"refusing to attack {target}: only a private address (the local honeypot) is allowed")
    time.sleep(attacker.get("delay", 0))
    log(attacker, f"{attacker['name']} starts against {target}")
    ok = run(attacker, target)
    log(attacker, "done" if ok else "a step did not get the expected answer")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
