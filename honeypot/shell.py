"""A fake shell. It never runs anything and never opens a connection.

Each line the attacker types is logged by the caller; this module only decides what to print back,
so that a bot keeps going and shows its next steps. The answers imitate a small Ubuntu server.
"""

import re
import shlex

HOSTNAME = "srv-iqq-01"
CPUINFO = "".join(
    f"processor\t: {n}\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) CPU E5-2650 v4 @ 2.20GHz\ncpu MHz\t\t: 2199.998\n\n"
    for n in range(4)
)
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n",
    "/proc/cpuinfo": CPUINFO,
    "/etc/issue": "Ubuntu 22.04.4 LTS \\n \\l\n",
}


class Session:
    """What the fake shell remembers inside one login."""

    def __init__(self, user):
        self.user = user
        self.cwd = "/root" if user == "root" else f"/home/{user}"

    @property
    def prompt(self):
        mark = "#" if self.user == "root" else "$"
        return f"{self.user}@{HOSTNAME}:{self.cwd.replace('/root', '~')}{mark} "


def split_chain(line):
    """Split a command line on ; && || and | (outside quotes is good enough for bots)."""
    return [part.strip() for part in re.split(r"\s*(?:;|&&|\|\||\|)\s*", line) if part.strip()]


def _one(command, s):
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    if not words:
        return "", False
    name = words[0].rsplit("/", 1)[-1]
    args = words[1:]
    if name in ("exit", "logout", "quit"):
        return "", True
    if name == "uname":
        return ("Linux " + HOSTNAME + " 5.15.0-105-generic #115-Ubuntu SMP x86_64 x86_64 x86_64 GNU/Linux\n") if "-a" in args else "Linux\n", False
    if name == "whoami":
        return s.user + "\n", False
    if name == "id":
        uid = 0 if s.user == "root" else 1000
        return f"uid={uid}({s.user}) gid={uid}({s.user}) groups={uid}({s.user})\n", False
    if name == "pwd":
        return s.cwd + "\n", False
    if name == "cd":
        s.cwd = args[0] if args and args[0].startswith("/") else (s.cwd.rstrip("/") + "/" + args[0] if args else "/root")
        return "", False
    if name == "nproc":
        return "4\n", False
    if name in ("free",):
        return "               total        used        free\nMem:            7951        1203        5122\n", False
    if name == "cat":
        return "".join(FILES.get(a, f"cat: {a}: No such file or directory\n") for a in args if not a.startswith("-")), False
    if name == "echo":
        return " ".join(a for a in args if a not in (">", ">>")) + "\n" if ">" not in command else "", False
    if name in ("wget", "curl", "tftp", "ftpget"):
        url = next((a for a in args if "://" in a or re.match(r"\d+\.\d+\.\d+\.\d+", a)), "")
        host = re.sub(r"^\w+://", "", url).split("/")[0] or "host"
        return f"Connecting to {host}... failed: Connection timed out.\n", False
    if name == "crontab":
        return ("no crontab for " + s.user + "\n") if "-l" in args else "", False
    if name in ("chmod", "history", "unset", "export", "rm", "mkdir", "cp", "mv", "touch", "kill", "pkill", "sleep", "grep", "wc", "head", "tail", "awk", "sort", "nohup"):
        return "", False
    if name == "ls":
        return "snap\n" if s.cwd in ("/root",) else "\n", False
    if name == "busybox":
        tag = args[0] if args else ""
        return f"{tag}: applet not found\n", False
    if name in ("enable", "system", "shell", "sh", "bash", "linuxshell") and not args:
        return "", False
    if name in ("sh", "bash") and args:
        return f"{name}: {args[0]}: No such file or directory\n", False
    if command.startswith("./") or command.startswith("/tmp/"):
        return f"-bash: {words[0]}: Permission denied\n", False
    return f"{name}: command not found\n", False


def respond(line, session):
    """Answer one typed line. Returns (text to print, whether the session ends)."""
    out = []
    for command in split_chain(line):
        text, closed = _one(command, session)
        out.append(text)
        if closed:
            return "".join(out), True
    return "".join(out), False
