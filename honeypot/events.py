"""One JSON line per event, on standard output and (if set) in a file.

Every event has the same flat fields, so the Sigma rules can name them directly:
ts, sensor, proto, event, session, src_ip, src_port, dst_port, and then the fields that
belong to the event (username, password, command, method, path, user_agent, status, client).
"""

import json
import os
import sys
import threading
import uuid
from datetime import datetime, timezone

SENSOR = os.environ.get("HONEYPOT_SENSOR", "hp-chile-1")
_lock = threading.Lock()
_file = None
ready = False  # set once the doors are up; the start-up self-test is not an attacker


def open_log(path):
    """Also append every event to this file (the volume in a real deployment)."""
    global _file
    if path:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        _file = open(path, "a", encoding="utf-8", buffering=1)


def new_session():
    return uuid.uuid4().hex[:12]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def emit(proto, event, session, peer, dst_port, **fields):
    """Write one event. Values are cut to 512 characters: an attacker decides their length."""
    if not ready:
        return None
    record = {
        "ts": now(),
        "sensor": SENSOR,
        "proto": proto,
        "event": event,
        "session": session,
        "src_ip": peer[0],
        "src_port": peer[1],
        "dst_port": dst_port,
    }
    for key, value in fields.items():
        if value is None:
            continue
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if isinstance(value, str):
            value = value[:512]
        record[key] = value
    line = json.dumps(record, ensure_ascii=False)
    with _lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
        if _file:
            _file.write(line + "\n")
    return record
