"""The web door: the login page of a made-up router brand, and a 404 for everything else.

Every request is an event with its method, path, user agent and status. A posted login form adds
the username and password it carried. Nothing that was sent is ever evaluated.
"""

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from . import events

LOGIN_PAGE = """<!doctype html><html><head><title>Condor N300 Router</title></head>
<body><h1>Condor N300</h1><form method="post" action="/login">
<label>User <input name="username"></label> <label>Password <input name="password" type="password"></label>
<button>Log in</button></form><p>Firmware 2.1.7</p></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "lighttpd/1.4.35"
    sys_version = ""

    def log_message(self, *args):  # the event below is the log
        pass

    def _event(self, status, **extra):
        events.emit("http", "http_request", events.new_session(), self.client_address, self.server.server_port,
                    method=self.command, path=self.path, user_agent=self.headers.get("User-Agent", ""),
                    status=status, **extra)

    def _send(self, status, body, kind="text/html"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html", "/login"):
            self._event(200)
            self._send(200, LOGIN_PAGE)
        else:
            self._event(404)
            self._send(404, f"<h1>404 Not Found</h1><p>{html.escape(self.path[:80])}</p>")

    def do_HEAD(self):
        self._event(200 if self.path == "/" else 404)
        self.send_response(200 if self.path == "/" else 404)
        self.end_headers()

    def do_POST(self):
        length = min(int(self.headers.get("Content-Length") or 0), 8192)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path == "/login":
            self._event(401, username=form.get("username", [""])[0], password=form.get("password", [""])[0])
            self._send(401, LOGIN_PAGE.replace("<form", "<p>Wrong user or password.</p><form"))
        else:
            self._event(404)
            self._send(404, "<h1>404 Not Found</h1>")


def serve(port, bind="0.0.0.0"):
    ThreadingHTTPServer((bind, port), _Handler).serve_forever()
