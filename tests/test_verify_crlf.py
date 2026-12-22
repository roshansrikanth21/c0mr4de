"""CRLF checks against a real local server, because only a real HTTP parser shows whether a header was split."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from c0mr4de import scope
from c0mr4de.tools.verify import verify_finding


class App(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        nxt = parse_qs(u.query, keep_blank_values=True).get("next", [""])[0]
        if u.path == "/raw":                                # vulnerable: the value goes straight into the header
            loc = nxt
        elif u.path == "/narrow":                           # strips CR/LF, then cuts characters to one byte
            loc = nxt.replace("\r", "").replace("\n", "")
            loc = "".join(chr(ord(c) & 0xFF) for c in loc)
        elif u.path == "/clean":
            loc = nxt.replace("\r", "").replace("\n", "")   # payload text is still reflected, but inline
        elif u.path == "/echo":
            self.send_response(200)
            self.end_headers()
            return self.wfile.write(nxt.encode())           # reflected in the body only
        elif u.path.startswith("/old/"):
            loc = "/new/" + unquote(u.path[5:])             # vulnerable through the path
        else:
            loc = "/"
        self.send_response(302)
        self.send_header("Location", loc)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def base():
    scope.clear_scope()
    s = HTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()
    scope.clear_scope()


@pytest.mark.parametrize("path,point,technique", [
    ("/raw?next=/home", "next", "(CR LF)"), ("/narrow?next=/home", "next", "unicode"), ("/old/page", "path", "(CR LF)")])
def test_real_header_injection_is_confirmed(base, path, point, technique):
    out = verify_finding(claim="crlf", url=base + path, point=point)
    assert "CONFIRMED" in out and "UNCONFIRMED" not in out
    assert technique in out and "CWE-113" in out and "curl" in out


@pytest.mark.parametrize("path,point", [("/clean?next=/home", "next"), ("/echo?next=x", "next"), ("/other", "path")])
def test_reflection_is_not_header_injection(base, path, point):
    assert "UNCONFIRMED" in verify_finding(claim="crlf", url=base + path, point=point)


def test_out_of_scope_is_not_sent(base):
    scope.set_scope(out_of_scope=["127.0.0.1"])
    out = verify_finding(claim="crlf", url=base + "/raw?next=/home", point="next")
    assert "blocked by scope" in out and "[CONFIRMED]" not in out
