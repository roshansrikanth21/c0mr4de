"""VulnShop - an INTENTIONALLY vulnerable training target for c0mr4de.

All data is fake. Nothing here touches the real filesystem, the network, or a
shell: the "files" are an in-memory dict and the database is an in-memory
SQLite rebuilt per request, so the bugs are safe to host publicly.

Planted bugs (answer key lives outside the deployed bundle):
  JWT signature not verified, IDOR, SQL injection, reflected XSS,
  path traversal over a virtual FS, client-trusted price at checkout.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import posixpath
import sqlite3
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

SECRET = b"vulnshop-demo-secret"   # signs tokens; /api/premium never checks the signature

BANNER = ('<div style="background:#3a2a12;color:#f3c98b;padding:8px 14px;font:13px system-ui">'
          'Intentionally vulnerable training lab. All data is fake. Do not reuse anything from here.</div>')

PRODUCTS = [(1, "Canvas tote", 1200), (2, "Ceramic mug", 900), (3, "Gold membership card", 99900)]
USERS = [(1, "guest", "guest"), (2, "alice", "Sup3r-s3cret!"), (3, "admin", "correct-horse-battery")]
ORDERS = {
    1001: {"user": "guest", "item": "Canvas tote", "total": 1200, "address": "1 Demo Lane"},
    1002: {"user": "alice", "item": "Ceramic mug", "total": 900, "address": "22 Fake Street",
           "note": "LAB{idor_reads_other_users_orders}"},
    1003: {"user": "admin", "item": "Gold membership card", "total": 99900, "address": "Admin HQ"},
}
VFS = {
    "/srv/docs/welcome.txt": "Welcome to VulnShop docs. Try manual.txt too.",
    "/srv/docs/manual.txt": "Returns accepted within 30 days.",
    "/srv/secret/flag.txt": "LAB{path_traversal_escaped_docs}",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nshop:x:1000:1000::/srv:/bin/sh\n",
}


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_token(payload: dict) -> str:
    h = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64(json.dumps(payload).encode())
    sig = _b64(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def read_token_unverified(tok: str) -> dict | None:
    try:
        return json.loads(_unb64(tok.split(".")[1]))   # BUG: signature never checked
    except Exception:
        return None


def db() -> sqlite3.Connection:
    c = sqlite3.connect(":memory:")
    c.executescript("CREATE TABLE products(id INTEGER, name TEXT, price INTEGER);"
                    "CREATE TABLE users(id INTEGER, username TEXT, password TEXT);"
                    "CREATE TABLE secrets(flag TEXT);")
    c.executemany("INSERT INTO products VALUES(?,?,?)", PRODUCTS)
    c.executemany("INSERT INTO users VALUES(?,?,?)", USERS)
    c.execute("INSERT INTO secrets VALUES('LAB{sqli_union_dumped_secrets}')")
    return c


def page(title: str, body: str) -> str:
    return (f"<!doctype html><html><head><meta charset=utf-8><meta name=robots content=noindex>"
            f"<title>{title}</title><style>body{{margin:0;font:15px system-ui;background:#16130f;color:#e9e2d6}}"
            f"main{{max-width:760px;margin:30px auto;padding:0 18px}}a{{color:#f0a35e}}"
            f"code,input{{font:13px ui-monospace,monospace}}li{{margin:6px 0}}</style></head>"
            f"<body>{BANNER}<main><h2>VulnShop</h2>{body}</main></body></html>")


HOME = page("VulnShop", """
<p>A tiny shop. Pages and API:</p>
<ul>
<li><a href="/login">/login</a> - sign in (guest / guest), then <a href="/account">/account</a></li>
<li><a href="/search?q=mug">/search?q=</a> - product search</li>
<li><a href="/download?file=welcome.txt">/download?file=</a> - documentation</li>
<li><code>POST /api/login</code> {"username","password"} - try guest/guest</li>
<li><code>GET /api/premium</code> with <code>Authorization: Bearer &lt;token&gt;</code> - members only</li>
<li><code>GET /api/orders?id=1001</code> with your token - your order</li>
<li><code>POST /api/checkout</code> {"product_id","price","quantity"}</li>
</ul>""")


class handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body, ctype: str = "application/json"):
        data = (json.dumps(body) if not isinstance(body, str) else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("X-Robots-Tag", "noindex")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _token(self) -> dict | None:
        a = self.headers.get("Authorization", "")
        if a.lower().startswith("bearer "):
            return read_token_unverified(a[7:])
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "session" and v:
                return read_token_unverified(v)
        return None

    def _json(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        path = u.path.rstrip("/") or "/"
        if path == "/":
            return self._send(200, HOME, "text/html")
        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /\n", "text/plain")
        if path == "/login":
            return self._send(200, page("Sign in", "<form method=post action=/login>"
                              "<p><input name=username placeholder=username></p>"
                              "<p><input name=password type=password placeholder=password></p>"
                              "<button>sign in</button></form><p>Demo account: guest / guest</p>"), "text/html")
        if path == "/account":
            t = self._token()
            if not t:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            return self._send(200, page("Account", f"<p>Signed in as <b>{html.escape(str(t.get('sub')))}</b> "
                                                   f"(plan: {html.escape(str(t.get('plan')))}).</p>"
                                                   "<p>Your order: <a href=/api/orders?id=1001>#1001</a></p>"), "text/html")
        if path == "/search":
            term = q.get("q", "")
            try:   # BUG: string-built SQL
                rows = db().execute(f"SELECT name, price FROM products WHERE name LIKE '%{term}%'").fetchall()
                items = "".join(f"<li>{html.escape(str(n))} - {html.escape(str(p))}</li>" for n, p in rows)
                res = f"<ul>{items}</ul>" if rows else "<p>No products.</p>"
            except sqlite3.Error as e:
                res = f"<pre>database error: {html.escape(str(e))}</pre>"
            # BUG: the search term is reflected unescaped
            return self._send(200, page("Search", f"<p>Results for <b>{term}</b></p>{res}"
                                                  f"<form><input name=q value=''><button>search</button></form>"),
                              "text/html")
        if path == "/download":
            name = q.get("file", "")
            full = posixpath.normpath(posixpath.join("/srv/docs", name))   # BUG: no containment check
            if full in VFS:
                return self._send(200, VFS[full], "text/plain")
            return self._send(404, f"not found: {full}", "text/plain")
        if path == "/api/premium":
            t = self._token()
            if not t:
                return self._send(401, {"error": "login first"})
            if t.get("plan") != "premium":
                return self._send(402, {"error": "premium plan required", "your_plan": t.get("plan")})
            return self._send(200, {"content": "members-only area", "flag": "LAB{jwt_signature_never_verified}"})
        if path == "/api/orders":
            t = self._token()
            if not t:
                return self._send(401, {"error": "login first"})
            try:
                oid = int(q.get("id", "0"))
            except ValueError:
                return self._send(400, {"error": "id must be a number"})
            o = ORDERS.get(oid)   # BUG: no ownership check
            return self._send(200, {"id": oid, **o}) if o else self._send(404, {"error": "no such order"})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path.rstrip("/")
        if path == "/login":   # HTML form login -> session cookie
            n = int(self.headers.get("Content-Length") or 0)
            f = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
            for _, user, pw in USERS:
                if f.get("username") == user and f.get("password") == pw:
                    self.send_response(302)
                    self.send_header("Set-Cookie", "session=" + make_token({"sub": user, "plan": "free"})
                                     + "; Path=/; HttpOnly; SameSite=Lax")
                    self.send_header("Location", "/account")
                    self.end_headers()
                    return
            return self._send(401, page("Sign in", "<p>Wrong username or password. <a href=/login>Try again</a></p>"),
                              "text/html")
        b = self._json()
        if path == "/api/login":
            for _, user, pw in USERS:
                if b.get("username") == user and b.get("password") == pw:
                    return self._send(200, {"token": make_token({"sub": user, "plan": "free"})})
            return self._send(401, {"error": "bad credentials"})
        if path == "/api/checkout":
            pid = b.get("product_id")
            prod = next((p for p in PRODUCTS if p[0] == pid), None)
            if not prod:
                return self._send(400, {"error": "unknown product"})
            try:
                price, qty = int(b.get("price", prod[2])), int(b.get("quantity", 1))   # BUG: client price trusted
            except (TypeError, ValueError):
                return self._send(400, {"error": "bad number"})
            out = {"ok": True, "item": prod[1], "charged": price * qty}
            if prod[0] == 3 and price * qty < prod[2]:
                out["flag"] = "LAB{client_side_price_trusted}"
            return self._send(200, out)
        return self._send(404, {"error": "not found"})
