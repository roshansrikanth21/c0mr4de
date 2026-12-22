"""Account containers, against a tiny local app with a CSRF login, an access bug and a race."""
import importlib.util
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest

SPEC = importlib.util.spec_from_file_location("acct", Path(__file__).parents[1] / "benchmark" / "blind" / "acct.py")
acct = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(acct)


class App(BaseHTTPRequestHandler):
    left = 1

    def log_message(self, *a):
        pass

    def reply(self, code, body, ctype="application/json", cookie=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body.encode())

    def user(self):
        c = self.headers.get("Cookie") or ""
        b = self.headers.get("Authorization") or ""
        return c.split("sid=")[1].split(";")[0] if "sid=" in c else b.removeprefix("Bearer tokentokentoken-") or None

    def do_GET(self):
        if self.path == "/login":
            return self.reply(200, '<form><input type="hidden" name="csrf" value="x&amp;1"></form>', "text/html", "pre=1; Path=/")
        if self.path == "/private":
            return self.reply(200, json.dumps({"me": self.user()})) if self.user() else self.reply(401, "{}")
        self.reply(200, '{"invoice": "alice only"}') if self.user() else self.reply(401, "{}")   # any login may read it

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path == "/login":
            f = parse_qs(raw)
            if f.get("csrf") != ["x&1"] or "pre=1" not in (self.headers.get("Cookie") or ""):
                return self.reply(403, "bad csrf", "text/plain")
            return self.reply(200, "ok", "text/plain", f"sid={f['u'][0]}; Path=/; HttpOnly")
        if self.path == "/api/login":
            return self.reply(200, json.dumps({"data": {"token": "tokentokentoken-" + json.loads(raw)["u"]}}))
        if self.path == "/things":
            return self.reply(201, '{"thing": {"id": 77}}')
        ok = App.left > 0                      # check ... then use: the race
        time.sleep(0.15)
        App.left -= ok
        self.reply(200 if ok else 409, "{}")


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    App.left = 1
    srv = ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def call(*args):
        code = acct.main(list(args))
        return code, capsys.readouterr().out
    call("target", f"http://127.0.0.1:{srv.server_port}")
    call("add", "alice", "owner")
    call("add", "bob", "other company")
    assert "looks good" in call("login", "alice", "/login", "--data", "u=alice&p=1")[1]     # form login + CSRF field
    assert "bearer token" in call("login", "bob", "/api/login", "--json", '{"u":"bob"}')[1]
    yield call
    srv.shutdown()
    srv.server_close()


def test_containers_do_not_mix(run):
    assert '"alice"' in run("req", "alice", "GET", "/private")[1]
    assert '"bob"' in run("req", "bob", "GET", "/private")[1]
    assert "401" in run("req", "anon", "GET", "/private")[1]


def test_compare_shows_who_gets_in(run):
    out = run("compare", "GET", "/invoice/1")[1]
    assert "[bob] (other company) 200" in out and "IDENTICAL to alice" in out and "[anon] (logged out) 401" in out
    assert "allowed: alice, bob" in out


def test_race_sends_together(run):
    assert int(run("race", "alice", "POST", "/redeem", "-n", "5")[1].split(": ")[1].split()[0]) > 1


def test_who_tracks_owner(run):
    run("req", "alice", "POST", "/things", "--json", "{}")
    assert "created: /things id=77" in run("who")[1]


def test_logins_never_leave_the_target(run):
    for url in ("http://evil.example/x", "//evil.example/x"):
        code, out = run("req", "alice", "GET", url)
        assert code == 1 and "not sent" in out
    assert "must not be sent to another host" in run("target", "http://evil.example")[1]


def test_failed_login_and_unknown_account_say_so(run):
    assert "PROBABLY FAILED" in run("login", "alice", "/redeem", "--json", "{}")[1]
    assert run("req", "carol", "GET", "/")[0] == 1


def test_git_bash_path_rewriting_is_undone(run):
    out = run("req", "alice", "GET", "C:/Program Files/Git/private", "C:/Users/x/AppData/Local/Programs/Git/private?a=1")[1]
    assert "GET /private: 200" in out and "GET /private?a=1: 200" in out
