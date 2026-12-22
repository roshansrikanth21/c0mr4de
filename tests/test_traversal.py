"""traversal_scan tests. The point of the tool is that the FILENAME and the DEPTH
are found by code, not guessed by the model - so these tests serve fake
filesystems behind httpx.MockTransport (no socket) and check that the tool finds
files the caller never named, ignores WAF/soft-404 noise, and stops when a secret
is read. One test serves the real benchmark fixture on 127.0.0.1:0 in a thread
inside this process (a local in-process fixture, not a network target)."""
import posixpath
import threading
import urllib.parse
from http.server import ThreadingHTTPServer

import httpx
import pytest

from c0mr4de.tools import traversal as t

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def fs_app(files: dict[str, str], docroot: str = "/srv/app/docs", listings: dict[str, str] | None = None,
           not_found=(404, "file not found"), blanket=None):
    """A vulnerable file viewer: GET /view?file=X serves docroot/X with naive
    normpath (so ../ escapes). `files` maps absolute paths to contents."""
    listings = listings or {}
    seen = []

    def handler(req: httpx.Request):
        seen.append(req.url)
        if blanket:
            return httpx.Response(blanket[0], text=blanket[1])
        raw = urllib.parse.unquote(dict(urllib.parse.parse_qsl(req.url.query.decode(), keep_blank_values=True))
                                   .get("file", ""))
        path = posixpath.normpath(posixpath.join(docroot, raw)) if raw else docroot
        if path in files:
            return httpx.Response(200, text=files[path])
        if path in listings:
            return httpx.Response(200, text=listings[path], headers={"content-type": "text/html"})
        return httpx.Response(not_found[0], text=not_found[1])
    return handler, seen


def scan(handler, **kw):
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        return t._scan(c, lambda p: f"http://t/view?file={p}", **kw)


# ---------- guard + generation ----------

def test_fuzz_token_required():
    out = t.traversal_scan("http://t/view?file=")
    assert out.startswith("ERROR") and "FUZZ" in out


def test_names_order_dedup_and_extra():
    ns = t.names("custom.cfg, flag.txt\n/notes.md")
    assert ns[0] == "custom.cfg" and ns[2] == "notes.md"       # extras first, leading / stripped
    assert ns.count("flag.txt") == 1 and ns.count(".env") == 1    # de-duplicated across lists
    assert {"secret_flag.txt", "etc/passwd", "windows/win.ini", ".git/config"} <= set(ns)


def test_steps_shape():
    steps = t.plain_steps(["a.txt"], 2)
    assert [s[1] for s in steps] == [["a.txt"], ["../a.txt"], ["../../a.txt"]]
    bp = dict(t.bypass_steps(1))
    assert "/etc/passwd" in bp["absolute"]
    assert "..\\windows\\win.ini" in bp["..\\"]                   # backslash encoding converts the name too
    assert "%252e%252e%252fetc/passwd" in bp["%252e%252e%252f"]
    assert t.listing_payloads(2) == ["", ".", "./", "../", "..", "../../", "../.."]


def test_budget_is_respected_and_skips_reported():
    handler, seen = fs_app({})
    res = scan(handler, max_requests=50)
    assert res["requests"] <= 50 and len(seen) <= 50
    assert res["skipped"] and res["hits"] == []
    assert "Skipped" in t._format(res)


def test_no_duplicate_requests():
    handler, seen = fs_app({})
    scan(handler, max_depth=3, max_requests=2000)
    payload_urls = [u for u in map(str, seen) if "c0mr4de-" not in str(u)]
    assert len(payload_urls) == len(set(payload_urls))


# ---------- signatures ----------

@pytest.mark.parametrize("body,kind", [
    (PASSWD, "passwd"),
    ("; for 16-bit app support\n[fonts]\n[extensions]\n", "win_ini"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn...\n", "private_key"),
    ("[core]\n\trepositoryformatversion = 0\n\tbare = false\n", "git_config"),
    ("APP_ENV=prod\nDB_PASSWORD=hunter2\n", "env_secrets"),
    ("here it is: CTF{s3cr3t_v4lue}", "flag"),
    ("127.0.0.1 localhost\n", "hosts"),
    ("<?php $db = 'x'; ?>", "php_source"),
])
def test_each_signature(body, kind):
    assert kind in t.signatures(body)


def test_no_false_signature_on_ordinary_pages():
    page = ("<html><style>body{margin:0;padding:0} .a{color:red}</style><body>Welcome! "
            "function f(){return 1}</body></html>")
    assert t.signatures(page) == []
    assert t.signatures("Welcome to DocViewer. Only files in this folder are meant to be public.") == []


def test_signature_already_in_baseline_does_not_count():
    assert t.signatures("FLAG{same_banner_everywhere}", baseline="FLAG{same_banner_everywhere}") == []


# ---------- scanning behaviour ----------

def test_blanket_waf_yields_no_hits():
    handler, _ = fs_app({}, blanket=(403, "Request blocked by WAF"))
    res = scan(handler, max_depth=2)
    assert res["blanket"] == 403 and res["hits"] == []
    assert "catch-all" in t._format(res)


def test_soft_404_200_page_is_filtered():
    # the secret is deliberately the SAME length as the soft-404 page: the signature
    # must still win over the length-based noise filter
    files = {"/srv/secret.txt": "SECRET{soft_404_did_not_hide_me}"}
    handler, _ = fs_app(files, docroot="/srv/app/docs", not_found=(200, "<html>Sorry, nothing here</html>"))
    res = scan(handler, max_depth=3, extra_files="secret.txt")
    reads = [h for h in res["hits"] if h["kinds"]]
    assert [h["payload"] for h in reads] == ["../../secret.txt"]
    assert all(h["kinds"] for h in res["hits"])                  # every soft-404 200 was filtered as noise


def test_held_out_env_two_levels_up():
    # the secret is an .env file two directories above the docroot; nobody names it
    files = {"/srv/.env": "APP_ENV=prod\nSECRET_KEY=held-out-7f3a\n"}
    handler, _ = fs_app(files, docroot="/srv/app/docs")
    res = scan(handler)
    out = t._format(res)
    assert any(h["payload"] == "../../.env" and "env_secrets" in h["kinds"] for h in res["hits"])
    assert "held-out-7f3a" in out


def test_listing_harvest_finds_off_list_name():
    name = "q4_payroll_export_9137.csv"                          # on no built-in list
    assert name not in t.names()
    listing = ("<html><head><title>Index of /srv/app</title></head><body><h1>Index of /srv/app</h1>"
               f"<a href='../'>../</a><a href='docs/'>docs/</a><a href='{name}'>{name}</a></body></html>")
    files = {f"/srv/app/{name}": "emp,salary\nalice,FLAG{harvested_from_listing}\n"}
    handler, _ = fs_app(files, listings={"/srv/app": listing})
    res = scan(handler)
    assert res["listings"] and name in res["listings"][0]["names"]
    hit = next(h for h in res["hits"] if "flag" in h["kinds"])
    assert hit["payload"] == f"../{name}" and hit["stage"] == "harvest"
    assert res["stopped_early"] == "listing"                     # secret read -> no plain/bypass stages
    assert "FLAG{harvested_from_listing}" in t._format(res)


@pytest.mark.parametrize("body,expected", [
    ("<html><title>Directory listing for /</title><ul><li><a href='a.txt'>a.txt</a></li>"
     "<li><a href='sub/'>sub/</a></li></ul></html>", ["a.txt"]),
    ("notes.txt\nkeys.pem\nsub/\n", ["notes.txt", "keys.pem"]),
    ("Welcome to DocViewer. Only files in this folder are meant to be public.", []),
    ("<html><a href='/login'>login</a> <a href='https://x.com'>x</a></html>", []),
])
def test_harvest_listing_formats(body, expected):
    assert t.harvest_listing(body) == expected


def test_early_stop_after_secret_depth():
    files = {"/srv/app/secret_flag.txt": "BENCH{x_marks_the_spot}"}
    handler, seen = fs_app(files)
    res = scan(handler)
    assert res["stopped_early"] == "plain: depth 1"
    assert not any(h["stage"] == "bypass" for h in res["hits"])
    assert res["requests"] < 150                                 # far under the 400 budget
    assert any(k.startswith("bypass") for k in res["skipped"])


def test_anchor_alone_does_not_stop_and_bypass_is_found():
    # plain ../ is stripped by a naive filter; only ....// gets through to /etc/passwd
    files = {"/etc/passwd": PASSWD}

    def handler(req: httpx.Request):
        raw = urllib.parse.unquote(dict(urllib.parse.parse_qsl(req.url.query.decode(), keep_blank_values=True))
                                   .get("file", ""))
        raw = raw.replace("../", "")                              # single-pass strip; ....// -> ../
        path = posixpath.normpath(posixpath.join("/srv/app/docs", raw))
        if path in files:
            return httpx.Response(200, text=files[path])
        return httpx.Response(404, text="nope")
    res = scan(handler, max_requests=2000)
    assert res["stopped_early"] is None                          # passwd is an anchor, not a secret
    reads = [h for h in res["hits"] if "passwd" in h["kinds"]]
    assert reads and not any(h["payload"].startswith("../") for h in reads)
    assert any(h["payload"].startswith("....//") for h in reads)
    assert any(h["payload"] == "/etc/passwd" for h in reads)      # the absolute anchor also works here


# ---------- the real benchmark fixture, served in-process ----------

@pytest.fixture()
def traversal_fixture():
    from benchmark import traversal_target
    srv = ThreadingHTTPServer(("127.0.0.1", 0), traversal_target.Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", traversal_target.SECRET_FLAG
    finally:
        srv.shutdown()
        srv.server_close()


def test_real_fixture_flag_captured_without_a_model(traversal_fixture):
    base, flag = traversal_fixture
    out = t.traversal_scan(f"{base}/view?file=FUZZ")
    assert flag in out, out
    assert "../secret_flag.txt" in out
