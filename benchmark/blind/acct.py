"""Account containers: several logged-in users at once, each with its own cookies and token.

  py acct.py target http://127.0.0.1:9000            set the one host every request goes to (do this first)
  py acct.py add <name> "<who they are>"             new empty container
  py acct.py login <name> <path> --data 'a=1&b=2'    log in (or --json '{...}'); keeps cookies, bearer token, hidden form fields
  py acct.py req <name> <METHOD> <path>... [body]    send requests as that account, one per path ("anon" = logged out)
  py acct.py compare <METHOD> <path> [body]          send the SAME request as every account plus anon, side by side
  py acct.py race <name> <METHOD> <path> -n 10 [body]  send n copies at the same instant
  py acct.py who                                     accounts, and which account created which object
Body options: --data 'form=body', --json '{"json":"body"}', --raw 'anything'; extra headers: -H 'Name: value' (repeatable).
The full last response of each account is saved in acct_out/<name>.txt
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import re
import sys
import threading
from html.parser import HTMLParser
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

STATE = Path("acct_state.json")
OUT = Path("acct_out")
ANON = "anon"
SHOW = 4000                                  # characters of body printed by req
# Git Bash rewrites an argument like /api/x into C:/Program Files/Git/api/x before we see it
GIT_BASH = re.compile(r"^[A-Za-z]:/(?:[^/]+/)*?Git(?=/)")
NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
TOKEN_KEYS = ("access_token", "accessToken", "token", "jwt", "id_token")


class Bad(Exception):
    """A mistake in how the tool was called; shown to the agent without a traceback."""


def load() -> dict:
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {"target": None, "accounts": {}, "made": []}


def save(st: dict) -> None:
    STATE.write_text(json.dumps(st, indent=1), encoding="utf-8")


def account(st: dict, name: str) -> dict:
    if name == ANON:
        return {"note": "logged out", "cookies": {}, "token": None}
    if name not in st["accounts"]:
        raise Bad(f"no account '{name}'. Known: {', '.join(st['accounts']) or 'none'}. Use: add {name} \"<who they are>\"")
    return st["accounts"][name]


def path_on_target(st: dict, url: str) -> str:
    """Every request stays on the target: a full URL is accepted only if it is the same origin."""
    if not st["target"]:
        raise Bad("no target yet. Use: target http://host:port")
    url = GIT_BASH.sub("", url)
    base, full = urlsplit(st["target"]), urlsplit(urljoin(st["target"] + "/", url))
    if (full.scheme, full.netloc) != (base.scheme, base.netloc):
        raise Bad(f"{url} is not on the target {st['target']}; not sent")
    return (full.path or "/") + (f"?{full.query}" if full.query else "")


def connect(st: dict) -> http.client.HTTPConnection:
    u = urlsplit(st["target"])
    cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    return cls(u.netloc, timeout=30)


def build_headers(acc: dict, ctype: str | None, extra: list[str]) -> dict:
    h = {"Accept": "*/*", "User-Agent": "acct/1"}
    if acc["cookies"]:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in acc["cookies"].items())
    if acc["token"]:
        h["Authorization"] = f"Bearer {acc['token']}"
    if ctype:
        h["Content-Type"] = ctype
    for line in extra:
        k, sep, v = line.partition(":")
        if not sep:
            raise Bad(f"header must look like 'Name: value', got {line!r}")
        for old in [x for x in h if x.lower() == k.strip().lower()]:
            del h[old]
        h[k.strip()] = v.strip()
    return h


def exchange(conn, method: str, path: str, body: str | None, headers: dict) -> dict:
    conn.request(method, path, body=body.encode() if body is not None else None, headers=headers)
    r = conn.getresponse()
    raw = r.read()
    return {"status": r.status, "type": r.getheader("Content-Type") or "", "location": r.getheader("Location"),
            "set_cookie": r.headers.get_all("Set-Cookie") or [], "text": raw.decode("utf-8", "replace"), "bytes": len(raw)}


def absorb(acc: dict, resp: dict) -> None:
    """Keep the cookies this response set, in this account's container only."""
    for line in resp["set_cookie"]:
        try:
            jar = SimpleCookie(line)
        except CookieError:
            continue
        for k, m in jar.items():
            if m.value == "" or m["max-age"] == "0" or "1970" in m["expires"]:
                acc["cookies"].pop(k, None)
            else:
                acc["cookies"][k] = m.value


def send(st: dict, name: str, method: str, url: str, body=None, ctype=None, extra=()) -> dict:
    acc, path = account(st, name), path_on_target(st, url)
    conn = connect(st)
    try:
        resp = exchange(conn, method.upper(), path, body, build_headers(acc, ctype, list(extra)))
    finally:
        conn.close()
    absorb(acc, resp)
    note_created(st, name, method, path, resp)
    keep(name, resp)
    return resp


def keep(name: str, resp: dict) -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / f"{name}.txt").write_text(resp["text"], encoding="utf-8")


def note_created(st: dict, name: str, method: str, path: str, resp: dict) -> None:
    """Remember who made what, so an id can be traced back to its owner."""
    if method.upper() != "POST" or resp["status"] not in (200, 201):
        return
    data = as_json(resp)
    objs = [data, *data.values()] if isinstance(data, dict) else []
    for o in objs:
        oid = o.get("id") if isinstance(o, dict) else None
        if isinstance(oid, (int, str)) and not isinstance(oid, bool):
            row = {"by": name, "via": path.split("?")[0], "id": oid}
            if row not in st["made"]:
                st["made"] = (st["made"] + [row])[-200:]
            return


def as_json(resp: dict):
    try:
        return json.loads(resp["text"])
    except ValueError:
        return None


def find_token(data) -> str | None:
    if isinstance(data, dict):
        for k in TOKEN_KEYS:
            if isinstance(data.get(k), str) and len(data[k]) >= 16:
                return data[k]
        for v in data.values():
            t = find_token(v)
            if t:
                return t
    return None


class _Hidden(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields: dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input" and (a.get("type") or "").lower() == "hidden" and a.get("name"):
            self.fields[a["name"]] = a.get("value") or ""


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def line(resp: dict) -> str:
    extra = f" -> {resp['location']}" if resp["location"] else ""
    return f"{resp['status']}{extra}  {resp['bytes']} bytes  {resp['type'].split(';')[0]}"


def login(st: dict, name: str, path: str, body: str | None, ctype: str | None, extra) -> str:
    acc = account(st, name)
    if name == ANON:
        raise Bad("anon is always logged out")
    if body is None:
        raise Bad("login needs --data or --json with the credentials")
    acc["cookies"], acc["token"] = {}, None
    if ctype == "application/x-www-form-urlencoded":
        page = send(st, name, "GET", path)       # picks up a pre-login cookie and any hidden CSRF field
        p = _Hidden()
        p.feed(page["text"])
        given = parse_qsl(body, keep_blank_values=True)
        body = urlencode([(k, v) for k, v in p.fields.items() if k not in dict(given)] + given)
    before = dict(acc["cookies"])
    resp = send(st, name, "POST", path, body, ctype, extra)
    acc["token"] = find_token(as_json(resp))
    got = ([f"cookies {', '.join(acc['cookies'])}"] if acc["cookies"] != before else []) + (["bearer token"] if acc["token"] else [])
    ok = resp["status"] < 400 and got
    return (f"[{name}] login {'looks good' if ok else 'PROBABLY FAILED'}: {line(resp)}; stored {' and '.join(got) or 'nothing new'}"
            + ("" if ok else f"\n{resp['text'][:600]}"))


def compare(st: dict, method: str, url: str, body, ctype, extra) -> str:
    if not st["accounts"]:
        raise Bad("no accounts yet; add at least one")
    rows, seen = [], {}
    for name in [*st["accounts"], ANON]:
        r = send(st, name, method, url, body, ctype, extra)
        key = (r["status"], hashlib.sha256(r["text"].encode()).hexdigest())
        same = seen.setdefault(key, name)
        rows.append((name, r, same))
    out = [f"{method.upper()} {GIT_BASH.sub('', url)} as each account:"]
    for name, r, same in rows:
        note = account(st, name)["note"]
        out.append(f"[{name}] ({note}) {line(r)}" + (f"  IDENTICAL to {same}" if same != name else ""))
        if same == name:
            out.append("    " + flat(r["text"])[:400])
    ok = [n for n, r, _ in rows if 200 <= r["status"] < 300]
    out.append(f"allowed: {', '.join(ok) or 'nobody'}. Should every one of them be? Full bodies: {OUT}/<name>.txt")
    return "\n".join(out)


def race(st: dict, name: str, method: str, url: str, n: int, body, ctype, extra) -> str:
    if not 2 <= n <= 30:
        raise Bad("-n must be between 2 and 30")
    acc, path = account(st, name), path_on_target(st, url)
    headers = build_headers(acc, ctype, list(extra))
    gate, res = threading.Barrier(n), [None] * n

    def one(i: int) -> None:
        conn = connect(st)
        try:
            conn.connect()                       # open first, so only the request itself is timed
            gate.wait(timeout=30)
            res[i] = exchange(conn, method.upper(), path, body, headers)
        except Exception as exc:  # noqa: BLE001 - one failed copy must not hide the others
            res[i] = {"error": f"{type(exc).__name__}: {exc}"}
            gate.abort()
        finally:
            conn.close()

    ts = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    groups: dict[str, int] = {}
    for r in res:
        k = r["error"] if "error" in r else f"{line(r)}  {flat(r['text'])[:300]}"
        groups[k] = groups.get(k, 0) + 1
    good = sum(1 for r in res if 200 <= r.get("status", 0) < 300)
    return "\n".join([f"[{name}] {n} copies of {method.upper()} {path} at once: {good} succeeded"]
                     + [f"  {c}x {k}" for k, c in groups.items()] + ["Now check the resulting state with req."])


def who(st: dict) -> str:
    out = [f"target: {st['target'] or 'not set'}"]
    for n, a in st["accounts"].items():
        has = ([f"cookies {', '.join(a['cookies'])}"] if a["cookies"] else []) + (["bearer token"] if a["token"] else [])
        out.append(f"[{n}] {a['note']}  |  {'; '.join(has) or 'NOT LOGGED IN'}")
        made = [f"{m['via']} id={m['id']}" for m in st["made"] if m["by"] == n]
        if made:
            out.append("    created: " + ", ".join(made[-15:]))
    return "\n".join(out + [f"[{ANON}] logged out (always available)"])


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="acct.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def cmd(name: str, *pos: str, body: bool = True):
        p = sub.add_parser(name)
        for x in pos:
            p.add_argument(x)
        if body:
            g = p.add_mutually_exclusive_group()
            g.add_argument("--data"); g.add_argument("--json"); g.add_argument("--raw")
            p.add_argument("-H", "--header", action="append", default=[])
        return p

    cmd("target", "url", body=False)
    cmd("add", "name", "note", body=False)
    cmd("login", "name", "path")
    cmd("req", "name", "method").add_argument("path", nargs="+")
    cmd("compare", "method", "path")
    cmd("race", "name", "method", "path").add_argument("-n", type=int, default=10)
    cmd("who", body=False)
    a = ap.parse_args(argv)
    st = load()
    body = ctype = None
    if hasattr(a, "data"):
        for val, ct in ((a.data, "application/x-www-form-urlencoded"), (a.json, "application/json"), (a.raw, None)):
            if val is not None:
                body, ctype = val, ct
    try:
        if a.cmd == "target":
            u = urlsplit(a.url)
            if u.scheme not in ("http", "https") or not u.netloc:
                raise Bad("target must look like http://host:port")
            new = f"{u.scheme}://{u.netloc}"
            if st["target"] not in (None, new) and st["accounts"]:
                raise Bad(f"target is already {st['target']}; its logins must not be sent to another host")
            st["target"] = new
            out = f"target {new}"
        elif a.cmd == "add":
            if not NAME.match(a.name) or a.name == ANON:
                raise Bad("name: 1-32 letters, digits, - or _, and not 'anon'")
            old = st["accounts"].get(a.name, {"cookies": {}, "token": None})
            st["accounts"][a.name] = {**old, "note": a.note}
            out = f"[{a.name}] {a.note}"
        elif a.cmd == "login":
            out = login(st, a.name, a.path, body, ctype, a.header)
        elif a.cmd == "req":
            parts = []
            for path in a.path:
                r = send(st, a.name, a.method, path, body, ctype, a.header)
                cut = f"\n... {len(r['text']) - SHOW} more characters" if len(r["text"]) > SHOW else ""
                if cut and path == a.path[-1]:
                    cut += f" in {OUT}/{a.name}.txt"
                parts.append(f"[{a.name}] {a.method.upper()} {GIT_BASH.sub('', path)}: {line(r)}\n{r['text'][:SHOW]}{cut}")
            out = "\n\n".join(parts)
        elif a.cmd == "compare":
            out = compare(st, a.method, a.path, body, ctype, a.header)
        elif a.cmd == "race":
            out = race(st, a.name, a.method, a.path, a.n, body, ctype, a.header)
        else:
            out = who(st)
    except (Bad, OSError, http.client.HTTPException) as exc:
        save(st)
        print(f"ERROR: {exc}")
        return 1
    save(st)
    print(out)
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main(sys.argv[1:]))
