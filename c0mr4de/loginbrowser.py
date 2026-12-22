"""Operator login window.

Opens a real (headed) Chromium window at the target's login page. The OPERATOR
logs in by hand - c0mr4de never types credentials. When they press "capture",
we read the session cookies (and any bearer-looking token in web storage) for
that host and hand them to `auth.set_auth`, so every c0mr4de request to that
host runs as the logged-in user. Values are never logged or returned.

Playwright's sync API is bound to the thread that started it, so one worker
thread owns the browser and everything else talks to it through a queue.
"""
from __future__ import annotations

import queue
import re
import threading
from pathlib import Path
from urllib.parse import urlparse

import os

HEADLESS = os.environ.get("C0MR4DE_LOGIN_HEADLESS") == "1"   # tests only; the operator needs to see the window
PROFILE = Path(os.environ.get("C0MR4DE_LOGIN_PROFILE", str(Path("workspace") / "login-profile")))   # persistent, so a second login is often unnecessary
_JWT = re.compile(r"^(Bearer\s+)?eyJ[\w-]+\.[\w-]+\.[\w-]*$")

_q: "queue.Queue[tuple]" = queue.Queue()
_worker: threading.Thread | None = None
_state = {"open": False, "url": "", "host": "", "error": ""}
_lock = threading.Lock()


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _cookie_matches(host: str, domain: str) -> bool:
    d = domain.lstrip(".").lower()
    return host == d or host.endswith("." + d) or d.endswith(host)


def _launch(pw):
    """Bundled Chromium first, then the Edge / Chrome already on the machine
    (the bundled build can be missing or broken; Edge ships with Windows)."""
    last = None
    for channel in (None, "msedge", "chrome"):
        try:
            kw = {"channel": channel} if channel else {}
            return pw.chromium.launch_persistent_context(str(PROFILE), headless=HEADLESS, no_viewport=not HEADLESS,
                                                         **kw)
        except Exception as exc:
            last = exc
    raise last


def _run() -> None:
    from playwright.sync_api import sync_playwright
    pw = ctx = page = None
    while True:
        cmd, arg, reply = _q.get()
        try:
            if cmd == "open":
                if ctx is None:
                    pw = sync_playwright().start()
                    PROFILE.mkdir(parents=True, exist_ok=True)
                    ctx = _launch(pw)
                    page = ctx.pages[0] if ctx.pages else ctx.new_page()
                page.goto(arg, wait_until="domcontentloaded", timeout=30000)
                page.bring_to_front()
                reply.put({"ok": True})
            elif cmd == "capture":
                if ctx is None:
                    reply.put({"ok": False, "error": "no login window is open"})
                    continue
                url = page.url or arg
                host = _host(arg) or _host(url)
                # SSO: the login page and the app often live on different hosts
                # (my.example.edu -> students.example.edu). Capture both - the host
                # the operator opened AND wherever the login finished.
                hosts = [h for h in dict.fromkeys([host, _host(url)]) if h]
                jar = ctx.cookies()
                per_host = []
                for h in hosts:
                    cs = [c for c in jar if _cookie_matches(h, c["domain"])]
                    if cs:
                        per_host.append({"host": h, "cookie": "; ".join(f"{c['name']}={c['value']}" for c in cs),
                                         "names": [c["name"] for c in cs]})
                cookies = [c for c in jar if _cookie_matches(host, c["domain"])]
                token = ""
                try:
                    vals = page.evaluate("() => [...Object.values(localStorage), ...Object.values(sessionStorage)]")
                    for v in vals or []:
                        v = str(v).strip().strip('"')
                        if _JWT.match(v):
                            token = v if v.lower().startswith("bearer ") else "Bearer " + v
                            break
                except Exception:
                    pass
                reply.put({"ok": True, "host": host, "current_url": url,
                           "cookie": "; ".join(f"{c['name']}={c['value']}" for c in cookies),
                           "names": [c["name"] for c in cookies], "token": token, "per_host": per_host})
            elif cmd == "_test_eval":   # test hook: drive the page the way a human would
                page.evaluate(arg)
                page.wait_for_load_state("domcontentloaded")
                reply.put({"ok": True, "url": page.url})
            elif cmd == "close":
                try:
                    if ctx is not None:
                        ctx.close()
                    if pw is not None:
                        pw.stop()
                finally:
                    pw = ctx = page = None
                reply.put({"ok": True})
        except Exception as exc:   # browser closed by the user, navigation failed, ...
            if cmd != "close":
                try:
                    if ctx is not None:
                        ctx.close()
                    if pw is not None:
                        pw.stop()
                except Exception:
                    pass
                pw = ctx = page = None
            reply.put({"ok": False, "error": str(exc).splitlines()[0][:200]})


def _call(cmd: str, arg: str = "", timeout: float = 60) -> dict:
    global _worker
    if _worker is None or not _worker.is_alive():
        _worker = threading.Thread(target=_run, name="c0mr4de-login-browser", daemon=True)
        _worker.start()
    reply: "queue.Queue[dict]" = queue.Queue()
    _q.put((cmd, arg, reply))
    try:
        return reply.get(timeout=timeout)
    except queue.Empty:
        return {"ok": False, "error": f"browser did not answer within {timeout:.0f}s"}


def open_login(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    r = _call("open", url)
    with _lock:
        _state.update(open=r.get("ok", False), url=url, host=_host(url), error=r.get("error", ""))
    return {**_state}


def capture() -> dict:
    """Capture the session into the auth store. Returns names only, never values."""
    from c0mr4de import auth
    with _lock:
        url = _state["url"]
    r = _call("capture", url)
    if not r.get("ok"):
        with _lock:
            _state.update(open=False, error=r.get("error", ""))
        return {"ok": False, "error": r.get("error", "capture failed")}
    per_host = r.get("per_host") or []
    if not r["cookie"] and not r["token"] and not per_host:
        return {"ok": False, "error": "no cookies or token found for this site yet - finish logging in, then capture"}
    headers = {"Authorization": r["token"]} if r["token"] else {}
    h = auth.set_auth(r["host"], cookie=r["cookie"], headers=headers) if (r["cookie"] or r["token"]) else r["host"]
    for ph in per_host:   # the app host an SSO login landed on, if different
        if ph["host"] != r["host"]:
            auth.set_auth(ph["host"], cookie=ph["cookie"])
    return {"ok": True, "host": h, "cookies": r["names"], "bearer": bool(r["token"]),
            "captured": [ph["host"] for ph in per_host], "hosts": auth.status()}


def close() -> dict:
    r = _call("close", timeout=20)
    with _lock:
        _state.update(open=False)
    return r


def status() -> dict:
    with _lock:
        return {**_state}
