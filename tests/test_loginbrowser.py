"""Login window: the operator logs in by hand, c0mr4de captures the session."""
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("playwright")


@pytest.fixture()
def lab(tmp_path, monkeypatch):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "labs" / "vulnshop" / "api"))
    from index import handler
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("C0MR4DE_LOGIN_HEADLESS", "1")
    import importlib
    from c0mr4de import loginbrowser
    importlib.reload(loginbrowser)
    monkeypatch.setattr(loginbrowser, "PROFILE", tmp_path / "profile")
    yield f"http://127.0.0.1:{srv.server_port}", loginbrowser
    loginbrowser.close()
    srv.shutdown()


def test_capture_after_manual_login_sets_auth(lab):
    base, lb = lab
    from c0mr4de import auth
    auth.clear_auth()
    st = lb.open_login(base + "/login")
    assert st["open"] and st["host"] == "127.0.0.1"
    # nothing to capture before the human logs in
    assert lb.capture()["ok"] is False
    r = lb._call("_test_eval", "() => { document.querySelector('[name=username]').value='guest';"
                               "document.querySelector('[name=password]').value='guest';"
                               "document.querySelector('form').submit(); }")
    assert r["ok"]
    time.sleep(0.5)
    cap = lb.capture()
    assert cap["ok"] and cap["host"] == "127.0.0.1" and cap["cookies"] == ["session"]
    assert "value" not in str(cap).lower() or "eyJ" not in str(cap)   # values never returned
    import httpx
    a = auth.for_url(base + "/account")
    page = httpx.get(base + "/account", headers={"Cookie": a["cookie"]}, follow_redirects=False)
    assert page.status_code == 200 and "Signed in as <b>guest</b>" in page.text
    auth.clear_auth()
