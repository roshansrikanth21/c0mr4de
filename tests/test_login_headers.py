"""A saved login goes to its own host and nowhere else."""
import pytest

from c0mr4de import auth
from c0mr4de.tools import browser


class Session:
    """Stands in for the browser's debugging session."""

    def __init__(self):
        self.sent, self.paused = [], None

    def on(self, event, handler):
        self.paused = handler

    def send(self, method, params=None):
        self.sent.append((method, params))


class Page:
    def __init__(self):
        self.session = Session()
        self.context = type("Context", (), {"new_cdp_session": lambda _self, page: page.session})()


@pytest.fixture(autouse=True)
def login():
    auth.clear_auth()
    auth.set_auth("app.test", headers={"Authorization": "Bearer t", "X-Api-Key": "k"})
    yield
    auth.clear_auth()


def headers_for(url, already):
    """What one request (or one redirect hop) leaves the browser with; None = untouched."""
    page = Page()
    browser._send_login_headers(page)
    page.session.paused({"requestId": "1", "request": {"url": url, "headers": already}})
    method, params = page.session.sent[-1]
    assert method == "Fetch.continueRequest"
    return {h["name"]: h["value"] for h in params["headers"]} if "headers" in params else None


@pytest.mark.parametrize("url", ["http://app.test/", "https://api.app.test/x"])
def test_added_on_the_saved_host_and_below(url):
    assert headers_for(url, {"User-Agent": "u", "authorization": "old"}) == {
        "User-Agent": "u", "Authorization": "Bearer t", "X-Api-Key": "k"}


@pytest.mark.parametrize("url", [
    "http://cdn.example/a.js", "http://app.test.cdn.example/", "http://app.test:80@cdn.example/"])
def test_every_other_host_is_left_alone(url):
    assert headers_for(url, {"User-Agent": "u"}) is None


def test_navigating_sets_nothing_context_wide(monkeypatch):
    page = Page()
    page.goto = lambda url, **kw: None
    page.title = lambda: "t"
    page.inner_text = lambda selector: "body"
    page.context.set_extra_http_headers = lambda headers: pytest.fail("these go to every host")
    monkeypatch.setattr(browser, "_ensure_page", lambda: page)
    for _ in range(2):
        assert "[authenticated session]" in browser.browser_navigate("http://app.test/")
    assert page.session.sent == [("Fetch.enable", None)]   # wired once


@pytest.mark.parametrize("url", ["http://app.test:80@cdn.example/", "http://app.test@cdn.example/"])
def test_a_saved_name_before_the_at_sign_gets_nothing(url):
    auth.set_auth("app.test", cookie="sid=1")
    assert auth.for_url(url) == {}
