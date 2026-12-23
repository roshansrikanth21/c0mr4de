"""The scope check has to read the same host the client will connect to."""
import httpx
import pytest

from c0mr4de import scope


@pytest.fixture(autouse=True)
def rules():
    scope.clear_scope()
    scope.set_scope(in_scope=["listed.test"], out_of_scope=["bank.test"])
    yield
    scope.clear_scope()


@pytest.mark.parametrize("url", [
    "http://listed.test:80@evil.test/",
    "http://listed.test@evil.test/",
    "http://listed.test:80:@evil.test/",
    "http://listed.test\\@evil.test/",      # httpx: log in as 'listed.test\' on evil.test
    "http://evil.test\\@listed.test/",      # browser: evil.test, path /@listed.test
    "http://evil.test\\.listed.test/",
])
def test_a_listed_name_in_the_url_does_not_let_another_host_through(url):
    assert scope.check(url) == "unknown"
    assert scope.block_tool_args("verify_finding", {"url": url})
    with pytest.raises(PermissionError):
        scope.require(url)


@pytest.mark.parametrize("url", [
    "http://listed.test:80@bank.test/", "http://listed.test\\@bank.test/", "http://bank.test./"])
def test_the_out_of_scope_list_cannot_be_dodged(url):
    assert scope.check(url) == "out"


@pytest.mark.parametrize("url", [
    "listed.test", "https://API.listed.test:8443/x", "http://user:pw@listed.test/",
    "https://listed.test./a?next=http://evil.test/", "http://listed.test/f?p=..\\..\\win.ini"])
def test_ordinary_in_scope_urls_still_pass(url):
    assert scope.check(url) == "in"


def test_the_userinfo_trick_really_does_reach_the_other_host():
    """Why the cases above matter: this is where the HTTP client would connect."""
    assert httpx.URL("http://listed.test:80@evil.test/").host == "evil.test"
    assert httpx.URL("http://listed.test\\@evil.test/").host == "evil.test"
