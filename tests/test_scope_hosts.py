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


@pytest.mark.parametrize("url", [
    "http://\uff42ank.test/",     # full-width b: a browser folds it to bank.test
    "http://ban\u00adk.test/",    # soft hyphen: dropped
    "http://bank\u3002test/",     # ideographic full stop: a dot
    "http:bank.test",             # a browser needs no slashes after http:
    "https:/bank.test/x",
    "ht\ttp:bank.test",
])
def test_other_spellings_of_an_excluded_host_are_still_out(url):
    assert scope.check(url) == "out"


@pytest.mark.parametrize("url", [
    "http://167772165/", "http://10.5/", "http://012.0.0.5/", "http://0x0a000005/", "http://[::ffff:10.0.0.5]/"])
def test_other_spellings_of_an_excluded_address_are_still_out(url):
    scope.clear_scope()
    scope.set_scope(out_of_scope=["10.0.0.5"])
    assert scope.check(url) == "out"


@pytest.mark.parametrize("target, in_scope, out_of_scope, verdict", [
    ("010.0.0.5", ["8.0.0.5"], [], "unknown"),
    ("010.0.0.5", ["10.0.0.5"], [], "unknown"),
    ("010.0.0.5", [], ["10.0.0.5"], "out"),
    ("010.0.0.5", [], ["8.0.0.5"], "out"),
    ("08.0.0.1", [], ["8.0.0.1"], "out"),
    ("http://010.0.0.5/", ["8.0.0.5"], [], "unknown"),
    ("010.0.0.5", ["8.0.0.5", "10.0.0.5"], [], "in"),
])
def test_leading_zeros_have_to_pass_both_ways_they_are_read(target, in_scope, out_of_scope, verdict):
    """nmap scans 10.0.0.5 for 010.0.0.5, a browser opens 8.0.0.5."""
    scope.clear_scope()
    scope.set_scope(in_scope=in_scope, out_of_scope=out_of_scope)
    assert scope.check(target) == verdict


@pytest.mark.parametrize("in_scope", [["listed.test"], []])
def test_a_look_alike_spelling_does_not_open_an_excluded_subdomain(in_scope):
    """The parent is listed, or nothing is, so only the exclusion stands in the way."""
    scope.clear_scope()
    scope.set_scope(in_scope=in_scope, out_of_scope=["admin.listed.test"])
    for url in ("http://\uff41dmin.listed.test/", "http://ad\u00admin.listed.test/", "http://admin\u3002listed.test/"):
        assert scope.check(url) == "out"
        assert scope.block_tool_args("browser_navigate", {"url": url})


def test_an_international_name_matches_its_punycode():
    scope.clear_scope()
    scope.set_scope(in_scope=["m\u00fcnchen.test"])
    assert scope.check("https://xn--mnchen-3ya.test/") == "in"
    assert scope.check("https://M\u00fcnchen.test/") == "in"


@pytest.mark.parametrize("target", ["listed.test/16", "10.0.0.0/8", "10.0.0.1-254", "192.168.1.-"])
def test_a_network_range_is_not_a_listed_host(target):
    scope.set_scope(in_scope=["listed.test", "10.0.0.0", "10.0.0.1", "192.168.1.1"])
    assert scope.check(target) == "unknown"
    assert "network range" in scope.block_tool_args("nmap", {"target": target})


def test_network_ranges_stay_allowed_with_no_scope():
    scope.clear_scope()
    assert scope.check("10.0.0.0/24") == "in"
