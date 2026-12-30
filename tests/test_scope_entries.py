"""What an operator can write as a scope entry. An exclusion that matches nothing protects nothing, and nobody
would notice, so every entry is either enforced or refused out loud."""
import sys

import pytest

from c0mr4de import scheduler, scope


@pytest.fixture(autouse=True)
def no_scope():
    scope.clear_scope()
    yield
    scope.clear_scope()


@pytest.mark.parametrize("entry, target", [
    # names
    ("*.admin.shop.test", "https://a.admin.shop.test/"), ("*.admin.shop.test", "x.y.admin.shop.test"),
    ("*.admin.shop.test", "http://A.Admin.Shop.Test./"), ("https://*.admin.shop.test/*", "a.admin.shop.test"),
    ("*.admin.shop.test:8443", "a.admin.shop.test"), (".admin.shop.test", "a.admin.shop.test"),
    ("*.m\u00fcnchen.test", "http://a.xn--mnchen-3ya.test/"), ("dev-*.shop.test", "http://dev-1.shop.test/"),
    ("dev-*.shop.test", "http://api.dev-1.shop.test/"), ("shop.*", "http://www.shop.test/"),
    ("*shop.test", "http://shop.test/"), ("*.*.shop.test", "a.b.shop.test"),
    # addresses
    ("10.0.0.0/8", "http://10.1.2.3/"), ("10.0.0.0/8", "10.255.255.255"), ("10.9.9.9/8", "10.1.2.3"),
    ("10.0.0.0/255.0.0.0", "10.1.2.3"), ("10.0.0.0/8", "http://0x0a010203/"), ("10.0.0.0/8", "http://167837955:8080/"),
    ("::ffff:10.0.0.5", "http://10.0.0.5/"), ("::ffff:10.0.0.0/104", "10.1.2.3"),
    ("10.0.0.0/8", "http://[::ffff:10.1.2.3]/"), ("10.0.0.0/8", "010.1.2.3"), ("8.0.0.0/8", "010.1.2.3"),
    ("10.0.0.*", "10.0.0.7"), ("10.*", "10.1.2.3"), ("10.0.0.x", "10.0.0.7"), ("10.X.X.X", "http://10.1.2.3/"),
    ("10.0.0.1-50", "10.0.0.50"), ("10.0.0.5:8443", "10.0.0.5"), ("https://10.0.0.5:8443/2024", "10.0.0.5"),
    ("10.0.0.1-10.0.0.50", "http://10.0.0.1/"), ("10.0.0.200 - 10.0.1.20", "10.0.1.3"),
    ("10.0.0.1\u201310.0.0.50", "10.0.0.9"),   # the dash a web page prints
    ("2001:db8::/32", "http://[2001:db8::1]/"), ("2001:db8::/32", "2001:db8::1"),
    ("2001:db8::1", "http://[2001:db8:0::1]:8443/"), ("http://[2001:db8::1]/", "2001:db8::1"),
])
@pytest.mark.parametrize("in_scope", [[], ["shop.test", "xn--mnchen-3ya.test", "10.0.0.0/8", "8.0.0.0/8", "2001:db8::/32"]])
def test_an_exclusion_covers_what_it_says(entry, target, in_scope):
    scope.set_scope(in_scope=in_scope, out_of_scope=[entry])
    assert scope.check(target) == "out"
    assert scope.block_tool_args("nmap", {"target": target})


@pytest.mark.parametrize("entry, target", [
    ("*.admin.shop.test", "http://www.shop.test/"), ("*.admin.shop.test", "http://notadmin.shop.test/"),
    ("*.admin.shop.test", "http://admin.shop.test.other.test/"), ("dev-*.shop.test", "http://dev.shop.test/"),
    ("10.0.0.0/8", "11.0.0.1"), ("10.0.0.1-50", "10.0.0.51"), ("10.0.0.1-50", "10.0.0.0"),
    ("10.0.0.0/8", "http://10.0.0.1.shop.test/"), ("10.0.0.*", "http://10.0.1.0/"), ("2001:db8::/32", "10.0.0.1"),
    ("2001:db8::1", "http://[2001:db8::2]/"), ("2001:db8::1", "2001:db8::2"),
])
def test_an_exclusion_covers_nothing_more(entry, target):
    scope.set_scope(out_of_scope=[entry])
    assert scope.check(target) == "in"


def test_an_excluded_wildcard_covers_the_bare_name_unless_that_is_listed():
    scope.set_scope(in_scope=["*.shop.test"], out_of_scope=["*.admin.shop.test"])
    assert scope.check("http://admin.shop.test/") == "out"
    scope.set_scope(in_scope=["shop.test"], out_of_scope=["*.shop.test"])   # "only the main site"
    assert scope.check("http://shop.test/") == "in"
    assert scope.check("http://www.shop.test/") == "out"


@pytest.mark.parametrize("entry, inside, outside", [
    ("*.shop.test", ["http://a.shop.test/", "a.b.shop.test"], ["http://shop.test/", "http://notshop.test/", "a.shop.test.evil.test"]),
    ("https://*.shop.test/*", ["http://a.shop.test/"], ["http://shop.test/"]),
    ("10.0.0.0/24", ["10.0.0.9", "http://10.0.0.255:8080/"], ["10.0.1.0", "http://10.0.0.evil.test/", "http://10.0.0.1-50/"]),
    ("10.0.0.1-50", ["10.0.0.1", "10.0.0.50"], ["10.0.0.51", "010.0.0.5"]),   # 010 is also read as 8
    ("2001:db8::/64", ["http://[2001:db8::9]/", "2001:db8::9"], ["http://[2001:db8:1::9]/", "0.0.7.209"]),
])
def test_an_in_scope_wildcard_or_range_lets_through_only_what_it_names(entry, inside, outside):
    scope.set_scope(in_scope=[entry])
    assert {t: scope.check(t) for t in inside} == dict.fromkeys(inside, "in")
    assert {t: scope.check(t) for t in outside} == dict.fromkeys(outside, "unknown")


@pytest.mark.parametrize("target", ["10.0.0.0/24", "10.0.0.1-50", "AS15169", "as15169", "2001:db8::/64", "2001:db8::1-2001:db8::9"])
@pytest.mark.parametrize("rules", [{"in_scope": ["10.0.0.0/8", "2001:db8::/32"]}, {"out_of_scope": ["192.0.2.7"]}])
def test_many_hosts_at_once_are_refused_while_a_scope_is_set(target, rules):
    scope.set_scope(**rules)
    assert scope.check(target) == "unknown"
    assert "network range" in scope.block_tool_args("nmap", {"target": target})


UNREADABLE = ["AS15169", "10/8", "192.168/16", "10.0.0.0/33", "10.0.0.0/8/", "10.0.0.9-1", "10.0-3.0.1", "2001:db8::/200",
              "10.0.0.0/8 (internal)", "10.0.0.0/24;10.0.1.0/24", "192.168.1", "127.1", "010.0.0.5", "ASN15169",
              "10.0.0.1 10.0.0.2", "10.0.0.1 to 10.0.0.9", "a.test b.test", "a.test - b.test", "staging servers", "^.*\\.shop\\.test$", "(a|b).shop.test", "https://", "*."]


@pytest.mark.parametrize("entry", UNREADABLE)
def test_an_exclusion_that_cannot_be_enforced_is_refused_and_changes_nothing(entry):
    scope.set_scope(in_scope=["shop.test"], out_of_scope=["bank.test"])
    with pytest.raises(ValueError, match="scope entry"):
        scope.set_scope(in_scope=["other.test"], out_of_scope=["pay.test", entry])
    assert scope.check("bank.test") == "out" and scope.check("shop.test") == "in" and scope.check("other.test") == "unknown"


@pytest.mark.parametrize("entry", ["*", "*shop.test", "dev-*.shop.test", "shop.*", "*.*.shop.test", "10.0.0.*", "10.0.0.x"])
def test_a_loose_star_is_too_wide_to_be_in_scope(entry):
    """*shop.test would also let notshop.test through, and anyone can register that."""
    with pytest.raises(ValueError, match="scope entry"):
        scope.set_scope(in_scope=[entry])


def test_the_agent_is_told_the_entries_as_written():
    brief = scope.set_scope(in_scope=["*.shop.test"], out_of_scope=["*.admin.shop.test", "10.0.0.0/8", "10.0.0.1-50"])
    assert "*.shop.test" in brief and "*.admin.shop.test, 10.0.0.0/8, 10.0.0.1-50" in brief


def test_the_command_line_stops_on_an_unreadable_exclusion(monkeypatch, capsys):
    from c0mr4de import cli
    from c0mr4de.mcp import server
    monkeypatch.setattr(server, "run", lambda: pytest.fail("started without the exclusion"))
    monkeypatch.setattr(sys, "argv", ["c0mr4de", "mcp", "--in-scope", "shop.test", "--out-scope", "AS15169"])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert "AS15169" in str(stop.value)
    assert scope.brief() == ""


def test_the_web_page_reports_an_unreadable_exclusion_and_keeps_the_old_scope():
    from fastapi.testclient import TestClient

    from c0mr4de.web.app import app
    scope.set_scope(out_of_scope=["bank.test"])
    reply = TestClient(app).post("/scope", json={"in_scope": "shop.test", "out_scope": "AS15169", "focus": ""}).json()
    assert "AS15169" in reply["error"]
    assert "bank.test" in reply["brief"] and "shop.test" not in reply["brief"]


def test_the_scheduler_skips_a_program_it_cannot_keep_in_scope(monkeypatch):
    """It is not scanned, and it does not hold up the programs after it."""
    import threading
    ran, stop = [], threading.Event()
    programs = [{"name": "bad", "enabled": True, "in_scope": ["a.test"], "out_of_scope": ["AS15169"]},
                {"name": "good", "enabled": True, "in_scope": ["b.test"], "out_of_scope": ["*.admin.b.test"]}]

    class Hive:
        def __init__(self, on_event=None): pass
        def run(self, target, _task):
            ran.append(target)
            stop.set()
            return type("Board", (), {"counts": lambda self: {"confirmed": 0}})()

    monkeypatch.setattr("c0mr4de.hivemind.orchestrator.Hivemind", Hive)
    monkeypatch.setattr(scheduler, "_load_programs", lambda: programs)
    monkeypatch.setitem(scheduler._state, "last_run", {})
    errors = []

    def event(kind, data):
        errors.append(data["error"])
        if len(errors) > 3:
            stop.set()   # stuck on the bad one

    scheduler._loop(stop, on_event=event, poll_seconds=0)
    assert ran == ["b.test"]
    assert len(errors) == 1 and "AS15169" in errors[0]
