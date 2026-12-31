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
    ("0.0.0.0/0", "10.0.0.5"), ("224.0.0.0/4", "224.0.0.251"),     # wide, and meant that way
    # names
    ("*.admin.shop.test", "https://a.admin.shop.test/"), ("*.admin.shop.test", "x.y.admin.shop.test"),
    ("*.admin.shop.test", "http://A.Admin.Shop.Test./"), ("https://*.admin.shop.test/*", "a.admin.shop.test"),
    ("*.admin.shop.test:8443", "a.admin.shop.test"), (".admin.shop.test", "a.admin.shop.test"),
    ("*.m\u00fcnchen.test", "http://a.xn--mnchen-3ya.test/"), ("dev-*.shop.test", "http://dev-1.shop.test/"),
    ("dev-*.shop.test", "http://api.dev-1.shop.test/"), ("shop.*", "http://www.shop.test/"),
    ("*shop.test", "http://shop.test/"), ("*.*.shop.test", "a.b.shop.test"),
    # addresses
    ("10.0.0.0/8", "http://10.1.2.3/"), ("10.0.0.0/8", "10.255.255.255"), ("10.9.9.9/8", "10.1.2.3"),
    ("10.0.0.0/8", "http://0x0a010203/"), ("10.0.0.5", "http://10.0x.5/"), ("10.0.0.5", "10.0x.0x.5"), ("10.0.0.0/8", "http://167837955:8080/"),
    ("::ffff:10.0.0.5", "http://10.0.0.5/"), ("::ffff:10.0.0.0/104", "10.1.2.3"),
    ("10.0.0.0/8", "http://[::ffff:10.1.2.3]/"), ("10.0.0.0/8", "010.1.2.3"), ("8.0.0.0/8", "010.1.2.3"),
    ("10.0.0.*", "10.0.0.7"), ("10.*", "10.1.2.3"), ("10.0.0.x", "10.0.0.7"), ("10.X.X.X", "http://10.1.2.3/"),
    ("10.x", "10.1.2.3"), ("192.168.*.1", "http://192.168.7.1/"), ("10.0.x.5", "10.0.3.5"), ("10.0.0.1*", "10.0.0.17"),
    ("x.x.x.x", "10.0.0.7"), ("x.x.*.*", "10.0.0.7"),
    ("*.admin.*", "admin.shop.test"), ("*.admin.*", "http://a.admin.shop.test/"),
    (".*.admin.shop.test", "a.admin.shop.test"), (".*staging.*", "staging.shop.test"), ("*.*staging*", "staging.shop.test"),
    ("dc0*", "dc01.corp.test"), ("staging", "staging.shop.test"), ("staging", "http://a.staging.shop.test/"), ("dc01:445", "dc01.shop.test"),
    ("10.0.0.1-50", "10.0.0.50"), ("10.0.0.5:8443", "10.0.0.5"), ("https://10.0.0.5:8443/2024", "10.0.0.5"),
    ("10.0.0.1-10.0.0.50", "http://10.0.0.1/"), ("10.0.0.200 - 10.0.1.20", "10.0.1.3"),
    ("10.0.0.1\u201310.0.0.50", "10.0.0.9"),   # the dash a web page prints
    ("2001:db8::/32", "http://[2001:db8::1]/"), ("2001:db8::/32", "2001:db8::1"),
    ("2001:db8::1", "http://[2001:db8:0::1]:8443/"), ("http://[2001:db8::1]/", "2001:db8::1"),
    ("[2001:db8::1]:8443", "2001:db8::1"),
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
    ("staging", "mystaging.shop.test"), ("staging", "staging-2.shop.test"), ("*.*.shop.test", "a.shop.test"),
    ("*.admin.*", "myadmin.shop.test"), ("*.admin.*", "admin"), ("*.10.*", "10.shop.test"),
    ("10.*", "203.0.10.5"), ("10.*", "http://10.shop.test/"), ("192.168.*.1", "192.168.7.10"),
])
def test_an_exclusion_covers_nothing_more(entry, target):
    scope.set_scope(out_of_scope=[entry])
    assert scope.check(target) == "in"


def test_an_excluded_word_leaves_a_name_that_is_listed_alone():
    scope.set_scope(in_scope=["*.shop.test", "db.lab.test"], out_of_scope=["db"])
    assert [scope.check(h) for h in ("db.lab.test", "db.shop.test", "db")] == ["in", "out", "out"]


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


@pytest.mark.parametrize("target", ["10.0.0.0/24", "10.0.0.1-50", "AS15169", "as15169", "2001:db8::/64", "2001:db8::1-2001:db8::9",
                                    "http://10.0.0.1-50/", "10.0.0.1-50:80", "https://10.0.0.1-50:8443/x",
                                    "10.0.0.x", "http://10.0.0.x/", "10.0.x.x:80"])
@pytest.mark.parametrize("rules", [{"in_scope": ["10.0.0.0/8", "2001:db8::/32"]}, {"out_of_scope": ["192.0.2.7"]}])
def test_many_hosts_at_once_are_refused_while_a_scope_is_set(target, rules):
    scope.set_scope(**rules)
    assert scope.check(target) == "unknown"
    assert "network range" in scope.block_tool_args("nmap", {"target": target})


@pytest.mark.parametrize("target", ["http://fd00::5/", "http://[::1]@fd00::5/", "http://\uff46d00::5/", "\uff46d00::5", "f\u00add00::5:80", "https://u@fd00::5:8443/x", "fd00::/8:80", "http:fd00::5", "http://fd00::1-fd00::9/"])
@pytest.mark.parametrize("rules", [{}, {"in_scope": ["fd00::/8", "fd00"]}, {"out_of_scope": ["fd00::5"]}])
def test_an_ipv6_address_without_brackets_in_a_url_is_no_host(target, rules):
    """Clients disagree on what it means: it must not pass as the host fd00."""
    scope.set_scope(**rules)
    assert scope.check(target) == "unknown"


def test_a_port_glued_to_an_excluded_ipv6_address_does_not_hide_it():
    scope.set_scope(out_of_scope=["2001:db8::5"])
    assert scope.check("2001:db8::5:80") == "out"            # an address of its own, but port 80 of the excluded one to some tools
    assert scope.check("[2001:db8::5:80]") == "in" and scope.check("2001:db8::6") == "in"
    scope.set_scope(in_scope=["2001:db8::1:5"], out_of_scope=[])
    assert scope.check("2001:db8::1:5") == "in"
    scope.set_scope(in_scope=["fd00::/64"], out_of_scope=["fd00::1", "10.0.0.5"])
    assert scope.check("fd00::1:beef") == "in"               # beef is no port
    assert scope.check("::ffff:a00:5:80") == "out"           # port 80 of 10.0.0.5
    scope.set_scope(in_scope=[], out_of_scope=["fd00::5:80"])
    for target in ("fd00::5:80", "fd00::5", "http://[fd00::5]/"):
        assert scope.check(target) == "out"
    assert scope.check("fd00::6") == "in"
    scope.set_scope(out_of_scope=["[fd00::5:80]"])           # brackets leave no port to guess
    assert scope.check("fd00::5:80") == "out" and scope.check("fd00::5") == "in"


def test_an_address_pattern_that_is_also_a_name_excludes_both():
    scope.set_scope(out_of_scope=["123.xxx", "10.*"])
    for target in ("123.4.5.6", "http://123.xxx/", "www.123.xxx", "10.4.5.6"):
        assert scope.check(target) == "out"
    assert scope.check("12.xxx") == "in" and scope.check("10.shop.test") == "in"


@pytest.mark.parametrize("target", ["http://as400/", "http://192-168-1-10/", "http://123.xxx/", "http:shop.test:8080/"])
@pytest.mark.parametrize("rules", [{}, {"out_of_scope": ["10.0.0.9"]}])
def test_a_name_that_only_looks_like_many_hosts_is_one_host(target, rules):
    scope.set_scope(**rules)
    assert scope.check(target) == "in"


UNREADABLE = [
    "0x10.0.0.5", "0x10.0.0.*", "0x10.0.0.x", "0xa.*",                # hex is 16.0.0.5 to a scanner, not a wildcard
    "10.0.0.5/2", "10.0.0.5/0", "10.0.0.0/4", "2001:db8::5/3",       # a digit is missing, and it would open a quarter of the internet
    "198.51.100.5/9", "203.0.113.9/8", "192.168.1.5/8", "2001:db8::5/12",
    "web1.shop.test-web5", "web1.shop.test - web5",
    # a network or range nobody can be sure about
    "AS15169", "ASN15169", "10/8", "192.168/16", "10.0.0.0/33", "10.0.0.0/8/", "10.0.0.9-1", "10.0-3.0.1", "2001:db8::/200",
    "10.0.0.0/255.0.0.0", "10.0.0.5/0.0.0.0", "http://10.0.0.0/24", "10.0.*.0/24", "10.0.0.x/24", "10.1.x.x/16", "[2001:db8::]/32",
    "fd00::1-ff", "fe80::1%eth0", "192.168.1", "127.1", "010.0.0.5", "dev-*.10", "shop.test.5", "shop.test/24",
    "10.x.y.z", "10.0.0.n", "10.0.0.any", "192.168.*.1-50", "192.168.0-5.*", "172.16-31.x.x", "10.0.1.x-10.0.5.x",
    "10.0.0.1..10.0.0.50", "10.0.0.1_50", "fd00:*", "2001.*", "192.268.*", "192.168\uff0exx",
    "10.0.0.0/24:443", "10.0.0.0/8#internal", "10.0.0.0/24-10.0.9.0/24", "10.0.xx.yy", "10.0.0.nnn", "10.0.1.xxx-10.0.5.xxx",
    "10.a.b.*", "192.168.a.*", "10.any.any.any", "172.16.any.any", "192.168.001.*", "10.0.0.0/24/tcp", "_admin.a.test_",
    "http://10.0.0.0/24#lab", "http://10.0.0.0/24(lab)", "10.0.0.0:443/24", "172.16-31.any.any", "192.168.aa.bb",
    "172.16-31.xx", "dc01-dc03", "dc01-dc03.corp.test", "*.dc01-dc03.corp.test", "srv-db1-srv-db5.corp.test", "web01.shop.test-web05.shop.test",
    # more than one entry, or an entry and a remark
    "10.0.0.0/8 (internal)", "fd00::/8 (internal)", "fe80::/10;", "10.0.0.0/24;10.0.1.0/24", "10.0.0.1 10.0.0.2",
    "10.0.0.1 to 10.0.0.9", "a.test b.test", "a.test\nb.test", "a.test\tDomain", "a.test - b.test", "a.test:443 b.test:443",
    "https://a.test/ https://b.test/", "https://a.test/https://b.test/", "https://a.test/;https://b.test/",
    "a.testhttps://b.test",
    "a.test contact security@vendor.test", "security@vendor.test", "staging servers",
    # not a host at all, or one with a typo that no real host can have
    "https//a.test", "https/a.test", "a..test", "-a.test", "admin?.a.test", "a.test#old",
    "^.*\\.shop\\.test$", "(a|b).shop.test", "https://", "*.", 5, 10.5, {"fd00:": None}]


@pytest.mark.parametrize("entry", UNREADABLE, ids=repr)
def test_an_unreadable_entry_is_not_taken_as_in_scope_either(entry):
    with pytest.raises(ValueError, match="scope entry"):
        scope.set_scope(in_scope=[entry])


def test_a_text_where_a_list_belongs_is_not_read_letter_by_letter():
    scope.set_scope(out_of_scope=["bank.test"])
    for rules in ({"out_of_scope": "intranet"}, {"in_scope": "shop.test"}, {"out_of_scope": 5},
                  {"out_of_scope": {"domains": ["admin.shop.test"]}}):
        with pytest.raises(ValueError, match="list"):
            scope.set_scope(**rules)
    assert scope.check("bank.test") == "out"


@pytest.mark.parametrize("entry, host", [
    ("v1.api-v1.shop.test", "v1.api-v1.shop.test"), ("db1.prod-db1.corp.test", "http://db1.prod-db1.corp.test/"),
    ("0x0.test", "https://0x0.test/"), ("0xdf.example.test", "0xdf.example.test"), ("10.0.0.5/24", "10.0.0.9"),
    ("127.0.0.1/8", "127.9.9.9"), ("172.16.5.4/12", "172.31.0.1"), ("198.51.100.5/16", "198.51.7.7"), ("2001:db8::5/32", "2001:db8:7::1"),
    ("10.shop.test", "10.shop.test"), ("163.example", "163.example"), ("10.0.0.1.dns.example", "10.0.0.1.dns.example"),
    ("0.pool.shop.test", "0.pool.shop.test"), ("shop.test/2fa", "shop.test"), ("api.shop.test/1.1/users", "api.shop.test"),
    ("http://10.0.0.5/1.php", "10.0.0.5"), ("http://10.0.0.5:8080/2/index.html", "10.0.0.5"), ("shop.test:8443/24", "shop.test"),
    ("web-01.shop.test", "web-01.shop.test"), ("rack1-2.shop.test", "rack1-2.shop.test"), ("ip-10-0-0-1.shop.test", "ip-10-0-0-1.shop.test"), ("a.b.c.test", "a.b.c.test"),
    ("db:5432", "db"), ("a", "a"), ("xn--bcher-kva.example", "b\u00fccher.example"), ("a_b.shop.test", "a_b.shop.test"),
    ("https://api.shop.test/2/", "api.shop.test"), ("https://api.shop.test/1.1/", "api.shop.test"),
    ("1.2.3-4.shop.test", "1.2.3-4.shop.test"), ("http://10.0.0.5/1/users", "10.0.0.5"),
    ("http://10.0.0.5/2024", "10.0.0.5"), ("https://shop.test:8443/a/24", "shop.test"), ("**.shop.test", "a.b.shop.test"),
])
def test_an_ordinary_entry_is_still_read(entry, host):
    assert scope.check(host) == "in"
    scope.set_scope(in_scope=[entry])
    assert scope.check(host) == "in" and scope.check("other.example") == "unknown"
    scope.clear_scope()
    scope.set_scope(out_of_scope=[entry])
    assert scope.check(host) == "out" and scope.check("other.example") == "in"


def test_an_empty_entry_is_skipped():
    scope.set_scope(in_scope=["shop.test", " ", None], out_of_scope=["", None])
    assert scope.check("shop.test") == "in" and scope.check("other.test") == "unknown"


@pytest.mark.parametrize("entry", UNREADABLE, ids=repr)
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


# --- the scheduler: config/programs.yaml ---

@pytest.fixture
def scheduled(monkeypatch, tmp_path):
    """Writes programs.yaml, lets the loop run until the program "good" is scanned, and returns the targets it scanned."""
    import threading
    monkeypatch.setattr(scheduler, "PROGRAMS_PATH", tmp_path / "programs.yaml")
    monkeypatch.setitem(scheduler._state, "last_run", {})
    monkeypatch.setitem(scheduler._state, "errors", {})
    ran, errors, stop = [], [], threading.Event()

    class Hive:
        def __init__(self, on_event=None): pass
        def run(self, target, _task):
            ran.append((target, scope.check("admin.b.test")))
            if target == "b.test":
                stop.set()
            return type("Board", (), {"counts": lambda self: {"confirmed": 0}})()

    monkeypatch.setattr("c0mr4de.hivemind.orchestrator.Hivemind", Hive)

    def run(first, repair=""):
        good = '- {name: good, enabled: true, in_scope: [b.test, "*.b.test"], out_of_scope: ["*.admin.b.test"]}'
        scheduler.PROGRAMS_PATH.write_text(f"programs:\n{first}\n{good}\n", encoding="utf-8")

        def event(_kind, data):
            errors.append(data["error"])
            if repair:
                scheduler.PROGRAMS_PATH.write_text(f"programs:\n{repair}\n{good}\n", encoding="utf-8")
            if len(errors) > 3:
                stop.set()   # stuck on the bad one

        scheduler._loop(stop, on_event=event, poll_seconds=0)
        return ran, errors
    return run


@pytest.mark.parametrize("settings, why", [
    ("in_scope: [a.test], out_of_scope: [AS15169]", "AS15169"),
    ("in_scope: [a.test], out_of_scope: intranet", "list"),
    ("in_scope: [a.test], out_of_scope: {domains: [admin.a.test]}", "list"),
    ("in_scope: [a.test], out_of_scope: 5", "list"),
    ("in_scope: [a.test, 10.5]", "10.5"),
    ("in_scope: []", "in_scope"), ("out_of_scope: [a.test]", "in_scope"),
    ('in_scope: ["*.a.test", 10.0.0.0/24]', "single host"),
    ("in_scope: [a.test], out_of_scope: [a.test]", "single host"),
])
def test_the_scheduler_skips_a_program_it_cannot_keep_in_scope(scheduled, settings, why):
    """It is not scanned, the reason is shown, and it does not hold up the programs after it."""
    ran, errors = scheduled(f"- {{name: bad, enabled: true, {settings}}}")
    assert ran == [("b.test", "out")]
    assert len(errors) == 1 and why in errors[0]
    shown = {p["name"]: p["error"] for p in scheduler.status()["programs"]}
    assert why in shown["bad"] and not shown["good"]


def test_a_program_without_in_scope_leaves_the_operators_scope_alone(monkeypatch):
    monkeypatch.setitem(scheduler._state, "last_run", {})
    scope.set_scope(in_scope=["shop.test"])
    with pytest.raises(ValueError):
        scheduler._run_one({"name": "p", "enabled": True})
    assert scope.check("other.test") == "unknown"


@pytest.mark.parametrize("broken", ["- {name: bad, enabled: true, in_scope: [*.a.test]}", "- just text", "- {enabled: true}",
                                    '- {name: bad, enabled: true, in_scope: [a.test], min_hours_between_runs: "24"}'])
def test_a_program_file_that_cannot_be_read_is_reported_and_does_not_stop_the_scheduler(scheduled, broken):
    ran, errors = scheduled(broken, repair="- {name: idle}")
    assert ran == [("b.test", "out")] and len(errors) == 1
    scheduler.PROGRAMS_PATH.write_text(f"programs:\n{broken}\n", encoding="utf-8")
    status = scheduler.status()
    assert "programs.yaml" in status["error"] and status["programs"] == []
