"""map_attack_surface and dnsx_resolve send traffic only to names that are in scope. The surface they
work from is filled by import_scan, which needs no approval, and by earlier runs."""
import subprocess

import pytest

from c0mr4de import scope
from c0mr4de.tools import nuclei, surface


@pytest.fixture
def contacted(monkeypatch):
    """(scanner, target) for everything that would have been contacted; nothing is."""
    seen = []

    def fake_run(binary, image, flags, timeout, lines=None):
        if lines:
            seen.extend((binary, h) for h in lines)
        elif binary == "naabu":
            seen.append((binary, flags[1]))
        return "", ""
    monkeypatch.setattr(surface, "_run", fake_run)
    monkeypatch.setattr(surface, "_have", lambda cmd: False)
    monkeypatch.setattr(surface, "write_reports", lambda *a, **k: "(none)")
    monkeypatch.setattr(nuclei, "_build_cmd", lambda url, *a: seen.append(("nuclei", url)) or ["nuclei"])
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
    for name, empty in (("hosts", {}), ("endpoints", {}), ("findings", [])):
        monkeypatch.setattr(surface._SURFACE, name, empty)
    scope.clear_scope()
    yield seen
    scope.clear_scope()


def test_only_the_domains_own_in_scope_hosts_are_scanned(contacted):
    scope.set_scope(in_scope=["listed.test"], out_of_scope=["admin.listed.test"])
    surface.import_scan("subfinder", "other.test\nadmin.listed.test\nwww.listed.test\n"
                                     "listed.test.other.test\n10.0.0.0/8\nwww.listed.test/24\n")
    for url in ("http://other.test/", "http://www.listed.test/a", "http://admin.listed.test/",
                "http://listed.test:80@other.test/"):
        surface._SURFACE.add_endpoint(url)
    out = surface.map_attack_surface("listed.test", ports=True, vulns=True)
    assert {kind for kind, _ in contacted} == {"httpx", "naabu", "nuclei"}
    assert {scope.host_of(target) for _, target in contacted} == {"listed.test", "www.listed.test"}
    assert all("/24" not in target for _, target in contacted)
    assert "left alone" in out


def test_with_no_scope_it_still_stays_on_the_domain_asked_about(contacted):
    surface.import_scan("subfinder", "other.test\nwww.listed.test\n")
    surface.map_attack_surface("listed.test")
    assert {target for _, target in contacted} == {"listed.test", "www.listed.test"}


def test_dnsx_only_resolves_names_in_scope(contacted):
    scope.set_scope(in_scope=["listed.test"])
    out = surface.dnsx_resolve("a.listed.test, other.test")
    assert contacted == [("dnsx", "a.listed.test")] and "1 left out" in out
    assert surface.dnsx_resolve("other.test").startswith("BLOCKED")
