"""map_attack_surface and dnsx_resolve send traffic only to names that are in scope. The surface they
work from is filled by import_scan, which needs no approval, and by earlier runs."""
import shutil
import subprocess

import pytest

from c0mr4de import scope
from c0mr4de.tools import nuclei, pd_recon, recon_stack, surface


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


@pytest.fixture
def launched(monkeypatch):
    """The arguments of every scanner that would have started, for calls that name listed.test."""
    seen = []
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None if name == "docker" else name)
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: (
        seen.extend((cmd[0], a) for a in cmd if "listed.test" in a) or subprocess.CompletedProcess(cmd, 0, "", "")))
    monkeypatch.setattr(surface, "write_reports", lambda *a, **k: "(none)")
    monkeypatch.setattr(recon_stack, "_reconftw_script", lambda: "reconftw.sh")
    for name in ("hosts", "endpoints"):
        monkeypatch.setattr(surface._SURFACE, name, {})
    scope.clear_scope()
    yield seen
    scope.clear_scope()


@pytest.mark.parametrize("scan", [surface.amass_enum, surface.naabu_scan, surface.katana_crawl, surface.tlsx_sans,
                                  nuclei.nuclei_scan, pd_recon.crawl, pd_recon.probe, recon_stack.subfinder,
                                  recon_stack.reconftw])
def test_a_comma_does_not_start_a_second_target(launched, scan):
    """These scanners read a,b as two targets, and the scope check read one URL on listed.test."""
    scan("http://listed.test/a,http://other.test/")
    assert [arg for _, arg in launched] == ["http://listed.test/a%2Chttp://other.test/"]


def test_a_found_name_or_link_does_not_bring_a_second_target(launched):
    scope.set_scope(in_scope=["listed.test"])
    surface.import_scan("subfinder", "listed.test#,other.test")
    surface._SURFACE.add_endpoint("http://listed.test/a,http://other.test/")
    surface.map_attack_surface("listed.test", ports=True, vulns=True)
    assert {"naabu", "nuclei"} <= {tool for tool, _ in launched}
    assert not [arg for _, arg in launched if "," in arg]


def test_with_no_scope_a_name_that_reads_two_ways_is_left_alone(contacted):
    """A browser reads the backslash as a slash and opens other.test."""
    surface.import_scan("subfinder", "other.test\\@listed.test")
    surface._SURFACE.add_endpoint("http://other.test\\@listed.test/")
    surface.map_attack_surface("listed.test", ports=True, vulns=True)
    assert {kind for kind, _ in contacted} == {"httpx", "naabu", "nuclei"}
    assert not [target for _, target in contacted if "other.test" in target]
