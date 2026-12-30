"""Scanner flags come from the model: no shell reads them, and they cannot add targets, relays, code or files."""
import json
import subprocess

import pytest

from c0mr4de.mcp import gate
from c0mr4de.tools import dockerutil, recon, recon_stack, web


@pytest.fixture
def ran(monkeypatch):
    """The command lines that would be launched; nothing is."""
    calls = []

    def fake(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "ok", "")
    monkeypatch.setattr(dockerutil, "kali", lambda: ("kali", frozenset(dockerutil.KALI_TOOLS)))
    monkeypatch.setattr(subprocess, "run", fake)
    return calls


def _scanner_args(cmd):
    """(binary, its arguments) from a `docker run ... --entrypoint BINARY IMAGE ARGS` line."""
    return cmd[cmd.index("--entrypoint") + 1], cmd[cmd.index("kali") + 1:]


@pytest.mark.parametrize("call, binary", [
    (recon.nmap, "nmap"), (recon.gobuster_dir, "gobuster"), (recon.ffuf, "ffuf"),
    (recon.whatweb, "whatweb"), (web.sqlmap, "sqlmap"), (web.nikto, "nikto")])
def test_the_scanner_is_run_directly_and_the_target_stays_one_argument(ran, call, binary):
    hostile = "http://a.test/;id>x`id`$(id)"
    call(hostile)
    [cmd] = ran
    name, args = _scanner_args(cmd)
    assert name == binary and hostile in args and "sh" not in cmd


@pytest.mark.parametrize("flags", [
    "-sV; id", "-sV $(id)", "-sV other.test", "-p 80 other.test", "-iL /etc/hosts", "-iR 5", "-sI zombie.test",
    "-b ftp.test", "-D 10.0.0.9", "--proxies http://other.test", "-proxies http://other.test", "--prox http://other.test",
    "--script /tmp/x.nse", "--script broadcast", "--script targets-sniffer", "--script all", "--script b*",
    "--script safe", "--script discovery", "--script default,safe", "--script vuln,safe", "--script dos", "--script default,intrusive", "--script=discovery,http-title",
    "--script-args http.host=other.test", "-oN /tmp/x", "--datadir /tmp", "--resume x", "-sV '"])
def test_nmap_refuses_flags_that_are_not_about_the_named_target(ran, flags):
    assert recon.nmap("a.test", flags).startswith("REFUSED")
    assert ran == []


@pytest.mark.parametrize("form", ["--script {}", "--script={}", "--script default,{}", "--script={},http-title"])
@pytest.mark.parametrize("name", [
    "url-snarf", "url-*", "lltd-discovery", "llmnr-resolve", "mrinfo", "mtrace", "eap-info", "eap-*",
    "ipv6-multicast-mld-list", "ipv6-ra-flood", "ipv6-*", "knx-gateway-discover", "knx-*", "targets-*",
    "Url-snarf", "ALL", "Broadcast", "Safe", "Discovery", "*", "m*", "*-snarf", "url-snarf.nse", "+url-snarf"])
def test_nmap_refuses_scripts_that_ignore_the_named_target(ran, form, name):
    assert recon.nmap("a.test", form.format(name)).startswith("REFUSED")
    assert ran == []


@pytest.mark.parametrize("flags", [
    "; id", "-uhttp://other.test/", "-u http://other.test/", "--url=http://other.test/", "--os-shell", "--os-sh",
    "--file-read=/etc/passwd", "--eval 'import os'", "--alert id", "--tamper=/tmp/x.py", "--proxy http://other.test:8080",
    "--proxy http://127.0.0.1:1@other.test", "--tor", "--crawl=3", "--forms", "-r req.txt", "-m list", "-g inurl:x",
    "-d mysql://u:p@other.test/db", "--second-url http://other.test", "-z flu", "-c conf", "--sql-shell",
    "--load-cookies f", "--data -u", "--data \u2010-os-shell"])
def test_sqlmap_refuses_flags_that_are_not_about_the_named_url(ran, flags):
    assert web.sqlmap("http://a.test/?id=1", flags).startswith("REFUSED")
    assert ran == []


@pytest.mark.parametrize("flags, args", [
    ("-sV -T4 --top-ports 100", ["-sV", "-T4", "--top-ports", "100"]),
    ("-sV -sC -p 22,80", ["-sV", "-sC", "-p", "22,80"]),
    ("-p- -Pn -A", ["-p-", "-Pn", "-A"]),
    ("--script default,http-vuln-*", ["--script", "default,http-vuln-*"]),
    ("--script default,vuln", ["--script", "default,(vuln and not (broadcast or external))"]),
    ("--script=vuln", ["--script=(vuln and not (broadcast or external))"]),
    ("--script http-title", ["--script", "http-title"]),
    ("--script=ssl-enum-ciphers,ms-sql-info", ["--script=ssl-enum-ciphers,ms-sql-info"]),
    ("--script=http-title,smb-* -oX -", ["--script=http-title,smb-*", "-oX", "-"])])
def test_ordinary_nmap_flags_pass_through(ran, flags, args):
    recon.nmap("a.test", flags)
    assert _scanner_args(ran[0]) == ("nmap", [*args, "a.test"])


@pytest.mark.parametrize("flags, args", [
    ("--batch --level=2", ["--batch", "--level=2"]),
    ("--data 'id=1&x=2' -p id --method POST", ["--data", "id=1&x=2", "-p", "id", "--method", "POST"]),
    ('--tamper=space2comment --suffix="-- -"', ["--tamper=space2comment", "--suffix=-- -"]),
    ("--batch -D shop -T users --dump", ["--batch", "-D", "shop", "-T", "users", "--dump"]),
    ("--proxy http://10.0.0.9:8080", None)])
def test_ordinary_sqlmap_flags_pass_through(ran, flags, args):
    out = web.sqlmap("http://a.test/?id=1", flags)
    if args is None:
        assert out.startswith("REFUSED") and ran == []   # only a proxy on this machine
    else:
        assert _scanner_args(ran[0]) == ("sqlmap", ["-u", "http://a.test/?id=1", *args])


def test_a_target_that_reads_as_a_flag_is_refused(ran):
    assert recon.nmap("-iL/etc/hosts").startswith("REFUSED")
    assert recon.whatweb("-i/etc/hosts").startswith("REFUSED")
    assert recon_stack.reconftw("a.test", mode="-l/etc/hosts").startswith("REFUSED")
    assert ran == []


def test_the_approval_receipt_shows_the_flags(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "_DIR", tmp_path)
    monkeypatch.setattr(gate, "_LOG", tmp_path / "_audit.log")
    aid = gate.request("sqlmap", {"url": "http://a.test/?id=1", "extra_flags": "--batch --dump"})
    target = json.loads((tmp_path / f"{aid}.json").read_text(encoding="utf-8"))["target"]
    assert target == "http://a.test/?id=1  flags: --batch --dump"
