"""Attack-surface tools: run the recon scanners, OR import scans you already ran,
into one structured model - then get a clean prioritized "where is it most likely
vulnerable" report + an interactive map, instead of scrolling raw tool spew.

- import_scan(tool, source)      : parse a scan you already ran (file path or pasted text)
- amass_enum / naabu_scan / shodan_host : run the scanners this repo didn't wrap yet
- map_attack_surface(domain)     : orchestrate subfinder+amass -> httpx (+opt ports/nuclei),
                                    aggregate, score, and render report + map
- attack_surface_report()        : render the current accumulated surface

Existing tools (subfinder, crawl/katana, probe/httpx, nuclei_scan, oob_*) already
feed the same model when their output is imported. Everything degrades to a clear
message if a binary/image/key is missing."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import httpx

from c0mr4de.surface import AttackSurface
from c0mr4de.surface.analyze import summarize
from c0mr4de.surface.render import write_reports
from c0mr4de.tools.base import Tool
from c0mr4de.tools.scanflags import one_target

# one accumulating surface per process (like the OSINT graph); import/scan tools add to it
_SURFACE = AttackSurface()

_AMASS_IMG = "caffix/amass:latest"
_NAABU_IMG = "projectdiscovery/naabu:latest"
_HTTPX_IMG = "projectdiscovery/httpx:latest"
_KATANA_IMG = "projectdiscovery/katana:latest"
_DNSX_IMG = "projectdiscovery/dnsx:latest"
_TLSX_IMG = "projectdiscovery/tlsx:latest"
_GAU_IMG = "sxcurity/gau:latest"


def _have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def _img(img: str) -> bool:
    try:
        return bool(subprocess.run(["docker", "images", "-q", img], capture_output=True, text=True, timeout=8).stdout.strip())
    except Exception:  # noqa: BLE001
        return False


def _run(binary: str, image: str, flags: list[str], timeout: int, lines: list[str] | None = None) -> tuple[str, str] | str:
    """`lines` go in on stdin: a container can't see a list file on this machine."""
    from c0mr4de.tools.dockerutil import kali_cmd
    stdin = ["-i"] if lines else []
    if _have(binary):
        cmd = [binary, *flags]
    elif _have("docker") and _img(image):
        from c0mr4de.tools.dockerutil import ADD_HOST, docker_target
        cmd = ["docker", "run", "--rm", *stdin, *ADD_HOST, image, *[docker_target(f) for f in flags]]
    elif not (cmd := kali_cmd(binary, flags, *stdin)):
        return f"{binary} not available (install it or `docker pull {image}`)."
    try:
        text = "\n".join(lines) + "\n" if lines else None
        if text and cmd[0] == "docker":
            from c0mr4de.tools.dockerutil import docker_target
            text = docker_target(text)
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=text)
        return r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return f"{binary} timed out after {timeout}s - narrow the scope."
    except FileNotFoundError:
        return f"ERROR: could not launch {binary}."


# ---------------------------------------------------------------- scanners
def amass_enum(domain: str, timeout_min: int = 3) -> str:
    """Passive+active subdomain enumeration (OWASP Amass) for a domain."""
    out = _run("amass", _AMASS_IMG, ["enum", "-d", one_target(domain), "-timeout", str(timeout_min)], timeout_min * 60 + 60)
    if isinstance(out, str):
        return out
    n = _SURFACE.ingest_amass(out[0])
    return f"amass: +{n} subdomains for {domain} (merged into the attack surface). " + _stat_tail()


def naabu_scan(target: str, top_ports: int = 100) -> str:
    """Fast SYN/CONNECT port scan (naabu) on a host/IP. Feeds open ports into the surface."""
    out = _run("naabu", _NAABU_IMG, ["-host", one_target(target), "-top-ports", str(top_ports), "-json", "-silent"], 300)
    if isinstance(out, str):
        return out
    n = _SURFACE.ingest_naabu(out[0])
    return f"naabu: +{n} open ports on {target} (merged). " + _stat_tail()


def shodan_host(ip: str) -> str:
    """Passive host intel from Shodan (open ports, products, known CVEs). Needs SHODAN_API_KEY."""
    key = os.environ.get("SHODAN_API_KEY", "")
    if not key:
        return "Shodan needs an API key: set SHODAN_API_KEY (free key at shodan.io/account)."
    try:
        r = httpx.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": key}, timeout=20)
        if r.status_code == 404:
            return f"Shodan has no data for {ip}."
        r.raise_for_status()
    except httpx.HTTPError as exc:
        return f"Shodan error: {exc}"
    n = _SURFACE.ingest_shodan(r.text)
    return f"shodan: merged {n} service records for {ip}. " + _stat_tail()


def _ingest_urls(lines, source: str) -> tuple[int, list[str]]:
    """Add discovered URLs as endpoints; return (added, param-bearing URLs)."""
    added, params = 0, []
    for u in lines:
        u = u.strip()
        if not u.startswith(("http://", "https://")):
            continue
        _SURFACE.add_endpoint(u, source=source)
        added += 1
        q = u.split("?", 1)[1] if "?" in u else ""
        if "=" in q:
            params.append(u)
    return added, sorted(set(params))


def _param_tail(params: list[str]) -> str:
    if not params:
        return ""
    return ("\nparam-bearing URLs (feed to test_all_params / test_injection):\n  "
            + "\n  ".join(params[:25]) + (f"\n  ... +{len(params) - 25} more" if len(params) > 25 else ""))


def katana_crawl(url: str, depth: int = 2) -> str:
    """JS-aware crawl (katana) of a URL - finds far more endpoints/params than a plain
    crawl. Adds them to the surface and surfaces the param-bearing ones to test."""
    out = _run("katana", _KATANA_IMG, ["-u", one_target(url), "-d", str(depth), "-jc", "-silent", "-nc"], 240)
    if isinstance(out, str):
        return out
    added, params = _ingest_urls(out[0].splitlines(), "katana")
    return f"katana: crawled {url}, +{added} endpoints ({len(params)} with params). {_stat_tail()}{_param_tail(params)}"


def gau_urls(domain: str) -> str:
    """Historical URLs for a domain from web archives (gau) - forgotten endpoints and
    params for free, the biggest cheap bug-bounty win. Merges them into the surface."""
    out = _run("gau", _GAU_IMG, ["--threads", "5", domain], 240)
    if isinstance(out, str):
        return out
    added, params = _ingest_urls(out[0].splitlines(), "gau")
    return f"gau: +{added} historical URLs for {domain} ({len(params)} with params). {_stat_tail()}{_param_tail(params)}"


def tlsx_sans(host: str) -> str:
    """Pull subject-alt-names from a host's TLS certificate (tlsx) - a cheap extra
    subdomain source. Merges SANs into the surface."""
    out = _run("tlsx", _TLSX_IMG, ["-u", one_target(host), "-san", "-silent", "-resp-only"], 60)
    if isinstance(out, str):
        return out
    n = _SURFACE.ingest_subfinder(out[0], source="tlsx")
    return f"tlsx: +{n} subdomains from {host} cert SANs (merged). {_stat_tail()}"


def _own_hosts(hosts: list[str], domain: str) -> list[str]:
    """The domain asked about and its subdomains, as far as the scope allows. The surface also holds
    whatever was imported or found earlier, and being listed there is no permission to send traffic."""
    from c0mr4de import scope
    root = scope.host_of(domain)

    def ours(h: str) -> bool:
        return ("/" not in h and scope.check(h) == "in"
                and all(name == root or name.endswith("." + root) for name in scope.readings(h)))

    return [h for h in hosts if root and ours(h)]


def dnsx_resolve(domains: str) -> str:
    """Resolve a list of hostnames (comma or newline separated) with dnsx, keep the live
    ones, and merge them into the surface. Run after subfinder/amass/tlsx to prune dead hosts."""
    from c0mr4de import scope
    items = [d.strip() for d in domains.replace(",", "\n").splitlines() if d.strip()]
    if not items:
        return "give a comma or newline separated list of hostnames to resolve."
    given = len(items)
    items = [d for d in items if scope.check(d) == "in"]   # a list argument the tool gate does not read
    if not items:
        return f"BLOCKED: none of those {given} names are in scope."
    skipped = f" {given - len(items)} left out as not in scope." if given > len(items) else ""
    out = _run("dnsx", _DNSX_IMG, ["-silent"], 150, lines=items)
    if isinstance(out, str):
        return out
    live = [l.strip() for l in out[0].splitlines() if l.strip()]
    n = _SURFACE.ingest_subfinder("\n".join(live), source="dnsx")
    return f"dnsx: {len(live)}/{len(items)} hostnames resolve (live); +{n} merged.{skipped} {_stat_tail()}"


def _batch_httpx(hosts: list[str]) -> int:
    """Probe many hosts at once with httpx -l, feeding status/title/tech into the surface."""
    if not hosts:
        return 0
    flags = ["-json", "-silent", "-title", "-tech-detect", "-web-server", "-status-code", "-no-color"]
    out = _run("httpx", _HTTPX_IMG, flags, 300, lines=hosts)
    if isinstance(out, str):
        return -1 if "not available" in out else 0
    return _SURFACE.ingest_httpx(out[0])


# ---------------------------------------------------------------- import
_INGESTORS = {
    "subfinder": _SURFACE.ingest_subfinder, "amass": _SURFACE.ingest_amass,
    "naabu": _SURFACE.ingest_naabu, "httpx": _SURFACE.ingest_httpx,
    "nuclei": _SURFACE.ingest_nuclei, "shodan": _SURFACE.ingest_shodan,
    "bbot": _SURFACE.ingest_bbot,
}


def import_scan(tool: str, source: str) -> str:
    """Parse output from a scan you ALREADY ran into the structured attack surface.
    tool: subfinder|amass|naabu|httpx|nuclei|shodan|bbot. source: a file path OR the
    raw pasted output. This is how you clean up messy tool spew you already have."""
    tool = tool.lower().strip()
    fn = _INGESTORS.get(tool)
    if fn is None:
        return f"unknown tool '{tool}'. Supported: {', '.join(sorted(_INGESTORS))}."
    text = source
    p = Path(source)
    try:
        if len(source) < 500 and p.exists():
            text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    n = fn(text)
    return f"imported {tool}: +{n} records into the attack surface. " + _stat_tail()


def _stat_tail() -> str:
    s = _SURFACE.stats()
    return f"[surface: {s['hosts']} hosts, {s['endpoints']} endpoints, {s['open_ports']} ports, {s['findings']} findings]"


# ---------------------------------------------------------------- orchestrate / report
def map_attack_surface(domain: str, ports: bool = False, vulns: bool = False) -> str:
    """One command: enumerate subdomains (subfinder+amass), probe them (httpx) for live
    web + tech, optionally port-scan (naabu) and vuln-scan (nuclei), then return the clean
    prioritized attack surface + write a report and interactive map. ports/vulns are slower."""
    _SURFACE.domain = domain
    log = []
    if _have("subfinder"):
        try:
            r = subprocess.run(["subfinder", "-d", one_target(domain), "-silent"], capture_output=True, text=True, timeout=300)
            log.append(f"subfinder +{_SURFACE.ingest_subfinder(r.stdout)}")
        except Exception:  # noqa: BLE001
            log.append("subfinder failed")
    a = amass_enum(domain)
    log.append("amass ok" if a.startswith("amass:") else "amass skipped")
    _SURFACE.host(domain, "seed")

    hosts = _own_hosts(list(_SURFACE.hosts), domain)
    left = len(_SURFACE.hosts) - len(hosts)
    if left:
        log.append(f"left alone: {left} host(s) outside {domain} or the scope")
    probed = _batch_httpx(hosts)
    log.append("httpx unavailable" if probed == -1 else f"httpx probed {len(hosts)} hosts (+{probed} live)")

    if ports:
        for h in hosts[:25]:
            naabu_scan(h)
        log.append("naabu done")
    if vulns:
        from c0mr4de.tools.nuclei import _build_cmd  # reuse its binary/docker resolution
        from c0mr4de import scope
        live = [e.url for e in _SURFACE.endpoints.values()
                if (e.status or 0) < 400 and scope.check(e.url) == "in" and scope.readings(e.url) <= set(hosts)][:15]
        live = live or [f"https://{h}" for h in hosts[:15]]
        added = 0
        for u in live:
            cmd = _build_cmd(u, "critical,high,medium", "")
            if cmd is None:
                log.append("nuclei unavailable")
                break
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
                added += _SURFACE.ingest_nuclei(r.stdout)
            except Exception:  # noqa: BLE001
                continue
        else:
            log.append(f"nuclei +{added} findings")

    paths = write_reports(_SURFACE, domain)
    return f"recon: {'; '.join(log)}\n\n{summarize(_SURFACE)}\n\nwritten: {paths}"


def attack_surface_report() -> str:
    """Render the current accumulated attack surface (from imports/scans) to a clean
    prioritized report + interactive map, and return the summary."""
    if not _SURFACE.hosts and not _SURFACE.endpoints and not _SURFACE.findings:
        return "attack surface is empty - run map_attack_surface(domain) or import_scan(tool, output) first."
    paths = write_reports(_SURFACE)
    return summarize(_SURFACE) + f"\n\nwritten: {paths}"


TOOLS = [
    Tool(name="map_attack_surface",
         description=("Full attack-surface recon on a DOMAIN: enumerate subdomains (subfinder+amass), probe "
                      "them with httpx (live/status/title/tech), optionally port-scan (ports=true, naabu) and "
                      "vuln-scan (vulns=true, nuclei). Returns a prioritized 'most likely vulnerable' list + "
                      "writes a clean report and interactive map. The one command that replaces reading raw spew."),
         parameters={"type": "object", "properties": {
             "domain": {"type": "string"}, "ports": {"type": "boolean"}, "vulns": {"type": "boolean"}},
             "required": ["domain"]},
         fn=map_attack_surface),
    Tool(name="import_scan",
         description=("Parse output from a scan you ALREADY ran into the structured attack surface, so messy "
                      "tool spew becomes a clean prioritized map. tool: subfinder|amass|naabu|httpx|nuclei|"
                      "shodan|bbot. source: a file path OR the raw pasted output."),
         parameters={"type": "object", "properties": {
             "tool": {"type": "string"}, "source": {"type": "string"}}, "required": ["tool", "source"]},
         fn=import_scan),
    Tool(name="attack_surface_report",
         description="Render the current accumulated attack surface to a clean prioritized report + interactive map.",
         parameters={"type": "object", "properties": {}, "required": []},
         fn=attack_surface_report),
    Tool(name="amass_enum",
         description="OWASP Amass subdomain enumeration for a domain; merges results into the attack surface.",
         parameters={"type": "object", "properties": {"domain": {"type": "string"}, "timeout_min": {"type": "integer"}},
                     "required": ["domain"]},
         fn=amass_enum),
    Tool(name="naabu_scan",
         description="Fast port scan (naabu) of a host/IP; merges open ports into the attack surface. top_ports default 100.",
         parameters={"type": "object", "properties": {"target": {"type": "string"}, "top_ports": {"type": "integer"}},
                     "required": ["target"]},
         fn=naabu_scan),
    Tool(name="shodan_host",
         description="Passive Shodan host lookup for an IP (open ports, products, known CVEs). Needs SHODAN_API_KEY.",
         parameters={"type": "object", "properties": {"ip": {"type": "string"}}, "required": ["ip"]},
         fn=shodan_host),
    Tool(name="katana_crawl",
         description=("JS-aware crawl (katana) of a URL - discovers far more endpoints and param-bearing URLs "
                      "than a plain crawl. Adds them to the attack surface and lists the param URLs ready for "
                      "test_all_params. depth default 2."),
         parameters={"type": "object", "properties": {"url": {"type": "string"}, "depth": {"type": "integer"}},
                     "required": ["url"]},
         fn=katana_crawl),
    Tool(name="gau_urls",
         description=("Fetch historical URLs for a DOMAIN from web archives (gau) - forgotten endpoints and "
                      "params for free, a top bug-bounty recon win. Merges them into the surface and lists the "
                      "param-bearing ones to test."),
         parameters={"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]},
         fn=gau_urls),
    Tool(name="tlsx_sans",
         description="Extract subject-alt-name subdomains from a host's TLS certificate (tlsx); merges into the surface.",
         parameters={"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"]},
         fn=tlsx_sans),
    Tool(name="dnsx_resolve",
         description=("Resolve a comma/newline-separated list of hostnames with dnsx, keep the live ones, and "
                      "merge them into the surface. Run after subfinder/amass/tlsx to prune dead hosts."),
         parameters={"type": "object", "properties": {"domains": {"type": "string"}}, "required": ["domains"]},
         fn=dnsx_resolve),
]
