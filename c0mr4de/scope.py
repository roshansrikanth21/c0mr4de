"""Scope / rules of engagement. The operator declares what's in and out of
scope and the focus for an engagement; c0mr4de injects it into the agent's
context and hard-refuses requests to explicitly out-of-scope hosts. This is
the bug-bounty 'rules of engagement' - keeps the agent inside the authorized
boundary and pointed at the vuln classes you care about."""
from __future__ import annotations

import ipaddress
import re
import socket
import threading
from fnmatch import fnmatchcase
from urllib.parse import urlparse

import idna  # installed with httpx

_lock = threading.Lock()
_scope = {"in": [], "out": [], "focus": ""}
_HOSTLIKE = re.compile(r"[\w.:-]+\Z", re.ASCII)   # a name or an IP address: no spaces, %, slashes or brackets
_NUMERIC_IPV4 = re.compile(r"(?:0x[0-9a-f]*|\d+)(?:\.(?:0x[0-9a-f]*|\d+)){0,3}")
_LEADING_ZEROS = re.compile(r"\b0+(?=\d)")
# many hosts to a scanner: host/16, 10.0.0.1-50, AS15169, an IPv6 range
_NETWORK = re.compile(r"[^/\\]+/\d+|[\d.-]*-[\d.-]*|as\d+|[\da-f.]*:[\da-f.]*:[\da-f.:-]*", re.I)
_ENTRY_NAME = re.compile(r"(?!asn?\d+\Z)(?=.*[a-z*])[\w.*-]*[\w*]", re.ASCII)
_SLASHLESS = re.compile(r"^(https?|wss?|ftp):/*", re.I)    # a browser reads http:host as http://host
_BROWSER_STRIPS = "".join(map(chr, range(33)))


def _ip(text: str):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _one_spelling(host: str) -> str:
    """A browser folds full-width and other look-alike characters (UTS-46), and 127.1, 2130706433 or
    ::ffff:127.0.0.1 all reach 127.0.0.1: compare what gets connected to, not what was typed."""
    if not host.isascii():
        try:
            host = idna.encode(host, uts46=True).decode("ascii")
        except idna.IDNAError:
            return host   # stays non-ASCII, so _HOSTLIKE refuses it
    host = host.rstrip(".")
    try:
        if _NUMERIC_IPV4.fullmatch(host):
            return socket.inet_ntoa(socket.inet_aton(host))
        if ":" in host:
            ip = ipaddress.ip_address(host)
            return str(getattr(ip, "ipv4_mapped", None) or ip)
    except (OSError, ValueError):
        pass
    return host


def _typed_host(url_or_host: str) -> str:
    h = (url_or_host or "").strip().lower()
    if ip := _ip(h):
        return str(ip)   # urlparse would cut a bare IPv6 address at its first colon
    try:
        return urlparse(h if "://" in h else "//" + h).hostname or ""
    except ValueError:
        return ""


def host_of(url_or_host: str) -> str:
    """The host in a URL or bare host. `http://ok.com:80@evil.com/` is evil.com, not ok.com."""
    return _one_spelling(_typed_host(url_or_host))


def readings(url: str) -> set[str]:
    """The host each client would connect to. A backslash is part of the login name to httpx but a slash
    to a browser, which also needs no slashes after http:. nmap scans 10.0.0.5 for 010.0.0.5, where the
    others read octal and connect to 8.0.0.5."""
    browser = re.sub(r"[\t\r\n]", "", url or "").strip(_BROWSER_STRIPS).replace("\\", "/")
    typed = {_typed_host(url), _typed_host(_SLASHLESS.sub(r"\1://", browser))}
    typed |= {_LEADING_ZEROS.sub("", h) for h in typed if _NUMERIC_IPV4.fullmatch(h.rstrip("."))}
    return {_one_spelling(h) for h in typed}


def is_network(value: str) -> bool:
    value = (value or "").strip()
    return bool(_NETWORK.fullmatch(value)) and not _ip(value)


def _span(entry: str):
    """First and last address of 10.0.0.5, 10.0.0.0/8, 10.0.0.1-50 or 10.0.0.1-10.0.0.50. None for anything else."""
    low, dash, high = entry.partition("-")
    if high.isdigit():
        high = f"{low.rpartition('.')[0]}.{high}"
    try:
        if "/" in entry:
            net = ipaddress.ip_network(entry, strict=False)
            ends = net[0], net[-1]
        else:
            ends = ipaddress.ip_address(low), ipaddress.ip_address(high if dash else low)
        low, high = (getattr(ip, "ipv4_mapped", None) or ip for ip in ends)
        return (low, high) if low <= high else None
    except (TypeError, ValueError):
        return None


def _entry(text: str, any_star: bool) -> str:
    """One scope entry in the form _covers() reads: a range, an address, *.example.com or a host. An entry that can
    never match would protect nothing without a word, so it raises instead."""
    entry = text.strip().lower()
    dashed = re.sub(r"\s*[-\u2013]\s*", "-", entry)   # web pages print ranges with an en dash
    if _span(dashed):
        return dashed
    if re.fullmatch(r"\d+(\.(\d+|x+)){3}", entry):
        entry = entry.replace("x", "*")   # 10.0.0.x
    typed = _typed_host(entry)
    if typed.startswith("."):
        typed = "*" + typed
    front, star, rest = typed.rpartition("*.")
    host = front + star + _one_spelling(rest)
    if _ip(host):   # not a short or octal spelling (192.168.1), nor a range nobody can read (10/8, 10.0.0.0/33)
        clear = _ip(typed) and ("://" in entry or not re.match(r"[^/]*/\s*\d", entry))
    else:
        clear = _ENTRY_NAME.fullmatch(host) and (any_star or "*" not in host.removeprefix("*."))
    if not clear:
        raise ValueError(f"can't read the scope entry '{text.strip()}'. Write a host, *.example.com, an address, "
                         f"or a range such as 10.0.0.0/24 or 10.0.0.1-50.")
    return host


def set_scope(in_scope: list[str] | None = None, out_of_scope: list[str] | None = None, focus: str = "") -> str:
    """Replaces the lists it is given. Raises ValueError, and changes nothing, on an entry it can't enforce."""
    new = {}
    if in_scope is not None:
        new["in"] = [_entry(x, any_star=False) for x in in_scope if x.strip()]
    if out_of_scope is not None:
        new["out"] = [_entry(x, any_star=True) for x in out_of_scope if x.strip()]
    with _lock:
        _scope.update(new)
        if focus:
            _scope["focus"] = focus.strip()
    return brief()


def clear_scope() -> None:
    with _lock:
        _scope.update({"in": [], "out": [], "focus": ""})


def _covers(entry: str, host: str) -> bool:
    if span := _span(entry):
        ip = _ip(host)
        return ip is not None and ip.version == span[0].version and span[0] <= ip <= span[1]
    return fnmatchcase("." + host, "*." + entry)   # a name covers its subdomains too


def _excluded(host: str) -> bool:
    """*.example.com also shuts out example.com itself, unless that exact name is listed as in scope."""
    return any(_covers(e, host) or (e == "*." + host and host not in _scope["in"]) for e in _scope["out"])


def check(url: str) -> str:
    """'out' (explicitly out of scope - block), 'in' (allowed), or 'unknown'."""
    hosts = readings(url)   # every reading has to pass
    with _lock:
        if any(_excluded(h) for h in hosts if h):
            return "out"
        if not all(_HOSTLIKE.match(h) for h in hosts):
            return "unknown"  # one reading is not a host at all: fail closed
        if (_scope["in"] or _scope["out"]) and is_network(url):
            return "unknown"  # some of the hosts could be excluded: they have to be named one by one
        if _scope["in"] and not all(any(_covers(e, h) for e in _scope["in"]) for h in hosts):
            return "unknown"  # scope defined but host not listed
        return "in"  # listed, or no scope set -> nothing blocked


def require(url: str) -> None:
    """For code about to send traffic: with a scope set, only listed hosts may be contacted."""
    if (verdict := check(url)) != "in":
        raise PermissionError(f"{url} is OUT OF SCOPE per the rules of engagement" if verdict == "out" else
                              f"{url} is not in the declared scope (the operator can add it)")


# ---- tool-level scope enforcement -----------------------------------------------
# PASSIVE tools read local/third-party data or do local-only transforms: no attack
# traffic to a target, no state change. Everything NOT listed here is ACTIVE
# (fail-safe: a new/unknown tool is gated by default) - this is the one scope check
# that runs for EVERY call site (the main agent loop, hivemind, and the MCP server
# for external clients), so a weak model can't just ignore the scope.brief() prompt
# text and attack an out-of-scope host anyway.
PASSIVE_TOOLS: set[str] = {
    "consult_knowledge", "recall_related", "search_writeups", "fetch_writeup",
    "read_file", "list_workspace", "read_worklog", "worklog", "add_osint_note",
    "decode_jwt", "make_poc", "cve_lookup", "cve_for_surface", "payloads",
    "search_exploits", "get_exploit", "bug_class_intel", "top_bug_classes",
    "whois_lookup", "crt_sh", "urlscan_search", "virustotal_lookup", "abuseipdb_check",
    "greynoise_check", "otx_indicator", "shodan_host", "google_dork", "username_search",
    "email_osint", "env_report", "attack_surface_report", "render_osint_graph",
    "write_report", "import_scan", "burp_import", "ask_operator", "explain_run",
    "list_recent_sessions", "redteam_tool", "redteam_categories",
    "ocr_image",
}
# arg keys that carry a target host/URL, checked against scope for active tools
TARGET_ARG_KEYS = ("url", "target", "base_url", "domain", "host", "ip", "url_with_fuzz", "endpoint")


# args that hold a whole raw HTTP request, so the host is inside the text (verify_finding)
RAW_REQUEST_KEYS = ("request", "control_request", "state_request")


def is_active_tool(name: str) -> bool:
    return name not in PASSIVE_TOOLS


def targets(args: dict) -> list[str]:
    """Every URL or host a tool call names, including the ones inside raw HTTP requests."""
    found = []
    for k in TARGET_ARG_KEYS + RAW_REQUEST_KEYS:
        v = (args or {}).get(k)
        if not (isinstance(v, str) and v.strip()):
            continue
        if k in RAW_REQUEST_KEYS:
            from c0mr4de.verifier import parse_http_request  # lazy, like the verifier's own imports
            try:
                v = parse_http_request(v)["url"]
            except ValueError:
                continue  # the tool uses the same parser, so it refuses this request too
        found.append(v)
    return found


def block_tool_args(tool_name: str, args: dict) -> str | None:
    """Return a block reason if a PASSIVE_TOOLS-excluded (i.e. active) tool's
    arguments target an out-of-scope (or, when a scope is set, not-in-scope) host.
    None = allowed. Passive tools are never checked - they don't send traffic."""
    if not is_active_tool(tool_name):
        return None
    for v in targets(args):
        verdict = check(v)
        if verdict == "out":
            return f"BLOCKED: '{host_of(v)}' is explicitly OUT of scope. Refusing to call {tool_name}."
        if verdict == "unknown" and is_network(v):
            return (f"BLOCKED (fail-closed): '{v}' is a network range. While a scope is set, "
                    f"name one host at a time.")
        if verdict == "unknown":
            return (f"BLOCKED (fail-closed): '{host_of(v)}' is not in the declared scope. "
                    f"Add it to scope first - the AI cannot widen scope.")
    return None


def brief() -> str:
    with _lock:
        if not (_scope["in"] or _scope["out"] or _scope["focus"]):
            return ""
        lines = ["RULES OF ENGAGEMENT:"]
        if _scope["in"]:
            lines.append(f"  IN SCOPE (only test these): {', '.join(_scope['in'])}")
        if _scope["out"]:
            lines.append(f"  OUT OF SCOPE (never touch): {', '.join(_scope['out'])}")
        if _scope["focus"]:
            lines.append(f"  FOCUS: {_scope['focus']}")
        lines.append("  Stay strictly inside scope. Do not test hosts not listed as in-scope.")
        return "\n".join(lines)
