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
# a scope entry: [scheme://]host[:port][/path], and nothing in it that could be a second entry or a remark
_ENTRY = re.compile(r"([a-z][a-z\d+-]*://)?(\[[\da-f:.]+\]|[^\s:/?#@%,;|\\\[\]]+)(:[\d*]+)?(/(?!/|.*://)[^\s,;|]*)?")
_ENTRY_MASK = re.compile(r"/\d{1,3}(?!\d)")
# a host name, * allowed
_LABEL = r"[\w*](?:[\w*-]*[\w*])?"
_ENTRY_NAME = re.compile(rf"(?=.*[a-z]|[*.]+\Z){_LABEL}"
                         rf"(?:(?:\.{_LABEL})*\.(?:[a-z][\w*-]*[a-z\d*]|\*(?:[\w*-]*[\w*])?))?", re.ASCII)
# looks like a host name but is meant as something else, so as a host name it would protect nothing
_NOT_A_NAME = re.compile(r"""
    asn?\d+ | https?                                                    # AS15169, https//example.com
    | \d+ \. (?: .* \. \* | [\d*]+ - [\d*]+ (?: \. .* )? )             # 10.a.*, 172.16-31.xx
    | \d+ (?: \. [\d*-]+ )? ( \. [^.]+ ) \1{1,2}                       # 10.any.any.any, 172.16-31.any.any
    | \d+ (?: \. (?: [\dnxyz*-]+ | ([a-z]) \2* ) ){2} \. (?: [^.]+ | [\dnxyz*]+ - \d .* )   # 10.x.y.z, 192.168.aa.bb
    | ( [a-z] [a-z-]* ) \d+ ( \. .+ )? - \3 \d+ (?(4) (?: \4 )? | (?: \. .+ )? )   # dc01-dc03.test, web1.a.test-web5.a.test
    | 0x [\da-f]* (?: \. [\dx*]+ )*                                    # 0x10.0.0.*
    """, re.VERBOSE)
# addresses with a wildcard: 192.168.*.1, 10.0.0.x, 10.*, x.x.x.x, but 0x10 is hex
_ENTRY_IPS = re.compile(r"(?!.*\b0x)(?=.*\d|([x*]+\.){3})(?=.*[x*])[\dx*]+(\.[\dx*]+){1,3}", re.ASCII)
# the same as a target, inside a URL too: 10.0.0.1-50, 10.0.0-5.1, 10.0.0.x. as400, 192-168-1-10 and 123.xxx are one host
_MANY_IPS = re.compile(r"(?=.*[x-])[\dx-]+(\.[\dx-]+){3,}")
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
            return socket.inet_ntoa(socket.inet_aton(re.sub(r"\b0x(?![\da-f])", "0", host)))   # 0x alone is 0 to a browser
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
        parts = urlparse(h if "://" in h else "//" + h)
        if re.match(r"([\da-f]{0,4}|[^:]*[^:\0-\x7f][^:]*):.*:", parts.netloc.rpartition("@")[2]):
            return ""   # http://fd00::5/ lacks the brackets, and is not the host fd00. A full-width f is an f too
        return parts.hostname or ""
    except ValueError:
        return ""


def _without_port(text: str) -> str:
    """fd00::5 for fd00::5:80, which is an address of its own, but port 80 of fd00::5 to some tools"""
    ip, _, port = text.strip().rpartition(":")
    return _one_spelling(ip) if ":" in ip and port.isdigit() and _ip(ip) else ""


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


def _many_hosts(target: str) -> bool:
    """10.0.0.0/24, but also http://10.0.0.1-50/ and 10.0.0.x"""
    return is_network(target) or any(_MANY_IPS.fullmatch(h) for h in readings(target))


def _span(entry: str):
    """First and last address of 10.0.0.5, 10.0.0.0/8, 10.0.0.1-50 or 10.0.0.1-10.0.0.50. None for anything else,
    masks (/255.0.0.0) and zones (%eth0) included."""
    if re.search(r"/.*\D|%", entry):
        return None
    low, dash, high = entry.partition("-")
    if high.isdigit():
        high = f"{low.rpartition('.')[0]}.{high}"
    try:
        if "/" in entry:
            net = ipaddress.ip_network(entry, strict=False)
            narrow = net.prefixlen >= (16 if net.version == 4 else 32) or net.prefixlen >= 8 and net.is_private
            if ipaddress.ip_interface(entry).ip != net[0] and not narrow:
                return None   # 10.0.0.5/2 is a /24 with a digit missing, and /2 is a quarter of the internet
            ends = net[0], net[-1]
        else:
            ends = ipaddress.ip_address(low), ipaddress.ip_address(high if dash else low)
        low, high = (getattr(ip, "ipv4_mapped", None) or ip for ip in ends)
        return (low, high) if low <= high else None
    except (TypeError, ValueError):
        return None


def _entry(text, any_star: bool) -> str:
    """One scope entry in the form _covers() reads: a range, an address, *.example.com or a host. An entry that can
    never match would protect nothing without a word, so it raises instead."""
    entry = re.sub(r"\*+", "*", text.strip().lower()) if isinstance(text, str) else ""
    dashed = re.sub(r"\s*[-\u2013]\s*", "-", entry)   # web pages print ranges with an en dash
    if _span(dashed):
        return dashed
    scheme, host, port, path = parts.groups("") if (parts := _ENTRY.fullmatch(entry)) else ("", "", "", "")
    host = host.strip("[]")
    mask, letters = _ENTRY_MASK.match(path), re.match(r"[\w./]*[a-z]", path)
    if _ip(host) or _ENTRY_IPS.fullmatch(host):   # 10.0.0.x/24 is a range we can't read, http://10.0.0.5/1.php a page
        clear = (not mask or scheme and letters) and (
            _ip(host) or any_star and all(_ip("0.0.0." + n) for n in re.findall(r"\d+", host)))
    else:
        host = host[1:] if host.startswith(".*") else "*" + host if host.startswith(".") else host
        front, star, rest = host.rpartition("*.")
        host = front + star + _one_spelling(rest)
        clear = (_ENTRY_NAME.fullmatch(host) and not _NOT_A_NAME.fullmatch(host.removeprefix("*.")) and not _ENTRY_IPS.fullmatch(host)
                 and (not mask or scheme or port or letters)   # shop.test/24 is a range too, shop.test/2fa a page
                 and (any_star or "*" not in host.removeprefix("*."))
                 and not re.fullmatch(r"[\da-f]{1,4}:\*", host + port))   # fd00:* is meant as IPv6
    if not clear:
        raise ValueError(f"can't read the scope entry {text!r}. Write a host, *.example.com, an address, or a range "
                         f"such as 10.0.0.0/24 or 10.0.0.1-50, and separate entries with commas.")
    return host


def _entries(given, any_star: bool) -> list[str]:
    if not isinstance(given, (list, tuple, set)):
        raise ValueError(f"the scope has to be a list of entries, not {given!r}.")
    given = [x for x in given if x is not None and str(x).strip()]
    return [_entry(x, any_star) for x in given] + [ip for x in given if any_star and (ip := _without_port(x))]


def set_scope(in_scope: list[str] | None = None, out_of_scope: list[str] | None = None, focus: str = "") -> str:
    """Replaces the lists it is given. Raises ValueError, and changes nothing, on an entry it can't enforce."""
    new = {}
    if in_scope is not None:
        new["in"] = _entries(in_scope, any_star=False)
    if out_of_scope is not None:
        new["out"] = _entries(out_of_scope, any_star=True)
    with _lock:
        _scope.update(new)
        if focus:
            _scope["focus"] = focus.strip()
    return brief()


def clear_scope() -> None:
    with _lock:
        _scope.update({"in": [], "out": [], "focus": ""})


def _covers(entry: str, host: str, implied: bool = False) -> bool:
    """`implied` adds what an exclusion means without saying it: *.example.com is example.com too, and the word
    staging is also staging.example.com."""
    if span := _span(entry):
        ip = _ip(host)
        return ip is not None and ip.version == span[0].version and span[0] <= ip <= span[1]
    if _ENTRY_IPS.fullmatch(entry) and (_ip(host) or "*" in entry):   # 123.xxx is 123.*.*.* and a name
        return _ip(host) is not None and fnmatchcase(host, entry.replace("x", "*"))
    name = "." + host
    return fnmatchcase(name, "*." + entry) or implied and (   # a name covers its subdomains too
        re.match(r"\*\.(?!\*\.)", entry) and fnmatchcase(host, entry[2:]) or "." not in entry and fnmatchcase(name, f"*.{entry}.*"))


def _excluded(host: str) -> bool:
    """Exclusions win, except that an implied one gives way to that exact name in the in-scope list."""
    return any(_covers(e, host, implied=host not in _scope["in"]) for e in _scope["out"])


def check(url: str) -> str:
    """'out' (explicitly out of scope - block), 'in' (allowed), or 'unknown'."""
    hosts = readings(url)   # every reading has to pass
    with _lock:
        if any(_excluded(h) for h in {*hosts, _without_port(url or "")} if h):
            return "out"
        if not all(_HOSTLIKE.match(h) for h in hosts):
            return "unknown"  # one reading is not a host at all: fail closed
        if (_scope["in"] or _scope["out"]) and _many_hosts(url):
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
        if verdict == "unknown" and _many_hosts(v):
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
