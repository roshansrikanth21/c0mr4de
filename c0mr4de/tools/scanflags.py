"""Scanner flags come from the model, so each one is checked against a list. A flag may change how the
one named target is tested. It may not name another target, send the traffic through somewhere else,
run code, or read or write files. Anything not listed is refused: nmap and sqlmap both accept
abbreviated and attached spellings, so a list of bad flags would not hold."""
from __future__ import annotations

import re
import shlex

RULE = ("Flags may change how the named target is tested, not add targets, relay the traffic, "
        "run code or touch files.")

_N = r"\d{1,6}"
_TIME = r"\d{1,6}(\.\d{1,3})?(ms|s|m|h)?"
_PORTS = r"[\d,\-TUS:]+"
# a script or category name, or a name-* wildcard; never a file path, and nothing that adds targets.
# Refused by first word: scripts that multicast, sniff or probe the local network whatever the target is.
# Refused as categories, because they include such scripts: safe, discovery, dos, intrusive. Name scripts instead.
_SCRIPT = (r"(?!(all|broadcast|external|targets|eap|ipv6|knx|llmnr|lltd|mrinfo|mtrace|url)(-|,|$)"
           r"|(safe|discovery|dos|intrusive)(,|$))[a-z0-9]+(-[a-z0-9]+)*(-\*)?")
_TEXT = r"(?s).+"

_NMAP_SWITCHES = frozenset("""
    -sS -sT -sA -sW -sM -sN -sF -sX -sU -sY -sZ -sO -sn -sL -sV -sC -O -A -F -r -n -R -6 -v -vv -d -dd
    -Pn -PE -PP -PM --open --reason --traceroute --packet-trace --version-light --version-all
    --osscan-limit --osscan-guess --disable-arp-ping --unprivileged --privileged
""".split())
_NMAP_JOINED = r"-T[0-5]|-p[\d,\-TUS:]+|-P[SAUY][\d,\-]*|-o[XNG]-"
_NMAP_OPTIONS = {
    "-p": _PORTS, "--exclude-ports": _PORTS, "--top-ports": _N, "-T": r"[0-5]",
    "--script": rf"{_SCRIPT}(,{_SCRIPT})*", "--version-intensity": r"[0-9]",
    "--min-rate": _N, "--max-rate": _N, "--max-retries": _N,
    "--min-parallelism": _N, "--max-parallelism": _N, "--min-hostgroup": _N, "--max-hostgroup": _N,
    "--host-timeout": _TIME, "--scan-delay": _TIME, "--max-scan-delay": _TIME,
    "--min-rtt-timeout": _TIME, "--max-rtt-timeout": _TIME, "--initial-rtt-timeout": _TIME,
    "-oX": "-", "-oN": "-", "-oG": "-",   # to stdout only
}

_SQLMAP_SWITCHES = frozenset("""
    --batch --banner -b --current-user --current-db --hostname --is-dba --users --passwords --privileges
    --roles --dbs --tables --columns --schema --count --dump --dump-all --search --exclude-sysdbs
    --comments --fingerprint -f --random-agent --mobile --hpp --chunked --skip-urlencode --force-ssl
    --ignore-redirects --ignore-timeouts --flush-session --fresh-queries --parse-errors --keep-alive
    --null-connection --no-cast --no-escape --hex --text-only --titles --smart --skip-static --skip-waf
    --skip-heuristics --predict-output --disable-coloring --eta -o
""".split())
_SQLMAP_JOINED = r"-v[0-6]"
_SQLMAP_OPTIONS = {
    "--level": r"[1-5]", "--risk": r"[1-3]", "--technique": r"[BEUSTQbeustq]+", "-v": r"[0-6]",
    "--threads": r"\d{1,2}", "--timeout": _N, "--retries": _N, "--delay": r"\d{1,4}(\.\d{1,3})?",
    "--time-sec": _N, "--time-limit": _N, "--dbms": r"[\w .]+", "--os": r"\w+", "--method": r"[A-Za-z]+",
    "--code": r"\d{3}", "--ignore-code": r"[\d,]+", "--abort-code": r"[\d,]+",
    "--union-cols": r"[\d\-]+", "--tamper": r"[a-z0-9_]+(,[a-z0-9_]+)*",   # bundled scripts by name, no paths
    "--start": _N, "--stop": _N, "--first": _N, "--last": _N,
    **dict.fromkeys("""-p --skip --param-exclude --data --cookie --cookie-del --param-del --headers --header -H
        --user-agent -A --referer --prefix --suffix --string --not-string --regexp --union-char --union-from
        --randomize --csrf-token -D -T -C -X --where --auth-type --auth-cred""".split(), _TEXT),
    # an intercepting proxy on this machine (Burp, ZAP); anything further away is another host
    "--proxy": r"(https?|socks5h?|socks4)://(127\.0\.0\.1|localhost|host\.docker\.internal)(:\d{1,5})?/?",
}


def one_target(value: str) -> str:
    """amass, httpx, katana, naabu, nuclei, subfinder and tlsx read a comma as the start of the next target,
    so http://listed.test/a,http://other.test/ would scan both, and /map/12.97,77.59 would scan 77.0.0.59."""
    return value.replace(",", "%2C")


class FlagError(ValueError):
    pass


def _check(flags: str, switches: frozenset, joined: str, options: dict[str, str]) -> list[str]:
    """`flags` split into arguments, or FlagError at the first one that is not listed."""
    if not flags.isascii():
        raise FlagError("flags must be plain ASCII")
    try:
        words = shlex.split(flags)
    except ValueError as exc:
        raise FlagError(f"could not read the flags ({exc})") from None
    out, i = [], 0
    while i < len(words):
        word = words[i]
        name, eq, value = word.partition("=")
        nxt = words[i + 1] if i + 1 < len(words) else None
        if word in switches or re.fullmatch(joined, word):
            out.append(word)
        elif eq and name.startswith("--") and name in options and re.fullmatch(options[name], value):
            out.append(word)
        elif (word in options and nxt is not None and (nxt == "-" or not nxt.startswith("-"))
              and re.fullmatch(options[word], nxt)):
            out += [word, nxt]
            i += 1
        else:
            raise FlagError(f"'{word}' is not an allowed flag (or its value is not)")
        i += 1
    return out


def nmap(flags: str) -> list[str]:
    out = _check(flags, _NMAP_SWITCHES, _NMAP_JOINED, _NMAP_OPTIONS)
    for i, word in enumerate(out):
        if word.startswith("--script="):
            out[i] = "--script=" + _on_target(word.partition("=")[2])
        elif word == "--script":
            out[i + 1] = _on_target(out[i + 1])
    return out


def _on_target(scripts: str) -> str:
    """The vuln category without its few scripts that broadcast or ask a third party (vulners)."""
    return ",".join("(vuln and not (broadcast or external))" if s == "vuln" else s for s in scripts.split(","))


def sqlmap(flags: str) -> list[str]:
    return _check(flags, _SQLMAP_SWITCHES, _SQLMAP_JOINED, _SQLMAP_OPTIONS)
