"""Burp-style HTTP traffic log + the operator's Repeater backend.

The agent's HTTP goes through one chokepoint (tools/web._request), so recording
there captures the raw request/response pairs it ACTUALLY sent - the thing an
operator needs to audit exactly what went out, which the tool-call narration in
the feed doesn't show (it shows the model's framing, not the wire bytes). The log
is in-memory, keyed by chat_id, and capped so a long run can't grow unbounded.

The active chat for a given run thread is set via a contextvar (the web worker
sets it; each run is its own thread, so there's no cross-run bleed). A request
made with no chat set - e.g. from a unit test - is simply not recorded.

resend() is the Repeater equivalent: it replays an operator-edited raw request
DIRECTLY (not through the agent), honouring scope, and returns the raw response.
The replay is logged too, tagged, so it shows up in the same history."""
from __future__ import annotations

import contextvars
import itertools
import threading
import time

import httpx

_CURRENT: contextvars.ContextVar[str | None] = contextvars.ContextVar("c0mr4de_traffic_chat", default=None)

_LOG: dict[str, list[dict]] = {}
_LOCK = threading.Lock()
_IDS = itertools.count(1)
_CAP = 300                       # entries kept per chat (ring-buffer; oldest dropped)
_BODY_CAP = 20000                # bytes of body kept per side (plenty for audit, bounds memory)

# Headers whose values we redact in the stored request: a Repeater view is for the
# operator, but there's no reason to persist raw session secrets in the log blob.
# The agent still SENT the real value; this only governs what the log keeps.
_SENSITIVE = {"cookie", "authorization", "proxy-authorization", "x-api-key"}


def set_current_chat(chat_id: str | None) -> None:
    _CURRENT.set(chat_id or None)


def current_chat() -> str | None:
    return _CURRENT.get()


def _trunc(text: str, cap: int = _BODY_CAP) -> str:
    return text if len(text) <= cap else text[:cap] + f"\n...[truncated {len(text) - cap} bytes]"


def _raw_request(method: str, url: str, headers, body: str, redact: bool) -> str:
    try:
        path = httpx.URL(url).raw_path.decode("ascii", "replace")
    except Exception:  # noqa: BLE001
        path = url
    lines = [f"{method.upper()} {path} HTTP/1.1"]
    for k, v in (headers or {}).items():
        if redact and k.lower() in _SENSITIVE:
            v = "<redacted in log>"
        lines.append(f"{k}: {v}")
    head = "\n".join(lines)
    return head + ("\n\n" + _trunc(body) if body else "\n")


def _raw_response(status: int, headers, text: str) -> str:
    lines = [f"HTTP/1.1 {status}"]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    return "\n".join(lines) + "\n\n" + _trunc(text)


def _append(chat_id: str, entry: dict) -> dict:
    with _LOCK:
        log = _LOG.setdefault(chat_id, [])
        log.append(entry)
        if len(log) > _CAP:
            del log[: len(log) - _CAP]
    return entry


def record_exchange(resp: "httpx.Response", chat_id: str | None = None, replay: bool = False) -> dict | None:
    """Record one request/response pair from an httpx.Response (resp.request holds
    the request that actually went out). Never raises - logging must not break a
    request. Returns the entry, or None if there's no chat to attribute it to."""
    cid = chat_id or current_chat()
    if not cid:
        return None
    try:
        req = resp.request
        body_out = req.content.decode("utf-8", "replace") if req.content else ""
        raw_req = _raw_request(req.method, str(req.url), req.headers, body_out, redact=True)
        raw_resp = _raw_response(resp.status_code, resp.headers, resp.text)
        entry = {
            "id": next(_IDS), "ts": time.time(), "replay": replay,
            "method": req.method, "url": str(req.url), "status": resp.status_code,
            "req_bytes": len(req.content or b""), "resp_bytes": len(resp.content or b""),
            "raw_request": raw_req, "raw_response": raw_resp,
        }
        return _append(cid, entry)
    except Exception:  # noqa: BLE001 - never let logging break the actual request
        return None


def history(chat_id: str) -> list[dict]:
    """Summaries (no raw bodies) for the history list, newest first."""
    with _LOCK:
        rows = list(_LOG.get(chat_id, []))
    return [{"id": e["id"], "ts": e["ts"], "replay": e["replay"], "method": e["method"],
             "url": e["url"], "status": e["status"],
             "req_bytes": e["req_bytes"], "resp_bytes": e["resp_bytes"]}
            for e in reversed(rows)]


def entry(chat_id: str, entry_id: int) -> dict | None:
    with _LOCK:
        for e in _LOG.get(chat_id, []):
            if e["id"] == entry_id:
                return dict(e)
    return None


def clear(chat_id: str) -> int:
    with _LOCK:
        n = len(_LOG.get(chat_id, []))
        _LOG.pop(chat_id, None)
    return n


def resend(raw_request: str, base_scheme: str = "https", chat_id: str | None = None) -> dict:
    """Replay an operator-edited raw HTTP request DIRECTLY (Repeater-style, not via
    the agent). Parses the raw request, enforces scope, sends it, and returns the
    raw request+response. The replay is logged under chat_id so it joins the history."""
    from c0mr4de import scope
    from c0mr4de.verifier import parse_http_request

    try:
        req = parse_http_request(raw_request, base_scheme)
    except ValueError as exc:
        return {"error": f"could not parse the request: {exc}"}
    if scope.check(req["url"]) == "out":
        return {"error": f"{req['url']} is OUT OF SCOPE per the rules of engagement. Not sent."}
    # httpx manages Host/Content-Length itself; a stale copied one causes mismatches.
    hdrs = {k: v for k, v in (req["headers"] or {}).items() if k.lower() not in ("host", "content-length")}
    try:
        resp = httpx.request(req["method"], req["url"], headers=hdrs,
                             content=(req["body"] or None), timeout=20, follow_redirects=False)
    except httpx.HTTPError as exc:
        return {"error": f"request failed: {exc}"}
    logged = record_exchange(resp, chat_id=chat_id, replay=True)
    return {
        "status": resp.status_code,
        "raw_request": _raw_request(req["method"], req["url"], hdrs, req["body"] or "", redact=False),
        "raw_response": _raw_response(resp.status_code, resp.headers, resp.text),
        "entry_id": logged["id"] if logged else None,
    }
