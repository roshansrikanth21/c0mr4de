"""verify_finding tool: deterministic confirmation of a single claimed finding.

This is the verification counterpart to the hunting tools. You hand it a concrete
request (a raw HTTP request pasted from Burp, or url+params) and a CLAIM, and it
re-derives the hard signal and returns CONFIRMED / UNCONFIRMED / INCONCLUSIVE.
The verdict is computed from measured signals, never asserted by the model, so a
response code or a reflection alone is never a confirmation.
"""
from __future__ import annotations

import json

from c0mr4de.tools.base import Tool
from c0mr4de.verifier import CLAIMS, parse_http_request, verify


def verify_finding(claim: str = "auto", request: str = "", url: str = "", method: str = "GET",
                   headers: str = "{}", body: str = "", point: str = "", control_request: str = "",
                   field: str = "", value: str = "", victim_marker: str = "", base_scheme: str = "",
                   concurrency: int = 10, expected_max_success: int = 1,
                   state_request: str = "", state_marker: str = "") -> str:
    try:
        if not base_scheme:
            # infer: the scheme of `url` if given, else http for local / non-443 hosts
            from urllib.parse import urlparse as _up
            base_scheme = _up(url).scheme if (url or "").startswith(("http://", "https://")) else ""
            if not base_scheme:
                import re as _re
                hm = _re.search(r"(?im)^host:\s*([^\s]+)", request or "")
                h = (hm.group(1) if hm else "").lower()
                local = h.startswith(("127.", "localhost", "0.0.0.0", "[::1]", "10.", "192.168."))
                port = h.rsplit(":", 1)[1] if ":" in h and not h.endswith("]") else ""
                base_scheme = "http" if local or (port and port != "443") else "https"
        if (request or "").strip():
            req = parse_http_request(request, base_scheme)
        elif (url or "").strip():
            try:
                hdrs = json.loads(headers) if headers else {}
            except json.JSONDecodeError:
                return "ERROR: headers must be a JSON object string, e.g. '{\"Authorization\": \"Bearer x\"}'"
            req = {"method": (method or "GET").upper(), "url": url, "headers": hdrs, "body": body or ""}
        else:
            ex = {
                "sqli": "verify_finding(claim='sqli', url='http://host/item?id=1', point='id')",
                "xss": "verify_finding(claim='xss', url='http://host/search?q=x', point='q')",
                "open_redirect": "verify_finding(claim='open_redirect', url='http://host/go?next=/a', point='next')",
                "crlf": "verify_finding(claim='crlf', url='http://host/go?next=/a', point='next')  (or point='path')",
                "ssrf": "verify_finding(claim='ssrf', url='http://host/fetch?u=x', point='u')",
                "idor": "verify_finding(claim='idor', url='http://host/u?id=2', "
                        "control_request='GET http://host/u?id=1 HTTP/1.1', victim_marker='victim@x.com')",
                "jwt": "verify_finding(claim='jwt', url='http://host/me', field='role', value='admin')",
                "race_condition": "verify_finding(claim='race_condition', url='http://host/redeem', "
                                  "method='POST', expected_max_success=1, "
                                  "state_request='GET http://host/history HTTP/1.1', state_marker='SAVE10')",
                "business_logic": "verify_finding(claim='business_logic', url='http://host/cart?price=100', "
                                  "point='price', value='7', state_request='GET http://host/orders HTTP/1.1', "
                                  "state_marker='\"charged\": 7')",
                "csrf": "verify_finding(claim='csrf', request='POST /account/email HTTP/1.1\\nHost: host\\n"
                        "Cookie: session=x\\n\\nemail=c0mr4de-csrf@example.net', "
                        "state_request='GET /account HTTP/1.1\\nHost: host', state_marker='c0mr4de-csrf@example.net')",
                "path_traversal": "verify_finding(claim='path_traversal', url='http://host/view?file=a.txt', "
                                  "point='file', value='../../etc/passwd')",
            }.get(claim, "verify_finding(claim='sqli', url='http://host/path?p=1', point='p')")
            return (f"ERROR: verify_finding needs a target. Pass `url` (the exact URL you tested) and `point` "
                    f"(the parameter name), or a raw `request`. This is not a missing tool - just call it again "
                    f"with the arguments. Example for {claim}: {ex}")
        ctrl = parse_http_request(control_request, base_scheme) if (control_request or "").strip() else None
        state = parse_http_request(state_request, base_scheme) if (state_request or "").strip() else None
    except ValueError as exc:
        return f"ERROR parsing request: {exc}"
    # Convenience: when the param is obvious (one query string) and the model forgot `point`,
    # infer it - weak models often pass the url but omit the param name.
    if not point and claim in ("sqli", "xss", "open_redirect", "ssrf", "auto", "path_traversal", "crlf"):
        import urllib.parse as _up
        qs = _up.parse_qs(_up.urlparse(req["url"]).query)
        if qs:
            point = list(qs.keys())[0]
    return verify(claim, req, point=point, control_request=ctrl, field_name=field, value=value,
                  victim_marker=victim_marker, concurrency=concurrency,
                  expected_max_success=expected_max_success,
                  state_request=state, state_marker=state_marker).to_text()


TOOLS = [
    Tool(
        name="verify_finding",
        description=(
            "Deterministically VERIFY one claimed finding before reporting it. Give a concrete request "
            "(`request` = a raw HTTP request pasted from Burp, preferred; or `url` + `method`/`headers`/`body`) "
            "and a `claim`: " + " | ".join(CLAIMS) + ". `point` names the injection point (a query/body/header "
            "param; prefix with query:/body:/json:/header: to be explicit). For idor, pass `control_request` = the "
            "SAME endpoint with YOUR own id AND `victim_marker` = the victim's unique datum that should appear only "
            "in their record and that your request does NOT contain (phone, address, name - not the id or email you "
            "asked for) - IDOR CONFIRMS only when that marker is in the target and not your control. "
            "For jwt, pass `field` and `value` to tamper (e.g. role=admin). For race_condition, give the "
            "SAME limited-action request (coupon redeem, withdraw, claim), `expected_max_success` (default 1), "
            "`state_request` = a raw request that READS the balance/stock/history and `state_marker` = text that "
            "appears there once for each time the action was applied. It fires `concurrency` (default 10) copies at "
            "once and CONFIRMS only if the state gained more than allowed and one further request on its own adds "
            "nothing; how many replies looked successful never confirms. For business_logic, pass `point` (a "
            "client-supplied business param: price/quantity/discount/role) and `value` (the tampered value), plus "
            "evidence that it was applied: `state_request` + `state_marker` = text the read shows only after the "
            "tampered request, or `state_marker` alone = something in the tampered reply that the server worked out "
            "from your value (a total, an unlocked feature). Your value being echoed back never confirms. "
            "For csrf, give the cookie-authenticated state-changing `request`, `state_request` = a raw request that "
            "READS the affected state and `state_marker` = the value your request writes - it replays the request "
            "cross-site like a browser would (token stripped/forged, attacker Origin) and CONFIRMS only when the "
            "marker shows up in `state_request` after the forgery; a 200 is never proof. "
            "For path_traversal, pass `point` (the file param) and `value` (the payload, e.g. ../secret.txt); "
            "optional `victim_marker` = a string that must be in the file - CONFIRMS only if the payload returns "
            "file content (passwd/win.ini/key/.env/flag signature or the marker) that the baseline and a "
            "same-prefix nonexistent-file control do not. "
            "For crlf, `point` = a param that ends up in a response header (redirect targets, language, filenames) or "
            "'path' for the URL path - CONFIRMS only if an injected random header comes back as a real header. "
            "Returns CONFIRMED only when a hard signal proves it (timing/OOB/execution/differential/state "
            "change); otherwise UNCONFIRMED or INCONCLUSIVE, which says what to check by hand. A response code or a "
            "reflection alone never confirms. "
            "Use this to check your own findings and to gate anything before it goes in a report. A CONFIRMED "
            "result carries a verification_id: write_report marks a finding verified only with it."
        ),
        parameters={
            "type": "object",
            "properties": {
                "claim": {"type": "string", "description": "one of: " + ", ".join(CLAIMS)},
                "request": {"type": "string", "description": "raw HTTP request (Burp style): request line, headers, blank line, body"},
                "url": {"type": "string", "description": "alternative to `request`: the target URL (include the query string)"},
                "method": {"type": "string"},
                "headers": {"type": "string", "description": "JSON object string, used with `url`"},
                "body": {"type": "string"},
                "point": {"type": "string", "description": "injection point name, e.g. id, q, or header:X-Forwarded-For; "
                                                            "for business_logic, the business param name e.g. price"},
                "control_request": {"type": "string", "description": "for idor: raw request for the SAME endpoint with your OWN id"},
                "victim_marker": {"type": "string", "description": "for idor: the victim's unique datum that should appear only in their record and is not in your request"},
                "field": {"type": "string", "description": "for jwt: payload field to tamper, e.g. role"},
                "value": {"type": "string", "description": "for jwt/business_logic: the new/tampered value, e.g. admin or 1; for path_traversal: the payload, e.g. ../../etc/passwd"},
                "state_request": {"type": "string", "description": "for csrf, race_condition, business_logic: raw request that READS the affected state, e.g. GET /account"},
                "state_marker": {"type": "string", "description": "for csrf: the value the request writes (e.g. a new unique email) - must appear in state_request only after the forgery; for race_condition: text that appears once per applied action; for business_logic: text that shows only if the tampered value was applied"},
                "base_scheme": {"type": "string", "description": "http or https when a raw request has a relative path (default: inferred from url / Host)"},
                "concurrency": {"type": "integer", "description": "for race_condition: how many concurrent copies to fire (default 10)"},
                "expected_max_success": {"type": "integer", "description": "for race_condition: the business-correct max successes (default 1)"},
            },
            "required": ["claim"],
        },
        fn=verify_finding,
    ),
]
