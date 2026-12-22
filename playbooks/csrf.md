# Playbook: Cross-Site Request Forgery (CSRF)

CSRF (CWE-352): a state-changing request authenticated by an ambient cookie that
an attacker's page can make the victim's browser send. Bearer-header auth is not
CSRF-able. Targets: change email/password, 2FA, payout, role, delete, OAuth link.

## Detection

1. Find cookie-authenticated POST/GET requests that change state.
2. Note the defences: anti-CSRF token (body/query/header), Origin/Referer check,
   Fetch Metadata (`Sec-Fetch-Site`), and the session cookie's `SameSite`.

## Forge it like a browser

Only what a cross-site form/fetch can send counts: the cookie and safelisted
headers. No `Authorization`, no `X-*`/custom headers, Content-Type only urlencoded,
multipart or `text/plain` (send JSON as `text/plain`). Methods: GET or POST only;
PUT/PATCH/DELETE need a CORS preflight.

## Bypasses

- Remove the token; send any token value; reuse a token from another session.
- POST -> GET switch; JSON body as `text/plain`; `_method=` override params.
- `Origin: null` from a sandboxed iframe; drop Referer with
  `<meta name="referrer" content="no-referrer">`.
- SameSite=Lax still sends cookies on a top-level GET; Chrome's default-Lax has a
  2-minute window for top-level POSTs. No SameSite (Firefox) = sent everywhere.

## Verify (a 200 is not proof)

`verify_finding(claim=csrf, request=<raw request>, state_request=<a read of the
changed state, e.g. GET /account>, state_marker=<the fresh value the request
writes>)`. It replays cross-site (token stripped / forged, attacker Origin,
`Origin: null`) and CONFIRMS only when the marker is absent from the state before
and present after. A rejected form often re-renders with 200 and echoes your values.

## Report

Chain toward impact: CSRF email change -> password reset -> account takeover (see
`severity-escalation-chaining`). Include the HTML PoC and state the cookie's
SameSite (flag it if missing on a sensitive cookie). Pre-auth/login CSRF and
logout CSRF are usually Low.

## Remediation

Synchronizer or signed double-submit tokens bound to the session; SameSite=Lax or
Strict session cookies; reject `Sec-Fetch-Site: cross-site` with an Origin
fallback; never change state on GET.
