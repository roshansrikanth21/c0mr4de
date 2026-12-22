# Playbook: Web target recon methodology

The recon pattern that consistently surfaces the real attack surface before any active testing.

## Order of operations

1. **Map the infra first, don't just scan the one hostname you were given.**
   - Enumerate subdomains and look for non-prod/staging/dev distributions. Exposed
     non-prod environments are often a finding by themselves.
   - Identify the actual backend (API Gateway, direct origin, etc.) separately from
     the CDN/WAF-fronted parts — WAF often only covers the main web tier, not the API
     or storage layer. Check whether the origin is reachable directly.
   - Identify auth/identity provider (Entra/M365, Auth0, custom) and mail setup
     (SPF/DMARC) — cheap to check, catches real findings (such as missing DMARC).

2. **Fingerprint the stack** (`whatweb`, response headers, `/api/health` or similar
   endpoints) before guessing. An unauthenticated health endpoint
   can leak which internal components exist.

3. **Check security headers as a baseline, not the goal.** CSP, X-Frame-Options,
   HSTS, source-map exposure. A tight header posture is a signal to
   stop looking for XSS/clickjacking and focus effort on **server-side authorization
   logic** instead — that's where the real bugs were.

4. **Map the actual mutation surface.** Don't assume REST — check for framework-
   specific patterns (e.g. Next.js Server Actions via the `Next-Action` header,
   with no REST route for login/register at all). Look at:
   - Which endpoints allow which HTTP methods (`OPTIONS` on an API route often
     leaks the full allowed-methods list unauthenticated).
   - Whether IDs are sequential/enumerable or opaque (CUIDs, UUIDs) — this changes
     whether IDOR is even worth testing.

5. **List priority targets before touching anything active:**
   - Any separate admin panel/login (`/admin`, `/admin/login`) — test default creds,
     whether client-trusted role/permission data is actually server-enforced.
   - Endpoints allowing write methods (PATCH/POST) without a corresponding GET —
     often under-tested, good IDOR candidates.
   - Rate limits on sensitive actions (flag submission, login) — confirm they're
     server-side (Redis/DB-backed), not just client-side cooldown UI.
   - Any object fetchable by ID before it should be visible (hidden/unpublished
     content, other users' data).

6. **If you re-test a target later, diff against your last report.** Tracking
   what was fixed, what is still open and what is new shows real remediation versus
   cosmetic changes.

## Constraints to respect

- Never create accounts or enter credentials as the agent itself — authenticated
  testing needs the operator's own session/cookie, provided explicitly.
- Only operate within the scope the operator names for this session.
