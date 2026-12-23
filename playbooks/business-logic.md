# Playbook: Business Logic Flaws

The bugs a scanner can't see because there's no bad syntax, just a server trusting
something it shouldn't or skipping a step it assumed would always happen. No payload,
no signature - the request is "valid", it just does something the app's designer never
intended to allow. This is the class most automated tools and most AI agents skip
entirely, because it needs understanding what the app is SUPPOSED to do, not pattern
matching against known-bad input.

## Detect

1. **Client-trusted business values.** Any price, quantity, discount %, currency,
   shipping cost, or point/credit balance that appears in a request the client sends -
   test whether the server actually recomputes it server-side, or just trusts what
   came in. Tamper it (negative quantity, price=0.01, discount=100) and check whether
   the tampered value is HONORED in the response/receipt/total rather than rejected or
   silently recalculated.
2. **Workflow step-skipping.** Multi-step flows (checkout: cart -> address -> payment
   -> confirm; signup: register -> verify -> onboard) - call a LATER step's endpoint
   directly, skipping the earlier ones. Does the server check that the prior step
   actually completed, or just that you're authenticated?
3. **Negative-value abuse.** Negative quantity on an order, negative refund amount,
   negative duration - does it credit money/time back instead of being rejected?
4. **Mass assignment via business params.** POST/PATCH a field the UI never exposes
   but the API accepts anyway - `role`, `is_admin`, `price`, `approved`, `balance` -
   in the same request body as a legitimate field. Check if the server applies it.
5. **Limits that are enforced client-side only.** Coupon "one per user", max quantity
   per order, rate limits on free actions - replay the request directly (skip the UI)
   and see if the limit is actually enforced server-side.
6. **State-machine violations.** Can an order be "shipped" before "paid"? Can a
   support ticket be "closed" and then have new replies added as if still open with
   elevated trust? Look for status transitions the UI prevents but the API doesn't.

## Notes

- This is inherently more heuristic than injection-class bugs - there's no universal
  signal. The proof is always "the tampered/skipped-step request was HONORED when it
  should have been rejected", checked against that specific app's own stated behavior
  (the response, the receipt, the resulting account state), never guessed from the
  response code alone.
- Pairs directly with `race-conditions` (the same read-then-write gap, exploited via
  concurrency instead of value tampering) and `severity-escalation-chaining` (a found
  logic flaw is almost always a starting primitive, not the end of the story - chase
  what it actually lets you reach).
- Keep tamper attempts to values that don't cause real, hard-to-reverse state on a
  live target (prefer a cheap item, a small quantity, your own account) - prove the
  class of bug, don't actually complete a free order against production.

## Report

`verify_finding(claim=business_logic, ...)` needs evidence that the value was
applied: `state_request` + `state_marker` (a read of the order/balance that shows
the marker only after the tampered request), or `state_marker` alone (something
in the reply the server worked out from your value, such as a total). Your value
echoed back is not evidence.

Show the exact tampered/replayed request, the baseline for comparison, and the
concrete resulting state that proves impact (order total, account balance, granted
role) - not just "the server accepted a weird value". State what the server SHOULD
have done (reject, recompute, enforce) and didn't.
