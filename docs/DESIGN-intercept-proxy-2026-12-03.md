# Design note: true intercept-before-send (Repeater v1 is shipped; this is the next step)

Date: 2026-12-03

## What shipped (v1, implemented)

- `c0mr4de/web/traffic.py`: in-memory HTTP history keyed by `chat_id`, populated by
  hooking the single HTTP chokepoint `tools/web._request`. The active chat for a run
  thread is set via a contextvar in `web/app.py`'s `/run` worker.
- Endpoints: `GET /traffic/{chat_id}` (history), `GET /traffic/{chat_id}/entry/{id}`
  (raw pair), `POST /traffic/{chat_id}/clear`, `POST /traffic/resend` (operator-driven
  direct replay, scope-enforced), `POST /traffic/assist` (one-shot advisory model call).
- UI: a "Traffic & Repeater" panel (live-observe history + edit/resend + AI-assist).

This is the Repeater equivalent: observe what the agent sent, take over, edit, resend.
It is strictly post-hoc / side-by-side - it does **not** pause an in-flight request.

## What v1 deliberately does NOT do

True Burp-style **intercept**: hold the agent's request *before it leaves the box*,
show it to the operator, and let them forward / drop / edit-then-forward. v1 logs
*after* the response returns, so the operator can only replay a copy, never gate the
original.

## Why it was not built now

Intercept is a control-flow change, not a logging change. `_request` is a synchronous
call inside the agent's tool execution (`AgentLoop` runs the tool `fn` directly, in the
run thread). To pause it for operator approval you need a blocking handoff from that
thread to the UI and back, which touches three layers:

1. **A per-request gate.** `_request` must, when "intercept armed" for this chat, publish
   the pending raw request and block on a `threading.Event` (with timeout) until the
   operator forwards/drops/edits.
2. **Transport to the UI.** The pending request must reach the browser. The existing
   `/run` SSE stream is the natural carrier (`on_event("intercept_pending", ...)`), with
   a new `POST /intercept/{chat_id}/resolve {action, edited_request}` to release the gate.
3. **State + safety.** An "arm intercept" toggle per chat; a mandatory timeout so a
   closed tab can't wedge the agent forever (auto-forward or auto-drop on expiry); and a
   decision on edited-request scope re-check (reuse `_request`'s existing per-hop check).

That is a meaningful change to the agent's execution model and its failure modes (a
blocked tool thread, step-budget interaction, the Stop button needing to also release a
gated request). Half-implementing it would leave the agent able to deadlock. v1's
observe+replay already delivers the audit and manual-testing value without that risk.

## Concrete sketch for v2 (when wanted)

- `traffic.py`: add `arm(chat_id)`, `disarm(chat_id)`, and a `gate(raw_request) ->
  decision` called from `_request` only when armed. `gate` publishes to a pending-map and
  waits on an `Event` (timeout e.g. 120s -> forward, configurable).
- `web/app.py`: emit `intercept_pending` on the SSE stream; add
  `POST /intercept/{chat_id}/resolve`. The Stop handler must also resolve any pending gate
  with "drop".
- `tools/web._request`: `req = traffic.gate(req_text) if traffic.armed(cid) else req` right
  before the `httpx.request` call; re-parse an edited request and re-run the scope check.
- UI: an "intercept" toggle in the Traffic panel; when a request is pending, surface it in
  the same editor with Forward / Drop / Edit&Forward buttons (reuse the resend editor).

Estimated scope: ~1 focused session, mostly in `traffic.py` + `loop`/`_request` plumbing
and the SSE/Stop interaction, plus tests for the timeout and Stop-releases-gate paths.
