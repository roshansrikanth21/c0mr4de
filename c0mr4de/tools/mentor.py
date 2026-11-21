"""Companion/mentor tools - let the 'mentor' chat role answer "why did you do
that, and how does it work" questions grounded in a REAL past run's actual
event log (tool calls, results, findings), instead of a generic explanation.

Every chat already stores its turns with their raw agent events (web/chats.py
append_turn) for the summary written after each run. explain_run() just reads
that back out and formats it compactly enough for the model to reason over and
teach from - no new storage, no network, no re-running anything."""
from __future__ import annotations

from c0mr4de.tools.base import Tool
from c0mr4de.web import chats

_MAX_EVENTS = 40
_MAX_FIELD = 220


def _fmt_event(ev: dict) -> str | None:
    kind, data = ev.get("kind"), ev.get("data") or {}
    if kind == "thought":
        text = str(data.get("text", ""))[:_MAX_FIELD]
        return f"  [thought] {text}" if text else None
    if kind == "tool_call":
        args = {k: str(v)[:60] for k, v in (data.get("arguments") or {}).items()}
        return f"  [that session called] {data.get('name', '?')}({args})"
    if kind == "tool_result":
        text = str(data.get("result", ""))[:_MAX_FIELD]
        who = data.get("agent")
        return f"  [that session got back] {('[' + who + '] ') if who else ''}{data.get('name', '?')} -> {text}"
    if kind == "finding":
        text = str(data.get("text", data))[:_MAX_FIELD]
        return f"  [FINDING] {text}"
    if kind in ("agent_start", "agent_done"):
        extra = data.get("summary") or data.get("domain") or ""
        return f"  [{kind}] {data.get('agent', '')}" + (f" - {str(extra)[:_MAX_FIELD]}" if extra else "")
    return None


def list_recent_sessions(limit: int = 15) -> str:
    """List recent c0mr4de sessions (chat id, title, role) you can ask the
    companion to explain - use this if you don't already have a chat id."""
    rows = [c for c in chats.list_chats() if c.get("role") != "mentor"][:limit]
    if not rows:
        return "No sessions yet."
    return "\n".join(f"  {c['id']}  [{c.get('role', 'general')}]  {c['title']}" for c in rows)


def explain_run(chat_id: str, question: str = "") -> str:
    """Pull the real event log (thoughts, tool calls, tool results, findings)
    from a past c0mr4de session by its chat id, so you can explain - grounded
    in what ACTUALLY happened, not a guess - why it took the steps it took and
    how the underlying technique works. Use list_recent_sessions() first if you
    need the id. If the session isn't found, say so plainly."""
    doc = chats.get_chat((chat_id or "").strip())
    if doc is None:
        return f"No session found with id '{chat_id}'. Try list_recent_sessions()."
    lines = [
        "=== HISTORICAL LOG - already happened, read-only ===",
        "The tool names below (http_request, crawl_site, ...) are what THAT PAST SESSION already did.",
        "You cannot and must not call them yourself - you have no tools for acting on a target, only for",
        "reading history and reference material. Your job is to NARRATE and EXPLAIN this log in plain",
        "language, never to continue, retry, or re-run anything in it.",
        "",
        f"Session '{doc.get('title', 'untitled')}' (role: {doc.get('role', 'general')}):",
    ]
    n_events = 0
    for turn in doc.get("turns", []):
        if turn["role"] == "user":
            lines.append(f"\n> operator asked: {turn['content'][:300]}")
        elif turn["role"] == "summary":
            lines.append(f"\n> final result: {turn['content'][:400]}")
            for ev in turn.get("events") or []:
                if n_events >= _MAX_EVENTS:
                    lines.append("  ... (truncated, older/earlier steps omitted)")
                    break
                formatted = _fmt_event(ev)
                if formatted:
                    lines.append(formatted)
                    n_events += 1
    if question:
        lines.append(f"\n(The operator's question about this run: {question})")
    return "\n".join(lines)


TOOLS = [
    Tool(
        name="list_recent_sessions",
        description="List recent c0mr4de sessions (chat id, title, role) available to explain.",
        parameters={"type": "object", "properties": {"limit": {"type": "integer"}}, "required": []},
        fn=list_recent_sessions,
    ),
    Tool(
        name="explain_run",
        description=(
            "Pull the real event log (thoughts, tool calls, results, findings) from a past c0mr4de "
            "session by chat id, to explain - grounded in what actually happened - why it did what it "
            "did and how the technique works. Use list_recent_sessions() first to find the id."
        ),
        parameters={"type": "object", "properties": {
            "chat_id": {"type": "string"}, "question": {"type": "string"}}, "required": ["chat_id"]},
        fn=explain_run,
    ),
]
