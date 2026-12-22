"""Persistent conversations for the UI - so you can start a new chat, revisit
old ones, and use c0mr4de like a real assistant instead of one-shot runs.
Stored as JSON files under workspace/chats/. Simple, inspectable, no DB."""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

from c0mr4de.tools.files import WORKSPACE

CHATS = WORKSPACE / "chats"
CHATS.mkdir(parents=True, exist_ok=True)


def _path(chat_id: str) -> Path:
    return CHATS / f"{chat_id}.json"


def list_chats() -> list[dict]:
    out = []
    for f in CHATS.glob("*.json"):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            out.append({"id": d["id"], "title": d.get("title", "untitled"),
                        "updated": d.get("updated", 0), "role": d.get("role", "general")})
        except Exception:  # noqa: BLE001
            continue
    return sorted(out, key=lambda c: c["updated"], reverse=True)


def new_chat(role: str = "general") -> dict:
    cid = uuid.uuid4().hex[:12]
    doc = {"id": cid, "title": "new session", "role": role,
           "created": time.time(), "updated": time.time(), "turns": []}
    _path(cid).write_text(json.dumps(doc), encoding="utf-8")
    return doc


def get_chat(chat_id: str) -> dict | None:
    p = _path(chat_id)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def append_turn(chat_id: str, role: str, content: str, events: list | None = None) -> None:
    doc = get_chat(chat_id)
    if doc is None:
        return
    doc["turns"].append({"role": role, "content": content, "events": events or [], "ts": time.time()})
    doc["updated"] = time.time()
    # title from the first user message
    if role == "user" and doc.get("title") in (None, "new session", "untitled"):
        doc["title"] = (content[:48] + "…") if len(content) > 48 else content
    _path(chat_id).write_text(json.dumps(doc), encoding="utf-8")


def delete_chat(chat_id: str) -> bool:
    p = _path(chat_id)
    if p.exists():
        p.unlink()
        return True
    return False


def rename_chat(chat_id: str, title: str) -> bool:
    doc = get_chat(chat_id)
    if doc is None:
        return False
    doc["title"] = title[:80]
    _path(chat_id).write_text(json.dumps(doc), encoding="utf-8")
    return True


def set_role(chat_id: str, role: str) -> bool:
    """Set this chat's role (e.g. bug_bounty, ctf, recon). Scopes which tools
    the agent can call and what methodology focus it runs with."""
    doc = get_chat(chat_id)
    if doc is None:
        return False
    doc["role"] = role
    doc["updated"] = time.time()
    _path(chat_id).write_text(json.dumps(doc), encoding="utf-8")
    return True


def all_user_inputs(role_filter=None, limit: int = 300) -> list[str]:
    """Flat, deduped, most-recent-first list of past user-typed inputs across
    chats - the data source for the composer's ghost-text suggestions. No
    content analysis, just raw history: fast, local, no model call needed.
    `role_filter(chat_role) -> bool` optionally scopes which chats count."""
    seen: set[str] = set()
    out: list[str] = []
    for meta in list_chats():
        if role_filter is not None and not role_filter(meta.get("role", "general")):
            continue
        doc = get_chat(meta["id"])
        if not doc:
            continue
        for turn in reversed(doc.get("turns", [])):
            if turn["role"] != "user":
                continue
            text = turn["content"].strip()
            if text and text not in seen:
                seen.add(text)
                out.append(text)
            if len(out) >= limit:
                return out
    return out


def prior_context(chat_id: str, max_chars: int = 1200) -> str:
    """A short recap of what happened earlier in this chat, injected so a
    follow-up run has continuity without replaying the whole tool history."""
    doc = get_chat(chat_id)
    if not doc or not doc["turns"]:
        return ""
    lines = []
    for t in doc["turns"][-6:]:
        if t["role"] == "user":
            lines.append(f"[you earlier] {t['content'][:200]}")
        elif t["role"] == "summary":
            lines.append(f"[c0mr4de earlier] {t['content'][:300]}")
    recap = "\n".join(lines)
    return recap[-max_chars:]
