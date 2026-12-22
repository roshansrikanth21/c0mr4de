"""RedTeam-Tools catalog - instant structured lookup over a curated list of known
red-team tools by category (AD/Kerberos, credential access, lateral movement,
C2, password attacks, ...), seeded from A-poc/RedTeam-Tools. Fills the gap
c0mr4de's existing recon/payload/exploit-db/CVE tools don't cover: naming the
right offline/AD-side tool for a job, with a one-line note and upstream link.

This is a reference layer, like bug_class_intel - it tells a specialist which
tool fits ("kerbrute for Kerberos user enum", "CrackMapExec for SMB spraying"),
not a tool that runs anything. Build once: `py -m c0mr4de.memory.redteam_tools --build`
"""
from __future__ import annotations

import json
from pathlib import Path

from c0mr4de.tools.base import Tool
from c0mr4de.tools.files import WORKSPACE

_INDEX = WORKSPACE / "redteam-tools" / "index.json"
_cache: dict | None = None


def _load() -> dict | None:
    global _cache
    if _cache is not None:
        return _cache
    if not _INDEX.is_file():
        return None
    try:
        _cache = json.loads(_INDEX.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None
    return _cache


def _missing_msg() -> str:
    return ("RedTeam-Tools index not built yet. Build it once:\n"
            "  py -m c0mr4de.memory.redteam_tools --build\n"
            "(writes a local, instant-lookup catalog seeded from A-poc/RedTeam-Tools - no key, no cost.)")


def available() -> bool:
    return _load() is not None


def stats() -> dict | None:
    """Raw {total_items, categories:{name:count}} for the web UI."""
    idx = _load()
    if idx is None:
        return None
    return {"total_items": idx["total_items"], "categories": idx["categories"]}


def redteam_tool(query: str, limit: int = 10) -> str:
    """Look up known red-team tools by category (e.g. 'credential access',
    'lateral movement', 'command and control', 'AD', 'password') or by partial
    tool name - returns name, what it does, and upstream link. Reference only:
    confirm the tool is actually appropriate/authorized before using it."""
    idx = _load()
    if idx is None:
        return _missing_msg()
    q = (query or "").strip().lower()
    if not q:
        cats = ", ".join(idx["categories"])
        return f"Give a category or tool name. Categories: {cats}"
    hits = [it for it in idx["items"]
            if q in it["category"].lower() or q in it["name"].lower() or q in it["note"].lower()]
    if not hits:
        cats = ", ".join(idx["categories"])
        return f"No match for '{query}'. Categories: {cats}"
    hits = hits[:limit]
    body = "\n".join(f"  [{it['category']}] {it['name']}: {it['note']}" +
                     (f" - {it['link']}" if it["link"] else "") for it in hits)
    return f"{len(hits)} result(s) for '{query}':\n{body}"


def redteam_categories() -> str:
    """List the red-team tool categories available in the catalog, with counts -
    use before redteam_tool() to see what's covered."""
    idx = _load()
    if idx is None:
        return _missing_msg()
    body = "\n".join(f"  {cat}: {n} tools" for cat, n in idx["categories"].items())
    return f"RedTeam-Tools catalog ({idx['total_items']} tools total):\n{body}"


TOOLS = [
    Tool(
        name="redteam_tool",
        description=(
            "Look up known red-team tools by category (credential access, lateral movement, discovery, "
            "command and control, persistence, exfiltration, ...) or by partial name - e.g. 'kerberos', "
            "'password spray', 'C2'. Returns tool name, what it does, upstream link. Reference only."
        ),
        parameters={"type": "object", "properties": {
            "query": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["query"]},
        fn=redteam_tool,
    ),
    Tool(
        name="redteam_categories",
        description="List the red-team tool catalog's categories with tool counts.",
        parameters={"type": "object", "properties": {}, "required": []},
        fn=redteam_categories,
    ),
]
