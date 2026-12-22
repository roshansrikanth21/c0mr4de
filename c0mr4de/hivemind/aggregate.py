"""Multi-run aggregation - path diversity without losing the proof gate.

LLM agents are stochastic: the same hivemind on the same target explores
different attack paths each run (measured: jwt-bypass flag captured in 2 of 4
otherwise-identical Gemini runs). Running N times and taking the UNION of the
verifier-CONFIRMED findings turns that variance into coverage.

Precision is not traded away: only `confirmed` entries (verifier ground truth)
are unioned as findings - a lead that never confirmed in ANY run is still
just a lead. Findings are de-duplicated across runs by (claim, technique,
endpoint), and each keeps a `runs` list so the report can show how
reproducible it was ("confirmed in 3/3 runs" vs "1/3")."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from c0mr4de import cwe as _cwe

from .blackboard import Blackboard, cwes_from_text

_URL = re.compile(r"https?://[^\s'\"<>]+")


def finding_key(text: str) -> tuple:
    """Stable identity for a confirmed finding across runs: the verifier's claim
    type + technique + the endpoint it was proven on (host+path, query dropped -
    a different payload on the same endpoint is the same bug)."""
    low = (text or "").lower()
    claim = re.search(r"claim:\s*([\w-]+)", low)
    tech = re.search(r"technique:\s*([^\n]+?)\s*(?:$|\n)", low)
    url = _URL.search(text or "")
    where = ""
    if url:
        parts = urlsplit(url.group(0))
        where = (parts.netloc + parts.path.rstrip("/")).lower()
    if claim:
        technique = re.split(r"\s+https?://", tech.group(1))[0].strip() if tech else ""
        return ("finding", claim.group(1), technique, where)
    return ("text", " ".join(low.split())[:200])


def merge(boards: list[Blackboard]) -> Blackboard:
    """Union N run blackboards into one. Confirmed findings are keyed by
    finding_key and annotated with the 1-based runs they were confirmed in;
    notes/surface/leads/gaps are unioned with the blackboard's own dedup."""
    if not boards:
        raise ValueError("merge() needs at least one blackboard")
    out = Blackboard(target=boards[0].target, objective=boards[0].objective)
    by_key: dict[tuple, dict] = {}
    for i, bb in enumerate(boards, 1):
        for c in bb.confirmed:
            k = finding_key(c.get("text", ""))
            ids = _cwe.coerce(c.get("cwe")) or cwes_from_text(c.get("text", ""))
            if k in by_key:
                if i not in by_key[k]["runs"]:
                    by_key[k]["runs"].append(i)
                by_key[k]["cwe"] = _cwe.coerce(by_key[k]["cwe"] + ids)   # union across runs
            else:
                by_key[k] = {"agent": c.get("agent", "?"), "text": c.get("text", ""), "runs": [i],
                             "cwe": ids}
        for bucket in ("notes", "surface", "leads", "gaps"):
            add = {"notes": out.note, "surface": out.surface_item,
                   "leads": out.lead, "gaps": out.gap}[bucket]
            for e in getattr(bb, bucket):
                add(e.get("agent", "?"), e.get("text", ""))
    n = len(boards)
    for entry in by_key.values():
        entry["reproducibility"] = f"{len(entry['runs'])}/{n}"
        out.confirmed.append(entry)
    return out
