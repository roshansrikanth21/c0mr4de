"""CWE spine: one index that tags playbooks, verifier claims and hivemind
specialists with the CWE IDs they cover, plus a coverage report.

The data lives in ``c0mr4de/data/cwe_index.yaml``. This module is pure and
offline: no network and no model. ``verifier`` and ``hivemind.agents`` are
imported lazily inside :func:`validate` only (agents pulls in the whole tool
registry).

    py -m c0mr4de.cwe                 # markdown coverage report to stdout
    py -m c0mr4de.cwe --json          # the same as JSON
    py -m c0mr4de.cwe --out docs/CWE-COVERAGE.md
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable

import yaml

DATA_PATH = Path(__file__).resolve().parent / "data" / "cwe_index.yaml"
PLAYBOOKS_DIR = Path(__file__).resolve().parent.parent / "playbooks"

USAGES = ("ALLOWED", "ALLOWED-WITH-REVIEW", "DISCOURAGED", "PROHIBITED")
_ID_RE = re.compile(r"CWE-[1-9][0-9]*")
_NORM_RE = re.compile(r"(?:cwe-?)?\s*([0-9]+)", re.IGNORECASE)
REGEN_CMD = "py -m c0mr4de.cwe --out docs/CWE-COVERAGE.md"


def normalize(x: int | str) -> str:
    """89, "89", "cwe-89", "CWE-89" -> "CWE-89". Anything else raises ValueError."""
    if isinstance(x, bool):
        raise ValueError(f"not a CWE id: {x!r}")
    if isinstance(x, int):
        if x <= 0:
            raise ValueError(f"not a CWE id: {x!r}")
        return f"CWE-{x}"
    if isinstance(x, str):
        m = _NORM_RE.fullmatch(x.strip())
        if m and int(m.group(1)) > 0:
            return f"CWE-{int(m.group(1))}"
    raise ValueError(f"not a CWE id: {x!r}")


def _num(cwe_id: str) -> int:
    try:
        return int(cwe_id.split("-", 1)[1])
    except (IndexError, ValueError):
        return 10**9


def _sorted_ids(ids: Iterable[str]) -> list[str]:
    return sorted(set(ids), key=lambda c: (_num(c), c))


@dataclass(frozen=True, eq=False)
class CweIndex:
    version: int
    source: dict
    reference_name: str
    reference_title: str
    reference: tuple[str, ...]                 # Top 25 IDs in rank order
    cwes: dict[str, dict]                      # id -> {"name", "usage"}
    playbooks: dict[str, tuple[str, ...]]
    claims: dict[str, tuple[str, ...]]
    specialists: dict[str, tuple[str, ...]]    # derived entries already resolved
    kinds: dict[str, dict[str, str]] = field(default_factory=dict)   # section -> entity -> kind
    derived: frozenset[str] = frozenset()      # specialist names whose CWEs are derived from claims
    problems: tuple[str, ...] = ()             # structural problems found while loading

    def rank(self, cwe_id: str) -> int | None:
        try:
            return self.reference.index(cwe_id) + 1
        except ValueError:
            return None

    def usage(self, cwe_id: str) -> str:
        return (self.cwes.get(cwe_id) or {}).get("usage", "")

    def name(self, cwe_id: str) -> str:
        return (self.cwes.get(cwe_id) or {}).get("name", "")


def _entries(raw: dict, section: str, problems: list[str]) -> tuple[dict, dict, set, dict]:
    """Parse one entity section -> (entity->ids, entity->kind, derived names, entity->raw spec)."""
    out: dict[str, tuple[str, ...]] = {}
    kinds: dict[str, str] = {}
    derived: set[str] = set()
    specs: dict[str, dict] = {}
    block = raw.get(section) or {}
    if not isinstance(block, dict):
        problems.append(f"{section}: must be a mapping")
        return out, kinds, derived, specs
    for name, spec in block.items():
        name = str(name)
        if not isinstance(spec, dict):
            problems.append(f"{section}.{name}: entry must be a mapping")
            spec = {}
        specs[name] = spec
        if spec.get("kind"):
            kinds[name] = str(spec["kind"])
        if spec.get("derived") is not None:
            derived.add(name)
            out[name] = ()
            continue
        ids = spec.get("cwes")
        if ids is None:
            problems.append(f"{section}.{name}: missing 'cwes' list")
            ids = []
        if not isinstance(ids, list):
            problems.append(f"{section}.{name}: 'cwes' must be a list")
            ids = []
        out[name] = tuple(str(i).strip() for i in ids)
    return out, kinds, derived, specs


def _build(raw: dict) -> CweIndex:
    problems: list[str] = []
    ref = raw.get("reference_list") or {}
    cwes_raw = raw.get("cwes") or {}
    cwes = {str(k).strip(): dict(v or {}) for k, v in cwes_raw.items()}
    playbooks, pk, pd, _ = _entries(raw, "playbooks", problems)
    claims, ck, cd, _ = _entries(raw, "claims", problems)
    specialists, sk, sd, sspecs = _entries(raw, "specialists", problems)
    for section, d in (("playbooks", pd), ("claims", cd)):
        for name in d:
            problems.append(f"{section}.{name}: 'derived' is only supported for specialists")
    claim_union = tuple(_sorted_ids(i for ids in claims.values() for i in ids))
    for name in sd:
        src = sspecs[name].get("derived")
        if src != "claims":
            problems.append(f"specialists.{name}: unknown derived source {src!r} (only 'claims')")
        else:
            specialists[name] = claim_union
    return CweIndex(
        version=int(raw.get("version", 0) or 0),
        source=dict(raw.get("source") or {}),
        reference_name=str(ref.get("name", "")),
        reference_title=str(ref.get("title", "")),
        reference=tuple(str(i).strip() for i in (ref.get("ids") or [])),
        cwes=cwes,
        playbooks=playbooks,
        claims=claims,
        specialists=specialists,
        kinds={"playbooks": pk, "claims": ck, "specialists": sk},
        derived=frozenset(sd),
        problems=tuple(problems),
    )


@lru_cache(maxsize=8)
def _load_cached(path: str) -> CweIndex:
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return _build(raw)


def load(path: str | Path | None = None) -> CweIndex:
    """Load (and cache) the index. Default: the shipped ``data/cwe_index.yaml``."""
    return _load_cached(str(Path(path) if path else DATA_PATH))


def from_dict(raw: dict) -> CweIndex:
    """Build an index from an in-memory dict (tests, tooling). Not cached."""
    return _build(raw)


# --- forward lookups --------------------------------------------------------

def _get(section: dict, key: str, what: str) -> tuple[str, ...]:
    if key not in section:
        raise KeyError(f"unknown {what}: {key!r}")
    return section[key]


def cwes_for_playbook(name: str, index: CweIndex | None = None) -> tuple[str, ...]:
    return _get((index or load()).playbooks, name.replace("\\", "/"), "playbook")


def cwes_for_claim(claim: str, index: CweIndex | None = None) -> tuple[str, ...]:
    return _get((index or load()).claims, claim, "claim")


def cwes_for_specialist(name: str, index: CweIndex | None = None) -> tuple[str, ...]:
    return _get((index or load()).specialists, name, "specialist")


# --- findings: lenient coercion and claim-derived CWEs ----------------------
# Used by verifier.Verdict, the hivemind blackboard, reportgen and sarifgen so
# all hops agree. Pure and never raising: a finding must never crash on its CWE.

_PREFIXED_RE = re.compile(r"\bcwe[-\s]?[0-9]+\b", re.IGNORECASE)
_BARE_RE = re.compile(r"\b[0-9]+\b")


def coerce(value) -> list[str]:
    """Leniently turn a model- or caller-supplied CWE value into a sorted,
    de-duplicated list of ``"CWE-n"``. Accepts an int, "89", "CWE-89",
    "cwe-89, CWE-79", or a list of any of those. Malformed items are dropped.
    Well-formed IDs are kept even when the index does not define them."""
    items: list = []

    def walk(v) -> None:
        if v is None or isinstance(v, bool):
            return
        if isinstance(v, (list, tuple, set, frozenset)):
            for x in v:
                walk(x)
        elif isinstance(v, int):
            items.append(v)
        elif isinstance(v, str):
            # "CWE-89, CWE-79" / "CWE 89 (SQL Injection)": only CWE-prefixed tokens
            # when the text names CWE at all; bare "89, 79" otherwise.
            pat = _PREFIXED_RE if "cwe" in v.lower() else _BARE_RE
            items.extend(m.group(0) for m in pat.finditer(v))
    walk(value)
    out = []
    for x in items:
        try:
            out.append(normalize(x))
        except ValueError:
            continue
    return _sorted_ids(out)


def for_verdict(claim: str, technique: str = "", index: CweIndex | None = None) -> list[str]:
    """CWEs a verifier verdict proves. ``claim == "auto"`` narrows to the
    technique's class when the technique is itself a claim key (a confirmed
    auto-SQLi is CWE-89, not 89+79). Unknown claim or broken index -> []."""
    try:
        claims = (index or load()).claims
        claim = str(claim or "").strip()
        tech = str(technique or "").strip().lower()
        if claim == "auto" and tech in claims and tech != "auto":
            return list(claims[tech])
        return list(claims.get(claim, ()))
    except Exception:  # noqa: BLE001 - a verdict must never crash on its CWE
        return []


def for_finding(finding: dict, index: CweIndex | None = None) -> list[str]:
    """CWEs for a report finding: its own ``cwe`` field (lenient), else the
    verifier ``claim`` it names. Never inferred from category or title."""
    if not isinstance(finding, dict):
        return []
    explicit = coerce(finding.get("cwe"))
    if explicit:
        return explicit
    claim = finding.get("claim")
    if isinstance(claim, str) and claim:
        return for_verdict(claim, str(finding.get("technique") or ""), index)
    return []


def name_of(cwe_id: str, index: CweIndex | None = None) -> str:
    """MITRE name for an ID, or "" when unknown or the index cannot load."""
    try:
        return (index or load()).name(cwe_id)
    except Exception:  # noqa: BLE001
        return ""


def url(cwe_id: str) -> str:
    """MITRE definition page: CWE-89 -> https://cwe.mitre.org/data/definitions/89.html"""
    return f"https://cwe.mitre.org/data/definitions/{_num(normalize(cwe_id))}.html"


def sarif_tag(cwe_id: str) -> str:
    """GitHub / CodeQL tag form, 3-digit padded: CWE-89 -> external/cwe/cwe-089"""
    return f"external/cwe/cwe-{_num(normalize(cwe_id)):03d}"


# --- reverse lookups (the routing primitive) --------------------------------

def _reverse(section: dict, cwe: int | str) -> tuple[str, ...]:
    cid = normalize(cwe)
    return tuple(sorted(k for k, ids in section.items() if cid in ids))


def playbooks_for(cwe: int | str, index: CweIndex | None = None) -> tuple[str, ...]:
    return _reverse((index or load()).playbooks, cwe)


def claims_for(cwe: int | str, index: CweIndex | None = None) -> tuple[str, ...]:
    return _reverse((index or load()).claims, cwe)


def specialists_for(cwe: int | str, index: CweIndex | None = None) -> tuple[str, ...]:
    return _reverse((index or load()).specialists, cwe)


# --- validation -------------------------------------------------------------

def disk_playbooks(playbooks_dir: str | Path | None = None) -> set[str]:
    root = Path(playbooks_dir) if playbooks_dir else PLAYBOOKS_DIR
    return {p.relative_to(root).as_posix() for p in root.rglob("*.md")}


def _default_claims() -> set[str]:
    from c0mr4de.verifier import CLAIMS  # lazy: verifier guards an import cycle via tools
    return set(CLAIMS)


def _default_specialists() -> set[str]:
    from c0mr4de.hivemind.agents import PHASES  # lazy: pulls in the tool registry
    return {p.name for phase in PHASES for p in phase}


def validate(index: CweIndex | None = None, *, playbooks_dir: str | Path | None = None,
             claims: Iterable[str] | None = None,
             specialists: Iterable[str] | None = None) -> list[str]:
    """Return a list of problems; empty means the index is consistent.

    Checks: every playbook on disk has an entry (and vice versa), claim keys ==
    verifier.CLAIMS, specialist keys == PHASES names, every tagged ID is
    well-formed and defined, none is PROHIBITED, reference IDs are defined,
    empty lists only on methodology/support entries, no duplicate IDs per entry.
    """
    idx = index or load()
    problems = list(idx.problems)

    # 1-3: in sync with the disk, CLAIMS and PHASES
    expected = {
        "playbooks": disk_playbooks(playbooks_dir),
        "claims": set(claims) if claims is not None else _default_claims(),
        "specialists": set(specialists) if specialists is not None else _default_specialists(),
    }
    sections = {"playbooks": idx.playbooks, "claims": idx.claims, "specialists": idx.specialists}
    for sec, want in expected.items():
        have = set(sections[sec])
        for name in sorted(want - have):
            problems.append(f"{sec}: '{name}' has no entry in the index")
        for name in sorted(have - want):
            problems.append(f"{sec}: entry '{name}' does not exist")

    # 4: defined IDs well-formed, with a valid usage
    for cid, info in sorted(idx.cwes.items()):
        if not _ID_RE.fullmatch(cid):
            problems.append(f"cwes: malformed id '{cid}' (want 'CWE-<n>')")
        if not info.get("name"):
            problems.append(f"cwes.{cid}: missing name")
        if info.get("usage") not in USAGES:
            problems.append(f"cwes.{cid}: usage {info.get('usage')!r} not one of {', '.join(USAGES)}")

    # 4, 5, 7, 8: per-entry tag checks
    allowed_empty = {"playbooks": "methodology", "claims": None, "specialists": "support"}
    for sec, entries in sections.items():
        for name, ids in sorted(entries.items()):
            if sec == "specialists" and name in idx.derived:
                continue
            if not ids:
                kind = idx.kinds.get(sec, {}).get(name)
                if allowed_empty[sec] is None or kind != allowed_empty[sec]:
                    need = f"kind: {allowed_empty[sec]}" if allowed_empty[sec] else "at least one CWE"
                    problems.append(f"{sec}.{name}: empty cwes list needs {need}")
            seen: set[str] = set()
            for cid in ids:
                if cid in seen:
                    problems.append(f"{sec}.{name}: duplicate {cid}")
                seen.add(cid)
                if not _ID_RE.fullmatch(cid):
                    problems.append(f"{sec}.{name}: malformed id '{cid}'")
                elif cid not in idx.cwes:
                    problems.append(f"{sec}.{name}: {cid} is not defined under 'cwes:'")
                elif idx.usage(cid) == "PROHIBITED":
                    problems.append(f"{sec}.{name}: {cid} is PROHIBITED for mapping by MITRE")

    # 6: reference list
    if not idx.reference:
        problems.append("reference_list: no ids")
    for cid in idx.reference:
        if cid not in idx.cwes:
            problems.append(f"reference_list: {cid} is not defined under 'cwes:'")
    if len(set(idx.reference)) != len(idx.reference):
        problems.append("reference_list: duplicate ids")
    return problems


# --- coverage ---------------------------------------------------------------

def coverage(index: CweIndex | None = None) -> dict:
    """Coverage over (reference list ∪ every tagged CWE). Deterministic."""
    idx = index or load()
    tagged = {c for sec in (idx.playbooks, idx.claims, idx.specialists) for ids in sec.values() for c in ids}
    universe = set(idx.reference) | tagged

    def order(c: str) -> tuple:
        r = idx.rank(c)
        return (r if r is not None else 10**6, _num(c), c)

    rows = []
    for c in sorted(universe, key=order):
        rows.append({
            "id": c,
            "name": idx.name(c),
            "rank": idx.rank(c),
            "usage": idx.usage(c),
            "playbooks": list(playbooks_for(c, idx)),
            "specialists": list(specialists_for(c, idx)),
            "claims": list(claims_for(c, idx)),
        })
    no_pb = [r["id"] for r in rows if not r["playbooks"]]
    no_sp = [r["id"] for r in rows if not r["specialists"]]
    neither = [r["id"] for r in rows if not r["playbooks"] and not r["specialists"]]
    return {
        "version": idx.version,
        "reference_list": idx.reference_name,
        "reference_title": idx.reference_title,
        "source_checked": str(idx.source.get("checked", "")),
        "summary": {
            "cwes": len(rows),
            "reference": len(idx.reference),
            "playbooks_tagged": sum(1 for v in idx.playbooks.values() if v),
            "playbooks_total": len(idx.playbooks),
            "no_playbook": len(no_pb),
            "no_specialist": len(no_sp),
            "neither": len(neither),
        },
        "gaps": {"no_playbook": no_pb, "no_specialist": no_sp, "neither": neither},
        "rows": rows,
    }


def _label(row: dict) -> str:
    rank = f"#{row['rank']}" if row["rank"] else "—"
    dag = "†" if row["usage"] == "DISCOURAGED" else ""
    return f"{row['id']}{dag} ({rank}) {row['name']}"


def coverage_markdown(index: CweIndex | None = None) -> str:
    cov = coverage(index)
    by_id = {r["id"]: r for r in cov["rows"]}
    s = cov["summary"]
    out = [
        "# CWE coverage",
        "",
        f"Generated by `{REGEN_CMD}` from `c0mr4de/data/cwe_index.yaml` "
        f"(index v{cov['version']}). Do not edit by hand.",
        "",
        f"- Reference list: **{cov['reference_title'] or cov['reference_list']}** (`{cov['reference_list']}`)",
        f"- CWE names and usage checked on MITRE: {cov['source_checked']}",
        "- Universe: the reference list plus every CWE tagged anywhere in the index.",
        "- † = MITRE mapping usage DISCOURAGED (allowed here, but a more specific CWE is preferred).",
        "",
        f"**{s['cwes']} CWEs** checked. Playbooks tagged: {s['playbooks_tagged']}/{s['playbooks_total']} "
        f"(the rest are methodology). Gaps: **{s['neither']} with neither**, "
        f"{s['no_playbook']} with no playbook, {s['no_specialist']} with no specialist.",
        "",
        "## Gaps",
        "",
    ]
    for key, title in (("neither", "Neither a playbook nor a specialist"),
                       ("no_specialist", "No specialist"),
                       ("no_playbook", "No playbook")):
        ids = cov["gaps"][key]
        out.append(f"### {title} ({len(ids)})")
        out.append("")
        if not ids:
            out.append("_none_")
        for c in ids:
            r = by_id[c]
            extra = ""
            if key == "no_specialist" and r["playbooks"]:
                extra = f" — playbooks: {', '.join(r['playbooks'])}"
            elif key == "no_playbook" and r["specialists"]:
                extra = f" — specialists: {', '.join(r['specialists'])}"
            out.append(f"- {_label(r)}{extra}")
        out.append("")
    out += [
        "## Full matrix",
        "",
        "| CWE | Name | Top 25 | Playbooks | Specialists | Claims | Usage |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in cov["rows"]:
        cells = [
            r["id"] + ("†" if r["usage"] == "DISCOURAGED" else ""),
            r["name"].replace("|", "\\|"),
            f"#{r['rank']}" if r["rank"] else "—",
            ", ".join(r["playbooks"]) or "—",
            ", ".join(r["specialists"]) or "—",
            ", ".join(r["claims"]) or "—",
            r["usage"],
        ]
        out.append("| " + " | ".join(cells) + " |")
    out += [
        "",
        "---",
        "",
        "CWE names and usage: Copyright (c) 2006-2026, The MITRE Corporation. CWE is a trademark of "
        "The MITRE Corporation. Used under the [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html).",
        "",
    ]
    return "\n".join(out)


# --- CLI --------------------------------------------------------------------

def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="Print the coverage as JSON instead of markdown")
    p.add_argument("--out", type=Path, default=None, help="Write the report to this file instead of stdout")


def run(args: argparse.Namespace) -> int:
    text = json.dumps(coverage(), indent=2) + "\n" if args.json else coverage_markdown()
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.out}")
    else:
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
        sys.stdout.write(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="c0mr4de.cwe", description="CWE coverage report for c0mr4de")
    add_arguments(p)
    return run(p.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
