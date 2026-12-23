"""SARIF 2.1.0 export - the machine-readable sibling to reportgen.py's markdown
report. Separated out the same way (transform logic kept out of the Tool wrapper
so it's unit-testable on its own).

Both Shannon and Strix converge independently on SARIF as their structured output
format, which is what lets a finding show up natively in GitHub's Security tab or
any SARIF-consuming CI pipeline. Reuses reportgen's severity-cap policy rather
than re-deriving it, so an unverified finding is capped the same way in both the
markdown report and the SARIF file.
"""
from __future__ import annotations

import json
import re

from c0mr4de import cwe as _cwe
from c0mr4de.reportgen import _effective_severity, sanitize_text

_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

_LEVEL_BY_SEVERITY = {
    "critical": "error", "high": "error",
    "medium": "warning",
    "low": "note", "info": "note",
}

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _rule_id(category: str) -> str:
    slug = _SLUG_RE.sub("_", (category or "").strip().lower()).strip("_")
    return slug or "finding"


def _location(finding: dict, target: str) -> dict:
    uri = finding.get("affected_component") or target or ""
    return {"physicalLocation": {"artifactLocation": {"uri": sanitize_text(uri)}}}


def _properties(finding: dict) -> dict:
    props = {}
    for key in ("proof_of_concept", "remediation", "impact", "references",
                "cvss_score", "cvss_vector", "likelihood", "steps_to_reproduce", "verified_by"):
        val = finding.get(key)
        if val not in (None, "", []):
            props[key] = sanitize_text(val) if isinstance(val, str) else val
    return props


def _result(finding: dict, target: str) -> dict:
    effective = _effective_severity(finding)
    category = str(finding.get("category") or "")
    rule_id = _rule_id(category)
    verified = finding.get("verified") is True
    result = {
        "ruleId": rule_id,
        "level": _LEVEL_BY_SEVERITY.get(effective, "warning"),
        "kind": "fail" if verified else "review",
        "message": {"text": sanitize_text(finding.get("description") or finding.get("title") or "")},
        "locations": [_location(finding, target)],
    }
    props = _properties(finding)
    if props:
        result["properties"] = props
    return result


_MAX_TAGS = 10   # GitHub code scanning only reads the first 10 tags of a rule


def _taxon_id(cwe_id: str) -> str:
    """SARIF CWE taxa use the bare number ("89"), as in the spec's own example."""
    return cwe_id.split("-", 1)[1]


def _cwe_ref(cwe_id: str, index: dict[str, int]) -> dict:
    """A reportingDescriptorReference into runs[0].taxonomies[0] (the CWE taxonomy)."""
    return {"id": _taxon_id(cwe_id), "index": index[cwe_id],
            "toolComponent": {"name": "CWE", "index": 0}}


def _taxonomy(used: list[str]) -> dict:
    taxa = []
    for cid in used:
        taxon = {"id": _taxon_id(cid)}
        name = _cwe.name_of(cid)
        if name:
            taxon["name"] = name
            taxon["shortDescription"] = {"text": name}
        taxon["helpUri"] = _cwe.url(cid)
        taxa.append(taxon)
    return {
        "name": "CWE",
        "organization": "MITRE",
        "shortDescription": {"text": "The MITRE Common Weakness Enumeration"},
        "informationUri": "https://cwe.mitre.org/",
        "isComprehensive": False,
        "taxa": taxa,
    }


def generate_sarif(target: str, findings: list[dict]) -> str:
    """Build a SARIF 2.1.0 log for `findings` (the same list write_report's
    findings_json parses to) and return it as a JSON string.

    CWE (from each finding's ``cwe`` field or verifier ``claim``, via
    c0mr4de.cwe.for_finding) is emitted the standard way - a CWE taxonomy in
    ``runs[0].taxonomies``, rule ``relationships`` and per-result ``taxa`` - and
    the GitHub way - rule ``properties.tags`` like ``external/cwe/cwe-089``.
    With no CWE on any finding, none of these keys appear."""
    rules: dict[str, dict] = {}
    rule_cwes: dict[str, list[str]] = {}
    results = []
    result_cwes: list[list[str]] = []
    for f in findings:
        category = str(f.get("category") or "")
        rule_id = _rule_id(category)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": sanitize_text(category) or "Uncategorized finding"},
            }
            rule_cwes[rule_id] = []
        ids = _cwe.for_finding(f)
        rule_cwes[rule_id] = _cwe.coerce(rule_cwes[rule_id] + ids)   # rule = union of its findings
        results.append(_result(f, target))
        result_cwes.append(ids)

    used = _cwe.coerce([c for ids in result_cwes for c in ids])
    index = {cid: i for i, cid in enumerate(used)}
    for rule_id, ids in rule_cwes.items():
        if not ids:
            continue
        rule = rules[rule_id]
        rule["properties"] = {
            "cwe": ids,
            "tags": (["security"] + [_cwe.sarif_tag(c) for c in ids])[:_MAX_TAGS],
        }
        rule["relationships"] = [{"target": _cwe_ref(c, index), "kinds": ["relevant"]} for c in ids]
    for result, ids in zip(results, result_cwes):
        if ids:
            result["taxa"] = [_cwe_ref(c, index) for c in ids]

    driver = {"name": "c0mr4de", "rules": list(rules.values())}
    run = {"tool": {"driver": driver}, "results": results}
    if used:
        driver["supportedTaxonomies"] = [{"name": "CWE", "index": 0}]
        run["taxonomies"] = [_taxonomy(used)]

    sarif = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(sarif, indent=2)
