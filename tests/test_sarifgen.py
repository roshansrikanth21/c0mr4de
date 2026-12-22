"""sarifgen.generate_sarif() - the SARIF 2.1.0 sibling to reportgen's markdown
report. Pure transform, no I/O, so these are plain unit tests."""
import json

from c0mr4de.sarifgen import generate_sarif


def _sarif(findings):
    return json.loads(generate_sarif("example.com", findings))


def test_top_level_shape():
    doc = _sarif([{"title": "t", "severity": "low", "category": "misc", "description": "d"}])
    assert doc["version"] == "2.1.0"
    assert doc["$schema"]
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "c0mr4de"
    assert len(run["results"]) == 1


def test_unverified_critical_is_capped_to_warning_not_error():
    # Same policy reportgen.py already enforces in the markdown report: an
    # unverified finding can't claim an urgent severity. SARIF must agree with
    # the markdown report, not invent a second, divergent severity policy.
    doc = _sarif([{"title": "t", "severity": "critical", "category": "sqli", "description": "d"}])
    result = doc["runs"][0]["results"][0]
    assert result["level"] == "warning"   # capped (critical -> medium -> warning), not "error"
    assert result["kind"] == "review"     # unverified


def test_verified_high_is_error_and_fail():
    doc = _sarif([{"title": "t", "severity": "high", "category": "xss",
                  "description": "d", "verified": True}])
    result = doc["runs"][0]["results"][0]
    assert result["level"] == "error"
    assert result["kind"] == "fail"


def test_rule_ids_are_deduplicated_across_findings():
    doc = _sarif([
        {"title": "a", "severity": "low", "category": "IDOR", "description": "d1"},
        {"title": "b", "severity": "low", "category": "IDOR", "description": "d2"},
        {"title": "c", "severity": "low", "category": "Open Redirect", "description": "d3"},
    ])
    run = doc["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert sorted(rule_ids) == ["idor", "open_redirect"]
    assert [res["ruleId"] for res in run["results"]] == ["idor", "idor", "open_redirect"]


def test_missing_category_falls_back_to_finding_rule_id():
    doc = _sarif([{"title": "t", "severity": "info", "description": "d"}])
    assert doc["runs"][0]["results"][0]["ruleId"] == "finding"


def test_location_prefers_affected_component_over_target():
    doc = _sarif([{"title": "t", "severity": "low", "category": "x", "description": "d",
                  "affected_component": "https://example.com/cart?price=1"}])
    uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "https://example.com/cart?price=1"


def test_extra_fields_land_in_properties_and_nothing_is_lost():
    doc = _sarif([{"title": "t", "severity": "low", "category": "x", "description": "d",
                  "remediation": "patch it", "proof_of_concept": "curl ...",
                  "references": "https://cwe.mitre.org/x"}])
    props = doc["runs"][0]["results"][0]["properties"]
    assert props["remediation"] == "patch it"
    assert props["proof_of_concept"] == "curl ..."
    assert props["references"] == "https://cwe.mitre.org/x"


# --- CWE: taxonomy, rule properties/tags/relationships, result taxa ---------

from pathlib import Path

_SCHEMA_FILE = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"


def _run(findings):
    return _sarif(findings)["runs"][0]


def test_no_cwe_means_no_cwe_keys():
    run = _run([{"title": "t", "severity": "low", "category": "misc", "description": "d"}])
    assert "taxonomies" not in run
    assert "supportedTaxonomies" not in run["tool"]["driver"]
    rule = run["tool"]["driver"]["rules"][0]
    assert "properties" not in rule and "relationships" not in rule
    assert "taxa" not in run["results"][0]


def test_cwe_taxonomy_lists_only_used_cwes_with_bare_ids():
    run = _run([{"title": "a", "severity": "high", "category": "sqli", "cwe": "CWE-89"},
                {"title": "b", "severity": "low", "category": "race", "claim": "race_condition"}])
    tax = run["taxonomies"][0]
    assert tax["name"] == "CWE" and tax["organization"] == "MITRE"
    assert [t["id"] for t in tax["taxa"]] == ["89", "362", "367"]
    assert tax["taxa"][0]["helpUri"] == "https://cwe.mitre.org/data/definitions/89.html"
    assert "SQL Command" in tax["taxa"][0]["name"]
    assert run["tool"]["driver"]["supportedTaxonomies"] == [{"name": "CWE", "index": 0}]


def test_unknown_cwe_taxon_has_no_name_but_is_kept():
    run = _run([{"title": "a", "severity": "low", "category": "x", "cwe": 99999}])
    taxon = run["taxonomies"][0]["taxa"][0]
    assert taxon["id"] == "99999" and "name" not in taxon


def test_rule_properties_tags_and_relationships():
    run = _run([{"title": "a", "severity": "high", "category": "Race", "cwe": ["CWE-367", "CWE-362"]}])
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["cwe"] == ["CWE-362", "CWE-367"]
    assert rule["properties"]["tags"] == ["security", "external/cwe/cwe-362", "external/cwe/cwe-367"]
    rels = rule["relationships"]
    assert [r["target"]["id"] for r in rels] == ["362", "367"]
    assert all(r["kinds"] == ["relevant"] for r in rels)
    assert all(r["target"]["toolComponent"] == {"name": "CWE", "index": 0} for r in rels)


def test_rule_cwe_is_union_and_result_taxa_are_per_finding():
    run = _run([{"title": "a", "severity": "low", "category": "Injection", "cwe": "CWE-89"},
                {"title": "b", "severity": "low", "category": "Injection", "cwe": "CWE-79"}])
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["cwe"] == ["CWE-79", "CWE-89"]
    taxa = run["taxonomies"][0]["taxa"]
    for result, want in zip(run["results"], ["89", "79"]):
        assert [t["id"] for t in result["taxa"]] == [want]
        ref = result["taxa"][0]
        assert taxa[ref["index"]]["id"] == want          # index resolves into the taxonomy


def test_tags_capped_at_ten():
    many = [f"CWE-{n}" for n in range(1, 20)]
    rule = _run([{"title": "a", "severity": "low", "category": "x", "cwe": many}])["tool"]["driver"]["rules"][0]
    assert len(rule["properties"]["tags"]) == 10
    assert rule["properties"]["tags"][0] == "security"
    assert len(rule["properties"]["cwe"]) == 19               # the full list stays in properties.cwe


def test_cwe_never_inferred_from_category():
    run = _run([{"title": "SQL injection", "severity": "high", "category": "SQL Injection (CWE-89)"}])
    assert "taxonomies" not in run


def test_sarif_validates_against_official_schema():
    jsonschema = __import__("pytest").importorskip("jsonschema")
    assert _SCHEMA_FILE.exists(), "vendored SARIF 2.1.0 schema missing"
    schema = json.loads(_SCHEMA_FILE.read_text(encoding="utf-8"))
    for findings in (
        [{"title": "t", "severity": "low", "category": "misc", "description": "d"}],
        [{"title": "a", "severity": "high", "category": "sqli", "cwe": "CWE-89", "verified": True,
          "affected_component": "https://x.test/item?id=1", "references": ["r1"]},
         {"title": "b", "severity": "low", "category": "race", "claim": "race_condition"},
         {"title": "c", "severity": "low", "category": "x", "cwe": 99999}],
        [],
    ):
        jsonschema.validate(_sarif(findings), schema)
