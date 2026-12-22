"""CWE spine: the index tags every playbook, verifier claim and specialist; coverage report is right."""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from c0mr4de import cwe

ROOT = Path(__file__).resolve().parent.parent


def _raw():
    return yaml.safe_load(cwe.DATA_PATH.read_text(encoding="utf-8"))


# --- normalize --------------------------------------------------------------

@pytest.mark.parametrize("x", [89, "89", "cwe-89", "CWE-89", " CWE-89 ", "cwe89"])
def test_normalize_accepts(x):
    assert cwe.normalize(x) == "CWE-89"


@pytest.mark.parametrize("x", ["", "CWE-", "CVE-2021-1", "sqli", "CWE-0", 0, -5, None, 3.5, True, "CWE-8a"])
def test_normalize_rejects(x):
    with pytest.raises(ValueError):
        cwe.normalize(x)


# --- the shipped index ------------------------------------------------------

def test_shipped_index_validates():
    assert cwe.validate() == []


def test_every_playbook_on_disk_is_tagged():
    idx = cwe.load()
    missing = sorted(cwe.disk_playbooks() - set(idx.playbooks))
    assert not missing, f"add these to c0mr4de/data/cwe_index.yaml playbooks: {missing}"
    assert len(idx.playbooks) == 33


def test_claim_keys_match_verifier():
    from c0mr4de.verifier import CLAIMS
    assert set(cwe.load().claims) == set(CLAIMS)


def test_specialist_keys_match_phases():
    from c0mr4de.hivemind.agents import PHASES
    assert set(cwe.load().specialists) == {p.name for ph in PHASES for p in ph}


def test_no_prohibited_ids_tagged():
    idx = cwe.load()
    for sec in (idx.playbooks, idx.claims, idx.specialists):
        for name, ids in sec.items():
            for c in ids:
                assert idx.usage(c) != "PROHIBITED", (name, c)


def test_spot_checks():
    assert "sqli.md" in cwe.playbooks_for("CWE-89")
    assert {"auth", "validator"} <= set(cwe.specialists_for("CWE-347"))
    assert cwe.cwes_for_claim("jwt") == ("CWE-347",)
    assert cwe.claims_for(89) == ("auto", "sqli")
    assert cwe.cwes_for_playbook("ctf\\pwn.md") == cwe.cwes_for_playbook("ctf/pwn.md")
    assert cwe.cwes_for_specialist("reporter") == ()
    with pytest.raises(KeyError):
        cwe.cwes_for_claim("nope")


def test_playbook_prose_cites_only_tagged_mappable_ids():
    # "CWE-613/285" style citations expand to each number
    import re
    idx = cwe.load()
    bad = []
    for rel in sorted(cwe.disk_playbooks()):
        text = (cwe.PLAYBOOKS_DIR / rel).read_text(encoding="utf-8")
        for m in re.finditer(r"CWE-\d+(?:/\d+)*", text):
            for num in m.group(0)[4:].split("/"):
                c = f"CWE-{num}"
                if c not in idx.cwes:
                    bad.append((rel, c, "not defined"))
                elif idx.usage(c) in ("PROHIBITED", "DISCOURAGED"):
                    bad.append((rel, c, idx.usage(c)))
                elif c not in idx.playbooks[rel]:
                    bad.append((rel, c, "not in the playbook's tags"))
    assert not bad, bad


def test_review_replacements_tagged():
    audit = set(cwe.cwes_for_playbook("source-code-audit-checklist.md"))
    assert {"CWE-1464", "CWE-863", "CWE-1284"} <= audit
    assert "CWE-1464" in cwe.cwes_for_specialist("auth")
    assert "CWE-1284" in cwe.cwes_for_specialist("business-logic")
    idx = cwe.load()
    assert idx.usage("CWE-613") == idx.usage("CWE-840") == "PROHIBITED"
    assert idx.usage("CWE-1464") == idx.usage("CWE-1284") == "ALLOWED"


def test_cwe22_has_specialist_and_claim():
    assert cwe.cwes_for_claim("path_traversal") == ("CWE-22",)
    assert cwe.cwes_for_specialist("path-traversal") == ("CWE-22",)
    assert {"path-traversal", "validator"} <= set(cwe.specialists_for("CWE-22"))
    assert cwe.claims_for(22) == ("path_traversal",)


def test_validator_is_union_of_claims():
    idx = cwe.load()
    union = {c for ids in idx.claims.values() for c in ids}
    assert set(cwe.cwes_for_specialist("validator")) == union
    assert "validator" in idx.derived


def test_reference_list_is_top25():
    idx = cwe.load()
    assert idx.reference_name == "top25_2025"
    assert len(idx.reference) == 25 and len(set(idx.reference)) == 25
    assert idx.rank("CWE-79") == 1 and idx.rank("CWE-352") == 3 and idx.rank("CWE-22") == 6


# --- validate() catches each kind of breakage --------------------------------

def _problems(mutate):
    raw = copy.deepcopy(_raw())
    mutate(raw)
    return cwe.validate(cwe.from_dict(raw))


def test_validate_catches_missing_playbook():
    p = _problems(lambda r: r["playbooks"].pop("sqli.md"))
    assert any("sqli.md" in x and "no entry" in x for x in p)


def test_validate_catches_stale_playbook():
    p = _problems(lambda r: r["playbooks"].__setitem__("gone.md", {"cwes": ["CWE-89"]}))
    assert any("gone.md" in x and "does not exist" in x for x in p)


def test_validate_catches_unknown_id():
    p = _problems(lambda r: r["playbooks"]["sqli.md"]["cwes"].append("CWE-99999"))
    assert any("CWE-99999" in x and "not defined" in x for x in p)


def test_validate_catches_prohibited_id():
    p = _problems(lambda r: r["specialists"]["auth"]["cwes"].append("CWE-613"))
    assert any("CWE-613" in x and "PROHIBITED" in x for x in p)


def test_validate_catches_extra_and_missing_claim():
    def m(r):
        r["claims"]["telepathy"] = {"cwes": ["CWE-352"]}
        r["claims"].pop("jwt")
    p = _problems(m)
    assert any("telepathy" in x and "does not exist" in x for x in p)
    assert any("'jwt'" in x and "no entry" in x for x in p)


def test_validate_catches_untyped_empty_and_duplicates_and_malformed():
    def m(r):
        r["playbooks"]["xss.md"] = {"cwes": []}
        r["playbooks"]["sqli.md"]["cwes"] = ["CWE-89", "CWE-89"]
        r["playbooks"]["ssrf.md"]["cwes"] = ["918"]
    p = _problems(m)
    assert any("xss.md" in x and "kind: methodology" in x for x in p)
    assert any("sqli.md" in x and "duplicate" in x for x in p)
    assert any("ssrf.md" in x and "malformed" in x for x in p)


def test_validate_with_injected_sets(tmp_path):
    (tmp_path / "a.md").write_text("x", encoding="utf-8")
    idx = cwe.from_dict({
        "reference_list": {"ids": ["CWE-1"]},
        "cwes": {"CWE-1": {"name": "one", "usage": "ALLOWED"}},
        "playbooks": {"a.md": {"cwes": ["CWE-1"]}},
        "claims": {"c": {"cwes": ["CWE-1"]}},
        "specialists": {"s": {"cwes": ["CWE-1"]}, "v": {"derived": "claims"}},
    })
    assert cwe.validate(idx, playbooks_dir=tmp_path, claims=["c"], specialists=["s", "v"]) == []


# --- coverage ----------------------------------------------------------------

def _tiny():
    return cwe.from_dict({
        "version": 1,
        "reference_list": {"name": "t", "ids": ["CWE-1", "CWE-2", "CWE-3"]},
        "cwes": {f"CWE-{i}": {"name": f"w{i}", "usage": "ALLOWED"} for i in range(1, 6)},
        "playbooks": {"p.md": {"cwes": ["CWE-1", "CWE-4"]}},
        "claims": {"c": {"cwes": ["CWE-5"]}},
        "specialists": {"s": {"cwes": ["CWE-2"]}, "v": {"derived": "claims"}},
    })


def test_coverage_gaps_on_synthetic_index():
    cov = cwe.coverage(_tiny())
    # universe = reference {1,2,3} | tagged {1,2,4,5}; reference first in rank order
    assert [r["id"] for r in cov["rows"]] == ["CWE-1", "CWE-2", "CWE-3", "CWE-4", "CWE-5"]
    assert cov["gaps"]["neither"] == ["CWE-3"]
    assert cov["gaps"]["no_playbook"] == ["CWE-2", "CWE-3", "CWE-5"]
    assert cov["gaps"]["no_specialist"] == ["CWE-1", "CWE-3", "CWE-4"]
    row5 = cov["rows"][-1]
    assert row5["specialists"] == ["v"] and row5["claims"] == ["c"] and row5["rank"] is None


def test_real_report_headline():
    gaps = cwe.coverage()["gaps"]
    assert all("CWE-352" not in g for g in gaps.values())   # CSRF (#3): playbook + specialist + claim
    assert "CWE-125" in gaps["neither"]               # out-of-bounds read: still a real gap
    assert "CWE-22" not in gaps["no_specialist"]      # path traversal: owned by path-traversal since task 2
    assert "CWE-22" not in gaps["no_playbook"]
    md = cwe.coverage_markdown()
    assert "CWE-125 (#8)" in md and "termsofuse" in md


def test_coverage_is_deterministic():
    assert cwe.coverage_markdown() == cwe.coverage_markdown(cwe.from_dict(_raw()))


def test_snapshot_matches_generated_report():
    snap = ROOT / "docs" / "CWE-COVERAGE.md"
    assert snap.read_text(encoding="utf-8") == cwe.coverage_markdown(), \
        f"docs/CWE-COVERAGE.md is stale; regenerate with: {cwe.REGEN_CMD}"


# --- CLI (offline) -----------------------------------------------------------

def test_module_cli_json_and_out(tmp_path, capsys):
    assert cwe.main(["--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert "CWE-352" not in data["gaps"]["neither"] and "CWE-125" in data["gaps"]["neither"]
    out = tmp_path / "r.md"
    assert cwe.main(["--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == cwe.coverage_markdown()


def test_cli_subcommand_runs():
    r = subprocess.run([sys.executable, "-m", "c0mr4de.cli", "cwe-coverage", "--json"],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["reference_list"] == "top25_2025"
