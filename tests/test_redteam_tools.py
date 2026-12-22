"""RedTeam-Tools tests - the structured catalog (memory/redteam_tools.py) and the
instant lookup tool (tools/redteam_tools.py) it feeds. No network: it's a static
seeded dataset, so the ingest tests build+roundtrip the real catalog, and the
tool tests point C0MR4DE_WORKSPACE-independent code at a fixture index."""
import json

import c0mr4de.memory.redteam_tools as M
import c0mr4de.tools.redteam_tools as T


# ---- memory/redteam_tools.py (the seeded catalog) ----

def test_build_index_covers_every_category():
    index = M.build_index()
    assert index["total_items"] > 0
    assert set(index["categories"]) == set(M.available_categories())
    assert sum(index["categories"].values()) == index["total_items"]


def test_write_index_roundtrips(tmp_path):
    index = M.build_index()
    path = M.write_index(index, tmp_path)
    assert path.name == "index.json"
    reloaded = json.loads(path.read_text(encoding="utf-8"))
    assert reloaded["total_items"] == index["total_items"]


def test_summary_doc_lists_categories_and_tools():
    index = M.build_index()
    doc = M.build_summary_doc(index)
    assert "Credential Access" in doc and "Mimikatz" in doc


# ---- tools/redteam_tools.py (the instant lookup) ----

def _fixture_index():
    return {
        "source": "test", "total_items": 2,
        "categories": {"Discovery": 1, "Credential Access": 1},
        "items": [
            {"category": "Discovery", "name": "kerbrute", "note": "Kerberos user enum/spray", "link": "https://x/1"},
            {"category": "Credential Access", "name": "Mimikatz", "note": "LSASS credential extraction", "link": ""},
        ],
    }


def _seed(monkeypatch, tmp_path, index):
    p = tmp_path / "index.json"
    p.write_text(json.dumps(index), encoding="utf-8")
    monkeypatch.setattr(T, "_INDEX", p)
    T._cache = None


def test_missing_index_degrades_with_build_instructions(monkeypatch, tmp_path):
    monkeypatch.setattr(T, "_INDEX", tmp_path / "does_not_exist.json")
    T._cache = None
    out = T.redteam_tool("kerberos")
    assert "redteam_tools --build" in out
    out2 = T.redteam_categories()
    assert "redteam_tools --build" in out2


def test_redteam_tool_matches_category_name_and_note(monkeypatch, tmp_path):
    _seed(monkeypatch, tmp_path, _fixture_index())
    out = T.redteam_tool("kerberos")
    assert "kerbrute" in out and "Discovery" in out
    out2 = T.redteam_tool("credential access")
    assert "Mimikatz" in out2
    out3 = T.redteam_tool("lsass")
    assert "Mimikatz" in out3


def test_redteam_tool_no_match_lists_categories(monkeypatch, tmp_path):
    _seed(monkeypatch, tmp_path, _fixture_index())
    out = T.redteam_tool("totally-made-up")
    assert "No match" in out and "Discovery" in out


def test_redteam_tool_empty_query_lists_categories(monkeypatch, tmp_path):
    _seed(monkeypatch, tmp_path, _fixture_index())
    out = T.redteam_tool("")
    assert "Discovery" in out and "Credential Access" in out


def test_redteam_categories_shows_counts(monkeypatch, tmp_path):
    _seed(monkeypatch, tmp_path, _fixture_index())
    out = T.redteam_categories()
    assert "Discovery: 1 tools" in out


def test_registered():
    from c0mr4de.tools import build_default_registry
    reg = build_default_registry()
    assert reg.get("redteam_tool") and reg.get("redteam_categories")
