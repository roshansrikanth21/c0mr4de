from c0mr4de.agent.toolselect import select_names, select_schemas
from c0mr4de.hivemind import agents as A


def test_verify_finding_always_offered_on_full_registry():
    from c0mr4de.tools import build_default_registry
    r = build_default_registry()
    assert "verify_finding" in select_names("look around", "", set(), set(r.names()))


def test_scoped_specialist_registry_is_not_trimmed():
    v = [p for ph in A.PHASES for p in ph if p.name == "validator"][0]
    r = v.registry()
    names = {s["name"] for s in select_schemas(r, "re-verify the leads", "")}
    assert names == set(r.names()) and "verify_finding" in names
