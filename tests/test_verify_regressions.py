"""Regressions from the 2026-12-17 live hivemind run (agents found the bug, verifier said no)."""
from c0mr4de import verifier
from c0mr4de.tools import verify as vt


def _capture(monkeypatch):
    seen = {}

    def fake(claim, request, *a, **k):
        seen["req"] = request
        return verifier.Verdict("INCONCLUSIVE", claim)
    monkeypatch.setattr(vt, "verify", fake, raising=False)
    monkeypatch.setattr(verifier, "verify", fake)
    return seen


def test_raw_request_to_local_host_defaults_to_http(monkeypatch):
    seen = _capture(monkeypatch)
    vt.verify_finding(claim="jwt", request="GET /premium HTTP/1.1\nHost: 127.0.0.1:8899\n\n", field="account_status", value="x")
    assert seen["req"]["url"].startswith("http://127.0.0.1:8899/")


def test_scheme_follows_url_and_public_hosts_stay_https(monkeypatch):
    seen = _capture(monkeypatch)
    vt.verify_finding(claim="jwt", request="GET /a HTTP/1.1\nHost: shop.example.com\n\n")
    assert seen["req"]["url"].startswith("https://")
    vt.verify_finding(claim="jwt", request="GET /a HTTP/1.1\nHost: shop.example.com\n\n", url="http://shop.example.com/a")
    assert seen["req"]["url"].startswith("http://")


def test_unsigned_alg_none_token_is_found():
    tok = "eyJhbGciOiJub25lIn0.eyJhY3MiOiJQYWlkIn0."
    req = {"method": "GET", "url": "http://h/", "body": "", "headers": {"Authorization": "Bearer " + tok}}
    assert verifier._find_jwt(req) == tok


def test_privileged_value_sweep_lists_common_values():
    assert {"Active", "admin", "premium"} <= set(verifier._JWT_PRIV_VALUES)


def test_hosted_models_inherit_the_preset_key(monkeypatch):
    from c0mr4de import modelscan
    calls = []
    monkeypatch.setattr(modelscan, "_scan_openai", lambda ep, key="local": calls.append((ep, key)) or [])
    monkeypatch.setattr(modelscan, "_scan_ollama", lambda h: [])
    modelscan.discover_models({"models": {"nim": {"type": "openai_compatible", "model": "x",
                                                  "base_url": "https://integrate.api.nvidia.com/v1",
                                                  "api_key": "nvapi-test"}}})
    assert ("https://integrate.api.nvidia.com/v1", "nvapi-test") in calls
