"""Brute-force tool tests. No network: the run core (_brute) is client-injected,
so a tiny fake httpx-style client drives it deterministically - same pattern as
the fuzz baseline test in test_tools.py. A fake SecLists tree (via
C0MR4DE_SECLISTS_DIR) covers the curated-list path; its absence covers the
built-in fallback. Asserts: FUZZ guard, category aliases, custom-wordlist
(instead + alongside), SecLists vs built-in sourcing, baseline-noise filtering,
and the timing/side-channel delta detection (the real reason this tool exists)."""
import c0mr4de.tools.brute as B


class _Resp:
    def __init__(self, status, body):
        self.status_code, self.content = status, body


def _fake_seclists(tmp_path):
    base = tmp_path / "SecLists"
    sqli = base / "Fuzzing" / "SQLi"
    sqli.mkdir(parents=True)
    (sqli / "Generic-SQLi.txt").write_text(
        "# a comment\n'\n' OR 1=1-- -\n' OR 1=1-- -\nadmin'-- -\n", encoding="utf-8")
    lfi = base / "Fuzzing" / "LFI"
    lfi.mkdir(parents=True)
    (lfi / "LFI-Jhaddix.txt").write_text("/etc/passwd\n../../etc/passwd\n", encoding="utf-8")
    return base


# ---- wordlist sourcing ----

def test_seclists_read_and_deduped(tmp_path, monkeypatch):
    monkeypatch.setenv("C0MR4DE_SECLISTS_DIR", str(_fake_seclists(tmp_path)))
    words, source = B._load_words("sqli", "", False, 80)
    assert source == "SecLists"
    assert "' OR 1=1-- -" in words and words.count("' OR 1=1-- -") == 1   # deduped
    assert "# a comment" not in words                                      # comments dropped


def test_builtin_fallback_when_clone_absent(tmp_path, monkeypatch):
    monkeypatch.setenv("C0MR4DE_SECLISTS_DIR", str(tmp_path / "nope"))
    words, source = B._load_words("traversal", "", False, 80)
    assert source == "built-in"
    assert any("etc/passwd" in w for w in words)


def test_custom_wordlist_instead_of_builtin(tmp_path, monkeypatch):
    monkeypatch.setenv("C0MR4DE_SECLISTS_DIR", str(tmp_path / "nope"))
    words, source = B._load_words("sqli", "PAYLOAD_A\nPAYLOAD_B\nPAYLOAD_A\n", False, 80)
    assert words == ["PAYLOAD_A", "PAYLOAD_B"]       # custom only, deduped
    assert source.startswith("custom")


def test_custom_wordlist_merged_with_curated(tmp_path, monkeypatch):
    monkeypatch.setenv("C0MR4DE_SECLISTS_DIR", str(_fake_seclists(tmp_path)))
    words, source = B._load_words("sqli", "PAYLOAD_A\n", True, 80)
    assert "PAYLOAD_A" in words and "' OR 1=1-- -" in words
    assert source == "custom + SecLists"


# ---- run core: baseline-noise filtering (reused from fuzz) ----

def test_blanket_waf_filtered_but_real_hit_survives():
    # server 403s everything with a fixed body EXCEPT one genuine path -> only it shows.
    def make_url(w):
        return f"http://t/view?file={w}"

    class _Client:
        def get(self, url):
            return _Resp(200, b"ROOT:/etc/passwd contents") if "winner" in url else _Resp(403, b"x" * 24)

    res = B._brute(_Client(), make_url, ["winner", "../etc/passwd", "../../etc/passwd"], timing=False)
    hits = [r["word"] for r in res["rows"]]
    assert res["blanket"] == 403
    assert hits == ["winner"]                         # the differing 200 is the only non-noise row


# ---- the point of the tool: timing / side-channel delta ----

def test_timing_flags_slow_entry_only():
    # baseline (random tokens) is fast; one payload is ~6x slower -> flagged slow,
    # the rest (identical status+length, normal time) are not.
    slow_word = "' OR SLEEP(5)-- -"

    class _Client:
        def get(self, url):
            import time as _t
            if "c0mr4de-" in url:            # calibration token -> fast
                return _Resp(200, b"same body")
            if slow_word.replace(" ", "") in url.replace("%20", "").replace(" ", "") or "SLEEP" in url:
                _t.sleep(0.6)                # the true branch runs measurably slower
                return _Resp(200, b"same body")
            return _Resp(200, b"same body")

    res = B._brute(_Client(), lambda w: f"http://t/login?u={w}",
                   [slow_word, "' OR 1=1-- -", "benign"], timing=True)
    slow = [r["word"] for r in res["rows"] if r["slow"]]
    assert slow == [slow_word]
    assert res["base_median"] is not None and res["base_median"] < 0.3


def test_timing_hit_helper_thresholds():
    # >=2x median fires (with the absolute-delta floor satisfied); jitter does not.
    assert B._timing_hit(2.0, [0.1, 0.1, 0.12, 0.1, 0.11]) is True
    assert B._timing_hit(0.13, [0.1, 0.1, 0.12, 0.1, 0.11]) is False   # <0.5s delta floor
    assert B._timing_hit(5.0, []) is False                              # no baseline -> never


# ---- public entry point guards ----

def test_requires_fuzz_token():
    out = B.brute_force("http://t/view?file=x", category="lfi")
    assert "FUZZ" in out and out.startswith("ERROR")


def test_unknown_category():
    out = B.brute_force("http://t/view?file=FUZZ", category="bogus")
    assert "unknown category" in out and "traversal" in out


def test_alias_resolves():
    assert B._ALIASES["path_traversal"] == "traversal"
    assert B._ALIASES["blind_sqli"] == "timing"
    assert "timing" in B.categories() and "sqli" in B.categories()


def test_registered():
    from c0mr4de.tools import build_default_registry
    assert build_default_registry().get("brute_force")
