"""Hivemind coordinator.

Runs a phase DAG against a target: specialists WITHIN a phase run in PARALLEL
(threads), PHASES run in SEQUENCE. A thread-safe blackboard is the only shared
state - specialists never talk to each other, they read/write typed, de-duplicated
entries. The flow is: recon (runtime + source, parallel) -> exploit (one specialist
per vuln class, parallel) -> VALIDATE (the deterministic verifier is the gate) ->
report (from CONFIRMED findings only). Each specialist gets its own backend so the
threads do not share a client; on a single local model they serialize at the model,
which is fine.

Emits events tagged with the active specialist, so the UI/CLI shows who is working."""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

from c0mr4de import scope
from c0mr4de.agent.backends import build_backend
from c0mr4de.agent.loop import AgentLoop
from c0mr4de.hivemind.agents import PHASES, RUNTIME_RECON

ALWAYS_ON = {"validator", "reporter"}   # the proof gate + report run even on a subset fire-off
from c0mr4de.hivemind.blackboard import Blackboard

# Tools that read the agent's own notes, files or reference material. Their output can
# contain "[CONFIRMED]" or a flag from an EARLIER run or someone else's writeup - it is
# never evidence about the target.
SELF_TOOLS = frozenset({
    "read_worklog", "worklog", "read_file", "write_file", "list_workspace", "consult_knowledge",
    "search_writeups", "fetch_writeup", "payloads", "explain_run", "list_recent_sessions",
    "add_osint_note", "note_gap", "write_report", "bug_class_intel", "top_bug_classes",
    "redteam_categories", "get_exploit", "search_exploits", "env_report"})


def is_verifier_confirmed(name: str | None, result: str) -> bool:
    """True only for the verifier's own CONFIRMED verdict."""
    return name == "verify_finding" and (result or "").lstrip().startswith("[CONFIRMED]")


_FINDING_MARKERS = ("BENCH{", "flag{", "FLAG{", "premium unlocked",
                    "successfully solved", "<<<", '"role": "admin"', '"role":"admin"')
# Deterministic-confirmation notes that test_injection's engine (_analyze, shared with the
# verifier) emits - the same hard signals the verifier confirms on.
_TI_CONFIRM = ("db error on a single-quote", "materially different", "(time-based) confirmed",
               "xss confirmed")


def _looks_like_finding(text: str) -> bool:
    return any(m.lower() in (text or "").lower() for m in _FINDING_MARKERS)


def _active_backend_cfg() -> dict:
    """Resolve the backend for the HIVEMIND (the heavy path). If the operator set a
    `heavy_model` preset in config.yaml, use it - that's the capable brain (e.g. a
    rotating NIM-DeepSeek -> local chain) reserved for real engagements. Otherwise
    fall back to the same resolution the web UI uses (runtime.json switch, then
    active_model, then the legacy single block). Each specialist builds its OWN client."""
    repo = Path(__file__).resolve().parent.parent.parent
    cfg = yaml.safe_load((repo / "config" / "config.yaml").read_text())
    try:
        from c0mr4de import providers
        cfg = providers.merge_presets(cfg)
    except Exception:  # noqa: BLE001
        pass
    models = cfg.get("models") or {}
    heavy = cfg.get("heavy_model")
    if heavy == "auto":                       # auto rotating chain from connected providers + local floor
        try:
            from c0mr4de import providers
            auto = providers.heavy_chain_cfg(local=cfg.get("backend"))
            if auto:
                return auto
        except Exception:  # noqa: BLE001
            pass
    if heavy and heavy in models:
        return models[heavy]
    try:
        st = json.loads((repo / "config" / "runtime.json").read_text())
        if isinstance(st.get("active_backend"), dict):
            return st["active_backend"]
    except Exception:  # noqa: BLE001
        pass
    name = cfg.get("active_model")
    if name and name in models:
        return models[name]
    return cfg["backend"]


class Hivemind:
    def __init__(self, backend=None, max_steps: int = 14, on_event=None, should_stop=None, make_backend=None,
                 max_feedback: int = 8, max_concurrency: int | None = None, only=None):
        # Per-agent fire-off: run only these specialists (by name). None/empty = all.
        # The validator ("no proof, no report") and reporter always run - see ALWAYS_ON.
        self.only = {n.strip() for n in (only or []) if n and n.strip()} or None
        # Optional hard cap on parallel specialists - e.g. 2 when every specialist
        # shares ONE rate-limited key (Groq free tier = 8000 TPM) so they don't thrash it.
        self.max_concurrency = max_concurrency
        self.backend = backend                # kept for the "backend name" event; specialists get fresh ones
        self.max_steps = max_steps
        self.on_event = on_event or (lambda kind, data: None)
        self.should_stop = should_stop or (lambda: False)
        self._make_backend = make_backend      # test seam: () -> backend
        # The mutual recon<->exploit flow is CONVERGENCE-driven: it keeps iterating while each
        # round still produces new gaps/findings and STOPS on its own when nothing new appears.
        # max_feedback is only a high SAFETY backstop against pathological flapping (0 disables
        # feedback entirely) - in practice the loop terminates by convergence, not by this cap.
        self.max_feedback = max_feedback

    def _new_backend(self):
        if self._make_backend:
            return self._make_backend()
        return build_backend(_active_backend_cfg())

    def _concurrency(self) -> int:
        n = self._base_concurrency()
        return max(1, min(n, self.max_concurrency)) if self.max_concurrency else n

    def _base_concurrency(self) -> int:
        """How many specialists in a phase may run at once. A local Ollama model
        serves one model on one device - concurrent 7B requests thrash and can
        wedge the box, so local runs go SEQUENTIAL. A hosted OpenAI-compatible API
        (GLM/DeepSeek/etc.) handles real concurrency, so there we fan out."""
        if self._make_backend:
            return 6
        try:
            return 1 if _active_backend_cfg().get("type") == "ollama" else 6
        except Exception:  # noqa: BLE001
            return 1

    def run_many(self, target: str, objective: str, runs: int = 1) -> Blackboard:
        """Multi-run aggregation: run the whole hivemind `runs` times (sequentially -
        parallel runs would just fight over the same rate-limited keys), union the
        verifier-CONFIRMED findings across runs (see aggregate.py), then write ONE
        report from the merged set. runs=1 is exactly run()."""
        runs = max(1, int(runs or 1))
        if runs == 1:
            return self.run(target, objective)
        from .aggregate import merge
        boards = []
        for i in range(1, runs + 1):
            if self.should_stop():
                break
            self.on_event("run", {"index": i, "of": runs})
            boards.append(self.run(target, objective, report=False))
            self.on_event("run_done", {"index": i, "of": runs, "confirmed": len(boards[-1].confirmed)})
        bb = merge(boards)
        self.on_event("aggregate", {"runs": len(boards), "confirmed": len(bb.confirmed),
                                    "findings": [{"text": c["text"].splitlines()[0][:160],
                                                  "reproducibility": c.get("reproducibility"),
                                                  "cwe": c.get("cwe", [])}
                                                 for c in bb.confirmed]})
        if not self.should_stop():
            self._report(bb, objective, target)
        return bb

    def _report(self, bb, objective, target) -> None:
        # "No exploit, no report", enforced in CODE: the reporter only ever runs
        # on verifier-gated CONFIRMED findings. Without this, a reporter fed
        # specialists' prose ("confirmed!") wrote critical findings that no
        # verify_finding ever proved (seen in a live Gemini benchmark run).
        if getattr(bb, "confirmed", None):
            self._phase(PHASES[3], bb, objective, target)
        else:
            self.on_event("agent_done", {"agent": "reporter", "domain": "reporting",
                                         "summary": "(report skipped: no verifier-CONFIRMED findings - "
                                                    "unproven leads are not reported)"})

    def run(self, target: str, objective: str, report: bool = True) -> Blackboard:
        from c0mr4de.tools import cache
        cache.clear()   # per-engagement cache: specialists share recon results, no cross-run staleness
        bb = Blackboard(target=target, objective=objective)
        recon, exploit, validate, _ = PHASES
        self._phase(recon, bb, objective, target)
        self._deterministic_sweep(bb, target)   # code-driven detection - never depends on the model
        self._correlate(bb)                      # tie source findings to live endpoints (Shannon-style)
        if self.should_stop():
            return bb
        # Mutual collaboration loop: recon's output feeds exploitation, exploitation's output
        # (gaps + new findings) feeds recon, and so on - the bidirectional "one agent's input is
        # the other's output, and vice versa" flow. It runs until the shared blackboard STOPS
        # changing (convergence), with max_feedback as a safety cap. Terminated by convergence,
        # NOT an unbounded A<->B cycle (which would deadlock).
        rounds = 0
        while not self.should_stop():
            self._phase(exploit, bb, objective, target)
            fresh = bb.new_gaps()                 # gaps the exploit specialists fed back to recon
            # Converged when exploitation raised no new gaps for recon to fill; otherwise recon
            # consumes those gaps, re-surfaces, and exploitation runs again - the bidirectional
            # loop continues until it converges (no new gaps) or the safety cap is reached.
            if not fresh or rounds >= self.max_feedback:
                break
            rounds += 1
            self.on_event("feedback", {"round": rounds, "gaps": [g["text"] for g in fresh]})
            self._phase([RUNTIME_RECON], bb, objective, target, extra=bb.gaps_brief(fresh))
            self._deterministic_sweep(bb, target)   # re-sweep any newly surfaced endpoints
            self._correlate(bb)                      # re-correlate against the newly surfaced endpoints
        if not self.should_stop():
            self._phase(validate, bb, objective, target)
            if report:
                self._report(bb, objective, target)
        return bb

    def _correlate(self, bb) -> None:
        """Tie source-audit findings to live runtime endpoints (Shannon's edge): a
        SAST sink that recon confirmed is reachable is the highest-value lead. Pure,
        code-driven, best-effort - posts correlated LEADS the exploit specialists see
        first. Never breaks a run."""
        if self.should_stop():
            return
        try:
            from c0mr4de.hivemind.correlate import correlate_blackboard
            hits = correlate_blackboard(bb)
            if hits:
                self.on_event("correlate", {"count": len(hits),
                                            "leads": [h["text"][:160] for h in hits[:4]],
                                            "counts": bb.counts()})
        except Exception:  # noqa: BLE001
            pass

    def _deterministic_sweep(self, bb, target: str) -> None:
        """Run test_all_params in CODE (not via the model) so the hivemind confirms the
        obvious injectable vulns even when a weak local model fails to drive the tools.
        This is c0mr4de's determinism-first thesis applied to the hivemind: the baseline
        detection + confirmation is guaranteed; the model-driven specialists add
        judgment, chaining and coverage on top. Best-effort - never breaks a run."""
        if self.should_stop():
            return
        try:
            from c0mr4de.tools import build_default_registry
            tool = build_default_registry().get("test_all_params")
            if tool is None:
                return
            self.on_event("phase", {"name": "sweep", "specialists": ["deterministic-sweep"],
                                    "parallel": False, "counts": bb.counts()})
            self.on_event("agent_start", {"agent": "deterministic-sweep", "domain": "code-driven detection"})
            blocked = scope.block_tool_args("test_all_params", {"url": target})
            result = blocked if blocked is not None else tool.run(url=target)
            self.on_event("tool_result", {"agent": "deterministic-sweep", "name": "test_all_params",
                                          "result": result})
            low = result.lower()
            if "likely-vulnerable" in low:
                for line in result.splitlines():
                    ll = line.lower()
                    if any(m in ll for m in _TI_CONFIRM):
                        bb.confirm("deterministic-sweep", line.strip()[:300])
                    elif line.strip().startswith("[") and ("sqli" in ll or "xss" in ll):
                        bb.lead("deterministic-sweep", line.strip()[:220])
            self.on_event("agent_done", {"agent": "deterministic-sweep", "counts": bb.counts()})
        except Exception:  # noqa: BLE001
            pass

    def _phase(self, group, bb, objective, target, extra: str = "") -> None:
        if self.only:   # operator fired a subset - the proof gate + report always stay on
            group = [p for p in group if p.name in self.only or p.name in ALWAYS_ON]
        if not group or self.should_stop():
            return
        parallel = min(len(group), self._concurrency()) > 1
        self.on_event("phase", {"name": group[0].phase, "specialists": [p.name for p in group],
                                "parallel": parallel, "counts": bb.counts()})
        self._run_phase(group, bb, objective, target, extra)

    def _run_phase(self, group, bb, objective, target, extra: str = "") -> None:
        workers = min(len(group), self._concurrency())
        if workers <= 1:
            for p in group:                       # local backend: sequential (avoid thrashing one model)
                if self.should_stop():
                    break
                self._run_specialist(p, bb, objective, target, extra)
            return
        with ThreadPoolExecutor(max_workers=workers) as ex:   # hosted backend: real parallelism
            futs = [ex.submit(self._run_specialist, p, bb, objective, target, extra) for p in group]
            for f in futs:
                f.result()   # surface exceptions; each specialist already guards its own tools

    def _run_specialist(self, profile, bb, objective, target, extra: str = "") -> None:
        if self.should_stop():
            return
        self.on_event("agent_start", {"agent": profile.name, "domain": profile.domain})
        captured: list[dict] = []

        def on_ev(kind, data, _agent=profile.name):
            self.on_event(kind, {**data, "agent": _agent})
            if kind == "tool_result":
                captured.append(data)

        task = (f"{objective}\n\nTarget: {target}\n\n"
                f"--- shared hivemind memory (structured; do not duplicate work) ---\n{bb.brief()}")
        if extra:
            task += f"\n\n{extra}"
        primer = profile.domain_primer()   # deterministic domain grounding (no embedder, no model decision)
        if primer:
            task += f"\n\n{primer}"
        try:
            loop = AgentLoop(backend=self._new_backend(), tools=profile.registry(), max_steps=self.max_steps,
                             verbose=False, on_event=on_ev, should_stop=self.should_stop,
                             system_prompt=profile.system)
            summary = loop.run(task)
        except Exception as exc:  # noqa: BLE001 - one specialist dying must not kill the phase
            summary = f"(specialist {profile.name} errored: {exc})"
        self._capture(bb, profile, captured, summary)
        self.on_event("agent_done", {"agent": profile.name, "summary": summary, "counts": bb.counts()})

    def _capture(self, bb, profile, captured, summary) -> None:
        """Route a specialist's outputs into the structured blackboard from TOOL
        EVIDENCE, not model prose. A verify_finding CONFIRMED (the verifier's
        ground-truth marker) is the ONLY thing that reaches `confirmed`; narration
        is never posted as a lead (a live run showed specialists posting
        'I apologize for the confusion...' as findings)."""
        for data in captured:
            name, result = data.get("name"), data.get("result", "")
            low = result.lower()
            if is_verifier_confirmed(name, result):                    # verifier ground truth
                bb.confirm(profile.name, result[:700])   # keep evidence + reproduce URL (aggregation keys on it)
            elif name == "verify_finding" and ("[unconfirmed]" in low or "[inconclusive]" in low):
                bb.lead(profile.name, result.splitlines()[0][:220])
            elif name == "note_gap" and "gap noted" in low:           # feedback to recon
                bb.gap(profile.name, result.split(":", 1)[-1].strip()[:220])
            elif name in ("test_injection", "test_all_params") and "likely-vulnerable" in low:
                # test_injection runs the SAME deterministic engine as the verifier (_analyze), so
                # an error-based / boolean / time / executed signal IS a confirmation - count it,
                # rather than waiting for the model to re-call verify_finding with precise args.
                if any(m in low for m in _TI_CONFIRM):
                    line = next((ln for ln in result.splitlines()
                                 if any(m in ln.lower() for m in _TI_CONFIRM)), result.splitlines()[0])
                    bb.confirm(profile.name, line.strip()[:300])
                else:
                    bb.lead(profile.name, result[:300])
            elif name not in SELF_TOOLS and _looks_like_finding(result):
                bb.lead(profile.name, result[:400])   # a marker in a response is a lead, never proof
        # The summary is prose, not evidence: every tool result is already in `captured`, so a
        # real confirmation was posted above, and the summary never confirms anything (the
        # model could simply write "[CONFIRMED]"). Keep only recon's surface synthesis and the
        # report note; exploit/validate narration is dropped.
        if summary and summary.strip():
            if profile.phase == "recon":
                bb.surface_item(profile.name, summary.strip()[:500])
            elif profile.phase == "report":
                bb.note(profile.name, summary.strip()[:300])


def _load_cfg():   # kept for back-compat with any importer
    return _active_backend_cfg()
