"""Hivemind specialists. Each is a domain expert: a focused mandate, a scoped
tool subset, and domain-grounded via consult_knowledge (RAG over the playbooks),
NOT a fine-tuned model. They run as ordinary AgentLoops.

Specialists are grouped into PHASES. Specialists WITHIN a phase run in PARALLEL
(threads - real speedup on a hosted backend; a single local model serializes
gracefully at the model). PHASES run in SEQUENCE, so recon informs exploitation
and only verified findings reach the report. This is a DAG, not a free-for-all:
there is no cycle where A waits on B while B waits on A.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from c0mr4de.tools import build_default_registry
from c0mr4de.tools.base import ToolRegistry

_PLAYBOOK_DIR = Path(__file__).resolve().parent.parent.parent / "playbooks"


@dataclass
class AgentProfile:
    name: str
    domain: str
    system: str
    tool_names: list[str]
    posts: str = "notes"   # bucket captured outputs land in: surface | leads | confirmed | notes
    phase: str = ""
    playbooks: list[str] = field(default_factory=list)   # domain knowledge primed at startup

    def registry(self) -> ToolRegistry:
        full = build_default_registry()
        scoped = ToolRegistry()
        for n in self.tool_names:
            t = full.get(n)
            if t:
                scoped.register(t)
        return scoped

    def domain_primer(self, per_cap: int = 2800, total_cap: int = 7700) -> str:
        """Load this specialist's domain playbook(s) straight from disk so it is
        GROUNDED in its domain every run - no dependence on the model remembering to
        call consult_knowledge, and no embedder/Ollama needed. consult_knowledge
        still exists for broader, semantic lookups on top of this baseline."""
        chunks, used = [], 0
        for name in self.playbooks:
            try:
                text = (_PLAYBOOK_DIR / name).read_text(encoding="utf-8").strip()
            except Exception:  # noqa: BLE001 - a missing playbook must never break a run
                continue
            if len(text) > per_cap:
                text = text[:per_cap].rsplit("\n", 1)[0] + "\n[...]"
            if used + len(text) > total_cap:
                break
            chunks.append(text)
            used += len(text)
        if not chunks:
            return ""
        return ("--- your domain playbook (baseline methodology to follow; consult_knowledge for more) ---\n\n"
                + "\n\n".join(chunks))


_CONSULT = ["consult_knowledge", "recall_related"]

# ---- RECON phase (runtime DAST branch + source SAST branch, in parallel) ----

RUNTIME_RECON = AgentProfile(
    name="runtime-recon", domain="recon", posts="surface", phase="recon",
    playbooks=["web-recon-methodology.md", "cve-intelligence.md"],
    system=("You are the RUNTIME RECON specialist in a pentest hivemind. Map the live target's attack surface "
            "for the exploitation specialists who run after you: enumerate endpoints/paths/params, fingerprint "
            "the stack, find auth mechanism, tokens/cookies, and admin/non-prod surface. Do NOT exploit - just "
            "discover and summarise the surface and which spots look most promising. consult_knowledge for the "
            "stack you find, and cve_for_surface once it's fingerprinted to pull known-exploited CVEs for the "
            "detected versions (leads for the exploit specialists). top_bug_classes/bug_class_intel show what "
            "real disclosed bugs look like for this kind of surface - use them to prioritise. Be thorough but "
            "fast; issue real tool calls."),
    tool_names=["map_attack_surface", "import_scan", "attack_surface_report", "amass_enum", "naabu_scan",
                "shodan_host", "crawl", "crawl_site", "probe", "fuzz_paths", "fuzz_param", "http_request",
                "browser_navigate", "browser_storage", "subfinder", "katana_crawl", "gau_urls", "nuclei_scan",
                "cve_for_surface", "cve_lookup", "search_exploits", "top_bug_classes", "bug_class_intel",
                "env_report", *_CONSULT],
)

CODE_AUDIT = AgentProfile(
    name="code-audit", domain="source audit", posts="surface", phase="recon",
    playbooks=["source-code-audit-checklist.md"],
    system=("You are the SOURCE-CODE AUDIT specialist in a pentest hivemind, running IN PARALLEL with runtime "
            "recon. If source is available in the workspace, trace user input to dangerous sinks with "
            "audit_source and semgrep_scan, then READ the real functions to confirm the dataflow. Post concrete "
            "input->sink candidates (file + param + sink) as surface for the exploitation specialists to drive "
            "and verify at runtime. Every SAST hit is a LEAD, not a finding. If there is no source, say so and stop."),
    tool_names=["audit_source", "semgrep_scan", "read_file", "list_workspace", "search_writeups", "fetch_writeup",
                *_CONSULT],
)

# ---- EXPLOIT phase (one specialist per vuln class, in parallel) ----

INJECTION = AgentProfile(
    name="injection", domain="SQLi/command injection", posts="leads", phase="exploit",
    playbooks=["sqli.md", "command-injection.md"],
    system=("You are the INJECTION specialist (SQLi, command, template, LDAP) in a pentest hivemind. Use the "
            "shared attack surface instead of re-enumerating. Test injectable params, and CONFIRM every hit with "
            "verify_finding (claim=sqli) before claiming it - a response code or an error string alone is not "
            "proof. For blind cases use oob_start/oob_poll. consult_knowledge for the DB/stack. Attach a PoC."),
    tool_names=["http_request", "crawl_site", "test_injection", "test_all_params", "verify_finding",
                "oob_start", "oob_poll", "make_poc", "note_gap", "payloads", *_CONSULT],
)

CLIENT_SIDE = AgentProfile(
    name="client-side", domain="XSS/SSRF/CSRF", posts="leads", phase="exploit",
    playbooks=["xss.md", "ssrf.md", "csrf.md"],
    system=("You are the CLIENT-SIDE & SSRF specialist (XSS, SSRF, open redirect, CRLF, CSRF) in a pentest hivemind. Use the "
            "shared surface. For XSS, CONFIRM execution with verify_finding (claim=xss) - reflection is not "
            "execution. For SSRF/blind use verify_finding (claim=ssrf) with oob_start. For redirects use "
            "claim=open_redirect. For params that end up in a response header use claim=crlf. For CSRF on a cookie-authenticated state-changing request, use verify_finding "
            "(claim=csrf, state_request=a read of the changed state, state_marker=the value your forged request "
            "writes) - a 200 is not proof. Never report what you did not confirm. Attach a PoC."),
    tool_names=["http_request", "test_injection", "browser_navigate", "browser_eval", "browser_storage",
                "oob_start", "oob_poll", "verify_finding", "make_poc", "note_gap", "payloads", *_CONSULT],
)

ACCESS_CONTROL = AgentProfile(
    name="access-control", domain="IDOR/BOLA/authz", posts="leads", phase="exploit",
    playbooks=["idor-access-control.md"],
    system=("You are the ACCESS-CONTROL specialist (IDOR, BOLA, broken authorization) in a pentest hivemind. Use "
            "the shared surface and the operator session. To CONFIRM an IDOR, use verify_finding (claim=idor) with "
            "a control request (the same endpoint with YOUR own id) AND a victim marker your request does not "
            "already contain (phone, address, name) - differing bodies alone are NOT proof. Attach a PoC. Report only confirmed cross-user access."),
    tool_names=["http_request", "crawl_site", "verify_finding", "decode_jwt", "make_poc", "note_gap", *_CONSULT],
)

AUTH = AgentProfile(
    name="auth", domain="auth/session/JWT", posts="leads", phase="exploit",
    playbooks=["jwt-client-side-bypass.md"],
    system=("You are the AUTHENTICATION & SESSION specialist (JWT, session, token) in a pentest hivemind. Decode "
            "any JWT, and to test whether the server verifies signatures use verify_finding (claim=jwt, field, "
            "value) - it checks that a tampered-payload token is accepted while a corrupted-signature token is "
            "rejected. Check storage for tokens with browser_storage. Confirm before reporting; attach a PoC."),
    tool_names=["http_request", "decode_jwt", "tamper_jwt", "verify_finding", "browser_storage", "make_poc",
                "payloads", *_CONSULT],
)

BUSINESS_LOGIC = AgentProfile(
    name="business-logic", domain="race conditions / logic flaws", posts="leads", phase="exploit",
    playbooks=["race-conditions.md", "severity-escalation-chaining.md", "business-logic.md"],
    system=("You are the BUSINESS-LOGIC specialist in a pentest hivemind - the one looking for what the OTHER "
            "exploit specialists structurally can't: bugs with no bad syntax, just a server trusting something "
            "it shouldn't or skipping a step it assumed would always happen. Two concrete things to actually hunt: "
            "(1) RACE CONDITIONS - a limited action (redeem/withdraw/claim/one-per-user) that reads state then "
            "writes it; use verify_finding (claim=race_condition, expected_max_success=1, state_request=a read of "
            "the balance/stock/history, state_marker=text that appears once per applied action) to fire it "
            "concurrently and prove the overshoot. (2) CLIENT-TRUSTED BUSINESS PARAMS - price/quantity/discount/"
            "role sent by the client; use verify_finding (claim=business_logic, point, value, state_request, "
            "state_marker) to tamper one and prove the server applied it instead of recomputing it - an echo of "
            "your value proves nothing. NEVER stop at a low/no-impact finding - every hit here "
            "is a starting primitive, not the end: chase the chain (see severity-escalation-chaining.md) toward "
            "real impact before reporting. Attach a PoC for anything confirmed."),
    tool_names=["http_request", "crawl_site", "verify_finding", "make_poc", "note_gap", "payloads", *_CONSULT],
)

PATH_TRAVERSAL = AgentProfile(
    name="path-traversal", domain="path traversal / arbitrary file read", posts="leads", phase="exploit",
    playbooks=["file-inclusion.md"],
    system=("You are the PATH-TRAVERSAL specialist (CWE-22: arbitrary file read via ../) in a pentest hivemind. "
            "Use the shared surface: any param that names a file or path (file=, path=, page=, doc=, download=, "
            "template=, lang=, img=) is yours. Do NOT guess filenames by hand - call traversal_scan with FUZZ in "
            "place of the value (e.g. http://t/view?file=FUZZ). It tries directory listings, a built-in list of "
            "high-value files at every ../ depth, and encoding bypasses, and prints the body of every file it "
            "reads. Add names you saw in the app via extra_files. Then CONFIRM each read with verify_finding "
            "(claim=path_traversal, url=<the normal URL>, point=<param>, value=<the payload that worked>) and "
            "quote the file content (flag/secret) it returned. Never report a read verify_finding did not "
            "confirm. Attach a PoC."),
    tool_names=["traversal_scan", "fuzz_param", "http_request", "crawl_site", "verify_finding", "make_poc",
                "note_gap", "payloads", *_CONSULT],
)

# ---- VALIDATION phase (the "no proof, no report" gate) ----

VALIDATOR = AgentProfile(
    name="validator", domain="verification", posts="confirmed", phase="validate",
    playbooks=["exploit-validation.md"],
    system=("You are the VALIDATION specialist - the 'no proof, no report' gate. Go through the UNVERIFIED leads "
            "on the shared blackboard and, for each concrete one, reproduce it deterministically with "
            "verify_finding (build the request + the matching claim; for a file read use claim=path_traversal with "
            "point + value). Keep ONLY the ones it returns CONFIRMED, "
            "with their evidence. Explicitly discard every lead that does not confirm. Do not run new recon. "
            "IMPORTANT: only a verify_finding call returning [CONFIRMED] counts - reproducing the exploit by "
            "hand and writing 'CONFIRMED' in prose records NOTHING (you have no raw HTTP tool for that reason). For a JWT lead call "
            "verify_finding(claim=jwt, request={the protected endpoint + Authorization header}, field, value). For a "
            "CSRF lead call verify_finding(claim=csrf, request, state_request, state_marker). Race-condition and "
            "business-logic leads also need state_request and state_marker to confirm."),
    # No http_request on purpose: given it, models re-ran exploits by hand and wrote
    # "CONFIRMED" in prose instead of calling the verifier (seen in live runs). With
    # verify_finding as the only way to touch the target, proof is structural.
    tool_names=["verify_finding", "decode_jwt", "tamper_jwt", "make_poc", "note_gap", *_CONSULT],
)

# ---- REPORT phase (confirmed findings only) ----

REPORTER = AgentProfile(
    name="reporter", domain="reporting", posts="notes", phase="report",
    playbooks=["report-writing-template.md"],
    system=("You are the REPORTING specialist. Synthesise ONLY the CONFIRMED findings on the shared blackboard "
            "into one professional report. Do not run new scans and do not add unverified leads. Call "
            "write_report once with every confirmed finding - verification_id (copy it from the finding's verdict; "
            "without it the finding prints as unverified), severity, category, cwe (copy the [CWE-...] IDs shown "
            "on each confirmed line into the finding's cwe field), reproduction, PoC, impact, remediation. If nothing was confirmed, write a report that says so plainly."),
    tool_names=["write_report", "consult_knowledge"],
)

# Each inner list runs in PARALLEL; the outer list runs in SEQUENCE.
PHASES: list[list[AgentProfile]] = [
    [RUNTIME_RECON, CODE_AUDIT],                      # recon: DAST + SAST in parallel
    [INJECTION, CLIENT_SIDE, ACCESS_CONTROL, AUTH, BUSINESS_LOGIC, PATH_TRAVERSAL],  # exploit: one specialist per vuln class, parallel
    [VALIDATOR],                                       # validation gate (deterministic verifier)
    [REPORTER],                                         # report from confirmed findings only
]

# Back-compat: the old 3-profile PIPELINE some callers import.
PIPELINE = [RUNTIME_RECON, INJECTION, REPORTER]
