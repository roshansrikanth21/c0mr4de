"""Entry point: `c0mr4de run "task"` or `python -m c0mr4de.cli run "task"`."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

# Windows consoles default to cp1252 and crash on non-ASCII the model echoes.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa: BLE001
    pass

from c0mr4de.agent.backends import build_backend
from c0mr4de.agent.loop import AgentLoop
from c0mr4de.tools import build_default_registry

DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config" / "config.yaml"


def load_config(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError(
            f"{path} not found. Copy config/config.example.yaml to config/config.yaml and fill in your backend choice."
        )
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main() -> None:
    parser = argparse.ArgumentParser(prog="c0mr4de", description="c0mr4de - autonomous pentest assistant")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run the agent on a task")
    run_p.add_argument("task", type=str, help="What to do, e.g. 'recon example.com and report findings'")
    run_p.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    run_p.add_argument("--max-steps", type=int, default=25)
    run_p.add_argument("--save", metavar="TARGET", default=None,
                       help="After the run, auto-save the engagement to the vault under this target label")
    for p in (run_p,):
        p.add_argument("--auth-host", default="", help="Host you're authorized to test as a logged-in user")
        p.add_argument("--auth-cookie", default="", help="Session cookie for --auth-host, e.g. 'session=abc; csrf=xyz'")
        p.add_argument("--auth-header", default="", help="Auth header for --auth-host, e.g. 'Authorization: Bearer ...'")
        p.add_argument("--in-scope", default="", help="Comma-separated in-scope hosts (rules of engagement)")
        p.add_argument("--out-scope", default="", help="Comma-separated out-of-scope hosts (blocked)")
        p.add_argument("--focus", default="", help="Preferred vuln classes, e.g. 'IDOR, SSRF, business logic'")

    ingest_p = sub.add_parser("ingest", help="Ingest playbooks + your notes folder into the knowledge store")
    ingest_p.add_argument("--vault", type=Path, default=None)
    ingest_p.add_argument("--playbooks", type=Path, default=None)
    ingest_p.add_argument("--sources", type=Path, nargs="*", default=[],
                          help="Extra markdown source folders to ingest (e.g. a prepped writeup corpus)")

    prep_p = sub.add_parser("prep-writeups",
                            help="Strip a downloaded writeup repo to clean text ready for --sources ingestion")
    prep_p.add_argument("src", type=Path, help="Cloned writeup repo / doc folder")
    prep_p.add_argument("--out", type=Path, default=Path("workspace/writeup-corpus"))
    prep_p.add_argument("--label", default="writeups")
    prep_p.add_argument("--max-files", type=int, default=0)
    prep_p.add_argument("--ingest", action="store_true", help="Ingest the cleaned output immediately")

    pl_p = sub.add_parser("pentesterland",
                          help="Download + ingest Pentester Land's full writeup index (~6400 writeups, by bug class)")
    pl_p.add_argument("--out", type=Path, default=Path("workspace/writeup-corpus/pentesterland"))
    pl_p.add_argument("--ingest", action="store_true", help="Embed the built corpus into the vector store")

    im_p = sub.add_parser("intel-map",
                          help="Build the Intel Map: a structured, instant-lookup index of real disclosed bugs "
                               "by vulnerability class (bug_class_intel/top_bug_classes tools)")
    im_p.add_argument("--out", type=Path, default=Path("workspace/intel-map"))
    im_p.add_argument("--ingest", action="store_true", help="Also embed a frequency summary into the vector store")

    rt_p = sub.add_parser("redteam-tools",
                          help="Build the RedTeam-Tools catalog: instant lookup of known tools by category "
                               "(AD/Kerberos, credential access, lateral movement, C2, password attacks)")
    rt_p.add_argument("--out", type=Path, default=Path("workspace/redteam-tools"))
    rt_p.add_argument("--ingest", action="store_true", help="Also embed the catalog into the vector store")

    graph_p = sub.add_parser("graph", help="Build + render the memory knowledge graph (relationships across playbooks/vault)")
    graph_p.add_argument("--topic", default="", help="Print graph recall for a topic instead of rendering")

    laya_p = sub.add_parser("laya-dataset",
                            help="Build a Laya fine-tune decisions dataset from reports + the pentest-vault")
    laya_p.add_argument("--sources", type=Path, nargs="*", default=None,
                        help="report .md files and/or folders (default: pentest-vault)")
    laya_p.add_argument("--out", type=Path, default=None)

    hivemind_p = sub.add_parser("hivemind", help="Run the multi-agent hivemind (recon -> exploit -> report) on a target")
    hivemind_p.add_argument("target", type=str, help="Target URL/host")
    hivemind_p.add_argument("--objective", type=str, default="Find, exploit and chain vulnerabilities; capture any secret; report.")
    hivemind_p.add_argument("--max-steps", type=int, default=16)
    hivemind_p.add_argument("--runs", type=int, default=1,
                            help="independent passes to union (measured: more passes find more bugs; cost scales with N)")
    hivemind_p.add_argument("--auth-host", default="")
    hivemind_p.add_argument("--auth-cookie", default="")
    hivemind_p.add_argument("--auth-header", default="")
    hivemind_p.add_argument("--in-scope", default="")
    hivemind_p.add_argument("--out-scope", default="")
    hivemind_p.add_argument("--focus", default="")

    # --- MCP server + operator approval controls ---
    mcp_p = sub.add_parser("mcp", help="Run the MCP server (expose verified tools to Claude Desktop/Cursor, gated)")
    mcp_p.add_argument("--in-scope", default="", help="comma-separated in-scope hosts (active tools fail-closed to these)")
    mcp_p.add_argument("--out-scope", default="", help="comma-separated hosts to hard-block")
    mcp_p.add_argument("--focus", default="")
    mcp_p.add_argument("--auth-host", default="")
    mcp_p.add_argument("--auth-cookie", default="")
    mcp_p.add_argument("--auth-header", default="")
    appr_p = sub.add_parser("mcp-approve", help="Approve a pending active-action request from the MCP server")
    appr_p.add_argument("id", type=str, help="approval id the server returned")
    deny_p = sub.add_parser("mcp-deny", help="Deny a pending active-action request from the MCP server")
    deny_p.add_argument("id", type=str, help="approval id the server returned")
    arm_p = sub.add_parser("mcp-arm", help="Allow in-scope active actions without per-action approval for N minutes")
    arm_p.add_argument("minutes", type=float, nargs="?", default=30)
    sub.add_parser("mcp-disarm", help="Turn off the armed window (back to per-action approval)")
    sub.add_parser("mcp-approvals", help="List pending active-action approval requests")

    cwe_p = sub.add_parser("cwe-coverage",
                           help="Print the CWE coverage report: which CWEs have no playbook / specialist (offline)")
    from c0mr4de import cwe as _cwe
    _cwe.add_arguments(cwe_p)

    args = parser.parse_args()

    # apply operator-provided auth for authenticated testing
    if getattr(args, "auth_host", ""):
        from c0mr4de import auth
        hdrs = {}
        if getattr(args, "auth_header", ""):
            k, _, v = args.auth_header.partition(":")
            hdrs[k.strip()] = v.strip()
        auth.set_auth(args.auth_host, cookie=getattr(args, "auth_cookie", ""), headers=hdrs)
        print(f"[auth] session set for {args.auth_host} - tools will operate as the logged-in user there")

    # apply rules of engagement / scope
    if getattr(args, "in_scope", "") or getattr(args, "out_scope", "") or getattr(args, "focus", ""):
        from c0mr4de import scope
        try:
            scope.set_scope(
                in_scope=[s for s in getattr(args, "in_scope", "").split(",") if s.strip()],
                out_of_scope=[s for s in getattr(args, "out_scope", "").split(",") if s.strip()],
                focus=getattr(args, "focus", ""))
        except ValueError as exc:
            raise SystemExit(f"[scope] {exc} Nothing was started.") from None
        print("[scope] rules of engagement set - out-of-scope hosts will be blocked")

    if args.command == "cwe-coverage":
        raise SystemExit(_cwe.run(args))

    if args.command == "mcp":
        from c0mr4de.mcp.server import run
        run()
        return

    if args.command in ("mcp-approve", "mcp-deny", "mcp-arm", "mcp-disarm", "mcp-approvals"):
        from c0mr4de.mcp import gate
        if args.command == "mcp-approve":
            ok, msg = gate.approve(args.id)
            print(("[approved] " if ok else "[error] ") + msg)
        elif args.command == "mcp-deny":
            ok, msg = gate.deny(args.id)
            print(("[denied] " if ok else "[error] ") + msg)
        elif args.command == "mcp-arm":
            print("[armed] " + gate.arm(args.minutes))
        elif args.command == "mcp-disarm":
            gate.disarm()
            print("[disarmed] back to per-action approval")
        else:  # mcp-approvals
            import time as _time
            pend = gate.list_pending()
            if not pend:
                print("no pending approvals")
            for r in pend:
                left = max(0, int(r.get("expires_at", _time.time()) - _time.time()))
                print(f"  {r['id']}  [{r.get('action_class', 'active_action')}]  {r['tool']}"
                     f"  target={r.get('target') or '?'}  expires in {left}s")
        return

    if args.command == "hivemind":
        from c0mr4de.hivemind.orchestrator import Hivemind

        def on_event(kind, data):
            agent = data.get("agent", "")
            if kind == "agent_start":
                print(f"\n===== [{data['agent'].upper()}] specialist starting =====")
            elif kind == "thought" and data.get("text"):
                print(f"[{agent}] {data['text'][:300]}")
            elif kind == "tool_call":
                print(f"  [{agent}] -> {data['name']}({data.get('arguments', {})})")
            elif kind == "tool_result":
                r = data.get("result", "")
                print(f"  [{agent}] <- {r[:200]}")
            elif kind == "agent_done":
                print(f"===== [{data['agent'].upper()}] done =====")

        hivemind = Hivemind(max_steps=args.max_steps, on_event=on_event)
        bb = hivemind.run_many(args.target, args.objective, runs=args.runs)
        print("\n===== HIVEMIND COMPLETE =====")
        print(f"findings: {len(bb.findings)}")
        for f in bb.findings:
            print(f"  - [{f['agent']}] {f['text'][:160]}")
        return

    if args.command == "ingest":
        from c0mr4de.memory.ingest import run_ingest

        run_ingest(vault=args.vault, playbooks=args.playbooks, sources=list(args.sources))
        return

    if args.command == "pentesterland":
        from c0mr4de.memory.pentesterland import build_corpus, fetch_list

        print("downloading pentester.land/writeups.json ...")
        summary = build_corpus(fetch_list(), args.out)
        print(f"built {summary['bug_classes']} bug-class files from {summary['entries']} writeups in {summary['out']}")
        if args.ingest:
            from c0mr4de.memory.ingest import ingest_directory
            from c0mr4de.memory.vectorstore import VectorStore

            store = VectorStore()
            n = ingest_directory(store, args.out, "source:pentesterland")
            print(f"ingested {n} chunks; store now holds {store.count()} total")
        else:
            print(f"next: c0mr4de ingest --sources {summary['out']}")
        return

    if args.command == "intel-map":
        from c0mr4de.memory.intelmap import _compact, build_index, build_summary_doc, write_index

        print("downloading pentester.land/writeups.json ...")
        from c0mr4de.memory.pentesterland import fetch_list
        items = _compact(fetch_list())
        index = build_index(items)
        path = write_index(index, args.out)
        print(f"built index: {index['total_items']} writeups across {index['total_classes']} bug classes -> {path}")
        if args.ingest:
            from c0mr4de.memory.ingest import ingest_directory
            from c0mr4de.memory.vectorstore import VectorStore

            summary_dir = args.out / "_summary"
            summary_dir.mkdir(parents=True, exist_ok=True)
            (summary_dir / "intel-map-summary.md").write_text(build_summary_doc(index), encoding="utf-8")
            store = VectorStore()
            n = ingest_directory(store, summary_dir, "source:intel-map")
            print(f"ingested {n} chunks; store now holds {store.count()} total")
        else:
            print("ready for bug_class_intel()/top_bug_classes() tools. Add --ingest to also embed a "
                  "frequency summary into consult_knowledge.")
        return

    if args.command == "redteam-tools":
        from c0mr4de.memory.redteam_tools import build_index, build_summary_doc, write_index

        index = build_index()
        path = write_index(index, args.out)
        print(f"built index: {index['total_items']} tools across {len(index['categories'])} categories -> {path}")
        if args.ingest:
            from c0mr4de.memory.ingest import ingest_directory
            from c0mr4de.memory.vectorstore import VectorStore

            summary_dir = args.out / "_summary"
            summary_dir.mkdir(parents=True, exist_ok=True)
            (summary_dir / "redteam-tools-summary.md").write_text(build_summary_doc(index), encoding="utf-8")
            store = VectorStore()
            n = ingest_directory(store, summary_dir, "source:redteam-tools")
            print(f"ingested {n} chunks; store now holds {store.count()} total")
        else:
            print("ready for redteam_tool()/redteam_categories() tools. Add --ingest to also embed into consult_knowledge.")
        return

    if args.command == "laya-dataset":
        import sys as _sys
        from c0mr4de.memory import laya_dataset
        _argv = ["laya-dataset"]
        if args.sources:
            _argv += ["--sources", *[str(s) for s in args.sources]]
        if args.out:
            _argv += ["--out", str(args.out)]
        _saved = _sys.argv
        _sys.argv = _argv
        try:
            laya_dataset.main()
        finally:
            _sys.argv = _saved
        return

    if args.command == "graph":
        from c0mr4de.memory.graph import recall_related, render_graph
        if args.topic:
            print(recall_related(args.topic))
        else:
            print(render_graph())
        return

    if args.command == "prep-writeups":
        from c0mr4de.memory.writeup_prep import prepare

        summary = prepare(args.src, args.out, source_label=args.label, max_files=args.max_files)
        print(f"scanned {summary['scanned']} -> kept {summary['kept']} "
              f"(skipped {summary['skipped_small']} small, {summary['skipped_dupe']} dupe); "
              f"~{summary['total_chars']:,} chars in {summary['out']}")
        if summary["by_category"]:
            print("by category: " + ", ".join(f"{k}:{v}" for k, v in sorted(summary["by_category"].items())))
        if args.ingest:
            from c0mr4de.memory.ingest import ingest_directory
            from c0mr4de.memory.vectorstore import VectorStore

            store = VectorStore()
            n = ingest_directory(store, args.out, f"source:{Path(summary['out']).name}")
            print(f"ingested {n} chunks; store now holds {store.count()} total")
        else:
            print(f"next: c0mr4de ingest --sources {summary['out']}")
        return

    if args.command == "run":
        cfg = load_config(args.config)
        backend = build_backend(cfg["backend"])
        registry = build_default_registry()
        print(f"backend: {backend.name} | tools: {', '.join(registry.names())}")
        loop = AgentLoop(backend=backend, tools=registry, max_steps=args.max_steps)
        result = loop.run(args.task)
        print("\n=== FINAL ===\n" + result)
        if args.save:
            from c0mr4de.engagement import save_engagement

            path = save_engagement(loop, args.save)
            print(f"\n[engagement saved to vault: {path}]")


if __name__ == "__main__":
    main()
