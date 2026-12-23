# c0mr4de

**An autonomous pentesting agent that has to prove what it finds.**

Most AI security tools hand you a model's opinion. c0mr4de hands you evidence: a finding is only marked `CONFIRMED` after code, not a model, has re-tested it against the target and measured the result. Everything else is labelled a lead.

`80 tools` · `10 code-level verification checks` · `33 playbooks` · `50 CWEs mapped` · `650+ automated tests` · `MIT`

> For systems you own or are explicitly authorized to test, CTFs and training labs. Nothing else.

## Why it's different

- **Proof over prose.** Separate checks for injection, CRLF, open redirect, SSRF (out-of-band), access control, JWT tampering, race conditions, business logic, CSRF and path traversal. Timing checks measure the target's own latency first, so a slow network doesn't become a "SQL injection".
- **A hivemind, not one long chat.** Recon, exploit, validation and reporting specialists work from a shared blackboard. The validator discards what it can't confirm before the report is written.
- **Scope enforced in code.** Out-of-scope hosts are refused. Over MCP, active tools also need operator approval, and the AI can read the scope but never widen it.
- **Any brain.** Claude, any OpenAI-compatible API, or local models through Ollama. A rotating backend fails over between providers when one hits its limit.
- **Works inside the tools you use.** Runs as an MCP server for Claude Code, Claude Desktop, Cursor and others, as a CLI, or through its own web UI.
- **Reports that go somewhere.** Markdown for people, SARIF 2.1.0 for GitHub code scanning. A finding is marked verified only against a CONFIRMED result from the verifier, not because the model says so; unverified findings have their severity capped.
- **Knowledge on tap.** Playbooks, CVE intelligence and an index of public bug-bounty writeups are retrieved when relevant, instead of hoping the model remembers.

## We test our own features, and publish the losses

Every new feature for the agent has to beat plain Claude on a blind benchmark: 15 purpose-built web apps with 3 hidden bugs each. A bug counts only if the agent extracts a random secret that exploiting it reveals. The rules are written down before the runs, and the answer keys stay sealed.

| Experiment | Bugs found | Compared with | Decision |
|---|---|---|---|
| Coverage tracker | 46.7% (63/135) | 37.0% (50/135) | Promising, not proven. **Not added** |
| Account containers | 14/45 | 15/45 | Stopped early. **Not added** |

The two rows used different versions of the test setup, so compare within a row, not between rows. We also found and published a flaw in our first setup, which had blocked about 21% of the agent's commands. The full log, mistakes included, is in [the pre-registration](benchmark/blind/PREREG-2026-12-21.md).

## Quick start

```bash
git clone https://github.com/roshansrikanth21/c0mr4de
cd c0mr4de
pip install -e ".[full,browser,osint,mcp]"
cp config/config.example.yaml config/config.yaml   # choose a model backend
```

```bash
python -m c0mr4de.cli ingest                       # load the playbooks
python -m c0mr4de.cli run "test http://localhost:3000 and verify every finding"
python -m c0mr4de.web.app                          # web UI at http://localhost:8800
```

Some scanners (nmap, ffuf, sqlmap, nikto and others) run through Docker. To ingest your own notes, set `C0MR4DE_NOTES_DIR`.

**Guides:** [Using c0mr4de](docs/USING.md) · [MCP setup](docs/mcp.md) · [Operator runbook](docs/OPERATOR-RUNBOOK.md) · [CWE coverage](docs/CWE-COVERAGE.md)

## How it works

```
 target + scope
      |
   recon  ->  exploit specialists  ->  validator  ->  report (.md + .sarif)
      ^               |                    |
      +-- blackboard -+            re-tests in code,
                                   drops what it can't confirm
```

| Folder | What's inside |
|---|---|
| `c0mr4de/agent` | Tool loop, model backends, loop and stall supervision |
| `c0mr4de/hivemind` | Specialists, blackboard, orchestration |
| `c0mr4de/verifier.py` | The checks that decide what counts as confirmed |
| `c0mr4de/tools` | Recon, web, browser, OSINT, CVE and reporting tools |
| `c0mr4de/mcp` | MCP server and approval gate |
| `playbooks` | Methodology by bug class, plus CTF categories |
| `benchmark` | Practice targets and the blind-test harness |

## Honest limits

- It is not a fine-tuned model. It gives a general model better tools, knowledge and checks.
- It misses bugs, hard ones especially. A clean report is not proof that a target is secure.
- Results depend heavily on the model. Small local models struggle with multi-step exploits.
- The blind-test apps and answer keys are not in this repo, because publishing them would spoil the test.

## Responsible use

Only test systems you own or have written permission to test. You are responsible for how you use this.

## License

[MIT](LICENSE)
