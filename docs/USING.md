# Using c0mr4de

## Install

1. In `dist\`, double-click **Install.cmd**. It needs no admin rights and only touches your own account.
2. Start **c0mr4de** from the Start menu or the desktop shortcut. A splash shows while the engine starts (about 5-10 s), then the console opens in its own window.
3. Closing the window stops the engine. Remove the app from **Settings > Apps > c0mr4de**. Your repo, sessions and reports stay.

After you change the code or move the repo, rebuild with `launcher\build_exe.ps1`.

## The screen, top to bottom

| Part | What it is for |
|---|---|
| **Status bar** | The current target and state (idle, running, compromised). |
| **setup** (top right) | Everything you set up once. The dot turns amber when something is missing. |
| **n0sc0pe** (top right) | Tells you where to look. See below. |
| **Tracker** | Shows where the run is (map, hunt, prove, report) and keeps three counts. **Proven bugs** are the ones that matter. **Leads** are not proven yet. **Problems** are steps that failed. Click a count to jump to its card. |
| **Feed** | The live run. Background steps fold into one grey line. Green cards are proven bugs. Red cards are errors. |
| **Task box + run** | Type a target or task, then press run. |

## n0sc0pe

n0sc0pe tells you where to look. It is drawn as a camera lens. The aperture opens wide while the agent hunts and snaps tight when it locks onto something, and focus brackets close in on it. A dotted line of sight runs to that card, and the caption says why. The strip under the lens shows the run's real numbers: requests sent, leads, and proven bugs.

| Word | Lens | Meaning | What you do |
|---|---|---|---|
| `NEEDS YOU` | red, aperture tight, `[ HOLD ]` | The model ran out of quota, a key was rejected, the target wants a login, or Docker is off. | Read the caption. It gives the fix in plain words. |
| `LOCKED ON` | green, aperture tight, `[ LOCK ]` | A bug was **proven** by code, not by the model's word. It stays locked on until you click. | Click n0sc0pe to jump to it. |
| `LEAD` | amber | Possible bugs are waiting for proof. | Nothing. The validator checks them. |
| `RECON` / `PROBE` / `VERIFY` / `REPORT` / `READ` / `RUN` | amber | What the agent is doing right now. | Nothing. It doesn't need you. |
| `reading` | amber | You are typing. | Press run when ready. |
| `ready` / `asleep` | grey | Nothing is running. The aperture closes after 3 idle minutes. | Type a target. |

It never looks busy unless the agent is actually working.

## Controls under the task box

| Control | What it does |
|---|---|
| **agent / hivemind** | **agent**: one agent works step by step. Cheap, and good for one bug class. **hivemind**: specialists (auth, injection, access control, business logic, client side) work in parallel, share one memory, and a validator keeps only proven bugs. |
| **Model picker** | The brain. **Recommended**: presets with your keys. **Hosted (free tier)**: GLM-5.3, Kimi K3.1, MiniMax M3.1, Qwen4, DeepSeek V4.1 Flash. **On this PC**: Ollama models of 7B and up. "show all models" lists everything. |
| **Rescan** (↻) | Look for newly installed local models again. |
| **not logged in / logged in** | Log into the target once, so c0mr4de can test the pages behind the login: (1) enter the login page URL, (2) log in in the window that opens, (3) press capture. Every request to that site then carries your session. There is also a paste fallback for a cookie or header. |
| **more** | **options**: a role (narrows the tools) and Teaching Mode (more narration; click a step to ask about it). **tools**: OSINT graph, attack-surface map, verify a finding by hand, raw traffic log, Intel Map (real disclosed bugs by class). **Attach**: drop a file, such as a screenshot or a request, for the agent to read. |

## setup (top right)

| Item | What it is |
|---|---|
| **system** | What is installed (Docker, the recon tools) and what is missing, with install commands. |
| **keys** | API keys for model providers. They are saved in `config/providers.json`, which git ignores. |
| **plugin** | Plugin Mode: lets Claude use c0mr4de. See below. |
| **companion** | Ask c0mr4de to explain one of its past runs. |
| **scan** | Scheduled hivemind runs against your programs. Findings are queued for you to review. |

## Using Claude as the brain (Plugin Mode)

Free models time out, run out of quota, and guess. Claude through your subscription costs nothing extra and is much stronger.

1. Open **setup > plugin**. Pick **Claude Code** (or **Claude Desktop**) and press write. It adds one `c0mr4de` entry to that app's MCP config and backs up the original first.
2. Restart Claude Code in the repo folder (Claude Desktop: restart the app).
3. Ask in plain words, for example: `use c0mr4de to pentest http://127.0.0.1:3000, verify every finding, write a report`.

Claude then calls c0mr4de's tools: recon, HTTP, the knowledge base, CVE intel, the verifier, and the report writer. The scope and approval gates still apply. Actions that need approval show up under **setup > plugin > pending**.

## Reading results

- Only bugs with **[CONFIRMED]** from the verifier are real. Everything else is a lead.
- Reports are saved to `workspace\report-<target>-<date>.md`, plus a `.sarif` file for GitHub code scanning.
- **more > traffic** shows every raw request and response, as evidence.

## Practice target

`labs/vulnshop` is an intentionally vulnerable app. Run it locally; never expose it. Log in with guest / guest. It has six planted bugs; the answer key is in `labs/vulnshop/ANSWERS.md`.
