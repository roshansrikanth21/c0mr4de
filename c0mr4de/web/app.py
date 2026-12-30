"""Minimalistic local web UI for c0mr4de.

- Chat interface, drag-drop file/image upload.
- Uploaded images are OCR'd automatically (EasyOCR) so their text is fed
  to the agent - "read what's in my screenshot".
- The agent's steps stream live to the browser over Server-Sent Events.

Run:  python -m c0mr4de.web.app   (then open http://127.0.0.1:8800)
Uses config/config.yaml for the backend, same as the CLI.
"""
from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import sys
import threading
from pathlib import Path

import yaml
from fastapi import FastAPI, UploadFile
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

import httpx
from fastapi import Body

from c0mr4de import modelscan, roles, stats
from c0mr4de.agent.backends import build_backend
from c0mr4de.agent.loop import AgentLoop
from c0mr4de.agent.prompts import SYSTEM_PROMPT
from c0mr4de.tools import build_default_registry
from c0mr4de.tools.files import WORKSPACE
from c0mr4de.tools.ocr import ocr_image
from c0mr4de.web import chats

REPO = Path(__file__).resolve().parent.parent.parent
STATIC = Path(__file__).resolve().parent / "static"
UPLOADS = WORKSPACE / "uploads"
UPLOADS.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="c0mr4de")

# Where the live model choice is stored. Separate from config.yaml so switching
# models in the UI never rewrites the hand-maintained (and gitignored) config.
_STATE = REPO / "config" / "runtime.json"


def _read_cfg() -> dict:
    path = REPO / "config" / "config.yaml"
    if not path.exists():       # fresh clone: start on the example settings instead of crashing
        path = REPO / "config" / "config.example.yaml"
    cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    try:                                   # make UI-configured provider keys selectable everywhere
        from c0mr4de import providers
        cfg = providers.merge_presets(cfg)
    except Exception:  # noqa: BLE001
        pass
    return cfg


def _runtime_state() -> dict:
    try:
        return json.loads(_STATE.read_text())
    except Exception:  # noqa: BLE001
        return {}


def _active_model_name(cfg: dict) -> str | None:
    """The model the UI last selected (discovered or preset), else the config's
    default, else None."""
    st = _runtime_state()
    return st.get("active_name") or st.get("active_model") or cfg.get("active_model")


def _active_backend_cfg(cfg: dict) -> dict:
    """Resolve the backend block to build from: the selected model's saved
    backend (any discovered or preset model), then a named `models:` preset,
    then the legacy single `backend:` block."""
    st = _runtime_state()
    if isinstance(st.get("active_backend"), dict):
        b = dict(st["active_backend"])
        url = str(b.get("base_url", "")).rstrip("/")
        if url and b.get("api_key") in (None, "", "local") and not any(
                h in url for h in ("localhost", "127.0.0.1", "0.0.0.0")):
            # hosted model saved without its key (older discovery bug): borrow the
            # key from the preset that points at the same endpoint
            for m in (cfg.get("models") or {}).values():
                if isinstance(m, dict) and str(m.get("base_url", "")).rstrip("/") == url and m.get("api_key"):
                    b["api_key"] = m["api_key"]
                    break
        return b
    name = cfg.get("active_model")
    models = cfg.get("models") or {}
    if name and name in models:
        return models[name]
    return cfg["backend"]


def _load_backend():
    return build_backend(_active_backend_cfg(_read_cfg()))


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(str(STATIC / "favicon.ico"), media_type="image/x-icon")


@app.get("/")
def index():
    return FileResponse(str(STATIC / "index.html"))


@app.post("/upload")
async def upload(file: UploadFile):
    dest = UPLOADS / file.filename
    dest.write_bytes(await file.read())
    is_image = dest.suffix.lower() in (".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif")
    extracted = ocr_image(str(dest)) if is_image else ""
    return {"path": str(dest), "is_image": is_image, "ocr": extracted}


# --- conversation management ---
@app.get("/chats")
def chats_list():
    return chats.list_chats()


@app.get("/suggest-history")
def suggest_history(scope: str = "main"):
    """Ghost-text source: past user inputs, scoped to the companion's own
    questions ('companion') or everything else ('main'). No model call - the
    frontend prefix-matches this list client-side for instant suggestions."""
    want_mentor = scope == "companion"
    return {"items": chats.all_user_inputs(lambda r: (r == "mentor") == want_mentor)}


@app.post("/chats/new")
def chats_new(role: str = Body("general", embed=True)):
    return chats.new_chat(role=role if role in roles.ROLES else "general")


@app.post("/chats/{chat_id}/role")
def chats_set_role(chat_id: str, role: str = Body(..., embed=True)):
    if role not in roles.ROLES:
        return {"error": f"unknown role: {role}"}
    ok = chats.set_role(chat_id, role)
    return {"set": ok, "role": role, "digest": roles.role_digest(role, build_default_registry())}


@app.get("/roles")
def roles_list():
    reg = build_default_registry()
    return {"roles": [roles.role_digest(n, reg) for n in roles.role_names()]}


@app.get("/chats/{chat_id}")
def chats_get(chat_id: str):
    return chats.get_chat(chat_id) or {"error": "not found"}


@app.delete("/chats/{chat_id}")
def chats_delete(chat_id: str):
    return {"deleted": chats.delete_chat(chat_id)}


@app.post("/chats/{chat_id}/rename")
def chats_rename(chat_id: str, title: str = Body(..., embed=True)):
    return {"renamed": chats.rename_chat(chat_id, title)}


@app.get("/stats")
def stats_get():
    from c0mr4de.tools import cache
    snap = stats.snapshot()
    if isinstance(snap, dict):
        snap["cache"] = cache.stats()      # recon-tool cache hit-rate for the Efficiency panel
    return snap


@app.get("/auth")
def auth_status():
    from c0mr4de import auth
    return {"hosts": auth.status()}


@app.post("/auth")
def auth_set(host: str = Body(..., embed=True), cookie: str = Body("", embed=True),
             header: str = Body("", embed=True)):
    from c0mr4de import auth
    hdrs = {}
    if header:
        k, _, v = header.partition(":")
        hdrs[k.strip()] = v.strip()
    h = auth.set_auth(host, cookie=cookie, headers=hdrs)
    return {"set": h, "hosts": auth.status()}


@app.post("/auth/clear")
def auth_clear(host: str = Body("", embed=True)):
    from c0mr4de import auth
    auth.clear_auth(host or None)
    return {"hosts": auth.status()}


# Operator login window: a real browser the human logs in with; c0mr4de only
# captures the resulting session (never credentials, never values back out).
@app.post("/auth/login-window")
def login_window_open(url: str = Body(..., embed=True)):
    from c0mr4de import loginbrowser
    return loginbrowser.open_login(url)


@app.post("/auth/login-window/capture")
def login_window_capture():
    from c0mr4de import loginbrowser
    return loginbrowser.capture()


@app.post("/auth/login-window/close")
def login_window_close():
    from c0mr4de import loginbrowser
    return loginbrowser.close()


@app.get("/auth/login-window")
def login_window_status():
    from c0mr4de import loginbrowser
    return loginbrowser.status()


@app.get("/scope")
def scope_get():
    from c0mr4de import scope
    return {"brief": scope.brief()}


@app.post("/scope")
def scope_set(in_scope: str = Body("", embed=True), out_scope: str = Body("", embed=True),
              focus: str = Body("", embed=True)):
    from c0mr4de import scope
    try:
        scope.set_scope(in_scope=[s for s in in_scope.split(",") if s.strip()],
                        out_of_scope=[s for s in out_scope.split(",") if s.strip()], focus=focus)
    except ValueError as exc:
        return {"error": str(exc), "brief": scope.brief()}
    return {"brief": scope.brief()}


@app.post("/scope/clear")
def scope_clear():
    from c0mr4de import scope
    scope.clear_scope()
    return {"brief": ""}


# known free-tier limits, shown in settings (informational)
_LIMITS = {
    "groq": "free: ~8k tokens/min, ~200k tokens/day (per model)",
    "gemini": "free: generous TPM, limited requests/day (varies by model)",
    "ollama": "local: no quota - bound only by your hardware",
    "anthropic": "paid: usage-billed, no hard cap",
}


def _limit_for(name: str) -> str:
    for k, v in _LIMITS.items():
        if k in name.lower():
            return v
    return "unknown"


# Curated picker: only models that can actually drive an agent (strong tool-calling
# chat models). Embedding / guard / vision / translation / tiny / not-installed
# entries are hidden unless the UI asks for all=1.
# Hosted endpoints list hundreds of models; show only the handful that are worth
# driving a pentest agent with (strong tool-calling, big context). Exact ids.
_SERVED_KEEP = {
    "z-ai/glm-5.3-flash", "moonshotai/kimi-k3.1-pro", "minimaxai/minimax-m3.1-flash",
    "qwen/qwen4-35b-a3b", "deepseek-ai/deepseek-v4.1-flash", "zai-org/glm-5.3",
}


def _worth_showing(e: dict, local_models: set[str]) -> bool:
    src, b = e["source"], e.get("backend") or {}
    model = str(b.get("model", "")).lower()
    if src == "preset":
        url = str(b.get("base_url") or b.get("host") or e.get("endpoint") or "").lower()
        local = any(h in url for h in ("localhost", "127.0.0.1", "0.0.0.0")) or b.get("type") == "ollama"
        return (not local) or model in local_models
    if src == "ollama":
        if re.search(r"embed|:cloud|cloud$", model):
            return False
        m = re.match(r"([\d.]+)\s*(GB|MB|B)\b", str(e.get("detail", "")))
        size_gb = (float(m.group(1)) / {"GB": 1, "MB": 1024, "B": 1024 ** 3}[m.group(2)]) if m else 99
        return size_gb >= 3.5          # ~7B+ params; smaller models cannot run the tool loop reliably
    return model in _SERVED_KEEP


@app.get("/models")
def models_list(all: int = 0):
    """Models actually available on THIS device - discovered live (Ollama +
    local OpenAI-compatible servers) plus any config.yaml presets - and which
    one is active. Re-scans on every call, so it reflects the current machine."""
    cfg = _read_cfg()
    found = modelscan.discover_models(cfg)
    active = _active_model_name(cfg)
    total = len(found)
    if not all:
        local = {str((e.get("backend") or {}).get("model", "")).lower() for e in found if e["source"] == "ollama"}
        found = [e for e in found if _worth_showing(e, local)]
    return {"active": active, "total": total, "curated": not all,
            "models": [{"name": e["name"], "label": e["label"], "source": e["source"],
                        "type": e["backend"].get("type"), "model": e["backend"].get("model", "?"),
                        "endpoint": e["endpoint"], "detail": e.get("detail", "")}
                       for e in found]}


@app.post("/models/active")
def models_set(name: str = Body(..., embed=True)):
    """Switch the active model to any discovered or preset model. Its backend is
    saved so the choice survives; takes effect on the next run - no restart."""
    cfg = _read_cfg()
    entry = modelscan.find_entry(name, cfg)
    if not entry:
        return {"error": f"model not found on this device: {name}"}
    _STATE.write_text(json.dumps({"active_name": name, "active_backend": entry["backend"]}),
                      encoding="utf-8")
    return {"ok": True, "active": name}


@app.get("/settings")
def settings_get():
    cfg = _read_cfg()
    b = _active_backend_cfg(cfg)
    members = b.get("chain", [b]) if b.get("type") == "rotating" else [b]
    out = []
    for m in members:
        name = m.get("model", m.get("type", "?"))
        base = m.get("base_url", m.get("host", "local"))
        reachable = None
        try:
            if m.get("type") == "ollama":
                httpx.get((m.get("host", "http://localhost:11434")) + "/api/tags", timeout=3)
                reachable = True
            elif m.get("base_url"):
                # /models is a cheap auth-checked probe on OpenAI-compatible providers
                r = httpx.get(m["base_url"].rstrip("/") + "/models",
                              headers={"Authorization": f"Bearer {m.get('api_key','')}"}, timeout=5)
                reachable = r.status_code == 200
        except Exception:  # noqa: BLE001
            reachable = False
        out.append({"model": name, "endpoint": base, "limits": _limit_for(name + " " + base),
                    "reachable": reachable, "key_set": bool(m.get("api_key"))})
    registry = build_default_registry()
    return {"mode": b.get("type", "single"), "chain": out, "tools": registry.names(),
            "tool_count": len(registry.names())}


# --- system / setup status: what's configured, what's missing, how to fix it ---

_PROVIDER_LINKS = {
    "opencode.ai": ("OpenCode Zen", "https://opencode.ai/auth"),
    "z.ai": ("Z.ai (GLM)", "https://z.ai/manage-apikey/apikey-list"),
    "nvidia.com": ("NVIDIA NIM", "https://build.nvidia.com"),
    "deepseek.com": ("DeepSeek", "https://platform.deepseek.com/api_keys"),
    "openrouter.ai": ("OpenRouter", "https://openrouter.ai/keys"),
    "featherless.ai": ("Featherless", "https://featherless.ai"),
    "groq.com": ("Groq", "https://console.groq.com/keys"),
    "googleapis.com": ("Google AI Studio", "https://aistudio.google.com/apikey"),
}


def _provider_for(base_url: str):
    for host, (name, link) in _PROVIDER_LINKS.items():
        if host in (base_url or ""):
            return name, link
    return "this provider", None


def _is_local_url(url: str) -> bool:
    return any(h in (url or "") for h in ("localhost", "127.0.0.1", "[::1]"))


def _has_playwright() -> bool:
    try:
        import playwright  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def _docker_up_fast() -> bool:
    """Docker reachability bounded to 3s so /system stays snappy. envcheck's own
    _docker_up uses a longer timeout for the CLI doctor; here responsiveness wins."""
    import shutil
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=3).returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _probe_backend(b: dict):
    """(reachable, {todo, link}) for the active backend."""
    try:
        if b.get("type") == "ollama":
            httpx.get((b.get("host", "http://localhost:11434")) + "/api/tags", timeout=3)
            return True, {}
        if b.get("base_url"):
            r = httpx.get(b["base_url"].rstrip("/") + "/models",
                          headers={"Authorization": f"Bearer {b.get('api_key', '')}"}, timeout=6)
            if r.status_code == 200:
                return True, {}
            prov, link = _provider_for(b["base_url"])
            return False, {"todo": f"The {prov} endpoint returned HTTP {r.status_code} - check the api_key "
                                   f"in config.yaml for this model.", "link": link}
    except Exception:  # noqa: BLE001
        pass
    if b.get("type") == "ollama":
        return False, {"todo": "Ollama isn't reachable. Run `ollama serve`, then `ollama pull "
                               f"{b.get('model', 'qwen2.5-coder:7b')}`.", "link": "https://ollama.com/download"}
    prov, link = _provider_for(b.get("base_url", ""))
    return False, {"todo": f"Can't reach {prov}. Add or fix the api_key for this model in config.yaml, "
                           f"or start its local server.", "link": link}


_sys_cache: dict = {"t": 0.0, "data": None}


@app.get("/system")
def system_status(fresh: bool = False):
    """Everything the operator needs to see at a glance: what's configured, what's
    missing, exactly how to fix each gap (with links), and where c0mr4de is working.
    Cached for a few seconds so the page-load probe and opening the panel don't both
    re-run the slow reachability checks; the panel's 'recheck' passes fresh=1."""
    import shutil
    import time
    from concurrent.futures import ThreadPoolExecutor

    if not fresh and _sys_cache["data"] is not None and (time.time() - _sys_cache["t"]) < 12:
        return _sys_cache["data"]

    from c0mr4de.tools.envcheck import _ollama_up
    cfg = _read_cfg()
    b = _active_backend_cfg(cfg)
    active = _active_model_name(cfg)
    # the three slow probes (model reachability, ollama, docker) run concurrently and
    # bounded, so the whole endpoint answers in a few seconds even when nothing is up.
    with ThreadPoolExecutor(max_workers=3) as ex:
        f_reach, f_ol, f_dk = ex.submit(_probe_backend, b), ex.submit(_ollama_up), ex.submit(_docker_up_fast)
        reach, why = f_reach.result()
        ol, dk = f_ol.result(), f_dk.result()
    checks = [{
        "label": f"Active model - {active or '(none set)'}",
        "level": "ok" if reach else "error",
        "detail": f"{b.get('type')} - {b.get('base_url') or b.get('host') or 'local'}",
        "todo": None if reach else why.get("todo"), "link": None if reach else why.get("link"),
    }]
    # hosted presets missing an api key
    for name, m in (cfg.get("models") or {}).items():
        if m.get("type") in ("openai_compatible", "anthropic"):
            base, key = m.get("base_url", ""), str(m.get("api_key", "")).strip()
            if not _is_local_url(base) and key in ("", "...", "<your-key>", "YOUR_KEY"):
                prov, link = _provider_for(base)
                checks.append({"label": f"Preset '{name}' - no API key", "level": "warn",
                               "detail": f"{prov} model, key not set",
                               "todo": f"Get a key from {prov}, then set it under models.{name}.api_key in config.yaml.",
                               "link": link})
    checks.append({"label": "Ollama (local models)", "level": "ok" if ol else "warn",
                   "detail": "running" if ol else "not running",
                   "todo": None if ol else "Run `ollama serve` (and `ollama pull qwen2.5-coder:7b`).",
                   "link": None if ol else "https://ollama.com/download"})
    checks.append({"label": "Docker (containerized recon tools)", "level": "ok" if dk else "warn",
                   "detail": "running" if dk else "not running",
                   "todo": None if dk else "Start Docker Desktop to run katana/naabu/nuclei from images (optional - native installs also work).",
                   "link": None if dk else "https://www.docker.com/products/docker-desktop/"})
    for tool, hint, link in [
        ("nuclei", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "https://github.com/projectdiscovery/nuclei"),
        ("nmap", "Install nmap for port/service scanning.", "https://nmap.org/download"),
        ("sqlmap", "pip install sqlmap-dev, or clone the repo.", "https://sqlmap.org"),
        ("semgrep", "pip install semgrep (for source-audit).", "https://semgrep.dev"),
        ("interactsh-client", "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest (blind/OOB vulns).", "https://github.com/projectdiscovery/interactsh"),
    ]:
        ok = shutil.which(tool) is not None
        checks.append({"label": tool, "level": "ok" if ok else "warn",
                       "detail": "installed" if ok else "not found (optional)",
                       "todo": None if ok else hint, "link": None if ok else link})
    pw = _has_playwright()
    checks.append({"label": "Playwright (execution-confirmed XSS)", "level": "ok" if pw else "warn",
                   "detail": "installed" if pw else "not installed",
                   "todo": None if pw else "pip install playwright && playwright install chromium",
                   "link": None if pw else "https://playwright.dev/python/docs/intro"})
    summary = {lvl: sum(1 for c in checks if c["level"] == lvl) for lvl in ("ok", "warn", "error")}
    result = {"checks": checks, "summary": summary,
              "paths": {"workspace": str(WORKSPACE), "repo": str(REPO),
                        "config": str(REPO / "config" / "config.yaml")},
              "active_model": active, "reachable": reach}
    _sys_cache.update(t=time.time(), data=result)
    return result


@app.get("/providers")
def providers_list(probe: bool = False):
    """Provider cards for the setup UI: spec + get-key link + whether a key is set
    (+ optional live reachability probe)."""
    from c0mr4de import providers
    return {"providers": providers.status(probe=probe)}


@app.post("/providers/key")
def providers_key(provider: str = Body(..., embed=True), key: str = Body("", embed=True)):
    """Save (or clear, if key is empty) a provider API key to the gitignored
    config/providers.json, then test reachability. config.yaml is never touched."""
    from c0mr4de import providers
    if provider not in providers.PROVIDERS:
        return {"error": f"unknown provider '{provider}'"}
    providers.save_key(provider, key)
    return {"ok": True, "provider": provider, "configured": bool(key.strip()),
            "reachable": providers.test_reachable(provider) if key.strip() else None}


@app.get("/intel-map/stats")
def intel_map_stats():
    """Full class list (name+count, small) for the Intel Map panel's browse/search grid."""
    from c0mr4de.tools import intelmap
    data = intelmap.stats()
    if data is None:
        return {"error": "not built", "todo": "c0mr4de intel-map --ingest"}
    return data


@app.get("/intel-map/class")
def intel_map_class(name: str, limit: int = 30):
    """Real disclosed writeups for one bug class - the Intel Map's drill-down view."""
    from c0mr4de.tools import intelmap
    detail = intelmap.class_detail(name, limit=limit)
    if detail is None:
        return {"error": f"no match for '{name}'"}
    return detail


@app.get("/plugin-mode/status")
def plugin_mode_status(in_scope: str = "", out_scope: str = "", focus: str = ""):
    """Everything the Plugin Mode panel needs: tool count, current scope/arm
    state, and per-target (Claude Desktop/Code, OpenCode) config detection +
    paste-ready snippets. Never echoes an existing third-party config's content
    (see pluginmode.describe's docstring) - only whether it's there."""
    from c0mr4de import pluginmode
    return pluginmode.status(in_scope, out_scope, focus)


@app.get("/plugin-mode/approvals")
def plugin_mode_approvals():
    """Pending MCP active-action receipts (tool, target, action class, time
    left) for the Plugin Mode panel - the reviewable detail behind its count."""
    from c0mr4de import pluginmode
    return {"approvals": pluginmode.list_approvals()}


@app.post("/plugin-mode/approvals/{approval_id}/approve")
def plugin_mode_approve(approval_id: str):
    from c0mr4de import pluginmode
    return pluginmode.approve_request(approval_id)


@app.post("/plugin-mode/approvals/{approval_id}/deny")
def plugin_mode_deny(approval_id: str):
    from c0mr4de import pluginmode
    return pluginmode.deny_request(approval_id)


@app.post("/plugin-mode/write")
def plugin_mode_write(target: str = Body(..., embed=True), in_scope: str = Body("", embed=True),
                       out_scope: str = Body("", embed=True), focus: str = Body("", embed=True)):
    """Merge the c0mr4de MCP entry into TARGET's real config file (backs up the
    original first; never touches any other key in that file)."""
    from c0mr4de import pluginmode
    if target not in pluginmode.TARGETS:
        return {"error": f"unknown target '{target}'"}
    return pluginmode.write_config(target, in_scope, out_scope, focus)


@app.get("/schedule/status")
def schedule_status():
    """Continuous-scan panel state: running flag + each configured program's
    enabled/last-run/due status. Reads config/programs.yaml fresh each call."""
    from c0mr4de import scheduler
    return scheduler.status()


@app.post("/schedule/start")
def schedule_start():
    from c0mr4de import scheduler
    return {"status": scheduler.start()}


@app.post("/schedule/stop")
def schedule_stop():
    from c0mr4de import scheduler
    return {"status": scheduler.stop()}


@app.get("/review-queue")
def review_queue_list():
    """Every report the scheduler has produced, newest first - pending ones are
    what need a human look before anything is ever submitted anywhere."""
    from c0mr4de import reviewqueue
    return {"items": reviewqueue.list_all()}


@app.post("/review-queue/{review_id}/mark")
def review_queue_mark(review_id: str, decision: str = Body(..., embed=True)):
    from c0mr4de import reviewqueue
    ok, msg = reviewqueue.mark(review_id, decision)
    return {"ok": ok, "message": msg}


@app.post("/reveal")
def reveal(path: str = Body(..., embed=True)):
    """Open a c0mr4de-produced file or folder in the OS file explorer. Scoped to the
    workspace/repo so the UI can only reveal c0mr4de's own paths."""
    p = Path(path)
    if not p.is_absolute():
        p = WORKSPACE / path
    try:
        p = p.resolve()
    except Exception:  # noqa: BLE001
        return {"error": "bad path"}
    roots = [WORKSPACE.resolve(), REPO.resolve()]
    if not any(str(p) == str(r) or str(p).startswith(str(r) + os.sep) for r in roots):
        return {"error": "path is outside the c0mr4de workspace"}
    if not p.exists():
        return {"error": "path not found"}
    try:
        if sys.platform == "win32":
            if p.is_file():
                subprocess.Popen(["explorer", "/select,", str(p)])
            else:
                subprocess.Popen(["explorer", str(p)])
        elif sys.platform == "darwin":
            subprocess.Popen(["open", "-R", str(p)] if p.is_file() else ["open", str(p)])
        else:
            subprocess.Popen(["xdg-open", str(p.parent if p.is_file() else p)])
        return {"ok": True, "path": str(p)}
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}


# active runs, keyed by chat_id, so a Stop button can cancel them
_cancel: dict[str, threading.Event] = {}


@app.post("/stop/{chat_id}")
def stop_run(chat_id: str):
    ev = _cancel.get(chat_id)
    if ev:
        ev.set()
        return {"stopping": True}
    return {"stopping": False}


def _extract_target(text: str) -> str:
    m = re.search(r"https?://[^\s'\"]+|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", text or "")
    return m.group(0) if m else text[:60]


_TEACH_ADDENDUM = (
    "\n\nTeaching Mode is ON. The operator is watching live to learn, not just collecting results, so make each "
    "reasoning note before a tool call a little richer than usual: name the underlying technique or "
    "vulnerability class in plain terms, and if there was a reasonable alternative approach, say what it "
    "was and why you picked this one instead. Still one paragraph, not a lecture."
)


def _agent_sys_prompt(role: str, teach: bool) -> str:
    focus = roles.role_focus(role)
    sys_prompt = f"{SYSTEM_PROMPT}\n\n## Active role: {role}\n{focus}" if focus else SYSTEM_PROMPT
    return sys_prompt + _TEACH_ADDENDUM if teach else sys_prompt


@app.get("/hivemind/agents")
def hivemind_agents():
    """The specialist roster for the UI's per-agent fire-off picker."""
    from c0mr4de.hivemind.agents import PHASES
    from c0mr4de.hivemind.orchestrator import ALWAYS_ON
    return [{"name": p.name, "domain": p.domain, "phase": p.phase, "always_on": p.name in ALWAYS_ON}
            for group in PHASES for p in group]


@app.get("/run")
def run(task: str, chat_id: str = "", mode: str = "agent", teach: bool = False, agents: str = "",
        runs: int = 1):
    """Stream steps as SSE. mode='agent' (single loop) or 'hivemind' (recon->exploit->report).
    teach=True adds pedagogical depth to agent mode's reasoning narration (hivemind's
    parallel specialist streams need their own teaching-mode design - not done yet)."""
    events: queue.Queue = queue.Queue()
    collected: list = []
    cancel = threading.Event()
    if chat_id:
        _cancel[chat_id] = cancel

    def on_event(kind, data):
        events.put({"kind": kind, "data": data})
        if kind in ("thought", "tool_call", "tool_result", "final", "finding", "agent_start", "agent_done",
                    "run", "aggregate"):
            collected.append({"kind": kind, "data": data})

    def worker():
        try:
            # Tag this run thread so every HTTP request the agent makes is recorded
            # into the Traffic/Repeater log under this chat (see web/traffic.py).
            from c0mr4de.web import traffic
            traffic.set_current_chat(chat_id or None)
            if chat_id:
                chats.append_turn(chat_id, "user", task)
            backend = _load_backend()
            events.put({"kind": "backend", "data": {"name": backend.name}})
            # This chat's role scopes the toolset and the methodology focus.
            doc = chats.get_chat(chat_id) if chat_id else None
            role = (doc or {}).get("role", "general")
            events.put({"kind": "role", "data": {"name": role, "label": roles.get_role(role)["label"]}})
            if mode == "hivemind":
                from c0mr4de.hivemind.orchestrator import Hivemind
                only = [a for a in agents.split(",") if a.strip()] if agents else None
                n_runs = max(1, min(int(runs or 1), 5))   # multi-run aggregation, capped
                bb = Hivemind(on_event=on_event, should_stop=cancel.is_set, only=only).run_many(
                    _extract_target(task), task, runs=n_runs)
                c = bb.counts()
                result = ((f"Merged {n_runs} runs. " if n_runs > 1 else "") +
                          f"Hivemind complete - {c['confirmed']} CONFIRMED finding(s), "
                          f"{c['leads']} unverified lead(s), {c['surface']} surface item(s). "
                          f"Only confirmed findings were written to the report.")
                events.put({"kind": "final", "data": {"text": result}})
            else:
                recap = chats.prior_context(chat_id) if chat_id else ""
                full_task = f"{task}\n\n[earlier in this session]\n{recap}" if recap else task
                registry = roles.filter_registry(build_default_registry(), role)
                sys_prompt = _agent_sys_prompt(role, teach)
                loop = AgentLoop(backend=backend, tools=registry, verbose=False,
                                 on_event=on_event, should_stop=cancel.is_set, system_prompt=sys_prompt)
                result = loop.run(full_task)
            if chat_id:
                chats.append_turn(chat_id, "summary", result, collected)
        except Exception as exc:  # noqa: BLE001
            events.put({"kind": "error", "data": {"text": str(exc)}})
        finally:
            _cancel.pop(chat_id, None)
            events.put({"kind": "done", "data": {}})

    threading.Thread(target=worker, daemon=True).start()

    def stream():
        while True:
            ev = events.get()
            yield f"data: {json.dumps(ev)}\n\n"
            if ev["kind"] == "done":
                break

    return StreamingResponse(stream(), media_type="text/event-stream")


# ---- drive mode ---------------------------------------------------------------
# An outside brain (Claude Code in Plugin Mode) runs c0mr4de's tools INSIDE this
# engine - same scope gate, same approval gate, same captured login sessions, same
# traffic log - and every open window that is watching streams the calls, so the
# activity feed and n0sc0pe follow the outside brain exactly like a normal run.
# The engine binds 127.0.0.1 only, so only programs on this machine can drive it.
_drive_lock = threading.Lock()
_drive: dict = {"chat_id": "", "task": "", "subs": [], "collected": [], "registry": None, "active": False}
_DRIVE_KEEP = ("thought", "tool_call", "tool_result", "final", "finding")


def _drive_emit(kind: str, data: dict) -> None:
    ev = {"kind": kind, "data": data}
    with _drive_lock:
        if kind in _DRIVE_KEEP:
            _drive["collected"].append(ev)
        subs = list(_drive["subs"])
    for q in subs:
        q.put(ev)


@app.post("/drive/start")
def drive_start(task: str = Body(..., embed=True), driver: str = Body("Claude Code", embed=True)):
    """Begin a driven session: creates a saved chat and tells watching windows."""
    doc = chats.new_chat(role="general")
    with _drive_lock:
        _drive.update(chat_id=doc["id"], task=task, collected=[], active=True,
                      registry=build_default_registry())
    chats.append_turn(doc["id"], "user", task)
    _drive_emit("drive_start", {"chat_id": doc["id"], "task": task, "driver": driver})
    _drive_emit("backend", {"name": driver})
    return {"chat_id": doc["id"], "armed": gate_mod().is_armed()}


def gate_mod():
    from c0mr4de.mcp import gate
    return gate


@app.post("/drive/say")
def drive_say(text: str = Body(..., embed=True)):
    """The driver's reasoning note before its next tool call (shown like a thought)."""
    _drive_emit("thought", {"step": len(_drive["collected"]), "text": text})
    return {"ok": True}


@app.post("/drive/tool")
def drive_tool(name: str = Body(..., embed=True), args: dict = Body({}, embed=True),
               approval_id: str = Body("", embed=True)):
    """Run one c0mr4de tool exactly the way Plugin Mode does: normalize args, then
    the scope + approval gate, then the tool - with this engine's login sessions."""
    if not _drive["active"]:
        return {"ok": False, "result": "no driven session - POST /drive/start first"}
    gate = gate_mod()
    tool = _drive["registry"].get(name)
    if tool is None:
        return {"ok": False, "result": f"unknown tool: {name}"}
    a = tool.normalize_args(dict(args or {}))
    ok, reason = gate.guard(name, a, approval_id or None)
    _drive_emit("tool_call", {"name": name, "arguments": a})
    if not ok:
        _drive_emit("tool_result", {"name": name, "result": reason})
        return {"ok": False, "result": reason}
    from c0mr4de.web import traffic
    traffic.set_current_chat(_drive["chat_id"] or None)
    try:
        result = str(tool.run(**a))
    except Exception as exc:  # noqa: BLE001
        result = f"TOOL ERROR ({name}): {exc}"
    _drive_emit("tool_result", {"name": name, "result": result})
    return {"ok": True, "result": result}


@app.post("/drive/end")
def drive_end(summary: str = Body("", embed=True)):
    with _drive_lock:
        cid, collected = _drive["chat_id"], list(_drive["collected"])
        _drive["active"] = False
    if summary:
        _drive_emit("final", {"text": summary})
    if cid:
        chats.append_turn(cid, "summary", summary or "Driven session ended.", collected)
    _drive_emit("done", {})
    return {"ok": True, "chat_id": cid}


@app.post("/drive/arm")
def drive_arm(minutes: float = Body(60, embed=True)):
    """Operator-only (the window's button): let in-scope active tools run without a
    per-call approval for a time window. The driver never calls this itself."""
    return {"armed": True, "detail": gate_mod().arm(max(1.0, min(float(minutes), 240.0)))}


@app.get("/drive/status")
def drive_status():
    return {"active": _drive["active"], "chat_id": _drive["chat_id"], "task": _drive["task"],
            "armed": gate_mod().is_armed(), "calls": sum(1 for e in _drive["collected"] if e["kind"] == "tool_call")}


@app.get("/drive/stream")
def drive_stream():
    """SSE for a watching window. Replays the current session, then streams live."""
    q: queue.Queue = queue.Queue()
    with _drive_lock:
        if _drive["active"]:
            q.put({"kind": "drive_start", "data": {"chat_id": _drive["chat_id"], "task": _drive["task"]}})
            for ev in _drive["collected"]:
                q.put(ev)
        _drive["subs"].append(q)

    def stream():
        try:
            while True:
                try:
                    ev = q.get(timeout=15)
                except queue.Empty:
                    yield ": keepalive\n\n"
                    continue
                yield f"data: {json.dumps(ev)}\n\n"
        finally:
            with _drive_lock:
                if q in _drive["subs"]:
                    _drive["subs"].remove(q)

    return StreamingResponse(stream(), media_type="text/event-stream")


_REPORT_RE = re.compile(r"^report-[^/\\]+\.(?:md|sarif)$")


def _safe_report_path(name: str) -> Path:
    if not _REPORT_RE.match(name):
        raise ValueError("invalid report name")
    p = (WORKSPACE / name).resolve()
    if p.parent != WORKSPACE.resolve() or not p.is_file():
        raise ValueError("not found")
    return p


@app.get("/lab")
def lab_snapshot():
    """Benchmark results in plain numbers (read-only, no answer keys)."""
    from c0mr4de import lab
    return lab.snapshot()


@app.get("/reports")
def reports_list():
    files = sorted(WORKSPACE.glob("report-*.md"), key=lambda f: f.stat().st_mtime, reverse=True)
    out = []
    for f in files:
        sarif = f.with_suffix(".sarif")
        out.append({"name": f.name, "mtime": f.stat().st_mtime, "size": f.stat().st_size,
                    "sarif_name": sarif.name if sarif.is_file() else None})
    return out


@app.get("/reports/{name}")
def reports_get(name: str):
    try:
        p = _safe_report_path(name)
    except ValueError:
        return {"error": "not found"}
    return {"name": name, "content": p.read_text(encoding="utf-8", errors="replace")}


@app.get("/reports/{name}/download")
def reports_download(name: str):
    try:
        p = _safe_report_path(name)
    except ValueError:
        return {"error": "not found"}
    media_type = "application/sarif+json" if p.suffix in (".sarif", ".json") else "text/markdown"
    return FileResponse(str(p), media_type=media_type, filename=name)


@app.post("/verify")
def verify_route(payload: dict = Body(...)):
    """Deterministically verify one finding and return the structured verdict.
    Runs the hard-signal check in code (no model) - CONFIRMED only when proven."""
    from c0mr4de.verifier import parse_http_request, verify
    base = payload.get("base_scheme") or "https"
    try:
        raw = (payload.get("request") or "").strip()
        if raw:
            req = parse_http_request(raw, base)
        elif (payload.get("url") or "").strip():
            req = {"method": (payload.get("method") or "GET").upper(), "url": payload["url"],
                   "headers": payload.get("headers") or {}, "body": payload.get("body") or ""}
        else:
            return {"error": "provide `request` (a raw HTTP request) or `url`."}
        ctrl = (parse_http_request(payload["control_request"], base)
                if (payload.get("control_request") or "").strip() else None)
        state = (parse_http_request(payload["state_request"], base)
                 if (payload.get("state_request") or "").strip() else None)
    except ValueError as exc:
        return {"error": f"could not parse the request: {exc}"}
    vd = verify(payload.get("claim") or "auto", req, point=payload.get("point") or "",
                state_request=state, state_marker=payload.get("state_marker") or "",
                control_request=ctrl, field_name=payload.get("field") or "", value=payload.get("value") or "",
                victim_marker=payload.get("victim_marker") or "")
    return vd.to_dict()


# --- Traffic / Repeater: Burp-style HTTP history + operator-driven resend ---

@app.get("/traffic/{chat_id}")
def traffic_history(chat_id: str):
    """HTTP history for a chat: every request/response the agent sent, newest
    first. The 'live observe' feed - poll this while a run is in flight."""
    from c0mr4de.web import traffic
    return {"entries": traffic.history(chat_id)}


@app.get("/traffic/{chat_id}/entry/{entry_id}")
def traffic_entry(chat_id: str, entry_id: int):
    """Full raw request + raw response for one history entry (the Repeater seed)."""
    from c0mr4de.web import traffic
    e = traffic.entry(chat_id, entry_id)
    return e or {"error": "not found"}


@app.post("/traffic/{chat_id}/clear")
def traffic_clear(chat_id: str):
    from c0mr4de.web import traffic
    return {"cleared": traffic.clear(chat_id)}


@app.post("/traffic/resend")
def traffic_resend(raw_request: str = Body(..., embed=True), base_scheme: str = Body("https", embed=True),
                   chat_id: str = Body("", embed=True)):
    """Replay an operator-edited raw HTTP request directly (not through the agent),
    scope-enforced. Returns the raw response - the Repeater's edit-resend loop."""
    from c0mr4de.web import traffic
    return traffic.resend(raw_request, base_scheme=base_scheme, chat_id=chat_id or None)


@app.post("/traffic/assist")
def traffic_assist(question: str = Body(..., embed=True), request_text: str = Body("", embed=True),
                   response_text: str = Body("", embed=True)):
    """One-shot AI assist for the Repeater: the operator asks a question about the
    request/response in front of them and gets a single answer. Deliberately NOT the
    agent loop - a synchronous single model call fits a 'explain this / suggest a
    payload' Q&A, with no tools and nothing sent on the operator's behalf."""
    q = (question or "").strip()
    if not q:
        return {"error": "ask a question."}
    ctx = ""
    if request_text.strip():
        ctx += f"\n\n--- REQUEST ---\n{request_text[:4000]}"
    if response_text.strip():
        ctx += f"\n\n--- RESPONSE ---\n{response_text[:4000]}"
    sys_prompt = ("You are c0mr4de assisting an operator at a Burp-Repeater-style request editor. "
                  "Answer the one question about the request/response below: explain a response, or "
                  "SUGGEST a payload/edit for the operator to try. You are advisory only - you do not "
                  "send anything; the operator edits and resends themselves. Be concise and concrete.")
    try:
        backend = _load_backend()
        resp = backend.generate(sys_prompt, [{"role": "user", "content": q + ctx}], tools=[])
        return {"answer": (resp.text or "").strip() or "(no answer)", "model": backend.name}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"assist unavailable: {exc}"}


@app.post("/teach/ask")
def teach_ask(question: str = Body(..., embed=True), context: str = Body("", embed=True)):
    """Teaching Mode's 'ask more' - the operator clicks a step in the CURRENT,
    still-running session and asks about it. `context` is the step (and a little
    surrounding history) the browser already has from the live SSE stream, so this
    needs no chat-storage lookup and works mid-run. One synchronous, tool-less
    model call - same shape as /traffic/assist - never acts on a target."""
    q = (question or "").strip()
    if not q:
        return {"error": "ask a question."}
    sys_prompt = (
        "You are c0mr4de in Teaching Mode, helping the operator learn pentest methodology. They clicked on one "
        "step of a run that is happening right now and asked a follow-up about it. Answer ONLY from the "
        "step context given below - don't invent detail that isn't there. Explain: what the underlying "
        "technique/vulnerability class is, why this step was the right one to take next given what was "
        "known so far, and what a different result would have meant instead. Be concrete and concise - "
        "a short teaching explanation, not a lecture. You have no tools here and take no action."
    )
    ctx = f"\n\n--- STEP CONTEXT ---\n{context[:4000]}" if context.strip() else ""
    try:
        backend = _load_backend()
        resp = backend.generate(sys_prompt, [{"role": "user", "content": q + ctx}], tools=[])
        return {"answer": (resp.text or "").strip() or "(no answer)", "model": backend.name}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"teach/ask unavailable: {exc}"}


@app.get("/osint/latest")
def osint_latest():
    """Path of the most recent OSINT graph, for the UI to embed."""
    d = WORKSPACE / "osint"
    files = sorted(d.glob("*.html"), key=lambda f: f.stat().st_mtime, reverse=True) if d.exists() else []
    return {"graph": f"/osint-files/{files[0].name}" if files else None}


@app.get("/surface/latest")
def surface_latest():
    """Path of the most recent attack-surface node graph, for the UI to embed."""
    d = WORKSPACE / "surface"
    files = sorted(d.glob("*.html"), key=lambda f: f.stat().st_mtime, reverse=True) if d.exists() else []
    return {"graph": f"/surface-files/{files[0].name}" if files else None}


_OSINT_DIR = WORKSPACE / "osint"
_OSINT_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/osint-files", StaticFiles(directory=str(_OSINT_DIR)), name="osint")
_SURFACE_DIR = WORKSPACE / "surface"
_SURFACE_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/surface-files", StaticFiles(directory=str(_SURFACE_DIR)), name="surface")
app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


def main():
    import uvicorn

    print("c0mr4de UI on http://127.0.0.1:8800")
    uvicorn.run(app, host="127.0.0.1", port=8800, log_level="warning")


if __name__ == "__main__":
    main()
