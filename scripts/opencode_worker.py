"""Dispatch a bounded side-task to the OpenCode CLI as a second execution lane.

When c0mr4de's own backend (Claude Code credits, or the hivemind's configured
model) is busy or exhausted, this shells out to the `opencode` CLI - already
installed and already authenticated on this machine - running non-interactively
against its free DeepSeek model (confirmed live 2026-12-14, see
scripts/verify_hosted.py). It is a thin dispatcher, nothing more: no new
abstraction, no daemon, just `opencode run` with real extra compute from a
separate quota.

Usage:
  py scripts/opencode_worker.py "summarize this directory's structure"
  py scripts/opencode_worker.py "find TODOs in c0mr4de/" --cwd .
  py scripts/opencode_worker.py "..." --model opencode/mimo-v2.6-flash-free
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys

DEFAULT_MODEL = "opencode/deepseek-v4.1-flash-free"


def run_opencode(prompt: str, model: str = DEFAULT_MODEL, cwd: str | None = None, timeout: int = 180) -> str:
    """Run `prompt` through the OpenCode CLI non-interactively and return its
    reply text. Raises RuntimeError (with opencode's own stderr) on failure -
    never fabricates a result."""
    exe = shutil.which("opencode")
    if not exe:
        raise RuntimeError("opencode CLI not found on PATH - install it first (npm i -g opencode-ai or see opencode.ai).")
    proc = subprocess.run(
        [exe, "run", prompt, "--model", model],
        capture_output=True, text=True, timeout=timeout, cwd=cwd,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"opencode exited {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout.strip()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("prompt", help="the task/question to hand to OpenCode")
    ap.add_argument("--model", default=DEFAULT_MODEL, help=f"default: {DEFAULT_MODEL}")
    ap.add_argument("--cwd", default=None, help="directory to run opencode in (default: current)")
    ap.add_argument("--timeout", type=int, default=180)
    args = ap.parse_args()

    try:
        print(run_opencode(args.prompt, model=args.model, cwd=args.cwd, timeout=args.timeout))
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
