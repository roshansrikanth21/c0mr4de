"""Recon tools - thin wrappers around the local Kali Docker image (see dockerutil.kali).
Each call is its own `docker run --rm`, so no container has to keep running."""
from __future__ import annotations

import shlex
import subprocess

from c0mr4de.tools import scanflags
from c0mr4de.tools.base import Tool

_TIMEOUT = 180


def _run_in_kali(args: list[str]) -> str:
    """Run a scanner from the Kali image. Arguments go as a list: no shell ever reads them."""
    from c0mr4de.tools.dockerutil import kali, kali_cmd
    binary = args[0]
    full = kali_cmd(binary, args[1:])
    if full is None:
        image, _ = kali()
        why = f"{binary} is not in the Kali image ({image})" if image else "no Kali Docker image found, or Docker is not running"
        return f"ERROR: {why}. Use probe / fuzz_paths / http_request instead, or set C0MR4DE_KALI_IMAGE."
    try:
        result = subprocess.run(full, capture_output=True, text=True, timeout=_TIMEOUT)
    except subprocess.TimeoutExpired:
        return f"TIMEOUT after {_TIMEOUT}s running: {shlex.join(args)}"
    except FileNotFoundError:
        return "ERROR: docker not found on PATH."
    output = result.stdout + result.stderr
    return output[:8000] if output else "(no output)"


_NOT_A_TARGET = "REFUSED: a target cannot start with '-', the scanner would read it as a flag."


def nmap(target: str, flags: str = "-sV -T4 --top-ports 100") -> str:
    try:
        args = scanflags.nmap(flags)
    except scanflags.FlagError as exc:
        return f"REFUSED: {exc}. {scanflags.RULE}"
    if target.startswith("-"):
        return _NOT_A_TARGET
    return _run_in_kali(["nmap", *args, target])


def gobuster_dir(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt", extensions: str = "") -> str:
    ext_flag = ["-x", extensions] if extensions else []
    return _run_in_kali(["gobuster", "dir", "-u", url, "-w", wordlist, *ext_flag, "-q"])


def ffuf(url_with_fuzz: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt") -> str:
    return _run_in_kali(["ffuf", "-u", url_with_fuzz, "-w", wordlist, "-mc", "all", "-s"])


def whatweb(url: str) -> str:
    if url.startswith("-"):
        return _NOT_A_TARGET
    return _run_in_kali(["whatweb", url])


TOOLS = [
    Tool(
        name="nmap",
        description="Scan a target for open ports and service versions. Use before anything else on a new target.",
        parameters={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP or hostname"},
                "flags": {"type": "string", "description": "nmap flags: scan type, ports, timing, --script by name. "
                                                           "Default is a fast top-100 version scan"},
            },
            "required": ["target"],
        },
        fn=nmap,
    ),
    Tool(
        name="gobuster_dir",
        description="Brute-force directories/files on a web server.",
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "wordlist": {"type": "string"},
                "extensions": {"type": "string", "description": "comma-separated, e.g. php,html,txt"},
            },
            "required": ["url"],
        },
        fn=gobuster_dir,
    ),
    Tool(
        name="ffuf",
        description="Fast web fuzzer. Put FUZZ in the URL where the wordlist should be substituted, e.g. https://target/FUZZ",
        parameters={
            "type": "object",
            "properties": {
                "url_with_fuzz": {"type": "string"},
                "wordlist": {"type": "string"},
            },
            "required": ["url_with_fuzz"],
        },
        fn=ffuf,
    ),
    Tool(
        name="whatweb",
        description="Fingerprint the tech stack (CMS, frameworks, server) behind a URL.",
        parameters={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
        fn=whatweb,
    ),
]
