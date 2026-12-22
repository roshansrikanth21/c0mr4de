"""Helpers for running tools inside Docker against local targets.

On Docker Desktop (Windows/macOS), a container's `localhost` is the CONTAINER,
not the host - so a dockerized scanner aimed at http://localhost:PORT can't
reach a server running on the operator's machine. Containers reach the host
via `host.docker.internal`. This rewrites local targets accordingly so local
testing (mock apps, Juice Shop) actually works; real external targets pass
through unchanged."""
from __future__ import annotations

import os
import re
import subprocess


def docker_target(url_or_host: str) -> str:
    return re.sub(r"\b(localhost|127\.0\.0\.1|0\.0\.0\.0)\b", "host.docker.internal", url_or_host)


# passed to `docker run` so host.docker.internal resolves even on Linux engines
ADD_HOST = ["--add-host", "host.docker.internal:host-gateway"]

# One Kali image carries most scanners. First one found wins; C0MR4DE_KALI_IMAGE overrides.
KALI_IMAGES = ("kali-mcp", "ghcr.io/zebbern/zebbern-kali-mcp:latest")
KALI_TOOLS = ("nmap", "gobuster", "ffuf", "whatweb", "sqlmap", "nikto", "nuclei", "httpx", "katana", "subfinder",
              "amass", "dalfox", "naabu", "dnsx", "tlsx", "gau", "semgrep")
_kali: tuple[str, frozenset[str]] | None = None


def kali() -> tuple[str, frozenset[str]]:
    """(image name, the scanners inside it), or ("", empty) when there is no Kali image on this machine.
    Only looks at images already here and never downloads one. A miss is not remembered, so starting
    Docker later is picked up."""
    global _kali
    if _kali:
        return _kali
    for image in filter(None, (os.environ.get("C0MR4DE_KALI_IMAGE"), *KALI_IMAGES)):
        try:
            r = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "--entrypoint", "sh", image, "-c",
                                f"for t in {' '.join(KALI_TOOLS)}; do command -v $t >/dev/null && echo $t; done; true"],
                               capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            break
        if r.returncode == 0:
            _kali = image, frozenset(r.stdout.split())
            return _kali
    return "", frozenset()


def kali_cmd(binary: str, flags: list[str], *docker_flags: str) -> list[str] | None:
    """Command line that runs `binary` from the Kali image, or None if it isn't available there."""
    image, tools = kali()
    if binary not in tools:
        return None
    return ["docker", "run", "--rm", "--pull=never", *ADD_HOST, *docker_flags, "--entrypoint", binary, image,
            *map(docker_target, flags)]
