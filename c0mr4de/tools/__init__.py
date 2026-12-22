import shutil
import subprocess

from c0mr4de.tools.base import ToolRegistry
from c0mr4de.tools import cache
from c0mr4de.tools import (browser, brute, burp, cveintel, email_osint, envcheck, exif, exploitdb, files, fuzz,
                           intelmap, mentor, nuclei, oob, ocr, operator, osint, payloads, pd_recon, playbook, poc,
                           recon, recon_stack, redteam_tools, report, sourceaudit, surface, teamwork, threatintel,
                           traversal, verify, web, webrecon, worklog, writeups)
from c0mr4de.memory import graph as memory_graph


def _docker_available() -> bool:
    """The recon tools shell out to the kali-mcp Docker image. If Docker
    isn't running, registering them just gives a weak model failing tools
    to get distracted by - so we probe once and skip them if unavailable."""
    if shutil.which("docker") is None:
        return False
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=8)
        return r.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def build_default_registry(include_recon: bool | None = None) -> ToolRegistry:
    if include_recon is None:
        include_recon = _docker_available()
    registry = ToolRegistry()
    for module in (web, webrecon, browser, fuzz, brute, traversal, nuclei, pd_recon, oob, burp, osint, email_osint, worklog, files, ocr, operator, recon_stack, playbook, memory_graph, report, surface, sourceaudit, poc, payloads, envcheck, writeups, threatintel, cveintel, exploitdb, intelmap, redteam_tools, mentor, exif, verify, teamwork):
        for tool in module.TOOLS:
            registry.register(cache.maybe_wrap(tool))   # idempotent recon tools get result-cached
    if include_recon:
        for tool in (*recon.TOOLS, *web.DOCKER_TOOLS):
            registry.register(cache.maybe_wrap(tool))
    return registry
