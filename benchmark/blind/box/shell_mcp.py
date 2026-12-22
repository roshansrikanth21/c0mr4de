"""MCP server with one tool: a full shell inside a throwaway container that can only reach the target app.

The agent under test gets no host tools at all, so nothing needs a permission prompt and it can't see
host files, the answer keys or the internet. Usage: py shell_mcp.py <container>
"""
import subprocess
import sys

from mcp.server.fastmcp import FastMCP

BOX, LIMIT, SECONDS = sys.argv[1], 28000, 120
mcp = FastMCP("box")


@mcp.tool()
def run(script: str) -> str:
    """Run a bash script in your test machine and return its output (stdout and stderr together).
    Any shell works: loops, variables, pipes, background jobs, heredocs. Installed: curl, jq, openssl, xxd,
    python3 (standard library). Files in the current directory persist between calls; shell variables do not.
    A call is cut off after 120 seconds, and very long output is shortened in the middle."""
    p = subprocess.run(["docker", "exec", "-i", BOX, "timeout", "-k", "2", str(SECONDS), "bash", "-s"],
                       input=script.encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = p.stdout.decode("utf-8", "replace")
    if len(out) > LIMIT:
        out = out[:LIMIT * 3 // 4] + f"\n... [{len(out) - LIMIT} characters cut; save to a file and grep it] ...\n" + out[-LIMIT // 4:]
    if p.returncode in (124, 137):
        out += f"\n[stopped after {SECONDS} seconds]"
    elif p.returncode:
        out += f"\n[exit code {p.returncode}]"
    return out or "(no output)"


if __name__ == "__main__":
    mcp.run()
