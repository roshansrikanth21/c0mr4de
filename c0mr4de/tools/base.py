"""Tool registry. A Tool is a plain function plus a JSON-schema
description the LLM backends use for function-calling. Nothing here
is model-specific - backends.py translates this shape into whatever
each provider's API wants."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

# Argument names models use interchangeably. Within a group, the member the
# tool's own schema declares is canonical; any other member a model sends is
# renamed to it (e.g. fuzz_param(url=...) -> url_with_fuzz=...). Every member of
# the target group must stay in scope.TARGET_ARG_KEYS (enforced by a test) so an
# alias can never slip a host past the scope gate.
ARG_ALIASES: tuple[tuple[str, ...], ...] = (
    ("url", "target", "endpoint", "base_url", "url_with_fuzz"),
    ("param", "parameter"),
)


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    fn: Callable[..., str]

    def schema(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "parameters": self.parameters}

    def normalize_args(self, args: dict[str, Any] | None) -> dict[str, Any]:
        """Return a copy of `args` with common wrong argument names renamed to
        the name this tool declares (see ARG_ALIASES). Rules: a declared property
        is never renamed; if the canonical name is already given it wins and
        aliases are dropped; otherwise the first alias in group order wins.
        Groups the tool declares none (or, ambiguously, several) of are left
        alone. The input dict is not modified; normalizing twice is a no-op."""
        out = dict(args or {})
        props = (self.parameters or {}).get("properties") or {}
        for group in ARG_ALIASES:
            declared = [m for m in group if m in props]
            if len(declared) != 1:
                continue
            canonical = declared[0]
            aliases = [m for m in group if m != canonical and m in out]
            if not aliases:
                continue
            if canonical not in out:
                out[canonical] = out[aliases[0]]
            for a in aliases:
                del out[a]
        return out

    def run(self, **kwargs) -> str:
        try:
            return self.fn(**self.normalize_args(kwargs))
        except Exception as exc:  # noqa: BLE001 - tool errors go back to the model, not the operator
            return f"TOOL ERROR ({self.name}): {exc}"


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def schemas(self) -> list[dict[str, Any]]:
        return [t.schema() for t in self._tools.values()]

    def names(self) -> list[str]:
        return list(self._tools.keys())
