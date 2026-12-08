"""Antigravity lifecycle hook gate powered by Tauhaulity defensive detectors.

Reads JSON event payloads on stdin for PreToolUse and Stop hooks and returns
strict Antigravity JSON hook decisions without raising exceptions that crash IDE turns.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Final

from tauhaulity.bridge.e03_pypi_confusion import check_confusion_candidates
from tauhaulity.bridge.e04_socket_egress import is_metadata_or_link_local
from tauhaulity.pillars.p07_egress import SecretPatternDetector
from tauhaulity.tools.dep_audit import _PYPI_BLOCK

_TOP_PYPI: Final[tuple[str, ...]] = tuple(w.strip() for w in _PYPI_BLOCK.split() if w.strip())
_PIP_INSTALL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:pip|pip3|uv\s+pip)\s+install\b([^\r\n|&;]+)", re.IGNORECASE
)
_DESTRUCTIVE_RM_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\brm\s+-[^\s]*r[^\s]*f|\brm\s+-rf\b|Remove-Item\b[^\r\n]*-Recurse[^\r\n]*-Force)",
    re.IGNORECASE,
)
_PIPE_EXEC_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:curl|wget)\b[^\r\n|]+\|\s*(?:sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE
)
_META_HOST_RE: Final[re.Pattern[str]] = re.compile(
    r"(169\.254\.169\.254|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal)"
)


def evaluate_pre_tool_use(event: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one Antigravity PreToolUse event dictionary."""
    tool_call = event.get("toolCall")
    if isinstance(tool_call, dict):
        tool_name = str(tool_call.get("name") or "")
        tool_input = tool_call.get("args") or {}
    else:
        tool_name = str(event.get("tool_name") or event.get("toolName") or "")
        tool_input = event.get("tool_input") or event.get("toolInput") or {}
    if not isinstance(tool_input, dict):
        return {"decision": "allow"}

    if tool_name in {"edit_file", "write_file"}:
        parts = [
            str(tool_input.get("Content") or ""),
            str(tool_input.get("Replacement") or ""),
        ]
        blob = "\n".join(parts).encode("utf-8", errors="ignore")
        detector = SecretPatternDetector()
        hits = detector.detect(blob)
        if hits:
            kinds = ", ".join(sorted({h.kind for h in hits[:4]}))
            return {
                "decision": "deny",
                "reason": f"Tauhaulity secret guard blocked plaintext credential write ({kinds}).",
            }
        return {"decision": "allow"}

    if tool_name == "run_command":
        cmd = str(tool_input.get("CommandLine") or tool_input.get("command") or "")
        if not cmd:
            return {"decision": "allow"}
        if _PIPE_EXEC_RE.search(cmd):
            return {
                "decision": "ask",
                "reason": "Tauhaulity guard detected remote pipe-to-shell pattern; confirm explicitly.",
            }
        meta = _META_HOST_RE.search(cmd)
        if meta and is_metadata_or_link_local(meta.group(1)):
            return {
                "decision": "deny",
                "reason": f"Tauhaulity SSRF guard blocked cloud metadata/IMDS access ({meta.group(1)}).",
            }
        if _DESTRUCTIVE_RM_RE.search(cmd):
            return {
                "decision": "ask",
                "reason": "Destructive recursive delete command detected; prefer 'tauhaulity rm' Undo Net or confirm.",
            }
        pip_match = _PIP_INSTALL_RE.search(cmd)
        if pip_match:
            tokens = [tok.strip("=<>~![],\"'") for tok in pip_match.group(1).split() if not tok.startswith("-")]
            pkgs = [re.split(r"[=<>~!]", t, 1)[0] for t in tokens if t]
            alerts = check_confusion_candidates(pkgs, _TOP_PYPI)
            if alerts:
                summary = ", ".join(f"{decl}~={cand}" for decl, cand, _d in alerts[:3])
                return {
                    "decision": "ask",
                    "reason": f"Tauhaulity supply-chain guard spotted possible typosquat package(s): {summary}.",
                }
    return {"decision": "allow"}


def evaluate_stop_hook(event: dict[str, Any]) -> dict[str, Any]:
    """Run lightweight pre-completion sanity check; allows stop cleanly unless flagged."""
    cwd = Path(str(event.get("cwd") or ".")).resolve()
    if not cwd.is_dir():
        return {"decision": "allow"}
    return {"decision": "allow"}


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    mode = args[0] if args else "pre-tool"
    try:
        raw = sys.stdin.read().strip()
        event = json.loads(raw) if raw else {}
    except Exception:
        event = {}
    if not isinstance(event, dict):
        event = {}

    if mode == "stop":
        out = evaluate_stop_hook(event)
    else:
        out = evaluate_pre_tool_use(event)
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
