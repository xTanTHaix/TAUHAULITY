"""Pure Python stdlib JSON-RPC 2.0 MCP server for TAUHAULITY.

Supports newline-delimited JSON (MCP stdio standard) as well as Content-Length
LSP framing transparently while writing zero non-protocol bytes to stdout.
"""

from __future__ import annotations

import json
import os
import re
import sys
import traceback
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Final

from tauhaulity import __version__
from tauhaulity.core.contracts import ScanOptions
from tauhaulity.core.policy import Policy
from tauhaulity.core.state_seal import format_remediation_message
from tauhaulity.dossier.verify import verify_dossier_file
from tauhaulity.engine import run_scan
from tauhaulity.self_guard import (
    EXIT_SELF_COMPROMISED,
    SelfIntegrityError,
    VERDICT_SELF_COMPROMISED,
    enforce_self_integrity,
)
from tauhaulity.tools.dep_audit import audit_dependencies
from tauhaulity.tools.osv_client import OsvReport, declared_dependencies, query as query_osv
from tauhaulity.tools.posture import as_dict as posture_as_dict, posture as collect_posture

PANEL_URI: Final[str] = "ui://tauhaulity/panel.html"
SUPPORTED_PROTOCOL_VERSIONS: Final[tuple[str, ...]] = (
    "2025-03-26",
    "2024-11-05",
)


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Declarative specification for one MCP tool handler."""

    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], dict[str, Any]]
    meta: dict[str, Any] | None = None


ALLOWED_ROOTS_ENV: Final[str] = "TAUHAULITY_MCP_ALLOWED_ROOTS"
MAX_LSP_CONTENT_LENGTH: Final[int] = 4 * 1024 * 1024
_WINDOWS_DRIVE_OR_UNC_RE: Final[re.Pattern[str]] = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")


def _reject_foreign_absolute_path(raw: str) -> None:
    """Fail closed when a POSIX host receives a Windows drive-letter or UNC path."""
    if os.name != "nt" and _WINDOWS_DRIVE_OR_UNC_RE.match(raw):
        raise PermissionError(
            f"MCP path access denied: foreign absolute path '{raw}' is not permitted"
        )


def _allowed_roots(root_dir: Path | None = None) -> tuple[Path, ...]:
    """Return resolved allowed root paths from env, explicit root_dir, or safe CWD default."""
    raw = os.environ.get(ALLOWED_ROOTS_ENV, "").strip()
    if raw:
        roots = [
            Path(entry).expanduser().resolve()
            for entry in raw.split(os.pathsep)
            if entry.strip()
        ]
        if roots:
            return tuple(dict.fromkeys(roots))
    if root_dir is not None:
        return (Path(root_dir).expanduser().resolve(),)
    return (Path.cwd().resolve(),)


def _ensure_allowed_path(
    path: Path,
    *,
    root_dir: Path | None = None,
    allowed_roots: Sequence[Path] | None = None,
) -> Path:
    """Resolve path and verify it falls inside one of the allowed roots."""
    resolved = path.expanduser().resolve()
    roots = (
        tuple(Path(r).expanduser().resolve() for r in allowed_roots)
        if allowed_roots is not None
        else _allowed_roots(root_dir)
    )
    for root in roots:
        if resolved == root or resolved.is_relative_to(root):
            return resolved
    joined = ", ".join(str(r) for r in roots)
    raise PermissionError(f"MCP path access denied: {resolved} is outside allowed roots ({joined})")


def _resolve_target(args: dict[str, Any], *, root_dir: Path | None = None) -> Path:
    raw = str(args.get("target") or ".").strip()
    _reject_foreign_absolute_path(raw)
    candidate = Path(raw)
    if not candidate.is_absolute() and root_dir is not None:
        candidate = root_dir / candidate
    return _ensure_allowed_path(candidate, root_dir=root_dir)


def _tool_audit(args: dict[str, Any], *, root_dir: Path | None = None) -> dict[str, Any]:
    target = _resolve_target(args, root_dir=root_dir)
    deep = bool(args.get("deep", False))
    write_reports = bool(args.get("write_reports", False))
    opts = ScanOptions(deep=deep, generate_repro=False, record_telemetry=True)
    policy, policy_status = Policy.load_with_status(target / ".tauhaulity" / "policy.json")
    if policy_status.is_tampered:
        print(format_remediation_message(policy_status), file=sys.stderr)
    res = run_scan(target, policy=policy, options=opts, write_reports=write_reports)
    return {
        "target": str(res.target),
        "verdict": res.verdict.name,
        "risk": round(res.verdict.risk, 3),
        "duration_ms": round(res.duration_ms, 2),
        "score": res.scorecard.score if res.scorecard else None,
        "grade": res.scorecard.grade if res.scorecard else None,
        "findings": [
            {
                "pillar": n,
                "status": f.status,
                "risk": round(f.risk, 3),
                "detail": f.detail,
                "slots": dict(f.slots),
            }
            for n, f in sorted(res.ctx.findings.items())
        ],
        "warnings": list(res.warnings),
        "verdict_notes": list(res.verdict.notes),
    }


def _tool_posture(args: dict[str, Any], *, root_dir: Path | None = None) -> dict[str, Any]:
    target = _resolve_target(args, root_dir=root_dir)
    rep = collect_posture(target)
    return {"target": str(target), **posture_as_dict(rep)}


def _tool_deps_and_vulns(args: dict[str, Any], *, root_dir: Path | None = None) -> dict[str, Any]:
    target = _resolve_target(args, root_dir=root_dir)
    online = bool(args.get("online", False))
    dep_rep = audit_dependencies(target)
    pkgs, notes = declared_dependencies(target)
    if online and pkgs:
        osv_rep = query_osv(pkgs)
    else:
        osv_rep = OsvReport(
            skipped=tuple(p.name for p in pkgs),
            source="offline",
            detail="offline mode (pass online=true to query OSV)" if pkgs else "no declared packages found",
        )
    return {
        "target": str(target),
        "files_scanned": dep_rep.files_scanned,
        "declared": dep_rep.declared,
        "dependency_findings": [
            {
                "rel_path": f.rel_path,
                "line_no": f.line_no,
                "name": f.name,
                "kind": f.kind,
                "severity": f.severity,
                "detail": f.detail,
            }
            for f in dep_rep.findings
        ],
        "osv_vulnerabilities": [
            {"package": v.package, "version": v.version, "id": v.vuln_id, "fixed": v.fixed}
            for v in osv_rep.vulnerabilities
        ],
        "osv_online": online,
        "osv_source": osv_rep.source,
        "osv_detail": osv_rep.detail,
        "notes": list(notes),
    }


def _tool_bridge_health(_args: dict[str, Any]) -> dict[str, Any]:
    from tauhaulity.bridge import DEFAULT_ROUTER

    probes = DEFAULT_ROUTER.check_heartbeats()
    return {
        "bridges": [
            {
                "bridge_id": h.bridge_id,
                "target_pillar": h.target_pillar,
                "target_module": h.target_module,
                "status": h.status.value,
                "latency_ms": h.latency_ms,
                "detail": h.detail,
            }
            for h in probes
        ],
        "breakers": DEFAULT_ROUTER.snapshot(),
    }


def _tool_verify_dossier(args: dict[str, Any], *, root_dir: Path | None = None) -> dict[str, Any]:
    raw = str(args.get("report") or "").strip()
    if not raw:
        raise ValueError("missing required 'report' path")
    _reject_foreign_absolute_path(raw)
    candidate = Path(raw)
    if not candidate.is_absolute() and root_dir is not None:
        candidate = root_dir / candidate
    report_path = _ensure_allowed_path(candidate, root_dir=root_dir)
    res = verify_dossier_file(report_path)
    return {
        "valid": bool(res.valid),
        "scheme": res.scheme,
        "key_source": res.key_source,
        "reason": res.reason,
    }


def _tool_containment_info(_args: dict[str, Any]) -> dict[str, Any]:
    from tauhaulity.primitives.loader import get_engine

    eng = get_engine()
    return {
        "backend": eng.backend,
        "version": eng.version,
        "native_available": eng.available,
        "detail": eng.detail,
        "platform": sys.platform,
    }


def _tool_panel(args: dict[str, Any], *, root_dir: Path | None = None) -> dict[str, Any]:
    return _tool_audit(args, root_dir=root_dir)


def _resolve_mcp_path(raw: str, *, root_dir: Path | None = None) -> Path:
    """Resolve a caller supplied path and enforce the MCP root allow list.

    Every MCP tool that touches the filesystem goes through this, so a caller
    cannot reach outside the operator's configured roots through a new tool.
    """

    _reject_foreign_absolute_path(raw)
    candidate = Path(raw)
    if not candidate.is_absolute() and root_dir is not None:
        candidate = root_dir / candidate
    return _ensure_allowed_path(candidate, root_dir=root_dir)


def _tool_realtime_scan(
    args: dict[str, Any], *, root_dir: Path | None = None
) -> dict[str, Any]:
    """Scan one file with the real-time engine and return the verdict.

    The engine is built in `observe` mode by default so an MCP caller never
    blocks or quarantines anything by accident: an agent asking "what is this
    file" must not move it out of the load path.
    """

    raw = args.get("target") or args.get("path") or ""
    if not raw:
        raise ValueError("target (or path) is required")
    target = _resolve_mcp_path(str(raw), root_dir=root_dir)
    if not target.is_file():
        raise ValueError(f"target is not a file: {target}")

    mode = str(args.get("mode", "observe"))
    if mode not in {"observe", "auto_guard", "strict"}:
        raise ValueError(f"unknown mode: {mode!r}")

    from tauhaulity.realtime import RealtimeConfig, RealtimeEngine

    effective_root = root_dir if root_dir is not None else target.parent
    config = RealtimeConfig(
        roots=[effective_root],
        mode=mode,
        # An MCP tool call is a read: it never asserts, quarantines, or writes rules.
        assert_on_block=False,
        quarantine_on_block=False,
    )
    engine = RealtimeEngine(config, read_only=True)
    engine.start()
    try:
        event = engine.scan_path(target)
        payload: dict[str, Any] = {
            "target": str(target),
            "mode": mode,
            "matched": event is not None,
        }
        if event is not None:
            payload["verdict"] = event.to_dict()
        else:
            payload["verdict"] = None
        payload["metrics"] = engine.metrics().to_dict()
        return payload
    finally:
        engine.stop()


def _tool_realtime_health(
    args: dict[str, Any], *, root_dir: Path | None = None
) -> dict[str, Any]:
    """Report the engine's layer dispositions and health snapshot."""

    target = _resolve_mcp_path(str(args.get("target", ".")), root_dir=root_dir)
    from tauhaulity.realtime import RealtimeConfig, RealtimeEngine

    config = RealtimeConfig(roots=[target], mode="observe")
    engine = RealtimeEngine(config, read_only=True)
    engine.start()
    try:
        health = engine.health()
        return {
            "target": str(target),
            "health": health.to_dict(),
            "metrics": engine.metrics().to_dict(),
        }
    finally:
        engine.stop()


def _tool_realtime_definitions(
    args: dict[str, Any], *, root_dir: Path | None = None
) -> dict[str, Any]:
    """Report the sealed definition table without starting the engine."""

    target = _resolve_mcp_path(str(args.get("target", ".")), root_dir=root_dir)
    from tauhaulity.realtime import (
        DefinitionError,
        ThreatDefinitionStore,
        build_default_store,
    )

    store = ThreatDefinitionStore.default_for(target)
    tampered = False
    error = ""
    try:
        store.load(create=False)
    except (DefinitionError, OSError, ValueError, json.JSONDecodeError) as exc:
        tampered = True
        error = f"{type(exc).__name__}: {exc}"
        store = build_default_store(target)
    counts: dict[str, int] = {}
    for rule in store.rules:
        counts[rule.family] = counts.get(rule.family, 0) + 1
    return {
        "target": str(target),
        "path": str(store.path),
        "exists": store.path.is_file(),
        "version": store.version,
        "age_s": store.age_s(),
        "seal_verified": not tampered,
        "error": error,
        "rule_count": len(store.rules),
        "rules_by_family": counts,
    }


def build_tools(*, root_dir: Path | None = None) -> list[ToolSpec]:
    """Return all registered MCP tools exposed by Tauhaulity."""
    panel_meta = {
        "ui": {"resourceUri": PANEL_URI},
        "com.google.antigravity/ui": {
            "entrypoints": [
                {"type": "aux_pane", "title": "Tauhaulity Shield"},
            ]
        },
    }
    return [
        ToolSpec(
            name="tauhaulity_audit",
            description="Run the 12-pillar read-only Tauhaulity safety scan and return verdict, risk, and findings.",
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "default": "."},
                    "deep": {"type": "boolean", "default": False},
                    "write_reports": {"type": "boolean", "default": False},
                },
            },
            handler=lambda args, _r=root_dir: _tool_audit(args, root_dir=_r),
        ),
        ToolSpec(
            name="tauhaulity_posture",
            description="Report active local controls, stale indicators, exposed surfaces, and honest coverage limits.",
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string", "default": "."}},
            },
            handler=lambda args, _r=root_dir: _tool_posture(args, root_dir=_r),
        ),
        ToolSpec(
            name="tauhaulity_deps_vulns",
            description="Audit declared dependencies for typosquats/direct URLs and OSV advisories (offline by default).",
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "default": "."},
                    "online": {"type": "boolean", "default": False},
                },
            },
            handler=lambda args, _r=root_dir: _tool_deps_and_vulns(args, root_dir=_r),
        ),
        ToolSpec(
            name="tauhaulity_bridge_health",
            description="Check experimental bridge heartbeat latency and circuit-breaker status.",
            input_schema={"type": "object", "properties": {}},
            handler=_tool_bridge_health,
        ),
        ToolSpec(
            name="tauhaulity_verify_dossier",
            description="Verify SHA-256 and HMAC integrity seal of a saved Tauhaulity report (.md, .txt, .json).",
            input_schema={
                "type": "object",
                "required": ["report"],
                "properties": {"report": {"type": "string"}},
            },
            handler=lambda args, _r=root_dir: _tool_verify_dossier(args, root_dir=_r),
        ),
        ToolSpec(
            name="tauhaulity_engine_info",
            description="Report native Rust/ctypes/Python acceleration tier and platform capability.",
            input_schema={"type": "object", "properties": {}},
            handler=_tool_containment_info,
        ),
        ToolSpec(
            name="tauhaulity_realtime_scan",
            description=(
                "Scan one file or a byte payload with the opt-in real-time engine and return "
                "the calibrated confidence verdict. Never mutates the target."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Path to a single file to scan.",
                    },
                    "path": {
                        "type": "string",
                        "description": "Alias for target, accepted for symmetry with the CLI.",
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["observe", "auto_guard", "strict"],
                        "default": "observe",
                    },
                },
            },
            handler=lambda args, _r=root_dir: _tool_realtime_scan(args, root_dir=_r),
        ),
        ToolSpec(
            name="tauhaulity_realtime_health",
            description=(
                "Report the real-time engine layer dispositions, definitions freshness, "
                "queue depths, and native backend tier."
            ),
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string", "default": "."}},
            },
            handler=lambda args, _r=root_dir: _tool_realtime_health(args, root_dir=_r),
        ),
        ToolSpec(
            name="tauhaulity_realtime_definitions",
            description=(
                "Inspect the sealed threat definition table: version, age, rule counts per "
                "family, and whether the seal verified."
            ),
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string", "default": "."}},
            },
            handler=lambda args, _r=root_dir: _tool_realtime_definitions(args, root_dir=_r),
        ),
        ToolSpec(
            name="tauhaulity_panel",
            description="Open the Tauhaulity Shield live telemetry matrix panel with 12-pillar status.",
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string", "default": "."}},
            },
            handler=lambda args, _r=root_dir: _tool_panel(args, root_dir=_r),
            meta=panel_meta,
        ),
    ]


class TauhaulityMcpServer:
    """Zero-dependency JSON-RPC 2.0 dispatcher over stdio or custom streams."""

    def __init__(self, *, root_dir: Path | None = None) -> None:
        enforce_self_integrity()
        self._explicit_root_dir: Path | None = (
            Path(root_dir).expanduser().resolve() if root_dir is not None else None
        )
        self._root = self._explicit_root_dir or Path(__file__).resolve().parent
        self._tools = {t.name: t for t in build_tools(root_dir=self._explicit_root_dir)}
        self._framing: str = "ndjson"

    def _panel_html(self) -> str:
        for panel_path in (
            self._root / "panel.html",
            Path(__file__).resolve().parent / "panel.html",
        ):
            if panel_path.is_file():
                return panel_path.read_text(encoding="utf-8")
        return "<!doctype html><html><body><pre>Tauhaulity Shield Panel</pre></body></html>"

    def handle_request(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one decoded JSON-RPC message; return response dict or None for notifications."""
        method = msg.get("method")
        req_id = msg.get("id")
        is_notification = "id" not in msg

        if method == "notifications/initialized":
            return None

        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            if is_notification:
                return None
            return self._error(req_id, -32602, "invalid params: expected JSON object")

        try:
            if method == "initialize":
                enforce_self_integrity(lightweight=True)
                client_ver = str(params.get("protocolVersion") or SUPPORTED_PROTOCOL_VERSIONS[0])
                proto = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
                result: dict[str, Any] = {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": "tauhaulity", "version": __version__},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                enforce_self_integrity(lightweight=True)
                result = {
                    "tools": [
                        {
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": t.input_schema,
                            **({"_meta": t.meta} if t.meta else {}),
                        }
                        for t in self._tools.values()
                    ]
                }
            elif method == "tools/call":
                enforce_self_integrity(lightweight=True)
                name = str(params.get("name", ""))
                raw_arguments = params.get("arguments")
                if raw_arguments is None:
                    arguments: dict[str, Any] = {}
                elif isinstance(raw_arguments, dict):
                    arguments = dict(raw_arguments)
                else:
                    if is_notification:
                        return None
                    return self._error(
                        req_id,
                        -32602,
                        "invalid params: 'arguments' must be a JSON object",
                    )
                tool = self._tools.get(name)
                if tool is None:
                    return self._error(req_id, -32601, f"unknown tool {name!r}")
                payload = tool.handler(arguments)
                result = {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2, default=str)}],
                    "structuredContent": payload,
                }
            elif method == "resources/list":
                result = {
                    "resources": [
                        {
                            "uri": PANEL_URI,
                            "name": "Tauhaulity Shield Panel",
                            "mimeType": "text/html",
                        }
                    ]
                }
            elif method == "resources/read":
                enforce_self_integrity(lightweight=True)
                uri = str(params.get("uri", ""))
                if uri != PANEL_URI:
                    return self._error(req_id, -32602, f"unknown resource uri {uri!r}")
                result = {
                    "contents": [
                        {
                            "uri": PANEL_URI,
                            "mimeType": "text/html",
                            "text": self._panel_html(),
                        }
                    ]
                }
            else:
                if is_notification:
                    return None
                return self._error(req_id, -32601, f"method not found: {method!r}")
        except SelfIntegrityError as exc:
            if is_notification:
                return None
            exc_msg = str(exc)
            err_msg = (
                exc_msg
                if exc_msg.startswith(f"{VERDICT_SELF_COMPROMISED}:")
                else f"{VERDICT_SELF_COMPROMISED}: {exc_msg}"
            )
            return self._error(
                req_id,
                -32099,
                err_msg,
                exc.report.to_dict(),
            )
        except Exception as exc:
            if is_notification:
                return None
            return self._error(req_id, -32000, f"{type(exc).__name__}: {exc}", traceback.format_exc(limit=3))

        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(
        req_id: Any,
        code: int,
        message: str,
        detail: str | dict[str, object] | None = None,
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if detail:
            err["data"] = detail
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def serve_streams(self, stdin_bin: Any, stdout_bin: Any) -> int:
        """Serve requests cleanly across binary stdio streams until EOF."""
        while True:
            line = stdin_bin.readline()
            if not line:
                return 0
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.lower().startswith(b"content-length:"):
                self._framing = "lsp"
                try:
                    length = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    self._write_frame(
                        stdout_bin,
                        self._error(None, -32600, "invalid Content-Length header"),
                    )
                    return 0
                while True:
                    hdr = stdin_bin.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                if length <= 0 or length > MAX_LSP_CONTENT_LENGTH:
                    self._write_frame(
                        stdout_bin,
                        self._error(
                            None,
                            -32600,
                            f"Content-Length out of bounds (allowed 1..{MAX_LSP_CONTENT_LENGTH})",
                        ),
                    )
                    return 0
                body = stdin_bin.read(length)
                if len(body) < length:
                    self._write_frame(
                        stdout_bin,
                        self._error(None, -32700, "truncated LSP frame body"),
                    )
                    return 0
            else:
                self._framing = "ndjson"
                body = stripped

            try:
                msg = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._write_frame(stdout_bin, self._error(None, -32700, f"parse error: {exc}"))
                continue

            if not isinstance(msg, dict):
                self._write_frame(stdout_bin, self._error(None, -32600, "invalid JSON-RPC request object"))
                continue
            resp = self.handle_request(msg)
            if resp is not None:
                self._write_frame(stdout_bin, resp)

    def _write_frame(self, stdout_bin: Any, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        if self._framing == "lsp":
            header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
            stdout_bin.write(header + encoded)
        else:
            stdout_bin.write(encoded + b"\n")
        stdout_bin.flush()


def main() -> int:
    """Launch the stdio MCP server with NO_AUTO guard separation."""
    os.environ.setdefault("TAUHAULITY_NO_AUTO", "1")
    try:
        server = TauhaulityMcpServer()
    except SelfIntegrityError as exc:
        print(f"tauhaulity-mcp: {exc}", file=sys.stderr)
        return EXIT_SELF_COMPROMISED
    return server.serve_streams(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
