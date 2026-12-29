"""Live bytecode, symbol identity, and stdlib primitive integrity auditor.

Re-reads source bytes for loaded critical TAUHAULITY modules directly from
their module loader or file path, compiles them cleanly in isolation, and
verifies that the live functions and methods in ``sys.modules`` have exact
bytecode, constants, names, variable tables, module ownership, and closure
parity. Also verifies that core ``builtins``, ``hmac``, and ``hashlib``
primitives have not been monkey-patched at runtime.
"""

from __future__ import annotations

import ast
import builtins
import contextlib
import hashlib
import hmac
import inspect
import sys
import types
from collections.abc import Mapping
from pathlib import Path
from typing import Final

# Verified critical (module_name, qualname_path) targets.
CRITICAL_SYMBOLS: Final[tuple[tuple[str, str], ...]] = (
    ("tauhaulity.core.verdict", "compute_verdict"),
    ("tauhaulity.engine", "run_scan"),
    ("tauhaulity.core.net_guard", "validate_url"),
    ("tauhaulity.core.net_guard", "safe_urlopen"),
    ("tauhaulity.core.fs_guard", "safe_walk_files"),
    ("tauhaulity.core.fs_guard", "is_safe_contained"),
    ("tauhaulity.tools.quarantine", "QuarantineStore.quarantine"),
    # Real-time engine (v0.7.0). Every symbol here can either refuse an
    # operation, move a file out of the load path, or turn user data into a
    # verdict, so all of them are sealed.
    ("tauhaulity.realtime.engine", "RealtimeEngine.start"),
    ("tauhaulity.realtime.engine", "RealtimeEngine.stop"),
    ("tauhaulity.realtime.engine", "RealtimeEngine.scan_path"),
    ("tauhaulity.realtime.engine", "RealtimeEngine.scan_bytes"),
    ("tauhaulity.realtime.engine", "RealtimeEngine.scan_command"),
    ("tauhaulity.realtime.definitions", "ThreatDefinitionStore.load"),
    ("tauhaulity.realtime.definitions", "ThreatDefinitionStore.match_hash"),
    ("tauhaulity.realtime.definitions", "ThreatDefinitionStore.persist"),
    ("tauhaulity.realtime.confidence", "ConfidenceEngine.score"),
    ("tauhaulity.realtime.arbiter", "OverlapArbiter.resolve"),
    ("tauhaulity.realtime.bus", "EventBus.publish"),
    ("tauhaulity.realtime.responder", "ActionResponder.respond"),
    ("tauhaulity.realtime.responder", "ActionResponder.should_block"),
    ("tauhaulity.realtime.confidence", "signals_from_triage"),
    ("tauhaulity.primitives.loader", "ShieldEngine.triage_buffer"),
    ("tauhaulity.primitives.loader", "ShieldEngine.shannon"),
    ("tauhaulity.mcp.server", "TauhaulityMcpServer.handle_request"),
    ("tauhaulity.mcp.hooks", "evaluate_pre_tool_use"),
    ("tauhaulity.br.br_system", "CyberDefenseBridge.handle_alert"),
    ("tauhaulity.br.br_system", "CyberDefenseBridge.authenticate_message"),
    ("tauhaulity.br.br_system", "CyberDefenseBridge.verify_message"),
    ("tauhaulity.bridge.e07_br_telemetry", "BrTelemetryBridge.enhance"),
    ("tauhaulity.circuit.policy", "CircuitPolicy.validate_header_policy"),
    ("tauhaulity.circuit.sig_gate", "verify_hybrid_signature_and"),
    ("tauhaulity.circuit.sig_gate", "enforce_hybrid_signature_and"),
    ("tauhaulity.circuit.framing", "seal_envelope"),
    ("tauhaulity.circuit.framing", "open_envelope"),
    ("tauhaulity.circuit.framing", "seal_hybrid_envelope"),
    ("tauhaulity.circuit.framing", "open_hybrid_envelope"),
    ("tauhaulity.circuit.framing", "seal_stream"),
    ("tauhaulity.circuit.framing", "open_stream"),
    ("tauhaulity.circuit.aead", "xchacha20_poly1305_seal"),
    ("tauhaulity.circuit.aead", "xchacha20_poly1305_open"),
    ("tauhaulity.circuit.aead", "xchacha20_poly1305_seal_python"),
    ("tauhaulity.circuit.aead", "xchacha20_poly1305_open_python"),
    ("tauhaulity.circuit.aead", "aes256_gcm_seal"),
    ("tauhaulity.circuit.aead", "aes256_gcm_open"),
    ("tauhaulity.tools.taupack", "pack_verify"),
    ("tauhaulity.tools.taupack", "pack_import"),
    ("tauhaulity.self_guard", "verify_self_integrity"),
    ("tauhaulity.self_guard", "enforce_self_integrity"),
    ("tauhaulity.self_guard.manifest", "verify_manifest_payload"),
    ("tauhaulity.self_guard.manifest", "verify_package_manifest"),
    ("tauhaulity.self_guard.manifest", "_is_allowed_native_binary_relpath"),
    ("tauhaulity.self_guard.manifest", "_parse_manifest_entries"),
    ("tauhaulity.self_guard.manifest", "_build_filesystem_reader"),
    ("tauhaulity.self_guard.manifest", "_build_zip_reader"),
    ("tauhaulity.self_guard.manifest", "_check_unmanifested_py_files"),
    ("tauhaulity.self_guard.negative_control", "run_negative_controls"),
    ("tauhaulity.self_guard.bytecode_audit", "audit_live_bytecode"),
    ("tauhaulity.self_guard.isolated_probe", "run_isolated_self_probe"),
    ("tauhaulity.core.state_seal", "seal_state_dict"),
    ("tauhaulity.core.state_seal", "verify_state_dict"),
    ("tauhaulity.core.state_seal", "verify_state_file"),
    ("tauhaulity.core.state_seal", "read_sealed_json"),
    ("tauhaulity.core.state_seal", "write_sealed_json"),
    ("tauhaulity.core.state_seal", "_derive_store_key"),
    ("tauhaulity.core.state_seal", "_resolve_root_key"),
    ("tauhaulity.core.state_seal", "_canonical_json_bytes"),
    ("tauhaulity.core.state_seal", "_read_state_file_safely"),
    ("tauhaulity.core.policy", "Policy.save"),
    ("tauhaulity.core.policy", "Policy.load_with_status"),
    ("tauhaulity.core.policy", "Policy.load"),
    ("tauhaulity.core.policy", "Policy.from_dict"),
    ("tauhaulity.core.policy", "Policy.tampered_defaults"),
    ("tauhaulity.tools.allowlist", "load_baseline_with_status"),
    ("tauhaulity.tools.allowlist", "load_baseline"),
    ("tauhaulity.tools.allowlist", "write_baseline"),
    ("tauhaulity.tools.suppress", "SuppressionStore.load_with_status"),
    ("tauhaulity.tools.suppress", "SuppressionStore.load"),
    ("tauhaulity.tools.suppress", "SuppressionStore.add"),
    ("tauhaulity.core.verdict", "escalate_verdict_for_state_tamper"),
    ("tauhaulity.engine", "_check_state_seals"),
    ("tauhaulity.runtime.provenance", "build_project_snapshot"),
    ("tauhaulity.runtime.provenance", "verify_file_provenance"),
    ("tauhaulity.runtime.provenance", "_verify_canonical_provenance"),
    ("tauhaulity.runtime.provenance", "classify_origin_strict"),
    ("tauhaulity.runtime.provenance", "is_verified_frozen_stdlib"),
    ("tauhaulity.runtime.provenance", "snapshot_to_env_file"),
    ("tauhaulity.runtime.provenance", "load_snapshot_from_env"),
    ("tauhaulity.runtime.audit_hook", "AuditGuard.apply_policy"),
    ("tauhaulity.runtime.audit_hook", "AuditGuard._on_audit"),
    ("tauhaulity.runtime.audit_hook", "AuditGuard._enforce_provenance"),
    ("tauhaulity.runtime.audit_hook", "AuditGuard._enforce_event"),
    ("tauhaulity.runtime.audit_hook", "AuditGuard._deny"),
    ("tauhaulity.runtime.audit_hook", "GuardPolicy.from_env"),
    ("tauhaulity.runtime.audit_hook", "GuardPolicy.allows"),
    ("tauhaulity.runtime.audit_hook", "arm_shield"),
    ("tauhaulity.runtime.audit_hook", "shield"),
    ("tauhaulity.runtime.audit_hook", "guard_propagation"),
    ("tauhaulity.core.taint_lite", "analyze_tree"),
    ("tauhaulity.core.taint_lite", "classify_sink_call"),
    ("tauhaulity.core.taint_lite", "_ScopeAnalyzer._collect_module_constants"),
    ("tauhaulity.core.taint_lite", "_ScopeAnalyzer._analyze_function"),
    ("tauhaulity.core.taint_lite", "_ScopeAnalyzer._eval_expr"),
    ("tauhaulity.core.taint_lite", "_ScopeAnalyzer._eval_call"),
    ("tauhaulity.core.taint_lite", "_keyword_flag"),
    ("tauhaulity.core.taint_lite", "_yaml_uses_safe_loader"),
    ("tauhaulity.tools.suppress", "compute_ast_body_sha256"),
    ("tauhaulity.tools.suppress", "_safe_read_contained_bytes"),
    ("tauhaulity.tools.suppress", "_evaluate_entry_staleness"),
    ("tauhaulity.tools.suppress", "filter_findings_detailed"),
    ("tauhaulity.tools.suppress", "filter_findings"),
    ("tauhaulity.tools.suppress", "parse_ttl_days"),
    ("tauhaulity.tools.suppress", "SuppressionStore.inspect_staleness"),
    ("tauhaulity.tools.artifact_scan", "_emit_call_findings"),
    ("tauhaulity.tools.artifact_scan", "_apply_suppressions"),
    ("tauhaulity.tools.artifact_scan", "_is_taint_gated_call"),
    ("tauhaulity.core.state_seal", "_is_windows_os"),
    ("tauhaulity.cli", "command_suppress"),
    ("tauhaulity.cli", "command_review"),
    ("tauhaulity.cli", "command_fix"),
    ("tauhaulity.tools.tui_review", "_is_safe_rel_path"),
    ("tauhaulity.tools.tui_review", "_safe_read_snippet_bytes"),
    ("tauhaulity.tools.tui_review", "_sanitize_ascii"),
    ("tauhaulity.tools.tui_review", "_mask_snippet_line"),
    ("tauhaulity.tools.tui_review", "_read_code_snippet"),
    ("tauhaulity.tools.tui_review", "collect_review_items"),
    ("tauhaulity.tools.tui_review", "_format_item_card"),
    ("tauhaulity.tools.tui_review", "_render_plain_summary"),
    ("tauhaulity.tools.tui_review", "_TerminalSession.restore"),
    ("tauhaulity.tools.tui_review", "_handle_suppress"),
    ("tauhaulity.tools.tui_review", "_handle_quarantine"),
    ("tauhaulity.tools.tui_review", "_handle_baseline"),
    ("tauhaulity.tools.tui_review", "terminal_guard"),
    ("tauhaulity.tools.tui_review", "run_review"),
    ("tauhaulity.tools.guided_fix", "_discover_quarantine_actions"),
    ("tauhaulity.tools.guided_fix", "_discover_wildcard_port_actions"),
    ("tauhaulity.tools.guided_fix", "discover_fix_actions"),
    ("tauhaulity.tools.guided_fix", "_apply_action"),
    ("tauhaulity.tools.guided_fix", "run_guided_fix"),
)

# Cross-module imported symbol bindings that must remain identical to source definitions.
CRITICAL_BINDINGS: Final[tuple[tuple[str, str, str, str], ...]] = (
    ("tauhaulity.engine", "compute_verdict", "tauhaulity.core.verdict", "compute_verdict"),
    ("tauhaulity.cli", "run_scan", "tauhaulity.engine", "run_scan"),
    ("tauhaulity.mcp.server", "run_scan", "tauhaulity.engine", "run_scan"),
    ("tauhaulity.engine", "enforce_self_integrity", "tauhaulity.self_guard", "enforce_self_integrity"),
    ("tauhaulity.self_guard", "verify_package_manifest", "tauhaulity.self_guard.manifest", "verify_package_manifest"),
    ("tauhaulity.self_guard", "audit_live_bytecode", "tauhaulity.self_guard.bytecode_audit", "audit_live_bytecode"),
    ("tauhaulity.self_guard", "run_negative_controls", "tauhaulity.self_guard.negative_control", "run_negative_controls"),
    ("tauhaulity.self_guard", "run_isolated_self_probe", "tauhaulity.self_guard.isolated_probe", "run_isolated_self_probe"),
    ("tauhaulity.mcp.server", "enforce_self_integrity", "tauhaulity.self_guard", "enforce_self_integrity"),
    ("tauhaulity.br.br_system", "enforce_self_integrity", "tauhaulity.self_guard", "enforce_self_integrity"),
    ("tauhaulity.doctor", "verify_self_integrity", "tauhaulity.self_guard", "verify_self_integrity"),
    ("tauhaulity.circuit.framing", "xchacha20_poly1305_seal", "tauhaulity.circuit.aead", "xchacha20_poly1305_seal"),
    ("tauhaulity.circuit.framing", "xchacha20_poly1305_open", "tauhaulity.circuit.aead", "xchacha20_poly1305_open"),
    ("tauhaulity.circuit.framing", "enforce_hybrid_signature_and", "tauhaulity.circuit.sig_gate", "enforce_hybrid_signature_and"),
    ("tauhaulity.circuit.framing", "aes256_gcm_seal", "tauhaulity.circuit.aead", "aes256_gcm_seal"),
    ("tauhaulity.circuit.framing", "aes256_gcm_open", "tauhaulity.circuit.aead", "aes256_gcm_open"),
    ("tauhaulity.tools.taupack", "open_hybrid_envelope", "tauhaulity.circuit.framing", "open_hybrid_envelope"),
    ("tauhaulity.core.state_seal", "hkdf_sha512_extract", "tauhaulity.circuit.combiner", "hkdf_sha512_extract"),
    ("tauhaulity.core.state_seal", "hkdf_sha512_expand", "tauhaulity.circuit.combiner", "hkdf_sha512_expand"),
    ("tauhaulity.core.policy", "verify_state_file", "tauhaulity.core.state_seal", "verify_state_file"),
    ("tauhaulity.core.policy", "write_sealed_json", "tauhaulity.core.state_seal", "write_sealed_json"),
    ("tauhaulity.tools.allowlist", "verify_state_file", "tauhaulity.core.state_seal", "verify_state_file"),
    ("tauhaulity.tools.allowlist", "write_sealed_json", "tauhaulity.core.state_seal", "write_sealed_json"),
    ("tauhaulity.tools.suppress", "verify_state_file", "tauhaulity.core.state_seal", "verify_state_file"),
    ("tauhaulity.tools.suppress", "write_sealed_json", "tauhaulity.core.state_seal", "write_sealed_json"),
    ("tauhaulity.engine", "verify_state_file", "tauhaulity.core.state_seal", "verify_state_file"),
)

_C_HASH_MODULES: Final[frozenset[str]] = frozenset({"_hashlib", "_sha2", "_sha512", "_blake2"})
_EMPTY_SHA512_HEX: Final[str] = (
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
)
_EMPTY_BLAKE2B_HEX: Final[str] = (
    "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
    "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
)


def _normalize_const(value: object) -> object:
    """Convert a ``co_consts`` entry into a deterministic, type-tagged value.

    Prevents ``True == 1`` or ``-0.0 == 0.0`` collisions and normalizes nested
    ``CodeType`` objects without relying on memory addresses or source filenames.
    """

    if isinstance(value, types.CodeType):
        return _code_fingerprint(value)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("int", value)
    if isinstance(value, float):
        return ("float", repr(value))
    if isinstance(value, complex):
        return ("complex", repr(value))
    if isinstance(value, (str, bytes, type(None))):
        return (type(value).__name__, value)
    if isinstance(value, tuple):
        return ("tuple", tuple(_normalize_const(item) for item in value))
    if isinstance(value, frozenset):
        normalized = sorted((_normalize_const(item) for item in value), key=repr)
        return ("frozenset", tuple(normalized))
    return (type(value).__qualname__, repr(value))


def _code_fingerprint(code: types.CodeType) -> tuple[object, ...]:
    """Build a canonical structural fingerprint for a compiled ``CodeType``."""

    return (
        "code",
        code.co_name,
        code.co_qualname,
        code.co_argcount,
        code.co_posonlyargcount,
        code.co_kwonlyargcount,
        code.co_flags,
        code.co_code,
        tuple(_normalize_const(item) for item in code.co_consts),
        code.co_names,
        code.co_varnames,
        code.co_freevars,
        code.co_cellvars,
    )


def _index_code_objects(root_code: types.CodeType) -> dict[str, types.CodeType]:
    """Recursively index every ``CodeType`` in a compiled module by ``co_qualname``."""

    index: dict[str, types.CodeType] = {}
    stack: list[types.CodeType] = [root_code]
    while stack:
        current = stack.pop()
        if current.co_qualname not in index:
            index[current.co_qualname] = current
        for const in current.co_consts:
            if isinstance(const, types.CodeType):
                stack.append(const)
    return index


def _read_module_source(module: types.ModuleType) -> tuple[bytes | None, str, str | None]:
    """Read raw Python source bytes for a loaded module via loader or filesystem.

    Returns:
        Tuple ``(source_bytes, filename, error_message)``.
    """

    filename = getattr(module, "__file__", None)
    if not isinstance(filename, str) or not filename:
        return None, "<unknown>", f"module {module.__name__!r} has no __file__ path"

    spec = getattr(module, "__spec__", None)
    loader = getattr(spec, "loader", None)
    get_data = getattr(loader, "get_data", None)

    if callable(get_data):
        try:
            raw = get_data(filename)
        except OSError:
            raw = None
        if isinstance(raw, bytes):
            return raw, filename, None

    path = Path(filename)
    if path.is_file():
        try:
            return path.read_bytes(), filename, None
        except OSError as exc:
            return None, filename, f"cannot read source for {module.__name__!r} ({filename}): {exc}"

    return None, filename, f"source file unavailable for {module.__name__!r} ({filename})"


def _extract_static_literal(
    node: ast.AST,
    module_constants: Mapping[str, object],
) -> tuple[bool, object]:
    """Resolve a literal or top-level constant AST default expression to a normalized value."""

    if isinstance(node, ast.Constant):
        return True, _normalize_const(node.value)
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.USub, ast.UAdd))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, (int, float, complex))
        and not isinstance(node.operand.value, bool)
    ):
        val = -node.operand.value if isinstance(node.op, ast.USub) else +node.operand.value
        return True, _normalize_const(val)
    if isinstance(node, ast.Tuple):
        resolved_items: list[object] = []
        for elem in node.elts:
            ok, norm = _extract_static_literal(elem, module_constants)
            if not ok:
                return False, None
            resolved_items.append(norm)
        return True, ("tuple", tuple(resolved_items))
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "frozenset"
        and not node.keywords
    ):
        if not node.args:
            return True, ("frozenset", ())
        if len(node.args) == 1 and isinstance(node.args[0], (ast.Set, ast.List, ast.Tuple)):
            resolved_set: list[object] = []
            for elem in node.args[0].elts:
                ok, norm = _extract_static_literal(elem, module_constants)
                if not ok:
                    return False, None
                resolved_set.append(norm)
            return True, ("frozenset", tuple(sorted(resolved_set, key=repr)))
    if isinstance(node, ast.Name) and node.id in module_constants:
        return True, module_constants[node.id]
    return False, None


def _index_ast_defaults(
    tree: ast.Module,
) -> dict[str, tuple[tuple[tuple[bool, object], ...], dict[str, tuple[bool, object]]]]:
    """Index expected positional and keyword-only default specifications by qualname."""

    module_constants: dict[str, object] = {}
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value is not None
        ):
            ok, norm = _extract_static_literal(stmt.value, module_constants)
            if ok:
                module_constants[stmt.target.id] = norm
        elif (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            ok, norm = _extract_static_literal(stmt.value, module_constants)
            if ok:
                module_constants[stmt.targets[0].id] = norm

    indexed: dict[
        str,
        tuple[tuple[tuple[bool, object], ...], dict[str, tuple[bool, object]]],
    ] = {}

    def _visit_body(body: list[ast.stmt], prefix: str) -> None:
        for stmt in body:
            if isinstance(stmt, ast.ClassDef):
                qual = f"{prefix}.{stmt.name}" if prefix else stmt.name
                _visit_body(stmt.body, qual)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}.{stmt.name}" if prefix else stmt.name
                pos_defaults = tuple(
                    _extract_static_literal(expr, module_constants)
                    for expr in stmt.args.defaults
                )
                kw_defaults: dict[str, tuple[bool, object]] = {}
                for kwarg, kw_expr in zip(stmt.args.kwonlyargs, stmt.args.kw_defaults, strict=True):
                    if kw_expr is not None:
                        kw_defaults[kwarg.arg] = _extract_static_literal(kw_expr, module_constants)
                if qual not in indexed:
                    indexed[qual] = (pos_defaults, kw_defaults)

    _visit_body(tree.body, "")
    return indexed


def _decorator_kind(node: ast.expr) -> str | None:
    """Classify supported descriptor/wrapper AST decorators by canonical name."""

    if isinstance(node, ast.Name) and node.id in {"classmethod", "staticmethod", "contextmanager"}:
        return node.id
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "contextlib"
        and node.attr == "contextmanager"
    ):
        return "contextmanager"
    return None


def _index_ast_decorators(tree: ast.Module) -> dict[str, tuple[str, ...]]:
    """Index AST decorator tags per qualname in outer-to-inner declaration order."""

    indexed: dict[str, tuple[str, ...]] = {}

    def _visit_body(body: list[ast.stmt], prefix: str) -> None:
        for stmt in body:
            if isinstance(stmt, ast.ClassDef):
                qual = f"{prefix}.{stmt.name}" if prefix else stmt.name
                _visit_body(stmt.body, qual)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}.{stmt.name}" if prefix else stmt.name
                tags: list[str] = []
                for dec in stmt.decorator_list:
                    kind = _decorator_kind(dec)
                    if kind is not None:
                        tags.append(kind)
                if qual not in indexed:
                    indexed[qual] = tuple(tags)

    _visit_body(tree.body, "")
    return indexed


def _load_contextmanager_helper_code() -> tuple[types.CodeType | None, str | None]:
    """Re-compile ``contextlib`` source to obtain the genuine ``contextmanager`` helper code."""

    cm_source, cm_filename, cm_err = _read_module_source(contextlib)
    if cm_err is not None or cm_source is None:
        return None, cm_err or "contextlib source unavailable"
    try:
        cm_compiled = compile(
            cm_source,
            cm_filename,
            "exec",
            dont_inherit=True,
            optimize=sys.flags.optimize,
        )
    except (SyntaxError, ValueError) as exc:
        return None, f"cannot compile contextlib source: {exc}"
    cm_index = _index_code_objects(cm_compiled)
    helper_code = cm_index.get("contextmanager.<locals>.helper")
    if helper_code is None:
        return None, "contextlib source does not define contextmanager.<locals>.helper"
    return helper_code, None


def _unwrap_contextmanager(
    label: str,
    live_obj: object,
    mod_name: str,
    attr_path: str,
    expected_helper_code: types.CodeType,
) -> tuple[types.FunctionType | None, list[str]]:
    """Verify a ``@contextmanager`` outer wrapper and return its genuine ``__wrapped__`` target."""

    if type(live_obj) is not types.FunctionType:
        return None, [
            f"critical symbol {label} expected contextmanager wrapper function, "
            f"got {type(live_obj).__name__}"
        ]
    if live_obj.__globals__ is not contextlib.__dict__:
        return None, [
            f"critical symbol {label} contextmanager wrapper __globals__ forged "
            "(detached from contextlib.__dict__)"
        ]
    if live_obj.__module__ != mod_name:
        return None, [
            f"critical symbol {label} wrapper module hijacked: expected {mod_name!r}, "
            f"got {live_obj.__module__!r}"
        ]
    if live_obj.__qualname__ != attr_path:
        return None, [
            f"critical symbol {label} wrapper qualname hijacked: expected {attr_path!r}, "
            f"got {live_obj.__qualname__!r}"
        ]
    if live_obj.__defaults__ is not None or live_obj.__kwdefaults__ is not None:
        return None, [f"critical symbol {label} contextmanager wrapper defaults tampered"]

    code_diffs = _compare_code_objects(
        f"{label} (contextmanager wrapper)", live_obj.__code__, expected_helper_code
    )
    if code_diffs:
        return None, code_diffs

    live_closure = live_obj.__closure__
    if (
        live_closure is None
        or len(live_closure) != 1
        or not isinstance(live_closure[0], types.CellType)
    ):
        return None, [f"critical symbol {label} contextmanager wrapper closure tampered"]

    wrapped = getattr(live_obj, "__wrapped__", None)
    if type(wrapped) is not types.FunctionType:
        return None, [
            f"critical symbol {label} __wrapped__ missing or replaced by {type(wrapped).__name__}"
        ]
    if wrapped is not live_closure[0].cell_contents:
        return None, [
            f"critical symbol {label} contextmanager closure diverges from __wrapped__"
        ]
    return wrapped, []


def _compare_function_defaults(
    symbol_label: str,
    live_obj: types.FunctionType,
    expected_pos: tuple[tuple[bool, object], ...],
    expected_kw: dict[str, tuple[bool, object]],
) -> list[str]:
    """Verify live ``__defaults__`` and ``__kwdefaults__`` match source AST defaults."""

    failures: list[str] = []
    live_pos = live_obj.__defaults__
    if not expected_pos:
        if live_pos is not None:
            failures.append(
                f"defaults tampered for {symbol_label}: expected None, got {live_pos!r}"
            )
    else:
        if not isinstance(live_pos, tuple) or len(live_pos) != len(expected_pos):
            failures.append(
                f"defaults arity tampered for {symbol_label}: expected {len(expected_pos)}, "
                f"got {len(live_pos) if isinstance(live_pos, tuple) else type(live_pos).__name__}"
            )
        else:
            for idx, (is_static, expected_norm) in enumerate(expected_pos):
                if is_static and _normalize_const(live_pos[idx]) != expected_norm:
                    failures.append(
                        f"positional default[{idx}] tampered for {symbol_label}"
                    )

    live_kw = live_obj.__kwdefaults__
    if not expected_kw:
        if live_kw is not None:
            failures.append(
                f"kwdefaults tampered for {symbol_label}: expected None, got {live_kw!r}"
            )
    else:
        if not isinstance(live_kw, dict) or set(live_kw.keys()) != set(expected_kw.keys()):
            failures.append(
                f"kwdefaults keys tampered for {symbol_label}: expected {sorted(expected_kw.keys())}"
            )
        else:
            for kw_name, (is_static, expected_norm) in expected_kw.items():
                if is_static and _normalize_const(live_kw[kw_name]) != expected_norm:
                    failures.append(
                        f"kwdefault {kw_name!r} tampered for {symbol_label}"
                    )

    return failures


def _resolve_attr_path(module: types.ModuleType, attr_path: str) -> tuple[object | None, bool]:
    """Resolve a dotted attribute path on ``module`` without invoking descriptors."""

    current: object = module
    for segment in attr_path.split("."):
        try:
            current = inspect.getattr_static(current, segment)
        except AttributeError:
            return None, False
    return current, True


def _audit_builtins_and_crypto() -> list[str]:
    """Verify core ``builtins``, ``hmac``, and ``hashlib`` callables are genuine C primitives."""

    failures: list[str] = []

    for name in ("open", "__import__", "getattr", "setattr", "compile"):
        fn = getattr(builtins, name, None)
        if not isinstance(fn, types.BuiltinFunctionType):
            failures.append(
                f"builtins.{name} tampered: expected BuiltinFunctionType, got {type(fn).__name__}"
            )

    cmp_fn = getattr(hmac, "compare_digest", None)
    if not isinstance(cmp_fn, types.BuiltinFunctionType):
        failures.append(
            f"hmac.compare_digest tampered: expected BuiltinFunctionType, got {type(cmp_fn).__name__}"
        )
    else:
        try:
            if cmp_fn(b"a", b"a") is not True or cmp_fn(b"a", b"b") is not False:
                failures.append("hmac.compare_digest failed known-answer verification")
        except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered primitive error
            failures.append(f"hmac.compare_digest raised during KAT: {type(exc).__name__}: {exc}")

    sha512_fn = getattr(hashlib, "sha512", None)
    sha512_ok = isinstance(sha512_fn, types.BuiltinFunctionType) or (
        isinstance(sha512_fn, type) and getattr(sha512_fn, "__module__", "") in _C_HASH_MODULES
    )
    if not sha512_ok:
        failures.append(
            f"hashlib.sha512 tampered: expected C primitive, got {type(sha512_fn).__name__}"
        )
    else:
        try:
            actual = sha512_fn(b"").hexdigest()
            if actual != _EMPTY_SHA512_HEX:
                failures.append("hashlib.sha512 failed empty-input known-answer test")
        except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered primitive error
            failures.append(f"hashlib.sha512 raised during KAT: {type(exc).__name__}: {exc}")

    blake2b_fn = getattr(hashlib, "blake2b", None)
    blake2b_ok = isinstance(blake2b_fn, types.BuiltinFunctionType) or (
        isinstance(blake2b_fn, type) and getattr(blake2b_fn, "__module__", "") in _C_HASH_MODULES
    )
    if not blake2b_ok:
        failures.append(
            f"hashlib.blake2b tampered: expected C primitive, got {type(blake2b_fn).__name__}"
        )
    else:
        try:
            actual = blake2b_fn(b"", digest_size=64).hexdigest()
            if actual != _EMPTY_BLAKE2B_HEX:
                failures.append("hashlib.blake2b failed empty-input known-answer test")
        except Exception as exc:  # noqa: BLE001 - fail-closed on any tampered primitive error
            failures.append(f"hashlib.blake2b raised during KAT: {type(exc).__name__}: {exc}")

    return failures


def _compare_code_objects(
    symbol_label: str,
    live_code: types.CodeType,
    expected_code: types.CodeType,
) -> list[str]:
    """Compare critical bytecode and metadata fields between live and freshly compiled code."""

    diffs: list[str] = []
    if live_code.co_code != expected_code.co_code:
        diffs.append("co_code")
    if tuple(_normalize_const(c) for c in live_code.co_consts) != tuple(
        _normalize_const(c) for c in expected_code.co_consts
    ):
        diffs.append("co_consts")
    if live_code.co_names != expected_code.co_names:
        diffs.append("co_names")
    if live_code.co_varnames != expected_code.co_varnames:
        diffs.append("co_varnames")
    if live_code.co_freevars != expected_code.co_freevars:
        diffs.append("co_freevars")
    if live_code.co_cellvars != expected_code.co_cellvars:
        diffs.append("co_cellvars")
    if (
        live_code.co_argcount != expected_code.co_argcount
        or live_code.co_posonlyargcount != expected_code.co_posonlyargcount
        or live_code.co_kwonlyargcount != expected_code.co_kwonlyargcount
        or live_code.co_flags != expected_code.co_flags
    ):
        diffs.append("signature_or_flags")

    if not diffs:
        return []
    return [f"bytecode mismatch for {symbol_label}: modified fields ({', '.join(diffs)})"]


def audit_live_bytecode() -> tuple[bool, list[str], int]:
    """Audit live critical functions, cross-module bindings, and C stdlib primitives.

    Returns:
        Tuple ``(ok, failures, checked_count)`` where ``checked_count`` is the
        number of loaded critical symbols verified against freshly compiled source.
    """

    failures: list[str] = []
    failures.extend(_audit_builtins_and_crypto())

    # Group loaded target symbols by module so each source file is read and compiled once.
    by_module: dict[str, list[str]] = {}
    for mod_name, attr_path in CRITICAL_SYMBOLS:
        if mod_name in sys.modules:
            by_module.setdefault(mod_name, []).append(attr_path)

    checked_count = 0
    for mod_name, attr_paths in by_module.items():
        module = sys.modules.get(mod_name)
        if not isinstance(module, types.ModuleType):
            failures.append(f"sys.modules[{mod_name!r}] is not a ModuleType ({type(module).__name__})")
            continue

        source_bytes, filename, read_err = _read_module_source(module)
        if read_err is not None or source_bytes is None:
            failures.append(read_err or f"missing source for {mod_name}")
            continue

        try:
            compiled = compile(
                source_bytes,
                filename,
                "exec",
                dont_inherit=True,
                optimize=sys.flags.optimize,
            )
            parsed_ast = ast.parse(source_bytes, filename=filename)
        except (SyntaxError, ValueError) as exc:
            failures.append(f"syntax error compiling source for {mod_name}: {exc}")
            continue

        code_index = _index_code_objects(compiled)
        defaults_index = _index_ast_defaults(parsed_ast)
        decorators_index = _index_ast_decorators(parsed_ast)
        cm_helper_code: types.CodeType | None = None
        cm_helper_err: str | None = None
        for attr_path in attr_paths:
            label = f"{mod_name}.{attr_path}"
            live_obj, found = _resolve_attr_path(module, attr_path)
            if not found:
                failures.append(f"missing critical symbol {label}")
                continue
            expected_decorators = decorators_index.get(attr_path, ())
            has_classmethod = "classmethod" in expected_decorators
            has_staticmethod = "staticmethod" in expected_decorators
            has_contextmanager = "contextmanager" in expected_decorators

            if has_classmethod and has_staticmethod:
                failures.append(f"critical symbol {label} has conflicting classmethod/staticmethod decorators")
                continue
            if has_classmethod:
                if type(live_obj) is not classmethod:
                    failures.append(
                        f"critical symbol {label} expected classmethod descriptor, "
                        f"got {type(live_obj).__name__}"
                    )
                    continue
                live_obj = live_obj.__func__
            elif type(live_obj) is classmethod:
                failures.append(
                    f"critical symbol {label} wrapped by unexpected classmethod descriptor"
                )
                continue

            if has_staticmethod:
                if type(live_obj) is not staticmethod:
                    failures.append(
                        f"critical symbol {label} expected staticmethod descriptor, "
                        f"got {type(live_obj).__name__}"
                    )
                    continue
                live_obj = live_obj.__func__
            elif type(live_obj) is staticmethod:
                failures.append(
                    f"critical symbol {label} wrapped by unexpected staticmethod descriptor"
                )
                continue

            if has_contextmanager:
                if cm_helper_code is None and cm_helper_err is None:
                    cm_helper_code, cm_helper_err = _load_contextmanager_helper_code()
                if cm_helper_code is None:
                    failures.append(
                        f"cannot verify contextmanager wrapper for {label}: "
                        f"{cm_helper_err or 'unknown error'}"
                    )
                    continue
                unwrapped, cm_failures = _unwrap_contextmanager(
                    label, live_obj, mod_name, attr_path, cm_helper_code
                )
                if cm_failures or unwrapped is None:
                    failures.extend(cm_failures)
                    continue
                live_obj = unwrapped

            if type(live_obj) is not types.FunctionType:
                failures.append(
                    f"critical symbol {label} replaced by non-function {type(live_obj).__name__}"
                )
                continue
            if live_obj.__globals__ is not module.__dict__:
                failures.append(
                    f"critical symbol {label} __globals__ forged (detached from module dict)"
                )
                continue
            if live_obj.__module__ != mod_name:
                failures.append(
                    f"critical symbol {label} module hijacked: expected {mod_name!r}, got {live_obj.__module__!r}"
                )
                continue
            if live_obj.__qualname__ != attr_path:
                failures.append(
                    f"critical symbol {label} qualname hijacked: expected {attr_path!r}, got {live_obj.__qualname__!r}"
                )
                continue

            expected_code = code_index.get(attr_path)
            if expected_code is None:
                failures.append(f"compiled source for {mod_name} does not define {attr_path!r}")
                continue

            expected_defaults = defaults_index.get(attr_path)
            if expected_defaults is None:
                failures.append(f"parsed AST for {mod_name} does not define {attr_path!r}")
                continue

            live_closure = live_obj.__closure__
            expects_closure = bool(expected_code.co_freevars)
            if (live_closure is not None) != expects_closure:
                failures.append(
                    f"critical symbol {label} closure mismatch (possible decorator wrapper)"
                )
                continue
            if live_closure is not None and (
                len(live_closure) != len(expected_code.co_freevars)
                or not all(isinstance(cell, types.CellType) for cell in live_closure)
            ):
                failures.append(
                    f"critical symbol {label} closure cell integrity mismatch"
                )
                continue

            failures.extend(
                _compare_function_defaults(
                    label,
                    live_obj,
                    expected_defaults[0],
                    expected_defaults[1],
                )
            )
            failures.extend(_compare_code_objects(label, live_obj.__code__, expected_code))
            checked_count += 1

    for consumer_mod_name, consumer_attr, owner_mod_name, owner_attr in CRITICAL_BINDINGS:
        if consumer_mod_name not in sys.modules:
            continue
        consumer_mod = sys.modules[consumer_mod_name]
        if not isinstance(consumer_mod, types.ModuleType):
            failures.append(
                f"sys.modules[{consumer_mod_name!r}] is not a ModuleType ({type(consumer_mod).__name__})"
            )
            continue
        if owner_mod_name not in sys.modules:
            failures.append(
                f"owner module {owner_mod_name!r} absent from sys.modules while "
                f"consumer {consumer_mod_name!r} is loaded"
            )
            continue
        owner_mod = sys.modules[owner_mod_name]
        if not isinstance(owner_mod, types.ModuleType):
            failures.append(
                f"sys.modules[{owner_mod_name!r}] is not a ModuleType ({type(owner_mod).__name__})"
            )
            continue
        consumer_obj, consumer_ok = _resolve_attr_path(consumer_mod, consumer_attr)
        if not consumer_ok:
            failures.append(
                f"cross-module binding deleted or missing: {consumer_mod_name}.{consumer_attr}"
            )
            continue
        owner_obj, owner_ok = _resolve_attr_path(owner_mod, owner_attr)
        if not owner_ok:
            failures.append(
                f"owner symbol deleted or missing: {owner_mod_name}.{owner_attr}"
            )
            continue
        if consumer_obj is not owner_obj:
            failures.append(
                f"cross-module binding tampered: {consumer_mod_name}.{consumer_attr} "
                f"diverges from {owner_mod_name}.{owner_attr}"
            )

    return len(failures) == 0, failures, checked_count
