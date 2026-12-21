"""Hostile adversarial tests for TAUHAULITY v0.6.5 Sprint 2.

Targets:
1. ``tauhaulity.core.taint_lite`` + ``tauhaulity.tools.artifact_scan``
2. ``tauhaulity.tools.suppress`` v2 + ``artifact_scan`` + ``p06_supply`` + ``cli``
3. ``tauhaulity.tools.git_sentinel._looks_random`` honeytoken decoy veto precision
4. ``tauhaulity.core.state_seal.write_sealed_json`` Windows sharing-violation retries

Tests run against real AST parsing, real disk trees, real sealed JSON stores,
and real CLI dispatch. Minimal fault injection is used solely inside the
``state_seal`` retry tests (patching ``_is_windows_os`` and ``os.replace``
without mutating ``os.name``) and non-interactive ``sys.stdin`` for CLI tests.
Failing assertions intentionally surface genuine production defects rather than
masking them.
"""

from __future__ import annotations

import ast
import io
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import pytest

from tauhaulity.cli import EXIT_OK, EXIT_USAGE, main as cli_main
from tauhaulity.core import state_seal as seal_mod
from tauhaulity.core import taint_lite
from tauhaulity.core.contracts import ScanContext, ScanOptions
from tauhaulity.core.state_seal import (
    SUPPRESS_STORE_NAME,
    StateSealError,
    verify_state_file,
    write_sealed_json,
)
from tauhaulity.pillars import p06_supply
from tauhaulity.tools import artifact_scan, git_sentinel, suppress

BASE_NOW = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)

# Split synthetic secret literal so secret scanners do not treat fixtures as live creds.
_SYNTHETIC_GH_SECRET = "ghp_" + "A7" * 9 + "k9" * 9


def _write(root: Path, rel: str, content: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def _find_call(tree: ast.AST, predicate: Callable[[ast.Call], bool]) -> ast.Call:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and predicate(node):
            return node
    raise AssertionError("expected call node not found in parsed AST")


def _classify(
    source: str,
    predicate: Callable[[ast.Call], bool],
    *,
    enclosing_func: str | None = None,
    aliases: dict[str, str] | None = None,
) -> taint_lite.TaintVerdict:
    tree = ast.parse(source)
    taint_map = taint_lite.analyze_tree(tree, aliases=aliases)
    call = _find_call(tree, predicate)
    alias_map = (
        aliases
        if aliases is not None
        else taint_lite._collect_import_aliases(tree)
    )
    return taint_lite.classify_sink_call(
        call,
        alias_map,
        taint_map,
        enclosing_func=enclosing_func,
    )


def _is_attr_call(attr: str) -> Callable[[ast.Call], bool]:
    return lambda node: isinstance(node.func, ast.Attribute) and node.func.attr == attr


def _is_name_call(name: str) -> Callable[[ast.Call], bool]:
    return lambda node: isinstance(node.func, ast.Name) and node.func.id == name


def _is_any_call(node: ast.Call, name: str) -> bool:
    return (isinstance(node.func, ast.Name) and node.func.id == name) or (
        isinstance(node.func, ast.Attribute) and node.func.attr == name
    )


def _make_non_tty_stdin(text: str = "") -> io.StringIO:
    stream = io.StringIO(text)
    stream.isatty = lambda: False  # type: ignore[method-assign]
    return stream


# ---------------------------------------------------------------------------
# 1. taint_lite.py + artifact_scan.py adversarial cases
# ---------------------------------------------------------------------------


def test_taint_nested_list_environ_subprocess_confirmed_in_taint_lite() -> None:
    source = (
        "import os\n"
        "import subprocess\n"
        "def run_cmd():\n"
        "    subprocess.run(['sh', '-c', os.environ['CMD']])\n"
    )
    verdict = _classify(source, _is_attr_call("run"), enclosing_func="run_cmd")
    assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert verdict.level is taint_lite.TaintLevel.TAINTED
    assert "os.environ" in verdict.trace
    assert "subprocess.run" in verdict.trace


def test_artifact_scan_reports_nested_list_environ_subprocess(tmp_path: Path) -> None:
    source = (
        "import os\n"
        "import subprocess\n"
        "def run_cmd():\n"
        "    subprocess.run(['sh', '-c', os.environ['CMD']])\n"
    )
    _write(tmp_path, "runner.py", source)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert report.findings, (
        "artifact_scan silently dropped subprocess.run(['sh', '-c', os.environ['CMD']]) "
        "because shell=True was omitted"
    )
    assert any(
        f.confidence == taint_lite.CONFIDENCE_CONFIRMED and f.severity == "high"
        for f in report.findings
    )


@pytest.mark.parametrize(
    "source",
    [
        (
            "import subprocess\n"
            "def run_opts():\n"
            "    opts = {'shell': True}\n"
            "    subprocess.run(['echo', 'ok'], **opts)\n"
        ),
        (
            "import subprocess\n"
            "def run_inline_unpack():\n"
            "    subprocess.run(['echo', 'ok'], **{'shell': True})\n"
        ),
        (
            "import subprocess\n"
            "def run_flag_var():\n"
            "    flag = True\n"
            "    subprocess.run(['echo', 'ok'], shell=flag)\n"
        ),
    ],
)
def test_taint_indirect_shell_true_never_safe(source: str) -> None:
    verdict = _classify(source, _is_attr_call("run"))
    # Even when cmd is literal, indirect shell=True enables shell metachar execution.
    assert verdict.confidence != taint_lite.CONFIDENCE_SAFE, (
        f"indirect shell=True was downgraded to SAFE: {verdict}"
    )


@pytest.mark.parametrize(
    ("rel_name", "source"),
    [
        (
            "opts.py",
            (
                "import os, subprocess\n"
                "def run_opts():\n"
                "    opts = {'shell': True}\n"
                "    cmd = os.environ['CMD']\n"
                "    subprocess.run(cmd, **opts)\n"
            ),
        ),
        (
            "flag.py",
            (
                "import os, subprocess\n"
                "def run_flag():\n"
                "    flag = True\n"
                "    cmd = 'echo ok'\n"
                "    subprocess.run(cmd, shell=flag)\n"
            ),
        ),
    ],
)
def test_artifact_scan_indirect_shell_true_not_dropped(
    tmp_path: Path, rel_name: str, source: str
) -> None:
    _write(tmp_path, rel_name, source)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert report.findings, f"artifact_scan missed indirect shell=True in {rel_name}"
    assert any(f.confidence == taint_lite.CONFIDENCE_CONFIRMED for f in report.findings)


def test_taint_walrus_extend_join_fstring_to_popen_with_trace() -> None:
    source = (
        "import os\n"
        "import subprocess\n"
        "def launch():\n"
        "    parts = ['echo']\n"
        "    if (val := os.getenv('X')):\n"
        "        parts.extend([val])\n"
        "    joined = ' '.join(parts)\n"
        "    cmd = f'prefix {joined}'\n"
        "    subprocess.Popen(cmd)\n"
    )
    verdict = _classify(source, _is_attr_call("Popen"), enclosing_func="launch")
    assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert verdict.level is taint_lite.TaintLevel.TAINTED
    assert "os.getenv (line 5)" in verdict.trace
    assert "val" in verdict.trace
    assert "parts" in verdict.trace
    assert "joined" in verdict.trace
    assert "cmd" in verdict.trace
    assert "subprocess.Popen (line 9)" in verdict.trace


def test_artifact_scan_walrus_extend_join_fstring_to_popen(tmp_path: Path) -> None:
    source = (
        "import os\n"
        "import subprocess\n"
        "def launch():\n"
        "    parts = ['echo']\n"
        "    if (val := os.getenv('X')):\n"
        "        parts.extend([val])\n"
        "    joined = ' '.join(parts)\n"
        "    cmd = f'prefix {joined}'\n"
        "    subprocess.Popen(cmd)\n"
    )
    _write(tmp_path, "launch.py", source)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert report.findings, (
        "artifact_scan dropped tainted subprocess.Popen(cmd) when shell=True was omitted"
    )
    assert any(
        f.confidence == taint_lite.CONFIDENCE_CONFIRMED and "os.getenv" in f.taint_trace
        for f in report.findings
    )


def test_eval_alias_and_getattr_builtins_evasion(tmp_path: Path) -> None:
    alias_src = (
        "def run_alias():\n"
        "    user_input = input()\n"
        "    alias = eval\n"
        "    return alias(user_input)\n"
    )
    alias_verdict = _classify(alias_src, _is_name_call("alias"), enclosing_func="run_alias")
    assert alias_verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED, (
        f"eval alias bypass was not CONFIRMED_RISK: {alias_verdict}"
    )

    getattr_src = (
        "def run_getattr():\n"
        "    return getattr(__builtins__, 'eval')(input())\n"
    )
    getattr_verdict = _classify(
        getattr_src,
        lambda node: isinstance(node.func, ast.Call)
        and isinstance(node.func.func, ast.Name)
        and node.func.func.id == "getattr",
        enclosing_func="run_getattr",
    )
    assert getattr_verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED, (
        f"getattr(__builtins__, 'eval')(input()) bypass was not CONFIRMED_RISK: {getattr_verdict}"
    )

    _write(tmp_path, "evasion.py", alias_src + "\n" + getattr_src)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert len(report.findings) >= 2, (
        f"artifact_scan missed eval alias and/or getattr(__builtins__, 'eval'): {report.findings}"
    )


def test_reassignment_escalation_clean_to_tainted(tmp_path: Path) -> None:
    source = (
        "import sys\n"
        "def escalate():\n"
        "    x = 'safe'\n"
        "    x = sys.argv[1]\n"
        "    return eval(x)\n"
    )
    verdict = _classify(source, _is_name_call("eval"), enclosing_func="escalate")
    assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "sys.argv (line 4)" in verdict.trace
    assert "eval (line 5)" in verdict.trace

    _write(tmp_path, "esc.py", source)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert any(
        f.confidence == taint_lite.CONFIDENCE_CONFIRMED and "sys.argv" in f.taint_trace
        for f in report.findings
    )


def test_branch_join_clean_and_tainted_is_tainted(tmp_path: Path) -> None:
    source = (
        "import subprocess\n"
        "def choose(cond):\n"
        "    if cond:\n"
        "        cmd = ['git', 'status']\n"
        "    else:\n"
        "        cmd = [input()]\n"
        "    subprocess.run(cmd)\n"
    )
    verdict = _classify(source, _is_attr_call("run"), enclosing_func="choose")
    assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert verdict.level is taint_lite.TaintLevel.TAINTED
    assert "input" in verdict.trace

    _write(tmp_path, "branch.py", source)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert any(
        f.confidence == taint_lite.CONFIDENCE_CONFIRMED and "input" in f.taint_trace
        for f in report.findings
    ), "artifact_scan dropped tainted branch-joined subprocess.run(cmd)"


def test_closure_capture_unknown_tainted_and_late_binding() -> None:
    unknown_src = (
        "def outer(x):\n"
        "    def inner():\n"
        "        return eval(x)\n"
        "    return inner()\n"
    )
    verdict_unknown = _classify(
        unknown_src, _is_name_call("eval"), enclosing_func="outer.inner"
    )
    assert verdict_unknown.confidence == taint_lite.CONFIDENCE_REVIEW
    assert verdict_unknown.level is taint_lite.TaintLevel.UNKNOWN

    tainted_src = (
        "import os\n"
        "def outer():\n"
        "    x = os.environ['EXPR']\n"
        "    def inner():\n"
        "        return eval(x)\n"
        "    return inner()\n"
    )
    verdict_tainted = _classify(
        tainted_src, _is_name_call("eval"), enclosing_func="outer.inner"
    )
    assert verdict_tainted.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "os.environ" in verdict_tainted.trace

    late_binding_src = (
        "import os\n"
        "def outer():\n"
        "    def inner():\n"
        "        return eval(x)\n"
        "    x = os.environ['EXPR']\n"
        "    return inner()\n"
    )
    verdict_late = _classify(
        late_binding_src, _is_name_call("eval"), enclosing_func="outer.inner"
    )
    assert verdict_late.confidence != taint_lite.CONFIDENCE_SAFE
    assert verdict_late.confidence == taint_lite.CONFIDENCE_CONFIRMED, (
        f"late-bound tainted closure lost precision: {verdict_late}"
    )


def test_cyclic_assignments_terminate_deterministically() -> None:
    source = (
        "def cycle():\n"
        "    a = b\n"
        "    b = c\n"
        "    c = a\n"
        "    eval(a)\n"
        "def loop_cycle(flag):\n"
        "    a = 'safe'\n"
        "    b = 'safe'\n"
        "    c = input()\n"
        "    while flag:\n"
        "        a = b\n"
        "        b = c\n"
        "        c = a\n"
        "    eval(a)\n"
    )
    started = time.monotonic()
    v1 = _classify(source, _is_name_call("eval"), enclosing_func="cycle")
    v2 = _classify(source, _is_name_call("eval"), enclosing_func="cycle")
    elapsed = time.monotonic() - started
    assert elapsed < 2.0
    assert v1 == v2
    assert v1.confidence != taint_lite.CONFIDENCE_SAFE

    tree = ast.parse(source)
    tmap = taint_lite.analyze_tree(tree)
    eval_calls = [
        node for node in ast.walk(tree) if isinstance(node, ast.Call) and _is_any_call(node, "eval")
    ]
    assert len(eval_calls) == 2
    loop_eval = max(eval_calls, key=lambda n: n.lineno)
    v_loop = taint_lite.classify_sink_call(
        loop_eval,
        {},
        tmap,
        enclosing_func="loop_cycle",
    )
    assert v_loop.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "input" in v_loop.trace


def test_pickle_loads_file_read_and_literal_bytes(tmp_path: Path) -> None:
    file_src = (
        "import pickle\n"
        "def load_disk():\n"
        "    data = open('x.pkl', 'rb').read()\n"
        "    return pickle.loads(data)\n"
    )
    v_file = _classify(file_src, _is_attr_call("loads"), enclosing_func="load_disk")
    assert v_file.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "open" in v_file.trace or ".read" in v_file.trace

    lit_src = (
        "import pickle\n"
        "def load_bytes():\n"
        "    data = b'\\x80\\x04N.'\n"
        "    return pickle.loads(data)\n"
    )
    v_lit = _classify(lit_src, _is_attr_call("loads"), enclosing_func="load_bytes")
    assert v_lit.confidence == taint_lite.CONFIDENCE_REVIEW
    assert v_lit.confidence != taint_lite.CONFIDENCE_SAFE

    _write(tmp_path, "pkl_file.py", file_src)
    _write(tmp_path, "pkl_bytes.py", lit_src)
    report = artifact_scan.scan_source_tree(tmp_path)
    by_file = {f.rel_path: f for f in report.findings}
    assert by_file["pkl_file.py"].confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert by_file["pkl_file.py"].severity == "high"
    assert by_file["pkl_bytes.py"].confidence == taint_lite.CONFIDENCE_REVIEW
    assert by_file["pkl_bytes.py"].severity == "low"


def test_yaml_load_without_safe_loader(tmp_path: Path) -> None:
    tainted_src = (
        "import yaml\n"
        "def parse_file():\n"
        "    stream = open('cfg.yml', 'r')\n"
        "    return yaml.load(stream)\n"
    )
    v_tainted = _classify(tainted_src, _is_attr_call("load"), enclosing_func="parse_file")
    assert v_tainted.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "open" in v_tainted.trace

    param_src = (
        "import yaml\n"
        "def parse_stream(stream):\n"
        "    return yaml.load(stream)\n"
    )
    v_param = _classify(param_src, _is_attr_call("load"), enclosing_func="parse_stream")
    assert v_param.confidence != taint_lite.CONFIDENCE_SAFE
    # Default yaml.load without SafeLoader allows arbitrary object instantiation even on unknown stream.
    assert v_param.confidence == taint_lite.CONFIDENCE_CONFIRMED, (
        f"yaml.load(stream) without SafeLoader downgraded to {v_param.confidence}: {v_param}"
    )

    _write(tmp_path, "y_file.py", tainted_src)
    _write(tmp_path, "y_param.py", param_src)
    report = artifact_scan.scan_source_tree(tmp_path)
    by_file = {f.rel_path: f for f in report.findings}
    assert by_file["y_file.py"].confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "y_param.py" in by_file
    assert by_file["y_param.py"].confidence != taint_lite.CONFIDENCE_SAFE


def test_literal_subprocess_git_status_is_safe_and_suppressed(tmp_path: Path) -> None:
    source = (
        "import subprocess\n"
        "def git_status():\n"
        "    return subprocess.run(['git', 'status'], check=False)\n"
    )
    verdict = _classify(source, _is_attr_call("run"), enclosing_func="git_status")
    assert verdict.confidence == taint_lite.CONFIDENCE_SAFE
    assert verdict.level is taint_lite.TaintLevel.CLEAN

    _write(tmp_path, "safe_git.py", source)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert report.findings == ()


def test_utf8_bom_source_scans_and_hashes_cleanly(tmp_path: Path) -> None:
    raw_src = (
        "import os\n"
        "def boom():\n"
        "    return os.system('echo bom')\n"
    )
    _write(tmp_path, "bom_mod.py", b"\xef\xbb\xbf" + raw_src.encode("utf-8"))
    report = artifact_scan.scan_source_tree(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].symbol == "boom"
    assert report.findings[0].confidence == taint_lite.CONFIDENCE_CONFIRMED

    bom_hash = suppress.compute_ast_body_sha256(tmp_path, "bom_mod.py", "boom")
    assert len(bom_hash) == 64

    _write(tmp_path, "plain_mod.py", raw_src)
    plain_hash = suppress.compute_ast_body_sha256(tmp_path, "plain_mod.py", "boom")
    assert bom_hash == plain_hash


def test_deeply_nested_ast_does_not_raise_recursion_error(tmp_path: Path) -> None:
    # Build a valid 1500-level nested AST directly to bypass CPython parser nesting caps
    # and stress taint_lite's recursive _eval_expr directly.
    expr: ast.expr = ast.Constant(value=1)
    for _ in range(1500):
        expr = ast.BinOp(left=expr, op=ast.Add(), right=ast.Constant(value=1))
    tree = ast.Module(
        body=[
            ast.Assign(targets=[ast.Name(id="x", ctx=ast.Store())], value=expr),
            ast.Expr(
                value=ast.Call(
                    func=ast.Name(id="eval", ctx=ast.Load()),
                    args=[ast.Name(id="x", ctx=ast.Load())],
                    keywords=[],
                )
            ),
        ],
        type_ignores=[],
    )
    # Assign AST locations iteratively because ast.fix_missing_locations() is itself recursive.
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.expr, ast.stmt)):
            node.lineno = 1
            node.col_offset = 0
            node.end_lineno = 1
            node.end_col_offset = 0
        stack.extend(ast.iter_child_nodes(node))

    # Must not crash with RecursionError.
    taint_map = taint_lite.analyze_tree(tree)
    assert isinstance(taint_map, taint_lite.FunctionTaintMap)

    # Also verify artifact_scan survives a deeply nested source file cleanly.
    deep_src = "import os\nx = " + ("(" * 400) + "1" + (")" * 400) + "\nos.system('ok')\n"
    _write(tmp_path, "deep.py", deep_src)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert isinstance(report, artifact_scan.ArtifactReport)


# ---------------------------------------------------------------------------
# 2. suppress.py v2 + artifact_scan.py + p06_supply.py + cli.py adversarial cases
# ---------------------------------------------------------------------------


def test_class_method_isolation_and_signature_mutations_flip_stale(tmp_path: Path) -> None:
    two_classes = (
        "import os\n"
        "class A:\n"
        "    def run(self, x=1):\n"
        "        return os.system('echo a')\n"
        "class B:\n"
        "    def run(self, x=1):\n"
        "        return os.system('echo b')\n"
    )
    _write(tmp_path, "classes.py", two_classes)
    keys = suppress.list_suppression_candidates(tmp_path)
    symbols = {k.symbol for k in keys}
    assert symbols == {"A.run", "B.run"}

    key_a = next(k for k in keys if k.symbol == "A.run")
    store = suppress.SuppressionStore(tmp_path)
    assert store.add([key_a], "reviewed class A only", now=BASE_NOW) == 1

    # Suppressing A.run must NOT suppress B.run.
    findings = list(artifact_scan.scan_source_tree(tmp_path).findings)
    active, suppressed, stale = suppress.filter_findings_detailed(
        findings, store, now=BASE_NOW + timedelta(seconds=5)
    )
    assert suppressed == 1
    assert stale == []
    assert [f.symbol for f in active] == ["B.run"]

    # Adding @staticmethod to A.run must invalidate the suppression.
    mutated_deco = two_classes.replace(
        "class A:\n    def run(self, x=1):",
        "class A:\n    @staticmethod\n    def run(x=1):",
    )
    _write(tmp_path, "classes.py", mutated_deco)
    findings_deco = list(artifact_scan.scan_source_tree(tmp_path).findings)
    active_d, sup_d, stale_d = suppress.filter_findings_detailed(
        findings_deco, store, now=BASE_NOW + timedelta(seconds=10)
    )
    assert sup_d == 0
    assert len(active_d) == 2
    assert len(stale_d) == 1
    assert stale_d[0].code == suppress.STALE_SUPPRESSION_CODE
    assert stale_d[0].entry.symbol == "A.run"

    # Mutating default argument x=1 -> x=2 must also invalidate the original grant.
    mutated_default = two_classes.replace("def run(self, x=1):\n        return os.system('echo a')", "def run(self, x=2):\n        return os.system('echo a')")
    _write(tmp_path, "classes.py", mutated_default)
    findings_def = list(artifact_scan.scan_source_tree(tmp_path).findings)
    active_def, sup_def, stale_def = suppress.filter_findings_detailed(
        findings_def, store, now=BASE_NOW + timedelta(seconds=15)
    )
    assert sup_def == 0
    assert len(active_def) == 2
    assert len(stale_def) == 1
    assert stale_def[0].entry.symbol == "A.run"


def test_mutating_eval_and_adding_shell_true_flip_stale(tmp_path: Path) -> None:
    hash_dir = tmp_path / "hash_check"
    proj_dir = tmp_path / "proj"

    # Verify raw AST hash differs between eval("1") and eval(input()).
    _write(hash_dir, "ev_lit.py", "def run_eval():\n    return eval('1')\n")
    h_lit = suppress.compute_ast_body_sha256(hash_dir, "ev_lit.py", "run_eval")
    _write(hash_dir, "ev_lit.py", "def run_eval():\n    return eval(input())\n")
    h_inp = suppress.compute_ast_body_sha256(hash_dir, "ev_lit.py", "run_eval")
    assert len(h_lit) == 64 and len(h_inp) == 64
    assert h_lit != h_inp

    _write(proj_dir, "ev.py", "def run_eval(expr):\n    return eval(expr)\n")
    _write(
        proj_dir,
        "sub.py",
        (
            "import subprocess\n"
            "def run_sub(cmd):\n"
            "    subprocess.run(cmd, shell=False)\n"
            "    return eval(cmd)\n"
        ),
    )

    keys = suppress.list_suppression_candidates(proj_dir)
    assert len(keys) == 2
    store = suppress.SuppressionStore(proj_dir)
    assert store.add(keys, "initial review", now=BASE_NOW) == 2

    # Mutate eval(expr) -> eval(input()) and flip shell=False -> shell=True inside run_sub.
    _write(proj_dir, "ev.py", "def run_eval(expr):\n    return eval(input())\n")
    _write(
        proj_dir,
        "sub.py",
        (
            "import subprocess\n"
            "def run_sub(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n"
            "    return eval(cmd)\n"
        ),
    )
    findings = list(artifact_scan.scan_source_tree(proj_dir).findings)
    active, suppressed, stale = suppress.filter_findings_detailed(
        findings, store, now=BASE_NOW + timedelta(seconds=5)
    )
    assert suppressed == 0
    assert any(
        f.rel_path == "ev.py" and f.confidence == taint_lite.CONFIDENCE_CONFIRMED
        for f in active
    )
    assert any(
        f.rel_path == "sub.py"
        and "shell=True" in f.detail
        and f.confidence == taint_lite.CONFIDENCE_CONFIRMED
        for f in active
    )
    stale_paths = {item.entry.rel_path for item in stale}
    assert stale_paths == {"ev.py", "sub.py"}


def test_comments_blank_lines_preserve_hash_while_docstring_mutation_flips_stale(
    tmp_path: Path,
) -> None:
    original = (
        "import os\n"
        "def run_cmd():\n"
        '    """Original docstring."""\n'
        "    return os.system('echo ok')\n"
    )
    _write(tmp_path, "doc.py", original)
    keys = suppress.list_suppression_candidates(tmp_path)
    assert len(keys) == 1
    store = suppress.SuppressionStore(tmp_path)
    assert store.add(keys, "doc test", now=BASE_NOW) == 1

    commented = (
        "# shifted down\n\n\n"
        "import os\n\n"
        "# inline header comment\n"
        "def run_cmd():\n"
        '    """Original docstring."""\n'
        "    # comment inside body\n\n"
        "    return os.system('echo ok')\n"
    )
    _write(tmp_path, "doc.py", commented)
    findings_c = list(artifact_scan.scan_source_tree(tmp_path).findings)
    active_c, sup_c, stale_c = suppress.filter_findings_detailed(
        findings_c, store, now=BASE_NOW + timedelta(seconds=5)
    )
    assert active_c == []
    assert sup_c == 1
    assert stale_c == []

    # Docstring is an AST Expr(Constant(...)) node, so changing it alters ast.dump().
    doc_changed = original.replace("Original docstring.", "Modified docstring.")
    _write(tmp_path, "doc.py", doc_changed)
    findings_d = list(artifact_scan.scan_source_tree(tmp_path).findings)
    active_d, sup_d, stale_d = suppress.filter_findings_detailed(
        findings_d, store, now=BASE_NOW + timedelta(seconds=10)
    )
    assert len(active_d) == 1
    assert sup_d == 0
    assert len(stale_d) == 1
    assert stale_d[0].code == suppress.STALE_SUPPRESSION_CODE


def test_legacy_v1_missing_hash_and_missing_expiry_surface_stale_in_p06_supply(
    tmp_path: Path, platform_info: Any, default_policy: Any
) -> None:
    source = "import os\ndef legacy_fn():\n    return os.system('echo legacy')\n"
    _write(tmp_path, "legacy.py", source)
    real_hash = suppress.compute_ast_body_sha256(tmp_path, "legacy.py", "legacy_fn")
    assert len(real_hash) == 64

    v1_no_hash = {
        "version": 1,
        "generator": suppress.GENERATOR,
        "created_at": "2026-12-20T00:00:00+00:00",
        "entries": [
            {
                "fingerprint": suppress.fingerprint_finding("legacy.py", "dangerous_api", "legacy_fn"),
                "kind": "dangerous_api",
                "rel_path": "legacy.py",
                "symbol": "legacy_fn",
                "reason": "legacy v1 entry without ast hash",
                "created_at": "2026-12-20T00:00:00+00:00",
            }
        ],
    }
    write_sealed_json(suppress.suppression_path(tmp_path), SUPPRESS_STORE_NAME, v1_no_hash)
    ctx = ScanContext(
        target=tmp_path,
        platform=platform_info,
        policy=default_policy,
        options=ScanOptions(generate_repro=False),
    )
    finding_no_hash = p06_supply.probe(ctx)
    assert finding_no_hash.status == "CRITICAL"
    assert finding_no_hash.slot("stale_suppressions") == "1"
    assert "STALE_SUPPRESSION" in finding_no_hash.slot("detail")

    # Now write a sealed entry that has a valid ast_body_sha256 but is missing expires_at.
    v1_no_expiry = {
        "version": 2,
        "generator": suppress.GENERATOR,
        "created_at": "2026-12-20T00:00:00+00:00",
        "entries": [
            {
                "fingerprint": suppress.fingerprint_finding(
                    "legacy.py", "dangerous_api", "legacy_fn", real_hash
                ),
                "kind": "dangerous_api",
                "rel_path": "legacy.py",
                "symbol": "legacy_fn",
                "ast_body_sha256": real_hash,
                "reason": "entry missing expires_at",
                "created_at": "2026-12-20T00:00:00+00:00",
                "no_expiry": False,
            }
        ],
    }
    write_sealed_json(suppress.suppression_path(tmp_path), SUPPRESS_STORE_NAME, v1_no_expiry)
    finding_no_exp = p06_supply.probe(ctx)
    assert finding_no_exp.status == "CRITICAL"
    assert finding_no_exp.slot("stale_suppressions") == "1"
    assert "STALE_SUPPRESSION" in finding_no_exp.slot("detail")


def test_expiry_boundaries_and_timezone_offset_equivalence(tmp_path: Path) -> None:
    _write(tmp_path, "tz.py", "import os\ndef run():\n    return os.system('echo tz')\n")
    ast_hash = suppress.compute_ast_body_sha256(tmp_path, "tz.py", "run")
    findings = list(artifact_scan.scan_source_tree(tmp_path).findings)
    assert len(findings) == 1

    # 2026-12-21T19:00:00+07:00 == 2026-12-21T12:00:00+00:00 (BASE_NOW).
    payload = {
        "version": suppress.SUPPRESS_VERSION,
        "generator": suppress.GENERATOR,
        "created_at": "2026-12-20T12:00:00+00:00",
        "entries": [
            {
                "fingerprint": suppress.fingerprint_finding("tz.py", "dangerous_api", "run", ast_hash),
                "kind": "dangerous_api",
                "rel_path": "tz.py",
                "symbol": "run",
                "ast_body_sha256": ast_hash,
                "reason": "tz boundary test",
                "created_at": "2026-12-20T12:00:00+00:00",
                "expires_at": "2026-12-21T19:00:00+07:00",
                "no_expiry": False,
            }
        ],
    }
    write_sealed_json(suppress.suppression_path(tmp_path), SUPPRESS_STORE_NAME, payload)
    store = suppress.SuppressionStore(tmp_path)

    # expires_at - 1s => active
    active_m1, sup_m1, stale_m1 = suppress.filter_findings_detailed(
        findings, store, now=BASE_NOW - timedelta(seconds=1)
    )
    assert active_m1 == [] and sup_m1 == 1 and stale_m1 == []

    # expires_at == now => expired
    active_0, sup_0, stale_0 = suppress.filter_findings_detailed(findings, store, now=BASE_NOW)
    assert len(active_0) == 1 and sup_0 == 0 and len(stale_0) == 1
    assert stale_0[0].reason == "suppression expired"

    # expires_at + 1s => expired
    active_p1, sup_p1, stale_p1 = suppress.filter_findings_detailed(
        findings, store, now=BASE_NOW + timedelta(seconds=1)
    )
    assert len(active_p1) == 1 and sup_p1 == 0 and len(stale_p1) == 1
    assert stale_p1[0].reason == "suppression expired"


def test_compute_ast_body_sha256_path_traversal_backslash_and_escape(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    outside = tmp_path / "outside"
    proj.mkdir()
    outside.mkdir()
    _write(proj, "foo/bar.py", "def target():\n    return 1\n")
    _write(outside, "secret.py", "def target():\n    return 2\n")

    fwd = suppress.compute_ast_body_sha256(proj, "foo/bar.py", "target")
    bwd = suppress.compute_ast_body_sha256(proj, "foo\\bar.py", "target")
    assert len(fwd) == 64
    assert bwd == fwd

    # Path traversal and absolute paths must fail closed.
    assert suppress.compute_ast_body_sha256(proj, "../outside/secret.py", "target") == ""
    assert suppress.compute_ast_body_sha256(proj, "foo/../../outside/secret.py", "target") == ""
    assert suppress.compute_ast_body_sha256(proj, "foo\\..\\..\\outside\\secret.py", "target") == ""
    assert suppress.compute_ast_body_sha256(proj, str(outside / "secret.py"), "target") == ""
    assert suppress.compute_ast_body_sha256(proj, "foo/bar.py\x00.py", "target") == ""

    # Directory junction escape on Windows (works without admin privileges).
    if os.name == "nt":
        import _winapi

        junction_dir = proj / "junc_escape"
        _winapi.CreateJunction(str(outside), str(junction_dir))
        assert suppress.compute_ast_body_sha256(proj, "junc_escape/secret.py", "target") == ""

    # File symlink escape (runs whenever OS permits symlink creation).
    link_path = proj / "sym_escape.py"
    try:
        os.symlink(outside / "secret.py", link_path)
    except OSError:
        return
    assert suppress.compute_ast_body_sha256(proj, "sym_escape.py", "target") == ""


def test_cli_suppress_ttl_and_no_expiry_guards(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "mod.py", "import os\ndef f():\n    return os.system('echo cli')\n")
    monkeypatch.setattr(sys, "stdin", _make_non_tty_stdin(""))

    # Invalid TTLs rejected (pass --expires=-5d so argparse delivers -5d to validation).
    for bad_ttl in ("0d", "366d", "-5d", "abc", "1.5d"):
        code = cli_main(
            ["suppress", "add", str(tmp_path), "--all", "--reason", "r", f"--expires={bad_ttl}"]
        )
        assert code == EXIT_USAGE, f"expected EXIT_USAGE for --expires={bad_ttl}"
    capsys.readouterr()

    # --no-expiry without confirmation in non-interactive mode rejected.
    assert (
        cli_main(["suppress", "add", str(tmp_path), "--all", "--reason", "r", "--no-expiry"])
        == EXIT_USAGE
    )
    # Combining --no-expiry and --expires rejected.
    assert (
        cli_main(
            [
                "suppress",
                "add",
                str(tmp_path),
                "--all",
                "--reason",
                "r",
                "--no-expiry",
                "--confirm-no-expiry",
                "--expires",
                "30d",
            ]
        )
        == EXIT_USAGE
    )
    capsys.readouterr()

    # Valid bounded TTL succeeds and shows [ACTIVE] in list.
    assert (
        cli_main(
            ["suppress", "add", str(tmp_path), "--all", "--reason", "reviewed", "--expires", "7d"]
        )
        == EXIT_OK
    )
    capsys.readouterr()
    assert cli_main(["suppress", "list", str(tmp_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "[ACTIVE]" in out

    # Mutating source causes list to show [STALE_SUPPRESSION].
    _write(tmp_path, "mod.py", "import os\ndef f():\n    return os.system('echo changed')\n")
    assert cli_main(["suppress", "list", str(tmp_path)]) == EXIT_OK
    out_stale = capsys.readouterr().out
    assert "STALE_SUPPRESSION" in out_stale


# ---------------------------------------------------------------------------
# 3. git_sentinel._looks_random adversarial cases
# ---------------------------------------------------------------------------


def test_git_sentinel_looks_random_honeytoken_veto_is_exact() -> None:
    decoy = "th-honeytoken-0123456789ab"
    assert git_sentinel._looks_random(decoy) is False

    # Trailing newline must NOT be vetoed as an exact honeytoken decoy.
    assert git_sentinel._looks_random(decoy + "\n") is True
    # Uppercase hex must NOT be vetoed as an exact Tauhaulity decoy.
    assert git_sentinel._looks_random("th-honeytoken-0123456789AB") is True
    # Extra secret material appended must NOT be vetoed.
    assert git_sentinel._looks_random(decoy + "_X9kLm2PqR8vT4wZ") is True
    assert git_sentinel._looks_random(decoy + _SYNTHETIC_GH_SECRET) is True
    # Prefixing extra characters must NOT be vetoed.
    assert git_sentinel._looks_random("X9_" + decoy) is True

    # Real secret detection via scan_text remains active and redacted.
    hits = git_sentinel.scan_text(f"API_TOKEN={_SYNTHETIC_GH_SECRET}\n", "config.env")
    assert hits
    assert _SYNTHETIC_GH_SECRET not in hits[0].masked
    assert "REDACTED" in hits[0].masked


# ---------------------------------------------------------------------------
# 4. state_seal.write_sealed_json Windows sharing violation retry checks
# ---------------------------------------------------------------------------


def test_write_sealed_json_windows_sharing_retry_without_mutating_os_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_os_name = os.name
    target = tmp_path / ".tauhaulity" / "suppressions.json"
    real_replace = os.replace
    attempts: list[int] = []

    def flaky_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        attempts.append(1)
        if len(attempts) < 3:
            err = PermissionError(13, "sharing violation")
            err.winerror = 32  # type: ignore[attr-defined]
            raise err
        real_replace(src, dst)

    monkeypatch.setattr(seal_mod, "_is_windows_os", lambda: True)
    monkeypatch.setattr(os, "replace", flaky_replace)
    monkeypatch.setattr(seal_mod.time, "sleep", lambda _s: None)

    written = write_sealed_json(target, SUPPRESS_STORE_NAME, {"ok": 1, "entries": []})
    assert written == target
    assert len(attempts) == 3
    assert os.name == original_os_name
    assert verify_state_file(target, SUPPRESS_STORE_NAME).is_valid
    assert list(target.parent.glob("*.tmp")) == []

    # WinError 5 (access denied) also retries on Windows.
    attempts.clear()

    def flaky_access_denied(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        attempts.append(1)
        if len(attempts) < 2:
            err = PermissionError(13, "access denied")
            err.winerror = 5  # type: ignore[attr-defined]
            raise err
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", flaky_access_denied)
    write_sealed_json(target, SUPPRESS_STORE_NAME, {"ok": 2, "entries": []})
    assert len(attempts) == 2
    assert os.name == original_os_name

    # Exhausting all attempts raises StateSealError and cleans up temp files.
    attempts.clear()

    def always_locked(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        attempts.append(1)
        err = PermissionError(13, "locked")
        err.winerror = 32  # type: ignore[attr-defined]
        raise err

    monkeypatch.setattr(os, "replace", always_locked)
    with pytest.raises(StateSealError):
        write_sealed_json(target, SUPPRESS_STORE_NAME, {"ok": 3, "entries": []})
    assert len(attempts) == seal_mod._REPLACE_MAX_ATTEMPTS
    assert list(target.parent.glob("*.tmp")) == []
    assert os.name == original_os_name

    # Non-Windows mode does NOT retry WinError 32.
    attempts.clear()
    monkeypatch.setattr(seal_mod, "_is_windows_os", lambda: False)
    with pytest.raises(StateSealError):
        write_sealed_json(target, SUPPRESS_STORE_NAME, {"ok": 4, "entries": []})
    assert len(attempts) == 1
    assert list(target.parent.glob("*.tmp")) == []
    assert os.name == original_os_name

    # Windows mode does NOT retry unrelated WinError (e.g. 13).
    attempts.clear()
    monkeypatch.setattr(seal_mod, "_is_windows_os", lambda: True)

    def other_perm(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        attempts.append(1)
        err = PermissionError(13, "other permission error")
        err.winerror = 13  # type: ignore[attr-defined]
        raise err

    monkeypatch.setattr(os, "replace", other_perm)
    with pytest.raises(StateSealError):
        write_sealed_json(target, SUPPRESS_STORE_NAME, {"ok": 5, "entries": []})
    assert len(attempts) == 1
    assert list(target.parent.glob("*.tmp")) == []
    assert os.name == original_os_name
