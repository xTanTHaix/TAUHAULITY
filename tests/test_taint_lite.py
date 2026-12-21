"""Tests for tauhaulity.core.taint_lite and its scanner/pillar integrations."""

from __future__ import annotations

import ast
import sysconfig
import time
from pathlib import Path

import pytest

from tauhaulity.core import taint_lite
from tauhaulity.core.contracts import ScanContext, ScanOptions
from tauhaulity.pillars import p06_supply
from tauhaulity.tools import artifact_scan, suppress


def _find_call(tree: ast.AST, predicate) -> ast.Call:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and predicate(node):
            return node
    raise AssertionError("expected call node not found")


def _write(root: Path, rel: str, content: bytes | str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def test_multihop_environ_fstring_list_append_to_subprocess() -> None:
    source = (
        "import os\n"
        "import subprocess\n"
        "def run_cmd():\n"
        "    raw = os.environ['CMD_ARG']\n"
        "    formatted = f'echo {raw}'\n"
        "    cmd = ['sh', '-c']\n"
        "    cmd.append(formatted)\n"
        "    subprocess.run(cmd)\n"
    )
    tree = ast.parse(source)
    taint_map = taint_lite.analyze_tree(tree)
    call = _find_call(
        tree,
        lambda node: isinstance(node.func, ast.Attribute) and node.func.attr == "run",
    )
    verdict = taint_lite.classify_sink_call(
        call,
        {"subprocess": "subprocess", "os": "os"},
        taint_map,
        enclosing_func="run_cmd",
    )
    assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert verdict.level is taint_lite.TaintLevel.TAINTED
    assert "os.environ (line 4)" in verdict.trace
    assert "raw" in verdict.trace
    assert "formatted" in verdict.trace
    assert "cmd" in verdict.trace
    assert "subprocess.run (line 8)" in verdict.trace


def test_multihop_argv_dict_tuple_unpack_to_eval() -> None:
    source = (
        "import sys\n"
        "def main():\n"
        "    arg = sys.argv[1]\n"
        "    box = {'expr': arg}\n"
        "    label, code = ('safe', box['expr'])\n"
        "    eval(code)\n"
    )
    tree = ast.parse(source)
    taint_map = taint_lite.analyze_tree(tree)
    eval_call = _find_call(
        tree,
        lambda node: isinstance(node.func, ast.Name) and node.func.id == "eval",
    )
    verdict = taint_lite.classify_sink_call(
        eval_call,
        {"sys": "sys"},
        taint_map,
        enclosing_func="main",
    )
    assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert verdict.level is taint_lite.TaintLevel.TAINTED
    assert "sys.argv (line 3)" in verdict.trace
    assert "box" in verdict.trace
    assert "code" in verdict.trace
    assert "eval (line 6)" in verdict.trace
    assert taint_map.env_for_scope("main")["label"] is taint_lite.TaintLevel.CLEAN


def test_literal_subprocess_shell_false_is_safe() -> None:
    source = (
        "import subprocess\n"
        "CMD = ['git', 'status']\n"
        "def check():\n"
        "    subprocess.run(CMD)\n"
        "    subprocess.run(['git', 'log'])\n"
    )
    tree = ast.parse(source)
    taint_map = taint_lite.analyze_tree(tree)
    assert "CMD" in taint_map.module_constants
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "run"
    ]
    assert len(calls) == 2
    for call in calls:
        verdict = taint_lite.classify_sink_call(
            call,
            {"subprocess": "subprocess"},
            taint_map,
            enclosing_func="check",
        )
        assert verdict.confidence == taint_lite.CONFIDENCE_SAFE
        assert verdict.level is taint_lite.TaintLevel.CLEAN


def test_subprocess_shell_true_with_non_literal_is_confirmed_risk(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app.py",
        "import subprocess\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n",
    )
    report = artifact_scan.scan_source_tree(tmp_path)
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.severity == "high"
    assert finding.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "shell=True" in finding.detail
    assert "CONFIRMED_RISK" in finding.detail


def test_subprocess_opaque_helper_is_review() -> None:
    source = (
        "import subprocess\n"
        "def run():\n"
        "    cmd = opaque_helper()\n"
        "    subprocess.run(cmd)\n"
    )
    tree = ast.parse(source)
    taint_map = taint_lite.analyze_tree(tree)
    call = _find_call(
        tree,
        lambda node: isinstance(node.func, ast.Attribute) and node.func.attr == "run",
    )
    verdict = taint_lite.classify_sink_call(
        call,
        {"subprocess": "subprocess"},
        taint_map,
        enclosing_func="run",
    )
    assert verdict.confidence == taint_lite.CONFIDENCE_REVIEW
    assert verdict.level is taint_lite.TaintLevel.UNKNOWN


def test_literal_exec_and_roundtrip_pickle_are_suppressed(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "clean.py",
        "import marshal\n"
        "import pickle\n"
        "TEMPLATE = 'VALUE = 1'\n"
        "def run():\n"
        "    code = f'{TEMPLATE}'\n"
        "    exec(code)\n"
        "    compiled = compile('x = 2', '<mem>', 'exec')\n"
        "    exec(compiled)\n"
        "    blob = pickle.dumps({'ok': True})\n"
        "    pickle.loads(blob)\n"
        "    mblob = marshal.dumps((1, 2, 3))\n"
        "    marshal.loads(mblob)\n",
    )
    report = artifact_scan.scan_source_tree(tmp_path)
    assert report.findings == (), report.detail


def test_async_if_else_try_except_and_named_expr() -> None:
    source = (
        "import sys\n"
        "async def handler(flag):\n"
        "    if flag:\n"
        "        a = 'safe'\n"
        "    else:\n"
        "        a = sys.argv[1]\n"
        "    if flag:\n"
        "        b = 'safe'\n"
        "    else:\n"
        "        b = opaque()\n"
        "    try:\n"
        "        c = 'const'\n"
        "    except RuntimeError:\n"
        "        if (c := input()):\n"
        "            pass\n"
        "    eval(a)\n"
        "    eval(b)\n"
        "    eval(c)\n"
    )
    tree = ast.parse(source)
    taint_map = taint_lite.analyze_tree(tree)
    eval_calls = sorted(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "eval"
        ),
        key=lambda node: node.lineno,
    )
    verdicts = [
        taint_lite.classify_sink_call(
            call,
            {"sys": "sys"},
            taint_map,
            enclosing_func="handler",
        )
        for call in eval_calls
    ]
    assert verdicts[0].confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "sys.argv (line 6)" in verdicts[0].trace
    assert verdicts[1].confidence == taint_lite.CONFIDENCE_REVIEW
    assert verdicts[1].level is taint_lite.TaintLevel.UNKNOWN
    assert verdicts[2].confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "input (line 14)" in verdicts[2].trace


def test_cyclic_assignments_and_loop_carried_taint_terminate() -> None:
    source = (
        "def cycle():\n"
        "    a = 'x'\n"
        "    b = 'y'\n"
        "    for _ in range(100):\n"
        "        a = b\n"
        "        b = a\n"
        "    eval(a)\n"
        "def carried():\n"
        "    x = 'safe'\n"
        "    for _ in range(5):\n"
        "        eval(x)\n"
        "        x = input()\n"
    )
    tree = ast.parse(source)
    started = time.process_time()
    taint_map = taint_lite.analyze_tree(tree, max_iters=3)
    elapsed = time.process_time() - started
    assert elapsed < 1.0
    eval_calls = sorted(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "eval"
        ),
        key=lambda node: node.lineno,
    )
    cycle_verdict = taint_lite.classify_sink_call(
        eval_calls[0], {}, taint_map, enclosing_func="cycle"
    )
    carried_verdict = taint_lite.classify_sink_call(
        eval_calls[1], {}, taint_map, enclosing_func="carried"
    )
    assert cycle_verdict.confidence == taint_lite.CONFIDENCE_SAFE
    assert carried_verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "input (line 12)" in carried_verdict.trace


def test_utf8_bom_and_syntax_error_tolerance(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "bom_tainted.py",
        b"\xef\xbb\xbfdata = input()\neval(data)\n",
    )
    _write(
        tmp_path,
        "broken.py",
        b"def broken(:\n    eval(input())\n",
    )
    report = artifact_scan.scan_source_tree(tmp_path)
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.rel_path == "bom_tainted.py"
    assert finding.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert finding.severity == "high"
    assert "input (line 1)" in finding.taint_trace


def test_invalid_max_iters_raises() -> None:
    tree = ast.parse("VALUE = 1\n")
    with pytest.raises(ValueError):
        taint_lite.analyze_tree(tree, max_iters=0)
    with pytest.raises(ValueError):
        taint_lite.analyze_tree(tree, max_iters=True)  # type: ignore[arg-type]


def test_decoder_on_literal_is_never_silenced_as_safe() -> None:
    source = (
        "import base64\n"
        "def run():\n"
        "    payload = base64.b64decode('cHJpbnQoMSk=')\n"
        "    exec(payload)\n"
    )
    tree = ast.parse(source)
    taint_map = taint_lite.analyze_tree(tree)
    exec_call = _find_call(
        tree,
        lambda node: isinstance(node.func, ast.Name) and node.func.id == "exec",
    )
    verdict = taint_lite.classify_sink_call(
        exec_call, {"base64": "base64"}, taint_map, enclosing_func="run"
    )
    assert verdict.confidence != taint_lite.CONFIDENCE_SAFE


def test_p06_surfaces_confirmed_risk_review_and_stale_suppression(
    tmp_path: Path, platform_info, default_policy
) -> None:
    app = _write(
        tmp_path,
        "app.py",
        "def run_unknown(x):\n    eval(x)\n",
    )
    ctx = ScanContext(
        target=tmp_path,
        platform=platform_info,
        policy=default_policy,
        options=ScanOptions(),
    )
    review_finding = p06_supply.probe(ctx)
    assert review_finding.status == "WARNING"
    assert review_finding.risk == 1.5
    assert review_finding.slot("review_items") == "1"
    assert review_finding.slot("confirmed_risks") == "0"
    assert review_finding.slot("stale_suppressions") == "0"

    keys = suppress.list_suppression_candidates(tmp_path)
    assert len(keys) == 1
    store = suppress.SuppressionStore(tmp_path)
    assert store.add(keys, "reviewed initial helper") == 1
    # Mutating function body invalidates the AST-body hash and triggers STALE_SUPPRESSION.
    app.write_text("def run_unknown(x):\n    eval(x + '!')\n", encoding="utf-8")
    stale_finding = p06_supply.probe(ctx)
    assert stale_finding.status == "WARNING"
    assert stale_finding.slot("stale_suppressions") == "1"
    assert "STALE_SUPPRESSION" in stale_finding.slot("detail")

    _write(
        tmp_path,
        "tainted.py",
        "import os\ndef boom():\n    arg = os.getenv('ARG')\n    eval(arg)\n",
    )
    confirmed_finding = p06_supply.probe(ctx)
    assert confirmed_finding.status == "CRITICAL"
    assert confirmed_finding.slot("confirmed_risks") == "1"
    assert "os.getenv (line 3)" in confirmed_finding.slot("taint_trace")
    assert "STALE_SUPPRESSION" in confirmed_finding.slot("detail")


def test_stdlib_high_severity_dangerous_api_drops_substantially() -> None:
    stdlib = Path(sysconfig.get_paths()["stdlib"])
    started = time.process_time()
    report = artifact_scan.scan_source_tree(stdlib)
    elapsed = time.process_time() - started
    high_dangerous = [
        item
        for item in report.findings
        if item.kind == "dangerous_api" and item.severity == "high"
    ]
    total_dangerous = [item for item in report.findings if item.kind == "dangerous_api"]
    # Baseline on CPython 3.12 stdlib was 196 dangerous_api (181 high, 15 medium).
    # Require >= 60% drop in high-severity dangerous_api alerts without hiding REVIEW items.
    assert len(high_dangerous) <= 72, f"unexpected high dangerous_api count: {len(high_dangerous)}"
    assert len(total_dangerous) < 196
    assert elapsed < 15.0, f"stdlib scan took too long: {elapsed:.3f}s"


def _classify_source(
    source: str,
    predicate,
    *,
    enclosing_func: str | None = None,
    aliases: dict[str, str] | None = None,
    max_iters: int = taint_lite.DEFAULT_MAX_ITERS,
) -> taint_lite.TaintVerdict:
    tree = ast.parse(source)
    alias_map = taint_lite._collect_import_aliases(tree) if aliases is None else aliases
    taint_map = taint_lite.analyze_tree(tree, aliases=alias_map, max_iters=max_iters)
    call = _find_call(tree, predicate)
    return taint_lite.classify_sink_call(
        call,
        alias_map,
        taint_map,
        enclosing_func=enclosing_func,
    )


@pytest.mark.parametrize(
    ("source", "call_name"),
    [
        ("def f():\n    return eval(*(), input())\n", "eval"),
        ("def f():\n    return exec(*(), input())\n", "exec"),
        ("def f():\n    return compile(*(), input(), 'x', 'exec')\n", "compile"),
        ("import subprocess\ndef f():\n    return subprocess.run(*(), input())\n", "run"),
        ("import pickle\ndef f():\n    return pickle.loads(*(), input())\n", "loads"),
        ("import torch\ndef f():\n    return torch.load(*(), input(), weights_only=True)\n", "load"),
    ],
)
def test_starred_args_positional_shift_bypass_caught(source: str, call_name: str) -> None:
    verdict = _classify_source(
        source,
        lambda n: (isinstance(n.func, ast.Name) and n.func.id == call_name)
        or (isinstance(n.func, ast.Attribute) and n.func.attr == call_name),
        enclosing_func="f",
    )
    assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert verdict.level is taint_lite.TaintLevel.TAINTED
    assert "input" in verdict.trace


def test_kwargs_unpacking_propagates_taint_and_blocks_safe(tmp_path: Path) -> None:
    eval_kw = (
        "def f():\n"
        "    opts = {'source': input()}\n"
        "    return eval('1', **opts)\n"
    )
    verdict_eval = _classify_source(
        eval_kw,
        lambda n: isinstance(n.func, ast.Name) and n.func.id == "eval",
        enclosing_func="f",
    )
    assert verdict_eval.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "input" in verdict_eval.trace

    sub_check = (
        "import subprocess\n"
        "def f():\n"
        "    opts = {'check': True}\n"
        "    subprocess.run(['echo', 'ok'], **opts)\n"
    )
    verdict_sub = _classify_source(
        sub_check,
        lambda n: isinstance(n.func, ast.Attribute) and n.func.attr == "run",
        enclosing_func="f",
    )
    assert verdict_sub.confidence == taint_lite.CONFIDENCE_REVIEW

    _write(tmp_path, "kw_eval.py", eval_kw)
    _write(tmp_path, "kw_sub.py", sub_check)
    report = artifact_scan.scan_source_tree(tmp_path)
    by_file = {f.rel_path: f for f in report.findings}
    assert by_file["kw_eval.py"].confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert by_file["kw_sub.py"].confidence == taint_lite.CONFIDENCE_REVIEW


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import subprocess\ndef f():\n    flag = True\n    subprocess.run(['echo'], shell=flag)\n", taint_lite.CONFIDENCE_CONFIRMED),
        ("import subprocess\ndef f():\n    flag = False\n    subprocess.run(['echo'], shell=flag)\n", taint_lite.CONFIDENCE_REVIEW),
        ("import subprocess\ndef f():\n    subprocess.run(['echo'], shell=1)\n", taint_lite.CONFIDENCE_CONFIRMED),
        ("import subprocess\ndef f():\n    subprocess.run(['echo'], shell='yes')\n", taint_lite.CONFIDENCE_CONFIRMED),
        ("import subprocess\ndef f():\n    subprocess.run(['echo'], shell=not False)\n", taint_lite.CONFIDENCE_CONFIRMED),
        ("import subprocess\ndef f():\n    subprocess.run(['echo'], shell=not True)\n", taint_lite.CONFIDENCE_REVIEW),
        ("import subprocess\ndef f(flag):\n    subprocess.run(['echo'], shell=flag)\n", taint_lite.CONFIDENCE_REVIEW),
        ("import subprocess\ndef f(c):\n    flag = False\n    if c:\n        flag = True\n    subprocess.run(['echo'], shell=flag)\n", taint_lite.CONFIDENCE_CONFIRMED),
        ("import subprocess\ndef f():\n    subprocess.run(['echo'], shell=None)\n", taint_lite.CONFIDENCE_SAFE),
        ("import subprocess\ndef f():\n    subprocess.run(['echo'], shell=0)\n", taint_lite.CONFIDENCE_SAFE),
        ("import subprocess\ndef f():\n    subprocess.run(['echo'], shell='')\n", taint_lite.CONFIDENCE_SAFE),
        ("import subprocess\ndef f():\n    opts = {'shell': True}\n    subprocess.run(['echo'], **opts)\n", taint_lite.CONFIDENCE_CONFIRMED),
        ("import subprocess\ndef f():\n    opts = {}\n    opts['shell'] = True\n    subprocess.run(['echo'], **opts)\n", taint_lite.CONFIDENCE_CONFIRMED),
        ("import subprocess\ndef f():\n    opts = {}\n    opts.update({'shell': True})\n    subprocess.run(['echo'], **opts)\n", taint_lite.CONFIDENCE_CONFIRMED),
    ],
)
def test_shell_obfuscation_and_strict_falsy_literals(source: str, expected: str) -> None:
    verdict = _classify_source(
        source,
        lambda n: isinstance(n.func, ast.Attribute) and n.func.attr == "run",
        enclosing_func="f",
    )
    assert verdict.confidence == expected, f"{source!r} -> {verdict}"


@pytest.mark.parametrize(
    ("kw", "val", "expected"),
    [
        ("executable", "input()", taint_lite.CONFIDENCE_CONFIRMED),
        ("env", "os.environ", taint_lite.CONFIDENCE_CONFIRMED),
        ("cwd", "os.getenv('DIR')", taint_lite.CONFIDENCE_CONFIRMED),
        ("executable", "param", taint_lite.CONFIDENCE_REVIEW),
        ("env", "param", taint_lite.CONFIDENCE_REVIEW),
        ("cwd", "param", taint_lite.CONFIDENCE_REVIEW),
    ],
)
def test_subprocess_env_executable_cwd_never_safe(kw: str, val: str, expected: str) -> None:
    source = (
        "import os\n"
        "import subprocess\n"
        "def f(param):\n"
        f"    subprocess.run(['echo', 'ok'], {kw}={val})\n"
    )
    verdict = _classify_source(
        source,
        lambda n: isinstance(n.func, ast.Attribute) and n.func.attr == "run",
        enclosing_func="f",
    )
    assert verdict.confidence == expected


def test_callable_aliases_and_getattr_builtins(tmp_path: Path) -> None:
    source = (
        "import builtins\n"
        "def run_aliases():\n"
        "    a1 = eval\n"
        "    a2 = a1\n"
        "    a2(input())\n"
        "    getattr(__builtins__, 'eval')(input())\n"
        "    getattr(builtins, 'exec')(input())\n"
    )
    _write(tmp_path, "aliases.py", source)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert len(report.findings) == 3, report.findings
    assert all(f.confidence == taint_lite.CONFIDENCE_CONFIRMED for f in report.findings)
    assert all(f.severity == "high" for f in report.findings)


def test_lambda_format_spec_and_comprehension_walrus() -> None:
    lam_src = (
        "import os\n"
        "def f():\n"
        "    secret = os.environ['CODE']\n"
        "    fn = lambda x: eval(secret)\n"
        "    fn2 = lambda x: eval(x)\n"
        "    return fn, fn2\n"
    )
    tree = ast.parse(lam_src)
    tmap = taint_lite.analyze_tree(tree)
    eval_calls = sorted(
        (n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "eval"),
        key=lambda n: n.lineno,
    )
    assert taint_lite.classify_sink_call(eval_calls[0], {"os": "os"}, tmap, enclosing_func="f").confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert taint_lite.classify_sink_call(eval_calls[1], {"os": "os"}, tmap, enclosing_func="f").confidence == taint_lite.CONFIDENCE_REVIEW

    fmt_src = (
        "import os\n"
        "def f():\n"
        "    return eval(f\"{'ok':{os.environ['FMT']}}\")\n"
    )
    assert _classify_source(
        fmt_src,
        lambda n: isinstance(n.func, ast.Name) and n.func.id == "eval",
        enclosing_func="f",
    ).confidence == taint_lite.CONFIDENCE_CONFIRMED

    walrus_src = (
        "def f():\n"
        "    x = 'safe'\n"
        "    _ = [x for x in [input()]]\n"
        "    _ = [(cap := input()) for _ in range(1)]\n"
        "    eval(x)\n"
        "    eval(cap)\n"
    )
    wtree = ast.parse(walrus_src)
    wtmap = taint_lite.analyze_tree(wtree)
    wevals = sorted(
        (n for n in ast.walk(wtree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "eval"),
        key=lambda n: n.lineno,
    )
    assert taint_lite.classify_sink_call(wevals[0], {}, wtmap, enclosing_func="f").confidence == taint_lite.CONFIDENCE_SAFE
    assert taint_lite.classify_sink_call(wevals[1], {}, wtmap, enclosing_func="f").confidence == taint_lite.CONFIDENCE_CONFIRMED


def test_stringio_write_writelines_and_container_aliasing() -> None:
    sio_src = (
        "import io\n"
        "def f():\n"
        "    buf1 = io.StringIO()\n"
        "    buf1.write(input())\n"
        "    eval(buf1.getvalue())\n"
        "    buf2 = io.StringIO()\n"
        "    buf2.writelines([input()])\n"
        "    eval(buf2.getvalue())\n"
        "    buf3 = io.StringIO()\n"
        "    buf3.write('1 + 1')\n"
        "    eval(buf3.getvalue())\n"
    )
    tree = ast.parse(sio_src)
    tmap = taint_lite.analyze_tree(tree, aliases={"io": "io"})
    evals = sorted(
        (n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "eval"),
        key=lambda n: n.lineno,
    )
    assert taint_lite.classify_sink_call(evals[0], {"io": "io"}, tmap, enclosing_func="f").confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert taint_lite.classify_sink_call(evals[1], {"io": "io"}, tmap, enclosing_func="f").confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert taint_lite.classify_sink_call(evals[2], {"io": "io"}, tmap, enclosing_func="f").confidence == taint_lite.CONFIDENCE_SAFE

    alias_src = (
        "def f():\n"
        "    a = ['echo']\n"
        "    b = a\n"
        "    b.append(input())\n"
        "    eval(' '.join(a))\n"
        "    c = ['ok']\n"
        "    list.append(c, input())\n"
        "    eval(' '.join(c))\n"
        "    d = {'k': 'ok'}\n"
        "    dict.update(d, k=input())\n"
        "    eval(d['k'])\n"
    )
    atree = ast.parse(alias_src)
    atmap = taint_lite.analyze_tree(atree)
    aevals = sorted(
        (n for n in ast.walk(atree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "eval"),
        key=lambda n: n.lineno,
    )
    for call in aevals:
        verdict = taint_lite.classify_sink_call(call, {}, atmap, enclosing_func="f")
        assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED, verdict


@pytest.mark.parametrize(
    "source",
    [
        "CODE = ['safe']\nCODE.append(input())\n",
        "CODE = {'k': 'safe'}\nCODE['k'] = input()\n",
        "CODE = 'safe'\nCODE += input()\n",
        "CODE = 'safe'\ndel CODE\n",
        "CODE = 'safe'\nif True:\n    CODE = input()\n",
        "CODE = 'safe'\n(CODE := input())\n",
        "CODE, OTHER = ('safe', 'x')\n",
        "CODE = ['safe']\ndef mutate():\n    CODE.append(input())\n",
    ],
)
def test_mutated_all_caps_globals_excluded_from_constants(source: str) -> None:
    tmap = taint_lite.analyze_tree(ast.parse(source))
    assert "CODE" not in tmap.module_constants


def test_class_scope_isolation_and_late_binding_closure() -> None:
    cls_src = (
        "x = 'safe'\n"
        "class C:\n"
        "    y = 'safe'\n"
        "    def m(self):\n"
        "        eval(x)\n"
        "        eval(y)\n"
    )
    ctree = ast.parse(cls_src)
    ctmap = taint_lite.analyze_tree(ctree)
    cevals = sorted(
        (n for n in ast.walk(ctree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "eval"),
        key=lambda n: n.lineno,
    )
    assert taint_lite.classify_sink_call(cevals[0], {}, ctmap, enclosing_func="C.m").confidence == taint_lite.CONFIDENCE_REVIEW
    assert taint_lite.classify_sink_call(cevals[1], {}, ctmap, enclosing_func="C.m").confidence == taint_lite.CONFIDENCE_REVIEW

    late_src = (
        "import os\n"
        "def outer():\n"
        "    def inner():\n"
        "        return eval(x)\n"
        "    x = os.environ['EXPR']\n"
        "    return inner()\n"
    )
    verdict = _classify_source(
        late_src,
        lambda n: isinstance(n.func, ast.Name) and n.func.id == "eval",
        enclosing_func="outer.inner",
    )
    assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert "os.environ" in verdict.trace


def test_unconverged_loop_and_constants_widen_soundly() -> None:
    loop_src = (
        "def f(flag):\n"
        "    a = 's'\n"
        "    b = 's'\n"
        "    c = 's'\n"
        "    d = 's'\n"
        "    e = input()\n"
        "    while flag:\n"
        "        a = b\n"
        "        b = c\n"
        "        c = d\n"
        "        d = e\n"
        "    eval(a)\n"
    )
    verdict = _classify_source(
        loop_src,
        lambda n: isinstance(n.func, ast.Name) and n.func.id == "eval",
        enclosing_func="f",
        max_iters=2,
    )
    assert verdict.confidence != taint_lite.CONFIDENCE_SAFE

    const_src = (
        "D = C\n"
        "C = B\n"
        "B = A\n"
        "A = 'safe'\n"
    )
    tmap = taint_lite.analyze_tree(ast.parse(const_src), max_iters=2)
    assert "D" not in tmap.module_constants


def test_yaml_fake_safeloader_and_unsafe_loaders_confirmed(tmp_path: Path) -> None:
    fake_src = (
        "import Fake\n"
        "import yaml\n"
        "def f(doc):\n"
        "    return yaml.load(doc, Loader=Fake.SafeLoader)\n"
    )
    unsafe_src = (
        "import yaml\n"
        "def f(doc):\n"
        "    return yaml.load(doc, Loader=yaml.UnsafeLoader)\n"
    )
    csafe_src = (
        "from yaml import CSafeLoader\n"
        "import yaml\n"
        "def f(doc):\n"
        "    return yaml.load(doc, Loader=CSafeLoader)\n"
    )
    assert _classify_source(fake_src, lambda n: isinstance(n.func, ast.Attribute) and n.func.attr == "load", enclosing_func="f").confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert _classify_source(unsafe_src, lambda n: isinstance(n.func, ast.Attribute) and n.func.attr == "load", enclosing_func="f").confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert _classify_source(csafe_src, lambda n: isinstance(n.func, ast.Attribute) and n.func.attr == "load", enclosing_func="f").confidence == taint_lite.CONFIDENCE_SAFE

    _write(tmp_path, "fake.py", fake_src)
    _write(tmp_path, "csafe.py", csafe_src)
    report = artifact_scan.scan_source_tree(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].rel_path == "fake.py"
    assert report.findings[0].confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert report.findings[0].severity == "high"


@pytest.mark.parametrize(
    "source",
    [
        "from pathlib import Path\ndef f():\n    data = Path('x').open('r').read()\n    eval(data)\n",
        "from pathlib import Path\nimport pickle\ndef f():\n    pickle.load(Path.open(Path('x'), 'rb'))\n",
        "import gzip, pickle\ndef f():\n    pickle.load(gzip.open('x.gz', 'rb'))\n",
        "import bz2, pickle\ndef f():\n    pickle.load(bz2.open('x.bz2', 'rb'))\n",
        "import lzma, pickle\ndef f():\n    pickle.load(lzma.open('x.xz', 'rb'))\n",
        "import os, pickle\ndef f():\n    pickle.load(os.fdopen(3, 'rb'))\n",
        "import os\ndef f():\n    eval(os.read(3, 64))\n",
    ],
)
def test_additional_file_sources_are_tainted(source: str) -> None:
    verdict = _classify_source(
        source,
        lambda n: (isinstance(n.func, ast.Name) and n.func.id == "eval")
        or (isinstance(n.func, ast.Attribute) and n.func.attr == "load"),
        enclosing_func="f",
    )
    assert verdict.confidence == taint_lite.CONFIDENCE_CONFIRMED
    assert verdict.level is taint_lite.TaintLevel.TAINTED


def test_deep_ast_and_non_module_trees_handled_safely() -> None:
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
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.expr, ast.stmt)):
            node.lineno = 1
            node.col_offset = 0
            node.end_lineno = 1
            node.end_col_offset = 0
        stack.extend(ast.iter_child_nodes(node))
    tmap = taint_lite.analyze_tree(tree)
    eval_call = tree.body[1].value  # type: ignore[attr-defined]
    assert taint_lite.classify_sink_call(eval_call, {}, tmap).confidence == taint_lite.CONFIDENCE_REVIEW

    eval_expr = ast.parse("eval(input())", mode="eval")
    etmap = taint_lite.analyze_tree(eval_expr)
    assert taint_lite.classify_sink_call(eval_expr.body, {}, etmap).confidence == taint_lite.CONFIDENCE_CONFIRMED

    fn_node = ast.parse("def only():\n    eval(input())\n").body[0]
    ftmap = taint_lite.analyze_tree(fn_node)
    fcall = _find_call(fn_node, lambda n: isinstance(n.func, ast.Name) and n.func.id == "eval")
    assert taint_lite.classify_sink_call(fcall, {}, ftmap, enclosing_func="only").confidence == taint_lite.CONFIDENCE_CONFIRMED


def test_p06_first_reason_skips_stale_entries_and_preserves_stale_tail(
    tmp_path: Path, platform_info, default_policy
) -> None:
    from datetime import datetime, timedelta, timezone

    from tauhaulity.core.state_seal import SUPPRESS_STORE_NAME, write_sealed_json

    _write(tmp_path, "a_stale.py", "import os\ndef old_fn():\n    return os.system('echo old')\n")
    _write(tmp_path, "b_active.py", "import os\ndef live_fn():\n    return os.system('echo live')\n")

    active_hash = suppress.compute_ast_body_sha256(tmp_path, "b_active.py", "live_fn")
    now = datetime.now(timezone.utc)
    payload = {
        "version": suppress.SUPPRESS_VERSION,
        "generator": suppress.GENERATOR,
        "created_at": now.isoformat(timespec="seconds"),
        "entries": [
            {
                "fingerprint": suppress.fingerprint_finding("a_stale.py", "dangerous_api", "old_fn"),
                "kind": "dangerous_api",
                "rel_path": "a_stale.py",
                "symbol": "old_fn",
                "reason": "STALE_LEGACY_REASON_MUST_NOT_APPEAR",
                "created_at": now.isoformat(timespec="seconds"),
            },
            {
                "fingerprint": suppress.fingerprint_finding("b_active.py", "dangerous_api", "live_fn", active_hash),
                "kind": "dangerous_api",
                "rel_path": "b_active.py",
                "symbol": "live_fn",
                "ast_body_sha256": active_hash,
                "reason": "ACTIVE_REVIEWED_REASON",
                "created_at": now.isoformat(timespec="seconds"),
                "expires_at": (now + timedelta(days=30)).isoformat(timespec="seconds"),
                "no_expiry": False,
            },
        ],
    }
    write_sealed_json(suppress.suppression_path(tmp_path), SUPPRESS_STORE_NAME, payload)

    ctx = ScanContext(
        target=tmp_path,
        platform=platform_info,
        policy=default_policy,
        options=ScanOptions(),
    )
    finding = p06_supply.probe(ctx)
    detail = finding.slot("detail")
    assert "ACTIVE_REVIEWED_REASON" in detail
    assert "STALE_LEGACY_REASON_MUST_NOT_APPEAR" not in detail
    assert "STALE_SUPPRESSION" in detail
    assert finding.slot("stale_suppressions") == "1"
    assert finding.slot("stale_suppression_details")
    assert len(detail) <= 600


def test_transitive_module_alias_mutation_and_popen_starred_args(tmp_path: Path) -> None:
    from tauhaulity.tools.artifact_scan import scan_source_tree

    chain_src = (
        'A = ["1"]\n'
        "B = A\n"
        "C = B\n"
        "def mutate():\n"
        "    C.append(input())\n"
        "def boom():\n"
        '    eval("".join(A))\n'
    )
    popen_src = (
        "import subprocess\n"
        "def run_it(extra):\n"
        '    subprocess.Popen("echo", *extra)\n'
    )
    (tmp_path / "chain.py").write_text(chain_src, encoding="utf-8")
    (tmp_path / "popen_star.py").write_text(popen_src, encoding="utf-8")
    report = scan_source_tree(tmp_path)
    by_file = {f.rel_path: f for f in report.findings}
    assert "chain.py" in by_file
    assert by_file["chain.py"].kind == "dangerous_api"
    assert by_file["chain.py"].confidence == "REVIEW"
    assert "popen_star.py" in by_file
    assert by_file["popen_star.py"].kind == "dangerous_api"
    assert by_file["popen_star.py"].confidence == "REVIEW"
