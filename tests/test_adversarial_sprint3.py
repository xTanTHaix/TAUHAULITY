"""Hostile real-execution adversarial tests for TAUHAULITY v0.6.5 Sprint 3.

Attacks the Sprint 3 UX, remediation, packaging, manifest verification, and
release workflow surfaces using real disk trees, real ZIP/wheel/zipapp archives,
real Windows NTFS junctions, real CLI entrypoints, and real YAML workflows:

1. ``tui_review.py`` / ``guided_fix.py`` / ``cli.py`` / ``audit_live_bytecode``:
   ANSI/OSC escape injection, adjacent credential/PEM leakage in +-3 context
   windows, traversal/symlink/junction escape attempts, tampered policy re-seal
   semantics, protected PID and strict ``YES`` guards, progressive-disclosure
   command counts, worst-case 20-line compact audit capping, and live bytecode
   verification with Sprint 3 modules loaded.
2. ``manifest.py`` / ``build_release.py``:
   Case/subdir/traversal/extension/duplicate native binary attacks in wheels,
   ``.exe`` shadow injection on ZIP and filesystem paths, ``.dll``/``.so``
   injection into ``.pyz`` zipapps, invalid ``--native-lib``/``--platform-tag``
   combinations, and ``SHA256SUMS`` poisoning checks.
3. ``release-wheels.yml`` / ``release-attestation.yml``:
   Strict 40-char lowercase SHA ``uses:`` pinning, zero unsafe expression
   interpolations in ``run:`` blocks, least-privilege permissions, and pip
   install hash/offline hardening.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import pickle
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
try:
    import yaml as _yaml
except ImportError:  # Zero-dep CI installs only pytest; fallback checks still run.
    _yaml = None

from scripts import build_release
from tauhaulity import cli
from tauhaulity.core.contracts import PILLAR_SPECS, ScanContext, ScanOptions, make_finding
from tauhaulity.core.platform_probe import detect_platform
from tauhaulity.core.policy import Policy, policy_path
from tauhaulity.core.scorecard import compute_scorecard
from tauhaulity.core.state_seal import verify_state_file
from tauhaulity.core.verdict import compute_verdict
from tauhaulity.engine import ScanResult
from tauhaulity.runtime import audit_hook
from tauhaulity.self_guard import bytecode_audit
from tauhaulity.self_guard import manifest as manifest_mod
from tauhaulity.tools import guided_fix, port_sweeper, tui_review
from tauhaulity.tools.suppress import FindingKey, SuppressionStore

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "scripts" / "build_release.py"
WORKFLOWS_DIR = ROOT / ".github" / "workflows"

# Split synthetic secret literals so scanners never classify test fixtures as live secrets.
_SYNTH_GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
_SYNTH_PEM_BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
_SYNTH_PEM_BODY_1 = "MIIEowIBAAKCAQEA" + "7f6e5d4c3b2a1908" + "ADVERSARIALPEMBODYLINE1"
_SYNTH_PEM_BODY_2 = "Q2w3E4r5T6y7U8i9" + "O0p1A2s3D4f5G6h7" + "ADVERSARIALPEMBODYLINE2"
_SYNTH_PEM_END = "-----END " + "RSA PRIVATE KEY-----"

_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
_RAW_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class _FakeTty(io.StringIO):
    """In-memory stream reporting ``isatty() == True`` for interactive tests."""

    def isatty(self) -> bool:
        return True


class _ExplodingPickle:
    """Pickle payload emitting GLOBAL/REDUCE opcodes without executing on scan."""

    def __reduce__(self) -> tuple[object, tuple[str]]:
        return (eval, ("1+1",))


def _assert_no_terminal_injection(rendered: str, *, allow_sgr: bool = False) -> None:
    """Fail if raw OSC, CSI clear-screen, BEL, CR, or other control bytes leak."""

    assert "\x1b]" not in rendered, f"raw OSC escape leaked in output: {rendered!r}"
    assert "\x1b[2J" not in rendered, f"raw CSI erase escape leaked in output: {rendered!r}"
    assert "\x07" not in rendered, f"raw BEL byte leaked in output: {rendered!r}"
    assert "\r" not in rendered, f"raw CR byte leaked in output: {rendered!r}"
    if allow_sgr:
        # Strip only legitimate SGR color sequences emitted by tui_review itself.
        stripped = re.sub(r"\x1b\[(?:\?25[lh]|[0-9;]*m)", "", rendered)
    else:
        stripped = rendered
    match = _RAW_CTRL_RE.search(stripped)
    assert match is None, f"raw control byte {match.group(0)!r} leaked in output: {rendered!r}"


def _make_port_entry(port: int, pid: int, address: str = "0.0.0.0") -> port_sweeper.PortEntry:
    return port_sweeper.PortEntry(
        port=port,
        protocol="tcp",
        pid=pid,
        process_name="adversarial_dev.exe",
        local_address=address,
        state="LISTEN",
    )


def _create_windows_junction(link_path: Path, target_dir: Path) -> None:
    """Create a real Windows NTFS directory junction pointing to ``target_dir``."""

    completed = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        pytest.skip(f"mklink /J unavailable: {completed.stdout}{completed.stderr}")


def _remove_junction_safely(link_path: Path) -> None:
    """Remove a Windows junction without descending into or deleting its target."""

    if link_path.exists() or link_path.is_symlink() or link_path.is_junction():
        try:
            os.rmdir(link_path)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# 1. tui_review.py, guided_fix.py, cli.py, and live bytecode integrity
# ---------------------------------------------------------------------------


def test_tui_review_neutralizes_ansi_osc_escape_injection_from_disk(tmp_path: Path) -> None:
    """Real disk findings and tampered/suppression strings must never emit raw OSC/CSI/CR."""

    proj = tmp_path / "ansi_disk_proj"
    proj.mkdir()
    osc_payload = "\x1b]52;c;ZXZpbA==\x07\x1b[2J\r\nSPOOFED"
    (proj / "runner.py").write_text(
        "import os\n"
        "import subprocess\n\n"
        "def run_cmd() -> int:\n"
        f"    tag = {osc_payload!r}\n"
        "    user = os.environ.get('CMD', tag)\n"
        "    return subprocess.run(user, shell=True).returncode\n",
        encoding="utf-8",
    )
    items, tampered = tui_review.collect_review_items(proj)
    assert items, "expected at least one artifact finding on runner.py"
    for item in items:
        card_plain = tui_review._format_item_card(
            item, position=1, total=len(items), resolved_count=0, color=False
        )
        _assert_no_terminal_injection(card_plain, allow_sgr=False)
        card_color = tui_review._format_item_card(
            item, position=1, total=len(items), resolved_count=0, color=True
        )
        _assert_no_terminal_injection(card_color, allow_sgr=True)
    plain = tui_review._render_plain_summary(proj, items, tampered)
    _assert_no_terminal_injection(plain, allow_sgr=False)


@pytest.mark.parametrize("target_surface", ["card_plain", "card_color", "plain_item", "plain_alert"])
def test_tui_review_neutralizes_ansi_osc_in_rel_path_symbol_masked_and_alerts(
    tmp_path: Path,
    target_surface: str,
) -> None:
    """Card and plain renderers must strip raw ESC/OSC/CR in filename, symbol, masked, and alerts."""

    evil = "\x1b]52;c;cHduZWQ=\x07\x1b[2J\r\nFAKE"
    poisoned_item = tui_review.ReviewItem(
        index=1,
        category="credential",
        kind=f"github_token{evil}",
        severity="high",
        confidence=f"CREDENTIAL{evil}",
        rel_path=f"evil_{evil}.py",
        line_no=1,
        symbol=f"sym_{evil}",
        detail="sanitized detail",
        masked=f"ghp_****{evil}",
        stale_reason=f"stale_{evil}",
        snippet=(">    1 | safe snippet line",),
    )
    if target_surface == "card_plain":
        rendered = tui_review._format_item_card(
            poisoned_item, position=1, total=1, resolved_count=0, color=False
        )
        _assert_no_terminal_injection(rendered, allow_sgr=False)
    elif target_surface == "card_color":
        rendered = tui_review._format_item_card(
            poisoned_item, position=1, total=1, resolved_count=0, color=True
        )
        _assert_no_terminal_injection(rendered, allow_sgr=True)
    elif target_surface == "plain_item":
        rendered = tui_review._render_plain_summary(tmp_path, [poisoned_item], ())
        _assert_no_terminal_injection(rendered, allow_sgr=False)
    else:
        rendered = tui_review._render_plain_summary(
            tmp_path, [], (f"STATE_TAMPERED [policy] {evil}",)
        )
        _assert_no_terminal_injection(rendered, allow_sgr=False)


def test_tui_review_does_not_leak_ghp_token_in_adjacent_artifact_context(tmp_path: Path) -> None:
    """A ghp_ token on line 1 must NEVER leak via +-3 context of an artifact finding on line 3."""

    proj = tmp_path / "cred_ctx_artifact"
    proj.mkdir()
    # Keep token on line 1 and sink on line 3 so +-3 context covers line 1.
    (proj / "app.py").write_text(
        f"TOKEN = '{_SYNTH_GH_TOKEN}'\n"
        "import os, subprocess\n"
        "subprocess.run(os.environ.get('CMD', 'id'), shell=True)\n",
        encoding="utf-8",
    )

    items, _tampered = tui_review.collect_review_items(proj)
    artifact_items = [i for i in items if i.category == "artifact"]
    assert artifact_items, "expected artifact finding on line 3"
    assert any(i.category == "credential" for i in items)

    for item in artifact_items:
        card = tui_review._format_item_card(
            item, position=item.index, total=len(items), resolved_count=0, color=False
        )
        assert _SYNTH_GH_TOKEN not in card, (
            f"raw synthetic token leaked in card for category={item.category} "
            f"rel_path={item.rel_path} line_no={item.line_no}"
        )

    json_buf = io.StringIO()
    tui_review.run_review(proj, as_json=True, out_stream=json_buf, err_stream=io.StringIO())
    assert _SYNTH_GH_TOKEN not in json_buf.getvalue(), "raw synthetic token leaked in review --json"

    plain_buf = io.StringIO()
    tui_review.run_review(proj, plain=True, out_stream=plain_buf, err_stream=io.StringIO())
    assert _SYNTH_GH_TOKEN not in plain_buf.getvalue(), "raw synthetic token leaked in review --plain"


def test_tui_review_does_not_leak_ghp_token_in_adjacent_stale_suppression_context(
    tmp_path: Path,
) -> None:
    """A ghp_ token on line 1 must NEVER leak via +-3 context of a STALE_SUPPRESSION entry."""

    proj = tmp_path / "cred_ctx_stale"
    proj.mkdir()
    target = proj / "stale_secret.py"
    target.write_text(
        f"TOKEN = '{_SYNTH_GH_TOKEN}'\n"
        "import os\n"
        "import subprocess\n"
        "def task() -> int:\n"
        "    return subprocess.run(os.environ.get('T', 'ls'), shell=True).returncode\n",
        encoding="utf-8",
    )
    SuppressionStore(proj).add(
        [FindingKey("stale_secret.py", "dangerous_api", 5, "task")],
        "reviewed initial version",
        ttl_days=90,
    )
    # Mutate function body so suppression becomes STALE_SUPPRESSION while token stays on line 1.
    target.write_text(
        f"TOKEN = '{_SYNTH_GH_TOKEN}'\n"
        "import os\n"
        "import subprocess\n"
        "def task() -> int:\n"
        "    return subprocess.run(os.environ.get('MODIFIED', 'whoami'), shell=True).returncode\n",
        encoding="utf-8",
    )

    items, _tampered = tui_review.collect_review_items(proj)
    stale_items = [i for i in items if i.category == "stale_suppression"]
    assert stale_items, "expected stale_suppression item"
    for item in stale_items:
        card = tui_review._format_item_card(
            item, position=item.index, total=len(items), resolved_count=0, color=False
        )
        assert _SYNTH_GH_TOKEN not in card, "raw synthetic token leaked in STALE_SUPPRESSION card"

    json_buf = io.StringIO()
    tui_review.run_review(proj, as_json=True, out_stream=json_buf, err_stream=io.StringIO())
    assert _SYNTH_GH_TOKEN not in json_buf.getvalue(), "raw synthetic token leaked in --json"


def test_tui_review_does_not_leak_multiline_pem_body_in_context_window(tmp_path: Path) -> None:
    """Multi-line PEM private key body lines within +-3 context must NEVER leak raw material."""

    proj = tmp_path / "pem_ctx"
    proj.mkdir()
    # Line 1 triggers github_token (not private_key), lines 2-5 carry a multi-line PEM key inside +-3.
    (proj / "combo_creds.py").write_text(
        f"GH = '{_SYNTH_GH_TOKEN}'\n"
        f"{_SYNTH_PEM_BEGIN}\n"
        f"{_SYNTH_PEM_BODY_1}\n"
        f"{_SYNTH_PEM_BODY_2}\n"
        f"{_SYNTH_PEM_END}\n",
        encoding="utf-8",
    )

    items, _tampered = tui_review.collect_review_items(proj)
    gh_items = [i for i in items if i.category == "credential" and i.kind == "github_token"]
    assert gh_items, "expected github_token credential item adjacent to PEM block"
    for item in gh_items:
        card = tui_review._format_item_card(
            item, position=item.index, total=len(items), resolved_count=0, color=False
        )
        assert _SYNTH_PEM_BODY_1 not in card, "raw PEM body line 1 leaked in credential +-3 context"
        assert _SYNTH_PEM_BODY_2 not in card, "raw PEM body line 2 leaked in credential +-3 context"

    json_buf = io.StringIO()
    tui_review.run_review(proj, as_json=True, out_stream=json_buf, err_stream=io.StringIO())
    out_json = json_buf.getvalue()
    assert _SYNTH_PEM_BODY_1 not in out_json, "raw PEM body line 1 leaked in review --json"
    assert _SYNTH_PEM_BODY_2 not in out_json, "raw PEM body line 2 leaked in review --json"


def test_tui_review_refuses_traversal_symlink_and_windows_junction(tmp_path: Path) -> None:
    """Snippet reader must refuse ../ traversal, absolute/drive paths, NUL, junctions, and symlinks."""

    proj = tmp_path / "safe_proj"
    proj.mkdir()
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.py"
    outside_file.write_text("SECRET_MARKER = 'must_never_be_read'\n", encoding="utf-8")

    bad_paths = [
        "../outside_dir/secret.py",
        "..\\outside_dir\\secret.py",
        "sub/../../outside_dir/secret.py",
        str(outside_file),
        "C:/Windows/System32/drivers/etc/hosts",
        "safe.py\x00.txt",
        "0123abcd:secret.py",
    ]
    for bad in bad_paths:
        snippet = tui_review._read_code_snippet(proj, bad, 1)
        joined = "\n".join(snippet)
        assert "must_never_be_read" not in joined, f"traversal path leaked secret: {bad!r}"
        assert "unavailable" in joined or "omitted" in joined, f"expected refusal for {bad!r}: {snippet}"

    if os.name == "nt":
        junc = proj / "junc_escape"
        try:
            _create_windows_junction(junc, outside_dir)
            snippet = tui_review._read_code_snippet(proj, "junc_escape/secret.py", 1)
            joined = "\n".join(snippet)
            assert "must_never_be_read" not in joined, "Windows NTFS junction leaked outside file"
            assert "unavailable" in joined
        finally:
            _remove_junction_safely(junc)

    sym = proj / "sym_escape.py"
    try:
        sym.symlink_to(outside_file)
    except (OSError, NotImplementedError):
        return
    snippet = tui_review._read_code_snippet(proj, "sym_escape.py", 1)
    joined = "\n".join(snippet)
    assert "must_never_be_read" not in joined, "symlink leaked outside file"
    assert "unavailable" in joined


def test_guided_fix_tampered_policy_decline_preserves_and_accept_reseals_clean_defaults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Declining [n] leaves tampered policy untouched; accepting [y] re-seals clean Policy() defaults."""

    proj = tmp_path / "tampered_policy_proj"
    proj.mkdir()
    state_dir = proj / ".tauhaulity"
    state_dir.mkdir()
    tampered_payload = {
        "enforce_active": False,
        "auto_hotpatch": True,
        "block_git_secrets": False,
        "undo_ring_mb": 4096,
        "auto_zombie_free": True,
        "ignored_paths": ["."],
        "auditor": "attacker-override",
        "watch_egress": False,
        "canary_freeze": True,
    }
    p_file = policy_path(proj)
    raw_tampered = json.dumps(tampered_payload, indent=2).encode("utf-8")
    p_file.write_bytes(raw_tampered)
    monkeypatch.setattr(guided_fix, "list_listening", list)

    # Decline [n]: exact tampered file bytes must remain untouched.
    decline_res = guided_fix.run_guided_fix(
        proj,
        in_stream=_FakeTty(),
        out_stream=_FakeTty(),
        err_stream=io.StringIO(),
        is_tty=True,
        prompt_fn=lambda _p: "n",
    )
    assert decline_res.exit_code == 1
    assert decline_res.skipped == 1
    assert decline_res.applied == 0
    assert p_file.read_bytes() == raw_tampered

    # Accept [y]: must re-seal fail-closed Policy.tampered_defaults() (enforce_active=True),
    # NOT the tampered payload fields or permissive enforce_active=False.
    accept_res = guided_fix.run_guided_fix(
        proj,
        in_stream=_FakeTty(),
        out_stream=_FakeTty(),
        err_stream=io.StringIO(),
        is_tty=True,
        prompt_fn=lambda _p: "y",
    )
    assert accept_res.exit_code == 0
    assert accept_res.applied == 1
    loaded, status = Policy.load_with_status(p_file)
    assert status.is_valid
    assert loaded == Policy.tampered_defaults()
    assert loaded.enforce_active is True
    assert loaded.ignored_paths == ()
    assert loaded.block_git_secrets is True
    assert loaded.watch_egress is True
    assert loaded.auto_hotpatch is False
    assert loaded.auto_zombie_free is False
    assert loaded.canary_freeze is False
    assert loaded.auditor == "Unspecified"
    assert verify_state_file(p_file, "policy").is_valid


@pytest.mark.parametrize("bad_pid", [os.getpid(), 0, 1, -1])
def test_guided_fix_refuses_protected_pids(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_pid: int,
) -> None:
    """Wildcard port actions targeting self, PID 0, PID 1, or negative PID must never signal."""

    killed: list[int] = []
    monkeypatch.setattr(guided_fix, "list_listening", lambda: [_make_port_entry(3000, bad_pid)])
    monkeypatch.setattr(
        guided_fix,
        "free_port",
        lambda port, **_kw: (
            killed.append(port) or port_sweeper.PortFreeResult(True, [bad_pid], "must not run")
        ),
    )

    responses = iter(["y", "YES"])
    res = guided_fix.run_guided_fix(
        tmp_path,
        in_stream=_FakeTty(),
        out_stream=_FakeTty(),
        err_stream=io.StringIO(),
        is_tty=True,
        prompt_fn=lambda _p: next(responses),
    )
    assert res.applied == 0
    assert res.failed == 1
    assert res.exit_code == 1
    assert killed == [], f"free_port was called for protected PID {bad_pid}"
    assert any("refused" in m for m in res.messages)


@pytest.mark.parametrize("bad_confirm", ["", "y", "yes", "Yes", "NO", "YES!", "no"])
def test_guided_fix_refuses_non_exact_yes_confirmation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_confirm: str,
) -> None:
    """Wildcard port termination must refuse every secondary confirmation except exact 'YES'."""

    killed: list[int] = []
    monkeypatch.setattr(guided_fix, "list_listening", lambda: [_make_port_entry(8080, 54321)])
    monkeypatch.setattr(
        guided_fix,
        "free_port",
        lambda port, **_kw: (
            killed.append(port) or port_sweeper.PortFreeResult(True, [54321], "must not run")
        ),
    )

    responses = iter(["y", bad_confirm])
    res = guided_fix.run_guided_fix(
        tmp_path,
        in_stream=_FakeTty(),
        out_stream=_FakeTty(),
        err_stream=io.StringIO(),
        is_tty=True,
        prompt_fn=lambda _p: next(responses),
    )
    assert res.applied == 0
    assert res.failed == 1
    assert res.exit_code == 1
    assert killed == [], f"free_port was invoked for confirmation={bad_confirm!r}"


def test_cli_help_tiers_exact_counts_and_worst_case_compact_audit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify 4 Everyday + 26 Advanced = 30 commands and <= 20 lines under worst-case output."""

    parser = cli.build_parser()
    sub_action = next(a for a in parser._actions if a.dest == "command")
    parser_choices = set(sub_action.choices or {})
    assert len(cli.EVERYDAY_COMMANDS) == 4
    assert len(cli.ADVANCED_COMMANDS) == 26
    assert len(parser_choices) == 30
    assert set(cli.EVERYDAY_COMMANDS).isdisjoint(set(cli.ADVANCED_COMMANDS))
    assert set(cli.EVERYDAY_COMMANDS) | set(cli.ADVANCED_COMMANDS) == parser_choices
    assert set(cli._HANDLERS.keys()) == parser_choices

    with pytest.raises(SystemExit) as short_exit:
        cli.main(["--help"])
    assert short_exit.value.code == 0
    short_out = capsys.readouterr().out
    assert "Everyday Commands (4):" in short_out
    assert "26 additional commands" in short_out
    assert "--help-all" in short_out

    with pytest.raises(SystemExit) as all_exit:
        cli.main(["--help-all"])
    assert all_exit.value.code == 0
    all_out = capsys.readouterr().out
    assert "Everyday Commands (4):" in all_out
    assert "Advanced & Forensic Commands (26):" in all_out
    for cmd in parser_choices:
        assert cmd in all_out

    # Worst-case compact audit: 12 non-SAFE pillars + 10 STATE_TAMPERED warnings with newlines.
    ctx = ScanContext(
        target=tmp_path, platform=detect_platform(), policy=Policy(), options=ScanOptions()
    )
    for spec in PILLAR_SPECS:
        non_safe_status = next(s for s in reversed(spec.statuses) if s != "SAFE")
        ctx.record(
            make_finding(
                spec,
                non_safe_status,
                f"line1 on pillar {spec.number}\nline2\r\nline3 extra detail " + ("x" * 120),
                risk=9.8,
            )
        )
    verdict = compute_verdict(ctx)
    scorecard = compute_scorecard(ctx, verdict.name)
    warnings = tuple(
        f"STATE_TAMPERED [store{i}] bad seal #{i}\nembedded newline\r\n" + ("w" * 140)
        for i in range(10)
    )
    worst = ScanResult(
        ctx=ctx, verdict=verdict, scorecard=scorecard, duration_ms=123.4, warnings=warnings
    )
    lines = cli._render_compact_audit(worst)
    assert len(lines) <= 20
    rendered_text = "\n".join(lines)
    assert len(rendered_text.splitlines()) <= 20
    assert "STATE_TAMPERED" in rendered_text
    assert "--verbose" in rendered_text

    # Real CLI bare invocation and explicit `audit` invocation on a tampered project.
    dirty = tmp_path / "dirty_audit"
    dirty.mkdir()
    (dirty / "evil.pkl").write_bytes(pickle.dumps(_ExplodingPickle(), protocol=4))
    (dirty / ".tauhaulity").mkdir()
    (dirty / ".tauhaulity" / "policy.json").write_text('{"enforce_active": false}', encoding="utf-8")
    (dirty / ".tauhaulity" / "allowlist.json").write_text('{"entries": []}', encoding="utf-8")
    (dirty / ".tauhaulity" / "suppressions.json").write_text('{"entries": []}', encoding="utf-8")

    monkeypatch.chdir(dirty)
    rc_bare = cli.main([])
    assert rc_bare in (cli.EXIT_OK, cli.EXIT_AT_RISK, cli.EXIT_CRITICAL)
    bare_out = capsys.readouterr().out
    assert 1 <= len(bare_out.splitlines()) <= 20

    rc_audit = cli.main(["audit", str(dirty), "--no-repro"])
    assert rc_audit in (cli.EXIT_OK, cli.EXIT_AT_RISK, cli.EXIT_CRITICAL)
    audit_out = capsys.readouterr().out
    assert 1 <= len(audit_out.splitlines()) <= 20


def test_cli_compact_audit_neutralizes_ansi_in_detail_and_warnings(tmp_path: Path) -> None:
    """Compact audit renderer must strip raw OSC/CSI/BEL/CR from finding details and warnings."""

    evil = "\x1b]52;c;cHduZWQ=\x07\x1b[2J\r\nSPOOF"
    ctx = ScanContext(
        target=tmp_path, platform=detect_platform(), policy=Policy(), options=ScanOptions()
    )
    for spec in PILLAR_SPECS:
        non_safe_status = next(s for s in reversed(spec.statuses) if s != "SAFE")
        ctx.record(make_finding(spec, non_safe_status, f"detail {evil}", risk=5.0))
    verdict = compute_verdict(ctx)
    scorecard = compute_scorecard(ctx, verdict.name)
    res = ScanResult(
        ctx=ctx,
        verdict=verdict,
        scorecard=scorecard,
        duration_ms=10.0,
        warnings=(f"STATE_TAMPERED [policy] {evil}",),
    )
    lines = cli._render_compact_audit(res)
    assert len(lines) <= 20
    _assert_no_terminal_injection("\n".join(lines), allow_sgr=False)


def test_audit_live_bytecode_with_sprint3_modules_imported() -> None:
    """Live bytecode audit must pass cleanly with tui_review, guided_fix, cli, and audit_hook loaded."""

    assert tui_review is not None
    assert guided_fix is not None
    assert cli is not None
    assert audit_hook is not None

    registered = set(bytecode_audit.CRITICAL_SYMBOLS)
    for required in (
        ("tauhaulity.tools.tui_review", "run_review"),
        ("tauhaulity.tools.tui_review", "_mask_snippet_line"),
        ("tauhaulity.tools.guided_fix", "run_guided_fix"),
        ("tauhaulity.cli", "command_review"),
        ("tauhaulity.cli", "command_fix"),
        ("tauhaulity.runtime.audit_hook", "arm_shield"),
    ):
        assert required in registered, f"missing critical symbol registration: {required}"

    ok, failures, checked_count = bytecode_audit.audit_live_bytecode()
    assert ok is True, f"audit_live_bytecode failed: {failures}"
    assert failures == []
    assert checked_count >= len(
        [m for m, _ in bytecode_audit.CRITICAL_SYMBOLS if m in sys.modules]
    )


# ---------------------------------------------------------------------------
# 2. manifest.py & build_release.py
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def sample_platform_wheel(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    """Build one real deterministic Windows platform wheel for zip-tamper attacks."""

    base = tmp_path_factory.mktemp("adv_plat_wheel")
    dll = base / "tauhaulity_silicon_shield.dll"
    dll.write_bytes(b"MZ-adversarial-dummy-cdylib-0123456789ABCDEF")
    out_dir = base / "dist"
    version = build_release.project_version()
    wheel = build_release.build_wheel(
        out_dir, version, native_lib=dll, platform_tag="win_amd64"
    )
    return wheel, version


def _verify_zip_strict(
    monkeypatch: pytest.MonkeyPatch, archive_path: Path, version: str
) -> tuple[bool, str, list[str]]:
    monkeypatch.delenv(manifest_mod.MANIFEST_ENV_VAR, raising=False)
    reader, lister, raw_manifest = manifest_mod._build_zip_reader(archive_path, "")
    monkeypatch.setattr(
        manifest_mod,
        "_load_package_accessors",
        lambda: (reader, lister, raw_manifest, version),
    )
    ok, mode, _digest, failures = manifest_mod.verify_package_manifest(strict=True)
    return ok, mode, failures


@pytest.mark.parametrize(
    "bad_member",
    [
        "tauhaulity/primitives/_native/TAUHAULITY_SILICON_SHIELD.DLL",
        "tauhaulity/primitives/_native/sub/tauhaulity_silicon_shield.dll",
        "tauhaulity/primitives/_native/../_native/x.dll",
        "tauhaulity/primitives/_native/evil.pth",
        "tauhaulity/primitives/_native/evil.pyc",
    ],
)
def test_manifest_rejects_bad_native_paths_and_shadow_extensions_in_wheel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_platform_wheel: tuple[Path, str],
    bad_member: str,
) -> None:
    """Mixed-case, nested subdir, traversal, .pth, and .pyc injections must fail closed."""

    wheel, version = sample_platform_wheel
    tampered = tmp_path / "tampered.whl"
    shutil.copy2(wheel, tampered)
    with zipfile.ZipFile(tampered, "a") as zf:
        zf.writestr(bad_member, b"evil-payload")
    ok, mode, failures = _verify_zip_strict(monkeypatch, tampered, version)
    assert ok is False, f"expected rejection for injected member {bad_member!r}"
    assert mode == "tampered"
    assert failures


@pytest.mark.parametrize("reader_mode", ["zip", "fs"])
def test_manifest_rejects_exe_wrong_extension_in_wheel_and_extracted_fs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_platform_wheel: tuple[Path, str],
    reader_mode: str,
) -> None:
    """Injecting an .exe inside tauhaulity/primitives/_native/ must be rejected fail-closed."""

    wheel, version = sample_platform_wheel
    if reader_mode == "zip":
        tampered_zip = tmp_path / "tampered_exe.whl"
        shutil.copy2(wheel, tampered_zip)
        with zipfile.ZipFile(tampered_zip, "a") as zf:
            zf.writestr("tauhaulity/primitives/_native/evil.exe", b"MZ-evil-exe")
        ok_zip, mode_zip, failures_zip = _verify_zip_strict(monkeypatch, tampered_zip, version)
        assert ok_zip is False, (
            f".exe inside _native/ was silently accepted in ZIP wheel "
            f"(mode={mode_zip}, failures={failures_zip})"
        )
        return

    extract_dir = tmp_path / "extracted_exe"
    with zipfile.ZipFile(wheel, "r") as zf:
        zf.extractall(extract_dir)
    pkg_dir = extract_dir / "tauhaulity"
    (pkg_dir / "primitives" / "_native" / "evil.exe").write_bytes(b"MZ-evil-exe")
    raw_manifest = (pkg_dir / manifest_mod.MANIFEST_FILENAME).read_bytes()
    fs_reader, fs_lister = manifest_mod._build_filesystem_reader(pkg_dir)
    monkeypatch.delenv(manifest_mod.MANIFEST_ENV_VAR, raising=False)
    monkeypatch.setattr(
        manifest_mod,
        "_load_package_accessors",
        lambda: (fs_reader, fs_lister, raw_manifest, version),
    )
    ok_fs, mode_fs, _digest, failures_fs = manifest_mod.verify_package_manifest(strict=True)
    assert ok_fs is False, (
        f".exe inside _native/ was silently accepted on filesystem "
        f"(mode={mode_fs}, failures={failures_fs})"
    )


def test_manifest_rejects_duplicate_native_dll_zip_entry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_platform_wheel: tuple[Path, str],
) -> None:
    """Duplicate ZIP entry shadowing _native/tauhaulity_silicon_shield.dll must fail closed."""

    wheel, version = sample_platform_wheel
    tampered = tmp_path / "dup_dll.whl"
    shutil.copy2(wheel, tampered)
    with zipfile.ZipFile(tampered, "a") as zf:
        zf.writestr(
            "tauhaulity/primitives/_native/tauhaulity_silicon_shield.dll",
            b"MZ-shadow-duplicate-payload",
        )
    ok, mode, failures = _verify_zip_strict(monkeypatch, tampered, version)
    assert ok is False, "duplicate native DLL ZIP entry was not rejected"
    assert mode == "tampered"
    assert any("duplicate" in msg.lower() for msg in failures), failures


@pytest.mark.parametrize(
    "injected_member",
    [
        "tauhaulity/primitives/_native/tauhaulity_silicon_shield.dll",
        "tauhaulity/primitives/_native/libtauhaulity_silicon_shield.so",
        "tauhaulity/injected.dll",
        "injected.so",
    ],
)
def test_zipapp_rejects_injected_dll_and_so(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    injected_member: str,
) -> None:
    """Injecting any .dll or .so into a .pyz zipapp must fail strict self-verification."""

    version = build_release.project_version()
    clean_pyz = build_release.build_zipapp(tmp_path / "clean", version)
    tampered_pyz = tmp_path / "tampered.pyz"
    shutil.copy2(clean_pyz, tampered_pyz)
    with zipfile.ZipFile(tampered_pyz, "a") as zf:
        zf.writestr(injected_member, b"MZ-or-ELF-injected")

    ok, mode, failures = _verify_zip_strict(monkeypatch, tampered_pyz, version)
    assert ok is False, f"zipapp accepted injected binary {injected_member!r}"
    assert mode == "tampered"
    assert failures

    proc = subprocess.run(
        [sys.executable, str(tampered_pyz), "doctor", "--verify-self", "--strict", "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 5, (
        f"expected exit code 5 for tampered zipapp ({injected_member}), "
        f"got {proc.returncode}: {proc.stdout}{proc.stderr}"
    )


def test_build_release_rejects_invalid_native_lib_and_platform_tags(tmp_path: Path) -> None:
    """build_release.py must fail closed on mismatched, empty, missing, or traversal native args."""

    good_dll = tmp_path / "tauhaulity_silicon_shield.dll"
    good_dll.write_bytes(b"MZ-valid-non-empty")
    good_so = tmp_path / "libtauhaulity_silicon_shield.so"
    good_so.write_bytes(b"\x7fELF-valid-non-empty")
    upper_dir = tmp_path / "upper"
    upper_dir.mkdir()
    upper_dll = upper_dir / "TAUHAULITY_SILICON_SHIELD.DLL"
    upper_dll.write_bytes(b"MZ-uppercase")
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    empty_dll = empty_dir / "tauhaulity_silicon_shield.dll"
    empty_dll.write_bytes(b"")

    bad_cli_cases = [
        ["--native-lib", str(good_so), "--platform-tag", "win_amd64"],
        ["--native-lib", str(good_dll), "--platform-tag", "manylinux_2_35_x86_64"],
        ["--native-lib", str(good_dll), "--platform-tag", "any"],
        ["--native-lib", str(good_dll)],
        ["--platform-tag", "win_amd64"],
        ["--native-lib", str(good_dll), "--platform-tag", "win_amd64/../evil"],
        ["--native-lib", str(empty_dll), "--platform-tag", "win_amd64"],
        ["--native-lib", str(upper_dll), "--platform-tag", "win_amd64"],
    ]
    for case in bad_cli_cases:
        proc = subprocess.run(
            [sys.executable, str(BUILDER), "--output", str(tmp_path / "out"), *case],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode != 0, f"expected non-zero exit for args={case!r}"

    with pytest.raises(ValueError):
        build_release._validate_platform_tag("win_amd64\n")
    with pytest.raises(ValueError):
        build_release._validate_platform_tag("win_amd64/../evil")
    with pytest.raises(ValueError):
        build_release._validate_platform_tag("any")


def test_write_checksums_strips_fake_malformed_traversal_and_duplicates(tmp_path: Path) -> None:
    """write_checksums must drop deleted/fake, malformed, traversal, self, and duplicate lines."""

    dist = tmp_path / "dist_clean"
    dist.mkdir()
    artifact = dist / "tauhaulity-0.6.5-py3-none-any.whl"
    artifact.write_bytes(b"real-wheel-content")
    actual_digest = hashlib.sha256(artifact.read_bytes()).hexdigest()

    (dist / "SHA256SUMS").write_text(
        "\n".join(
            [
                f"{'0' * 64}  ghost_deleted.whl",
                "malformed garbage line without digest",
                f"{'A' * 64}  {artifact.name}",
                f"{'0' * 64}  ../escape.whl",
                f"{'0' * 64}  sub\\escape.whl",
                f"{'0' * 64}  SHA256SUMS",
                f"{'1' * 64}  {artifact.name}",
                f"{'2' * 64}  {artifact.name}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    checksum_path = build_release.write_checksums([artifact], dist)
    lines = [line for line in checksum_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert lines == [f"{actual_digest}  {artifact.name}"]


def test_write_checksums_does_not_retain_poisoned_digest_for_existing_file(tmp_path: Path) -> None:
    """A forged digest in SHA256SUMS for an existing file must never be carried forward unverified."""

    dist = tmp_path / "dist_poison"
    dist.mkdir()
    artifact = dist / "tauhaulity-0.6.5-py3-none-any.whl"
    artifact.write_bytes(b"real-wheel-content")
    other = dist / "tauhaulity.pyz"
    other.write_bytes(b"real-zipapp-content")
    forged_digest = "0" * 64
    assert forged_digest != hashlib.sha256(other.read_bytes()).hexdigest()

    (dist / "SHA256SUMS").write_text(f"{forged_digest}  {other.name}\n", encoding="utf-8")
    checksum_path = build_release.write_checksums([artifact], dist)
    content = checksum_path.read_text(encoding="utf-8")
    assert forged_digest not in content, (
        f"write_checksums blindly retained forged digest for existing file: {content!r}"
    )


# ---------------------------------------------------------------------------
# 3. Release workflow supply-chain checks
# ---------------------------------------------------------------------------


def test_release_workflows_sha_pins_expressions_and_pip_install_hardening() -> None:
    """All uses: refs must be 40-char lowercase SHAs, zero untrusted run: interpolations, hardened pip."""

    for wf_name in ("release-wheels.yml", "release-attestation.yml"):
        wf_path = WORKFLOWS_DIR / wf_name
        assert wf_path.is_file(), f"missing workflow: {wf_path}"
        raw_text = wf_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        # Zero-dep line checks always run even when PyYAML is not installed in CI.
        assert "permissions:\n  contents: read" in raw_text, wf_name
        run_indent: int | None = None
        for line in raw_text.splitlines():
            stripped = line.strip()
            indent = len(line) - len(line.lstrip(" "))
            if run_indent is not None:
                if stripped and indent <= run_indent:
                    run_indent = None
                else:
                    assert "${{ inputs." not in stripped, f"unsafe inputs.* interpolation in run: of {wf_name}"
                    assert "${{ github.event." not in stripped, f"unsafe github.event.* interpolation in run: of {wf_name}"
                    if "pip install" in stripped:
                        if "--no-index" in stripped:
                            assert "--no-deps" in stripped, f"offline pip install missing --no-deps in {wf_name}: {stripped!r}"
                        else:
                            assert "--require-hashes" in stripped, f"pip install missing --require-hashes in {wf_name}: {stripped!r}"
                    continue
            if stripped.startswith("uses:"):
                uses_val = stripped.split(":", 1)[1].strip().split("#", 1)[0].strip().strip("\"'")
                assert _SHA_PIN_RE.fullmatch(uses_val), f"unpinned action in {wf_name}: {uses_val!r}"
            elif stripped.startswith("run:"):
                inline = stripped.split(":", 1)[1].strip()
                if inline in {"|", "|-", ">", ">-"}:
                    run_indent = indent
                else:
                    assert "${{ inputs." not in inline, f"unsafe inputs.* interpolation in run: of {wf_name}"
                    assert "${{ github.event." not in inline, f"unsafe github.event.* interpolation in run: of {wf_name}"
                    if "pip install" in inline:
                        if "--no-index" in inline:
                            assert "--no-deps" in inline, f"offline pip install missing --no-deps in {wf_name}: {inline!r}"
                        else:
                            assert "--require-hashes" in inline, f"pip install missing --require-hashes in {wf_name}: {inline!r}"
        if _yaml is None:
            continue
        doc = _yaml.safe_load(raw_text)
        assert isinstance(doc, dict)
        assert doc.get("permissions") == {"contents": "read"}, wf_name

        jobs = doc.get("jobs")
        assert isinstance(jobs, dict) and jobs
        for job_id, job in jobs.items():
            job_uses = job.get("uses")
            if job_uses is not None:
                assert _SHA_PIN_RE.fullmatch(str(job_uses)), (
                    f"unpinned reusable workflow in {wf_name}:{job_id}: {job_uses!r}"
                )
            perms = job.get("permissions", {})
            assert not (
                perms.get("id-token") == "write" and perms.get("contents") == "write"
            ), f"{wf_name}:{job_id} mixes id-token:write and contents:write"

            for step in job.get("steps", []):
                uses = step.get("uses")
                if uses is not None:
                    assert _SHA_PIN_RE.fullmatch(str(uses)), (
                        f"unpinned action in {wf_name}:{job_id}: {uses!r}"
                    )
                run_block = step.get("run")
                if isinstance(run_block, str):
                    assert "${{ inputs." not in run_block, (
                        f"unsafe inputs.* interpolation in run: of {wf_name}:{job_id}"
                    )
                    assert "${{ github.event." not in run_block, (
                        f"unsafe github.event.* interpolation in run: of {wf_name}:{job_id}"
                    )
                    for line in run_block.splitlines():
                        if "pip install" in line:
                            if "--no-index" in line:
                                # Local wheel smoke-installs cannot pass --require-hashes directly;
                                # verify they stay strictly offline and dependency-free.
                                assert "--no-deps" in line, (
                                    f"offline pip install missing --no-deps in {wf_name}:{job_id}: {line!r}"
                                )
                            else:
                                assert "--require-hashes" in line, (
                                    f"pip install missing --require-hashes in {wf_name}:{job_id}: {line!r}"
                                )
