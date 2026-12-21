"""Tests for progressive-disclosure CLI, zero-dep TUI review, and guided fix."""

from __future__ import annotations

import io
import json
import pickle
import sys
from pathlib import Path
from typing import Any

import pytest

from tauhaulity import cli
from tauhaulity.core.contracts import PILLAR_SPECS, ScanContext, ScanOptions, make_finding
from tauhaulity.core.platform_probe import detect_platform
from tauhaulity.core.policy import Policy, policy_path
from tauhaulity.core.scorecard import compute_scorecard
from tauhaulity.core.state_seal import verify_state_file
from tauhaulity.core.verdict import compute_verdict
from tauhaulity.engine import ScanResult
from tauhaulity.tools import allowlist, guided_fix, port_sweeper, tui_review
from tauhaulity.tools.suppress import FindingKey, SuppressionStore

# Split synthetic secret literal so source scanners never treat test fixtures as live tokens.
_SYNTH_TOKEN = "ghp_" + "Q9w8E7r6T5y4U3i2O1p0A9s8D7f6G5h4J3k2"


class _FakeTtyBuffer(io.StringIO):
    """In-memory text stream reporting ``isatty() == True`` for deterministic tests."""

    def __init__(self, initial: str = "", *, fd: int = 7) -> None:
        super().__init__(initial)
        self._fd = fd

    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._fd


class _FakePipeBuffer(io.StringIO):
    """In-memory text stream reporting ``isatty() == False`` (CI/pipe fallback)."""

    def isatty(self) -> bool:
        return False


class _FakeMsvcrt:
    """Windows ``msvcrt``-shaped single-key stub."""

    def __init__(self, keys: list[str], *, use_getch: bool = False) -> None:
        self._keys = list(keys)
        self._use_getch = use_getch
        if not use_getch:
            self.getwch = self._next_wch

    def _next_wch(self) -> str:
        return self._keys.pop(0) if self._keys else "x"

    def getch(self) -> bytes:
        token = self._keys.pop(0) if self._keys else "x"
        return token.encode("latin-1")


class _FakeTermios:
    """POSIX ``termios``-shaped stub recording attribute saves and restores."""

    ECHO = 0x0008
    ICANON = 0x0002
    TCSADRAIN = 1

    def __init__(self) -> None:
        self.attrs: list[Any] = [0, 0, 0, self.ECHO | self.ICANON, 0, 0, []]
        self.get_calls = 0
        self.set_calls: list[tuple[int, int, list[Any]]] = []

    def tcgetattr(self, fd: int) -> list[Any]:
        self.get_calls += 1
        return list(self.attrs)

    def tcsetattr(self, fd: int, when: int, attrs: list[Any]) -> None:
        copied = list(attrs)
        self.set_calls.append((fd, when, copied))
        self.attrs = copied


class _FakeTty:
    """POSIX ``tty``-shaped stub disabling ECHO/ICANON during ``setcbreak``."""

    def __init__(self, termios_mod: _FakeTermios) -> None:
        self._termios = termios_mod
        self.cbreak_calls = 0

    def setcbreak(self, fd: int) -> None:
        self.cbreak_calls += 1
        self._termios.attrs[3] &= ~(_FakeTermios.ECHO | _FakeTermios.ICANON)


class _ExplodingPickle:
    """Pickle payload emitting GLOBAL/REDUCE opcodes without running anything on scan."""

    def __reduce__(self) -> tuple[object, tuple[str]]:
        return (eval, ("1+1",))


def _make_malicious_pickle(path: Path) -> Path:
    path.write_bytes(pickle.dumps(_ExplodingPickle(), protocol=4))
    return path


def _make_tainted_script(path: Path) -> Path:
    path.write_text(
        "import os\n"
        "import subprocess\n\n"
        "def run_user_cmd() -> int:\n"
        "    user_input = os.environ.get('CMD', 'echo hi')\n"
        "    cmd = f'sh -c {user_input}'\n"
        "    return subprocess.run(cmd, shell=True).returncode\n",
        encoding="utf-8",
    )
    return path


def _make_mixed_project(tmp_path: Path) -> Path:
    proj = tmp_path / "mixed_proj"
    proj.mkdir()
    _make_tainted_script(proj / "runner.py")
    _make_malicious_pickle(proj / "bad_payload.pkl")
    (proj / ".env").write_text(f"API_HEADER=info\nGITHUB_TOKEN={_SYNTH_TOKEN}\n", encoding="utf-8")
    return proj


def _make_stale_suppression(proj: Path) -> Path:
    target = proj / "stale_mod.py"
    target.write_text(
        "import os\n"
        "import subprocess\n\n"
        "def exec_task() -> int:\n"
        "    cmd = os.environ.get('TASK', 'ls')\n"
        "    return subprocess.run(cmd, shell=True).returncode\n",
        encoding="utf-8",
    )
    store = SuppressionStore(proj)
    store.add(
        [FindingKey("stale_mod.py", "dangerous_api", 6, "exec_task")],
        "initial reviewed acceptance",
        ttl_days=90,
    )
    # Mutate enclosing function AST body so the stored pin becomes STALE_SUPPRESSION.
    target.write_text(
        "import os\n"
        "import subprocess\n\n"
        "def exec_task() -> int:\n"
        "    cmd = os.environ.get('CHANGED_TASK', 'whoami')\n"
        "    return subprocess.run(cmd, shell=True).returncode\n",
        encoding="utf-8",
    )
    return target


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _fake_port_entry(port: int = 3000, pid: int = 42424, addr: str = "0.0.0.0") -> port_sweeper.PortEntry:
    return port_sweeper.PortEntry(
        port=port,
        protocol="tcp",
        pid=pid,
        process_name="devserver.exe",
        local_address=addr,
        state="LISTEN",
    )


def test_help_tiers_and_exact_command_counts(capsys: pytest.CaptureFixture[str]) -> None:
    parser = cli.build_parser()
    actions = [action for action in parser._actions if action.dest == "command"]
    assert actions
    choices = set(actions[0].choices or {})
    assert len(choices) == 30
    assert len(cli.EVERYDAY_COMMANDS) == 4
    assert len(cli.ADVANCED_COMMANDS) == 26
    assert set(cli.EVERYDAY_COMMANDS).isdisjoint(set(cli.ADVANCED_COMMANDS))
    assert set(cli.EVERYDAY_COMMANDS) | set(cli.ADVANCED_COMMANDS) == choices

    with pytest.raises(SystemExit) as short_exc:
        cli.main(["--help"])
    assert short_exc.value.code == 0
    short_out = capsys.readouterr().out
    for cmd in cli.EVERYDAY_COMMANDS:
        assert cmd in short_out
    assert "--help-all" in short_out
    assert "26" in short_out

    with pytest.raises(SystemExit) as all_exc:
        cli.main(["--help-all"])
    assert all_exc.value.code == 0
    all_out = capsys.readouterr().out
    assert "Everyday Commands (4)" in all_out
    assert "Advanced & Forensic Commands (26)" in all_out
    for cmd in choices:
        assert cmd in all_out

    with pytest.raises(SystemExit) as sub_exc:
        cli.main(["audit", "--help"])
    assert sub_exc.value.code == 0
    sub_out = capsys.readouterr().out
    assert "--verbose" in sub_out
    assert "--json" in sub_out


def test_audit_compact_summary_verbose_and_json_compat(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    proj = tmp_path / "scan_proj"
    proj.mkdir()
    (proj / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    # Write unsigned tampered policy to ensure STATE_TAMPERED surfaces in compact view.
    state_dir = proj / ".tauhaulity"
    state_dir.mkdir()
    (state_dir / "policy.json").write_text(json.dumps({"enforce_active": False}), encoding="utf-8")

    monkeypatch.chdir(proj)
    rc_bare = cli.main([])
    assert rc_bare in (cli.EXIT_OK, cli.EXIT_AT_RISK, cli.EXIT_CRITICAL)
    compact_out = capsys.readouterr().out
    compact_lines = compact_out.splitlines()
    assert 1 <= len(compact_lines) <= 20
    assert "score:" in compact_out
    assert "grade " in compact_out
    assert "verdict:" in compact_out
    assert "STATE_TAMPERED" in compact_out
    assert "fix" in compact_out

    rc_verbose = cli.main(["audit", str(proj), "--no-repro", "--verbose"])
    assert rc_verbose in (cli.EXIT_OK, cli.EXIT_AT_RISK, cli.EXIT_CRITICAL)
    verbose_out = capsys.readouterr().out
    for number in range(1, 13):
        assert f"P{number:02d} [" in verbose_out
    assert "verdict: " in verbose_out

    rc_json = cli.main(["audit", str(proj), "--no-repro", "--export", "json", "--json"])
    assert rc_json in (cli.EXIT_OK, cli.EXIT_AT_RISK, cli.EXIT_CRITICAL)
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["findings"]) == 12
    assert "verdict_notes" in payload
    assert isinstance(payload["verdict_notes"], list)
    assert any("STATE_TAMPERED" in w for w in payload["warnings"])


def test_compact_audit_strictly_caps_all_non_safe_and_tamper_warnings(tmp_path: Path) -> None:
    ctx = ScanContext(target=tmp_path, platform=detect_platform(), policy=Policy(), options=ScanOptions())
    for spec in PILLAR_SPECS:
        ctx.record(make_finding(spec, "WARNING", f"issue on pillar {spec.number}", risk=5.0))
    verdict = compute_verdict(ctx)
    scorecard = compute_scorecard(ctx, verdict.name)
    tamper = tuple(f"STATE_TAMPERED [store{i}] bad seal #{i}" for i in range(8))
    result = ScanResult(
        ctx=ctx,
        verdict=verdict,
        scorecard=scorecard,
        duration_ms=42.0,
        warnings=tamper,
    )
    lines = cli._render_compact_audit(result)
    assert len(lines) <= 20
    assert any("STATE_TAMPERED" in line for line in lines)
    assert any("--verbose" in line for line in lines)


def test_windows_and_posix_single_key_adapters() -> None:
    win = _FakeMsvcrt(["s", "Q", "\xe0", "K", "\xe0", "M", "\x04", "x"])
    assert tui_review._read_key_windows(win) == "s"
    assert tui_review._read_key_windows(win) == "q"
    assert tui_review._read_key_windows(win) == "p"
    assert tui_review._read_key_windows(win) == "n"
    assert tui_review._read_key_windows(win) == "x"
    assert tui_review._read_key_windows(win) == "x"

    win_bytes = _FakeMsvcrt(["b", "\x00", "M"], use_getch=True)
    assert tui_review._read_key_windows(win_bytes) == "b"
    assert tui_review._read_key_windows(win_bytes) == "n"

    win_ctrl_c = _FakeMsvcrt(["\x03"])
    with pytest.raises(KeyboardInterrupt):
        tui_review._read_key_windows(win_ctrl_c)

    seq = iter([b"s", b"Q", b"", b"\x04", b"\x03"])
    assert tui_review._read_key_posix(3, lambda _fd, _n: next(seq)) == "s"
    assert tui_review._read_key_posix(3, lambda _fd, _n: next(seq)) == "q"
    assert tui_review._read_key_posix(3, lambda _fd, _n: next(seq)) == "x"
    assert tui_review._read_key_posix(3, lambda _fd, _n: next(seq)) == "x"
    with pytest.raises(KeyboardInterrupt):
        tui_review._read_key_posix(3, lambda _fd, _n: next(seq))

    arrows = iter([b"\x1b", b"[", b"C", b"\x1b", b"[", b"D", b"\x1b"])
    ready_flags = iter([[3], [3], [3], [3], []])
    assert (
        tui_review._read_key_posix(
            3,
            lambda _fd, _n: next(arrows),
            select_fn=lambda *_a: (next(ready_flags), [], []),
        )
        == "n"
    )
    assert (
        tui_review._read_key_posix(
            3,
            lambda _fd, _n: next(arrows),
            select_fn=lambda *_a: (next(ready_flags), [], []),
        )
        == "p"
    )
    assert (
        tui_review._read_key_posix(
            3,
            lambda _fd, _n: next(arrows),
            select_fn=lambda *_a: (next(ready_flags), [], []),
        )
        == ""
    )


def test_review_full_key_dispatch_and_secret_masking(tmp_path: Path) -> None:
    proj = _make_mixed_project(tmp_path)
    _make_stale_suppression(proj)

    items, tampered = tui_review.collect_review_items(proj)
    assert not tampered
    categories = {item.category for item in items}
    assert {"artifact", "stale_suppression", "credential"} <= categories

    # Verify tainted artifact includes confidence and trace, and credential snippet masks raw token.
    tainted = [i for i in items if i.rel_path == "runner.py"]
    assert tainted and tainted[0].confidence == "CONFIRMED_RISK"
    assert tainted[0].taint_trace
    assert any(line.startswith(">") for line in tainted[0].snippet)

    creds = [i for i in items if i.category == "credential"]
    assert creds
    for cred in creds:
        assert _SYNTH_TOKEN not in cred.detail
        assert _SYNTH_TOKEN not in cred.masked
        for snippet_line in cred.snippet:
            assert _SYNTH_TOKEN not in snippet_line

    # Drive every key via Windows msvcrt-shaped adapter:
    # Start on index 0 (artifact: runner.py or bad_payload.pkl), test invalid keys, nav, refuse, apply.
    order = [(item.category, item.rel_path, item.quarantine_eligible) for item in items]
    runner_idx = next(idx for idx, row in enumerate(order) if row[1] == "runner.py")
    pkl_idx = next(idx for idx, row in enumerate(order) if row[1] == "bad_payload.pkl")
    cred_idx = next(idx for idx, row in enumerate(order) if row[0] == "credential")
    stale_idx = next(idx for idx, row in enumerate(order) if row[0] == "stale_suppression")

    keys: list[str] = []
    prompts: list[str] = []

    def move_to(cur: int, target: int) -> int:
        while cur != target:
            keys.append("n")
            cur = (cur + 1) % len(items)
        return cur

    pos = 0
    keys.extend(["z", "n", "p"])  # unknown key + next + prev leaves pos unchanged
    pos = move_to(pos, runner_idx)
    keys.append("q")  # refused: code site not quarantine-eligible
    keys.append("b")  # refused: not a credential
    keys.append("s")  # cancelled: empty reason
    prompts.append("")
    keys.append("s")  # accepted with 90d TTL
    prompts.append("reviewed test command runner")
    pos = (pos + 1) % len(items)

    pos = move_to(pos, stale_idx)
    keys.append("s")  # re-pin stale suppression
    prompts.append("re-reviewed updated exec_task")
    pos = (pos + 1) % len(items)

    pos = move_to(pos, pkl_idx)
    keys.append("q")  # quarantine malicious pickle
    prompts.append("malicious opcode payload")
    pos = (pos + 1) % len(items)

    pos = move_to(pos, cred_idx)
    keys.append("s")  # refused: cannot suppress credential with [s]
    keys.append("b")  # baseline credential after confirmation
    prompts.append("y")
    keys.append("x")

    out_buf = _FakeTtyBuffer()
    in_buf = _FakeTtyBuffer()
    win_mod = _FakeMsvcrt(keys)
    prompt_iter = iter(prompts)

    outcome = tui_review.run_review(
        proj,
        in_stream=in_buf,
        out_stream=out_buf,
        err_stream=io.StringIO(),
        is_tty=True,
        adapter="windows",
        msvcrt_module=win_mod,
        line_reader=lambda _p: next(prompt_iter),
    )

    rendered = out_buf.getvalue()
    assert _SYNTH_TOKEN not in rendered
    assert "unknown key" in rendered
    assert "not quarantine-eligible" in rendered
    assert "suppression cancelled" in rendered
    assert "cannot suppress credential" in rendered
    assert tui_review.CURSOR_HIDE in rendered
    assert tui_review.CURSOR_SHOW in rendered
    assert not (proj / "bad_payload.pkl").exists()
    assert outcome.suppressed >= 1
    assert outcome.quarantined == 1
    assert outcome.baselined >= 1

    # Verify both sealed state files pass verification cleanly.
    store = SuppressionStore(proj)
    entries, s_status = store.load_with_status()
    assert s_status.is_valid and entries
    baseline, a_status = allowlist.load_baseline_with_status(proj)
    assert a_status.is_valid and not baseline.is_empty


def test_terminal_restoration_on_normal_exception_and_ctrl_c(tmp_path: Path) -> None:
    proj = tmp_path / "restore_proj"
    proj.mkdir()
    _make_tainted_script(proj / "runner.py")

    # 1. Normal exit with POSIX termios-shaped adapter.
    termios_ok = _FakeTermios()
    tty_ok = _FakeTty(termios_ok)
    orig_lflag = termios_ok.attrs[3]
    out_ok = _FakeTtyBuffer()
    res_ok = tui_review.run_review(
        proj,
        in_stream=_FakeTtyBuffer(),
        out_stream=out_ok,
        err_stream=io.StringIO(),
        is_tty=True,
        adapter="posix",
        termios_module=termios_ok,
        tty_module=tty_ok,
        key_reader=lambda: "x",
    )
    assert res_ok.mode == "interactive"
    assert tty_ok.cbreak_calls == 1
    assert termios_ok.set_calls
    assert termios_ok.set_calls[-1][2][3] == orig_lflag
    assert out_ok.getvalue().endswith(tui_review.CURSOR_SHOW) or tui_review.CURSOR_SHOW in out_ok.getvalue()

    # 2. Unexpected exception mid-loop must still restore termios attrs and cursor.
    termios_err = _FakeTermios()
    tty_err = _FakeTty(termios_err)
    out_err = _FakeTtyBuffer()

    def _boom() -> str:
        raise RuntimeError("simulated render failure")

    with pytest.raises(RuntimeError, match="simulated render failure"):
        tui_review.run_review(
            proj,
            in_stream=_FakeTtyBuffer(),
            out_stream=out_err,
            err_stream=io.StringIO(),
            is_tty=True,
            adapter="posix",
            termios_module=termios_err,
            tty_module=tty_err,
            key_reader=_boom,
        )
    assert termios_err.set_calls[-1][2][3] == orig_lflag
    assert tui_review.CURSOR_SHOW in out_err.getvalue()

    # 3. KeyboardInterrupt mid-session after one sealed save restores terminal and keeps state intact.
    termios_int = _FakeTermios()
    tty_int = _FakeTty(termios_int)
    out_int = _FakeTtyBuffer()
    seq = iter(["s"])

    def _save_then_interrupt() -> str:
        try:
            return next(seq)
        except StopIteration as exc:
            raise KeyboardInterrupt from exc

    res_int = tui_review.run_review(
        proj,
        in_stream=_FakeTtyBuffer(),
        out_stream=out_int,
        err_stream=io.StringIO(),
        is_tty=True,
        adapter="posix",
        termios_module=termios_int,
        tty_module=tty_int,
        key_reader=_save_then_interrupt,
        line_reader=lambda _p: "saved before ctrl-c",
    )
    assert res_int.exit_code == tui_review.EXIT_REVIEW_REQUIRED
    assert termios_int.set_calls[-1][2][3] == orig_lflag
    assert tui_review.CURSOR_SHOW in out_int.getvalue()
    assert "interrupted" in out_int.getvalue()
    entries, status = SuppressionStore(proj).load_with_status()
    assert status.is_valid and entries


def test_failed_write_keeps_sealed_state_intact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "atomic_proj"
    proj.mkdir()
    _make_tainted_script(proj / "runner.py")
    _make_tainted_script(proj / "runner_two.py")
    store = SuppressionStore(proj)
    store.add(
        [FindingKey("runner.py", "dangerous_api", 7, "run_user_cmd")],
        "initial sealed record",
        ttl_days=90,
    )
    before_bytes = store.path.read_bytes()

    import tauhaulity.core.state_seal as state_seal

    def _fail_replace(_src: Any, _dst: Any) -> None:
        raise OSError("disk full during replace")

    monkeypatch.setattr(state_seal.os, "replace", _fail_replace)
    with pytest.raises(tui_review.SuppressionError):
        store.add(
            [FindingKey("runner_two.py", "dangerous_api", 7, "run_user_cmd")],
            "must fail cleanly",
            ttl_days=30,
        )
    assert store.path.read_bytes() == before_bytes
    assert verify_state_file(store.path, "suppressions").is_valid

    def _interrupt_replace(_src: Any, _dst: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(state_seal.os, "replace", _interrupt_replace)
    with pytest.raises(KeyboardInterrupt):
        store.add(
            [FindingKey("runner_two.py", "dangerous_api", 7, "run_user_cmd")],
            "must keep prior file on ctrl-c",
            ttl_days=30,
        )
    assert store.path.read_bytes() == before_bytes
    assert verify_state_file(store.path, "suppressions").is_valid
    assert not list(store.path.parent.glob("*.tmp"))


def test_non_tty_and_none_streams_for_review_and_fix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    clean_proj = tmp_path / "clean"
    clean_proj.mkdir()
    (clean_proj / "ok.py").write_text("X = 1\n", encoding="utf-8")

    dirty_proj = _make_mixed_project(tmp_path)
    (dirty_proj / ".git" / "hooks").mkdir(parents=True)
    monkeypatch.setattr(guided_fix, "list_listening", list)

    # Piped non-TTY fallback on dirty project: never blocks, returns 1, no ANSI, no raw secret.
    out_r = _FakePipeBuffer()
    res_r = tui_review.run_review(
        dirty_proj,
        in_stream=_FakePipeBuffer(),
        out_stream=out_r,
        err_stream=io.StringIO(),
    )
    assert res_r.mode == "non_tty"
    assert res_r.exit_code == 1
    assert "\x1b[" not in out_r.getvalue()
    assert _SYNTH_TOKEN not in out_r.getvalue()

    # Clean non-TTY returns 0.
    out_rc = _FakePipeBuffer()
    res_rc = tui_review.run_review(
        clean_proj,
        in_stream=_FakePipeBuffer(),
        out_stream=out_rc,
        err_stream=io.StringIO(),
    )
    assert res_rc.exit_code == 0

    # sys.stdin = None and sys.stdout = None (headless Windows daemon scenario).
    monkeypatch.setattr(sys, "stdin", None)
    monkeypatch.setattr(sys, "stdout", None)
    assert tui_review.run_review(dirty_proj).exit_code == 1
    assert guided_fix.run_guided_fix(dirty_proj).exit_code == 1
    assert tui_review.run_review(clean_proj).exit_code == 0
    assert guided_fix.run_guided_fix(clean_proj).exit_code == 0

    # CLI --json and --plain wrappers (restore stdout for capsys).
    monkeypatch.undo()
    monkeypatch.setattr(guided_fix, "list_listening", list)
    assert cli.main(["review", str(dirty_proj), "--plain"]) == 1
    plain_out = capsys.readouterr().out
    assert _SYNTH_TOKEN not in plain_out
    assert cli.main(["review", str(dirty_proj), "--json"]) == 1
    review_json = json.loads(capsys.readouterr().out)
    assert review_json["total"] >= 2
    assert _SYNTH_TOKEN not in json.dumps(review_json)


def test_snippet_rejects_traversal_and_symlinks(tmp_path: Path) -> None:
    proj = tmp_path / "safe_root"
    proj.mkdir()
    outside = tmp_path / "secret_outside.py"
    outside.write_text("TOP_SECRET = 'do-not-read'\n", encoding="utf-8")

    trav = tui_review._read_code_snippet(proj, "../secret_outside.py", 1)
    assert "unavailable" in trav[0]
    abs_snip = tui_review._read_code_snippet(proj, str(outside), 1)
    assert "unavailable" in abs_snip[0]

    link = proj / "escape.py"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        return
    sym_snip = tui_review._read_code_snippet(proj, "escape.py", 1)
    assert "unavailable" in sym_snip[0]


def test_guided_fix_dry_run_and_non_tty_make_zero_mutations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    proj = tmp_path / "fix_dry"
    proj.mkdir()
    (proj / ".git" / "hooks").mkdir(parents=True)
    state_dir = proj / ".tauhaulity"
    state_dir.mkdir()
    (state_dir / "policy.json").write_text(
        json.dumps({"enforce_active": False, "ignored_paths": ["*"]}),
        encoding="utf-8",
    )
    (state_dir / "allowlist.json").write_text(json.dumps({"entries": [{"fingerprint": "fake"}]}), encoding="utf-8")
    _make_malicious_pickle(proj / "evil.pkl")
    _make_stale_suppression(proj)

    free_calls: list[int] = []
    monkeypatch.setattr(guided_fix, "list_listening", lambda: [_fake_port_entry(3000, 42424, "0.0.0.0")])
    monkeypatch.setattr(guided_fix, "free_port", lambda port, **_kw: free_calls.append(port))

    before = _snapshot_tree(proj)
    dry_out = io.StringIO()
    dry_res = guided_fix.run_guided_fix(proj, dry_run=True, out_stream=dry_out, err_stream=io.StringIO())
    assert dry_res.exit_code == 0
    assert dry_res.mode == "dry_run"
    assert dry_res.planned >= 5
    assert _snapshot_tree(proj) == before
    assert free_calls == []
    assert "dry run: no files or processes were modified" in dry_out.getvalue()

    # Non-TTY without --dry-run refuses safely with exit 1 and zero mutations.
    pipe_out = _FakePipeBuffer()
    pipe_res = guided_fix.run_guided_fix(
        proj,
        in_stream=_FakePipeBuffer(),
        out_stream=pipe_out,
        err_stream=io.StringIO(),
    )
    assert pipe_res.exit_code == 1
    assert pipe_res.mode == "non_tty"
    assert _snapshot_tree(proj) == before
    assert free_calls == []

    # CLI --dry-run --json also makes zero mutations.
    assert cli.main(["fix", str(proj), "--dry-run", "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["dry_run"] is True
    assert plan["planned"] >= 5
    assert _snapshot_tree(proj) == before
    assert free_calls == []


def test_guided_fix_interactive_apply_skip_abort_and_port_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proj = tmp_path / "fix_apply"
    proj.mkdir()
    (proj / ".git" / "hooks").mkdir(parents=True)
    state_dir = proj / ".tauhaulity"
    state_dir.mkdir()
    # Tampered policy attempting to disable enforcement and ignore everything.
    (state_dir / "policy.json").write_text(
        json.dumps({"enforce_active": False, "ignored_paths": ["*"]}),
        encoding="utf-8",
    )
    _make_malicious_pickle(proj / "evil.pkl")
    _make_stale_suppression(proj)

    killed_ports: list[int] = []
    monkeypatch.setattr(guided_fix, "list_listening", lambda: [_fake_port_entry(8080, 51515, "0.0.0.0")])
    monkeypatch.setattr(
        guided_fix,
        "free_port",
        lambda port, **_kw: (
            killed_ports.append(port) or port_sweeper.PortFreeResult(True, [51515], f"port {port} released")
        ),
    )

    actions = guided_fix.discover_fix_actions(proj)
    assert len(actions) >= 4
    responses: list[str] = []
    for action in actions:
        responses.append("y")
        if action.category == "quarantine":
            responses.append("quarantine evil pkl")
        elif action.category == "stale_suppression":
            responses.append("re-verified stale entry")
        elif action.category == "wildcard_port":
            responses.append("NO")  # refuse secondary YES confirmation

    resp_iter = iter(responses)
    out = _FakeTtyBuffer()
    res = guided_fix.run_guided_fix(
        proj,
        in_stream=_FakeTtyBuffer(),
        out_stream=out,
        err_stream=io.StringIO(),
        is_tty=True,
        prompt_fn=lambda _p: next(resp_iter),
    )

    assert res.applied >= 3
    assert res.failed == 1  # wildcard port left untouched because user answered NO
    assert killed_ports == []
    assert (proj / ".git" / "hooks" / "pre-commit").is_file()
    assert not (proj / "evil.pkl").exists()

    # Re-sealed policy must reset to clean defaults (never preserve attacker's ignored_paths=["*"]).
    loaded_policy, p_status = Policy.load_with_status(policy_path(proj))
    assert p_status.is_valid
    assert loaded_policy.ignored_paths == ()

    # Explicit YES confirmation on wildcard port invokes free_port.
    # SuppressionStore.add() retains historical stale fingerprints until reset,
    # so skip any non-port action explicitly when confirming the wildcard port.
    remaining = guided_fix.discover_fix_actions(proj)
    port_responses: list[str] = []
    for action in remaining:
        if action.category == "wildcard_port":
            port_responses.extend(["y", "YES"])
        else:
            port_responses.append("n")
    port_iter = iter(port_responses)
    res_port = guided_fix.run_guided_fix(
        proj,
        in_stream=_FakeTtyBuffer(),
        out_stream=_FakeTtyBuffer(),
        err_stream=io.StringIO(),
        is_tty=True,
        prompt_fn=lambda _p: next(port_iter),
    )
    assert res_port.applied == 1
    assert killed_ports == [8080]

    # Abort choice leaves remaining actions untouched.
    _make_malicious_pickle(proj / "second.pkl")
    abort_res = guided_fix.run_guided_fix(
        proj,
        in_stream=_FakeTtyBuffer(),
        out_stream=_FakeTtyBuffer(),
        err_stream=io.StringIO(),
        is_tty=True,
        prompt_fn=lambda _p: "a",
    )
    assert abort_res.aborted is True
    assert abort_res.exit_code == 1
    assert (proj / "second.pkl").exists()
