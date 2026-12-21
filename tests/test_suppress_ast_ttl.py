"""Tests for v0.6.5 AST-pinned and expiring suppressions."""

from __future__ import annotations

import ast
import io
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tauhaulity.cli import EXIT_OK, EXIT_USAGE, main
from tauhaulity.core.state_seal import (
    STATE_TAMPERED_CODE,
    SUPPRESS_STORE_NAME,
    write_sealed_json,
)
from tauhaulity.tools import artifact_scan, suppress

BASE_NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)

SUBPROC_SOURCE = (
    "import subprocess\n"
    "def run_tool(arg):\n"
    "    return subprocess.run(['echo', arg], shell=True, check=False)\n"
)

CLASS_METHOD_SOURCE = (
    "import pickle\n"
    "class Loader:\n"
    "    def decode(self, payload):\n"
    "        return pickle.loads(payload)\n"
)

ASYNC_SOURCE = (
    "import subprocess\n"
    "async def run_async(arg):\n"
    "    return subprocess.run(['echo', arg], check=False)\n"
)

MODULE_LEVEL_SOURCE = "import os\nos.system('echo hi')\n"


def _write(root: Path, rel: str, content: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def test_format_comments_blank_lines_and_line_shifts_stay_suppressed(tmp_path: Path) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    keys = suppress.list_suppression_candidates(tmp_path)
    assert len(keys) == 1
    assert len(keys[0].ast_body_sha256) == 64

    store = suppress.SuppressionStore(tmp_path)
    assert store.add(keys, "reviewed echo helper", now=BASE_NOW) == 1

    # Add header comments, blank lines, inline comments, and spacing reflows only.
    reflowed = (
        "# top comment\n\n\n"
        "import subprocess\n\n"
        "# helper comment\n"
        "def run_tool( arg ):\n"
        "    # inside body comment\n\n"
        "    return subprocess.run( [ 'echo' , arg ] , shell = True , check = False )\n"
    )
    _write(tmp_path, "tool.py", reflowed)
    findings = list(artifact_scan.scan_source_tree(tmp_path).findings)
    assert len(findings) == 1
    assert findings[0].line_no > keys[0].line_no

    active, suppressed, stale = suppress.filter_findings_detailed(
        findings,
        store,
        now=BASE_NOW + timedelta(days=1),
    )
    assert active == []
    assert suppressed == 1
    assert stale == []


@pytest.mark.parametrize(
    "mutated",
    [
        # Mutated subprocess argument list.
        (
            "import subprocess\n"
            "def run_tool(arg):\n"
            "    return subprocess.run(['sh', '-c', arg], shell=True, check=False)\n"
        ),
        # Added branch inside the enclosing function.
        (
            "import subprocess\n"
            "def run_tool(arg):\n"
            "    if arg:\n"
            "        return subprocess.run(['echo', arg], shell=True, check=False)\n"
            "    return subprocess.run(['echo', 'ok'], shell=True, check=False)\n"
        ),
        # Changed literal/keyword flag inside the enclosing function.
        (
            "import subprocess\n"
            "def run_tool(arg):\n"
            "    return subprocess.run(['echo', arg], shell=True, check=True)\n"
        ),
    ],
)
def test_ast_logic_mutation_triggers_stale_suppression(tmp_path: Path, mutated: str) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    keys = suppress.list_suppression_candidates(tmp_path)
    store = suppress.SuppressionStore(tmp_path)
    assert store.add(keys, "initial safe echo review", now=BASE_NOW) == 1

    _write(tmp_path, "tool.py", mutated)
    findings = list(artifact_scan.scan_source_tree(tmp_path).findings)
    assert findings

    active, suppressed, stale = suppress.filter_findings_detailed(
        findings,
        store,
        now=BASE_NOW + timedelta(seconds=10),
    )
    assert len(active) == len(findings)
    assert suppressed == 0
    assert len(stale) == 1
    assert stale[0].code == suppress.STALE_SUPPRESSION_CODE
    assert "AST body hash mismatch" in stale[0].reason


def test_dotted_method_bare_name_async_file_level_binary_and_bom(tmp_path: Path) -> None:
    _write(tmp_path, "cls.py", CLASS_METHOD_SOURCE)
    dotted_hash = suppress.compute_ast_body_sha256(tmp_path, "cls.py", "Loader.decode")
    bare_hash = suppress.compute_ast_body_sha256(tmp_path, "cls.py", "decode")
    assert len(dotted_hash) == 64
    assert bare_hash == dotted_hash
    assert suppress.compute_ast_body_sha256(tmp_path, "cls.py", "Loader.missing") == ""

    _write(tmp_path, "async_mod.py", ASYNC_SOURCE)
    async_hash_1 = suppress.compute_ast_body_sha256(tmp_path, "async_mod.py", "run_async")
    _write(tmp_path, "async_mod.py", "# moved down\n\n" + ASYNC_SOURCE)
    async_hash_2 = suppress.compute_ast_body_sha256(tmp_path, "async_mod.py", "run_async")
    assert len(async_hash_1) == 64
    assert async_hash_1 == async_hash_2

    _write(tmp_path, "mod.py", MODULE_LEVEL_SOURCE)
    mod_hash_1 = suppress.compute_ast_body_sha256(tmp_path, "mod.py", "")
    _write(tmp_path, "mod.py", "# comment\n\n" + MODULE_LEVEL_SOURCE)
    mod_hash_2 = suppress.compute_ast_body_sha256(tmp_path, "mod.py", "")
    assert len(mod_hash_1) == 64
    assert mod_hash_1 == mod_hash_2

    # Non-Python binary artifact hashes raw bytes deterministically.
    _write(tmp_path, "model.pkl", b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00N.")
    pkl_hash_1 = suppress.compute_ast_body_sha256(tmp_path, "model.pkl", "")
    _write(tmp_path, "model.pkl", b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00K\x01.")
    pkl_hash_2 = suppress.compute_ast_body_sha256(tmp_path, "model.pkl", "")
    assert len(pkl_hash_1) == 64
    assert len(pkl_hash_2) == 64
    assert pkl_hash_1 != pkl_hash_2

    # UTF-8 BOM (BUG-PY-006) parses identically to non-BOM source.
    _write(tmp_path, "bom.py", b"\xef\xbb\xbf" + SUBPROC_SOURCE.encode("utf-8"))
    _write(tmp_path, "nobom.py", SUBPROC_SOURCE.encode("utf-8"))
    assert suppress.compute_ast_body_sha256(
        tmp_path, "bom.py", "run_tool"
    ) == suppress.compute_ast_body_sha256(tmp_path, "nobom.py", "run_tool")


def test_expiry_clock_boundaries_and_ttl_validation(tmp_path: Path) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    keys = suppress.list_suppression_candidates(tmp_path)
    store = suppress.SuppressionStore(tmp_path)
    assert store.add(keys, "default 90d TTL review", now=BASE_NOW) == 1

    expires_at = BASE_NOW + timedelta(days=suppress.DEFAULT_TTL_DAYS)
    findings = list(artifact_scan.scan_source_tree(tmp_path).findings)

    # expires_at - 1s is active.
    active, suppressed, stale = suppress.filter_findings_detailed(
        findings,
        store,
        now=expires_at - timedelta(seconds=1),
    )
    assert active == []
    assert suppressed == 1
    assert stale == []

    # expires_at exact boundary is expired.
    active, suppressed, stale = suppress.filter_findings_detailed(
        findings,
        store,
        now=expires_at,
    )
    assert len(active) == 1
    assert suppressed == 0
    assert len(stale) == 1
    assert stale[0].code == suppress.STALE_SUPPRESSION_CODE
    assert "expired" in stale[0].reason

    # expires_at + 1s is expired.
    active, suppressed, stale = suppress.filter_findings_detailed(
        findings,
        store,
        now=expires_at + timedelta(seconds=1),
    )
    assert len(active) == 1
    assert suppressed == 0
    assert len(stale) == 1
    assert stale[0].code == suppress.STALE_SUPPRESSION_CODE

    # Renewal replaces an expired entry cleanly.
    assert store.add(keys, "renewed 30d review", ttl_days=30, now=expires_at) == 1
    entry = store.load()[0]
    assert entry.reason == "renewed 30d review"
    assert entry.expires_at == (expires_at + timedelta(days=30)).isoformat(timespec="seconds")


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("1d", 1),
        ("90d", 90),
        ("90D", 90),
        ("365d", 365),
        ("90", 90),
        (" 30d ", 30),
    ],
)
def test_parse_ttl_days_accepts_valid_specs(spec: str, expected: int) -> None:
    assert suppress.parse_ttl_days(spec) == expected


@pytest.mark.parametrize(
    "bad_spec",
    [
        "",
        "   ",
        "0d",
        "0",
        "-5d",
        "+10d",
        "366d",
        "abc",
        "90.5d",
        "90 d",
        "90dd",
        "10h",
        True,
        False,
        90,
    ],
)
def test_parse_ttl_days_rejects_invalid_specs(bad_spec: object) -> None:
    with pytest.raises(suppress.SuppressionError):
        suppress.parse_ttl_days(bad_spec)  # type: ignore[arg-type]


def test_add_rejects_conflicting_or_out_of_range_ttl_and_missing_target(tmp_path: Path) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    keys = suppress.list_suppression_candidates(tmp_path)
    store = suppress.SuppressionStore(tmp_path)

    with pytest.raises(suppress.SuppressionError):
        store.add(keys, "bad conflict", ttl_days=30, no_expiry=True, now=BASE_NOW)
    with pytest.raises(suppress.SuppressionError):
        store.add(keys, "zero ttl", ttl_days=0, now=BASE_NOW)
    with pytest.raises(suppress.SuppressionError):
        store.add(keys, "over max ttl", ttl_days=366, now=BASE_NOW)
    with pytest.raises(suppress.SuppressionError):
        store.add(keys, "bool ttl", ttl_days=True, now=BASE_NOW)  # type: ignore[arg-type]
    with pytest.raises(suppress.SuppressionError):
        store.add(keys, "naive clock", now=datetime(2026, 12, 20, 12, 0, 0))

    missing_key = suppress.FindingKey("does_not_exist.py", "dangerous_api", 1, "ghost")
    with pytest.raises(suppress.SuppressionError):
        store.add([missing_key], "cannot pin nonexistent file", now=BASE_NOW)


def test_legacy_v1_sealed_record_is_stale_and_never_suppresses(tmp_path: Path) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    findings = list(artifact_scan.scan_source_tree(tmp_path).findings)
    finding = findings[0]
    store = suppress.SuppressionStore(tmp_path)

    legacy_doc = {
        "version": 1,
        "generator": "tauhaulity.tools.suppress",
        "created_at": "2026-01-01T00:00:00+00:00",
        "entries": [
            {
                "fingerprint": suppress.fingerprint_finding(
                    finding.rel_path, finding.kind, finding.symbol
                ),
                "kind": finding.kind,
                "rel_path": finding.rel_path,
                "symbol": finding.symbol,
                "reason": "legacy v1 acceptance without hash or expiry",
                "created_at": "2026-01-01T00:00:00+00:00",
            }
        ],
    }
    write_sealed_json(store.path, SUPPRESS_STORE_NAME, legacy_doc)

    active, suppressed, stale = suppress.filter_findings_detailed(
        findings,
        store,
        now=BASE_NOW,
    )
    assert len(active) == 1
    assert suppressed == 0
    assert len(stale) == 1
    assert stale[0].code == suppress.STALE_SUPPRESSION_CODE
    assert "legacy v1" in stale[0].reason


def test_missing_expiry_and_invalid_types_fail_closed(tmp_path: Path) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    findings = list(artifact_scan.scan_source_tree(tmp_path).findings)
    finding = findings[0]
    ast_hash = suppress.compute_ast_body_sha256(tmp_path, finding.rel_path, finding.symbol)
    store = suppress.SuppressionStore(tmp_path)

    doc_missing_expiry = {
        "version": 2,
        "generator": "tauhaulity.tools.suppress",
        "created_at": "2026-12-20T12:00:00+00:00",
        "entries": [
            {
                "fingerprint": suppress.fingerprint_finding(
                    finding.rel_path, finding.kind, finding.symbol, ast_hash
                ),
                "kind": finding.kind,
                "rel_path": finding.rel_path,
                "symbol": finding.symbol,
                "ast_body_sha256": ast_hash,
                "reason": "missing expiry field",
                "created_at": "2026-12-20T12:00:00+00:00",
                "expires_at": "",
                "no_expiry": False,
            }
        ],
    }
    write_sealed_json(store.path, SUPPRESS_STORE_NAME, doc_missing_expiry)
    active, suppressed, stale = suppress.filter_findings_detailed(findings, store, now=BASE_NOW)
    assert len(active) == 1
    assert suppressed == 0
    assert len(stale) == 1
    assert "missing expiry" in stale[0].reason

    # Invalid strict types (non-bool no_expiry, uppercase hash, naive expires_at) are rejected on load.
    doc_bad_types = {
        "version": 2,
        "entries": [
            {
                "kind": finding.kind,
                "rel_path": finding.rel_path,
                "symbol": finding.symbol,
                "ast_body_sha256": ast_hash,
                "reason": "non bool flag",
                "expires_at": "2027-01-01T00:00:00+00:00",
                "no_expiry": "false",
            },
            {
                "kind": finding.kind,
                "rel_path": finding.rel_path,
                "symbol": finding.symbol,
                "ast_body_sha256": ast_hash.upper(),
                "reason": "uppercase hash",
                "expires_at": "2027-01-01T00:00:00+00:00",
                "no_expiry": False,
            },
            {
                "kind": finding.kind,
                "rel_path": finding.rel_path,
                "symbol": finding.symbol,
                "ast_body_sha256": ast_hash,
                "reason": "naive expiry",
                "expires_at": "2027-01-01T00:00:00",
                "no_expiry": False,
            },
        ],
    }
    write_sealed_json(store.path, SUPPRESS_STORE_NAME, doc_bad_types)
    assert store.load() == []


def test_symlink_escape_and_path_traversal_fail_closed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    root = tmp_path / "project"
    outside.mkdir()
    root.mkdir()
    secret_src = _write(outside, "ext.py", SUBPROC_SOURCE)

    assert suppress.compute_ast_body_sha256(root, "../outside/ext.py", "run_tool") == ""
    assert suppress.compute_ast_body_sha256(root, str(secret_src), "run_tool") == ""

    link_path = root / "escape.py"
    try:
        os.symlink(secret_src, link_path)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable in this environment")

    assert suppress.compute_ast_body_sha256(root, "escape.py", "run_tool") == ""
    store = suppress.SuppressionStore(root)
    with pytest.raises(suppress.SuppressionError):
        store.add(
            [suppress.FindingKey("escape.py", "dangerous_api", 3, "run_tool")],
            "must reject symlink escape",
            now=BASE_NOW,
        )


def test_sealed_tamper_on_expiry_or_no_expiry_flags_state_tampered(tmp_path: Path) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    keys = suppress.list_suppression_candidates(tmp_path)
    store = suppress.SuppressionStore(tmp_path)
    assert store.add(keys, "sealed expiry test", ttl_days=10, now=BASE_NOW) == 1

    original = store.path.read_text(encoding="utf-8")

    tampered_expiry = json.loads(original)
    tampered_expiry["entries"][0]["expires_at"] = "2099-01-01T00:00:00+00:00"
    store.path.write_text(json.dumps(tampered_expiry, indent=2), encoding="utf-8")
    entries, status = store.load_with_status()
    assert entries == []
    assert status.status == STATE_TAMPERED_CODE

    tampered_flag = json.loads(original)
    tampered_flag["entries"][0]["no_expiry"] = True
    store.path.write_text(json.dumps(tampered_flag, indent=2), encoding="utf-8")
    entries, status = store.load_with_status()
    assert entries == []
    assert status.status == STATE_TAMPERED_CODE


class _FakeStream(io.StringIO):
    def __init__(self, content: str, *, tty: bool) -> None:
        super().__init__(content)
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_cli_suppress_no_expiry_confirmation_and_conflicts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)

    # Non-TTY without --confirm-no-expiry must refuse.
    monkeypatch.setattr("sys.stdin", _FakeStream("", tty=False))
    rc = main(["suppress", "add", str(tmp_path), "--all", "--reason", "perm", "--no-expiry"])
    assert rc == EXIT_USAGE
    assert "--confirm-no-expiry" in capsys.readouterr().err
    assert not suppress.suppression_path(tmp_path).exists()

    # Conflict between --no-expiry and --expires must refuse (even default 90d).
    rc = main(
        [
            "suppress",
            "add",
            str(tmp_path),
            "--all",
            "--reason",
            "conflict",
            "--no-expiry",
            "--expires",
            "30d",
            "--confirm-no-expiry",
        ]
    )
    assert rc == EXIT_USAGE
    assert "cannot combine" in capsys.readouterr().err

    # Invalid TTL refuses with exit usage code 3.
    rc = main(["suppress", "add", str(tmp_path), "--all", "--reason", "bad", "--expires", "400d"])
    assert rc == EXIT_USAGE
    assert "365" in capsys.readouterr().err

    # Interactive TTY refusing exact 'YES' must abort.
    monkeypatch.setattr("sys.stdin", _FakeStream("yes\n", tty=True))
    rc = main(["suppress", "add", str(tmp_path), "--all", "--reason", "perm", "--no-expiry"])
    assert rc == EXIT_USAGE
    assert "YES" in capsys.readouterr().err

    # Non-TTY with --confirm-no-expiry succeeds.
    monkeypatch.setattr("sys.stdin", _FakeStream("", tty=False))
    rc = main(
        [
            "suppress",
            "add",
            str(tmp_path),
            "--all",
            "--reason",
            "permanent lab wrapper",
            "--no-expiry",
            "--confirm-no-expiry",
        ]
    )
    assert rc == EXIT_OK
    out = capsys.readouterr().out
    assert "no-expiry" in out
    stored = suppress.SuppressionStore(tmp_path).load()
    assert len(stored) == 1
    assert stored[0].no_expiry is True
    assert stored[0].expires_at == ""


def test_cli_suppress_list_flags_stale_entries(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    rc = main(["suppress", "add", str(tmp_path), "--all", "--reason", "reviewed", "--expires", "30d"])
    assert rc == EXIT_OK
    capsys.readouterr()

    # Active listing shows expires timestamp.
    assert main(["suppress", "list", str(tmp_path)]) == EXIT_OK
    active_out = capsys.readouterr().out
    assert "[ACTIVE]" in active_out
    assert "expires " in active_out

    # Mutate enclosing function so AST hash becomes stale.
    _write(
        tmp_path,
        "tool.py",
        "import subprocess\ndef run_tool(arg):\n    return subprocess.run(['sh', '-c', arg], shell=True)\n",
    )
    assert main(["suppress", "list", str(tmp_path)]) == EXIT_OK
    stale_out = capsys.readouterr().out
    assert suppress.STALE_SUPPRESSION_CODE in stale_out
    assert "AST body hash mismatch" in stale_out


def test_add_rejects_explicit_default_ttl_with_no_expiry_and_allows_omitted(tmp_path: Path) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    keys = suppress.list_suppression_candidates(tmp_path)
    store = suppress.SuppressionStore(tmp_path)

    # Explicit ttl_days=90 (same numeric value as DEFAULT_TTL_DAYS) must conflict with no_expiry=True.
    with pytest.raises(suppress.SuppressionError, match="explicit ttl_days"):
        store.add(
            keys,
            "explicit default conflict",
            ttl_days=suppress.DEFAULT_TTL_DAYS,
            no_expiry=True,
            now=BASE_NOW,
        )
    assert not store.path.exists()

    # Omitting ttl_days with no_expiry=True succeeds cleanly.
    assert store.add(keys, "omitted ttl permanent grant", no_expiry=True, now=BASE_NOW) == 1
    stored = store.load()
    assert len(stored) == 1
    assert stored[0].no_expiry is True
    assert stored[0].expires_at == ""


def test_fingerprint_uses_nul_delimiter_to_prevent_pipe_collisions() -> None:
    # Distinct (rel_path, kind, symbol) tuples containing '|' must never collide.
    fp_left = suppress.fingerprint_finding("a|b", "c", "sym")
    fp_right = suppress.fingerprint_finding("a", "b|c", "sym")
    assert fp_left != fp_right

    fp_rel_kind_1 = suppress.fingerprint_finding("c", "a|b", "sym")
    fp_rel_kind_2 = suppress.fingerprint_finding("b|c", "a", "sym")
    assert fp_rel_kind_1 != fp_rel_kind_2

    fp_sym_1 = suppress.fingerprint_finding("a|b", "kind", "c")
    fp_sym_2 = suppress.fingerprint_finding("a", "kind", "b|c")
    assert fp_sym_1 != fp_sym_2


def test_parse_ttl_days_rejects_excessive_leading_zeros_cleanly() -> None:
    with pytest.raises(suppress.SuppressionError):
        suppress.parse_ttl_days("0" * 5000 + "1d")
    with pytest.raises(suppress.SuppressionError):
        suppress.parse_ttl_days("0" * 10 + "1d")
    with pytest.raises(suppress.SuppressionError):
        suppress.parse_ttl_days("12345678901")


def test_bare_symbol_collision_across_distinct_scopes_fails_closed(tmp_path: Path) -> None:
    dup_methods = (
        "import pickle\n"
        "class A:\n"
        "    def run(self, data):\n"
        "        return pickle.loads(data)\n"
        "class B:\n"
        "    def run(self, data):\n"
        "        return pickle.loads(data)\n"
    )
    _write(tmp_path, "dup.py", dup_methods)
    tree = ast.parse(dup_methods)
    assert suppress._find_ast_symbol_nodes(tree, "run") == ()
    assert suppress.compute_ast_body_sha256(tmp_path, "dup.py", "run") == ""

    # Qualified dotted names still pin each class method independently.
    hash_a = suppress.compute_ast_body_sha256(tmp_path, "dup.py", "A.run")
    hash_b = suppress.compute_ast_body_sha256(tmp_path, "dup.py", "B.run")
    assert len(hash_a) == 64
    assert len(hash_b) == 64

    # Distinct enclosing AST nodes sharing the same name must also fail closed for bare lookup.
    shadowed = (
        "def make():\n"
        "    class Inner:\n"
        "        def run(self):\n"
        "            return 1\n"
        "    return Inner\n"
        "class Inner:\n"
        "    def run(self):\n"
        "        return 2\n"
    )
    _write(tmp_path, "shadowed.py", shadowed)
    assert suppress._find_ast_symbol_nodes(ast.parse(shadowed), "run") == ()
    assert suppress.compute_ast_body_sha256(tmp_path, "shadowed.py", "run") == ""


def test_add_tightens_active_no_expiry_to_finite_ttl(tmp_path: Path) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    keys = suppress.list_suppression_candidates(tmp_path)
    store = suppress.SuppressionStore(tmp_path)

    assert store.add(keys, "initial permanent grant", no_expiry=True, now=BASE_NOW) == 1
    initial = store.load()[0]
    assert initial.no_expiry is True
    assert initial.expires_at == ""

    tighten_now = BASE_NOW + timedelta(days=5)
    assert (
        store.add(
            keys,
            "tightened to 30d window",
            ttl_days=30,
            no_expiry=False,
            now=tighten_now,
        )
        == 1
    )
    updated = store.load()[0]
    assert updated.no_expiry is False
    assert updated.reason == "tightened to 30d window"
    assert updated.expires_at == (tighten_now + timedelta(days=30)).isoformat(timespec="seconds")

    # Active finite TTL must not be silently loosened back to no_expiry.
    assert (
        store.add(
            keys,
            "attempt to loosen",
            no_expiry=True,
            now=tighten_now + timedelta(days=1),
        )
        == 0
    )
    still_finite = store.load()[0]
    assert still_finite.no_expiry is False
    assert still_finite.expires_at == updated.expires_at


@pytest.mark.parametrize(
    "bad_rel_path",
    [
        "../escape.py",
        "sub/../../escape.py",
        "sub\\..\\..\\escape.py",
        "/etc/passwd",
        "//server/share/file.py",
        "\\\\server\\share\\file.py",
        "C:/Windows/win.ini",
        "C:\\Windows\\win.ini",
        "C:relative.py",
        ".",
    ],
)
def test_entry_from_rejects_traversal_and_drive_prefixes(
    tmp_path: Path,
    bad_rel_path: str,
) -> None:
    raw = {
        "kind": "dangerous_api",
        "rel_path": bad_rel_path,
        "symbol": "run_tool",
        "reason": "must be rejected",
        "ast_body_sha256": "a" * 64,
        "expires_at": "2027-01-01T00:00:00+00:00",
        "no_expiry": False,
    }
    assert suppress._entry_from(raw, "2026-12-20T12:00:00+00:00") is None

    store = suppress.SuppressionStore(tmp_path)
    write_sealed_json(store.path, SUPPRESS_STORE_NAME, {"version": 2, "entries": [raw]})
    assert store.load() == []


def test_entry_from_allows_double_dot_filename_and_normalizes_backslash() -> None:
    raw = {
        "kind": "dangerous_api",
        "rel_path": "pkg\\foo..bar.py",
        "symbol": "run_tool",
        "reason": "valid relative path",
        "ast_body_sha256": "a" * 64,
        "expires_at": "2027-01-01T00:00:00+00:00",
        "no_expiry": False,
    }
    entry = suppress._entry_from(raw, "2026-12-20T12:00:00+00:00")
    assert entry is not None
    assert entry.rel_path == "pkg/foo..bar.py"


def test_filter_findings_threads_explicit_signing_key(tmp_path: Path) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)
    keys = suppress.list_suppression_candidates(tmp_path)
    findings = list(artifact_scan.scan_source_tree(tmp_path).findings)
    store = suppress.SuppressionStore(tmp_path)
    custom_key = b"\x42" * 32
    wrong_key = b"\x24" * 32
    live_now = datetime.now(timezone.utc)

    assert store.add(keys, "custom key grant", key=custom_key, ttl_days=30, now=live_now) == 1

    # Without the custom key, verification fails closed and nothing is suppressed.
    active_default, sup_default, stale_default = suppress.filter_findings_detailed(
        findings, store, now=live_now + timedelta(seconds=5)
    )
    assert len(active_default) == 1
    assert sup_default == 0
    assert stale_default == []

    # With a wrong key, verification also fails closed.
    active_wrong, sup_wrong = suppress.filter_findings(findings, store, key=wrong_key)
    assert len(active_wrong) == 1
    assert sup_wrong == 0

    # With the matching explicit key, both detailed and wrapper helpers suppress cleanly.
    active_ok, sup_ok, stale_ok = suppress.filter_findings_detailed(
        findings, store, now=live_now + timedelta(seconds=5), key=custom_key
    )
    assert active_ok == []
    assert sup_ok == 1
    assert stale_ok == []

    active_wrap, sup_wrap = suppress.filter_findings(findings, store, key=custom_key)
    assert active_wrap == []
    assert sup_wrap == 1


def test_cli_suppress_confirm_without_no_expiry_and_none_stdin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _write(tmp_path, "tool.py", SUBPROC_SOURCE)

    # --confirm-no-expiry without --no-expiry must fail with EXIT_USAGE on add and list.
    rc = main(
        [
            "suppress",
            "add",
            str(tmp_path),
            "--all",
            "--reason",
            "stray confirm flag",
            "--confirm-no-expiry",
        ]
    )
    assert rc == EXIT_USAGE
    assert "--confirm-no-expiry requires --no-expiry" in capsys.readouterr().err
    assert not suppress.suppression_path(tmp_path).exists()

    rc_list = main(["suppress", "list", str(tmp_path), "--confirm-no-expiry"])
    assert rc_list == EXIT_USAGE
    assert "--confirm-no-expiry requires --no-expiry" in capsys.readouterr().err

    # Headless Windows (--noconsole) sets sys.stdin = None; must fail with EXIT_USAGE, not AttributeError.
    monkeypatch.setattr("sys.stdin", None)
    rc_none = main(
        ["suppress", "add", str(tmp_path), "--all", "--reason", "perm", "--no-expiry"]
    )
    assert rc_none == EXIT_USAGE
    assert "--confirm-no-expiry" in capsys.readouterr().err
    assert not suppress.suppression_path(tmp_path).exists()
