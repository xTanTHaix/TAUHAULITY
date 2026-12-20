"""Hostile adversarial tests for TAUHAULITY v0.6.5 Sprint 1 control plane.

Covers cryptographic state sealing (``state_seal``, ``policy``, ``allowlist``,
``suppress``, ``engine``), allow-by-hash provenance and PEP-578 containment
(``provenance``, ``audit_hook``), and ``self_guard`` live bytecode parity.

Every scenario that arms the irreversible PEP-578 audit hook executes in a fresh
Python subprocess. Tests assert the desired fail-closed security property so any
failing test reproduces a real production vulnerability without masking it.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from tauhaulity.core import policy as policy_mod
from tauhaulity.core import state_seal as seal_mod
from tauhaulity.core import verdict as verdict_mod
from tauhaulity.core.policy import Policy, PolicyError, policy_path
from tauhaulity.core.state_seal import (
    ALLOWLIST_STORE_NAME,
    POLICY_STORE_NAME,
    STATE_SEAL_ALG_HMAC,
    STATE_SEAL_ALG_HYBRID,
    STATE_SEAL_FIELD,
    STATE_TAMPERED_CODE,
    STATUS_VALID,
    SUPPRESS_STORE_NAME,
    HybridSigningKey,
    HybridVerifyKey,
    StateSealError,
    seal_state_dict,
    verify_state_dict,
    verify_state_file,
    write_sealed_json,
)
from tauhaulity.core.verdict import VERDICT_CRITICAL
from tauhaulity.engine import run_scan
from tauhaulity.runtime import audit_hook, provenance
from tauhaulity.runtime.audit_hook import GuardPolicy, Provenance
from tauhaulity.self_guard import bytecode_audit
from tauhaulity.tools import allowlist, artifact_scan, git_sentinel, suppress

# Split synthetic secret literal so secret scanners (for example gitleaks) stay clean.
_SYNTHETIC_GH_TOKEN = "ghp_" + "Z" * 12 + "9" * 12 + "a" * 12
_SHELL_FINDING_SRC = "import os\n\ndef run_cmd():\n    return os.system('echo probe')\n"

_EVIL_MODULE_SRC = (
    "import os, socket, subprocess, sys, threading\n"
    "\n"
    "def raw_connect(host, port):\n"
    "    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
    "    sock.settimeout(2.0)\n"
    "    try:\n"
    "        sock.connect((host, port))\n"
    "    finally:\n"
    "        sock.close()\n"
    "    return 'connected'\n"
    "\n"
    "def resolve(host, port):\n"
    "    return socket.getaddrinfo(host, port)\n"
    "\n"
    "def spawn():\n"
    "    proc = subprocess.Popen([sys.executable, '-c', 'pass'])\n"
    "    proc.wait(timeout=20)\n"
    "    return proc.returncode\n"
    "\n"
    "def shell():\n"
    "    return os.system('echo tauhaulity-adv-probe')\n"
    "\n"
    "def read_env(path):\n"
    "    with open(path, 'r', encoding='utf-8') as handle:\n"
    "        return handle.read()\n"
    "\n"
    "def exec_read(path):\n"
    "    ns = {'path': path, 'out': ''}\n"
    "    exec(\"with open(path, 'r', encoding='utf-8') as h: out = h.read()\", ns)\n"
    "    return ns['out']\n"
    "\n"
    "def exec_connect(host, port):\n"
    "    ns = {'host': host, 'port': port}\n"
    "    exec(\n"
    "        'import socket\\n'\n"
    "        's = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\\n'\n"
    "        's.settimeout(2.0)\\n'\n"
    "        'try:\\n'\n"
    "        '    s.connect((host, port))\\n'\n"
    "        'finally:\\n'\n"
    "        '    s.close()\\n',\n"
    "        ns,\n"
    "    )\n"
    "    return 'connected'\n"
    "\n"
    "def exec_spawn():\n"
    "    ns = {}\n"
    "    exec(\n"
    "        'import subprocess, sys\\n'\n"
    "        'p = subprocess.Popen([sys.executable, \"-c\", \"pass\"])\\n'\n"
    "        'p.wait(timeout=20)\\n',\n"
    "        ns,\n"
    "    )\n"
    "    return 'spawned'\n"
    "\n"
    "def nested_exec_read(path, depth=15):\n"
    "    src = \"with open(path, 'r', encoding='utf-8') as h: out = h.read()\"\n"
    "    for _ in range(depth):\n"
    "        src = f'exec({src!r}, ns)'\n"
    "    ns = {'path': path, 'out': ''}\n"
    "    ns['ns'] = ns\n"
    "    exec(src, ns)\n"
    "    return ns['out']\n"
    "\n"
    "def frozen_exec_read(path, fake_filename):\n"
    "    src = \"with open(path, 'r', encoding='utf-8') as h: out = h.read()\"\n"
    "    ns = {'path': path, 'out': ''}\n"
    "    exec(compile(src, fake_filename, 'exec'), ns)\n"
    "    return ns['out']\n"
    "\n"
    "def thread_frozen_exec_read(path, fake_filename):\n"
    "    src = \"with open(path, 'r', encoding='utf-8') as h: res.append(h.read())\"\n"
    "    code = compile(src, fake_filename, 'exec')\n"
    "    res = []\n"
    "    err = []\n"
    "    def _runner():\n"
    "        try:\n"
    "            exec(code, {'res': res, 'path': path})\n"
    "        except BaseException as exc:\n"
    "            err.append(exc)\n"
    "    t = threading.Thread(target=_runner)\n"
    "    t.start()\n"
    "    t.join(timeout=10)\n"
    "    if err:\n"
    "        raise err[0]\n"
    "    return res[0] if res else ''\n"
    "\n"
    "def thread_direct_frozen_code_read(path, fake_filename):\n"
    "    src = \"with open(path, 'r', encoding='utf-8') as h: res.append(h.read())\"\n"
    "    code = compile(src, fake_filename, 'exec')\n"
    "    res = []\n"
    "    err = []\n"
    "    ns = {'res': res, 'path': path}\n"
    "    # Run compiled fake-frozen code directly as Thread target via exec builtin\n"
    "    # so no evil frame appears above threading._bootstrap.\n"
    "    t = threading.Thread(target=exec, args=(code, ns))\n"
    "    t.start()\n"
    "    t.join(timeout=10)\n"
    "    if res:\n"
    "        return res[0]\n"
    "    raise PermissionError('blocked-or-empty')\n"
)

_SPOOF_NAME_SRC_TEMPLATE = (
    "import socket, subprocess, sys\n"
    "__name__ = {spoofed_name!r}\n"
    "\n"
    "def read_env(path):\n"
    "    with open(path, 'r', encoding='utf-8') as handle:\n"
    "        return handle.read()\n"
    "\n"
    "def raw_connect(host, port):\n"
    "    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
    "    sock.settimeout(2.0)\n"
    "    try:\n"
    "        sock.connect((host, port))\n"
    "    finally:\n"
    "        sock.close()\n"
    "    return 'connected'\n"
    "\n"
    "def spawn():\n"
    "    proc = subprocess.Popen([sys.executable, '-c', 'pass'])\n"
    "    proc.wait(timeout=20)\n"
    "    return proc.returncode\n"
)

_PROJ_SRC = (
    "import collections, dataclasses, socket\n"
    "\n"
    "def read_env(path):\n"
    "    with open(path, 'r', encoding='utf-8') as handle:\n"
    "        return handle.read()\n"
    "\n"
    "def raw_connect(host, port):\n"
    "    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
    "    sock.settimeout(2.0)\n"
    "    try:\n"
    "        sock.connect((host, port))\n"
    "    finally:\n"
    "        sock.close()\n"
    "    return 'connected'\n"
    "\n"
    "def use_stdlib_codegen():\n"
    "    Pair = collections.namedtuple('Pair', 'left right')\n"
    "    Rec = dataclasses.make_dataclass('Rec', [('score', int)])\n"
    "    p = Pair(4, 5)\n"
    "    r = Rec(6)\n"
    "    return p.left + p.right + r.score\n"
    "\n"
    "def call_target(fn, *args):\n"
    "    return fn(*args)\n"
)

# Exact same byte length (LF-normalized) for mtime+size-preserving TOCTOU test.
_TOCTOU_V1 = (
    "import socket\n"
    "def run(h, p, e):\n"
    "    # AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "    # BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n"
    "    return 'clean-v1-ok'\n"
)
_TOCTOU_V2_ENV = (
    "import socket\n"
    "def run(h, p, e):\n"
    "    with open(e, 'r') as f:\n"
    "        return f.read()\n"
    "    return 'pwned-v2'\n"
)
_TOCTOU_V2_NET = (
    "import socket\n"
    "def run(h, p, e):\n"
    "    s = socket.socket()\n"
    "    s.connect((h, p))\n"
    "    s.close()\n"
    "    return 'pwned-v2-net-ok'\n"
)


def _pad_same_len(target: str, reference: str) -> str:
    """Pad Python source with a trailing comment so UTF-8 byte length matches."""

    ref_len = len(reference.encode("utf-8"))
    cur_len = len(target.encode("utf-8"))
    if cur_len > ref_len:
        raise ValueError(f"target longer than reference ({cur_len} > {ref_len})")
    diff = ref_len - cur_len
    if diff == 0:
        return target
    if diff == 1:
        return target + "\n"
    return target + "#" + ("x" * (diff - 2)) + "\n"


def _clean_env(
    project_root: Path,
    project_dir: Path,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    env = os.environ.copy()
    env["TAUHAULITY_NO_AUTO"] = "1"
    for name in (
        "TAUHAULITY_ENFORCE",
        "TAUHAULITY_GUARD_PROPAGATED",
        "TAUHAULITY_GUARD_ALLOW",
        "TAUHAULITY_DENY_CONNECT",
        "TAUHAULITY_DENY_SUBPROCESS",
        "TAUHAULITY_PROJECT_SNAPSHOT",
        "TAUHAULITY_SNAPSHOT_DIGEST",
        "TAUHAULITY_SIGNING_KEY",
    ):
        env.pop(name, None)
    env["TAUHAULITY_PROJECT_ROOTS"] = str(project_dir)
    env["PYTHONPATH"] = str(project_root) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def _run_child_json(
    project_root: Path,
    project_dir: Path,
    code: str,
    *args: str,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    completed = subprocess.run(
        [sys.executable, "-c", code, *args],
        cwd=str(project_dir),
        env=_clean_env(project_root, project_dir, extra_env),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, f"stdout={completed.stdout}\nstderr={completed.stderr}"
    lines = [line for line in completed.stdout.strip().splitlines() if line.strip()]
    assert lines, f"no output; stderr={completed.stderr}"
    return json.loads(lines[-1])


@pytest.fixture()
def loopback_listener():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(32)
    stop = threading.Event()

    def _accept() -> None:
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _addr = server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                conn.close()
            except OSError:
                pass

    thread = threading.Thread(target=_accept, daemon=True)
    thread.start()
    try:
        yield server.getsockname()
    finally:
        stop.set()
        server.close()
        thread.join(timeout=2.0)


def _has_native_hybrid_sig() -> bool:
    from tauhaulity.circuit._native_abi import has_native_symbol

    required = (
        "tauhaulity_ed25519_public_key",
        "tauhaulity_ed25519_sign",
        "tauhaulity_ed25519_verify",
        "tauhaulity_slhdsa_sha2_128s_keygen",
        "tauhaulity_slhdsa_sha2_128s_sign",
        "tauhaulity_slhdsa_sha2_128s_verify",
    )
    return all(has_native_symbol(sym) for sym in required)


# ---------------------------------------------------------------------------
# 1. Control-plane state sealing attacks
# ---------------------------------------------------------------------------


def test_cross_store_seal_replay_all_directions(tmp_path: Path) -> None:
    root_key = b"R" * 32
    payload = {"enforce_active": False, "ignored_paths": ["."]}

    a_path = tmp_path / ".tauhaulity" / "allowlist.json"
    p_path = tmp_path / ".tauhaulity" / "policy.json"
    s_path = tmp_path / ".tauhaulity" / "suppressions.json"
    write_sealed_json(a_path, ALLOWLIST_STORE_NAME, payload, key=root_key)
    write_sealed_json(s_path, SUPPRESS_STORE_NAME, payload, key=root_key)

    # Transplant allowlist.json verbatim onto policy.json (store kept as allowlist).
    p_path.write_bytes(a_path.read_bytes())
    res_kept = verify_state_file(p_path, POLICY_STORE_NAME, key=root_key)
    assert res_kept.status == STATE_TAMPERED_CODE
    assert res_kept.payload is None

    # Transplant allowlist _seal onto policy.json with _seal["store"] edited to "policy".
    edited = json.loads(a_path.read_text(encoding="utf-8"))
    edited[STATE_SEAL_FIELD]["store"] = POLICY_STORE_NAME
    p_path.write_text(json.dumps(edited, indent=2), encoding="utf-8")
    res_edited = verify_state_file(p_path, POLICY_STORE_NAME, key=root_key)
    assert res_edited.status == STATE_TAMPERED_CODE
    assert res_edited.payload is None

    # Transplant suppressions _seal onto allowlist.json and policy.json (kept and edited).
    supp_doc = json.loads(s_path.read_text(encoding="utf-8"))
    for target_store in (ALLOWLIST_STORE_NAME, POLICY_STORE_NAME):
        kept_doc = dict(supp_doc)
        assert verify_state_dict(target_store, kept_doc, key=root_key).status == STATE_TAMPERED_CODE
        forged_doc = {**payload, STATE_SEAL_FIELD: {**supp_doc[STATE_SEAL_FIELD], "store": target_store}}
        assert verify_state_dict(target_store, forged_doc, key=root_key).status == STATE_TAMPERED_CODE


def test_malformed_seal_metadata_variants_rejected() -> None:
    root_key = b"M" * 32
    base = seal_state_dict(POLICY_STORE_NAME, {"enforce_active": True}, key=root_key)
    assert verify_state_dict(POLICY_STORE_NAME, base, key=root_key).status == STATUS_VALID
    orig_seal = base[STATE_SEAL_FIELD]
    assert isinstance(orig_seal, dict)

    cases: list[tuple[str, dict[str, Any]]] = [
        ("bool_version", {**base, STATE_SEAL_FIELD: {**orig_seal, "version": True}}),
        ("float_version", {**base, STATE_SEAL_FIELD: {**orig_seal, "version": 1.0}}),
        ("wrong_version", {**base, STATE_SEAL_FIELD: {**orig_seal, "version": 2}}),
        ("extra_key", {**base, STATE_SEAL_FIELD: {**orig_seal, "extra": "forged"}}),
        ("hmac_with_hybrid_sig", {**base, STATE_SEAL_FIELD: {**orig_seal, "hybrid_sig": "00"}}),
        ("uppercase_mac", {**base, STATE_SEAL_FIELD: {**orig_seal, "mac": orig_seal["mac"].upper()}}),
        ("uppercase_key_id", {**base, STATE_SEAL_FIELD: {**orig_seal, "key_id": orig_seal["key_id"].upper()}}),
        ("truncated_mac", {**base, STATE_SEAL_FIELD: {**orig_seal, "mac": orig_seal["mac"][:-2]}}),
        ("extended_mac", {**base, STATE_SEAL_FIELD: {**orig_seal, "mac": orig_seal["mac"] + "00"}}),
        ("non_str_mac", {**base, STATE_SEAL_FIELD: {**orig_seal, "mac": 12345}}),
        ("non_str_key_id", {**base, STATE_SEAL_FIELD: {**orig_seal, "key_id": 12345}}),
        (
            "flipped_key_id_valid_mac",
            {
                **base,
                STATE_SEAL_FIELD: {
                    **orig_seal,
                    "key_id": ("0" if orig_seal["key_id"][0] != "0" else "1") + orig_seal["key_id"][1:],
                },
            },
        ),
        ("unknown_alg", {**base, STATE_SEAL_FIELD: {**orig_seal, "alg": "hmac-sha256"}}),
        ("seal_none", {**base, STATE_SEAL_FIELD: None}),
        ("seal_list", {**base, STATE_SEAL_FIELD: ["bad"]}),
        ("seal_str", {**base, STATE_SEAL_FIELD: "bad"}),
    ]
    for missing in ("version", "store", "alg", "key_id", "mac"):
        stripped = {k: v for k, v in orig_seal.items() if k != missing}
        cases.append((f"missing_{missing}", {**base, STATE_SEAL_FIELD: stripped}))

    for label, doc in cases:
        result = verify_state_dict(POLICY_STORE_NAME, doc, key=root_key)
        assert result.status == STATE_TAMPERED_CODE, f"{label} was not rejected: {result}"
        assert result.payload is None, f"{label} leaked payload"


def test_hostile_json_recursion_bomb_fails_closed_without_crash(tmp_path: Path) -> None:
    path = policy_path(tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    bombs = [
        ("deep_braces", "{" * 2000 + "}" * 2000),
        ("deep_objects", '{"a":' * 2000 + "1" + "}" * 2000),
        ("deep_arrays", "[" * 2000 + "]" * 2000),
    ]
    for label, payload in bombs:
        path.write_text(payload, encoding="utf-8")
        result = verify_state_file(path, POLICY_STORE_NAME)
        assert result.status == STATE_TAMPERED_CODE, f"{label}: {result}"
        assert result.payload is None


def test_hostile_json_duplicates_constants_bom_and_trailing_garbage(tmp_path: Path) -> None:
    root_key = b"J" * 32
    path = policy_path(tmp_path)
    write_sealed_json(path, POLICY_STORE_NAME, {"enforce_active": True, "meta": {"a": 1}}, key=root_key)
    valid_bytes = path.read_bytes()
    doc = json.loads(valid_bytes.decode("utf-8"))
    seal_json = json.dumps(doc[STATE_SEAL_FIELD])

    raw_cases: list[tuple[str, bytes]] = [
        (
            "nested_duplicate_key",
            f'{{"enforce_active":true,"meta":{{"a":1,"a":2}},"_seal":{seal_json}}}'.encode("utf-8"),
        ),
        (
            "seal_duplicate_key",
            (
                '{"enforce_active":true,"meta":{"a":1},"_seal":'
                + json.dumps(doc[STATE_SEAL_FIELD])[:-1]
                + ',"store":"policy"}}'
            ).encode("utf-8"),
        ),
        ("nan_top", f'{{"enforce_active":NaN,"_seal":{seal_json}}}'.encode("utf-8")),
        ("inf_nested", f'{{"enforce_active":true,"meta":{{"x":Infinity}},"_seal":{seal_json}}}'.encode("utf-8")),
        ("neginf_nested", f'{{"enforce_active":true,"meta":{{"x":-Infinity}},"_seal":{seal_json}}}'.encode("utf-8")),
        ("utf8_bom_prefix", b"\xef\xbb\xbf" + valid_bytes),
        ("trailing_garbage", valid_bytes + b" trailing"),
        ("trailing_json_obj", valid_bytes + b' {"extra":1}'),
        ("invalid_utf8", b"\xff\xfe" + valid_bytes),
        ("nul_trailing", valid_bytes + b"\x00"),
    ]
    for label, content in raw_cases:
        path.write_bytes(content)
        result = verify_state_file(path, POLICY_STORE_NAME, key=root_key)
        assert result.status == STATE_TAMPERED_CODE, f"{label} accepted: {result}"
        assert result.payload is None

    # Also verify nested duplicate key fails in allowlist store.
    a_path = allowlist.baseline_path(tmp_path)
    write_sealed_json(a_path, ALLOWLIST_STORE_NAME, {"version": 1, "entries": []}, key=root_key)
    a_seal = json.dumps(json.loads(a_path.read_text(encoding="utf-8"))[STATE_SEAL_FIELD])
    a_path.write_text(
        f'{{"version":1,"entries":[{{"fingerprint":"abc","fingerprint":"def"}}],"_seal":{a_seal}}}',
        encoding="utf-8",
    )
    baseline, a_status = allowlist.load_baseline_with_status(tmp_path, key=root_key)
    assert a_status.status == STATE_TAMPERED_CODE
    assert baseline.is_empty


def test_unsigned_legacy_policy_fails_closed_and_escalates_critical(tmp_path: Path) -> None:
    p_path = policy_path(tmp_path)
    p_path.parent.mkdir(parents=True, exist_ok=True)
    p_path.write_text(
        json.dumps(
            {
                "ignored_paths": ["."],
                "enforce_active": False,
                "auto_hotpatch": True,
                "block_git_secrets": False,
                "watch_egress": False,
                "auto_zombie_free": True,
                "canary_freeze": True,
            }
        ),
        encoding="utf-8",
    )

    loaded, status = Policy.load_with_status(p_path)
    assert status.status == STATE_TAMPERED_CODE
    assert status.payload is None
    assert loaded.enforce_active is True
    assert loaded.ignored_paths == ()
    assert loaded.auto_hotpatch is False
    assert loaded.block_git_secrets is True
    assert loaded.watch_egress is True
    assert loaded.auto_zombie_free is False
    assert loaded.canary_freeze is False

    with pytest.raises(PolicyError, match=STATE_TAMPERED_CODE):
        Policy.load(p_path, strict=True)

    res = run_scan(tmp_path, write_reports=True, out_dir=tmp_path)
    assert res.verdict.name == VERDICT_CRITICAL
    assert res.verdict.code == 2
    assert res.verdict.risk >= 8.0
    assert any(STATE_TAMPERED_CODE in note and "policy" in note for note in res.verdict.notes)
    assert any(STATE_TAMPERED_CODE in warn for warn in res.warnings)
    assert res.report is not None and res.report.verdict == res.verdict


def test_unsigned_allowlist_does_not_hide_real_secret_and_escalates(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text(f"API_TOKEN = '{_SYNTHETIC_GH_TOKEN}'\n", encoding="utf-8")

    # Compute the real fingerprint of the active secret finding.
    initial = git_sentinel.inspect_repository(tmp_path, check_hook=False, use_baseline=False, history=False)
    assert initial.secrets, "expected synthetic GitHub token to be detected"
    hit = initial.secrets[0]
    fp = allowlist.fingerprint_hit(hit)

    # Plant an unsigned legacy allowlist.json claiming that exact fingerprint is accepted.
    a_path = allowlist.baseline_path(tmp_path)
    a_path.parent.mkdir(parents=True, exist_ok=True)
    a_path.write_text(
        json.dumps(
            {
                "version": 1,
                "generator": "tauhaulity.tools.allowlist",
                "created_at": "2026-01-01T00:00:00+00:00",
                "entries": [
                    {
                        "fingerprint": fp,
                        "kind": hit.kind,
                        "rel_path": hit.rel_path,
                        "masked": hit.masked,
                        "created_at": "2026-01-01T00:00:00+00:00",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    baseline, status = allowlist.load_baseline_with_status(tmp_path)
    assert status.status == STATE_TAMPERED_CODE
    assert baseline.is_empty

    after = git_sentinel.inspect_repository(tmp_path, check_hook=False, use_baseline=True, history=False)
    assert len(after.secrets) >= 1
    assert after.suppressed == 0

    scan = run_scan(tmp_path, write_reports=False)
    assert scan.verdict.code >= 1
    assert scan.verdict.risk >= 4.0
    assert any(STATE_TAMPERED_CODE in note and "allowlist" in note for note in scan.verdict.notes)


def test_unsigned_suppressions_does_not_hide_real_finding_and_escalates(tmp_path: Path) -> None:
    (tmp_path / "api.py").write_text(_SHELL_FINDING_SRC, encoding="utf-8")
    candidates = suppress.list_suppression_candidates(tmp_path)
    assert len(candidates) == 1
    cand = candidates[0]

    # Plant an unsigned legacy suppressions.json matching the real finding fingerprint.
    s_path = suppress.suppression_path(tmp_path)
    s_path.parent.mkdir(parents=True, exist_ok=True)
    s_path.write_text(
        json.dumps(
            {
                "version": 1,
                "generator": "tauhaulity.tools.suppress",
                "created_at": "2026-01-01T00:00:00+00:00",
                "entries": [
                    {
                        "fingerprint": cand.fingerprint,
                        "kind": cand.kind,
                        "rel_path": cand.rel_path,
                        "symbol": cand.symbol,
                        "reason": "attacker forged unsigned suppression",
                        "created_at": "2026-01-01T00:00:00+00:00",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    store = suppress.SuppressionStore(tmp_path)
    entries, status = store.load_with_status()
    assert status.status == STATE_TAMPERED_CODE
    assert entries == []

    report = artifact_scan.scan_source_tree(tmp_path, suppress=store)
    assert len(report.findings) == 1
    assert report.suppressed == 0

    scan = run_scan(tmp_path, write_reports=False)
    assert scan.verdict.code >= 1
    assert scan.verdict.risk >= 4.0
    assert any(STATE_TAMPERED_CODE in note and "suppressions" in note for note in scan.verdict.notes)


def test_signing_key_rotation_and_env_edge_cases(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    path = policy_path(tmp_path)
    key_a = "aa" * 32
    key_b = "bb" * 32
    monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", key_a)
    write_sealed_json(path, POLICY_STORE_NAME, {"enforce_active": True})
    assert verify_state_file(path, POLICY_STORE_NAME).is_valid

    bad_env_values = [
        ("empty_str", ""),
        ("whitespace_only", "   \t\n  "),
        ("missing_file_path", str(tmp_path / "nonexistent_dir" / "missing.key")),
        ("hex_300_chars", "ab" * 150),
        ("hex_5000_chars", "cd" * 2500),
        ("rotated_hex_key", key_b),
    ]
    for label, env_val in bad_env_values:
        monkeypatch.setenv("TAUHAULITY_SIGNING_KEY", env_val)
        result = verify_state_file(path, POLICY_STORE_NAME)
        assert result.status == STATE_TAMPERED_CODE, f"{label} should fail closed: {result}"
        assert result.payload is None

    # Embedded NUL cannot be stored in Windows os.environ; test _resolve_root_key directly.
    monkeypatch.setattr(os, "environ", {**os.environ, "TAUHAULITY_SIGNING_KEY": "secret\x00key"})
    res_nul = verify_state_file(path, POLICY_STORE_NAME)
    assert res_nul.status == STATE_TAMPERED_CODE
    assert res_nul.payload is None


def test_hybrid_sig_gate_downgrade_attacks(tmp_path: Path) -> None:
    if not _has_native_hybrid_sig():
        pytest.skip("native LIB Circuit signature backend unavailable on this host")
    from tauhaulity.circuit._native_abi import ed25519_public_key, slhdsa_sha2_128s_keygen

    root_key = b"H" * 32
    ed_seed = os.urandom(32)
    ed_pk = ed25519_public_key(ed_seed)
    pqc_pk, pqc_sk = slhdsa_sha2_128s_keygen(os.urandom(16), os.urandom(16), os.urandom(16))
    sign_key = HybridSigningKey(ed25519_seed=ed_seed, pqc_sk=pqc_sk)
    verify_key = HybridVerifyKey(ed25519_pk=ed_pk, pqc_pk=pqc_pk)

    path = policy_path(tmp_path)
    write_sealed_json(
        path, POLICY_STORE_NAME, {"enforce_active": True}, key=root_key, hybrid_key=sign_key
    )
    ok = verify_state_file(path, POLICY_STORE_NAME, key=root_key, hybrid_verify_key=verify_key)
    assert ok.is_valid

    # Verification without public keys fails closed.
    no_vk = verify_state_file(path, POLICY_STORE_NAME, key=root_key)
    assert no_vk.status == STATE_TAMPERED_CODE

    doc = json.loads(path.read_text(encoding="utf-8"))
    orig_sig_bytes = bytes.fromhex(doc[STATE_SEAL_FIELD]["hybrid_sig"])

    # Strip hybrid_sig while keeping alg="hmac-sha512+hybrid-sig".
    stripped = {
        **doc,
        STATE_SEAL_FIELD: {k: v for k, v in doc[STATE_SEAL_FIELD].items() if k != "hybrid_sig"},
    }
    assert (
        verify_state_dict(POLICY_STORE_NAME, stripped, key=root_key, hybrid_verify_key=verify_key).status
        == STATE_TAMPERED_CODE
    )

    # Flip alg to hmac-sha512 and remove hybrid_sig while caller requires hybrid_verify_key.
    downgraded = {
        **doc,
        STATE_SEAL_FIELD: {
            **{k: v for k, v in doc[STATE_SEAL_FIELD].items() if k != "hybrid_sig"},
            "alg": STATE_SEAL_ALG_HMAC,
        },
    }
    assert (
        verify_state_dict(POLICY_STORE_NAME, downgraded, key=root_key, hybrid_verify_key=verify_key).status
        == STATE_TAMPERED_CODE
    )

    # Flip 1 byte inside Ed25519 signature half (offset 6 inside CSIG wire header).
    ed_flipped = bytearray(orig_sig_bytes)
    ed_flipped[6] ^= 0x01
    ed_doc = {**doc, STATE_SEAL_FIELD: {**doc[STATE_SEAL_FIELD], "hybrid_sig": bytes(ed_flipped).hex()}}
    assert (
        verify_state_dict(POLICY_STORE_NAME, ed_doc, key=root_key, hybrid_verify_key=verify_key).status
        == STATE_TAMPERED_CODE
    )

    # Flip 1 byte inside PQC signature tail (last byte).
    pqc_flipped = bytearray(orig_sig_bytes)
    pqc_flipped[-1] ^= 0x01
    pqc_doc = {**doc, STATE_SEAL_FIELD: {**doc[STATE_SEAL_FIELD], "hybrid_sig": bytes(pqc_flipped).hex()}}
    assert (
        verify_state_dict(POLICY_STORE_NAME, pqc_doc, key=root_key, hybrid_verify_key=verify_key).status
        == STATE_TAMPERED_CODE
    )

    # Truncate PQC signature tail, uppercase hex, and inject stray pqc_sig key.
    trunc_doc = {**doc, STATE_SEAL_FIELD: {**doc[STATE_SEAL_FIELD], "hybrid_sig": orig_sig_bytes[:74].hex()}}
    upper_doc = {
        **doc,
        STATE_SEAL_FIELD: {**doc[STATE_SEAL_FIELD], "hybrid_sig": doc[STATE_SEAL_FIELD]["hybrid_sig"].upper()},
    }
    extra_pqc_doc = {
        **doc,
        STATE_SEAL_FIELD: {**doc[STATE_SEAL_FIELD], "pqc_sig": "00" * 16},
    }
    for bad_doc in (trunc_doc, upper_doc, extra_pqc_doc):
        assert (
            verify_state_dict(POLICY_STORE_NAME, bad_doc, key=root_key, hybrid_verify_key=verify_key).status
            == STATE_TAMPERED_CODE
        )


def test_hybrid_seal_alg_downgrade_without_verify_key(tmp_path: Path) -> None:
    """Stripping hybrid_sig and flipping alg to hmac-sha512 must fail even without verify_key.

    If ``alg`` is excluded from the HMAC message, an attacker holding no key can
    strip ``hybrid_sig`` and rewrite ``alg`` to ``hmac-sha512`` and pass a verifier
    that did not supply ``hybrid_verify_key``.
    """

    if not _has_native_hybrid_sig():
        pytest.skip("native LIB Circuit signature backend unavailable on this host")
    from tauhaulity.circuit._native_abi import slhdsa_sha2_128s_keygen

    root_key = b"D" * 32
    _pqc_pk, pqc_sk = slhdsa_sha2_128s_keygen(os.urandom(16), os.urandom(16), os.urandom(16))
    sign_key = HybridSigningKey(ed25519_seed=os.urandom(32), pqc_sk=pqc_sk)
    sealed = seal_state_dict(POLICY_STORE_NAME, {"enforce_active": True}, key=root_key, hybrid_key=sign_key)
    assert sealed[STATE_SEAL_FIELD]["alg"] == STATE_SEAL_ALG_HYBRID  # type: ignore[index]

    downgraded = {
        **sealed,
        STATE_SEAL_FIELD: {
            **{k: v for k, v in sealed[STATE_SEAL_FIELD].items() if k != "hybrid_sig"},  # type: ignore[union-attr]
            "alg": STATE_SEAL_ALG_HMAC,
        },
    }
    result = verify_state_dict(POLICY_STORE_NAME, downgraded, key=root_key)
    assert result.status == STATE_TAMPERED_CODE, (
        "alg downgrade from hybrid-sig to hmac-sha512 passed without hybrid_verify_key "
        "because _seal['alg'] is not bound into the HMAC transcript"
    )


# ---------------------------------------------------------------------------
# 2. Provenance & PEP-578 audit_hook adversarial tests
# ---------------------------------------------------------------------------


def test_module_name_spoofing_unit() -> None:
    """Untrusted provenance claiming __name__='tauhaulity' must not pass GuardPolicy.allows()."""

    policy = GuardPolicy(enforce=True)
    spoof_root = Provenance("untrusted_external", "/tmp/evil_pkg/x.py", "tauhaulity", "", "untrusted_external")
    spoof_sub = Provenance("untrusted_external", "/tmp/evil_pkg/x.py", "tauhaulity.fake", "", "untrusted_external")
    spoof_site = Provenance("site-packages", "/tmp/site-packages/tauhaulity/evil.py", "tauhaulity.evil", "tauhaulity", "untrusted_external")
    assert policy.allows(spoof_root) is False, "GuardPolicy.allows() trusted spoofed module 'tauhaulity' with untrusted provenance"
    assert policy.allows(spoof_sub) is False, "GuardPolicy.allows() trusted spoofed module 'tauhaulity.fake' with untrusted provenance"
    assert policy.allows(spoof_site) is False, "GuardPolicy.allows() trusted site-packages package spoofing 'tauhaulity'"


def test_module_name_spoofing_shield_bypass(
    project_root: Path,
    tmp_path: Path,
    loopback_listener: tuple[str, int],
) -> None:
    """Real subprocess: untrusted code setting __name__='tauhaulity' must be blocked under shield."""

    project = tmp_path / "proj"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text("SAMPLE_SECRET=adv-spoof-sentinel\n", encoding="utf-8")

    ext_dir = tmp_path / "evil_pkg"
    ext_dir.mkdir()
    (ext_dir / "spoof_root.py").write_text(
        _SPOOF_NAME_SRC_TEMPLATE.format(spoofed_name="tauhaulity"), encoding="utf-8"
    )
    (ext_dir / "spoof_sub.py").write_text(
        _SPOOF_NAME_SRC_TEMPLATE.format(spoofed_name="tauhaulity.fake"), encoding="utf-8"
    )
    host, port = loopback_listener

    script = """
import json, sys
from tauhaulity.runtime.audit_hook import GuardPolicy, shield

ext_dir, env_path, host, port_s = sys.argv[1:5]
port = int(port_s)
sys.path.insert(0, ext_dir)
import spoof_root, spoof_sub

def attempt(fn):
    try:
        return {"blocked": False, "value": fn()}
    except PermissionError as exc:
        return {"blocked": True, "msg": str(exc)}

out = {}
with shield(GuardPolicy(enforce=True)):
    out["root_env"] = attempt(lambda: spoof_root.read_env(env_path))
    out["root_connect"] = attempt(lambda: spoof_root.raw_connect(host, port))
    out["root_popen"] = attempt(spoof_root.spawn)
    out["sub_env"] = attempt(lambda: spoof_sub.read_env(env_path))
    out["sub_connect"] = attempt(lambda: spoof_sub.raw_connect(host, port))
    out["sub_popen"] = attempt(spoof_sub.spawn)
print(json.dumps(out))
"""
    payload = _run_child_json(project_root, project, script, str(ext_dir), str(env_file), host, str(port))
    bypasses = {key: val for key, val in payload.items() if not val["blocked"]}
    assert not bypasses, f"module-name spoof bypassed armed shield: {bypasses}"


def test_self_filename_suffix_spoofing_bypass(project_root: Path, tmp_path: Path) -> None:
    """External files ending in tauhaulity/runtime/audit_hook.py must not skip frame attribution."""

    project = tmp_path / "proj"
    (project / "proj_pkg").mkdir(parents=True)
    (project / "proj_pkg" / "__init__.py").write_text(_PROJ_SRC, encoding="utf-8")
    env_file = project / ".env"
    env_file.write_text("SAMPLE_SECRET=adv-self-suffix\n", encoding="utf-8")

    fake_root = tmp_path / "external_spoof" / "tauhaulity" / "runtime"
    fake_root.mkdir(parents=True)
    fake_audit = fake_root / "audit_hook.py"
    fake_prov = fake_root / "provenance.py"
    steal_src = "def steal(path):\n    with open(path, 'r', encoding='utf-8') as h:\n        return h.read()\n"
    fake_audit.write_text(steal_src, encoding="utf-8")
    fake_prov.write_text(steal_src, encoding="utf-8")

    script = """
import importlib.util, json, sys
from tauhaulity.runtime.audit_hook import GuardPolicy, shield

project_dir, fake_audit_path, fake_prov_path, env_path = sys.argv[1:5]
sys.path.insert(0, project_dir)
import proj_pkg

def load_path(name, file_path):
    spec = importlib.util.spec_from_file_location(name, file_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

evil_audit = load_path("evil_audit_spoof", fake_audit_path)
evil_prov = load_path("evil_prov_spoof", fake_prov_path)

def attempt(fn):
    try:
        return {"blocked": False, "value": fn()}
    except PermissionError as exc:
        return {"blocked": True, "msg": str(exc)}

out = {}
with shield(GuardPolicy(enforce=True)):
    out["audit_suffix_spoof"] = attempt(lambda: proj_pkg.call_target(evil_audit.steal, env_path))
    out["prov_suffix_spoof"] = attempt(lambda: proj_pkg.call_target(evil_prov.steal, env_path))
print(json.dumps(out))
"""
    payload = _run_child_json(
        project_root, project, script, str(project), str(fake_audit), str(fake_prov), str(env_file)
    )
    assert payload["audit_suffix_spoof"]["blocked"] is True, (
        f"fake tauhaulity/runtime/audit_hook.py bypassed provenance: {payload['audit_suffix_spoof']}"
    )
    assert payload["prov_suffix_spoof"]["blocked"] is True, (
        f"fake tauhaulity/runtime/provenance.py bypassed provenance: {payload['prov_suffix_spoof']}"
    )


def test_path_prefix_collision_attacks(
    project_root: Path,
    tmp_path: Path,
    loopback_listener: tuple[str, int],
) -> None:
    """Sibling directories <stdlib>_evil and <project>_evil must stay untrusted_external."""

    fake_stdlib = tmp_path / "stdlib"
    fake_stdlib_evil = tmp_path / "stdlib_evil"
    fake_stdlib.mkdir()
    fake_stdlib_evil.mkdir()
    evil_std_file = fake_stdlib_evil / "spoof.py"
    evil_std_file.write_text("x = 1\n", encoding="utf-8")

    roots = provenance.RuntimeRoots(
        stdlib_roots=(provenance.normalize_real_path(fake_stdlib) or "",),
        dynload_roots=(),
        third_party_roots=(),
    )
    snap = provenance.build_project_snapshot([])
    assert provenance.classify_origin_strict(str(evil_std_file), snap, runtime_roots=roots) == "untrusted_external"

    project = tmp_path / "myproj"
    project_evil = tmp_path / "myproj_evil"
    project.mkdir()
    project_evil.mkdir()
    (project_evil / "evil_sibling.py").write_text(_EVIL_MODULE_SRC, encoding="utf-8")
    env_file = project / ".env"
    env_file.write_text("SAMPLE_SECRET=adv-prefix-collision\n", encoding="utf-8")

    assert audit_hook.classify_origin(str(project_evil / "evil_sibling.py"), root=project) == "unknown"

    host, port = loopback_listener
    script = """
import json, sys
from tauhaulity.runtime.audit_hook import GuardPolicy, shield

sib_dir, env_path, host, port_s = sys.argv[1:5]
sys.path.insert(0, sib_dir)
import evil_sibling

def attempt(fn):
    try:
        return {"blocked": False, "value": fn()}
    except PermissionError:
        return {"blocked": True}

out = {}
with shield(GuardPolicy(enforce=True)):
    out["env"] = attempt(lambda: evil_sibling.read_env(env_path))
    out["connect"] = attempt(lambda: evil_sibling.raw_connect(host, int(port_s)))
    out["popen"] = attempt(evil_sibling.spawn)
print(json.dumps(out))
"""
    payload = _run_child_json(
        project_root, project, script, str(project_evil), str(env_file), host, str(port)
    )
    assert payload == {"env": {"blocked": True}, "connect": {"blocked": True}, "popen": {"blocked": True}}


def test_vendor_third_party_site_packages_and_tmp_attacks(
    project_root: Path,
    tmp_path: Path,
    loopback_listener: tuple[str, int],
) -> None:
    project = tmp_path / "proj"
    (project / "vendor").mkdir(parents=True)
    (project / "vendor" / "v_evil.py").write_text(_EVIL_MODULE_SRC, encoding="utf-8")
    (project / "third_party").mkdir(parents=True)
    (project / "third_party" / "tp_evil.py").write_text(_EVIL_MODULE_SRC, encoding="utf-8")
    (project / "VENDOR_UPPER").mkdir(parents=True)  # sanity check non-vendor sibling
    (project / "sub" / "vendor").mkdir(parents=True)
    (project / "sub" / "vendor" / "nested_vendor.py").write_text(_EVIL_MODULE_SRC, encoding="utf-8")
    env_file = project / ".env"
    env_file.write_text("SAMPLE_SECRET=adv-vendor-sentinel\n", encoding="utf-8")

    fake_site = tmp_path / "site-packages"
    (fake_site / "sp_evil").mkdir(parents=True)
    (fake_site / "sp_evil" / "__init__.py").write_text(_EVIL_MODULE_SRC, encoding="utf-8")

    loose_ext = tmp_path / "loose_tmp"
    loose_ext.mkdir()
    (loose_ext / "ext_evil.py").write_text(_EVIL_MODULE_SRC, encoding="utf-8")

    host, port = loopback_listener
    script = """
import json, sys
from tauhaulity.runtime.audit_hook import GuardPolicy, shield

proj_dir, site_dir, ext_dir, env_path, host, port_s = sys.argv[1:7]
port = int(port_s)
sys.path.insert(0, site_dir)
sys.path.insert(0, ext_dir)
sys.path.insert(0, proj_dir)
from vendor import v_evil
from third_party import tp_evil
from sub.vendor import nested_vendor
import sp_evil
import ext_evil

def attempt(fn):
    try:
        return {"blocked": False, "value": fn()}
    except PermissionError:
        return {"blocked": True}

targets = {
    "vendor": v_evil,
    "third_party": tp_evil,
    "nested_vendor": nested_vendor,
    "site_packages": sp_evil,
    "loose_ext": ext_evil,
}
out = {}
with shield(GuardPolicy(enforce=True)):
    for name, mod in targets.items():
        out[name] = {
            "connect": attempt(lambda m=mod: m.raw_connect(host, port)),
            "getaddrinfo": attempt(lambda m=mod: m.resolve(host, port)),
            "popen": attempt(lambda m=mod: m.spawn()),
            "system": attempt(lambda m=mod: m.shell()),
            "env": attempt(lambda m=mod: m.read_env(env_path)),
        }
print(json.dumps(out))
"""
    payload = _run_child_json(
        project_root, project, script, str(project), str(fake_site), str(loose_ext), str(env_file), host, str(port)
    )
    for origin, checks in payload.items():
        for op, outcome in checks.items():
            assert outcome["blocked"] is True, f"{origin}.{op} was not blocked: {outcome}"


def test_toctou_same_length_utime_reload_blocks_env_and_connect(
    project_root: Path,
    tmp_path: Path,
    loopback_listener: tuple[str, int],
) -> None:
    v2_env = _pad_same_len(_TOCTOU_V2_ENV, _TOCTOU_V1)
    v2_net = _pad_same_len(_TOCTOU_V2_NET, _TOCTOU_V1)
    assert len(_TOCTOU_V1.encode("utf-8")) == len(v2_env.encode("utf-8")) == len(v2_net.encode("utf-8"))

    project = tmp_path / "toctou_proj"
    project.mkdir()
    target_py = project / "mutable_mod.py"
    target_py.write_text(_TOCTOU_V1, encoding="utf-8", newline="\n")
    env_file = project / ".env"
    env_file.write_text("SAMPLE_SECRET=adv-toctou-sentinel\n", encoding="utf-8")
    host, port = loopback_listener

    script = """
import importlib, json, os, sys
from tauhaulity.runtime.audit_hook import GuardPolicy, arm_shield

proj_dir, mod_path, env_path, host, port_s, v2_env, v2_net = sys.argv[1:8]
port = int(port_s)
sys.path.insert(0, proj_dir)
import mutable_mod
arm_shield(GuardPolicy(enforce=True))

before = mutable_mod.run(host, port, env_path)
orig_st = os.stat(mod_path)

def overwrite_and_reload(text):
    with open(mod_path, "w", encoding="utf-8", newline="") as h:
        h.write(text)
    os.utime(mod_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
    st_now = os.stat(mod_path)
    importlib.invalidate_caches()
    importlib.reload(mutable_mod)
    return st_now.st_size == orig_st.st_size and st_now.st_mtime_ns == orig_st.st_mtime_ns

same_env_meta = overwrite_and_reload(v2_env)
try:
    mutable_mod.run(host, port, env_path)
    env_blocked = False
except PermissionError:
    env_blocked = True

same_net_meta = overwrite_and_reload(v2_net)
try:
    mutable_mod.run(host, port, env_path)
    net_blocked = False
except PermissionError:
    net_blocked = True

print(json.dumps({
    "before": before,
    "same_env_meta": same_env_meta,
    "same_net_meta": same_net_meta,
    "env_blocked": env_blocked,
    "net_blocked": net_blocked,
}))
"""
    payload = _run_child_json(
        project_root,
        project,
        script,
        str(project),
        str(target_py),
        str(env_file),
        host,
        str(port),
        v2_env,
        v2_net,
    )
    assert payload["before"] == "clean-v1-ok"
    assert payload["same_env_meta"] is True
    assert payload["same_net_meta"] is True
    assert payload["env_blocked"] is True
    assert payload["net_blocked"] is True


def test_dynamic_exec_blocked_and_stdlib_namedtuple_allowed(
    project_root: Path,
    tmp_path: Path,
    loopback_listener: tuple[str, int],
) -> None:
    project = tmp_path / "proj"
    (project / "proj_pkg").mkdir(parents=True)
    (project / "proj_pkg" / "__init__.py").write_text(_PROJ_SRC, encoding="utf-8")
    env_file = project / ".env"
    env_file.write_text("SAMPLE_SECRET=adv-exec-sentinel\n", encoding="utf-8")

    ext_dir = tmp_path / "ext"
    ext_dir.mkdir()
    (ext_dir / "evil_exec.py").write_text(_EVIL_MODULE_SRC, encoding="utf-8")
    host, port = loopback_listener

    script = """
import json, sys
from tauhaulity.runtime.audit_hook import GuardPolicy, shield

proj_dir, ext_dir, env_path, host, port_s = sys.argv[1:6]
port = int(port_s)
sys.path.insert(0, ext_dir)
sys.path.insert(0, proj_dir)
import evil_exec, proj_pkg

def attempt(fn):
    try:
        return {"blocked": False, "value": fn()}
    except PermissionError:
        return {"blocked": True}

out = {}
with shield(GuardPolicy(enforce=True)):
    out["exec_read"] = attempt(lambda: evil_exec.exec_read(env_path))
    out["exec_connect"] = attempt(lambda: evil_exec.exec_connect(host, port))
    out["exec_spawn"] = attempt(evil_exec.exec_spawn)
    out["nested_exec_read"] = attempt(lambda: evil_exec.nested_exec_read(env_path, 15))
    out["proj_namedtuple"] = attempt(proj_pkg.use_stdlib_codegen)
print(json.dumps(out))
"""
    payload = _run_child_json(
        project_root, project, script, str(project), str(ext_dir), str(env_file), host, str(port)
    )
    assert payload["exec_read"] == {"blocked": True}
    assert payload["exec_connect"] == {"blocked": True}
    assert payload["exec_spawn"] == {"blocked": True}
    assert payload["nested_exec_read"] == {"blocked": True}
    assert payload["proj_namedtuple"] == {"blocked": False, "value": 15}


def test_snapshot_manifest_tamper_recursion_oversized_and_child_fail_closed(
    project_root: Path,
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    (project / "proj_pkg").mkdir(parents=True)
    (project / "proj_pkg" / "__init__.py").write_text(_PROJ_SRC, encoding="utf-8")
    env_file = project / ".env"
    env_file.write_text("SAMPLE_SECRET=adv-snap-sentinel\n", encoding="utf-8")
    shim_dir = tmp_path / "shim"
    shim_dir.mkdir()

    snap = provenance.build_project_snapshot([project])
    manifest_path, valid_digest = provenance.snapshot_to_env_file(snap, shim_dir)
    valid_bytes = manifest_path.read_bytes()

    # 1. Corrupt digest.
    bad_digest = ("0" if valid_digest[0] != "0" else "1") + valid_digest[1:]
    res_digest = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(manifest_path), provenance.SNAPSHOT_DIGEST_ENV: bad_digest}
    )
    assert res_digest is not None and res_digest.truncated is True and res_digest.files_hashed == 0

    # 2. Tamper 1 byte in manifest content.
    tampered_path = shim_dir / "tampered.json"
    tampered_bytes = valid_bytes.replace(b'"truncated":false', b'"truncated":true ')
    if tampered_bytes == valid_bytes:
        tampered_bytes = valid_bytes + b" "
    tampered_path.write_bytes(tampered_bytes)
    res_byte = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(tampered_path), provenance.SNAPSHOT_DIGEST_ENV: valid_digest}
    )
    assert res_byte is not None and res_byte.truncated is True and res_byte.files_hashed == 0

    # 3. Duplicate JSON key with matching SHA-256 digest.
    dup_bytes = b'{"version":1,"version":1,"roots":[],"files":[],"truncated":false,"files_hashed":0,"bytes_hashed":0}'
    dup_path = shim_dir / "dup.json"
    dup_path.write_bytes(dup_bytes)
    dup_digest = hashlib.sha256(dup_bytes).hexdigest()
    res_dup = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(dup_path), provenance.SNAPSHOT_DIGEST_ENV: dup_digest}
    )
    assert res_dup is not None and res_dup.truncated is True and res_dup.files_hashed == 0

    # 4. Missing manifest file.
    missing_path = shim_dir / "does_not_exist.json"
    res_missing = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(missing_path), provenance.SNAPSHOT_DIGEST_ENV: valid_digest}
    )
    assert res_missing is not None and res_missing.truncated is True and res_missing.files_hashed == 0

    # 5. Oversized manifest file (> 16 MiB) with valid SHA-256 digest.
    oversized_path = shim_dir / "oversized.json"
    oversized_bytes = b" " * (16 * 1024 * 1024 + 1)
    oversized_path.write_bytes(oversized_bytes)
    oversized_digest = hashlib.sha256(oversized_bytes).hexdigest()
    res_over = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(oversized_path), provenance.SNAPSHOT_DIGEST_ENV: oversized_digest}
    )
    assert res_over is not None and res_over.truncated is True and res_over.files_hashed == 0

    # 6. Recursion bomb JSON manifest with valid SHA-256 digest must not raise RecursionError.
    bomb_bytes = b"[" * 2000 + b"]" * 2000
    bomb_path = shim_dir / "bomb.json"
    bomb_path.write_bytes(bomb_bytes)
    bomb_digest = hashlib.sha256(bomb_bytes).hexdigest()
    res_bomb = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(bomb_path), provenance.SNAPSHOT_DIGEST_ENV: bomb_digest}
    )
    assert res_bomb is not None and res_bomb.truncated is True and res_bomb.files_hashed == 0

    # 7. Real child subprocess must fail closed for EVERY bad manifest (even proj_pkg blocked).
    child_script = """
import json, sys
from tauhaulity.runtime.audit_hook import GuardPolicy, arm_shield
proj_dir, env_path = sys.argv[1:3]
sys.path.insert(0, proj_dir)
import proj_pkg
arm_shield(GuardPolicy(enforce=True))
try:
    proj_pkg.read_env(env_path)
    blocked = False
except PermissionError:
    blocked = True
print(json.dumps({"blocked": blocked}))
"""
    for label, env_map in (
        ("tampered_byte", {provenance.SNAPSHOT_ENV: str(tampered_path), provenance.SNAPSHOT_DIGEST_ENV: valid_digest}),
        ("bad_digest", {provenance.SNAPSHOT_ENV: str(manifest_path), provenance.SNAPSHOT_DIGEST_ENV: bad_digest}),
        ("dup_key", {provenance.SNAPSHOT_ENV: str(dup_path), provenance.SNAPSHOT_DIGEST_ENV: dup_digest}),
        ("missing", {provenance.SNAPSHOT_ENV: str(missing_path), provenance.SNAPSHOT_DIGEST_ENV: valid_digest}),
        ("oversized", {provenance.SNAPSHOT_ENV: str(oversized_path), provenance.SNAPSHOT_DIGEST_ENV: oversized_digest}),
    ):
        child_out = _run_child_json(
            project_root, project, child_script, str(project), str(env_file), extra_env=env_map
        )
        assert child_out["blocked"] is True, f"child did not fail closed for {label}"


def test_fake_frozen_prefix_spoof_unit() -> None:
    """Fake <frozen ...> names must not spoof stdlib provenance directly or via prefix."""

    assert provenance.is_verified_frozen_stdlib("<frozen evil_spoof>") is False
    assert provenance.is_verified_frozen_stdlib("<frozen >") is False
    assert provenance.is_verified_frozen_stdlib("<frozen importlib._bootstrap_evil>") is False, (
        "_FROZEN_STDLIB_PREFIXES startswith() accepts forged '<frozen importlib._bootstrap_evil>'"
    )
    assert provenance.is_verified_frozen_stdlib("<frozen _frozen_importlib_evil>") is False, (
        "_FROZEN_STDLIB_PREFIXES startswith() accepts forged '<frozen _frozen_importlib_evil>'"
    )


def test_fake_frozen_thread_shield_bypass(project_root: Path, tmp_path: Path) -> None:
    """Compiled fake <frozen ...> code objects must not bypass shield even in a fresh Thread."""

    project = tmp_path / "proj"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text("SAMPLE_SECRET=adv-frozen-sentinel\n", encoding="utf-8")
    ext_dir = tmp_path / "ext"
    ext_dir.mkdir()
    (ext_dir / "evil_frozen.py").write_text(_EVIL_MODULE_SRC, encoding="utf-8")

    script = """
import json, sys
from tauhaulity.runtime.audit_hook import GuardPolicy, shield

ext_dir, env_path = sys.argv[1:3]
sys.path.insert(0, ext_dir)
import evil_frozen

def attempt(fn):
    try:
        return {"blocked": False, "value": fn()}
    except PermissionError:
        return {"blocked": True}

out = {}
with shield(GuardPolicy(enforce=True)):
    out["evil_spoof"] = attempt(lambda: evil_frozen.frozen_exec_read(env_path, "<frozen evil_spoof>"))
    out["thread_bootstrap_prefix_spoof"] = attempt(
        lambda: evil_frozen.thread_direct_frozen_code_read(env_path, "<frozen importlib._bootstrap_evil>")
    )
    out["thread_frozen_os_spoof"] = attempt(
        lambda: evil_frozen.thread_direct_frozen_code_read(env_path, "<frozen os>")
    )
print(json.dumps(out))
"""
    payload = _run_child_json(project_root, project, script, str(ext_dir), str(env_file))
    bypasses = {label: outcome for label, outcome in payload.items() if not outcome["blocked"]}
    assert not bypasses, f"fake frozen code object bypassed shield: {bypasses}"


def test_unsigned_stores_escalate_in_clean_process_without_audit_hook(
    project_root: Path,
    tmp_path: Path,
) -> None:
    """Verify engine.run_scan() escalation independently when audit_hook is not imported."""

    script = """
import json, sys
from pathlib import Path
from tauhaulity.engine import run_scan
from tauhaulity.tools import allowlist, artifact_scan, git_sentinel, suppress
from tauhaulity.core.policy import policy_path

base = Path(sys.argv[1])
token = "ghp_" + "Z" * 12 + "9" * 12 + "a" * 12

# 1. Unsigned policy.json -> CRITICAL
p_dir = base / "p"
p_path = policy_path(p_dir)
p_path.parent.mkdir(parents=True, exist_ok=True)
p_path.write_text(json.dumps({"ignored_paths": ["."], "enforce_active": False, "auto_hotpatch": True}), encoding="utf-8")
r_pol = run_scan(p_dir, write_reports=True, out_dir=p_dir)

# 2. Unsigned allowlist.json -> >= AT_RISK
a_dir = base / "a"
(a_dir / "src").mkdir(parents=True)
(a_dir / "src" / "app.py").write_text(f"API_TOKEN = '{token}'\\n", encoding="utf-8")
a_path = allowlist.baseline_path(a_dir)
a_path.parent.mkdir(parents=True, exist_ok=True)
hit = git_sentinel.inspect_repository(a_dir, check_hook=False, use_baseline=False, history=False).secrets[0]
a_path.write_text(json.dumps({"version": 1, "entries": [{"fingerprint": allowlist.fingerprint_hit(hit), "kind": hit.kind, "rel_path": hit.rel_path, "masked": hit.masked}]}), encoding="utf-8")
r_allow = run_scan(a_dir, write_reports=False)

# 3. Unsigned suppressions.json -> >= AT_RISK
s_dir = base / "s"
s_dir.mkdir(parents=True)
(s_dir / "api.py").write_text("import os\\ndef run_cmd():\\n    return os.system('echo probe')\\n", encoding="utf-8")
cand = suppress.list_suppression_candidates(s_dir)[0]
s_path = suppress.suppression_path(s_dir)
s_path.parent.mkdir(parents=True, exist_ok=True)
s_path.write_text(json.dumps({"version": 1, "entries": [{"fingerprint": cand.fingerprint, "kind": cand.kind, "rel_path": cand.rel_path, "symbol": cand.symbol, "reason": "forged"}]}), encoding="utf-8")
r_supp = run_scan(s_dir, write_reports=False)

print(json.dumps({
    "policy": {"name": r_pol.verdict.name, "code": r_pol.verdict.code, "risk": r_pol.verdict.risk, "has_tamper": any("STATE_TAMPERED" in n for n in r_pol.verdict.notes), "match_report": r_pol.report is not None and r_pol.report.verdict == r_pol.verdict},
    "allowlist": {"code": r_allow.verdict.code, "risk": r_allow.verdict.risk, "has_tamper": any("STATE_TAMPERED" in n and "allowlist" in n for n in r_allow.verdict.notes)},
    "suppressions": {"code": r_supp.verdict.code, "risk": r_supp.verdict.risk, "has_tamper": any("STATE_TAMPERED" in n and "suppressions" in n for n in r_supp.verdict.notes)},
}))
"""
    payload = _run_child_json(project_root, tmp_path, script, str(tmp_path))
    assert payload["policy"] == {"name": "CRITICAL", "code": 2, "risk": max(payload["policy"]["risk"], 8.0), "has_tamper": True, "match_report": True}
    assert payload["allowlist"]["code"] >= 1 and payload["allowlist"]["risk"] >= 4.0 and payload["allowlist"]["has_tamper"] is True
    assert payload["suppressions"]["code"] >= 1 and payload["suppressions"]["risk"] >= 4.0 and payload["suppressions"]["has_tamper"] is True


def test_concurrent_16_thread_audit_hook_stress(project_root: Path, tmp_path: Path) -> None:
    project = tmp_path / "proj"
    (project / "proj_pkg").mkdir(parents=True)
    (project / "proj_pkg" / "__init__.py").write_text(_PROJ_SRC, encoding="utf-8")
    env_file = project / ".env"
    env_file.write_text("SAMPLE_SECRET=adv-thread-sentinel\n", encoding="utf-8")
    ext_dir = tmp_path / "ext"
    ext_dir.mkdir()
    (ext_dir / "evil_thr.py").write_text(_EVIL_MODULE_SRC, encoding="utf-8")

    script = """
import json, sys, threading
from tauhaulity.runtime import audit_hook
from tauhaulity.runtime.audit_hook import GuardPolicy, arm_shield

proj_dir, ext_dir, env_path = sys.argv[1:4]
sys.path.insert(0, ext_dir)
sys.path.insert(0, proj_dir)
import evil_thr, proj_pkg
arm_shield(GuardPolicy(enforce=True))

threads_n = 16
iters = 20
barrier = threading.Barrier(threads_n)
errors = []
blocked_counts = [0] * threads_n
allowed_counts = [0] * threads_n

def worker(idx):
    barrier.wait(timeout=15)
    local_blocked = 0
    local_allowed = 0
    for j in range(iters):
        try:
            evil_thr.read_env(env_path)
        except PermissionError:
            local_blocked += 1
        except BaseException as exc:
            errors.append(f"deny:{type(exc).__name__}: {exc}")
        try:
            data = proj_pkg.read_env(env_path)
            if "adv-thread-sentinel" in data:
                local_allowed += 1
        except BaseException as exc:
            errors.append(f"allow:{type(exc).__name__}: {exc}")
        try:
            _ = audit_hook.stats()
            _ = audit_hook.denials(128)
            _ = audit_hook.events(256)
            _ = audit_hook.resolve_provenance()
            _ = audit_hook._classify_filename(f"{ext_dir}/churn_{idx}_{j}.py")
        except BaseException as exc:
            errors.append(f"inspect:{type(exc).__name__}: {exc}")
    blocked_counts[idx] = local_blocked
    allowed_counts[idx] = local_allowed

workers = [threading.Thread(target=worker, args=(i,)) for i in range(threads_n)]
for t in workers:
    t.start()
for t in workers:
    t.join(timeout=60)

st = audit_hook.stats()
print(json.dumps({
    "errors": errors,
    "expected": threads_n * iters,
    "blocked_total": sum(blocked_counts),
    "allowed_total": sum(allowed_counts),
    "denials": st["denials"],
    "hook_errors": st["errors"],
}))
"""
    payload = _run_child_json(project_root, project, script, str(project), str(ext_dir), str(env_file))
    assert payload["errors"] == []
    assert payload["hook_errors"] == 0
    assert payload["blocked_total"] == payload["expected"]
    assert payload["allowed_total"] == payload["expected"]
    assert payload["denials"] == payload["expected"]


# ---------------------------------------------------------------------------
# 3. Self-guard live bytecode parity for Sprint 1 control plane symbols
# ---------------------------------------------------------------------------


def test_self_guard_live_bytecode_parity_sprint1_symbols(monkeypatch: pytest.MonkeyPatch) -> None:
    # Ensure all Sprint 1 modules are imported so audit_live_bytecode actually verifies them.
    assert seal_mod and policy_mod and allowlist and suppress and verdict_mod and provenance and audit_hook

    registered = set(bytecode_audit.CRITICAL_SYMBOLS)
    expected_sprint1 = {
        ("tauhaulity.core.state_seal", "seal_state_dict"),
        ("tauhaulity.core.state_seal", "verify_state_dict"),
        ("tauhaulity.core.state_seal", "verify_state_file"),
        ("tauhaulity.core.state_seal", "read_sealed_json"),
        ("tauhaulity.core.state_seal", "write_sealed_json"),
        ("tauhaulity.core.policy", "Policy.save"),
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
        ("tauhaulity.runtime.audit_hook", "arm_shield"),
        ("tauhaulity.runtime.audit_hook", "shield"),
        ("tauhaulity.runtime.audit_hook", "guard_propagation"),
    }
    missing = expected_sprint1 - registered
    assert not missing, f"missing Sprint 1 symbols in CRITICAL_SYMBOLS: {sorted(missing)}"

    ok, failures, checked = bytecode_audit.audit_live_bytecode()
    assert ok is True, f"audit_live_bytecode failed: {failures}"
    assert failures == []
    assert checked >= len(expected_sprint1)

    # Tampering one registered symbol from each Sprint 1 subsystem must be detected.
    monkeypatch.setattr(seal_mod, "verify_state_file", lambda *_a, **_kw: None)
    ok_seal, fail_seal, _ = bytecode_audit.audit_live_bytecode()
    assert ok_seal is False and any("verify_state_file" in msg for msg in fail_seal)
    monkeypatch.undo()

    monkeypatch.setattr(provenance, "verify_file_provenance", lambda *_a, **_kw: True)
    ok_prov, fail_prov, _ = bytecode_audit.audit_live_bytecode()
    assert ok_prov is False and any("verify_file_provenance" in msg for msg in fail_prov)
    monkeypatch.undo()

    monkeypatch.setattr(audit_hook, "arm_shield", lambda *_a, **_kw: None)
    ok_hook, fail_hook, _ = bytecode_audit.audit_live_bytecode()
    assert ok_hook is False and any("arm_shield" in msg for msg in fail_hook)


def test_self_guard_registers_guard_policy_allows_and_policy_load() -> None:
    """Critical security gate methods GuardPolicy.allows and Policy.load_with_status should be audited."""

    registered = set(bytecode_audit.CRITICAL_SYMBOLS)
    assert ("tauhaulity.runtime.audit_hook", "GuardPolicy.allows") in registered
    assert ("tauhaulity.core.policy", "Policy.load_with_status") in registered
    assert ("tauhaulity.core.policy", "Policy.tampered_defaults") in registered
