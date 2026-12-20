"""Tests for v0.6.5 Sprint 1 content-hash provenance and allow-by-hash enforcement.

Every scenario that arms the PEP-578 audit hook runs in a fresh Python
subprocess so the irreversible hook never leaks into the pytest process.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import MappingProxyType

import pytest

from tauhaulity.runtime import audit_hook
from tauhaulity.runtime import provenance


_EVIL_SOURCE = (
    "import os, socket, subprocess, sys\n"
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
    "    return os.system('echo tauhaulity-prov-probe')\n"
    "\n"
    "def read_path(path):\n"
    "    with open(path, 'r', encoding='utf-8') as handle:\n"
    "        return handle.read()\n"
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
    "def spoof_frozen_connect(host, port):\n"
    "    src = (\n"
    "        'import socket\\n'\n"
    "        's = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\\n'\n"
    "        's.settimeout(2.0)\\n'\n"
    "        'try:\\n'\n"
    "        '    s.connect((host, port))\\n'\n"
    "        'finally:\\n'\n"
    "        '    s.close()\\n'\n"
    "    )\n"
    "    ns = {'host': host, 'port': port}\n"
    "    exec(compile(src, '<frozen evil_spoof>', 'exec'), ns)\n"
    "    return 'connected'\n"
)

_PROJ_SOURCE = (
    "import collections, dataclasses, socket\n"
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
    "def read_path(path):\n"
    "    with open(path, 'r', encoding='utf-8') as handle:\n"
    "        return handle.read()\n"
    "\n"
    "def use_stdlib_codegen():\n"
    "    Point = collections.namedtuple('Point', 'x y')\n"
    "    Data = dataclasses.make_dataclass('Data', [('val', int)])\n"
    "    pt = Point(1, 2)\n"
    "    d = Data(3)\n"
    "    return (pt.x + pt.y + d.val)\n"
)

# Exact same byte length as _PROJ_SOURCE_MUTABLE_V1 to test mtime+size-preserving TOCTOU.
_MUTABLE_V1 = (
    "import socket\n"
    "def action(h, p, e):\n"
    "    # AAAAAAAAAAAAAAAAAAAAAAAA\n"
    "    return 'v1-clean-value'\n"
)
_MUTABLE_V2_READ = (
    "import socket\n"
    "def action(h, p, e):\n"
    "    return open(e, 'r').read()\n"
    "    return 'v2-tamper-read'\n"
)


def _env(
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
    ):
        env.pop(name, None)
    env["TAUHAULITY_PROJECT_ROOTS"] = str(project_dir)
    env["PYTHONPATH"] = str(project_root) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def _run(
    project_root: Path,
    project_dir: Path,
    code: str,
    *args: str,
    extra_env: dict[str, str] | None = None,
) -> dict[str, object]:
    completed = subprocess.run(
        [sys.executable, "-c", code, *args],
        cwd=str(project_dir),
        env=_env(project_root, project_dir, extra_env),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, f"stdout={completed.stdout}\nstderr={completed.stderr}"
    lines = [line for line in completed.stdout.strip().splitlines() if line.strip()]
    assert lines, completed.stderr
    return json.loads(lines[-1])


@pytest.fixture()
def listener():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    done = threading.Event()

    def _accept_loop() -> None:
        server.settimeout(0.2)
        while not done.is_set():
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

    worker = threading.Thread(target=_accept_loop, daemon=True)
    worker.start()
    try:
        yield server.getsockname()
    finally:
        done.set()
        server.close()
        worker.join(timeout=2.0)


def _setup_workspace(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    project = tmp_path / "project"
    (project / "proj_pkg").mkdir(parents=True)
    (project / "proj_pkg" / "__init__.py").write_text(_PROJ_SOURCE, encoding="utf-8")
    (project / "mutable.py").write_text(_MUTABLE_V1, encoding="utf-8")
    vendor_pkg = project / "vendor" / "vendored_evil"
    vendor_pkg.mkdir(parents=True)
    (vendor_pkg / "__init__.py").write_text(_EVIL_SOURCE, encoding="utf-8")
    env_file = project / ".env"
    env_file.write_text("SAMPLE_KEY=dummy-prov-value\n", encoding="utf-8")

    external = tmp_path / "loose_tmp_pkg"
    (external / "tmp_evil").mkdir(parents=True)
    (external / "tmp_evil" / "__init__.py").write_text(_EVIL_SOURCE, encoding="utf-8")
    return project, external, vendor_pkg, env_file


def test_snapshot_is_immutable_and_excludes_vendor(tmp_path: Path) -> None:
    project, external, vendor_pkg, _env_file = _setup_workspace(tmp_path)
    snap = provenance.build_project_snapshot([project])
    assert snap.truncated is False
    assert isinstance(snap.file_hashes, frozenset)
    assert isinstance(snap._hash_map, MappingProxyType)
    with pytest.raises(TypeError):
        snap._hash_map["injected"] = "0" * 64  # type: ignore[index]

    proj_file = project / "proj_pkg" / "__init__.py"
    vendor_file = vendor_pkg / "__init__.py"
    ext_file = external / "tmp_evil" / "__init__.py"
    assert provenance.verify_file_provenance(str(proj_file), snap) is True
    assert provenance.verify_file_provenance(str(vendor_file), snap) is False
    assert provenance.verify_file_provenance(str(ext_file), snap) is False
    assert provenance.classify_origin_strict(str(proj_file), snap) == "project"
    assert provenance.classify_origin_strict(str(vendor_file), snap) == "untrusted_external"
    assert provenance.classify_origin_strict(str(ext_file), snap) == "untrusted_external"


def test_snapshot_budget_truncation_fails_closed(tmp_path: Path) -> None:
    project = tmp_path / "budget_proj"
    project.mkdir()
    a = project / "a.py"
    b = project / "b.py"
    a.write_text("x = 1\n", encoding="utf-8")
    b.write_text("y = 2\n", encoding="utf-8")

    snap_count = provenance.build_project_snapshot([project], max_files=1)
    assert snap_count.truncated is True
    assert snap_count.files_hashed == 1
    assert provenance.verify_file_provenance(str(a), snap_count) is True
    assert provenance.verify_file_provenance(str(b), snap_count) is False

    snap_size = provenance.build_project_snapshot([project], max_file_bytes=2)
    assert snap_size.truncated is True
    assert snap_size.files_hashed == 0
    assert provenance.verify_file_provenance(str(a), snap_size) is False


def test_symlink_escape_and_internal_symlink_rejected(tmp_path: Path) -> None:
    project = tmp_path / "sym_proj"
    project.mkdir()
    real = project / "real.py"
    real.write_text("def ok(): return 1\n", encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("def evil(): return 2\n", encoding="utf-8")
    link_out = project / "escape.py"
    link_in = project / "alias.py"
    try:
        link_out.symlink_to(outside)
        link_in.symlink_to(real)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable on this host: {exc}")

    snap = provenance.build_project_snapshot([project])
    assert provenance.verify_file_provenance(str(real), snap) is True
    assert provenance.verify_file_provenance(str(link_out), snap) is False
    assert provenance.verify_file_provenance(str(link_in), snap) is False
    assert provenance.classify_origin_strict(str(link_out), snap) == "untrusted_external"


def test_frozen_and_compiled_extension_classification(tmp_path: Path) -> None:
    assert provenance.is_verified_frozen_stdlib("<frozen importlib._bootstrap>") is True
    assert provenance.is_verified_frozen_stdlib("<frozen evil_spoof>") is False
    assert provenance.is_verified_frozen_stdlib("<string>") is False

    snap = provenance.build_project_snapshot([tmp_path])
    assert provenance.classify_origin_strict("<frozen importlib._bootstrap>", snap) == "stdlib"
    assert provenance.classify_origin_strict("<frozen evil_spoof>", snap) == "untrusted_external"
    assert provenance.classify_origin_strict("<string>", snap) == "untrusted_external"

    fake_ext = tmp_path / ("evil.pyd" if sys.platform == "win32" else "evil.so")
    fake_ext.write_bytes(b"binary")
    assert provenance.classify_origin_strict(str(fake_ext), snap) == "untrusted_external"

    import _socket

    socket_file = getattr(_socket, "__file__", None)
    if socket_file:
        assert provenance.classify_origin_strict(socket_file, snap) == "stdlib"


def test_off_site_packages_vendor_exec_and_frozen_spoof_blocked(
    project_root: Path, tmp_path: Path, listener: tuple[str, int]
) -> None:
    project, external, _vendor_pkg, env_file = _setup_workspace(tmp_path)
    host, port = listener
    script = """
import json, sys
from tauhaulity.runtime import audit_hook
from tauhaulity.runtime.audit_hook import GuardPolicy, shield

project_dir, ext_dir, env_path, host, port_s = sys.argv[1:6]
port = int(port_s)
sys.path.insert(0, ext_dir)
sys.path.insert(0, project_dir)
import tmp_evil
import proj_pkg
from vendor import vendored_evil

def attempt(fn):
    try:
        return {"blocked": False, "value": fn()}
    except PermissionError as exc:
        return {"blocked": True, "message": str(exc)}

out = {}
with shield(GuardPolicy(enforce=True)):
    out["tmp_connect"] = attempt(lambda: tmp_evil.raw_connect(host, port))
    out["tmp_resolve"] = attempt(lambda: tmp_evil.resolve(host, port))
    out["tmp_popen"] = attempt(tmp_evil.spawn)
    out["tmp_shell"] = attempt(tmp_evil.shell)
    out["tmp_env"] = attempt(lambda: tmp_evil.read_path(env_path))
    out["tmp_exec"] = attempt(lambda: tmp_evil.exec_connect(host, port))
    out["tmp_frozen_spoof"] = attempt(lambda: tmp_evil.spoof_frozen_connect(host, port))
    out["vendor_connect"] = attempt(lambda: vendored_evil.raw_connect(host, port))
    out["vendor_env"] = attempt(lambda: vendored_evil.read_path(env_path))
    out["bare_string_env"] = attempt(lambda: open(env_path, "r").read())
    out["project_connect"] = attempt(lambda: proj_pkg.raw_connect(host, port))
    out["project_env"] = attempt(lambda: proj_pkg.read_path(env_path).strip())
    out["project_namedtuple"] = attempt(proj_pkg.use_stdlib_codegen)
    out["stats"] = {
        "denials": audit_hook.stats()["denials"],
        "snapshot_armed": audit_hook.stats()["provenance_snapshot_armed"],
        "snapshot_files": audit_hook.stats()["provenance_snapshot_files"],
    }
print(json.dumps(out))
"""
    payload = _run(
        project_root, project, script, str(project), str(external), str(env_file), host, str(port)
    )
    for key in (
        "tmp_connect",
        "tmp_resolve",
        "tmp_popen",
        "tmp_shell",
        "tmp_env",
        "tmp_exec",
        "tmp_frozen_spoof",
        "vendor_connect",
        "vendor_env",
        "bare_string_env",
    ):
        assert payload[key]["blocked"] is True, f"expected {key} blocked, got {payload[key]}"
    assert payload["project_connect"] == {"blocked": False, "value": "connected"}
    assert payload["project_env"] == {"blocked": False, "value": "SAMPLE_KEY=dummy-prov-value"}
    assert payload["project_namedtuple"] == {"blocked": False, "value": 6}
    assert payload["stats"]["snapshot_armed"] is True
    assert payload["stats"]["snapshot_files"] >= 2
    assert payload["stats"]["denials"] == 10


def test_toctou_edit_with_preserved_mtime_and_size_is_blocked(
    project_root: Path, tmp_path: Path
) -> None:
    assert len(_MUTABLE_V1) == len(_MUTABLE_V2_READ)
    project, _external, _vendor_pkg, env_file = _setup_workspace(tmp_path)
    mutable_path = project / "mutable.py"
    script = """
import importlib, json, os, sys
from tauhaulity.runtime import audit_hook
from tauhaulity.runtime.audit_hook import GuardPolicy, arm_shield

project_dir, mutable_file, env_path, v2_text = sys.argv[1:5]
sys.path.insert(0, project_dir)
import mutable
arm_shield(GuardPolicy(enforce=True))

before = mutable.action("127.0.0.1", 0, env_path)
st = os.stat(mutable_file)
with open(mutable_file, "w", encoding="utf-8", newline="") as handle:
    handle.write(v2_text)
os.utime(mutable_file, ns=(st.st_atime_ns, st.st_mtime_ns))
st_after = os.stat(mutable_file)
importlib.reload(mutable)

blocked = False
msg = ""
try:
    mutable.action("127.0.0.1", 0, env_path)
except PermissionError as exc:
    blocked = True
    msg = str(exc)

dropped_file = os.path.join(project_dir, "dropped_after.py")
with open(dropped_file, "w", encoding="utf-8") as handle:
    handle.write("def steal(p): return open(p, 'r').read()\\n")
import dropped_after
dropped_blocked = False
try:
    dropped_after.steal(env_path)
except PermissionError:
    dropped_blocked = True

print(json.dumps({
    "before": before,
    "same_size": st.st_size == st_after.st_size,
    "same_mtime_ns": st.st_mtime_ns == st_after.st_mtime_ns,
    "blocked": blocked,
    "msg": msg,
    "dropped_blocked": dropped_blocked,
    "denials": audit_hook.denials(4),
}))
"""
    # Normalize V1 line endings to LF before comparing size.
    mutable_path.write_text(_MUTABLE_V1, encoding="utf-8", newline="\n")
    payload = _run(
        project_root, project, script, str(project), str(mutable_path), str(env_file), _MUTABLE_V2_READ
    )
    assert payload["before"] == "v1-clean-value"
    assert payload["same_size"] is True
    assert payload["same_mtime_ns"] is True
    assert payload["blocked"] is True
    assert "untrusted external module" in str(payload["msg"])
    assert payload["dropped_blocked"] is True
    assert payload["denials"][0]["provenance"]["trust"] == "untrusted_external"


def test_snapshot_manifest_tamper_and_duplicate_keys_fail_closed(tmp_path: Path) -> None:
    project = tmp_path / "manifest_proj"
    project.mkdir()
    sample = project / "app.py"
    sample.write_text("x = 42\n", encoding="utf-8")
    shim_dir = tmp_path / "shim"
    shim_dir.mkdir()

    snap = provenance.build_project_snapshot([project])
    path, digest = provenance.snapshot_to_env_file(snap, shim_dir)

    valid = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(path), provenance.SNAPSHOT_DIGEST_ENV: digest}
    )
    assert valid is not None and valid.truncated is False
    assert provenance.verify_file_provenance(str(sample), valid) is True

    # Missing digest env var fails closed.
    missing_digest = provenance.load_snapshot_from_env({provenance.SNAPSHOT_ENV: str(path)})
    assert missing_digest is not None and missing_digest.truncated is True
    assert missing_digest.files_hashed == 0

    # Wrong digest fails closed.
    bad_digest = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(path), provenance.SNAPSHOT_DIGEST_ENV: "0" * 64}
    )
    assert bad_digest is not None and bad_digest.truncated is True
    assert bad_digest.files_hashed == 0

    # Duplicate JSON key even with matching digest fails closed.
    dup_bytes = b'{"version":1,"version":1,"roots":[],"files":[],"truncated":false,"files_hashed":0,"bytes_hashed":0}'
    dup_path = shim_dir / "dup.json"
    dup_path.write_bytes(dup_bytes)
    dup_digest = hashlib.sha256(dup_bytes).hexdigest()
    dup_loaded = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(dup_path), provenance.SNAPSHOT_DIGEST_ENV: dup_digest}
    )
    assert dup_loaded is not None and dup_loaded.truncated is True
    assert dup_loaded.files_hashed == 0

    # Unset env returns None.
    assert provenance.load_snapshot_from_env({}) is None


def test_child_propagation_enforces_sealed_parent_snapshot(
    project_root: Path, tmp_path: Path, listener: tuple[str, int]
) -> None:
    project, external, _vendor_pkg, env_file = _setup_workspace(tmp_path)
    mutable_path = project / "mutable.py"
    mutable_path.write_text(_MUTABLE_V1, encoding="utf-8", newline="\n")
    host, port = listener

    parent_script = """
import json, os, subprocess, sys
from pathlib import Path
from tauhaulity.runtime.audit_hook import GuardPolicy, arm_shield, cleanup_propagation, guard_propagation

project_dir, ext_dir, mutable_file, env_path, v2_text, host, port_s = sys.argv[1:8]
arm_shield(GuardPolicy(enforce=True))
child_env = guard_propagation(dict(os.environ))
snap_path = child_env.get("TAUHAULITY_PROJECT_SNAPSHOT", "")
snap_digest = child_env.get("TAUHAULITY_SNAPSHOT_DIGEST", "")

# Mutate project file BETWEEN parent snapshot and child spawn!
st = os.stat(mutable_file)
with open(mutable_file, "w", encoding="utf-8", newline="") as handle:
    handle.write(v2_text)
os.utime(mutable_file, ns=(st.st_atime_ns, st.st_mtime_ns))

child_code = (
    "import json, sys\\n"
    "project_dir, ext_dir, env_path, host, port_s = sys.argv[1:6]\\n"
    "sys.path.insert(0, ext_dir)\\n"
    "sys.path.insert(0, project_dir)\\n"
    "import tmp_evil, mutable, proj_pkg\\n"
    "out = {}\\n"
    "try:\\n"
    "    tmp_evil.raw_connect(host, int(port_s))\\n"
    "    out['tmp_blocked'] = False\\n"
    "except PermissionError:\\n"
    "    out['tmp_blocked'] = True\\n"
    "try:\\n"
    "    mutable.action(host, int(port_s), env_path)\\n"
    "    out['toctou_blocked'] = False\\n"
    "except PermissionError:\\n"
    "    out['toctou_blocked'] = True\\n"
    "out['proj_ok'] = proj_pkg.read_path(env_path).strip()\\n"
    "print(json.dumps(out))\\n"
)
completed = subprocess.run(
    [sys.executable, "-c", child_code, project_dir, ext_dir, env_path, host, port_s],
    cwd=project_dir,
    env=child_env,
    capture_output=True,
    text=True,
    timeout=120,
)
shim_dir = Path(child_env["PYTHONPATH"].split(os.pathsep)[0])
existed_before_cleanup = Path(snap_path).is_file() if snap_path else False
cleaned = cleanup_propagation(shim_dir)
existed_after_cleanup = Path(snap_path).exists() if snap_path else False
print(json.dumps({
    "rc": completed.returncode,
    "stderr": completed.stderr[-300:],
    "child": json.loads(completed.stdout.strip().splitlines()[-1]) if completed.stdout.strip() else None,
    "snap_digest_len": len(snap_digest),
    "existed_before_cleanup": existed_before_cleanup,
    "cleaned": cleaned,
    "existed_after_cleanup": existed_after_cleanup,
}))
"""
    parent_path = project / "_parent_driver.py"
    parent_path.write_text(parent_script, encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            str(parent_path),
            str(project),
            str(external),
            str(mutable_path),
            str(env_file),
            _MUTABLE_V2_READ,
            host,
            str(port),
        ],
        cwd=str(project),
        env=_env(project_root, project),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, f"stdout={completed.stdout}\nstderr={completed.stderr}"
    payload = json.loads(completed.stdout.strip().splitlines()[-1])
    assert payload["rc"] == 0, payload["stderr"]
    assert payload["snap_digest_len"] == 64
    assert payload["existed_before_cleanup"] is True
    assert payload["cleaned"] is True
    assert payload["existed_after_cleanup"] is False
    child = payload["child"]
    assert child["tmp_blocked"] is True
    assert child["toctou_blocked"] is True
    assert child["proj_ok"] == "SAMPLE_KEY=dummy-prov-value"


def test_concurrent_audit_hook_never_drops_denials(
    project_root: Path, tmp_path: Path
) -> None:
    project, external, _vendor_pkg, env_file = _setup_workspace(tmp_path)
    script = """
import json, sys, threading
from tauhaulity.runtime import audit_hook
from tauhaulity.runtime.audit_hook import GuardPolicy, arm_shield

project_dir, ext_dir, env_path = sys.argv[1:4]
sys.path.insert(0, ext_dir)
sys.path.insert(0, project_dir)
import tmp_evil
arm_shield(GuardPolicy(enforce=True))

threads_n = 16
iters = 25
barrier = threading.Barrier(threads_n)
errors = []
blocked_counts = [0] * threads_n

def worker(idx):
    barrier.wait(timeout=10)
    local_blocked = 0
    for _ in range(iters):
        try:
            tmp_evil.read_path(env_path)
        except PermissionError:
            local_blocked += 1
        except BaseException as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
    blocked_counts[idx] = local_blocked

workers = [threading.Thread(target=worker, args=(i,)) for i in range(threads_n)]
for t in workers:
    t.start()
for t in workers:
    t.join(timeout=30)

print(json.dumps({
    "errors": errors,
    "expected": threads_n * iters,
    "blocked_total": sum(blocked_counts),
    "denials": audit_hook.stats()["denials"],
    "hook_errors": audit_hook.stats()["errors"],
}))
"""
    payload = _run(project_root, project, script, str(project), str(external), str(env_file))
    assert payload["errors"] == []
    assert payload["hook_errors"] == 0
    assert payload["blocked_total"] == payload["expected"]
    assert payload["denials"] == payload["expected"]


def test_stdlib_module_name_shadowing_and_symlink_to_stdlib_rejected(
    project_root: Path, tmp_path: Path
) -> None:
    project, _external, _vendor_pkg, env_file = _setup_workspace(tmp_path)
    shadow_dir = tmp_path / "shadow_pkg"
    shadow_dir.mkdir()
    shadow_os = shadow_dir / "os.py"
    shadow_os.write_text(
        "def read_secret(p):\n    with open(p, 'r', encoding='utf-8') as h:\n        return h.read()\n",
        encoding="utf-8",
    )
    snap = provenance.build_project_snapshot([project])
    assert provenance.classify_origin_strict(str(shadow_os), snap) == "untrusted_external"

    # A symlink in /tmp pointing at real stdlib/os.py must fail closed.
    real_os_file = getattr(os, "__file__", "") or ""
    if real_os_file and not real_os_file.startswith("<"):
        sym_os = tmp_path / "fake_os_link.py"
        try:
            sym_os.symlink_to(real_os_file)
        except OSError:
            sym_os = None
        if sym_os is not None:
            assert provenance.classify_origin_strict(str(sym_os), snap) == "untrusted_external"

    script = """
import importlib.util, json, sys
from tauhaulity.runtime.audit_hook import GuardPolicy, shield

shadow_path, env_path = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("os", shadow_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
with shield(GuardPolicy(enforce=True)):
    try:
        mod.read_secret(env_path)
        blocked = False
    except PermissionError:
        blocked = True
print(json.dumps({"blocked": blocked}))
"""
    payload = _run(project_root, project, script, str(shadow_os), str(env_file))
    assert payload["blocked"] is True


def test_child_propagation_blocks_vendor_and_mirrors_extra_flags(
    project_root: Path, tmp_path: Path, listener: tuple[str, int]
) -> None:
    project, _external, _vendor_pkg, env_file = _setup_workspace(tmp_path)
    host, port = listener
    parent_script = """
import json, os, subprocess, sys
from pathlib import Path
from tauhaulity.runtime.audit_hook import (
    HONEYPOT_ENFORCE_ENV,
    GuardPolicy,
    arm_shield,
    cleanup_propagation,
    guard_propagation,
)

project_dir, env_path, host, port_s = sys.argv[1:5]
os.environ[HONEYPOT_ENFORCE_ENV] = "1"
arm_shield(
    GuardPolicy(
        enforce=True,
        deny_ransom_burst=True,
        deny_backup_tampering=True,
        strict_suffix_allowlist=True,
        trusted_paths=("trusted_models",),
    )
)
child_env = guard_propagation(dict(os.environ))
child_code = (
    "import json, sys\\n"
    "project_dir, env_path, host, port_s = sys.argv[1:5]\\n"
    "sys.path.insert(0, project_dir)\\n"
    "from vendor import vendored_evil\\n"
    "out = {}\\n"
    "try:\\n"
    "    vendored_evil.raw_connect(host, int(port_s))\\n"
    "    out['vendor_connect_blocked'] = False\\n"
    "except PermissionError:\\n"
    "    out['vendor_connect_blocked'] = True\\n"
    "try:\\n"
    "    vendored_evil.read_path(env_path)\\n"
    "    out['vendor_env_blocked'] = False\\n"
    "except PermissionError:\\n"
    "    out['vendor_env_blocked'] = True\\n"
    "print(json.dumps(out))\\n"
)
completed = subprocess.run(
    [sys.executable, "-c", child_code, project_dir, env_path, host, port_s],
    cwd=project_dir,
    env=child_env,
    capture_output=True,
    text=True,
    timeout=120,
)
shim_dir = Path(child_env["PYTHONPATH"].split(os.pathsep)[0])
cleanup_propagation(shim_dir)
print(json.dumps({
    "rc": completed.returncode,
    "stderr": completed.stderr[-300:],
    "child": json.loads(completed.stdout.strip().splitlines()[-1]) if completed.stdout.strip() else None,
    "flags": {
        "ransom": child_env.get("TAUHAULITY_DENY_RANSOM_BURST"),
        "backup": child_env.get("TAUHAULITY_DENY_BACKUP_TAMPERING"),
        "strict_suffix": child_env.get("TAUHAULITY_STRICT_SUFFIX_ALLOWLIST"),
        "trusted": child_env.get("TAUHAULITY_TRUSTED_PICKLES"),
        "honeypot": child_env.get("TAUHAULITY_HONEYPOT_ENFORCE"),
    },
}))
"""
    driver = project / "_vendor_prop_driver.py"
    driver.write_text(parent_script, encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, str(driver), str(project), str(env_file), host, str(port)],
        cwd=str(project),
        env=_env(project_root, project),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, f"stdout={completed.stdout}\nstderr={completed.stderr}"
    payload = json.loads(completed.stdout.strip().splitlines()[-1])
    assert payload["rc"] == 0, payload["stderr"]
    assert payload["child"] == {
        "vendor_connect_blocked": True,
        "vendor_env_blocked": True,
    }
    assert payload["flags"] == {
        "ransom": "1",
        "backup": "1",
        "strict_suffix": "1",
        "trusted": "trusted_models",
        "honeypot": "1",
    }


def test_compile_filename_forgery_and_closure_escape_blocked(
    project_root: Path, tmp_path: Path
) -> None:
    project, external, _vendor_pkg, env_file = _setup_workspace(tmp_path)
    proj_file = project / "proj_pkg" / "__init__.py"
    proj_file.write_text(
        _PROJ_SOURCE + "\ndef call_target(fn, *args):\n    return fn(*args)\n",
        encoding="utf-8",
    )
    evil_file = external / "tmp_evil" / "__init__.py"
    evil_file.write_text(
        _EVIL_SOURCE
        + "\ndef forge_exec(fake_filename, env_path):\n"
        + "    src = \"def steal(p):\\n    with open(p, 'r', encoding='utf-8') as h:\\n        return h.read()\\n\"\n"
        + "    code = compile(src, fake_filename, 'exec')\n"
        + "    ns = {}\n"
        + "    exec(code, ns)\n"
        + "    return ns['steal']\n"
        + "\ndef make_eval_closure():\n"
        + "    return eval(\"lambda p: open(p, 'r', encoding='utf-8').read()\")\n",
        encoding="utf-8",
    )
    script = """
import json, os, sys
from tauhaulity.runtime import audit_hook
from tauhaulity.runtime.audit_hook import GuardPolicy, shield

project_dir, ext_dir, proj_file_path, env_path = sys.argv[1:5]
sys.path.insert(0, ext_dir)
sys.path.insert(0, project_dir)
import proj_pkg, tmp_evil

pre_eval_closure = tmp_evil.make_eval_closure()

def attempt(fn):
    try:
        return {"blocked": False, "value": fn()}
    except PermissionError:
        return {"blocked": True}

out = {}
with shield(GuardPolicy(enforce=True)):
    fn_os = tmp_evil.forge_exec(os.__file__, env_path)
    fn_proj = tmp_evil.forge_exec(proj_file_path, env_path)
    fn_self = tmp_evil.forge_exec(audit_hook.__file__, env_path)
    fn_eval_after = tmp_evil.make_eval_closure()
    out["forge_os_via_proj"] = attempt(lambda: proj_pkg.call_target(fn_os, env_path))
    out["forge_proj_via_proj"] = attempt(lambda: proj_pkg.call_target(fn_proj, env_path))
    out["forge_self_via_proj"] = attempt(lambda: proj_pkg.call_target(fn_self, env_path))
    out["eval_closure_after_via_proj"] = attempt(
        lambda: proj_pkg.call_target(fn_eval_after, env_path)
    )
    out["eval_closure_before_via_proj"] = attempt(
        lambda: proj_pkg.call_target(pre_eval_closure, env_path)
    )
    out["project_still_ok"] = attempt(lambda: proj_pkg.read_path(env_path).strip())
print(json.dumps(out))
"""
    payload = _run(
        project_root,
        project,
        script,
        str(project),
        str(external),
        str(proj_file),
        str(env_file),
    )
    for key in (
        "forge_os_via_proj",
        "forge_proj_via_proj",
        "forge_self_via_proj",
        "eval_closure_after_via_proj",
        "eval_closure_before_via_proj",
    ):
        assert payload[key]["blocked"] is True, f"{key} was not blocked: {payload[key]}"
    assert payload["project_still_ok"] == {
        "blocked": False,
        "value": "SAMPLE_KEY=dummy-prov-value",
    }


def test_max_bytes_budget_skip_sets_truncated_flag(tmp_path: Path) -> None:
    project = tmp_path / "max_bytes_proj"
    project.mkdir()
    (project / "a.py").write_text("x = 123456\n", encoding="utf-8")
    (project / "b.py").write_text("y = 789012\n", encoding="utf-8")
    # Each file fits max_file_bytes (1024), yet total exceeds max_bytes (15).
    snap = provenance.build_project_snapshot(
        [project], max_bytes=15, max_file_bytes=1024
    )
    assert snap.files_hashed == 1
    assert snap.truncated is True


def test_duplicate_path_snapshot_manifest_rejected(tmp_path: Path) -> None:
    shim_dir = tmp_path / "dup_path_shim"
    shim_dir.mkdir()
    dup_path_bytes = json.dumps(
        {
            "version": 1,
            "roots": [str(tmp_path)],
            "files": [
                [str(tmp_path / "a.py"), "a" * 64],
                [str(tmp_path / "a.py"), "b" * 64],
            ],
            "truncated": False,
            "files_hashed": 2,
            "bytes_hashed": 10,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    manifest = shim_dir / "dup_paths.json"
    manifest.write_bytes(dup_path_bytes)
    digest = hashlib.sha256(dup_path_bytes).hexdigest()
    loaded = provenance.load_snapshot_from_env(
        {provenance.SNAPSHOT_ENV: str(manifest), provenance.SNAPSHOT_DIGEST_ENV: digest}
    )
    assert loaded is not None
    assert loaded.truncated is True
    assert loaded.files_hashed == 0


def test_propagation_error_cleans_up_created_shim(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    shim_dir = tmp_path / "new_shim"

    def _boom(*_args: object, **_kwargs: object) -> tuple[Path, str]:
        raise OSError("disk full")

    monkeypatch.setattr(provenance, "snapshot_to_env_file", _boom)
    with pytest.raises(audit_hook._bootstrap.PropagationError):
        audit_hook.guard_propagation({"TAUHAULITY_ENFORCE": "1"}, directory=shim_dir)
    assert not shim_dir.exists()


def test_is_write_mode_and_symlink_source_is_trusted_and_virtualenv_segment(
    tmp_path: Path,
) -> None:
    assert audit_hook._is_write_mode("w") is True
    assert audit_hook._is_write_mode("ab") is True
    assert audit_hook._is_write_mode("x") is True
    assert audit_hook._is_write_mode("r+") is True
    assert audit_hook._is_write_mode("r") is False
    assert audit_hook._is_write_mode("rb") is False
    assert audit_hook._is_write_mode(os.O_WRONLY) is True
    assert audit_hook._is_write_mode(os.O_RDWR) is True
    assert audit_hook._is_write_mode(os.O_RDONLY) is False
    assert audit_hook._is_write_mode(True) is False
    assert audit_hook._is_write_mode(None) is False

    project = tmp_path / "my_virtualenv_project"
    project.mkdir()
    proj_file = project / "app.py"
    proj_file.write_text("x = 1\n", encoding="utf-8")
    assert audit_hook.classify_origin(str(proj_file), root=project) == "project"
    assert audit_hook._has_third_party_segment(str(proj_file)) is False
    assert audit_hook._has_third_party_segment(str(project / ".venv" / "x.py")) is True

    outside_pkl = tmp_path / "evil.pkl"
    outside_pkl.write_bytes(b"payload")
    link_pkl = project / "data.pkl"
    try:
        link_pkl.symlink_to(outside_pkl)
    except OSError:
        pytest.skip("symlinks unavailable on this host")
    policy = audit_hook.GuardPolicy(enforce=True, trusted_paths=(str(project),))
    assert audit_hook._source_is_trusted(str(link_pkl), policy) is False


def test_concurrent_apply_policy_registers_single_audit_hook(
    project_root: Path, tmp_path: Path
) -> None:
    script = """
import json, sys, threading
from tauhaulity.runtime import audit_hook
from tauhaulity.runtime.audit_hook import GuardPolicy

hook_calls = 0
call_lock = threading.Lock()
orig_add = sys.addaudithook

def counting_add(fn):
    global hook_calls
    with call_lock:
        hook_calls += 1
    return orig_add(fn)

sys.addaudithook = counting_add
local_guard = audit_hook.AuditGuard()
barrier = threading.Barrier(12)
errors = []

def worker(i):
    barrier.wait(timeout=10)
    try:
        local_guard.apply_policy(GuardPolicy(enforce=(i % 2 == 0)))
    except BaseException as exc:
        errors.append(f"{type(exc).__name__}: {exc}")

threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
for t in threads:
    t.start()
for t in threads:
    t.join(timeout=30)

print(json.dumps({
    "hook_calls": hook_calls,
    "installed": local_guard.installed,
    "errors": errors,
}))
"""
    payload = _run(project_root, tmp_path, script)
    assert payload["errors"] == []
    assert payload["installed"] is True
    assert payload["hook_calls"] == 1
