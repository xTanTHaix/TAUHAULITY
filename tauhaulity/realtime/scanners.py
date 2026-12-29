"""Trigger-routed scanner adapters.

One filesystem write must not trigger a full tree walk. Each adapter here answers
a narrow question about a single target, imports its underlying pillar or tool
lazily on first use, and returns signals the confidence engine can score.

The lazy import matters for memory: an embedder that only wants the runtime hook
should not pay for the supply chain scanners, and a Rust host that only uses the
C ABI should not pay for any of this at all.
"""

from __future__ import annotations

import io
import os
import pickletools
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Final

from tauhaulity.realtime.confidence import Signal
from tauhaulity.realtime.events import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
)

#: Suffixes whose presence changes the answer for a single file write.
ARCHIVE_SUFFIXES: Final[frozenset[str]] = frozenset({".whl", ".zip", ".tar", ".gz", ".tgz"})
BYTECODE_SUFFIXES: Final[frozenset[str]] = frozenset({".pyc", ".pyo"})
PICKLE_SUFFIXES: Final[frozenset[str]] = frozenset({".pkl", ".pickle", ".joblib"})
NATIVE_SUFFIXES: Final[frozenset[str]] = frozenset({".so", ".pyd", ".dll", ".dylib"})
MANIFEST_NAMES: Final[frozenset[str]] = frozenset(
    {
        "requirements.txt",
        "requirements-dev.txt",
        "pyproject.toml",
        "pipfile",
        "poetry.lock",
        "uv.lock",
        "setup.py",
        "setup.cfg",
    }
)
STARTUP_NAMES: Final[frozenset[str]] = frozenset({"sitecustomize.py", "usercustomize.py"})


@dataclass(frozen=True, slots=True)
class ScanOutcome:
    """Result of one targeted scan.

    Attributes:
        signals: Evidence the scan produced.
        scanned: True when the target was actually examined.
        skipped: Reason the scan did not run, empty when it ran.
        bytes_read: Payload bytes examined, for the resource budget.
    """

    signals: tuple[Signal, ...] = ()
    scanned: bool = False
    skipped: str = ""
    bytes_read: int = 0


def _suffix(name: str) -> str:
    """Return the lowercased suffix of a file name."""

    return os.path.splitext(name)[1].lower()


#: Pickle opcode names that resolve callables or construct objects.
_EXEC_PICKLE_OPCODE_NAMES: Final[frozenset[str]] = frozenset(
    {"GLOBAL", "STACK_GLOBAL", "REDUCE", "BUILD", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX"}
)


def inspect_pickle_exec_opcodes(payload: bytes) -> tuple[bool, int]:
    """Parse pickle instructions safely without executing code.

    Handles protocol 0 through 5 (including streams without a leading PROTO
    opcode) and inspects decoded opcodes rather than raw bytes so ordinary
    string literals containing letters like ``'o'`` do not trigger false alarms.

    Returns:
        ``(looks_like_pickle, exec_opcode_count)``.
    """

    if not payload:
        return False, 0
    is_proto2_plus = len(payload) >= 2 and payload[0] == 0x80 and payload[1] <= 5
    exec_count = 0
    seen_ops = 0
    try:
        for opcode, _arg, _pos in pickletools.genops(io.BytesIO(payload)):
            seen_ops += 1
            if opcode.name in _EXEC_PICKLE_OPCODE_NAMES:
                exec_count += 1
            if opcode.name == "STOP":
                return True, exec_count
    except (ValueError, IndexError, KeyError, StopIteration):
        # Truncated or malformed streams are only treated as pickle if they
        # opened with a valid PROTO header or yielded executable opcodes.
        if is_proto2_plus and seen_ops > 0:
            return True, exec_count
        return False, 0
    if is_proto2_plus and seen_ops > 0:
        return True, exec_count
    return False, 0


def _read_bounded(path: Path, limit: int) -> tuple[bytes | None, str]:
    """Read at most ``limit`` bytes from ``path``, failing cleanly if larger."""

    try:
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        return None, f"read failed: {exc}"
    if len(data) > limit:
        return None, f"larger than {limit} bytes"
    return data, ""


class TriageScanner:
    """Single pass native triage over one file.

    This is the cheapest scanner and the first one every filesystem trigger runs.
    It reads at most `max_file_bytes` and never walks a directory.
    """

    def __init__(self, *, max_file_bytes: int = 2 * 1024 * 1024) -> None:
        if isinstance(max_file_bytes, bool) or not isinstance(max_file_bytes, int):
            raise ValueError("max_file_bytes must be an integer")
        if max_file_bytes <= 0:
            raise ValueError("max_file_bytes must be positive")
        self._max_file_bytes = max_file_bytes

    @property
    def max_file_bytes(self) -> int:
        """Per file byte ceiling."""

        return self._max_file_bytes

    def scan(self, path: Path) -> ScanOutcome:
        """Triage one file.

        Parameters:
            path: Absolute path to examine.

        Returns:
            The triage signals, or a skip reason when the file is unreadable,
            oversized, a symlink, or not a regular file.
        """

        try:
            if path.is_symlink() or not path.is_file():
                return ScanOutcome(skipped="not a regular file")
            size = path.stat().st_size
        except OSError as exc:
            return ScanOutcome(skipped=f"stat failed: {exc}")
        if size > self._max_file_bytes:
            return ScanOutcome(skipped=f"larger than {self._max_file_bytes} bytes")
        payload, read_error = _read_bounded(path, self._max_file_bytes)
        if payload is None:
            return ScanOutcome(skipped=read_error)

        from tauhaulity.primitives.loader import get_engine
        from tauhaulity.realtime.confidence import signals_from_triage

        engine = get_engine()
        # The digest is deliberately skipped here: this adapter only needs the
        # flags and the entropy, and the crate's dependency free SHA-256 runs at a
        # quarter of the hashlib rate. Callers that need a digest compute it with
        # hashlib, which is faster and already a project dependency.
        summary = engine.triage_buffer(payload, with_digest=False)
        if summary is None:
            # Native tier unavailable: fall back to the pure Python measurement
            # rather than reporting a clean file. A missing backend is not
            # evidence of safety.
            from tauhaulity.core.entropy import fast_shannon_entropy

            signals: list[Signal] = []
            entropy = fast_shannon_entropy(payload)
            if entropy >= 7.2:
                signals.append(
                    Signal(
                        name="high_entropy_window",
                        family="entropy_profiles",
                        weight=0.45,
                        detail=f"entropy {entropy:.2f} bits per byte",
                        severity=SEVERITY_MEDIUM,
                    )
                )
            return ScanOutcome(signals=tuple(signals), scanned=True, bytes_read=len(payload))

        flags = summary.flags
        if flags & (1 << 6):  # Verify raw-byte FLAG_PICKLE_EXEC with opcode parsing.
            is_pkl, exec_count = inspect_pickle_exec_opcodes(payload)
            if not (is_pkl and exec_count > 0):
                flags &= ~(1 << 6)
        signals = signals_from_triage(
            flags=flags,
            entropy=summary.entropy,
            max_window_entropy=summary.max_window_entropy,
        )
        return ScanOutcome(signals=tuple(signals), scanned=True, bytes_read=len(payload))


class PickleScanner:
    """Structural check for a dangerous pickle stream.

    The triage flags already catch the opcode shape, but a `.pkl` file with a
    benign header and a late `REDUCE` would slip past a 64 KiB opcode window. This
    scanner parses the whole stream for the opcodes that can execute code, which
    is cheap because the parse is a byte scan, not a deserialisation.
    """

    #: Opcodes that resolve a callable or build an object.
    _EXEC_OPCODES: Final[frozenset[int]] = frozenset(
        {
            ord("c"),  # GLOBAL
            ord("R"),  # REDUCE
            ord("b"),  # BUILD
            ord("i"),  # INST
            ord("o"),  # OBJ
            ord("\x93"),  # STACK_GLOBAL
            ord("\x81"),  # NEWOBJ
        }
    )

    def scan(self, path: Path, *, max_bytes: int = 8 * 1024 * 1024) -> ScanOutcome:
        """Scan one pickle file for executable opcodes."""

        if _suffix(path.name) not in PICKLE_SUFFIXES:
            return ScanOutcome(skipped="not a pickle suffix")
        try:
            if path.is_symlink() or not path.is_file():
                return ScanOutcome(skipped="not a regular file")
            with path.open("rb") as handle:
                payload = handle.read(max_bytes)
        except OSError as exc:
            return ScanOutcome(skipped=f"read failed: {exc}")

        is_pickle, exec_count = inspect_pickle_exec_opcodes(payload)
        if not is_pickle or exec_count == 0:
            return ScanOutcome(scanned=True, bytes_read=len(payload))
        return ScanOutcome(
            signals=(
                Signal(
                    name="pickle_exec_opcode",
                    family="behavioral_signatures",
                    weight=0.96,
                    detail=f"{exec_count} executable pickle opcode(s) in the stream",
                    severity=SEVERITY_CRITICAL,
                ),
            ),
            scanned=True,
            bytes_read=len(payload),
        )


class StartupPayloadScanner:
    """Detect a `.pth` or `sitecustomize` payload that runs at interpreter start.

    A `.pth` line beginning with `import` executes on every interpreter start in
    that environment. This is the quietest persistence mechanism in the Python
    ecosystem, and it costs one line scan to detect.
    """

    def scan(self, path: Path, *, max_bytes: int = 1024 * 1024) -> ScanOutcome:
        """Scan one startup hook file."""

        name = path.name.lower()
        if not (name.endswith(".pth") or name in STARTUP_NAMES):
            return ScanOutcome(skipped="not a startup payload")
        try:
            if path.is_symlink() or not path.is_file():
                return ScanOutcome(skipped="not a regular file")
            with path.open("rb") as handle:
                payload = handle.read(max_bytes)
        except OSError as exc:
            return ScanOutcome(skipped=f"read failed: {exc}")

        text = payload.decode("utf-8", errors="replace")
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("import ") or stripped.startswith("import\t"):
                return ScanOutcome(
                    signals=(
                        Signal(
                            name="startup_payload_write",
                            family="behavioral_signatures",
                            weight=0.95,
                            detail=f"executable import line in {name}",
                            severity=SEVERITY_CRITICAL,
                        ),
                    ),
                    scanned=True,
                    bytes_read=len(payload),
                )
        return ScanOutcome(scanned=True, bytes_read=len(payload))


class VenvArtifactScanner:
    """Detect tampering with an installed package's RECORD manifest."""

    def scan(self, path: Path) -> ScanOutcome:
        """Scan one file inside a `site-packages` tree against its RECORD."""

        parts = [part.lower() for part in path.parts]
        if "site-packages" not in parts:
            return ScanOutcome(skipped="outside site-packages")
        if path.name.upper() == "RECORD":
            return ScanOutcome(skipped="is the manifest itself")

        # Resolve the enclosing `site-packages` directory and find the exact
        # `.dist-info/RECORD` that lists this relative path.
        sp_index = len(parts) - 1 - parts[::-1].index("site-packages")
        site_packages = Path(*path.parts[: sp_index + 1])
        try:
            relative = path.relative_to(site_packages).as_posix()
        except ValueError:
            return ScanOutcome(skipped="outside site-packages")

        try:
            import base64
            import csv
            import hashlib

            candidates = sorted(site_packages.glob("*.dist-info"))
            if not candidates:
                return ScanOutcome(skipped="no dist-info owner")
            for dist_info in candidates:
                record = dist_info / "RECORD"
                if not record.is_file():
                    continue
                with record.open("r", encoding="utf-8", errors="replace") as handle:
                    for row in csv.reader(handle):
                        if not row or row[0] != relative:
                            continue
                        if len(row) < 3 or not row[1].startswith("sha256="):
                            return ScanOutcome(scanned=True)
                        expected = row[1].split("=", 1)[1]
                        digest = base64.urlsafe_b64encode(hashlib.sha256(path.read_bytes()).digest())
                        actual = digest.decode("ascii").rstrip("=")
                        if actual != expected:
                            return ScanOutcome(
                                signals=(
                                    Signal(
                                        name="record_mismatch",
                                        family="package_and_command_iocs",
                                        weight=0.9,
                                        detail=f"{relative} does not match its RECORD digest",
                                        severity=SEVERITY_HIGH,
                                    ),
                                ),
                                scanned=True,
                            )
                        return ScanOutcome(scanned=True)
        except (OSError, ValueError, KeyError, csv.Error):
            return ScanOutcome(skipped="manifest unreadable")
        return ScanOutcome(scanned=True)


class ManifestScanner:
    """Flag a dependency manifest that declares a known typosquat."""

    def scan(self, path: Path) -> ScanOutcome:
        """Scan one dependency manifest."""

        if path.name.lower() not in MANIFEST_NAMES:
            return ScanOutcome(skipped="not a dependency manifest")
        try:
            from tauhaulity.tools.dep_audit import audit_dependencies

            report = audit_dependencies(path.parent)
        except (ImportError, OSError, ValueError, RuntimeError) as exc:
            return ScanOutcome(skipped=f"dep audit failed: {type(exc).__name__}")
        kinds = {getattr(finding, "kind", "") for finding in getattr(report, "findings", ())}
        if kinds & {"typosquat", "suspicious_name"}:
            return ScanOutcome(
                signals=(
                    Signal(
                        name="typosquat_dependency",
                        family="package_and_command_iocs",
                        weight=0.85,
                        detail=str(getattr(report, "detail", ""))[:160],
                        severity=SEVERITY_HIGH,
                    ),
                ),
                scanned=True,
            )
        return ScanOutcome(scanned=True)


class ArtifactScanner:
    """Thin adapter over the existing static artifact scanner.

    The pillar six scanner already knows how to judge a Python file for
    dangerous API use and unsafe deserialisation. Re-implementing any of that
    here would create a second set of rules that could disagree with the dossier.
    """

    def __init__(self, *, max_file_bytes: int = 2 * 1024 * 1024) -> None:
        self._max_file_bytes = max_file_bytes
        self._impl: Callable[[Path], Any] | None = None

    def scan(self, path: Path) -> ScanOutcome:
        """Scan one source file for dangerous constructs."""

        if _suffix(path.name) not in {".py", ".pyw"}:
            return ScanOutcome(skipped="not a Python source file")
        raw, read_error = _read_bounded(path, self._max_file_bytes)
        if raw is None:
            return ScanOutcome(skipped=read_error)

        try:
            from tauhaulity.tools.artifact_scan import ScanBudget, scan_source_tree
        except ImportError:
            return ScanOutcome(skipped="artifact scanner unavailable")

        try:
            with tempfile.TemporaryDirectory(prefix="tauhaulity-art-") as staging:
                staged_file = Path(staging) / path.name
                staged_file.write_bytes(raw)
                budget = ScanBudget(
                    max_files=1,
                    max_bytes=self._max_file_bytes,
                    max_file_bytes=self._max_file_bytes,
                    max_depth=0,
                )
                report = scan_source_tree(Path(staging), budget=budget)
        except (OSError, ValueError, RuntimeError) as exc:
            return ScanOutcome(skipped=f"artifact scan failed: {type(exc).__name__}")
        findings = list(getattr(report, "findings", ()))
        if not findings:
            return ScanOutcome(scanned=True, bytes_read=len(raw))
        first = findings[0]
        severity = SEVERITY_HIGH if len(findings) > 2 else SEVERITY_MEDIUM
        return ScanOutcome(
            signals=(
                Signal(
                    name="dangerous_api_use",
                    family="behavioral_signatures",
                    weight=0.5 if len(findings) < 3 else 0.7,
                    detail=f"{len(findings)} static finding(s): {getattr(first, 'kind', 'unknown')}",
                    severity=severity,
                ),
            ),
            scanned=True,
            bytes_read=len(raw),
        )


class CommandScanner:
    """Classify a command line for reverse shell and exfiltration shapes."""

    #: Substrings that appear in almost every reverse shell one-liner.
    PATTERNS: Final[tuple[str, ...]] = (
        "/dev/tcp/",
        "nc -e",
        "ncat -e",
        "bash -i >&",
        "sh -i >&",
        "powershell -enc",
        "powershell -e ",
        "socat exec:",
        "python -c 'import socket",
        'python -c "import socket',
        "base64 -d | sh",
        "base64 --decode | sh",
    )

    def scan_text(
        self,
        command: str,
        *,
        patterns: tuple[str, ...] | None = None,
        weight: float = 0.96,
        enabled: bool = True,
    ) -> ScanOutcome:
        """Classify a command string."""

        if not enabled:
            return ScanOutcome(scanned=True)
        active_patterns = self.PATTERNS if patterns is None else patterns
        lowered = command.lower()
        hits = [pattern for pattern in active_patterns if pattern and pattern.lower() in lowered]
        if not hits:
            return ScanOutcome(scanned=True)
        return ScanOutcome(
            signals=(
                Signal(
                    name="reverse_shell_command",
                    family="package_and_command_iocs",
                    weight=float(weight),
                    detail=f"command matches {hits[0]!r}",
                    severity=SEVERITY_CRITICAL,
                ),
            ),
            scanned=True,
        )


class ScannerMatrix:
    """Run the adapters a trigger kind calls for.

    The matrix is the single place that maps a trigger to capabilities, so the
    routing table in the specification has one implementation rather than a
    branch in every caller.
    """

    def __init__(
        self,
        *,
        max_file_bytes: int = 2 * 1024 * 1024,
        include_static: bool = True,
        governor: Any = None,
    ) -> None:
        self.triage = TriageScanner(max_file_bytes=max_file_bytes)
        self.pickle = PickleScanner()
        self.startup = StartupPayloadScanner()
        self.venv = VenvArtifactScanner()
        self.manifest = ManifestScanner()
        self.command = CommandScanner()
        self.artifact = ArtifactScanner(max_file_bytes=max_file_bytes) if include_static else None
        self._governor = governor

    def _run_adapter(self, name: str, adapter: Any, path: Path) -> ScanOutcome:
        if self._governor is not None:
            outcome = self._governor.run_guarded(name, adapter.scan, path)
            if outcome is None:
                return ScanOutcome(skipped=f"{name} adapter isolated")
            return outcome
        return adapter.scan(path)

    def scan_path(self, path: Path, *, trigger: str = "file") -> ScanOutcome:
        """Run every adapter that applies to one path.

        Parameters:
            path: Absolute path to examine.
            trigger: `file` for a filesystem notification, `manual` for an
                explicit scan. A manual scan also runs the static scanner, because
                an operator asking about a specific file expects a full answer.
        """

        signals: list[Signal] = []
        scanned = False
        skipped: list[str] = []
        total_bytes = 0

        adapters = (
            ("triage", self.triage),
            ("pickle", self.pickle),
            ("startup", self.startup),
            ("venv", self.venv),
            ("manifest", self.manifest),
        )
        for name, adapter in adapters:
            outcome = self._run_adapter(name, adapter, path)
            if outcome.scanned:
                scanned = True
            if outcome.skipped:
                skipped.append(outcome.skipped)
            signals.extend(outcome.signals)
            total_bytes += outcome.bytes_read

        if self.artifact is not None and trigger == "manual":
            outcome = self._run_adapter("artifact", self.artifact, path)
            if outcome.scanned:
                scanned = True
            if outcome.skipped:
                skipped.append(outcome.skipped)
            signals.extend(outcome.signals)
            total_bytes += outcome.bytes_read

        # Two adapters can legitimately observe the same evidence: the triage
        # flags and the full pickle parse both see an executable opcode. The
        # confidence engine already de-duplicates by name, but collapsing here
        # keeps the returned evidence list honest about what was distinct.
        unique: list[Signal] = []
        seen: set[str] = set()
        for signal in signals:
            if signal.name in seen:
                continue
            seen.add(signal.name)
            unique.append(signal)

        return ScanOutcome(
            signals=tuple(unique),
            scanned=scanned,
            skipped="" if scanned else "; ".join(skipped) or "no adapter applied",
            bytes_read=total_bytes,
        )
