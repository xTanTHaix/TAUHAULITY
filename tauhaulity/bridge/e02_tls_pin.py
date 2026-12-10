"""Bridge e02: TLS handshake/SPKI pin audit and PQ-hybrid readiness checker."""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tauhaulity.bridge._scan_util import iter_project_text_files
from tauhaulity.bridge.contracts import BridgeHealth, BridgeStatus
from tauhaulity.bridge.router import merge_finding_evidence
from tauhaulity.circuit.policy import CircuitPolicy, CircuitSuiteId
from tauhaulity.core.contracts import Finding, ScanContext

_TLS_CFG_EXTS: Final[frozenset[str]] = frozenset({".py", ".yaml", ".yml", ".toml", ".json", ".conf", ".ini"})
_WEAK_TLS_RE: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("tls_v1_or_ssl", re.compile(r"\b(PROTOCOL_TLSv1(?:_1)?|PROTOCOL_SSLv[23]|TLSv1\.0|TLSv1\.1)\b")),
    ("cert_none", re.compile(r"\bCERT_NONE\b")),
    ("weak_cipher", re.compile(r"\b(RC4|DES-CBC3|EXPORT|NULL-MD5|NULL-SHA)\b")),
)
PQ_HYBRID_GROUP_MARKERS: Final[tuple[str, ...]] = (
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "mlkem",
    "kyber",
)
_POST_GROVER_MIN_BITS: Final[int] = 256


@dataclass(frozen=True, slots=True)
class TlsAuditRecord:
    """Outcome of one TLS peer probe."""

    host: str
    port: int
    tls_version: str
    cipher_name: str
    cipher_bits: int
    cert_sha256: str
    pin_matched: bool | None
    pq_ready: bool
    warning: str = ""
    key_exchange_group: str = ""


@dataclass(frozen=True, slots=True)
class TlsCircuitAlignment:
    """Alignment report comparing a TLS handshake record against LIB Circuit policy."""

    aligned: bool
    tls_version: str
    cipher_name: str
    cipher_bits: int
    key_exchange_group: str
    pq_hybrid_group: bool
    post_grover_256: bool
    circuit_suites: tuple[str, ...]
    issues: tuple[str, ...]


def is_pq_hybrid_group(group_or_cipher: str) -> bool:
    """Return True when a TLS key-exchange group or cipher indicates PQ-hybrid KEM."""
    normalized = group_or_cipher.strip().lower().replace("-", "").replace("_", "")
    if not normalized:
        return False
    return any(marker in normalized for marker in PQ_HYBRID_GROUP_MARKERS)


def check_tls_circuit_alignment(
    record: TlsAuditRecord,
    *,
    policy: CircuitPolicy | None = None,
    require_pq_group: bool = False,
) -> TlsCircuitAlignment:
    """Evaluate whether ``record`` meets TLS 1.3 post-Grover & ``CircuitPolicy`` standards."""
    active_policy = policy if policy is not None else CircuitPolicy()
    suite_names = tuple(
        CircuitSuiteId(sid).name for sid in sorted(active_policy.allowed_suites)
    )
    pq_group = is_pq_hybrid_group(record.key_exchange_group) or is_pq_hybrid_group(record.cipher_name)
    post_grover = record.cipher_bits >= _POST_GROVER_MIN_BITS

    issues: list[str] = []
    if record.tls_version != "TLSv1.3":
        issues.append(f"tls version {record.tls_version!r} is below TLSv1.3")
    if not post_grover:
        issues.append(
            f"cipher strength {record.cipher_bits} bits is below {_POST_GROVER_MIN_BITS}-bit post-Grover threshold"
        )
    if record.pin_matched is False:
        issues.append("certificate SHA-256 pin drift detected")
    if require_pq_group and not pq_group:
        issues.append("negotiated key-exchange group is not PQ-hybrid (expected X25519MLKEM768 / MLKEM)")

    aligned = not issues and bool(suite_names)
    return TlsCircuitAlignment(
        aligned=aligned,
        tls_version=record.tls_version,
        cipher_name=record.cipher_name,
        cipher_bits=record.cipher_bits,
        key_exchange_group=record.key_exchange_group,
        pq_hybrid_group=pq_group,
        post_grover_256=post_grover,
        circuit_suites=suite_names,
        issues=tuple(issues),
    )


def _extract_tls_group(tls_sock: ssl.SSLSocket) -> str:
    """Best-effort inspection of negotiated TLS key-exchange group when exposed by SSLSocket."""
    group_fn = getattr(tls_sock, "group", None)
    if callable(group_fn):
        try:
            value = group_fn()
            if isinstance(value, str):
                return value
        except (OSError, ssl.SSLError, ValueError):
            pass
    return ""


def audit_tls_endpoint(
    host: str,
    port: int = 443,
    *,
    expected_sha256: str | None = None,
    timeout_s: float = 2.0,
    cafile: str | Path | None = None,
    ssl_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
) -> TlsAuditRecord:
    """Inspect a live TLS peer certificate, cipher suite, and PQ-hybrid readiness safely."""
    if ssl_context is not None:
        ctx = ssl_context
    else:
        ctx = ssl.create_default_context(cafile=str(cafile) if cafile is not None else None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    sni_host = server_hostname if server_hostname is not None else host
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni_host) as tls:
            der = tls.getpeercert(binary_form=True) or b""
            ver = tls.version() or "unknown"
            cipher = tls.cipher() or ("unknown", "", 0)
            kex_group = _extract_tls_group(tls)
            digest = hashlib.sha256(der).hexdigest() if der else ""
            matched = (digest.lower() == expected_sha256.lower()) if expected_sha256 and digest else None
            bits = int(cipher[2] or 0)
            warn = ""
            if matched is False:
                warn = "certificate SHA-256 pin drift detected"
            elif bits < _POST_GROVER_MIN_BITS:
                warn = f"cipher strength {bits} bits (< {_POST_GROVER_MIN_BITS}-bit post-Grover threshold)"
            pq = ver == "TLSv1.3" and bits >= _POST_GROVER_MIN_BITS
            return TlsAuditRecord(
                host=host,
                port=port,
                tls_version=ver,
                cipher_name=str(cipher[0]),
                cipher_bits=bits,
                cert_sha256=digest,
                pin_matched=matched,
                pq_ready=pq,
                warning=warn,
                key_exchange_group=kex_group,
            )


class PinStore:
    """Persist and verify SHA-256 certificate pin fingerprints against MITM drift."""

    def __init__(self, pins: dict[str, str] | None = None) -> None:
        self._pins: dict[str, str] = {k.lower(): v.lower() for k, v in (pins or {}).items()}

    def verify_or_record(self, host: str, cert_sha256: str) -> tuple[bool, str]:
        """Return (ok, reason). False when a previously pinned host changed its cert."""
        key = host.strip().lower()
        fp = cert_sha256.strip().lower()
        if not key or not fp:
            return False, "missing host or fingerprint"
        prior = self._pins.get(key)
        if prior is None:
            self._pins[key] = fp
            return True, "recorded initial SPKI/cert pin"
        if prior == fp:
            return True, "pin verified unchanged"
        return False, f"pin drift for {key}: expected {prior[:16]}..., got {fp[:16]}..."

    def export_pins(self) -> dict[str, str]:
        return dict(self._pins)


class TlsPinBridge:
    """Experimental bridge scanning static TLS policies offline without touching network."""

    bridge_id = "e02_tls_pin"
    target_pillar = 5
    target_module = "tauhaulity.pillars.p05_crypto"
    timeout_s = 1.5

    def heartbeat(self) -> BridgeHealth:
        started = time.monotonic()
        ctx = ssl.create_default_context()
        policy = CircuitPolicy()
        sample = TlsAuditRecord(
            host="localhost",
            port=443,
            tls_version="TLSv1.3",
            cipher_name="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
            cert_sha256="0" * 64,
            pin_matched=True,
            pq_ready=True,
            key_exchange_group="X25519MLKEM768",
        )
        alignment = check_tls_circuit_alignment(sample, policy=policy, require_pq_group=True)
        ok = ctx.minimum_version >= ssl.TLSVersion.TLSv1_2 and alignment.aligned
        elapsed = (time.monotonic() - started) * 1000.0
        return BridgeHealth(
            bridge_id=self.bridge_id,
            target_pillar=self.target_pillar,
            target_module=self.target_module,
            status=BridgeStatus.HEALTHY if ok else BridgeStatus.DEGRADED,
            latency_ms=round(elapsed, 3),
            detail=(
                f"TLS default min_version={ctx.minimum_version.name}; "
                f"circuit_suites={len(alignment.circuit_suites)}"
            ),
        )

    def enhance(self, ctx: ScanContext, baseline: Finding) -> Finding:
        hits: list[str] = []
        for path, text in iter_project_text_files(
            ctx.target,
            extensions=_TLS_CFG_EXTS,
            max_files=128,
            ignored_globs=ctx.policy.ignored_paths,
        ):
            if path.name in {"e02_tls_pin.py", "e06_crypto_resilience.py"}:
                continue
            scannable = "\n".join(
                line for line in text.splitlines() if "re.compile(" not in line
            )
            for kind, pat in _WEAK_TLS_RE:
                if pat.search(scannable):
                    hits.append(f"{path.name}:{kind}")
                    break
        if not hits:
            return merge_finding_evidence(
                baseline,
                slots={"e02_tls_pin": "no legacy TLS/cipher disables detected statically"},
            )
        return merge_finding_evidence(
            baseline,
            status="WARNING",
            risk=max(baseline.risk, 5.0),
            detail_suffix=f"bridge e02 found weak TLS/cipher pattern(s): {', '.join(hits[:4])}",
            slots={"e02_tls_pin": ",".join(hits[:6])},
        )
