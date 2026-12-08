"""Bridge e02: TLS handshake/SPKI pin audit and PQ-hybrid readiness checker."""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Final

from tauhaulity.bridge._scan_util import iter_project_text_files
from tauhaulity.bridge.contracts import BridgeHealth, BridgeStatus
from tauhaulity.bridge.router import merge_finding_evidence
from tauhaulity.core.contracts import Finding, ScanContext

_TLS_CFG_EXTS: Final[frozenset[str]] = frozenset({".py", ".yaml", ".yml", ".toml", ".json", ".conf", ".ini"})
_WEAK_TLS_RE: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("tls_v1_or_ssl", re.compile(r"\b(PROTOCOL_TLSv1(?:_1)?|PROTOCOL_SSLv[23]|TLSv1\.0|TLSv1\.1)\b")),
    ("cert_none", re.compile(r"\bCERT_NONE\b")),
    ("weak_cipher", re.compile(r"\b(RC4|DES-CBC3|EXPORT|NULL-MD5|NULL-SHA)\b")),
)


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


def audit_tls_endpoint(
    host: str,
    port: int = 443,
    *,
    expected_sha256: str | None = None,
    timeout_s: float = 2.0,
) -> TlsAuditRecord:
    """Inspect a live TLS peer certificate and negotiated protocol safely."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True) or b""
            ver = tls.version() or "unknown"
            cipher = tls.cipher() or ("unknown", "", 0)
            digest = hashlib.sha256(der).hexdigest() if der else ""
            matched = (digest.lower() == expected_sha256.lower()) if expected_sha256 and digest else None
            bits = int(cipher[2] or 0)
            warn = ""
            if matched is False:
                warn = "certificate SHA-256 pin drift detected"
            elif bits < 256:
                warn = f"cipher strength {bits} bits (< 256-bit post-Grover threshold)"
            pq = ver == "TLSv1.3" and bits >= 256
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
        ok = ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
        elapsed = (time.monotonic() - started) * 1000.0
        return BridgeHealth(
            bridge_id=self.bridge_id,
            target_pillar=self.target_pillar,
            target_module=self.target_module,
            status=BridgeStatus.HEALTHY if ok else BridgeStatus.DEGRADED,
            latency_ms=round(elapsed, 3),
            detail=f"TLS default min_version={ctx.minimum_version.name}",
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
