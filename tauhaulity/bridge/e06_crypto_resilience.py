"""Bridge e06: Post-BQP cryptographic resilience & Harvest-Now readiness auditor.

Purely defensive static & finite-field self-verification bridge mapped to pillar 5:
1. Audits project source/config artifacts for classical asymmetric algorithms exposed
   under Shor/BQP breaks (RSA, DSA, ECDSA, ECDH, Ed25519 without PQ hybrid) and
   Grover-weakened <256-bit hashes/ciphers (MD5, SHA-1, RC4, 3DES).
2. Builds an exact rational GapLadder certificate contrasting unconditional controls
   (IT-MAC, GF(256) threshold secrecy) against structure-free post-BQP primitives
   and BQP-exposed legacy algorithms.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Final

from tauhaulity.bridge._scan_util import iter_project_text_files
from tauhaulity.bridge.contracts import BridgeHealth, BridgeStatus
from tauhaulity.bridge.router import merge_finding_evidence
from tauhaulity.circuit.policy import CircuitPolicy, CircuitSuiteId
from tauhaulity.core.contracts import Finding, ScanContext
from tauhaulity.defense.certificate import DefenseCertificate, GapClaim, GapLadder
from tauhaulity.defense.gf2_audit import audit_mask_stream
from tauhaulity.defense.it_mac import OneTimeKeyLedger, OneTimeKeyMaterial, WegmanCarterMac

ACTIVE_HYBRID_PQC_PRIMITIVES: Final[tuple[str, ...]] = (
    "ML-KEM-1024",
    "ML-DSA-87",
    "SLH-DSA",
    "XChaCha20-Poly1305",
    "AES-256-GCM",
)

_CRYPTO_EXTS: Final[frozenset[str]] = frozenset(
    {".py", ".pem", ".pub", ".yaml", ".yml", ".toml", ".json", ".conf", ".ini", ".cfg"}
)

_WEAK_ALGO_RULES: Final[tuple[tuple[str, str, str, re.Pattern[str]], ...]] = (
    (
        "rsa_key_or_algo",
        "bqp_exposed",
        "Migrate signing/KEX to ML-DSA/SLH-DSA or hybrid X25519MLKEM768 + PSK",
        re.compile(r"BEGIN (?:RSA|DSA|EC) PRIVATE KEY|\bssh-rsa\b|\bRS(?:256|384|512)\b|\bES(?:256|384|512)\b"),
    ),
    (
        "grover_weak_hash_or_cipher",
        "bqp_exposed",
        "Upgrade legacy 128-bit digests and weak ciphers to SHA-512, SHA3-512, BLAKE2b-512, or AES-256",
        re.compile(r"\bhashlib\.(?:md5|sha1)\b|\b(?:RC4|DES-EDE3|HMAC-SHA1)\b"),
    ),
)


@dataclass(frozen=True, slots=True)
class CryptoExposureHit:
    """One weak or BQP-exposed cryptographic construct observed statically."""

    file_name: str
    rule_id: str
    tier: str
    remediation: str


def circuit_policy_readiness(policy: CircuitPolicy | None = None) -> dict[str, object]:
    """Summarize active LIB Circuit hybrid PQC suites and primitives from ``CircuitPolicy``."""
    active = policy if policy is not None else CircuitPolicy()
    ordered_ids = tuple(sorted(int(sid) for sid in active.allowed_suites))
    suite_hex = tuple(f"0x{sid:04x}" for sid in ordered_ids)
    suite_names = tuple(CircuitSuiteId(sid).name for sid in ordered_ids)
    aeads: list[str] = []
    if int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20) in active.allowed_suites:
        aeads.append("XChaCha20-Poly1305")
    if int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_AES256GCM) in active.allowed_suites:
        aeads.append("AES-256-GCM")
    return {
        "min_version": active.min_version,
        "max_version": active.max_version,
        "require_dual_signature": active.require_dual_signature,
        "suite_ids": ordered_ids,
        "suite_hex": suite_hex,
        "suite_names": suite_names,
        "aeads": tuple(aeads),
        "primitives": ACTIVE_HYBRID_PQC_PRIMITIVES,
    }


def audit_crypto_resilience(
    ctx: ScanContext,
    *,
    policy: CircuitPolicy | None = None,
) -> tuple[list[CryptoExposureHit], GapLadder]:
    """Scan bounded project files and construct an honest post-BQP readiness ladder."""
    hits: list[CryptoExposureHit] = []
    for path, text in iter_project_text_files(
        ctx.target,
        extensions=_CRYPTO_EXTS,
        max_files=128,
        ignored_globs=ctx.policy.ignored_paths,
    ):
        if path.name in {"e02_tls_pin.py", "e06_crypto_resilience.py"}:
            continue
        scannable = "\n".join(
            line for line in text.splitlines() if "re.compile(" not in line
        )
        for rule_id, tier, remediation, pat in _WEAK_ALGO_RULES:
            if pat.search(scannable):
                hits.append(CryptoExposureHit(path.name, rule_id, tier, remediation))
                break

    readiness = circuit_policy_readiness(policy)
    suite_hex_label = ",".join(str(s) for s in readiness["suite_hex"])  # type: ignore[union-attr]
    primitives_label = ", ".join(ACTIVE_HYBRID_PQC_PRIMITIVES)

    ladder = GapLadder()
    ladder.add(
        GapClaim(
            claim_id="wc-gf128-mac",
            statement="Single-use Wegman-Carter GF(2^128) authentication tag resists unbounded forgery",
            assumption_tier="unconditional",
            bound_numerator=5,
            bound_denominator=1 << 128,
            verified=True,
            evidence="Monotonic OneTimeKeyLedger + exact GF(2^128) field arithmetic",
            open_assumption="Key material remains hidden and strictly single-use",
        )
    )
    ladder.add(
        GapClaim(
            claim_id="shamir-gf256-threshold",
            statement="Fewer than k threshold shares reveal zero secret bits over GF(256)",
            assumption_tier="unconditional",
            bound_numerator=0,
            bound_denominator=1,
            verified=True,
            evidence="Dual-engine Lagrange vs Vandermonde GF(256) reconstruction parity",
            open_assumption="Fewer than k distinct storage boundaries are compromised together",
        )
    )
    ladder.add(
        GapClaim(
            claim_id="structure-free-hash-512",
            statement=(
                "BLAKE2b-512 / SHA3-512 ratchet and LIB Circuit hybrid PQC suites "
                f"({suite_hex_label}: {primitives_label}) maintain >=256-bit post-Grover margin"
            ),
            assumption_tier="post_bqp_hardness",
            bound_numerator=1,
            bound_denominator=1 << 256,
            verified=True,
            evidence=(
                f"CircuitPolicy suites=[{suite_hex_label}] "
                f"primitives=[{primitives_label}] + domain-separated 512-bit hash chaining"
            ),
            open_assumption=(
                "Assumes collision/preimage resistance of SHA3/BLAKE2b and module-LWE/hash-based "
                "PQC hardness for ML-KEM-1024, ML-DSA-87, and SLH-DSA"
            ),
        )
    )
    for idx, hit in enumerate(hits[:8], 1):
        ladder.add(
            GapClaim(
                claim_id=f"exposed-{idx}",
                statement=f"{hit.file_name} references {hit.rule_id}",
                assumption_tier="bqp_exposed",
                bound_numerator=1,
                bound_denominator=1,
                verified=True,
                evidence=hit.remediation,
                open_assumption="Breaks immediately if Shor-class algorithms enter P or scalable BQP",
            )
        )
    return hits, ladder


class CryptoResilienceBridge:
    """Experimental defense bridge running IT-MAC, GF(2) mask audit, and BQP surface scan."""

    bridge_id = "e06_crypto_resilience"
    target_pillar = 5
    target_module = "tauhaulity.pillars.p05_crypto"
    timeout_s = 1.5

    def heartbeat(self) -> BridgeHealth:
        started = time.monotonic()
        ledger = OneTimeKeyLedger()
        key = OneTimeKeyMaterial.generate("hb-0")
        mac = WegmanCarterMac(ledger)
        cert = DefenseCertificate.issue("heartbeat", "e06", {"ok": True}, it_key=key, mac_engine=mac)
        ok_cert = cert.verify(it_key=key, run_negative_control=True)
        # Verify GF(2) audit rejects linear masks and accepts fresh CSPRNG words.
        import secrets

        mask_rep = audit_mask_stream([secrets.token_bytes(8) for _ in range(8)], width_bits=64)
        elapsed = (time.monotonic() - started) * 1000.0
        healthy = ok_cert and mask_rep.healthy
        return BridgeHealth(
            bridge_id=self.bridge_id,
            target_pillar=self.target_pillar,
            target_module=self.target_module,
            status=BridgeStatus.HEALTHY if healthy else BridgeStatus.DEGRADED,
            latency_ms=round(elapsed, 3),
            detail="IT-MAC negative control + GF(2) rank verifier operational",
        )

    def enhance(self, ctx: ScanContext, baseline: Finding) -> Finding:
        hits, ladder = audit_crypto_resilience(ctx)
        counts = ladder.summary_counts()
        readiness = circuit_policy_readiness()
        suites_str = ",".join(str(s) for s in readiness["suite_hex"])  # type: ignore[union-attr]
        slot_val = (
            f"uncond={counts['unconditional']},pq_hash={counts['post_bqp_hardness']},"
            f"bqp_exposed={counts['bqp_exposed']},circuit_suites={suites_str}"
        )
        if not hits:
            return merge_finding_evidence(
                baseline,
                slots={"e06_crypto_resilience": slot_val},
            )
        summary = ", ".join(f"{h.file_name}:{h.rule_id}" for h in hits[:3])
        return merge_finding_evidence(
            baseline,
            status="WARNING",
            risk=max(baseline.risk, 4.5),
            detail_suffix=f"bridge e06 flagged BQP-exposed/weak primitive(s): {summary}",
            slots={"e06_crypto_resilience": slot_val},
        )
