"""Certificate-first Gap Ladder with exact rational bounds and negative-control checks.

Design principles:
* Zero floating-point numbers anywhere in claim bounds or certificate digests; all
  quantitative probabilities are exact rational Fraction pairs (numerator, denominator).
* Separates verified facts into honest cryptographic tiers:
  1. 'unconditional'      -- information-theoretic security (holds regardless of BQP/NP compute)
  2. 'post_bqp_hardness'  -- structure-free >=256-bit hash / symmetric / PQ-hybrid primitives
  3. 'bqp_exposed'        -- classical algebraic primitives vulnerable to Shor / low bit-width Grover
* Negative Control Gate: verification optionally runs an automated single-bit flip check
  on a cloned certificate to prove verification actually rejects tampered evidence.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Final, Mapping

from tauhaulity.defense.it_mac import (
    OneTimeKeyLedger,
    OneTimeKeyMaterial,
    WegmanCarterMac,
)

ASSUMPTION_TIERS: Final[frozenset[str]] = frozenset(
    {"unconditional", "post_bqp_hardness", "bqp_exposed"}
)


class NegativeControlError(AssertionError):
    """Raised when a negative-control mutation unexpectedly verifies as valid."""


@dataclass(frozen=True, slots=True)
class GapClaim:
    """One finite verified claim paired with its honest surviving assumption gap."""

    claim_id: str
    statement: str
    assumption_tier: str
    bound_numerator: int
    bound_denominator: int
    verified: bool
    evidence: str
    open_assumption: str

    def __post_init__(self) -> None:
        if self.assumption_tier not in ASSUMPTION_TIERS:
            raise ValueError(f"invalid assumption_tier {self.assumption_tier!r}")
        if self.bound_denominator <= 0:
            raise ValueError("bound_denominator must be strictly positive")

    @property
    def bound_fraction(self) -> Fraction:
        return Fraction(self.bound_numerator, self.bound_denominator)

    def as_dict(self) -> dict[str, object]:
        return {
            "claim_id": self.claim_id,
            "statement": self.statement,
            "assumption_tier": self.assumption_tier,
            "bound": [int(self.bound_numerator), int(self.bound_denominator)],
            "verified": bool(self.verified),
            "evidence": self.evidence,
            "open_assumption": self.open_assumption,
        }


@dataclass
class GapLadder:
    """Collection of explicit cryptographic & containment claims ordered by tier."""

    claims: list[GapClaim] = field(default_factory=list)

    def add(self, claim: GapClaim) -> "GapLadder":
        self.claims.append(claim)
        return self

    def by_tier(self, tier: str) -> list[GapClaim]:
        if tier not in ASSUMPTION_TIERS:
            raise ValueError(f"unknown tier {tier!r}")
        return [c for c in self.claims if c.assumption_tier == tier]

    def summary_counts(self) -> dict[str, int]:
        return {
            "total": len(self.claims),
            "unconditional": len(self.by_tier("unconditional")),
            "post_bqp_hardness": len(self.by_tier("post_bqp_hardness")),
            "bqp_exposed": len(self.by_tier("bqp_exposed")),
            "verified": sum(1 for c in self.claims if c.verified),
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "counts": self.summary_counts(),
            "claims": [c.as_dict() for c in self.claims],
        }


def _canonical_bytes(body: Mapping[str, object]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


@dataclass(frozen=True, slots=True)
class DefenseCertificate:
    """Tamper-evident finite certificate stamped by SHA-512 + BLAKE2b-512 + optional IT-MAC."""

    kind: str
    subject: str
    payload: dict[str, object]
    sha512_hex: str
    blake2b_512_hex: str
    it_mac_hex: str = ""
    it_key_id: str = ""

    @classmethod
    def issue(
        cls,
        kind: str,
        subject: str,
        payload: Mapping[str, object],
        *,
        it_key: OneTimeKeyMaterial | None = None,
        mac_engine: WegmanCarterMac | None = None,
    ) -> "DefenseCertificate":
        body = {"kind": str(kind), "subject": str(subject), "payload": dict(payload)}
        raw = _canonical_bytes(body)
        s512 = hashlib.sha512(b"tauhaulity-cert-sha512\x00" + raw).hexdigest()
        b512 = hashlib.blake2b(raw, digest_size=64, person=b"tauhaulity-cert").hexdigest()
        if it_key is not None:
            engine = mac_engine or WegmanCarterMac(OneTimeKeyLedger())
            tag = engine.sign(it_key, raw, aad=kind.encode("utf-8"))
            it_hex = tag.hex()
            kid = it_key.key_id
        else:
            it_hex = ""
            kid = ""
        return cls(
            kind=str(kind),
            subject=str(subject),
            payload=dict(payload),
            sha512_hex=s512,
            blake2b_512_hex=b512,
            it_mac_hex=it_hex,
            it_key_id=kid,
        )

    def verify(
        self,
        *,
        it_key: OneTimeKeyMaterial | None = None,
        run_negative_control: bool = True,
    ) -> bool:
        """Recompute digests and optionally run negative-control bit-flip rejection test."""
        body = {"kind": self.kind, "subject": self.subject, "payload": self.payload}
        raw = _canonical_bytes(body)
        exp_s512 = hashlib.sha512(b"tauhaulity-cert-sha512\x00" + raw).hexdigest()
        exp_b512 = hashlib.blake2b(raw, digest_size=64, person=b"tauhaulity-cert").hexdigest()
        valid = hmac.compare_digest(exp_s512, self.sha512_hex) and hmac.compare_digest(
            exp_b512, self.blake2b_512_hex
        )
        if self.it_mac_hex:
            if it_key is None or it_key.key_id != self.it_key_id:
                valid = False
            else:
                try:
                    raw_tag = bytes.fromhex(self.it_mac_hex)
                except ValueError:
                    valid = False
                else:
                    valid = valid and WegmanCarterMac.verify(
                        it_key, raw, raw_tag, aad=self.kind.encode("utf-8")
                    )

        if valid and run_negative_control:
            # Flip 1 bit of canonical body and verify neither digest nor IT-MAC validates.
            mutated = bytearray(raw)
            mutated[0] ^= 0x01
            bad_raw = bytes(mutated)
            bad_s512 = hashlib.sha512(b"tauhaulity-cert-sha512\x00" + bad_raw).hexdigest()
            bad_b512 = hashlib.blake2b(bad_raw, digest_size=64, person=b"tauhaulity-cert").hexdigest()
            if hmac.compare_digest(bad_s512, self.sha512_hex) or hmac.compare_digest(
                bad_b512, self.blake2b_512_hex
            ):
                raise NegativeControlError("negative control hash accepted mutated payload")
            if self.it_mac_hex and it_key is not None:
                raw_tag = bytes.fromhex(self.it_mac_hex)
                if WegmanCarterMac.verify(
                    it_key, bad_raw, raw_tag, aad=self.kind.encode("utf-8")
                ):
                    raise NegativeControlError("negative control IT-MAC accepted mutated payload")
        return valid
