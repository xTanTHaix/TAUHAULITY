"""Calibrated threat confidence scoring.

The engine has many detectors and each one is individually noisy. Scoring them
separately produces two failure modes: a single weak signal blocks a build, or a
genuinely dangerous chain never crosses a threshold because no individual step
looked bad.

This module combines independent signals into one auditable score. The rules are
deliberately simple and stated in code, because an operator has to be able to
explain to their team why a specific file was refused:

* Evidence is combined with noisy-OR, not addition. Two independent 0.6 signals
  produce 0.84 rather than 1.2, which keeps the score in range and stops a pile
  of weak signals from impersonating certainty.
* A single strong signal is capped below certainty unless it is proof. A hash
  match or a canary trip is proof; an entropy spike is not.
* Correlation across independent families adds a bounded bonus, because a hash
  match plus a behavioural chain is stronger than either alone.
* Nothing here ever raises a score because of repetition of the same signal. Ten
  identical entropy alerts are one signal.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Final, Iterable, Mapping

from tauhaulity.realtime.events import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
)

#: A signal that is proof of compromise: an exact malicious digest, a canary read,
#: or a confirmed code execution opcode. Such a signal alone may reach 1.0.
PROOF_SIGNALS: Final[frozenset[str]] = frozenset(
    {
        "hash_known_malicious",
        "canary_touched",
        "honeytoken_read",
        "pickle_exec_opcode",
        "startup_payload_write",
    }
)

#: Bonus applied when independent families agree, and its ceiling. The bonus is
#: what turns "hash match" plus "behavioural chain" into a decisive verdict
#: without letting a single family's noise accumulate.
CORRELATION_BONUS: Final[float] = 0.05
CORRELATION_BONUS_CAP: Final[float] = 0.15


@dataclass(frozen=True, slots=True)
class Signal:
    """One piece of evidence contributing to a score.

    Attributes:
        name: Stable identifier, used for the proof and family lookups.
        family: Rule family or detector family the signal came from.
        weight: Contribution in `0.0 .. 1.0` when the signal is present.
        detail: Human readable explanation, never a secret value.
        severity: Severity this signal implies on its own.
    """

    name: str
    family: str
    weight: float
    detail: str = ""
    severity: str = SEVERITY_MEDIUM

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("signal name must be a non-empty string")
        if isinstance(self.weight, bool) or not isinstance(self.weight, (int, float)):
            raise ValueError("signal weight must be a number")
        if not math.isfinite(float(self.weight)) or not 0.0 <= float(self.weight) <= 1.0:
            raise ValueError("signal weight must be between 0.0 and 1.0")


@dataclass(frozen=True, slots=True)
class ConfidenceResult:
    """Outcome of scoring one set of signals.

    Attributes:
        score: Calibrated confidence in `0.0 .. 1.0`.
        severity: Highest severity among the contributing signals.
        matched_rules: Signal names that contributed, in input order.
        families: Distinct families that contributed.
        proof: True when at least one proof signal was present.
        explanation: One line describing how the score was reached.
    """

    score: float
    severity: str
    matched_rules: tuple[str, ...] = ()
    families: tuple[str, ...] = ()
    proof: bool = False
    explanation: str = ""
    rule_families: tuple[tuple[str, str], ...] = ()

    @property
    def is_blocking(self) -> bool:
        """True when the evidence is strong enough to act without an operator."""

        return self.proof or self.score >= 0.90


_SEVERITY_RANK: Final[dict[str, int]] = {
    SEVERITY_INFO: 0,
    SEVERITY_LOW: 1,
    SEVERITY_MEDIUM: 2,
    SEVERITY_HIGH: 3,
    SEVERITY_CRITICAL: 4,
}


def worst_severity(severities: Iterable[str]) -> str:
    """Return the most urgent severity from a sequence."""

    result = SEVERITY_INFO
    best = -1
    for value in severities:
        rank = _SEVERITY_RANK.get(value, 0)
        if rank > best:
            best = rank
            result = value
    return result


class ConfidenceEngine:
    """Combine signals into a calibrated score.

    The engine is stateless between calls apart from a small calibration record,
    which makes it safe to share across threads and trivial to unit test.
    """

    def __init__(
        self,
        *,
        correlation_bonus: float = CORRELATION_BONUS,
        correlation_cap: float = CORRELATION_BONUS_CAP,
    ) -> None:
        if isinstance(correlation_bonus, bool) or not isinstance(correlation_bonus, (int, float)):
            raise ValueError("correlation_bonus must be a number")
        if not 0.0 <= float(correlation_bonus) <= 1.0:
            raise ValueError("correlation_bonus must be between 0.0 and 1.0")
        if isinstance(correlation_cap, bool) or not isinstance(correlation_cap, (int, float)):
            raise ValueError("correlation_cap must be a number")
        if not 0.0 <= float(correlation_cap) <= 1.0:
            raise ValueError("correlation_cap must be between 0.0 and 1.0")
        self._bonus = float(correlation_bonus)
        self._cap = float(correlation_cap)

    @property
    def correlation_bonus(self) -> float:
        """Per family bonus applied when independent families agree."""

        return self._bonus

    @property
    def correlation_cap(self) -> float:
        """Ceiling on the total correlation bonus."""

        return self._cap

    def score(self, signals: Iterable[Signal]) -> ConfidenceResult:
        """Score a set of signals.

        Parameters:
            signals: Evidence collected for one candidate. Duplicate names are
                counted once, because repeating a detector's output is not new
                evidence.

        Returns:
            The calibrated result. An empty input yields a zero score with
            `info` severity rather than an exception, so callers do not need a
            special case for "nothing matched".
        """

        collected: list[Signal] = []
        seen: set[str] = set()
        for signal in signals:
            if signal.name in seen:
                continue
            seen.add(signal.name)
            collected.append(signal)

        if not collected:
            return ConfidenceResult(
                score=0.0,
                severity=SEVERITY_INFO,
                explanation="no signal matched",
            )

        proof = any(signal.name in PROOF_SIGNALS for signal in collected)
        # Noisy-OR over the surviving evidence: independent signals combine
        # without ever exceeding certainty.
        remaining = 1.0
        for signal in collected:
            remaining *= 1.0 - float(signal.weight)
        base = 1.0 - remaining

        families = tuple(dict.fromkeys(signal.family for signal in collected))
        bonus = 0.0
        if len(families) > 1:
            bonus = min(self._cap, self._bonus * (len(families) - 1))

        measured = min(1.0, base + bonus)
        if not proof:
            # Without proof the score may not reach certainty, no matter how many
            # weak signals pile up. 0.99 is the highest a probabilistic chain may
            # claim, which keeps `auto_guard` from blocking on suspicion alone.
            measured = min(measured, 0.99)

        severity = worst_severity(signal.severity for signal in collected)
        explanation = self._explain(collected, base, bonus, proof, measured)
        return ConfidenceResult(
            score=round(measured, 6),
            severity=severity,
            matched_rules=tuple(signal.name for signal in collected),
            families=families,
            proof=proof,
            explanation=explanation,
            rule_families=tuple((signal.name, signal.family) for signal in collected),
        )

    def score_rules(
        self,
        rules: Iterable[object],
        *,
        extra: Iterable[Signal] = (),
    ) -> ConfidenceResult:
        """Score matched definition rules plus any ad hoc signals.

        Parameters:
            rules: Objects exposing `rule_id`, `confidence`, `severity` and
                `family`, which is the shape of `ThreatRule`.
            extra: Additional signals from detectors that are not table driven.
        """

        signals: list[Signal] = []
        for rule in rules:
            rule_id = str(getattr(rule, "rule_id", ""))
            if not rule_id:
                continue
            signals.append(
                Signal(
                    name=_signal_name_for(rule_id),
                    family=str(getattr(rule, "family", "behavioral_signatures")),
                    weight=float(getattr(rule, "confidence", 0.0)),
                    detail=str(getattr(rule, "description", "")),
                    severity=str(getattr(rule, "severity", SEVERITY_MEDIUM)),
                )
            )
        signals.extend(extra)
        return self.score(signals)

    def _explain(
        self,
        signals: list[Signal],
        base: float,
        bonus: float,
        proof: bool,
        measured: float,
    ) -> str:
        """Return one line describing how the score was reached."""

        names = ", ".join(signal.name for signal in signals[:4])
        if len(signals) > 4:
            names += f", +{len(signals) - 4} more"
        parts = [f"{len(signals)} signal(s): {names}", f"noisy-or {base:.3f}"]
        if bonus:
            parts.append(f"correlation +{bonus:.3f}")
        if proof:
            parts.append("proof present")
        parts.append(f"final {measured:.3f}")
        return "; ".join(parts)


def _signal_name_for(rule_id: str) -> str:
    """Map a rule identifier onto a signal name.

    Proof rules are named after the evidence they represent rather than after the
    table entry, so a locally added malicious digest still counts as proof.
    """

    if rule_id == "HASH_KNOWN_MALICIOUS":
        return "hash_known_malicious"
    if rule_id == "COMMAND_REVERSE_SHELL":
        return "reverse_shell_command"
    return rule_id.lower()


def signals_from_triage(
    *,
    flags: int,
    entropy: float | None,
    entropy_threshold: float = 7.2,
    max_window_entropy: float | None = None,
    text_format: bool = False,
) -> list[Signal]:
    """Translate native triage flags into confidence signals.

    The flag bit values mirror `rust_silicon_shield/src/triage.rs`. They are
    repeated here rather than imported because the Rust side has no Python
    binding for its constants, and a mismatch is caught by the parity check the
    loader runs at load time.

    Parameters:
        flags: Bitmask from the triage summary.
        entropy: Overall entropy measurement.
        entropy_threshold: Value at or above which entropy is suspicious.
        max_window_entropy: Highest windowed entropy, when available.
    """

    signals: list[Signal] = []
    if flags & (1 << 6):  # FLAG_PICKLE_EXEC
        signals.append(
            Signal(
                name="pickle_exec_opcode",
                family="behavioral_signatures",
                weight=0.96,
                detail="pickle stream contains a code execution opcode",
                severity=SEVERITY_CRITICAL,
            )
        )
    if flags & (1 << 7):  # FLAG_SECRET_AWS
        signals.append(
            Signal(
                name="secret_aws_prefix",
                family="package_and_command_iocs",
                weight=0.55,
                detail="AWS access key prefix present",
                severity=SEVERITY_MEDIUM,
            )
        )
    if flags & (1 << 8):  # FLAG_SECRET_GITHUB
        signals.append(
            Signal(
                name="secret_github_prefix",
                family="package_and_command_iocs",
                weight=0.55,
                detail="GitHub token prefix present",
                severity=SEVERITY_MEDIUM,
            )
        )
    if flags & (1 << 9):  # FLAG_SECRET_PEM
        signals.append(
            Signal(
                name="secret_pem_header",
                family="package_and_command_iocs",
                weight=0.6,
                detail="PEM private key header present",
                severity=SEVERITY_HIGH,
            )
        )
    if flags & (1 << 10):  # FLAG_SECRET_SK
        signals.append(
            Signal(
                name="secret_provider_prefix",
                family="package_and_command_iocs",
                weight=0.55,
                detail="provider API key prefix present",
                severity=SEVERITY_MEDIUM,
            )
        )
    window = max_window_entropy if max_window_entropy is not None else entropy
    if window is not None and window >= entropy_threshold:
        signals.append(
            Signal(
                name="high_entropy_window",
                family="entropy_profiles",
                weight=0.45,
                detail=f"windowed entropy {window:.2f} bits per byte",
                severity=SEVERITY_MEDIUM,
            )
        )
    if text_format and (flags & (1 << 11)):  # FLAG_BINARY
        signals.append(
            Signal(
                name="binary_in_text_format",
                family="entropy_profiles",
                weight=0.25,
                detail="NUL byte inside a text shaped buffer",
                severity=SEVERITY_LOW,
            )
        )
    return signals


def merge_signal_sets(*sets: Iterable[Signal]) -> list[Signal]:
    """Concatenate signal sets, keeping the first occurrence of each name."""

    merged: list[Signal] = []
    seen: set[str] = set()
    for group in sets:
        for signal in group:
            if signal.name in seen:
                continue
            seen.add(signal.name)
            merged.append(signal)
    return merged


def family_summary(result: ConfidenceResult) -> Mapping[str, int]:
    """Return a count of matched rules per family, for diagnostics."""

    counts: dict[str, int] = {}
    if result.rule_families:
        for _name, family in result.rule_families:
            counts[family] = counts.get(family, 0) + 1
        return counts
    for family in result.families:
        counts[family] = counts.get(family, 0) + 1
    return counts
