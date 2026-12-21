"""Aggregation of pillar findings into one dossier verdict.

The verdict must be explainable from the report alone, so it is a pure function
of the recorded findings: severity is driven by the worst status any pillar
reported, and the numeric risk adds a bounded penalty per additional warning so
that a project with many small issues does not outrank a project with one
critical one.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from tauhaulity.core.contracts import (
    PILLAR_SPECS,
    ScanContext,
    status_severity,
)

VERDICT_SAFE: Final[str] = "SAFE"
VERDICT_AT_RISK: Final[str] = "AT_RISK"
VERDICT_CRITICAL: Final[str] = "CRITICAL"
VERDICT_SELF_COMPROMISED: Final[str] = "SELF_COMPROMISED"

_CODE_BY_NAME: Final[dict[str, int]] = {
    VERDICT_SAFE: 0,
    VERDICT_AT_RISK: 1,
    VERDICT_CRITICAL: 2,
    VERDICT_SELF_COMPROMISED: 3,
}

#: ScanContext.artifacts key carrying control-plane STATE_TAMPERED alerts.
STATE_TAMPERED_ARTIFACT_KEY: Final[str] = "state_tamper_alerts"
#: Risk floors applied when control-plane state files fail seal verification.
STATE_TAMPER_POLICY_RISK_FLOOR: Final[float] = 8.0
STATE_TAMPER_STORE_RISK_FLOOR: Final[float] = 4.0
_BENIGN_NOTE: Final[str] = "all twelve pillars reported a benign status"


@dataclass(frozen=True, slots=True)
class Verdict:
    """Final security verdict derived from all pillar findings.

    Attributes:
        name: SAFE, AT_RISK, CRITICAL, or SELF_COMPROMISED.
        code: Numeric code used by the telemetry frame and the JSON dossier.
        risk: Aggregate risk score in the range zero to ten.
        bitmask: Twelve bit mask, bit zero is pillar one, set when not benign.
        critical_pillars: Pillars that reported a critical status.
        warning_pillars: Pillars that reported a warning status.
        missing_pillars: Pillars that never produced a finding.
        notes: Human readable explanation lines for the dossier.
    """

    name: str
    code: int
    risk: float
    bitmask: int
    critical_pillars: tuple[int, ...] = ()
    warning_pillars: tuple[int, ...] = ()
    missing_pillars: tuple[int, ...] = ()
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def badge(self) -> str:
        """Bracketed badge string used by the text dossier."""

        return f"[ {self.name} ]"


def compute_verdict(ctx: ScanContext) -> Verdict:
    """Fold every recorded finding into a single verdict.

    Parameters:
        ctx: Scan context holding the findings collected so far.

    Returns:
        An immutable Verdict with the aggregate risk, bitmask and explanation.
    """

    critical: list[int] = []
    warning: list[int] = []
    missing: list[int] = []
    bitmask = 0
    max_risk = 0.0
    total_risk = 0.0

    for spec in PILLAR_SPECS:
        finding = ctx.findings.get(spec.number)
        if finding is None:
            missing.append(spec.number)
            continue
        severity = status_severity(finding.status)
        if severity > 0:
            bitmask |= 1 << (spec.number - 1)
        if severity == 2:
            critical.append(spec.number)
        elif severity == 1:
            warning.append(spec.number)
        scaled = min(finding.risk, max_risk_scale(spec.number))
        max_risk = max(max_risk, scaled)
        total_risk += scaled

    observed = len(ctx.findings)
    mean_risk = total_risk / observed if observed else 0.0
    risk = max_risk
    if critical:
        risk = min(10.0, risk + 0.5 * (len(critical) - 1))
    risk = min(10.0, risk + 0.25 * len(warning))
    if not ctx.findings:
        risk = 0.0
    elif max_risk <= 0.0 and mean_risk > 0.0:
        risk = min(10.0, mean_risk)

    if critical:
        name = VERDICT_CRITICAL
    elif warning:
        name = VERDICT_AT_RISK
    elif missing:
        name = VERDICT_AT_RISK
    else:
        name = VERDICT_SAFE

    notes: list[str] = []
    if critical:
        notes.append("critical pillars: " + ", ".join(str(number) for number in critical))
    if warning:
        notes.append("warning pillars: " + ", ".join(str(number) for number in warning))
    if missing:
        notes.append("pillars without a finding: " + ", ".join(str(number) for number in missing))
    if not notes:
        notes.append(_BENIGN_NOTE)

    verdict = Verdict(
        name=name,
        code=_CODE_BY_NAME[name],
        risk=round(risk, 2),
        bitmask=bitmask,
        critical_pillars=tuple(critical),
        warning_pillars=tuple(warning),
        missing_pillars=tuple(missing),
        notes=tuple(notes),
    )
    raw_tamper = ctx.artifacts.get(STATE_TAMPERED_ARTIFACT_KEY)
    if isinstance(raw_tamper, Mapping):
        raw_notes = raw_tamper.get("notes")
        if isinstance(raw_notes, Sequence) and not isinstance(raw_notes, (str, bytes, bytearray)):
            tamper_notes = tuple(str(item) for item in raw_notes if str(item))
            policy_tampered = bool(raw_tamper.get("policy_tampered", False))
            if tamper_notes:
                return escalate_verdict_for_state_tamper(
                    verdict,
                    tamper_notes,
                    policy_tampered=policy_tampered,
                )
    return verdict


def escalate_verdict_for_state_tamper(
    verdict: Verdict,
    tamper_notes: Sequence[str],
    *,
    policy_tampered: bool = False,
) -> Verdict:
    """Escalate a verdict and append ``STATE_TAMPERED`` notes without downgrading.

    Escalation policy:
        - Tampered ``policy.json`` escalates to at least ``CRITICAL`` (code 2,
          risk floor 8.0) because policy governs enforcement and ignore scopes.
        - Tampered ``allowlist.json`` or ``suppressions.json`` escalates to at
          least ``AT_RISK`` (code 1, risk floor 4.0) because readers already
          fail closed to empty sets, yet tampering indicates interference or
          legacy unsigned state.
    """

    cleaned = tuple(dict.fromkeys(str(note) for note in tamper_notes if str(note)))
    if not cleaned:
        return verdict
    target_name = VERDICT_CRITICAL if policy_tampered else VERDICT_AT_RISK
    target_code = _CODE_BY_NAME[target_name]
    risk_floor = (
        STATE_TAMPER_POLICY_RISK_FLOOR if policy_tampered else STATE_TAMPER_STORE_RISK_FLOOR
    )
    next_name = target_name if target_code > verdict.code else verdict.name
    next_code = _CODE_BY_NAME[next_name]
    next_risk = round(min(10.0, max(verdict.risk, risk_floor)), 2)

    base_notes = [note for note in verdict.notes if note != _BENIGN_NOTE]
    merged_notes = tuple(dict.fromkeys([*base_notes, *cleaned]))
    return Verdict(
        name=next_name,
        code=next_code,
        risk=next_risk,
        bitmask=verdict.bitmask,
        critical_pillars=verdict.critical_pillars,
        warning_pillars=verdict.warning_pillars,
        missing_pillars=verdict.missing_pillars,
        notes=merged_notes,
    )


def max_risk_scale(number: int) -> float:
    """Return the published risk scale of a pillar so clamping stays exact."""

    for spec in PILLAR_SPECS:
        if spec.number == number:
            return spec.risk_scale
    raise KeyError(f"unknown pillar {number}")
