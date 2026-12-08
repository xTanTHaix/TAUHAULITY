"""Bridge e01: Live DNS/DGA heuristic and periodic beacon jitter analyzer."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Final, Sequence

from tauhaulity.bridge._scan_util import iter_project_text_files
from tauhaulity.bridge.contracts import BridgeHealth, BridgeStatus
from tauhaulity.bridge.router import merge_finding_evidence
from tauhaulity.core.contracts import Finding, ScanContext
from tauhaulity.core.entropy import shannon_entropy

_CONFIG_EXTS: Final[frozenset[str]] = frozenset({".py", ".json", ".toml", ".yaml", ".yml", ".env"})
_HOST_RE: Final[re.Pattern[str]] = re.compile(r"https?://([A-Za-z0-9.-]{12,250})")
_VOWELS: Final[frozenset[str]] = frozenset("aeiouyAEIOUY")
_BENIGN_SUFFIXES: Final[tuple[str, ...]] = (
    ".github.com",
    ".githubusercontent.com",
    ".pypi.org",
    ".python.org",
    ".npmjs.org",
    ".osv.dev",
    ".googleapis.com",
    ".example.com",
    ".localhost",
)


@dataclass(frozen=True, slots=True)
class DomainScore:
    """Heuristic lexical evaluation for one hostname."""

    domain: str
    max_label_len: int
    label_entropy: float
    vowel_ratio: float
    digit_ratio: float
    suspicious: bool
    reason: str


def score_domain_lexical(domain: str) -> DomainScore:
    """Evaluate a domain name for DGA or DNS-tunneling lexical shape."""
    clean = domain.strip().lower().rstrip(".")
    labels = [part for part in clean.split(".") if part]
    if not labels or any(clean.endswith(sfx) or clean == sfx.lstrip(".") for sfx in _BENIGN_SUFFIXES):
        return DomainScore(clean, 0, 0.0, 0.0, 0.0, False, "benign/allowlisted")

    longest = max(labels, key=len)
    ent = shannon_entropy(longest.encode("ascii", errors="ignore"))
    letters = sum(1 for ch in longest if ch.isalpha())
    vowels = sum(1 for ch in longest if ch in _VOWELS)
    digits = sum(1 for ch in longest if ch.isdigit())
    v_ratio = (vowels / letters) if letters else 0.0
    d_ratio = digits / max(1, len(longest))

    # Flag only clear tunnel-shaped long high-entropy labels or consonant-only DGA blobs.
    tunnel = len(longest) >= 32 and ent >= 4.0
    dga = len(longest) >= 16 and ent >= 3.8 and (v_ratio < 0.12 or d_ratio > 0.35)
    reason = "tunnel_label" if tunnel else ("dga_shape" if dga else "normal")
    return DomainScore(
        domain=clean,
        max_label_len=len(longest),
        label_entropy=round(ent, 3),
        vowel_ratio=round(v_ratio, 3),
        digit_ratio=round(d_ratio, 3),
        suspicious=(tunnel or dga),
        reason=reason,
    )


def detect_beacon_cadence(timestamps: Sequence[float], *, min_samples: int = 5) -> tuple[bool, float]:
    """Detect low-jitter periodic outbound connections indicative of beaconing.

    Returns (suspected, coefficient_of_variation).
    """
    if len(timestamps) < min_samples:
        return False, 1.0
    ordered = sorted(float(t) for t in timestamps)
    deltas = [ordered[i] - ordered[i - 1] for i in range(1, len(ordered))]
    positive = [d for d in deltas if d > 0.0]
    if len(positive) < min_samples - 1:
        return False, 1.0
    mean = sum(positive) / len(positive)
    if mean <= 0.05:
        return False, 1.0
    variance = sum((d - mean) ** 2 for d in positive) / len(positive)
    cv = (variance ** 0.5) / mean
    return cv <= 0.12, round(cv, 4)


class DnsBeaconBridge:
    """Experimental bridge inspecting project endpoints for DGA/tunneling shapes."""

    bridge_id = "e01_dns_beacon"
    target_pillar = 7
    target_module = "tauhaulity.pillars.p07_egress"
    timeout_s = 1.5

    def heartbeat(self) -> BridgeHealth:
        started = time.monotonic()
        probe = score_domain_lexical("api.osv.dev")
        elapsed = (time.monotonic() - started) * 1000.0
        ok = not probe.suspicious
        return BridgeHealth(
            bridge_id=self.bridge_id,
            target_pillar=self.target_pillar,
            target_module=self.target_module,
            status=BridgeStatus.HEALTHY if ok else BridgeStatus.DEGRADED,
            latency_ms=round(elapsed, 3),
            detail="lexical DGA/tunnel analyzer ready (offline-safe)",
        )

    def enhance(self, ctx: ScanContext, baseline: Finding) -> Finding:
        suspicious: list[str] = []
        scanned = 0
        for _path, text in iter_project_text_files(
            ctx.target,
            extensions=_CONFIG_EXTS,
            max_files=128,
            ignored_globs=ctx.policy.ignored_paths,
        ):
            scanned += 1
            for match in _HOST_RE.finditer(text):
                host = match.group(1).split(":", 1)[0]
                score = score_domain_lexical(host)
                if score.suspicious and host not in suspicious:
                    suspicious.append(host)
        if not suspicious:
            return merge_finding_evidence(
                baseline,
                slots={"e01_dns_beacon": f"checked {scanned} config file(s); 0 suspicious"},
            )
        return merge_finding_evidence(
            baseline,
            status="WARNING",
            risk=max(baseline.risk, 5.5),
            detail_suffix=f"bridge e01 flagged {len(suspicious)} high-entropy hostname(s): {', '.join(suspicious[:3])}",
            slots={"e01_dns_beacon": ",".join(suspicious[:5])},
        )
