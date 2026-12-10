"""Bridge e03: Damerau-Levenshtein & homoglyph dependency-confusion guard."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Final

from tauhaulity.bridge.contracts import BridgeHealth, BridgeStatus
from tauhaulity.bridge.router import merge_finding_evidence
from tauhaulity.core.contracts import Finding, ScanContext
from tauhaulity.core.net_guard import build_safe_request, safe_urlopen
from tauhaulity.tools.dep_audit import audit_dependencies

MAX_RESPONSE_BYTES: Final[int] = 10 * 1024 * 1024
_PEP503_NORMALIZE_RE: Final[re.Pattern[str]] = re.compile(r"[-_.]+")
_DEFAULT_PYPI_JSON_BASE: Final[str] = "https://pypi.org/pypi"


@dataclass(frozen=True, slots=True)
class DependencyConfusionAlert:
    """Alert emitted when an internal/local package name collides on a public registry."""

    package: str
    public_version: str
    registry_url: str
    risk: str
    detail: str


def normalize_package_name(name: str) -> str:
    """Normalize a Python distribution name per PEP 503."""
    return _PEP503_NORMALIZE_RE.sub("-", name.strip().lower()).strip("-")


def _lookup_public_registry_http(
    package_name: str,
    *,
    registry_base_url: str,
    timeout_s: float,
    allow_http: bool,
    allow_loopback: bool,
    allowed_hosts: frozenset[str] | None,
) -> tuple[dict[str, object] | None, str]:
    """Query a PyPI-compatible JSON endpoint strictly through ``net_guard.safe_urlopen``."""
    quoted = urllib.parse.quote(package_name, safe="")
    url = f"{registry_base_url.rstrip('/')}/{quoted}/json"
    req = build_safe_request(
        url,
        headers={"User-Agent": "tauhaulity-dep-confusion-bridge", "Accept": "application/json"},
        allow_http=allow_http,
        allow_loopback=allow_loopback,
        allowed_hosts=allowed_hosts,
    )
    try:
        with safe_urlopen(
            req,
            timeout=timeout_s,
            allow_http=allow_http,
            allow_loopback=allow_loopback,
            allowed_hosts=allowed_hosts,
            max_redirects=0,
        ) as resp:
            raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw_bytes) > MAX_RESPONSE_BYTES:
                raise ValueError(f"registry response exceeded {MAX_RESPONSE_BYTES} bytes")
            parsed = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(parsed, dict):
                return parsed, url
            return None, url
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, url
        raise


def check_dependency_confusion(
    local_packages: Iterable[str],
    *,
    registry_lookup: Callable[[str], dict[str, object] | None] | None = None,
    online: bool = False,
    registry_base_url: str = _DEFAULT_PYPI_JSON_BASE,
    timeout_s: float = 2.5,
    allow_http: bool = False,
    allow_loopback: bool = False,
    allowed_hosts: frozenset[str] | None = None,
) -> list[DependencyConfusionAlert]:
    """Detect internal/private package names colliding with a public PyPI registry.

    Strictly offline by default: queries the network via ``net_guard.safe_urlopen``
    only when ``online=True`` and no custom ``registry_lookup`` callable is provided.
    """
    if registry_lookup is None and not online:
        return []

    seen: set[str] = set()
    alerts: list[DependencyConfusionAlert] = []
    for raw_name in local_packages:
        if not isinstance(raw_name, str):
            continue
        norm = normalize_package_name(raw_name)
        if not norm or norm in seen:
            continue
        seen.add(norm)

        if registry_lookup is not None:
            metadata = registry_lookup(norm)
            url = f"{registry_base_url.rstrip('/')}/{norm}/json"
        else:
            metadata, url = _lookup_public_registry_http(
                norm,
                registry_base_url=registry_base_url,
                timeout_s=timeout_s,
                allow_http=allow_http,
                allow_loopback=allow_loopback,
                allowed_hosts=allowed_hosts,
            )

        if not metadata:
            continue

        info = metadata.get("info")
        if isinstance(info, dict) and info.get("version"):
            pub_ver = str(info["version"])
        elif metadata.get("version"):
            pub_ver = str(metadata["version"])
        else:
            pub_ver = "unknown"

        alerts.append(
            DependencyConfusionAlert(
                package=norm,
                public_version=pub_ver,
                registry_url=url,
                risk="high",
                detail=(
                    f"internal package {norm!r} collides with public registry "
                    f"release {pub_ver!r} at {url}"
                ),
            )
        )
    return alerts


class OsvCacheClient:
    """Bounded TTL + ETag conditional-HTTP cache for OSV vulnerability queries."""

    def __init__(
        self,
        *,
        ttl_s: float = 900.0,
        allow_http: bool = False,
        allow_loopback: bool = False,
        allowed_hosts: frozenset[str] | None = None,
    ) -> None:
        self._ttl_s = max(1.0, float(ttl_s))
        self._allow_http = bool(allow_http)
        self._allow_loopback = bool(allow_loopback)
        self._allowed_hosts = allowed_hosts
        self._entries: dict[str, tuple[float, str, dict[str, object]]] = {}

    def get_cached(self, key: str, *, now: float | None = None) -> dict[str, object] | None:
        ts = time.monotonic() if now is None else float(now)
        rec = self._entries.get(key)
        if rec is None:
            return None
        expires_at, _etag, payload = rec
        if ts > expires_at:
            return None
        return dict(payload)

    def fetch_with_etag(
        self,
        key: str,
        url: str,
        *,
        timeout_s: float = 2.5,
        now: float | None = None,
    ) -> tuple[dict[str, object], bool]:
        """Fetch JSON payload using If-None-Match ETag; returns (payload, cache_hit)."""
        ts = time.monotonic() if now is None else float(now)
        cached = self._entries.get(key)
        if cached and ts <= cached[0]:
            return dict(cached[2]), True
        headers = {"User-Agent": "tauhaulity-osv-bridge"}
        if cached and cached[1]:
            headers["If-None-Match"] = cached[1]
        req = build_safe_request(
            url,
            headers=headers,
            allow_http=self._allow_http,
            allow_loopback=self._allow_loopback,
            allowed_hosts=self._allowed_hosts,
        )
        try:
            with safe_urlopen(
                req,
                timeout=timeout_s,
                allow_http=self._allow_http,
                allow_loopback=self._allow_loopback,
                allowed_hosts=self._allowed_hosts,
                max_redirects=0,
            ) as resp:
                payload_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(payload_bytes) > MAX_RESPONSE_BYTES:
                    raise ValueError(f"OSV response exceeded {MAX_RESPONSE_BYTES} bytes")
                raw = json.loads(payload_bytes.decode("utf-8"))
                etag = str(resp.headers.get("ETag", ""))
                self._entries[key] = (ts + self._ttl_s, etag, raw)
                return dict(raw), False
        except urllib.error.HTTPError as exc:
            if exc.code == 304 and cached is not None:
                self._entries[key] = (ts + self._ttl_s, cached[1], cached[2])
                return dict(cached[2]), True
            raise

_HOMOGLYPHS: Final[dict[str, str]] = {
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "7": "t",
    "\u0430": "a",  # Cyrillic a
    "\u0435": "e",  # Cyrillic ie
    "\u043e": "o",  # Cyrillic o
    "\u0440": "p",  # Cyrillic er
    "\u0441": "c",  # Cyrillic es
}


def canonical_confusable(name: str) -> str:
    """Fold ASCII lookalikes and Cyrillic homoglyphs for typosquat detection."""
    folded = "".join(_HOMOGLYPHS.get(ch, ch) for ch in name.strip().lower())
    return folded.replace("_", "-")


def damerau_levenshtein(a: str, b: str) -> int:
    """Exact optimal string alignment (Damerau-Levenshtein) distance."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + cost)
            dp[i][j] = best
    return dp[la][lb]


def check_confusion_candidates(
    declared_names: Iterable[str],
    top_packages: Iterable[str],
) -> list[tuple[str, str, int]]:
    """Return [(declared, similar_popular, distance)] for distance 1..2 / homoglyphs."""
    pop = tuple(canonical_confusable(p) for p in top_packages)
    pop_set = set(pop)
    alerts: list[tuple[str, str, int]] = []
    for raw in declared_names:
        canon = canonical_confusable(raw)
        if not canon or raw.strip().lower() in pop_set:
            continue
        if canon in pop_set and canon != raw.strip().lower():
            alerts.append((raw, canon, 0))
            continue
        limit = 2 if len(canon) >= 8 else 1
        for p in pop:
            if abs(len(canon) - len(p)) > limit:
                continue
            dist = damerau_levenshtein(canon, p)
            if 0 < dist <= limit:
                alerts.append((raw, p, dist))
                break
    return alerts


class PypiConfusionBridge:
    """Experimental supply-chain bridge checking typosquats and dependency confusion."""

    bridge_id = "e03_pypi_confusion"
    target_pillar = 6
    target_module = "tauhaulity.pillars.p06_supply"
    timeout_s = 1.5

    def heartbeat(self) -> BridgeHealth:
        started = time.monotonic()
        dist = damerau_levenshtein("reqeusts", "requests")
        elapsed = (time.monotonic() - started) * 1000.0
        return BridgeHealth(
            bridge_id=self.bridge_id,
            target_pillar=self.target_pillar,
            target_module=self.target_module,
            status=BridgeStatus.HEALTHY if dist == 1 else BridgeStatus.DEGRADED,
            latency_ms=round(elapsed, 3),
            detail=f"Damerau-Levenshtein oracle ok (dist={dist})",
        )

    def enhance(self, ctx: ScanContext, baseline: Finding) -> Finding:
        report = audit_dependencies(ctx.target)
        alerts = [
            f"{f.name}:{f.kind}"
            for f in report.findings
            if f.kind in {"typosquat", "unknown_index", "suspicious_name"}
        ]
        if not alerts:
            return merge_finding_evidence(
                baseline,
                slots={"e03_pypi_confusion": f"checked {report.files_scanned} manifest(s); 0 confusion risks"},
            )
        return merge_finding_evidence(
            baseline,
            status="WARNING",
            risk=max(baseline.risk, 6.0),
            detail_suffix=f"bridge e03 dependency guard flagged {len(alerts)} risk(s): {', '.join(alerts[:4])}",
            slots={"e03_pypi_confusion": ",".join(alerts[:6])},
        )
