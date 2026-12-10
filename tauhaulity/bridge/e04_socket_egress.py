"""Bridge e04: Process-to-socket egress attribution and cloud-metadata SSRF sentinel."""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Iterable
from typing import TYPE_CHECKING, Final

from tauhaulity.bridge._scan_util import iter_project_text_files, unwrap_ip
from tauhaulity.bridge.contracts import BridgeHealth, BridgeStatus
from tauhaulity.bridge.router import merge_finding_evidence
from tauhaulity.core.contracts import Finding, ScanContext

if TYPE_CHECKING:
    from tauhaulity.bridge.e05_token_exfil import ExfilCorrelationAlert

_SSRF_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
    }
)
_CODE_EXTS: Final[frozenset[str]] = frozenset({".py", ".sh", ".ps1", ".yaml", ".yml", ".json"})
_META_URL_RE: Final[re.Pattern[str]] = re.compile(
    r"(169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal)"
)
_SHELL_NAMES: Final[frozenset[str]] = frozenset(
    {"sh", "bash", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh.exe", "pwsh"}
)


def is_metadata_or_link_local(host_or_ip: str) -> bool:
    """Return True if target refers to cloud IMDS or link-local IP (handling IPv6 mapping)."""
    clean = host_or_ip.strip().lower().strip("[]")
    if clean in _SSRF_HOSTS:
        return True
    ip = unwrap_ip(clean)
    if ip is None:
        return False
    return isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) and ip.is_link_local


def classify_outbound_process(process_name: str, remote_ip: str) -> str | None:
    """Return warning reason if a shell or unexpected process holds public outbound socket."""
    base = process_name.strip().lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    ip = unwrap_ip(remote_ip)
    if ip is None:
        return None
    if is_metadata_or_link_local(remote_ip):
        return f"{base} targeting metadata/link-local {ip}"
    if base in _SHELL_NAMES and ip.is_global:
        return f"interactive shell '{base}' holding global egress socket {ip}"
    return None


def attribute_listening_ports() -> list[dict[str, object]]:
    """Query native port table cleanly without spawning netstat/ss."""
    try:
        from tauhaulity.primitives.loader import get_engine

        entries = get_engine().port_table()
        return [
            {
                "protocol": row.protocol,
                "endpoint": row.endpoint,
                "pid": row.pid,
                "state": row.state,
            }
            for row in entries[:64]
        ]
    except Exception:
        return []


def correlate_socket_egress_with_reads(
    socket_events: Iterable[object],
    read_events: Iterable[object],
    *,
    window_seconds: float = 5.0,
) -> list[ExfilCorrelationAlert]:
    """Bridge socket egress attribution with credential file reads into exfiltration alerts."""
    from tauhaulity.bridge.e05_token_exfil import (
        correlate_socket_egress_with_reads as _correlate,
    )

    return _correlate(socket_events, read_events, window_seconds=window_seconds)


class SocketEgressBridge:
    """Experimental bridge scanning SSRF metadata targets and socket attribution."""

    bridge_id = "e04_socket_egress"
    target_pillar = 9
    target_module = "tauhaulity.pillars.p09_ports"
    timeout_s = 1.5

    def heartbeat(self) -> BridgeHealth:
        started = time.monotonic()
        ok = is_metadata_or_link_local("::ffff:169.254.169.254") and not is_metadata_or_link_local("1.1.1.1")
        elapsed = (time.monotonic() - started) * 1000.0
        return BridgeHealth(
            bridge_id=self.bridge_id,
            target_pillar=self.target_pillar,
            target_module=self.target_module,
            status=BridgeStatus.HEALTHY if ok else BridgeStatus.DEGRADED,
            latency_ms=round(elapsed, 3),
            detail="IPv4/IPv6-mapped SSRF metadata guard active",
        )

    def enhance(self, ctx: ScanContext, baseline: Finding) -> Finding:
        ssrf_hits: list[str] = []
        for path, text in iter_project_text_files(
            ctx.target,
            extensions=_CODE_EXTS,
            max_files=128,
            ignored_globs=ctx.policy.ignored_paths,
        ):
            if _META_URL_RE.search(text):
                ssrf_hits.append(path.name)
        if not ssrf_hits:
            return merge_finding_evidence(
                baseline,
                slots={"e04_socket_egress": "0 hardcoded cloud-metadata SSRF literals"},
            )
        return merge_finding_evidence(
            baseline,
            status="WARNING",
            risk=max(baseline.risk, 5.0),
            detail_suffix=f"bridge e04 saw metadata/IMDS IP literal in: {', '.join(ssrf_hits[:4])}",
            slots={"e04_socket_egress": ",".join(ssrf_hits[:6])},
        )
