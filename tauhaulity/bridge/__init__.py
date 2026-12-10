"""Fault-tolerant experimental bridge registry and router export."""

from __future__ import annotations

from tauhaulity.bridge.contracts import BridgeHealth, BridgeModule, BridgeResult, BridgeStatus
from tauhaulity.bridge.e01_dns_beacon import DnsBeaconBridge
from tauhaulity.bridge.e02_tls_pin import TlsPinBridge
from tauhaulity.bridge.e03_pypi_confusion import PypiConfusionBridge
from tauhaulity.bridge.e04_socket_egress import SocketEgressBridge
from tauhaulity.bridge.e05_token_exfil import TokenExfilBridge
from tauhaulity.bridge.e06_crypto_resilience import CryptoResilienceBridge
from tauhaulity.bridge.e07_br_telemetry import BrTelemetryBridge
from tauhaulity.bridge.router import BridgeRouter, merge_finding_evidence


def create_default_router() -> BridgeRouter:
    """Construct a fresh BridgeRouter pre-loaded with all built-in bridges."""
    return BridgeRouter(
        (
            DnsBeaconBridge(),
            TlsPinBridge(),
            PypiConfusionBridge(),
            SocketEgressBridge(),
            TokenExfilBridge(),
            CryptoResilienceBridge(),
            BrTelemetryBridge(),
        )
    )


DEFAULT_ROUTER: BridgeRouter = create_default_router()

__all__ = [
    "BrTelemetryBridge",
    "BridgeHealth",
    "BridgeModule",
    "BridgeResult",
    "BridgeRouter",
    "BridgeStatus",
    "CryptoResilienceBridge",
    "DEFAULT_ROUTER",
    "DnsBeaconBridge",
    "PypiConfusionBridge",
    "SocketEgressBridge",
    "TlsPinBridge",
    "TokenExfilBridge",
    "create_default_router",
    "merge_finding_evidence",
]
