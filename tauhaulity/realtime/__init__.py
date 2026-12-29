"""Standalone opt-in real-time threat and anti-malware engine.

Importing this package is deliberately side effect free: no thread starts, no
audit hook is installed, no file is written. Everything happens when an
`RealtimeEngine` is constructed and started, which is what lets a host decide per
process whether the engine runs at all.

Minimal use::

    from tauhaulity.realtime import ThreatBlockedError, open_realtime

    with open_realtime(["."], on_threat=lambda event: print(event.to_json())) as rt:
        try:
            rt.scan_path("./untrusted.bin")
        except ThreatBlockedError as blocked:
            print("blocked:", blocked.event.matched_rules)

`tauhaulity/__init__.py` never imports this module, so a plain
`import tauhaulity` pays none of its cost.
"""

from __future__ import annotations

from tauhaulity.realtime.arbiter import (
    LeaseRegistry,
    OverlapArbiter,
    describe_states,
)
from tauhaulity.realtime.bus import (
    LANE_CRITICAL,
    LANE_FILESYSTEM,
    LANE_PERIODIC,
    LANE_RUNTIME,
    LANES,
    BusItem,
    BusStats,
    EventBus,
    lane_for_trigger,
)
from tauhaulity.realtime.confidence import (
    ConfidenceEngine,
    ConfidenceResult,
    Signal,
    merge_signal_sets,
    signals_from_triage,
    worst_severity,
)
from tauhaulity.realtime.config import (
    DEFAULT_ALERT_THRESHOLD,
    DEFAULT_BLOCK_THRESHOLD,
    DEFAULT_STRICT_THRESHOLD,
    DISPOSITION_ACTIVE_FALLBACK,
    DISPOSITION_ACTIVE_PRIMARY,
    DISPOSITION_STANDBY_FALLBACK,
    DISPOSITION_YIELDED_TO_HOST,
    LAYER_AUDIT_HOOK,
    LAYER_CANARY_FARM,
    LAYER_DEFINITION_MATCHER,
    LAYER_DESERIALIZATION_GATE,
    LAYER_EGRESS_DLP_GATE,
    LAYER_ENTROPY_RADAR,
    LAYER_FILE_STATIC_SCAN,
    LAYER_FS_WATCHER,
    LAYER_PEP669_MONITOR,
    LAYER_PORT_MONITOR,
    LAYER_PROCESS_FREEZE,
    LAYER_QUARANTINE_ACTION,
    LAYER_VENV_SUPPLY_WATCH,
    LAYERS,
    MODE_AUTO_GUARD,
    MODE_OBSERVE,
    MODE_STRICT,
    MODES,
    ExternalLayerSpec,
    HostCapabilities,
    RealtimeConfig,
    ResourceBudget,
)
from tauhaulity.realtime.definitions import (
    DEFINITION_SCHEMA,
    FAMILIES,
    FAMILY_BEHAVIOR,
    FAMILY_ENTROPY,
    FAMILY_HASH,
    FAMILY_PACKAGE,
    DefinitionError,
    DefinitionTampered,
    ThreatDefinitionStore,
    ThreatRule,
    build_default_store,
)
from tauhaulity.realtime.engine import RealtimeEngine, open_realtime
from tauhaulity.realtime.events import (
    ACTION_ALERTED,
    ACTION_BLOCKED,
    ACTION_FROZEN,
    ACTION_NONE,
    ACTION_QUARANTINED,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_ORDER,
    TRIGGER_FILE,
    TRIGGER_MANUAL,
    TRIGGER_NETWORK,
    TRIGGER_PERIODIC,
    TRIGGER_PROCESS,
    TRIGGER_RUNTIME,
    EngineHealth,
    EngineMetrics,
    ThreatEvent,
    utc_now,
)
from tauhaulity.realtime.governor import (
    BREAKER_CLOSED,
    BREAKER_HALF_OPEN,
    BREAKER_OPEN,
    CircuitBreaker,
    GovernorStats,
    ResourceGovernor,
    TokenBucket,
    current_rss_mb,
)
from tauhaulity.realtime.responder import (
    DRY_RUN_ENV,
    ActionResponder,
    ResponseAction,
    ThreatBlockedError,
)
from tauhaulity.realtime.scanners import (
    ArtifactScanner,
    CommandScanner,
    ManifestScanner,
    PickleScanner,
    ScanOutcome,
    ScannerMatrix,
    StartupPayloadScanner,
    TriageScanner,
    VenvArtifactScanner,
)

__all__ = [
    # config
    "DEFAULT_ALERT_THRESHOLD",
    "DEFAULT_BLOCK_THRESHOLD",
    "DEFAULT_STRICT_THRESHOLD",
    "ExternalLayerSpec",
    "HostCapabilities",
    "LAYER_AUDIT_HOOK",
    "LAYER_CANARY_FARM",
    "LAYER_DEFINITION_MATCHER",
    "LAYER_DESERIALIZATION_GATE",
    "LAYER_EGRESS_DLP_GATE",
    "LAYER_ENTROPY_RADAR",
    "LAYER_FILE_STATIC_SCAN",
    "LAYER_FS_WATCHER",
    "LAYER_PEP669_MONITOR",
    "LAYER_PORT_MONITOR",
    "LAYER_PROCESS_FREEZE",
    "LAYER_QUARANTINE_ACTION",
    "LAYER_VENV_SUPPLY_WATCH",
    "LAYERS",
    "MODES",
    "MODE_AUTO_GUARD",
    "MODE_OBSERVE",
    "MODE_STRICT",
    "RealtimeConfig",
    "ResourceBudget",
    "DISPOSITION_ACTIVE_FALLBACK",
    "DISPOSITION_ACTIVE_PRIMARY",
    "DISPOSITION_STANDBY_FALLBACK",
    "DISPOSITION_YIELDED_TO_HOST",
    # arbiter
    "LeaseRegistry",
    "OverlapArbiter",
    "describe_states",
    # bus
    "BusItem",
    "BusStats",
    "EventBus",
    "LANES",
    "LANE_CRITICAL",
    "LANE_FILESYSTEM",
    "LANE_PERIODIC",
    "LANE_RUNTIME",
    "lane_for_trigger",
    # confidence
    "ConfidenceEngine",
    "ConfidenceResult",
    "Signal",
    "merge_signal_sets",
    "signals_from_triage",
    "worst_severity",
    # definitions
    "DEFINITION_SCHEMA",
    "DefinitionError",
    "DefinitionTampered",
    "FAMILIES",
    "FAMILY_BEHAVIOR",
    "FAMILY_ENTROPY",
    "FAMILY_HASH",
    "FAMILY_PACKAGE",
    "ThreatDefinitionStore",
    "ThreatRule",
    "build_default_store",
    # engine
    "RealtimeEngine",
    "open_realtime",
    # events
    "ACTION_ALERTED",
    "ACTION_BLOCKED",
    "ACTION_FROZEN",
    "ACTION_NONE",
    "ACTION_QUARANTINED",
    "EngineHealth",
    "EngineMetrics",
    "SEVERITY_CRITICAL",
    "SEVERITY_HIGH",
    "SEVERITY_INFO",
    "SEVERITY_LOW",
    "SEVERITY_MEDIUM",
    "SEVERITY_ORDER",
    "TRIGGER_FILE",
    "TRIGGER_MANUAL",
    "TRIGGER_NETWORK",
    "TRIGGER_PERIODIC",
    "TRIGGER_PROCESS",
    "TRIGGER_RUNTIME",
    "ThreatEvent",
    "utc_now",
    # governor
    "BREAKER_CLOSED",
    "BREAKER_HALF_OPEN",
    "BREAKER_OPEN",
    "CircuitBreaker",
    "GovernorStats",
    "ResourceGovernor",
    "TokenBucket",
    "current_rss_mb",
    # responder
    "ActionResponder",
    "DRY_RUN_ENV",
    "ResponseAction",
    "ThreatBlockedError",
    # scanners
    "ArtifactScanner",
    "CommandScanner",
    "ManifestScanner",
    "PickleScanner",
    "ScanOutcome",
    "ScannerMatrix",
    "StartupPayloadScanner",
    "TriageScanner",
    "VenvArtifactScanner",
]
