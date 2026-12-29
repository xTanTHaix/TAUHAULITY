"""The real-time engine facade.

This is the one class an embedder needs. It owns the lifecycle, wires the bus,
the arbiter, the scanners, the confidence engine, the responder and the governor
together, and exposes a small synchronous API for the inline cases
(`scan_path`, `scan_bytes`, `scan_command`, `run_full_audit`).

Two invariants shape the design:

* **Importing this module must do nothing observable.** No thread, no audit hook,
  no file write, no singleton construction. Every side effect starts in `start()`.
  That is what lets `import tauhaulity` stay cheap and lets a host decide per
  process whether the engine runs at all.
* **A detection never escapes as an exception unless the caller asked for it.**
  Background work reports through events and callbacks; only a synchronous scan
  with `assert_on_block` raises `ThreatBlockedError`.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Final, Sequence

from tauhaulity.realtime.arbiter import LeaseRegistry, OverlapArbiter
from tauhaulity.realtime.bus import (
    LANE_CRITICAL,
    LANE_FILESYSTEM,
    LANE_PERIODIC,
    LANE_RUNTIME,
    EventBus,
)
from tauhaulity.realtime.confidence import ConfidenceEngine, ConfidenceResult, Signal
from tauhaulity.realtime.config import (
    LAYER_CANARY_FARM,
    LAYER_ENTROPY_RADAR,
    LAYER_FS_WATCHER,
    RealtimeConfig,
)
from tauhaulity.realtime.definitions import (
    FAMILY_ENTROPY,
    DefinitionTampered,
    ThreatDefinitionStore,
    ThreatRule,
)
from tauhaulity.realtime.events import (
    ACTION_ALERTED,
    ACTION_NONE,
    EngineHealth,
    EngineMetrics,
    TRIGGER_FILE,
    TRIGGER_MANUAL,
    TRIGGER_PERIODIC,
    TRIGGER_PROCESS,
    TRIGGER_RUNTIME,
    ThreatEvent,
)
from tauhaulity.realtime.governor import ResourceGovernor
from tauhaulity.realtime.responder import ActionResponder, ThreatBlockedError
from tauhaulity.realtime.scanners import ScanOutcome, ScannerMatrix, inspect_pickle_exec_opcodes

#: The process wide lease registry. Two engine instances in one process cannot
#: both own the same layer for the same root.
_LEASES = LeaseRegistry()

#: Owner tag used for lease claims.
_OWNER_PREFIX: Final[str] = "RealtimeEngine"

#: Bound on the in-memory event log kept for `recent_events()`.
_EVENT_LOG_SIZE: Final[int] = 512


@dataclass(frozen=True, slots=True)
class _Detection:
    """Internal bundle passed from a trigger to the responder."""

    result: ConfidenceResult
    target: str
    path: Path | None
    trigger_kind: str
    evidence: str
    pid: int | None = None


class RealtimeEngine:
    """Standalone opt-in real-time threat engine.

    Constructing an engine performs no I/O beyond reading the definition table
    when `start()` is called. Nothing is spawned, hooked or written until then.
    """

    def __init__(
        self,
        config: RealtimeConfig | None = None,
        *,
        read_only: bool = False,
    ) -> None:
        self._config = config if config is not None else RealtimeConfig()
        if not isinstance(self._config, RealtimeConfig):
            raise ValueError("config must be a RealtimeConfig or None")
        self._read_only = bool(read_only)
        self._started = False
        self._paused = False
        self._started_at = 0.0
        self._lock = threading.Lock()
        self._sequence = 0
        self._events: list[ThreatEvent] = []
        queue_cap = self._config.budget.max_queue_items
        self._bus = EventBus(
            lane_capacity={
                LANE_CRITICAL: min(256, queue_cap),
                LANE_RUNTIME: min(1024, queue_cap),
                LANE_FILESYSTEM: queue_cap,
                LANE_PERIODIC: min(512, queue_cap),
            },
        )
        self._arbiter = OverlapArbiter(self._config)
        self._governor = ResourceGovernor(
            max_file_bytes=self._config.budget.max_file_bytes,
            max_bytes_per_sec=self._config.budget.max_bytes_per_sec,
            rss_soft_limit_mb=self._config.budget.rss_soft_limit_mb,
        )
        self._confidence = ConfidenceEngine()
        self._scanners = ScannerMatrix(
            max_file_bytes=self._config.budget.max_file_bytes,
            governor=self._governor,
        )
        self._responder = ActionResponder(self._config)
        self._definitions: ThreatDefinitionStore | None = None
        self._definitions_tampered = False
        self._watcher: Any = None
        self._worker: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._subscribers: list[Callable[[ThreatEvent], None]] = []
        self._subscriber_lock = threading.Lock()
        self._lease_keys: list[tuple[str, str]] = []
        self._owner = f"{_OWNER_PREFIX}:{id(self)}"
        self._on_threat = None
        self._on_action = None
        self._scans_completed = 0
        self._bytes_triaged = 0
        self._scan_errors = 0
        self._subscriber_dropped = 0
        self._events_blocked = 0
        self._events_alerted = 0
        self._latencies_ms: list[float] = []

    # ---------------------------------------------------------------- lifecycle

    def start(self) -> "RealtimeEngine":
        """Activate the engine.

        Idempotent: a second call returns the same engine without spawning a
        second worker or a second watcher. That is what makes a double import
        inside one host harmless.

        Returns:
            This engine, so `start()` can be chained into a `with` statement.

        Raises:
            RuntimeError: When a layer lease is already held by another engine in
                this process for the same root.
        """

        with self._lock:
            if self._started:
                return self
            self._started_at = time.monotonic()
            self._stop_event.clear()
            self._arbiter.resolve()

            for root in self._config.roots:
                for layer in self._arbiter.active_layers():
                    if layer in (LAYER_FS_WATCHER, LAYER_ENTROPY_RADAR, LAYER_CANARY_FARM):
                        if not _LEASES.acquire(layer, str(root), self._owner):
                            self._release_leases()
                            raise RuntimeError(
                                f"layer {layer} is already owned by another engine for {root}"
                            )
                        self._lease_keys.append((layer, str(root)))

            store = self._open_definitions()
            self._definitions = store

            self._started = True

            if self._worker is not None and self._worker.is_alive():
                raise RuntimeError("previous realtime worker thread has not exited yet")
            self._worker = threading.Thread(
                target=self._run_worker, name="tauhaulity-realtime", daemon=True
            )
            self._worker.start()
        return self

    def stop(self, timeout_s: float = 5.0) -> None:
        """Deactivate the engine and join its worker.

        Parameters:
            timeout_s: Seconds to wait for the worker to finish. A worker that
                does not exit in time retains its slot and leases until it exits
                so a subsequent `start()` cannot spawn a duplicate worker.
        """

        with self._lock:
            if not self._started:
                return
            self._started = False
            self._stop_event.set()
            worker = self._worker
        if worker is not None and worker.is_alive():
            worker.join(timeout=max(0.0, float(timeout_s)))
        with self._lock:
            if worker is None or not worker.is_alive():
                self._worker = None
                self._release_leases()

    def pause(self) -> None:
        """Stop dispatching new events without tearing the engine down."""

        self._paused = True

    def resume(self) -> None:
        """Resume dispatching after a `pause()`."""

        self._paused = False

    @property
    def started(self) -> bool:
        """True between a successful `start()` and `stop()`."""

        return self._started

    @property
    def paused(self) -> bool:
        """True while dispatching is paused."""

        return self._paused

    def __enter__(self) -> "RealtimeEngine":
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()

    # ------------------------------------------------------------------ config

    @property
    def config(self) -> RealtimeConfig:
        """The configuration this engine was built with."""

        return self._config

    @property
    def definitions(self) -> ThreatDefinitionStore | None:
        """The loaded definition store, or None before `start()`."""

        return self._definitions

    def on_threat(self, callback: Callable[[ThreatEvent], None] | None) -> None:
        """Register the alert callback. Pass None to clear it."""

        self._on_threat = callback
        self._responder = ActionResponder(self._config, on_threat=callback, on_action=self._on_action)

    def on_action(self, callback: Callable[[ThreatEvent], None] | None) -> None:
        """Register the containment callback. Pass None to clear it."""

        self._on_action = callback
        self._responder = ActionResponder(self._config, on_threat=self._on_threat, on_action=callback)

    def subscribe(self, callback: Callable[[ThreatEvent], None]) -> bool:
        """Register a subscriber for every event the engine publishes.

        Returns:
            True when the subscriber was added, False when it was already present.
        """

        if not callable(callback):
            raise TypeError("callback must be callable")
        with self._subscriber_lock:
            if callback in self._subscribers:
                return False
            self._subscribers.append(callback)
        return True

    def unsubscribe(self, callback: Callable[[ThreatEvent], None]) -> bool:
        """Remove a previously registered subscriber."""

        with self._subscriber_lock:
            try:
                self._subscribers.remove(callback)
            except ValueError:
                return False
        return True

    # ------------------------------------------------------------ inline scans

    def scan_bytes(self, data: bytes, *, hint: str = "") -> ThreatEvent | None:
        """Triage a byte buffer and score it.

        Parameters:
            data: Payload to examine.
            hint: Optional file name or context used in the event target.

        Returns:
            The published event, or None when nothing matched.

        Raises:
            ThreatBlockedError: When the verdict crosses the block threshold and
                `assert_on_block` is set.
        """

        started = time.perf_counter_ns()
        self._bytes_triaged += len(data)
        import hashlib

        from tauhaulity.core.entropy import fast_shannon_entropy
        from tauhaulity.primitives.loader import get_engine
        from tauhaulity.realtime.confidence import signals_from_triage

        engine = get_engine()
        summary = engine.triage_buffer(data, with_digest=False)
        signals: list[Signal] = []
        if summary is not None:
            flags = summary.flags
            if flags & (1 << 6):  # Verify raw-byte FLAG_PICKLE_EXEC via opcode parser.
                is_pkl, exec_count = inspect_pickle_exec_opcodes(data)
                if not (is_pkl and exec_count > 0):
                    flags &= ~(1 << 6)
            signals = signals_from_triage(
                flags=flags,
                entropy=summary.entropy,
                max_window_entropy=summary.max_window_entropy,
            )
        else:
            # Native tier unavailable: run pure-Python pickle, entropy, and
            # hash-IOC checks instead of silently returning clean.
            is_pkl, exec_count = inspect_pickle_exec_opcodes(data)
            if is_pkl and exec_count > 0:
                signals.append(
                    Signal(
                        name="pickle_exec_opcode",
                        family="behavioral_signatures",
                        weight=0.96,
                        detail=f"{exec_count} executable pickle opcode(s) in the stream",
                        severity="critical",
                    )
                )
            entropy = fast_shannon_entropy(data)
            if entropy >= 7.2:
                signals.append(
                    Signal(
                        name="high_entropy_window",
                        family="entropy_profiles",
                        weight=0.45,
                        detail=f"entropy {entropy:.2f} bits per byte",
                        severity="medium",
                    )
                )

        # Always compute SHA-256 via hashlib (OpenSSL) so hash IOCs match
        # regardless of whether the native triage library is loaded.
        digest = hashlib.sha256(data).hexdigest()
        rule = self._match_hash_rule(digest)
        if rule is not None:
            signals.append(
                Signal(
                    name="hash_known_malicious",
                    family="hash_iocs",
                    weight=float(rule.confidence),
                    detail=rule.description,
                    severity=rule.severity,
                )
            )
        if not signals:
            return None

        result = self._confidence.score(signals)
        detection = _Detection(
            result=result,
            target=hint or digest[:16],
            path=None,
            trigger_kind=TRIGGER_MANUAL,
            evidence=result.explanation,
        )
        event = self._publish_detection(detection, detect_ns=started)
        self._assert_if_blocked(event)
        return event

    def scan_path(self, path: str | Path) -> ThreatEvent | None:
        """Scan one file synchronously.

        Parameters:
            path: File to examine. Directories are refused rather than walked,
                because a synchronous call that suddenly walks a tree has an
                unbounded cost the caller did not ask for.

        Returns:
            The published event, or None when nothing matched.

        Raises:
            ThreatBlockedError: When the verdict crosses the block threshold and
                `assert_on_block` is set.
        """

        target = Path(path)
        started = time.perf_counter_ns()
        # `exists()` and `is_dir()` both stat, so they live inside the same guard
        # as the size read: a path that cannot be inspected is reported as "no
        # event", never as an exception into the caller.
        try:
            if not target.exists():
                return None
            if target.is_dir():
                raise ValueError(f"scan_path expects a file, got a directory: {target}")
            size = target.stat().st_size
        except OSError:
            return None
        if not self._governor.allow_file(size):
            return None

        outcome = self._scanners.scan_path(target, trigger="manual")
        self._scans_completed += 1
        self._bytes_triaged += outcome.bytes_read
        signals = list(outcome.signals)

        rule = self._match_file_rule(target)
        if rule is not None:
            signals.append(
                Signal(
                    name="hash_known_malicious",
                    family="hash_iocs",
                    weight=float(rule.confidence),
                    detail=rule.description,
                    severity=rule.severity,
                )
            )
        if not signals:
            return None

        result = self._confidence.score(signals)
        detection = _Detection(
            result=result,
            target=str(target),
            path=target,
            trigger_kind=TRIGGER_MANUAL,
            evidence=result.explanation,
        )
        event = self._publish_detection(detection, detect_ns=started)
        self._assert_if_blocked(event)
        return event

    def _scan_command_outcome(self, command: str) -> ScanOutcome:
        """Classify a command honoring enabled definition overrides."""

        store = self._definitions
        if store is not None:
            cmd_rule = next(
                (r for r in store.rules if r.rule_id == "COMMAND_REVERSE_SHELL"),
                None,
            )
            if cmd_rule is not None:
                if not cmd_rule.enabled:
                    return ScanOutcome(scanned=True)
                raw_patterns = cmd_rule.match.get("patterns")
                patterns = (
                    tuple(str(p) for p in raw_patterns if isinstance(p, str))
                    if isinstance(raw_patterns, (list, tuple))
                    else None
                )
                return self._scanners.command.scan_text(
                    command,
                    patterns=patterns,
                    weight=float(cmd_rule.confidence),
                    enabled=True,
                )
        return self._scanners.command.scan_text(command)

    def scan_command(self, command: str) -> ThreatEvent | None:
        """Classify a command line.

        Returns:
            The published event, or None when the command looks ordinary.

        Raises:
            ThreatBlockedError: When the verdict crosses the block threshold and
                `assert_on_block` is set.
        """

        started = time.perf_counter_ns()
        outcome = self._scan_command_outcome(command)
        if not outcome.signals:
            return None
        result = self._confidence.score(outcome.signals)
        detection = _Detection(
            result=result,
            target=command[:200],
            path=None,
            trigger_kind=TRIGGER_PROCESS,
            evidence=result.explanation,
        )
        event = self._publish_detection(detection, detect_ns=started)
        self._assert_if_blocked(event)
        return event

    def run_full_audit(self, root: str | Path) -> dict[str, Any]:
        """Run the twelve pillar scan through the existing engine.

        Returns:
            The dossier summary mapping produced by `tauhaulity.engine.run_scan`,
            or a minimal mapping with an `error` key when the audit could not run.
        """

        try:
            from tauhaulity.core.contracts import ScanOptions
            from tauhaulity.core.policy import Policy
            from tauhaulity.engine import run_scan
        except ImportError as exc:
            return {"error": f"audit engine unavailable: {exc}"}

        try:
            report = run_scan(
                Path(root),
                policy=Policy(),
                options=ScanOptions(generate_repro=False, record_telemetry=False),
                write_reports=False,
            )
        except Exception as exc:  # the audit must never take the host down
            self._scan_errors += 1
            return {"error": f"{type(exc).__name__}: {exc}"}
        summary = getattr(report, "summary", None)
        if callable(summary):
            try:
                return dict(summary())
            except Exception as exc:
                self._scan_errors += 1
                return {"error": f"summary failed: {type(exc).__name__}"}
        verdict = getattr(report, "verdict", None)
        if verdict is not None:
            return {"verdict": str(verdict)}
        return {"ok": True}

    def ingest_file_event(self, path: str | Path, action: str = "modified") -> bool:
        """Feed a filesystem event from a host watcher.

        A host that owns `FS_WATCHER` uses this instead of letting the engine
        open a second directory handle.

        Returns:
            True when the event was queued, False when the lane was full.
        """

        target = Path(path)
        critical = self._is_canary(target)
        lane = LANE_CRITICAL if critical else LANE_FILESYSTEM
        event_kind = "canary" if critical else action
        return self._bus.publish(
            lane,
            event_kind,
            str(target),
            {"trigger": TRIGGER_FILE, "action": action},
            coalesce=not critical,
        )

    def ingest_runtime_event(
        self,
        kind: str,
        target: str,
        *,
        detail: str = "",
        pid: int | None = None,
    ) -> bool:
        """Feed a runtime audit event from a host hook."""

        return self._bus.publish(
            LANE_RUNTIME,
            kind,
            target,
            {"trigger": TRIGGER_RUNTIME, "detail": detail, "pid": pid},
            coalesce=False,
        )

    # --------------------------------------------------------------- definition

    def update_definitions(self, rules: Sequence[ThreatRule], *, version: str) -> None:
        """Replace the definition table and reload it into the engine.

        Parameters:
            rules: The complete new rule set.
            version: New table version string.

        Raises:
            DefinitionError: When the table cannot be persisted.
        """

        store = self._definitions
        if store is None:
            store = self._open_definitions()
            self._definitions = store
        store.update(rules, version=version)

    def _open_definitions(self) -> ThreatDefinitionStore:
        """Open the definition store, creating the default table on first run."""

        explicit = self._config.definition_path
        if explicit is not None:
            store = ThreatDefinitionStore(
                path=Path(explicit),
                root=Path(explicit).parent,
            )
        else:
            root = self._config.roots[0] if self._config.roots else Path.cwd()
            store = ThreatDefinitionStore.default_for(Path(root))
        try:
            store.load(create=not self._read_only)
            self._definitions_tampered = bool(store.tampered)
        except DefinitionTampered:
            # Preserve baseline detection while surfacing the verification failure.
            from tauhaulity.realtime.definitions import build_default_store

            fallback = build_default_store(store.root)
            fallback.path = store.path
            fallback.tampered = True
            self._definitions_tampered = True
            store = fallback
        except Exception:
            # An unreadable or corrupt table must not prevent startup; retain
            # the shipped defaults and surface the verification failure flag.
            from tauhaulity.realtime.definitions import build_default_store

            fallback = build_default_store(store.root)
            fallback.path = store.path
            fallback.tampered = True
            self._definitions_tampered = True
            store = fallback
        return store

    # ------------------------------------------------------------------ health

    def health(self) -> EngineHealth:
        """Return a snapshot of layer state and definition freshness."""

        active = self._arbiter.active_layers()
        yielded = self._arbiter.yielded_layers()
        store = self._definitions
        return EngineHealth(
            started=self._started,
            mode=self._config.mode,
            active_layers=active,
            yielded_layers=yielded,
            definition_version=store.version if store else "",
            definition_age_s=store.age_s() if store else 0.0,
            definitions_tampered=bool(self._definitions_tampered or (store.tampered if store else False)),
            queue_depths=self._bus.depths(),
            dropped_by_lane=self._bus.stats().dropped_by_lane,
            coalesced_count=self._bus.stats().coalesced,
            breaker_states=self._governor.breaker_states(),
            backend_tier=self._backend_tier(),
            subscriber_count=len(self._subscribers),
        )

    def metrics(self) -> EngineMetrics:
        """Return the engine's counters."""

        uptime = 0.0
        if self._started_at > 0.0:
            uptime = max(0.0, time.monotonic() - self._started_at)
        p50, p95 = self._latency_percentiles()
        return EngineMetrics(
            events_emitted=self._sequence,
            events_blocked=self._events_blocked,
            events_alerted=self._events_alerted,
            scans_completed=self._scans_completed,
            bytes_triaged=self._bytes_triaged,
            scan_errors=self._scan_errors,
            subscriber_dropped=self._subscriber_dropped,
            uptime_s=uptime,
            p50_latency_ms=p50,
            p95_latency_ms=p95,
        )

    def recent_events(self, limit: int = 50) -> tuple[ThreatEvent, ...]:
        """Return the most recent events, newest last."""

        if limit <= 0:
            return ()
        return tuple(self._events[-limit:])

    # ------------------------------------------------------------------ internals

    def _backend_tier(self) -> str:
        """Return the native tier backing the measurements."""

        try:
            from tauhaulity.primitives.loader import get_engine

            return str(get_engine().backend)
        except (ImportError, OSError, RuntimeError, ValueError):
            return "python"

    def _match_hash_rule(self, digest: str) -> ThreatRule | None:
        """Return the definition rule that indexes a digest, if any."""

        store = self._definitions
        if store is None:
            return None
        return store.match_hash(digest)

    def _match_file_rule(self, path: Path) -> ThreatRule | None:
        """Return the definition rule that indexes a file's digest, if any."""

        store = self._definitions
        if store is None:
            return None
        try:
            import hashlib

            limit = self._config.budget.max_file_bytes
            with path.open("rb") as handle:
                payload = handle.read(limit + 1)
            if len(payload) > limit:
                return None
            digest = hashlib.sha256(payload).hexdigest()
        except (OSError, ValueError):
            return None
        return store.match_hash(digest)

    def _is_canary(self, path: Path) -> bool:
        """Return True when a path is inside the canary farm."""

        try:
            from tauhaulity.daemon.canary import is_canary_path  # type: ignore[attr-defined]
        except ImportError:
            return False
        try:
            return bool(is_canary_path(path))
        except (OSError, ValueError):
            return False

    def _publish_detection(
        self, detection: _Detection, *, detect_ns: int, enforce: bool = True
    ) -> ThreatEvent:
        """Turn a detection into a published event and perform the response."""

        event, action = self._responder.respond(
            result=detection.result,
            target=detection.target,
            path=detection.path,
            pid=detection.pid,
            trigger_kind=detection.trigger_kind,
            evidence=detection.evidence,
            detect_ns=detect_ns,
            backend_tier=self._backend_tier(),
            enforce=enforce,
        )
        self._sequence += 1
        stamped = ThreatEvent(
            event_id=self._sequence,
            timestamp_utc=event.timestamp_utc,
            monotonic_ns=event.monotonic_ns,
            severity=event.severity,
            confidence=event.confidence,
            matched_rules=event.matched_rules,
            pillar=event.pillar,
            detector=event.detector,
            trigger_kind=event.trigger_kind,
            target=event.target,
            pid=event.pid,
            sha256=event.sha256,
            entropy=event.entropy,
            evidence=event.evidence,
            recommended_action=event.recommended_action,
            action_taken=event.action_taken,
            blocked=event.blocked,
            backend_tier=event.backend_tier,
        )
        self._events.append(stamped)
        if len(self._events) > _EVENT_LOG_SIZE:
            del self._events[: len(self._events) - _EVENT_LOG_SIZE]
        if stamped.blocked:
            self._events_blocked += 1
        elif stamped.action_taken == ACTION_ALERTED:
            self._events_alerted += 1
        if detect_ns:
            elapsed_ms = (time.perf_counter_ns() - detect_ns) / 1_000_000.0
            self._latencies_ms.append(elapsed_ms)
            if len(self._latencies_ms) > _EVENT_LOG_SIZE:
                del self._latencies_ms[: len(self._latencies_ms) - _EVENT_LOG_SIZE]

        self._notify(stamped, action.blocked)
        return stamped

    def _notify(self, event: ThreatEvent, blocked: bool) -> None:
        """Call the alert, action and subscriber callbacks, isolating failures."""

        callback = self._on_threat
        if callback is not None and (event.blocked or event.action_taken != ACTION_NONE):
            try:
                callback(event)
            except Exception:
                self._subscriber_dropped += 1
        if blocked:
            action_callback = self._on_action
            if action_callback is not None:
                try:
                    action_callback(event)
                except Exception:
                    self._subscriber_dropped += 1
        with self._subscriber_lock:
            subscribers = list(self._subscribers)
        for subscriber in subscribers:
            try:
                subscriber(event)
            except Exception:
                self._subscriber_dropped += 1

    def _assert_if_blocked(self, event: ThreatEvent | None) -> None:
        """Raise `ThreatBlockedError` for a blocking event when configured."""

        if event is None or not event.blocked:
            return
        if not self._config.assert_on_block:
            return
        raise ThreatBlockedError(event)

    def _latency_percentiles(self) -> tuple[float | None, float | None]:
        """Return the p50 and p95 latency in milliseconds."""

        if not self._latencies_ms:
            return None, None
        ordered = sorted(self._latencies_ms)
        p50 = ordered[len(ordered) // 2]
        p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
        return round(p50, 4), round(p95, 4)

    def _release_leases(self) -> None:
        """Release every layer lease this engine holds."""

        for layer, root in self._lease_keys:
            _LEASES.release(layer, root, self._owner)
        self._lease_keys.clear()

    def _reconcile_layers(self) -> None:
        """Re-evaluate host capabilities and reconcile layer leases."""

        with self._lock:
            if not self._started:
                return
            self._arbiter.resolve()
            desired: set[tuple[str, str]] = set()
            for root in self._config.roots:
                for layer in self._arbiter.active_layers():
                    if layer in (LAYER_FS_WATCHER, LAYER_ENTROPY_RADAR, LAYER_CANARY_FARM):
                        desired.add((layer, str(root)))
            held = set(self._lease_keys)
            for layer, root in held - desired:
                _LEASES.release(layer, root, self._owner)
                self._lease_keys.remove((layer, root))
            for layer, root in desired - held:
                if _LEASES.acquire(layer, root, self._owner):
                    self._lease_keys.append((layer, root))

    def _run_worker(self) -> None:
        """Dispatcher loop: drain priority-first items, reconcile layers, reload rules."""

        last_periodic = time.monotonic()
        while not self._stop_event.is_set():
            self._stop_event.wait(0.05)
            if self._stop_event.is_set():
                break
            if self._paused:
                continue
            # Drain one highest-priority item per iteration so urgent P0 events
            # always preempt queued filesystem or periodic work.
            while not self._stop_event.is_set() and not self._paused:
                items = self._bus.drain(limit=1)
                if not items:
                    break
                try:
                    self._handle_item(items[0])
                except Exception:
                    # Contain per-item faults without discarding later items.
                    self._scan_errors += 1
            now = time.monotonic()
            if now - last_periodic >= float(self._config.periodic_interval_s):
                last_periodic = now
                try:
                    self._reconcile_layers()
                    self._run_periodic()
                except Exception:
                    self._scan_errors += 1

    def _handle_item(self, item: Any) -> None:
        """Process one queued notification."""

        if item.kind in ("modified", "created", "renamed"):
            path = Path(item.target)
            self._handle_file_trigger(path, item.kind)
            return
        if item.kind == "canary":
            path = Path(item.target)
            self._handle_canary_trigger(path)
            return
        payload = item.payload or {}
        if payload.get("trigger") == TRIGGER_RUNTIME:
            self._handle_runtime_trigger(
                item.kind, item.target, str(payload.get("detail", "")), payload.get("pid")
            )

    def _relative_for_exclusion(self, path: Path) -> str:
        """Return a path relative to its containing root for exclusion matching."""

        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        for root in self._config.roots:
            try:
                root_resolved = Path(root).resolve()
                return resolved.relative_to(root_resolved).as_posix()
            except (OSError, ValueError):
                continue
        return path.name

    def _handle_file_trigger(self, path: Path, action: str) -> None:
        """Scan a file that a watcher reported changed."""

        if not path.exists() or path.is_dir():
            return
        if self._config.excluded(self._relative_for_exclusion(path)):
            return
        try:
            size = path.stat().st_size
        except OSError:
            return
        if not self._governor.allow_file(size):
            return
        if not self._governor.allow_bytes(size):
            return

        outcome: ScanOutcome = self._scanners.scan_path(path, trigger="file")
        self._scans_completed += 1
        self._bytes_triaged += outcome.bytes_read
        signals = list(outcome.signals)
        # Always check known-malicious hash IOCs before returning early on empty
        # heuristic signals so clean-looking indexed files are still detected.
        rule = self._match_file_rule(path)
        if rule is not None:
            signals.append(
                Signal(
                    name="hash_known_malicious",
                    family="hash_iocs",
                    weight=float(rule.confidence),
                    detail=rule.description,
                    severity=rule.severity,
                )
            )
        if not signals:
            return
        result = self._confidence.score(signals)
        detection = _Detection(
            result=result,
            target=str(path),
            path=path,
            trigger_kind=TRIGGER_FILE,
            evidence=f"{action}: {result.explanation}",
        )
        self._publish_detection(detection, detect_ns=time.perf_counter_ns(), enforce=False)

    def _handle_canary_trigger(self, path: Path) -> None:
        """A canary file changed: this is proof of a writer, not a suspicion."""

        result = self._confidence.score(
            [
                Signal(
                    name="canary_touched",
                    family="behavioral_signatures",
                    weight=1.0,
                    detail=f"canary {path.name} was modified",
                    severity="critical",
                )
            ]
        )
        detection = _Detection(
            result=result,
            target=str(path),
            path=path,
            trigger_kind=TRIGGER_FILE,
            evidence="canary tripwire touched",
        )
        self._publish_detection(detection, detect_ns=time.perf_counter_ns(), enforce=False)

    def _handle_runtime_trigger(
        self, kind: str, target: str, detail: str, pid: int | None
    ) -> None:
        """Score a runtime audit event."""

        if kind == "command":
            outcome = self._scan_command_outcome(target)
        else:
            outcome = ScanOutcome()
        signals = list(outcome.signals)
        if not signals:
            return
        result = self._confidence.score(signals)
        detection = _Detection(
            result=result,
            target=target,
            path=None,
            trigger_kind=TRIGGER_RUNTIME,
            evidence=detail or result.explanation,
            pid=pid if isinstance(pid, int) else None,
        )
        self._publish_detection(detection, detect_ns=time.perf_counter_ns(), enforce=False)

    def _run_periodic(self) -> None:
        """Low priority integrity sweep."""

        if not self._governor.allow_periodic():
            return
        store = self._definitions
        if store is not None:
            store.reload()
        # An entropy profile rule that a periodic sweep can check is deliberately
        # narrow: the sweep reports only when a rule family has something to say.
        if not store or not store.rules_for(FAMILY_ENTROPY):
            return
        self._bus.publish(
            LANE_PERIODIC,
            "periodic_complete",
            ",".join(str(root) for root in self._config.roots) or ".",
            {"trigger": TRIGGER_PERIODIC},
            coalesce=True,
        )


def open_realtime(
    roots: Sequence[str | Path] = (),
    *,
    mode: str = "auto_guard",
    block_threshold: float | None = None,
    on_threat: Callable[[ThreatEvent], None] | None = None,
    host_layers: Any = None,
    **kwargs: Any,
) -> RealtimeEngine:
    """Build and start an engine in one call.

    Parameters:
        roots: Directories to watch and scan.
        mode: Operating mode, see `RealtimeConfig`.
        block_threshold: Override for the block threshold.
        on_threat: Alert callback.
        host_layers: A `HostCapabilities` instance describing layers the host
            already covers.
        **kwargs: Additional `RealtimeConfig` keyword arguments.

    Returns:
        A started `RealtimeEngine`. Use it as a context manager or call `stop()`.
    """

    from tauhaulity.realtime.config import HostCapabilities

    capabilities = host_layers if isinstance(host_layers, HostCapabilities) else HostCapabilities()
    config = RealtimeConfig(
        roots=roots,
        mode=mode,
        block_threshold=block_threshold,
        host_capabilities=capabilities,
        **kwargs,
    )
    engine = RealtimeEngine(config)
    if on_threat is not None:
        engine.on_threat(on_threat)
    engine.start()
    return engine
