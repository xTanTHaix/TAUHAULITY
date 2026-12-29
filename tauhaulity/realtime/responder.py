"""Confidence-gated response: block, alert, contain.

The responder is the only place in the real-time engine that changes the state of
the machine. Keeping every mutation here means the blast radius of a bug is one
auditable module instead of a `PermissionError` raised from six call sites.

Three modes, all of them explicit:

* `auto_guard` blocks at or above the configured threshold and alerts below it.
* `observe` never blocks; it is the sensor deployment.
* `strict` lowers the threshold and also blocks high-suspicion evidence.

A block is always accompanied by a `ThreatBlockedError` on synchronous paths and
by a recorded event on asynchronous ones, so an operator reading a log can tell
the difference between "we saw it" and "we stopped it".
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Final

from tauhaulity.realtime.confidence import ConfidenceResult
from tauhaulity.realtime.config import (
    MODE_OBSERVE,
    MODE_STRICT,
    RealtimeConfig,
)
from tauhaulity.realtime.events import (
    ACTION_ALERTED,
    ACTION_BLOCKED,
    ACTION_FROZEN,
    ACTION_NONE,
    ACTION_QUARANTINED,
    ThreatEvent,
    utc_now,
)

#: Environment variable that a trial run can set to prove the response path is
#: wired without letting it refuse an operation.
DRY_RUN_ENV: Final[str] = "TAUHAULITY_REALTIME_DRY_RUN"

_TRUTHY: Final[frozenset[str]] = frozenset({"1", "true", "yes", "on"})


class ThreatBlockedError(PermissionError):
    """Raised when the engine refused an operation because of a threat verdict.

    The triggering event is attached so a caller can inspect the evidence rather
    than parse an error string. The class derives from `PermissionError` because
    that is what a refused syscall raises, and callers already handle it.
    """

    def __init__(self, event: ThreatEvent) -> None:
        super().__init__(
            f"tauhaulity blocked a {event.severity} threat at confidence "
            f"{event.confidence:.2f}: {event.evidence or event.target}"
        )
        self.event = event


@dataclass(slots=True)
class ResponseAction:
    """What the responder decided to do about one verdict.

    Attributes:
        action: One of the `ACTION_*` constants.
        blocked: True when an operation was actually refused.
        quarantine_path: Destination of a moved artifact, when one was moved.
        frozen_pid: Process that was suspended, when one was.
        detail: Human readable explanation of the decision.
    """

    action: str
    blocked: bool = False
    quarantine_path: str = ""
    frozen_pid: int | None = None
    detail: str = ""


class ActionResponder:
    """Decide and perform the response for one verdict.

    The responder never raises to signal a threat; it returns the action and the
    engine decides whether to assert. That separation is what makes `observe`
    mode possible without a second code path.
    """

    def __init__(
        self,
        config: RealtimeConfig,
        *,
        on_threat: Callable[[ThreatEvent], None] | None = None,
        on_action: Callable[[ThreatEvent], None] | None = None,
    ) -> None:
        if not isinstance(config, RealtimeConfig):
            raise ValueError("config must be a RealtimeConfig")
        self._config = config
        self._on_threat = on_threat
        self._on_action = on_action
        self._dry_run = os.environ.get(DRY_RUN_ENV, "").strip().lower() in _TRUTHY
        self._quarantine_stores: dict[Path, Any] = {}
        self._undo: dict[str, Any] = {}

    @property
    def dry_run(self) -> bool:
        """True when mutating actions are recorded but not performed."""

        return self._dry_run

    def should_block(self, result: ConfidenceResult) -> bool:
        """Return True when the verdict warrants refusing the operation."""

        mode = self._config.mode
        threshold = self._config.effective_block_threshold
        if mode == MODE_OBSERVE:
            return False
        if result.proof:
            return True
        if mode == MODE_STRICT:
            return result.score >= threshold
        return result.score >= threshold

    def should_alert(self, result: ConfidenceResult) -> bool:
        """Return True when the verdict warrants an alert."""

        if result.score <= 0.0:
            return False
        return result.score >= float(self._config.alert_threshold)

    def respond(
        self,
        *,
        result: ConfidenceResult,
        target: str,
        path: Path | None = None,
        pid: int | None = None,
        trigger_kind: str = "manual",
        evidence: str = "",
        detect_ns: int = 0,
        backend_tier: str = "python",
        enforce: bool = True,
    ) -> tuple[ThreatEvent, ResponseAction]:
        """Build the event and perform the response.

        Parameters:
            result: Verdict from the confidence engine.
            target: Path, command or address the verdict concerns.
            path: Resolved path when the target is a file.
            pid: Attributing process when known.
            trigger_kind: One of the `TRIGGER_*` constants.
            evidence: Short explanation, never a secret value.
            detect_ns: `perf_counter_ns` at detection time.
            backend_tier: Native tier that produced the measurement.
            enforce: True for synchronous paths that can refuse the operation.
                Async background triggers pass False so only an actual
                quarantine or freeze sets `blocked=True`.

        Returns:
            The event plus the action that was taken. The caller publishes the
            event; the responder does not own the event stream.
        """

        blocking = self.should_block(result)
        alerting = self.should_alert(result)
        action = ResponseAction(action=ACTION_NONE)

        if blocking and path is not None and self._config.quarantine_on_block:
            action = self._quarantine_target(path, enforce=enforce)
        elif blocking and enforce:
            action = ResponseAction(action=ACTION_BLOCKED, blocked=True, detail="operation refused")

        if blocking and pid is not None and self._config.freeze_on_block:
            frozen = self._freeze_pid(pid, root=self._containing_root(path) if path is not None else None)
            if frozen:
                action = ResponseAction(
                    action=ACTION_FROZEN,
                    blocked=True,
                    frozen_pid=pid,
                    quarantine_path=action.quarantine_path,
                    detail="writer suspended",
                )

        if action.action == ACTION_NONE and (blocking or alerting):
            action = ResponseAction(
                action=ACTION_ALERTED,
                blocked=False,
                detail="alerted without a block",
            )

        event = ThreatEvent(
            event_id=0,
            timestamp_utc=utc_now(),
            monotonic_ns=detect_ns or time.perf_counter_ns(),
            severity=result.severity,
            confidence=result.score,
            matched_rules=result.matched_rules,
            detector=trigger_kind,
            trigger_kind=trigger_kind,
            target=target,
            pid=pid,
            evidence=evidence or result.explanation,
            recommended_action=ACTION_BLOCKED if blocking else ACTION_ALERTED,
            action_taken=action.action,
            blocked=action.blocked,
            backend_tier=backend_tier,
        )
        return event, action

    def raise_if_blocked(self, event: ThreatEvent, action: ResponseAction) -> None:
        """Raise `ThreatBlockedError` when the configuration asks for it.

        Only synchronous callers use this. A background filesystem event must not
        raise into the watcher thread, so the engine never calls it from there.
        """

        if not action.blocked:
            return
        if not self._config.assert_on_block:
            return
        raise ThreatBlockedError(event)

    def _containing_root(self, path: Path) -> Path:
        """Return the configured root containing ``path``, or ``path.parent``."""

        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        for root in self._config.roots:
            try:
                root_resolved = Path(root).resolve()
                resolved.relative_to(root_resolved)
                return root_resolved
            except (OSError, ValueError):
                continue
        return Path(self._config.roots[0]) if self._config.roots else path.parent

    def _quarantine_target(self, path: Path, *, enforce: bool = True) -> ResponseAction:
        """Move a file out of the load path, reversibly."""

        if self._dry_run:
            return ResponseAction(
                action=ACTION_BLOCKED if enforce else ACTION_ALERTED,
                blocked=enforce,
                detail=f"dry run: would quarantine {path.name}",
            )
        try:
            from tauhaulity.tools.quarantine import QuarantineStore, suggest_quarantine

            root = self._containing_root(path)
            store = self._quarantine_stores.get(root)
            if store is None:
                store = QuarantineStore(root)
                self._quarantine_stores[root] = store
            # `suggest_quarantine` returns resolved paths, so the comparison is
            # made against the resolved target and the whole candidate tuple is
            # accepted only when this exact file is eligible.
            target = path.resolve()
            candidates = tuple(suggest_quarantine(path.parent))
            selected = tuple(candidate for candidate in candidates if candidate == target)
            if not selected:
                return ResponseAction(
                    action=ACTION_BLOCKED if enforce else ACTION_ALERTED,
                    blocked=enforce,
                    detail="operation refused; artifact was not quarantine eligible"
                    if enforce
                    else "artifact was not quarantine eligible",
                )
            report = store.quarantine(selected, reason="tauhaulity realtime: confirmed threat")
            moved = getattr(report, "items", ())
            if not moved:
                reason = str(getattr(report, "detail", "") or "quarantine moved 0 artifacts")
                return ResponseAction(
                    action=ACTION_BLOCKED if enforce else ACTION_ALERTED,
                    blocked=enforce,
                    detail=reason,
                )
            destination = str(getattr(moved[0], "item_id", ""))
            return ResponseAction(
                action=ACTION_QUARANTINED,
                blocked=True,
                quarantine_path=destination,
                detail=f"quarantined {len(moved)} artifact(s)",
            )
        except (ImportError, OSError, ValueError, RuntimeError) as exc:
            return ResponseAction(
                action=ACTION_BLOCKED if enforce else ACTION_ALERTED,
                blocked=enforce,
                detail=f"quarantine failed: {type(exc).__name__}",
            )

    def _freeze_pid(self, pid: int, *, root: Path | None = None) -> bool:
        """Suspend a process only when both config and project policy allow it."""

        if self._dry_run:
            return False
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            return False
        if pid == os.getpid():
            # Never suspend the process doing the detection.
            return False
        policy_root = root or (Path(self._config.roots[0]) if self._config.roots else Path.cwd())
        try:
            from tauhaulity.daemon.watch import _policy_freeze_allowed, _suspend_process  # type: ignore[attr-defined]

            allowed, _reason = _policy_freeze_allowed(policy_root)
            if not allowed:
                return False
            return bool(_suspend_process(pid))
        except (ImportError, OSError, RuntimeError):
            return False
