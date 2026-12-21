"""No-GIL concurrency stress harness for TAUHAULITY v0.6.5 (Axis 4).

Exercises the real concurrency primitives under simultaneous ``threading.Barrier``
contention without mocks or substitutes:

1. ``PidVerifiedSeqLock`` contention: 1W+15R and 1W+31R across 100,000 writes
   of CRC-32 checksummed 128-byte structured frames.
2. ``PidVerifiedSeqLock`` dead-holder reclamation race: 100 epochs of an
   abandoned odd ticket with provably dead PID ``999_999_999`` released across
   ``Barrier(16)`` simultaneously.
3. ``SpscRing`` integrity: 1P1C transfer of 100,000 checksummed 128-byte frames
   plus multi-producer / multi-consumer ``Barrier(8)`` adversarial probes
   (both established-owner and fresh-ring ownership races).
4. ``audit_hook`` storm: 16-thread and 32-thread barrier storms totaling
   100,000 operations under armed ``shield(GuardPolicy(enforce=True))``.

Dual execution modes:
- ``pytest -m slow tests/test_nogil_stress.py``
- ``python3.13t tests/test_nogil_stress.py`` (zero third-party dependencies)

The audit-hook storm always runs in a fresh child interpreter so the
irreversible PEP-578 hook never leaks into pytest or across runs, and any
interpreter crash (such as a segfault) surfaces cleanly as a non-zero exit code.
"""

from __future__ import annotations

import importlib.util
import json
import os
import platform
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

os.environ.setdefault("TAUHAULITY_NO_AUTO", "1")

try:
    import pytest

    pytestmark = pytest.mark.slow
except ImportError:
    pytest = None  # type: ignore[assignment]

from tauhaulity.core.seqlock import PidVerifiedSeqLock, SeqLockTimeout, process_alive
from tauhaulity.core.spsc import ConsumerViolation, ProducerViolation, SpscRing

FRAME_BYTES: Final[int] = 128
_FRAME_STRUCT: Final[struct.Struct] = struct.Struct("<QQQ104s")
_BODY_STRUCT: Final[struct.Struct] = struct.Struct("<QQ104s")
assert _FRAME_STRUCT.size == FRAME_BYTES
assert _BODY_STRUCT.size == FRAME_BYTES - 8

SEQLOCK_WRITES: Final[int] = 100_000
SEQLOCK_RECLAIM_EPOCHS: Final[int] = 100
SPSC_MESSAGES: Final[int] = 100_000
SPSC_ADVERSARIAL_ROUNDS: Final[int] = 50
STORM_TOTAL_OPS: Final[int] = 100_000
DEAD_PID: Final[int] = 999_999_999
STORM_JSON_PREFIX: Final[str] = "STORM_JSON:"
_SYNTHETIC_ENV_TOKEN: Final[str] = "ghp_" + "NoGilStress0123456789abcdef012345678"


def is_gil_enabled() -> bool:
    """Return True when the active interpreter reports the GIL is enabled."""

    checker = getattr(sys, "_is_gil_enabled", None)
    if callable(checker):
        return bool(checker())
    return True


def provenance_banner() -> str:
    """Build an explicit interpreter and GIL state provenance banner."""

    gil_on = is_gil_enabled()
    short_version = sys.version.split()[0]
    free_threaded_tag = "t" if not gil_on else ""
    return (
        f"PYTHON={short_version}{free_threaded_tag} "
        f"GIL_ENABLED={gil_on} "
        f"GIL_DISABLED={not gil_on} "
        f"PLATFORM={platform.platform()} "
        f"CPUS={os.cpu_count()}"
    )


def _pattern_pad(seq: int, epoch: int) -> bytes:
    """Derive 104 deterministic non-static payload bytes from (seq, epoch)."""

    word = ((seq * 2654435761) ^ (epoch * 2246822519)) & 0xFFFFFFFF
    return word.to_bytes(4, "little") * 26


def pack_frame(seq: int, epoch: int = 0) -> bytes:
    """Pack an exact 128-byte CRC-32 checksummed structured test frame."""

    pad = _pattern_pad(seq, epoch)
    crc = zlib.crc32(_BODY_STRUCT.pack(seq, epoch, pad)) & 0xFFFFFFFF
    return _FRAME_STRUCT.pack(seq, crc, epoch, pad)


def verify_frame(raw: bytes) -> tuple[int, int, str | None]:
    """Validate frame length, CRC-32 checksum, and deterministic payload pad."""

    if len(raw) != FRAME_BYTES:
        return -1, -1, f"torn_length:{len(raw)}"
    seq, crc, epoch, pad = _FRAME_STRUCT.unpack(raw)
    expected_crc = zlib.crc32(_BODY_STRUCT.pack(seq, epoch, pad)) & 0xFFFFFFFF
    if crc != expected_crc:
        return seq, epoch, f"crc_mismatch:{crc:#x}!={expected_crc:#x}"
    if pad != _pattern_pad(seq, epoch):
        return seq, epoch, "payload_mismatch"
    return seq, epoch, None


@dataclass(frozen=True, slots=True)
class SeqLockResult:
    """Measured telemetry from a 1W+NR ``PidVerifiedSeqLock`` contention run."""

    readers: int
    writes: int
    max_retries: int
    elapsed_s: float
    total_reads: int
    final_seq: int
    torn_reads: int
    crc_errors: int
    seq_regressions: int
    timeouts: int
    other_errors: int
    stuck_threads: int
    writer_error: str


@dataclass(frozen=True, slots=True)
class DeadHolderResult:
    """Measured telemetry from the ``Barrier(16)`` dead-holder reclamation race."""

    epochs: int
    threads: int
    elapsed_s: float
    total_recoveries: int
    bad_recovery_epochs: int
    non_monotonic_epochs: int
    odd_ticket_epochs: int
    corrupt_reads: int
    timeouts: int
    other_errors: int
    stuck_threads: int


@dataclass(frozen=True, slots=True)
class SpscTransferResult:
    """Measured telemetry from a 1P1C ``SpscRing`` checksummed transfer."""

    messages: int
    capacity: int
    elapsed_s: float
    produced: int
    consumed: int
    dropped: int
    high_water: int
    received: int
    lost: int
    corrupted: int
    reordered: int
    errors: int
    stuck_threads: int


@dataclass(frozen=True, slots=True)
class SpscAdversarialResult:
    """Measured telemetry from ``Barrier(8)`` MPMC contract violation probes."""

    rounds: int
    threads: int
    elapsed_s: float
    established_producer_missed: int
    established_consumer_missed: int
    established_corrupt: int
    fresh_multi_producer_rounds: int
    fresh_max_concurrent_producers: int
    fresh_multi_consumer_rounds: int
    fresh_max_concurrent_consumers: int
    fresh_unexpected_errors: int
    stuck_threads: int


@dataclass(frozen=True, slots=True)
class AuditStormResult:
    """Measured telemetry from an isolated ``audit_hook`` multi-thread storm."""

    threads: int
    total_ops: int
    elapsed_s: float
    ops_executed: int
    allowed_reads: int
    secret_attempts: int
    secret_denials: int
    secret_leaks: int
    connect_attempts: int
    connect_denials: int
    connect_leaks: int
    stats_calls: int
    denials_calls: int
    events_calls: int
    provenance_calls: int
    policy_calls: int
    recorded_denials_delta: int
    blocked_events_delta: int
    hook_errors_delta: int
    dict_changed_errors: int
    other_errors: int
    sample_error: str
    stuck_threads: int
    exit_code: int


def run_seqlock_contention(
    readers: int,
    *,
    writes: int = SEQLOCK_WRITES,
    max_retries: int = 64,
    timeout_ms: float = 5000.0,
    timeout_s: float = 120.0,
) -> SeqLockResult:
    """Stress ``PidVerifiedSeqLock`` with 1 writer and ``readers`` concurrent readers."""

    lock = PidVerifiedSeqLock(timeout_ms=timeout_ms, max_retries=max_retries)
    barrier = threading.Barrier(readers + 1, timeout=30.0)
    done = threading.Event()
    deadline = time.monotonic() + timeout_s
    writer_errors: list[str] = []

    read_counts = [0] * readers
    torn_counts = [0] * readers
    crc_counts = [0] * readers
    regression_counts = [0] * readers
    timeout_counts = [0] * readers
    other_counts = [0] * readers

    def writer() -> None:
        try:
            barrier.wait()
            for seq in range(1, writes + 1):
                if time.monotonic() > deadline:
                    writer_errors.append(f"writer_deadline_exceeded_at_{seq}")
                    return
                lock.write(pack_frame(seq, epoch=1))
        except BaseException as exc:
            writer_errors.append(f"{type(exc).__name__}: {exc}")
        finally:
            done.set()

    def reader(idx: int) -> None:
        last_seq = 0
        local_reads = 0
        local_torn = 0
        local_crc = 0
        local_regress = 0
        local_timeouts = 0
        local_other = 0
        try:
            barrier.wait()
            while True:
                finished = done.is_set()
                if time.monotonic() > deadline:
                    local_other += 1
                    break
                try:
                    raw = lock.read()
                except SeqLockTimeout:
                    local_timeouts += 1
                    if finished:
                        break
                    continue
                if raw is None:
                    if finished:
                        break
                    continue
                seq, epoch, err = verify_frame(raw)
                local_reads += 1
                if err is not None:
                    if err.startswith("torn_length:"):
                        local_torn += 1
                    else:
                        local_crc += 1
                elif epoch != 1:
                    local_crc += 1
                elif seq < last_seq:
                    local_regress += 1
                else:
                    last_seq = seq
                if finished:
                    break
        except BaseException:
            local_other += 1
        finally:
            read_counts[idx] = local_reads
            torn_counts[idx] = local_torn
            crc_counts[idx] = local_crc
            regression_counts[idx] = local_regress
            timeout_counts[idx] = local_timeouts
            other_counts[idx] = local_other

    started = time.perf_counter()
    threads = [threading.Thread(target=writer, name="seqlock-writer")]
    threads.extend(
        threading.Thread(target=reader, args=(i,), name=f"seqlock-reader-{i}")
        for i in range(readers)
    )
    for thread in threads:
        thread.start()
    stuck = 0
    for thread in threads:
        remaining = max(0.1, deadline - time.monotonic() + 5.0)
        thread.join(timeout=remaining)
        if thread.is_alive():
            stuck += 1
    elapsed = time.perf_counter() - started

    final_raw = lock.try_read()
    final_seq = -1
    if final_raw is not None:
        parsed_seq, parsed_epoch, parsed_err = verify_frame(final_raw)
        if parsed_err is None and parsed_epoch == 1:
            final_seq = parsed_seq

    return SeqLockResult(
        readers=readers,
        writes=writes,
        max_retries=max_retries,
        elapsed_s=round(elapsed, 4),
        total_reads=sum(read_counts),
        final_seq=final_seq,
        torn_reads=sum(torn_counts),
        crc_errors=sum(crc_counts),
        seq_regressions=sum(regression_counts),
        timeouts=sum(timeout_counts),
        other_errors=sum(other_counts),
        stuck_threads=stuck,
        writer_error=writer_errors[0] if writer_errors else "",
    )


def _assert_seqlock_result(result: SeqLockResult) -> None:
    """Assert zero tears, checksum mismatches, regressions, timeouts, or stalls."""

    assert result.stuck_threads == 0, f"seqlock stuck threads: {result}"
    assert result.writer_error == "", f"seqlock writer failed: {result}"
    assert result.final_seq == result.writes, f"seqlock final seq mismatch: {result}"
    assert result.total_reads > 0, f"seqlock readers recorded zero reads: {result}"
    assert result.torn_reads == 0, f"seqlock torn reads detected: {result}"
    assert result.crc_errors == 0, f"seqlock checksum/payload errors: {result}"
    assert result.seq_regressions == 0, f"seqlock sequence regressions: {result}"
    assert result.timeouts == 0, f"seqlock timeouts/livelocks: {result}"
    assert result.other_errors == 0, f"seqlock unexpected errors: {result}"


def run_seqlock_dead_holder_race(
    *,
    epochs: int = SEQLOCK_RECLAIM_EPOCHS,
    threads_count: int = 16,
    timeout_s: float = 60.0,
) -> DeadHolderResult:
    """Race ``threads_count`` readers reclaiming an abandoned odd ticket per epoch."""

    if process_alive(DEAD_PID):
        raise RuntimeError(f"dead sentinel PID {DEAD_PID} unexpectedly reports alive")

    lock = PidVerifiedSeqLock(timeout_ms=1.0, max_retries=128)
    start_barrier = threading.Barrier(threads_count + 1, timeout=30.0)
    done_barrier = threading.Barrier(threads_count + 1, timeout=30.0)
    stop_flag = threading.Event()
    current_epoch = 0

    epoch_results: list[tuple[bytes | None, str | None]] = [(None, None)] * threads_count
    timeouts = 0
    corrupt_reads = 0
    other_errors = 0
    bad_recovery_epochs = 0
    non_monotonic_epochs = 0
    odd_ticket_epochs = 0

    def worker(idx: int) -> None:
        while True:
            try:
                start_barrier.wait()
            except threading.BrokenBarrierError:
                return
            if stop_flag.is_set():
                return
            raw: bytes | None = None
            err: str | None = None
            try:
                raw = lock.read()
            except SeqLockTimeout:
                err = "timeout"
            except BaseException as exc:
                err = f"{type(exc).__name__}: {exc}"
            epoch_results[idx] = (raw, err)
            try:
                done_barrier.wait()
            except threading.BrokenBarrierError:
                return

    started = time.perf_counter()
    deadline = time.monotonic() + timeout_s
    threads = [
        threading.Thread(target=worker, args=(i,), name=f"reclaim-worker-{i}")
        for i in range(threads_count)
    ]
    for thread in threads:
        thread.start()

    try:
        for epoch in range(1, epochs + 1):
            if time.monotonic() > deadline:
                other_errors += 1
                break
            current_epoch = epoch
            expected = pack_frame(epoch, epoch=epoch)
            lock.write(expected)
            ticket_before = lock.ticket
            recoveries_before = lock.recoveries
            lock.inject_torn_state(DEAD_PID, age_ms=25.0)
            for idx in range(threads_count):
                epoch_results[idx] = (None, None)

            start_barrier.wait()
            done_barrier.wait()

            ticket_after = lock.ticket
            recoveries_delta = lock.recoveries - recoveries_before
            if recoveries_delta != 1:
                bad_recovery_epochs += 1
            if ticket_after & 1:
                odd_ticket_epochs += 1
            if ticket_after <= ticket_before:
                non_monotonic_epochs += 1

            for raw, err in epoch_results:
                if err == "timeout":
                    timeouts += 1
                elif err is not None:
                    other_errors += 1
                elif raw is None:
                    corrupt_reads += 1
                else:
                    seq, frame_epoch, frame_err = verify_frame(raw)
                    if frame_err is not None or seq != current_epoch or frame_epoch != current_epoch:
                        corrupt_reads += 1
    finally:
        stop_flag.set()
        if not start_barrier.broken:
            try:
                start_barrier.wait()
            except threading.BrokenBarrierError:
                pass
        start_barrier.abort()
        done_barrier.abort()

    stuck = 0
    for thread in threads:
        thread.join(timeout=10.0)
        if thread.is_alive():
            stuck += 1
    elapsed = time.perf_counter() - started

    return DeadHolderResult(
        epochs=epochs,
        threads=threads_count,
        elapsed_s=round(elapsed, 4),
        total_recoveries=lock.recoveries,
        bad_recovery_epochs=bad_recovery_epochs,
        non_monotonic_epochs=non_monotonic_epochs,
        odd_ticket_epochs=odd_ticket_epochs,
        corrupt_reads=corrupt_reads,
        timeouts=timeouts,
        other_errors=other_errors,
        stuck_threads=stuck,
    )


def _assert_dead_holder_result(result: DeadHolderResult) -> None:
    """Assert exactly one reclamation and clean snapshots per dead-holder epoch."""

    assert result.stuck_threads == 0, f"dead-holder stuck threads: {result}"
    assert result.total_recoveries == result.epochs, f"unexpected recoveries count: {result}"
    assert result.bad_recovery_epochs == 0, f"non-singular reclamation epochs: {result}"
    assert result.non_monotonic_epochs == 0, f"ticket monotonicity violated: {result}"
    assert result.odd_ticket_epochs == 0, f"odd ticket remained after recovery: {result}"
    assert result.corrupt_reads == 0, f"corrupt snapshot during reclaim: {result}"
    assert result.timeouts == 0, f"reclaim reader timeouts: {result}"
    assert result.other_errors == 0, f"reclaim unexpected errors: {result}"


def run_spsc_1p1c(
    *,
    messages: int = SPSC_MESSAGES,
    capacity: int = 1024,
    timeout_s: float = 120.0,
) -> SpscTransferResult:
    """Stream ``messages`` checksummed 128-byte frames across 1 producer and 1 consumer."""

    ring = SpscRing(capacity=capacity, slot_bytes=FRAME_BYTES)
    barrier = threading.Barrier(2, timeout=30.0)
    done = threading.Event()
    deadline = time.monotonic() + timeout_s

    received = 0
    corrupted = 0
    reordered = 0
    errors = 0

    def producer() -> None:
        nonlocal errors
        try:
            barrier.wait()
            for seq in range(1, messages + 1):
                frame = pack_frame(seq, epoch=2)
                spins = 0
                while not ring.put(frame):
                    spins += 1
                    if spins & 63 == 0:
                        if time.monotonic() > deadline:
                            errors += 1
                            return
                        time.sleep(0)
        except BaseException:
            errors += 1
        finally:
            done.set()

    def consumer() -> None:
        nonlocal received, corrupted, reordered, errors
        expected_seq = 1
        spins = 0
        try:
            barrier.wait()
            while True:
                item = ring.get()
                if item is None:
                    if done.is_set() and ring.empty:
                        break
                    spins += 1
                    if spins & 63 == 0:
                        if time.monotonic() > deadline:
                            errors += 1
                            return
                        time.sleep(0)
                    continue
                spins = 0
                received += 1
                seq, epoch, err = verify_frame(item)
                if err is not None or epoch != 2:
                    corrupted += 1
                elif seq != expected_seq:
                    reordered += 1
                expected_seq = seq + 1 if err is None else expected_seq + 1
        except BaseException:
            errors += 1

    started = time.perf_counter()
    t_prod = threading.Thread(target=producer, name="spsc-producer")
    t_cons = threading.Thread(target=consumer, name="spsc-consumer")
    t_prod.start()
    t_cons.start()
    stuck = 0
    for thread in (t_prod, t_cons):
        remaining = max(0.1, deadline - time.monotonic() + 5.0)
        thread.join(timeout=remaining)
        if thread.is_alive():
            stuck += 1
    elapsed = time.perf_counter() - started
    st = ring.stats()

    return SpscTransferResult(
        messages=messages,
        capacity=capacity,
        elapsed_s=round(elapsed, 4),
        produced=st.produced,
        consumed=st.consumed,
        dropped=st.dropped,
        high_water=st.high_water,
        received=received,
        lost=max(0, messages - received),
        corrupted=corrupted,
        reordered=reordered,
        errors=errors,
        stuck_threads=stuck,
    )


def _assert_spsc_transfer_result(result: SpscTransferResult) -> None:
    """Assert zero lost, corrupted, or reordered frames in 1P1C streaming."""

    assert result.stuck_threads == 0, f"spsc stuck threads: {result}"
    assert result.errors == 0, f"spsc transfer errors: {result}"
    assert result.produced == result.messages, f"spsc produced mismatch: {result}"
    assert result.consumed == result.messages, f"spsc consumed mismatch: {result}"
    assert result.received == result.messages, f"spsc received mismatch: {result}"
    assert result.lost == 0, f"spsc lost frames: {result}"
    assert result.corrupted == 0, f"spsc corrupted frames: {result}"
    assert result.reordered == 0, f"spsc reordered frames: {result}"


def run_spsc_mpmc_adversarial(
    *,
    rounds: int = SPSC_ADVERSARIAL_ROUNDS,
    threads_count: int = 8,
    timeout_s: float = 60.0,
) -> SpscAdversarialResult:
    """Probe ``SpscRing`` under ``Barrier(8)`` multi-producer/multi-consumer collisions.

    Tests both:
    1. Established-owner rings (non-owner threads must raise 100% of the time).
    2. Fresh unowned rings (exactly 1 thread may claim ownership; 7 must raise).
    """

    deadline = time.monotonic() + timeout_s
    started = time.perf_counter()
    est_prod_missed = 0
    est_cons_missed = 0
    est_corrupt = 0
    fresh_multi_prod = 0
    fresh_max_prod = 0
    fresh_multi_cons = 0
    fresh_max_cons = 0
    fresh_errors = 0
    stuck = 0

    def _run_barrier_round(
        action_builder: Any,
        expected_exc: type[BaseException],
    ) -> tuple[int, int, int, int]:
        nonlocal stuck
        barrier = threading.Barrier(threads_count, timeout=30.0)
        outcomes = [""] * threads_count

        def worker(idx: int) -> None:
            try:
                barrier.wait()
                action_builder(idx)
                outcomes[idx] = "ok"
            except expected_exc:
                outcomes[idx] = "violation"
            except BaseException:
                outcomes[idx] = "error"

        threads = [
            threading.Thread(target=worker, args=(i,), name=f"spsc-adv-{i}")
            for i in range(threads_count)
        ]
        for thread in threads:
            thread.start()
        local_stuck = 0
        for thread in threads:
            remaining = max(0.1, deadline - time.monotonic() + 5.0)
            thread.join(timeout=remaining)
            if thread.is_alive():
                local_stuck += 1
        stuck += local_stuck
        ok_count = outcomes.count("ok")
        viol_count = outcomes.count("violation")
        err_count = outcomes.count("error")
        return ok_count, viol_count, err_count, local_stuck

    for rnd in range(1, rounds + 1):
        if time.monotonic() > deadline:
            fresh_errors += 1
            break

        # 1a. Established producer collision: main owns producer and consumer.
        est_ring = SpscRing(capacity=64, slot_bytes=FRAME_BYTES)
        sentinel = pack_frame(rnd, epoch=3)
        assert est_ring.put(sentinel)
        ok_p, viol_p, err_p, _ = _run_barrier_round(
            lambda idx, r=est_ring, n=rnd: r.put(pack_frame(1000 + idx, epoch=n)),
            ProducerViolation,
        )
        if ok_p != 0 or viol_p != threads_count or err_p != 0:
            est_prod_missed += ok_p + err_p

        # 1b. Established consumer collision: drain sentinel first to establish owner.
        first = est_ring.get()
        if first != sentinel:
            est_corrupt += 1
        second_sentinel = pack_frame(rnd + 10_000, epoch=3)
        assert est_ring.put(second_sentinel)
        ok_c, viol_c, err_c, _ = _run_barrier_round(
            lambda _idx, r=est_ring: r.get(),
            ConsumerViolation,
        )
        if ok_c != 0 or viol_c != threads_count or err_c != 0:
            est_cons_missed += ok_c + err_c
        recovered = est_ring.get()
        if recovered != second_sentinel:
            est_corrupt += 1

        # 2a. Fresh unowned producer race: exactly 1 of 8 threads may claim ownership.
        fresh_prod_ring = SpscRing(capacity=64, slot_bytes=FRAME_BYTES)
        ok_fp, _viol_fp, err_fp, _ = _run_barrier_round(
            lambda idx, r=fresh_prod_ring, n=rnd: r.put(pack_frame(idx + 1, epoch=n)),
            ProducerViolation,
        )
        fresh_max_prod = max(fresh_max_prod, ok_fp)
        if ok_fp > 1:
            fresh_multi_prod += 1
        fresh_errors += err_fp

        # 2b. Fresh unowned consumer race: setup fills items; _consumer_thread is still None.
        fresh_cons_ring = SpscRing(capacity=64, slot_bytes=FRAME_BYTES)
        for idx in range(threads_count * 2):
            assert fresh_cons_ring.put(pack_frame(idx + 1, epoch=rnd))
        ok_fc, _viol_fc, err_fc, _ = _run_barrier_round(
            lambda _idx, r=fresh_cons_ring: r.get(),
            ConsumerViolation,
        )
        fresh_max_cons = max(fresh_max_cons, ok_fc)
        if ok_fc > 1:
            fresh_multi_cons += 1
        fresh_errors += err_fc

    elapsed = time.perf_counter() - started
    return SpscAdversarialResult(
        rounds=rounds,
        threads=threads_count,
        elapsed_s=round(elapsed, 4),
        established_producer_missed=est_prod_missed,
        established_consumer_missed=est_cons_missed,
        established_corrupt=est_corrupt,
        fresh_multi_producer_rounds=fresh_multi_prod,
        fresh_max_concurrent_producers=fresh_max_prod,
        fresh_multi_consumer_rounds=fresh_multi_cons,
        fresh_max_concurrent_consumers=fresh_max_cons,
        fresh_unexpected_errors=fresh_errors,
        stuck_threads=stuck,
    )


def _assert_spsc_adversarial_result(result: SpscAdversarialResult) -> None:
    """Assert deterministic SPSC owner enforcement with zero races or corruption."""

    assert result.stuck_threads == 0, f"spsc adversarial stuck threads: {result}"
    assert result.established_producer_missed == 0, (
        f"spsc established producer violation missed: {result}"
    )
    assert result.established_consumer_missed == 0, (
        f"spsc established consumer violation missed: {result}"
    )
    assert result.established_corrupt == 0, f"spsc established data corruption: {result}"
    assert result.fresh_unexpected_errors == 0, f"spsc unexpected errors: {result}"
    assert result.fresh_multi_producer_rounds == 0, (
        "SpscRing race: multiple threads bypassed _producer_thread check on fresh ring: "
        f"{result}"
    )
    assert result.fresh_multi_consumer_rounds == 0, (
        "SpscRing race: multiple threads bypassed _consumer_thread check on fresh ring: "
        f"{result}"
    )


def _load_module_from_path(name: str, path: Path) -> Any:
    """Load a standalone Python source file into an isolated module object."""

    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot create module spec for {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _execute_audit_storm_in_process(
    threads_count: int,
    total_ops: int,
    timeout_s: float = 120.0,
) -> AuditStormResult:
    """Execute the armed PEP-578 audit-hook storm inside the current worker process."""

    from tauhaulity.runtime import audit_hook, provenance

    orig_cwd = Path.cwd()
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="tauhaulity_nogil_storm_") as tmp_dir:
        tmp_root = Path(tmp_dir).resolve()
        project_root = tmp_root / "project"
        project_root.mkdir()
        allowed_path = project_root / "allowed.txt"
        allowed_text = "tauhaulity-nogil-allowed-payload"
        allowed_path.write_text(allowed_text, encoding="utf-8")
        env_path = project_root / ".env"
        env_path.write_text(f"GITHUB_TOKEN={_SYNTHETIC_ENV_TOKEN}\n", encoding="utf-8")

        proj_reader_path = project_root / "proj_reader.py"
        proj_reader_path.write_text(
            "def read_file(path: str) -> str:\n"
            "    with open(path, 'r', encoding='utf-8') as handle:\n"
            "        return handle.read()\n",
            encoding="utf-8",
        )

        untrusted_dir = tmp_root / "untrusted_pkg"
        untrusted_dir.mkdir()
        evil_probe_path = untrusted_dir / "evil_probe.py"
        evil_probe_path.write_text(
            "import socket\n"
            "\n"
            "def read_secret(path: str) -> str:\n"
            "    with open(path, 'r', encoding='utf-8') as handle:\n"
            "        return handle.read()\n"
            "\n"
            "def connect_loopback(host: str, port: int) -> str:\n"
            "    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "    sock.settimeout(1.0)\n"
            "    try:\n"
            "        sock.connect((host, port))\n"
            "    finally:\n"
            "        sock.close()\n"
            "    return 'connected'\n",
            encoding="utf-8",
        )

        proj_reader = _load_module_from_path("_nogil_proj_reader", proj_reader_path)
        evil_probe = _load_module_from_path("_nogil_evil_probe", evil_probe_path)

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(64)
        port = int(listener.getsockname()[1])

        try:
            os.chdir(project_root)
            snapshot = provenance.build_project_snapshot([project_root])
            policy_a = audit_hook.GuardPolicy(enforce=True, burst_threshold=30)
            policy_b = audit_hook.GuardPolicy(enforce=True, burst_threshold=31)

            with audit_hook.shield(policy_a, snapshot=snapshot):
                # Sanity check single-threaded enforcement before releasing the barrier.
                assert proj_reader.read_file(str(allowed_path)) == allowed_text
                try:
                    evil_probe.read_secret(str(env_path))
                except PermissionError:
                    pass
                else:
                    raise RuntimeError("pre-storm secret read was not blocked")
                try:
                    evil_probe.connect_loopback("127.0.0.1", port)
                except PermissionError:
                    pass
                else:
                    raise RuntimeError("pre-storm loopback connect was not blocked")

                before = audit_hook.stats()
                barrier = threading.Barrier(threads_count, timeout=30.0)
                deadline = time.monotonic() + timeout_s

                base_ops, remainder = divmod(total_ops, threads_count)
                per_thread = [
                    [0] * 14 for _ in range(threads_count)
                ]
                # Slot map:
                # 0 ops_exec, 1 allowed_reads, 2 sec_att, 3 sec_den, 4 sec_leak,
                # 5 con_att, 6 con_den, 7 con_leak, 8 stats_calls, 9 denials_calls,
                # 10 events_calls, 11 prov_calls, 12 policy_calls, 13 other_err
                dict_changed_counts = [0] * threads_count
                sample_errors: list[str] = []
                sample_lock = threading.Lock()

                def record_sample(message: str) -> None:
                    with sample_lock:
                        if not sample_errors:
                            sample_errors.append(message)

                env_str = str(env_path)
                allowed_str = str(allowed_path)

                def worker(idx: int) -> None:
                    c = per_thread[idx]
                    my_ops = base_ops + (1 if idx < remainder else 0)
                    try:
                        barrier.wait()
                        for step in range(my_ops):
                            if step & 255 == 0 and time.monotonic() > deadline:
                                c[13] += 1
                                record_sample(f"storm_deadline_at_t{idx}_op{step}")
                                break
                            c[0] += 1
                            bucket = (step + idx) & 7
                            try:
                                if bucket == 0:
                                    text = proj_reader.read_file(allowed_str)
                                    if text != allowed_text:
                                        c[13] += 1
                                        record_sample("allowed_content_mismatch")
                                    else:
                                        c[1] += 1
                                elif bucket == 1:
                                    c[2] += 1
                                    try:
                                        evil_probe.read_secret(env_str)
                                    except PermissionError:
                                        c[3] += 1
                                    else:
                                        c[4] += 1
                                        record_sample("secret_read_not_denied")
                                elif bucket == 2:
                                    c[5] += 1
                                    try:
                                        evil_probe.connect_loopback("127.0.0.1", port)
                                    except PermissionError:
                                        c[6] += 1
                                    else:
                                        c[7] += 1
                                        record_sample("connect_not_denied")
                                elif bucket == 3:
                                    snap = audit_hook.stats()
                                    if "denials" not in snap or "errors" not in snap:
                                        c[13] += 1
                                        record_sample("invalid_stats_payload")
                                    c[8] += 1
                                elif bucket == 4:
                                    if not isinstance(audit_hook.denials(32), list):
                                        c[13] += 1
                                        record_sample("invalid_denials_payload")
                                    c[9] += 1
                                elif bucket == 5:
                                    if not isinstance(audit_hook.events(32), list):
                                        c[13] += 1
                                        record_sample("invalid_events_payload")
                                    c[10] += 1
                                elif bucket == 6:
                                    prov = audit_hook.resolve_provenance()
                                    if not isinstance(prov, audit_hook.Provenance):
                                        c[13] += 1
                                        record_sample("invalid_provenance_result")
                                    c[11] += 1
                                else:
                                    if (step // 8) % 4 == 0:
                                        next_policy = (
                                            policy_b if ((idx + step) & 1) else policy_a
                                        )
                                        audit_hook.guard.apply_policy(
                                            next_policy,
                                            root=project_root,
                                            snapshot=snapshot,
                                        )
                                        c[12] += 1
                                    else:
                                        text = proj_reader.read_file(allowed_str)
                                        if text != allowed_text:
                                            c[13] += 1
                                            record_sample("allowed_content_mismatch")
                                        else:
                                            c[1] += 1
                            except RuntimeError as exc:
                                if "dictionary changed size" in str(exc):
                                    dict_changed_counts[idx] += 1
                                else:
                                    c[13] += 1
                                record_sample(f"{type(exc).__name__}: {exc}")
                            except BaseException as exc:
                                c[13] += 1
                                record_sample(f"{type(exc).__name__}: {exc}")
                    except BaseException as exc:
                        c[13] += 1
                        record_sample(f"worker_fatal_{type(exc).__name__}: {exc}")

                threads = [
                    threading.Thread(target=worker, args=(i,), name=f"audit-storm-{i}")
                    for i in range(threads_count)
                ]
                for thread in threads:
                    thread.start()
                stuck = 0
                for thread in threads:
                    remaining = max(0.1, deadline - time.monotonic() + 10.0)
                    thread.join(timeout=remaining)
                    if thread.is_alive():
                        stuck += 1
                after = audit_hook.stats()
        finally:
            os.chdir(orig_cwd)
            listener.close()

    elapsed = time.perf_counter() - started
    totals = [sum(row[slot] for row in per_thread) for slot in range(14)]
    return AuditStormResult(
        threads=threads_count,
        total_ops=total_ops,
        elapsed_s=round(elapsed, 4),
        ops_executed=totals[0],
        allowed_reads=totals[1],
        secret_attempts=totals[2],
        secret_denials=totals[3],
        secret_leaks=totals[4],
        connect_attempts=totals[5],
        connect_denials=totals[6],
        connect_leaks=totals[7],
        stats_calls=totals[8],
        denials_calls=totals[9],
        events_calls=totals[10],
        provenance_calls=totals[11],
        policy_calls=totals[12],
        recorded_denials_delta=int(after["denials"]) - int(before["denials"]),
        blocked_events_delta=int(after["blocked_events"]) - int(before["blocked_events"]),
        hook_errors_delta=int(after["errors"]) - int(before["errors"]),
        dict_changed_errors=sum(dict_changed_counts),
        other_errors=totals[13],
        sample_error=sample_errors[0] if sample_errors else "",
        stuck_threads=stuck,
        exit_code=0,
    )


def run_audit_hook_storm(
    threads_count: int,
    *,
    total_ops: int = STORM_TOTAL_OPS,
    timeout_s: float = 180.0,
) -> AuditStormResult:
    """Spawn an isolated child interpreter to run the PEP-578 audit-hook storm."""

    env = os.environ.copy()
    env["TAUHAULITY_NO_AUTO"] = "1"
    existing_py_path = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{REPO_ROOT}{os.pathsep}{existing_py_path}"
        if existing_py_path
        else str(REPO_ROOT)
    )
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--storm-worker",
        str(threads_count),
        str(total_ops),
    ]
    completed = subprocess.run(  # noqa: S603 - fixed interpreter and self script args
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    payload_line = ""
    for line in completed.stdout.splitlines():
        if line.startswith(STORM_JSON_PREFIX):
            payload_line = line[len(STORM_JSON_PREFIX) :]
            break
    if not payload_line:
        raise RuntimeError(
            f"storm worker exited {completed.returncode} without JSON payload; "
            f"stdout={completed.stdout!r} stderr={completed.stderr!r}"
        )
    data = json.loads(payload_line)
    data["exit_code"] = completed.returncode
    return AuditStormResult(**data)


def _assert_audit_storm_result(result: AuditStormResult) -> None:
    """Assert zero hook errors, zero dict-size races, zero leaks, zero dropped denials."""

    expected_denials = result.secret_denials + result.connect_denials
    assert result.exit_code == 0, f"audit storm worker exited abnormally: {result}"
    assert result.stuck_threads == 0, f"audit storm stuck threads: {result}"
    assert result.ops_executed == result.total_ops, f"audit storm op count mismatch: {result}"
    assert result.dict_changed_errors == 0, f"dictionary changed size error: {result}"
    assert result.hook_errors_delta == 0, f"hook internal errors recorded: {result}"
    assert result.other_errors == 0, f"audit storm unexpected errors: {result}"
    assert result.secret_attempts > 0 and result.connect_attempts > 0, (
        f"audit storm skipped enforcement paths: {result}"
    )
    assert result.secret_leaks == 0, f"secret read enforcement dropped: {result}"
    assert result.connect_leaks == 0, f"loopback connect enforcement dropped: {result}"
    assert result.secret_denials == result.secret_attempts, f"missing secret denials: {result}"
    assert result.connect_denials == result.connect_attempts, (
        f"missing connect denials: {result}"
    )
    assert result.recorded_denials_delta == expected_denials, (
        f"recorded denials mismatch (expected {expected_denials}): {result}"
    )
    assert result.blocked_events_delta == expected_denials, (
        f"blocked events mismatch (expected {expected_denials}): {result}"
    )


def test_seqlock_contention_1w15r() -> None:
    print(provenance_banner())
    result = run_seqlock_contention(readers=15, writes=SEQLOCK_WRITES)
    print(f"SEQLOCK_1W15R {asdict(result)}")
    _assert_seqlock_result(result)


def test_seqlock_contention_1w31r() -> None:
    print(provenance_banner())
    result = run_seqlock_contention(readers=31, writes=SEQLOCK_WRITES)
    print(f"SEQLOCK_1W31R {asdict(result)}")
    _assert_seqlock_result(result)


def test_seqlock_dead_holder_reclamation_race() -> None:
    print(provenance_banner())
    result = run_seqlock_dead_holder_race(
        epochs=SEQLOCK_RECLAIM_EPOCHS, threads_count=16
    )
    print(f"SEQLOCK_RECLAIM {asdict(result)}")
    _assert_dead_holder_result(result)


def test_spsc_1p1c_100k_checksummed() -> None:
    print(provenance_banner())
    result = run_spsc_1p1c(messages=SPSC_MESSAGES)
    print(f"SPSC_1P1C {asdict(result)}")
    _assert_spsc_transfer_result(result)


def test_spsc_mpmc_adversarial_barrier8() -> None:
    print(provenance_banner())
    result = run_spsc_mpmc_adversarial(
        rounds=SPSC_ADVERSARIAL_ROUNDS, threads_count=8
    )
    print(f"SPSC_ADVERSARIAL {asdict(result)}")
    _assert_spsc_adversarial_result(result)


def test_audit_hook_storm_16_threads() -> None:
    print(provenance_banner())
    result = run_audit_hook_storm(threads_count=16, total_ops=STORM_TOTAL_OPS)
    print(f"AUDIT_STORM_16 {asdict(result)}")
    _assert_audit_storm_result(result)


def test_audit_hook_storm_32_threads() -> None:
    print(provenance_banner())
    result = run_audit_hook_storm(threads_count=32, total_ops=STORM_TOTAL_OPS)
    print(f"AUDIT_STORM_32 {asdict(result)}")
    _assert_audit_storm_result(result)


def _main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[1] == "--storm-worker":
        threads_count = int(argv[2])
        total_ops = int(argv[3])
        result = _execute_audit_storm_in_process(threads_count, total_ops)
        print(f"{STORM_JSON_PREFIX}{json.dumps(asdict(result), sort_keys=True)}")
        try:
            _assert_audit_storm_result(result)
        except AssertionError as exc:
            print(f"STORM_ASSERT_FAIL: {exc}", file=sys.stderr)
            return 1
        return 0

    print(provenance_banner(), flush=True)
    cases = [
        ("seqlock_1w15r", test_seqlock_contention_1w15r),
        ("seqlock_1w31r", test_seqlock_contention_1w31r),
        ("seqlock_dead_holder_race", test_seqlock_dead_holder_reclamation_race),
        ("spsc_1p1c_100k", test_spsc_1p1c_100k_checksummed),
        ("spsc_mpmc_adversarial_barrier8", test_spsc_mpmc_adversarial_barrier8),
        ("audit_hook_storm_16", test_audit_hook_storm_16_threads),
        ("audit_hook_storm_32", test_audit_hook_storm_32_threads),
    ]
    failed = 0
    suite_started = time.perf_counter()
    for name, fn in cases:
        t0 = time.perf_counter()
        try:
            fn()
            dt = time.perf_counter() - t0
            print(f"PASS {name} ({dt:.4f}s)", flush=True)
        except BaseException as exc:
            failed += 1
            dt = time.perf_counter() - t0
            print(f"FAIL {name} ({dt:.4f}s): {type(exc).__name__}: {exc}", flush=True)
    total_dt = time.perf_counter() - suite_started
    print(
        f"SUMMARY passed={len(cases) - failed} failed={failed} "
        f"total={len(cases)} elapsed_s={total_dt:.4f} {provenance_banner()}",
        flush=True,
    )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
