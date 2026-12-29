# TAUHAULITY Public Roadmap

**Current Stable Release:** `v0.7.0` (native `rust_silicon_shield` `0.3.0`)
**Planning Horizon:** `v0.8.0` then `v0.9.0`
**Last revised:** 2026-12-29

This document lists the engineering work that is actually queued. It is measured against the code that exists today, not against an aspiration. Every item names the module it touches and the gate that proves it landed.

---

## `v0.8.0` — Containment Hardening

**Why.** The `v0.7.0` hard pentest scored containment integrity at **64/100**. Six gaps survived re-verification, and three of them share one shape: a control is attached to a *name*, and the attacker reaches the same capability through a different name that raises a different audit event. This release closes the class, not just the instances.

Source: `md/pentest_report_v0.7.0.md` · Full spec: `md/evolution_v0.8.0.md`

| Item | Work | Gap closed | Gate |
|---|---|---|---|
| `C01` | Replace `MAX_FFI_LEN = isize::MAX` with a declared 64 MiB cap on every C export, mirrored in the Python loader | **Critical**: `len = 2^62` produces a hard access violation inside the shared library on `crc64`, `shannon`, `sha256`, `triage_buffer` | Cases at `isize::MAX`, `2^63`, `2^62`, `cap+1` return `-1`; process exits `0` |
| `C02` | Deny `pickle.find_class` when the initiating frame is untrusted | **High**: a `pickle.Unpickler` subclass executes a gadget chain inside an armed guard | The adversarial case raises; `multiprocessing` round-trip still works |
| `C03` | Marshal-aware gate: refuse an untrusted `marshal.loads` that returns a `types.CodeType` | **High**: `marshal.loads` carries a code object past the pickle-opcode scanner | The adversarial case raises; `import` after arming still works |
| `C04` | Caller-verified guard control plane (`deactivate`, `clear_secrets`, policy mutation) | **Medium**: `guard.deactivate()` is callable from inside a guarded script | The adversarial case raises; CLI `guard status` still works |
| `C05` | Reject URL port `0`, add a port-range fuzz corpus | **Low**: `https://host:0/` passes `validate_url` | The fuzz corpus all raises `UnsafeUrlError` |
| `C06` | Provenance confidence signal: a stdlib filename alone is not proof of stdlib origin | **Low**: `compile()` with a stdlib path is bucketed as stdlib (defence in depth held, classifier did not) | Spoof still refused; genuine stdlib reports high confidence |
| `C07` | `contain_root` confinement option for `scan_path` / `scan_bytes` | **Info**: `scan_path` follows `..` outside the configured root | `contain_root=True` raises; default read behaviour documented |
| `C08` | Promote the 34-scenario battery into `tests/test_pentest_hard.py`; re-measure, re-score, update `Limitations`, README, one consolidated changelog | Assurance | 34 scenarios pass, marked `slow`; four version files agree at `0.8.0`; score table carries real numbers |

**Withdrawn after re-verification** (kept as positive controls in the battery): UDP `sendto` — `_EGRESS_TARGETS` already wraps it and the gate fires at byte offset 0 once a secret is harvested; `scan_path` `..` — a read, not a mutation escape, and quarantine was proved to refuse an outside-root target; `_pickle.loads` and `http.client`/`sendfile` — both correctly refused, first-pass harness mislabels.

**Expected movement:** containment integrity `64 -> 89` after `C01`–`C03`, `-> 94` after `C04`–`C07`. Overall readiness `74 -> 89`.

**Explicit non-goals for `v0.8.0`:** no kernel driver, no eBPF, no ETW; no attempt to block a raw syscall issued through inline assembly; no change to the detection pillars; no new CLI command.

---

## `v0.9.0` — Architectural Refactor

**Why.** The package has grown to 133 modules and 71 508 lines. The monolith shape now costs more than it saves: a single static scanner, runtime firewall and embeddable SDK share one runtime, and their privilege, latency and blast-radius requirements disagree. This release splits the monolith into a shared core plus three thin adapters, under the same zero-dependency constraint.

Full specification: `md/Refactor_v0.9.0.md` (Thai-language design document; git-excluded from the Latin-script gate because it never ships).

**Scope summary:**
- **Shared core plus three thin adapters** — static analysis / CI runner, runtime firewall and containment, trusted policy SDK — communicating through one schema and one binary wire format.
- **Unified security IR, CFG, SSA and dominance** across Python and Rust frontends.
- **E-graph semantic canonicalisation** with effect-guarded equality saturation and mandatory graph-explosion caps.
- **Relational code database and Datalog engine** with stratified negation and semi-naive evaluation.
- **Cross-language semiring taint algebra** with an IFDS extension and a sparse CSR summary matrix.
- **Differential security dataflow** (Z-set / DBSP) with spill-to-disk compaction.
- **Structural delta entropy** and weighted attack-graph minimum-cut choke-point solver.
- **Closed-loop proof-carrying contracts** and a runtime firewall with CEGAR witness probes.

**Prerequisite:** `v0.8.0` must land first. Refactoring the containment layer before its gaps are closed means writing new code over holes that are already measured.

**Explicit non-goals for `v0.9.0`:** no external runtime dependencies (Python stdlib and Rust `std` only); no behavioural change to the detection verdicts; no version bump of the native crate beyond what the refactor requires.

---

## Explicit Non-Goals (permanent)

- **No third-party runtime dependencies.** `pyproject.toml` (`dependencies = []`) and `rust_silicon_shield/Cargo.toml` (`[dependencies]` empty) stay zero-dependency at runtime.
- **No telemetry or background phone-home.** No usage analytics, no crash telemetry, no undocumented outbound beacons.
- **Not a kernel / Ring-0 EDR.** User space only; no kernel driver, no claim of protection against an already compromised kernel.
- **Explicit remediation boundaries.** `tauhaulity rm` captures readable files into the undo net before removal; quarantined artifacts restore through `tauhaulity quarantine restore --id <ID>`; ephemeral CI scans clean their own temporary directories.

---

## Completed releases

| Version | Theme | Status |
|---|---|---|
| `v0.7.0` | Opt-in real-time threat engine, sealed updateable definition table, single-pass native triage, host coexistence, 24/7 bounded-memory fixes | **Shipped** |
| `v0.6.5` | Control-plane state sealing, allow-by-hash provenance, zero-dep `taint_lite`, AST-pinned suppressions, TUI `review`, guided `fix`, No-GIL stress verification, REUSE 3.3 | Shipped |
| `v0.6.0` | Hybrid post-quantum cryptography, runtime wiring, fail-closed self-integrity engine | Shipped |
| `v0.5.x` | Hardening sweep, zero-dependency network and filesystem guards, MCP boundary hardening | Shipped |
