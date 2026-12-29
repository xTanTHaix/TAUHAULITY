---
name: tauhaulity
description: "Run Tauhaulity 12-pillar security scans, dependency typosquat/OSV checks, bridge heartbeat audits, verify dossier HMAC integrity, and use the opt-in real-time threat engine via MCP."
---

# Tauhaulity Security Skill

Use the `tauhaulity` MCP server tools (`tauhaulity_audit`, `tauhaulity_posture`, `tauhaulity_deps_vulns`, `tauhaulity_bridge_health`, `tauhaulity_verify_dossier`, `tauhaulity_engine_info`, `tauhaulity_realtime_scan`, `tauhaulity_realtime_health`, `tauhaulity_realtime_definitions`, `tauhaulity_panel`) to inspect workspace safety without writing unneeded report artifacts unless explicitly requested.

## Standard Workflow
1. Run `tauhaulity_audit` with `write_reports=false` first to inspect all 12 pillars cleanly.
2. When inspecting packages before installation, run `tauhaulity_deps_vulns` (`online=false` offline first, `online=true` only when requested).
3. Treat Enforced vs Reported limits honestly: never claim OS kernel containment unless verified by the runtime status output.
4. For destructive cleanup or reversible deletions, prefer `tauhaulity rm` / `tauhaulity undo` rather than irreversible deletes.

## Real-Time Engine Tools (`v0.7.0`)
5. `tauhaulity_realtime_scan` scores one file with the calibrated confidence engine and returns the verdict. It defaults to `observe` mode (and accepts `auto_guard` or `strict`), opens the engine read-only without creating a definition table, and never asserts or quarantines the target file.
6. `tauhaulity_realtime_health` reports the layer dispositions, definition freshness, queue depths, tamper flag and native backend tier (`rust`, `ctypes` or `python`) in read-only mode. A layer in `YIELDED_TO_HOST` means the host already covers it; `ACTIVE_FALLBACK` means the host heartbeat stopped and the engine took over.
7. `tauhaulity_realtime_definitions` inspects the sealed threat definition table without starting the engine. `seal_verified=false` indicates the table could not be loaded or verified (missing, invalid schema, unreadable, or tampered), and the summary falls back to shipped defaults in memory; report the returned `error` instead of trusting the file.
8. A verdict at `confidence >= 0.90` in `auto_guard` mode (or with a proof signal such as a canary touch, known malicious digest, or verified executable pickle opcode) blocks on synchronous paths; `observe` mode alerts only. Never describe an alert-band verdict as "blocked".
9. Importing `tauhaulity` never imports `tauhaulity.realtime`. If you need the engine programmatically, import it explicitly: `from tauhaulity.realtime import open_realtime`.
