---
name: tauhaulity
description: "Run Tauhaulity 12-pillar security scans, dependency typosquat/OSV checks, bridge heartbeat audits, and verify dossier HMAC integrity via MCP."
---

# Tauhaulity Security Skill

Use the `tauhaulity` MCP server tools (`tauhaulity_audit`, `tauhaulity_posture`, `tauhaulity_deps_vulns`, `tauhaulity_bridge_health`, `tauhaulity_verify_dossier`, `tauhaulity_engine_info`, `tauhaulity_panel`) to inspect workspace safety without writing unneeded report artifacts unless explicitly requested.

## Standard Workflow
1. Run `tauhaulity_audit` with `write_reports=false` first to inspect all 12 pillars cleanly.
2. When inspecting packages before installation, run `tauhaulity_deps_vulns` (`online=false` offline first, `online=true` only when requested).
3. Treat Enforced vs Reported limits honestly: never claim OS kernel containment unless verified by the runtime status output.
4. For destructive cleanup or reversible deletions, prefer `tauhaulity rm` / `tauhaulity undo` rather than irreversible deletes.
