"""Standalone TrueColor UTF-8 console telemetry HUD for Tauhaulity."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from tauhaulity.bridge import DEFAULT_ROUTER
from tauhaulity.primitives.loader import get_engine

RESET = "\x1b[0m"
CYAN = "\x1b[96m"
GREEN = "\x1b[92m"
DIM = "\x1b[2m"
SPINNER_FRAMES = ["⠋⠙", "⠙⠹", "⠹⠸", "⠸⠼", "⠼⠴", "⠴⠦", "⠦⠧", "⠧⠇", "⠇⠏", "⠏⠋"]


def _enable_vt_mode() -> None:
    if os.name == "nt":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            return


def render_status_banner(target: Path) -> str:
    """Return formatted terminal snapshot of native tier and bridge heartbeats."""
    eng = get_engine()
    probes = DEFAULT_ROUTER.check_heartbeats()
    lines = [
        f"{CYAN}=== TAUHAULITY SHIELD HUD ==={RESET}",
        f"Target : {target}",
        f"Engine : backend={eng.backend} version={eng.version} native={eng.available}",
        "Bridges:",
    ]
    for h in probes:
        tick = f"{GREEN}✓{RESET}" if h.status.value == "healthy" else "!"
        lines.append(f"  {tick} {h.bridge_id:<22} {h.status.value:<9} {h.latency_ms:>6.2f}ms  {DIM}{h.detail}{RESET}")
    return "\n".join(lines)


def main() -> int:
    _enable_vt_mode()
    target = Path(".").resolve()
    for frame in SPINNER_FRAMES[:4]:
        sys.stdout.write(f"\r{CYAN}{frame}{RESET} Probing Tauhaulity Shield...")
        sys.stdout.flush()
        time.sleep(0.085)
    sys.stdout.write("\r" + render_status_banner(target) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
