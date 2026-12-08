# Tauhaulity Security Guardrails

- Always respect the documented Enforced vs Reported boundaries: never claim runtime blocking or process confinement unless explicitly armed (`TAUHAULITY_ENFORCE=1` / containment policy).
- Never commit secrets, tokens, or unmasked credential fixtures without recording a reviewed suppression (`tauhaulity baseline` / `tauhaulity suppress`).
- Preserve the zero-third-party runtime dependency invariant (`dependencies = []` in `pyproject.toml`).
