# Pure Python Cyber Defense Bridge (`tauhaulity.br`)

**Version:** 1.0.0  
**License:** MIT  
**Dependencies:** Zero (Python 3.12+ Standard Library and `tauhaulity.defense`)

## Overview

`tauhaulity.br` provides a thread-safe, zero-dependency cyber defense bridge subsystem composed of:

- `CryptoUtils`: SHA-256/384/512 and BLAKE2b hashing, constant-time digest comparison (`hmac.compare_digest`), CSPRNG byte generation (`secrets.token_bytes`), PBKDF2-HMAC-SHA512 key derivation (`derive_key`), and single-use Wegman-Carter GF(2^128) IT-MAC authentication (`authenticate_payload`, `verify_payload`, `seal_payload`, `verify_seal`) backed by `tauhaulity.defense.it_mac`.
- `RandomUtils`: Byte-level Shannon entropy measurement (`shannon_entropy`) and statistical uniformity/entropy checks (`test_random_quality`) on supplied bytes or `secrets.SystemRandom`.
- `UncertaintyMonitor`: Deterministic problem-hardness monitoring and exact rational bounds (`GapLadder` / `GapClaim` from `tauhaulity.defense.certificate`) computed from baseline priors and empirical observation history without synthetic random jitter.
- `KeyManager`: `threading.RLock`-protected key lifecycle management supporting `hybrid`, `it_mac`, and `classical` keys, explicit `key_refresh_interval` expiry rotation, and normalized public fallback key metadata (`fallback_keys`). Raw secret material is never serialized into `'public'` fields.
- `TrafficAnalyzer`: Bounded sliding-window packet size and inter-arrival tracking (`deque(maxlen=window_size)`), bounded LRU flow tracking (`max_flows`), and deterministic 3-sigma z-score anomaly detection.
- `PatternRecognizer`: Deterministic text classifier (token and 4-gram Jaccard plus weighted frequency recall) and numeric classifier (Gaussian z-score distance).
- `BridgeInterface`: `threading.RLock`-protected event bus with bounded `callback_errors` telemetry and `logging.warning` diagnostics.
- `CyberDefenseBridge` and `create_bridge()`: Thread-safe orchestrator with a daemon monitoring thread woken cleanly via `threading.Event`, alert handling, status reporting, recommendations, and Wegman-Carter message authentication.

## Quick Start

```python
from tauhaulity.br import CyberDefenseBridge, create_bridge

bridge = create_bridge()
bridge.start_monitoring(interval=60.0)

auth = bridge.authenticate_message("telemetry heartbeat")
valid = bridge.verify_message(
    "telemetry heartbeat",
    auth["tag_hex"],
    auth["key_id"],
)

status = bridge.get_status_report()
print(status["system"]["name"], status["crypto"]["key_type"], valid)

bridge.stop_monitoring(timeout=2.0)
```

## External Callback Integration

```python
from tauhaulity.br import CyberDefenseBridge

received = []

def on_event(event: dict) -> None:
    received.append(event)

bridge = CyberDefenseBridge()
bridge.connect_external("sensor-node", on_event)
bridge.handle_alert("critical", "egress-sensor", {"size": 4096, "destination": "198.51.100.10"})
```

## Public API Exports (`tauhaulity.br`)

- `CryptoUtils`
- `RandomUtils`
- `UncertaintyMonitor`
- `KeyManager`
- `TrafficAnalyzer`
- `PatternRecognizer`
- `BridgeInterface`
- `CyberDefenseBridge`
- `create_bridge`
- `VERSION`
- `SYSTEM_NAME`

## Testing

Run the dedicated bridge unit and concurrency test suite:

```bash
python -m pytest tests/test_br_bridge.py -q
python -m ruff check --select S,F tauhaulity/br tests/test_br_bridge.py
```
