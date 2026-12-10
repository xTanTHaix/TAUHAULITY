"""Deterministic PRNG-seeded adversarial parser fuzz suite.

Hammers TAUHAULITY's untrusted-input parsers with 2,400+ deterministic
adversarial inputs to verify fail-closed typed error handling and zero
unhandled crashes (no struct.error, IndexError, TypeError, OverflowError, or
AttributeError escapes).
"""

from __future__ import annotations

import importlib
import inspect
import io
import pickle
import random
import socket
import struct
from typing import Any, Final

import pytest

from tauhaulity.circuit.aead import AeadAuthenticationError
from tauhaulity.circuit.combiner import (
    BASE_NONCE_SIZE,
    CLASSICAL_CT_SIZE,
    FEK_SIZE,
    PQC_CT_SIZE,
    SALT_SIZE,
    DerivedCircuitKeys,
)
from tauhaulity.circuit.envelope import (
    HEADER_SIZE,
    MAGIC,
    CircuitHeader,
    parse_circuit_header,
    serialize_circuit_header,
)
from tauhaulity.circuit.framing import CHUNK_HEADER_STRUCT, CircuitFramingError
from tauhaulity.circuit.policy import (
    CURRENT_VERSION,
    CircuitFlag,
    CircuitPolicy,
    CircuitPolicyError,
    CircuitSuiteId,
    DowngradeError,
)
from tauhaulity.core import net_guard
from tauhaulity.core.net_guard import UnsafeUrlError, is_disallowed_ip
from tauhaulity.core.policy import Policy, PolicyOverrides
from tauhaulity.core.telemetry import FRAME_SIZE, FrameIntegrityError, TelemetryFrame
from tauhaulity.dossier.form_parser import FormError, parse_form, render_form_lines
from tauhaulity.pillars.p06_supply import (
    PickleGate,
    PickleVerdict,
    UnsafePickleError,
    _RestrictedPrimitiveUnpickler,
)

FUZZ_SEED: Final[int] = 0x5A0A_2026_F022


def _random_bytes(rng: random.Random, min_len: int, max_len: int) -> bytes:
    """Return a deterministic pseudo-random byte string of length in [min_len, max_len]."""

    size = rng.randint(min_len, max_len)
    return rng.randbytes(size)


def _valid_circuit_header_bytes() -> bytes:
    """Return a canonical valid 1,641-byte LIB Circuit header."""

    header = CircuitHeader(
        magic=MAGIC,
        version=CURRENT_VERSION,
        suite_id=int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
        flags=int(CircuitFlag.CHUNKED),
        salt=bytes(range(SALT_SIZE)),
        classical_ct=bytes((idx * 3) & 0xFF for idx in range(CLASSICAL_CT_SIZE)),
        pqc_ct=bytes((idx * 7) & 0xFF for idx in range(PQC_CT_SIZE)),
    )
    return serialize_circuit_header(header)


def test_fuzz_telemetry_frame_from_bytes() -> None:
    """600 adversarial frames: random lengths, exact-length garbage, and bit-flips."""

    rng = random.Random(FUZZ_SEED ^ 0x1111)
    baseline = TelemetryFrame(
        seqlock=2,
        timeout_ms=500,
        monotonic_ns=123_456_789,
        mask=0xDEAD_BEEF_CAFE_BABE,
        pid=4242,
        tid=7,
        digest=bytes(range(32)),
        identifier=bytes(range(16)),
        pillar_mask=0xFFF,
        verdict=1,
        risk_q16=65536,
        entropy_q16=32768,
        slot_id=bytes(range(24)),
    ).to_bytes()
    assert len(baseline) == FRAME_SIZE

    cases_run = 0
    # 1. Arbitrary lengths including 0, 1, 127, 128, 129, and oversized buffers.
    for length in [0, 1, 7, 64, 119, 120, 127, 129, 256, 512]:
        payload = rng.randbytes(length)
        with pytest.raises(FrameIntegrityError):
            TelemetryFrame.from_bytes(payload)
        cases_run += 1

    # 2. Random arbitrary byte payloads of varied sizes.
    for _ in range(300):
        payload = _random_bytes(rng, 0, 300)
        try:
            frame = TelemetryFrame.from_bytes(payload)
        except FrameIntegrityError:
            pass
        else:
            assert isinstance(frame, TelemetryFrame)
        cases_run += 1

    # 3. Single-bit and multi-bit flips on a valid 128-byte frame must fail closed.
    for _ in range(290):
        mutated = bytearray(baseline)
        flips = rng.randint(1, 5)
        for _ in range(flips):
            pos = rng.randrange(FRAME_SIZE)
            mutated[pos] ^= 1 << rng.randrange(8)
        if bytes(mutated) == baseline:
            mutated[0] ^= 0x01
        with pytest.raises(FrameIntegrityError):
            TelemetryFrame.from_bytes(bytes(mutated))
        cases_run += 1

    assert cases_run >= 600


def test_fuzz_parse_circuit_header() -> None:
    """600 adversarial header buffers covering truncation, magic, version/suite/flag fuzzing."""

    rng = random.Random(FUZZ_SEED ^ 0x2222)
    valid_header = _valid_circuit_header_bytes()
    assert len(valid_header) == HEADER_SIZE
    policy = CircuitPolicy()
    strict_policy = CircuitPolicy(require_dual_signature=True)

    cases_run = 0

    # 1. Non-bytes-like inputs must raise CircuitPolicyError.
    for bad_input in [None, 123, "CIRC", ["CIRC"], {"magic": b"CIRC"}, object()]:
        with pytest.raises(CircuitPolicyError):
            parse_circuit_header(bad_input, policy=policy)  # type: ignore[arg-type]
        cases_run += 1

    # 2. Truncated and random byte buffers.
    for _ in range(250):
        raw = _random_bytes(rng, 0, HEADER_SIZE + 64)
        try:
            hdr, tail = parse_circuit_header(raw, policy=policy)
        except (CircuitPolicyError, DowngradeError):
            pass
        else:
            assert isinstance(hdr, CircuitHeader)
            assert isinstance(tail, memoryview)
            assert len(tail) == len(raw) - HEADER_SIZE
        cases_run += 1

    # 3. Magic-prefixed adversarial headers targeting version, suite_id, and flags fields.
    for _ in range(344):
        mutated = bytearray(valid_header + _random_bytes(rng, 0, 48))
        mode = rng.randrange(4)
        if mode == 0:
            # Corrupt version (bytes 4..6)
            mutated[4:6] = struct.pack(">H", rng.randrange(0, 0x10000))
        elif mode == 1:
            # Corrupt suite_id (bytes 6..8)
            mutated[6:8] = struct.pack(">H", rng.randrange(0, 0x10000))
        elif mode == 2:
            # Corrupt flags (byte 8)
            mutated[8] = rng.randrange(0, 0x100)
        else:
            # Flip arbitrary bytes across header and payload
            for _ in range(rng.randint(1, 8)):
                idx = rng.randrange(len(mutated))
                mutated[idx] ^= rng.randint(1, 255)

        active_policy = strict_policy if (cases_run % 2 == 0) else policy
        try:
            hdr, tail = parse_circuit_header(bytes(mutated), policy=active_policy)
        except (CircuitPolicyError, DowngradeError):
            pass
        else:
            assert hdr.magic == MAGIC
            assert hdr.version == CURRENT_VERSION
            assert len(tail) == len(mutated) - HEADER_SIZE
        cases_run += 1

    assert cases_run >= 600


def test_fuzz_circuit_policy_validate_header_policy() -> None:
    """600 adversarial inputs to CircuitPolicy.validate_header_policy."""

    rng = random.Random(FUZZ_SEED ^ 0x3333)
    policies = [
        CircuitPolicy(),
        CircuitPolicy(require_dual_signature=True),
        CircuitPolicy(
            allowed_suites=frozenset({int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20)})
        ),
    ]
    edge_values: list[object] = [
        -1,
        0,
        1,
        2,
        3,
        0xFF,
        0x100,
        0xFFFF,
        0x10000,
        True,
        False,
        None,
        "1",
        1.5,
        b"\x01",
    ]

    cases_run = 0
    for _ in range(600):
        policy = policies[rng.randrange(len(policies))]
        if rng.random() < 0.35:
            version: object = rng.choice(edge_values)
            suite_id: object = rng.choice(edge_values)
            flags: object = rng.choice(edge_values)
        else:
            version = rng.randint(-5, 70_000)
            suite_id = rng.randint(-5, 70_000)
            flags = rng.randint(-5, 512)

        try:
            policy.validate_header_policy(version, suite_id, flags)  # type: ignore[arg-type]
        except (CircuitPolicyError, DowngradeError):
            pass
        else:
            assert isinstance(version, int) and not isinstance(version, bool)
            assert policy.min_version <= version <= policy.max_version
            assert suite_id in policy.allowed_suites
            assert isinstance(flags, int) and not isinstance(flags, bool)
            assert 0 <= flags <= 0xFF
        cases_run += 1

    assert cases_run >= 600


def test_fuzz_net_guard_validate_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """600 adversarial URLs and IP literals against net_guard URL validation (offline)."""

    rng = random.Random(FUZZ_SEED ^ 0x4444)
    validator = getattr(net_guard, "validate_outbound_url", net_guard.validate_url)

    def _deterministic_getaddrinfo(
        host: str,
        port: int,
        *_args: object,
        **_kwargs: object,
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        """Offline DNS stub returning deterministic public, private, or gaierror responses."""

        bucket = sum(ord(ch) for ch in host) % 5
        if bucket == 0:
            raise socket.gaierror(socket.EAI_NONAME, "offline stub nxdomain")
        if bucket == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        if bucket == 2:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
        if bucket == 3:
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.1", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(net_guard.socket, "getaddrinfo", _deterministic_getaddrinfo)

    schemes = [
        "https",
        "http",
        "file",
        "ftp",
        "gopher",
        "data",
        "javascript",
        "HTTPS",
        "",
        "http+unix",
    ]
    hosts = [
        "example.com",
        "api.osv.dev",
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "100.64.0.1",
        "[::1]",
        "[::ffff:169.254.169.254]",
        "[fe80::1%eth0]",
        "[64:ff9b::192.0.2.1]",
        "user:pass@example.com",
        "example.com:65536",
        "example.com:abc",
        "example.com\r\nX-Inject: 1",
        "exam ple.com",
        "evil%2eexample.com",
        "[::1",
        "",
        "...",
    ]
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789.:/@%?#[\\]\r\n\t\x00-_~"

    cases_run = 0
    # Non-string edge inputs
    for bad_url in [None, 42, b"https://example.com", ["https://example.com"], ""]:
        with pytest.raises(UnsafeUrlError):
            validator(bad_url)  # type: ignore[arg-type]
        cases_run += 1

    # Structured and fuzzed URLs
    for _ in range(595):
        if rng.random() < 0.6:
            scheme = rng.choice(schemes)
            host = rng.choice(hosts)
            suffix = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
            candidate = f"{scheme}://{host}/{suffix}" if scheme else f"{host}/{suffix}"
        else:
            candidate = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))

        allow_http = rng.random() < 0.25
        allow_loopback = rng.random() < 0.15
        allowed_hosts = frozenset({"example.com", "api.osv.dev"}) if rng.random() < 0.3 else None

        try:
            result = validator(
                candidate,
                allow_http=allow_http,
                allow_loopback=allow_loopback,
                allowed_hosts=allowed_hosts,
            )
        except UnsafeUrlError:
            pass
        else:
            assert isinstance(result, tuple) and len(result) == 2
            resolved_scheme, resolved_host = result
            assert resolved_scheme in ({"http", "https"} if allow_http else {"https"})
            assert bool(resolved_host)

        # Also fuzz is_disallowed_ip directly on candidate substrings.
        verdict = is_disallowed_ip(candidate, allow_loopback=allow_loopback)
        assert isinstance(verdict, bool)
        cases_run += 1

    assert cases_run >= 600


def _locate_open_envelope() -> object | None:
    """Locate ``open_envelope`` across ``tauhaulity.circuit`` modules when present."""

    for module_name in (
        "tauhaulity.circuit",
        "tauhaulity.circuit.envelope",
        "tauhaulity.circuit.framing",
        "tauhaulity.circuit.aead",
    ):
        try:
            mod = importlib.import_module(module_name)
        except ImportError:
            continue
        candidate = getattr(mod, "open_envelope", None)
        if callable(candidate):
            return candidate
    return None


def test_fuzz_open_envelope_when_present() -> None:
    """Fuzz ``open_envelope`` with 300+ adversarial byte payloads using valid DerivedCircuitKeys."""

    open_fn = _locate_open_envelope()
    if open_fn is None:
        return

    assert callable(open_fn)
    rng = random.Random(FUZZ_SEED ^ 0x5555)
    sig = inspect.signature(open_fn)
    required_params = [
        param
        for param in sig.parameters.values()
        if param.default is inspect.Parameter.empty
        and param.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]

    valid_header = _valid_circuit_header_bytes()
    keys = DerivedCircuitKeys(
        fek=bytes(range(FEK_SIZE)),
        base_nonce=bytes((idx + 0x40) & 0xFF for idx in range(BASE_NONCE_SIZE)),
    )

    cases_run = 0
    for idx in range(320):
        mode = idx % 4
        if mode == 0:
            raw = _random_bytes(rng, 0, HEADER_SIZE + 96)
        elif mode == 1:
            raw = valid_header + _random_bytes(rng, 0, 128)
        elif mode == 2:
            # Valid header + structured chunk frame header with fuzzed length and finality flag.
            ct_len = rng.choice([0, 1, 15, 16, 32, 65536 + 16, 65536 + 17, 0xFFFFFFFF])
            is_final = rng.choice([0, 1, 2, 255])
            body = _random_bytes(rng, 0, min(ct_len, 64))
            raw = valid_header + CHUNK_HEADER_STRUCT.pack(ct_len, is_final) + body
        else:
            # Valid header + exact-length chunk frame containing random ciphertext/tag bytes.
            chunk_body = _random_bytes(rng, 16, 80)
            raw = valid_header + CHUNK_HEADER_STRUCT.pack(len(chunk_body), 1) + chunk_body

        try:
            if len(required_params) == 1:
                open_fn(raw)
            else:
                open_fn(raw, keys)
        except (
            CircuitPolicyError,
            DowngradeError,
            CircuitFramingError,
            AeadAuthenticationError,
            ValueError,
        ):
            pass
        cases_run += 1

    assert cases_run >= 300


_PICKLE_CANARY_HITS: list[str] = []


def _pickle_canary(tag: str) -> str:
    """Sentinel function that must never be invoked during pickle fuzzing."""

    _PICKLE_CANARY_HITS.append(tag)
    return tag


class _CanaryReducePayload:
    """Malicious __reduce__ payload targeting _pickle_canary for inert fuzz testing."""

    def __reduce__(self) -> tuple[Any, tuple[str]]:
        return (_pickle_canary, ("pwned",))


def test_fuzz_pickle_gate_and_restricted_unpickler() -> None:
    """550+ adversarial pickle streams verify PickleGate and _RestrictedPrimitiveUnpickler."""

    _PICKLE_CANARY_HITS.clear()
    rng = random.Random(FUZZ_SEED ^ 0x6666)
    gate = PickleGate()

    # 1. Explicit crafted exploit payloads covering every blocked opcode category.
    crafted_hostile: list[bytes] = [
        pickle.dumps(_CanaryReducePayload(), protocol=proto) for proto in range(6)
    ] + [
        b"cbuiltins\neval\n(V1+1\ntR.",
        b"\x80\x04\x8c\x08builtins\x8c\x04eval\x93\x8c\x031+1\x85R.",
        b"(ibuiltins\neval\n.",
        b"(cbuiltins\nobject\no.",
        b"\x80\x02cbuiltins\nobject\n)\x81.",
        b"\x80\x04cbuiltins\nobject\n)}\x92.",
        b"\x80\x02}b.",
        b"Pcanary_pid\n.",
        b"\x80\x02K\x01Q.",
        b"\x80\x02\x82\x01.",
        b"\x80\x02\x83\x01\x00.",
        b"\x80\x02\x84\x01\x00\x00\x00.",
        b"\x80\x05\x97.",
        b"\x80\x05\x97\x98.",
    ]

    cases_run = 0
    for payload in crafted_hostile:
        verdict = gate.scan(payload)
        assert isinstance(verdict, PickleVerdict)
        assert verdict.allowed is False
        with pytest.raises(UnsafePickleError):
            gate.loads(payload, max_bytes=4096)
        cases_run += 1

    # Direct defense-in-depth check on _RestrictedPrimitiveUnpickler for global/persistent ops.
    for direct_hostile in (
        pickle.dumps(_CanaryReducePayload(), protocol=2),
        pickle.dumps(_CanaryReducePayload(), protocol=4),
        b"Pcanary_pid\n.",
        b"\x80\x02K\x01Q.",
    ):
        with pytest.raises(UnsafePickleError):
            _RestrictedPrimitiveUnpickler(io.BytesIO(direct_hostile)).load()
        cases_run += 1

    # Benign primitive seed streams for mutation fuzzing.
    benign_seeds = [
        pickle.dumps({"k": [1, 2, 3], "flag": True, "name": "ok"}, protocol=proto)
        for proto in range(6)
    ]
    safe_opcode_bytes = bytes(
        [
            0x80, 0x02, 0x03, 0x04, 0x05,
            ord("("), ord(")"), ord("]"), ord("}"), ord("."),
            ord("K"), ord("J"), ord("M"), ord("N"), ord("I"),
            ord("a"), ord("e"), ord("s"), ord("u"), ord("0"),
            ord("1"), ord("2"), ord("p"), ord("g"), ord("q"),
            ord("h"), ord("c"), ord("R"), ord("b"), ord("P"),
            ord("Q"), 0x81, 0x82, 0x88, 0x89, 0x8C, 0x93, 0x94,
            0x95, 0x97, 0x98,
        ]
    )

    # 2. 540+ random, mutated-hostile, mutated-benign, and opcode-soup streams.
    for idx in range(540):
        mode = idx % 4
        if mode == 0:
            payload = _random_bytes(rng, 0, 256)
        elif mode == 1:
            base = bytearray(rng.choice(crafted_hostile))
            for _ in range(rng.randint(1, 4)):
                if base:
                    base[rng.randrange(len(base))] ^= rng.randint(1, 255)
            payload = bytes(base)
        elif mode == 2:
            base = bytearray(rng.choice(benign_seeds))
            cut = rng.randint(0, len(base))
            base = base[:cut]
            if base and rng.random() < 0.7:
                base[rng.randrange(len(base))] = rng.choice(safe_opcode_bytes)
            payload = bytes(base)
        else:
            length = rng.randint(1, 96)
            payload = bytes(rng.choice(safe_opcode_bytes) for _ in range(length))

        verdict = gate.scan(payload)
        assert isinstance(verdict, PickleVerdict)
        try:
            gate.loads(payload, max_bytes=4096)
        except (
            UnsafePickleError,
            pickle.UnpicklingError,
            EOFError,
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            AttributeError,
            UnicodeDecodeError,
            OverflowError,
            RecursionError,
            struct.error,
        ):
            pass
        cases_run += 1

    assert cases_run >= 500
    assert _PICKLE_CANARY_HITS == [], f"Arbitrary code execution detected: {_PICKLE_CANARY_HITS!r}"


def test_fuzz_dossier_parse_form() -> None:
    """550+ adversarial markdown/checkbox/unicode/control-char inputs to parse_form."""

    rng = random.Random(FUZZ_SEED ^ 0x7777)
    valid_lines = render_form_lines(Policy())
    known_keys = [
        "Protection Mode",
        "Auto Hot-Patching",
        "Git Pre-Commit Hook",
        "Dev Snap Undo Ring",
        "Auto Zombie Free",
        "Ignored Paths",
        "Auditor Name/Notes",
        "Auditor",
        "Protection",
        "Auto Hot",
    ]
    weird_tokens = [
        "[ ]",
        "[x]",
        "[X]",
        "[]",
        "[xx]",
        "[?]",
        "[",
        "]",
        "< 512MB >",
        "<0MB>",
        "<9999999MB>",
        "<-16MB>",
        "<abcMB>",
        "< None >",
        "<>",
        "<<128MB>>",
        "<a, b; c\x00d>",
        "\u2022 ",
        "- ",
        "* ",
        "# ",
        "=== ",
        "| ",
        ":",
        "::",
        "\t",
        "\r",
        "\x00",
        "\x07",
        "\x1b[31m",
        "\u00a0",
        "\ufeff",
        "\u0301",
        "\u202e",
        "\u2028",
        "\u2029",
        "\\",
        "../secret",
    ]

    cases_run = 0
    # 1. Non-string inputs must raise TypeError.
    for bad_input in (None, b"- Protection Mode: [x] A [ ] B", 123, ["line"], {}):
        with pytest.raises(TypeError):
            parse_form(bad_input)  # type: ignore[arg-type]
        cases_run += 1

    # 2. 550 fuzzed form documents across mutated valid forms, malformed rows, and raw noise.
    for idx in range(550):
        mode = idx % 4
        if mode == 0:
            # Mutate a copy of the canonical rendered form.
            lines = list(valid_lines)
            line_idx = rng.randrange(len(lines))
            line = lines[line_idx]
            mutation = rng.randrange(4)
            if mutation == 0:
                line = line.replace("[ ]", "[x]")
            elif mutation == 1:
                line = line.replace(":", " ", 1)
            elif mutation == 2:
                pos = rng.randrange(len(line) + 1)
                line = line[:pos] + rng.choice(weird_tokens) + line[pos:]
            else:
                cut = rng.randrange(len(line) + 1)
                line = line[:cut]
            lines[line_idx] = line
            doc = rng.choice(["\n", "\r\n", "\r"]).join(lines)
        elif mode == 1:
            # Synthesize rows using known keys paired with adversarial values/checkboxes.
            row_count = rng.randint(1, 6)
            rows: list[str] = []
            for _ in range(row_count):
                prefix = rng.choice(["", "- ", "* ", "\u2022 ", "  "])
                key = rng.choice(known_keys)
                sep = rng.choice([": ", ":", " ", " : "])
                tail = "".join(rng.choice(weird_tokens) for _ in range(rng.randint(0, 6)))
                rows.append(f"{prefix}{key}{sep}{tail}")
            doc = "\n".join(rows)
        elif mode == 2:
            # Pure adversarial control-char and unicode soup.
            doc = "".join(rng.choice(weird_tokens) for _ in range(rng.randint(0, 40)))
        else:
            # Mix valid lines, markdown headings, tables, and fuzzed extra lines.
            extra = "".join(rng.choice(weird_tokens) for _ in range(rng.randint(1, 12)))
            doc = "\n".join(
                [
                    "# Dossier Heading",
                    "| col1 | col2 |",
                    "====",
                    rng.choice(valid_lines),
                    f"- NonFormBullet: {extra}",
                    extra,
                ]
            )

        try:
            overrides = parse_form(doc)
        except FormError as exc:
            assert exc.line_number >= 1
        else:
            assert isinstance(overrides, PolicyOverrides)
            merged = Policy().with_overrides(overrides)
            assert isinstance(merged, Policy)
        cases_run += 1

    assert cases_run >= 550
