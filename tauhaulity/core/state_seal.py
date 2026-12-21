"""Cryptographic state-file sealing and fail-closed verification via LIB Circuit.

Protects project-local control-plane JSON files (``.tauhaulity/policy.json``,
``.tauhaulity/allowlist.json``, and ``.tauhaulity/suppressions.json``) while
keeping them human-readable on disk. Each file embeds an authenticated
``_seal`` metadata object so atomic single-file ``os.replace`` writes eliminate
two-file crash-window desynchronization between payload and signature.

Key derivation and MAC construction use LIB Circuit's RFC 5869 HKDF-SHA-512
helpers (``tauhaulity.circuit.combiner``) plus domain-separated HMAC-SHA-512
verified in constant time with ``hmac.compare_digest``. Optional hybrid
asymmetric signing/verification (Ed25519 + SLH-DSA-SHA2-128s or ML-DSA-87 via
``tauhaulity.circuit.sig_gate``) is supported when callers explicitly supply
asymmetric key material.

Security boundary note:
    When ``TAUHAULITY_SIGNING_KEY`` is unset, keys derive from
    ``tauhaulity.dossier.redactor.machine_key()`` (matching dossier conventions).
    That mode is tamper-evident against accidental edits, legacy unsigned files,
    cross-store replay, and off-host substitution, not secret against a local
    attacker with the same account privileges. Set ``TAUHAULITY_SIGNING_KEY`` (or
    supply explicit/hybrid asymmetric keys) for secret-backed authentication.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from tauhaulity.circuit.combiner import hkdf_sha512_expand, hkdf_sha512_extract
from tauhaulity.core.fs_guard import is_safe_contained
from tauhaulity.dossier.redactor import SIGNING_KEY_ENV, machine_key, resolve_signing_key

StateStatus = Literal["absent", "valid", "STATE_TAMPERED"]
KeySource = Literal["", "explicit", "env", "machine"]

STATE_SEAL_FIELD: Final[str] = "_seal"
STATE_SEAL_VERSION: Final[int] = 1
STATE_SEAL_ALG_HMAC: Final[str] = "hmac-sha512"
STATE_SEAL_ALG_HYBRID: Final[str] = "hmac-sha512+hybrid-sig"
STATE_TAMPERED_CODE: Final[Literal["STATE_TAMPERED"]] = "STATE_TAMPERED"

STATUS_ABSENT: Final[StateStatus] = "absent"
STATUS_VALID: Final[StateStatus] = "valid"
STATUS_TAMPERED: Final[StateStatus] = STATE_TAMPERED_CODE

POLICY_STORE_NAME: Final[str] = "policy"
ALLOWLIST_STORE_NAME: Final[str] = "allowlist"
SUPPRESS_STORE_NAME: Final[str] = "suppressions"
KNOWN_STORES: Final[frozenset[str]] = frozenset(
    {POLICY_STORE_NAME, ALLOWLIST_STORE_NAME, SUPPRESS_STORE_NAME}
)

SEAL_DOMAIN_PREFIX: Final[bytes] = b"TAUHAULITY-STATE-SEAL-V1\x00"
_KEY_ID_DOMAIN_PREFIX: Final[bytes] = b"TAUHAULITY-STATE-KEY-ID-V1\x00"
_MAC_HEX_LEN: Final[int] = 128
_KEY_ID_LEN: Final[int] = 16
_DERIVED_KEY_LEN: Final[int] = 64
_MAX_STATE_FILE_BYTES: Final[int] = 16 * 1024 * 1024
_MAX_ENV_KEY_PATH_LEN: Final[int] = 4096
_MAX_JSON_DEPTH: Final[int] = 64
_REPLACE_MAX_ATTEMPTS: Final[int] = 5
_HEX_CHARS_LOWER: Final[frozenset[str]] = frozenset("0123456789abcdef")
_HEX_CHARS_ANY: Final[frozenset[str]] = frozenset("0123456789abcdefABCDEF")
_STORE_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

_EXPECTED_SEAL_KEYS: Final[frozenset[str]] = frozenset(
    {"version", "store", "alg", "key_id", "mac"}
)
_EXPECTED_HYBRID_SEAL_KEYS: Final[frozenset[str]] = _EXPECTED_SEAL_KEYS | frozenset(
    {"hybrid_sig"}
)


class StateSealError(ValueError):
    """Raised when sealing, atomic writing, or strict verification fails.

    Attributes:
        store_name: Normalized logical store name (for example ``policy``).
        path: Target filesystem path, if applicable.
        reason: Concise explanation without leaking secret key material.
    """

    def __init__(
        self,
        store_name: str,
        reason: str,
        *,
        path: Path | None = None,
    ) -> None:
        self.store_name = store_name
        self.path = path
        self.reason = reason
        location = f" at {path}" if path is not None else ""
        super().__init__(f"{STATE_TAMPERED_CODE} ({store_name}{location}): {reason}")


@dataclass(frozen=True, slots=True)
class HybridSigningKey:
    """Optional asymmetric signing key bundle for hybrid ``sig_gate`` sealing.

    Attributes:
        ed25519_seed: 32-byte RFC 8032 Ed25519 private seed.
        pqc_sk: Post-quantum secret key matching ``pqc_alg``.
        pqc_alg: Approved PQC algorithm (default ``SLH-DSA-SHA2-128s``).
    """

    ed25519_seed: bytes
    pqc_sk: bytes
    pqc_alg: str = "SLH-DSA-SHA2-128s"


@dataclass(frozen=True, slots=True)
class HybridVerifyKey:
    """Optional asymmetric verification key bundle for hybrid ``sig_gate`` seals.

    Attributes:
        ed25519_pk: 32-byte RFC 8032 Ed25519 public key.
        pqc_pk: Post-quantum public key matching ``pqc_alg``.
        pqc_alg: Approved PQC algorithm expected on the seal.
    """

    ed25519_pk: bytes
    pqc_pk: bytes
    pqc_alg: str = "SLH-DSA-SHA2-128s"


@dataclass(frozen=True, slots=True)
class StateVerificationResult:
    """Outcome of verifying one sealed JSON state file or in-memory document.

    Attributes:
        status: One of ``"absent"``, ``"valid"``, or ``"STATE_TAMPERED"``.
        store_name: Normalized logical store label used for domain separation.
        path: Filesystem path inspected (or synthetic placeholder for dicts).
        reason: Human-readable status explanation suitable for logs and dossiers.
        payload: Verified unsigned payload mapping when ``status == "valid"``,
            otherwise ``None`` so untrusted data cannot leak to callers.
        key_source: ``"explicit"``, ``"env"``, ``"machine"``, or empty string.
    """

    status: StateStatus
    store_name: str
    path: Path
    reason: str
    payload: dict[str, object] | None = None
    key_source: KeySource = ""

    @property
    def is_valid(self) -> bool:
        """True only when the file existed and passed all cryptographic checks."""

        return self.status == STATUS_VALID

    @property
    def is_absent(self) -> bool:
        """True when neither the file nor a tampered parent directory existed."""

        return self.status == STATUS_ABSENT

    @property
    def is_tampered(self) -> bool:
        """True when verification failed closed with ``STATE_TAMPERED``."""

        return self.status == STATUS_TAMPERED


def _normalize_store_name(store_name: str) -> str:
    """Validate and normalize a logical store identifier used for domain separation.

    Raises:
        TypeError: When ``store_name`` is not a string.
        ValueError: When ``store_name`` is empty or contains disallowed characters.
    """

    if not isinstance(store_name, str):
        raise TypeError(f"store_name must be str, got {type(store_name).__name__}")
    normalized = store_name.strip().lower()
    if not normalized or _STORE_NAME_PATTERN.fullmatch(normalized) is None:
        raise ValueError(f"invalid state store name: {store_name!r}")
    return normalized


def _is_strict_int(value: object) -> bool:
    """Return True when ``value`` is an ``int`` and not a ``bool``."""

    return isinstance(value, int) and not isinstance(value, bool)


def _is_lower_hex(value: object, expected_len: int) -> bool:
    """Return True when ``value`` is lowercase hex of exact length."""

    return (
        isinstance(value, str)
        and len(value) == expected_len
        and all(ch in _HEX_CHARS_LOWER for ch in value)
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """JSON ``object_pairs_hook`` rejecting repeated keys at any nesting depth."""

    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> object:
    """Reject non-standard JSON constants (``NaN``, ``Infinity``, ``-Infinity``)."""

    raise ValueError(f"non-standard JSON constant rejected: {token!r}")


def _canonical_json_bytes(payload: Mapping[str, object]) -> bytes:
    """Serialize a payload mapping (excluding ``_seal``) to canonical UTF-8 JSON."""

    unsigned = {key: value for key, value in payload.items() if key != STATE_SEAL_FIELD}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _validate_json_depth(text: str, max_depth: int = _MAX_JSON_DEPTH) -> None:
    """Reject JSON documents nested deeper than ``max_depth`` before recursion."""

    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds limit ({max_depth})")
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1


def _looks_like_key_path_syntax(value: str) -> bool:
    """Return True when ``value`` uses path separators or a Windows drive prefix."""

    if "/" in value or "\\" in value:
        return True
    return len(value) >= 2 and value[0].isascii() and value[0].isalpha() and value[1] == ":"


def _resolve_root_key(explicit: bytes | None = None) -> tuple[bytes, KeySource]:
    """Resolve root signing key bytes for state sealing without echoing secrets.

    Precedence:
        1. Explicit non-empty ``bytes``/``bytearray`` supplied by caller.
        2. ``TAUHAULITY_SIGNING_KEY`` environment variable:
           - 64 or 128 hex characters are decoded as raw key bytes.
           - Existing regular file path delegates to ``redactor.resolve_signing_key()``
             so hex/base64/binary key files stay consistent with dossiers.
           - Path-like strings (containing ``/``, ``\\``, a Windows drive prefix,
             or identifying a symlink) that are not an existing regular file
             fail closed with ``StateSealError``.
           - Any other non-empty non-path string is encoded verbatim as UTF-8 bytes.
        3. Host/user-anchored ``redactor.machine_key()`` when env var is unset.

    Raises:
        TypeError: When ``explicit`` is not bytes-like.
        ValueError: When ``explicit`` is empty or an existing key file is invalid.
        StateSealError: When a path-like ``TAUHAULITY_SIGNING_KEY`` is missing or
            does not refer to a regular file.
    """

    if explicit is not None:
        if not isinstance(explicit, (bytes, bytearray)):
            raise TypeError("explicit signing key must be bytes")
        if not explicit:
            raise ValueError("explicit signing key must not be empty")
        return bytes(explicit), "explicit"

    raw = os.environ.get(SIGNING_KEY_ENV, "")
    stripped = raw.strip()
    if not stripped:
        return machine_key(), "machine"

    if len(stripped) in (64, 128) and all(ch in _HEX_CHARS_ANY for ch in stripped):
        return bytes.fromhex(stripped), "env"

    has_path_syntax = _looks_like_key_path_syntax(stripped)
    # Guard path probing against ENAMETOOLONG on oversized key material and NUL bytes.
    if len(stripped) <= _MAX_ENV_KEY_PATH_LEN and "\x00" not in stripped and "\n" not in stripped:
        candidate = Path(stripped)
        is_existing_file = False
        is_symlink = False
        try:
            is_symlink = candidate.is_symlink()
            is_existing_file = candidate.is_file()
        except OSError:
            is_existing_file = False
        if is_existing_file:
            resolved_key, raw_source = resolve_signing_key()
            if raw_source == "explicit":
                return resolved_key, "explicit"
            if raw_source == "env":
                return resolved_key, "env"
            return resolved_key, "machine"
        if has_path_syntax or is_symlink:
            raise StateSealError(
                "signing_key",
                f"{SIGNING_KEY_ENV} path does not exist or is not a regular file",
            )
    elif has_path_syntax:
        raise StateSealError(
            "signing_key",
            f"{SIGNING_KEY_ENV} path is invalid or exceeds maximum length",
        )

    return stripped.encode("utf-8"), "env"


def _derive_store_key(store_name: str, key: bytes | None = None) -> tuple[bytes, str, KeySource]:
    """Derive a 64-byte store-bound HMAC-SHA-512 subkey and short key identifier.

    Uses RFC 5869 HKDF-SHA-512 from ``tauhaulity.circuit.combiner`` so every
    store label receives an independent subkey even when sharing one root key.
    """

    root_key, source = _resolve_root_key(key)
    info = SEAL_DOMAIN_PREFIX + store_name.encode("ascii")
    prk = hkdf_sha512_extract(SEAL_DOMAIN_PREFIX, root_key)
    subkey = hkdf_sha512_expand(prk, info, _DERIVED_KEY_LEN)
    # Domain-separate key_id from the MAC key so publishing a prefix reveals no MAC key hash.
    key_id = hashlib.sha256(
        _KEY_ID_DOMAIN_PREFIX + store_name.encode("ascii") + b"\x00" + subkey
    ).hexdigest()[:_KEY_ID_LEN]
    return subkey, key_id, source


def _build_mac_message(store_name: str, alg: str, canonical_bytes: bytes) -> bytes:
    """Construct the domain- and algorithm-separated message authenticated by HMAC-SHA-512."""

    return (
        SEAL_DOMAIN_PREFIX
        + store_name.encode("ascii")
        + b"\x00"
        + alg.encode("ascii")
        + b"\x00"
        + canonical_bytes
    )


def _build_hybrid_transcript(store_name: str, mac_hex: str, canonical_bytes: bytes) -> bytes:
    """Construct the transcript signed by the optional hybrid ``sig_gate`` envelope."""

    return (
        SEAL_DOMAIN_PREFIX
        + store_name.encode("ascii")
        + b"\x00"
        + mac_hex.encode("ascii")
        + b"\x00"
        + canonical_bytes
    )


def _is_windows_os() -> bool:
    """Return True when running on Windows; isolated for cross-OS retry tests."""

    return os.name == "nt"


def _is_link_or_junction(path: Path) -> bool:
    """Return True if ``path`` is a symbolic link, Windows junction, or cannot be checked."""

    try:
        return path.is_symlink() or path.is_junction()
    except OSError:
        return True


def _read_state_file_safely(path: Path, store_name: str) -> tuple[bytes | None, StateVerificationResult | None]:
    """Read a state file without following symlinks/junctions or reading non-regular files.

    Returns:
        ``(raw_bytes, None)`` on success, or ``(None, result)`` when the file is
        absent or failed containment/type/size safety checks.
    """

    parent = path.parent
    try:
        parent_st = os.lstat(parent)
    except FileNotFoundError:
        return None, StateVerificationResult(
            status=STATUS_ABSENT,
            store_name=store_name,
            path=path,
            reason="state directory does not exist",
        )
    except OSError as exc:
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason=f"cannot inspect state directory: {type(exc).__name__}: {exc}",
        )

    if stat.S_ISLNK(parent_st.st_mode) or _is_link_or_junction(parent):
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason="state directory must not be a symlink or junction",
        )
    if not stat.S_ISDIR(parent_st.st_mode):
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason="state directory path is not a directory",
        )

    try:
        entry_st = os.lstat(path)
    except FileNotFoundError:
        return None, StateVerificationResult(
            status=STATUS_ABSENT,
            store_name=store_name,
            path=path,
            reason="state file does not exist",
        )
    except OSError as exc:
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason=f"cannot inspect state file: {type(exc).__name__}: {exc}",
        )

    if stat.S_ISLNK(entry_st.st_mode) or _is_link_or_junction(path):
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason="state file must not be a symlink or junction",
        )
    if not stat.S_ISREG(entry_st.st_mode):
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason="state file must be a regular file",
        )

    try:
        parent_resolved = parent.resolve(strict=True)
    except OSError as exc:
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason=f"cannot resolve state directory: {type(exc).__name__}: {exc}",
        )
    if is_safe_contained(path, parent_resolved, strict=True) is None:
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason="state file escapes its state directory",
        )

    if entry_st.st_size > _MAX_STATE_FILE_BYTES:
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason=f"state file exceeds maximum size ({_MAX_STATE_FILE_BYTES} bytes)",
        )

    # Use O_NOFOLLOW when available to close the lstat-to-open symlink swap window.
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason=f"cannot open state file safely: {type(exc).__name__}: {exc}",
        )

    try:
        opened_st = os.fstat(fd)
        if not stat.S_ISREG(opened_st.st_mode):
            return None, StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_name,
                path=path,
                reason="opened state file descriptor is not a regular file",
            )
        if opened_st.st_size > _MAX_STATE_FILE_BYTES:
            return None, StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_name,
                path=path,
                reason=f"state file exceeds maximum size ({_MAX_STATE_FILE_BYTES} bytes)",
            )
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(_MAX_STATE_FILE_BYTES + 1)
    except OSError as exc:
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason=f"cannot read state file: {type(exc).__name__}: {exc}",
        )
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw) > _MAX_STATE_FILE_BYTES:
        return None, StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_name,
            path=path,
            reason=f"state file exceeds maximum size ({_MAX_STATE_FILE_BYTES} bytes)",
        )
    return raw, None


def seal_state_dict(
    store_name: str,
    payload: Mapping[str, object],
    *,
    key: bytes | None = None,
    hybrid_key: HybridSigningKey | None = None,
) -> dict[str, object]:
    """Return a copy of ``payload`` with a fresh domain-separated ``_seal`` embedded.

    Parameters:
        store_name: Logical store name (for example ``policy``, ``allowlist``,
            or ``suppressions``). Bound into both HKDF expansion and HMAC input.
        payload: Top-level JSON-serializable mapping. Any prior ``_seal`` field
            is ignored and replaced.
        key: Optional explicit root signing key bytes overriding env/machine key.
        hybrid_key: Optional asymmetric signing keys to attach a ``sig_gate``
            hybrid Ed25519 + PQC signature inside ``_seal["hybrid_sig"]``.

    Returns:
        New dictionary containing the payload keys plus the embedded ``_seal``.

    Raises:
        StateSealError: When inputs cannot be serialized or sealed cleanly.
    """

    store_norm = _normalize_store_name(store_name)
    if not isinstance(payload, Mapping):
        raise StateSealError(store_norm, "state payload must be a JSON object mapping")

    unsigned: dict[str, object] = {}
    for k, v in payload.items():
        if not isinstance(k, str):
            raise StateSealError(
                store_norm,
                f"state payload keys must be str, got {type(k).__name__}",
            )
        if k == STATE_SEAL_FIELD:
            continue
        unsigned[k] = v
    try:
        canonical = _canonical_json_bytes(unsigned)
    except (TypeError, ValueError) as exc:
        raise StateSealError(store_norm, f"state payload is not canonical JSON: {exc}") from exc

    try:
        subkey, key_id, _source = _derive_store_key(store_norm, key=key)
    except StateSealError:
        raise
    except (TypeError, ValueError) as exc:
        raise StateSealError(store_norm, f"cannot derive signing key: {exc}") from exc

    alg = STATE_SEAL_ALG_HYBRID if hybrid_key is not None else STATE_SEAL_ALG_HMAC
    mac_hex = hmac.new(
        subkey, _build_mac_message(store_norm, alg, canonical), hashlib.sha512
    ).hexdigest()
    seal_meta: dict[str, object] = {
        "version": STATE_SEAL_VERSION,
        "store": store_norm,
        "alg": alg,
        "key_id": key_id,
        "mac": mac_hex,
    }
    if hybrid_key is not None:
        from tauhaulity.circuit.sig_gate import HybridSignatureError, sign_hybrid_transcript

        transcript = _build_hybrid_transcript(store_norm, mac_hex, canonical)
        try:
            hybrid_sig = sign_hybrid_transcript(
                transcript,
                ed25519_seed=hybrid_key.ed25519_seed,
                pqc_sk=hybrid_key.pqc_sk,
                pqc_alg=hybrid_key.pqc_alg,
            )
        except (HybridSignatureError, TypeError, ValueError) as exc:
            raise StateSealError(store_norm, f"hybrid signature sealing failed: {exc}") from exc
        seal_meta["hybrid_sig"] = hybrid_sig.to_bytes().hex()

    sealed = dict(unsigned)
    sealed[STATE_SEAL_FIELD] = seal_meta
    return sealed


def verify_state_dict(
    store_name: str,
    document: object,
    *,
    key: bytes | None = None,
    hybrid_verify_key: HybridVerifyKey | None = None,
    path: Path | None = None,
) -> StateVerificationResult:
    """Verify an already-parsed top-level JSON object against its embedded ``_seal``.

    Never returns untrusted payload data when verification fails.

    Parameters:
        store_name: Expected logical store identifier.
        document: Parsed top-level JSON value.
        key: Optional explicit root signing key overriding env/machine key.
        hybrid_verify_key: Optional asymmetric public keys required when the
            seal declares hybrid signing (or to enforce hybrid mode).
        path: Optional source path recorded in the returned result.

    Returns:
        ``StateVerificationResult`` with status ``"valid"`` or ``"STATE_TAMPERED"``.
    """

    store_norm = _normalize_store_name(store_name)
    target_path = Path(path) if path is not None else Path(f"<{store_norm}>")

    if not isinstance(document, Mapping):
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason="top-level JSON payload must be an object",
        )

    if STATE_SEAL_FIELD not in document:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason="missing _seal metadata (legacy unsigned or stripped seal)",
        )

    seal_obj = document.get(STATE_SEAL_FIELD)
    if not isinstance(seal_obj, Mapping):
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason="_seal metadata must be a JSON object",
        )

    alg = seal_obj.get("alg")
    if alg == STATE_SEAL_ALG_HMAC:
        expected_keys = _EXPECTED_SEAL_KEYS
    elif alg == STATE_SEAL_ALG_HYBRID:
        expected_keys = _EXPECTED_HYBRID_SEAL_KEYS
    else:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason=f"unsupported _seal algorithm: {alg!r}",
        )

    actual_keys = set(seal_obj.keys())
    if actual_keys != expected_keys:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason="_seal metadata keys mismatch",
        )

    version = seal_obj.get("version")
    if not _is_strict_int(version) or int(version) != STATE_SEAL_VERSION:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason=f"unsupported _seal version: {version!r}",
        )

    sealed_store = seal_obj.get("store")
    if not isinstance(sealed_store, str) or sealed_store != store_norm:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason=(
                f"_seal store label mismatch: expected {store_norm!r}, got {sealed_store!r}"
            ),
        )

    key_id = seal_obj.get("key_id")
    mac_hex = seal_obj.get("mac")
    if not isinstance(key_id, str) or not _is_lower_hex(key_id, _KEY_ID_LEN):
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason="_seal key_id must be a 16-char lowercase hex string",
        )
    if not isinstance(mac_hex, str) or not _is_lower_hex(mac_hex, _MAC_HEX_LEN):
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason="_seal mac must be a 128-char lowercase hex string",
        )

    unsigned: dict[str, object] = {}
    for key_name, val in document.items():
        if not isinstance(key_name, str):
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason=f"state payload keys must be str, got {type(key_name).__name__}",
            )
        if key_name == STATE_SEAL_FIELD:
            continue
        unsigned[key_name] = val
    try:
        canonical = _canonical_json_bytes(unsigned)
    except (TypeError, ValueError) as exc:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason=f"state payload is not canonical JSON: {exc}",
        )

    try:
        subkey, expected_key_id, key_source = _derive_store_key(store_norm, key=key)
    except StateSealError as exc:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason=f"cannot resolve signing key: {exc.reason}",
        )
    except (TypeError, ValueError) as exc:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target_path,
            reason=f"cannot resolve signing key: {exc}",
        )

    expected_mac = hmac.new(
        subkey, _build_mac_message(store_norm, alg, canonical), hashlib.sha512
    ).hexdigest()
    # Evaluate MAC and key_id comparisons without short-circuiting.
    mac_ok = hmac.compare_digest(expected_mac, mac_hex)
    key_id_ok = hmac.compare_digest(expected_key_id, key_id)

    if alg == STATE_SEAL_ALG_HYBRID:
        if hybrid_verify_key is None:
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason="hybrid signature seal requires verification public keys",
                key_source=key_source,
            )
        raw_sig_hex = seal_obj.get("hybrid_sig")
        if not isinstance(raw_sig_hex, str) or not raw_sig_hex or len(raw_sig_hex) % 2 != 0:
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason="_seal hybrid_sig must be a non-empty even-length hex string",
                key_source=key_source,
            )
        from tauhaulity.circuit.sig_gate import (
            _ALG_SIG_SIZES,
            _SIG_HEADER_SIZE,
            HybridSignature,
            HybridSignatureError,
            verify_hybrid_signature_and,
        )

        # Validate exact wire hex length before hex scanning or bytes.fromhex() allocation.
        expected_pqc_bytes = _ALG_SIG_SIZES.get(hybrid_verify_key.pqc_alg)
        if expected_pqc_bytes is None:
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason=f"unsupported verification PQC algorithm: {hybrid_verify_key.pqc_alg!r}",
                key_source=key_source,
            )
        expected_sig_hex_len = (_SIG_HEADER_SIZE + expected_pqc_bytes) * 2
        if len(raw_sig_hex) != expected_sig_hex_len:
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason=(
                    f"_seal hybrid_sig hex length mismatch for {hybrid_verify_key.pqc_alg}: "
                    f"expected {expected_sig_hex_len}, got {len(raw_sig_hex)}"
                ),
                key_source=key_source,
            )
        if not all(ch in _HEX_CHARS_LOWER for ch in raw_sig_hex):
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason="_seal hybrid_sig must be lowercase hexadecimal",
                key_source=key_source,
            )

        try:
            parsed_sig = HybridSignature.from_bytes(bytes.fromhex(raw_sig_hex))
        except (HybridSignatureError, TypeError, ValueError) as exc:
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason=f"malformed hybrid signature: {exc}",
                key_source=key_source,
            )
        if parsed_sig.pqc_alg != hybrid_verify_key.pqc_alg:
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason=(
                    f"hybrid signature PQC algorithm mismatch: expected "
                    f"{hybrid_verify_key.pqc_alg!r}, got {parsed_sig.pqc_alg!r}"
                ),
                key_source=key_source,
            )
        transcript = _build_hybrid_transcript(store_norm, mac_hex, canonical)
        try:
            hybrid_ok = verify_hybrid_signature_and(
                transcript,
                parsed_sig,
                ed25519_pk=hybrid_verify_key.ed25519_pk,
                pqc_pk=hybrid_verify_key.pqc_pk,
            )
        except (HybridSignatureError, TypeError, ValueError) as exc:
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason=f"hybrid signature verification error: {exc}",
                key_source=key_source,
            )
        combined_ok = bool(int(mac_ok) & int(key_id_ok) & int(hybrid_ok))
        if not combined_ok:
            if not key_id_ok:
                reason = "signing key mismatch (file was sealed with a different key)"
            elif not mac_ok:
                reason = "seal MAC verification failed (file content was modified)"
            else:
                reason = "hybrid asymmetric signature verification failed"
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason=reason,
                key_source=key_source,
            )
    else:
        if hybrid_verify_key is not None:
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason="expected hybrid signature seal but found HMAC-only seal",
                key_source=key_source,
            )
        combined_ok = bool(int(mac_ok) & int(key_id_ok))
        if not combined_ok:
            reason = (
                "signing key mismatch (file was sealed with a different key)"
                if not key_id_ok
                else "seal MAC verification failed (file content was modified)"
            )
            return StateVerificationResult(
                status=STATUS_TAMPERED,
                store_name=store_norm,
                path=target_path,
                reason=reason,
                key_source=key_source,
            )

    return StateVerificationResult(
        status=STATUS_VALID,
        store_name=store_norm,
        path=target_path,
        reason="seal verified",
        payload=unsigned,
        key_source=key_source,
    )


def verify_state_file(
    path: Path,
    store_name: str,
    *,
    key: bytes | None = None,
    hybrid_verify_key: HybridVerifyKey | None = None,
) -> StateVerificationResult:
    """Safely read, strictly parse, and verify a sealed state JSON file on disk.

    Absent files return ``status == "absent"``. Symlinks, junctions, non-regular
    files, duplicate JSON keys, non-standard JSON constants, malformed UTF-8 or
    JSON, non-object top-level values, missing ``_seal`` metadata, wrong store
    labels, wrong keys, and modified contents all return ``status == "STATE_TAMPERED"``.
    """

    store_norm = _normalize_store_name(store_name)
    target = Path(path)
    raw, precheck_result = _read_state_file_safely(target, store_norm)
    if precheck_result is not None:
        return precheck_result
    if raw is None:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target,
            reason="state file returned no readable bytes",
        )

    try:
        text = raw.decode("utf-8")
        _validate_json_depth(text)
        document = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        return StateVerificationResult(
            status=STATUS_TAMPERED,
            store_name=store_norm,
            path=target,
            reason=f"malformed state JSON: {exc}",
        )

    return verify_state_dict(
        store_norm,
        document,
        key=key,
        hybrid_verify_key=hybrid_verify_key,
        path=target,
    )


def read_sealed_json(
    path: Path,
    store_name: str,
    *,
    key: bytes | None = None,
    hybrid_verify_key: HybridVerifyKey | None = None,
    strict: bool = False,
) -> StateVerificationResult:
    """Verify and read a sealed JSON state file, optionally raising on tamper.

    Parameters:
        path: Path to the state JSON file.
        store_name: Expected logical store name.
        key: Optional explicit root signing key overriding env/machine key.
        hybrid_verify_key: Optional asymmetric verification public keys.
        strict: When True, raise ``StateSealError`` on ``STATE_TAMPERED``.

    Returns:
        ``StateVerificationResult`` describing absent, valid, or tampered state.

    Raises:
        StateSealError: When ``strict=True`` and verification returns ``STATE_TAMPERED``.
    """

    result = verify_state_file(
        path,
        store_name,
        key=key,
        hybrid_verify_key=hybrid_verify_key,
    )
    if strict and result.is_tampered:
        raise StateSealError(result.store_name, result.reason, path=result.path)
    return result


def write_sealed_json(
    path: Path,
    store_name: str,
    payload: Mapping[str, object],
    *,
    key: bytes | None = None,
    hybrid_key: HybridSigningKey | None = None,
) -> Path:
    """Atomically write a human-readable sealed JSON state file with ``0o600`` mode.

    Creates a uniquely named sibling temp file with ``O_CREAT | O_EXCL`` and
    owner-only mode ``0o600`` on POSIX, flushes and ``os.fsync()``s its bytes,
    verifies neither the parent directory nor target path is a symlink/junction,
    and atomically swaps it into place via ``os.replace()``. Temp files are
    removed on any ``BaseException`` including ``KeyboardInterrupt``.

    Raises:
        StateSealError: When sealing, directory containment, or atomic write fails.
    """

    store_norm = _normalize_store_name(store_name)
    target = Path(path)
    parent = target.parent

    if _is_link_or_junction(parent):
        raise StateSealError(
            store_norm,
            "refusing to write inside symlinked or junction state directory",
            path=target,
        )
    try:
        parent_existed = parent.exists()
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not parent_existed and os.name != "nt":
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
    except OSError as exc:
        raise StateSealError(
            store_norm,
            f"cannot create state directory: {exc}",
            path=target,
        ) from exc

    if _is_link_or_junction(parent):
        raise StateSealError(
            store_norm,
            "state directory became a symlink or junction",
            path=target,
        )
    if _is_link_or_junction(target):
        raise StateSealError(
            store_norm,
            "refusing to overwrite symlink or junction state file",
            path=target,
        )
    try:
        target_is_dir = target.is_dir()
    except OSError as exc:
        raise StateSealError(
            store_norm,
            f"cannot inspect state target path: {exc}",
            path=target,
        ) from exc
    if target_is_dir:
        raise StateSealError(
            store_norm,
            "refusing to overwrite directory state target",
            path=target,
        )

    sealed = seal_state_dict(store_norm, payload, key=key, hybrid_key=hybrid_key)
    rendered = (
        json.dumps(sealed, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    ).encode("utf-8")

    tmp_name = f".{target.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}.tmp"
    tmp_path = parent / tmp_name
    open_flags = (
        os.O_CREAT
        | os.O_EXCL
        | os.O_WRONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = -1
    foreign_exists = False
    replaced = False
    fchmod = getattr(os, "fchmod", None)
    try:
        try:
            fd = os.open(tmp_path, open_flags, 0o600)
        except FileExistsError:
            foreign_exists = True
            raise
        if callable(fchmod):
            try:
                fchmod(fd, 0o600)
            except OSError:
                # Filesystems without POSIX mode bits ignore fchmod.
                pass
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        if not callable(fchmod) and not _is_windows_os():
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        for attempt in range(_REPLACE_MAX_ATTEMPTS):
            if _is_link_or_junction(target):
                raise StateSealError(
                    store_norm,
                    "refusing to overwrite symlink or junction state file",
                    path=target,
                )
            try:
                os.replace(tmp_path, target)
                replaced = True
                break
            except PermissionError as exc:
                winerror = getattr(exc, "winerror", None)
                if (
                    _is_windows_os()
                    and winerror in (5, 32)
                    and attempt + 1 < _REPLACE_MAX_ATTEMPTS
                ):
                    delay = 0.01 * (2**attempt) + (secrets.randbelow(10) / 1000.0)
                    time.sleep(delay)
                    continue
                raise
        if not _is_windows_os() and hasattr(os, "O_DIRECTORY"):
            dir_fd = -1
            try:
                dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
                os.fsync(dir_fd)
            except OSError:
                pass
            finally:
                if dir_fd >= 0:
                    try:
                        os.close(dir_fd)
                    except OSError:
                        pass
    except StateSealError:
        raise
    except OSError as exc:
        raise StateSealError(
            store_norm,
            f"cannot write sealed state file: {exc}",
            path=target,
        ) from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if not foreign_exists and not replaced:
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return target


def format_remediation_message(result: StateVerificationResult) -> str:
    """Format an actionable ``STATE_TAMPERED`` message for logs, warnings, and dossiers."""

    return (
        f"{STATE_TAMPERED_CODE} [{result.store_name}] {result.path}: "
        f"{result.reason}; re-save or run 'tauhaulity setup' to seal"
    )


__all__ = [
    "ALLOWLIST_STORE_NAME",
    "KNOWN_STORES",
    "POLICY_STORE_NAME",
    "SEAL_DOMAIN_PREFIX",
    "STATE_SEAL_ALG_HMAC",
    "STATE_SEAL_ALG_HYBRID",
    "STATE_SEAL_FIELD",
    "STATE_SEAL_VERSION",
    "STATE_TAMPERED_CODE",
    "STATUS_ABSENT",
    "STATUS_TAMPERED",
    "STATUS_VALID",
    "SUPPRESS_STORE_NAME",
    "HybridSigningKey",
    "HybridVerifyKey",
    "KeySource",
    "StateSealError",
    "StateStatus",
    "StateVerificationResult",
    "format_remediation_message",
    "read_sealed_json",
    "seal_state_dict",
    "verify_state_dict",
    "verify_state_file",
    "write_sealed_json",
]
