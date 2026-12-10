"""Portable offline ``.taupack`` threat bundle builder, verifier, and importer.

Packages threat feeds, rules, OSV/OpenSSF snapshots, and metadata into a
canonical deterministic compressed archive wrapped inside a signed LIB Circuit
(``CIRC``) hybrid post-quantum envelope (``X25519 + ML-KEM-1024`` + 64 KiB
authenticated chunks + strict AND ``Ed25519 + SLH-DSA-SHA2-128s / ML-DSA-87``
dual signature).

Security invariants enforced fail-closed:
1. ``self_guard.enforce_self_integrity(lightweight=True)`` runs before every build,
   verify, or import operation.
2. ``CircuitPolicy(require_dual_signature=True)`` anti-downgrade validation runs
   BEFORE parsing byte 0 of payload.
3. Strict constant-time AND hybrid signature verification runs BEFORE decryption.
4. Bounded streaming zlib decompression blocks decompression bombs.
5. Every entry path is validated canonically and checked with
   ``tauhaulity.core.fs_guard.is_safe_contained`` on import to block Zip-Slip,
   symlinks/junctions, path traversal, and oversized files.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from tauhaulity.circuit import (
    ALG_SLH_DSA_SHA2_128S,
    CURRENT_VERSION,
    HEADER_SIZE,
    MAGIC,
    SUPPORTED_PQC_ALGORITHMS,
    AeadAuthenticationError,
    CircuitFlag,
    CircuitFramingError,
    CircuitHeader,
    CircuitPolicy,
    CircuitPolicyError,
    CircuitSuiteId,
    DowngradeError,
    HybridSignature,
    HybridSignatureError,
    SecureBuffer,
    combine_hybrid_secrets,
    open_envelope,
    open_hybrid_envelope,
    parse_circuit_header,
    seal_envelope,
    seal_hybrid_envelope,
)
from tauhaulity.core.fs_guard import is_safe_contained, safe_resolve_dir, safe_walk_files

TAUPACK_MAGIC: Final[bytes] = b"TAUPACK1"
TAUPACK_SCHEMA_VERSION: Final[int] = 1
TAUPACK_GENERATOR: Final[str] = "tauhaulity.tools.taupack"

DEFAULT_MAX_FILE_BYTES: Final[int] = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_TOTAL_BYTES: Final[int] = 64 * 1024 * 1024  # 64 MiB
DEFAULT_MAX_ENTRIES: Final[int] = 4096

_U32_BE: Final[struct.Struct] = struct.Struct(">I")
_U16_BE: Final[struct.Struct] = struct.Struct(">H")
_DRIVE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z]:")
_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]+$")


class TauPackError(ValueError):
    """Raised when a ``.taupack`` archive fails policy, signature, expiry, or path checks.

    Attributes:
        code: Stable machine-readable failure code (e.g. ``INVALID_PACK_SIGNATURE``).
    """

    def __init__(self, message: str, *, code: str = "TAUPACK_ERROR") -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


@dataclass(frozen=True, slots=True)
class TauPackManifest:
    """Canonical manifest embedded inside a verified ``.taupack`` bundle.

    Attributes:
        schema_version: Integer schema version (must be 1).
        pack_id: Stable bundle identifier.
        created_at: UTC ISO-8601 creation timestamp.
        expires_at: Optional UTC ISO-8601 expiration timestamp.
        generator: Producer module identifier.
        entries: Mapping from canonical POSIX relative path to ``{"size": int, "sha512": str}``.
        tree_sha512: SHA-512 hex digest over canonical sorted entry lines.
        metadata: Optional JSON-serializable metadata dictionary.
    """

    schema_version: int
    pack_id: str
    created_at: str
    expires_at: str
    generator: str
    entries: dict[str, dict[str, Any]]
    tree_sha512: str
    metadata: dict[str, Any]


def _enforce_self_guard() -> None:
    """Enforce TAUHAULITY self-integrity before handling offline threat bundles."""

    from tauhaulity.self_guard import enforce_self_integrity

    enforce_self_integrity(lightweight=True)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse_iso_utc(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp strictly as timezone-aware UTC."""

    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise TauPackError(
            f"Timestamp must include explicit UTC offset: {raw!r}",
            code="CORRUPT_ARCHIVE",
        )
    return parsed.astimezone(timezone.utc)


def load_key_bytes(
    source: bytes | bytearray | Path | str | None = None,
    *,
    env_var: str | None = None,
    expected_len: int | None = None,
) -> bytes:
    """Load raw key bytes from memory, a file path, or an environment variable.

    Accepts raw binary files as well as ASCII hexadecimal key strings/files.
    Never echoes secret material in error messages.
    """

    candidate: bytes | bytearray | Path | str | None = source
    if candidate is None and env_var:
        env_val = os.environ.get(env_var, "").strip()
        if env_val:
            candidate = env_val
    if candidate is None:
        raise TauPackError("Required key material was not supplied", code="KEY_ERROR")

    if isinstance(candidate, (bytes, bytearray)):
        raw = bytes(candidate)
    elif isinstance(candidate, Path):
        if not candidate.is_file():
            raise TauPackError(f"Key file does not exist: {candidate}", code="KEY_ERROR")
        file_bytes = candidate.read_bytes()
        raw = _decode_possible_hex(file_bytes, expected_len=expected_len)
    elif isinstance(candidate, str):
        stripped = candidate.strip()
        if not stripped:
            raise TauPackError("Key string must not be empty", code="KEY_ERROR")
        # Long hex keys (e.g. ML-KEM / ML-DSA) exceed POSIX 255-byte path component limits.
        if len(stripped) > 255 and len(stripped) % 2 == 0 and _HEX_RE.match(stripped):
            raw = bytes.fromhex(stripped)
        else:
            maybe_path = Path(stripped)
            try:
                is_file = maybe_path.is_file()
            except OSError:
                is_file = False
            if is_file:
                raw = _decode_possible_hex(maybe_path.read_bytes(), expected_len=expected_len)
            elif _HEX_RE.match(stripped) and len(stripped) % 2 == 0:
                raw = bytes.fromhex(stripped)
            else:
                raise TauPackError(
                    "Key specification is neither an existing file nor valid hexadecimal",
                    code="KEY_ERROR",
                )
    else:
        raise TypeError(f"Unsupported key source type: {type(candidate).__name__}")

    if expected_len is not None and len(raw) != expected_len:
        raise TauPackError(
            f"Invalid key byte length: expected {expected_len} bytes, got {len(raw)}",
            code="KEY_ERROR",
        )
    return raw


def _decode_possible_hex(file_bytes: bytes, *, expected_len: int | None) -> bytes:
    if expected_len is not None and len(file_bytes) == expected_len:
        return file_bytes
    try:
        text = file_bytes.decode("ascii").strip()
    except UnicodeDecodeError:
        return file_bytes
    if text and len(text) % 2 == 0 and _HEX_RE.match(text):
        decoded = bytes.fromhex(text)
        if expected_len is None or len(decoded) == expected_len:
            return decoded
    return file_bytes


def validate_pack_entry_path(rel_path: str) -> str:
    """Validate that ``rel_path`` is a canonical, traversal-free POSIX relative path."""

    if not isinstance(rel_path, str) or not rel_path:
        raise TauPackError("Archive entry path must be a non-empty string", code="PATH_TRAVERSAL")
    if "\x00" in rel_path or "\\" in rel_path:
        raise TauPackError(f"Forbidden separator or NUL in pack path: {rel_path!r}", code="PATH_TRAVERSAL")
    if rel_path.startswith("/") or rel_path.endswith("/") or _DRIVE_RE.match(rel_path):
        raise TauPackError(f"Absolute or drive-qualified pack path rejected: {rel_path!r}", code="PATH_TRAVERSAL")
    parts = rel_path.split("/")
    for seg in parts:
        if not seg or seg in {".", ".."}:
            raise TauPackError(f"Path traversal or non-canonical segment in pack path: {rel_path!r}", code="PATH_TRAVERSAL")
        if any(ord(ch) < 32 for ch in seg):
            raise TauPackError(f"Control character in pack path: {rel_path!r}", code="PATH_TRAVERSAL")
    return "/".join(parts)


def _compute_tree_sha512(entries_meta: dict[str, dict[str, Any]]) -> str:
    """Compute canonical SHA-512 over sorted ``path\\0size\\0sha512\\n`` lines."""

    h = hashlib.sha512()
    for path in sorted(entries_meta):
        info = entries_meta[path]
        line = f"{path}\x00{int(info['size'])}\x00{info['sha512']}\n".encode("utf-8")
        h.update(line)
    return h.hexdigest()


def _strict_json_loads(raw_text: str) -> Any:
    """Decode JSON strictly rejecting duplicate object keys."""

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise TauPackError(f"Duplicate JSON key in pack manifest: {k!r}", code="CORRUPT_ARCHIVE")
            obj[k] = v
        return obj

    try:
        return json.loads(raw_text, object_pairs_hook=_no_dups)
    except json.JSONDecodeError as exc:
        raise TauPackError(f"Malformed pack manifest JSON: {exc}", code="CORRUPT_ARCHIVE") from exc


def build_deterministic_archive(
    entries: dict[str, bytes],
    *,
    pack_id: str = "",
    created_at: str = "",
    expires_at: str = "",
    metadata: dict[str, Any] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> tuple[TauPackManifest, bytes]:
    """Encode ``entries`` into a canonical deterministic zlib-compressed binary archive."""

    if len(entries) > max_entries:
        raise TauPackError(
            f"Entry count {len(entries)} exceeds max_entries ({max_entries})",
            code="LIMIT_EXCEEDED",
        )

    normalized: dict[str, bytes] = {}
    entries_meta: dict[str, dict[str, Any]] = {}
    total_size = 0

    for raw_path, data in sorted(entries.items()):
        canon_path = validate_pack_entry_path(raw_path)
        if canon_path in normalized:
            raise TauPackError(f"Duplicate pack entry path: {canon_path!r}", code="CORRUPT_ARCHIVE")
        if not isinstance(data, bytes):
            raise TypeError(f"Entry payload for {canon_path!r} must be bytes")
        if len(data) > max_file_bytes:
            raise TauPackError(
                f"Entry {canon_path!r} size {len(data)} exceeds max_file_bytes ({max_file_bytes})",
                code="LIMIT_EXCEEDED",
            )
        total_size += len(data)
        if total_size > max_total_bytes:
            raise TauPackError(
                f"Total payload size {total_size} exceeds max_total_bytes ({max_total_bytes})",
                code="LIMIT_EXCEEDED",
            )
        normalized[canon_path] = data
        entries_meta[canon_path] = {
            "size": len(data),
            "sha512": hashlib.sha512(data).hexdigest(),
        }

    tree_sha512 = _compute_tree_sha512(entries_meta)
    ts_created = created_at or _utc_now_iso()
    if expires_at:
        _ = _parse_iso_utc(expires_at)
    pid = pack_id or f"taupack-{tree_sha512[:16]}"
    meta_dict = dict(metadata) if metadata is not None else {}

    manifest = TauPackManifest(
        schema_version=TAUPACK_SCHEMA_VERSION,
        pack_id=pid,
        created_at=ts_created,
        expires_at=expires_at,
        generator=TAUPACK_GENERATOR,
        entries=entries_meta,
        tree_sha512=tree_sha512,
        metadata=meta_dict,
    )
    manifest_doc = {
        "schema_version": manifest.schema_version,
        "pack_id": manifest.pack_id,
        "created_at": manifest.created_at,
        "expires_at": manifest.expires_at,
        "generator": manifest.generator,
        "entries": manifest.entries,
        "tree_sha512": manifest.tree_sha512,
        "metadata": manifest.metadata,
    }
    manifest_bytes = json.dumps(manifest_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")

    parts: list[bytes] = [TAUPACK_MAGIC, _U32_BE.pack(len(manifest_bytes)), manifest_bytes]
    for canon_path in sorted(normalized):
        path_bytes = canon_path.encode("utf-8")
        if len(path_bytes) > 0xFFFF:
            raise TauPackError(f"Pack entry path too long: {canon_path!r}", code="PATH_TRAVERSAL")
        payload = normalized[canon_path]
        parts.append(_U16_BE.pack(len(path_bytes)))
        parts.append(path_bytes)
        parts.append(_U32_BE.pack(len(payload)))
        parts.append(payload)

    compressed = zlib.compress(b"".join(parts), level=9)
    return manifest, compressed


def parse_deterministic_archive(
    compressed: bytes,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> tuple[TauPackManifest, dict[str, bytes]]:
    """Decompress with strict memory bounds, parse, and verify every digest of a ``.taupack`` archive."""

    # Allow reasonable framing/manifest overhead above raw file payload budget.
    max_decompressed = max_total_bytes + 4 * 1024 * 1024
    decompressor = zlib.decompressobj()
    try:
        raw = decompressor.decompress(compressed, max_decompressed + 1)
        if len(raw) > max_decompressed or decompressor.unconsumed_tail:
            raise TauPackError(
                f"Decompressed archive exceeds limit ({max_decompressed} bytes)",
                code="LIMIT_EXCEEDED",
            )
        tail = decompressor.flush(1)
        if tail or not decompressor.eof:
            raise TauPackError("Truncated or oversized zlib stream in archive", code="CORRUPT_ARCHIVE")
        if decompressor.unused_data:
            raise TauPackError("Trailing data after zlib stream in archive", code="CORRUPT_ARCHIVE")
    except zlib.error as exc:
        raise TauPackError(f"Invalid zlib stream in archive: {exc}", code="CORRUPT_ARCHIVE") from exc

    if len(raw) < len(TAUPACK_MAGIC) + 4 or raw[: len(TAUPACK_MAGIC)] != TAUPACK_MAGIC:
        raise TauPackError("Invalid TAUPACK archive magic", code="CORRUPT_ARCHIVE")

    offset = len(TAUPACK_MAGIC)
    (manifest_len,) = _U32_BE.unpack_from(raw, offset)
    offset += 4
    if manifest_len == 0 or offset + manifest_len > len(raw):
        raise TauPackError("Invalid or truncated pack manifest length", code="CORRUPT_ARCHIVE")

    try:
        manifest_text = raw[offset : offset + manifest_len].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TauPackError("Pack manifest is not valid UTF-8", code="CORRUPT_ARCHIVE") from exc
    offset += manifest_len

    doc = _strict_json_loads(manifest_text)
    if not isinstance(doc, dict):
        raise TauPackError("Pack manifest must be a JSON object", code="CORRUPT_ARCHIVE")

    schema_ver = doc.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != TAUPACK_SCHEMA_VERSION:
        raise TauPackError(f"Unsupported pack schema_version: {schema_ver!r}", code="CORRUPT_ARCHIVE")

    pack_id = doc.get("pack_id")
    created_at = doc.get("created_at")
    expires_at = doc.get("expires_at", "")
    generator = doc.get("generator")
    entries_meta = doc.get("entries")
    tree_sha512 = doc.get("tree_sha512")
    metadata = doc.get("metadata", {})

    if not all(isinstance(v, str) for v in (pack_id, created_at, expires_at, generator, tree_sha512)):
        raise TauPackError("Pack manifest metadata fields must be strings", code="CORRUPT_ARCHIVE")
    if not isinstance(entries_meta, dict) or not isinstance(metadata, dict):
        raise TauPackError("Pack manifest entries and metadata must be objects", code="CORRUPT_ARCHIVE")
    if len(entries_meta) > max_entries:
        raise TauPackError(
            f"Manifest entry count {len(entries_meta)} exceeds max_entries ({max_entries})",
            code="LIMIT_EXCEEDED",
        )

    validated_meta: dict[str, dict[str, Any]] = {}
    for raw_k, info in entries_meta.items():
        canon_k = validate_pack_entry_path(raw_k)
        if not isinstance(info, dict):
            raise TauPackError(f"Invalid manifest entry for {canon_k!r}", code="CORRUPT_ARCHIVE")
        size_val = info.get("size")
        sha_val = info.get("sha512")
        if isinstance(size_val, bool) or not isinstance(size_val, int) or size_val < 0:
            raise TauPackError(f"Invalid size in manifest for {canon_k!r}", code="CORRUPT_ARCHIVE")
        if size_val > max_file_bytes:
            raise TauPackError(
                f"Entry {canon_k!r} size {size_val} exceeds max_file_bytes ({max_file_bytes})",
                code="LIMIT_EXCEEDED",
            )
        if not isinstance(sha_val, str) or len(sha_val) != 128 or not _HEX_RE.match(sha_val):
            raise TauPackError(f"Invalid sha512 in manifest for {canon_k!r}", code="CORRUPT_ARCHIVE")
        validated_meta[canon_k] = {"size": size_val, "sha512": sha_val.lower()}

    expected_tree = _compute_tree_sha512(validated_meta)
    if not hmac.compare_digest(expected_tree, tree_sha512.lower()):
        raise TauPackError("Pack manifest tree_sha512 mismatch", code="CORRUPT_ARCHIVE")

    payloads: dict[str, bytes] = {}
    total_payload_bytes = 0
    while offset < len(raw):
        if len(payloads) >= max_entries:
            raise TauPackError(f"Archive entry count exceeded {max_entries}", code="LIMIT_EXCEEDED")
        if offset + 2 > len(raw):
            raise TauPackError("Truncated archive entry path length", code="CORRUPT_ARCHIVE")
        (path_len,) = _U16_BE.unpack_from(raw, offset)
        offset += 2
        if path_len == 0 or offset + path_len + 4 > len(raw):
            raise TauPackError("Truncated archive entry header", code="CORRUPT_ARCHIVE")
        try:
            raw_entry_path = raw[offset : offset + path_len].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TauPackError("Archive entry path is not valid UTF-8", code="PATH_TRAVERSAL") from exc
        offset += path_len
        canon_path = validate_pack_entry_path(raw_entry_path)
        if canon_path in payloads:
            raise TauPackError(f"Duplicate archive entry: {canon_path!r}", code="CORRUPT_ARCHIVE")
        (data_len,) = _U32_BE.unpack_from(raw, offset)
        offset += 4
        if data_len > max_file_bytes:
            raise TauPackError(
                f"Archive entry {canon_path!r} exceeds max_file_bytes ({max_file_bytes})",
                code="LIMIT_EXCEEDED",
            )
        if offset + data_len > len(raw):
            raise TauPackError(f"Truncated archive payload for {canon_path!r}", code="CORRUPT_ARCHIVE")
        total_payload_bytes += data_len
        if total_payload_bytes > max_total_bytes:
            raise TauPackError(
                f"Archive total payload exceeds max_total_bytes ({max_total_bytes})",
                code="LIMIT_EXCEEDED",
            )
        data = raw[offset : offset + data_len]
        offset += data_len

        meta_entry = validated_meta.get(canon_path)
        if meta_entry is None:
            raise TauPackError(f"Unmanifested archive entry: {canon_path!r}", code="CORRUPT_ARCHIVE")
        if len(data) != int(meta_entry["size"]):
            raise TauPackError(f"Size mismatch for entry {canon_path!r}", code="CORRUPT_ARCHIVE")
        actual_sha = hashlib.sha512(data).hexdigest()
        if not hmac.compare_digest(actual_sha, str(meta_entry["sha512"])):
            raise TauPackError(f"SHA-512 mismatch for entry {canon_path!r}", code="CORRUPT_ARCHIVE")
        payloads[canon_path] = data

    if set(payloads) != set(validated_meta):
        raise TauPackError("Archive payload set does not match manifest entries", code="CORRUPT_ARCHIVE")

    manifest = TauPackManifest(
        schema_version=TAUPACK_SCHEMA_VERSION,
        pack_id=pack_id,
        created_at=created_at,
        expires_at=expires_at,
        generator=generator,
        entries=validated_meta,
        tree_sha512=expected_tree,
        metadata=metadata,
    )
    return manifest, payloads


def _enforced_signed_policy(policy: CircuitPolicy | None) -> CircuitPolicy:
    """Return a CircuitPolicy guaranteeing ``require_dual_signature=True``."""

    if policy is None:
        return CircuitPolicy(require_dual_signature=True)
    if not policy.require_dual_signature:
        raise TauPackError(
            "Signed .taupack bundles require CircuitPolicy(require_dual_signature=True)",
            code="POLICY_VIOLATION",
        )
    return policy


def _check_expiry(manifest: TauPackManifest, *, now_utc: datetime | None) -> None:
    if not manifest.expires_at:
        return
    expiry = _parse_iso_utc(manifest.expires_at)
    current = datetime.now(timezone.utc) if now_utc is None else now_utc.astimezone(timezone.utc)
    if current > expiry:
        raise TauPackError(
            f"Pack {manifest.pack_id!r} expired at {manifest.expires_at}",
            code="EXPIRED_PACK",
        )


def _atomic_write_bytes(dest: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write ``data`` to ``dest`` via a private randomized sibling temp file.

    Creates the temporary sibling with ``O_CREAT | O_EXCL | O_NOFOLLOW`` and explicit
    permissions ``mode`` before replacing ``dest``, preventing symlink following and
    eliminating any world-readable window for secret material.
    """

    if dest.is_symlink() or dest.is_junction():
        raise TauPackError(
            f"Refusing to write through symlink or junction: {dest}",
            code="PATH_TRAVERSAL",
        )
    tmp = dest.with_name(f".{dest.name}.{secrets.token_hex(8)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd: int | None = None
    try:
        fd = os.open(tmp, flags, mode)
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(data)
            handle.flush()
        os.replace(tmp, dest)
    except OSError as exc:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise TauPackError(f"Failed writing {dest}: {exc}", code="IO_ERROR") from exc


def _extract_envelope_pqc_alg(raw: bytes) -> str:
    """Extract and validate the PQC algorithm identifier from a DUAL_SIGNATURE CIRC trailer."""

    if len(raw) < HEADER_SIZE + 4:
        raise TauPackError("Truncated DUAL_SIGNATURE envelope trailer", code="INVALID_PACK_SIGNATURE")
    (sig_len,) = _U32_BE.unpack_from(raw, len(raw) - 4)
    body_end = len(raw) - 4 - sig_len
    if sig_len == 0 or body_end <= HEADER_SIZE:
        raise TauPackError(
            f"Invalid DUAL_SIGNATURE trailer length {sig_len} for {len(raw)}-byte envelope",
            code="INVALID_PACK_SIGNATURE",
        )
    sig_raw = raw[body_end : len(raw) - 4]
    try:
        signature = HybridSignature.from_bytes(sig_raw)
    except HybridSignatureError as exc:
        raise TauPackError(str(exc), code="INVALID_PACK_SIGNATURE") from exc
    return signature.pqc_alg


def _open_signed_pack(
    pack_path: Path,
    *,
    recipient_x25519_sk: bytes | bytearray | Path | str,
    recipient_mlkem1024_dk: bytes | bytearray | Path | str,
    verify_ed25519_pk: bytes | bytearray | Path | str,
    verify_pqc_pk: bytes | bytearray | Path | str,
    expected_pqc_alg: str | None = None,
    policy: CircuitPolicy | None,
    check_expiry: bool,
    now_utc: datetime | None,
    max_file_bytes: int,
    max_total_bytes: int,
    max_entries: int,
) -> tuple[TauPackManifest, dict[str, bytes]]:
    _enforce_self_guard()
    active_policy = _enforced_signed_policy(policy)

    target = Path(pack_path)
    if not target.is_file():
        raise TauPackError(f"Pack file does not exist: {target}", code="CORRUPT_ARCHIVE")
    max_pack_bytes = max_total_bytes + 8 * 1024 * 1024
    try:
        pack_size = target.stat().st_size
    except OSError as exc:
        raise TauPackError(f"Failed reading pack metadata for {target}: {exc}", code="IO_ERROR") from exc
    if pack_size > max_pack_bytes:
        raise TauPackError(
            f"Pack file size {pack_size} exceeds maximum allowed size ({max_pack_bytes} bytes)",
            code="LIMIT_EXCEEDED",
        )
    raw = target.read_bytes()

    # Pre-check header policy anti-downgrade BEFORE parsing byte 0 of payload.
    try:
        _hdr, view = parse_circuit_header(raw, policy=active_policy)
        view.release()
    except (DowngradeError, CircuitPolicyError) as exc:
        raise TauPackError(str(exc), code="POLICY_VIOLATION") from exc

    if expected_pqc_alg is not None:
        if expected_pqc_alg not in SUPPORTED_PQC_ALGORITHMS:
            raise TauPackError(
                f"Unsupported expected PQC signature algorithm: {expected_pqc_alg!r}",
                code="INVALID_PACK_SIGNATURE",
            )
        actual_pqc_alg = _extract_envelope_pqc_alg(raw)
        if actual_pqc_alg != expected_pqc_alg:
            raise TauPackError(
                f"Envelope PQC signature algorithm mismatch: expected {expected_pqc_alg!r}, got {actual_pqc_alg!r}",
                code="INVALID_PACK_SIGNATURE",
            )

    sk_x25519 = load_key_bytes(recipient_x25519_sk, expected_len=32)
    dk_mlkem = load_key_bytes(recipient_mlkem1024_dk, expected_len=3168)
    pk_ed25519 = load_key_bytes(verify_ed25519_pk, expected_len=32)
    pk_pqc = load_key_bytes(verify_pqc_pk)

    try:
        _header, compressed = open_hybrid_envelope(
            raw,
            recipient_x25519_sk=sk_x25519,
            recipient_mlkem1024_dk=dk_mlkem,
            verify_ed25519_pk=pk_ed25519,
            verify_pqc_pk=pk_pqc,
            policy=active_policy,
        )
    except HybridSignatureError as exc:
        raise TauPackError(str(exc), code="INVALID_PACK_SIGNATURE") from exc
    except (DowngradeError, CircuitPolicyError) as exc:
        raise TauPackError(str(exc), code="POLICY_VIOLATION") from exc
    except (AeadAuthenticationError, CircuitFramingError, ValueError) as exc:
        raise TauPackError(str(exc), code="CORRUPT_ARCHIVE") from exc

    manifest, payloads = parse_deterministic_archive(
        compressed,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_entries=max_entries,
    )
    if check_expiry:
        _check_expiry(manifest, now_utc=now_utc)
    return manifest, payloads


def pack_build(
    source_dir: Path | str,
    output_path: Path | str,
    *,
    recipient_x25519_pk: bytes | bytearray | Path | str,
    recipient_mlkem1024_pk: bytes | bytearray | Path | str,
    signing_ed25519_seed: bytes | bytearray | Path | str,
    signing_pqc_sk: bytes | bytearray | Path | str,
    pqc_alg: str = ALG_SLH_DSA_SHA2_128S,
    suite_id: int = int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
    pack_id: str = "",
    created_at: str = "",
    expires_at: str = "",
    metadata: dict[str, Any] | None = None,
    policy: CircuitPolicy | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> TauPackManifest:
    """Build a deterministic signed ``.taupack`` archive from ``source_dir``."""

    _enforce_self_guard()
    active_policy = _enforced_signed_policy(policy)

    root = safe_resolve_dir(Path(source_dir))
    if root is None:
        raise TauPackError(f"Source directory does not exist or is invalid: {source_dir}", code="CORRUPT_ARCHIVE")

    entries: dict[str, bytes] = {}
    total_read_bytes = 0
    for file_path in safe_walk_files(root, max_files=max_entries + 1):
        if len(entries) >= max_entries:
            raise TauPackError(
                f"Source directory exceeds max_entries ({max_entries})",
                code="LIMIT_EXCEEDED",
            )
        rel = file_path.relative_to(root).as_posix()
        canon_rel = validate_pack_entry_path(rel)
        try:
            file_size = file_path.lstat().st_size
        except OSError as exc:
            raise TauPackError(
                f"Failed reading file metadata for {canon_rel!r}: {exc}",
                code="IO_ERROR",
            ) from exc
        if file_size > max_file_bytes:
            raise TauPackError(
                f"Source file {canon_rel!r} size {file_size} exceeds max_file_bytes ({max_file_bytes})",
                code="LIMIT_EXCEEDED",
            )
        total_read_bytes += file_size
        if total_read_bytes > max_total_bytes:
            raise TauPackError(
                f"Source directory total size {total_read_bytes} exceeds max_total_bytes ({max_total_bytes})",
                code="LIMIT_EXCEEDED",
            )
        data = file_path.read_bytes()
        entries[canon_rel] = data

    manifest, compressed = build_deterministic_archive(
        entries,
        pack_id=pack_id,
        created_at=created_at,
        expires_at=expires_at,
        metadata=metadata,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_entries=max_entries,
    )

    pk_x25519 = load_key_bytes(recipient_x25519_pk, expected_len=32)
    pk_mlkem = load_key_bytes(recipient_mlkem1024_pk, expected_len=1568)
    seed_ed25519 = load_key_bytes(signing_ed25519_seed, expected_len=32)
    sk_pqc = load_key_bytes(signing_pqc_sk)

    envelope = seal_hybrid_envelope(
        compressed,
        recipient_x25519_pk=pk_x25519,
        recipient_mlkem1024_pk=pk_mlkem,
        suite_id=suite_id,
        signing_ed25519_seed=seed_ed25519,
        signing_pqc_sk=sk_pqc,
        pqc_alg=pqc_alg,
        policy=active_policy,
    )

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_bytes(out, envelope, mode=0o600)
    return manifest


def pack_verify(
    pack_path: Path | str,
    *,
    recipient_x25519_sk: bytes | bytearray | Path | str,
    recipient_mlkem1024_dk: bytes | bytearray | Path | str,
    verify_ed25519_pk: bytes | bytearray | Path | str,
    verify_pqc_pk: bytes | bytearray | Path | str,
    expected_pqc_alg: str | None = None,
    policy: CircuitPolicy | None = None,
    check_expiry: bool = True,
    now_utc: datetime | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> TauPackManifest:
    """Verify policy, dual signature, AEAD integrity, hashes, and expiry of a ``.taupack`` file."""

    manifest, _payloads = _open_signed_pack(
        Path(pack_path),
        recipient_x25519_sk=recipient_x25519_sk,
        recipient_mlkem1024_dk=recipient_mlkem1024_dk,
        verify_ed25519_pk=verify_ed25519_pk,
        verify_pqc_pk=verify_pqc_pk,
        expected_pqc_alg=expected_pqc_alg,
        policy=policy,
        check_expiry=check_expiry,
        now_utc=now_utc,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_entries=max_entries,
    )
    return manifest


def _assert_no_symlink_components(target: Path, root_resolved: Path) -> Path:
    """Ensure ``target`` and every parent up to ``root_resolved`` contain no symlink/junction."""

    rel = target.relative_to(root_resolved)
    cur = root_resolved
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink() or cur.is_junction():
            raise TauPackError(
                f"Symlink or junction encountered in target path: {cur}",
                code="PATH_TRAVERSAL",
            )
    contained = is_safe_contained(target, root_resolved, strict=False)
    if contained is None:
        raise TauPackError(
            f"Target path escapes root directory: {target}",
            code="PATH_TRAVERSAL",
        )
    return contained


def pack_import(
    pack_path: Path | str,
    target_dir: Path | str,
    *,
    recipient_x25519_sk: bytes | bytearray | Path | str,
    recipient_mlkem1024_dk: bytes | bytearray | Path | str,
    verify_ed25519_pk: bytes | bytearray | Path | str,
    verify_pqc_pk: bytes | bytearray | Path | str,
    expected_pqc_alg: str | None = None,
    policy: CircuitPolicy | None = None,
    check_expiry: bool = True,
    now_utc: datetime | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> tuple[TauPackManifest, list[Path]]:
    """Verify and safely extract a signed ``.taupack`` archive into ``target_dir``.

    Performs full policy, dual-signature, AEAD, digest, expiry, and containment
    checks BEFORE writing any files into ``target_dir``.
    """

    manifest, payloads = _open_signed_pack(
        Path(pack_path),
        recipient_x25519_sk=recipient_x25519_sk,
        recipient_mlkem1024_dk=recipient_mlkem1024_dk,
        verify_ed25519_pk=verify_ed25519_pk,
        verify_pqc_pk=verify_pqc_pk,
        expected_pqc_alg=expected_pqc_alg,
        policy=policy,
        check_expiry=check_expiry,
        now_utc=now_utc,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_entries=max_entries,
    )

    dest = Path(target_dir)
    if dest.is_symlink() or dest.is_junction():
        raise TauPackError(f"Target directory cannot be a symlink/junction: {dest}", code="PATH_TRAVERSAL")
    dest.mkdir(parents=True, exist_ok=True)
    root_resolved = safe_resolve_dir(dest)
    if root_resolved is None:
        raise TauPackError(f"Target directory is invalid: {dest}", code="PATH_TRAVERSAL")

    # Pre-validate every output destination before creating directories or writing files.
    planned: list[tuple[Path, bytes]] = []
    for rel_path in sorted(payloads):
        canon_rel = validate_pack_entry_path(rel_path)
        candidate = root_resolved.joinpath(*canon_rel.split("/"))
        checked_target = _assert_no_symlink_components(candidate, root_resolved)
        planned.append((checked_target, payloads[canon_rel]))

    written: list[Path] = []
    for out_path, data in planned:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        # Re-check containment immediately before write to close TOCTOU window.
        _assert_no_symlink_components(out_path, root_resolved)
        _atomic_write_bytes(out_path, data, mode=0o600)
        written.append(out_path)

    return manifest, written


def _derive_local_pack_keys(
    local_key: bytes,
    salt: bytes,
    suite_id: int,
) -> tuple[bytes, bytes, Any]:
    ct_cl = hashlib.sha256(b"TAUPACK-LOCAL-CL-CT-V1\x00" + salt).digest()
    ct_pqc = hashlib.shake_256(b"TAUPACK-LOCAL-PQC-CT-V1\x00" + salt).digest(1568)
    with SecureBuffer(64) as arena:
        ss_cl = hmac.new(local_key, b"TAUPACK-LOCAL-CL-SS-V1\x00" + salt, hashlib.sha256).digest()
        ss_pqc = hmac.new(local_key, b"TAUPACK-LOCAL-PQC-SS-V1\x00" + salt, hashlib.sha256).digest()
        arena.write(ss_cl, 0)
        arena.write(ss_pqc, 32)
        keys = combine_hybrid_secrets(
            salt,
            arena.to_bytes()[0:32],
            arena.to_bytes()[32:64],
            ct_cl,
            ct_pqc,
            suite_id,
        )
    return ct_cl, ct_pqc, keys


def pack_build_local(
    source_dir: Path | str,
    output_path: Path | str,
    *,
    local_key: bytes | bytearray | Path | str | None = None,
    key_env_var: str = "TAUHAULITY_PACK_KEY",
    suite_id: int = int(CircuitSuiteId.HYBRID_X25519_MLKEM1024_XCHACHA20),
    pack_id: str = "",
    expires_at: str = "",
    metadata: dict[str, Any] | None = None,
    policy: CircuitPolicy | None = None,
) -> TauPackManifest:
    """Build a local symmetric CIRC-sealed ``.taupack`` bundle for air-gapped inspection."""

    _enforce_self_guard()
    key_bytes = load_key_bytes(local_key, env_var=key_env_var, expected_len=32)
    root = safe_resolve_dir(Path(source_dir))
    if root is None:
        raise TauPackError(f"Source directory does not exist: {source_dir}", code="CORRUPT_ARCHIVE")

    entries: dict[str, bytes] = {}
    total_read_bytes = 0
    for file_path in safe_walk_files(root, max_files=DEFAULT_MAX_ENTRIES + 1):
        if len(entries) >= DEFAULT_MAX_ENTRIES:
            raise TauPackError(
                f"Source directory exceeds max_entries ({DEFAULT_MAX_ENTRIES})",
                code="LIMIT_EXCEEDED",
            )
        canon_rel = validate_pack_entry_path(file_path.relative_to(root).as_posix())
        try:
            file_size = file_path.lstat().st_size
        except OSError as exc:
            raise TauPackError(
                f"Failed reading file metadata for {canon_rel!r}: {exc}",
                code="IO_ERROR",
            ) from exc
        if file_size > DEFAULT_MAX_FILE_BYTES:
            raise TauPackError(
                f"Source file {canon_rel!r} size {file_size} exceeds max_file_bytes ({DEFAULT_MAX_FILE_BYTES})",
                code="LIMIT_EXCEEDED",
            )
        total_read_bytes += file_size
        if total_read_bytes > DEFAULT_MAX_TOTAL_BYTES:
            raise TauPackError(
                f"Source directory total size {total_read_bytes} exceeds max_total_bytes ({DEFAULT_MAX_TOTAL_BYTES})",
                code="LIMIT_EXCEEDED",
            )
        entries[canon_rel] = file_path.read_bytes()
    manifest, compressed = build_deterministic_archive(
        entries,
        pack_id=pack_id,
        expires_at=expires_at,
        metadata=metadata,
    )
    salt = os.urandom(32)
    ct_cl, ct_pqc, keys = _derive_local_pack_keys(key_bytes, salt, int(suite_id))
    header = CircuitHeader(
        magic=MAGIC,
        version=CURRENT_VERSION,
        suite_id=int(suite_id),
        flags=int(CircuitFlag.CHUNKED),
        salt=salt,
        classical_ct=ct_cl,
        pqc_ct=ct_pqc,
    )
    envelope = seal_envelope(header, keys, compressed, policy=policy)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_bytes(out, envelope, mode=0o600)
    return manifest


def pack_verify_local(
    pack_path: Path | str,
    *,
    local_key: bytes | bytearray | Path | str | None = None,
    key_env_var: str = "TAUHAULITY_PACK_KEY",
    policy: CircuitPolicy | None = None,
    check_expiry: bool = True,
    now_utc: datetime | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> TauPackManifest:
    """Verify a local symmetric CIRC-sealed ``.taupack`` bundle with anti-downgrade checks."""

    _enforce_self_guard()
    key_bytes = load_key_bytes(local_key, env_var=key_env_var, expected_len=32)
    target = Path(pack_path)
    if not target.is_file():
        raise TauPackError(f"Pack file does not exist: {target}", code="CORRUPT_ARCHIVE")
    max_pack_bytes = max_total_bytes + 8 * 1024 * 1024
    try:
        pack_size = target.stat().st_size
    except OSError as exc:
        raise TauPackError(f"Failed reading pack metadata for {target}: {exc}", code="IO_ERROR") from exc
    if pack_size > max_pack_bytes:
        raise TauPackError(
            f"Pack file size {pack_size} exceeds maximum allowed size ({max_pack_bytes} bytes)",
            code="LIMIT_EXCEEDED",
        )
    raw = target.read_bytes()
    try:
        header, view = parse_circuit_header(raw, policy=policy)
        view.release()
    except (DowngradeError, CircuitPolicyError) as exc:
        raise TauPackError(str(exc), code="POLICY_VIOLATION") from exc

    _ct_cl, _ct_pqc, keys = _derive_local_pack_keys(key_bytes, header.salt, header.suite_id)
    try:
        _hdr, compressed = open_envelope(raw, keys, policy=policy)
    except (AeadAuthenticationError, CircuitFramingError) as exc:
        raise TauPackError(str(exc), code="CORRUPT_ARCHIVE") from exc

    manifest, _payloads = parse_deterministic_archive(
        compressed,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_entries=max_entries,
    )
    if check_expiry:
        _check_expiry(manifest, now_utc=now_utc)
    return manifest


def generate_pack_keys(
    out_dir: Path | str,
    *,
    pqc_alg: str = ALG_SLH_DSA_SHA2_128S,
) -> dict[str, str]:
    """Generate fresh recipient (X25519 + ML-KEM-1024) and signer (Ed25519 + PQC) keypair files."""

    from tauhaulity.circuit._native_abi import (
        ed25519_public_key,
        mldsa87_keygen,
        mlkem1024_keygen,
        slhdsa_sha2_128s_keygen,
        x25519_public_key,
    )
    from tauhaulity.circuit.sig_gate import ALG_ML_DSA_87

    if pqc_alg not in {ALG_SLH_DSA_SHA2_128S, ALG_ML_DSA_87}:
        raise TauPackError(f"Unsupported PQC signature algorithm: {pqc_alg!r}", code="KEY_ERROR")

    target = Path(out_dir)
    if target.is_symlink() or target.is_junction():
        raise TauPackError(f"Key output directory cannot be a symlink/junction: {target}", code="PATH_TRAVERSAL")
    target.mkdir(parents=True, exist_ok=True)

    x_sk = secrets.token_bytes(32)
    x_pk = x25519_public_key(x_sk)
    mlkem_ek, mlkem_dk = mlkem1024_keygen(secrets.token_bytes(32), secrets.token_bytes(32))
    ed_seed = secrets.token_bytes(32)
    ed_pk = ed25519_public_key(ed_seed)
    if pqc_alg == ALG_ML_DSA_87:
        pqc_pk, pqc_sk = mldsa87_keygen(secrets.token_bytes(32))
    else:
        pqc_pk, pqc_sk = slhdsa_sha2_128s_keygen(
            secrets.token_bytes(16),
            secrets.token_bytes(16),
            secrets.token_bytes(16),
        )

    files: dict[str, tuple[str, bytes, bool]] = {
        "recipient_x25519_sk": ("recipient_x25519.sk", x_sk, True),
        "recipient_x25519_pk": ("recipient_x25519.pk", x_pk, False),
        "recipient_mlkem_sk": ("recipient_mlkem1024.sk", mlkem_dk, True),
        "recipient_mlkem_pk": ("recipient_mlkem1024.pk", mlkem_ek, False),
        "sign_ed25519_sk": ("sign_ed25519.sk", ed_seed, True),
        "sign_ed25519_pk": ("sign_ed25519.pk", ed_pk, False),
        "sign_pqc_sk": ("sign_pqc.sk", pqc_sk, True),
        "sign_pqc_pk": ("sign_pqc.pk", pqc_pk, False),
    }
    result: dict[str, str] = {"pqc_alg": pqc_alg}
    for key_name, (filename, raw_bytes, is_secret) in files.items():
        dest = target / filename
        _atomic_write_bytes(dest, raw_bytes, mode=0o600 if is_secret else 0o644)
        result[key_name] = str(dest)
    return result


__all__ = [
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "TAUPACK_GENERATOR",
    "TAUPACK_MAGIC",
    "TAUPACK_SCHEMA_VERSION",
    "TauPackError",
    "TauPackManifest",
    "build_deterministic_archive",
    "generate_pack_keys",
    "load_key_bytes",
    "pack_build",
    "pack_build_local",
    "pack_import",
    "pack_verify",
    "pack_verify_local",
    "parse_deterministic_archive",
    "validate_pack_entry_path",
]
