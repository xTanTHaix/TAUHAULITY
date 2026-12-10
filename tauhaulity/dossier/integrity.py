"""Format independent INTEGRITY trailer for human-readable dossiers (v0.5 + v0.6 dual-stamp).

A Markdown or plain text dossier is evidence a reviewer reads and forwards, so it
carries a trailer independent of the format and canonical report payload. The
trailer is the final line of the file:

    INTEGRITY: sha256=<64-hex> hmac=<64-hex> sha512=<128-hex> hmac512=<128-hex> [pqc_sig=<hex>]

The v0.6 dual-stamp format is strictly additive over the v0.5 trailer:
- Legacy v0.5 files carrying ``sha256`` + ``hmac`` remain parseable and verifiable.
- New v0.6 files always emit ``sha256``, ``hmac``, ``sha512``, and ``hmac512``
  (CNSA 2.0 256-bit post-quantum hash floor).
- When a FIPS 205 ``SLH-DSA-SHA2-128s`` secret key is supplied, ``pqc_sig``
  (7,856 bytes / 15,712 lowercase hex chars) is appended and verified fail-closed.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Final

from tauhaulity.dossier.redactor import resolve_signing_key

# Scheme token reported by the verifier for a file carrying this trailer.
FILE_STAMP_SCHEME: Final[str] = "file-stamp"

# The trailer starts with this label so a reader can locate it by prefix alone.
INTEGRITY_LABEL: Final[str] = "INTEGRITY:"

_SLH_DSA_SIG_HEX_LEN: Final[int] = 7856 * 2  # 15,712 lowercase hex chars

_STAMP_LINE: Final[re.Pattern[str]] = re.compile(
    r"^INTEGRITY: sha256=(?P<sha256>[0-9a-f]{64}) hmac=(?P<hmac>[0-9a-f]{64})"
    r"(?: sha512=(?P<sha512>[0-9a-f]{128}) hmac512=(?P<hmac512>[0-9a-f]{128})"
    r"(?: pqc_sig=(?P<pqc_sig>[0-9a-f]{15712}))?)?$"
)


class StampError(ValueError):
    """Raised when a dossier file has no usable INTEGRITY trailer.

    Attributes:
        reason: One line English explanation suitable for a verification report.
    """

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class FileStamp:
    """Parsed contents of one dossier file.

    Attributes:
        payload: Every byte preceding the trailer line.
        sha256_hex: Recorded SHA-256 digest of payload (64 hex chars).
        hmac_hex: Recorded HMAC-SHA256 digest of payload (64 hex chars).
        sha512_hex: Recorded SHA-512 digest of payload (128 hex chars, empty for v0.5).
        hmac512_hex: Recorded HMAC-SHA512 digest of payload (128 hex chars, empty for v0.5).
        pqc_sig_hex: Optional FIPS 205 SLH-DSA-SHA2-128s signature hex (15,712 chars).
    """

    payload: bytes
    sha256_hex: str
    hmac_hex: str
    sha512_hex: str = ""
    hmac512_hex: str = ""
    pqc_sig_hex: str = ""


def normalise_body(text: str) -> str:
    """Return dossier text without a BOM and with exactly one trailing newline.

    Parameters:
        text: Rendered dossier body, with or without a trailing newline.

    Raises:
        TypeError: When text is not a string.
    """

    if not isinstance(text, str):
        raise TypeError("dossier text must be a string")
    return text.lstrip("\ufeff").rstrip("\r\n") + "\n"


def build_file_stamp(
    text: str,
    key: bytes,
    *,
    slh_dsa_sk: bytes | None = None,
) -> str:
    """Append the v0.6 dual-stamp INTEGRITY trailer to a rendered dossier body.

    Parameters:
        text: Complete dossier body without a trailer.
        key: Signing key resolved by ``redactor.resolve_signing_key``.
        slh_dsa_sk: Optional 64-byte FIPS 205 ``SLH-DSA-SHA2-128s`` secret key.
            When provided, appends ``pqc_sig=<15712-hex>`` over the payload bytes.

    Returns:
        The body with exactly one trailing newline followed by the final trailer
        line and one newline.

    Raises:
        ValueError: When the key is empty or ``slh_dsa_sk`` has invalid length.
        TypeError: When ``text`` is not a string or keys are not bytes-like.
    """

    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("integrity stamp key must be bytes")
    if not key:
        raise ValueError("integrity stamp key must not be empty")
    key_bytes = bytes(key)
    body = normalise_body(text)
    payload = body.encode("utf-8")
    sha256_hex = hashlib.sha256(payload).hexdigest()
    mac256 = hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()
    sha512_hex = hashlib.sha512(payload).hexdigest()
    mac512 = hmac.new(key_bytes, payload, hashlib.sha512).hexdigest()
    trailer = (
        f"INTEGRITY: sha256={sha256_hex} hmac={mac256} "
        f"sha512={sha512_hex} hmac512={mac512}"
    )
    if slh_dsa_sk is not None:
        if not isinstance(slh_dsa_sk, (bytes, bytearray)):
            raise TypeError("slh_dsa_sk must be bytes")
        from tauhaulity.circuit._native_abi import slhdsa_sha2_128s_sign

        pqc_sig_hex = slhdsa_sha2_128s_sign(bytes(slh_dsa_sk), payload).hex()
        trailer = f"{trailer} pqc_sig={pqc_sig_hex}"
    return body + trailer + "\n"


def signing_key_for(report: object, explicit: bytes | None = None) -> bytes:
    """Return the key a report file stamp must use.

    The key stored on the report is preferred so a dossier signed with an
    explicit or environment key is stamped with that same key when it is later
    rendered. Hosts that pass a detached report fall back to normal resolution.

    Parameters:
        report: Report snapshot, possibly carrying a signing_key attribute.
        explicit: Optional key overriding both the report and the environment.

    Raises:
        ValueError: When an explicitly supplied key is empty.
        TypeError: When an explicitly supplied key is not bytes-like.
    """

    if explicit is not None:
        if not isinstance(explicit, (bytes, bytearray)):
            raise TypeError("signing key must be bytes")
        if not explicit:
            raise ValueError("signing key must not be empty")
        return bytes(explicit)
    stored = getattr(report, "signing_key", None)
    if isinstance(stored, (bytes, bytearray)) and stored:
        return bytes(stored)
    return resolve_signing_key()[0]


def stamp_report_text(
    text: str,
    report: object,
    explicit: bytes | None = None,
    *,
    slh_dsa_sk: bytes | None = None,
) -> str:
    """Stamp a rendered report body with the key that report was signed with."""

    return build_file_stamp(
        text,
        signing_key_for(report, explicit),
        slh_dsa_sk=slh_dsa_sk,
    )


def split_file_stamp(raw: bytes) -> FileStamp:
    """Parse the INTEGRITY trailer of an already read dossier file.

    Accepts both legacy v0.5 (``sha256`` + ``hmac``) and v0.6 dual-stamp
    (``sha256`` + ``hmac`` + ``sha512`` + ``hmac512`` [+ optional ``pqc_sig``]).

    Parameters:
        raw: Complete file bytes.

    Returns:
        The parsed ``FileStamp``, with payload holding every preceding byte.

    Raises:
        StampError: When the file is empty, binary, uses CRLF line endings, does
            not end with a newline, or its final line is not a valid trailer.
        TypeError: When raw is not bytes-like.
    """

    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("dossier bytes are required")
    material = bytes(raw)
    if not material:
        raise StampError("dossier file is empty")
    if b"\x00" in material:
        raise StampError("dossier file contains NUL bytes and is not a text dossier")
    if not material.endswith(b"\n"):
        raise StampError(
            "file does not end with a newline; the INTEGRITY trailer must be the final line"
        )
    trimmed = material[:-1]
    if b"\r" in trimmed:
        raise StampError(
            "file uses CRLF or stray carriage returns; "
            "the INTEGRITY stamp is computed over LF bytes"
        )
    boundary = trimmed.rfind(b"\n")
    line_bytes = trimmed[boundary + 1 :]
    payload = trimmed[: boundary + 1]
    try:
        line = line_bytes.decode("ascii")
    except UnicodeDecodeError:
        raise StampError(
            "missing INTEGRITY trailer (the final line is not ASCII)"
        ) from None
    if not line.startswith(INTEGRITY_LABEL):
        raise StampError("missing INTEGRITY trailer (the final line is not a file stamp)")
    match = _STAMP_LINE.match(line)
    if match is None:
        raise StampError(
            "malformed INTEGRITY trailer: expected "
            "'INTEGRITY: sha256=<64 hex> hmac=<64 hex>"
            " [sha512=<128 hex> hmac512=<128 hex> [pqc_sig=<hex>]]'"
        )
    if not payload:
        raise StampError("file contains no dossier body before the INTEGRITY trailer")
    return FileStamp(
        payload=payload,
        sha256_hex=match.group("sha256"),
        hmac_hex=match.group("hmac"),
        sha512_hex=match.group("sha512") or "",
        hmac512_hex=match.group("hmac512") or "",
        pqc_sig_hex=match.group("pqc_sig") or "",
    )


def parse_file_stamp(raw: bytes) -> FileStamp:
    """Alias for ``split_file_stamp(raw)`` parsing legacy and v0.6 dual-stamp trailers."""

    return split_file_stamp(raw)


def verify_file_stamp(
    raw: bytes,
    key: bytes | None = None,
    *,
    slh_dsa_pk: bytes | None = None,
) -> tuple[bool, str, FileStamp | None]:
    """Verify a raw dossier file stamp fail-closed across all present digests and PQC sig.

    When ``sha512`` / ``hmac512`` are present, ALL FOUR digests are verified via
    ``hmac.compare_digest``. When ``slh_dsa_pk`` is supplied, the trailer MUST
    contain a valid FIPS 205 ``SLH-DSA-SHA2-128s`` ``pqc_sig`` over ``stamp.payload``.

    Returns:
        Tuple of ``(valid, reason, parsed_stamp_or_none)``.
    """

    if key is not None:
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("verification key must be bytes")
        if not key:
            raise ValueError("verification key must not be empty")
    if slh_dsa_pk is not None:
        if not isinstance(slh_dsa_pk, (bytes, bytearray)):
            raise TypeError("slh_dsa_pk must be bytes")
        if len(slh_dsa_pk) != 32:
            raise ValueError(f"slh_dsa_pk must be 32 bytes, got {len(slh_dsa_pk)}")

    try:
        stamp = split_file_stamp(raw)
    except StampError as exc:
        return False, exc.reason, None

    expected_sha256 = hashlib.sha256(stamp.payload).hexdigest()
    if not hmac.compare_digest(expected_sha256, stamp.sha256_hex):
        return (
            False,
            "sha256 mismatch: file bytes changed after the INTEGRITY trailer was written",
            stamp,
        )

    if stamp.sha512_hex:
        expected_sha512 = hashlib.sha512(stamp.payload).hexdigest()
        if not hmac.compare_digest(expected_sha512, stamp.sha512_hex):
            return (
                False,
                "sha512 mismatch: file bytes changed after the INTEGRITY trailer was written",
                stamp,
            )

    if key is not None:
        key_bytes = bytes(key)
        expected_hmac = hmac.new(key_bytes, stamp.payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_hmac, stamp.hmac_hex):
            return False, "hmac mismatch: the file was signed with a different key", stamp
        if stamp.hmac512_hex:
            expected_hmac512 = hmac.new(key_bytes, stamp.payload, hashlib.sha512).hexdigest()
            if not hmac.compare_digest(expected_hmac512, stamp.hmac512_hex):
                return (
                    False,
                    "hmac512 mismatch: the file was signed with a different key",
                    stamp,
                )

    if slh_dsa_pk is not None:
        if not stamp.pqc_sig_hex:
            return False, "pqc_sig missing: dossier trailer has no SLH-DSA signature", stamp
        from tauhaulity.circuit._native_abi import slhdsa_sha2_128s_verify

        try:
            sig_bytes = bytes.fromhex(stamp.pqc_sig_hex)
        except ValueError:
            return False, "pqc_sig malformed: invalid hexadecimal encoding", stamp
        if not slhdsa_sha2_128s_verify(bytes(slh_dsa_pk), stamp.payload, sig_bytes):
            return (
                False,
                "pqc_sig mismatch: SLH-DSA-SHA2-128s signature verification failed",
                stamp,
            )

    return True, "INTEGRITY trailer matches the file bytes", stamp


__all__ = [
    "FILE_STAMP_SCHEME",
    "INTEGRITY_LABEL",
    "FileStamp",
    "StampError",
    "build_file_stamp",
    "normalise_body",
    "parse_file_stamp",
    "signing_key_for",
    "split_file_stamp",
    "stamp_report_text",
    "verify_file_stamp",
]
