"""Updateable threat definition table with a tamper seal.

The table is the engine's memory of what it already knows to be malicious: exact
artifact digests, multi step behavioural chains, per format entropy profiles, and
package or command indicators pulled from the threat feed.

Three properties matter more than the rule vocabulary:

* **The table survives a failed update.** A new table is validated and sealed
  before it replaces the live one, so a truncated download or a poisoned bundle
  leaves the previous known-good table in force.
* **Tampering is detectable.** The file carries an HMAC seal bound to the project
  root, reusing the existing control plane sealer. An attacker who can write the
  file still cannot make the engine trust invented rules.
* **A new rule takes effect without a restart.** The store exposes `reload()` and
  the engine calls it on the periodic tick, so a definition pack dropped by an
  operator is live on the next sweep.

The default table ships with the behaviours the pillars already detect, expressed
as rules rather than as ad hoc branches, so the confidence engine has a single
place to read from.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Iterable, Mapping

#: Current definition table schema. A file carrying another value is rejected
#: rather than migrated, because silently reinterpreting rules is how a scanner
#: starts producing wrong verdicts after an upgrade.
DEFINITION_SCHEMA: Final[int] = 1

#: Rule families.
FAMILY_HASH: Final[str] = "hash_iocs"
FAMILY_BEHAVIOR: Final[str] = "behavioral_signatures"
FAMILY_ENTROPY: Final[str] = "entropy_profiles"
FAMILY_PACKAGE: Final[str] = "package_and_command_iocs"

FAMILIES: Final[tuple[str, ...]] = (
    FAMILY_HASH,
    FAMILY_BEHAVIOR,
    FAMILY_ENTROPY,
    FAMILY_PACKAGE,
)

#: Relative location of the table inside a project.
DEFAULT_DEFINITION_RELATIVE: Final[str] = ".tauhaulity/definitions/threat_db.json"

#: Seal field name inside the table document.
SEAL_FIELD: Final[str] = "_seal"


class DefinitionError(RuntimeError):
    """Raised when a definition table cannot be read, validated or sealed."""


class DefinitionTampered(DefinitionError):
    """Raised when a table's seal does not match its contents."""


@dataclass(frozen=True, slots=True)
class ThreatRule:
    """One rule in the definition table.

    Attributes:
        rule_id: Stable identifier referenced by every event the rule produces.
        family: One of `FAMILIES`.
        confidence: Contribution to the confidence score when the rule matches.
        severity: Severity reported on a match.
        description: Human readable explanation for the operator.
        match: Family specific matcher payload.
        enabled: Rules are kept but can be disabled without deleting them.
    """

    rule_id: str
    family: str
    confidence: float
    severity: str
    description: str = ""
    match: Mapping[str, Any] = field(default_factory=dict)
    enabled: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not self.rule_id.strip():
            raise DefinitionError("rule_id must be a non-empty string")
        if self.family not in FAMILIES:
            raise DefinitionError(f"unknown rule family: {self.family!r}")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise DefinitionError("confidence must be a number")
        if not math.isfinite(float(self.confidence)) or not 0.0 <= float(self.confidence) <= 1.0:
            raise DefinitionError("confidence must be between 0.0 and 1.0")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON ready mapping."""

        return {
            "rule_id": self.rule_id,
            "family": self.family,
            "confidence": float(self.confidence),
            "severity": self.severity,
            "description": self.description,
            "match": dict(self.match),
            "enabled": bool(self.enabled),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "ThreatRule":
        """Build a rule from its serialised form.

        Raises:
            DefinitionError: When a required field is missing or malformed.
        """

        try:
            return cls(
                rule_id=str(payload["rule_id"]),
                family=str(payload["family"]),
                confidence=float(payload["confidence"]),
                severity=str(payload.get("severity", "medium")),
                description=str(payload.get("description", "")),
                match=dict(payload.get("match", {})),
                enabled=bool(payload.get("enabled", True)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise DefinitionError(f"malformed rule entry: {exc}") from exc


def _default_rules() -> tuple[ThreatRule, ...]:
    """Return the rules the shipped detectors already implement.

    Every entry here corresponds to a check that exists in the pillars, bridges
    or runtime guard. Expressing them as data rather than as branches is what
    makes the table updateable: an operator can add a rule for a payload they
    found this morning without waiting for a release.
    """

    return (
        ThreatRule(
            rule_id="BEHAVIOR_SECRET_READ_THEN_CONNECT",
            family=FAMILY_BEHAVIOR,
            confidence=0.94,
            severity="critical",
            description="A sensitive file is read and an outbound connection follows in the same window",
            match={"steps": ["sensitive_read", "socket_connect"], "window_s": 5.0},
        ),
        ThreatRule(
            rule_id="BEHAVIOR_ENTROPY_WRITE_BURST",
            family=FAMILY_BEHAVIOR,
            confidence=0.92,
            severity="critical",
            description="Three or more high entropy writes inside two seconds",
            match={"steps": ["high_entropy_write"], "count": 3, "window_s": 2.0},
        ),
        ThreatRule(
            rule_id="BEHAVIOR_SITEPACKAGES_SPAWN",
            family=FAMILY_BEHAVIOR,
            confidence=0.93,
            severity="critical",
            description="A third-party package frame spawns a process",
            match={"steps": ["third_party_frame", "subprocess_spawn"], "window_s": 2.0},
        ),
        ThreatRule(
            rule_id="BEHAVIOR_STARTUP_DROP_THEN_IMPORT",
            family=FAMILY_BEHAVIOR,
            confidence=0.95,
            severity="critical",
            description="A .pth or sitecustomize payload appears and an import follows",
            match={"steps": ["startup_payload_write", "import"], "window_s": 10.0},
        ),
        ThreatRule(
            rule_id="HASH_KNOWN_MALICIOUS",
            family=FAMILY_HASH,
            confidence=1.0,
            severity="critical",
            description="The artifact digest is in the known malicious set",
            match={"source": "local_quarantine_index"},
        ),
        ThreatRule(
            rule_id="ENTROPY_PROSE_TO_CIPHERTEXT",
            family=FAMILY_ENTROPY,
            confidence=0.88,
            severity="high",
            description="A text format jumped from prose density to ciphertext density",
            match={"delta": 2.5, "suppress_suffixes": [".png", ".jpg", ".zip", ".gz", ".mp4"]},
        ),
        ThreatRule(
            rule_id="PACKAGE_TYPOSQUAT",
            family=FAMILY_PACKAGE,
            confidence=0.85,
            severity="high",
            description="A declared dependency is a known typosquat of a popular package",
            match={"source": "threat_feed"},
        ),
        ThreatRule(
            rule_id="COMMAND_REVERSE_SHELL",
            family=FAMILY_PACKAGE,
            confidence=0.96,
            severity="critical",
            description="A command line matches a reverse shell shape",
            match={"patterns": ["/dev/tcp/", "nc -e", "bash -i >&", "powershell -enc"]},
        ),
    )


@dataclass(slots=True)
class ThreatDefinitionStore:
    """Load, seal, update and query the threat definition table.

    The store owns the in-memory rule index and the on-disk document. Reading is
    lock free from the engine's perspective because `reload()` swaps the index
    atomically; a scan already in flight keeps the tuple it started with.
    """

    path: Path
    root: Path
    rules: tuple[ThreatRule, ...] = ()
    version: str = "0"
    loaded_at: float = 0.0
    tampered: bool = False
    _hash_index: dict[str, ThreatRule] = field(default_factory=dict, repr=False)

    @classmethod
    def default_for(cls, root: Path) -> "ThreatDefinitionStore":
        """Return a store pointed at the conventional location under `root`."""

        return cls(path=Path(root) / DEFAULT_DEFINITION_RELATIVE, root=Path(root))

    def load(self, *, create: bool = True) -> None:
        """Read the table from disk, verifying its seal.

        Parameters:
            create: Write the shipped default table when the file is absent.

        Raises:
            DefinitionTampered: When the seal does not match the contents. The
                previous in-memory rules are kept so protection does not drop.
        """

        try:
            payload = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            if not create:
                if self.rules:
                    raise DefinitionError(
                        f"{self.path} disappeared during reload; retaining active rules"
                    )
                self._install(_default_rules(), version="0.7.0-default")
                return
            self._install(_default_rules(), version="0.7.0-default")
            self.persist()
            return
        except (OSError, UnicodeDecodeError) as exc:
            raise DefinitionError(f"cannot read {self.path}: {exc}") from exc

        try:
            document = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise DefinitionError(f"{self.path} is not valid JSON: {exc}") from exc

        if not isinstance(document, dict):
            raise DefinitionError(f"{self.path} must contain a JSON object")
        schema = document.get("schema")
        if schema != DEFINITION_SCHEMA:
            raise DefinitionError(
                f"{self.path} uses schema {schema!r}; this build understands {DEFINITION_SCHEMA}"
            )

        stored_seal = document.get(SEAL_FIELD)
        body = {key: value for key, value in document.items() if key != SEAL_FIELD}
        try:
            expected = self._seal_for(body)
        except DefinitionError:
            raise
        if not isinstance(stored_seal, Mapping) or dict(stored_seal) != dict(expected):
            self.tampered = True
            raise DefinitionTampered(
                f"{self.path} seal does not match its contents; the last known-good table stays active"
            )

        raw_rules = body.get("rules", [])
        if not isinstance(raw_rules, list):
            raise DefinitionError("rules must be a list")
        rules = tuple(ThreatRule.from_dict(entry) for entry in raw_rules)
        version = str(body.get("version", "0"))
        self._install(rules, version=version)
        self.tampered = False

    def persist(self) -> None:
        """Write the table with a fresh seal using an atomic replace.

        The write goes to an exclusively created temporary file in the same
        directory and is moved into place with `os.replace`, so a crash mid-write
        or a planted symlink cannot leave a partial table or clobber an external
        file.
        """

        self._persist_snapshot(self.rules, version=self.version)

    def _persist_snapshot(self, rules: tuple[ThreatRule, ...], *, version: str) -> None:
        """Serialize, seal, and atomically write a candidate rule snapshot."""

        body = {
            "schema": DEFINITION_SCHEMA,
            "version": version,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "rules": [rule.to_dict() for rule in rules],
        }
        document = dict(body)
        document[SEAL_FIELD] = self._seal_for(body)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp_path: Path | None = None
        try:
            fd, raw_name = tempfile.mkstemp(
                prefix=".threat_db.", suffix=".tmp", dir=str(self.path.parent)
            )
            temp_path = Path(raw_name)
            encoded = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
            with os.fdopen(fd, "wb") as handle:
                handle.write(encoded)
                handle.flush()
            os.replace(temp_path, self.path)
            temp_path = None
        except OSError as exc:
            raise DefinitionError(f"cannot write {self.path}: {exc}") from exc
        finally:
            if temp_path is not None and temp_path.exists():
                with contextlib.suppress(OSError):
                    temp_path.unlink()

    def reload(self) -> bool:
        """Re-read the table, keeping the current rules on any failure.

        Returns:
            True when the table was replaced, False when the existing rules are
            still in force.
        """

        previous = (self.rules, self.version, self.loaded_at, dict(self._hash_index))
        try:
            self.load(create=False)
        except (DefinitionError, OSError):
            self.rules, self.version, self.loaded_at, self._hash_index = previous
            return False
        return True

    def update(self, rules: Iterable[ThreatRule], *, version: str) -> None:
        """Replace the rule set and persist it.

        Parameters:
            rules: The complete new rule set. Partial merges are deliberately not
                offered: an update that cannot express removal accumulates stale
                rules that nobody can retract.
            version: New table version string.
        """

        collected = tuple(rules)
        self._persist_snapshot(collected, version=version)
        self._install(collected, version=version)

    def add(self, rule: ThreatRule) -> None:
        """Add one rule and persist the table."""

        existing = [item for item in self.rules if item.rule_id != rule.rule_id]
        candidate = tuple(existing) + (rule,)
        self._persist_snapshot(candidate, version=self.version)
        self._install(candidate, version=self.version)

    def index_hash(self, digest: str, rule_id: str = "HASH_KNOWN_MALICIOUS") -> None:
        """Index one artifact digest into the local known-malicious set.

        Used after a quarantine, so re-dropping the same payload anywhere under a
        watched root is refused on first touch instead of after a full scan.
        """

        cleaned = digest.strip().lower()
        if len(cleaned) != 64 or any(char not in "0123456789abcdef" for char in cleaned):
            raise DefinitionError("digest must be a 64 character lowercase SHA-256 hex string")
        base = next((item for item in self.rules if item.rule_id == rule_id), None)
        if base is None:
            base = ThreatRule(
                rule_id=rule_id,
                family=FAMILY_HASH,
                confidence=1.0,
                severity="critical",
                description="The artifact digest is in the known malicious set",
                match={"digests": []},
            )
        digests = set(base.match.get("digests", []))
        digests.add(cleaned)
        updated = ThreatRule(
            rule_id=base.rule_id,
            family=base.family,
            confidence=base.confidence,
            severity=base.severity,
            description=base.description,
            match={**dict(base.match), "digests": sorted(digests)},
            enabled=base.enabled,
        )
        self.add(updated)

    def match_hash(self, digest: str) -> ThreatRule | None:
        """Return the rule that indexes `digest`, or None."""

        return self._hash_index.get(digest.strip().lower())

    def rules_for(self, family: str) -> tuple[ThreatRule, ...]:
        """Return every enabled rule in one family."""

        return tuple(rule for rule in self.rules if rule.family == family and rule.enabled)

    def age_s(self) -> float:
        """Return the age of the table in seconds, zero when never loaded."""

        if self.loaded_at <= 0.0:
            return 0.0
        return max(0.0, time.time() - self.loaded_at)

    def _install(self, rules: tuple[ThreatRule, ...], *, version: str) -> None:
        """Swap the rule tuple and rebuild the digest index."""

        index: dict[str, ThreatRule] = {}
        for rule in rules:
            if rule.family != FAMILY_HASH or not rule.enabled:
                continue
            for digest in rule.match.get("digests", []):
                if isinstance(digest, str):
                    index[digest.strip().lower()] = rule
        self.rules = rules
        self.version = version
        self.loaded_at = time.time()
        self._hash_index = index

    def _seal_for(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Return the seal block for a document body.

        The seal reuses the control plane sealer: an HMAC-SHA512 over the
        canonical serialisation, keyed by a value derived from the store name and
        the host. It is not a substitute for file permissions, but it does mean a
        poisoned table has to be produced by something that can also derive the
        key, which is a much smaller set than "anything that can write a file".

        The sealer returns a structured block (version, store, algorithm, key id,
        MAC) rather than a bare string, so the returned value is embedded whole.
        Verification re-seals the body and compares the blocks, which is exactly
        what `verify_state_dict` does for every other sealed store.
        """

        from tauhaulity.core.state_seal import STATE_SEAL_FIELD, seal_state_dict

        sealed = seal_state_dict("definitions", dict(body))
        value = sealed.get(STATE_SEAL_FIELD)
        if not isinstance(value, Mapping):
            raise DefinitionError("state sealer returned no seal block")
        return value


def build_default_store(root: Path) -> ThreatDefinitionStore:
    """Return a store with the shipped rules installed but nothing written.

    Used by tests and by the engine's dry-run path, where writing a definition
    file into a user's project would be an unwanted side effect.
    """

    store = ThreatDefinitionStore.default_for(Path(root))
    store._install(_default_rules(), version="0.7.0-default")
    return store


def digest_of_bytes(payload: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of a payload."""

    return hashlib.sha256(payload).hexdigest()
