#!/usr/bin/env python3
"""LETHE v2 signed revocation lists and issuer-mediated ring recovery.

This module is the cross-language reference specification for D-REVOKE and
D-RECOVERY (see docs/AUDIT_SRS_SDD_REPORT_GAPS.md).  It is intentionally
self-contained: Python standard library plus ``cryptography`` (Ed25519) only.

Signed revocation list format (transport JSON)
----------------------------------------------
Canonical JSON (CPython ``json.dumps(obj, sort_keys=True,
separators=(",", ":"), ensure_ascii=True)``, identical to Android
``CanonicalJsonV2`` for this schema) of the unsigned map::

    {
      "version": 1,
      "type": "LETHE_REVOCATION_LIST_V1",
      "issuer_pub": "<64 lowercase hex>",
      "epoch": <int >= 1>,
      "issued_at": <int >= 0>,
      "entries": [
        {
          "owner_id": "<32 lowercase hex>",
          "device_pub": "<64 lowercase hex>",
          "revoked_at": <int >= 0>,
          "reason": "lost" | "compromised" | "recovered"
        }
      ]
    }

Entries are strictly ordered by ``(device_pub, owner_id)`` ascending (hex /
byte order are identical for lowercase hex) and ``device_pub`` values are
unique.  The signed preimage is::

    ASCII("LETHE:REVOKE:v1") || 0x00 || UTF8(canonical unsigned JSON)

``signature`` is Ed25519 over that preimage, encoded in transport JSON as
``"ed25519:<128 lowercase hex>"``.  Verification canonicalises the parsed
unsigned fields again, so file whitespace / indentation is irrelevant, but
the semantic content (including entry order) is covered by the signature.

Recovery (D-RECOVERY)
---------------------
A ring is the 128-byte image::

    owner_id(16) || device_pub(32) || recovery_hash(16) || issuer_sig(64)

with ``recovery_hash = SHA256(UTF8(recovery_code))[:16]`` and
``issuer_sig = Ed25519(issuer_sk, owner_id || device_pub || recovery_hash)``.
``recover_ring`` verifies the old ring under the issuer key derived from the
offline seed, compares the recovery hash in constant time, and mints a new
ring that keeps the old ``owner_id`` and ``recovery_hash`` but binds a new
``device_pub``.  Optionally it appends a ``reason="recovered"`` revocation
entry for the old ``device_pub`` at the next monotonic epoch.

Revocation matching rule (important for recovery)
-------------------------------------------------
A ring is revoked iff an entry has the same ``device_pub``.  ``owner_id`` is
NOT sufficient to reject a ring, because a recovered replacement ring keeps
the same ``owner_id`` with a fresh ``device_pub``.  ``is_revoked`` therefore
matches by device key whenever a ring / device key is supplied; the explicit
owner-only query is ``is_owner_revoked`` (useful for operator/audit views).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
REVOCATION_VERSION = 1
REVOCATION_TYPE = "LETHE_REVOCATION_LIST_V1"
REVOKE_DOMAIN = b"LETHE:REVOKE:v1"
SIGNATURE_PREFIX = "ed25519:"
REVOCATION_REASONS = ("lost", "compromised", "recovered")

OWNER_BYTES = 16
PUB_BYTES = 32
RECOVERY_BYTES = 16
SIG_BYTES = 64
RING_BYTES = 128
RING_MAX_BYTES = 504

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")
_SIGNATURE_RE = re.compile(r"^ed25519:([0-9a-f]{128})$")
_HEX_ANY = re.compile(r"^[0-9a-f]+$")

_TOP_LEVEL_KEYS = frozenset(
    {"version", "type", "issuer_pub", "epoch", "issued_at", "entries", "signature"}
)
_ENTRY_KEYS = frozenset({"owner_id", "device_pub", "revoked_at", "reason"})


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class RevocationError(ValueError):
    """Base class for revocation / recovery failures."""


class RevocationFormatError(RevocationError):
    """Malformed JSON, schema, hex, reason, ordering or duplicate entry."""


class RevocationSignatureError(RevocationError):
    """Ed25519 signature verification failed or signature field malformed."""


class RevocationIssuerError(RevocationError):
    """Embedded issuer_pub does not match the pinned / signing issuer key."""


class RevocationEpochError(RevocationError):
    """Epoch rollback or non-monotonic epoch."""


class RevocationForkError(RevocationEpochError):
    """Same epoch but a different signed list (equivocation / fork)."""


class RecoveryError(RevocationError):
    """Recovery flow failed (invalid old ring, owner mismatch, etc.)."""


class RecoveryCodeError(RecoveryError):
    """Recovery code does not match the old ring recovery_hash."""


class RingFormatError(RecoveryError):
    """Ring image is truncated, oversized or otherwise malformed."""


# ---------------------------------------------------------------------------
# Canonical JSON / strict parsing helpers
# ---------------------------------------------------------------------------
def canonical_json(obj: Any) -> str:
    """CPython canonical JSON used for all signed preimages."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _reject_constant(token: str) -> Any:
    raise RevocationFormatError(f"invalid JSON constant: {token}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise RevocationFormatError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def strict_json_loads(text: str) -> Any:
    """Parse JSON rejecting duplicate keys and NaN/Infinity constants."""
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except RevocationError:
        raise
    except Exception as exc:
        raise RevocationFormatError(f"invalid JSON: {exc}") from exc


def _require_int(value: Any, name: str, minimum: int = 0) -> int:
    # bool is a subclass of int in Python: reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, int):
        raise RevocationFormatError(f"{name} must be an integer")
    if value < minimum:
        raise RevocationFormatError(f"{name} must be >= {minimum}")
    return value


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise RevocationFormatError(f"{name} must be a string")
    return value


def _parse_hex_field(value: Any, name: str, pattern: re.Pattern[str], nbytes: int) -> bytes:
    text = _require_str(value, name)
    if not pattern.fullmatch(text):
        raise RevocationFormatError(
            f"{name} must be {nbytes} bytes of lowercase hex ({nbytes * 2} chars)"
        )
    return bytes.fromhex(text)


def _require_hex_bytes(value: bytes, name: str, nbytes: int) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise RevocationFormatError(f"{name} must be bytes")
    raw = bytes(value)
    if len(raw) != nbytes:
        raise RevocationFormatError(f"{name} must be {nbytes} bytes")
    return raw


def _require_seed(seed: bytes) -> bytes:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise RevocationError("issuer Ed25519 seed must be 32 bytes")
    return bytes(seed)


def issuer_pub_from_seed(seed: bytes) -> bytes:
    seed = _require_seed(seed)
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _sign(seed: bytes, message: bytes) -> bytes:
    priv = Ed25519PrivateKey.from_private_bytes(_require_seed(seed))
    return priv.sign(message)


def _verify_sig(pub: bytes, sig: bytes, message: bytes) -> bool:
    if len(pub) != PUB_BYTES or len(sig) != SIG_BYTES:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------------------
# Revocation entry / list
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RevocationEntry:
    owner_id: bytes
    device_pub: bytes
    revoked_at: int
    reason: str

    def __post_init__(self) -> None:
        _require_hex_bytes(self.owner_id, "owner_id", OWNER_BYTES)
        _require_hex_bytes(self.device_pub, "device_pub", PUB_BYTES)
        _require_int(self.revoked_at, "revoked_at", 0)
        if self.reason not in REVOCATION_REASONS:
            raise RevocationFormatError(
                f"reason must be one of {', '.join(REVOCATION_REASONS)}"
            )

    @property
    def sort_key(self) -> tuple[str, str]:
        return (self.device_pub.hex(), self.owner_id.hex())

    def to_map(self) -> dict[str, Any]:
        return {
            "owner_id": self.owner_id.hex(),
            "device_pub": self.device_pub.hex(),
            "revoked_at": self.revoked_at,
            "reason": self.reason,
        }

    @classmethod
    def from_map(cls, obj: Any) -> "RevocationEntry":
        if not isinstance(obj, dict):
            raise RevocationFormatError("revocation entry must be an object")
        if set(obj.keys()) != _ENTRY_KEYS:
            raise RevocationFormatError(
                "revocation entry must have exactly keys "
                + ", ".join(sorted(_ENTRY_KEYS))
            )
        owner = _parse_hex_field(obj["owner_id"], "owner_id", _HEX32, OWNER_BYTES)
        device = _parse_hex_field(obj["device_pub"], "device_pub", _HEX64, PUB_BYTES)
        revoked_at = _require_int(obj["revoked_at"], "revoked_at", 0)
        reason = _require_str(obj["reason"], "reason")
        if reason not in REVOCATION_REASONS:
            raise RevocationFormatError(
                f"reason must be one of {', '.join(REVOCATION_REASONS)}"
            )
        return cls(owner, device, revoked_at, reason)


@dataclass(frozen=True)
class RevocationList:
    issuer_pub: bytes
    epoch: int
    issued_at: int
    entries: tuple[RevocationEntry, ...]
    signature: bytes
    version: int = REVOCATION_VERSION
    list_type: str = REVOCATION_TYPE

    def __post_init__(self) -> None:
        _require_hex_bytes(self.issuer_pub, "issuer_pub", PUB_BYTES)
        _require_int(self.version, "version", 1)
        if self.version != REVOCATION_VERSION:
            raise RevocationFormatError(f"unsupported revocation version: {self.version}")
        if self.list_type != REVOCATION_TYPE:
            raise RevocationFormatError(f"unsupported revocation type: {self.list_type!r}")
        _require_int(self.epoch, "epoch", 1)
        _require_int(self.issued_at, "issued_at", 0)
        _require_hex_bytes(self.signature, "signature", SIG_BYTES)
        ordered = tuple(self.entries)
        for entry in ordered:
            if not isinstance(entry, RevocationEntry):
                raise RevocationFormatError("entries must be RevocationEntry values")
        keys = [entry.sort_key for entry in ordered]
        if keys != sorted(keys):
            raise RevocationFormatError(
                "revocation entries must be sorted by (device_pub, owner_id)"
            )
        seen_devices: set[bytes] = set()
        seen_pairs: set[tuple[bytes, bytes]] = set()
        for entry in ordered:
            pair = (entry.device_pub, entry.owner_id)
            if pair in seen_pairs or entry.device_pub in seen_devices:
                raise RevocationFormatError(
                    f"duplicate revocation entry for device_pub {entry.device_pub.hex()}"
                )
            seen_pairs.add(pair)
            seen_devices.add(entry.device_pub)
        object.__setattr__(self, "entries", ordered)

    # -- serialization ---------------------------------------------------
    def unsigned_map(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "type": self.list_type,
            "issuer_pub": self.issuer_pub.hex(),
            "epoch": self.epoch,
            "issued_at": self.issued_at,
            "entries": [entry.to_map() for entry in self.entries],
        }

    def canonical_unsigned_json(self) -> str:
        return canonical_json(self.unsigned_map())

    def signing_preimage(self) -> bytes:
        return REVOKE_DOMAIN + b"\x00" + self.canonical_unsigned_json().encode("utf-8")

    def to_transport_map(self) -> dict[str, Any]:
        out = self.unsigned_map()
        out["signature"] = SIGNATURE_PREFIX + self.signature.hex()
        return out

    def canonical_transport_json(self) -> str:
        return canonical_json(self.to_transport_map())

    def to_pretty_json(self) -> str:
        """Readable transport JSON; verification re-canonicalises, so layout is free."""
        return json.dumps(self.to_transport_map(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"

    def list_hash(self) -> str:
        """SHA-256 (hex) of the canonical transport JSON (signature included)."""
        return hashlib.sha256(self.canonical_transport_json().encode("utf-8")).hexdigest()

    # -- verification ----------------------------------------------------
    def verify(self, expected_issuer_pub: bytes | None = None) -> None:
        """Verify the Ed25519 signature and optional pinned issuer public key.

        Raises RevocationIssuerError or RevocationSignatureError.  Ed25519
        verification in ``cryptography`` is constant time; the pinned public
        key comparison uses ``hmac.compare_digest``.
        """
        if expected_issuer_pub is not None:
            expected = _require_hex_bytes(expected_issuer_pub, "issuer_pub", PUB_BYTES)
            if not hmac.compare_digest(self.issuer_pub, expected):
                raise RevocationIssuerError(
                    "revocation list issuer_pub does not match expected issuer"
                )
        if not _verify_sig(self.issuer_pub, self.signature, self.signing_preimage()):
            raise RevocationSignatureError("revocation list signature is invalid")

    def is_valid(self, expected_issuer_pub: bytes | None = None) -> bool:
        try:
            self.verify(expected_issuer_pub)
            return True
        except RevocationError:
            return False

    # -- revocation queries ---------------------------------------------
    def is_revoked(
        self,
        ring: "RingRecord | None" = None,
        *,
        device_pub: bytes | None = None,
        owner_id: bytes | None = None,
    ) -> bool:
        """True if the device key (or ring's device key) is revoked.

        Device key match is authoritative.  ``owner_id`` is only consulted
        when no device key / ring is supplied (owner-only audit query);
        otherwise a recovered replacement ring sharing the same owner_id
        would be wrongly rejected.
        """
        if ring is not None:
            if device_pub is not None and device_pub != ring.device_pub:
                raise RevocationFormatError("conflicting ring and device_pub")
            device_pub = ring.device_pub
        if device_pub is not None:
            device = _require_hex_bytes(device_pub, "device_pub", PUB_BYTES)
            return any(entry.device_pub == device for entry in self.entries)
        if owner_id is not None:
            owner = _require_hex_bytes(owner_id, "owner_id", OWNER_BYTES)
            return any(entry.owner_id == owner for entry in self.entries)
        raise RevocationFormatError("provide ring, device_pub or owner_id")

    def is_owner_revoked(self, owner_id: bytes) -> bool:
        owner = _require_hex_bytes(owner_id, "owner_id", OWNER_BYTES)
        return any(entry.owner_id == owner for entry in self.entries)

    def entry_for_device(self, device_pub: bytes) -> RevocationEntry | None:
        device = _require_hex_bytes(device_pub, "device_pub", PUB_BYTES)
        for entry in self.entries:
            if entry.device_pub == device:
                return entry
        return None


def _parse_entries(raw: Any) -> tuple[RevocationEntry, ...]:
    if not isinstance(raw, list):
        raise RevocationFormatError("entries must be an array")
    entries = [RevocationEntry.from_map(item) for item in raw]
    keys = [entry.sort_key for entry in entries]
    if keys != sorted(keys):
        raise RevocationFormatError(
            "revocation entries must be sorted by (device_pub, owner_id)"
        )
    seen: set[bytes] = set()
    for entry in entries:
        if entry.device_pub in seen:
            raise RevocationFormatError(
                f"duplicate revocation entry for device_pub {entry.device_pub.hex()}"
            )
        seen.add(entry.device_pub)
    return tuple(entries)


def parse_revocation_list(
    data: str | bytes | Mapping[str, Any],
    *,
    expected_issuer_pub: bytes | None = None,
    previous: "RevocationList | None" = None,
    verify: bool = True,
) -> RevocationList:
    """Strictly parse and (by default) verify a revocation list.

    * ``data``: transport JSON text (str/bytes) or already-decoded map.
    * ``expected_issuer_pub``: pinned issuer key; embedded issuer_pub must match.
    * ``previous``: if supplied, the new epoch must be strictly greater than
      ``previous.epoch`` and the issuer must be identical (rollback rejected).
    * ``verify``: verify the Ed25519 signature (default True).
    """
    if isinstance(data, (str, bytes, bytearray)):
        text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
        obj = strict_json_loads(text)
    else:
        obj = data
    if not isinstance(obj, dict):
        raise RevocationFormatError("revocation list must be a JSON object")
    if set(obj.keys()) != _TOP_LEVEL_KEYS:
        raise RevocationFormatError(
            "revocation list must have exactly keys "
            + ", ".join(sorted(_TOP_LEVEL_KEYS))
        )
    version = _require_int(obj["version"], "version", 1)
    if version != REVOCATION_VERSION:
        raise RevocationFormatError(f"unsupported revocation version: {version}")
    list_type = _require_str(obj["type"], "type")
    if list_type != REVOCATION_TYPE:
        raise RevocationFormatError(f"unsupported revocation type: {list_type!r}")
    issuer_pub = _parse_hex_field(obj["issuer_pub"], "issuer_pub", _HEX64, PUB_BYTES)
    epoch = _require_int(obj["epoch"], "epoch", 1)
    issued_at = _require_int(obj["issued_at"], "issued_at", 0)
    entries = _parse_entries(obj["entries"])
    sig_text = _require_str(obj["signature"], "signature")
    match = _SIGNATURE_RE.fullmatch(sig_text)
    if not match:
        raise RevocationSignatureError(
            "signature must be 'ed25519:' followed by 128 lowercase hex chars"
        )
    signature = bytes.fromhex(match.group(1))
    result = RevocationList(
        issuer_pub=issuer_pub,
        epoch=epoch,
        issued_at=issued_at,
        entries=entries,
        signature=signature,
        version=version,
        list_type=list_type,
    )
    if expected_issuer_pub is not None:
        expected = _require_hex_bytes(expected_issuer_pub, "issuer_pub", PUB_BYTES)
        if not hmac.compare_digest(result.issuer_pub, expected):
            raise RevocationIssuerError(
                "revocation list issuer_pub does not match expected issuer"
            )
    if verify:
        result.verify(expected_issuer_pub)
    if previous is not None:
        if not isinstance(previous, RevocationList):
            raise RevocationFormatError("previous must be a RevocationList")
        if not hmac.compare_digest(result.issuer_pub, previous.issuer_pub):
            raise RevocationIssuerError(
                "revocation list issuer does not match previous list issuer"
            )
        if result.epoch <= previous.epoch:
            raise RevocationEpochError(
                f"non-monotonic epoch: new {result.epoch} <= previous {previous.epoch}"
            )
    return result


# ---------------------------------------------------------------------------
# Building / merging / update policy
# ---------------------------------------------------------------------------
def _sort_unique_entries(entries: Iterable[RevocationEntry]) -> tuple[RevocationEntry, ...]:
    items = list(entries)
    for entry in items:
        if not isinstance(entry, RevocationEntry):
            raise RevocationFormatError("entries must be RevocationEntry values")
    items.sort(key=lambda entry: entry.sort_key)
    seen: set[bytes] = set()
    for entry in items:
        if entry.device_pub in seen:
            raise RevocationFormatError(
                f"duplicate revocation entry for device_pub {entry.device_pub.hex()}"
            )
        seen.add(entry.device_pub)
    return tuple(items)


def build_revocation_list(
    issuer_seed: bytes,
    entries: Iterable[RevocationEntry],
    *,
    epoch: int,
    issued_at: int,
    issuer_pub: bytes | None = None,
) -> RevocationList:
    """Sign a fresh revocation list with deterministic Ed25519."""
    seed = _require_seed(issuer_seed)
    derived = issuer_pub_from_seed(seed)
    if issuer_pub is not None:
        pinned = _require_hex_bytes(issuer_pub, "issuer_pub", PUB_BYTES)
        if not hmac.compare_digest(derived, pinned):
            raise RevocationIssuerError("signing seed does not match issuer_pub")
    ordered = _sort_unique_entries(entries)
    epoch = _require_int(epoch, "epoch", 1)
    issued_at = _require_int(issued_at, "issued_at", 0)
    unsigned = RevocationList(
        issuer_pub=derived,
        epoch=epoch,
        issued_at=issued_at,
        entries=ordered,
        signature=b"\x00" * SIG_BYTES,
    )
    sig = _sign(seed, unsigned.signing_preimage())
    result = RevocationList(
        issuer_pub=derived,
        epoch=epoch,
        issued_at=issued_at,
        entries=ordered,
        signature=sig,
    )
    result.verify(derived)
    return result


def _merge_entry_maps(
    previous_entries: Iterable[RevocationEntry],
    additions: Iterable[RevocationEntry],
) -> list[RevocationEntry]:
    """Union entries by device_pub.

    Existing entries keep the earliest ``revoked_at``; the newly supplied
    reason wins (explicit operator action, e.g. lost -> recovered).  An
    addition for an already-revoked device with a different owner_id is a
    conflict and rejected.
    """
    by_device: dict[bytes, RevocationEntry] = {}
    for entry in previous_entries:
        by_device[entry.device_pub] = entry
    for entry in additions:
        if not isinstance(entry, RevocationEntry):
            raise RevocationFormatError("entries must be RevocationEntry values")
        existing = by_device.get(entry.device_pub)
        if existing is not None:
            if existing.owner_id != entry.owner_id:
                raise RevocationFormatError(
                    "owner_id conflict for already-revoked device_pub "
                    + entry.device_pub.hex()
                )
            by_device[entry.device_pub] = RevocationEntry(
                owner_id=existing.owner_id,
                device_pub=existing.device_pub,
                revoked_at=min(existing.revoked_at, entry.revoked_at),
                reason=entry.reason,
            )
        else:
            by_device[entry.device_pub] = entry
    return sorted(by_device.values(), key=lambda entry: entry.sort_key)


def merge_revocations(
    previous: RevocationList | None,
    issuer_seed: bytes,
    entries: Iterable[RevocationEntry],
    *,
    epoch: int | None = None,
    issued_at: int | None = None,
) -> RevocationList:
    """Append/update entries onto ``previous`` and sign at a monotonic epoch.

    * Previous list (if any) is verified against the issuer derived from
      ``issuer_seed``; a different issuer is rejected.
    * ``epoch`` omitted -> 1 without a previous list, ``previous.epoch + 1``
      otherwise.  Explicit epochs must be >= 1 and strictly greater than the
      previous epoch (RevocationEpochError otherwise).
    * ``issued_at`` omitted -> current Unix time.
    """
    seed = _require_seed(issuer_seed)
    derived = issuer_pub_from_seed(seed)
    if issued_at is None:
        issued_at = int(time.time())
    if previous is not None:
        if not isinstance(previous, RevocationList):
            raise RevocationFormatError("previous must be a RevocationList")
        previous.verify(derived)
        if epoch is None:
            epoch = previous.epoch + 1
        else:
            epoch = _require_int(epoch, "epoch", 1)
            if epoch <= previous.epoch:
                raise RevocationEpochError(
                    f"non-monotonic epoch: new {epoch} <= previous {previous.epoch}"
                )
        merged = _merge_entry_maps(previous.entries, entries)
    else:
        if epoch is None:
            epoch = 1
        else:
            epoch = _require_int(epoch, "epoch", 1)
        merged = _merge_entry_maps((), entries)
    return build_revocation_list(
        seed, merged, epoch=epoch, issued_at=issued_at, issuer_pub=derived
    )


def append_revocation(
    previous: RevocationList | None,
    issuer_seed: bytes,
    owner_id: bytes,
    device_pub: bytes,
    reason: str,
    revoked_at: int,
    *,
    epoch: int | None = None,
    issued_at: int | None = None,
) -> RevocationList:
    """Append or update a single device revocation entry and sign the list."""
    entry = RevocationEntry(
        owner_id=_require_hex_bytes(owner_id, "owner_id", OWNER_BYTES),
        device_pub=_require_hex_bytes(device_pub, "device_pub", PUB_BYTES),
        revoked_at=_require_int(revoked_at, "revoked_at", 0),
        reason=reason,
    )
    return merge_revocations(
        previous, issuer_seed, [entry], epoch=epoch, issued_at=issued_at
    )


def check_update(
    new: RevocationList,
    previous: RevocationList | None,
    *,
    expected_issuer_pub: bytes | None = None,
) -> str:
    """Classify a candidate list against the stored one (for app stores).

    Returns ``"newer"`` (accept), ``"identical"`` (same epoch + same hash),
    or raises:
      * RevocationIssuerError on issuer mismatch,
      * RevocationEpochError on rollback (new.epoch < previous.epoch),
      * RevocationForkError on same epoch with a different signed list.
    Both lists are verified first.
    """
    new.verify(expected_issuer_pub)
    if previous is None:
        return "newer"
    previous.verify(expected_issuer_pub)
    if not hmac.compare_digest(new.issuer_pub, previous.issuer_pub):
        raise RevocationIssuerError("revocation list issuer mismatch")
    if new.epoch < previous.epoch:
        raise RevocationEpochError(
            f"rollback rejected: new epoch {new.epoch} < stored {previous.epoch}"
        )
    if new.epoch == previous.epoch:
        if hmac.compare_digest(new.list_hash(), previous.list_hash()):
            return "identical"
        raise RevocationForkError(
            f"fork rejected: epoch {new.epoch} has two different signed lists"
        )
    return "newer"


# ---------------------------------------------------------------------------
# Ring helpers + recovery flow
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RingRecord:
    owner_id: bytes
    device_pub: bytes
    recovery_hash: bytes
    signature: bytes

    def __post_init__(self) -> None:
        _require_hex_bytes(self.owner_id, "owner_id", OWNER_BYTES)
        _require_hex_bytes(self.device_pub, "device_pub", PUB_BYTES)
        _require_hex_bytes(self.recovery_hash, "recovery_hash", RECOVERY_BYTES)
        _require_hex_bytes(self.signature, "signature", SIG_BYTES)

    def canon(self) -> bytes:
        return self.owner_id + self.device_pub + self.recovery_hash

    def pack(self) -> bytes:
        return self.canon() + self.signature

    def verify(self, issuer_pub: bytes) -> bool:
        return _verify_sig(issuer_pub, self.signature, self.canon())


def unpack_ring(image: bytes) -> RingRecord:
    """Parse a 128..504 byte NTAG215 ring image (trailing bytes ignored)."""
    if not isinstance(image, (bytes, bytearray)):
        raise RingFormatError("ring image must be bytes")
    raw = bytes(image)
    if len(raw) < RING_BYTES or len(raw) > RING_MAX_BYTES:
        raise RingFormatError(
            f"ring image must be {RING_BYTES}..{RING_MAX_BYTES} bytes (got {len(raw)})"
        )
    return RingRecord(
        owner_id=raw[0:16],
        device_pub=raw[16:48],
        recovery_hash=raw[48:64],
        signature=raw[64:128],
    )


def pack_ring(owner_id: bytes, device_pub: bytes, recovery_hash: bytes, signature: bytes) -> bytes:
    return RingRecord(owner_id, device_pub, recovery_hash, signature).pack()


def recovery_hash_for_code(recovery_code: str) -> bytes:
    if not isinstance(recovery_code, str) or recovery_code == "":
        raise RecoveryCodeError("recovery code must be a non-empty string")
    return hashlib.sha256(recovery_code.encode("utf-8")).digest()[:RECOVERY_BYTES]


def provision_ring(
    issuer_seed: bytes,
    owner_id: bytes,
    device_pub: bytes,
    recovery_code: str,
) -> RingRecord:
    """Provision a signed ring record (mirrors issuer_cli provision / Ring.kt)."""
    seed = _require_seed(issuer_seed)
    owner = _require_hex_bytes(owner_id, "owner_id", OWNER_BYTES)
    device = _require_hex_bytes(device_pub, "device_pub", PUB_BYTES)
    rec_hash = recovery_hash_for_code(recovery_code)
    canon = owner + device + rec_hash
    sig = _sign(seed, canon)
    return RingRecord(owner, device, rec_hash, sig)


@dataclass(frozen=True)
class RecoveryResult:
    owner_id: bytes
    device_pub: bytes
    recovery_hash: bytes
    issuer_pub: bytes
    signature: bytes
    ring_image: bytes
    old_device_pub: bytes
    revocation_list: RevocationList | None = None


def recover_ring(
    issuer_seed: bytes,
    old_ring_image: bytes,
    recovery_code: str,
    new_device_pub: bytes,
    *,
    owner_id: bytes | None = None,
    revoke_old: bool = False,
    previous: RevocationList | None = None,
    epoch: int | None = None,
    issued_at: int | None = None,
    revoked_at: int | None = None,
) -> RecoveryResult:
    """Issuer-mediated recovery: verify old ring + code, mint replacement ring.

    Steps (all failures raise RecoveryError subclasses):
      1. Verify the old ring's issuer signature under the key derived from
         ``issuer_seed``.
      2. Require a non-empty recovery code whose SHA256[:16] equals the old
         ring's recovery_hash (constant-time compare).
      3. Require ``new_device_pub`` != old ``device_pub`` (else the old
         revocation entry would immediately revoke the new ring).
      4. Preserve ``owner_id`` (an explicitly supplied owner_id must equal the
         old ring's owner_id) and preserve ``recovery_hash``.
      5. Sign the new ring canon with the issuer key.
      6. If ``revoke_old``: append/update a revocation entry for the old
         device_pub with reason ``"recovered"`` at a monotonic epoch, signed
         with the same issuer key.
    """
    seed = _require_seed(issuer_seed)
    issuer_pub = issuer_pub_from_seed(seed)
    old = unpack_ring(old_ring_image)
    if not old.verify(issuer_pub):
        raise RecoveryError("old ring issuer signature is invalid")
    if not isinstance(recovery_code, str) or recovery_code == "":
        raise RecoveryCodeError("recovery code must be a non-empty string")
    candidate_hash = hashlib.sha256(recovery_code.encode("utf-8")).digest()[:RECOVERY_BYTES]
    if not hmac.compare_digest(candidate_hash, old.recovery_hash):
        raise RecoveryCodeError("recovery code does not match old ring recovery hash")
    new_pub = _require_hex_bytes(new_device_pub, "new_device_pub", PUB_BYTES)
    if new_pub == old.device_pub:
        raise RecoveryError(
            "new device public key must differ from the old device public key"
        )
    if owner_id is not None:
        supplied = _require_hex_bytes(owner_id, "owner_id", OWNER_BYTES)
        if supplied != old.owner_id:
            raise RecoveryError("recovery must preserve the old ring owner_id")

    rec_hash = old.recovery_hash
    canon = old.owner_id + new_pub + rec_hash
    sig = _sign(seed, canon)
    new_ring = canon + sig
    assert len(new_ring) == RING_BYTES

    revocations: RevocationList | None = None
    if revoke_old:
        effective_issued_at = int(time.time()) if issued_at is None else _require_int(issued_at, "issued_at", 0)
        effective_revoked_at = (
            effective_issued_at
            if revoked_at is None
            else _require_int(revoked_at, "revoked_at", 0)
        )
        revocations = append_revocation(
            previous,
            seed,
            old.owner_id,
            old.device_pub,
            "recovered",
            effective_revoked_at,
            epoch=epoch,
            issued_at=effective_issued_at,
        )

    return RecoveryResult(
        owner_id=old.owner_id,
        device_pub=new_pub,
        recovery_hash=rec_hash,
        issuer_pub=issuer_pub,
        signature=sig,
        ring_image=new_ring,
        old_device_pub=old.device_pub,
        revocation_list=revocations,
    )


__all__ = [
    "REVOCATION_VERSION",
    "REVOCATION_TYPE",
    "REVOKE_DOMAIN",
    "REVOCATION_REASONS",
    "RevocationError",
    "RevocationFormatError",
    "RevocationSignatureError",
    "RevocationIssuerError",
    "RevocationEpochError",
    "RevocationForkError",
    "RecoveryError",
    "RecoveryCodeError",
    "RingFormatError",
    "RevocationEntry",
    "RevocationList",
    "RingRecord",
    "RecoveryResult",
    "canonical_json",
    "strict_json_loads",
    "issuer_pub_from_seed",
    "parse_revocation_list",
    "build_revocation_list",
    "merge_revocations",
    "append_revocation",
    "check_update",
    "unpack_ring",
    "pack_ring",
    "recovery_hash_for_code",
    "provision_ring",
    "recover_ring",
]
