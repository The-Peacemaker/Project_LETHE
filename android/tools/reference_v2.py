#!/usr/bin/env python3
"""Pure-Python reference implementation of the LETHE v2 protocol.

This module is a direct, byte-for-byte implementation of
``android/docs/PROTOCOL_V2.md``.  It is intentionally self-contained and uses
only the Python standard library plus ``cryptography`` (Ed25519, X25519,
HKDF-SHA256 and AES-256-GCM).

It is a *reference* for cross-language conformance and test-vector
generation; it is not hardened for production use (Python cannot guarantee
memory wiping, constant-time behaviour for every operation, etc.).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import struct
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
PROTOCOL_VERSION = 2
AOTBC_MIN = 0.7
TP_WINDOW = 60
CHUNK = 65536
GCM_NONCE = 12
GCM_TAG = 16
RING_SIZE = 128
TERA_RECORD_SIZE = 105
CORDE_ITERATIONS = 120000

TAP_DOMAIN = b"LETHE-TAP-v2"
RESPONSE_DOMAIN = b"LETHE-RESPONSE-v2"
MASTER_DOMAIN = b"LETHE:v2:master"
MANIFEST_DOMAIN = b"LETHE:v2:manifest"
RECEIPT_DOMAIN = b"LETHE:v2:receipt"
FSKE_DOMAIN = b"LETHE:v2:FSKE"
AAD_DOMAIN = b"LETHE:v2:AAD"
POLICY_DOMAIN = b"LETHE:v2:policy"
PCCP_DOMAIN = b"LETHE:PCCP:v2"
TERA_DOMAIN = b"LETHE:TERA:v2"

# v3 FSKE ratchet schedule (new; v2 domains above remain untouched).
SCHEDULE_RATCHET_V3 = "fske_ratchet_v3"
V3_ROOT_DOMAIN = b"LETHE:v3:FSKE:root"
V3_CHUNK_DOMAIN = b"LETHE:v3:FSKE:chunk"
V3_NEXT_DOMAIN = b"LETHE:v3:FSKE:next"
V3_MANIFEST_DOMAIN = b"LETHE:v3:manifest"
V3_RECEIPT_DOMAIN = b"LETHE:v3:receipt"
V3_AAD_DOMAIN = b"LETHE:v3:AAD"
V3_FRAME_VERSION = 0x03
V3_DIR_SENDER_TO_RECEIVER = 0
V3_DIR_RECEIVER_TO_SENDER = 1

# v3 AOTBC extra verification round (D-AOTBC) and per-tap TERA binding (D-TERA).
EXTRA_DOMAIN = b"LETHE-EXTRA-v3"
EXTRA_TRANSCRIPT_DOMAIN = b"LETHE:v3:extra-transcript"
V3_MASTER_EXTRA_DOMAIN = b"LETHE:v3:master"
TAP_EXTRA_TAG = "tap_extra"
EXTRA_VERSION = 3
MAX_EXTRA_ROUNDS = 2
EXTRA_MIN = AOTBC_MIN
TERA_META_KEYS = frozenset({"counter", "ring_hash16", "record"})

TERA_MIME = "application/vnd.lethe.tera"
RING_MIME = "application/vnd.lethe.ring"

# Vector-fixture issuer: a PUBLIC test vector key that is intentionally
# distinct from the debug factory issuer seed (so release vector assets do
# not contain the factory seed). It is never used for provisioning.
TEST_ISSUER_SEED = bytes.fromhex(
    "8df43a263d7e2b71538b3819041e9dd74930b595aba24406901355e03f7060e2"
)
TEST_ISSUER_PUBLIC = bytes.fromhex(
    "98e5a656bd340e693042c15fc61593c931e2cf3c1f910b275a2e20b1f90c8642"
)

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")
_SIGNATURE_RE = re.compile(r"^ed25519:([0-9a-f]{128})$")
_ZERO32 = b"\x00" * 32


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class LetheV2Error(ValueError):
    """Base class for v2 reference validation errors."""


class TapError(LetheV2Error):
    pass


class FlightError(LetheV2Error):
    pass


class PolicyError(LetheV2Error):
    pass


class TeraError(LetheV2Error):
    pass


class CordeError(LetheV2Error):
    pass


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def python_json(obj: Any) -> str:
    """PythonJson: compact, sorted-key, ASCII-escaped JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {token}")


def strict_json_loads(text: str | bytes) -> Any:
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    if not isinstance(text, str):
        raise LetheV2Error("JSON input must be str or bytes")
    return json.loads(text, parse_constant=_reject_json_constant)


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def be32(value: int) -> bytes:
    if not is_int(value) or value < 0 or value > 0xFFFFFFFF:
        raise LetheV2Error("value does not fit in uint32")
    return struct.pack(">I", value)


def be64(value: int) -> bytes:
    if not is_int(value) or value < 0 or value > 0xFFFFFFFFFFFFFFFF:
        raise LetheV2Error("value does not fit in uint64")
    return struct.pack(">Q", value)


def lp(data: bytes) -> bytes:
    data = bytes(data)
    return be32(len(data)) + data


def b64e(data: bytes) -> str:
    return base64.b64encode(bytes(data)).decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise LetheV2Error("base64 value must be a string")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise LetheV2Error("malformed base64") from exc


def _require_hex(
    value: Any,
    pattern: re.Pattern[str],
    name: str,
    exc_cls: type[Exception] = PolicyError,
) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise exc_cls(f"malformed {name}")
    return value


def round3(x: float) -> float:
    """round3(x) = floor(x * 1000.0 + 0.5) / 1000.0."""
    return math.floor(float(x) * 1000.0 + 0.5) / 1000.0


def clamp(x: float, lo: float, hi: float) -> float:
    return min(max(x, lo), hi)


# ---------------------------------------------------------------------------
# Ed25519 / X25519 / HKDF
# ---------------------------------------------------------------------------
def ed_public(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(bytes(seed)).public_key().public_bytes_raw()


def ed_sign(seed: bytes, message: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(bytes(seed)).sign(bytes(message))


def ed_verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(
            bytes(signature), bytes(message)
        )
        return True
    except (InvalidSignature, ValueError):
        return False


def x25519_public(private_key: bytes) -> bytes:
    return (
        X25519PrivateKey.from_private_bytes(bytes(private_key))
        .public_key()
        .public_bytes_raw()
    )


def x25519_shared(private_key: bytes, peer_public: bytes) -> bytes:
    peer = bytes(peer_public)
    if len(peer) != 32:
        raise LetheV2Error("X25519 peer public key must be 32 bytes")
    if peer == _ZERO32:
        raise LetheV2Error("zero X25519 peer public key rejected")
    try:
        shared = X25519PrivateKey.from_private_bytes(bytes(private_key)).exchange(
            X25519PublicKey.from_public_bytes(peer)
        )
    except ValueError as exc:
        raise LetheV2Error("X25519 exchange failed (zero shared secret)") from exc
    if shared == _ZERO32:
        raise LetheV2Error("zero X25519 shared secret rejected")
    return shared


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=bytes(salt),
        info=bytes(info),
    ).derive(bytes(ikm))


# ---------------------------------------------------------------------------
# §1 Device identity and ring
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Ring:
    owner_id: bytes
    device_pub: bytes
    recovery_hash: bytes
    signature: bytes

    def __post_init__(self) -> None:
        if len(self.owner_id) != 16:
            raise LetheV2Error("ring owner_id must be 16 bytes")
        if len(self.device_pub) != 32:
            raise LetheV2Error("ring device_pub must be 32 bytes")
        if len(self.recovery_hash) != 16:
            raise LetheV2Error("ring recovery_hash must be 16 bytes")
        if len(self.signature) != 64:
            raise LetheV2Error("ring issuer signature must be 64 bytes")

    @classmethod
    def unpack(cls, image: bytes) -> "Ring":
        image = bytes(image)
        if len(image) != RING_SIZE:
            raise LetheV2Error("ring image must be exactly 128 bytes")
        return cls(
            owner_id=image[0:16],
            device_pub=image[16:48],
            recovery_hash=image[48:64],
            signature=image[64:128],
        )

    def pack(self) -> bytes:
        return self.owner_id + self.device_pub + self.recovery_hash + self.signature

    def issuer_preimage(self) -> bytes:
        return self.owner_id + self.device_pub + self.recovery_hash

    def verify_issuer(self, issuer_pub: bytes) -> bool:
        return ed_verify(issuer_pub, self.signature, self.issuer_preimage())

    @classmethod
    def provision(
        cls,
        owner_id: bytes,
        device_pub: bytes,
        recovery_code: str,
        issuer_seed: bytes = TEST_ISSUER_SEED,
    ) -> "Ring":
        owner_id = bytes(owner_id)
        device_pub = bytes(device_pub)
        if len(owner_id) != 16:
            raise LetheV2Error("owner_id must be 16 bytes")
        if len(device_pub) != 32:
            raise LetheV2Error("device_pub must be 32 bytes")
        if not isinstance(recovery_code, str):
            raise LetheV2Error("recovery_code must be a string")
        recovery_hash = hashlib.sha256(recovery_code.encode("utf-8")).digest()[:16]
        preimage = owner_id + device_pub + recovery_hash
        signature = ed_sign(issuer_seed, preimage)
        return cls(owner_id, device_pub, recovery_hash, signature)


def provision_ring(
    owner_id: bytes,
    device_pub: bytes,
    recovery_code: str,
    issuer_seed: bytes = TEST_ISSUER_SEED,
) -> bytes:
    """Return the 128-byte ring image."""
    return Ring.provision(owner_id, device_pub, recovery_code, issuer_seed).pack()


# ---------------------------------------------------------------------------
# §2 Tap transcript v2
# ---------------------------------------------------------------------------
def aotbc_score(
    tap_ms: float,
    motion_var: float,
    retries: int,
    attestation: bool,
) -> float:
    """Measured AOTBC admission score (round3)."""
    if not is_number(tap_ms) or not math.isfinite(float(tap_ms)) or float(tap_ms) < 0.0:
        raise TapError("aotbc tap_ms must be a finite non-negative number")
    if (
        not is_number(motion_var)
        or not math.isfinite(float(motion_var))
        or float(motion_var) < 0.0
    ):
        raise TapError("aotbc motion_var must be a finite non-negative number")
    if not is_int(retries) or retries < 0:
        raise TapError("aotbc retries must be a non-negative integer")
    if not isinstance(attestation, bool):
        raise TapError("aotbc attestation must be a boolean")

    tap_ms_f = float(tap_ms)
    motion_f = float(motion_var)
    if 80.0 <= tap_ms_f <= 1500.0:
        s_dur = 1.0
    else:
        distance = (80.0 - tap_ms_f) if tap_ms_f < 80.0 else (tap_ms_f - 1500.0)
        s_dur = max(0.0, 1.0 - distance / 3000.0)
    s_mot = 1.0 / (1.0 + 4.0 * motion_f)
    s_ret = max(0.0, 1.0 - 0.15 * retries)
    s_att = 1.0 if attestation else 0.0
    return round3(0.20 * s_dur + 0.20 * s_mot + 0.20 * s_ret + 0.40 * s_att)


def validate_aotbc(obj: Any) -> float:
    if not isinstance(obj, dict):
        raise TapError("meta.aotbc must be an object")
    required = {"tap_ms", "motion_var", "retries", "attestation"}
    if set(obj.keys()) != required:
        raise TapError("meta.aotbc has missing or unknown fields")
    return aotbc_score(
        obj["tap_ms"], obj["motion_var"], obj["retries"], obj["attestation"]
    )


def require_aotbc_gates(obj: Any) -> float:
    """Hard fail-closed gates (D-AOTBC): invalid/malformed measurements never
    reach the score threshold / extra round. Score < 0.70 with valid gates is
    NOT a hard failure in v3: it triggers the signed extra round."""
    if not isinstance(obj, dict):
        raise TapError("AOTBC fail-closed: meta.aotbc must be an object")
    score = validate_aotbc(obj)
    if obj["attestation"] is not True:
        raise TapError("AOTBC fail-closed: attestation must be true for admission")
    tap_ms = float(obj["tap_ms"])
    if not math.isfinite(tap_ms) or tap_ms < 50.0 or tap_ms > 5000.0:
        raise TapError("AOTBC fail-closed: tap_ms outside allowed range [50, 5000] ms")
    motion = float(obj["motion_var"])
    if not math.isfinite(motion) or motion < 0.0 or motion > 0.5:
        raise TapError("AOTBC fail-closed: motion_var outside allowed range [0.0, 0.5]")
    retries = obj["retries"]
    if not is_int(retries) or retries < 0 or retries > 3:
        raise TapError("AOTBC fail-closed: retries outside allowed range [0, 3]")
    return score


def validate_tap_tera_meta(tera: Any) -> dict:
    """Structural validation of `meta.tera` (D-TERA). The cryptographic record
    check against the carrying ring happens in `audit_tap_v3`."""
    if not isinstance(tera, dict) or set(tera.keys()) != TERA_META_KEYS:
        raise TapError("meta.tera must have exactly counter, ring_hash16, record")
    counter = tera["counter"]
    if not is_int(counter) or counter < 0 or counter > 0xFFFFFFFFFFFFFFFF:
        raise TapError("meta.tera.counter must be a non-negative 64-bit integer")
    ring_hash = tera["ring_hash16"]
    if not isinstance(ring_hash, str) or not _HEX32.fullmatch(ring_hash):
        raise TapError("meta.tera.ring_hash16 must be 32 lowercase hex chars")
    record_text = tera["record"]
    if not isinstance(record_text, str):
        raise TapError("meta.tera.record must be a base64 string")
    try:
        record = b64d(record_text)
    except LetheV2Error as exc:
        raise TapError("meta.tera.record is not valid base64") from exc
    if len(record) != TERA_RECORD_SIZE:
        raise TapError("meta.tera.record must be 105 bytes")
    return {"counter": counter, "ring_hash16": ring_hash, "record": record}


def validate_tap_meta(meta: Any) -> None:
    if not isinstance(meta, dict):
        raise TapError("meta must be an object")
    required = {"sender", "receiver", "session", "ts", "trust_score", "aotbc"}
    allowed = required | {"tera"}
    keys = set(meta.keys())
    if not required.issubset(keys):
        raise TapError("meta is missing required fields (including measured aotbc)")
    if not keys.issubset(allowed):
        raise TapError("meta has unknown fields")
    if not isinstance(meta["sender"], str) or not meta["sender"]:
        raise TapError("meta.sender must be a non-empty string")
    if not isinstance(meta["receiver"], str) or not meta["receiver"]:
        raise TapError("meta.receiver must be a non-empty string")
    if not isinstance(meta["session"], str) or not _HEX32.fullmatch(meta["session"]):
        raise TapError("meta.session must be 32 lowercase hex chars")
    if not is_int(meta["ts"]):
        raise TapError("meta.ts must be an integer")
    trust = meta["trust_score"]
    if not is_number(trust) or not math.isfinite(float(trust)):
        raise TapError("meta.trust_score must be finite")
    if not (0.0 <= float(trust) <= 1.0):
        raise TapError("meta.trust_score out of range")
    score = validate_aotbc(meta["aotbc"])
    if abs(score - float(trust)) >= 0.0005:
        raise TapError("AOTBC score does not match trust_score")
    if "tera" in meta:
        validate_tap_tera_meta(meta["tera"])


@dataclass
class TapMessageV2:
    tag: str
    sender_id: str
    ring: bytes
    eph_pub: bytes
    nonce: bytes
    challenge: bytes
    meta: dict
    signature: bytes = b""
    response: bytes | None = None

    def __post_init__(self) -> None:
        self.ring = bytes(self.ring)
        self.eph_pub = bytes(self.eph_pub)
        self.nonce = bytes(self.nonce)
        self.challenge = bytes(self.challenge)
        self.signature = bytes(self.signature)
        if self.response is not None:
            self.response = bytes(self.response)
        if self.tag not in ("tap1", "tap2"):
            raise TapError("unknown tap tag")
        if not isinstance(self.sender_id, str) or not self.sender_id:
            raise TapError("sender_id must be a non-empty string")
        if len(self.ring) != RING_SIZE:
            raise TapError("ring must be 128 bytes")
        if len(self.eph_pub) != 32:
            raise TapError("eph_pub must be 32 bytes")
        if len(self.nonce) != 16:
            raise TapError("nonce must be 16 bytes")
        if len(self.challenge) != 32:
            raise TapError("challenge must be 32 bytes")
        if self.signature and len(self.signature) != 64:
            raise TapError("signature must be 64 bytes")
        if self.tag == "tap1" and self.response is not None:
            raise TapError("tap1 must not carry a response")
        if self.tag == "tap2" and (self.response is None or len(self.response) != 64):
            raise TapError("tap2 requires a 64-byte response")
        validate_tap_meta(self.meta)
        if self.meta["sender"] != self.sender_id:
            raise TapError("meta.sender must equal sender_id")

    # -- canonical bytes -------------------------------------------------
    def canon_v2(self) -> bytes:
        out = bytearray()
        out += TAP_DOMAIN
        out += b"\x00"
        out += lp(self.tag.encode("utf-8"))
        out += lp(self.sender_id.encode("utf-8"))
        out += self.ring
        out += self.eph_pub
        out += self.nonce
        out += self.challenge
        out += lp(python_json(self.meta).encode("utf-8"))
        if self.response is not None:
            out += self.response
        return bytes(out)

    # -- signing / verification -----------------------------------------
    def sign(self, device_seed: bytes) -> bytes:
        self.signature = ed_sign(device_seed, self.canon_v2())
        return self.signature

    def verify(self, device_pub: bytes | None = None) -> bool:
        if device_pub is None:
            device_pub = Ring.unpack(self.ring).device_pub
        if len(self.signature) != 64:
            return False
        return ed_verify(device_pub, self.signature, self.canon_v2())

    # -- transport JSON --------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "version": PROTOCOL_VERSION,
            "tag": self.tag,
            "sender_id": self.sender_id,
            "ring": b64e(self.ring),
            "eph_pub": b64e(self.eph_pub),
            "nonce": b64e(self.nonce),
            "challenge": b64e(self.challenge),
            "meta": self.meta,
            "signature": b64e(self.signature),
            "response": b64e(self.response) if self.response is not None else None,
        }

    def to_json(self) -> str:
        return python_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Any) -> "TapMessageV2":
        if not isinstance(data, dict):
            raise TapError("tap transport must be a JSON object")
        required = {
            "version",
            "tag",
            "sender_id",
            "ring",
            "eph_pub",
            "nonce",
            "challenge",
            "meta",
            "signature",
            "response",
        }
        if set(data.keys()) != required:
            raise TapError("tap transport has missing or unknown fields")
        if not is_int(data["version"]) or data["version"] != PROTOCOL_VERSION:
            raise TapError("unsupported tap version")
        if data["tag"] not in ("tap1", "tap2"):
            raise TapError("unknown tap tag")
        sender_id = data["sender_id"]
        if not isinstance(sender_id, str) or not sender_id:
            raise TapError("sender_id must be a non-empty string")
        ring = b64d(data["ring"])
        eph_pub = b64d(data["eph_pub"])
        nonce = b64d(data["nonce"])
        challenge = b64d(data["challenge"])
        signature = b64d(data["signature"])
        if len(ring) != RING_SIZE:
            raise TapError("ring must be 128 bytes")
        if len(eph_pub) != 32:
            raise TapError("eph_pub must be 32 bytes")
        if len(nonce) != 16:
            raise TapError("nonce must be 16 bytes")
        if len(challenge) != 32:
            raise TapError("challenge must be 32 bytes")
        if len(signature) != 64:
            raise TapError("signature must be 64 bytes")
        if data["response"] is None:
            response = None
        else:
            response = b64d(data["response"])
            if len(response) != 64:
                raise TapError("response must be 64 bytes")
        if data["tag"] == "tap1" and response is not None:
            raise TapError("tap1 must not carry a response")
        if data["tag"] == "tap2" and response is None:
            raise TapError("tap2 requires a response")
        meta = data["meta"]
        validate_tap_meta(meta)
        if meta["sender"] != sender_id:
            raise TapError("meta.sender must equal sender_id")
        return cls(
            tag=data["tag"],
            sender_id=sender_id,
            ring=ring,
            eph_pub=eph_pub,
            nonce=nonce,
            challenge=challenge,
            meta=meta,
            signature=signature,
            response=response,
        )

    @classmethod
    def from_json(cls, text: str | bytes) -> "TapMessageV2":
        try:
            data = strict_json_loads(text)
        except TapError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise TapError(f"malformed tap JSON: {exc}") from exc
        return cls.from_dict(data)


def sign_tap_message(
    tag: str,
    sender_id: str,
    ring_image: bytes,
    eph_pub: bytes,
    nonce: bytes,
    challenge: bytes,
    meta: dict,
    device_seed: bytes,
    response: bytes | None = None,
) -> TapMessageV2:
    msg = TapMessageV2(
        tag=tag,
        sender_id=sender_id,
        ring=ring_image,
        eph_pub=eph_pub,
        nonce=nonce,
        challenge=challenge,
        meta=meta,
        signature=b"",
        response=response,
    )
    msg.sign(device_seed)
    return msg


# §2.1 Challenge response v2 (full-transcript binding)
def canonical_response(
    tap1_hash32: bytes,
    challenge: bytes,
    receiver_id: str,
    receiver_ring: bytes,
    session_hex: str,
) -> bytes:
    if len(tap1_hash32) != 32:
        raise TapError("tap1 hash must be 32 bytes")
    if len(challenge) != 32:
        raise TapError("challenge must be 32 bytes")
    if len(receiver_ring) != RING_SIZE:
        raise TapError("receiver ring must be 128 bytes")
    if not isinstance(receiver_id, str) or not receiver_id:
        raise TapError("receiver_id must be a non-empty string")
    if not isinstance(session_hex, str) or not _HEX32.fullmatch(session_hex):
        raise TapError("session hex must be 32 lowercase hex chars")
    return (
        RESPONSE_DOMAIN
        + b"\x00"
        + bytes(tap1_hash32)
        + bytes(challenge)
        + lp(receiver_id.encode("utf-8"))
        + bytes(receiver_ring)
        + lp(session_hex.encode("utf-8"))
    )


def make_response(
    receiver_seed: bytes,
    tap1_hash32: bytes,
    challenge: bytes,
    receiver_id: str,
    receiver_ring: bytes,
    session_hex: str,
) -> bytes:
    return ed_sign(
        receiver_seed,
        canonical_response(tap1_hash32, challenge, receiver_id, receiver_ring, session_hex),
    )


def verify_response(
    response: bytes,
    receiver_pub: bytes,
    tap1_hash32: bytes,
    challenge: bytes,
    receiver_id: str,
    receiver_ring: bytes,
    session_hex: str,
) -> bool:
    if len(response) != 64:
        return False
    try:
        canon = canonical_response(
            tap1_hash32, challenge, receiver_id, receiver_ring, session_hex
        )
    except LetheV2Error:
        return False
    return ed_verify(receiver_pub, response, canon)


# §2.2 Admission gate
class ReplayWindow:
    """128-entry FIFO replay nonce memory."""

    def __init__(self, capacity: int = 128) -> None:
        self.capacity = capacity
        self._order: deque[bytes] = deque()
        self._seen: set[bytes] = set()

    def contains(self, nonce: bytes) -> bool:
        return bytes(nonce) in self._seen

    def remember(self, nonce: bytes) -> None:
        nonce = bytes(nonce)
        if nonce in self._seen:
            return
        if len(self._order) >= self.capacity:
            old = self._order.popleft()
            self._seen.discard(old)
        self._order.append(nonce)
        self._seen.add(nonce)


def audit_tap(
    msg: TapMessageV2,
    issuer_pub: bytes,
    now: int,
    expected_receiver: str | None = None,
    replay: ReplayWindow | None = None,
    expected_tag: str | None = None,
) -> float:
    """Audit order: issuer seal -> device signature -> freshness -> replay
    check -> addressing/sender labels -> AOTBC gate -> remember nonce."""
    if expected_tag is not None and msg.tag != expected_tag:
        raise TapError("unexpected tap tag")
    ring = Ring.unpack(msg.ring)
    if not ring.verify_issuer(issuer_pub):
        raise TapError("issuer seal invalid")
    if not msg.verify():
        raise TapError("device signature invalid")
    if not is_int(now):
        raise TapError("now must be an integer")
    if abs(now - msg.meta["ts"]) > TP_WINDOW:
        raise TapError("tap timestamp outside freshness window")
    if replay is not None and replay.contains(msg.nonce):
        raise TapError("replay nonce rejected")
    if msg.meta["sender"] != msg.sender_id:
        raise TapError("sender label mismatch")
    if expected_receiver is not None and msg.meta["receiver"] != expected_receiver:
        raise TapError("receiver label mismatch")
    trust = float(msg.meta["trust_score"])
    if "aotbc" not in msg.meta:
        raise TapError("AOTBC fail-closed: meta.aotbc is required")
    score = validate_aotbc(msg.meta["aotbc"])
    if abs(score - trust) >= 0.0005:
        raise TapError("AOTBC score does not match trust_score")
    if not (0.0 <= trust <= 1.0):
        raise TapError("AOTBC fail-closed: trust_score out of range")
    if trust < AOTBC_MIN:
        raise TapError("AOTBC fail-closed")
    if replay is not None:
        replay.remember(msg.nonce)
    return trust


# ---------------------------------------------------------------------------
# §3 Key schedule v2
# ---------------------------------------------------------------------------
@dataclass
class SessionKeysV2:
    master_key: bytearray
    manifest_key: bytearray
    receipt_key: bytearray
    session_id: bytes

    def __post_init__(self) -> None:
        if len(self.master_key) != 32 or len(self.manifest_key) != 32:
            raise LetheV2Error("derived keys must be 32 bytes")
        if len(self.receipt_key) != 32:
            raise LetheV2Error("derived keys must be 32 bytes")
        if len(self.session_id) != 16:
            raise LetheV2Error("session id must be 16 bytes")

    def wiped(self) -> bool:
        for buf in (self.master_key, self.manifest_key, self.receipt_key):
            for index in range(len(buf)):
                buf[index] = 0
        return True


def derive_session_keys(shared_secret: bytes, session_id16: bytes) -> SessionKeysV2:
    shared_secret = bytes(shared_secret)
    session_id16 = bytes(session_id16)
    if len(shared_secret) != 32:
        raise LetheV2Error("shared secret must be 32 bytes")
    if len(session_id16) != 16:
        raise LetheV2Error("session id must be 16 bytes")
    master = hkdf_sha256(shared_secret, session_id16, MASTER_DOMAIN, 32)
    manifest = hkdf_sha256(master, session_id16, MANIFEST_DOMAIN, 32)
    receipt = hkdf_sha256(master, session_id16, RECEIPT_DOMAIN, 32)
    return SessionKeysV2(
        master_key=bytearray(master),
        manifest_key=bytearray(manifest),
        receipt_key=bytearray(receipt),
        session_id=session_id16,
    )


def chunk_key(
    master_key: bytes, session_id16: bytes, index: int, total_chunks: int
) -> bytes:
    if len(bytes(master_key)) != 32:
        raise FlightError("master key must be 32 bytes")
    if len(bytes(session_id16)) != 16:
        raise FlightError("session id must be 16 bytes")
    if not is_int(total_chunks) or total_chunks < 1 or total_chunks > 0xFFFFFFFF:
        raise FlightError("invalid total_chunks")
    if not is_int(index) or index < 0 or index >= total_chunks:
        raise FlightError("chunk index out of range")
    info = FSKE_DOMAIN + be32(index) + be32(total_chunks)
    return hkdf_sha256(bytes(master_key), bytes(session_id16), info, 32)


# ---------------------------------------------------------------------------
# §4 Sealed flight v2
# ---------------------------------------------------------------------------
def filename_hash32(filename: str) -> bytes:
    if not isinstance(filename, str):
        raise FlightError("filename must be a string")
    return hashlib.sha256(filename.encode("utf-8")).digest()


def chunk_nonce(session_id16: bytes, index: int) -> bytes:
    session_id16 = bytes(session_id16)
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    return session_id16[0:4] + be32(index) + be32(0)


def build_aad(
    session_id16: bytes,
    sender_pub: bytes,
    receiver_pub: bytes,
    policy_digest32: bytes,
    filename: str,
    index: int,
    total_chunks: int,
) -> bytes:
    session_id16 = bytes(session_id16)
    sender_pub = bytes(sender_pub)
    receiver_pub = bytes(receiver_pub)
    policy_digest32 = bytes(policy_digest32)
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    if len(sender_pub) != 32 or len(receiver_pub) != 32:
        raise FlightError("sender/receiver public keys must be 32 bytes")
    if len(policy_digest32) != 32:
        raise FlightError("policy digest must be 32 bytes")
    return (
        AAD_DOMAIN
        + session_id16
        + sender_pub
        + receiver_pub
        + policy_digest32
        + filename_hash32(filename)
        + be32(index)
        + be32(total_chunks)
    )


@dataclass(frozen=True)
class FrameV2:
    index: int
    nonce: bytes
    sealed: bytes
    raw: bytes

    @property
    def plaintext_length(self) -> int:
        return len(self.sealed) - GCM_TAG


def parse_frames(
    ciphertext: bytes, session_id16: bytes, total_chunks: int | None = None
) -> list[FrameV2]:
    """Parse and structurally validate v2 frames; exact consumption required."""
    data = bytes(ciphertext)
    session_id16 = bytes(session_id16)
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    frames: list[FrameV2] = []
    pos = 0
    index = 0
    header_len = 1 + GCM_NONCE + 4
    while pos < len(data):
        if len(data) - pos < header_len:
            raise FlightError("truncated frame header")
        version = data[pos]
        if version != 0x02:
            raise FlightError("unsupported frame version")
        nonce = data[pos + 1 : pos + 1 + GCM_NONCE]
        expected_nonce = chunk_nonce(session_id16, index)
        if nonce != expected_nonce:
            raise FlightError("frame nonce/index mismatch")
        length = int.from_bytes(data[pos + 13 : pos + 17], "big")
        if length < GCM_TAG + 1 or length > CHUNK + GCM_TAG:
            raise FlightError("invalid frame length prefix")
        end = pos + 17 + length
        if end > len(data):
            raise FlightError("truncated frame body")
        sealed = data[pos + 17 : end]
        raw = data[pos:end]
        frames.append(FrameV2(index=index, nonce=nonce, sealed=sealed, raw=raw))
        pos = end
        index += 1
    if total_chunks is not None:
        if not is_int(total_chunks) or total_chunks < 0:
            raise FlightError("invalid total_chunks")
        if len(frames) != total_chunks:
            raise FlightError("chunk count mismatch")
    total = len(frames)
    for i, frame in enumerate(frames):
        plain_len = frame.plaintext_length
        if i < total - 1:
            if plain_len != CHUNK:
                raise FlightError("non-final chunk must be exactly 65536 bytes")
        else:
            if not (1 <= plain_len <= CHUNK):
                raise FlightError("final chunk must be 1..65536 bytes")
    return frames


def seal_bytes(
    plaintext: bytes,
    master_key: bytes,
    session_id16: bytes,
    sender_pub: bytes,
    receiver_pub: bytes,
    policy_digest32: bytes,
    filename: str,
) -> bytes:
    plaintext = bytes(plaintext)
    session_id16 = bytes(session_id16)
    total = (len(plaintext) + CHUNK - 1) // CHUNK
    if total > 0xFFFFFFFF:
        raise FlightError("too many chunks")
    out = bytearray()
    for index in range(total):
        piece = plaintext[index * CHUNK : (index + 1) * CHUNK]
        key = chunk_key(master_key, session_id16, index, total)
        nonce = chunk_nonce(session_id16, index)
        aad = build_aad(
            session_id16,
            sender_pub,
            receiver_pub,
            policy_digest32,
            filename,
            index,
            total,
        )
        sealed = AESGCM(key).encrypt(nonce, piece, aad)
        if len(sealed) != len(piece) + GCM_TAG:
            raise FlightError("unexpected AEAD output length")
        out += b"\x02"
        out += nonce
        out += be32(len(sealed))
        out += sealed
        # Best-effort chunk key wipe (Python bytes are immutable, so use a
        # mutable copy and clear it; the original local is dropped on return).
        key_buf = bytearray(key)
        for i in range(len(key_buf)):
            key_buf[i] = 0
        del key_buf
    return bytes(out)


def verify_staged(
    ciphertext: bytes,
    master_key: bytes,
    session_id16: bytes,
    sender_pub: bytes,
    receiver_pub: bytes,
    policy_digest32: bytes,
    filename: str,
    total_chunks: int | None = None,
) -> dict:
    """Pre-accept verification pass using a discard sink."""
    data = bytes(ciphertext)
    session_id16 = bytes(session_id16)
    frames = parse_frames(data, session_id16, total_chunks)
    total = len(frames)
    for frame in frames:
        key = chunk_key(master_key, session_id16, frame.index, total)
        aad = build_aad(
            session_id16,
            sender_pub,
            receiver_pub,
            policy_digest32,
            filename,
            frame.index,
            total,
        )
        try:
            plaintext = AESGCM(key).decrypt(frame.nonce, frame.sealed, aad)
        except InvalidTag as exc:
            raise FlightError("AEAD authentication failed") from exc
        if len(plaintext) != frame.plaintext_length:
            raise FlightError("chunk length mismatch")
        # discard sink: do not persist plaintext
        del plaintext
    return {
        "chunk_count": total,
        "ciphertext_size": len(data),
        "ciphertext_digest": hashlib.sha256(data).digest(),
    }


def open_bytes(
    ciphertext: bytes,
    master_key: bytes,
    session_id16: bytes,
    sender_pub: bytes,
    receiver_pub: bytes,
    policy_digest32: bytes,
    filename: str,
    total_chunks: int | None = None,
) -> bytes:
    data = bytes(ciphertext)
    session_id16 = bytes(session_id16)
    # First pass verifies every GCM tag with a discard sink.
    verify_staged(
        data,
        master_key,
        session_id16,
        sender_pub,
        receiver_pub,
        policy_digest32,
        filename,
        total_chunks,
    )
    frames = parse_frames(data, session_id16, total_chunks)
    total = len(frames)
    out = bytearray()
    for frame in frames:
        key = chunk_key(master_key, session_id16, frame.index, total)
        aad = build_aad(
            session_id16,
            sender_pub,
            receiver_pub,
            policy_digest32,
            filename,
            frame.index,
            total,
        )
        try:
            plaintext = AESGCM(key).decrypt(frame.nonce, frame.sealed, aad)
        except InvalidTag as exc:
            raise FlightError("AEAD authentication failed") from exc
        out += plaintext
    return bytes(out)


def manifest_mac(
    manifest_key: bytes,
    session_id16: bytes,
    ciphertext_size: int,
    total_chunks: int,
    ciphertext_digest32: bytes,
) -> bytes:
    session_id16 = bytes(session_id16)
    ciphertext_digest32 = bytes(ciphertext_digest32)
    if len(bytes(manifest_key)) != 32:
        raise FlightError("manifest key must be 32 bytes")
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    if len(ciphertext_digest32) != 32:
        raise FlightError("ciphertext digest must be 32 bytes")
    message = (
        MANIFEST_DOMAIN
        + session_id16
        + be64(ciphertext_size)
        + be32(total_chunks)
        + ciphertext_digest32
    )
    return hmac.new(bytes(manifest_key), message, hashlib.sha256).digest()


def verify_manifest_mac(
    manifest_key: bytes,
    session_id16: bytes,
    ciphertext_size: int,
    total_chunks: int,
    ciphertext_digest32: bytes,
    expected_mac_hex: str,
) -> bool:
    if not isinstance(expected_mac_hex, str) or not _HEX64.fullmatch(expected_mac_hex):
        return False
    expected = manifest_mac(
        manifest_key, session_id16, ciphertext_size, total_chunks, ciphertext_digest32
    ).hex()
    return hmac.compare_digest(expected, expected_mac_hex)


def receipt_mac(
    receipt_key: bytes,
    session_id16: bytes,
    manifest_mac_hex: str,
    ciphertext_size: int,
) -> bytes:
    session_id16 = bytes(session_id16)
    if len(bytes(receipt_key)) != 32:
        raise FlightError("receipt key must be 32 bytes")
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    if not isinstance(manifest_mac_hex, str) or not _HEX64.fullmatch(manifest_mac_hex):
        raise FlightError("manifest_mac_hex must be 64 lowercase hex chars")
    message = (
        RECEIPT_DOMAIN
        + session_id16
        + manifest_mac_hex.encode("utf-8")
        + be64(ciphertext_size)
    )
    return hmac.new(bytes(receipt_key), message, hashlib.sha256).digest()


def verify_receipt_mac(
    receipt_key: bytes,
    session_id16: bytes,
    manifest_mac_hex: str,
    ciphertext_size: int,
    expected_mac_hex: str,
) -> bool:
    if not isinstance(expected_mac_hex, str) or not _HEX64.fullmatch(expected_mac_hex):
        return False
    try:
        expected = receipt_mac(
            receipt_key, session_id16, manifest_mac_hex, ciphertext_size
        ).hex()
    except LetheV2Error:
        return False
    return hmac.compare_digest(expected, expected_mac_hex)


# ---------------------------------------------------------------------------
# §5 PCCP v2 envelope
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PolicyV2:
    max_views: int
    not_before: int | None
    expires_at: int | None
    recipient: str
    recipient_pub: str
    destruction: str
    note: str

    def __post_init__(self) -> None:
        if not is_int(self.max_views) or self.max_views < 1:
            raise PolicyError("max_views must be an integer >= 1")
        if self.not_before is not None and not is_int(self.not_before):
            raise PolicyError("not_before must be an integer or null")
        if self.expires_at is not None and not is_int(self.expires_at):
            raise PolicyError("expires_at must be an integer or null")
        if not isinstance(self.recipient, str):
            raise PolicyError("recipient must be a string")
        if not isinstance(self.recipient_pub, str):
            raise PolicyError("recipient_pub must be a string")
        if self.recipient_pub != "*" and not _HEX64.fullmatch(self.recipient_pub):
            raise PolicyError("recipient_pub must be '*' or 64 lowercase hex chars")
        if not isinstance(self.destruction, str):
            raise PolicyError("destruction must be a string")
        if not isinstance(self.note, str):
            raise PolicyError("note must be a string")

    @classmethod
    def from_dict(cls, data: Any) -> "PolicyV2":
        if not isinstance(data, dict):
            raise PolicyError("policy must be an object")
        required = {
            "max_views",
            "not_before",
            "expires_at",
            "recipient",
            "recipient_pub",
            "destruction",
            "note",
        }
        if set(data.keys()) != required:
            raise PolicyError("policy has missing or unknown fields")
        return cls(
            max_views=data["max_views"],
            not_before=data["not_before"],
            expires_at=data["expires_at"],
            recipient=data["recipient"],
            recipient_pub=data["recipient_pub"],
            destruction=data["destruction"],
            note=data["note"],
        )

    def to_dict(self) -> dict:
        return {
            "max_views": self.max_views,
            "not_before": self.not_before,
            "expires_at": self.expires_at,
            "recipient": self.recipient,
            "recipient_pub": self.recipient_pub,
            "destruction": self.destruction,
            "note": self.note,
        }


def _as_policy(policy: PolicyV2 | dict) -> PolicyV2:
    if isinstance(policy, PolicyV2):
        return policy
    return PolicyV2.from_dict(policy)


def policy_set_canonical(
    policy: PolicyV2 | dict, policies: Sequence[PolicyV2 | dict] = ()
) -> str:
    p = _as_policy(policy)
    if isinstance(policies, (str, bytes)) or not isinstance(policies, Sequence):
        raise PolicyError("policies must be a list")
    ps = [_as_policy(item) for item in policies]
    return python_json(
        {"policy": p.to_dict(), "policies": [item.to_dict() for item in ps]}
    )


def policy_digest(
    policy: PolicyV2 | dict, policies: Sequence[PolicyV2 | dict] = ()
) -> bytes:
    canonical = policy_set_canonical(policy, policies)
    return hashlib.sha256(POLICY_DOMAIN + canonical.encode("utf-8")).digest()


@dataclass
class EnvelopeV2:
    version: int
    filename: str
    sender_pub: str
    session_id: str
    policy_digest: str
    integrity_hash: str
    manifest_mac: str
    ciphertext_size: int
    chunk_count: int
    policy: PolicyV2
    policies: list[PolicyV2] = field(default_factory=list)
    signature: str = ""
    schedule: str | None = None

    def __post_init__(self) -> None:
        if not is_int(self.version) or self.version != PROTOCOL_VERSION:
            raise PolicyError("unsupported envelope version")
        if self.schedule is not None and self.schedule != SCHEDULE_RATCHET_V3:
            raise PolicyError("unsupported envelope schedule")
        if not isinstance(self.filename, str) or not self.filename:
            raise PolicyError("filename must be a non-empty string")
        _require_hex(self.sender_pub, _HEX64, "sender_pub")
        _require_hex(self.session_id, _HEX32, "session_id")
        _require_hex(self.policy_digest, _HEX64, "policy_digest")
        if (
            not isinstance(self.integrity_hash, str)
            or not self.integrity_hash.startswith("sha256:")
            or not _HEX64.fullmatch(self.integrity_hash[7:])
        ):
            raise PolicyError("malformed integrity_hash")
        _require_hex(self.manifest_mac, _HEX64, "manifest_mac")
        if not is_int(self.ciphertext_size) or self.ciphertext_size < 0:
            raise PolicyError("ciphertext_size must be a non-negative integer")
        if not is_int(self.chunk_count) or self.chunk_count < 0:
            raise PolicyError("chunk_count must be a non-negative integer")
        if not isinstance(self.policy, PolicyV2):
            raise PolicyError("policy must be a PolicyV2")
        if not isinstance(self.policies, list):
            raise PolicyError("policies must be a list")
        for item in self.policies:
            if not isinstance(item, PolicyV2):
                raise PolicyError("policies must contain PolicyV2 objects")
        if not isinstance(self.signature, str) or not _SIGNATURE_RE.fullmatch(
            self.signature
        ):
            raise PolicyError("malformed envelope signature")

    def unsigned_map(self) -> dict:
        data = {
            "version": PROTOCOL_VERSION,
            "filename": self.filename,
            "sender_pub": self.sender_pub,
            "session_id": self.session_id,
            "policy_digest": self.policy_digest,
            "integrity_hash": self.integrity_hash,
            "manifest_mac": self.manifest_mac,
            "ciphertext_size": self.ciphertext_size,
            "chunk_count": self.chunk_count,
            "policy": self.policy.to_dict(),
            "policies": [item.to_dict() for item in self.policies],
        }
        # Legacy v2 envelopes omit the schedule field entirely so their
        # canonical bytes/signatures stay identical to the v2 vectors.
        if self.schedule is not None:
            data["schedule"] = self.schedule
        return data

    def unsigned_canonical(self) -> str:
        return python_json(self.unsigned_map())

    def signed_preimage(self) -> bytes:
        return PCCP_DOMAIN + b"\x00" + self.unsigned_canonical().encode("utf-8")

    def to_dict(self) -> dict:
        data = self.unsigned_map()
        data["signature"] = self.signature
        return data

    def to_json(self) -> str:
        return python_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Any) -> "EnvelopeV2":
        if not isinstance(data, dict):
            raise PolicyError("envelope must be a JSON object")
        required = {
            "version",
            "filename",
            "sender_pub",
            "session_id",
            "policy_digest",
            "integrity_hash",
            "manifest_mac",
            "ciphertext_size",
            "chunk_count",
            "policy",
            "policies",
            "signature",
        }
        if "schedule" in data:
            allowed = required | {"schedule"}
            if not isinstance(data["schedule"], str) or data["schedule"] != SCHEDULE_RATCHET_V3:
                raise PolicyError("unsupported envelope schedule")
        else:
            allowed = required
        if set(data.keys()) != allowed:
            raise PolicyError("envelope has missing or unknown fields")
        if not is_int(data["version"]) or data["version"] != PROTOCOL_VERSION:
            raise PolicyError("unsupported envelope version")
        if not isinstance(data["filename"], str) or not data["filename"]:
            raise PolicyError("filename must be a non-empty string")
        _require_hex(data["sender_pub"], _HEX64, "sender_pub")
        _require_hex(data["session_id"], _HEX32, "session_id")
        _require_hex(data["policy_digest"], _HEX64, "policy_digest")
        integrity = data["integrity_hash"]
        if (
            not isinstance(integrity, str)
            or not integrity.startswith("sha256:")
            or not _HEX64.fullmatch(integrity[7:])
        ):
            raise PolicyError("malformed integrity_hash")
        _require_hex(data["manifest_mac"], _HEX64, "manifest_mac")
        if not is_int(data["ciphertext_size"]) or data["ciphertext_size"] < 0:
            raise PolicyError("ciphertext_size must be a non-negative integer")
        if not is_int(data["chunk_count"]) or data["chunk_count"] < 0:
            raise PolicyError("chunk_count must be a non-negative integer")
        policy = PolicyV2.from_dict(data["policy"])
        raw_policies = data["policies"]
        if not isinstance(raw_policies, list):
            raise PolicyError("policies must be a list")
        policies = [PolicyV2.from_dict(item) for item in raw_policies]
        signature = data["signature"]
        if not isinstance(signature, str) or not _SIGNATURE_RE.fullmatch(signature):
            raise PolicyError("malformed envelope signature")
        return cls(
            version=data["version"],
            filename=data["filename"],
            sender_pub=data["sender_pub"],
            session_id=data["session_id"],
            policy_digest=data["policy_digest"],
            integrity_hash=integrity,
            manifest_mac=data["manifest_mac"],
            ciphertext_size=data["ciphertext_size"],
            chunk_count=data["chunk_count"],
            policy=policy,
            policies=policies,
            signature=signature,
            schedule=data.get("schedule"),
        )

    @classmethod
    def from_json(cls, text: str | bytes) -> "EnvelopeV2":
        try:
            data = strict_json_loads(text)
        except PolicyError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise PolicyError(f"malformed envelope JSON: {exc}") from exc
        return cls.from_dict(data)

    def verify_signature(self) -> bool:
        match = _SIGNATURE_RE.fullmatch(self.signature) if isinstance(self.signature, str) else None
        if match is None:
            return False
        try:
            public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.sender_pub))
            signature = bytes.fromhex(match.group(1))
            public_key.verify(signature, self.signed_preimage())
            return True
        except (InvalidSignature, ValueError):
            return False

    def check_integrity(self, ciphertext: bytes) -> bool:
        expected = "sha256:" + hashlib.sha256(bytes(ciphertext)).hexdigest()
        return hmac.compare_digest(self.integrity_hash, expected)

    def check_manifest_mac(
        self,
        manifest_key_hex: str | bytes,
        ciphertext_size: int,
        chunk_count: int,
        ciphertext_digest: bytes | str,
    ) -> bool:
        if isinstance(manifest_key_hex, str):
            try:
                key = bytes.fromhex(manifest_key_hex)
            except ValueError:
                return False
        else:
            key = bytes(manifest_key_hex)
        if isinstance(ciphertext_digest, str):
            try:
                digest = bytes.fromhex(ciphertext_digest)
            except ValueError:
                return False
        else:
            digest = bytes(ciphertext_digest)
        try:
            if self.schedule == SCHEDULE_RATCHET_V3:
                expected = v3_manifest_mac(
                    key, bytes.fromhex(self.session_id), ciphertext_size, chunk_count, digest
                ).hex()
            else:
                expected = manifest_mac(
                    key, bytes.fromhex(self.session_id), ciphertext_size, chunk_count, digest
                ).hex()
        except LetheV2Error:
            return False
        return hmac.compare_digest(self.manifest_mac, expected)


def seal_envelope(
    sender_seed: bytes,
    filename: str,
    sender_pub_hex: str,
    session_id_hex: str,
    policy: PolicyV2 | dict,
    policies: Sequence[PolicyV2 | dict],
    ciphertext: bytes,
    manifest_key: bytes,
    chunk_count: int,
    ciphertext_digest: bytes | str | None = None,
    schedule: str | None = None,
) -> EnvelopeV2:
    if schedule is not None and schedule != SCHEDULE_RATCHET_V3:
        raise PolicyError("unsupported envelope schedule")
    policy_obj = _as_policy(policy)
    if isinstance(policies, (str, bytes)) or not isinstance(policies, Sequence):
        raise PolicyError("policies must be a list")
    policies_obj = [_as_policy(item) for item in policies]
    _require_hex(sender_pub_hex, _HEX64, "sender_pub")
    _require_hex(session_id_hex, _HEX32, "session_id")
    if ed_public(sender_seed).hex() != sender_pub_hex:
        raise PolicyError("sender_pub does not match sender identity")
    if not is_int(chunk_count) or chunk_count < 0:
        raise PolicyError("chunk_count must be a non-negative integer")
    ciphertext = bytes(ciphertext)
    if ciphertext_digest is None:
        digest = hashlib.sha256(ciphertext).digest()
    elif isinstance(ciphertext_digest, str):
        digest = bytes.fromhex(ciphertext_digest)
    else:
        digest = bytes(ciphertext_digest)
    if len(digest) != 32:
        raise PolicyError("ciphertext digest must be 32 bytes")
    session_id16 = bytes.fromhex(session_id_hex)
    pd = policy_digest(policy_obj, policies_obj)
    if schedule == SCHEDULE_RATCHET_V3:
        mm = v3_manifest_mac(
            manifest_key, session_id16, len(ciphertext), chunk_count, digest
        ).hex()
    else:
        mm = manifest_mac(
            manifest_key, session_id16, len(ciphertext), chunk_count, digest
        ).hex()
    unsigned = {
        "version": PROTOCOL_VERSION,
        "filename": filename,
        "sender_pub": sender_pub_hex,
        "session_id": session_id_hex,
        "policy_digest": pd.hex(),
        "integrity_hash": "sha256:" + digest.hex(),
        "manifest_mac": mm,
        "ciphertext_size": len(ciphertext),
        "chunk_count": chunk_count,
        "policy": policy_obj.to_dict(),
        "policies": [item.to_dict() for item in policies_obj],
    }
    if schedule is not None:
        unsigned["schedule"] = schedule
    canonical = python_json(unsigned)
    signature_bytes = ed_sign(
        sender_seed, PCCP_DOMAIN + b"\x00" + canonical.encode("utf-8")
    )
    signature = "ed25519:" + signature_bytes.hex()
    return EnvelopeV2(
        version=PROTOCOL_VERSION,
        filename=filename,
        sender_pub=sender_pub_hex,
        session_id=session_id_hex,
        policy_digest=pd.hex(),
        integrity_hash="sha256:" + digest.hex(),
        manifest_mac=mm,
        ciphertext_size=len(ciphertext),
        chunk_count=chunk_count,
        policy=policy_obj,
        policies=policies_obj,
        signature=signature,
        schedule=schedule,
    )


def select_policy(
    env: EnvelopeV2, viewer_label: str, viewer_pub: str | bytes
) -> PolicyV2 | None:
    if isinstance(viewer_pub, (bytes, bytearray)):
        viewer_pub = bytes(viewer_pub).hex()
    if not isinstance(viewer_pub, str):
        return None
    viewer_pub = viewer_pub.lower()
    for candidate in [env.policy, *env.policies]:
        if candidate.recipient_pub == viewer_pub:
            return candidate
        if candidate.recipient_pub == "*" and (
            candidate.recipient == viewer_label or candidate.recipient == "*"
        ):
            return candidate
    return None


def enforce_policy(
    env: EnvelopeV2,
    viewer_label: str,
    viewer_pub: str | bytes,
    now: int,
    session_id: str | None = None,
) -> PolicyV2:
    if not env.verify_signature():
        raise PolicyError("invalid envelope signature")
    if session_id is not None:
        if not isinstance(session_id, str) or session_id != env.session_id:
            raise PolicyError("session binding mismatch")
    selected = select_policy(env, viewer_label, viewer_pub)
    if selected is None:
        raise PolicyError("recipient binding error: no matching policy")
    if selected.max_views < 1:
        raise PolicyError("invalid max_views")
    if selected.not_before is not None and now < selected.not_before:
        raise PolicyError("policy not yet valid (time-locked)")
    if selected.expires_at is not None and now > selected.expires_at:
        raise PolicyError("policy expired")
    if selected.destruction != "cryptographic_erasure":
        raise PolicyError("unsupported destruction mode")
    return selected


class PccpV2:
    """Namespace mirroring the Kotlin ``PccpV2`` API surface."""

    policy_digest = staticmethod(policy_digest)
    seal = staticmethod(seal_envelope)
    select_policy = staticmethod(select_policy)
    enforce_policy = staticmethod(enforce_policy)

    @staticmethod
    def from_json(text: str | bytes) -> EnvelopeV2:
        return EnvelopeV2.from_json(text)

    @staticmethod
    def verify_signature(env: EnvelopeV2) -> bool:
        return env.verify_signature()

    @staticmethod
    def check_integrity(env: EnvelopeV2, ciphertext: bytes) -> bool:
        return env.check_integrity(ciphertext)

    @staticmethod
    def check_manifest_mac(
        env: EnvelopeV2,
        manifest_key_hex: str | bytes,
        ciphertext_size: int,
        chunk_count: int,
        ciphertext_digest: bytes | str,
    ) -> bool:
        return env.check_manifest_mac(
            manifest_key_hex, ciphertext_size, chunk_count, ciphertext_digest
        )


# ---------------------------------------------------------------------------
# §6 TERA - Tamper-Evident Ring Attestation
# ---------------------------------------------------------------------------
def tera_ring_hash16(ring_image: bytes) -> bytes:
    return hashlib.sha256(bytes(ring_image)).digest()[:16]


def _tera_payload(ring_image: bytes, counter: int, version: int = 2) -> bytes:
    ring = Ring.unpack(ring_image)
    if not is_int(version) or version != 0x02:
        raise TeraError("TERA version must be 0x02")
    if not is_int(counter) or counter < 0 or counter > 0xFFFFFFFFFFFFFFFF:
        raise TeraError("TERA counter must fit in uint64")
    return (
        bytes([version])
        + ring.owner_id
        + tera_ring_hash16(ring_image)
        + be64(counter)
    )


def tera_preimage(ring_image: bytes, counter: int, version: int = 2) -> bytes:
    return TERA_DOMAIN + b"\x00" + _tera_payload(ring_image, counter, version)


def create_tera_record(
    ring_image: bytes, device_seed: bytes, counter: int, version: int = 2
) -> bytes:
    payload = _tera_payload(ring_image, counter, version)
    signature = ed_sign(device_seed, TERA_DOMAIN + b"\x00" + payload)
    record = payload + signature
    if len(record) != TERA_RECORD_SIZE:
        raise TeraError("TERA record must be 105 bytes")
    return record


@dataclass(frozen=True)
class TeraRecord:
    version: int
    owner_id: bytes
    ring_hash16: bytes
    counter: int
    signature: bytes
    payload: bytes


def parse_tera_record(record: bytes, ring_image: bytes) -> TeraRecord:
    record = bytes(record)
    ring_image = bytes(ring_image)
    if len(record) != TERA_RECORD_SIZE:
        raise TeraError("TERA record must be exactly 105 bytes")
    version = record[0]
    if version != 0x02:
        raise TeraError("unsupported TERA version")
    owner_id = record[1:17]
    ring_hash16 = record[17:33]
    counter = int.from_bytes(record[33:41], "big")
    signature = record[41:105]
    payload = record[0:41]
    ring = Ring.unpack(ring_image)
    if owner_id != ring.owner_id:
        raise TeraError("TERA owner_id does not match ring")
    if ring_hash16 != tera_ring_hash16(ring_image):
        raise TeraError("TERA ring_hash does not match ring")
    if not ed_verify(ring.device_pub, signature, TERA_DOMAIN + b"\x00" + payload):
        raise TeraError("TERA signature invalid")
    return TeraRecord(
        version=version,
        owner_id=owner_id,
        ring_hash16=ring_hash16,
        counter=counter,
        signature=signature,
        payload=payload,
    )


def tera_increment(counter: int) -> int:
    if not is_int(counter) or counter < 0 or counter >= 0xFFFFFFFFFFFFFFFF:
        raise TeraError("TERA counter overflow")
    return counter + 1


def tera_self_attest(
    ring_image: bytes,
    device_seed: bytes,
    record: bytes,
    local_counter: int,
) -> tuple[bytes, int]:
    """Owner self-attest: verify, require counter == localCounter, increment."""
    parsed = parse_tera_record(record, ring_image)
    if parsed.counter != local_counter:
        raise TeraError("TERA clone/rollback tamper: counter mismatch")
    new_counter = tera_increment(local_counter)
    new_record = create_tera_record(ring_image, device_seed, new_counter)
    # Verify by read-back.
    readback = parse_tera_record(new_record, ring_image)
    if readback.counter != new_counter:
        raise TeraError("TERA read-back verification failed")
    return new_record, new_counter


def tera_verify_peer_pin(
    record: bytes,
    ring_image: bytes,
    last_seen_counter: int | None = None,
) -> int:
    """Peer pin read: verify TERA and reject rollback below last seen."""
    parsed = parse_tera_record(record, ring_image)
    if last_seen_counter is not None:
        if not is_int(last_seen_counter) or last_seen_counter < 0:
            raise TeraError("invalid last_seen_counter")
        if parsed.counter < last_seen_counter:
            raise TeraError("TERA rollback/clone rejected")
    return parsed.counter


# ---------------------------------------------------------------------------
# §7 CoRDe - Coercion-Resistant Decryption
# ---------------------------------------------------------------------------
def corde_hash(pin: str, salt: bytes, iterations: int = CORDE_ITERATIONS) -> bytes:
    if not isinstance(pin, str):
        raise CordeError("PIN must be a string")
    salt = bytes(salt)
    if len(salt) != 16:
        raise CordeError("salt must be 16 bytes")
    if not is_int(iterations) or iterations < 1:
        raise CordeError("iterations must be a positive integer")
    return hashlib.pbkdf2_hmac(
        "sha256", pin.encode("utf-8"), salt, iterations, dklen=32
    )


@dataclass(frozen=True)
class PinVaultState:
    real_salt: bytes
    real_iterations: int
    real_hash: bytes
    duress_salt: bytes
    duress_iterations: int
    duress_hash: bytes

    def __post_init__(self) -> None:
        if len(self.real_salt) != 16 or len(self.duress_salt) != 16:
            raise CordeError("salts must be 16 bytes")
        if not is_int(self.real_iterations) or self.real_iterations < 1:
            raise CordeError("invalid real iterations")
        if not is_int(self.duress_iterations) or self.duress_iterations < 1:
            raise CordeError("invalid duress iterations")
        if len(self.real_hash) != 32 or len(self.duress_hash) != 32:
            raise CordeError("hashes must be 32 bytes")

    def classify(self, pin: str) -> str:
        if not isinstance(pin, str):
            return "NONE"
        real_candidate = corde_hash(pin, self.real_salt, self.real_iterations)
        duress_candidate = corde_hash(pin, self.duress_salt, self.duress_iterations)
        real_ok = hmac.compare_digest(real_candidate, self.real_hash)
        duress_ok = hmac.compare_digest(duress_candidate, self.duress_hash)
        if real_ok:
            return "REAL"
        if duress_ok:
            return "DURESS"
        return "NONE"


def create_pin_vault(
    pin_real: str,
    pin_duress: str,
    salt: bytes,
    iterations: int = CORDE_ITERATIONS,
) -> PinVaultState:
    if not isinstance(pin_real, str) or not pin_real:
        raise CordeError("real PIN must be a non-empty string")
    if not isinstance(pin_duress, str) or not pin_duress:
        raise CordeError("duress PIN must be a non-empty string")
    if pin_real == pin_duress:
        raise CordeError("real and duress PINs must differ")
    salt = bytes(salt)
    real_hash = corde_hash(pin_real, salt, iterations)
    duress_hash = corde_hash(pin_duress, salt, iterations)
    return PinVaultState(
        real_salt=salt,
        real_iterations=iterations,
        real_hash=real_hash,
        duress_salt=salt,
        duress_iterations=iterations,
        duress_hash=duress_hash,
    )


# ---------------------------------------------------------------------------
# v3 Forward-Secure Session Key Evolution (FSKE) ratchet
# ---------------------------------------------------------------------------
def _v3_validate_total(total_chunks: int) -> None:
    if not is_int(total_chunks) or total_chunks < 0 or total_chunks > 0xFFFFFFFF:
        raise LetheV2Error("invalid total_chunks")


def v3_chain_root(master_key: bytes, session_id16: bytes, total_chunks: int) -> bytes:
    if len(bytes(master_key)) != 32:
        raise LetheV2Error("master key must be 32 bytes")
    session_id16 = bytes(session_id16)
    if len(session_id16) != 16:
        raise LetheV2Error("session id must be 16 bytes")
    _v3_validate_total(total_chunks)
    return hkdf_sha256(
        bytes(master_key), session_id16, V3_ROOT_DOMAIN + be32(total_chunks), 32
    )


def v3_manifest_key(chain_root: bytes, session_id16: bytes) -> bytes:
    if len(bytes(chain_root)) != 32:
        raise LetheV2Error("chain root must be 32 bytes")
    session_id16 = bytes(session_id16)
    if len(session_id16) != 16:
        raise LetheV2Error("session id must be 16 bytes")
    return hkdf_sha256(bytes(chain_root), session_id16, V3_MANIFEST_DOMAIN, 32)


def v3_receipt_key(master_key: bytes, session_id16: bytes) -> bytes:
    if len(bytes(master_key)) != 32:
        raise LetheV2Error("master key must be 32 bytes")
    session_id16 = bytes(session_id16)
    if len(session_id16) != 16:
        raise LetheV2Error("session id must be 16 bytes")
    return hkdf_sha256(
        bytes(master_key),
        session_id16,
        V3_RECEIPT_DOMAIN + be32(V3_DIR_RECEIVER_TO_SENDER),
        32,
    )


@dataclass
class SessionKeysV3:
    chain_root: bytearray
    manifest_key: bytearray
    receipt_key: bytearray
    session_id: bytes
    total_chunks: int

    def __post_init__(self) -> None:
        if len(self.chain_root) != 32 or len(self.manifest_key) != 32:
            raise LetheV2Error("derived keys must be 32 bytes")
        if len(self.receipt_key) != 32:
            raise LetheV2Error("derived keys must be 32 bytes")
        if len(self.session_id) != 16:
            raise LetheV2Error("session id must be 16 bytes")
        _v3_validate_total(self.total_chunks)

    def wiped(self) -> bool:
        for buf in (self.chain_root, self.manifest_key, self.receipt_key):
            for index in range(len(buf)):
                buf[index] = 0
        return True


def v3_master_key(
    shared_secret: bytes, session_id16: bytes, extra_hash: bytes | None = None
) -> bytes:
    """v3 transient master key.

    Without an extra round the derivation is byte-identical to the existing v3
    vectors: HKDF(shared, sessionId, "LETHE:v2:master"). When the signed AOTBC
    extra round was required (either tap scored < 0.70), the transcript hash is
    bound into the info string: HKDF(shared, sessionId,
    "LETHE:v3:master" || extra_hash(32)). Stripping the extra round therefore
    yields a different master key and all derived keys/MACs fail.
    """
    shared_secret = bytes(shared_secret)
    session_id16 = bytes(session_id16)
    if len(shared_secret) != 32:
        raise LetheV2Error("shared secret must be 32 bytes")
    if len(session_id16) != 16:
        raise LetheV2Error("session id must be 16 bytes")
    if extra_hash is None:
        info = MASTER_DOMAIN
    else:
        extra_hash = bytes(extra_hash)
        if len(extra_hash) != 32:
            raise LetheV2Error("extra transcript hash must be 32 bytes")
        info = V3_MASTER_EXTRA_DOMAIN + extra_hash
    return hkdf_sha256(shared_secret, session_id16, info, 32)


def v3_extra_transcript_hash(canon_extras: list[bytes]) -> bytes:
    """Bind the ordered signed TapExtra messages into one 32-byte transcript
    hash. Order is deterministic: all accepted extra messages for tap1 (the
    sender's tap) in round order, then all accepted extras for tap2 (the
    receiver's tap) in round order."""
    if not isinstance(canon_extras, list) or not canon_extras:
        raise TapError("at least one canon extra message is required")
    h = hashlib.sha256()
    h.update(EXTRA_TRANSCRIPT_DOMAIN)
    h.update(b"\x00")
    h.update(be32(len(canon_extras)))
    for canon in canon_extras:
        canon = bytes(canon)
        if not canon:
            raise TapError("canon extra message must not be empty")
        h.update(lp(canon))
    return h.digest()


def derive_session_keys_v3(
    shared_secret: bytes,
    session_id16: bytes,
    total_chunks: int,
    extra_hash: bytes | None = None,
) -> SessionKeysV3:
    shared_secret = bytes(shared_secret)
    session_id16 = bytes(session_id16)
    if len(shared_secret) != 32:
        raise LetheV2Error("shared secret must be 32 bytes")
    if len(session_id16) != 16:
        raise LetheV2Error("session id must be 16 bytes")
    _v3_validate_total(total_chunks)
    master = bytearray(v3_master_key(shared_secret, session_id16, extra_hash))
    try:
        root = bytearray(v3_chain_root(master, session_id16, total_chunks))
        manifest = bytearray(v3_manifest_key(root, session_id16))
        receipt = bytearray(v3_receipt_key(master, session_id16))
        return SessionKeysV3(
            chain_root=root,
            manifest_key=manifest,
            receipt_key=receipt,
            session_id=session_id16,
            total_chunks=total_chunks,
        )
    finally:
        for i in range(len(master)):
            master[i] = 0


def v3_chunk_key(
    chain_state: bytes,
    session_id16: bytes,
    index: int,
    total_chunks: int,
    direction: int = V3_DIR_SENDER_TO_RECEIVER,
) -> bytes:
    if len(bytes(chain_state)) != 32:
        raise FlightError("chain state must be 32 bytes")
    session_id16 = bytes(session_id16)
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    _v3_validate_total(total_chunks)
    if total_chunks < 1:
        raise FlightError("total_chunks must be >= 1 for a chunk key")
    if not is_int(index) or index < 0 or index >= total_chunks:
        raise FlightError("chunk index out of range")
    if direction not in (V3_DIR_SENDER_TO_RECEIVER, V3_DIR_RECEIVER_TO_SENDER):
        raise FlightError("unsupported direction")
    info = (
        V3_CHUNK_DOMAIN
        + be32(index)
        + be32(total_chunks)
        + be32(direction)
    )
    return hkdf_sha256(bytes(chain_state), session_id16, info, 32)


def v3_next_chain_state(
    chain_state: bytes, session_id16: bytes, next_index: int, total_chunks: int
) -> bytes:
    if len(bytes(chain_state)) != 32:
        raise FlightError("chain state must be 32 bytes")
    session_id16 = bytes(session_id16)
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    _v3_validate_total(total_chunks)
    if not is_int(next_index) or next_index < 0 or next_index > total_chunks:
        raise FlightError("next chain index out of range")
    info = V3_NEXT_DOMAIN + be32(next_index) + be32(total_chunks)
    return hkdf_sha256(bytes(chain_state), session_id16, info, 32)


def v3_chain_states(
    chain_root: bytes, session_id16: bytes, total_chunks: int
) -> list[bytes]:
    if len(bytes(chain_root)) != 32:
        raise LetheV2Error("chain root must be 32 bytes")
    _v3_validate_total(total_chunks)
    state = bytes(chain_root)
    states = [state]
    for i in range(total_chunks):
        state = v3_next_chain_state(state, session_id16, i + 1, total_chunks)
        states.append(state)
    return states


def v3_chunk_nonce(session_id16: bytes, index: int) -> bytes:
    session_id16 = bytes(session_id16)
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    if not is_int(index) or index < 0:
        raise FlightError("chunk index must not be negative")
    return session_id16[0:4] + be32(index) + be32(V3_DIR_SENDER_TO_RECEIVER)


def v3_build_aad(
    session_id16: bytes,
    sender_pub: bytes,
    receiver_pub: bytes,
    policy_digest32: bytes,
    filename: str,
    index: int,
    total_chunks: int,
) -> bytes:
    session_id16 = bytes(session_id16)
    sender_pub = bytes(sender_pub)
    receiver_pub = bytes(receiver_pub)
    policy_digest32 = bytes(policy_digest32)
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    if len(sender_pub) != 32 or len(receiver_pub) != 32:
        raise FlightError("sender/receiver public keys must be 32 bytes")
    if len(policy_digest32) != 32:
        raise FlightError("policy digest must be 32 bytes")
    if total_chunks < 0 or index < 0 or index >= total_chunks:
        raise FlightError("invalid chunk index")
    return (
        V3_AAD_DOMAIN
        + session_id16
        + sender_pub
        + receiver_pub
        + policy_digest32
        + filename_hash32(filename)
        + be32(index)
        + be32(total_chunks)
        + be32(V3_DIR_SENDER_TO_RECEIVER)
    )


def v3_manifest_mac(
    manifest_key: bytes,
    session_id16: bytes,
    ciphertext_size: int,
    total_chunks: int,
    ciphertext_digest32: bytes,
) -> bytes:
    session_id16 = bytes(session_id16)
    ciphertext_digest32 = bytes(ciphertext_digest32)
    if len(bytes(manifest_key)) != 32:
        raise FlightError("manifest key must be 32 bytes")
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    if len(ciphertext_digest32) != 32:
        raise FlightError("ciphertext digest must be 32 bytes")
    if not is_int(ciphertext_size) or ciphertext_size < 0:
        raise FlightError("invalid ciphertext size")
    _v3_validate_total(total_chunks)
    message = (
        V3_MANIFEST_DOMAIN
        + session_id16
        + be64(ciphertext_size)
        + be32(total_chunks)
        + ciphertext_digest32
    )
    return hmac.new(bytes(manifest_key), message, hashlib.sha256).digest()


def v3_verify_manifest_mac(
    manifest_key: bytes,
    session_id16: bytes,
    ciphertext_size: int,
    total_chunks: int,
    ciphertext_digest32: bytes,
    expected_mac_hex: str,
) -> bool:
    if not isinstance(expected_mac_hex, str) or not _HEX64.fullmatch(expected_mac_hex):
        return False
    try:
        expected = v3_manifest_mac(
            manifest_key, session_id16, ciphertext_size, total_chunks, ciphertext_digest32
        ).hex()
    except LetheV2Error:
        return False
    return hmac.compare_digest(expected, expected_mac_hex)


def v3_receipt_mac(
    receipt_key: bytes,
    session_id16: bytes,
    manifest_mac_hex: str,
    ciphertext_size: int,
) -> bytes:
    session_id16 = bytes(session_id16)
    if len(bytes(receipt_key)) != 32:
        raise FlightError("receipt key must be 32 bytes")
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    if not isinstance(manifest_mac_hex, str) or not _HEX64.fullmatch(manifest_mac_hex):
        raise FlightError("manifest_mac_hex must be 64 lowercase hex chars")
    if not is_int(ciphertext_size) or ciphertext_size < 0:
        raise FlightError("invalid ciphertext size")
    message = (
        V3_RECEIPT_DOMAIN
        + be32(V3_DIR_RECEIVER_TO_SENDER)
        + session_id16
        + manifest_mac_hex.encode("utf-8")
        + be64(ciphertext_size)
    )
    return hmac.new(bytes(receipt_key), message, hashlib.sha256).digest()


def v3_verify_receipt_mac(
    receipt_key: bytes,
    session_id16: bytes,
    manifest_mac_hex: str,
    ciphertext_size: int,
    expected_mac_hex: str,
) -> bool:
    if not isinstance(expected_mac_hex, str) or not _HEX64.fullmatch(expected_mac_hex):
        return False
    try:
        expected = v3_receipt_mac(
            receipt_key, session_id16, manifest_mac_hex, ciphertext_size
        ).hex()
    except LetheV2Error:
        return False
    return hmac.compare_digest(expected, expected_mac_hex)


def v3_parse_frames(
    ciphertext: bytes, session_id16: bytes, total_chunks: int | None = None
) -> list[FrameV2]:
    """Parse and structurally validate v3 frames (version byte 0x03)."""
    data = bytes(ciphertext)
    session_id16 = bytes(session_id16)
    if len(session_id16) != 16:
        raise FlightError("session id must be 16 bytes")
    frames: list[FrameV2] = []
    pos = 0
    index = 0
    header_len = 1 + GCM_NONCE + 4
    while pos < len(data):
        if len(data) - pos < header_len:
            raise FlightError("truncated frame header")
        version = data[pos]
        if version != V3_FRAME_VERSION:
            raise FlightError("unsupported frame version")
        nonce = data[pos + 1 : pos + 1 + GCM_NONCE]
        expected_nonce = v3_chunk_nonce(session_id16, index)
        if nonce != expected_nonce:
            raise FlightError("frame nonce/index mismatch")
        length = int.from_bytes(data[pos + 13 : pos + 17], "big")
        if length < GCM_TAG + 1 or length > CHUNK + GCM_TAG:
            raise FlightError("invalid frame length prefix")
        end = pos + 17 + length
        if end > len(data):
            raise FlightError("truncated frame body")
        sealed = data[pos + 17 : end]
        raw = data[pos:end]
        frames.append(FrameV2(index=index, nonce=nonce, sealed=sealed, raw=raw))
        pos = end
        index += 1
    if total_chunks is not None:
        _v3_validate_total(total_chunks)
        if len(frames) != total_chunks:
            raise FlightError("chunk count mismatch")
    total = len(frames)
    for i, frame in enumerate(frames):
        plain_len = frame.plaintext_length
        if i < total - 1:
            if plain_len != CHUNK:
                raise FlightError("non-final chunk must be exactly 65536 bytes")
        else:
            if not (1 <= plain_len <= CHUNK):
                raise FlightError("final chunk must be 1..65536 bytes")
    return frames


def v3_seal_bytes(
    plaintext: bytes,
    chain_root: bytes,
    session_id16: bytes,
    sender_pub: bytes,
    receiver_pub: bytes,
    policy_digest32: bytes,
    filename: str,
) -> bytes:
    plaintext = bytes(plaintext)
    session_id16 = bytes(session_id16)
    if len(bytes(chain_root)) != 32:
        raise FlightError("chain root must be 32 bytes")
    total = (len(plaintext) + CHUNK - 1) // CHUNK
    if total > 0xFFFFFFFF:
        raise FlightError("too many chunks")
    out = bytearray()
    state = bytes(chain_root)
    for index in range(total):
        piece = plaintext[index * CHUNK : (index + 1) * CHUNK]
        key = v3_chunk_key(state, session_id16, index, total)
        nonce = v3_chunk_nonce(session_id16, index)
        aad = v3_build_aad(
            session_id16,
            sender_pub,
            receiver_pub,
            policy_digest32,
            filename,
            index,
            total,
        )
        sealed = AESGCM(key).encrypt(nonce, piece, aad)
        if len(sealed) != len(piece) + GCM_TAG:
            raise FlightError("unexpected AEAD output length")
        out += bytes([V3_FRAME_VERSION])
        out += nonce
        out += be32(len(sealed))
        out += sealed
        next_state = v3_next_chain_state(state, session_id16, index + 1, total)
        # Best-effort wipe of mutable copies (state is bytes here).
        state_buf = bytearray(state)
        key_buf = bytearray(key)
        for i in range(len(state_buf)):
            state_buf[i] = 0
        for i in range(len(key_buf)):
            key_buf[i] = 0
        del state_buf, key_buf
        state = next_state
    state = b""
    return bytes(out)


def v3_verify_staged(
    ciphertext: bytes,
    chain_root: bytes,
    session_id16: bytes,
    sender_pub: bytes,
    receiver_pub: bytes,
    policy_digest32: bytes,
    filename: str,
    total_chunks: int | None = None,
) -> dict:
    data = bytes(ciphertext)
    session_id16 = bytes(session_id16)
    if len(bytes(chain_root)) != 32:
        raise FlightError("chain root must be 32 bytes")
    frames = v3_parse_frames(data, session_id16, total_chunks)
    total = len(frames)
    state = bytes(chain_root)
    for frame in frames:
        key = v3_chunk_key(state, session_id16, frame.index, total)
        aad = v3_build_aad(
            session_id16,
            sender_pub,
            receiver_pub,
            policy_digest32,
            filename,
            frame.index,
            total,
        )
        try:
            plaintext = AESGCM(key).decrypt(frame.nonce, frame.sealed, aad)
        except InvalidTag as exc:
            raise FlightError("AEAD authentication failed") from exc
        if len(plaintext) != frame.plaintext_length:
            raise FlightError("chunk length mismatch")
        del plaintext
        state = v3_next_chain_state(state, session_id16, frame.index + 1, total)
    return {
        "chunk_count": total,
        "ciphertext_size": len(data),
        "ciphertext_digest": hashlib.sha256(data).digest(),
    }


def v3_open_bytes(
    ciphertext: bytes,
    chain_root: bytes,
    session_id16: bytes,
    sender_pub: bytes,
    receiver_pub: bytes,
    policy_digest32: bytes,
    filename: str,
    total_chunks: int | None = None,
) -> bytes:
    data = bytes(ciphertext)
    session_id16 = bytes(session_id16)
    v3_verify_staged(
        data,
        chain_root,
        session_id16,
        sender_pub,
        receiver_pub,
        policy_digest32,
        filename,
        total_chunks,
    )
    frames = v3_parse_frames(data, session_id16, total_chunks)
    total = len(frames)
    out = bytearray()
    state = bytes(chain_root)
    for frame in frames:
        key = v3_chunk_key(state, session_id16, frame.index, total)
        aad = v3_build_aad(
            session_id16,
            sender_pub,
            receiver_pub,
            policy_digest32,
            filename,
            frame.index,
            total,
        )
        try:
            plaintext = AESGCM(key).decrypt(frame.nonce, frame.sealed, aad)
        except InvalidTag as exc:
            raise FlightError("AEAD authentication failed") from exc
        out += plaintext
        state = v3_next_chain_state(state, session_id16, frame.index + 1, total)
    return bytes(out)


# ---------------------------------------------------------------------------
# v3 per-tap TERA binding (D-TERA) and signed AOTBC extra round (D-AOTBC)
# ---------------------------------------------------------------------------
def v3_tap_hash(tap: TapMessageV2) -> bytes:
    return hashlib.sha256(tap.canon_v2()).digest()


def make_tap_tera_meta(ring_image: bytes, device_seed: bytes, counter: int) -> dict:
    """Build the signed `meta.tera` object for a v3 tap from a fresh TERA record."""
    ring_image = bytes(ring_image)
    record = create_tera_record(ring_image, device_seed, counter)
    parsed = parse_tera_record(record, ring_image)
    if parsed.counter != counter:
        raise TeraError("TERA counter mismatch")
    return {
        "counter": parsed.counter,
        "ring_hash16": parsed.ring_hash16.hex(),
        "record": b64e(record),
    }


def audit_tap_v3(
    msg: TapMessageV2,
    issuer_pub: bytes,
    now: int,
    expected_receiver: str | None = None,
    replay: TimestampedReplayWindow | None = None,
    expected_tag: str | None = None,
    peer_last_seen_counter: int | None = None,
    peer_pinned_counter: int | None = None,
) -> dict:
    """v3 tap audit: v2 gates plus mandatory verified per-tap TERA proof.

    Hard AOTBC failures (malformed/missing aotbc, attestation false, bounds,
    score/trust mismatch) still raise. A valid score < 0.70 is NOT rejected
    here: it returns low=True so the caller requires the signed extra round.
    TERA record is verified under msg.ring and must satisfy
    counter > peer_last_seen_counter (strict monotonic) and
    counter >= peer_pinned_counter (pin baseline)."""
    if expected_tag is not None and msg.tag != expected_tag:
        raise TapError("unexpected tap tag")
    ring = Ring.unpack(msg.ring)
    if not ring.verify_issuer(issuer_pub):
        raise TapError("issuer seal invalid")
    if not msg.verify():
        raise TapError("device signature invalid")
    if not is_int(now):
        raise TapError("now must be an integer")
    if abs(now - msg.meta["ts"]) > TP_WINDOW:
        raise TapError("tap timestamp outside freshness window")
    if replay is not None and replay.contains(msg.nonce, now):
        raise TapError("replay nonce rejected")
    if msg.meta["sender"] != msg.sender_id:
        raise TapError("sender label mismatch")
    if expected_receiver is not None and msg.meta["receiver"] != expected_receiver:
        raise TapError("receiver label mismatch")
    if "aotbc" not in msg.meta:
        raise TapError("AOTBC fail-closed: meta.aotbc is required")
    score = require_aotbc_gates(msg.meta["aotbc"])
    trust = float(msg.meta["trust_score"])
    if not math.isfinite(trust) or not (0.0 <= trust <= 1.0):
        raise TapError("AOTBC fail-closed: trust_score out of range")
    if abs(score - trust) >= 0.0005:
        raise TapError("AOTBC score does not match trust_score")
    if "tera" not in msg.meta:
        raise TapError("TERA fail-closed: meta.tera is required for v3 taps")
    tera = validate_tap_tera_meta(msg.meta["tera"])
    try:
        record = parse_tera_record(tera["record"], msg.ring)
    except TeraError as exc:
        raise TapError(f"TERA fail-closed: {exc}") from exc
    if record.counter != tera["counter"]:
        raise TapError("TERA fail-closed: meta.tera.counter does not match record counter")
    if record.ring_hash16.hex() != tera["ring_hash16"]:
        raise TapError("TERA fail-closed: meta.tera.ring_hash16 does not match record")
    if peer_last_seen_counter is not None:
        if not is_int(peer_last_seen_counter) or peer_last_seen_counter < 0:
            raise TapError("invalid peer_last_seen_counter")
        if record.counter <= peer_last_seen_counter:
            raise TapError(
                "TERA fail-closed: counter replay/rollback rejected "
                f"({record.counter} <= last seen {peer_last_seen_counter})"
            )
    if peer_pinned_counter is not None:
        if not is_int(peer_pinned_counter) or peer_pinned_counter < 0:
            raise TapError("invalid peer_pinned_counter")
        if record.counter < peer_pinned_counter:
            raise TapError(
                "TERA fail-closed: counter below pinned baseline "
                f"({record.counter} < pinned {peer_pinned_counter})"
            )
    if replay is not None:
        replay.remember(msg.nonce, now)
    return {
        "score": trust,
        "low": trust < AOTBC_MIN,
        "extra_required": trust < AOTBC_MIN,
        "tera_counter": record.counter,
    }


def validate_extra_meta(meta: Any) -> None:
    if not isinstance(meta, dict):
        raise TapError("extra meta must be an object")
    required = {
        "sender",
        "receiver",
        "session",
        "ts",
        "trust_score",
        "aotbc",
        "round",
    }
    if set(meta.keys()) != required:
        raise TapError("extra meta must have exactly sender, receiver, session, ts, trust_score, aotbc, round")
    if not isinstance(meta["sender"], str) or not meta["sender"]:
        raise TapError("extra meta.sender must be a non-empty string")
    if not isinstance(meta["receiver"], str) or not meta["receiver"]:
        raise TapError("extra meta.receiver must be a non-empty string")
    if not isinstance(meta["session"], str) or not _HEX32.fullmatch(meta["session"]):
        raise TapError("extra meta.session must be 32 lowercase hex chars")
    if not is_int(meta["ts"]):
        raise TapError("extra meta.ts must be an integer")
    trust = meta["trust_score"]
    if not is_number(trust) or not math.isfinite(float(trust)):
        raise TapError("extra meta.trust_score must be finite")
    if not (0.0 <= float(trust) <= 1.0):
        raise TapError("extra meta.trust_score out of range")
    round_value = meta["round"]
    if not is_int(round_value) or round_value < 1 or round_value > MAX_EXTRA_ROUNDS:
        raise TapError(f"extra meta.round must be an integer in [1, {MAX_EXTRA_ROUNDS}]")
    score = validate_aotbc(meta["aotbc"])
    if abs(score - float(trust)) >= 0.0005:
        raise TapError("extra AOTBC score does not match trust_score")


@dataclass
class TapExtraV3:
    tag: str
    sender_id: str
    ring: bytes
    extra_nonce: bytes
    extra_challenge: bytes
    tap1_hash: bytes
    tap2_hash: bytes
    meta: dict
    signature: bytes = b""
    version: int = EXTRA_VERSION

    def __post_init__(self) -> None:
        self.ring = bytes(self.ring)
        self.extra_nonce = bytes(self.extra_nonce)
        self.extra_challenge = bytes(self.extra_challenge)
        self.tap1_hash = bytes(self.tap1_hash)
        self.tap2_hash = bytes(self.tap2_hash)
        self.signature = bytes(self.signature)
        if not is_int(self.version) or self.version != EXTRA_VERSION:
            raise TapError("unsupported tap_extra version")
        if self.tag != TAP_EXTRA_TAG:
            raise TapError("unknown tap_extra tag")
        if not isinstance(self.sender_id, str) or not self.sender_id:
            raise TapError("extra sender_id must be a non-empty string")
        if len(self.ring) != RING_SIZE:
            raise TapError("extra ring must be 128 bytes")
        if len(self.extra_nonce) != 16:
            raise TapError("extra_nonce must be 16 bytes")
        if len(self.extra_challenge) != 32:
            raise TapError("extra_challenge must be 32 bytes")
        if len(self.tap1_hash) != 32 or len(self.tap2_hash) != 32:
            raise TapError("tap1_hash/tap2_hash must be 32 bytes")
        if self.signature and len(self.signature) != 64:
            raise TapError("extra signature must be 64 bytes")
        validate_extra_meta(self.meta)
        if self.meta["sender"] != self.sender_id:
            raise TapError("extra meta.sender must equal sender_id")

    def canon_extra(self) -> bytes:
        out = bytearray()
        out += EXTRA_DOMAIN
        out += b"\x00"
        out += lp(self.tag.encode("utf-8"))
        out += lp(self.sender_id.encode("utf-8"))
        out += self.ring
        out += self.extra_nonce
        out += self.extra_challenge
        out += self.tap1_hash
        out += self.tap2_hash
        out += lp(python_json(self.meta).encode("utf-8"))
        return bytes(out)

    def sign(self, device_seed: bytes) -> bytes:
        self.signature = ed_sign(device_seed, self.canon_extra())
        return self.signature

    def verify(self, device_pub: bytes | None = None) -> bool:
        if device_pub is None:
            device_pub = Ring.unpack(self.ring).device_pub
        if len(self.signature) != 64:
            return False
        return ed_verify(device_pub, self.signature, self.canon_extra())

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "tag": self.tag,
            "sender_id": self.sender_id,
            "ring": b64e(self.ring),
            "extra_nonce": b64e(self.extra_nonce),
            "extra_challenge": b64e(self.extra_challenge),
            "tap1_hash": b64e(self.tap1_hash),
            "tap2_hash": b64e(self.tap2_hash),
            "meta": self.meta,
            "signature": b64e(self.signature),
        }

    def to_json(self) -> str:
        return python_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Any) -> "TapExtraV3":
        if not isinstance(data, dict):
            raise TapError("tap_extra transport must be a JSON object")
        required = {
            "version",
            "tag",
            "sender_id",
            "ring",
            "extra_nonce",
            "extra_challenge",
            "tap1_hash",
            "tap2_hash",
            "meta",
            "signature",
        }
        if set(data.keys()) != required:
            raise TapError("tap_extra transport has missing or unknown fields")
        if not is_int(data["version"]) or data["version"] != EXTRA_VERSION:
            raise TapError("unsupported tap_extra version")
        if data["tag"] != TAP_EXTRA_TAG:
            raise TapError("unknown tap_extra tag")
        for field in (
            "ring",
            "extra_nonce",
            "extra_challenge",
            "tap1_hash",
            "tap2_hash",
            "signature",
        ):
            if not isinstance(data[field], str):
                raise TapError(f"tap_extra.{field} must be base64")
        try:
            ring = b64d(data["ring"])
            nonce = b64d(data["extra_nonce"])
            challenge = b64d(data["extra_challenge"])
            tap1_hash = b64d(data["tap1_hash"])
            tap2_hash = b64d(data["tap2_hash"])
            signature = b64d(data["signature"])
        except LetheV2Error as exc:
            raise TapError(f"malformed tap_extra base64: {exc}") from exc
        return cls(
            tag=data["tag"],
            sender_id=data["sender_id"],
            ring=ring,
            extra_nonce=nonce,
            extra_challenge=challenge,
            tap1_hash=tap1_hash,
            tap2_hash=tap2_hash,
            meta=data["meta"],
            signature=signature,
            version=data["version"],
        )

    @classmethod
    def from_json(cls, text: str | bytes) -> "TapExtraV3":
        try:
            data = strict_json_loads(text)
        except TapError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise TapError(f"malformed tap_extra JSON: {exc}") from exc
        return cls.from_dict(data)


def sign_tap_extra(
    sender_id: str,
    ring_image: bytes,
    extra_nonce: bytes,
    extra_challenge: bytes,
    tap1_hash: bytes,
    tap2_hash: bytes,
    meta: dict,
    device_seed: bytes,
) -> TapExtraV3:
    extra = TapExtraV3(
        tag=TAP_EXTRA_TAG,
        sender_id=sender_id,
        ring=ring_image,
        extra_nonce=extra_nonce,
        extra_challenge=extra_challenge,
        tap1_hash=tap1_hash,
        tap2_hash=tap2_hash,
        meta=meta,
        signature=b"",
    )
    extra.sign(device_seed)
    return extra


def audit_tap_extra(
    extra: TapExtraV3,
    issuer_pub: bytes,
    now: int,
    expected_receiver: str,
    expected_challenge: bytes,
    expected_round: int,
    tap1: TapMessageV2,
    tap2: TapMessageV2,
    expected_ring: bytes | None = None,
    for_tap: str | None = None,
    replay: TimestampedReplayWindow | None = None,
) -> dict:
    """Verify a signed TapExtra bound to fresh challenge/nonce/tap hashes.

    Hard AOTBC failures raise. Score < 0.70 is accepted only when another round
    remains (round < MAX_EXTRA_ROUNDS, retry_required=True); at the final round
    it raises fail-closed. Nonce is remembered only after all checks pass."""
    if extra.tag != TAP_EXTRA_TAG or extra.version != EXTRA_VERSION:
        raise TapError("unexpected tap_extra tag/version")
    ring = Ring.unpack(extra.ring)
    if not ring.verify_issuer(issuer_pub):
        raise TapError("extra ring issuer seal invalid")
    if expected_ring is not None and extra.ring != bytes(expected_ring):
        raise TapError("extra ring does not match expected peer ring")
    if not extra.verify():
        raise TapError("extra device signature invalid")
    if for_tap == "tap1":
        if extra.ring != tap1.ring or extra.sender_id != tap1.sender_id:
            raise TapError("extra signer is not the Tap1 owner")
    elif for_tap == "tap2":
        if extra.ring != tap2.ring or extra.sender_id != tap2.sender_id:
            raise TapError("extra signer is not the Tap2 owner")
    elif for_tap is not None:
        raise TapError("invalid for_tap selector")
    if not is_int(now):
        raise TapError("now must be an integer")
    if abs(now - extra.meta["ts"]) > TP_WINDOW:
        raise TapError("tap_extra timestamp outside freshness window")
    if replay is not None and replay.contains(extra.extra_nonce, now):
        raise TapError("tap_extra replay nonce rejected")
    meta = extra.meta
    if meta["sender"] != extra.sender_id:
        raise TapError("extra sender label mismatch")
    if meta["receiver"] != expected_receiver:
        raise TapError("extra receiver label mismatch")
    if meta["session"] != tap1.meta["session"] or meta["session"] != tap2.meta["session"]:
        raise TapError("extra session mismatch")
    if not is_int(expected_round) or meta["round"] != expected_round:
        raise TapError("extra round mismatch")
    if bytes(extra.extra_challenge) != bytes(expected_challenge):
        raise TapError("extra challenge mismatch -- stale or replayed challenge")
    if extra.tap1_hash != v3_tap_hash(tap1):
        raise TapError("extra tap1 transcript hash mismatch")
    if extra.tap2_hash != v3_tap_hash(tap2):
        raise TapError("extra tap2 transcript hash mismatch")
    score = require_aotbc_gates(meta["aotbc"])
    trust = float(meta["trust_score"])
    if not math.isfinite(trust) or abs(score - trust) >= 0.0005:
        raise TapError("extra AOTBC score does not match trust_score")
    if score < EXTRA_MIN and expected_round >= MAX_EXTRA_ROUNDS:
        raise TapError(
            "AOTBC extra fail-closed: score below 0.70 after max extra rounds"
        )
    if replay is not None:
        replay.remember(extra.extra_nonce, now)
    return {
        "score": score,
        "passed": score >= EXTRA_MIN,
        "retry_required": score < EXTRA_MIN,
        "round": expected_round,
        "max_extra_rounds": MAX_EXTRA_ROUNDS,
    }


class TimestampedReplayWindow:
    """Replay cache mirroring the Android hardening: 60 s window, cap 4096.

    Entries are pruned only by age. If the cache is full of still-fresh nonces
    a new nonce raises TapError (fail closed) instead of evicting a live one.
    """

    def __init__(
        self,
        window: int = TP_WINDOW,
        capacity: int = 4096,
        clock: int = 0,
    ) -> None:
        self.window = window
        self.capacity = capacity
        self.clock = clock
        self._seen: dict[bytes, int] = {}

    def prune(self, now: int) -> None:
        for nonce in [n for n, ts in self._seen.items() if now - ts > self.window]:
            del self._seen[nonce]

    def contains(self, nonce: bytes, now: int | None = None) -> bool:
        self.prune(self.clock if now is None else now)
        return bytes(nonce) in self._seen

    def remember(self, nonce: bytes, now: int | None = None) -> None:
        t = self.clock if now is None else now
        self.prune(t)
        nonce = bytes(nonce)
        if nonce in self._seen:
            return
        if len(self._seen) >= self.capacity:
            raise TapError("replay cache full -- failing closed")
        self._seen[nonce] = t

    @property
    def entries(self) -> dict[bytes, int]:
        return dict(self._seen)


__all__ = [
    "PROTOCOL_VERSION",
    "AOTBC_MIN",
    "TP_WINDOW",
    "CHUNK",
    "GCM_NONCE",
    "GCM_TAG",
    "RING_SIZE",
    "TERA_RECORD_SIZE",
    "CORDE_ITERATIONS",
    "TAP_DOMAIN",
    "RESPONSE_DOMAIN",
    "MASTER_DOMAIN",
    "MANIFEST_DOMAIN",
    "RECEIPT_DOMAIN",
    "FSKE_DOMAIN",
    "AAD_DOMAIN",
    "POLICY_DOMAIN",
    "PCCP_DOMAIN",
    "TERA_DOMAIN",
    "TEST_ISSUER_SEED",
    "TEST_ISSUER_PUBLIC",
    "LetheV2Error",
    "TapError",
    "FlightError",
    "PolicyError",
    "TeraError",
    "CordeError",
    "python_json",
    "strict_json_loads",
    "be32",
    "be64",
    "lp",
    "b64e",
    "b64d",
    "round3",
    "clamp",
    "ed_public",
    "ed_sign",
    "ed_verify",
    "x25519_public",
    "x25519_shared",
    "hkdf_sha256",
    "Ring",
    "provision_ring",
    "aotbc_score",
    "validate_aotbc",
    "validate_tap_meta",
    "TapMessageV2",
    "sign_tap_message",
    "canonical_response",
    "make_response",
    "verify_response",
    "ReplayWindow",
    "audit_tap",
    "SessionKeysV2",
    "derive_session_keys",
    "chunk_key",
    "filename_hash32",
    "chunk_nonce",
    "build_aad",
    "FrameV2",
    "parse_frames",
    "seal_bytes",
    "verify_staged",
    "open_bytes",
    "manifest_mac",
    "verify_manifest_mac",
    "receipt_mac",
    "verify_receipt_mac",
    "PolicyV2",
    "policy_set_canonical",
    "policy_digest",
    "EnvelopeV2",
    "seal_envelope",
    "select_policy",
    "enforce_policy",
    "PccpV2",
    "tera_ring_hash16",
    "tera_preimage",
    "create_tera_record",
    "TeraRecord",
    "parse_tera_record",
    "tera_increment",
    "tera_self_attest",
    "tera_verify_peer_pin",
    "corde_hash",
    "PinVaultState",
    "create_pin_vault",
    "EXTRA_DOMAIN",
    "EXTRA_TRANSCRIPT_DOMAIN",
    "V3_MASTER_EXTRA_DOMAIN",
    "TAP_EXTRA_TAG",
    "MAX_EXTRA_ROUNDS",
    "EXTRA_MIN",
    "require_aotbc_gates",
    "validate_tap_tera_meta",
    "v3_master_key",
    "v3_extra_transcript_hash",
    "v3_tap_hash",
    "make_tap_tera_meta",
    "audit_tap_v3",
    "validate_extra_meta",
    "TapExtraV3",
    "sign_tap_extra",
    "audit_tap_extra",
]
