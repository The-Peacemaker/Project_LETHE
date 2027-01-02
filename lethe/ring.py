"""Phase 2: Ring Initialisation (NTAG215) -- the ring is a key, not a container.

Exactly four fields are written to the (approximately) 504 usable bytes of an
NTAG215 tag, here serialised to 128 bytes:

  Owner ID           |  16 bytes | UUID for this ring
  Device Public Key  |  32 bytes | ed25519 public key
  Recovery Code Hash |  16 bytes | SHA256(recovery_code)[:16]
  Signature          |  64 bytes | issuer's ed25519 signature (ed25519 sigs are 64)

The signature binds owner_id + device_pub + recovery_hash under a long-lived
"LETHE issuer" key (the provisioning authority). Any reader with the issuer
public key can verify the ring was genuinely manufactured by LETHE. A stolen
ring still cannot authenticate: finishing the protocol requires signing a
challenge with the device private key, which never leaves the keystore.
"""

import hashlib
import os
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from lethe.identity import DeviceIdentity

RAW = serialization.Encoding.Raw

RING_MAX_BYTES = 504                     # NTAG215 usable payload
OWNER = 16
DEVPUB = 32
REC = 16
SIG = 64
LAYOUT = f"!{OWNER}s{DEVPUB}s{REC}s{SIG}s"   # 128 bytes packed

# The LETHE issuing authority (the factory provisioning laptop).
# Trust split: verifiers need ONLY the public half. `issuer.key` is touched
# solely by provision_ring(); every other path -- including verification on a
# receiving device -- uses `issuer.pub`.
#
# NON-PRODUCTION TEST FIXTURE: the `lethe/issuer.key` committed to this
# reference repository is a public, deterministic test issuer seed (derived
# from SHA-256("LETHE Python reference NON-PRODUCTION test issuer fixture v1"),
# seed dcb41693...beff, public c862a1b8...389c). It exists only so a fresh
# checkout runs the Python reference self-tests/attacks reproducibly. It is
# NOT a production secret and must never be used to provision real rings;
# real deployments generate their own offline issuer keypair and ship only the
# public half. Persistence means rings provisioned in one run verify in later
# runs on any machine holding the same public key.
_ISSUER_DIR = os.path.dirname(os.path.abspath(__file__))
_ISSUER_PRIV_PATH = os.path.join(_ISSUER_DIR, "issuer.key")
_ISSUER_PUB_PATH = os.path.join(_ISSUER_DIR, "issuer.pub")


class RingError(Exception):
    pass


def _pub_bytes(key):
    return key.public_key().public_bytes(RAW, serialization.PublicFormat.Raw)


def _read_pinned_pub():
    if not os.path.exists(_ISSUER_PUB_PATH):
        return None
    with open(_ISSUER_PUB_PATH, "rb") as f:
        pub = f.read()
    if len(pub) != 32:
        raise RingError(f"issuer.pub must be 32 bytes, got {len(pub)}")
    return pub


def _assert_matches_pub(key):
    pinned = _read_pinned_pub()
    if pinned is None:
        return
    derived = _pub_bytes(key)
    if derived != pinned:
        raise RingError(
            "issuer.key does not match pinned issuer.pub; refusing to "
            "overwrite the shipped public key "
            f"(issuer.pub={pinned.hex()[:16]}..., derived={derived.hex()[:16]}...)"
        )


def _load_issuer_priv():
    """Private half -- provisioning only. Never import this elsewhere.

    Never silently mints a replacement issuer when a pinned `issuer.pub`
    exists: that would invalidate every shipped ring and desync ISSUER_PUB
    (already imported by callers) from the newly generated key.
    """
    if os.path.exists(_ISSUER_PRIV_PATH):
        with open(_ISSUER_PRIV_PATH, "rb") as f:
            raw = f.read()
        if len(raw) != 32:
            raise RingError(f"issuer.key must be 32 bytes, got {len(raw)}")
        key = Ed25519PrivateKey.from_private_bytes(raw)
        _assert_matches_pub(key)
        return key
    if os.path.exists(_ISSUER_PUB_PATH):
        raise RingError(
            "issuer.key is missing while issuer.pub is pinned; refusing to "
            "generate a new issuer keypair that would invalidate shipped "
            "rings. Restore the matching issuer.key (or deliberately remove "
            "issuer.pub to initialise a brand-new test issuer)."
        )
    key = Ed25519PrivateKey.generate()
    with open(_ISSUER_PRIV_PATH, "wb") as f:
        f.write(key.private_bytes(RAW, serialization.PrivateFormat.Raw,
                                  serialization.NoEncryption()))
    try:
        os.chmod(_ISSUER_PRIV_PATH, 0o600)
    except OSError:
        pass
    _write_issuer_pub(key)
    return key


def _write_issuer_pub(key):
    """Write the public half only if absent or identical; never overwrite."""
    pub = _pub_bytes(key)
    pinned = _read_pinned_pub()
    if pinned is not None:
        if pinned != pub:
            raise RingError(
                "refusing to overwrite existing issuer.pub with a different "
                f"public key (pinned={pinned.hex()[:16]}..., "
                f"derived={pub.hex()[:16]}...)"
            )
        return
    with open(_ISSUER_PUB_PATH, "wb") as f:
        f.write(pub)


def _load_issuer_pub() -> bytes:
    """Public half -- the only issuer material a verifying device needs."""
    pinned = _read_pinned_pub()
    if pinned is not None:
        # If the private half is present too, fail clearly on mismatch
        # instead of letting provisioning silently fork the trust root.
        if os.path.exists(_ISSUER_PRIV_PATH):
            with open(_ISSUER_PRIV_PATH, "rb") as f:
                raw = f.read()
            if len(raw) != 32:
                raise RingError(f"issuer.key must be 32 bytes, got {len(raw)}")
            key = Ed25519PrivateKey.from_private_bytes(raw)
            _assert_matches_pub(key)
        return pinned
    if os.path.exists(_ISSUER_PRIV_PATH):
        with open(_ISSUER_PRIV_PATH, "rb") as f:
            raw = f.read()
        if len(raw) != 32:
            raise RingError(f"issuer.key must be 32 bytes, got {len(raw)}")
        key = Ed25519PrivateKey.from_private_bytes(raw)
    else:
        key = _load_issuer_priv()   # first run ever: create the pair
    _write_issuer_pub(key)          # pin the public half for clones/verifiers
    return _pub_bytes(key)


ISSUER_PUB = _load_issuer_pub()


def _issuer_verifier():
    return Ed25519PublicKey.from_public_bytes(ISSUER_PUB)


class Ring:
    """A portable root of trust: the compressed NTAG215 payload."""

    __slots__ = ("owner_id", "device_pub", "recovery_hash", "signature")

    def __init__(self, owner_id, device_pub, recovery_hash, signature):
        if len(owner_id) != OWNER:
            raise RingError(f"Owner ID must be {OWNER} bytes")
        if len(device_pub) != DEVPUB:
            raise RingError("Device public key must be 32 bytes (ed25519)")
        if len(recovery_hash) != REC:
            raise RingError("Recovery code hash must be 16 bytes")
        if len(signature) != SIG:
            raise RingError("Signature must be 64 bytes (ed25519)")
        self.owner_id = owner_id
        self.device_pub = device_pub
        self.recovery_hash = recovery_hash
        self.signature = signature

    # ------------------------------------------------------------- bytes
    def pack(self) -> bytes:
        """128-byte payload -- comfortably inside the 504-byte NTAG215 area."""
        return struct.pack(LAYOUT, self.owner_id, self.device_pub,
                           self.recovery_hash, self.signature)

    @staticmethod
    def unpack(blob: bytes) -> "Ring":
        if blob is None or len(blob) > RING_MAX_BYTES:
            raise RingError(f"payload is not a valid NTAG215 image ({len(blob) or 0} bytes)")
        if len(blob) < struct.calcsize(LAYOUT):
            raise RingError("truncated ring image")
        a, b, c, d = struct.unpack(LAYOUT, blob[:struct.calcsize(LAYOUT)])
        return Ring(a, b, c, d)

    @property
    def size_bytes(self) -> int:
        return len(self.pack())

    # --------------------------------------------------------- attestation
    def _canon(self) -> bytes:
        return self.owner_id + self.device_pub + self.recovery_hash

    def verify(self, issuer_pub: bytes = ISSUER_PUB) -> bool:
        """True iff `issuer` genuinely manufactured this ring."""
        try:
            Ed25519PublicKey.from_public_bytes(issuer_pub).verify(
                self.signature, self._canon())
            return True
        except Exception:
            return False

    @staticmethod
    def short(pub: bytes) -> str:
        return pub.hex()[:8] + "..."


def provision_ring(device: DeviceIdentity, recovery_code: str,
                   issuer_priv: bytes = None) -> Ring:
    """Provision a ring for `device` (run once, via the factory laptop or an NFC phone).

    Signature = issuer.sign(owner_id || device_pub || recovery_hash).
    The issuer private key is loaded here and only here.
    """
    owner_id = os.urandom(16)
    recovery_hash = hashlib.sha256(recovery_code.encode()).digest()[:REC]
    canon = owner_id + device.public + recovery_hash
    if issuer_priv is None:
        issuer_priv = _load_issuer_priv().private_bytes(
            RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    sig = Ed25519PrivateKey.from_private_bytes(issuer_priv).sign(canon)
    return Ring(owner_id, device.public, recovery_hash, sig)