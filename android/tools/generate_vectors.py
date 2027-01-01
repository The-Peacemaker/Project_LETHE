#!/usr/bin/env python3
"""Generate the deterministic LETHE v1 reference test vectors.

All key material in this file and in tools/vectors/lethe_vectors.json is a
PUBLIC TEST FIXTURE. None of it is secret and none of it may be used to
protect real data.

The generator is deliberately self-contained: it does not import the upstream
``lethe`` package under ``_reference``.  Instead it reproduces the exact byte
layouts of the reference core (Ed25519, ring image, tap canon, X25519 + HKDF,
AES-256-GCM frames, PCCP envelope, KeySlot) from fixed inputs.  Run
``python tools/check_reference.py`` to cross-check this file against the
upstream Python implementation.

Usage:
    python tools/generate_vectors.py
    python tools/generate_vectors.py --output some/other/file.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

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

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "tools" / "vectors" / "lethe_vectors.json"
SCHEMA_VERSION = 1


# ---------------------------------------------------------------------------
# Fixed fixtures -- public, test-only
#
# Seeds/keys are SHA-256(label) so that the derivation is reproducible and
# "nothing up my sleeve".  The labels are frozen; changing one changes every
# dependent vector.  Nonces, session id, challenges and timestamps are plain
# literal patterns chosen for readability.
# ---------------------------------------------------------------------------
def _label(label: str) -> bytes:
    return hashlib.sha256(label.encode("utf-8")).digest()


SENDER_ED25519_SEED = _label("LETHE test vector v1: ed25519 sender identity seed")
RECEIVER_ED25519_SEED = _label("LETHE test vector v1: ed25519 receiver identity seed")
ISSUER_ED25519_SEED = _label("LETHE test vector v1: ed25519 issuer seed")
SENDER_X25519_PRIV = _label("LETHE test vector v1: x25519 sender ephemeral private key")
RECEIVER_X25519_PRIV = _label("LETHE test vector v1: x25519 receiver ephemeral private key")
SENDER_OWNER_ID = _label("LETHE test vector v1: sender ring owner id")[:16]
RECEIVER_OWNER_ID = _label("LETHE test vector v1: receiver ring owner id")[:16]

SENDER_ID = "sender-a"
RECEIVER_ID = "receiver-b"
SENDER_RECOVERY_CODE = "LETHE-TEST-RECOVERY-CODE-sender-v1"
RECEIVER_RECOVERY_CODE = "LETHE-TEST-RECOVERY-CODE-receiver-v1"

ED25519_MESSAGE = b"LETHE test vector: ed25519 signature (v1)"

SESSION_ID = bytes.fromhex("00112233445566778899aabbccddeeff")  # 16 bytes
TAP1_NONCE = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
TAP2_NONCE = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
TAP_CHALLENGE = bytes.fromhex(
    "202122232425262728292a2b2c2d2e2f"
    "303132333435363738393a3b3c3d3e3f"
)
TAP1_TS = 1767225600  # 2026-01-01T00:00:00Z
TAP2_TS = 1767225605  # 2026-01-01T00:00:05Z

HKDF_INFO = b"LETHE:AES256-GCM:v1"

# AES-256-GCM flight
FLIGHT_CHUNK_SIZE = 64 * 1024
FLIGHT_PLAINTEXT_LENGTH = 70_000
FLIGHT_PLAINTEXT_LABEL = "LETHE reference flight plaintext v1 rev2"
FLIGHT_NONCES = [
    bytes.fromhex("000102030405060708090a0b"),
    bytes.fromhex("0c0d0e0f1011121314151617"),
]

# PCCP
PCCP_FILENAME = "Mission.enc"
PCCP_POLICY = {
    "max_views": 1,
    "expires_at": 1767312000,  # 2026-01-02T00:00:00Z
    "recipient": "officer-bravo",
    "destruction": "cryptographic_erasure",
    "note": "LETHE reference test vector -- not a real package",
}

# KeySlot
KEYSLOT_MAGIC = 0x4C45544845  # "LETHE" in the low 5 bytes of a uint64
KEYSLOT_HEADER = struct.Struct(">QIQQII")  # 36 bytes: see docs, comment in src differs
KEYSLOT_CREATED = 1767225600
KEYSLOT_EXPIRES_AT = 1798761600  # 2027-01-01T00:00:00Z
KEYSLOT_MAX_VIEWS = 3
KEYSLOT_VIEWS = 0
KEYSLOT_KEY_LEN = 32


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ed_public(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def ed_sign(seed: bytes, message: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def x_public(private_key: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(private_key).public_key().public_bytes_raw()


def x_shared(private_key: bytes, peer_public: bytes) -> bytes:
    peer = X25519PublicKey.from_public_bytes(peer_public)
    return X25519PrivateKey.from_private_bytes(private_key).exchange(peer)


def hkdf_aes_key(shared_secret: bytes, session_id: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=session_id,
        info=HKDF_INFO,
    )
    return hkdf.derive(shared_secret)


def build_ring(
    device_identity: str,
    owner_id: bytes,
    device_public: bytes,
    recovery_code: str,
) -> dict:
    """Reproduce lethe.ring.provision_ring() with fixed inputs."""
    recovery_hash = hashlib.sha256(recovery_code.encode("utf-8")).digest()[:16]
    preimage = owner_id + device_public + recovery_hash
    signature = ed_sign(ISSUER_ED25519_SEED, preimage)
    image = owner_id + device_public + recovery_hash + signature
    assert len(image) == 128, "ring image must be exactly 128 bytes"
    return {
        "device_identity": device_identity,
        "owner_id_hex": owner_id.hex(),
        "device_public_key_hex": device_public.hex(),
        "recovery_code_utf8": recovery_code,
        "recovery_hash_hex": recovery_hash.hex(),
        "issuer_signature_preimage_hex": preimage.hex(),
        "issuer_signature_hex": signature.hex(),
        "issuer_signature_base64": b64(signature),
        "ring_image_hex": image.hex(),
        "ring_image_base64": b64(image),
        "ring_image_length": len(image),
        "layout": [
            {"name": "owner_id", "offset": 0, "length": 16},
            {"name": "device_public_key", "offset": 16, "length": 32},
            {"name": "recovery_hash", "offset": 48, "length": 16},
            {"name": "issuer_signature", "offset": 64, "length": 64},
        ],
    }


def tap_canon(
    tag: str,
    sender_id: str,
    ring_image: bytes,
    eph_pub: bytes,
    nonce: bytes,
    challenge: bytes,
    meta: dict,
    response: bytes | None = None,
) -> tuple[bytes, list[dict], str]:
    """Reproduce TapMessage.canon() and describe every byte of it."""
    meta_json = json.dumps(meta, sort_keys=True)
    parts: list[tuple[str, bytes]] = [
        ("tag", tag.encode("utf-8")),
        ("sender_id", sender_id.encode("utf-8")),
        ("ring_image", ring_image),
        ("eph_pub", eph_pub),
        ("nonce", nonce),
        ("challenge", challenge),
        ("meta_json", meta_json.encode("utf-8")),
    ]
    if response is not None:
        parts.append(("response", response))

    text_names = {"tag", "sender_id", "meta_json"}
    described: list[dict] = []
    offset = 0
    for name, raw in parts:
        entry: dict = {
            "name": name,
            "offset": offset,
            "byte_length": len(raw),
            "encoding": "utf8" if name in text_names else "hex",
        }
        if name in text_names:
            entry["utf8"] = raw.decode("utf-8")
        else:
            entry["hex"] = raw.hex()
        described.append(entry)
        offset += len(raw)
    return b"".join(raw for _, raw in parts), described, meta_json


def flight_plaintext(length: int = FLIGHT_PLAINTEXT_LENGTH) -> bytes:
    """Deterministic plaintext: SHA-256(label || uint32_be(counter)), counter from 0."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(
            FLIGHT_PLAINTEXT_LABEL.encode("utf-8") + counter.to_bytes(4, "big")
        ).digest()
        counter += 1
    return bytes(out[:length])


def build_ed25519() -> tuple[dict, dict]:
    seed = SENDER_ED25519_SEED
    public = ed_public(seed)
    signature = ed_sign(seed, ED25519_MESSAGE)
    Ed25519PublicKey.from_public_bytes(public).verify(signature, ED25519_MESSAGE)
    vector = {
        "description": "Ed25519 signature by the sender device identity over a fixed message.",
        "private_key_seed_hex": seed.hex(),
        "private_key_seed_base64": b64(seed),
        "public_key_hex": public.hex(),
        "public_key_base64": b64(public),
        "message_utf8": ED25519_MESSAGE.decode("utf-8"),
        "message_hex": ED25519_MESSAGE.hex(),
        "message_base64": b64(ED25519_MESSAGE),
        "signature_hex": signature.hex(),
        "signature_base64": b64(signature),
    }

    # Independent public check: RFC 8032 section 7.1, TEST 1 (empty message).
    rfc_seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    rfc_public = ed_public(rfc_seed)
    rfc_sig = ed_sign(rfc_seed, b"")
    assert rfc_public.hex() == (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    Ed25519PublicKey.from_public_bytes(rfc_public).verify(rfc_sig, b"")
    rfc = {
        "source": "RFC 8032 section 7.1, TEST 1 (empty message)",
        "private_key_seed_hex": rfc_seed.hex(),
        "public_key_hex": rfc_public.hex(),
        "message_hex": "",
        "signature_hex": rfc_sig.hex(),
    }
    return vector, rfc


def build_device_identities() -> dict:
    """Both device identity seeds, so Tap2's signer can be reproduced too."""
    entries = {}
    for name, seed, fixture_label in (
        (
            "sender",
            SENDER_ED25519_SEED,
            "LETHE test vector v1: ed25519 sender identity seed",
        ),
        (
            "receiver",
            RECEIVER_ED25519_SEED,
            "LETHE test vector v1: ed25519 receiver identity seed",
        ),
    ):
        public = ed_public(seed)
        entries[name] = {
            "private_key_seed_hex": seed.hex(),
            "private_key_seed_base64": b64(seed),
            "public_key_hex": public.hex(),
            "public_key_base64": b64(public),
            "seed_derivation_label_utf8": fixture_label,
        }
    assert entries["sender"]["public_key_hex"] == ed_public(SENDER_ED25519_SEED).hex()
    return entries


def build_rings() -> tuple[dict, dict, dict, bytes, bytes]:
    sender_pub = ed_public(SENDER_ED25519_SEED)
    receiver_pub = ed_public(RECEIVER_ED25519_SEED)
    issuer_pub = ed_public(ISSUER_ED25519_SEED)

    sender_ring = build_ring("sender", SENDER_OWNER_ID, sender_pub, SENDER_RECOVERY_CODE)
    receiver_ring = build_ring(
        "receiver", RECEIVER_OWNER_ID, receiver_pub, RECEIVER_RECOVERY_CODE
    )

    # Verify both ring images with the issuer public key (reference attestation).
    for ring in (sender_ring, receiver_ring):
        image = bytes.fromhex(ring["ring_image_hex"])
        sig = bytes.fromhex(ring["issuer_signature_hex"])
        preimage = bytes.fromhex(ring["issuer_signature_preimage_hex"])
        assert image == preimage + sig
        Ed25519PublicKey.from_public_bytes(issuer_pub).verify(sig, preimage)

    section = {
        "issuer": {
            "description": "Factory provisioning authority (test-only key).",
            "private_key_seed_hex": ISSUER_ED25519_SEED.hex(),
            "private_key_seed_base64": b64(ISSUER_ED25519_SEED),
            "public_key_hex": issuer_pub.hex(),
            "public_key_base64": b64(issuer_pub),
        },
        "sender_ring": sender_ring,
        "receiver_ring": receiver_ring,
    }
    return (
        section,
        sender_ring,
        receiver_ring,
        bytes.fromhex(sender_ring["ring_image_hex"]),
        bytes.fromhex(receiver_ring["ring_image_hex"]),
    )


def build_taps(
    sender_ring_image: bytes,
    receiver_ring_image: bytes,
    sender_eph_pub: bytes,
    receiver_eph_pub: bytes,
) -> dict:
    session_hex = SESSION_ID.hex()

    # ---- Tap1: sender -> receiver -------------------------------------
    meta1 = {
        "receiver": RECEIVER_ID,
        "sender": SENDER_ID,
        "session": session_hex,
        "ts": TAP1_TS,
        "trust_score": 1.0,
    }
    canon1, parts1, meta1_json = tap_canon(
        "tap1",
        SENDER_ID,
        sender_ring_image,
        sender_eph_pub,
        TAP1_NONCE,
        TAP_CHALLENGE,
        meta1,
    )
    sig1 = ed_sign(SENDER_ED25519_SEED, canon1)
    Ed25519PublicKey.from_public_bytes(ed_public(SENDER_ED25519_SEED)).verify(sig1, canon1)
    transport1 = {
        "tag": "tap1",
        "sender_id": SENDER_ID,
        "ring": b64(sender_ring_image),
        "eph_pub": b64(sender_eph_pub),
        "nonce": b64(TAP1_NONCE),
        "challenge": b64(TAP_CHALLENGE),
        "meta": meta1,
        "signature": b64(sig1),
        "response": None,
    }
    tap1 = {
        "description": "Sender's first tap. response is absent from canon() and null in to_dict().",
        "tag": "tap1",
        "sender_id": SENDER_ID,
        "signer_identity": "sender",
        "ring_identity": "sender",
        "ring_image_hex": sender_ring_image.hex(),
        "eph_pub_hex": sender_eph_pub.hex(),
        "nonce_hex": TAP1_NONCE.hex(),
        "challenge_hex": TAP_CHALLENGE.hex(),
        "meta": meta1,
        "meta_canonical_json_utf8": meta1_json,
        "canonical_parts": parts1,
        "canonical_bytes_hex": canon1.hex(),
        "canonical_bytes_base64": b64(canon1),
        "canonical_bytes_length": len(canon1),
        "canonical_sha256_hex": sha256_hex(canon1),
        "signature_hex": sig1.hex(),
        "signature_base64": b64(sig1),
        "response_hex": None,
        "response_base64": None,
        "transport_dict": transport1,
        "transport_json_default_dumps": json.dumps(transport1),
    }

    # ---- Tap2: receiver -> sender -------------------------------------
    response = ed_sign(RECEIVER_ED25519_SEED, TAP_CHALLENGE)
    meta2 = {
        "sender": RECEIVER_ID,
        "receiver": SENDER_ID,
        "session": session_hex,
        "ts": TAP2_TS,
        "trust_score": 1.0,
    }
    canon2, parts2, meta2_json = tap_canon(
        "tap2",
        RECEIVER_ID,
        receiver_ring_image,
        receiver_eph_pub,
        TAP2_NONCE,
        TAP_CHALLENGE,
        meta2,
        response=response,
    )
    sig2 = ed_sign(RECEIVER_ED25519_SEED, canon2)
    Ed25519PublicKey.from_public_bytes(ed_public(RECEIVER_ED25519_SEED)).verify(sig2, canon2)
    transport2 = {
        "tag": "tap2",
        "sender_id": RECEIVER_ID,
        "ring": b64(receiver_ring_image),
        "eph_pub": b64(receiver_eph_pub),
        "nonce": b64(TAP2_NONCE),
        "challenge": b64(TAP_CHALLENGE),
        "meta": meta2,
        "signature": b64(sig2),
        "response": b64(response),
    }
    tap2 = {
        "description": (
            "Receiver's answer. challenge echoes Tap1's challenge; response is "
            "Ed25519(receiver_identity_seed, Tap1 challenge); canon() appends response."
        ),
        "tag": "tap2",
        "sender_id": RECEIVER_ID,
        "signer_identity": "receiver",
        "ring_identity": "receiver",
        "ring_image_hex": receiver_ring_image.hex(),
        "eph_pub_hex": receiver_eph_pub.hex(),
        "nonce_hex": TAP2_NONCE.hex(),
        "challenge_hex": TAP_CHALLENGE.hex(),
        "meta": meta2,
        "meta_canonical_json_utf8": meta2_json,
        "canonical_parts": parts2,
        "canonical_bytes_hex": canon2.hex(),
        "canonical_bytes_base64": b64(canon2),
        "canonical_bytes_length": len(canon2),
        "canonical_sha256_hex": sha256_hex(canon2),
        "signature_hex": sig2.hex(),
        "signature_base64": b64(sig2),
        "response_hex": response.hex(),
        "response_base64": b64(response),
        "transport_dict": transport2,
        "transport_json_default_dumps": json.dumps(transport2),
    }
    return {"tap1": tap1, "tap2": tap2}


def build_x25519_hkdf() -> tuple[dict, bytes, bytes, bytes]:
    sender_pub = x_public(SENDER_X25519_PRIV)
    receiver_pub = x_public(RECEIVER_X25519_PRIV)
    sender_secret = x_shared(SENDER_X25519_PRIV, receiver_pub)
    receiver_secret = x_shared(RECEIVER_X25519_PRIV, sender_pub)
    assert sender_secret == receiver_secret, "ECDH shared secrets must agree"
    aes_key = hkdf_aes_key(sender_secret, SESSION_ID)
    assert hkdf_aes_key(receiver_secret, SESSION_ID) == aes_key
    assert len(aes_key) == 32
    section = {
        "description": (
            "Ephemeral X25519 exchange plus HKDF-SHA256. salt = the decoded 16-byte "
            "session id (not its ASCII hex); info = 'LETHE:AES256-GCM:v1'; output 32 bytes."
        ),
        "sender": {
            "private_key_hex": SENDER_X25519_PRIV.hex(),
            "private_key_base64": b64(SENDER_X25519_PRIV),
            "public_key_hex": sender_pub.hex(),
            "public_key_base64": b64(sender_pub),
        },
        "receiver": {
            "private_key_hex": RECEIVER_X25519_PRIV.hex(),
            "private_key_base64": b64(RECEIVER_X25519_PRIV),
            "public_key_hex": receiver_pub.hex(),
            "public_key_base64": b64(receiver_pub),
        },
        "sender_shared_secret_hex": sender_secret.hex(),
        "receiver_shared_secret_hex": receiver_secret.hex(),
        "shared_secret_hex": sender_secret.hex(),
        "shared_secret_base64": b64(sender_secret),
        "session_id_hex": SESSION_ID.hex(),
        "session_id_length": len(SESSION_ID),
        "hkdf": {
            "hash": "SHA-256",
            "salt_hex": SESSION_ID.hex(),
            "info_utf8": HKDF_INFO.decode("utf-8"),
            "info_hex": HKDF_INFO.hex(),
            "length": 32,
        },
        "derived_aes_key_hex": aes_key.hex(),
        "derived_aes_key_base64": b64(aes_key),
    }
    return section, aes_key, sender_pub, receiver_pub


def build_flight(aes_key: bytes) -> tuple[dict, bytes]:
    plaintext = flight_plaintext()
    assert len(plaintext) == FLIGHT_PLAINTEXT_LENGTH
    chunks = [
        plaintext[i : i + FLIGHT_CHUNK_SIZE]
        for i in range(0, len(plaintext), FLIGHT_CHUNK_SIZE)
    ]
    assert len(chunks) == len(FLIGHT_NONCES) == 2
    assert len(set(FLIGHT_NONCES)) == len(FLIGHT_NONCES)

    box = AESGCM(aes_key)
    frames: list[dict] = []
    sealed_file = bytearray()
    offset = 0
    for index, (piece, nonce) in enumerate(zip(chunks, FLIGHT_NONCES)):
        sealed = box.encrypt(nonce, piece, None)  # ciphertext || 16-byte tag
        frame = nonce + struct.pack(">I", len(sealed)) + sealed
        sealed_file += frame
        assert len(frame) == 12 + 4 + len(piece) + 16
        assert box.decrypt(nonce, sealed, None) == piece
        frames.append(
            {
                "index": index,
                "nonce_hex": nonce.hex(),
                "nonce_base64": b64(nonce),
                "plaintext_offset": offset,
                "plaintext_length": len(piece),
                "ciphertext_plus_tag_length": len(sealed),
                "length_prefix_hex": struct.pack(">I", len(sealed)).hex(),
                "frame_length": len(frame),
                "frame_hex": frame.hex(),
                "frame_base64": b64(frame),
                "auth_tag_hex": sealed[-16:].hex(),
            }
        )
        offset += len(piece)
    manifest = sha256_hex(bytes(sealed_file))
    section = {
        "description": (
            "AES-256-GCM flight under the HKDF-derived key. Plaintext is split into "
            "64 KiB chunks; each frame is nonce(12) || uint32_be(len(ciphertext||tag)) "
            "|| ciphertext || tag(16). AAD is empty. The manifest is SHA-256 over the "
            "concatenated frame bytes (the reference '*.sha' file), lowercase hex, no newline."
        ),
        "key_source": "x25519_hkdf.derived_aes_key_hex",
        "key_hex": aes_key.hex(),
        "key_base64": b64(aes_key),
        "algorithm": "AES-256-GCM",
        "aad_hex": "",
        "tag_length": 16,
        "chunk_size": FLIGHT_CHUNK_SIZE,
        "frame_layout": [
            {"name": "nonce", "offset": 0, "length": 12},
            {
                "name": "length",
                "offset": 12,
                "length": 4,
                "encoding": "uint32 big-endian",
                "value": "len(ciphertext || tag)",
            },
            {"name": "ciphertext", "offset": 16, "length": "plaintext_length"},
            {"name": "tag", "offset": "16 + plaintext_length", "length": 16},
        ],
        "plaintext": {
            "length": len(plaintext),
            "generator": {
                "name": "sha256-counter-stream-v1",
                "label_utf8": FLIGHT_PLAINTEXT_LABEL,
                "counter_uint32_be_start": 0,
                "block_size_bytes": 32,
                "truncate_to_bytes": FLIGHT_PLAINTEXT_LENGTH,
                "description": (
                    "SHA256(label_utf8 || uint32_be(counter)), counter = 0,1,2,...; "
                    "concatenate blocks and truncate to the requested length."
                ),
            },
            "sha256_hex": sha256_hex(plaintext),
            "base64": b64(plaintext),
        },
        "frame_count": len(frames),
        "frames": frames,
        "sealed_file_length": len(sealed_file),
        "manifest_sha256_hex": manifest,
        "manifest_note": "SHA-256 over frames[0].frame || frames[1].frame; lowercase hex.",
    }
    return section, bytes(sealed_file)


def build_pccp(ciphertext: bytes, ciphertext_sha256_hex: str) -> dict:
    sender_pub = ed_public(SENDER_ED25519_SEED)
    integrity_hash = "sha256:" + ciphertext_sha256_hex
    payload = {
        "filename": PCCP_FILENAME,
        "policy": PCCP_POLICY,
        "sender_pub": sender_pub.hex().lower(),
        "integrity_hash": integrity_hash,
    }
    canon_text = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    canon_bytes = canon_text.encode("utf-8")
    sig = ed_sign(SENDER_ED25519_SEED, canon_bytes)
    Ed25519PublicKey.from_public_bytes(sender_pub).verify(sig, canon_bytes)
    signature = "ed25519:" + sig.hex()
    envelope = {
        "filename": PCCP_FILENAME,
        "policy": dict(PCCP_POLICY),
        "sender_pub": sender_pub.hex().lower(),
        "integrity_hash": integrity_hash,
        "signature": signature,
    }
    assert envelope["signature"] == signature
    return {
        "description": (
            "PCCP envelope. The signature is Ed25519 over json.dumps(payload, "
            "sort_keys=True, separators=(',', ':')).encode('utf-8'); the integrity "
            "hash covers the sealed AES-GCM frames (ciphertext, not plaintext)."
        ),
        "filename": PCCP_FILENAME,
        "policy": dict(PCCP_POLICY),
        "sender_identity": "sender",
        "sender_public_key_hex": sender_pub.hex(),
        "ciphertext": {
            "source": "aes_gcm_flight.frames[0].frame || aes_gcm_flight.frames[1].frame",
            "length": len(ciphertext),
            "sha256_hex": ciphertext_sha256_hex,
        },
        "integrity_hash": integrity_hash,
        "canonical_payload_dict": payload,
        "canonical_preimage_utf8": canon_text,
        "canonical_preimage_hex": canon_bytes.hex(),
        "canonical_preimage_sha256_hex": sha256_hex(canon_bytes),
        "signature_hex": sig.hex(),
        "signature_base64": b64(sig),
        "signature": signature,
        "envelope": envelope,
    }


def build_keyslot(aes_key: bytes) -> dict:
    assert len(aes_key) == KEYSLOT_KEY_LEN
    header = KEYSLOT_HEADER.pack(
        KEYSLOT_MAGIC,
        KEYSLOT_CREATED,
        KEYSLOT_VIEWS,
        KEYSLOT_MAX_VIEWS,
        KEYSLOT_EXPIRES_AT,
        KEYSLOT_KEY_LEN,
    )
    assert KEYSLOT_HEADER.size == 36
    blob = header + aes_key
    assert len(blob) == 68
    # Decode back with the same format as a round-trip check.
    magic, created, views, max_views, expires_at, key_len = KEYSLOT_HEADER.unpack(
        blob[: KEYSLOT_HEADER.size]
    )
    assert (magic, created, views, max_views, expires_at, key_len) == (
        KEYSLOT_MAGIC,
        KEYSLOT_CREATED,
        KEYSLOT_VIEWS,
        KEYSLOT_MAX_VIEWS,
        KEYSLOT_EXPIRES_AT,
        KEYSLOT_KEY_LEN,
    )
    assert blob[KEYSLOT_HEADER.size :] == aes_key
    return {
        "description": (
            "Persistent KeySlot blob: header(36) || AES key(32). The reference's "
            "HEAD = struct.Struct('>QIQQII') packs created and expires_at as uint32 "
            "even though its comment implies 8-byte fields. expires_at is stored as "
            "0 when None; the file is 68 bytes for a 32-byte key."
        ),
        "blob_length": len(blob),
        "blob_hex": blob.hex(),
        "blob_base64": b64(blob),
        "header_length": KEYSLOT_HEADER.size,
        "header_format": ">QIQQII",
        "header_bytes_hex": header.hex(),
        "header_bytes_base64": b64(header),
        "field_layout": [
            {
                "name": "magic",
                "offset": 0,
                "length": 8,
                "type": "uint64 big-endian",
                "value": KEYSLOT_MAGIC,
                "hex": struct.pack(">Q", KEYSLOT_MAGIC).hex(),
            },
            {
                "name": "created",
                "offset": 8,
                "length": 4,
                "type": "uint32 big-endian",
                "value": KEYSLOT_CREATED,
            },
            {
                "name": "views",
                "offset": 12,
                "length": 8,
                "type": "uint64 big-endian",
                "value": KEYSLOT_VIEWS,
            },
            {
                "name": "max_views",
                "offset": 20,
                "length": 8,
                "type": "uint64 big-endian",
                "value": KEYSLOT_MAX_VIEWS,
            },
            {
                "name": "expires_at",
                "offset": 28,
                "length": 4,
                "type": "uint32 big-endian",
                "value": KEYSLOT_EXPIRES_AT,
            },
            {
                "name": "key_len",
                "offset": 32,
                "length": 4,
                "type": "uint32 big-endian",
                "value": KEYSLOT_KEY_LEN,
            },
            {
                "name": "aes_key",
                "offset": 36,
                "length": 32,
                "type": "raw bytes",
                "hex": aes_key.hex(),
            },
        ],
        "magic": KEYSLOT_MAGIC,
        "magic_hex": format(KEYSLOT_MAGIC, "x"),
        "created": KEYSLOT_CREATED,
        "views": KEYSLOT_VIEWS,
        "max_views": KEYSLOT_MAX_VIEWS,
        "expires_at": KEYSLOT_EXPIRES_AT,
        "key_len": KEYSLOT_KEY_LEN,
        "aes_key_hex": aes_key.hex(),
        "aes_key_base64": b64(aes_key),
        "notes": (
            "The comment in lethe/erasure.py lists 'magic | created | views | "
            "max_views | expires_at | key_len', which suggests 8-byte created and "
            "expires_at. The actual struct '>QIQQII' uses uint32 for both. Follow "
            "the format string, as verified against the reference."
        ),
    }


def build_meta_formatting() -> dict:
    samples = []
    for trust in (1.0, 0.7, 0.9, 0.8, 0.41, 0.0):
        meta = {
            "receiver": RECEIVER_ID,
            "sender": SENDER_ID,
            "session": SESSION_ID.hex(),
            "ts": TAP1_TS,
            "trust_score": trust,
        }
        text = json.dumps(meta, sort_keys=True)
        assert text == json.dumps(meta, sort_keys=True, ensure_ascii=True)
        # Default separators are ', ' and ': '; sort_keys only sorts keys.
        assert ", " in text and ": " in text
        samples.append(
            {
                "trust_score": trust,
                "meta": meta,
                "canonical_json_utf8": text,
            }
        )
    return {
        "description": (
            "Python json.dumps(meta, sort_keys=True) samples. TapMessage.canon() "
            "uses Python's DEFAULT separators (', ' and ': '), not compact ones; "
            "trust_score is rendered as a JSON float, so 1.0 stays '1.0' and 0.0 "
            "stays '0.0'. Matches lethe/tap.py."
        ),
        "dumps_expression": "json.dumps(meta, sort_keys=True)",
        "sort_keys": True,
        "separators": {"item": ", ", "key": ": "},
        "samples": samples,
    }


def build_vectors() -> dict:
    ed25519, rfc8032 = build_ed25519()
    rings, sender_ring, receiver_ring, sender_ring_image, receiver_ring_image = build_rings()
    x25519_section, aes_key, sender_eph_pub, receiver_eph_pub = build_x25519_hkdf()
    taps = build_taps(
        sender_ring_image, receiver_ring_image, sender_eph_pub, receiver_eph_pub
    )
    flight, sealed_file = build_flight(aes_key)
    assert flight["manifest_sha256_hex"] == sha256_hex(sealed_file)
    pccp = build_pccp(sealed_file, flight["manifest_sha256_hex"])
    keyslot = build_keyslot(aes_key)
    meta_formatting = build_meta_formatting()

    vectors = {
        "schema_version": SCHEMA_VERSION,
        "notice": (
            "PUBLIC TEST FIXTURES ONLY. Every private key, seed, nonce and "
            "timestamp here is deterministic test data. Do not use any of it to "
            "protect real data."
        ),
        "description": (
            "Deterministic LETHE v1 reference vectors for byte-for-byte "
            "cross-language conformance (Python reference -> Kotlin/Android). "
            "Generated by tools/generate_vectors.py; see docs/TEST_VECTORS.md."
        ),
        "reference_core": "_reference/lethe (upstream Python reference implementation)",
        "encoding_conventions": {
            "hex": "lowercase, no prefix",
            "base64": "standard alphabet, '=' padding, ASCII",
            "text": "UTF-8 unless noted",
            "integers": "JSON numbers; byte-order noted per field",
            "ed25519_private_key": "the raw 32-byte seed accepted by Ed25519PrivateKey.from_private_bytes",
            "x25519_private_key": "the raw 32-byte scalar accepted by X25519PrivateKey.from_private_bytes (clamped internally)",
        },
        "ed25519": ed25519,
        "ed25519_rfc8032_test_1": rfc8032,
        "device_identities": build_device_identities(),
        "issuer_and_rings": rings,
        "x25519_hkdf": x25519_section,
        "tap": taps,
        "aes_gcm_flight": flight,
        "pccp": pccp,
        "keyslot": keyslot,
        "tap_meta_json_formatting": meta_formatting,
    }
    return vectors


def serialize(vectors: dict) -> str:
    """Canonical output form of the vector file (byte-stable, UTF-8, trailing LF)."""
    return json.dumps(vectors, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"output path (default: {DEFAULT_OUTPUT})",
    )
    args = parser.parse_args(argv)

    vectors = build_vectors()
    payload = serialize(vectors).encode("utf-8")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(payload)
    print(
        f"wrote {args.output} ({len(payload)} bytes, "
        f"sha256={hashlib.sha256(payload).hexdigest()})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

