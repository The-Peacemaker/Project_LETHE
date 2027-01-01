#!/usr/bin/env python3
"""Generate the deterministic LETHE v2 reference test vectors.

All key material in this file and in tools/vectors/lethe_v2_vectors.json is a
PUBLIC TEST FIXTURE. None of it is secret and none of it may be used to
protect real data.

The generator writes byte-identical copies to:
  - tools/vectors/lethe_v2_vectors.json
  - app/src/main/assets/lethe_v2_vectors.json
  - app/src/test/resources/lethe_v2_vectors.json

Usage:
    python tools/generate_v2_vectors.py
    python tools/generate_v2_vectors.py --output some/other/file.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import reference_v2 as ref

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUTS = [
    ROOT / "tools" / "vectors" / "lethe_v2_vectors.json",
    ROOT / "app" / "src" / "main" / "assets" / "lethe_v2_vectors.json",
    ROOT / "app" / "src" / "test" / "resources" / "lethe_v2_vectors.json",
]
SCHEMA_VERSION = 2


# ---------------------------------------------------------------------------
# Fixed fixtures -- public, test-only
# ---------------------------------------------------------------------------
def _label(label: str) -> bytes:
    return hashlib.sha256(label.encode("utf-8")).digest()


SENDER_ED25519_SEED = _label("LETHE test vector v2: ed25519 sender identity seed")
RECEIVER_ED25519_SEED = _label("LETHE test vector v2: ed25519 receiver identity seed")
SENDER_X25519_PRIV = _label("LETHE test vector v2: x25519 sender ephemeral private key")
RECEIVER_X25519_PRIV = _label("LETHE test vector v2: x25519 receiver ephemeral private key")
SENDER_OWNER_ID = _label("LETHE test vector v2: sender ring owner id")[:16]
RECEIVER_OWNER_ID = _label("LETHE test vector v2: receiver ring owner id")[:16]

SENDER_ID = "sender-a"
RECEIVER_ID = "receiver-b"
SENDER_RECOVERY_CODE = "LETHE-TEST-RECOVERY-CODE-sender-v2"
RECEIVER_RECOVERY_CODE = "LETHE-TEST-RECOVERY-CODE-receiver-v2"

SESSION_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
TAP1_NONCE = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
TAP2_NONCE = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
TAP_CHALLENGE = bytes.fromhex(
    "202122232425262728292a2b2c2d2e2f"
    "303132333435363738393a3b3c3d3e3f"
)
TAP1_TS = 1790000000
TAP2_TS = 1790000005
FILENAME = "report.pdf.enc"

PLAINTEXT_LENGTH = 200000
# Deterministic pattern: bytes((i*31+7) % 256 for i in range(200000)).
PLAINTEXT_PATTERN = lambda n: bytes((i * 31 + 7) % 256 for i in range(n))

AOTBC_CASES = [
    {"tap_ms": 420.0, "motion_var": 0.02, "retries": 0, "attestation": True},
    {"tap_ms": 80.0, "motion_var": 0.0, "retries": 0, "attestation": True},
    {"tap_ms": 1500.0, "motion_var": 0.0, "retries": 0, "attestation": True},
    {"tap_ms": 60.0, "motion_var": 0.01, "retries": 2, "attestation": True},
    {"tap_ms": 3000.0, "motion_var": 0.1, "retries": 1, "attestation": False},
    {"tap_ms": 0.0, "motion_var": 1.0, "retries": 5, "attestation": True},
]

CORDE_PIN_REAL = "246810"
CORDE_PIN_DURESS = "135791"
CORDE_SALT = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
CORDE_ITERATIONS = 120000


def _ring_entry(
    owner_id: bytes,
    device_pub: bytes,
    recovery_code: str,
    issuer_pub: bytes,
) -> tuple[dict, bytes]:
    ring = ref.Ring.provision(owner_id, device_pub, recovery_code, ref.TEST_ISSUER_SEED)
    image = ring.pack()
    assert len(image) == 128
    assert ring.verify_issuer(issuer_pub)
    entry = {
        "owner_id_hex": owner_id.hex(),
        "recovery_code_utf8": recovery_code,
        "ring_image_hex": image.hex(),
        "ring_image_base64": ref.b64e(image),
    }
    return entry, image


def build_vectors() -> dict:
    issuer_pub = ref.ed_public(ref.TEST_ISSUER_SEED)
    assert issuer_pub == ref.TEST_ISSUER_PUBLIC, "test issuer public key mismatch"

    sender_pub = ref.ed_public(SENDER_ED25519_SEED)
    receiver_pub = ref.ed_public(RECEIVER_ED25519_SEED)
    sender_pub_hex = sender_pub.hex()
    receiver_pub_hex = receiver_pub.hex()

    # ---- AOTBC cases ----------------------------------------------------
    aotbc_cases = []
    for case in AOTBC_CASES:
        score = ref.aotbc_score(
            case["tap_ms"],
            case["motion_var"],
            case["retries"],
            case["attestation"],
        )
        entry = dict(case)
        entry["score"] = score
        aotbc_cases.append(entry)
    assert any(case["score"] < ref.AOTBC_MIN for case in aotbc_cases)

    # ---- Rings ----------------------------------------------------------
    sender_ring_entry, sender_ring_image = _ring_entry(
        SENDER_OWNER_ID, sender_pub, SENDER_RECOVERY_CODE, issuer_pub
    )
    receiver_ring_entry, receiver_ring_image = _ring_entry(
        RECEIVER_OWNER_ID, receiver_pub, RECEIVER_RECOVERY_CODE, issuer_pub
    )

    # ---- Session keys ---------------------------------------------------
    sender_eph_pub = ref.x25519_public(SENDER_X25519_PRIV)
    receiver_eph_pub = ref.x25519_public(RECEIVER_X25519_PRIV)
    shared_sender = ref.x25519_shared(SENDER_X25519_PRIV, receiver_eph_pub)
    shared_receiver = ref.x25519_shared(RECEIVER_X25519_PRIV, sender_eph_pub)
    assert shared_sender == shared_receiver
    keys = ref.derive_session_keys(shared_sender, SESSION_ID)
    master_key = bytes(keys.master_key)
    manifest_key = bytes(keys.manifest_key)
    receipt_key = bytes(keys.receipt_key)

    policy = {
        "max_views": 1,
        "not_before": None,
        "expires_at": None,
        "recipient": "bravo",
        "recipient_pub": receiver_pub_hex,
        "destruction": "cryptographic_erasure",
        "note": "vector fixture",
    }
    policies: list = []
    policy_obj = ref.PolicyV2.from_dict(policy)
    policy_set_canonical = ref.policy_set_canonical(policy_obj, policies)
    policy_digest = ref.policy_digest(policy_obj, policies)

    plaintext = PLAINTEXT_PATTERN(PLAINTEXT_LENGTH)
    total_chunks = (len(plaintext) + ref.CHUNK - 1) // ref.CHUNK
    assert total_chunks == 4
    chunk_keys_hex = [
        ref.chunk_key(master_key, SESSION_ID, index, total_chunks).hex()
        for index in range(total_chunks)
    ]

    session = {
        "session_id_hex": SESSION_ID.hex(),
        "filename": FILENAME,
        "sender_eph_priv_hex": SENDER_X25519_PRIV.hex(),
        "sender_eph_pub_hex": sender_eph_pub.hex(),
        "receiver_eph_priv_hex": RECEIVER_X25519_PRIV.hex(),
        "receiver_eph_pub_hex": receiver_eph_pub.hex(),
        "shared_secret_hex": shared_sender.hex(),
        "master_key_hex": master_key.hex(),
        "manifest_key_hex": manifest_key.hex(),
        "receipt_key_hex": receipt_key.hex(),
        "policy": policy,
        "policies": policies,
        "policy_set_canonical": policy_set_canonical,
        "policy_digest_hex": policy_digest.hex(),
        "total_chunks": total_chunks,
        "chunk_keys_hex": chunk_keys_hex,
    }

    # ---- Tap transcript v2 ---------------------------------------------
    aotbc1 = {
        "tap_ms": 420.0,
        "motion_var": 0.02,
        "retries": 0,
        "attestation": True,
    }
    score1 = ref.aotbc_score(
        aotbc1["tap_ms"],
        aotbc1["motion_var"],
        aotbc1["retries"],
        aotbc1["attestation"],
    )
    meta1 = {
        "sender": SENDER_ID,
        "receiver": RECEIVER_ID,
        "session": SESSION_ID.hex(),
        "ts": TAP1_TS,
        "trust_score": score1,
        "aotbc": aotbc1,
    }
    tap1 = ref.sign_tap_message(
        "tap1",
        SENDER_ID,
        sender_ring_image,
        sender_eph_pub,
        TAP1_NONCE,
        TAP_CHALLENGE,
        meta1,
        SENDER_ED25519_SEED,
    )
    assert tap1.verify()
    assert ref.audit_tap(
        tap1,
        issuer_pub,
        TAP1_TS,
        expected_receiver=RECEIVER_ID,
        expected_tag="tap1",
    ) == score1
    canonical1 = tap1.canon_v2()
    tap1_hash = hashlib.sha256(canonical1).digest()

    response = ref.make_response(
        RECEIVER_ED25519_SEED,
        tap1_hash,
        TAP_CHALLENGE,
        RECEIVER_ID,
        receiver_ring_image,
        SESSION_ID.hex(),
    )
    aotbc2 = {
        "tap_ms": 100.0,
        "motion_var": 0.0,
        "retries": 0,
        "attestation": True,
    }
    score2 = ref.aotbc_score(
        aotbc2["tap_ms"],
        aotbc2["motion_var"],
        aotbc2["retries"],
        aotbc2["attestation"],
    )
    meta2 = {
        "sender": RECEIVER_ID,
        "receiver": SENDER_ID,
        "session": SESSION_ID.hex(),
        "ts": TAP2_TS,
        "trust_score": score2,
        "aotbc": aotbc2,
    }
    tap2 = ref.sign_tap_message(
        "tap2",
        RECEIVER_ID,
        receiver_ring_image,
        receiver_eph_pub,
        TAP2_NONCE,
        TAP_CHALLENGE,
        meta2,
        RECEIVER_ED25519_SEED,
        response=response,
    )
    assert tap2.verify()
    assert ref.verify_response(
        tap2.response,
        receiver_pub,
        tap1_hash,
        TAP_CHALLENGE,
        RECEIVER_ID,
        receiver_ring_image,
        SESSION_ID.hex(),
    )
    assert ref.audit_tap(
        tap2,
        issuer_pub,
        TAP2_TS,
        expected_receiver=SENDER_ID,
        expected_tag="tap2",
    ) == score2
    taps = {
        "tap1": {
            "transport_json": tap1.to_json(),
            "canonical_hex": canonical1.hex(),
            "signature_hex": tap1.signature.hex(),
        },
        "tap2": {
            "transport_json": tap2.to_json(),
            "canonical_hex": tap2.canon_v2().hex(),
            "response_hex": response.hex(),
            "signature_hex": tap2.signature.hex(),
        },
    }

    # ---- Sealed flight v2 ----------------------------------------------
    ciphertext = ref.seal_bytes(
        plaintext,
        master_key,
        SESSION_ID,
        sender_pub,
        receiver_pub,
        policy_digest,
        FILENAME,
    )
    ciphertext_digest = hashlib.sha256(ciphertext).digest()
    manifest_mac_hex = ref.manifest_mac(
        manifest_key,
        SESSION_ID,
        len(ciphertext),
        total_chunks,
        ciphertext_digest,
    ).hex()
    receipt_mac_hex = ref.receipt_mac(
        receipt_key, SESSION_ID, manifest_mac_hex, len(ciphertext)
    ).hex()

    frames = ref.parse_frames(ciphertext, SESSION_ID)
    assert len(frames) == total_chunks
    frame_entries = []
    for frame in frames:
        aad = ref.build_aad(
            SESSION_ID,
            sender_pub,
            receiver_pub,
            policy_digest,
            FILENAME,
            frame.index,
            total_chunks,
        )
        frame_entries.append(
            {
                "index": frame.index,
                "nonce_hex": frame.nonce.hex(),
                "aad_hex": aad.hex(),
                "frame_base64": ref.b64e(frame.raw),
                # SHA-256 of the complete v2 frame bytes (ciphertext unit).
                "ciphertext_sha256_hex": hashlib.sha256(frame.raw).hexdigest(),
            }
        )

    # Sanity: reference roundtrip matches the generated ciphertext.
    assert (
        ref.open_bytes(
            ciphertext,
            master_key,
            SESSION_ID,
            sender_pub,
            receiver_pub,
            policy_digest,
            FILENAME,
            total_chunks,
        )
        == plaintext
    )
    assert ref.verify_manifest_mac(
        manifest_key,
        SESSION_ID,
        len(ciphertext),
        total_chunks,
        ciphertext_digest,
        manifest_mac_hex,
    )
    assert ref.verify_receipt_mac(
        receipt_key,
        SESSION_ID,
        manifest_mac_hex,
        len(ciphertext),
        receipt_mac_hex,
    )

    flight = {
        "plaintext_base64": ref.b64e(plaintext),
        "plaintext_size": len(plaintext),
        "chunk_count": total_chunks,
        "ciphertext_base64": ref.b64e(ciphertext),
        "ciphertext_size": len(ciphertext),
        "ciphertext_sha256_hex": ciphertext_digest.hex(),
        "manifest_mac_hex": manifest_mac_hex,
        "frames": frame_entries,
        "receipt_mac_hex": receipt_mac_hex,
    }

    # ---- PCCP v2 envelope ----------------------------------------------
    envelope = ref.seal_envelope(
        SENDER_ED25519_SEED,
        FILENAME,
        sender_pub_hex,
        SESSION_ID.hex(),
        policy_obj,
        policies,
        ciphertext,
        manifest_key,
        total_chunks,
        ciphertext_digest,
    )
    assert envelope.policy_digest == policy_digest.hex()
    assert envelope.manifest_mac == manifest_mac_hex
    assert envelope.verify_signature()
    assert envelope.check_integrity(ciphertext)
    assert envelope.check_manifest_mac(
        manifest_key.hex(), len(ciphertext), total_chunks, ciphertext_digest
    )
    pccp = {
        "filename": FILENAME,
        "unsigned_canonical": envelope.unsigned_canonical(),
        "signed_preimage_hex": envelope.signed_preimage().hex(),
        "signature": envelope.signature,
        "envelope_json": envelope.to_json(),
    }

    # ---- TERA -----------------------------------------------------------
    tera_counter = 5
    tera_preimage = ref.tera_preimage(sender_ring_image, tera_counter)
    tera_record = ref.create_tera_record(
        sender_ring_image, SENDER_ED25519_SEED, tera_counter
    )
    parsed_tera = ref.parse_tera_record(tera_record, sender_ring_image)
    assert parsed_tera.counter == tera_counter
    assert len(tera_record) == 105
    assert tera_preimage.endswith(tera_record[:41])
    tera = {
        "ring": "sender",
        "counter": tera_counter,
        "preimage_hex": tera_preimage.hex(),
        "record_hex": tera_record.hex(),
        "record_base64": ref.b64e(tera_record),
    }

    # ---- CoRDe ----------------------------------------------------------
    real_hash = ref.corde_hash(CORDE_PIN_REAL, CORDE_SALT, CORDE_ITERATIONS)
    duress_hash = ref.corde_hash(CORDE_PIN_DURESS, CORDE_SALT, CORDE_ITERATIONS)
    vault = ref.create_pin_vault(
        CORDE_PIN_REAL, CORDE_PIN_DURESS, CORDE_SALT, CORDE_ITERATIONS
    )
    assert vault.real_hash == real_hash and vault.duress_hash == duress_hash
    assert vault.classify(CORDE_PIN_REAL) == "REAL"
    assert vault.classify(CORDE_PIN_DURESS) == "DURESS"
    assert vault.classify("000000") == "NONE"
    corde = {
        "pin_real": CORDE_PIN_REAL,
        "pin_duress": CORDE_PIN_DURESS,
        "salt_hex": CORDE_SALT.hex(),
        "iterations": CORDE_ITERATIONS,
        "real_hash_hex": real_hash.hex(),
        "duress_hash_hex": duress_hash.hex(),
    }

    vectors = {
        "schema": SCHEMA_VERSION,
        "test_issuer": {
            "seed_hex": ref.TEST_ISSUER_SEED.hex(),
            "public_key_hex": issuer_pub.hex(),
        },
        "identities": {
            "sender": {
                "seed_hex": SENDER_ED25519_SEED.hex(),
                "public_key_hex": sender_pub_hex,
            },
            "receiver": {
                "seed_hex": RECEIVER_ED25519_SEED.hex(),
                "public_key_hex": receiver_pub_hex,
            },
        },
        "aotbc": {"cases": aotbc_cases},
        "rings": {
            "sender": sender_ring_entry,
            "receiver": receiver_ring_entry,
        },
        "session": session,
        "taps": taps,
        "flight": flight,
        "pccp": pccp,
        "tera": tera,
        "corde": corde,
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
        default=None,
        help="write only to this path instead of the three standard locations",
    )
    args = parser.parse_args(argv)

    vectors = build_vectors()
    payload = serialize(vectors).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    targets = [args.output] if args.output is not None else DEFAULT_OUTPUTS
    for target in targets:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        print(f"wrote {target} ({len(payload)} bytes, sha256={digest})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
