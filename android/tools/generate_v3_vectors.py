#!/usr/bin/env python3
"""Generate the deterministic LETHE v3 FSKE ratchet reference test vectors.

All key material in this file and in tools/vectors/lethe_v3_vectors.json is a
PUBLIC TEST FIXTURE. None of it is secret and none of it may be used to
protect real data. The existing v2 vectors are untouched.

The generator writes byte-identical copies to:
  - tools/vectors/lethe_v3_vectors.json
  - app/src/main/assets/lethe_v3_vectors.json
  - app/src/test/resources/lethe_v3_vectors.json

Usage:
    python tools/generate_v3_vectors.py
    python tools/generate_v3_vectors.py --output some/other/file.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import reference_v2 as ref
import revocation as revmod

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUTS = [
    ROOT / "tools" / "vectors" / "lethe_v3_vectors.json",
    ROOT / "app" / "src" / "main" / "assets" / "lethe_v3_vectors.json",
    ROOT / "app" / "src" / "test" / "resources" / "lethe_v3_vectors.json",
]
SCHEMA_VERSION = 3


def _label(label: str) -> bytes:
    return hashlib.sha256(label.encode("utf-8")).digest()


SENDER_ED25519_SEED = _label("LETHE test vector v3: ed25519 sender identity seed")
RECEIVER_ED25519_SEED = _label("LETHE test vector v3: ed25519 receiver identity seed")
SENDER_X25519_PRIV = _label("LETHE test vector v3: x25519 sender ephemeral private key")
RECEIVER_X25519_PRIV = _label("LETHE test vector v3: x25519 receiver ephemeral private key")
SENDER_OWNER_ID = _label("LETHE test vector v3: sender ring owner id")[:16]
RECEIVER_OWNER_ID = _label("LETHE test vector v3: receiver ring owner id")[:16]

SENDER_ID = "sender-a"
RECEIVER_ID = "receiver-b"
SENDER_RECOVERY_CODE = "LETHE-TEST-RECOVERY-CODE-sender-v3"
RECEIVER_RECOVERY_CODE = "LETHE-TEST-RECOVERY-CODE-receiver-v3"

SESSION_ID = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
FILENAME = "report-v3.pdf.enc"

PLAINTEXT_LENGTH = 200000
PLAINTEXT_PATTERN = lambda n: bytes((i * 37 + 11) % 256 for i in range(n))

# v3 tap fixtures (AOTBC extra round + per-tap TERA binding). All deterministic.
STRONG_AOTBC = {"tap_ms": 420.0, "motion_var": 0.02, "retries": 0, "attestation": True}
EXTRA_AOTBC = {"tap_ms": 420.0, "motion_var": 0.02, "retries": 0, "attestation": True}
# Hard gates all pass (attestation true, tap_ms in [50,5000], motion_var <= 0.5,
# retries <= 3) but the weighted score is 0.677 < 0.70 -> extra round required.
WEAK_AOTBC = {"tap_ms": 3000.0, "motion_var": 0.5, "retries": 3, "attestation": True}

SENDER_TERA_COUNTER = 7
RECEIVER_TERA_COUNTER = 11

TAP_STRONG_TS1 = 1790000100
TAP_STRONG_TS2 = 1790000105
TAP1_NONCE = _label("LETHE v3 vector: strong tap1 nonce")[:16]
TAP1_CHALLENGE = _label("LETHE v3 vector: strong tap1 challenge")
TAP2_NONCE = _label("LETHE v3 vector: strong tap2 nonce")[:16]

TAP1W_NONCE = _label("LETHE v3 vector: weak tap1 nonce")[:16]
TAP1W_CHALLENGE = _label("LETHE v3 vector: weak tap1 challenge")
TAP2S_NONCE = _label("LETHE v3 vector: weak-1 tap2 nonce")[:16]
TAP1S_NONCE = _label("LETHE v3 vector: weak-2 tap1 nonce")[:16]
TAP1S_CHALLENGE = _label("LETHE v3 vector: weak-2 tap1 challenge")
TAP2W_NONCE = _label("LETHE v3 vector: weak tap2 nonce")[:16]

EXTRA1_NONCE = _label("LETHE v3 vector: extra 1 nonce")[:16]
EXTRA1_CHALLENGE = _label("LETHE v3 vector: extra 1 challenge")
EXTRA2_NONCE = _label("LETHE v3 vector: extra 2 nonce")[:16]
EXTRA2_CHALLENGE = _label("LETHE v3 vector: extra 2 challenge")
EXTRA3_NONCE = _label("LETHE v3 vector: extra 3 nonce")[:16]
EXTRA3_CHALLENGE = _label("LETHE v3 vector: extra 3 challenge")
EXTRA4_NONCE = _label("LETHE v3 vector: extra 4 nonce")[:16]
EXTRA4_CHALLENGE = _label("LETHE v3 vector: extra 4 challenge")

VECTOR_TOTAL_CHUNKS = 4

REVOCATION_ISSUER_SEED = _label("LETHE test vector v3: revocation issuer seed")
REVOCATION_EPOCH = 3
REVOCATION_ISSUED_AT = 1790000600
REVOCATION_AT = 1790000500


def _tap_meta(
    sender_id: str,
    receiver_id: str,
    ts: int,
    aotbc: dict,
    ring_image: bytes,
    device_seed: bytes,
    tera_counter: int,
) -> dict:
    score = ref.aotbc_score(
        aotbc["tap_ms"], aotbc["motion_var"], aotbc["retries"], aotbc["attestation"]
    )
    return {
        "sender": sender_id,
        "receiver": receiver_id,
        "session": SESSION_ID.hex(),
        "ts": ts,
        "trust_score": score,
        "aotbc": dict(aotbc),
        "tera": ref.make_tap_tera_meta(ring_image, device_seed, tera_counter),
    }


def _build_tap(
    tag: str,
    sender_id: str,
    receiver_id: str,
    ring_image: bytes,
    device_seed: bytes,
    eph_pub: bytes,
    nonce: bytes,
    challenge: bytes,
    ts: int,
    aotbc: dict,
    tera_counter: int,
    response: bytes | None = None,
):
    meta = _tap_meta(sender_id, receiver_id, ts, aotbc, ring_image, device_seed, tera_counter)
    msg = ref.TapMessageV2(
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


def _tap_entry(msg, tera_counter: int) -> dict:
    parsed = ref.parse_tera_record(ref.b64d(msg.meta["tera"]["record"]), msg.ring)
    assert parsed.counter == tera_counter
    assert parsed.ring_hash16.hex() == msg.meta["tera"]["ring_hash16"]
    return {
        "transport_json": msg.to_json(),
        "canonical_hex": msg.canon_v2().hex(),
        "signature_hex": msg.signature.hex(),
        "tap_hash_hex": ref.v3_tap_hash(msg).hex(),
        "tera_counter": tera_counter,
        "tera_ring_hash16_hex": parsed.ring_hash16.hex(),
        "tera_record_base64": msg.meta["tera"]["record"],
        "meta": msg.meta,
    }


def _extra_entry(extra) -> dict:
    return {
        "sender_id": extra.sender_id,
        "extra_challenge_hex": extra.extra_challenge.hex(),
        "extra_nonce_hex": extra.extra_nonce.hex(),
        "ts": extra.meta["ts"],
        "round": extra.meta["round"],
        "transport_json": extra.to_json(),
        "canonical_hex": extra.canon_extra().hex(),
        "signature_hex": extra.signature.hex(),
    }


def _extra_case(
    issuer_pub: bytes,
    sender_ring: bytes,
    receiver_ring: bytes,
    shared_secret: bytes,
    tap1,
    tap2,
    extras,
) -> dict:
    """extras: list of (for_tap, sender_id, ring, seed, nonce, challenge, ts)."""
    tap1_hash = ref.v3_tap_hash(tap1)
    tap2_hash = ref.v3_tap_hash(tap2)
    built = []
    entries = []
    for for_tap, sender_id, ring, seed, nonce, challenge, ts in extras:
        if for_tap == "tap1":
            receiver_id = tap1.meta["receiver"]
            assert ring == tap1.ring and sender_id == tap1.sender_id
        else:
            receiver_id = tap2.meta["receiver"]
            assert ring == tap2.ring and sender_id == tap2.sender_id
        score = ref.aotbc_score(
            EXTRA_AOTBC["tap_ms"],
            EXTRA_AOTBC["motion_var"],
            EXTRA_AOTBC["retries"],
            EXTRA_AOTBC["attestation"],
        )
        meta = {
            "sender": sender_id,
            "receiver": receiver_id,
            "session": SESSION_ID.hex(),
            "ts": ts,
            "trust_score": score,
            "aotbc": dict(EXTRA_AOTBC),
            "round": 1,
        }
        extra = ref.sign_tap_extra(
            sender_id, ring, nonce, challenge, tap1_hash, tap2_hash, meta, seed
        )
        verdict = ref.audit_tap_extra(
            extra,
            issuer_pub,
            ts,
            receiver_id,
            challenge,
            1,
            tap1,
            tap2,
            expected_ring=ring,
            for_tap=for_tap,
        )
        assert verdict["passed"] and not verdict["retry_required"]
        built.append(extra)
        entries.append(_extra_entry(extra))
    extra_hash = ref.v3_extra_transcript_hash([e.canon_extra() for e in built])
    keys = ref.derive_session_keys_v3(
        shared_secret, SESSION_ID, VECTOR_TOTAL_CHUNKS, extra_hash=extra_hash
    )
    return {
        "for_taps": [e[0] for e in extras],
        "tap1_transport_json": tap1.to_json(),
        "tap2_transport_json": tap2.to_json(),
        "tap1_hash_hex": tap1_hash.hex(),
        "tap2_hash_hex": tap2_hash.hex(),
        "extras": entries,
        "extra_hash_hex": extra_hash.hex(),
        "master_key_extra_hex": ref.v3_master_key(shared_secret, SESSION_ID, extra_hash).hex(),
        "chain_root_extra_hex": bytes(keys.chain_root).hex(),
        "manifest_key_extra_hex": bytes(keys.manifest_key).hex(),
        "receipt_key_extra_hex": bytes(keys.receipt_key).hex(),
    }


def _build_v3_taps_and_extra(sender_pub, receiver_pub, sender_ring, receiver_ring, shared_secret):
    sender_eph_pub = ref.x25519_public(SENDER_X25519_PRIV)
    receiver_eph_pub = ref.x25519_public(RECEIVER_X25519_PRIV)
    issuer_pub = ref.ed_public(ref.TEST_ISSUER_SEED)

    # 1) Baseline strong v3 taps carrying verified per-tap TERA proofs.
    strong_tap1 = _build_tap(
        "tap1", SENDER_ID, RECEIVER_ID, sender_ring, SENDER_ED25519_SEED,
        sender_eph_pub, TAP1_NONCE, TAP1_CHALLENGE, TAP_STRONG_TS1,
        STRONG_AOTBC, SENDER_TERA_COUNTER,
    )
    strong_tap1_hash = ref.v3_tap_hash(strong_tap1)
    response_strong = ref.make_response(
        RECEIVER_ED25519_SEED, strong_tap1_hash, TAP1_CHALLENGE,
        RECEIVER_ID, receiver_ring, SESSION_ID.hex(),
    )
    strong_tap2 = _build_tap(
        "tap2", RECEIVER_ID, SENDER_ID, receiver_ring, RECEIVER_ED25519_SEED,
        receiver_eph_pub, TAP2_NONCE, TAP1_CHALLENGE, TAP_STRONG_TS2,
        STRONG_AOTBC, RECEIVER_TERA_COUNTER, response=response_strong,
    )
    replay = ref.TimestampedReplayWindow(clock=TAP_STRONG_TS2)
    verdict1 = ref.audit_tap_v3(
        strong_tap1, issuer_pub, TAP_STRONG_TS2, RECEIVER_ID,
        replay=replay, expected_tag="tap1",
    )
    verdict2 = ref.audit_tap_v3(
        strong_tap2, issuer_pub, TAP_STRONG_TS2, SENDER_ID,
        replay=replay, expected_tag="tap2",
    )
    assert verdict1["score"] == ref.aotbc_score(
        STRONG_AOTBC["tap_ms"], STRONG_AOTBC["motion_var"],
        STRONG_AOTBC["retries"], STRONG_AOTBC["attestation"],
    )
    assert not verdict1["extra_required"] and not verdict2["extra_required"]
    assert verdict1["tera_counter"] == SENDER_TERA_COUNTER
    assert verdict2["tera_counter"] == RECEIVER_TERA_COUNTER
    v3_taps = {
        "aotbc_strong": dict(STRONG_AOTBC),
        "aotbc_score": verdict1["score"],
        "tap1": _tap_entry(strong_tap1, SENDER_TERA_COUNTER),
        "tap2": _tap_entry(strong_tap2, RECEIVER_TERA_COUNTER),
    }

    # 2) Weak Tap1 (sender score 0.677 < 0.70) -> sender-signed TapExtra.
    weak_tap1 = _build_tap(
        "tap1", SENDER_ID, RECEIVER_ID, sender_ring, SENDER_ED25519_SEED,
        sender_eph_pub, TAP1W_NONCE, TAP1W_CHALLENGE, 1790000200,
        WEAK_AOTBC, SENDER_TERA_COUNTER + 1,
    )
    weak1_hash = ref.v3_tap_hash(weak_tap1)
    receive_weak1 = ref.make_response(
        RECEIVER_ED25519_SEED, weak1_hash, TAP1W_CHALLENGE,
        RECEIVER_ID, receiver_ring, SESSION_ID.hex(),
    )
    strong_after_weak = _build_tap(
        "tap2", RECEIVER_ID, SENDER_ID, receiver_ring, RECEIVER_ED25519_SEED,
        receiver_eph_pub, TAP2S_NONCE, TAP1W_CHALLENGE, 1790000205,
        STRONG_AOTBC, RECEIVER_TERA_COUNTER + 1, response=receive_weak1,
    )
    w1_verdict = ref.audit_tap_v3(
        weak_tap1, issuer_pub, 1790000205, RECEIVER_ID, expected_tag="tap1"
    )
    assert w1_verdict["score"] == 0.677 and w1_verdict["extra_required"]
    case_tap1_weak = _extra_case(
        issuer_pub, sender_ring, receiver_ring, shared_secret,
        weak_tap1, strong_after_weak,
        [("tap1", SENDER_ID, sender_ring, SENDER_ED25519_SEED,
          EXTRA1_NONCE, EXTRA1_CHALLENGE, 1790000210)],
    )

    # 3) Weak Tap2 (receiver score 0.677 < 0.70) -> receiver-signed TapExtra.
    strong_weak2_tap1 = _build_tap(
        "tap1", SENDER_ID, RECEIVER_ID, sender_ring, SENDER_ED25519_SEED,
        sender_eph_pub, TAP1S_NONCE, TAP1S_CHALLENGE, 1790000300,
        STRONG_AOTBC, SENDER_TERA_COUNTER + 2,
    )
    weak2_tap1_hash = ref.v3_tap_hash(strong_weak2_tap1)
    response_weak2 = ref.make_response(
        RECEIVER_ED25519_SEED, weak2_tap1_hash, TAP1S_CHALLENGE,
        RECEIVER_ID, receiver_ring, SESSION_ID.hex(),
    )
    weak_tap2 = _build_tap(
        "tap2", RECEIVER_ID, SENDER_ID, receiver_ring, RECEIVER_ED25519_SEED,
        receiver_eph_pub, TAP2W_NONCE, TAP1S_CHALLENGE, 1790000305,
        WEAK_AOTBC, RECEIVER_TERA_COUNTER + 2, response=response_weak2,
    )
    w2_verdict = ref.audit_tap_v3(
        weak_tap2, issuer_pub, 1790000305, SENDER_ID, expected_tag="tap2"
    )
    assert w2_verdict["score"] == 0.677 and w2_verdict["extra_required"]
    case_tap2_weak = _extra_case(
        issuer_pub, sender_ring, receiver_ring, shared_secret,
        strong_weak2_tap1, weak_tap2,
        [("tap2", RECEIVER_ID, receiver_ring, RECEIVER_ED25519_SEED,
          EXTRA2_NONCE, EXTRA2_CHALLENGE, 1790000310)],
    )

    # 4) Both taps weak -> both TapExtra messages bound in deterministic order
    #    (tap1-owner extra first, then tap2-owner extra).
    both_tap1 = _build_tap(
        "tap1", SENDER_ID, RECEIVER_ID, sender_ring, SENDER_ED25519_SEED,
        sender_eph_pub, TAP1W_NONCE, TAP1W_CHALLENGE, 1790000400,
        WEAK_AOTBC, SENDER_TERA_COUNTER + 3,
    )
    both_hash = ref.v3_tap_hash(both_tap1)
    response_both = ref.make_response(
        RECEIVER_ED25519_SEED, both_hash, TAP1W_CHALLENGE,
        RECEIVER_ID, receiver_ring, SESSION_ID.hex(),
    )
    both_tap2 = _build_tap(
        "tap2", RECEIVER_ID, SENDER_ID, receiver_ring, RECEIVER_ED25519_SEED,
        receiver_eph_pub, TAP2W_NONCE, TAP1W_CHALLENGE, 1790000405,
        WEAK_AOTBC, RECEIVER_TERA_COUNTER + 3, response=response_both,
    )
    case_both_weak = _extra_case(
        issuer_pub, sender_ring, receiver_ring, shared_secret,
        both_tap1, both_tap2,
        [
            ("tap1", SENDER_ID, sender_ring, SENDER_ED25519_SEED,
             EXTRA3_NONCE, EXTRA3_CHALLENGE, 1790000410),
            ("tap2", RECEIVER_ID, receiver_ring, RECEIVER_ED25519_SEED,
             EXTRA4_NONCE, EXTRA4_CHALLENGE, 1790000415),
        ],
    )

    normal_keys = ref.derive_session_keys_v3(shared_secret, SESSION_ID, VECTOR_TOTAL_CHUNKS)
    normal_master_hex = ref.v3_master_key(shared_secret, SESSION_ID, None).hex()
    for case in (case_tap1_weak, case_tap2_weak, case_both_weak):
        assert case["master_key_extra_hex"] != normal_master_hex
        assert case["chain_root_extra_hex"] != bytes(normal_keys.chain_root).hex()
        assert case["manifest_key_extra_hex"] != bytes(normal_keys.manifest_key).hex()
        assert case["receipt_key_extra_hex"] != bytes(normal_keys.receipt_key).hex()
    # Non-extra derivation is unchanged and equals the normal v3 master key.
    assert ref.v3_master_key(shared_secret, SESSION_ID, None) == ref.hkdf_sha256(
        shared_secret, SESSION_ID, ref.MASTER_DOMAIN, 32
    )

    aotbc_extra = {
        "weak_aotbc": dict(WEAK_AOTBC),
        "weak_score": ref.aotbc_score(
            WEAK_AOTBC["tap_ms"], WEAK_AOTBC["motion_var"],
            WEAK_AOTBC["retries"], WEAK_AOTBC["attestation"],
        ),
        "strong_aotbc": dict(STRONG_AOTBC),
        "strong_score": ref.aotbc_score(
            STRONG_AOTBC["tap_ms"], STRONG_AOTBC["motion_var"],
            STRONG_AOTBC["retries"], STRONG_AOTBC["attestation"],
        ),
        "extra_aotbc": dict(EXTRA_AOTBC),
        "extra_score": ref.aotbc_score(
            EXTRA_AOTBC["tap_ms"], EXTRA_AOTBC["motion_var"],
            EXTRA_AOTBC["retries"], EXTRA_AOTBC["attestation"],
        ),
        "max_extra_rounds": ref.MAX_EXTRA_ROUNDS,
        "extra_min": ref.EXTRA_MIN,
        "tap1_weak": case_tap1_weak,
        "tap2_weak": case_tap2_weak,
        "both_weak": case_both_weak,
    }
    return v3_taps, aotbc_extra


def _build_revocation_vector(sender_pub: bytes, receiver_pub: bytes) -> dict:
    issuer_pub = revmod.issuer_pub_from_seed(REVOCATION_ISSUER_SEED)
    entries = [
        revmod.RevocationEntry(
            owner_id=SENDER_OWNER_ID,
            device_pub=sender_pub,
            revoked_at=REVOCATION_AT,
            reason="lost",
        )
    ]
    rlist = revmod.build_revocation_list(
        REVOCATION_ISSUER_SEED,
        entries,
        epoch=REVOCATION_EPOCH,
        issued_at=REVOCATION_ISSUED_AT,
    )
    assert rlist.is_revoked(device_pub=sender_pub)
    assert not rlist.is_revoked(device_pub=receiver_pub)
    assert rlist.verify(issuer_pub) is None
    return {
        "issuer_seed_hex": REVOCATION_ISSUER_SEED.hex(),
        "issuer_pub_hex": issuer_pub.hex(),
        "epoch": REVOCATION_EPOCH,
        "issued_at": REVOCATION_ISSUED_AT,
        "revoked_device_pub_hex": sender_pub.hex(),
        "revoked_owner_id_hex": SENDER_OWNER_ID.hex(),
        "not_revoked_device_pub_hex": receiver_pub.hex(),
        "revoked_at": REVOCATION_AT,
        "reason": "lost",
        "list_hash_hex": rlist.list_hash(),
        "canonical_json": rlist.canonical_transport_json(),
        "list_json": rlist.to_pretty_json(),
    }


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
    assert issuer_pub == ref.TEST_ISSUER_PUBLIC

    sender_pub = ref.ed_public(SENDER_ED25519_SEED)
    receiver_pub = ref.ed_public(RECEIVER_ED25519_SEED)
    sender_pub_hex = sender_pub.hex()
    receiver_pub_hex = receiver_pub.hex()

    sender_ring_entry, sender_ring_image = _ring_entry(
        SENDER_OWNER_ID, sender_pub, SENDER_RECOVERY_CODE, issuer_pub
    )
    receiver_ring_entry, receiver_ring_image = _ring_entry(
        RECEIVER_OWNER_ID, receiver_pub, RECEIVER_RECOVERY_CODE, issuer_pub
    )

    sender_eph_pub = ref.x25519_public(SENDER_X25519_PRIV)
    receiver_eph_pub = ref.x25519_public(RECEIVER_X25519_PRIV)
    shared_sender = ref.x25519_shared(SENDER_X25519_PRIV, receiver_eph_pub)
    shared_receiver = ref.x25519_shared(RECEIVER_X25519_PRIV, sender_eph_pub)
    assert shared_sender == shared_receiver

    plaintext = PLAINTEXT_PATTERN(PLAINTEXT_LENGTH)
    total_chunks = (len(plaintext) + ref.CHUNK - 1) // ref.CHUNK
    assert total_chunks == 4

    master_key = ref.hkdf_sha256(shared_sender, SESSION_ID, ref.MASTER_DOMAIN, 32)
    keys = ref.derive_session_keys_v3(shared_sender, SESSION_ID, total_chunks)
    chain_root = bytes(keys.chain_root)
    manifest_key = bytes(keys.manifest_key)
    receipt_key = bytes(keys.receipt_key)
    assert chain_root == ref.v3_chain_root(master_key, SESSION_ID, total_chunks)
    assert manifest_key == ref.v3_manifest_key(chain_root, SESSION_ID)
    assert receipt_key == ref.v3_receipt_key(master_key, SESSION_ID)

    chain_states = ref.v3_chain_states(chain_root, SESSION_ID, total_chunks)
    assert len(chain_states) == total_chunks + 1
    chunk_keys_hex = [
        ref.v3_chunk_key(chain_states[i], SESSION_ID, i, total_chunks).hex()
        for i in range(total_chunks)
    ]
    chunk_keys_dir1_hex = [
        ref.v3_chunk_key(
            chain_states[i],
            SESSION_ID,
            i,
            total_chunks,
            ref.V3_DIR_RECEIVER_TO_SENDER,
        ).hex()
        for i in range(total_chunks)
    ]

    policy = {
        "max_views": 2,
        "not_before": None,
        "expires_at": None,
        "recipient": "bravo",
        "recipient_pub": receiver_pub_hex,
        "destruction": "cryptographic_erasure",
        "note": "v3 FSKE ratchet vector fixture",
    }
    policies: list = []
    policy_obj = ref.PolicyV2.from_dict(policy)
    policy_set_canonical = ref.policy_set_canonical(policy_obj, policies)
    policy_digest = ref.policy_digest(policy_obj, policies)

    session = {
        "schedule": ref.SCHEDULE_RATCHET_V3,
        "session_id_hex": SESSION_ID.hex(),
        "filename": FILENAME,
        "sender_eph_priv_hex": SENDER_X25519_PRIV.hex(),
        "sender_eph_pub_hex": sender_eph_pub.hex(),
        "receiver_eph_priv_hex": RECEIVER_X25519_PRIV.hex(),
        "receiver_eph_pub_hex": receiver_eph_pub.hex(),
        "shared_secret_hex": shared_sender.hex(),
        "master_key_hex": master_key.hex(),
        "chain_root_hex": chain_root.hex(),
        "manifest_key_hex": manifest_key.hex(),
        "receipt_key_hex": receipt_key.hex(),
        "policy": policy,
        "policies": policies,
        "policy_set_canonical": policy_set_canonical,
        "policy_digest_hex": policy_digest.hex(),
        "total_chunks": total_chunks,
        "chain_states_hex": [state.hex() for state in chain_states],
        "chunk_keys_hex": chunk_keys_hex,
        "chunk_keys_direction1_hex": chunk_keys_dir1_hex,
        "chunk_key_direction": ref.V3_DIR_SENDER_TO_RECEIVER,
        "receipt_key_direction": ref.V3_DIR_RECEIVER_TO_SENDER,
    }

    ciphertext = ref.v3_seal_bytes(
        plaintext,
        chain_root,
        SESSION_ID,
        sender_pub,
        receiver_pub,
        policy_digest,
        FILENAME,
    )
    ciphertext_digest = hashlib.sha256(ciphertext).digest()
    manifest_mac_hex = ref.v3_manifest_mac(
        manifest_key,
        SESSION_ID,
        len(ciphertext),
        total_chunks,
        ciphertext_digest,
    ).hex()
    receipt_mac_hex = ref.v3_receipt_mac(
        receipt_key, SESSION_ID, manifest_mac_hex, len(ciphertext)
    ).hex()

    frames = ref.v3_parse_frames(ciphertext, SESSION_ID)
    assert len(frames) == total_chunks
    frame_entries = []
    for frame in frames:
        aad = ref.v3_build_aad(
            SESSION_ID,
            sender_pub,
            receiver_pub,
            policy_digest,
            FILENAME,
            frame.index,
            total_chunks,
        )
        assert frame.nonce == ref.v3_chunk_nonce(SESSION_ID, frame.index)
        assert frame.raw[0] == ref.V3_FRAME_VERSION
        frame_entries.append(
            {
                "index": frame.index,
                "nonce_hex": frame.nonce.hex(),
                "aad_hex": aad.hex(),
                "frame_base64": ref.b64e(frame.raw),
                "ciphertext_sha256_hex": hashlib.sha256(frame.raw).hexdigest(),
            }
        )

    assert (
        ref.v3_open_bytes(
            ciphertext,
            chain_root,
            SESSION_ID,
            sender_pub,
            receiver_pub,
            policy_digest,
            FILENAME,
            total_chunks,
        )
        == plaintext
    )
    assert ref.v3_verify_staged(
        ciphertext,
        chain_root,
        SESSION_ID,
        sender_pub,
        receiver_pub,
        policy_digest,
        FILENAME,
        total_chunks,
    )["chunk_count"] == total_chunks
    assert ref.v3_verify_manifest_mac(
        manifest_key,
        SESSION_ID,
        len(ciphertext),
        total_chunks,
        ciphertext_digest,
        manifest_mac_hex,
    )
    assert ref.v3_verify_receipt_mac(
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
        "receipt_mac_hex": receipt_mac_hex,
        "frames": frame_entries,
    }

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
        schedule=ref.SCHEDULE_RATCHET_V3,
    )
    assert envelope.schedule == ref.SCHEDULE_RATCHET_V3
    assert envelope.policy_digest == policy_digest.hex()
    assert envelope.manifest_mac == manifest_mac_hex
    assert envelope.verify_signature()
    assert envelope.check_integrity(ciphertext)
    assert envelope.check_manifest_mac(
        manifest_key.hex(), len(ciphertext), total_chunks, ciphertext_digest
    )
    assert "schedule" in envelope.unsigned_map()
    assert ref.EnvelopeV2.from_json(envelope.to_json()).to_json() == envelope.to_json()
    pccp = {
        "schedule": ref.SCHEDULE_RATCHET_V3,
        "filename": FILENAME,
        "unsigned_canonical": envelope.unsigned_canonical(),
        "signed_preimage_hex": envelope.signed_preimage().hex(),
        "signature": envelope.signature,
        "envelope_json": envelope.to_json(),
    }

    v3_taps, aotbc_extra = _build_v3_taps_and_extra(
        sender_pub, receiver_pub, sender_ring_image, receiver_ring_image, shared_sender
    )
    revocation_vector = _build_revocation_vector(sender_pub, receiver_pub)

    return {
        "schema": SCHEMA_VERSION,
        "schedule": ref.SCHEDULE_RATCHET_V3,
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
        "rings": {
            "sender": sender_ring_entry,
            "receiver": receiver_ring_entry,
        },
        "session": session,
        "flight": flight,
        "pccp": pccp,
        "v3_taps": v3_taps,
        "aotbc_extra": aotbc_extra,
        "revocation": revocation_vector,
    }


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
