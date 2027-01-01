#!/usr/bin/env python3
"""Self-check harness for the LETHE v2 reference implementation.

Runs the pure-Python reference end-to-end (sender/receiver handshake, key
schedule, FSKE flight, PCCP envelope, TERA, CoRDe) plus all negative/attack
cases, and verifies that the committed v2 test vectors match the generator
byte-for-byte in all three locations.

Usage:
    python tools/check_v2_reference.py

Exit status is 0 only when every check passes.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import platform
import sys
from pathlib import Path

import cryptography

import generate_v2_vectors as gen
import reference_v2 as ref

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tools" / "vectors" / "lethe_v2_vectors.json"
ASSETS = ROOT / "app" / "src" / "main" / "assets" / "lethe_v2_vectors.json"
TEST_RESOURCES = ROOT / "app" / "src" / "test" / "resources" / "lethe_v2_vectors.json"


class Runner:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, name: str, fn) -> None:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - report every failure
            self.failed += 1
            print(f"[FAIL] {name}: {type(exc).__name__}: {exc}")
        else:
            self.passed += 1
            print(f"[ok] {name}")


def assert_raises(exc_types, fn, contains: str | None = None):
    try:
        fn()
    except exc_types as exc:
        if contains is not None and contains not in str(exc):
            raise AssertionError(
                f"expected message containing {contains!r}, got {type(exc).__name__}: {exc}"
            ) from exc
        return exc
    except Exception as exc:  # noqa: BLE001
        raise AssertionError(
            f"expected {exc_types}, got {type(exc).__name__}: {exc}"
        ) from exc
    raise AssertionError(f"expected {exc_types}, but no exception was raised")


def main() -> int:
    print("LETHE v2 reference self-check")
    print(f"  python:       {platform.python_version()} ({sys.executable})")
    print(f"  cryptography: {cryptography.__version__}")
    if VECTORS.exists():
        data = VECTORS.read_bytes()
        print(
            f"  vectors:      {VECTORS} ({len(data)} bytes, "
            f"sha256={hashlib.sha256(data).hexdigest()})"
        )

    if not VECTORS.exists():
        print(f"[FAIL] vector file not found: {VECTORS}")
        print("0 passed, 1 failed")
        return 1

    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    v = vectors
    runner = Runner()

    # ------------------------------------------------------------------
    # Fixtures shared by tests
    # ------------------------------------------------------------------
    issuer_seed = bytes.fromhex(v["test_issuer"]["seed_hex"])
    issuer_pub = bytes.fromhex(v["test_issuer"]["public_key_hex"])
    sender_seed = bytes.fromhex(v["identities"]["sender"]["seed_hex"])
    receiver_seed = bytes.fromhex(v["identities"]["receiver"]["seed_hex"])
    sender_pub = bytes.fromhex(v["identities"]["sender"]["public_key_hex"])
    receiver_pub = bytes.fromhex(v["identities"]["receiver"]["public_key_hex"])
    sender_ring_image = bytes.fromhex(v["rings"]["sender"]["ring_image_hex"])
    receiver_ring_image = bytes.fromhex(v["rings"]["receiver"]["ring_image_hex"])
    session_id = bytes.fromhex(v["session"]["session_id_hex"])
    session_hex = v["session"]["session_id_hex"]
    filename = v["session"]["filename"]
    sender_eph_priv = bytes.fromhex(v["session"]["sender_eph_priv_hex"])
    sender_eph_pub = bytes.fromhex(v["session"]["sender_eph_pub_hex"])
    receiver_eph_priv = bytes.fromhex(v["session"]["receiver_eph_priv_hex"])
    receiver_eph_pub = bytes.fromhex(v["session"]["receiver_eph_pub_hex"])
    shared_secret = bytes.fromhex(v["session"]["shared_secret_hex"])
    master_key = bytes.fromhex(v["session"]["master_key_hex"])
    manifest_key = bytes.fromhex(v["session"]["manifest_key_hex"])
    receipt_key = bytes.fromhex(v["session"]["receipt_key_hex"])
    policy_obj = ref.PolicyV2.from_dict(v["session"]["policy"])
    policy_digest = bytes.fromhex(v["session"]["policy_digest_hex"])
    total_chunks = v["session"]["total_chunks"]
    chunk_keys = [bytes.fromhex(h) for h in v["session"]["chunk_keys_hex"]]
    plaintext = base64.b64decode(v["flight"]["plaintext_base64"])
    ciphertext = base64.b64decode(v["flight"]["ciphertext_base64"])
    ciphertext_digest = hashlib.sha256(ciphertext).digest()
    manifest_mac_hex = v["flight"]["manifest_mac_hex"]
    receipt_mac_hex = v["flight"]["receipt_mac_hex"]
    tap1 = ref.TapMessageV2.from_json(v["taps"]["tap1"]["transport_json"])
    tap2 = ref.TapMessageV2.from_json(v["taps"]["tap2"]["transport_json"])
    tap1_hash = hashlib.sha256(tap1.canon_v2()).digest()
    tap1_ts = tap1.meta["ts"]
    tap2_ts = tap2.meta["ts"]
    envelope = ref.EnvelopeV2.from_json(v["pccp"]["envelope_json"])

    # ------------------------------------------------------------------
    # Vector file and schema
    # ------------------------------------------------------------------
    def test_schema():
        assert v["schema"] == 2
        assert set(v.keys()) == {
            "schema",
            "test_issuer",
            "identities",
            "aotbc",
            "rings",
            "session",
            "taps",
            "flight",
            "pccp",
            "tera",
            "corde",
        }
        assert set(v["test_issuer"].keys()) == {"seed_hex", "public_key_hex"}
        assert set(v["identities"].keys()) == {"sender", "receiver"}
        for name in ("sender", "receiver"):
            assert set(v["identities"][name].keys()) == {"seed_hex", "public_key_hex"}
            assert set(v["rings"][name].keys()) == {
                "owner_id_hex",
                "recovery_code_utf8",
                "ring_image_hex",
                "ring_image_base64",
            }
        assert set(v["session"].keys()) == {
            "session_id_hex",
            "filename",
            "sender_eph_priv_hex",
            "sender_eph_pub_hex",
            "receiver_eph_priv_hex",
            "receiver_eph_pub_hex",
            "shared_secret_hex",
            "master_key_hex",
            "manifest_key_hex",
            "receipt_key_hex",
            "policy",
            "policies",
            "policy_set_canonical",
            "policy_digest_hex",
            "total_chunks",
            "chunk_keys_hex",
        }
        assert set(v["taps"].keys()) == {"tap1", "tap2"}
        assert set(v["taps"]["tap1"].keys()) == {
            "transport_json",
            "canonical_hex",
            "signature_hex",
        }
        assert set(v["taps"]["tap2"].keys()) == {
            "transport_json",
            "canonical_hex",
            "response_hex",
            "signature_hex",
        }
        assert set(v["flight"].keys()) == {
            "plaintext_base64",
            "plaintext_size",
            "chunk_count",
            "ciphertext_base64",
            "ciphertext_size",
            "ciphertext_sha256_hex",
            "manifest_mac_hex",
            "frames",
            "receipt_mac_hex",
        }
        for frame in v["flight"]["frames"]:
            assert set(frame.keys()) == {
                "index",
                "nonce_hex",
                "aad_hex",
                "frame_base64",
                "ciphertext_sha256_hex",
            }
        assert set(v["pccp"].keys()) == {
            "filename",
            "unsigned_canonical",
            "signed_preimage_hex",
            "signature",
            "envelope_json",
        }
        assert set(v["tera"].keys()) == {
            "ring",
            "counter",
            "preimage_hex",
            "record_hex",
            "record_base64",
        }
        assert set(v["corde"].keys()) == {
            "pin_real",
            "pin_duress",
            "salt_hex",
            "iterations",
            "real_hash_hex",
            "duress_hash_hex",
        }
        assert len(v["aotbc"]["cases"]) == 6
        assert any(case["score"] < ref.AOTBC_MIN for case in v["aotbc"]["cases"])

    def test_vector_copies_and_regeneration():
        committed = VECTORS.read_bytes()
        assert ASSETS.exists() and ASSETS.read_bytes() == committed
        assert TEST_RESOURCES.exists() and TEST_RESOURCES.read_bytes() == committed
        regenerated = gen.serialize(gen.build_vectors()).encode("utf-8")
        assert regenerated == committed

    # ------------------------------------------------------------------
    # Issuer, rings, identities
    # ------------------------------------------------------------------
    def test_issuer_and_rings():
        assert issuer_seed == ref.TEST_ISSUER_SEED
        assert issuer_pub == ref.TEST_ISSUER_PUBLIC
        assert ref.ed_public(issuer_seed) == issuer_pub
        assert v["test_issuer"]["seed_hex"] == ref.TEST_ISSUER_SEED.hex()
        for name, image, pub in (
            ("sender", sender_ring_image, sender_pub),
            ("receiver", receiver_ring_image, receiver_pub),
        ):
            entry = v["rings"][name]
            assert len(image) == 128
            assert entry["ring_image_hex"] == image.hex()
            assert entry["ring_image_base64"] == ref.b64e(image)
            ring = ref.Ring.unpack(image)
            assert ring.pack() == image
            assert ring.device_pub == pub
            assert ring.owner_id.hex() == entry["owner_id_hex"]
            assert len(ring.owner_id) == 16
            assert (
                ring.recovery_hash
                == hashlib.sha256(entry["recovery_code_utf8"].encode("utf-8")).digest()[:16]
            )
            assert ring.verify_issuer(issuer_pub)
            assert ref.provision_ring(
                ring.owner_id, pub, entry["recovery_code_utf8"], issuer_seed
            ) == image

    def test_identities_bind_device_keys():
        assert ref.ed_public(sender_seed).hex() == v["identities"]["sender"]["public_key_hex"]
        assert ref.ed_public(receiver_seed).hex() == v["identities"]["receiver"]["public_key_hex"]
        assert ref.Ring.unpack(sender_ring_image).device_pub == sender_pub
        assert ref.Ring.unpack(receiver_ring_image).device_pub == receiver_pub

    # ------------------------------------------------------------------
    # AOTBC
    # ------------------------------------------------------------------
    def test_aotbc_formula_cases():
        for case in v["aotbc"]["cases"]:
            score = ref.aotbc_score(
                case["tap_ms"],
                case["motion_var"],
                case["retries"],
                case["attestation"],
            )
            assert score == case["score"], (case, score)
            assert isinstance(case["score"], float)
        # Boundary / round3 sanity
        assert ref.aotbc_score(420.0, 0.02, 0, True) == 0.985
        assert ref.aotbc_score(80.0, 0.0, 0, True) == 1.0
        assert ref.aotbc_score(1500.0, 0.0, 0, True) == 1.0
        assert ref.aotbc_score(60.0, 0.01, 2, True) == 0.931
        assert ref.aotbc_score(3000.0, 0.1, 1, False) == 0.413
        assert ref.aotbc_score(0.0, 1.0, 5, True) == 0.685
        assert ref.round3(0.9845) == 0.985
        assert ref.round3(0.0) == 0.0

    def test_aotbc_validation_negatives():
        assert_raises(ref.TapError, lambda: ref.aotbc_score(-1.0, 0.0, 0, True))
        assert_raises(ref.TapError, lambda: ref.aotbc_score(100.0, -0.1, 0, True))
        assert_raises(ref.TapError, lambda: ref.aotbc_score(100.0, 0.0, -1, True))
        assert_raises(ref.TapError, lambda: ref.aotbc_score(100.0, 0.0, 0, 1))
        assert_raises(ref.TapError, lambda: ref.aotbc_score(math.nan, 0.0, 0, True))
        assert_raises(
            ref.TapError,
            lambda: ref.validate_aotbc(
                {"tap_ms": 100.0, "motion_var": 0.0, "retries": 0, "attestation": True, "x": 1}
            ),
        )
        bad_meta = {
            "sender": "sender-a",
            "receiver": "receiver-b",
            "session": session_hex,
            "ts": tap1_ts,
            "trust_score": 0.5,
            "aotbc": {"tap_ms": 420.0, "motion_var": 0.02, "retries": 0, "attestation": True},
        }
        assert_raises(
            ref.TapError,
            lambda: ref.sign_tap_message(
                "tap1",
                "sender-a",
                sender_ring_image,
                sender_eph_pub,
                tap1.nonce,
                tap1.challenge,
                bad_meta,
                sender_seed,
            ),
            "AOTBC",
        )
        # Measured aotbc metadata is mandatory and trust_score is bounded [0,1].
        missing_aotbc = {
            "sender": "sender-a",
            "receiver": "receiver-b",
            "session": session_hex,
            "ts": tap1_ts,
            "trust_score": 1.0,
        }
        assert_raises(
            ref.TapError,
            lambda: ref.validate_tap_meta(missing_aotbc),
            "aotbc",
        )
        over_range = {
            "sender": "sender-a",
            "receiver": "receiver-b",
            "session": session_hex,
            "ts": tap1_ts,
            "trust_score": 1.5,
            "aotbc": {"tap_ms": 420.0, "motion_var": 0.02, "retries": 0, "attestation": True},
        }
        assert_raises(
            ref.TapError,
            lambda: ref.validate_tap_meta(over_range),
            "range",
        )

    # ------------------------------------------------------------------
    # Tap transcript v2
    # ------------------------------------------------------------------
    def test_tap1_vector():
        entry = v["taps"]["tap1"]
        msg = tap1
        assert msg.tag == "tap1" and msg.sender_id == "sender-a"
        assert msg.response is None
        assert msg.canon_v2().hex() == entry["canonical_hex"]
        assert msg.signature.hex() == entry["signature_hex"]
        assert msg.verify()
        assert msg.to_json() == entry["transport_json"]
        assert msg.meta["sender"] == "sender-a"
        assert msg.meta["receiver"] == "receiver-b"
        assert msg.meta["session"] == session_hex
        assert msg.meta["ts"] == 1790000000
        assert "aotbc" in msg.meta
        assert isinstance(msg.meta["trust_score"], float)
        assert isinstance(msg.meta["aotbc"]["tap_ms"], float)
        score = ref.audit_tap(
            msg,
            issuer_pub,
            tap1_ts,
            expected_receiver="receiver-b",
            expected_tag="tap1",
        )
        assert score == msg.meta["trust_score"] == 0.985
        assert ref.audit_tap(msg, issuer_pub, tap1_ts - 60) == 0.985
        assert_raises(
            ref.TapError,
            lambda: ref.audit_tap(msg, issuer_pub, tap1_ts - 61),
            "freshness",
        )

    def test_tap_audit_negatives():
        msg = tap1
        assert_raises(
            ref.TapError,
            lambda: ref.audit_tap(msg, b"\x00" * 32, tap1_ts),
            "issuer",
        )
        tampered = copy.deepcopy(msg)
        tampered.signature = bytes([tampered.signature[0] ^ 1]) + tampered.signature[1:]
        assert not tampered.verify()
        assert_raises(
            ref.TapError,
            lambda: ref.audit_tap(tampered, issuer_pub, tap1_ts),
            "signature",
        )
        assert_raises(
            ref.TapError,
            lambda: ref.audit_tap(msg, issuer_pub, tap1_ts + 61),
            "freshness",
        )
        replay = ref.ReplayWindow()
        ref.audit_tap(msg, issuer_pub, tap1_ts, replay=replay)
        assert_raises(
            ref.TapError,
            lambda: ref.audit_tap(msg, issuer_pub, tap1_ts, replay=replay),
            "replay",
        )
        assert_raises(
            ref.TapError,
            lambda: ref.audit_tap(msg, issuer_pub, tap1_ts, expected_receiver="charlie"),
            "receiver",
        )
        assert_raises(
            ref.TapError,
            lambda: ref.audit_tap(msg, issuer_pub, tap1_ts, expected_tag="tap2"),
            "tag",
        )
        weak_meta = {
            "sender": "sender-a",
            "receiver": "receiver-b",
            "session": session_hex,
            "ts": tap1_ts,
            "trust_score": ref.aotbc_score(3000.0, 0.1, 1, False),
            "aotbc": {
                "tap_ms": 3000.0,
                "motion_var": 0.1,
                "retries": 1,
                "attestation": False,
            },
        }
        weak = ref.sign_tap_message(
            "tap1",
            "sender-a",
            sender_ring_image,
            sender_eph_pub,
            tap1.nonce,
            tap1.challenge,
            weak_meta,
            sender_seed,
        )
        assert weak.verify()
        assert_raises(
            ref.TapError,
            lambda: ref.audit_tap(weak, issuer_pub, tap1_ts),
            "AOTBC",
        )
        # Replay window FIFO capacity 128: the 129th nonce evicts the first.
        rw = ref.ReplayWindow()
        for i in range(128):
            rw.remember(ref.be32(i))
        assert rw.contains(ref.be32(0))
        rw.remember(ref.be32(128))
        assert not rw.contains(ref.be32(0))
        assert rw.contains(ref.be32(1))

    def test_tap2_vector_and_response_binding():
        entry = v["taps"]["tap2"]
        msg = tap2
        assert msg.tag == "tap2" and msg.sender_id == "receiver-b"
        assert msg.canon_v2().hex() == entry["canonical_hex"]
        assert msg.signature.hex() == entry["signature_hex"]
        assert msg.response is not None and msg.response.hex() == entry["response_hex"]
        assert msg.verify()
        assert msg.to_json() == entry["transport_json"]
        assert ref.audit_tap(
            msg,
            issuer_pub,
            tap2_ts,
            expected_receiver="sender-a",
            expected_tag="tap2",
        ) == 1.0
        assert ref.verify_response(
            msg.response,
            receiver_pub,
            tap1_hash,
            tap1.challenge,
            "receiver-b",
            receiver_ring_image,
            session_hex,
        )
        assert not ref.verify_response(
            msg.response,
            receiver_pub,
            hashlib.sha256(b"different tap1").digest(),
            tap1.challenge,
            "receiver-b",
            receiver_ring_image,
            session_hex,
        )
        assert not ref.verify_response(
            msg.response,
            receiver_pub,
            tap1_hash,
            bytes([tap1.challenge[0] ^ 1]) + tap1.challenge[1:],
            "receiver-b",
            receiver_ring_image,
            session_hex,
        )
        assert not ref.verify_response(
            msg.response,
            receiver_pub,
            tap1_hash,
            tap1.challenge,
            "mallory",
            receiver_ring_image,
            session_hex,
        )
        assert not ref.verify_response(
            msg.response,
            receiver_pub,
            tap1_hash,
            tap1.challenge,
            "receiver-b",
            sender_ring_image,
            session_hex,
        )
        assert not ref.verify_response(
            msg.response,
            receiver_pub,
            tap1_hash,
            tap1.challenge,
            "receiver-b",
            receiver_ring_image,
            "ff" * 16,
        )
        assert not ref.verify_response(
            msg.response,
            sender_pub,
            tap1_hash,
            tap1.challenge,
            "receiver-b",
            receiver_ring_image,
            session_hex,
        )
        # Domain separation and full-transcript layout.
        canon_resp = ref.canonical_response(
            tap1_hash, tap1.challenge, "receiver-b", receiver_ring_image, session_hex
        )
        assert canon_resp.startswith(ref.RESPONSE_DOMAIN + b"\x00")
        assert not canon_resp.startswith(ref.TAP_DOMAIN)
        expected_len = (
            len(ref.RESPONSE_DOMAIN)
            + 1
            + 32
            + 32
            + 4
            + len("receiver-b".encode("utf-8"))
            + 128
            + 4
            + 32
        )
        assert len(canon_resp) == expected_len
        # Signing with the sender key must not satisfy the receiver response.
        bad_resp = ref.ed_sign(
            sender_seed,
            ref.canonical_response(
                tap1_hash, tap1.challenge, "receiver-b", receiver_ring_image, session_hex
            ),
        )
        assert not ref.verify_response(
            bad_resp,
            receiver_pub,
            tap1_hash,
            tap1.challenge,
            "receiver-b",
            receiver_ring_image,
            session_hex,
        )

    def test_tap_strict_decode_negatives():
        base1 = json.loads(v["taps"]["tap1"]["transport_json"])
        base2 = json.loads(v["taps"]["tap2"]["transport_json"])

        def mutated(base, **changes):
            d = copy.deepcopy(base)
            d.update(changes)
            return d

        assert_raises(
            ref.TapError,
            lambda: ref.TapMessageV2.from_dict(mutated(base1, tag="tap3")),
        )
        assert_raises(
            ref.TapError,
            lambda: ref.TapMessageV2.from_dict(mutated(base1, version=1)),
        )
        assert_raises(
            ref.TapError,
            lambda: ref.TapMessageV2.from_dict(
                mutated(base1, response=ref.b64e(b"\x00" * 64))
            ),
        )
        assert_raises(
            ref.TapError,
            lambda: ref.TapMessageV2.from_dict(mutated(base2, response=None)),
        )
        assert_raises(
            ref.TapError,
            lambda: ref.TapMessageV2.from_dict(
                mutated(base2, response=ref.b64e(b"\x00" * 63))
            ),
        )
        d = copy.deepcopy(base1)
        d["meta"]["session"] = "zz" * 16
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["meta"]["session"] = session_hex.upper()
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["meta"]["session"] = session_hex[:30]
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["meta"]["ts"] = 1790000000.5
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["meta"]["trust_score"] = float("nan")
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        # Non-finite via JSON text (NaN constant) must also be rejected.
        assert_raises(
            ref.TapError,
            lambda: ref.TapMessageV2.from_json(json.dumps(d)),
        )
        d = copy.deepcopy(base1)
        d["meta"]["trust_score"] = float("inf")
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["meta"]["sender"] = "mallory"
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["meta"]["aotbc"]["extra"] = 1
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["meta"]["extra"] = 1
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["ring"] = ref.b64e(b"\x00" * 127)
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["signature"] = ref.b64e(b"\x00" * 63)
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        del d["response"]
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))
        d = copy.deepcopy(base1)
        d["meta"]["trust_score"] = 0.5  # aotbc present, score mismatch
        assert_raises(ref.TapError, lambda: ref.TapMessageV2.from_dict(d))

    # ------------------------------------------------------------------
    # Key schedule
    # ------------------------------------------------------------------
    def test_x25519_and_session_keys():
        assert ref.x25519_public(sender_eph_priv) == sender_eph_pub
        assert ref.x25519_public(receiver_eph_priv) == receiver_eph_pub
        shared_sender = ref.x25519_shared(sender_eph_priv, receiver_eph_pub)
        shared_receiver = ref.x25519_shared(receiver_eph_priv, sender_eph_pub)
        assert shared_sender == shared_receiver == shared_secret
        keys = ref.derive_session_keys(shared_sender, session_id)
        assert bytes(keys.master_key) == master_key
        assert bytes(keys.manifest_key) == manifest_key
        assert bytes(keys.receipt_key) == receipt_key
        assert keys.session_id == session_id
        assert len({master_key, manifest_key, receipt_key}) == 3
        # Different session id / shared secret changes all derived keys.
        other = ref.derive_session_keys(shared_sender, bytes.fromhex("ff" * 16))
        assert bytes(other.master_key) != master_key
        assert bytes(other.manifest_key) != manifest_key
        assert bytes(other.receipt_key) != receipt_key
        # wiped() zeroes the key buffers.
        keys.wiped()
        assert bytes(keys.master_key) == b"\x00" * 32
        assert bytes(keys.manifest_key) == b"\x00" * 32
        assert bytes(keys.receipt_key) == b"\x00" * 32
        assert_raises(
            ref.LetheV2Error,
            lambda: ref.x25519_shared(sender_eph_priv, b"\x00" * 32),
            "zero",
        )
        assert_raises(
            ref.LetheV2Error,
            lambda: ref.derive_session_keys(b"\x00" * 31, session_id),
        )

    def test_fske_chunk_keys():
        assert len(chunk_keys) == total_chunks == 4
        for index in range(total_chunks):
            key = ref.chunk_key(master_key, session_id, index, total_chunks)
            assert key == chunk_keys[index]
            assert key.hex() == v["session"]["chunk_keys_hex"][index]
        assert len(set(chunk_keys)) == total_chunks
        assert master_key not in chunk_keys
        assert manifest_key not in chunk_keys
        assert receipt_key not in chunk_keys
        # total_chunks is bound into the FSKE info string.
        assert ref.chunk_key(master_key, session_id, 0, total_chunks + 1) != chunk_keys[0]
        assert ref.chunk_key(master_key, session_id, 1, total_chunks) != chunk_keys[0]
        assert_raises(
            ref.FlightError,
            lambda: ref.chunk_key(master_key, session_id, total_chunks, total_chunks),
        )
        assert_raises(
            ref.FlightError,
            lambda: ref.chunk_key(master_key, session_id, -1, total_chunks),
        )
        assert_raises(
            ref.FlightError,
            lambda: ref.chunk_key(master_key, session_id, 0, 0),
        )

    # ------------------------------------------------------------------
    # FSKE flight
    # ------------------------------------------------------------------
    def test_flight_vector_matches_reference():
        assert len(plaintext) == 200000 == v["flight"]["plaintext_size"]
        assert plaintext == bytes((i * 31 + 7) % 256 for i in range(200000))
        recomputed = ref.seal_bytes(
            plaintext,
            master_key,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
        )
        assert recomputed == ciphertext
        assert len(ciphertext) == v["flight"]["ciphertext_size"]
        assert v["flight"]["chunk_count"] == total_chunks == 4
        assert ciphertext_digest.hex() == v["flight"]["ciphertext_sha256_hex"]
        assert hashlib.sha256(ciphertext).hexdigest() == v["flight"]["ciphertext_sha256_hex"]
        mm = ref.manifest_mac(
            manifest_key,
            session_id,
            len(ciphertext),
            total_chunks,
            ciphertext_digest,
        ).hex()
        assert mm == manifest_mac_hex
        rm = ref.receipt_mac(receipt_key, session_id, mm, len(ciphertext)).hex()
        assert rm == receipt_mac_hex
        frames = ref.parse_frames(ciphertext, session_id)
        assert len(frames) == len(v["flight"]["frames"]) == 4
        for entry, frame in zip(v["flight"]["frames"], frames):
            assert entry["index"] == frame.index
            assert entry["nonce_hex"] == frame.nonce.hex()
            aad = ref.build_aad(
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
                frame.index,
                total_chunks,
            )
            assert entry["aad_hex"] == aad.hex()
            assert entry["frame_base64"] == ref.b64e(frame.raw)
            assert (
                entry["ciphertext_sha256_hex"]
                == hashlib.sha256(frame.raw).hexdigest()
            )
            assert frame.nonce == session_id[:4] + ref.be32(frame.index) + ref.be32(0)

    def test_flight_vector_open_and_staged_verify():
        staged = ref.verify_staged(
            ciphertext,
            master_key,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
            total_chunks,
        )
        assert staged["chunk_count"] == total_chunks
        assert staged["ciphertext_size"] == len(ciphertext)
        assert staged["ciphertext_digest"] == ciphertext_digest
        opened = ref.open_bytes(
            ciphertext,
            master_key,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
            total_chunks,
        )
        assert opened == plaintext

    def test_flight_roundtrip_200000_fresh():
        fresh_plaintext = bytes((i * 17 + 3) % 256 for i in range(200000))
        fresh_ciphertext = ref.seal_bytes(
            fresh_plaintext,
            master_key,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
        )
        assert len(fresh_ciphertext) == 200000 + 4 * 33
        frames = ref.parse_frames(fresh_ciphertext, session_id)
        assert len(frames) == 4
        for index, frame in enumerate(frames):
            assert frame.nonce == session_id[:4] + ref.be32(index) + ref.be32(0)
        opened = ref.open_bytes(
            fresh_ciphertext,
            master_key,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
        )
        assert opened == fresh_plaintext

    def test_flight_empty_file():
        empty_ciphertext = ref.seal_bytes(
            b"",
            master_key,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
        )
        assert empty_ciphertext == b""
        assert ref.parse_frames(b"", session_id) == []
        staged = ref.verify_staged(
            b"",
            master_key,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
        )
        assert staged["chunk_count"] == 0
        assert staged["ciphertext_size"] == 0
        assert staged["ciphertext_digest"] == hashlib.sha256(b"").digest()
        assert (
            ref.open_bytes(
                b"",
                master_key,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
            )
            == b""
        )
        digest = hashlib.sha256(b"").digest()
        mm = ref.manifest_mac(manifest_key, session_id, 0, 0, digest).hex()
        assert ref.verify_manifest_mac(manifest_key, session_id, 0, 0, digest, mm)
        rm = ref.receipt_mac(receipt_key, session_id, mm, 0).hex()
        assert ref.verify_receipt_mac(receipt_key, session_id, mm, 0, rm)

    def test_flight_chunk_boundaries():
        for size, expected_chunks in (
            (1, 1),
            (65535, 1),
            (65536, 1),
            (65537, 2),
            (131072, 2),
            (131073, 3),
        ):
            piece = bytes((i * 7 + 1) % 256 for i in range(size))
            sealed = ref.seal_bytes(
                piece,
                master_key,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
            )
            assert len(ref.parse_frames(sealed, session_id)) == expected_chunks
            assert (
                ref.open_bytes(
                    sealed,
                    master_key,
                    session_id,
                    sender_pub,
                    receiver_pub,
                    policy_digest,
                    filename,
                )
                == piece
            )

    def test_flight_wrong_aad_rejected():
        def try_open(**overrides):
            args = {
                "master_key": master_key,
                "session_id": session_id,
                "sender_pub": sender_pub,
                "receiver_pub": receiver_pub,
                "policy_digest32": policy_digest,
                "filename": filename,
                "total_chunks": None,
            }
            args.update(overrides)
            return ref.open_bytes(
                ciphertext,
                args["master_key"],
                args["session_id"],
                args["sender_pub"],
                args["receiver_pub"],
                args["policy_digest32"],
                args["filename"],
                args["total_chunks"],
            )

        assert_raises(
            ref.FlightError,
            lambda: try_open(filename="other.pdf.enc"),
        )
        assert_raises(
            ref.FlightError,
            lambda: try_open(policy_digest32=b"\x00" * 32),
        )
        assert_raises(
            ref.FlightError,
            lambda: try_open(sender_pub=receiver_pub),
        )
        assert_raises(
            ref.FlightError,
            lambda: try_open(receiver_pub=sender_pub),
        )
        assert_raises(
            ref.FlightError,
            lambda: try_open(session_id=bytes.fromhex("ff" * 16)),
        )
        assert_raises(
            ref.FlightError,
            lambda: try_open(total_chunks=3),
        )

    def test_flight_reorder_rejected():
        frames = ref.parse_frames(ciphertext, session_id)
        reordered = b"".join(
            frames[i].raw for i in (1, 0, 2, 3)
        )
        assert_raises(
            ref.FlightError,
            lambda: ref.open_bytes(
                reordered,
                master_key,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
            ),
        )
        # Swap sealed bodies while keeping headers/nonces in place.
        f0, f1, f2, f3 = frames
        swapped = (
            b"\x02" + f0.nonce + ref.be32(len(f1.sealed)) + f1.sealed
            + b"\x02" + f1.nonce + ref.be32(len(f0.sealed)) + f0.sealed
            + f2.raw
            + f3.raw
        )
        assert_raises(
            ref.FlightError,
            lambda: ref.open_bytes(
                swapped,
                master_key,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
            ),
        )

    def test_flight_truncation_and_trailing_rejected():
        frames = ref.parse_frames(ciphertext, session_id)
        last_len = len(frames[-1].raw)
        for bad in (
            ciphertext[:-1],
            ciphertext[:-last_len],
            ciphertext[:10],
            ciphertext + b"\x00",
            ciphertext + frames[0].raw,
        ):
            assert_raises(
                ref.FlightError,
                lambda bad=bad: ref.open_bytes(
                    bad,
                    master_key,
                    session_id,
                    sender_pub,
                    receiver_pub,
                    policy_digest,
                    filename,
                ),
            )

    def test_flight_wrong_key_and_tamper_rejected():
        wrong_master = bytes([master_key[0] ^ 1]) + master_key[1:]
        assert_raises(
            ref.FlightError,
            lambda: ref.open_bytes(
                ciphertext,
                wrong_master,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
            ),
        )
        tampered = bytearray(ciphertext)
        tampered[100] ^= 1
        assert_raises(
            ref.FlightError,
            lambda: ref.open_bytes(
                bytes(tampered),
                master_key,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
            ),
        )
        bad_version = bytearray(ciphertext)
        bad_version[0] = 1
        assert_raises(
            ref.FlightError,
            lambda: ref.open_bytes(
                bytes(bad_version),
                master_key,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
            ),
        )
        bad_nonce = bytearray(ciphertext)
        bad_nonce[1] ^= 1
        assert_raises(
            ref.FlightError,
            lambda: ref.open_bytes(
                bytes(bad_nonce),
                master_key,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
            ),
        )
        bad_length = bytearray(ciphertext)
        bad_length[13:17] = (0).to_bytes(4, "big")
        assert_raises(
            ref.FlightError,
            lambda: ref.open_bytes(
                bytes(bad_length),
                master_key,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
            ),
        )
        # A non-final chunk shorter than 64 KiB must be rejected even if
        # framed correctly (craft a structurally short frame).
        short_frame = b"\x02" + ref.chunk_nonce(session_id, 0) + ref.be32(17) + b"\x00" * 17
        second = b"\x02" + ref.chunk_nonce(session_id, 1) + ref.be32(17) + b"\x00" * 17
        assert_raises(
            ref.FlightError,
            lambda: ref.parse_frames(short_frame + second, session_id),
            "non-final",
        )

    def test_manifest_and_receipt_mac_negatives():
        size = len(ciphertext)
        chunks = total_chunks
        wrong_manifest = bytes([manifest_key[0] ^ 1]) + manifest_key[1:]
        wrong_receipt = bytes([receipt_key[0] ^ 1]) + receipt_key[1:]
        wrong_digest = bytes([ciphertext_digest[0] ^ 1]) + ciphertext_digest[1:]
        assert ref.verify_manifest_mac(
            manifest_key, session_id, size, chunks, ciphertext_digest, manifest_mac_hex
        )
        assert not ref.verify_manifest_mac(
            wrong_manifest, session_id, size, chunks, ciphertext_digest, manifest_mac_hex
        )
        assert not ref.verify_manifest_mac(
            manifest_key, session_id, size + 1, chunks, ciphertext_digest, manifest_mac_hex
        )
        assert not ref.verify_manifest_mac(
            manifest_key, session_id, size, chunks + 1, ciphertext_digest, manifest_mac_hex
        )
        assert not ref.verify_manifest_mac(
            manifest_key, session_id, size, chunks, wrong_digest, manifest_mac_hex
        )
        assert not ref.verify_manifest_mac(
            manifest_key, session_id, size, chunks, ciphertext_digest, "00" * 32
        )
        assert not ref.verify_manifest_mac(
            manifest_key, session_id, size, chunks, ciphertext_digest, "nothex"
        )
        assert ref.verify_receipt_mac(
            receipt_key, session_id, manifest_mac_hex, size, receipt_mac_hex
        )
        assert not ref.verify_receipt_mac(
            wrong_receipt, session_id, manifest_mac_hex, size, receipt_mac_hex
        )
        assert not ref.verify_receipt_mac(
            receipt_key, session_id, manifest_mac_hex, size + 1, receipt_mac_hex
        )
        assert not ref.verify_receipt_mac(
            receipt_key, session_id, "00" * 32, size, receipt_mac_hex
        )
        assert not ref.verify_receipt_mac(
            receipt_key, session_id, manifest_mac_hex, size, "ff" * 32
        )
        assert not ref.verify_receipt_mac(
            receipt_key, session_id, manifest_mac_hex, size, "bad"
        )

    # ------------------------------------------------------------------
    # PCCP v2
    # ------------------------------------------------------------------
    def test_pccp_vector():
        p = v["pccp"]
        assert envelope.filename == filename == "report.pdf.enc"
        assert envelope.unsigned_canonical() == p["unsigned_canonical"]
        assert envelope.signed_preimage().hex() == p["signed_preimage_hex"]
        assert envelope.signature == p["signature"]
        assert envelope.to_json() == p["envelope_json"]
        assert envelope.verify_signature()
        assert ref.PccpV2.verify_signature(envelope)
        assert envelope.check_integrity(ciphertext)
        assert ref.PccpV2.check_integrity(envelope, ciphertext)
        assert envelope.policy_digest == policy_digest.hex()
        assert envelope.policy_digest == v["session"]["policy_digest_hex"]
        assert envelope.check_manifest_mac(
            manifest_key.hex(), len(ciphertext), total_chunks, ciphertext_digest
        )
        assert ref.PccpV2.check_manifest_mac(
            envelope,
            manifest_key.hex(),
            len(ciphertext),
            total_chunks,
            ciphertext_digest,
        )
        assert envelope.manifest_mac == manifest_mac_hex
        assert envelope.integrity_hash == "sha256:" + ciphertext_digest.hex()
        selected = ref.enforce_policy(
            envelope, "bravo", receiver_pub.hex(), tap1_ts, session_hex
        )
        assert selected == envelope.policy
        assert selected.recipient_pub == receiver_pub.hex()
        assert ref.select_policy(envelope, "bravo", receiver_pub.hex()) == envelope.policy
        assert ref.select_policy(envelope, "charlie", receiver_pub.hex()) == envelope.policy
        # Policy set canonical / digest reproduce the session vector.
        canonical = ref.policy_set_canonical(policy_obj, [])
        assert canonical == v["session"]["policy_set_canonical"]
        assert ref.policy_digest(policy_obj, []).hex() == policy_digest.hex()

    def test_pccp_policy_edit_breaks_signature():
        base = json.loads(v["pccp"]["envelope_json"])

        def edit_note(d):
            d["policy"]["note"] = "tampered"

        def edit_max_views(d):
            d["policy"]["max_views"] = 99

        def edit_manifest_mac(d):
            d["manifest_mac"] = "00" * 32

        for mutator in (edit_note, edit_max_views, edit_manifest_mac):
            d = copy.deepcopy(base)
            mutator(d)
            edited = ref.EnvelopeV2.from_json(ref.python_json(d))
            assert not edited.verify_signature()
            assert_raises(
                ref.PolicyError,
                lambda edited=edited: ref.enforce_policy(
                    edited, "bravo", receiver_pub.hex(), tap1_ts, session_hex
                ),
                "signature",
            )

    def test_pccp_wrong_recipient_rejected():
        wrong_pub = "00" * 32
        assert ref.select_policy(envelope, "bravo", wrong_pub) is None
        assert_raises(
            ref.PolicyError,
            lambda: ref.enforce_policy(
                envelope, "bravo", wrong_pub, tap1_ts, session_hex
            ),
            "recipient",
        )
        assert_raises(
            ref.PolicyError,
            lambda: ref.enforce_policy(
                envelope, "bravo", sender_pub.hex(), tap1_ts, session_hex
            ),
            "recipient",
        )

    def test_pccp_session_binding_integrity_and_mac():
        assert_raises(
            ref.PolicyError,
            lambda: ref.enforce_policy(
                envelope, "bravo", receiver_pub.hex(), tap1_ts, "ff" * 16
            ),
            "session",
        )
        assert not envelope.check_integrity(ciphertext + b"x")
        assert not envelope.check_integrity(b"")
        wrong_digest = bytes([ciphertext_digest[0] ^ 1]) + ciphertext_digest[1:]
        assert not envelope.check_manifest_mac(
            manifest_key.hex(), len(ciphertext), total_chunks, wrong_digest
        )
        assert not envelope.check_manifest_mac(
            manifest_key.hex(), len(ciphertext) + 1, total_chunks, ciphertext_digest
        )
        assert not envelope.check_manifest_mac(
            manifest_key.hex(), len(ciphertext), total_chunks + 1, ciphertext_digest
        )
        assert not envelope.check_manifest_mac(
            ("00" * 32), len(ciphertext), total_chunks, ciphertext_digest
        )
        base = json.loads(v["pccp"]["envelope_json"])
        base["integrity_hash"] = "sha256:" + "00" * 32
        edited = ref.EnvelopeV2.from_json(ref.python_json(base))
        assert not edited.verify_signature()
        assert not edited.check_integrity(ciphertext)

    def test_pccp_time_lock_and_expiry():
        locked_policy = {
            "max_views": 1,
            "not_before": tap1_ts + 100,
            "expires_at": None,
            "recipient": "bravo",
            "recipient_pub": receiver_pub.hex(),
            "destruction": "cryptographic_erasure",
            "note": "time lock test",
        }
        env_locked = ref.seal_envelope(
            sender_seed,
            filename,
            sender_pub.hex(),
            session_hex,
            locked_policy,
            [],
            ciphertext,
            manifest_key,
            total_chunks,
            ciphertext_digest,
        )
        assert env_locked.verify_signature()
        assert_raises(
            ref.PolicyError,
            lambda: ref.enforce_policy(
                env_locked, "bravo", receiver_pub.hex(), tap1_ts + 99
            ),
            "time-locked",
        )
        assert ref.enforce_policy(
            env_locked, "bravo", receiver_pub.hex(), tap1_ts + 100
        ).recipient == "bravo"
        assert ref.enforce_policy(
            env_locked, "bravo", receiver_pub.hex(), tap1_ts + 101
        ).recipient == "bravo"

        expiring_policy = {
            "max_views": 1,
            "not_before": None,
            "expires_at": tap1_ts + 10,
            "recipient": "bravo",
            "recipient_pub": receiver_pub.hex(),
            "destruction": "cryptographic_erasure",
            "note": "expiry test",
        }
        env_expiring = ref.seal_envelope(
            sender_seed,
            filename,
            sender_pub.hex(),
            session_hex,
            expiring_policy,
            [],
            ciphertext,
            manifest_key,
            total_chunks,
            ciphertext_digest,
        )
        assert ref.enforce_policy(
            env_expiring, "bravo", receiver_pub.hex(), tap1_ts
        ).recipient == "bravo"
        assert ref.enforce_policy(
            env_expiring, "bravo", receiver_pub.hex(), tap1_ts + 10
        ).recipient == "bravo"
        assert_raises(
            ref.PolicyError,
            lambda: ref.enforce_policy(
                env_expiring, "bravo", receiver_pub.hex(), tap1_ts + 11
            ),
            "expired",
        )

    def test_pccp_multi_policy():
        base_policy = {
            "max_views": 2,
            "not_before": None,
            "expires_at": None,
            "recipient": "alpha",
            "recipient_pub": "*",
            "destruction": "cryptographic_erasure",
            "note": "base policy",
        }
        second_policy = {
            "max_views": 3,
            "not_before": None,
            "expires_at": None,
            "recipient": "bravo",
            "recipient_pub": receiver_pub.hex(),
            "destruction": "cryptographic_erasure",
            "note": "second policy",
        }
        env_multi = ref.seal_envelope(
            sender_seed,
            filename,
            sender_pub.hex(),
            session_hex,
            base_policy,
            [second_policy],
            ciphertext,
            manifest_key,
            total_chunks,
            ciphertext_digest,
        )
        assert env_multi.verify_signature()
        assert env_multi.policy_digest != policy_digest.hex()
        assert len(env_multi.policies) == 1
        selected = ref.enforce_policy(
            env_multi, "bravo", receiver_pub.hex(), tap1_ts
        )
        assert selected.recipient == "bravo" and selected.max_views == 3
        selected_base = ref.enforce_policy(env_multi, "alpha", "11" * 32, tap1_ts)
        assert selected_base.recipient == "alpha" and selected_base.max_views == 2
        # First matching policy wins: base "*" + label "alpha" matches before
        # the second policy whose recipient_pub equals the viewer pubkey.
        selected_first = ref.enforce_policy(
            env_multi, "alpha", receiver_pub.hex(), tap1_ts
        )
        assert selected_first.recipient == "alpha"
        # Second policy binds by pubkey even when label differs.
        selected_second = ref.enforce_policy(
            env_multi, "charlie", receiver_pub.hex(), tap1_ts
        )
        assert selected_second.recipient == "bravo"
        assert_raises(
            ref.PolicyError,
            lambda: ref.enforce_policy(env_multi, "charlie", "11" * 32, tap1_ts),
            "recipient",
        )
        # Canonical policy set includes both policies.
        canonical = ref.policy_set_canonical(base_policy, [second_policy])
        assert canonical == ref.python_json(
            {"policy": base_policy, "policies": [second_policy]}
        )
        assert ref.policy_digest(base_policy, [second_policy]).hex() == env_multi.policy_digest

    def test_pccp_invalid_fields_and_destruction():
        base_policy = v["session"]["policy"]
        assert_raises(
            ref.PolicyError,
            lambda: ref.PolicyV2.from_dict({**base_policy, "max_views": 0}),
        )
        assert_raises(
            ref.PolicyError,
            lambda: ref.PolicyV2.from_dict({**base_policy, "max_views": True}),
        )
        assert_raises(
            ref.PolicyError,
            lambda: ref.PolicyV2.from_dict({**base_policy, "recipient_pub": "xyz"}),
        )
        assert_raises(
            ref.PolicyError,
            lambda: ref.PolicyV2.from_dict({**base_policy, "not_before": "tomorrow"}),
        )
        assert_raises(
            ref.PolicyError,
            lambda: ref.PolicyV2.from_dict({k: val for k, val in base_policy.items() if k != "note"}),
        )
        bad_destruction = {**base_policy, "destruction": "overwrite"}
        env_bad = ref.seal_envelope(
            sender_seed,
            filename,
            sender_pub.hex(),
            session_hex,
            bad_destruction,
            [],
            ciphertext,
            manifest_key,
            total_chunks,
            ciphertext_digest,
        )
        assert env_bad.verify_signature()
        assert_raises(
            ref.PolicyError,
            lambda: ref.enforce_policy(env_bad, "bravo", receiver_pub.hex(), tap1_ts),
            "destruction",
        )
        base = json.loads(v["pccp"]["envelope_json"])

        def expect_bad(mutator):
            d = copy.deepcopy(base)
            mutator(d)
            assert_raises(
                ref.PolicyError,
                lambda d=d: ref.EnvelopeV2.from_json(ref.python_json(d)),
            )

        expect_bad(lambda d: d.pop("signature"))
        expect_bad(lambda d: d.__setitem__("version", 1))
        expect_bad(lambda d: d.__setitem__("version", True))
        expect_bad(lambda d: d.__setitem__("sender_pub", "zz"))
        expect_bad(lambda d: d.__setitem__("session_id", "00" * 15))
        expect_bad(lambda d: d.__setitem__("policy_digest", "00" * 31))
        expect_bad(lambda d: d.__setitem__("integrity_hash", "md5:" + "00" * 32))
        expect_bad(lambda d: d.__setitem__("policies", {}))
        expect_bad(lambda d: d.__setitem__("signature", "ed25519:1234"))
        expect_bad(lambda d: d.__setitem__("ciphertext_size", -1))
        expect_bad(lambda d: d.__setitem__("chunk_count", "4"))
        expect_bad(lambda d: d["policy"].__setitem__("max_views", 0))
        expect_bad(lambda d: d.__setitem__("extra", 1))

    # ------------------------------------------------------------------
    # TERA
    # ------------------------------------------------------------------
    def test_tera_vector_and_layout():
        t = v["tera"]
        record = bytes.fromhex(t["record_hex"])
        preimage = bytes.fromhex(t["preimage_hex"])
        assert t["ring"] == "sender" and t["counter"] == 5
        assert len(record) == 105 and len(t["record_hex"]) == 210
        assert base64.b64decode(t["record_base64"]) == record
        assert len(preimage) == len(ref.TERA_DOMAIN) + 1 + 41
        assert ref.tera_preimage(sender_ring_image, 5).hex() == t["preimage_hex"]
        assert preimage[len(ref.TERA_DOMAIN) + 1 :] == record[:41]
        assert ref.create_tera_record(sender_ring_image, sender_seed, 5) == record
        parsed = ref.parse_tera_record(record, sender_ring_image)
        ring = ref.Ring.unpack(sender_ring_image)
        assert parsed.version == 2
        assert parsed.counter == 5
        assert parsed.owner_id == ring.owner_id
        assert parsed.ring_hash16 == hashlib.sha256(sender_ring_image).digest()[:16]
        assert parsed.signature == record[41:105]
        assert ref.tera_ring_hash16(sender_ring_image) == parsed.ring_hash16
        # Tampered records.
        assert_raises(
            ref.TeraError,
            lambda: ref.parse_tera_record(record[:-1], sender_ring_image),
        )
        assert_raises(
            ref.TeraError,
            lambda: ref.parse_tera_record(b"\x01" + record[1:], sender_ring_image),
        )
        assert_raises(
            ref.TeraError,
            lambda: ref.parse_tera_record(
                record[:1] + bytes([record[1] ^ 1]) + record[2:], sender_ring_image
            ),
        )
        assert_raises(
            ref.TeraError,
            lambda: ref.parse_tera_record(
                record[:41] + bytes([record[41] ^ 1]) + record[42:], sender_ring_image
            ),
        )
        assert_raises(
            ref.TeraError,
            lambda: ref.parse_tera_record(
                record[:33] + ref.be64(6) + record[41:], sender_ring_image
            ),
        )
        assert_raises(
            ref.TeraError,
            lambda: ref.parse_tera_record(record, receiver_ring_image),
        )

    def test_tera_self_attest_rollback_and_peer_pin():
        record5 = bytes.fromhex(v["tera"]["record_hex"])
        new_record, new_counter = ref.tera_self_attest(
            sender_ring_image, sender_seed, record5, 5
        )
        assert new_counter == 6
        assert new_record == ref.create_tera_record(sender_ring_image, sender_seed, 6)
        assert ref.parse_tera_record(new_record, sender_ring_image).counter == 6
        assert_raises(
            ref.TeraError,
            lambda: ref.tera_self_attest(
                sender_ring_image, sender_seed, record5, 4
            ),
            "counter",
        )
        assert_raises(
            ref.TeraError,
            lambda: ref.tera_self_attest(
                sender_ring_image, sender_seed, record5, 6
            ),
            "counter",
        )
        record4 = ref.create_tera_record(sender_ring_image, sender_seed, 4)
        assert ref.tera_verify_peer_pin(record5, sender_ring_image) == 5
        assert ref.tera_verify_peer_pin(record5, sender_ring_image, 5) == 5
        assert ref.tera_verify_peer_pin(new_record, sender_ring_image, 5) == 6
        assert_raises(
            ref.TeraError,
            lambda: ref.tera_verify_peer_pin(record4, sender_ring_image, 5),
            "rollback",
        )
        assert_raises(
            ref.TeraError,
            lambda: ref.tera_verify_peer_pin(record5, sender_ring_image, 6),
            "rollback",
        )
        assert ref.tera_increment(5) == 6
        assert_raises(
            ref.TeraError,
            lambda: ref.tera_increment(0xFFFFFFFFFFFFFFFF),
            "overflow",
        )
        # Deterministic replay of the old counter 5 record after increment 6.
        assert_raises(
            ref.TeraError,
            lambda: ref.tera_verify_peer_pin(record5, sender_ring_image, new_counter),
            "rollback",
        )

    # ------------------------------------------------------------------
    # CoRDe
    # ------------------------------------------------------------------
    def test_corde_classification_and_vector():
        c = v["corde"]
        salt = bytes.fromhex(c["salt_hex"])
        iterations = c["iterations"]
        assert len(salt) == 16
        assert iterations == 120000
        real_hash = ref.corde_hash(c["pin_real"], salt, iterations)
        duress_hash = ref.corde_hash(c["pin_duress"], salt, iterations)
        assert real_hash.hex() == c["real_hash_hex"]
        assert duress_hash.hex() == c["duress_hash_hex"]
        vault = ref.PinVaultState(
            salt, iterations, real_hash, salt, iterations, duress_hash
        )
        assert vault.classify(c["pin_real"]) == "REAL"
        assert vault.classify(c["pin_duress"]) == "DURESS"
        assert vault.classify("000000") == "NONE"
        assert vault.classify("") == "NONE"
        vault2 = ref.create_pin_vault(
            c["pin_real"], c["pin_duress"], salt, iterations
        )
        assert vault2 == vault
        assert vault2.classify(c["pin_real"]) == "REAL"
        assert vault2.classify(c["pin_duress"]) == "DURESS"
        assert_raises(
            ref.CordeError,
            lambda: ref.create_pin_vault(c["pin_real"], c["pin_real"], salt, iterations),
        )
        assert_raises(
            ref.CordeError,
            lambda: ref.corde_hash("x", b"short", iterations),
        )

    # ------------------------------------------------------------------
    # End-to-end sender/receiver flow
    # ------------------------------------------------------------------
    def test_end_to_end_sender_receiver():
        sender_replay = ref.ReplayWindow()
        receiver_replay = ref.ReplayWindow()
        # Sender emits tap1 -> receiver audits + pins sender ring.
        assert ref.audit_tap(
            tap1,
            issuer_pub,
            tap1_ts,
            expected_receiver="receiver-b",
            replay=receiver_replay,
            expected_tag="tap1",
        ) == 0.985
        # Receiver emits tap2 (full-transcript response) -> sender audits.
        tap1_digest = hashlib.sha256(tap1.canon_v2()).digest()
        assert ref.verify_response(
            tap2.response,
            receiver_pub,
            tap1_digest,
            tap1.challenge,
            tap2.sender_id,
            tap2.ring,
            tap1.meta["session"],
        )
        assert ref.audit_tap(
            tap2,
            issuer_pub,
            tap2_ts,
            expected_receiver="sender-a",
            replay=sender_replay,
            expected_tag="tap2",
        ) == 1.0
        # Both sides derive the same session keys.
        shared = ref.x25519_shared(sender_eph_priv, receiver_eph_pub)
        assert shared == ref.x25519_shared(receiver_eph_priv, sender_eph_pub)
        keys = ref.derive_session_keys(shared, bytes.fromhex(tap1.meta["session"]))
        master = bytes(keys.master_key)
        manifest = bytes(keys.manifest_key)
        receipt = bytes(keys.receipt_key)
        # Sender seals a fresh payload and builds the signed envelope.
        fresh = bytes((i * 13 + 5) % 256 for i in range(150000))
        pol = ref.PolicyV2.from_dict(v["session"]["policy"])
        pd = ref.policy_digest(pol, [])
        ct = ref.seal_bytes(
            fresh,
            master,
            session_id,
            sender_pub,
            receiver_pub,
            pd,
            filename,
        )
        staged = ref.verify_staged(
            ct,
            master,
            session_id,
            sender_pub,
            receiver_pub,
            pd,
            filename,
        )
        assert staged["chunk_count"] == 3
        digest = hashlib.sha256(ct).digest()
        mm = ref.manifest_mac(
            manifest, session_id, len(ct), staged["chunk_count"], digest
        ).hex()
        assert ref.verify_manifest_mac(
            manifest, session_id, len(ct), staged["chunk_count"], digest, mm
        )
        env = ref.seal_envelope(
            sender_seed,
            filename,
            sender_pub.hex(),
            session_hex,
            pol,
            [],
            ct,
            manifest,
            staged["chunk_count"],
            digest,
        )
        assert env.verify_signature()
        assert env.check_integrity(ct)
        assert env.check_manifest_mac(
            manifest.hex(), len(ct), staged["chunk_count"], digest
        )
        selected = ref.enforce_policy(
            env, "bravo", receiver_pub.hex(), tap1_ts, session_hex
        )
        assert selected.recipient == "bravo"
        assert env.session_id == session_hex
        assert env.policy_digest == pd.hex()
        opened = ref.open_bytes(
            ct,
            master,
            session_id,
            sender_pub,
            receiver_pub,
            pd,
            filename,
            staged["chunk_count"],
        )
        assert opened == fresh
        rm = ref.receipt_mac(receipt, session_id, mm, len(ct)).hex()
        assert ref.verify_receipt_mac(receipt, session_id, mm, len(ct), rm)
        assert not ref.verify_receipt_mac(receipt, session_id, mm, len(ct), "00" * 32)

    # ------------------------------------------------------------------
    # Run all checks
    # ------------------------------------------------------------------
    tests = [
        ("vector schema and top-level keys", test_schema),
        ("vector copies and deterministic regeneration", test_vector_copies_and_regeneration),
        ("test issuer and ring attestation", test_issuer_and_rings),
        ("identities bind ring device keys", test_identities_bind_device_keys),
        ("AOTBC formula vector cases", test_aotbc_formula_cases),
        ("AOTBC validation negatives", test_aotbc_validation_negatives),
        ("tap1 vector canonical/signature/audit", test_tap1_vector),
        ("tap audit negatives (issuer/sig/freshness/replay/label/AOTBC)", test_tap_audit_negatives),
        ("tap2 vector and full-transcript response binding", test_tap2_vector_and_response_binding),
        ("tap strict decode negatives", test_tap_strict_decode_negatives),
        ("X25519 and session key schedule vector", test_x25519_and_session_keys),
        ("FSKE chunk key derivation and separation", test_fske_chunk_keys),
        ("flight vector matches reference bytes/frames/AAD/MACs", test_flight_vector_matches_reference),
        ("flight vector open and staged verify", test_flight_vector_open_and_staged_verify),
        ("flight roundtrip 200000B fresh", test_flight_roundtrip_200000_fresh),
        ("flight empty file", test_flight_empty_file),
        ("flight chunk boundaries", test_flight_chunk_boundaries),
        ("flight rejects wrong AAD", test_flight_wrong_aad_rejected),
        ("flight rejects reorder", test_flight_reorder_rejected),
        ("flight rejects truncation and trailing bytes", test_flight_truncation_and_trailing_rejected),
        ("flight rejects wrong key and tampered frames", test_flight_wrong_key_and_tamper_rejected),
        ("manifest MAC and receipt MAC negatives", test_manifest_and_receipt_mac_negatives),
        ("PCCP vector canonical/signature/integrity/MAC/enforce", test_pccp_vector),
        ("PCCP policy edit breaks signature", test_pccp_policy_edit_breaks_signature),
        ("PCCP wrong recipient rejected", test_pccp_wrong_recipient_rejected),
        ("PCCP session binding, integrity and MAC negatives", test_pccp_session_binding_integrity_and_mac),
        ("PCCP time lock and expiry", test_pccp_time_lock_and_expiry),
        ("PCCP multi-policy selection", test_pccp_multi_policy),
        ("PCCP invalid fields and destruction", test_pccp_invalid_fields_and_destruction),
        ("TERA vector record layout and verification", test_tera_vector_and_layout),
        ("TERA self-attest, rollback and peer pin", test_tera_self_attest_rollback_and_peer_pin),
        ("CoRDe PBKDF2 classification and vector", test_corde_classification_and_vector),
        ("end-to-end sender/receiver handshake and flight", test_end_to_end_sender_receiver),
    ]
    for name, fn in tests:
        runner.check(name, fn)

    print(f"\n{runner.passed} passed, {runner.failed} failed")
    return 0 if runner.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
