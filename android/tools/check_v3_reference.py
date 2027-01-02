#!/usr/bin/env python3
"""Self-check harness for the LETHE v3 FSKE ratchet reference and vectors.

Verifies the committed v3 vectors match the generator byte-for-byte in all
three locations, exercises the v3 ratchet schedule / frame / envelope
vectors and negatives, and confirms the existing v2 vector files were not
modified. Usage: python tools/check_v3_reference.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import platform
import sys
from pathlib import Path

import cryptography

import generate_v3_vectors as gen
import reference_v2 as ref
import revocation as revmod

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tools" / "vectors" / "lethe_v3_vectors.json"
ASSETS = ROOT / "app" / "src" / "main" / "assets" / "lethe_v3_vectors.json"
TEST_RESOURCES = ROOT / "app" / "src" / "test" / "resources" / "lethe_v3_vectors.json"

V2_VECTORS = [
    ROOT / "tools" / "vectors" / "lethe_v2_vectors.json",
    ROOT / "app" / "src" / "main" / "assets" / "lethe_v2_vectors.json",
    ROOT / "app" / "src" / "test" / "resources" / "lethe_v2_vectors.json",
]
V2_VECTOR_SHA256 = "4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea"


class Runner:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, name: str, fn) -> None:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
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
        raise AssertionError(f"expected {exc_types}, got {type(exc).__name__}: {exc}") from exc
    raise AssertionError(f"expected {exc_types}, but no exception was raised")


def main() -> int:
    print("LETHE v3 FSKE reference self-check")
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

    v = json.loads(VECTORS.read_text(encoding="utf-8"))
    runner = Runner()

    issuer_seed = bytes.fromhex(v["test_issuer"]["seed_hex"])
    issuer_pub = bytes.fromhex(v["test_issuer"]["public_key_hex"])
    sender_seed = bytes.fromhex(v["identities"]["sender"]["seed_hex"])
    receiver_seed = bytes.fromhex(v["identities"]["receiver"]["seed_hex"])
    sender_pub = bytes.fromhex(v["identities"]["sender"]["public_key_hex"])
    receiver_pub = bytes.fromhex(v["identities"]["receiver"]["public_key_hex"])
    sender_ring_image = bytes.fromhex(v["rings"]["sender"]["ring_image_hex"])
    receiver_ring_image = bytes.fromhex(v["rings"]["receiver"]["ring_image_hex"])
    session_id = bytes.fromhex(v["session"]["session_id_hex"])
    SENDER_ID = gen.SENDER_ID
    RECEIVER_ID = gen.RECEIVER_ID
    filename = v["session"]["filename"]
    sender_eph_priv = bytes.fromhex(v["session"]["sender_eph_priv_hex"])
    receiver_eph_priv = bytes.fromhex(v["session"]["receiver_eph_priv_hex"])
    sender_eph_pub = bytes.fromhex(v["session"]["sender_eph_pub_hex"])
    receiver_eph_pub = bytes.fromhex(v["session"]["receiver_eph_pub_hex"])
    shared_secret = bytes.fromhex(v["session"]["shared_secret_hex"])
    master_key = bytes.fromhex(v["session"]["master_key_hex"])
    chain_root = bytes.fromhex(v["session"]["chain_root_hex"])
    manifest_key = bytes.fromhex(v["session"]["manifest_key_hex"])
    receipt_key = bytes.fromhex(v["session"]["receipt_key_hex"])
    policy_obj = ref.PolicyV2.from_dict(v["session"]["policy"])
    policy_digest = bytes.fromhex(v["session"]["policy_digest_hex"])
    total_chunks = v["session"]["total_chunks"]
    chain_states = [bytes.fromhex(h) for h in v["session"]["chain_states_hex"]]
    chunk_keys = [bytes.fromhex(h) for h in v["session"]["chunk_keys_hex"]]
    chunk_keys_dir1 = [bytes.fromhex(h) for h in v["session"]["chunk_keys_direction1_hex"]]
    plaintext = base64.b64decode(v["flight"]["plaintext_base64"])
    ciphertext = base64.b64decode(v["flight"]["ciphertext_base64"])
    ciphertext_digest = hashlib.sha256(ciphertext).digest()
    manifest_mac_hex = v["flight"]["manifest_mac_hex"]
    receipt_mac_hex = v["flight"]["receipt_mac_hex"]
    envelope = ref.EnvelopeV2.from_json(v["pccp"]["envelope_json"])

    def test_schema_and_copies():
        assert v["schema"] == 3
        assert v["schedule"] == ref.SCHEDULE_RATCHET_V3
        assert set(v.keys()) == {
            "schema",
            "schedule",
            "test_issuer",
            "identities",
            "rings",
            "session",
            "flight",
            "pccp",
            "v3_taps",
            "aotbc_extra",
            "revocation",
        }
        assert set(v["session"].keys()) == {
            "schedule",
            "session_id_hex",
            "filename",
            "sender_eph_priv_hex",
            "sender_eph_pub_hex",
            "receiver_eph_priv_hex",
            "receiver_eph_pub_hex",
            "shared_secret_hex",
            "master_key_hex",
            "chain_root_hex",
            "manifest_key_hex",
            "receipt_key_hex",
            "policy",
            "policies",
            "policy_set_canonical",
            "policy_digest_hex",
            "total_chunks",
            "chain_states_hex",
            "chunk_keys_hex",
            "chunk_keys_direction1_hex",
            "chunk_key_direction",
            "receipt_key_direction",
        }
        assert set(v["flight"].keys()) == {
            "plaintext_base64",
            "plaintext_size",
            "chunk_count",
            "ciphertext_base64",
            "ciphertext_size",
            "ciphertext_sha256_hex",
            "manifest_mac_hex",
            "receipt_mac_hex",
            "frames",
        }
        assert set(v["pccp"].keys()) == {
            "schedule",
            "filename",
            "unsigned_canonical",
            "signed_preimage_hex",
            "signature",
            "envelope_json",
        }
        committed = VECTORS.read_bytes()
        assert ASSETS.read_bytes() == committed
        assert TEST_RESOURCES.read_bytes() == committed
        regenerated = gen.serialize(gen.build_vectors()).encode("utf-8")
        assert regenerated == committed, "v3 vectors are not deterministic"
        for path in V2_VECTORS:
            assert hashlib.sha256(path.read_bytes()).hexdigest() == V2_VECTOR_SHA256, (
                f"v2 vector file changed: {path}"
            )

    def test_identities_and_rings():
        assert ref.ed_public(sender_seed) == sender_pub
        assert ref.ed_public(receiver_seed) == receiver_pub
        assert ref.ed_public(issuer_seed) == issuer_pub
        assert len(sender_ring_image) == 128 and len(receiver_ring_image) == 128
        assert ref.Ring.unpack(sender_ring_image).verify_issuer(issuer_pub)
        assert ref.Ring.unpack(receiver_ring_image).verify_issuer(issuer_pub)
        assert bytes.fromhex(v["rings"]["sender"]["ring_image_hex"]) == sender_ring_image
        assert ref.b64e(sender_ring_image) == v["rings"]["sender"]["ring_image_base64"]

    def test_key_schedule():
        assert ref.x25519_public(sender_eph_priv) == sender_eph_pub
        assert ref.x25519_public(receiver_eph_priv) == receiver_eph_pub
        assert ref.x25519_shared(sender_eph_priv, receiver_eph_pub) == shared_secret
        assert shared_secret.hex() == v["session"]["shared_secret_hex"]
        assert master_key == ref.hkdf_sha256(
            shared_secret, session_id, ref.MASTER_DOMAIN, 32
        )
        assert chain_root == ref.v3_chain_root(master_key, session_id, total_chunks)
        assert manifest_key == ref.v3_manifest_key(chain_root, session_id)
        assert receipt_key == ref.v3_receipt_key(master_key, session_id)
        keys = ref.derive_session_keys_v3(shared_secret, session_id, total_chunks)
        assert bytes(keys.chain_root) == chain_root
        assert bytes(keys.manifest_key) == manifest_key
        assert bytes(keys.receipt_key) == receipt_key
        assert keys.wiped()
        assert len(chain_states) == total_chunks + 1
        assert chain_states[0] == chain_root
        for i in range(total_chunks):
            assert chain_states[i + 1] == ref.v3_next_chain_state(
                chain_states[i], session_id, i + 1, total_chunks
            )
            k = ref.v3_chunk_key(chain_states[i], session_id, i, total_chunks)
            assert k.hex() == v["session"]["chunk_keys_hex"][i]
            assert k == chunk_keys[i]
            k1 = ref.v3_chunk_key(
                chain_states[i],
                session_id,
                i,
                total_chunks,
                ref.V3_DIR_RECEIVER_TO_SENDER,
            )
            assert k1.hex() == v["session"]["chunk_keys_direction1_hex"][i]
            assert k != k1
        # v3 chunk keys differ from the legacy v2 per-chunk derivation.
        assert chunk_keys[0] != ref.chunk_key(chain_root, session_id, 0, total_chunks)
        assert chunk_keys[0] != ref.chunk_key(master_key, session_id, 0, total_chunks)
        # chainRoot is bound to totalChunks; manifestKey derives from chainRoot.
        assert ref.v3_chain_root(master_key, session_id, total_chunks + 1) != chain_root
        assert ref.v3_manifest_key(
            ref.v3_chain_root(master_key, session_id, total_chunks + 1), session_id
        ) != manifest_key
        assert len({k.hex() for k in chunk_keys}) == total_chunks
        assert receipt_key not in chunk_keys
        assert_raises(
            ref.LetheV2Error,
            lambda: ref.derive_session_keys_v3(shared_secret, session_id, -1),
        )
        assert_raises(
            ref.FlightError,
            lambda: ref.v3_chunk_key(chain_states[0], session_id, total_chunks, total_chunks),
        )
        assert_raises(
            ref.FlightError,
            lambda: ref.v3_chunk_key(chain_states[0], session_id, 0, total_chunks, 2),
        )

    def test_flight_frames_and_macs():
        assert total_chunks == 4 and len(ciphertext) == v["flight"]["ciphertext_size"]
        assert hashlib.sha256(ciphertext).hexdigest() == v["flight"]["ciphertext_sha256_hex"]
        assert ref.v3_seal_bytes(
            plaintext,
            chain_root,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
        ) == ciphertext
        assert manifest_mac_hex == ref.v3_manifest_mac(
            manifest_key, session_id, len(ciphertext), total_chunks, ciphertext_digest
        ).hex()
        assert receipt_mac_hex == ref.v3_receipt_mac(
            receipt_key, session_id, manifest_mac_hex, len(ciphertext)
        ).hex()
        assert manifest_mac_hex != ref.manifest_mac(
            manifest_key, session_id, len(ciphertext), total_chunks, ciphertext_digest
        ).hex()
        assert receipt_mac_hex != ref.receipt_mac(
            receipt_key, session_id, manifest_mac_hex, len(ciphertext)
        ).hex()
        frames = ref.v3_parse_frames(ciphertext, session_id)
        assert len(frames) == total_chunks
        for frame, entry in zip(frames, v["flight"]["frames"]):
            assert frame.index == entry["index"]
            assert frame.raw[0] == 0x03
            assert frame.nonce.hex() == entry["nonce_hex"]
            assert frame.raw == base64.b64decode(entry["frame_base64"])
            aad = ref.v3_build_aad(
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
                frame.index,
                total_chunks,
            )
            assert aad.hex() == entry["aad_hex"]
            assert hashlib.sha256(frame.raw).hexdigest() == entry["ciphertext_sha256_hex"]
        # v3 frames are not accepted by the v2 parser (version 0x03 != 0x02).
        assert_raises(ref.FlightError, lambda: ref.parse_frames(ciphertext, session_id))

    def test_flight_open_and_negatives():
        assert ref.v3_open_bytes(
            ciphertext,
            chain_root,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
            total_chunks,
        ) == plaintext
        staged = ref.v3_verify_staged(
            ciphertext,
            chain_root,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
            total_chunks,
        )
        assert staged["chunk_count"] == total_chunks
        assert ref.v3_verify_manifest_mac(
            manifest_key,
            session_id,
            len(ciphertext),
            total_chunks,
            ciphertext_digest,
            manifest_mac_hex,
        )
        assert ref.v3_verify_receipt_mac(
            receipt_key, session_id, manifest_mac_hex, len(ciphertext), receipt_mac_hex
        )
        # Wrong chain root fails GCM tags.
        wrong_root = bytes([chain_root[0] ^ 1]) + chain_root[1:]
        assert_raises(
            ref.FlightError,
            lambda: ref.v3_open_bytes(
                ciphertext,
                wrong_root,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
                total_chunks,
            ),
            "authentication",
        )
        # Wrong total chunks cannot parse/verify.
        assert_raises(
            ref.FlightError,
            lambda: ref.v3_open_bytes(
                ciphertext,
                chain_root,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
                total_chunks - 1,
            ),
        )
        # Tampered body.
        tampered = bytearray(ciphertext)
        tampered[-1] ^= 1
        assert_raises(
            ref.FlightError,
            lambda: ref.v3_open_bytes(
                bytes(tampered),
                chain_root,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
                total_chunks,
            ),
        )
        # Truncated and trailing bytes.
        assert_raises(
            ref.FlightError,
            lambda: ref.v3_open_bytes(
                ciphertext[:-5],
                chain_root,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
                total_chunks,
            ),
        )
        assert_raises(
            ref.FlightError,
            lambda: ref.v3_open_bytes(
                ciphertext + b"\x03",
                chain_root,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
                total_chunks,
            ),
        )
        # Reordered frames (swap first two) fail nonce check.
        raw_frames = [f.raw for f in ref.v3_parse_frames(ciphertext, session_id)]
        reordered = raw_frames[1] + raw_frames[0] + b"".join(raw_frames[2:])
        assert_raises(
            ref.FlightError,
            lambda: ref.v3_open_bytes(
                reordered,
                chain_root,
                session_id,
                sender_pub,
                receiver_pub,
                policy_digest,
                filename,
                total_chunks,
            ),
        )
        # Empty plaintext -> zero chunks; roundtrips to empty.
        empty_ct = ref.v3_seal_bytes(
            b"", chain_root, session_id, sender_pub, receiver_pub, policy_digest, filename
        )
        assert empty_ct == b""
        assert ref.v3_open_bytes(
            empty_ct,
            chain_root,
            session_id,
            sender_pub,
            receiver_pub,
            policy_digest,
            filename,
            0,
        ) == b""
        # Chunk boundaries 1, CHUNK, CHUNK+1 roundtrip.
        for n in (1, ref.CHUNK, ref.CHUNK + 1):
            pt = bytes((i * 13 + 5) % 256 for i in range(n))
            total = (n + ref.CHUNK - 1) // ref.CHUNK
            keys_n = ref.derive_session_keys_v3(shared_secret, session_id, total)
            ct = ref.v3_seal_bytes(
                pt, bytes(keys_n.chain_root), session_id, sender_pub, receiver_pub,
                policy_digest, filename,
            )
            assert ref.v3_open_bytes(
                ct, bytes(keys_n.chain_root), session_id, sender_pub, receiver_pub,
                policy_digest, filename, total,
            ) == pt
            keys_n.wiped()

    def test_envelope_schedule():
        assert envelope.schedule == ref.SCHEDULE_RATCHET_V3
        assert "schedule" in envelope.unsigned_map()
        assert v["pccp"]["unsigned_canonical"] == envelope.unsigned_canonical()
        assert v["pccp"]["signed_preimage_hex"] == envelope.signed_preimage().hex()
        assert v["pccp"]["signature"] == envelope.signature
        assert v["pccp"]["envelope_json"] == envelope.to_json()
        assert envelope.verify_signature()
        assert envelope.check_integrity(ciphertext)
        assert envelope.check_manifest_mac(
            manifest_key.hex(), len(ciphertext), total_chunks, ciphertext_digest
        )
        assert not envelope.check_manifest_mac(
            manifest_key.hex(), len(ciphertext), total_chunks, bytes([ciphertext_digest[0] ^ 1]) + ciphertext_digest[1:]
        )
        parsed = ref.EnvelopeV2.from_json(envelope.to_json())
        assert parsed.schedule == ref.SCHEDULE_RATCHET_V3
        assert parsed.to_json() == envelope.to_json()
        # Unsupported schedules are rejected, and removing the signed schedule
        # from the transport JSON breaks the envelope signature.
        def bad_schedule():
            ref.EnvelopeV2(
                version=ref.PROTOCOL_VERSION,
                filename=envelope.filename,
                sender_pub=envelope.sender_pub,
                session_id=envelope.session_id,
                policy_digest=envelope.policy_digest,
                integrity_hash=envelope.integrity_hash,
                manifest_mac=envelope.manifest_mac,
                ciphertext_size=envelope.ciphertext_size,
                chunk_count=envelope.chunk_count,
                policy=envelope.policy,
                policies=envelope.policies,
                signature=envelope.signature,
                schedule="fske_other",
            )

        assert_raises(ref.PolicyError, bad_schedule)
        stripped = json.loads(envelope.to_json())
        del stripped["schedule"]
        stripped_env = ref.EnvelopeV2.from_json(json.dumps(stripped))
        assert stripped_env.schedule is None
        assert not stripped_env.verify_signature()
        # Legacy v2 envelope canonical bytes are unchanged (no schedule field).
        v2_data = json.loads(V2_VECTORS[0].read_text(encoding="utf-8"))
        v2_env = ref.EnvelopeV2.from_json(v2_data["pccp"]["envelope_json"])
        assert v2_env.schedule is None
        assert "schedule" not in v2_env.unsigned_map()
        assert v2_env.unsigned_canonical() == v2_data["pccp"]["unsigned_canonical"]
        assert v2_env.verify_signature()

    def test_timestamped_replay_window():
        rw = ref.TimestampedReplayWindow(clock=1000)
        for i in range(129):
            nonce = ref.be32(i)
            assert not rw.contains(nonce, 1000)
            rw.remember(nonce, 1000)
        # 129th/130th nonces did not evict the first (no FIFO eviction).
        assert rw.contains(ref.be32(0), 1000)
        assert len(rw.entries) == 129
        # Within window duplicate is rejected by caller check; after 60s window
        # entries prune and the old nonce is no longer retained.
        assert rw.contains(ref.be32(0), 1060)
        assert not rw.contains(ref.be32(0), 1061)
        assert len(rw.entries) == 0
        # Full cache fails closed instead of evicting a live nonce.
        full = ref.TimestampedReplayWindow(capacity=4, clock=2000)
        for i in range(4):
            full.remember(ref.be32(i), 2000)
        assert_raises(ref.TapError, lambda: full.remember(ref.be32(4), 2000), "replay cache full")
        assert full.contains(ref.be32(0), 2000)
        # After the window expires the cache prunes and accepts new nonces.
        full.remember(ref.be32(4), 2061)
        assert full.contains(ref.be32(4), 2061)
        assert not full.contains(ref.be32(0), 2061)

    def test_v3_tap_tera_vectors():
        v3_taps = v["v3_taps"]
        assert v3_taps["aotbc_score"] == 0.985
        tap1 = ref.TapMessageV2.from_json(v3_taps["tap1"]["transport_json"])
        tap2 = ref.TapMessageV2.from_json(v3_taps["tap2"]["transport_json"])
        assert tap1.tag == "tap1" and tap2.tag == "tap2"
        assert tap1.canon_v2().hex() == v3_taps["tap1"]["canonical_hex"]
        assert tap2.canon_v2().hex() == v3_taps["tap2"]["canonical_hex"]
        assert tap1.signature.hex() == v3_taps["tap1"]["signature_hex"]
        assert tap2.signature.hex() == v3_taps["tap2"]["signature_hex"]
        assert tap1.to_json() == v3_taps["tap1"]["transport_json"]
        assert tap2.to_json() == v3_taps["tap2"]["transport_json"]
        assert ref.v3_tap_hash(tap1).hex() == v3_taps["tap1"]["tap_hash_hex"]
        assert ref.v3_tap_hash(tap2).hex() == v3_taps["tap2"]["tap_hash_hex"]
        assert tap1.verify() and tap2.verify()
        assert ref.verify_response(
            tap2.response, receiver_pub, ref.v3_tap_hash(tap1), tap1.challenge,
            RECEIVER_ID, receiver_ring_image, v["session"]["session_id_hex"],
        )
        # meta.tera parses, verifies under the carrying ring and matches meta.
        for tap, counter in ((tap1, 7), (tap2, 11)):
            tera = ref.validate_tap_tera_meta(tap.meta["tera"])
            record = ref.parse_tera_record(tera["record"], tap.ring)
            assert record.counter == counter == tera["counter"]
            assert record.ring_hash16.hex() == tera["ring_hash16"]
            assert tap.meta["tera"]["record"] == v["v3_taps"][
                "tap1" if tap.tag == "tap1" else "tap2"
            ]["tera_record_base64"]
        # v3 audit accepts the strong taps, reports TERA counter and no extra.
        rw = ref.TimestampedReplayWindow(clock=1790000105)
        verdict1 = ref.audit_tap_v3(
            tap1, issuer_pub, 1790000105, RECEIVER_ID, replay=rw,
            expected_tag="tap1", peer_last_seen_counter=6, peer_pinned_counter=7,
        )
        verdict2 = ref.audit_tap_v3(
            tap2, issuer_pub, 1790000105, SENDER_ID, replay=rw,
            expected_tag="tap2", peer_last_seen_counter=10, peer_pinned_counter=11,
        )
        assert verdict1["score"] == 0.985 and not verdict1["extra_required"]
        assert verdict2["score"] == 0.985 and not verdict2["extra_required"]
        assert verdict1["tera_counter"] == 7 and verdict2["tera_counter"] == 11
        # Replay of the same signed tap is rejected by the replay window.
        assert_raises(ref.TapError, lambda: ref.audit_tap_v3(
            tap1, issuer_pub, 1790000105, RECEIVER_ID, replay=rw, expected_tag="tap1",
        ), "replay")
        # PEER TERA rules: strict monotonic (> last seen) and >= pinned baseline.
        assert_raises(ref.TapError, lambda: ref.audit_tap_v3(
            tap1, issuer_pub, 1790000105, RECEIVER_ID, peer_last_seen_counter=7,
        ), "rollback")
        assert_raises(ref.TapError, lambda: ref.audit_tap_v3(
            tap1, issuer_pub, 1790000105, RECEIVER_ID, peer_pinned_counter=8,
        ), "pinned")
        # Missing meta.tera is rejected by v3 audit.
        meta_no_tera = {k: val for k, val in tap1.meta.items() if k != "tera"}
        tap_no_tera = ref.sign_tap_message(
            "tap1", tap1.sender_id, tap1.ring, tap1.eph_pub, tap1.nonce,
            tap1.challenge, meta_no_tera, sender_seed,
        )
        assert_raises(ref.TapError, lambda: ref.audit_tap_v3(
            tap_no_tera, issuer_pub, 1790000105, RECEIVER_ID,
        ), "TERA")
        # Mismatched meta.tera.counter / ring_hash16 / record fail closed.
        def tampered_tera(mutator):
            bad_meta = json.loads(json.dumps(tap1.meta))
            mutator(bad_meta["tera"])
            return ref.sign_tap_message(
                "tap1", tap1.sender_id, tap1.ring, tap1.eph_pub, tap1.nonce,
                tap1.challenge, bad_meta, sender_seed,
            )

        assert_raises(ref.TapError, lambda: ref.audit_tap_v3(
            tampered_tera(lambda t: t.__setitem__("counter", t["counter"] + 1)),
            issuer_pub, 1790000105, RECEIVER_ID,
        ), "TERA")
        assert_raises(ref.TapError, lambda: ref.audit_tap_v3(
            tampered_tera(lambda t: t.__setitem__("ring_hash16", "00" * 16)),
            issuer_pub, 1790000105, RECEIVER_ID,
        ), "TERA")
        assert_raises(ref.TapError, lambda: ref.audit_tap_v3(
            tampered_tera(lambda t: t.__setitem__("record", "AAAA")),
            issuer_pub, 1790000105, RECEIVER_ID,
        ), "tera")
        # A valid TERA record for a different ring must fail record verification
        # even though meta.tera structurally parses and the tap is re-signed.
        meta_wrong_ring = json.loads(json.dumps(tap1.meta))
        meta_wrong_ring["tera"] = ref.make_tap_tera_meta(receiver_ring_image, receiver_seed, 7)
        wrong_ring_tap = ref.sign_tap_message(
            "tap1", tap1.sender_id, tap1.ring, tap1.eph_pub, tap1.nonce,
            tap1.challenge, meta_wrong_ring, sender_seed,
        )
        assert_raises(ref.TapError, lambda: ref.audit_tap_v3(
            wrong_ring_tap, issuer_pub, 1790000105, RECEIVER_ID,
        ), "TERA")

    def test_aotbc_extra_vectors():
        extra = v["aotbc_extra"]
        assert extra["weak_score"] == 0.677 < 0.7
        assert extra["strong_score"] == 0.985 >= 0.7
        assert extra["max_extra_rounds"] == 2 and extra["extra_min"] == 0.7
        assert ref.require_aotbc_gates(extra["weak_aotbc"]) == 0.677
        # Hard gates remain immediate fail-closed even for the weak fixture shape.
        for mutate in (
            lambda a: a.__setitem__("attestation", False),
            lambda a: a.__setitem__("tap_ms", 5001.0),
            lambda a: a.__setitem__("tap_ms", 49.0),
            lambda a: a.__setitem__("motion_var", 0.51),
            lambda a: a.__setitem__("retries", 4),
        ):
            bad = dict(extra["weak_aotbc"])
            mutate(bad)
            assert_raises(ref.TapError, lambda b=bad: ref.require_aotbc_gates(b), "fail-closed")
        normal_master = bytes.fromhex(v["session"]["master_key_hex"])
        normal_root = bytes.fromhex(v["session"]["chain_root_hex"])
        normal_manifest = bytes.fromhex(v["session"]["manifest_key_hex"])
        for case_name in ("tap1_weak", "tap2_weak", "both_weak"):
            case = extra[case_name]
            tap1 = ref.TapMessageV2.from_json(case["tap1_transport_json"])
            tap2 = ref.TapMessageV2.from_json(case["tap2_transport_json"])
            assert ref.v3_tap_hash(tap1).hex() == case["tap1_hash_hex"]
            assert ref.v3_tap_hash(tap2).hex() == case["tap2_hash_hex"]
            # Weak taps are flagged extra_required (not fail-closed) by audit.
            if "tap1" in case["for_taps"]:
                verdict = ref.audit_tap_v3(
                    tap1, issuer_pub, tap1.meta["ts"], RECEIVER_ID, expected_tag="tap1"
                )
                assert verdict["extra_required"] and verdict["score"] == 0.677
            if "tap2" in case["for_taps"]:
                verdict = ref.audit_tap_v3(
                    tap2, issuer_pub, tap2.meta["ts"], SENDER_ID, expected_tag="tap2"
                )
                assert verdict["extra_required"] and verdict["score"] == 0.677
            extra_replay = ref.TimestampedReplayWindow(clock=1790001000)
            parsed_extras = []
            for entry in case["extras"]:
                e = ref.TapExtraV3.from_json(entry["transport_json"])
                assert e.canon_extra().hex() == entry["canonical_hex"]
                assert e.signature.hex() == entry["signature_hex"]
                assert e.extra_nonce.hex() == entry["extra_nonce_hex"]
                assert e.extra_challenge.hex() == entry["extra_challenge_hex"]
                assert e.to_json() == entry["transport_json"]
                for_tap = "tap1" if e.sender_id == SENDER_ID else "tap2"
                assert for_tap in case["for_taps"]
                expected_recv = tap1.meta["receiver"] if for_tap == "tap1" else tap2.meta["receiver"]
                expected_ring = tap1.ring if for_tap == "tap1" else tap2.ring
                result = ref.audit_tap_extra(
                    e, issuer_pub, e.meta["ts"], expected_recv,
                    e.extra_challenge, 1, tap1, tap2,
                    expected_ring=expected_ring, for_tap=for_tap, replay=extra_replay,
                )
                assert result["passed"] and result["score"] == 0.985
                parsed_extras.append(e)
            transcript = ref.v3_extra_transcript_hash([e.canon_extra() for e in parsed_extras])
            assert transcript.hex() == case["extra_hash_hex"]
            # Order matters: reversed transcript hash differs for both_weak.
            if len(parsed_extras) > 1:
                rev = ref.v3_extra_transcript_hash([e.canon_extra() for e in reversed(parsed_extras)])
                assert rev != transcript
            keys = ref.derive_session_keys_v3(shared_secret, session_id, total_chunks, extra_hash=transcript)
            assert ref.v3_master_key(shared_secret, session_id, transcript).hex() == case["master_key_extra_hex"]
            assert keys.chain_root.hex() == case["chain_root_extra_hex"]
            assert keys.manifest_key.hex() == case["manifest_key_extra_hex"]
            assert keys.receipt_key.hex() == case["receipt_key_extra_hex"]
            assert bytes.fromhex(case["master_key_extra_hex"]) != normal_master
            assert bytes(keys.chain_root) != normal_root
            assert bytes(keys.manifest_key) != normal_manifest
            # Stripping the extra round yields the normal keys and breaks MACs.
            stripped = ref.derive_session_keys_v3(shared_secret, session_id, total_chunks)
            assert bytes(stripped.chain_root) == normal_root
            assert bytes(stripped.manifest_key) == normal_manifest
            digest = hashlib.sha256(b"stripped-extra-flight").digest()
            mac_hex = ref.v3_manifest_mac(
                bytes(keys.manifest_key), session_id, 123, total_chunks, digest
            ).hex()
            assert not ref.v3_verify_manifest_mac(
                bytes(stripped.manifest_key), session_id, 123, total_chunks, digest, mac_hex
            )
            receipt_hex = ref.v3_receipt_mac(
                bytes(keys.receipt_key), session_id, mac_hex, 123
            ).hex()
            assert not ref.v3_verify_receipt_mac(
                bytes(stripped.receipt_key), session_id, mac_hex, 123, receipt_hex
            )

        # Negative extra-round checks against the tap1_weak fixture.
        case = extra["tap1_weak"]
        tap1 = ref.TapMessageV2.from_json(case["tap1_transport_json"])
        tap2 = ref.TapMessageV2.from_json(case["tap2_transport_json"])
        entry = case["extras"][0]
        good = ref.TapExtraV3.from_json(entry["transport_json"])
        challenge = good.extra_challenge
        now = good.meta["ts"]
        base_kwargs = dict(
            issuer_pub=issuer_pub, now=now, expected_receiver=RECEIVER_ID,
            expected_challenge=challenge, expected_round=1, tap1=tap1, tap2=tap2,
            expected_ring=tap1.ring, for_tap="tap1",
        )
        assert ref.audit_tap_extra(good, **base_kwargs)["passed"]
        # Replay: same extra nonce in the same window rejected.
        rr = ref.TimestampedReplayWindow(clock=now)
        ref.audit_tap_extra(good, replay=rr, **base_kwargs)
        assert_raises(ref.TapError, lambda: ref.audit_tap_extra(good, replay=rr, **base_kwargs), "replay")
        # Wrong challenge / wrong round / stale timestamp.
        assert_raises(ref.TapError, lambda: ref.audit_tap_extra(
            good, **{**base_kwargs, "expected_challenge": b"\x00" * 32}
        ), "challenge")
        assert_raises(ref.TapError, lambda: ref.audit_tap_extra(
            good, **{**base_kwargs, "expected_round": 2}
        ), "round")
        assert_raises(ref.TapError, lambda: ref.audit_tap_extra(
            good, **{**base_kwargs, "now": now + 61}
        ), "freshness")
        # Wrong ring / wrong receiver / wrong tap hash (properly re-signed).
        extra_dict = good.to_dict()
        tampered_sig = dict(extra_dict)
        sig = bytearray(good.signature)
        sig[0] ^= 1
        tampered_sig["signature"] = ref.b64e(bytes(sig))
        bad_sig = ref.TapExtraV3.from_dict(tampered_sig)
        assert not bad_sig.verify()
        assert_raises(ref.TapError, lambda: ref.audit_tap_extra(bad_sig, **base_kwargs), "signature")
        wrong_ring = dict(extra_dict)
        wrong_ring["ring"] = ref.b64e(receiver_ring_image)
        wrong_ring["sender_id"] = RECEIVER_ID
        wrong_ring["meta"] = dict(good.meta, sender=RECEIVER_ID)
        wr = ref.TapExtraV3.from_dict(wrong_ring)
        wr.sign(receiver_seed)
        assert_raises(ref.TapError, lambda: ref.audit_tap_extra(
            wr, **{**base_kwargs, "expected_ring": tap1.ring}
        ), "ring")
        hash_dict = good.to_dict()
        hash_dict["tap2_hash"] = ref.b64e(b"\x11" * 32)
        bad_hash = ref.TapExtraV3.from_dict(hash_dict)
        bad_hash.sign(sender_seed)
        assert_raises(ref.TapError, lambda: ref.audit_tap_extra(
            bad_hash, **base_kwargs
        ), "transcript hash")
        # Hard-gated AOTBC in an extra message fails closed immediately.
        gate_dict = good.to_dict()
        aotbc_bad = dict(good.meta["aotbc"], attestation=False)
        gate_dict["meta"] = dict(good.meta, aotbc=aotbc_bad, trust_score=0.585)
        gate = ref.TapExtraV3.from_dict(gate_dict)
        gate.sign(sender_seed)
        assert_raises(ref.TapError, lambda: ref.audit_tap_extra(gate, **base_kwargs), "fail-closed")
        # Low-score extra: round 1 asks for another round; round 2 fails closed.
        def weak_extra(round_no, nonce):
            meta = dict(good.meta)
            meta["aotbc"] = dict(extra["weak_aotbc"])
            meta["trust_score"] = 0.677
            meta["round"] = round_no
            return ref.sign_tap_extra(
                SENDER_ID, tap1.ring, nonce, challenge,
                bytes.fromhex(case["tap1_hash_hex"]), bytes.fromhex(case["tap2_hash_hex"]),
                meta, sender_seed,
            )

        weak_round1 = weak_extra(1, ref.be32(1).rjust(16, b"\x00"))
        result1 = ref.audit_tap_extra(weak_round1, **{**base_kwargs, "now": now})
        assert result1["retry_required"] and not result1["passed"]
        weak_round2 = weak_extra(2, ref.be32(2).rjust(16, b"\x00"))
        assert_raises(ref.TapError, lambda: ref.audit_tap_extra(
            weak_round2, **{**base_kwargs, "expected_round": 2}
        ), "fail-closed")
        # Round out of range rejected at decode; unknown meta field rejected.
        bad_round = good.to_dict()
        bad_round["meta"] = dict(good.meta, round=3)
        assert_raises(ref.TapError, lambda: ref.TapExtraV3.from_dict(bad_round))
        unknown = good.to_dict()
        unknown["meta"] = dict(good.meta, extra="?")
        assert_raises(ref.TapError, lambda: ref.TapExtraV3.from_dict(unknown))
        assert_raises(ref.TapError, lambda: ref.TapExtraV3.from_dict(
            {**extra_dict, "tag": "tap1"}
        ))

    def test_revocation_vector():
        rv = v["revocation"]
        seed = bytes.fromhex(rv["issuer_seed_hex"])
        issuer = bytes.fromhex(rv["issuer_pub_hex"])
        assert revmod.issuer_pub_from_seed(seed) == issuer
        rlist = revmod.parse_revocation_list(rv["list_json"], expected_issuer_pub=issuer)
        assert rlist.epoch == rv["epoch"] == 3
        assert rlist.issued_at == rv["issued_at"]
        assert rlist.canonical_transport_json() == rv["canonical_json"]
        assert rlist.list_hash() == rv["list_hash_hex"]
        revoked_pub = bytes.fromhex(rv["revoked_device_pub_hex"])
        other_pub = bytes.fromhex(rv["not_revoked_device_pub_hex"])
        assert rlist.is_revoked(device_pub=revoked_pub)
        assert not rlist.is_revoked(device_pub=other_pub)
        assert rlist.is_owner_revoked(bytes.fromhex(rv["revoked_owner_id_hex"]))
        rebuilt = revmod.build_revocation_list(
            seed,
            [revmod.RevocationEntry(
                bytes.fromhex(rv["revoked_owner_id_hex"]), revoked_pub,
                rv["revoked_at"], rv["reason"],
            )],
            epoch=rv["epoch"], issued_at=rv["issued_at"],
        )
        assert rebuilt.list_hash() == rv["list_hash_hex"]
        assert rebuilt.canonical_transport_json() == rv["canonical_json"]
        # Signature tamper, wrong issuer, rollback and fork rejections.
        tampered = rlist.to_transport_map()
        tampered["signature"] = "ed25519:" + "00" * 64
        assert_raises(revmod.RevocationSignatureError, lambda: revmod.parse_revocation_list(tampered))
        assert_raises(revmod.RevocationIssuerError, lambda: revmod.parse_revocation_list(
            rv["list_json"], expected_issuer_pub=b"\x01" * 32
        ))
        newer = revmod.append_revocation(
            rlist, seed, bytes.fromhex(rv["revoked_owner_id_hex"]),
            bytes.fromhex("ab" * 32), "compromised", 1790000700,
            epoch=4, issued_at=1790000700,
        )
        assert revmod.check_update(newer, rlist, expected_issuer_pub=issuer) == "newer"
        assert revmod.check_update(rlist, rlist, expected_issuer_pub=issuer) == "identical"
        assert_raises(revmod.RevocationEpochError, lambda: revmod.check_update(
            rlist, newer, expected_issuer_pub=issuer
        ))
        # Same epoch, different content (fresh build with different issued_at).
        fork = revmod.build_revocation_list(
            seed,
            [revmod.RevocationEntry(
                bytes.fromhex(rv["revoked_owner_id_hex"]), revoked_pub,
                rv["revoked_at"], "lost",
            )],
            epoch=3, issued_at=rv["issued_at"] + 1,
        )
        assert_raises(revmod.RevocationForkError, lambda: revmod.check_update(
            fork, rlist, expected_issuer_pub=issuer
        ))

    tests = [
        ("v3 vector schema, deterministic copies and unchanged v2 hashes", test_schema_and_copies),
        ("v3 identities and ring fixtures", test_identities_and_rings),
        ("v3 ratchet key schedule, chain continuity and direction separation", test_key_schedule),
        ("v3 flight frames, AAD, manifest/receipt MAC vectors", test_flight_frames_and_macs),
        ("v3 flight open/verify roundtrip and negative cases", test_flight_open_and_negatives),
        ("v3 signed envelope schedule compatibility", test_envelope_schedule),
        ("timestamped replay window covers 60s window and fails closed", test_timestamped_replay_window),
        ("v3 per-tap TERA binding vectors, monotonic/pin rules and negatives", test_v3_tap_tera_vectors),
        ("v3 AOTBC extra round vectors, key binding, stripping and negatives", test_aotbc_extra_vectors),
        ("v3 revocation list vector, signature and update policy", test_revocation_vector),
    ]
    for name, fn in tests:
        runner.check(name, fn)

    print(f"\n{runner.passed} passed, {runner.failed} failed")
    return 0 if runner.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
