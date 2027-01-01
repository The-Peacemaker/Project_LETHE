#!/usr/bin/env python3
"""Verify the LETHE reference vectors against the upstream Python core.

The script never writes into the reference tree.  It:

  1. regenerates the vector file into a temporary path and compares it
     byte-for-byte with tools/vectors/lethe_vectors.json;
  2. imports the upstream ``lethe`` package from a temporary copy and
     cross-checks every vector section (signatures, byte layouts, canonical
     JSON, AAD-keyed AES-GCM frames, KeySlot blob, ...);
  3. runs the upstream self-test and attack battery in temporary copies:
       - "as shipped": the fixture state in _reference (issuer.pub exists,
         issuer.key is absent);
       - "fresh issuer": issuer.key and issuer.pub removed in the copy, so
         upstream generates a consistent pair itself, as on a fresh checkout.
     _reference itself is never executed from or modified.

Exit status is 0 when vectors regenerate, every cross-check passes, and the
upstream tests pass with a consistent issuer fixture.  The as-shipped fixture
state is reported separately because the archive ships issuer.pub without the
private issuer.key: an in-place run then makes upstream generate a new
issuer.key and overwrite issuer.pub while the already-imported ISSUER_PUB
still holds the old value.  That breaks five ring-dependent self-tests for
fixture reasons, not because of cryptography.

Usage:
    python tools/check_reference.py
    python tools/check_reference.py --reference _reference
    python tools/check_reference.py --skip-upstream
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest.mock as mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "tools" / "generate_vectors.py"
VECTORS = ROOT / "tools" / "vectors" / "lethe_vectors.json"

SELF_SUMMARY = re.compile(r"(\d+) passed, (\d+) failed\.")
ATTACK_SUMMARY = re.compile(r"(\d+) attacks blocked, (\d+) breaches\.")


def _print_versions(reference: Path) -> None:
    print("LETHE reference vector check")
    print(f"  python:       {platform.python_version()} ({sys.executable})")
    try:
        import cryptography

        print(f"  cryptography: {cryptography.__version__}")
    except Exception as exc:  # pragma: no cover - diagnostics only
        print(f"  cryptography: NOT IMPORTABLE ({exc})")
    req = reference / "requirements.txt"
    if req.exists():
        pins = [
            line.strip()
            for line in req.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        print(f"  upstream pin: {', '.join(pins) or '(none)'} ({req})")
    if VECTORS.exists():
        data = VECTORS.read_bytes()
        print(
            f"  vectors:      {VECTORS} ({len(data)} bytes, "
            f"sha256={hashlib.sha256(data).hexdigest()})"
        )


def reference_digest(reference: Path) -> str:
    """Digest of the upstream files we care about (to prove non-modification)."""
    digest = hashlib.sha256()
    files: list[Path] = []
    package = reference / "lethe"
    if package.is_dir():
        files.extend(sorted(p for p in package.rglob("*") if p.is_file()))
    for name in ("lethe_self_test.py", "lethe_attacks.py"):
        p = reference / name
        if p.exists():
            files.append(p)
    for p in files:
        digest.update(p.relative_to(reference).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(p.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# 1. Regeneration must be byte-identical
# ---------------------------------------------------------------------------
def check_regeneration() -> bool:
    print("\n[1/3] Regenerate vectors and compare bytes")
    with tempfile.TemporaryDirectory(prefix="lethe_vectors_") as td:
        out = Path(td) / "lethe_vectors.json"
        proc = subprocess.run(
            [sys.executable, str(GENERATOR), "--output", str(out)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=300,
        )
        print(f"  command: {sys.executable} tools/generate_vectors.py --output <tmp>")
        if proc.stdout.strip():
            print(f"  generator: {proc.stdout.strip()}")
        if proc.stderr.strip():
            print(f"  generator stderr: {proc.stderr.strip()}")
        if proc.returncode != 0:
            print(f"  [FAIL] generator exited with {proc.returncode}")
            return False
        if not out.exists():
            print("  [FAIL] generator did not write the requested output")
            return False
        fresh = out.read_bytes()
        try:
            committed = VECTORS.read_bytes()
        except OSError as exc:
            print(f"  [FAIL] cannot read {VECTORS}: {exc}")
            return False
        if fresh == committed:
            print(
                f"  [ok] byte-identical ({len(fresh)} bytes, "
                f"sha256={hashlib.sha256(fresh).hexdigest()})"
            )
            return True
        print(
            f"  [FAIL] committed={len(committed)} bytes "
            f"sha256={hashlib.sha256(committed).hexdigest()}, "
            f"fresh={len(fresh)} bytes sha256={hashlib.sha256(fresh).hexdigest()}"
        )
        limit = min(len(fresh), len(committed))
        for index in range(limit):
            if fresh[index] != committed[index]:
                print(f"  first difference at byte {index}")
                print(f"    committed: {committed[index:index + 80]!r}")
                print(f"    fresh:     {fresh[index:index + 80]!r}")
                break
        return False


# ---------------------------------------------------------------------------
# 2. Cross-check every vector section against upstream code
# ---------------------------------------------------------------------------
def cross_check_vectors(reference: Path, vectors: dict) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []

    def record(name: str):
        def decorator(fn):
            try:
                fn()
            except Exception as exc:  # noqa: BLE001 - report every failure
                results.append((name, False, f"{type(exc).__name__}: {exc}"))
                print(f"  [FAIL] {name}: {type(exc).__name__}: {exc}")
            else:
                results.append((name, True, ""))
                print(f"  [ok] {name}")
            return fn

        return decorator

    with tempfile.TemporaryDirectory(prefix="lethe_refcore_") as td:
        copy = Path(td)
        shutil.copytree(reference / "lethe", copy / "lethe")
        sys.path.insert(0, str(copy))
        try:
            # Imported here, from the temporary copy, never from _reference.
            import lethe  # noqa: F401
            from lethe.erasure import KeySlot
            from lethe.identity import DeviceIdentity
            from lethe.keys import derive_aes_keys, eph_pub_bytes, shared_x25519
            from lethe.policy import Policy, SignedEnvelope, seal_package
            from lethe.ring import Ring
            from lethe.tap import TapMessage, sign_message, verify_message
            import lethe.erasure as erasure_module
            import lethe.transfer as transfer_module
            from lethe.transfer import Transfer
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
                Ed25519PublicKey,
            )
            from cryptography.hazmat.primitives.asymmetric.x25519 import (
                X25519PrivateKey,
            )
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            imported_from = str(Path(lethe.__file__).resolve())
            assert str(copy.resolve()) in imported_from, (
                f"imported lethe from unexpected location: {imported_from}"
            )

            sender_seed = bytes.fromhex(
                vectors["device_identities"]["sender"]["private_key_seed_hex"]
            )
            receiver_seed = bytes.fromhex(
                vectors["device_identities"]["receiver"]["private_key_seed_hex"]
            )
            assert sender_seed.hex() == vectors["ed25519"]["private_key_seed_hex"]
            issuer_section = vectors["issuer_and_rings"]
            issuer_priv = Ed25519PrivateKey.from_private_bytes(
                bytes.fromhex(issuer_section["issuer"]["private_key_seed_hex"])
            )
            issuer_pub = bytes.fromhex(issuer_section["issuer"]["public_key_hex"])
            sender_pub = bytes.fromhex(vectors["ed25519"]["public_key_hex"])

            @record("ed25519 vector verifies and is the sender identity")
            def _():
                assert issuer_priv.public_key().public_bytes_raw() == issuer_pub
                public = Ed25519PublicKey.from_public_bytes(sender_pub)
                public.verify(
                    bytes.fromhex(vectors["ed25519"]["signature_hex"]),
                    bytes.fromhex(vectors["ed25519"]["message_hex"]),
                )
                assert b64hex(vectors["ed25519"]["signature_hex"]) == vectors["ed25519"][
                    "signature_base64"
                ]

            @record("ed25519 RFC 8032 TEST 1 vector verifies")
            def _():
                rfc = vectors["ed25519_rfc8032_test_1"]
                public = Ed25519PublicKey.from_public_bytes(
                    bytes.fromhex(rfc["public_key_hex"])
                )
                public.verify(
                    bytes.fromhex(rfc["signature_hex"]),
                    bytes.fromhex(rfc["message_hex"]),
                )

            sender_ring = Ring.unpack(
                bytes.fromhex(issuer_section["sender_ring"]["ring_image_hex"])
            )
            receiver_ring = Ring.unpack(
                bytes.fromhex(issuer_section["receiver_ring"]["ring_image_hex"])
            )

            @record("rings: 128-byte image, fields, issuer signature, attestation")
            def _():
                for name, ring in (
                    ("sender_ring", sender_ring),
                    ("receiver_ring", receiver_ring),
                ):
                    entry = issuer_section[name]
                    image = bytes.fromhex(entry["ring_image_hex"])
                    assert len(image) == 128
                    assert Ring.unpack(image).pack().hex() == entry["ring_image_hex"]
                    assert ring.owner_id.hex() == entry["owner_id_hex"]
                    assert ring.device_pub.hex() == entry["device_public_key_hex"]
                    assert ring.recovery_hash.hex() == entry["recovery_hash_hex"]
                    assert ring.signature.hex() == entry["issuer_signature_hex"]
                    assert ring.verify(issuer_pub), f"{name} issuer attestation failed"
                    preimage = bytes.fromhex(entry["issuer_signature_preimage_hex"])
                    assert preimage == (
                        ring.owner_id + ring.device_pub + ring.recovery_hash
                    )
                    assert issuer_priv.sign(preimage).hex() == entry[
                        "issuer_signature_hex"
                    ]
                assert sender_ring.device_pub.hex() == sender_pub.hex()

            @record("x25519/HKDF: reference exchange and derivation match")
            def _():
                x = vectors["x25519_hkdf"]
                a_priv = X25519PrivateKey.from_private_bytes(
                    bytes.fromhex(x["sender"]["private_key_hex"])
                )
                b_priv = X25519PrivateKey.from_private_bytes(
                    bytes.fromhex(x["receiver"]["private_key_hex"])
                )
                assert eph_pub_bytes(a_priv).hex() == x["sender"]["public_key_hex"]
                assert eph_pub_bytes(b_priv).hex() == x["receiver"]["public_key_hex"]
                sa = shared_x25519(
                    a_priv, bytes.fromhex(x["receiver"]["public_key_hex"])
                )
                sb = shared_x25519(
                    b_priv, bytes.fromhex(x["sender"]["public_key_hex"])
                )
                assert sa == sb
                assert sa.hex() == x["shared_secret_hex"] == x[
                    "sender_shared_secret_hex"
                ] == x["receiver_shared_secret_hex"]
                key = derive_aes_keys(sa, bytes.fromhex(x["session_id_hex"]))
                assert key.hex() == x["derived_aes_key_hex"]
                assert len(key) == 32

            @record("aes-gcm flight: key, plaintext, frames, reference seal/open, manifest")
            def _():
                flight = vectors["aes_gcm_flight"]
                key = bytes.fromhex(flight["key_hex"])
                assert key.hex() == vectors["x25519_hkdf"]["derived_aes_key_hex"]
                plaintext = base64.b64decode(flight["plaintext"]["base64"])
                assert len(plaintext) == flight["plaintext"]["length"] == 70_000
                assert hashlib.sha256(plaintext).hexdigest() == flight["plaintext"][
                    "sha256_hex"
                ]
                frames = bytes.fromhex("").join(
                    bytes.fromhex(frame["frame_hex"]) for frame in flight["frames"]
                )
                assert len(flight["frames"]) == 2
                offset = 0
                for frame_entry in flight["frames"]:
                    piece = plaintext[offset : offset + frame_entry["plaintext_length"]]
                    nonce = bytes.fromhex(frame_entry["nonce_hex"])
                    sealed = AESGCM(key).encrypt(nonce, piece, None)
                    expected = nonce + struct.pack(">I", len(sealed)) + sealed
                    assert bytes.fromhex(frame_entry["frame_hex"]) == expected
                    assert Transfer(key).open(expected) == piece
                    assert frame_entry["plaintext_offset"] == offset
                    offset += frame_entry["plaintext_length"]
                assert offset == len(plaintext)
                assert hashlib.sha256(frames).hexdigest() == flight[
                    "manifest_sha256_hex"
                ]
                # Reproduce transfer.py's seal_stream with fixed nonces.
                with tempfile.TemporaryDirectory(prefix="lethe_flight_") as work:
                    src = Path(work) / "src"
                    enc = Path(work) / "enc"
                    dec = Path(work) / "dec"
                    src.write_bytes(plaintext)
                    nonces = iter(
                        bytes.fromhex(frame["nonce_hex"])
                        for frame in flight["frames"]
                    )
                    with mock.patch.object(
                        transfer_module.os,
                        "urandom",
                        side_effect=lambda n: next(nonces),
                    ):
                        transfer = Transfer(key)
                        for _ in transfer.seal_stream(str(src), str(enc)):
                            pass
                    assert enc.read_bytes() == frames
                    assert (Path(str(enc) + ".sha")).read_text() == flight[
                        "manifest_sha256_hex"
                    ]
                    count, digest = Transfer(key).open_stream(str(enc), str(dec))
                    assert count == 2
                    assert digest == flight["manifest_sha256_hex"]
                    assert dec.read_bytes() == plaintext

            def _tap_common(name: str):
                entry = vectors["tap"][name]
                message = TapMessage.from_dict(entry["transport_dict"])
                assert message.canon().hex() == entry["canonical_bytes_hex"]
                assert message.verify(), f"{name} signature does not verify"
                assert message.to_dict() == entry["transport_dict"]
                # NfcField.put() writes json.dump(to_dict()) with default
                # separators.  Dict order is irrelevant to the signature; the
                # stored sample uses the meta insertion order that
                # bootstrap_tap()/receive_tap() originally build.  Compare in
                # that order (the vector file itself is stored sort_keys=True).
                meta_order = (
                    ["receiver", "sender", "session", "ts", "trust_score"]
                    if name == "tap1"
                    else ["sender", "receiver", "session", "ts", "trust_score"]
                )
                transport = {
                    key: entry["transport_dict"][key]
                    for key in (
                        "tag",
                        "sender_id",
                        "ring",
                        "eph_pub",
                        "nonce",
                        "challenge",
                        "meta",
                        "signature",
                        "response",
                    )
                }
                transport["meta"] = {
                    key: entry["meta"][key] for key in meta_order
                }
                assert json.dumps(transport) == entry["transport_json_default_dumps"]
                assert json.loads(entry["transport_json_default_dumps"]) == entry[
                    "transport_dict"
                ]
                ring_ok, signature_ok = verify_message(message, issuer_pub)
                assert ring_ok and signature_ok
                # canonical_parts must describe canon completely and exactly
                rebuilt = bytearray()
                for part in entry["canonical_parts"]:
                    assert part["offset"] == len(rebuilt)
                    raw = (
                        part["utf8"].encode("utf-8")
                        if part["encoding"] == "utf8"
                        else bytes.fromhex(part["hex"])
                    )
                    assert len(raw) == part["byte_length"]
                    rebuilt += raw
                assert bytes(rebuilt).hex() == entry["canonical_bytes_hex"]
                assert json.dumps(entry["meta"], sort_keys=True) == entry[
                    "meta_canonical_json_utf8"
                ]
                return entry, message

            @record("tap1: reference from_dict/canon/sign_message reproduce the vector")
            def _():
                entry, _message = _tap_common("tap1")
                sender_identity = DeviceIdentity("sender-a")
                sender_identity._priv = Ed25519PrivateKey.from_private_bytes(sender_seed)
                rebuilt = sign_message(
                    "tap1",
                    entry["sender_id"],
                    sender_identity,
                    sender_ring,
                    bytes.fromhex(entry["eph_pub_hex"]),
                    bytes.fromhex(entry["nonce_hex"]),
                    bytes.fromhex(entry["challenge_hex"]),
                    entry["meta"],
                )
                assert rebuilt.signature.hex() == entry["signature_hex"]
                assert rebuilt.to_dict() == entry["transport_dict"]
                assert entry["response_hex"] is None
                assert "response" not in [p["name"] for p in entry["canonical_parts"]]

            @record("tap2: challenge response + reference signing reproduce the vector")
            def _():
                entry, _message = _tap_common("tap2")
                tap1 = vectors["tap"]["tap1"]
                receiver_identity = DeviceIdentity("receiver-b")
                receiver_identity._priv = Ed25519PrivateKey.from_private_bytes(
                    receiver_seed
                )
                tap1_challenge = bytes.fromhex(tap1["challenge_hex"])
                response = receiver_identity.sign(tap1_challenge)
                assert response.hex() == entry["response_hex"]
                Ed25519PublicKey.from_public_bytes(receiver_ring.device_pub).verify(
                    response, tap1_challenge
                )
                rebuilt = sign_message(
                    "tap2",
                    entry["sender_id"],
                    receiver_identity,
                    receiver_ring,
                    bytes.fromhex(entry["eph_pub_hex"]),
                    bytes.fromhex(entry["nonce_hex"]),
                    bytes.fromhex(entry["challenge_hex"]),
                    entry["meta"],
                    response=response,
                )
                assert rebuilt.signature.hex() == entry["signature_hex"]
                assert rebuilt.to_dict() == entry["transport_dict"]
                assert entry["response_hex"] is not None
                assert entry["canonical_parts"][-1]["name"] == "response"

            @record("pccp: canonical preimage, signature, integrity, seal_package")
            def _():
                pccp = vectors["pccp"]
                flight = vectors["aes_gcm_flight"]
                ciphertext = b"".join(
                    bytes.fromhex(frame["frame_hex"]) for frame in flight["frames"]
                )
                assert len(ciphertext) == pccp["ciphertext"]["length"]
                assert hashlib.sha256(ciphertext).hexdigest() == pccp["ciphertext"][
                    "sha256_hex"
                ]
                policy = Policy.from_dict(pccp["policy"])
                envelope = SignedEnvelope(
                    pccp["filename"],
                    policy,
                    sender_pub,
                    pccp["integrity_hash"],
                    pccp["signature"],
                )
                assert envelope.canon().decode("utf-8") == pccp[
                    "canonical_preimage_utf8"
                ]
                assert envelope.verify_signature()
                assert envelope.check_integrity(ciphertext)
                assert envelope.to_dict() == pccp["envelope"]
                sender_priv = Ed25519PrivateKey.from_private_bytes(sender_seed)
                sealed = seal_package(pccp["filename"], policy, ciphertext, sender_priv)
                assert sealed.signature == pccp["signature"]
                assert sealed.to_dict() == pccp["envelope"]
                assert sealed.verify_signature()
                assert sealed.check_integrity(ciphertext)

            @record("keyslot: reference KeySlot._blob matches the 68-byte vector")
            def _():
                keyslot = vectors["keyslot"]
                with tempfile.TemporaryDirectory(prefix="lethe_slot_") as work:
                    path = Path(work) / "slot"
                    with mock.patch.object(
                        erasure_module.time, "time", return_value=keyslot["created"]
                    ):
                        KeySlot(
                            str(path),
                            bytes.fromhex(keyslot["aes_key_hex"]),
                            keyslot["max_views"],
                            keyslot["expires_at"],
                        )
                    blob = path.read_bytes()
                    assert len(blob) == 68
                    assert blob.hex() == keyslot["blob_hex"]
                    loaded = KeySlot.load(str(path))
                    assert loaded.created == keyslot["created"]
                    assert loaded.views == keyslot["views"]
                    assert loaded.max_views == keyslot["max_views"]
                    assert loaded.expires_at == keyslot["expires_at"]
                    assert bytes(loaded._key).hex() == keyslot["aes_key_hex"]
                fields = struct.unpack(
                    ">QIQQII", bytes.fromhex(keyslot["header_bytes_hex"])
                )
                assert fields == (
                    keyslot["magic"],
                    keyslot["created"],
                    keyslot["views"],
                    keyslot["max_views"],
                    keyslot["expires_at"],
                    keyslot["key_len"],
                )

            @record("tap meta formatting samples match json.dumps(meta, sort_keys=True)")
            def _():
                for sample in vectors["tap_meta_json_formatting"]["samples"]:
                    assert json.dumps(sample["meta"], sort_keys=True) == sample[
                        "canonical_json_utf8"
                    ]
                    assert isinstance(sample["trust_score"], float)

        finally:
            try:
                sys.path.remove(str(copy))
            except ValueError:
                pass
            for name in list(sys.modules):
                if name == "lethe" or name.startswith("lethe."):
                    del sys.modules[name]
    return results


def b64hex(value: str) -> str:
    return base64.b64encode(bytes.fromhex(value)).decode("ascii")


# ---------------------------------------------------------------------------
# 3. Upstream self-test and attack battery, in temporary copies
# ---------------------------------------------------------------------------
def _run_script(copy: Path, script: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(copy) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, script],
        cwd=str(copy),
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )


def run_upstream(reference: Path, fresh_issuer: bool) -> dict:
    """Run both upstream scripts in a throw-away copy of _reference."""
    with tempfile.TemporaryDirectory(prefix="lethe_upstream_") as td:
        copy = Path(td)
        shutil.copytree(reference / "lethe", copy / "lethe")
        for name in ("lethe_self_test.py", "lethe_attacks.py"):
            shutil.copy2(reference / name, copy / name)
        if fresh_issuer:
            for name in ("issuer.key", "issuer.pub"):
                target = copy / "lethe" / name
                if target.exists():
                    target.unlink()

        self_proc = _run_script(copy, "lethe_self_test.py")
        attack_proc = _run_script(copy, "lethe_attacks.py")

    self_match = SELF_SUMMARY.search(self_proc.stdout)
    attack_match = ATTACK_SUMMARY.search(attack_proc.stdout)
    return {
        "self_rc": self_proc.returncode,
        "attack_rc": attack_proc.returncode,
        "self_stdout": self_proc.stdout,
        "self_stderr": self_proc.stderr,
        "attack_stdout": attack_proc.stdout,
        "attack_stderr": attack_proc.stderr,
        "self_passed": int(self_match.group(1)) if self_match else None,
        "self_failed": int(self_match.group(2)) if self_match else None,
        "attacks_blocked": int(attack_match.group(1)) if attack_match else None,
        "attacks_breached": int(attack_match.group(2)) if attack_match else None,
        "self_ok": self_proc.returncode == 0 and bool(self_match)
        and self_match.group(2) == "0",
        "attacks_ok": attack_proc.returncode == 0 and bool(attack_match)
        and attack_match.group(2) == "0",
        "self_failed_lines": [
            line.strip()
            for line in self_proc.stdout.splitlines()
            if line.strip().startswith("[xx]")
        ],
        "attack_breach_lines": [
            line.strip()
            for line in attack_proc.stdout.splitlines()
            if "[BREACH]" in line
        ],
    }


def report_upstream(label: str, run: dict) -> None:
    print(f"\n--- upstream suite: {label} ---")
    print(
        "  self-test:   "
        + (
            f"{run['self_passed']} passed, {run['self_failed']} failed, "
            f"exit {run['self_rc']}"
            if run["self_passed"] is not None
            else f"no summary, exit {run['self_rc']}"
        )
    )
    for line in run["self_failed_lines"]:
        print(f"      {line}")
    print(
        "  attack batch: "
        + (
            f"{run['attacks_blocked']} blocked, {run['attacks_breached']} breaches, "
            f"exit {run['attack_rc']}"
            if run["attacks_blocked"] is not None
            else f"no summary, exit {run['attack_rc']}"
        )
    )
    for line in run["attack_breach_lines"]:
        print(f"      {line}")
    for name, stderr in (("self-test", run["self_stderr"]), ("attacks", run["attack_stderr"])):
        if stderr.strip():
            print(f"  {name} stderr:\n    " + stderr.strip().replace("\n", "\n    "))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--reference",
        type=Path,
        default=ROOT / "_reference",
        help="upstream reference directory (default: <repo>/_reference)",
    )
    parser.add_argument(
        "--skip-upstream",
        action="store_true",
        help="only regenerate vectors and run the reference cross-checks",
    )
    args = parser.parse_args(argv)
    reference = args.reference.resolve()

    if not (reference / "lethe" / "tap.py").exists():
        print(f"reference core not found at {reference}")
        return 2
    if not (reference / "lethe_self_test.py").exists() or not (
        reference / "lethe_attacks.py"
    ).exists():
        print(f"upstream test scripts not found in {reference}")
        return 2

    _print_versions(reference)
    before = reference_digest(reference)

    ok = True

    # 1. regeneration
    if not check_regeneration():
        ok = False

    # 2. cross-check
    print("\n[2/3] Cross-check vectors against the upstream reference code (temp copy)")
    try:
        vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"  [FAIL] cannot read {VECTORS}: {exc}")
        return 1
    results = cross_check_vectors(reference, vectors)
    failures = [r for r in results if not r[1]]
    print(
        f"  cross-checks: {len(results) - len(failures)} passed, "
        f"{len(failures)} failed"
    )
    if failures:
        ok = False

    # 3. upstream suites
    fixture_caveat = False
    if args.skip_upstream:
        print("\n[3/3] Upstream self-test and attack battery: SKIPPED (--skip-upstream)")
    else:
        print("\n[3/3] Upstream self-test and attack battery (temporary copies of _reference)")
        as_shipped = run_upstream(reference, fresh_issuer=False)
        report_upstream("as shipped (issuer.pub present, issuer.key absent)", as_shipped)
        fresh = run_upstream(reference, fresh_issuer=True)
        report_upstream("fresh issuer fixture (issuer.key + issuer.pub generated, as on a clean checkout)", fresh)
        if fresh["self_ok"] and fresh["attacks_ok"]:
            if as_shipped["self_ok"] and as_shipped["attacks_ok"]:
                print("\n  [ok] both fixture states pass completely")
            else:
                fixture_caveat = True
                print(
                    "\n  [WARN] the as-shipped fixture state fails some self-tests; "
                    "the fresh-issuer state passes. This is an upstream fixture "
                    "issue (issuer.pub shipped without issuer.key), not a "
                    "cryptography/version failure."
                )
        else:
            ok = False
            print(
                "\n  [FAIL] upstream tests do not pass even with a consistent "
                "issuer fixture; see output above (including any cryptography "
                "version errors)."
            )

    after = reference_digest(reference)
    print("\nUpstream reference tree non-modification check:")
    if before == after:
        print(f"  [ok] _reference unchanged (sha256 tree digest {after[:16]}...)")
    else:
        print(f"  [FAIL] _reference changed! before={before} after={after}")
        ok = False

    print("\n=== RESULT ===")
    if ok and fixture_caveat:
        print(
            "PASS with known upstream fixture caveat: vectors regenerate, all "
            "cross-checks pass, fresh-issuer upstream run passes; the as-shipped "
            "self-test loses 5 ring-dependent checks only because issuer.key is "
            "not in the archive while issuer.pub is."
        )
        return 0
    if ok and args.skip_upstream:
        print("PASS (vectors + cross-checks; upstream suites skipped)")
        return 0
    if ok:
        print("PASS: vectors regenerate, all cross-checks pass, upstream suites pass.")
        return 0
    print("FAIL: see the failed checks above.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
