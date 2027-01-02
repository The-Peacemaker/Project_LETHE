#!/usr/bin/env python3
"""End-to-end and unit tests for signed revocation lists + recovery (D-REVOKE/D-RECOVERY).

Run:  python tools/test_revocation.py
Exits nonzero if any check fails.  Uses only temp dirs, stdlib + cryptography.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
CLI = TOOLS / "issuer_cli.py"
sys.path.insert(0, str(TOOLS))

import revocation as rv  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PASS = 0
FAIL = 0
FAILURES: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"ok - {name}")
    else:
        FAIL += 1
        FAILURES.append(name)
        print(f"FAIL - {name}" + (f" ({detail})" if detail else ""))


def raises(exc_type, fn, *args, **kwargs) -> bool:
    try:
        fn(*args, **kwargs)
    except exc_type:
        return True
    except Exception as exc:  # wrong exception type
        return False
    return False


def new_device() -> tuple[bytes, bytes]:
    seed = secrets.token_bytes(32)
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return seed, pub


def cli(*args: object) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(CLI), *[str(a) for a in args]],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="lethe-revocation-test-") as tmp:
        root = Path(tmp)
        keydir = root / "keys"
        key_path = keydir / "issuer.key"
        pub_path = keydir / "issuer.pub"
        recovery_code = "LETHE-RECOVERY-CODE-7f3a9c2e5b1d4086"
        owner_a = "11" * 16
        owner_b = "22" * 16
        _, dev_a = new_device()
        _, dev_b = new_device()
        _, dev_c = new_device()
        dev_a_hex, dev_b_hex, dev_c_hex = dev_a.hex(), dev_b.hex(), dev_c.hex()

        # ---------------- existing commands: init / pub / request / provision / verify
        r = cli("init", "--out", keydir)
        check("init succeeds", r.returncode == 0, r.stderr)
        check("init writes key+pub", key_path.is_file() and pub_path.is_file())
        issuer_pub = bytes.fromhex(pub_path.read_text(encoding="utf-8").strip())
        check("issuer pub is 32 bytes", len(issuer_pub) == 32)

        r = cli("pub", "--key", key_path)
        check("pub prints issuer public key", r.returncode == 0 and r.stdout.strip() == issuer_pub.hex())

        r = cli("init", "--out", keydir)
        check("init refuses overwrite without --force", r.returncode != 0)
        r = cli("init", "--out", keydir, "--force")
        check("init --force rotates key", r.returncode == 0)
        issuer_pub = bytes.fromhex(pub_path.read_text(encoding="utf-8").strip())
        seed = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())

        r = cli("request", "--device-pub", dev_a_hex, "--recovery-code", recovery_code,
                "--owner-id", owner_a)
        check("request succeeds", r.returncode == 0, r.stderr)
        req = json.loads(r.stdout)
        check("request fields", req["owner_id_hex"] == owner_a
              and req["device_pub_hex"] == dev_a_hex
              and req["recovery_code"] == recovery_code)

        old_ring_path = root / "old_ring.hex"
        r = cli("provision", "--key", key_path, "--device-pub", dev_a_hex,
                "--recovery-code", recovery_code, "--owner-id", owner_a,
                "--out", old_ring_path)
        check("provision succeeds", r.returncode == 0, r.stderr)
        prov = json.loads(r.stdout)
        old_ring_hex = prov["ring_image_hex"]
        old_ring = bytes.fromhex(old_ring_hex)
        check("provision ring 128 bytes", len(old_ring) == 128 and prov["ring_bytes"] == 128)
        check("provision base64 matches hex",
              base64.b64decode(prov["ring_image_base64"]) == old_ring)
        check("provision file matches hex", old_ring_path.read_text(encoding="utf-8").strip() == old_ring_hex)
        check("provision binds recovery hash",
              prov["recovery_hash_hex"] == hashlib.sha256(recovery_code.encode("utf-8")).digest()[:16].hex())

        r = cli("verify", "--pub", pub_path.read_text(encoding="utf-8").strip(), "--ring-file", old_ring_path)
        check("verify valid ring", r.returncode == 0 and json.loads(r.stdout)["valid"] is True)
        tampered_ring = bytearray(old_ring)
        tampered_ring[16] ^= 0x01
        r = cli("verify", "--pub", issuer_pub.hex(), "--ring", bytes(tampered_ring).hex())
        check("verify rejects tampered ring", r.returncode != 0 and json.loads(r.stdout)["valid"] is False)
        padded = old_ring + b"\x00" * (504 - 128)
        r = cli("verify", "--pub", issuer_pub.hex(), "--ring", padded.hex())
        check("verify accepts NTAG215 padded ring", r.returncode == 0 and json.loads(r.stdout)["valid"] is True)

        # deterministic provision
        r2 = cli("provision", "--key", key_path, "--device-pub", dev_a_hex,
                 "--recovery-code", recovery_code, "--owner-id", owner_a)
        check("provision deterministic", json.loads(r2.stdout)["ring_image_hex"] == old_ring_hex)

        # ---------------- valid revocation list
        rev1_path = root / "rev1.json"
        r = cli("revoke", "--key", key_path, "--device-pub", dev_a_hex,
                "--owner-id", owner_a, "--reason", "lost", "--epoch", 1,
                "--issued-at", 1700000000, "--out", rev1_path)
        check("revoke epoch 1 succeeds", r.returncode == 0, r.stderr)
        rev1_map = read_json(rev1_path)
        check("revocation transport schema", set(rev1_map.keys()) == {
            "version", "type", "issuer_pub", "epoch", "issued_at", "entries", "signature"})
        check("revocation constants", rev1_map["version"] == 1
              and rev1_map["type"] == "LETHE_REVOCATION_LIST_V1"
              and rev1_map["issuer_pub"] == issuer_pub.hex()
              and rev1_map["epoch"] == 1 and rev1_map["issued_at"] == 1700000000)
        check("revocation entry fields", rev1_map["entries"] == [{
            "owner_id": owner_a, "device_pub": dev_a_hex,
            "revoked_at": 1700000000, "reason": "lost"}])
        check("signature format", rev1_map["signature"].startswith("ed25519:")
              and len(rev1_map["signature"]) == 8 + 128)

        # independent verification of the signed preimage + Ed25519
        unsigned = {k: v for k, v in rev1_map.items() if k != "signature"}
        canon = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        preimage = b"LETHE:REVOKE:v1\x00" + canon.encode("utf-8")
        Ed25519PublicKey.from_public_bytes(issuer_pub).verify(
            bytes.fromhex(rev1_map["signature"].split(":", 1)[1]), preimage)
        check("independent Ed25519 preimage verification", True)
        check("canonical JSON has no whitespace", " " not in canon and "\n" not in canon)
        check("canonical unsigned keys sorted", list(unsigned.keys()) == sorted(unsigned.keys()))
        check("canonical entry keys sorted", list(unsigned["entries"][0].keys()) == sorted(unsigned["entries"][0].keys()))

        r = cli("verify-revocations", "--pub", issuer_pub.hex(), "--file", rev1_path)
        check("verify-revocations valid", r.returncode == 0 and json.loads(r.stdout)["valid"] is True
              and json.loads(r.stdout)["epoch"] == 1 and json.loads(r.stdout)["entries"] == 1)
        r = cli("show-revocations", "--file", rev1_path)
        shown = json.loads(r.stdout)
        check("show-revocations lists entries", r.returncode == 0 and shown["valid"] is True
              and shown["entries"] == rev1_map["entries"])

        rev1 = rv.parse_revocation_list(rev1_path.read_text(encoding="utf-8"), expected_issuer_pub=issuer_pub)
        check("module parse+verify", rev1.is_valid(issuer_pub) and rev1.epoch == 1)
        check("list_hash deterministic sha256",
              rev1.list_hash() == hashlib.sha256(rev1.canonical_transport_json().encode("utf-8")).hexdigest())
        # parse of already-decoded map and bytes
        check("parse bytes", rv.parse_revocation_list(rev1_path.read_bytes()).list_hash() == rev1.list_hash())
        check("parse map", rv.parse_revocation_list(rev1_map).list_hash() == rev1.list_hash())

        # ---------------- tamper / format rejection
        def mutate(fn):
            m = json.loads(json.dumps(rev1_map))
            fn(m)
            return m

        check("reject tampered entry", raises(rv.RevocationSignatureError,
              rv.parse_revocation_list, mutate(lambda m: m["entries"][0].update(reason="compromised"))))
        check("reject tampered revoked_at", raises(rv.RevocationSignatureError,
              rv.parse_revocation_list, mutate(lambda m: m["entries"][0].update(revoked_at=1700000001))))
        check("reject tampered issued_at", raises(rv.RevocationSignatureError,
              rv.parse_revocation_list, mutate(lambda m: m.update(issued_at=1700000001))))
        check("reject tampered epoch signature", raises(rv.RevocationSignatureError,
              rv.parse_revocation_list, mutate(lambda m: m.update(epoch=2))))

        def flip_sig(m):
            sig = m["signature"]
            c = "0" if sig[-1] != "0" else "1"
            m["signature"] = sig[:-1] + c
        check("reject tampered signature", raises(rv.RevocationSignatureError,
              rv.parse_revocation_list, mutate(flip_sig)))
        tampered_sig_path = root / "tampered_sig.json"
        tampered_sig_path.write_text(json.dumps(mutate(flip_sig)), encoding="utf-8")
        r = cli("verify-revocations", "--pub", issuer_pub.hex(), "--file", tampered_sig_path)
        check("CLI verify rejects tampered signature", r.returncode != 0 and json.loads(r.stdout)["valid"] is False)

        check("reject issuer pub mismatch", raises(rv.RevocationIssuerError,
              rv.parse_revocation_list, rev1_path.read_text(encoding="utf-8"),
              expected_issuer_pub=bytes([issuer_pub[0] ^ 1]) + issuer_pub[1:]))
        other_pub = bytes([issuer_pub[0] ^ 1]) + issuer_pub[1:]
        r = cli("verify-revocations", "--pub", other_pub.hex(), "--file", rev1_path)
        check("CLI verify rejects wrong pinned issuer", r.returncode != 0 and json.loads(r.stdout)["valid"] is False)
        # replace embedded issuer_pub with another valid key but keep signature
        check("reject embedded issuer swap", raises(rv.RevocationSignatureError,
              rv.parse_revocation_list, mutate(lambda m: m.update(issuer_pub=other_pub.hex()))))

        check("reject wrong version", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(version=2))))
        check("reject bool version", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(version=True))))
        check("reject wrong type", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(type="LETHE_REVOCATION_LIST_V2"))))
        check("reject epoch 0", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(epoch=0))))
        check("reject float epoch", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(epoch=1.0))))
        check("reject bool epoch", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(epoch=True))))
        check("reject negative issued_at", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(issued_at=-1))))
        check("reject malformed issuer hex (uppercase)", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(issuer_pub=m["issuer_pub"].upper()))))
        check("reject malformed issuer hex (short)", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(issuer_pub="abcd"))))
        check("reject malformed owner hex", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m["entries"][0].update(owner_id="zz" * 16))))
        check("reject malformed device hex", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m["entries"][0].update(device_pub=dev_a_hex[:-2]))))
        check("reject invalid reason", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m["entries"][0].update(reason="stolen"))))
        check("reject bad signature prefix", raises(rv.RevocationSignatureError,
              rv.parse_revocation_list, mutate(lambda m: m.update(signature="rsa:" + "00" * 64))))
        check("reject uppercase signature hex", raises(rv.RevocationSignatureError,
              rv.parse_revocation_list, mutate(lambda m: m.update(signature=m["signature"].upper()))))
        check("reject extra top-level key", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.update(extra=1))))
        check("reject missing top-level key", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m.pop("signature"))))
        check("reject extra entry key", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m["entries"][0].update(extra=1))))
        check("reject duplicate entry (same device)", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, mutate(lambda m: m["entries"].append(dict(m["entries"][0])))))
        dup = mutate(lambda m: m["entries"].append(dict(m["entries"][0])))
        dup["entries"][1]["owner_id"] = owner_b
        check("reject duplicate device_pub different owner", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, dup))
        # unsorted entries: build validly signed two-entry list then swap JSON order
        two = rv.build_revocation_list(seed, [
            rv.RevocationEntry(bytes.fromhex(owner_a), dev_a, 100, "lost"),
            rv.RevocationEntry(bytes.fromhex(owner_b), dev_b, 100, "lost"),
        ], epoch=1, issued_at=100)
        unsorted = two.to_transport_map()
        unsorted["entries"].reverse()
        assert [e["device_pub"] for e in unsorted["entries"]] != sorted(
            e["device_pub"] for e in unsorted["entries"])
        check("reject unsorted entries", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, unsorted))
        # duplicate JSON key
        dup_key_text = rev1_path.read_text(encoding="utf-8").replace(
            '"epoch": 1,', '"epoch": 1, "epoch": 1,', 1)
        check("reject duplicate JSON key", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, dup_key_text))
        check("reject invalid JSON", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, "{not json"))
        check("reject non-object JSON", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, "[]"))
        check("reject NaN constant", raises(rv.RevocationFormatError,
              rv.parse_revocation_list, rev1_path.read_text(encoding="utf-8").replace('"epoch": 1', '"epoch": NaN', 1)))

        # CLI verify rejects wrong version file
        badver = root / "badver.json"
        badver.write_text(json.dumps(mutate(lambda m: m.update(version=2))), encoding="utf-8")
        r = cli("verify-revocations", "--pub", issuer_pub.hex(), "--file", badver)
        check("CLI verify rejects wrong version", r.returncode != 0 and json.loads(r.stdout)["valid"] is False)

        # ---------------- epoch monotonicity + merge/append
        r = cli("revoke", "--key", key_path, "--device-pub", dev_b_hex,
                "--owner-id", owner_b, "--reason", "lost", "--epoch", 1,
                "--issued-at", 1700000001, "--in", rev1_path, "--out", root / "bad_epoch.json")
        check("CLI rejects equal epoch vs previous", r.returncode != 0 and not (root / "bad_epoch.json").exists())
        r = cli("revoke", "--key", key_path, "--device-pub", dev_b_hex,
                "--owner-id", owner_b, "--epoch", 0, "--in", rev1_path, "--out", root / "bad_epoch0.json")
        check("CLI rejects lower epoch vs previous", r.returncode != 0)

        check("append_revocation rejects non-monotonic explicit epoch",
              raises(rv.RevocationEpochError, rv.append_revocation,
                     rev1, seed, bytes.fromhex(owner_b), dev_b, "compromised", 100, epoch=1))
        check("parse(previous=) rejects same epoch", raises(rv.RevocationEpochError,
              rv.parse_revocation_list, rev1_map, previous=rev1))

        rev2_path = root / "rev2.json"
        r = cli("revoke", "--key", key_path, "--device-pub", dev_b_hex,
                "--owner-id", owner_b, "--reason", "compromised",
                "--issued-at", 1700000100, "--in", rev1_path, "--out", rev2_path)
        check("CLI append auto epoch prev+1", r.returncode == 0, r.stderr)
        rev2 = rv.parse_revocation_list(rev2_path.read_text(encoding="utf-8"), expected_issuer_pub=issuer_pub)
        check("merged list epoch 2 with 2 sorted entries",
              rev2.epoch == 2 and len(rev2.entries) == 2
              and [e.sort_key for e in rev2.entries] == sorted(e.sort_key for e in rev2.entries))
        check("merged list retains rev1 entry",
              rev2.entry_for_device(dev_a) == rv.RevocationEntry(bytes.fromhex(owner_a), dev_a, 1700000000, "lost"))
        check("merged list adds dev_b compromised",
              rev2.entry_for_device(dev_b) == rv.RevocationEntry(bytes.fromhex(owner_b), dev_b, 1700000100, "compromised"))
        check("parse(previous=rev1) accepts rev2", rv.parse_revocation_list(
            rev2_path.read_text(encoding="utf-8"), expected_issuer_pub=issuer_pub, previous=rev1).epoch == 2)
        check("parse(previous=rev2) rejects rollback rev1", raises(rv.RevocationEpochError,
              rv.parse_revocation_list, rev1_map, previous=rev2))

        # idempotent re-revoke of existing device keeps earliest revoked_at + reason
        rev3_path = root / "rev3.json"
        r = cli("revoke", "--key", key_path, "--ring-file", old_ring_path,
                "--issued-at", 1700000200, "--in", rev2_path, "--out", rev3_path)
        check("CLI revoke --ring-file derives owner/device", r.returncode == 0, r.stderr)
        rev3 = rv.parse_revocation_list(rev3_path.read_text(encoding="utf-8"), expected_issuer_pub=issuer_pub)
        check("re-revoke advances epoch and keeps entry idempotent",
              rev3.epoch == 3 and len(rev3.entries) == 2
              and rev3.entry_for_device(dev_a) == rv.RevocationEntry(bytes.fromhex(owner_a), dev_a, 1700000000, "lost"))
        # explicit reason update keeps earliest revoked_at
        rev4_path = root / "rev4.json"
        r = cli("revoke", "--key", key_path, "--device-pub", dev_a_hex, "--owner-id", owner_a,
                "--reason", "recovered", "--epoch", 4, "--issued-at", 1700000300,
                "--in", rev3_path, "--out", rev4_path)
        rev4 = rv.parse_revocation_list(rev4_path.read_text(encoding="utf-8"), expected_issuer_pub=issuer_pub)
        check("explicit reason update keeps earliest revoked_at",
              rev4.epoch == 4 and rev4.entry_for_device(dev_a) == rv.RevocationEntry(
                  bytes.fromhex(owner_a), dev_a, 1700000000, "recovered"))

        check("CLI revoke requires owner-id without ring-file", cli(
            "revoke", "--key", key_path, "--device-pub", dev_a_hex,
            "--out", root / "no_owner.json").returncode != 0)
        check("CLI revoke rejects mismatched ring-file device", cli(
            "revoke", "--key", key_path, "--ring-file", old_ring_path,
            "--device-pub", dev_b_hex, "--out", root / "mismatch.json").returncode != 0)
        check("CLI revoke rejects --in signed by other issuer", (lambda: (
            (root / "otherkey").mkdir(),
            cli("init", "--out", root / "otherkey"),
            cli("revoke", "--key", root / "otherkey" / "issuer.key",
                "--device-pub", dev_b_hex, "--owner-id", owner_b,
                "--in", rev1_path, "--out", root / "other.json").returncode != 0
        )[-1])())
        check("owner conflict on re-revoke rejected", raises(rv.RevocationFormatError,
              rv.append_revocation, rev1, seed, bytes.fromhex(owner_b), dev_a, "lost", 100))

        # merge_revocations direct + auto epoch
        merged = rv.merge_revocations(rev1, seed, [
            rv.RevocationEntry(bytes.fromhex(owner_b), dev_b, 1700000500, "lost"),
        ], issued_at=1700000500)
        check("merge_revocations auto epoch + sign", merged.epoch == 2 and len(merged.entries) == 2
              and merged.is_valid(issuer_pub))

        # check_update classification (Android store semantics)
        check("check_update newer", rv.check_update(rev2, rev1, expected_issuer_pub=issuer_pub) == "newer")
        check("check_update identical", rv.check_update(rev2, rev2, expected_issuer_pub=issuer_pub) == "identical")
        check("check_update rollback", raises(rv.RevocationEpochError,
              rv.check_update, rev1, rev2, expected_issuer_pub=issuer_pub))
        fork = rv.build_revocation_list(seed, list(rev2.entries), epoch=2, issued_at=1700000999)
        check("check_update fork same epoch different list", raises(rv.RevocationForkError,
              rv.check_update, fork, rev2, expected_issuer_pub=issuer_pub))

        # ---------------- is_revoked semantics
        ring_a = rv.unpack_ring(old_ring)
        check("is_revoked(ring) true for revoked device", rev2.is_revoked(ring=ring_a))
        check("is_revoked(device_pub) true", rev2.is_revoked(device_pub=dev_a))
        check("is_revoked(owner_id) true (owner-only query)", rev2.is_revoked(owner_id=bytes.fromhex(owner_a)))
        check("is_owner_revoked true", rev2.is_owner_revoked(bytes.fromhex(owner_a)))
        check("is_revoked false for unlisted device", not rev2.is_revoked(device_pub=dev_c))
        ring_c_same_owner = rv.provision_ring(seed, bytes.fromhex(owner_a), dev_c, recovery_code)
        check("same owner different device not revoked by ring check",
              not rev2.is_revoked(ring=ring_c_same_owner))
        check("is_revoked requires an argument", raises(rv.RevocationFormatError, rev2.is_revoked))

        # ---------------- recovery success (with --revoke-old, deterministic)
        new_ring_path = root / "new_ring.hex"
        rec_rev_path = root / "rec_rev.json"
        rec_args = [
            "recover", "--key", key_path, "--old-ring", old_ring_path,
            "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex,
            "--revoke-old", "--issued-at", 1700001000,
            "--out", new_ring_path, "--revocations-out", rec_rev_path,
        ]
        r = cli(*rec_args)
        check("recover succeeds", r.returncode == 0, r.stderr)
        rec = json.loads(r.stdout)
        check("recover output fields", rec["owner_id_hex"] == owner_a
              and rec["device_pub_hex"] == dev_c_hex
              and rec["old_device_pub_hex"] == dev_a_hex
              and rec["recovery_hash_hex"] == prov["recovery_hash_hex"]
              and rec["issuer_public_key_hex"] == issuer_pub.hex()
              and rec["ring_bytes"] == 128)
        check("recover ring file 256 hex chars", new_ring_path.read_text(encoding="utf-8").strip()
              == rec["ring_image_hex"] and len(rec["ring_image_hex"]) == 256)
        new_ring = bytes.fromhex(rec["ring_image_hex"])
        check("recover base64 matches", base64.b64decode(rec["ring_image_base64"]) == new_ring)
        r = cli("verify", "--pub", issuer_pub.hex(), "--ring-file", new_ring_path)
        check("new ring verifies under issuer", r.returncode == 0 and json.loads(r.stdout)["valid"] is True)
        new_rec = rv.unpack_ring(new_ring)
        check("new ring binds same owner + new device + same recovery hash",
              new_rec.owner_id == ring_a.owner_id and new_rec.device_pub == dev_c
              and new_rec.recovery_hash == ring_a.recovery_hash
              and new_rec.recovery_hash == hashlib.sha256(recovery_code.encode("utf-8")).digest()[:16]
              and new_rec.verify(issuer_pub))
        check("recover does not leak recovery code", recovery_code not in r.stdout and recovery_code not in r.stderr
              and recovery_code not in rec_rev_path.read_text(encoding="utf-8"))
        check("recover output has no recovery code", recovery_code not in json.dumps(rec))

        r = cli("verify-revocations", "--pub", issuer_pub.hex(), "--file", rec_rev_path)
        check("recovery revocation list valid", r.returncode == 0 and json.loads(r.stdout)["valid"] is True
              and json.loads(r.stdout)["epoch"] == 1 and json.loads(r.stdout)["entries"] == 1)
        rec_rev = rv.parse_revocation_list(rec_rev_path.read_text(encoding="utf-8"), expected_issuer_pub=issuer_pub)
        entry = rec_rev.entry_for_device(dev_a)
        check("recovery revocation entry covers old device reason recovered",
              entry == rv.RevocationEntry(bytes.fromhex(owner_a), dev_a, 1700001000, "recovered"))
        check("old ring revoked by recovery list, new ring not revoked",
              rec_rev.is_revoked(ring=ring_a) and not rec_rev.is_revoked(ring=new_rec))
        check("recovery list owner-only query true", rec_rev.is_revoked(owner_id=bytes.fromhex(owner_a)))
        check("recover JSON embeds matching revocations map", rec["revocations"] == rec_rev.to_transport_map())

        # deterministic regeneration byte-identical
        new_ring_path2 = root / "new_ring2.hex"
        rec_rev_path2 = root / "rec_rev2.json"
        r = cli("recover", "--key", key_path, "--old-ring", old_ring_path,
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex,
                "--revoke-old", "--issued-at", 1700001000,
                "--out", new_ring_path2, "--revocations-out", rec_rev_path2)
        check("recover deterministic regeneration byte-identical",
              r.returncode == 0 and new_ring_path.read_bytes() == new_ring_path2.read_bytes()
              and rec_rev_path.read_bytes() == rec_rev_path2.read_bytes()
              and json.loads(r.stdout)["ring_image_hex"] == rec["ring_image_hex"])
        # --old-ring accepts raw hex as well as file path
        r = cli("recover", "--key", key_path, "--old-ring", old_ring_hex,
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex,
                "--issued-at", 1700001000)
        check("recover accepts --old-ring hex and no --revoke-old",
              r.returncode == 0 and json.loads(r.stdout)["ring_image_hex"] == rec["ring_image_hex"]
              and json.loads(r.stdout)["revocations"] is None)

        # recovery with previous revocation list: auto next epoch, monotonic enforcement
        rec_rev_prev_path = root / "rec_rev_prev.json"
        r = cli("recover", "--key", key_path, "--old-ring", old_ring_path,
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex,
                "--revoke-old", "--in", rec_rev_path, "--issued-at", 1700002000,
                "--revocations-out", rec_rev_prev_path)
        check("recover --in auto epoch prev+1", r.returncode == 0
              and json.loads(r.stdout)["revocations_epoch"] == 2, r.stderr)
        prev_list = rv.parse_revocation_list(rec_rev_path.read_text(encoding="utf-8"), expected_issuer_pub=issuer_pub)
        next_list = rv.parse_revocation_list(rec_rev_prev_path.read_text(encoding="utf-8"),
                                             expected_issuer_pub=issuer_pub, previous=prev_list)
        check("recover revocation monotonic epoch 2", next_list.epoch == 2 and len(next_list.entries) == 1)
        r = cli("recover", "--key", key_path, "--old-ring", old_ring_path,
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex,
                "--revoke-old", "--in", rec_rev_path, "--epoch", 1,
                "--revocations-out", root / "bad_rec_rev.json")
        check("recover rejects non-monotonic --epoch", r.returncode != 0 and not (root / "bad_rec_rev.json").exists())

        # ---------------- recovery failures
        r = cli("recover", "--key", key_path, "--old-ring", old_ring_path,
                "--recovery-code", "WRONG-CODE", "--new-device-pub", dev_c_hex)
        check("wrong recovery code rejected", r.returncode != 0 and "recovery code" in r.stderr.lower())
        r = cli("recover", "--key", key_path, "--old-ring", old_ring_path,
                "--recovery-code", "", "--new-device-pub", dev_c_hex)
        check("empty recovery code rejected", r.returncode != 0)
        check("recover_ring raises RecoveryCodeError on wrong code",
              raises(rv.RecoveryCodeError, rv.recover_ring, seed, old_ring, "WRONG-CODE", dev_c))
        check("recover_ring raises RecoveryCodeError on empty code",
              raises(rv.RecoveryCodeError, rv.recover_ring, seed, old_ring, "", dev_c))

        bad_ring_canon = bytearray(old_ring)
        bad_ring_canon[0] ^= 0x01
        r = cli("recover", "--key", key_path, "--old-ring", bytes(bad_ring_canon).hex(),
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex)
        check("tampered old ring owner rejected", r.returncode != 0 and "signature" in r.stderr.lower())
        bad_ring_sig = bytearray(old_ring)
        bad_ring_sig[64] ^= 0x01
        r = cli("recover", "--key", key_path, "--old-ring", bytes(bad_ring_sig).hex(),
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex)
        check("tampered old ring signature rejected", r.returncode != 0)
        r = cli("recover", "--key", key_path, "--old-ring", old_ring[:64].hex(),
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex)
        check("truncated old ring rejected", r.returncode != 0)
        r = cli("recover", "--key", root / "otherkey" / "issuer.key", "--old-ring", old_ring_path,
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex)
        check("old ring under different issuer key rejected", r.returncode != 0)
        check("recover_ring rejects same new device pub", raises(rv.RecoveryError,
              rv.recover_ring, seed, old_ring, recovery_code, dev_a))
        check("recover_ring rejects different owner_id", raises(rv.RecoveryError,
              rv.recover_ring, seed, old_ring, recovery_code, dev_c, owner_id=bytes.fromhex(owner_b)))
        r = cli("recover", "--key", key_path, "--old-ring", old_ring_path,
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex,
                "--owner-id", owner_b)
        check("CLI recover rejects different owner-id", r.returncode != 0)
        r = cli("recover", "--key", key_path, "--old-ring", old_ring_path,
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex,
                "--revocations-out", root / "unused.json")
        check("recover --revocations-out without --revoke-old rejected", r.returncode != 0)
        # NTAG215 padded old ring accepted (128..504)
        padded_old = old_ring + b"\xaa" * (504 - 128)
        r = cli("recover", "--key", key_path, "--old-ring", padded_old.hex(),
                "--recovery-code", recovery_code, "--new-device-pub", dev_c_hex,
                "--issued-at", 1700001000)
        check("recover accepts padded 504-byte old ring", r.returncode == 0
              and json.loads(r.stdout)["ring_image_hex"] == rec["ring_image_hex"], r.stderr)

        # direct API recovery check
        res = rv.recover_ring(seed, old_ring, recovery_code, dev_c, revoke_old=True,
                              issued_at=1700001000, revoked_at=1700001000)
        check("recover_ring API matches CLI bytes", res.ring_image == new_ring
              and res.revocation_list is not None
              and res.revocation_list.to_transport_map() == rec_rev.to_transport_map())

        # deterministic build_revocation_list twice
        entries = [rv.RevocationEntry(bytes.fromhex(owner_a), dev_a, 5, "lost")]
        b1 = rv.build_revocation_list(seed, entries, epoch=1, issued_at=7)
        b2 = rv.build_revocation_list(seed, entries, epoch=1, issued_at=7)
        check("build_revocation_list deterministic", b1.signature == b2.signature
              and b1.list_hash() == b2.list_hash())
        check("build_revocation_list sorts entries deterministically",
              rv.build_revocation_list(seed, [
                  rv.RevocationEntry(bytes.fromhex(owner_b), dev_b, 5, "lost"),
                  rv.RevocationEntry(bytes.fromhex(owner_a), dev_a, 5, "lost"),
              ], epoch=1, issued_at=7).to_transport_map() ==
              rv.build_revocation_list(seed, [
                  rv.RevocationEntry(bytes.fromhex(owner_a), dev_a, 5, "lost"),
                  rv.RevocationEntry(bytes.fromhex(owner_b), dev_b, 5, "lost"),
              ], epoch=1, issued_at=7).to_transport_map())

        # canonical JSON must match Python json canonical helper (Android CanonicalJsonV2)
        sample = rv.RevocationList(
            issuer_pub=issuer_pub, epoch=1, issued_at=1700000000,
            entries=(rv.RevocationEntry(bytes.fromhex(owner_a), dev_a, 1700000000, "lost"),),
            signature=b"\x01" * 64,
        )
        check("canonical_json matches reference_v2.python_json",
              rv.canonical_json(sample.unsigned_map()) == json.dumps(
                  sample.unsigned_map(), sort_keys=True, separators=(",", ":"), ensure_ascii=True))

    print(f"\n{PASS} passed, {FAIL} failed")
    if FAIL:
        print("Failures:")
        for name in FAILURES:
            print(f"  - {name}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
