#!/usr/bin/env python3
"""LETHE v2 offline factory issuer CLI.

Models the factory trust split from the paper:

  * The factory holds the Ed25519 issuer PRIVATE key offline (this CLI / an HSM).
  * Verifier devices ship only the 32-byte issuer PUBLIC key.
  * A device exports a provisioning request: its 16-byte owner id, 32-byte
    Ed25519 device public key and a recovery-code string. The factory signs
    `owner_id || device_pub || SHA256(recovery_code)[:16]` into the 128-byte
    ring image, which is then written to the NTAG215 tag over NDEF.

Commands:
  init       Generate a fresh issuer keypair (issuer.key / issuer.pub).
  pub        Print the public key for a private key file.
  provision  Sign a device provisioning request into a 128-byte ring image.
  verify     Verify a ring image against an issuer public key.
  request    Build a provisioning request from a device public key.
  revoke     Append/update a signed revocation entry (monotonic epoch).
  verify-revocations  Strictly verify a signed revocation list.
  show-revocations    Print a signed revocation list and its entries.
  recover    Issuer-mediated recovery: mint a replacement ring for a new
             device key after verifying the old ring and recovery code.

The debug factory key shipped in the Android debug build (NOT a production
secret) is in `factory_test_key.json`; release/verifier builds pin only its
public key and cannot mint rings.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except Exception as exc:  # pragma: no cover
    sys.stderr.write("cryptography is required: python -m pip install cryptography\n")
    raise SystemExit(2) from exc

try:
    from revocation import (
        RecoveryError,
        RevocationError,
        RevocationList,
        append_revocation,
        issuer_pub_from_seed,
        parse_revocation_list,
        recover_ring,
        unpack_ring,
    )
except ImportError:  # pragma: no cover - imported as package rather than script
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from revocation import (
        RecoveryError,
        RevocationError,
        RevocationList,
        append_revocation,
        issuer_pub_from_seed,
        parse_revocation_list,
        recover_ring,
        unpack_ring,
    )

OWNER_BYTES = 16
PUB_BYTES = 32
RECOVERY_BYTES = 16
SIG_BYTES = 64
RING_BYTES = 128
RING_MAX_BYTES = 504


def _hex(value: str) -> bytes:
    return bytes.fromhex(value.strip())


def _pub_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _sign(seed: bytes, message: bytes) -> bytes:
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    return priv.sign(message)


def cmd_init(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    key_path = out / "issuer.key"
    pub_path = out / "issuer.pub"
    if key_path.exists() and not args.force:
        sys.stderr.write(f"{key_path} exists; use --force to rotate\n")
        return 1
    seed = secrets.token_bytes(32)
    pub = _pub_from_seed(seed)
    key_path.write_text(seed.hex() + "\n", encoding="utf-8")
    pub_path.write_text(pub.hex() + "\n", encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    print(json.dumps({"private_key_seed_hex": seed.hex(), "public_key_hex": pub.hex(),
                      "key_file": str(key_path), "pub_file": str(pub_path)}, indent=2))
    return 0


def _load_seed(path: str) -> bytes:
    raw = Path(path).read_text(encoding="utf-8").strip()
    if raw.startswith("{"):
        obj = json.loads(raw)
        raw = obj.get("private_key_seed_hex", "")
    seed = bytes.fromhex(raw.strip())
    if len(seed) != 32:
        raise ValueError("issuer key file must contain a 32-byte hex seed")
    return seed


def cmd_pub(args: argparse.Namespace) -> int:
    seed = _load_seed(args.key)
    print(_pub_from_seed(seed).hex())
    return 0


def cmd_request(args: argparse.Namespace) -> int:
    owner = _hex(args.owner_id) if args.owner_id else secrets.token_bytes(OWNER_BYTES)
    if len(owner) != OWNER_BYTES:
        raise ValueError("owner id must be 16 bytes (32 hex chars)")
    device_pub = _hex(args.device_pub)
    if len(device_pub) != PUB_BYTES:
        raise ValueError("device public key must be 32 bytes (64 hex chars)")
    recovery = args.recovery_code
    if not recovery:
        raise ValueError("recovery code is required")
    request = {
        "owner_id_hex": owner.hex(),
        "device_pub_hex": device_pub.hex(),
        "recovery_code": recovery,
    }
    print(json.dumps(request, indent=2))
    return 0


def cmd_provision(args: argparse.Namespace) -> int:
    seed = _load_seed(args.key)
    issuer_pub = _pub_from_seed(seed)
    owner = _hex(args.owner_id) if args.owner_id else secrets.token_bytes(OWNER_BYTES)
    if len(owner) != OWNER_BYTES:
        raise ValueError("owner id must be 16 bytes (32 hex chars)")
    device_pub = _hex(args.device_pub)
    if len(device_pub) != PUB_BYTES:
        raise ValueError("device public key must be 32 bytes (64 hex chars)")
    recovery_hash = hashlib.sha256(args.recovery_code.encode("utf-8")).digest()[:RECOVERY_BYTES]
    canon = owner + device_pub + recovery_hash
    assert len(canon) == 64
    sig = _sign(seed, canon)
    assert len(sig) == SIG_BYTES
    ring = canon + sig
    assert len(ring) == RING_BYTES
    result = {
        "owner_id_hex": owner.hex(),
        "device_pub_hex": device_pub.hex(),
        "recovery_hash_hex": recovery_hash.hex(),
        "issuer_public_key_hex": issuer_pub.hex(),
        "issuer_signature_hex": sig.hex(),
        "ring_image_hex": ring.hex(),
        "ring_image_base64": base64.b64encode(ring).decode("ascii"),
        "ring_bytes": len(ring),
        "ntag215_free_bytes": RING_MAX_BYTES - len(ring),
    }
    if args.out:
        Path(args.out).write_text(ring.hex() + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    ring_hex = args.ring.strip()
    if not ring_hex and args.ring_file:
        ring_hex = Path(args.ring_file).read_text(encoding="utf-8").strip()
    if not ring_hex:
        raise ValueError("provide --ring <hex> or --ring-file <path>")
    ring = _hex(ring_hex)
    if len(ring) != RING_BYTES:
        # allow 128..504 (NTAG215 trailing bytes ignored)
        if not (RING_BYTES <= len(ring) <= RING_MAX_BYTES):
            raise ValueError("ring image must be 128 bytes")
        ring = ring[:RING_BYTES]
    pub = _hex(args.pub)
    if len(pub) != PUB_BYTES:
        raise ValueError("issuer public key must be 32 bytes")
    canon, sig = ring[:64], ring[64:128]
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, canon)
        ok = True
    except Exception:
        ok = False
    print(json.dumps({"valid": ok, "owner_id_hex": ring[:16].hex(),
                      "device_pub_hex": ring[16:48].hex(),
                      "recovery_hash_hex": ring[48:64].hex()}, indent=2))
    return 0 if ok else 1


_HEX_LOWER = {16: re.compile(r"^[0-9a-f]{32}$"), 32: re.compile(r"^[0-9a-f]{64}$")}


def _parse_hex_arg(value: str, name: str, nbytes: int) -> bytes:
    text = (value or "").strip()
    pattern = _HEX_LOWER[nbytes]
    if not pattern.fullmatch(text):
        raise RevocationError(
            f"{name} must be {nbytes} bytes of lowercase hex ({nbytes * 2} chars)"
        )
    return bytes.fromhex(text)


def _read_text(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def _load_previous(path: str | None, issuer_pub: bytes) -> RevocationList | None:
    if not path:
        return None
    # Strict parse: verifies signature and pins embedded issuer_pub to our key.
    return parse_revocation_list(
        _read_text(path), expected_issuer_pub=issuer_pub, verify=True
    )


def _revocation_summary(out: str, rev: RevocationList) -> dict:
    return {
        "out": out,
        "issuer_pub": rev.issuer_pub.hex(),
        "epoch": rev.epoch,
        "issued_at": rev.issued_at,
        "entries": len(rev.entries),
        "list_hash": rev.list_hash(),
    }


def cmd_revoke(args: argparse.Namespace) -> int:
    seed = _load_seed(args.key)
    issuer_pub = issuer_pub_from_seed(seed)
    previous = _load_previous(args.in_path, issuer_pub)

    device_pub: bytes | None = None
    owner_id: bytes | None = None
    if args.ring_file:
        ring_raw = bytes.fromhex(_read_text(args.ring_file).strip())
        ring = unpack_ring(ring_raw)
        device_pub = ring.device_pub
        owner_id = ring.owner_id
        if args.device_pub:
            supplied = _parse_hex_arg(args.device_pub, "device-pub", PUB_BYTES)
            if supplied != device_pub:
                raise RevocationError("--device-pub does not match --ring-file")
        if args.owner_id:
            supplied_owner = _parse_hex_arg(args.owner_id, "owner-id", OWNER_BYTES)
            if supplied_owner != owner_id:
                raise RevocationError("--owner-id does not match --ring-file")
    else:
        if not args.device_pub or not args.owner_id:
            raise RevocationError(
                "provide --ring-file or both --device-pub and --owner-id"
            )
        device_pub = _parse_hex_arg(args.device_pub, "device-pub", PUB_BYTES)
        owner_id = _parse_hex_arg(args.owner_id, "owner-id", OWNER_BYTES)

    existing = previous.entry_for_device(device_pub) if previous is not None else None
    if args.reason is not None:
        reason = args.reason
    elif existing is not None:
        reason = existing.reason
    else:
        reason = "lost"
    issued_at = args.issued_at if args.issued_at is not None else int(time.time())
    revoked_at = args.revoked_at if args.revoked_at is not None else issued_at
    rev = append_revocation(
        previous,
        seed,
        owner_id,
        device_pub,
        reason,
        revoked_at,
        epoch=args.epoch,
        issued_at=issued_at,
    )
    out_path = Path(args.out)
    out_path.write_text(rev.to_pretty_json(), encoding="utf-8")
    summary = _revocation_summary(str(out_path), rev)
    summary.update(
        {
            "device_pub": device_pub.hex(),
            "owner_id": owner_id.hex(),
            "reason": reason,
        }
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def cmd_verify_revocations(args: argparse.Namespace) -> int:
    try:
        pub = _parse_hex_arg(args.pub, "pub", PUB_BYTES)
        rev = parse_revocation_list(
            _read_text(args.file), expected_issuer_pub=pub, verify=True
        )
    except (RevocationError, ValueError, OSError) as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        return 1
    print(
        json.dumps(
            {
                "valid": True,
                "issuer_pub": rev.issuer_pub.hex(),
                "epoch": rev.epoch,
                "issued_at": rev.issued_at,
                "entries": len(rev.entries),
                "list_hash": rev.list_hash(),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_show_revocations(args: argparse.Namespace) -> int:
    try:
        rev = parse_revocation_list(_read_text(args.file), verify=True)
    except (RevocationError, ValueError, OSError) as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        return 1
    print(
        json.dumps(
            {
                "valid": True,
                "issuer_pub": rev.issuer_pub.hex(),
                "epoch": rev.epoch,
                "issued_at": rev.issued_at,
                "entries": [entry.to_map() for entry in rev.entries],
                "list_hash": rev.list_hash(),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _resolve_ring_hex(old_ring: str, old_ring_file: str | None) -> str:
    if old_ring_file:
        return _read_text(old_ring_file).strip()
    value = (old_ring or "").strip()
    if not value:
        raise RecoveryError("provide --old-ring <hex|file> or --old-ring-file <path>")
    if re.fullmatch(r"[0-9a-fA-F]+", value):
        return value
    path = Path(value)
    if path.is_file():
        return path.read_text(encoding="utf-8").strip()
    raise RecoveryError("--old-ring must be a hex ring image or an existing file path")


def cmd_recover(args: argparse.Namespace) -> int:
    seed = _load_seed(args.key)
    issuer_pub = issuer_pub_from_seed(seed)
    old_ring_hex = _resolve_ring_hex(args.old_ring, args.old_ring_file)
    try:
        old_ring = bytes.fromhex(old_ring_hex)
    except ValueError as exc:
        raise RecoveryError(f"old ring is not valid hex: {exc}") from exc
    new_device_pub = _parse_hex_arg(args.new_device_pub, "new-device-pub", PUB_BYTES)
    owner_id = (
        _parse_hex_arg(args.owner_id, "owner-id", OWNER_BYTES)
        if args.owner_id
        else None
    )
    if args.revocations_out and not args.revoke_old:
        raise RecoveryError("--revocations-out requires --revoke-old")
    if args.in_path and not args.revoke_old:
        raise RecoveryError("--in requires --revoke-old")
    previous = (
        _load_previous(args.in_path, issuer_pub) if args.revoke_old else None
    )
    result = recover_ring(
        seed,
        old_ring,
        args.recovery_code,
        new_device_pub,
        owner_id=owner_id,
        revoke_old=args.revoke_old,
        previous=previous,
        epoch=args.epoch if args.revoke_old else None,
        issued_at=args.issued_at if args.revoke_old else None,
        revoked_at=args.revoked_at if args.revoke_old else None,
    )
    if args.out:
        Path(args.out).write_text(result.ring_image.hex() + "\n", encoding="utf-8")
    revocations_map = None
    if result.revocation_list is not None:
        revocations_map = result.revocation_list.to_transport_map()
        if args.revocations_out:
            Path(args.revocations_out).write_text(
                result.revocation_list.to_pretty_json(), encoding="utf-8"
            )
    output = {
        "owner_id_hex": result.owner_id.hex(),
        "device_pub_hex": result.device_pub.hex(),
        "old_device_pub_hex": result.old_device_pub.hex(),
        "recovery_hash_hex": result.recovery_hash.hex(),
        "issuer_public_key_hex": result.issuer_pub.hex(),
        "issuer_signature_hex": result.signature.hex(),
        "ring_image_hex": result.ring_image.hex(),
        "ring_image_base64": base64.b64encode(result.ring_image).decode("ascii"),
        "ring_bytes": len(result.ring_image),
        "revocations": revocations_map,
    }
    if result.revocation_list is not None:
        output["revocations_epoch"] = result.revocation_list.epoch
        output["revocations_list_hash"] = result.revocation_list.list_hash()
    if args.revocations_out:
        output["revocations_out"] = str(args.revocations_out)
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="LETHE v2 offline factory issuer CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    init = sub.add_parser("init", help="generate a fresh issuer keypair")
    init.add_argument("--out", default=".")
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=cmd_init)

    pub = sub.add_parser("pub", help="print issuer public key")
    pub.add_argument("--key", required=True)
    pub.set_defaults(func=cmd_pub)

    req = sub.add_parser("request", help="build a device provisioning request")
    req.add_argument("--device-pub", required=True)
    req.add_argument("--recovery-code", required=True)
    req.add_argument("--owner-id")
    req.set_defaults(func=cmd_request)

    prov = sub.add_parser("provision", help="sign a provisioning request into a ring image")
    prov.add_argument("--key", required=True)
    prov.add_argument("--device-pub", required=True)
    prov.add_argument("--recovery-code", required=True)
    prov.add_argument("--owner-id")
    prov.add_argument("--out")
    prov.set_defaults(func=cmd_provision)

    ver = sub.add_parser("verify", help="verify a ring image")
    ver.add_argument("--pub", required=True)
    ver.add_argument("--ring", default="")
    ver.add_argument("--ring-file")
    ver.set_defaults(func=cmd_verify)

    rev = sub.add_parser(
        "revoke", help="append/update a signed revocation list entry"
    )
    rev.add_argument("--key", required=True)
    rev.add_argument("--device-pub")
    rev.add_argument("--owner-id")
    rev.add_argument("--ring-file")
    rev.add_argument(
        "--reason", choices=("lost", "compromised", "recovered"), default=None
    )
    rev.add_argument("--epoch", type=int)
    rev.add_argument("--issued-at", type=int)
    rev.add_argument("--revoked-at", type=int)
    rev.add_argument("--in", dest="in_path", default=None)
    rev.add_argument("--out", required=True)
    rev.set_defaults(func=cmd_revoke)

    vrev = sub.add_parser(
        "verify-revocations", help="strictly verify a signed revocation list"
    )
    vrev.add_argument("--pub", required=True)
    vrev.add_argument("--file", required=True)
    vrev.set_defaults(func=cmd_verify_revocations)

    srev = sub.add_parser(
        "show-revocations", help="show a signed revocation list and entries"
    )
    srev.add_argument("--file", required=True)
    srev.set_defaults(func=cmd_show_revocations)

    rec = sub.add_parser(
        "recover", help="issuer-mediated recovery: mint a replacement ring"
    )
    rec.add_argument("--key", required=True)
    rec.add_argument("--old-ring", default="")
    rec.add_argument("--old-ring-file")
    rec.add_argument("--recovery-code", required=True)
    rec.add_argument("--new-device-pub", required=True)
    rec.add_argument("--owner-id")
    rec.add_argument("--revoke-old", action="store_true")
    rec.add_argument("--in", dest="in_path", default=None)
    rec.add_argument("--epoch", type=int)
    rec.add_argument("--issued-at", type=int)
    rec.add_argument("--revoked-at", type=int)
    rec.add_argument("--out")
    rec.add_argument("--revocations-out")
    rec.set_defaults(func=cmd_recover)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (RevocationError, ValueError, OSError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
