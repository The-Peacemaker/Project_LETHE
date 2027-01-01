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
import secrets
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except Exception as exc:  # pragma: no cover
    sys.stderr.write("cryptography is required: python -m pip install cryptography\n")
    raise SystemExit(2) from exc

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
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
