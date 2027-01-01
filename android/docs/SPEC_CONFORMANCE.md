# LETHE Android — Protocol Conformance and Security Dossier

**Independent source of truth for the Android proof-of-concept (POC).**

This document is written from the Python reference core, the build-state dossier, the cross-language vector set, and Android platform constraints — **not** from the app implementation. It states what the Android app must implement byte-for-byte, what it must add at the integration layer, what it may choose as a POC, and what it must never claim.

| Field | Value |
|---|---|
| Task | task-2 — independent LETHE protocol conformance dossier |
| Baseline date | 31 Dec 2026 |
| Reference core | `_reference/lethe/*.py` (Python, `cryptography==46.0.7` declared) |
| Paper/dossier | `_reference/blog.txt` (build-state dossier, run/completed 26 Dec 2026) |
| README claims | `_reference/README.md` |
| Vector oracle | `tools/vectors/lethe_vectors.json` (schema 1; 361,421 bytes; SHA-256 `5f3cd349f7f8586e6c8e06f69c9664605ef31b51226df6a489609a0665e92f32`), `tools/generate_vectors.py`, `tools/check_reference.py`, `docs/TEST_VECTORS.md` |
| Platform notes | `docs/ANDROID_PLATFORM_NOTES.md` (task-3) |
| App under review | `app/` — Kotlin, `minSdk 26`, `compileSdk/targetSdk 34` |

---

## 0. Read this first

**Three facts that dominate the Android port.**

1. **The delivered reference archive cannot provision rings against its own shipped issuer key.** `_reference/lethe/issuer.pub` is pinned at `3cdbbd263fe3eea8dab47dfb30dcaaf018f59e9ba0bdf3afa2ac7523928ac9e0`, but `issuer.key` is git-ignored and absent (`upstream.tar.gz` also omits it). On first use, `provision_ring()` calls `_load_issuer_priv()`, which silently generates a **new** issuer pair and overwrites `issuer.pub`, while `ISSUER_PUB` was already loaded at import. In a temp copy: running the self-tests first gave **10/15** (the five ring/issuer-dependent failures) and persisted a new issuer key; a second self-test then gave **15/15**; the attack battery, run after that key was persisted, gave **15/15**. Running the attack battery **first** on a fresh copy aborted at the first handshake with `HandshakeError: ring signature invalid -- not made by LETHE` (it did not print 15/15). The shipped "15/15" is therefore state/order-dependent and can be masked by a previously generated issuer key. The Android POC must define a durable, pinned test issuer anchor and provision rings with the matching key; see §6.3. This is a `REF-GAP` and a P0 risk.
2. **Signed JSON is Python-default JSON.** Tap messages sign `json.dumps(meta, sort_keys=True)` with default separators (`, ` / `: `), default `ensure_ascii=True`, and Python float formatting. PCCP envelopes sign *compact* sorted JSON (`separators=(",", ":")`). They are two different serializers. A Kotlin serializer that is "canonical" but not byte-identical will not verify reference taps or envelopes; see §3.4, §3.7, §6.7.
3. **The reference leaves policy-to-session binding and atomic output as integration work.** `enforce_policy()` verifies the self-asserted `sender_pub`, not the handshake peer key; `integrity_hash` is signed but receivers do not compare it to the ciphertext/manifest; `open_stream()` writes partial plaintext on late failure; replay memory is in-process only; the receiver does not pass `expires_at` to `KeySlot`. The Android app **must close these** (`INTEGRATION-MUST`, §6.8–§6.10). Closing them does not change the v1 wire format and must not be reported as "reference-identical behaviour".

**Normative labels used throughout**

| Label | Meaning | Test consequence |
|---|---|---|
| **FIDELITY-MUST** | Required for byte/algorithm parity with reference v1 and the cross-language vectors. Any change is a versioned protocol change. | A vector mismatch is a stop-ship defect. |
| **INTEGRATION-MUST** | Required of the Android POC even though the reference core does not do it (it closes a known reference gap) or because Android/platform semantics require it. | Must be tested; must be named in the deviations register. |
| **POC-CHOICE** | Acceptable implementation choice for the POC. | Must be disclosed in app docs/release notes; may not be described as reference behaviour. |
| **REF-GAP** | A known weakness/omission in the reference core. Do not copy it silently and do not claim the reference fixed it. | — |
| **ROADMAP** | Specified design or paper item that is not implemented or measured. | Must not be described as implemented, enabled, or verified. |
| **CLAIM** | Wording requirement for app docs, UI, README, and release notes. | Forbidden wording is a review failure. |

**Decision rule for conflicts.** The reference code and vectors determine v1 byte behaviour. The dossier (`_reference/blog.txt`) determines limitations, known gaps, and claim language. The README states product intent. Where they disagree, this document records both: do not silently "fix" a signed or wire format, and do not upgrade a limitation into a claim.

---

## 1. Sources, evidence, and method

### 1.1 Source hierarchy

1. **`_reference/lethe/*.py`** — authoritative for implemented behaviour. Key symbols and line references are cited per phase in §4.
2. **`tools/vectors/lethe_vectors.json`** (schema 1) — generated fixed-fixture oracle for byte formats. Sections: `ed25519`, `ed25519_rfc8032_test_1`, `issuer_and_rings`, `x25519_hkdf`, `tap`, `aes_gcm_flight`, `pccp`, `keyslot`, `tap_meta_json_formatting`, `device_identities`, `encoding_conventions`. The vector issuer is a **test-only** issuer (`bc533337c3c69e155c09b0d64ac31b62dccd6b35cab893cfc1632fc9eaed2c14`, with its test seed in the file). It is not the shipped `issuer.pub`. Test seeds/private keys must never be used by the release app.
3. **`_reference/blog.txt`** — the build-state dossier. Relevant sections: "Claim ledger: what we can write, and what each claim assumes" (line 100), "The nine phases and where the code puts them" (line 252), the per-phase sections `P1 —` through `P9 —` (lines 815, 1221, 1551, 2118, 2504, 2911, 3536, 4140, 4661), "Byte atlas: the formats you will implement against" (line 5184), "Security model, games, and the proof obligations" (line 5246), "Out of scope, as stated in the paper" (line 5285), "The adversarial battery, mapped to the code" (line 6320), "The 15 self-tests in" (line 6533), "The punch list: prototype → trustworthy paper → Phase 2" (line 6658).
4. **`_reference/README.md`** — user-facing claims and status. Module map at lines 101–113, threat model at 114–129, status at 142–148, "The one honest paragraph" at 149–151.
5. **`docs/ANDROID_PLATFORM_NOTES.md`** — platform findings and citations. Summarised in §6; where this document and platform notes conflict, the platform note with a source wins for platform facts, and this document wins for protocol bytes.

### 1.2 Reference run performed for this baseline

On 31 Dec 2026 I copied `_reference` to a temporary directory (the workspace `_reference` was not modified) and ran the two batteries with **Python 3.13.6 / `cryptography` 50.0.2**. That is not the pinned `cryptography==46.0.7`, so treat the run as evidence about key-state behaviour, not as a pinned-version reproduction. The vector harness separately reports a repeat of its full check under 46.0.7 with the same pass result (`docs/TEST_VECTORS.md:22-29`).

- First run of `lethe_self_test.py`: **10 passed, 5 failed**; the failures were `test_ring`, `test_ring_replay_proof`, `test_tap_pipeline`, `test_mutual_auth_and_key`, `test_trust_levels_agree`, all with issuer/ring symptoms. The temp copy's `issuer.pub` changed from the shipped `3cdbbd26…` to a newly generated value.
- Second run (same temp copy, now with `issuer.key` persisted): **15 passed, 0 failed**.
- `lethe_attacks.py`: **15 attacks blocked, 0 breaches** when run after the self-test had persisted the new issuer key. When I ran the attack battery first on a **fresh** copy, it aborted at the first handshake with `HandshakeError: ring signature invalid -- not made by LETHE` (traceback; no summary line). Treat the claim "15/15 attacks blocked" as valid only when the issuer anchor is consistent; it is not a check of anchor consistency.
- `lethe/issuer.pub` is 32 bytes; `lethe/issuer.key` is absent from the workspace and from `upstream.tar.gz`; upstream `.gitignore` lists `lethe/issuer.key`. The vector harness reports the same as-shipped self-test result and 15/15 attacks in its temp copies; the additional observation here is the attacks-first ordering, which aborts until an issuer key has been persisted.
- Measured tap transport sizes with the reference labels `officer-alpha`/`officer-bravo`: **`tap1.json` = 660 bytes, `tap2.json` = 746 bytes**; canonical signed lengths were 366 and 430 bytes. The vector fixtures use shorter labels (`sender-a`/`receiver-b`, canonical 353/419 bytes). The observed Tap1/Tap2 JSON is larger than the NTAG215's 504-byte user memory, and the 128-byte ring layout has no field for a tap; the ring is the identity payload, not the tap transport. See §6.4.

### 1.3 What is *not* in the reference

The reference has **no** TERA, CoRDe, FSKE ratchet, measured AOTBC estimator, Tamarin model, real NFC/NTAG driver, Wi-Fi Direct socket, Android shell, hardware-backed key, padded/protected plaintext output, persisted replay memory, or authenticated manifest. It is a PC prototype. See §6.14 and §7.

---

## 2. Global conformance rules

1. **Encode exactly; decode strictly.** Bytes generated for signing, envelopes, rings, frames, and slots must match the reference. Parsing may be stricter than Python (fail closed) but must accept every valid reference/vector output. Do not use a parser's re-serialization as signed bytes; parse typed fields, validate them, then canonicalize yourself.
2. **No transport trust.** Neither the tap channel nor the flight channel authenticates anything. Authentication comes from ring attestation, tap signatures, the challenge response, and AEAD tags. Transport choice (file, socket, QR, NFC, Wi-Fi Direct) must not alter the protocol bytes or be presented as a security feature.
3. **Trust admission is separate from key derivation.** `trust_score` is checked at the gate only and never enters HKDF. Changing that splits keys; the reference deliberately does not do it (`lethe/keys.py:7-16`; dossier lines 74–77 and "P5" at line 2504).
4. **Fail closed.** Every malformed/truncated/forged/stale/replayed input must raise or return an explicit denial, never a half-open session with key material. The app must normalise the reference's inconsistent exception taxonomy (see §5.3) without accepting more.
5. **No silent protocol changes.** Adding AAD, a chunk index, a session ID to the signed envelope, domain tags, a version field, JCS numerics, or different KDF inputs changes signed/AEAD bytes. Such changes require a new version/domain and new vectors; they are not "hardening within v1". For the POC, keep the v1 bytes and close integration gaps at the app layer.
6. **Tests are part of the spec.** The 15 invariants (§5.1), 15 attacks (§5.2), and vector suite are acceptance tests. A green port of some of them is not a substitute for the others. A vector mismatch is a stop-ship defect.
7. **Honest evidence labels.** Use the dossier's ladder: *Specified* / *Mechanically checked* (or "Implemented / Checked") / *Statistically evaluated* / *Formally verified*. Nothing in LETHE is currently formally verified. See §7.

---

## 3. Normative wire formats, constants, and signature domains

All multi-byte integers are big-endian where a struct format is given. JSON text is UTF-8. Byte lengths are exact unless stated.

### 3.1 Common encodings

| Context | Encoding | Reference |
|---|---|---|
| Binary fields in tap transport JSON | Standard Base64 alphabet, ASCII, with `=` padding | `lethe/tap.py:24-29`, `TapMessage.to_dict` |
| Binary fields in PCCP envelope | Lowercase hex, no `0x` | `lethe/policy.py:73-88`, `sender_pub` |
| Manifest | Lowercase hex SHA-256, no newline, 64 chars | `lethe/transfer.py:72-76` |
| Tap `meta.session` | 16 random bytes rendered as **32 lowercase hex chars** | `lethe/handshake.py:84`, `:119`, `:144` |
| Labels | UTF-8 strings; `sender_id`, `meta.sender`, `meta.receiver`, `recipient`, `filename` | `lethe/tap.py`, `lethe/policy.py` |
| Timestamps | Unix seconds, integer; JSON number | `lethe/handshake.py:61`, `:85` |
| Signatures | Ed25519, 64 bytes raw; tap transport Base64, envelope hex with `ed25519:` prefix | `lethe/tap.py`, `lethe/policy.py:26-27`, `:126` |
| X25519/Ed25519 public keys | 32 bytes raw | `lethe/keys.py`, `lethe/identity.py` |
| AES key | 32 bytes; GCM nonce 12; GCM tag 16 | `lethe/transfer.py:16-19`, `lethe/keys.py:25` |

**Non-negotiable byte anchors** (quick reference; details follow):

| Item | Value |
|---|---|
| Ring image | 128 bytes: `owner_id(16) ‖ device_pub(32) ‖ recovery_hash(16) ‖ issuer_sig(64)` |
| Ring outer bound | `RING_MAX_BYTES = 504` (NTAG215 user memory); 376 bytes unused |
| Ring struct | `LAYOUT = "!16s32s16s64s"` |
| Tap signed preimage | `tag ‖ sender_id ‖ ring(128) ‖ eph_pub(32) ‖ nonce(16) ‖ challenge(32) ‖ JSON_sorted(meta) ‖ (response if present)` |
| Tap `meta` JSON | `json.dumps(meta, sort_keys=True)` — default separators, `ensure_ascii=True` |
| HKDF | HKDF-SHA256, salt = 16-byte session id, info = ASCII `LETHE:AES256-GCM:v1`, L = 32 |
| AEAD chunk | 65,536 bytes plaintext max; fresh 12-byte nonce; tag 16; AAD empty |
| Frame | `nonce(12) ‖ BE32(len(sealed)) ‖ sealed`, where `sealed = ciphertext ‖ tag` |
| Manifest | SHA-256 over the entire `.enc` ciphertext bytes, lowercase hex, `<dst>.sha` |
| PCCP signed JSON | `json.dumps(obj, sort_keys=True, separators=(",", ":"))` — compact, `ensure_ascii=True` |
| PCCP prefixes | `INTEGRITY = "sha256:"`, `SIG = "ed25519:"` |
| KeySlot header | `struct.Struct(">QIQQII")` = magic(8) + created(4) + views(8) + max_views(8) + expires_at(4) + key_len(4) = 36 bytes |
| KeySlot magic | `0x4C45544845` — big-endian bytes `00 00 00 4C 45 54 48 45` |
| KeySlot blob (reference) | 36-byte header ‖ 32-byte raw key = 68 bytes |
| Denial string | `Access denied. Cryptographic key has been destroyed.` (`lethe/erasure.py:14`) |
| Freshness window | 60 s (`TP_WINDOW`) |
| Replay memory | 128 nonces per device, FIFO (`REPLAY_MEMORY`) |
| Admission threshold | 0.7 (`AOTBC_MIN`); score ≥ 0.7 accepted, < 0.7 rejected fail-closed |

### 3.2 P1 — Ed25519 identity and key custody

`lethe/identity.py`:

- `DeviceIdentity(name="device")`: `uid = uuid.uuid4().bytes` (16 bytes), `name`, and an Ed25519 keypair generated on construction (`:20-26`).
- `public` → 32-byte raw Ed25519 public key (`:28-32`); `sign(data)` → 64-byte Ed25519 signature over `data` with no prehash (`:38-40`); `priv_bytes()` → 32-byte raw private key/seed (`:42-45`); `raw_priv()` exposes the key object for envelope signing (`:47-53`).
- `identity_from_file(path, name=None)` reads the first 32 bytes if the file exists, otherwise constructs a new identity (`:56-65`). It does not automatically persist a newly generated identity, and `uid` is regenerated on load (not stored).
- `identity_to_file(ident, path)` writes the 32-byte raw seed and attempts `chmod 0600` (`:68-80`).
- **`uid` is not used in any protocol message** in the reference; the ring carries a separately random 16-byte `owner_id`. The device `name` is the label used as `sender_id`/`meta.sender`. Do not treat the UUID as authenticated or put it on the wire as if the reference did.
- Ed25519 is RFC 8032 pure EdDSA; the RFC 8032 test vector is in `ed25519_rfc8032_test_1`. Public-key knowledge is equivalent to being the device for this protocol; device compromise is out of scope (dossier line 1219–1220).

**Signature use:** the same device key signs tap messages, the Tap2 challenge response, and the PCCP envelope. No domain separation is applied in v1 (see §3.9).

### 3.3 P2 — 128-byte ring layout and issuer domain

`lethe/ring.py` constants (`:32-37`):

```python
RING_MAX_BYTES = 504
OWNER = 16
DEVPUB = 32
REC = 16
SIG = 64
LAYOUT = "!16s32s16s64s"   # 128 bytes
```

| Offset | Size | Field | Value / production rule |
|---:|---:|---|---|
| 0 | 16 | `owner_id` | `os.urandom(16)` — random UUID for this ring |
| 16 | 32 | `device_pub` | raw Ed25519 public key of the device |
| 48 | 16 | `recovery_hash` | `SHA-256(recovery_code.encode()).digest()[:16]` |
| 64 | 64 | `issuer_sig` | `Ed25519.Sign(issuer_sk, owner_id ‖ device_pub ‖ recovery_hash)` |
| 128 | 376 | unused | zero/unspecified; `pack()` emits only 128 bytes |

- NTAG215 capacity: 504 bytes raw user memory; the NDEF area is 496 bytes. The 128-byte ring image is the signed/stored payload; when wrapped in NDEF it occupies about 160 bytes on tag (platform notes). The reference's "376 unused" is computed against the 504-byte raw user area, not the NDEF area.
- `Ring.pack()` = `struct.pack(LAYOUT, owner_id, device_pub, recovery_hash, signature)` (`:119-122`).
- `Ring.unpack(blob)` rejects `len > 504` with `RingError`, and `len < 128` with `RingError("truncated ring image")`; for 128–504 bytes it unpacks only the first 128 and ignores the tail (`:124-131`). The `blob is None` branch has a message-formatting bug (`len(None)`) and raises `TypeError` instead of `RingError`; normal decoding never passes `None`. **Reference behaviour**; the Android parser may reject anything other than exactly 128 for app inputs (strict-parse deviation; valid reference rings are 128).
- `Ring.verify(issuer_pub=ISSUER_PUB)` returns `True` iff the issuer's Ed25519 signature over `owner_id ‖ device_pub ‖ recovery_hash` verifies under the 32-byte issuer public key; any exception returns `False` (`:141-148`). No domain tag.
- `provision_ring(device, recovery_code, issuer_priv=None)`: random `owner_id`; recovery hash; signs canon with the issuer key (`:155-169`). If `issuer_priv` is omitted, it loads/creates `issuer.key`.
- Issuer key custody in the reference: `_ISSUER_DIR` is the package directory; `_ISSUER_PRIV_PATH = lethe/issuer.key`, `_ISSUER_PUB_PATH = lethe/issuer.pub`; `_load_issuer_priv()` lazily generates a keypair and writes both if the private file is missing; `_write_issuer_pub()` overwrites the public file; `ISSUER_PUB = _load_issuer_pub()` is evaluated **at import** (`:46-88`). `issuer.key` is excluded by upstream `.gitignore`.
- **REF-GAP (observed):** because the archive omits `issuer.key`, first-run provisioning in a fresh checkout generates a new issuer pair, overwrites `issuer.pub`, and leaves the already-imported `ISSUER_PUB` pointing at the old key. Rings made in that process fail verification (first-run self-test failures above). Persist both halves or pin a keypair externally; never silently rotate a trust anchor. See §6.3.
- The recovery hash is a commitment only. There is **no recovery-code verification or recovery flow** anywhere in `lethe/`; do not claim account/ring recovery.

**Issuer trust statement:** any reader with the issuer public key can verify a ring was signed by the issuer. The ring and issuer signature are public and cloneable; the issuer seal is *not* a clone detector. Authentication comes from the device private key answering a fresh challenge (dossier lines 1235–1239, 6544–6556).

### 3.4 P3/P4 — Tap transport, canonical bytes, and meta JSON

`lethe/tap.py:68-131`. A `TapMessage` has fields:

| Field | Transport JSON | Canon signed bytes | Tap1 | Tap2 |
|---|---|---|---|---|
| `tag` | `"tap1"` / `"tap2"` | UTF-8 bytes | `"tap1"` | `"tap2"` |
| `sender_id` | string | UTF-8 bytes | sender's `dev.name` | responder's `dev.name` |
| `ring` | Base64 of 128-byte ring image | the 128 decoded bytes (`ring.pack()`) | sender ring | responder ring |
| `eph_pub` | Base64 of 32 bytes | 32 bytes | fresh X25519 pub | fresh X25519 pub |
| `nonce` | Base64 of 16 bytes | 16 bytes | fresh random | fresh random |
| `challenge` | Base64 of 32 bytes | 32 bytes | fresh random | echo of Tap1's challenge |
| `meta` | JSON object | `json.dumps(meta, sort_keys=True).encode()` | see below | see below |
| `signature` | Base64 of 64 bytes | **not included** | Ed25519(device, canon) | Ed25519(device, canon) |
| `response` | Base64 of 64 bytes, or `null` | trailing 64 bytes **only if present** | absent/`None` | `Ed25519(responder_device, Tap1.challenge)` |

**Canonical signature preimage** (`TapMessage.canon`, `lethe/tap.py:84-96`):

```
canon(M) = tag.encode()
         + sender_id.encode()
         + ring.pack()                      # 128 bytes
         + eph_pub                          # 32 bytes
         + nonce                            # 16 bytes
         + challenge                        # 32 bytes
         + json.dumps(meta, sort_keys=True).encode()
         + (response if response is not None else b"")
signature = Ed25519.Sign(device_sk, canon(M))      # 64 bytes
verify    = Ed25519.Verify(ring.device_pub, signature, canon(M))
```

There are **no length prefixes, no field tags, and no domain-separator/version string** in v1. The message-level binding is the whole concatenation; changing it changes signatures. The dossier flags promotion to a versioned, length-prefixed, domain-separated transcript as Tamarin/paper hardening (dossier lines 2001–2004, 2478–2484; punch list P0 "Transcript signature & canonicalization", line 6708). It is **not** in the reference.

**Meta objects** (`bootstrap_tap` lines 80–90; `receive_tap` lines 108–116):

- Tap1 `meta` has exactly: `receiver` (the sender-chosen target label), `sender` (sender's `dev.name`), `session` (32-char lowercase hex of 16 random bytes), `ts` (`int(time.time())`), `trust_score` (`round(trust_score, 3)`, a Python float).
- Tap2 `meta` has: `sender` (responder's name), `receiver` (Tap1 `sender_id`), `session` (echo of Tap1's session hex), `ts` (responder's current time), `trust_score` `1.0` (float).
- Reference access to meta: `msg.meta.get("ts", 0)` and `float(msg.meta.get("trust_score", 1.0))` (`lethe/handshake.py:61-70`). A missing `ts` looks stale; a missing `trust_score` defaults to `1.0` and passes the gate. The app should require both keys with correct types (strict parse; valid reference taps always have them).

**JSON interop warning — Tap.** `json.dumps(meta, sort_keys=True)` uses Python defaults:

- separators are `", "` and `": "` (spaces), not compact;
- `sort_keys=True` sorts keys by Unicode code point;
- `ensure_ascii=True` escapes all non-ASCII characters, using lowercase `\uXXXX` escapes (and surrogate pairs for non-BMP);
- float formatting is Python's `repr` (shortest round-trip; `1.0` stays `1.0`, `0.7` stays `0.7`, `0.41` stays `0.41`; exponents use Python notation such as `1e-05`);
- Python's default allows `NaN`/`Infinity` and emits them bare. A permissive Python receiver can parse them; a strict JSON parser cannot. See §6.7 for the Android rule (reject non-finite; do not emit them).
- The vector section `tap_meta_json_formatting` fixes samples for `1.0`, `0.7`, `0.9`, `0.8`, `0.41`, `0.0` with the exact expected strings. Example (vector):

```text
{"receiver": "receiver-b", "sender": "sender-a", "session": "00112233445566778899aabbccddeeff", "trust_score": 1.0, "ts": 1767225600}
```

**Transport shape.** `TapMessage.to_dict()` produces, in insertion order: `tag`, `sender_id`, `ring`, `eph_pub`, `nonce`, `challenge`, `meta`, `signature`, `response`. `NfcField.put()` writes it to `<tag>.json` with default `json.dump` formatting (`:39-42`). Transport whitespace, key order, and even Base64-vs-hex representation are **not signed**; the verifier decodes typed fields and re-canonicalizes. `NfcField.take(expected_tag)` accepts only `tap1`/`tap2` when given, and otherwise reads the lexicographically last file; it wraps `OSError`, `ValueError`, `KeyError` as `TapError` (`:48-65`). A malformed ring raises `RingError`, which is not wrapped as `TapError` (known taxonomy gap; attack 11 still rejects).

**Observed sizes (for the NFC discussion, §6.4):** with labels `officer-alpha`/`officer-bravo`, `tap1.json` = 660 bytes and `tap2.json` = 746 bytes; canonical signed preimages were 366 and 430 bytes. Vector fixtures with shorter labels have canonical lengths 353 (tap1) and 419 (tap2). An NTAG215 has 504 bytes of user memory, so a tap message cannot be carried inside the ring image; the ring is the 128-byte identity only.

### 3.5 P5 — X25519, HKDF-SHA256, key schedule

`lethe/keys.py`:

```python
AES_LEN = 32
CTX = b"LETHE:AES256-GCM:v1"
```

- `new_eph()` → fresh `X25519PrivateKey` per handshake (`:29-31`). `eph_pub_bytes(eph_priv)` → 32-byte raw public key (`:34-35`).
- `shared_x25519(eph_priv, peer_pub_bytes)`: rejects non-32-byte peer with `ValueError("X25519 public keys are 32 bytes")`; rejects an all-zero peer with `ValueError("X25519 peer public key must not be all zero")`; performs the exchange; rejects an all-zero shared secret with `ValueError("X25519 shared secret is all zero -- aborting")` (`:38-52`). The all-zero shared-secret check covers low-order peers. No cofactor/other low-order rejection beyond these checks in the reference.
- `derive_aes_keys(shared_secret, session_id)` = HKDF-SHA256, `length=32`, `salt=session_id`, `info=CTX`, output 32 bytes (`:55-63`). In the flow the salt is the 16-byte session id decoded from the 32-char hex `meta.session`; the info is the ASCII string above.
- `zero_buf(bytearray)` overwrites in place (`:66-74`); the docstring itself says CPython may retain copies — best effort, not a memory-safety proof.
- `LetheDevice._keys` holds `{"session_id": ..., "aes": ...}`; `derive()` performs ECDH + HKDF and stores them (`lethe/handshake.py:95-99`).
- **Trust is not an HKDF input.** The dossier's LETHE-001 lesson: admission scores must not fork the key (`lethe/keys.py:7-16`; dossier "P5", and invariant `test_trust_levels_agree`). The reference also does not feed policy, filenames, roles, or the full transcript into HKDF. Binding policy into the KDF is future hardening (dossier punch list P0, "Policy ↔ handshake binding"), **not** v1.

Fixed test vector (`x25519_hkdf` in the vector file): session id `00112233445566778899aabbccddeeff`; shared secret `9a53fea45b9c23280667fe3c65d804ba8b222385539b5a44f268ee8a05086261`; derived AES key `e3858265c5880b81cba7ccc0954bbe77330acc8e3cbd4597e892e54a5180001e`.

FSKE/per-chunk ratchet is **designed but not enabled** (`lethe/keys.py:13-15`); the flight uses one session key and a fresh random nonce per chunk. See §6.14.

### 3.6 P6/P7 — 64 KiB AES-256-GCM frames and ciphertext manifest

`lethe/transfer.py:18-19`:

```python
CHUNK = 64 * 1024      # 65,536 bytes
NONCE = 12
```

Frame emitted by `_seal_chunk` / `seal_stream` (`:35-38`, `:54-77`):

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 12 | nonce | fresh random 12 bytes per chunk (`os.urandom(12)`) |
| 12 | 4 | length | `struct.pack(">I", len(sealed))`, big-endian; **includes the 16-byte tag** |
| 16 | L + 16 | ciphertext ‖ tag | AES-256-GCM with AAD empty (`None`); ciphertext length L = plaintext chunk length; tag 16 bytes |

- Chunks are 65,536-byte plaintext slices; the last may be shorter; an empty file produces **zero frames**. There is no final chunk or terminator and no explicit total-length/chunk-count field.
- Frame overhead is 12 + 4 + 16 = **32 bytes** per chunk. Total sealed size for plaintext length L is `L + 32 * ceil(L / 65536)`; for L = 0 it is 0. The vector `aes_gcm_flight` has 2 frames, plaintext 70,000 bytes, sealed 70,064 bytes, manifest `ea33d4e9…`.
- `AES-256-GCM`: 256-bit key, 96-bit random nonce, 128-bit tag, **no AAD** in this prototype (`AESGCM.encrypt(nonce, piece, None)`). The nonce is transmitted in the clear in the frame.
- `seal_stream(src, dst)` writes frames, yields `(chunk_number, plaintext_length)` for each chunk, then writes `dst + ".sha"` = lowercase hex SHA-256 over the complete ciphertext (re-read from `dst`), no newline. The manifest is **unkeyed**, never over plaintext, and is not a MAC.
- `seal_file` wraps `OSError` as `TransferError("cannot read plaintext file: ...")` and returns `None` (it discards `seal_stream`'s stats) (`:122-128`).
- `open_stream(src, dst)` (`:79-112`) first hashes the entire ciphertext and reads `src + ".sha"`:
  - missing manifest → `TransferError("integrity manifest missing -- file rejected")`;
  - digest mismatch → `TransferError("ciphertext manifest mismatch -- file rejected")`;
  - then reads 12-byte nonce (EOF = clean end; a partial nonce → `TransferError("truncated frame header")`), 4-byte length, `ln` body bytes (short → `TransferError("truncated frame body")`), and calls `_open_chunk`.
  - `_open_chunk` errors: fewer than 16 bytes → `TransferError("truncated chunk header")`; body length ≠ prefix → `TransferError("truncated chunk body")`; GCM failure → `TransferError("chunk tag failed -- file was tampered in flight")` (`:40-51`).
  - A short 4-byte length read raises `struct.error`, not `TransferError` (known gap; fail-closed still, but normalise for Android).
  - The output is opened with `"wb"` and written chunk-by-chunk; **a late failure leaves prior plaintext chunks in `dst`**. The dossier calls for a temp file + verify + atomic rename + cleanup (punch list P0 "Atomic open / cleanup", lines 6723–6736; P7 lines 4095–4120).
- `open_file` returns `(chunk_count, manifest_hex)`; wraps `OSError` as `TransferError("cannot read sealed file: ...")` (`:131-137`).
- **Manifest is a consistency check, not authentication.** Do not describe the `.sha` check as defeating an active adversary; GCM tags do that. The manifest has no key and can be rewritten with the ciphertext; the signed envelope's `integrity_hash` is what binds the ciphertext to sender intent, and the reference receiver does not currently compare it (see §6.8).
- **No AAD/context binding** in v1: chunk index, total count, session, file, recipient, policy, and direction are not AEAD-bound. Deterministic nonces, AAD, and an authenticated manifest are future hardening (dossier punch list P0, lines 6717–6721). Do not add them in v1 and still claim vector compatibility.

### 3.7 P8 — PCCP envelope canonical JSON

`lethe/policy.py`.

**Envelope object** (`SignedEnvelope.to_dict`, `:81-88`; `seal_package`, `:121-127`):

```json
{
  "filename": "Mission.enc",
  "policy": {
    "max_views": 1,
    "expires_at": 1735689600,
    "recipient": "officer-bravo",
    "destruction": "cryptographic_erasure",
    "note": "..."
  },
  "sender_pub": "<64 lowercase hex chars: raw 32-byte Ed25519 public key>",
  "integrity_hash": "sha256:<64 lowercase hex SHA-256 of ciphertext>",
  "signature": "ed25519:<128 lowercase hex Ed25519 signature>"
}
```

**Canonical signed preimage** (`SignedEnvelope.canon`, `:73-79`):

```python
json.dumps({
    "filename": self.filename,
    "policy": self.policy.as_dict(),          # all five keys, including note
    "sender_pub": self.sender_pub.hex(),      # lowercase
    "integrity_hash": self.integrity_hash,
}, sort_keys=True, separators=(",", ":")).encode()
```

- **Compact** separators `","` / `":"`, **no spaces**. `sort_keys=True`. `ensure_ascii=True` by default (non-ASCII escaped). No trailing newline.
- Top-level sorted order: `filename`, `integrity_hash`, `policy`, `sender_pub`. Policy sorted order: `destruction`, `expires_at`, `max_views`, `note`, `recipient`.
- `signature` is **not** in the canonical preimage. It is `SIG + hex(Ed25519(device_sk, canon))`; `SIG = "ed25519:"` (`:26`, `:126`). `integrity_hash` is `INTEGRITY + hex(SHA-256(ciphertext))`; `INTEGRITY = "sha256:"` (`:26`, `:125`).
- `Policy` defaults: `max_views=1`, `expires_at=None` (no expiry), `recipient="*"` (anyone with the key), `destruction="cryptographic_erasure"`, `note=""` (`:34-54`). `Policy.as_dict()` includes all five keys even when defaulted. `Policy.from_dict(d)` is `Policy(**d)`; unexpected policy keys raise `TypeError`.
- `expires_at` is Unix seconds or JSON `null`; `max_views` is a JSON integer; `filename`, `recipient`, `destruction`, `note` are strings.
- **Envelope transport** is `json.dump(..., indent=2)` (`save`, `:90-92`); whitespace/order are not signed. `load` rebuilds the object; the verifier recomputes canonical bytes from typed fields. `verify_signature` requires non-empty `signature` and `integrity_hash`, strips the first 8 chars and parses hex (`:103-112`); it does not validate that the prefix literally equals `ed25519:`. `check_integrity` strips 7 chars and compares SHA-256 over the supplied ciphertext (`:114-118`).
- `enforce_policy(env, viewer_id, now=None)` (`:130-141`) checks, in order:
  1. `env.verify_signature()` else `PolicyError("envelope signature invalid -- policy tampered")`;
  2. `expires_at is not None and now > expires_at` else `PolicyError("policy expired -- access denied by timestamp")`;
  3. `recipient != "*" and recipient != viewer_id` else `PolicyError(f"recipient '{viewer_id}' not authorised -- access denied")`;
  4. `max_views < 1` else `PolicyError("view limit exhausted -- access denied")`.
  It does **not** check `integrity_hash`, view consumption, `destruction`, or that `sender_pub` is the handshake peer. `now` is truncated to int seconds; at exactly `expires_at` access is still allowed.

Example canonical preimage from the vector (`pccp.canonical_preimage_utf8`):

```text
{"filename":"Mission.enc","integrity_hash":"sha256:ea33d4e9b8dbed46d7cb82a9f05e88fa8245f15f34bf7bcc26e15a31619540f4","policy":{"destruction":"cryptographic_erasure","expires_at":1767312000,"max_views":1,"note":"LETHE reference test vector -- not a real package","recipient":"officer-bravo"},"sender_pub":"775974d531b9b7c27e33df8d38a1e992229d4c5776b2f6e588352f0151d8a9eb"}
```

**Known reference integration gaps (`REF-GAP`; close in Android — §6.8):**

- `sender_pub` is self-asserted; `enforce_policy` trusts the key embedded in the envelope. Nothing checks it equals the handshake peer's ring device key. The dossier flags this (punch list P0, lines 6679–6694; P8 section, lines 4640–4649; dossier lines 646–657).
- `integrity_hash` is signed but `check_integrity()` is not called by `lethe_product.py` or `lethe_recv.py`, and the signed hash is not compared to `.enc.sha` or the `.enc` bytes (dossier lines 4125–4139; punch list P0).
- No `session_id`, role, or handshake transcript is inside the envelope. Envelope/session binding must be handled at the app layer for v1.
- `destruction` is signed but only descriptive; `KeySlot` does not branch on it. The only implemented mode is key zeroisation/unlink (dossier lines 4650–4654).
- `policy.note` is free text and is included in the signed bytes.
- `recipient`/`viewer_id` are human labels, not keys. The recipient check is a signed-policy label check, not cryptographic identity binding.

### 3.8 P9 — KeySlot header, blob, and lifecycle

`lethe/erasure.py:26-105`.

**Header** `struct.Struct(">QIQQII")` (36 bytes):

| Offset | Size | Field | Type | Notes |
|---:|---:|---|---|---|
| 0 | 8 | magic | uint64 BE | `0x4C45544845`; bytes `00 00 00 4C 45 54 48 45` |
| 8 | 4 | created | uint32 BE | Unix seconds at creation |
| 12 | 8 | views | uint64 BE | views granted so far |
| 20 | 8 | max_views | uint64 BE | view budget copied from the accepted envelope |
| 28 | 4 | expires_at | uint32 BE | Unix seconds, or 0 for none |
| 32 | 4 | key_len | uint32 BE | length of key bytes; 32 in the reference |
| 36 | 32 | key | raw bytes | 32-byte AES key in the reference |
| 68 | — | end | | total **68 bytes** in reference |

- `_blob()` packs magic, `created`, `views`, `max_views`, `expires_at or 0`, `len(_key)`, then key (`:46-49`). `_persist()` writes a temp file and `os.replace()`s it (`:51-55`).
- `KeySlot.load(path)` reads the file, unpacks the 36-byte header, requires the magic, reads `blob[36:36+klen]`, and preserves `created`, `views`, `max_views`, `expires_at or None` (`:57-70`). A short header raises `struct.error`; a bad magic raises `AccessError("key slot corrupted -- refusing to open")`. It does not validate `klen == 32`, truncation after the header, or trailing bytes.
- `live` = key length 32 and at least one non-zero byte (`:73-75`).
- `try_view()` (`:77-89`): if not live → `AccessError(ACCESS_DENIED)`; if expired (`now > expires_at`) → `destroy()` then `AccessError("policy expired -- " + ACCESS_DENIED)`; if `views >= max_views` → `destroy()` then `AccessError(ACCESS_DENIED)`; otherwise `views += 1`, persist, return a copy of the key. **Destruction is lazy**: granting the final permitted view persists `views == max_views` and returns the key; the slot is destroyed on the *next* `try_view()` or an expiry-checked call.
- `destroy(reason=None)` (`:91-105`): `zero_buf(bytearray)` in memory; overwrite the slot file with **64 zero bytes**; unlink it; set `_key = b""`; swallow `OSError`; `reason` is unused.
- `ACCESS_DENIED = "Access denied. Cryptographic key has been destroyed."` (`:14`).
- `shred(b)` returns `b"\x00" * len(b)` (a pure helper; `zero_buf` does the in-place wipe) (`:21-23`).
- `KeySlot.__init__` asserts `len(aes_key) == 32` (`AssertionError`, not `AccessError`) (`:35-43`).
- **Claims caveat:** this is logical key destruction in a cooperating runtime, not media sanitisation. CPython can retain copies; flash wear-levelling/journaling and filesystem metadata mean NIST SP 800-88 physical sanitisation is not proven (dossier claim ledger line 120–128; punch list P1 "Key storage & zeroisation", lines 6766–6771). The same applies to the JVM/Android. See §6.6.

### 3.9 Signature and issuer domains (v1)

| Domain | Signing key | Preimage | Verified with | Notes |
|---|---|---|---|---|
| Ring issuer attestation | issuer private key | `owner_id(16) ‖ device_pub(32) ‖ recovery_hash(16)` | pinned 32-byte issuer public key (`ISSUER_PUB`) | No domain tag. Issuer key is separate from device keys. |
| Tap message (Tap1/Tap2) | device Ed25519 key | `canon(M)` (§3.4) | `ring.device_pub` carried in the message | `tag` is inside the preimage but is not a domain separator in the cryptographic sense; no length prefixes. |
| Challenge response | responder device key | raw 32-byte `Tap1.challenge` | responder `ring.device_pub` | No domain separation. The response is also appended to the Tap2 signed canon. Same device key as tap/envelope signing. |
| PCCP envelope | sender device key | compact canonical JSON (§3.7) | `sender_pub` field in the envelope; app must require equality with handshake peer key | No domain tag. `sender_pub` is self-asserted in the reference. |
| KeySlot header | none | — | magic check only | Not a signature; at-rest integrity is the app's responsibility (§6.6). |

**No domain separation in v1.** The same device key signs three different message types (tap canon, raw challenge, PCCP canon) with no labels. This is a known paper/Tamarin hardening item (versioned transcript, domain-separated challenge signing; dossier punch list P0, lines 6708–6715; lines 2478–2484; 2001–2004). For the POC, signatures must remain exactly as above to interop with the reference and vectors. Introducing domain tags is a **new protocol version**, not a refactor. Similarly, moving from issuer key to device key or reusing keys across roles is forbidden; the issuer trust anchor is separate.

### 3.10 Reference constants and error strings (quick table)

| Constant / string | Value | Source |
|---|---|---|
| `RING_MAX_BYTES` | 504 | `ring.py:32` |
| `OWNER`, `DEVPUB`, `REC`, `SIG` | 16, 32, 16, 64 | `ring.py:33-36` |
| `LAYOUT` | `"!16s32s16s64s"` | `ring.py:37` |
| `TP_WINDOW` | 60 s | `handshake.py:29` |
| `REPLAY_MEMORY` | 128 | `handshake.py:30` |
| `AOTBC_MIN` | 0.7 | `handshake.py:31` |
| `AES_LEN` | 32 | `keys.py:25` |
| `CTX` | `b"LETHE:AES256-GCM:v1"` | `keys.py:26` |
| `CHUNK`, `NONCE` | 65536, 12 | `transfer.py:18-19` |
| `INTEGRITY`, `SIG` | `"sha256:"`, `"ed25519:"` | `policy.py:26-27` |
| `KeySlot.HEAD` | `struct.Struct(">QIQQII")` | `erasure.py:32` |
| `ACCESS_DENIED` | `Access denied. Cryptographic key has been destroyed.` | `erasure.py:14` |
| Tap `tag` values | `"tap1"`, `"tap2"` | `tap.py`, `handshake.py` |

The exact error strings for phase-visible failures are listed per phase in §4 and in §5. The app may expose friendlier UI text, but it must not turn a rejection into a success or silently swallow the failure; preserve the reference denial string where the app claims reference-equivalent behaviour (especially `ACCESS_DENIED`).

---

## 4. Nine-phase requirement matrix (P1–P9)

### 4.1 Summary

| Phase | Paper name | Paper/README requirement (short) | Reference module(s) | Primary I/O | Failure class |
|---|---|---|---|---|---|
| P1 | Device Identity | Ed25519 identity per device; private key keystore-only; 32-byte public key | `lethe/identity.py` | first-launch entropy → keypair + 16-byte UUID + name | Python/IO exceptions (not protocol errors) |
| P2 | Ring Initialisation | Provisioning, 128-byte packing, issuer attestation on 504-byte NTAG215 | `lethe/ring.py` | device pub + recovery code + issuer key → 128-byte ring; `verify` → bool | `RingError`; `verify` returns False |
| P3 | Secure Handshake (Tap) | Signed tap messages; replay window + nonce memory; tap-only trust info | `lethe/tap.py`, `handshake.py` (`bootstrap_tap`, `_audit`) | identity + ring + receiver label → signed Tap1 → field | `TapError`, `HandshakeError` |
| P4 | Mutual Authentication | Challenge-response; Tap2 answers Tap1's challenge; both sides verify | `lethe/handshake.py` (`receive_tap`, `complete_handshake`) | Tap1 → Tap2 + challenge response → verification | `HandshakeError`, `TapError` |
| P5 | Session Key Generation | X25519 ECDH → HKDF-SHA256; identical AES-256 key derived twice, never sent; trust not in KDF | `lethe/keys.py`, `handshake.py` (`derive`) | ephemeral keypairs + peer pubs + session id → 32-byte AES key | `ValueError` (peer/shared all-zero), `HandshakeError` upstream |
| P6 | High-Speed Transfer | 64 KiB AES-256-GCM frames, fresh nonce each; ciphertext manifest | `lethe/transfer.py` (`seal_stream`, `seal_file`) | plaintext file + key → frame stream + `.enc.sha` | `TransferError` (wraps I/O) |
| P7 | Zero-Trust Continuous Verification | Verify manifest and every chunk; reject on any failure | `lethe/transfer.py` (`open_stream`, `open_file`) | sealed stream + manifest + key → verified plaintext | `TransferError`; partial output caveat; `struct.error` taxonomy gap |
| P8 | Policy Engine (PCCP) | Signed envelope for `max_views`, `expires_at`, `recipient`, destruction mode | `lethe/policy.py` | filename + policy + ciphertext + sender key → signed envelope; access query → allow/deny | `PolicyError` |
| P9 | Cryptographic Destruction | Self-wiping key slot; buffer zeroed; slot wiped and unlinked; ciphertext remains noise | `lethe/erasure.py` + `keys.zero_buf` | key + policy budget → `KeySlot`; `try_view` → key or denial | `AccessError`; `AssertionError` on bad key length |

### 4.2 P1 — Device Identity

| Requirement | Reference |
|---|---|
| **Paper/README requirement** | "ed25519 identity per device; private key keystore-only" (`README.md:105`); diagram: "ed25519 device identity / keystore-only private key" (`README.md:10`); dossier section "P1 — Identity: Ed25519 and the keystore boundary" (line 815). |
| **Exact reference symbols** | `DeviceIdentity`, `DeviceIdentity.uid`, `.name`, `.public`, `.verifier`, `.sign`, `.priv_bytes`, `.raw_priv`; `identity_from_file`, `identity_to_file` (`lethe/identity.py:20-80`). |
| **Inputs → outputs** | No protocol input. `DeviceIdentity(name)` generates a 16-byte random `uid`, a name label, and an Ed25519 keypair. Outputs: 32-byte raw public key, 64-byte signatures, 32-byte raw private seed (secret). `identity_from_file` loads a seed or creates a new key; `identity_to_file` writes the seed. |
| **Formats / constants** | RFC 8032 Ed25519; raw 32-byte seed; raw 32-byte public key; 64-byte signatures; pure EdDSA, no prehash. `identity_from_file` reads exactly 32 bytes. `chmod 0600` is the reference "keystore". The 16-byte `uid` is **not serialized into any tap, ring, or envelope**; the ring has a separate random `owner_id`. The human `name` is used as `sender_id`. |
| **Failure semantics** | Key-generation and file I/O raise Python exceptions (`OSError`, `ValueError` from `Ed25519PrivateKey.from_private_bytes` on a malformed/truncated seed); there is no protocol error type. Missing identity file is not an error: a new in-memory key is returned (and is not automatically saved). |
| **Truthfulness / REF-GAP** | The dossier's "keystore-bound private key never leaves the device" is a design intent. The reference's keystore is an owner-only **file**; private bytes are plaintext on disk. The Android app must not repeat "software fallback key never leaves the app" (see §6.2). Device compromise (reading the identity seed or signing while compromised) is out of scope. |
| **Android requirement** | `INTEGRATION-MUST`: hardware-Keystore Ed25519 where the runtime supports it, wrapped-software fallback otherwise; never ship/export the seed; persist the chosen mode; no claim of hardware backing without a positive runtime check. See §6.2 for API 33+ vs 26–32. |

### 4.3 P2 — Ring Initialisation

| Requirement | Reference |
|---|---|
| **Paper/README requirement** | "Provisioning, 128 B packing, issuer attestation" (`README.md:106`). README "The ring: 128 bytes of trust" (lines 84–99): NTAG215 504 B usable, 128 B used, four fields, issuer signature over owner/device/recovery bytes. Dossier "P2 — Ring provisioning" (line 1221). |
| **Exact reference symbols** | `Ring`, `Ring.pack`, `Ring.unpack`, `Ring.verify`, `Ring._canon`, `Ring.size_bytes`, `Ring.short`, `provision_ring`, `ISSUER_PUB`, `RING_MAX_BYTES`, `OWNER`, `DEVPUB`, `REC`, `SIG`, `LAYOUT`, `RingError`, `_load_issuer_priv`, `_load_issuer_pub`, `_write_issuer_pub`, `_ISSUER_DIR`, `_ISSUER_PRIV_PATH`, `_ISSUER_PUB_PATH` (`lethe/ring.py`). |
| **Inputs → outputs** | Inputs: device Ed25519 public key, recovery code, issuer private key (factory only). Output: 128-byte ring image. `Ring.verify(issuer_pub)` returns `True`/`False`; `Ring.unpack(blob)` returns a `Ring`. Owner id is random per provisioning; recovery hash is `SHA-256(recovery_code.encode())[:16]`; issuer signature is over the first 64 bytes. |
| **Formats / constants** | Byte table in §3.3. `LAYOUT="!16s32s16s64s"`; 128 bytes; accepted image length 128–504 with tail ignored; `RING_MAX_BYTES=504`. Issuer public key is 32 bytes; issuer private key raw 32 bytes. `ISSUER_PUB` is loaded at import. |
| **Failure semantics** | `RingError` messages: `"Owner ID must be 16 bytes"`, `"Device public key must be 32 bytes (ed25519)"`, `"Recovery code hash must be 16 bytes"`, `"Signature must be 64 bytes (ed25519)"`, `"payload is not a valid NTAG215 image (<n> bytes)"` (>504), `"truncated ring image"` (<128). Subtlety: the `blob is None` branch in `Ring.unpack` then formats `len(blob)` in the error message, so passing `None` raises `TypeError` rather than `RingError`; normal tap decoding never passes `None`. `Ring.verify` catches all verification exceptions and returns `False`. Invalid issuer key material (`len != 32` / non-key bytes) is caught by the `except Exception` in `verify` → `False`. |
| **Observed REF-GAP** | Missing `issuer.key` + import-time `ISSUER_PUB` + first-use key generation in `_load_issuer_priv()` = a rotated trust anchor and failed rings on first run. See §0 and §6.3. The shipped `issuer.pub` (`3cdbbd26…`) has no matching private key in the archive; the vector issuer (`bc533337…`) is a test issuer with a test seed in `lethe_vectors.json`. |
| **Truthfulness** | The ring is public, copyable data; issuer attestation is not clone detection. The recovery hash has no recovery-code verification path. Do not claim "tamper-proof ring", "secret ring", or "recovery supported". |
| **Android requirement** | `INTEGRATION-MUST`: pin the issuer public key, never ship the issuer private key, provision rings with the matching private key in a separate/factory path, and test issuer continuity across process death and fresh installs. `POC-CHOICE`: test-issuer fixtures and demo labelling. See §6.3. |

### 4.4 P3 — Secure Handshake (Tap)

| Requirement | Reference |
|---|---|
| **Paper/README requirement** | "`NfcField` — signed tap messages; replay window + nonce memory" (`README.md:107`). "The real system carries four things through the physical tap (an NDEF read at < 10 cm): receiver public key, nonce, session metadata, challenge. No file crosses this channel — only trust information." (`lethe/tap.py:1-9`). Dossier "P3 — The tap message: canonical bytes, freshness, replay memory, admission" (line 1551). |
| **Exact reference symbols** | `NfcField` (`put`, `take`, `flush`, `path`); `TapMessage` (`.tag`, `.sender_id`, `.ring`, `.eph_pub`, `.nonce`, `.challenge`, `.meta`, `.signature`, `.response`, `.canon`, `.verify`, `.to_dict`, `.from_dict`); `sign_message`, `verify_message`, `_b64`, `_un64`, `TapError` (`lethe/tap.py`); `bootstrap_tap`, `LetheDevice._audit`, `LetheDevice._remember`, `LetheDevice._seen_nonces`, `TP_WINDOW`, `REPLAY_MEMORY`, `AOTBC_MIN`, `HandshakeError` (`lethe/handshake.py`). |
| **Inputs → outputs** | `bootstrap_tap(dev, field, receiver_id, trust_score=1.0)` generates a fresh ephemeral X25519 keypair, 16-byte nonce, 32-byte challenge, 16-byte session id (lowercase hex), `ts`, and `trust_score` (rounded to 3 decimals); builds and signs Tap1; writes `tap1.json`; returns `(eph_private, Tap1)`. The ephemeral private key stays local. `NfcField.put` writes `<tag>.json`; `take(expected_tag)` returns exactly that tag; `flush` unlinks all files. |
| **Formats / constants** | Tap1 fields and canonical bytes in §3.4. `tag="tap1"`; `sender_id=dev.name`; ring = 128-byte image; `eph_pub` 32; `nonce` 16; `challenge` 32; signature 64; `response=None`. Meta canonicalization is Python default `json.dumps(..., sort_keys=True)`. Transport uses standard padded Base64. |
| **Failure semantics** | `TapError`: `"field holds no <tag> -- tap missing or out of order"`, `"field is empty -- no tap detected"`, `"tap message unreadable: <exc>"` (catches `OSError`, `ValueError`, `KeyError`). `HandshakeError` from `_audit`: `"ring signature invalid -- not made by LETHE"`, `"tap signature invalid -- not signed by the ring holder"`, `"tap is stale -- timestamp outside window"`, `"replay detected -- nonce already seen"`, and the AOTBC message containing `"fail-closed"` (`lethe/handshake.py:56-71`). `_audit` order: issuer ring seal → tap signature → freshness → replay → trust gate → remember nonce. The nonce is remembered **only after all checks pass**. A malformed ring can raise `RingError` through `NfcField.take`; other malformed types can raise `TypeError`/`AttributeError` (not wrapped). |
| **Timestamps / trust** | Freshness `abs(int(time.time()) - int(meta.get("ts", 0))) > 60` rejects both stale and more-than-60-s-future timestamps. A future timestamp up to +60 s is accepted. `trust_score` defaults to `1.0` if missing; `float(...) < 0.7` rejects. The score is a caller-supplied parameter; it is not measured. |
| **REF-GAPs** | (a) `receive_tap` does not check `Tap1.meta.receiver == dev.name`; the receiver can be made to answer a tap addressed elsewhere. (b) The sender authenticates "some issuer-valid ring key", not a specific pinned receiver key; the name label is self-asserted. (c) No key-confirmation round. (d) Replay memory is in-process only and lost on restart. (e) Canonical concatenation has no length prefixes/domain tags. (f) Python `json.dumps` defaults are part of the signed bytes; the AOTBC gate is placeholder-only. The dossier's punch list marks (a), (b), (d), (e) as P0/P1 (lines 6696–6715). |
| **Android requirement** | `INTEGRATION-MUST`: persist replay memory (§6.10); check `tap1.meta.receiver` against the device's own advertised label (or document a key-pinning design); reject non-finite/non-numeric trust scores and missing required fields; strict decode; verify ring seal before signature; no transport trust. `FIDELITY-MUST`: exact canonical bytes and Base64/JSON shapes. See §6.4 for channel options. |

### 4.5 P4 — Mutual Authentication

| Requirement | Reference |
|---|---|
| **Paper/README requirement** | "Challenge-response auth + session-key agreement" (`README.md:108`). README anatomy: Bravo verifies ring issuer seal + tap signature, signs the challenge, returns Tap2; Alpha verifies response; "mutual authentication complete." Dossier "P4 — Mutual authentication: who signs what, against which key" (line 2118). |
| **Exact reference symbols** | `receive_tap`, `complete_handshake`, `derive`, `LetheDevice._audit`, `HandshakeError` (`lethe/handshake.py:95-99`, `:102-145`); Tap2 is built with `sign_message` and `identity.sign(msg.challenge)`. |
| **Inputs → outputs** | `receive_tap(dev, field)`: reads `tap1`, audits it, generates a fresh X25519 keypair and 16-byte nonce, signs `Tap1.challenge` with the responder's identity (`response`), builds Tap2 echoing session and challenge, writes `tap2.json`, derives the AES key from `eph_responder` + `Tap1.eph_pub` + session id; returns `(Tap2, aes)`. `complete_handshake(sender, field, sender_eph, original_tap1)`: reads `tap2`; returns `(aes, session_id)` after checks and derivation. |
| **Formats / constants** | Tap2: `tag="tap2"`, `sender_id=responder.name`, responder ring, fresh 32-byte ephemeral public key, fresh 16-byte nonce, `challenge = Tap1.challenge`, meta `{sender: responder.name, receiver: Tap1.sender_id, session: Tap1.session, ts: now, trust_score: 1.0}`, `response = Ed25519(responder_sk, Tap1.challenge)`, signature over Tap2 canon including the trailing 64-byte response. |
| **Failure semantics** (`complete_handshake`) | `HandshakeError`: `"expected a tap2 answer"` (tag check), `"answer addressed to someone else"` (`meta.receiver != sender.name`), `"session mismatch -- cross-wired transfer"` (`meta.session` mismatch), `"peer never answered the challenge"` (missing/empty response), `"challenge mismatch -- peer signed a different nonce"`, `"challenge-response failed -- authentication rejected"` (Ed25519 verify of response under `msg.ring.device_pub` over `original.challenge` fails); plus `_audit` errors for the Tap2 (ring, signature, freshness, replay, trust). Missing `tap2` raises `TapError` from the field. |
| **Crypto semantics** | The responder proves possession of the private key bound to an issuer-valid ring by signing the initiator's fresh 32-byte challenge. The initiator proves possession by having signed Tap1 under the ring key. Challenges are 256-bit random per Tap1. The response signs the **raw** challenge — no transcript/domain tag; the Tap2 message signature covers the response and transcript (dossier lines 2478–2501). |
| **REF-GAPs** | Same as P3 plus: the responder does not check `Tap1.meta.receiver`; the initiator does not pin a specific responder device key (any issuer-valid ring that answers is accepted); no explicit key confirmation beyond the challenge response and implicit GCM tag check; a name is a label, not a key. The dossier says the protocol authenticates "a peer holding an issuer-provisioned ring key", not "specifically the ring key I call officer-bravo" (dossier lines 2485–2501; punch list P0, lines 6696–6706). |
| **Android requirement** | `INTEGRATION-MUST`: implement all Tap2 checks and the audit order; verify the response under the responder ring key over the original challenge; record the authenticated peer key for envelope binding (§6.8); check the receiver label; persist the Tap2 replay nonce; document that name labels are not key pins. `FIDELITY-MUST`: exact Tap2 canon, response signing domain, and feature ordering. |

### 4.6 P5 — Session Key Generation

| Requirement | Reference |
|---|---|
| **Paper/README requirement** | "ECDH, HKDF derivation (trust-independent); per-chunk ratchet designed, not enabled" (`README.md:109`). README "Where the key comes from" (lines 69–82): ephemeral X25519, shared secret never sent, HKDF-SHA256 with session-id salt, both sides derive the identical AES-256 key. Dossier "P5 — Key agreement: X25519, HKDF-SHA256, derived twice and never sent" (line 2504). |
| **Exact reference symbols** | `new_eph`, `eph_pub_bytes`, `shared_x25519`, `derive_aes_keys`, `AES_LEN`, `CTX`, `zero_buf` (`lethe/keys.py`); `LetheDevice._keys`, `derive` (`lethe/handshake.py:95-99`). |
| **Inputs → outputs** | Each side generates an ephemeral X25519 keypair per handshake; inputs to agreement are the local ephemeral private key and the peer's ephemeral public key from the signed tap; the session id (16 bytes decoded from `meta.session`) is the HKDF salt. Output: 32-byte AES-256 key stored in `_keys["aes"]`; shared secret and key are memory-only and never put on a channel. `derive_aes_keys` returns the key; `derive` stores `session_id` and `aes`. |
| **Formats / constants** | X25519 RFC 7748; 32-byte public keys; all-zero peer and all-zero shared secret rejected; HKDF-SHA256 (RFC 5869), `length=32`, `salt=session_id`, `info=b"LETHE:AES256-GCM:v1"`. No transcript/policy/trust in the KDF. The session id is the 16 random bytes generated in Tap1 and echoed as 32 lowercase hex chars in meta. |
| **Failure semantics** | `ValueError("X25519 public keys are 32 bytes")` for wrong peer length; `ValueError("X25519 peer public key must not be all zero")`; `ValueError("X25519 shared secret is all zero -- aborting")`. `derive` itself propagates `ValueError`; the reference `receive_tap`/`complete_handshake` do not catch it, so a bad peer length/all-zero result surfaces as `ValueError` (after the channel/tap state may already have changed). `zero_buf` overwrites a mutable bytearray; no guarantee against immutable copies. |
| **Truthfulness / limits** | Keys are derived independently and are identical when both sides complete the same taps (checked by tests). There is no computational proof of secrecy, no formal verification, no post-quantum security (Curve25519 classical ≈ 128 bits), and no per-chunk ratchet. The key is "never transmitted"; it may exist in memory, and the Android app may store it at rest in a KeySlot (wrapped or raw) — say "never sent on the channel", not "never stored anywhere". |
| **Android requirement** | `FIDELITY-MUST`: exact X25519 + HKDF parameters and all-zero checks; fresh ephemeral key pair per handshake; session salt from the hex field. Software X25519 ephemeral in memory is the POC path because Android Keystore X25519 (API 33+) does not export raw private bytes and the reference uses raw scalars (§6.2). Best-effort zeroisation after the session; do not persist ephemeral private keys. |

### 4.7 P6 — High-Speed Transfer (Sealing)

| Requirement | Reference |
|---|---|
| **Paper/README requirement** | "AES-256-GCM 64 KB frames `nonce(12)‖len(4)‖ct(+16 tag)`, verified per chunk" (`README.md:110`). README sequence: ciphertext over Wi-Fi Direct stand-in (verified GCM chunks); file stays out of the ring. Dossier "P6 — The flight: AES-256-GCM frames and the ciphertext manifest" (line 2911). |
| **Exact reference symbols** | `Transfer`, `Transfer.__init__`, `Transfer._seal_chunk`, `Transfer.seal_stream`, `Transfer.seal`, `seal_file`, `TransferError`, `CHUNK`, `NONCE` (`lethe/transfer.py:18-77`, `:115-128`). |
| **Inputs → outputs** | Inputs: plaintext file (streamed in 65,536-byte reads) and 32-byte AES key. Output: `dst` frame stream; `dst + ".sha"` manifest (lowercase hex SHA-256 over all ciphertext bytes, no newline); `seal_file` returns `None`; `seal_stream` yields per-chunk `(n, plaintext_len)` and returns the chunk count. |
| **Formats / constants** | §3.6: fresh 12-byte random nonce per chunk; `sealed = AES-256-GCM(nonce, chunk, AAD=None)` = ciphertext ‖ 16-byte tag; frame = nonce(12) ‖ BE32(len(sealed)) ‖ sealed; `len(sealed)` includes the tag; overhead 32 bytes/chunk; 64 KiB = 65,536 bytes plaintext; empty input → no frames; manifest unkeyed, over ciphertext. |
| **Failure semantics** | `TransferError("AES session key must be 32 bytes")` for bad key length. `seal_file` wraps `OSError` as `TransferError("cannot read plaintext file: ...")`. A write failure mid-seal can leave a partial `.enc`; there is no atomic-seal requirement in the reference. The manifest is written only after frames; if the process dies before the manifest, the receiver rejects the file as missing a manifest. |
| **Truthfulness** | The manifest is a pre-decryption consistency check, not a MAC; GCM tags are the chunk authenticator. The channel is not trusted; the ciphertext may be observed. There is no AAD binding, no chunk index, no authenticated total length, and random nonces. Do not claim "AES-256 gives 256-bit end-to-end security": the protocol's key comes from ~128-bit-classical Curve25519 and Ed25519; the overall bound is the weakest primitive (dossier lines 5177–5183). |
| **Android requirement** | `FIDELITY-MUST`: exact frame layout, BE32 length including tag, fresh random nonce, empty AAD, lowercase manifest. `POC-CHOICE`: send `.enc` and manifest over socket/Wi-Fi Direct/simulated channel; label the actual transport. `INTEGRATION-MUST`: do not omit the manifest or treat it as authenticated; bind the ciphertext hash to the signed envelope (§6.8); never put plaintext on the tap channel. |

### 4.8 P7 — Zero-Trust Continuous Verification (Opening)

| Requirement | Reference |
|---|---|
| **Paper/README requirement** | "each verified"; "each chunk is sealed with AES-256-GCM and authenticated independently — a tampered chunk fails its own tag and the whole file is rejected" (`lethe/transfer.py:1-9`). "Before any decryption: hash `.enc`, compare to `.enc.sha`. Per frame: read nonce, length, body; check lengths; GCM verify+decrypt. Any failure raises `TransferError`." (dossier table lines 762–775). Dossier "P7 — Continuous verification: the open path as a state machine" (line 3536). |
| **Exact reference symbols** | `Transfer._open_chunk`, `Transfer.open_stream`, `Transfer.open`, `open_file`, `TransferError` (`lethe/transfer.py:40-51`, `:79-112`, `:118-137`). |
| **Inputs → outputs** | Inputs: sealed frame stream, `src + ".sha"` manifest, 32-byte AES key, destination path. Output: plaintext written chunk-by-chunk to `dst`; `open_stream` returns `(n, manifest_hex)`; `open_file` returns the same. The manifest is checked over the entire ciphertext **before** any frame is decrypted. |
| **Formats / constants** | Exact inverse of §3.6. Frame parser: 12-byte nonce; EOF at a frame boundary is clean; a partial nonce → `"truncated frame header"`; 4-byte big-endian sealed length; body must contain exactly that many bytes or `"truncated frame body"`; then `_open_chunk` re-checks ≥16 bytes (header), prefix/body length, and GCM tag. `AAD` empty. |
| **Failure semantics** | `TransferError("integrity manifest missing -- file rejected")`, `TransferError("ciphertext manifest mismatch -- file rejected")`, `TransferError("truncated chunk header")`, `TransferError("truncated chunk body")`, `TransferError("chunk tag failed -- file was tampered in flight")`, `TransferError("truncated frame header")`, `TransferError("truncated frame body")`. `open_file` wraps `OSError` as `TransferError("cannot read sealed file: ...")`. **Taxonomy gaps:** a short 4-byte length read raises `struct.error`; malformed ring in the tap raises `RingError` outside `TapError`; other type errors are not normalised. Fail-closed by exception, but the Android port should normalise exceptions and fuzz malformed input. |
| **Atomicity / REF-GAP** | `open_stream` opens `dst` with `"wb"` and writes each verified chunk as it goes. If a later frame fails, earlier plaintext remains in `dst`. The call raises, so the operation is rejected, but the destination is not rolled back. Production Android must decrypt to a temp file, verify the whole stream and the signed hash, and atomically rename on success (delete temp on any failure). Dossier lines 4095–4110; punch list P0, lines 6723–6736. |
| **Truthfulness** | Checking the manifest is not authentication against an active adversary (the manifest can be rewritten); GCM tags provide chunk integrity. Truncation/reordering at chunk boundaries can be mounted if the manifest is rewritten and the envelope's signed hash is not checked; the app closes this by binding the signed envelope hash (§6.8). The reference does not set AAD, so frame context (index/session/policy) is not cryptographically bound. |
| **Android requirement** | `INTEGRATION-MUST`: hash the whole ciphertext first; require it to equal both the signed envelope `integrity_hash` and the manifest; decrypt to a temp file; delete on any failure; atomic rename only after complete success; normalise errors; reject/avoid gigantic length values; never expose partial plaintext; count the view at the point of key release and document failure semantics (§6.9). `FIDELITY-MUST`: accept every valid reference frame stream. |

### 4.9 P8 — Policy Engine (PCCP)

| Requirement | Reference |
|---|---|
| **Paper/README requirement** | "PCCP signed envelope: `max_views`, `expires_at`, `recipient`, destruction mode" (`README.md:111`). README threat model: policy edit blocked by envelope seal; view limit blocked by key shred. Dossier "P8 — PCCP: access policy as a signed, canonical envelope" (line 4140); "Policy-Constrained Ciphertext Packaging (PCCP)" in the thesis (lines 69–73). |
| **Exact reference symbols** | `Policy` (`max_views`, `expires_at`, `recipient`, `destruction`, `note`, `as_dict`, `from_dict`), `SignedEnvelope` (`.filename`, `.policy`, `.sender_pub`, `.integrity_hash`, `.signature`, `.canon`, `.to_dict`, `.save`, `.load`, `.verify_signature`, `.check_integrity`), `seal_package`, `enforce_policy`, `PolicyError`, `INTEGRITY`, `SIG` (`lethe/policy.py`). |
| **Inputs → outputs** | Inputs: filename, `Policy`, ciphertext bytes, sender's Ed25519 private key. Outputs: `SignedEnvelope` with `sender_pub` (raw public key bytes; rendered lowercase hex), `integrity_hash = "sha256:" + hex(SHA-256(ciphertext))`, `signature = "ed25519:" + hex(Ed25519(sk, canon))`. Access query: `enforce_policy(env, viewer_id, now)` returns `None` on allow or raises `PolicyError`; `check_integrity(ciphertext)` returns bool. |
| **Formats / constants** | §3.7. Canonical preimage = compact sorted JSON over exactly `{filename, policy{max_views, expires_at, recipient, destruction, note}, sender_pub, integrity_hash}`, no `signature`. `sort_keys=True`, `separators=(",", ":")`, default `ensure_ascii=True`. `sender_pub` lowercase hex, `integrity_hash` and `signature` prefixed strings. Policy defaults above. Envelope file is pretty-printed JSON and is not itself canonical. |
| **Failure semantics** | `PolicyError`: `"envelope signature invalid -- policy tampered"`, `"policy expired -- access denied by timestamp"`, `"recipient '<viewer>' not authorised -- access denied"`, `"view limit exhausted -- access denied"`. `verify_signature` returns `False` if `signature` or `integrity_hash` is falsy or verification fails; it does not validate the `ed25519:` prefix or hex length beyond parsing. `check_integrity` returns `False` without a hash. `Policy.from_dict(d)` (which calls `Policy(**d)`) raises `TypeError` on unexpected keys. `SignedEnvelope.load` reads the JSON and calls `Policy.from_dict(d["policy"])`; missing top-level keys raise `KeyError`. |
| **Enforcement semantics** | `enforce_policy` validates signature, expiry (`now > expires_at`), recipient (`"*"` or equal viewer id), and `max_views >= 1`. It does not enforce or inspect `destruction`, view consumption (that is `KeySlot`), or ciphertext integrity. It is re-called for each access ("every access is re-verified") but the reference receiver calls it once before opening. |
| **REF-GAPs** | Envelope not bound to handshake peer key; signed hash not cross-checked at runtime; no session id; `destruction` descriptive only; recipient/viewer labels are not keys; policy canonicalization is Python-specific; the envelope is public metadata and reveals filename/policy. Android must close the first three at integration (§6.8) without changing the signed bytes; it must document the rest. |
| **Android requirement** | `INTEGRATION-MUST`: require `env.sender_pub` equals the authenticated handshake peer's `ring.device_pub`; require `env.integrity_hash` equals SHA-256 of the received ciphertext and matches the manifest before decrypt; enforce against the current session's envelope; pass `max_views` and `expires_at` into `KeySlot`; reject unsupported `destruction` values; sanitize `filename`; pin the verified policy for the UI and the gate (no TOCTOU). `FIDELITY-MUST`: exact compact sorted canonical preimage and prefixes. |

### 4.10 P9 — Cryptographic Destruction

| Requirement | Reference |
|---|---|
| **Paper/README requirement** | "Self-wiping key slot: buffer zeroed, slot file wiped + unlinked" (`README.md:112`); diagram: "crypto-shredded key / ciphertext becomes noise" (`README.md:22-23`); README anatomy: "view 1 granted → key wiped (NIST SP 800-88)" and "view 2 → 'Access denied. Cryptographic key has been destroyed.'" (lines 65–66). Dossier "P9 — KeySlot: binary layout, state transitions, and the death of the key" (line 4661). |
| **Exact reference symbols** | `KeySlot` (`path`, `max_views`, `expires_at`, `created`, `views`, `_key`, `HEAD`, `_blob`, `_persist`, `load`, `live`, `try_view`, `destroy`), `AccessError`, `ACCESS_DENIED`, `shred` (`lethe/erasure.py`); `zero_buf` (`lethe/keys.py`). |
| **Inputs → outputs** | Inputs: 32-byte AES key, `max_views`, optional `expires_at`; receiver constructs the slot from its locally derived session key. Output: persisted 68-byte blob (reference) with 36-byte header + 32-byte key. `try_view()` returns the key bytes when a view is allowed and increments/persists `views`; otherwise raises `AccessError`. `destroy()` wipes in memory, writes 64 zero bytes over the file, unlinks, and clears the key reference. |
| **Formats / constants** | §3.8: `HEAD = struct.Struct(">QIQQII")`; magic `0x4C45544845`; created/expires_at are uint32 (not 64-bit; unsigned wraparound after 2106-02-07 UTC); views/max_views uint64; key_len 32; total 68 bytes. `expires_at=None` stored as 0 and loaded back as `None`; an expiry of 0 is therefore indistinguishable from none. Persistence is temp file + `os.replace`. |
| **Failure semantics** | `AccessError(ACCESS_DENIED)` for not-live or over-budget; `AccessError("policy expired -- " + ACCESS_DENIED)` for expired; bad magic on load → `AccessError("key slot corrupted -- refusing to open")`; short header → `struct.error`; bad key length in constructor → `AssertionError`; `destroy` swallows `OSError`; the `reason` argument is unused. `views >= max_views` is checked after expiry; the first over-budget call destroys the slot. |
| **Lazy semantics / truthfulness** | The final permitted `try_view()` increments `views` to `max_views`, persists, and returns the key; destruction occurs only on the next over-budget or expiry-checked call. Do not write "destroyed on consumption" without qualification. CPython/JVM copies and flash journaling/wear-levelling mean this is logical key deletion, not NIST media sanitisation. Enforcement assumes a cooperating receiver. Dossier claim ledger lines 120–128; punch list P0 "Erasure timing" lines 6667–6678 and P1 "Key storage & zeroisation" lines 6766–6771. |
| **Android requirement** | `INTEGRATION-MUST`: wrap the key at rest under a Keystore-held key (or clearly disclose if not); pass `expires_at` from the verified policy; persist counters atomically; delete both the wrapped blob and the wrapping key on destruction; choose and document lazy vs eager; exact denial string; best-effort memory wiping; no NIST-level claim. The 68-byte raw format is the reference codec, not a safe production on-disk format. See §6.6. |

---

## 5. Verification dossier: 15 invariants and 15 attacks

### 5.1 The 15 self-test invariants (`lethe_self_test.py`)

Run: `python lethe_self_test.py`; the reference expects `15 passed, 0 failed.` when a valid issuer keypair is present (see §0 and §1.2 for the first-run issuer-key caveat). Names below are the `check(...)` labels in `main()` (`lethe_self_test.py:306-324`), with the implementing function.

| # | Check label | Function | Phase | What is asserted / expected outcome | Reference path |
|---:|---|---|---|---|---|
| 1 | Phase 1 - identity sign/verify | `test_identity` | P1 | `len(public)==32`; `len(sign(msg))==64`; `verifier.verify(sig,msg)` succeeds. | `identity.py:20-53`; test `:57-62` |
| 2 | Phase 2 - ring provisioning + issuer + roundtrip | `test_ring` | P2 | `provision_ring(ident,"sesame")` verifies under `ISSUER_PUB`; does **not** verify under 32 zero bytes; `Ring.unpack(ring.pack()).pack() == ring.pack()`; `size_bytes <= 504`. | `ring.py:155-169`, `:119-148`; test `:66-72` |
| 3 | Phase 2 - stolen/cloned ring cannot authenticate | `test_ring_replay_proof` | P2 | A clone of the 128-byte ring still verifies under the issuer; an attacker (Mallory) signing Tap1 with the clone's `device_pub` (Alice's) fails `msg.verify()`; no exception expected, just `False`. | test `:75-85`; `TapMessage.verify` |
| 4 | Phase 3 - signed tap pipeline (tap1 → answer → tap2) | `test_tap_pipeline` | P3 | `bootstrap_tap` returns a Tap1 whose `verify()` is True; `receive_tap` returns a Tap2 whose `verify()` is True; `field.take()` returns tag `tap2` with non-None `response`. `complete_handshake` is **not** called here. | test `:89-100`; `handshake.py:74-120` |
| 5 | Phase 3 - stale tap rejected | `test_replay_rejected` | P3 | A signed Tap1 with `ts = now + 86400` is put in the field; `receive_tap` must raise `HandshakeError` (the `abs` freshness check rejects future skew too). Name says "replay", but the mechanism tested is timestamp freshness. | test `:103-121`; `handshake.py:61-62` |
| 6 | Phase 4/5 - mutual auth + independent session keys | `test_mutual_auth_and_key` | P4/P5 | Five handshakes (field flushed each time): `ka == kb`, `len(ka)==32`, and all five keys are distinct (`len(seen)==5`). | test `:125-139` |
| 7 | Phase 5 - ECDHE + HKDF agreement | `test_ecdhe_agreement` | P5 | Two independent ephemeral keypairs produce the same X25519 shared secret; `derive_aes_keys` with salt `b"session"` produces the same 32-byte key on both sides. | test `:142-150`; `keys.py:38-63` |
| 8 | Phase 4/5 - keys agree at every trust level, weak tap refused | `test_trust_levels_agree` | P4/P5 | For `trust_score` 1.0, 0.9, 0.8, 0.7, the handshake completes and `ka == kb`; then a signed Tap1 with `trust_score=0.41` must make `receive_tap` raise `HandshakeError`. Exactly 0.7 passes (`>= AOTBC_MIN`). | test `:153-177`; `handshake.py:65-70` |
| 9 | Phase 5 - all-zero X25519 peer rejected | `test_zero_peer_rejected` | P5 | `shared_x25519(new_eph(), b"\x00"*32)` must raise `ValueError`. | test `:180-187`; `keys.py:44-47` |
| 10 | Phase 6/7 - AES-256-GCM chunked file transfer | `test_transfer` | P6/P7 | Seal 200 KiB (204,800 bytes → 4 chunks) of random data, open it, assert `n >= 3` and plaintext bytes are identical. | test `:191-201`; `transfer.py:54-112` |
| 11 | Phase 7 - tampered chunk rejected | `test_tamper_rejected` | P7 | Seal 100,000 bytes of `x`; overwrite one byte at offset 40,000 of the ciphertext; `open_file` must raise `TransferError` (the manifest check catches the modification before decryption; a GCM tag would catch it if the manifest were ignored/recomputed). | test `:204-218` |
| 12 | Phase 8 - PCCP signature + integrity | `test_policy` | P8 | `seal_package("f", Policy(max_views=1), ct, ident.raw_priv())` → `verify_signature()` True, `check_integrity(ct)` True; `enforce_policy(env,"officer-bravo")` allows (recipient `"*"`). Mutating `env.policy.max_views = 99` makes `verify_signature()` False; enforcing a reconstructed envelope with that mutated policy raises `PolicyError`. | test `:222-243`; `policy.py` |
| 13 | Phase 8 - recipient + expiry enforced | `test_policy_recipient_and_expiry` | P8 | `Policy(recipient="bravo")`: `enforce_policy(env,"bravo")` allows; `enforce_policy(env,"charlie")` raises `PolicyError`. `Policy(expires_at=now-1)`: `enforce_policy(env,"bravo")` raises `PolicyError`. | test `:246-262` |
| 14 | Phase 9 - crypto-shredding after view limit | `test_erasure_capacity` | P9 | `KeySlot(max_views=1)`: first `try_view()` returns the key; `slot.live` is True; second `try_view()` raises `AccessError`; afterwards `not slot.live` and the slot path does not exist. | test `:266-278`; `erasure.py:77-105` |
| 15 | Phase 9 - erasure makes the file noise | `test_erasure_lock_down` | P9 | Seal `"classified text"`; construct a slot with the key; first `try_view()` key opens the file and the plaintext matches; second `try_view()` raises `AccessError` whose message contains `"destroyed"`; slot file is gone and `not slot.live`. (The function is `test_erasure_lock_down`; the dossier writes `test_erasure_lockdown`.) | test `:281-303` |

**Testing caveat:** the 15 checks are deterministic scripted assertions, run once per invocation. They validate protocol logic and specific error paths, not statistical robustness, not radio behaviour, not Android, and not memory safety.

### 5.2 The 15 attack scenarios (`lethe_attacks.py`)

Run: `python lethe_attacks.py`; with a consistent issuer anchor the expected result is `15 attacks blocked, 0 breaches.` On a fresh archive the battery aborts at the first handshake because of the issuer-key defect (§1.2); the result is state-dependent. Each function is called once by `main()` (`lethe_attacks.py:334-351`). **Numbering caveat:** the module docstring numbers weak tap/cloned ring/malformed as 13/14/15 and policy/views as 9–12, but `main()`, the dossier's attack table (lines 6324–6370, 6372–6531), and the table below use the **execution order** in `main()`. Use function names, not docstring numbers, in reviews.

| # | Function | Attack scenario | Reference rejection path / assertion | Expected outcome |
|---:|---|---|---|---|
| 1 | `attack_wiretap` | Passive wiretap of the sealed file | Completes a handshake, seals a known plaintext with the session key, checks the plaintext substring is absent from the `.enc` bytes and the first 16 ciphertext bytes differ from the plaintext head (`head != "the minutes of"`). | Blocked. The check is weak (it only shows ciphertext/random-nonce head differs); it does not attempt key search or prove semantic security. |
| 2 | `attack_tamper` | Tamper one byte in flight | Seals 3 × 64 KiB of random data; flips one byte at ciphertext offset 70,000; `open_file` raises `TransferError` (manifest mismatch before decrypt; GCM tag would also fail). | Blocked. |
| 3 | `attack_wrong_key` | Wrong session key | `open_file(os.urandom(32), enc, dec)`; manifest passes (ciphertext unchanged), first GCM decrypt fails → `TransferError`. | Blocked. |
| 4 | `attack_forged_ring` | Rogue ring with a zero/invalid issuer seal | Creates a zero `Ring` and signs Tap1 with Mallory's key; puts it in a field; `receive_tap` calls `_audit` → `msg.ring.verify(ISSUER_PUB)` False → `HandshakeError`. | Blocked. |
| 5 | `attack_signature_forgery` | Swap ephemeral key and re-sign with the attacker's key | Swaps `m1.eph_pub` and signs `m1.canon()` with Eve's key while the ring still holds Alice's `device_pub`; `receive_tap` → `_audit` `msg.verify()` False → `HandshakeError`. | Blocked. |
| 6 | `attack_replay` | Replay a previous Tap1 | Runs a valid Tap1 + `receive_tap` so the receiver remembers the nonce; flushes the field and re-puts the original Tap1; `receive_tap` → `_seen_nonces` hit → `HandshakeError` whose message contains `"replay"`. | Blocked. |
| 7 | `attack_stale` | Old timestamp | Signs Tap1 with `ts = now - 3600`; `receive_tap` → freshness check → `HandshakeError`. | Blocked. |
| 8 | `attack_mitm_tap_edit` | Modify Tap1 on disk without re-signing | Replaces `eph_pub` in the in-memory message and rewrites `tap1.json` without re-signing; `receive_tap` → signature check fails → `HandshakeError`. | Blocked. |
| 9 | `attack_weak_tap` | Weak admission score | Signs Tap1 with `trust_score = 0.41`; `_audit` trust gate raises `HandshakeError` containing `"fail-closed"`. | Blocked. Note: the score is supplied by the caller; this tests the gate path, not a measured relay/distance defence. |
| 10 | `attack_cloned_ring` | Stolen/cloned ring + alien key | Thief copies Alice's ring bytes and signs Tap1 with the thief's identity; `msg.verify()` verifies under the clone's `device_pub` (Alice's) and fails before any challenge exchange; `receive_tap` raises `HandshakeError`. | Blocked. A copied ring payload still verifies under the issuer; only the device key stops the impostor. |
| 11 | `attack_malformed` | Non-JSON and truncated ring | (a) `tap1.json` contains `"<<not a tap message>>"`: `NfcField.take` wraps `ValueError` → `TapError`; (b) valid JSON but `ring` Base64 decodes to `b"short"`: `Ring.unpack` raises `RingError("truncated ring image")`. Both `receive_tap` calls must raise (`bad_json and short_ring`). | Blocked. No session state is created. |
| 12 | `attack_policy_edit` | Post-encryption policy edit | Seals an envelope, sets `env.policy.max_views = 999`; `enforce_policy` recomputes canonical JSON/signature → `PolicyError`. | Blocked. |
| 13 | `attack_wrong_recipient` | Wrong recipient | Envelope policy `recipient="bravo"`; `enforce_policy(env,"charlie")` → recipient predicate fails → `PolicyError`. | Blocked. |
| 14 | `attack_expired` | Expired policy | `expires_at = now - 5`; `enforce_policy(env,"bravo")` → expiry predicate → `PolicyError`. | Blocked. |
| 15 | `attack_view_forest` | View-limit exhaustion | `KeySlot(max_views=1)`: first `try_view()`; second raises `AccessError`; blocked iff the slot file is gone, `not slot.live`, and `"destroyed"` is in the message. | Blocked. |

### 5.3 What the batteries do not prove

The batteries are deterministic, scripted, single-run checks with simulated channels. They do **not** establish any of the following; the Android documentation must not imply they do:

- statistical attack success/failure rates, or behaviour over distributions of inputs;
- real NFC radio/tap security, range, relay resistance, or radio/Wi-Fi Direct performance;
- Android Keystore/hardware security, side-channel resistance, constant-time execution, or memory safety;
- issuer-anchor continuity across restarts/fresh installs (the observed defect is outside the suite's fixture assumptions);
- persistence of replay memory across process restarts, concurrency, or multi-session interleaving;
- envelope-to-handshake peer binding, envelope `integrity_hash` cross-checking, or `expires_at` propagation into `KeySlot` (the receiver flow does not do these);
- atomic plaintext output, crash recovery, backup/restore rollback, or storage sanitisation;
- canonicalization of non-ASCII labels, adversarial numeric forms (`NaN`, `Infinity`, exponent floats), duplicate JSON keys, or non-canonical Base64/hex;
- large-file, empty-file, truncated-header, malicious-length, or resource-exhaustion cases beyond the small fixtures;
- AOTBC measurement or relay/distance bounding (the score is caller-supplied);
- key-confirmation, receiver-name pinning, or a specific-key pin for the responder;
- FSKE, TERA, CoRDe, Tamarin, post-quantum migration, or any formal/computational proof;
- the correctness of the cryptography library, BouncyCastle/Tink/Conscrypt provider, or Android Keystore implementation.

These gaps are the basis for the Android obligations in §6 and the review checklist in §8.

---

## 6. Android-port design obligations and honest deviations

### 6.1 Three tiers and the deviations register

| Tier | What belongs here | How it is reviewed |
|---|---|---|
| **FIDELITY-MUST** | Ring bytes, tap canonical bytes, Base64/hex conventions, X25519/HKDF parameters, frame layout, manifest rule, PCCP canonical preimage and prefixes, signature domains, reference constants, accepted valid reference inputs. | Cross-language vectors and the ported invariants. A mismatch is a stop-ship defect. |
| **INTEGRATION-MUST** | Closures of known reference gaps and Android security obligations: issuer anchor continuity, `tap1.meta.receiver` check, persisted replay memory, envelope `sender_pub` = handshake peer, signed `integrity_hash` = actual ciphertext/manifest, expiry propagated to `KeySlot`, atomic plaintext output, strict parsing, at-rest key protection, honest Keystore claims. | Code review, dedicated negative tests, and the checklist in §8. These may reject inputs the reference accepts; that is intentional hardening and must be recorded. |
| **POC-CHOICE** | Transport simulation (file/socket/QR/NFC HCE/beam), Keystore mode and fallback, test issuer/demo provisioning, at-rest wrapping scheme, lazy vs eager erase, minSdk 26, UI naming. | Deviations register + honest limitations text. Must never be presented as reference behaviour or as a finished production feature. |
| **ROADMAP** | TERA, CoRDe, FSKE, measured AOTBC, Tamarin, versioned/domain-separated transcripts, AAD/deterministic nonces, authenticated manifest, hybrid post-quantum KEM, real hardware/radio benchmarks, physical sanitisation guarantees. | Must be labelled *Specified* or *not implemented*; not claimed as a POC result. |

The app repository should carry a short **deviations register** (a table in its README or `docs/`), with columns: *ID, reference behaviour, app behaviour, reason, wire-interop impact, test/evidence, claim wording*. Pre-populate it with at least D1–D12 in §6.13. "We followed the reference" is not a substitute: the reference itself has the gaps listed in §4 and §5.

**Stop rule:** if a `FIDELITY-MUST` cannot be met, stop and escalate. Do not silently change a signed byte string, a frame, a KDF input, or a vector. If an `INTEGRATION-MUST` cannot be met, the app docs must say what remains open; the checklist item remains failed.

### 6.2 Identity and Keystore: Ed25519 native vs wrapped fallback

The app's scaffold is `minSdk 26`, `compileSdk/targetSdk 34`, with BouncyCastle 1.78.1 on the classpath. That means the native Keystore Ed25519 path is **not available on API 26–32** and the app must implement a fallback. The findings below come from the platform work (`docs/ANDROID_PLATFORM_NOTES.md` §1, with primary sources listed there and below).

**Platform facts that drive the design**

- Android Keystore provides Ed25519 **key generation and signing** only from **Android 13 / API 33** (AOSP added Ed25519 in 2022; KeyMint v2 added Curve25519 for signing/key agreement). On API 26–32, `AndroidKeyStore` Ed25519 generation/signing is unavailable, so the wrapped-software fallback is mandatory there. Source: <https://source.android.com/docs/security/features/keystore>; AOSP CTS vector <https://android.googlesource.com/platform/cts/+/refs/heads/main/tests/tests/keystore/src/android/keystore/cts/Curve25519Test.java>.
- The AOSP-exercised recipe is: `KeyPairGenerator.getInstance("EC", "AndroidKeyStore")` with `KeyGenParameterSpec.Builder(alias, PURPOSE_SIGN | PURPOSE_VERIFY).setAlgorithmParameterSpec(ECGenParameterSpec("ed25519")).setDigests(KeyProperties.DIGEST_NONE)`; then `Signature.getInstance("Ed25519")`, `initSign(ksPrivate)`, `update(message)`, `sign()` → 64 bytes. **No pre-hash** (Ed25519 is PureEdDSA; a digest constructor would sign the wrong thing). The key's X.509 SPKI encoding is 44 bytes with the fixed 12-byte prefix `30 2a 30 05 06 03 2b 65 70 03 21 00` followed by the raw 32-byte key; parse/validate rather than assume (source: `AndroidKeyStoreEdECPublicKey`).
- **Keystore Ed25519 verification is not provided through AndroidKeyStore** in the AOSP path in current releases: the `AndroidKeyStoreBCWorkaroundProvider` registers `Signature "Ed25519"` with `SupportedKeyClasses=AndroidKeyStorePrivateKey` only (the CTS still has a verify TODO). Raw 32-byte public-key verification may still work in Conscrypt/BouncyCastle in software; the Keystore public-key object is the unsupported path. Treat Keystore as **signer-only** for the POC and verify raw keys with a software provider. Source: <https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreBCWorkaroundProvider.java>.
- **StrongBox is rejected for Curve25519 Ed25519** by the API 34 framework (`Unsupported StrongBox EC: ed25519`), and StrongBox's supported-algorithm list has no Curve25519. Do not call `setIsStrongBoxBacked(true)` for the identity key. StrongBox remains an option only for the AES wrapping key if the device supports it. A TEE-backed Ed25519 key is expected on KeyMint v2 devices, but must be verified at runtime.
- Security level: `KeyInfo.getSecurityLevel()` exists from **API 31** (`SOFTWARE = 0`, `TRUSTED_ENVIRONMENT = 1`, `STRONGBOX = 2`). Below 31, use the deprecated `isInsideSecureHardware()` or report "unknown"; do not claim hardware-backed without a positive check. Retrieval of `KeyInfo` for an Ed25519 key can be awkward (`privateKey.algorithm == "EdDSA"`; the `KeyFactory` for `"EC"` plus `getKeySpec(..., KeyInfo::class.java)` path has been reported to work on some API 33 devices) — test on the target device and fall back to a conservative "unknown" label.
- Raw Ed25519 private bytes are **not exportable** from Keystore. A Keystore-ed25519 identity cannot be copied to the software backend (or vice versa). Choose one mode per install and persist that choice; re-provision the ring if the key changes.
- Android Keystore X25519/XDH exists only from **API 33**, and raw X25519 private bytes are **not extractable**. The Python reference uses raw 32-byte ephemeral X25519 scalars; the Android POC should keep ephemeral X25519 in **software memory** (BouncyCastle/Conscrypt/Tink) on all API levels. Do not promise "X25519 private key from Keystore" or exportability. The Keystore XDH path is optional future work and would not change the wire (only the public key and shared secret are used) but is not needed for parity.

**Chosen-mode labels and allowed claims**

| Device/runtime | Ed25519 identity | X25519 ephemeral | Allowed documentation language |
|---|---|---|---|
| API 33+ and the runtime probe succeeds, `KeyInfo` security level `TRUSTED_ENVIRONMENT` (verified) | AndroidKeyStore Ed25519, TEE-backed signer (no StrongBox) | Software, in memory | "Ed25519 identity key generated and used in the Android Keystore; runtime reports TEE security level." Do not claim StrongBox, and do not claim Keystore verification of Ed25519. |
| API 33+ but Keystore reports SOFTWARE (e.g., many emulators) | AndroidKeyStore Ed25519, software-backed | Software | "Keystore-backed but software security level, as reported by the platform." Do not call it hardware-backed/TEE. |
| API 26–32 or native probe failure | Software Ed25519 keypair; 32-byte seed wrapped by a non-exportable Keystore AES-256-GCM key; seed unwrapped into app memory only while signing; best-effort zero after. | Software, in memory | "Wrapped software Ed25519 key (hardware/TEE-wrapped seed where available); private seed enters app memory during signing. Not hardware-bound." Do not say the private key never leaves the Keystore or never enters app memory. |
| Emulator | Usually software-backed Keystore (no TEE/StrongBox) | Software | "Emulator; no hardware-backed security claim." |

**Obligations**

1. **Mode persistence and no silent migration.** Store `identity_mode` (e.g., `keystore_tee`, `keystore_software`, `wrapped_software`) and the device public key. If an OS update/provider change makes the native path available/unavailable, do not silently switch and keep the same ring; a different key invalidates the ring binding. Either keep the recorded mode or require re-provisioning and tell the user.
2. **Public-key consistency.** The raw 32-byte public key used in the ring and in Tap1/Tap2/PCCP must be the exact key of the signing backend. Verify your SPKI extraction result against your own signature (sign a fixed test message and verify with the software verifier) at enrollment.
3. **Signing algorithm.** Sign **raw canonical bytes** with pure Ed25519; no prehash, no digest parameter at signing. Keystore recipe above. For the software fallback, e.g. BouncyCastle `Ed25519PrivateKeyParameters(seed, 0)` / `Ed25519Signer` (or an equivalent vetted API); verify with BouncyCastle/Tink. Test against the `ed25519` and `ed25519_rfc8032_test_1` vectors. Signatures are deterministic 64-byte RFC 8032 signatures; a 64-byte output is necessary but not sufficient (verify with the public key).
4. **Keystore key management.** Do not allow backup/export of the identity seed or wrapped seed; `allowBackup=false`; exclude from cloud backup/data extraction; no logs. If `setUserAuthenticationRequired(true)` is used, handle `UserNotAuthenticatedException`/key invalidation explicitly; a POC that cannot re-provision rings on invalidation should avoid auth-bound keys (or document re-enrollment). Never set StrongBox for Ed25519. If you request attestation certificates, note that this POC does not verify a hardware attestation chain unless actually implemented; a `KeyInfo` security-level reading is not a manufacturer attestation.
5. **Wrapped-seed format.** AES-256-GCM with a Keystore-held key (non-exportable); random 96-bit IV; AAD should include a version/identity label; unwrap only in the signing operation; zero the seed/plaintext key buffers after use (best effort; `ByteArray.fill(0)`, avoid `String` for secret material). The Keystore wrapping key should be per-install (or per-identity); handle its invalidation. If hardware-backed wrapping is unavailable, it is still a software-key compromise exposure; say so.
6. **X25519.** Generate a fresh ephemeral keypair per handshake using `SecureRandom`; keep the raw ephemeral private scalar only in memory; use RFC 7748/BC or a vetted provider; check peer length 32, all-zero peer, and all-zero shared secret; zero the ephemeral private and shared secret best-effort after deriving (the AES key remains for the session; the shared secret should not). Do not use deterministic ephemeral keys in normal operation (the vectors use fixed keys only as fixtures).
7. **HKDF.** Implement HKDF-SHA256 (RFC 5869) explicitly with HMAC-SHA256 or a vetted library; verify the `x25519_hkdf` vector. Do not assume a platform HKDF API at minSdk 26. Salt = session id bytes (16), info = the exact ASCII `LETHE:AES256-GCM:v1`, L = 32. No extra context.
8. **AES-GCM.** Use `AES/GCM/NoPadding` with 256-bit keys, 96-bit nonces, 128-bit tags; pass no AAD to match the reference; output ciphertext‖tag; verify against `aes_gcm_flight` vectors. If you import the session key into Keystore for AEAD, the wire output must still be identical and nonce control must be explicit; otherwise keep the key in memory. Never reuse a (key, nonce) pair across sessions/chunks; random 96-bit nonces are the reference design and have the usual birthday bound.
9. **No separate envelope key.** Use the same device identity for Tap signatures, challenge response, and PCCP envelopes. The reference does; `sender_pub` must equal the ring device key. A separate envelope key would fail the integration binding and break the protocol's authenticity story.

### 6.3 Ring issuer key custody in the POC

**The problem, restated with the observed evidence.** The upstream archive contains `lethe/issuer.pub` (`3cdbbd26…`) but not `lethe/issuer.key`; `.gitignore` excludes the private key. `ISSUER_PUB` is loaded at import, while `provision_ring()` lazily creates a *new* issuer pair when the private key is missing and overwrites `issuer.pub`. First-run rings therefore do not verify under the in-memory pin (5 ring-dependent self-tests fail in my temp run); a second run passes because the new pair was persisted. If the attack battery is run first on a fresh copy, it aborts at the first handshake for the same reason; after the key is persisted it can print 15/15. A device that generates its own issuer pair cannot interoperate with another device unless both trust the same new public key. Shipping only `issuer.pub` and expecting to provision rings is impossible.

**What the issuer is for.** A pinned 32-byte issuer public key is the POC's trust anchor for "this ring was made by the issuer". Anyone holding the issuer private key can vouch for arbitrary device keys. It is a single point of trust and compromise; protect it accordingly. The vendor's real manufacturer key must never be in the app. In a POC, "issuer" is a test/demo role.

**Options for the Android POC**

| Option | Description | Honest label | Recommendation |
|---|---|---|---|
| A. Pinned test issuer + pre-provisioned ring fixtures | Generate the test issuer pair offline (the vector set's issuer is a test issuer with its seed in `lethe_vectors.json`; or generate your own offline). Ship only the test issuer **public** key in the app. Provision each device's ring offline (host script or factory tool) using the test issuer private key and that device's public key; load the 128-byte ring image into the app/NTAG. | "Test issuer; rings are pre-provisioned fixtures. Not a manufacturer attestation." | **Recommended for a trustworthy two-device POC.** The end-user app never holds an issuer private key; both devices share the same pinned anchor. |
| B. Separate provisioning tool | A host script or separate debug/factory app holds the issuer private key and signs rings; the release app only verifies. The provisioner can write the ring image to an NTAG215 or export a test ring fixture. | "Demo provisioning tool; not shipped; test issuer." | Good when the POC must show provisioning. Keep the tool out of the release APK and out of shared logs. |
| C. On-device demo issuer | App generates an issuer keypair once and persists the private key (wrapped) for on-device ring creation. For two devices to verify each other's rings, both must trust the same issuer public key (pair the devices / transfer the public key once), or only one device's rings will verify. | "Self-attested demo issuer; not factory attestation; trust anchor must be paired." | Acceptable only for a clearly labelled single-device/demo mode; high risk of being mistaken for real attestation. |
| D. Ship upstream `issuer.pub` without a private key | Impossible to provision matching rings. | — | Reject unless the matching private key is available offline for a provisioning tool. |

**Obligations**

- [ ] No issuer private key (real or test) in the release APK, resources, assets, source, logs, or test-data shipped to production. If a debug-only provisioning path exists, keep it behind a debug build type or a separate tool and label it.
- [ ] The pinned issuer public key is a deliberate build constant; changing it is a trust-anchor rotation and requires re-provisioning all rings and updating docs.
- [ ] Verify the issuer seal on **every** Tap1 and Tap2 before accepting the tap signature; never accept an unverified/other issuer. A failed verification is a rejection, not a warning.
- [ ] The anchor must survive process death, app restart, and (if persisted) device reboot. Add a test that starts fresh, loads the pinned anchor, and verifies the fixture rings; add a regression test that a provisioning path never regenerates the anchor when it is already pinned.
- [ ] Rings are bound to the device identity public key. If the identity key changes (Keystore invalidation, factory reset, mode change), the old ring is unusable; re-provision and document.
- [ ] Use the vector fixtures only in tests/debug. The vector JSON contains test private seeds and a test issuer seed; do not package it in a release build or use it as production trust material.
- [ ] The `recovery_hash` in the ring is a commitment only; if you add a recovery code field in the UI, say "recovery hash recorded; no recovery flow implemented" unless you actually implement and test one.

**Test/evidence:** run the 5 ring-dependent invariants (§5.1 #2, #3, #4, #6, #8) with the pinned anchor in a fresh install; run the ring-dependent attacks (4–11) and confirm each fails for its **intended** reason (forged ring seal, bad signature, stale timestamp, replay, etc.), not merely because the issuer anchor is broken; check no `issuer.key`-equivalent exists in the APK; verify the trust anchor after force-stop/relaunch.

### 6.4 Tap channel: NFC vs simulated/QR

The paper's physical tap is an NFC field carrying trust information only; the reference simulates it with signed JSON files in a directory. The ring is a **128-byte passive NTAG215 payload** (504 bytes raw user memory; 496-byte NDEF area; an NDEF-wrapped 128-byte ring is about 160 bytes on tag; the reference's raw layout leaves 376 bytes unused), not a transport for Tap1/Tap2: the observed tap1/tap2 JSON is 660/746 bytes with demo labels and the canonical signed preimages are 366/430 bytes. The Tap1 JSON does not fit in the tag's user memory even before NDEF TLV/record overhead. **A ring can carry identity; a tap needs a separate channel or a phone-to-phone NFC mode.** Platform notes §2 recommend a single NDEF MIME record for the static ring (e.g. `application/vnd.lethe.ring`) with raw `NfcA` pages 4–35 only for page-exactness/factory provisioning, and QR or a simulated field for the dynamic taps.

**Channel options and labels**

| Channel | What actually crosses | Honest label | Notes / constraints |
|---|---|---|---|
| Simulated field in app memory or a local file directory | Tap1/Tap2 JSON exactly as reference | "Simulated NFC field (reference-style file handoff)" | Best for deterministic tests and single-process unit tests. This is what the reference does. |
| Local socket / IPC between two app instances/emulators | Tap1/Tap2 JSON | "Simulated tap channel over local socket" | Not NFC; no proximity claim. Useful when two emulators cannot use NFC. |
| QR code (one or more) | Tap1/Tap2 JSON (or a framed variant) | "Tap exchanged via QR code — not NFC, no proximity/relay protection" | A ~660–750-byte JSON is a large QR; choose error correction/version carefully, test scan reliability, and do not silently truncate. A human-visible QR is not a 10 cm proximity proof. |
| NFC HCE / beam / reader-writer between phones | Tap1/Tap2 JSON | "Tap exchanged over NFC (phone-to-phone/beam/HCE)" | Only claim this if implemented and tested on hardware. Emulator has no NFC. One device may need HCE and the other reader mode; user flow/UX matters. Relay is possible; AOTBC is not measured. |
| Read a real NTAG215 | Only the 128-byte ring image (not Tap1/Tap2) | "Ring identity read via NFC; taps over [actual channel]" | Use one NDEF MIME record (e.g. `application/vnd.lethe.ring`) for the 128-byte payload, or raw `NfcA` pages 4–35 for byte-exactness/factory provisioning; account for TLV overhead; tag is public and cloneable. Lock/read-only is a provisioning policy, not a security property. The ring read does not replace the signed tap/challenge. |

**Obligations**

- [ ] Tap channel carries **only** Tap1/Tap2 trust information: ring image, ephemeral public key, nonce, challenge, metadata, signatures, challenge response. No file bytes, no plaintext, no session key, no private key.
- [ ] Store/transport the message fields; if a transport needs a wrapper (QR chunks, socket length prefix), that wrapper is **not** signed. Reconstruct the TapMessage and verify/canonicalize per §3.4; do not sign the wrapper. Do not let a channel-specific encoding alter `meta` or the Base64-decoded bytes.
- [ ] The channel is untrusted. No acceptance based on transport identity, SSID, QR source, NFC proximity, or file location. All checks in §4.4 apply.
- [ ] Use a transport abstraction (`TapChannel`) so the protocol core is transport-independent and tests can use a deterministic simulated field. Record which adapter is active in the app UI/settings.
- [ ] User-visible "tap" labels must say what is real: if QR/socket, say "simulated tap / QR tap", not "NFC tap"; if reading an NTAG, distinguish the ring read from the Tap1/Tap2 exchange.
- [ ] Do not claim a 10 cm range, relay resistance, or distance bounding unless measured and implemented. The dossier says the AOTBC score is supplied, not measured (lines 1992–1997, 6743–6747); NFC relay is out of scope.
- [ ] Emulator limitation is real: Android emulators do not provide NFC hardware. A single-emulator POC needs a simulated tap channel; state it.

**Reference handshake nuance to preserve:** `NfcField.take(expected_tag)` refuses to read its own echo by accepting only the expected `tap1`/`tap2` filename. An Android channel should likewise distinguish initiator/responder turns and reject out-of-order, own, or replayed messages. `tap1.meta.receiver` must be checked by the responder (INTEGRATION-MUST; reference gap).

**Recommended POC baseline (platform notes §0/§3):** use a **simulated `TapChannel` + in-memory or loopback `FlightChannel`** for the default single-emulator POC and automated tests; for two physical phones use **QR for taps + a local-only hotspot with TCP for the flight**. Treat Wi-Fi Direct as a stretch goal and NFC HCE as not-for-this-POC. The protocol core must not know which adapter is active; label the active channel in the app. This is a `POC-CHOICE`, not a protocol requirement. The general options above remain valid if the implementation actually supports them.

### 6.5 Flight channel: Wi-Fi Direct vs local socket/channel simulation

The paper says the ciphertext flies over Wi-Fi Direct; the reference uses a local handoff/channel. The protocol does not depend on which radio carried bytes; the app must keep the exact frame bytes and must not present the transport as the security mechanism. Platform notes §3 give the permission/OEM trade-offs; the current POC recommendation is simulated or local-hotspot TCP, not Wi-Fi Direct.

**Options**

| Channel | Honest label | Notes |
|---|---|---|
| Local socket (TCP/loopback/LAN) or file directory | "Simulated flight channel over local socket/directory" | Easiest on emulators; raw TCP needs `INTERNET` permission; no TLS needed for confidentiality/integrity because the payload is GCM-sealed, but prove the session peer and frames. If you use plaintext sockets, ensure no plaintext is ever written; the envelope is public. |
| Wi-Fi Direct (P2P) | "Flight over Wi-Fi Direct" | Only if implemented and tested; `WifiP2pManager` requires Wi-Fi state permissions and (on many versions) location-family permissions; group formation/connection is not peer authentication. Emulators generally do not support it reliably. |
| Wi-Fi Aware / NSD / Bluetooth / USB | Label accordingly | All are POC choices; the same frame/manifest/envelope bytes must cross. |

**Obligations**

- [ ] Transfer exactly the reference frame stream and manifest (or hash) in the manner that the receiver verifies. The sender sends the PCCP envelope + ciphertext; the receiver hashes the ciphertext and checks both the signed envelope hash and the manifest.
- [ ] The flight begins only after a successful handshake; never send the plaintext, the session key, the ephemeral private key, or the identity seed on it. The ciphertext and envelope are public metadata + authenticated ciphertext.
- [ ] Treat the flight as untrusted: loss, duplication, reordering, truncation, malicious length prefixes, and late failure must all fail closed, with no partial plaintext output. No reliance on Wi-Fi Direct group ownership, SSID, socket source address, or proximity.
- [ ] Implement the receiver's integrity checks **before** decryption: whole-ciphertext SHA-256 must equal the signed envelope hash and the manifest; then per-frame GCM tags. Do not accept a manifest alone. (The reference `.sha` is unkeyed; the envelope hash is the sender-signed anchor; see §6.8.)
- [ ] Do not add AAD or change the frame format to "improve" transport integrity in v1. Close the gap via envelope binding and atomic output; version any AAD/frame change.
- [ ] Permissions: request the minimum needed for the chosen channel. For Wi-Fi Direct, follow current Android permission guidance (Wi-Fi state, location/`NEARBY_WIFI_DEVICES` as applicable) and handle denial gracefully; test on the target API. Do not request location for a file socket if it is not needed.
- [ ] Label the channel truthfully in app docs/UI and release notes. If it is a socket on an emulator, say so; do not claim "Wi-Fi Direct" or radio performance numbers.
- [ ] Handle large files by streaming to app-private storage with bounded memory; enforce a sane maximum and handle ENOSPC; clean up failed transfers. Do not load a whole large file into memory if avoidable.

### 6.6 KeySlot at rest, lazy vs eager erase

The reference `KeySlot` stores the 32-byte AES key **raw** in a 68-byte app-private file. That is a POC/Python reference convenience, not a good Android storage design. Nothing about KeySlot is a cross-device wire format; it is local state. The test vectors include the 68-byte reference blob so a port can prove its codec, but the app's production storage may wrap the key and must then be described as a deviation. Platform notes §4 also recommend wrapping the blob or at least the key and deleting the wrapping key on the final view.

**Reference semantics (FIDELITY for the lifecycle; codec for tests)**

- Header `>QIQQII` (36 bytes), magic `0x4C45544845`, views/max_views counters, created/expires_at uint32, key_len, then key. `KeySlot.live`; `try_view()` increments a view and persists; expiry check `now > expires_at`; over-budget or expired triggers `destroy()`; denial string exact. Destruction clears memory, writes 64 zero bytes, unlinks. The final permitted view leaves `views == max_views` and the key present; destruction is on the **next** attempt or expiry check. The receiver reference constructs the slot without `expires_at` (a gap).

**At-rest options**

| Option | Storage | Claim | Assessment |
|---|---|---|---|
| R1. Raw 68-byte reference blob in app-private storage | header + raw 32-byte key; no backup | "Reference-format KeySlot in app-private storage" (not "protected at rest") | Reference-faithful but weak: anyone reading app data/backup/root gets the session key. Acceptable only if explicitly labelled and if it is a deliberate POC compromise. |
| R2. Header + Keystore-wrapped key (recommended) | Keep the magic/counters; wrap the 32-byte key with a per-slot Keystore AES-256-GCM key (random IV; AAD over the header/version); store `header ‖ iv ‖ ciphertext+tag`; `key_len` describes the wrapped length (not 32). On destroy: delete the slot file, delete the KEK alias, wipe memory, remove temp. Wrapping the whole 68-byte reference blob under the per-slot key is also acceptable; then the on-disk file is an opaque wrapped blob and any header/counter handling must be defined (the counters are no longer plaintext). | "KeySlot counters in app-private storage; 32-byte key (or the whole slot) wrapped by an Android Keystore key; logical crypto-shredding on consume/expiry." Must disclose the on-disk format differs from the reference 68-byte blob. | Best POC trade-off. The wrapping key may be TEE/StrongBox-backed if the device supports AES there; verify and label (StrongBox is not available for Ed25519). Deleting the Keystore alias is the crypto-shred for the wrapped key; still not physical media sanitisation. |
| R3. Memory-only slot | never persisted | "Session-scoped view counter in memory; resets on process death" | Not acceptable if the docs claim a persistent view budget. Useful only for a demo with one continuous session. |

**Wrapping details and caveats**

- Use a **per-slot** wrapping key alias if you intend to delete the wrapping key on destruction; a single KEK shared by many slots cannot be deleted without killing the others. If you use a per-install KEK, deletion of the slot file is the only per-slot shred, and you must say so.
- Include a version and the magic/counters as AAD so a blob cannot be transplanted to a different slot without detection; this is an app-level protection, not the reference format. Verify the wrapped blob on load; reject bad tags.
- View counters remain plaintext (unless also authenticated). A rollback/restore of the app's storage can reset the view budget; with device compromise this is out of scope. Optionally MAC the header with a Keystore HMAC, but that still does not prevent rollback; do not claim tamper-proof view counting. Say "view limit enforced by a cooperating app that can read its own state".
- Backups: `android:allowBackup="false"` / data-extraction rules excluding the slot, wrapped seed, ciphertext, plaintext, and transport artifacts. An app backup that includes the wrapped key may allow restoration; label/disable. Root/compromise is out of scope.
- **Never** store the raw session AES key in logs, `SharedPreferences`, `DataStore` (unless wrapped), a database, a file provider cache, or `savedInstanceState`. Prefer `ByteArray`; avoid `String`/`CharBuffer` for keys; `ByteArray.fill(0)` best-effort.
- Reference `created`/`expires_at` are unsigned 32-bit Unix seconds (valid to 2106-02-07 UTC); current dates are 2026. If your wrapped format keeps the reference header, document that limit or store a wider expiry in an app-level extension; do not silently change the reference header if you claim the reference codec.

**Lazy vs eager: choose, test, and say**

| Mode | Behaviour | Wording | Recommendation |
|---|---|---|---|
| Lazy (reference) | Final permitted `try_view()` returns the key and persists views=max; destruction occurs on the next over-budget/expiry-checked attempt. | "The key slot is destroyed on the first attempt after the view budget is exhausted (or on an expiry-checked attempt), not at the instant the last view is granted." | Only if claiming exact reference semantics; leaves a window where a captured device still holds the key after the last view. |
| Eager (recommended for Android) | Destroy immediately after the final permitted view has been served (i.e., after decryption/atomic output, or at the point the app treats the view as complete), and on expiry. | "The key is zeroised/destroyed as soon as the final permitted view completes; an over-budget attempt is refused." | Stronger; differs in timing from the reference. Keep the same header/magic/error where applicable, but record it as a deviation and add tests for the exact moment. |

In either mode: if the key is obtained for a decryption that then fails, do not recreate the key. Decide and document whether a failed attempt consumes a view (the reference's `try_view` increments before `open_file`, so failure after key retrieval still consumes a view). The Android app should count the view at key release/decryption start, not after the UI shows plaintext (which would allow unlimited decrypt attempts on failure); see §6.9.

**Truthfulness:** "cryptographic erasure" here means deleting the only key reference and overwriting the slot in a cooperating app. It is not NIST SP 800-88 media sanitisation and does not erase copies already made (screenshots, backups, memory dumps, plaintext exported to another app). Flash wear-levelling/journaling and Java GC copies are real. The dossier's "NIST SP 800-88" phrase in the demo should be qualified; the app must not claim certified sanitisation. See §7.

### 6.7 Canonical JSON: the hard interop problem

There are **two** signed JSON serializers and two unsigned transport forms; do not mix them.

| Context | Serializer | Separators | Sorted | ASCII escaping | Signed? |
|---|---|---|---|---|---|
| Tap meta | `json.dumps(meta, sort_keys=True)` | default `", "` / `": "` (spaces) | yes | yes (default) | **yes** |
| PCCP envelope | `json.dumps(obj, sort_keys=True, separators=(",", ":"))` | compact `","` / `":"` | yes | yes (default) | **yes** |
| Tap transport (`*.json`) | `json.dump(to_dict)` | default | no | yes | no (whitespace/order irrelevant) |
| Envelope transport (`save`) | `json.dump(..., indent=2)` | pretty | no | yes | no (canonical preimage recomputed) |

**Exact Python rules to reproduce**

1. **Key order:** Python sorts `str` keys by Unicode code point. Kotlin's `String.compareTo` uses UTF-16 code units, which differs for supplementary characters (surrogate pairs) versus U+E000–U+FFFF. Implement a code-point comparator; for ASCII labels they coincide, but do not rely on that.
2. **Separators:** Tap meta uses `", "` and `": "`; PCCP uses `","` and `":"`. A single "canonical JSON" helper parameterized by separators is fine, but the two call sites must pass the right values.
3. **Escaping (default `ensure_ascii=True`):** escape `"` and `\`; use `\b`, `\f`, `\n`, `\r`, `\t`; escape other code points below U+0020 as `\u00xx` with **lowercase** hex; escape all non-ASCII code points (≥ U+0080) as `\uXXXX` (lowercase hex; surrogate pairs for non-BMP); do not escape `/`; do not escape U+007F. UTF-8 encode the resulting ASCII JSON string. No BOM, no trailing newline for signed bytes.
4. **Numbers:** `ts` is an integer and must render without a decimal point/exponent (`1767225600`, not `1.7672256E9`). `trust_score` is a Python `float` and renders with Python `repr`: `1.0`, `0.7`, `0.9`, `0.8`, `0.41`, `0.0`. Do not reparse and print as a different type: a JSON `1.0` must not become `1`, and `1` must not become `1.0`. Use the `tap_meta_json_formatting` vectors. For arbitrary received meta, Python's float repr is shortest round-trip; Java/Kotlin `Double.toString` differs in exponent formatting and sometimes trailing digits (e.g., Python `1e-05` vs Java `1.0E-5`). If you must verify arbitrary float strings, implement Python-compatible float formatting or restrict accepted inputs to values that round-trip identically and test them; do not assume `Double.toString` matches.
5. **Booleans/null:** JSON lowercase `true`/`false`/`null`. The meta and policy schemas do not use booleans; `expires_at` may be `null` in the policy; `response` is not in meta (it is a separate Base64/`null` transport field, and absent from Tap1 canon).
6. **Policy defaults:** all five policy fields (`max_views`, `expires_at`, `recipient`, `destruction`, `note`) appear in the canonical preimage even when defaulted or empty. Do not omit `note` or null fields.
7. **JSON object keys in transport:** do not rely on the transport object's order; construct canonical bytes from typed fields. Parse integers vs floats deliberately. Do not canonicalize directly from an arbitrary-map JSON object that lost the int/float distinction.
8. **Reject malformed/suspicious inputs:** duplicate keys (Python silently takes the last; a strict app should reject; valid reference output has none), non-finite numbers (`NaN`, `Infinity`, `-Infinity`), numbers that overflow, invalid UTF-8, and strings with lone surrogates. Python's default encoder can emit `NaN`/`Infinity`; a strict app should reject them. This also closes a subtle reference gate issue: `float("nan") < 0.7` is False, so a NaN trust score would pass the reference's threshold if a ring-holding signer emitted it. Reject non-finite trust scores and require a numeric value.
9. **Base64/hex:** Tap fields use standard Base64 with padding; PCCP uses lowercase hex. Do not accept the wrong alphabet, missing padding, or non-canonical encodings in the app. Python's `b64decode` is permissive; valid reference output is canonical, so strict acceptance is safe. `sender_pub` must be exactly 64 lowercase hex chars (or accept uppercase but normalize for comparison only; generate lowercase). `signature` must start with `ed25519:`; `integrity_hash` with `sha256:`; validate lengths. The reference slices prefixes without validating them; the app should validate.
10. **Use a custom writer for signed bytes.** `org.json.JSONObject.toString()` is not a canonical serializer: object order, separators, number formatting, and escaping are not Python-compatible. Parse with a JSON library if you like, but build signed preimages yourself (or use a vetted canonical-JSON library configured to these exact rules and tested against the vectors). Never sign the raw file bytes/transport JSON.

**Two acceptable paths**

- **Path A (v1 interop; required for this POC):** implement the Python-default and compact serializers above and prove them against `tools/vectors/lethe_vectors.json` sections `tap`, `tap_meta_json_formatting`, `pccp` (canonical hex) — including non-ASCII labels and the listed float samples. This is the only path that verifies reference/vector signatures.
- **Path B (future, versioned):** adopt RFC 8785 JCS or deterministic CBOR, domain separation, and a version/algorithm identifier in the signed objects. This changes signed bytes and breaks v1 interop; it is a new protocol version with new vectors, and must not be used for the POC while claiming v1 conformance. JCS in particular sorts by UTF-16 and formats numbers per ECMAScript, so it is not a drop-in for either Python serializer. Record it as ROADMAP.

**Trap:** the reference's own verifier uses Python's default `json.load`/`json.dumps`; an Android implementation that canonicalizes a parsed `Map` with a generic JSON writer may produce different bytes for `1.0`, Unicode, or key order, and fail to verify otherwise valid reference taps. The vector suite exists to catch this; run it first.

### 6.8 Binding the envelope to the handshake peer and the ciphertext

This is the most important `INTEGRATION-MUST` in the POC. The reference's PCCP envelope is a signed access contract, but its `sender_pub` is self-asserted and its signed hash is not checked by the receiver. Without the app-level closures below, the envelope signature proves only "someone with this key signed this file" and the signed hash is not connected to the bytes actually opened.

**Receiver protocol (Android)**

1. Complete the handshake. Retain, for the session: the authenticated peer identity key `peer_device_pub = Tap2.ring.device_pub` (the key that answered the challenge and was bound to the issuer-verified ring), the session id, your own ring/identity, and the current session/channel state. Do not accept a different peer key on the same session.
2. Parse the received envelope strictly. Required top-level fields and types: `filename` (string), `policy` (object with the five keys), `sender_pub` (64 lowercase hex), `integrity_hash` (`sha256:` + 64 lowercase hex), `signature` (`ed25519:` + 128 lowercase hex). Reject unknown policy keys; reject malformed hex/prefixes; reject unknown `destruction` modes; reject missing fields. `Policy.from_dict` in the reference rejects extra policy keys; the app should be stricter about types/enums.
3. Recompute the canonical preimage from the parsed fields (§3.7) and verify the Ed25519 signature with `env.sender_pub`. The signature must be over the exact canonical bytes, not the file bytes.
4. **Bind the signer:** require `env.sender_pub == peer_device_pub` from step 1 (byte equality). If not, reject with a clear error (e.g., "policy signer is not the authenticated peer"). This is what upgrades the self-asserted key into the handshake peer. The dossier flags its absence as P0 (lines 6679–6694; 4640–4649).
5. **Bind the ciphertext:** after receiving the ciphertext, compute `h = SHA-256(ciphertext_bytes)`. Require `h == parse(env.integrity_hash)` (strip/validate the `sha256:` prefix) and, if a `.sha` manifest is present, require the manifest equals `hex(h)`. Do this **before** any decryption or `KeySlot.try_view`. Reject mismatches with no plaintext output. This makes the signed hash actually used; the reference's `check_integrity` exists but is not called by the receiver (dossier lines 4125–4139, 4642–4649). The `.sha` alone is unkeyed and not sufficient.
6. **Bind the session (best effort for v1):** the v1 envelope has no session id. Accept an envelope only within the active session that produced the handshake, and only from the authenticated peer; do not auto-load envelopes left in a shared directory from previous sessions. Clear per-session artifacts when the session ends; do not treat a signed envelope received in a new session as automatically bound. Document this residual gap: a versioned envelope with a `session_id`/policy digest is the roadmap fix; v1 cannot cryptographically bind sessions without changing the signed preimage. (Dossier punch list P0 "Policy ↔ handshake binding", lines 6679–6694.)
7. Enforce the policy at each view: signature, expiry, recipient, max_views ≥ 1. Keep the verified envelope immutable for the session; the UI must display the same policy the gate enforces (no TOCTOU by mutating a shared object). Re-verify before each new view. The reference's `Policy` object is mutable; the app should copy/freeze verified fields.
8. Construct the `KeySlot` with `max_views = env.policy.max_views` and `expires_at = env.policy.expires_at` from the verified envelope. The reference receiver passes only `max_views` (a gap); the app must pass expiry so the slot enforces it. `destruction` must be the supported mode; reject others rather than silently ignoring.
9. Check the recipient label: if `recipient != "*"`, require it equals the app's viewer/device label. This is a signed policy label, not a cryptographic identity; do not claim it proves the recipient's key. The real binding is the handshake peer key + envelope signer equality.
10. The `filename` is untrusted metadata; do not use it as a path. Choose an app-private destination name and display the name only. Sanitize for UI.

**Sender protocol (Android)**

- Build the envelope with the *same* device identity that is bound to the ring and signs taps. Do not create a separate "envelope key". The receiver's step 4 will compare `sender_pub` with the handshake peer key, so the two must be identical.
- Set `integrity_hash` from the exact ciphertext bytes you send; keep the ciphertext and envelope consistent if re-sending. Do not let the user edit policy after sealing without re-sealing and re-signing; the reference's signing object is mutable, so freeze/copy.
- Send the envelope and ciphertext (and manifest, if used) on the flight channel; never send the session key.

**Failure handling:** a binding/hash rejection must not open a `KeySlot` view, must not write any plaintext, and must be clear in logs/UI without leaking key material. Failed attempts before key release do not consume a view (subject to the view-counting semantics you document); failed attempts after key release follow §6.9.

**Evidence to produce:** tests that (a) flip `sender_pub` to another valid key → reject; (b) replace envelope/ciphertext with a different same-key-session encrypted file → reject unless its signed hash matches; (c) tamper ciphertext after envelope signing → reject before decrypt; (d) tamper envelope `integrity_hash` → signature invalid; (e) envelope from an old session on a new session → reject (app-level); (f) wrong recipient and expired policy → reject; (g) `max_views`/`expires_at` forwarded to the slot. The reference's `attack_policy_edit`/recipient/expiry tests cover signature/recipient/expiry but not (a)–(e); the app must add them.

### 6.9 Atomic plaintext output and view counting

**Reference gap.** `open_stream` writes to `dst` with `"wb"` and keeps earlier chunks when a later frame fails. `try_view()` is called before `open_file`, so the view is consumed before decryption. The dossier calls for a temp file + full verification + atomic rename + cleanup and normalised errors (punch list P0 "Atomic open / cleanup", lines 6723–6736; P7 lines 4095–4120).

**Required receiver flow (Android)**

1. Receive the ciphertext into an **app-private** temp file (or keep it in memory for small files); do not write to shared storage. Compute SHA-256 over the complete ciphertext; check the signed envelope hash and manifest (§6.8). If either check fails, reject and delete temp; no view consumed, no plaintext.
2. Enforce the policy; verify the envelope/session binding. Do a final expiry/recipient/max_views check at this moment.
3. At the moment the view is committed, obtain the key from the `KeySlot` (or check-and-increment) and decrypt into a **second temp file** in app-private no-backup storage. The view should be committed at key release / decryption start, not after display: otherwise failed decryptions would not consume a view and an attacker could retry. The reference increments before decrypting; a failed open after key release therefore consumes a view. Document this. (If you choose a different point, it is a semantic deviation that must be tested and disclosed.)
4. Verify every frame/tag and the total manifest; ensure the entire output is complete. Only then atomically rename/move the temp plaintext to the final app-private location, or otherwise hand it to the UI. Ensure the rename and any directory sync are complete before displaying.
5. On any failure (manifest, tag, binding, expiry, I/O, cancellation, process death before completion): delete temp plaintext and temp ciphertext; do not leave partial plaintext; do not roll back the consumed view; if the budget is now exhausted or the slot is expired, destroy it (eager mode) or let the next attempt destroy it (lazy mode). Do not read the key again.
6. After display: respect the view lifecycle. Close/delete the temp/final plaintext when the view ends if the app can; clear UI copies; use `FLAG_SECURE` (no screenshots/recents) if claiming protection; no clipboard; no backup; no automatic "share/open with" that persists the plaintext beyond enforcement. Once plaintext is shown or exported, the app cannot enforce the policy against the user/other apps; say so.
7. Clean orphan temp files on startup; handle low disk; bound file size; stream chunks; avoid unbounded memory; do a best-effort secure delete of temp files (not a media-sanitisation claim).

**View counting and failure semantics table**

| Moment | Reference | Recommended Android | Notes |
|---|---|---|---|
| Check policy | `enforce_policy` before opening | At receive and again at view | Re-check expiry; reference `now > expires_at`. |
| Consume/increment view | `KeySlot.try_view()` before `open_file` | At key release/decrypt start | A failed decrypt after this consumes a view; define and test. |
| Decrypt/write | Direct to final `dst`; partial on failure | Temp → verify → atomic rename | `INTEGRATION-MUST`. |
| Destroy on final view | Lazy (next attempt) | Eager after final view completes | `POC-CHOICE` with disclosure; tests for the moment. |
| Expiry | `try_view` checks; receiver flow omits expiry | Pass `expires_at`; check at view | `INTEGRATION-MUST`. |

**Truthfulness:** "one view" means one delivery by a cooperating app; it is not DRM. A user can photograph the screen, a rooted/compromised device can read memory, and a modified app can skip the gate. The dossier's enforcement boundary is explicit (attack battery docstring lines 6–9; dossier lines 5285–5288). The ciphertext is not deleted by the reference's erasure; its confidentiality depends on the key being gone.

### 6.10 Persisted replay memory

The reference stores `_seen_nonces` in a Python `dict` in `LetheDevice` memory, FIFO-evicting the oldest at >128 (`lethe/handshake.py:47`, `:51-54`, `:63-64`). It is lost on restart; a replay within the 60-second window could succeed after a process restart. The dossier calls for persisted replay state (lines 1989–1991 and the security model). The Android app should make this an `INTEGRATION-MUST`.

- [ ] Persist nonces (full 16 bytes, e.g. hex/base64) and timestamps after a tap passes **all** `_audit` checks; the reference remembers only after the full audit. Do not persist/accept a nonce from a failed verification as "seen" unless you intentionally block future valid use (not the reference).
- [ ] Check the persisted set before accepting; reject any seen nonce. Keep the freshness window; a seen nonce remains rejected independent of age while retained.
- [ ] Bound the set. Use at least the reference 128-entry FIFO; record timestamps and prune old entries; decide whether an evicted nonce could be replayed within the 60-s window (FIFO width vs. window). Document the bound. Do not let it grow unbounded.
- [ ] Store per device role: the responder's audit remembers Tap1 nonces; the initiator's audit remembers Tap2 nonces. One combined set is safe-ish but can evict faster; per-role/per-peer is cleaner. The protocol's anti-replay for a given direction relies on the receiver's cache plus timestamps.
- [ ] Persist atomically and survive process death (write temp + rename, or a transactional store); load at startup; handle a corrupt file deliberately (fail closed or treat as empty? Treating as empty allows a restart replay; prefer a backup copy/dual-write or fail closed with a clear error). Document the trade-off.
- [ ] Protect against concurrent access (multiple handshakes/threads): synchronise the check-and-insert so two concurrent identical taps cannot both pass.
- [ ] Keep the 60-second timestamp check (reference accepts future skew up to +60 s). The timestamp is sender wall-clock, unauthenticated except by the signature; clock skew breaks liveness. The app may choose a stricter future-skew bound as a documented deviation; do not silently accept far-future timestamps. A persisted cache is not a substitute for freshness.
- [ ] Storage: app-private, not backed up, no secrets; the replay file is integrity-relevant but not confidential. A backup/restore or root attacker can roll it back; that is device compromise, out of scope — do not claim replay-proof across restored backups.
- [ ] Test: complete a handshake, force-stop/relaunch, replay the old Tap1/Tap2, expect rejection; replay after cache eviction (beyond 128) is a known bound; test malformed timestamp/type handling; test two concurrent replays.

### 6.11 minSdk 26 implications

The current scaffold fixes `minSdk 26` (Android 8.0), `compileSdk/targetSdk 34`, Kotlin 2.0.21, BouncyCastle 1.78.1, JDK 17 target. Consequences:

| Feature | API availability | POC consequence |
|---|---|---|
| AndroidKeyStore Ed25519 | API 33+ | API 26–32 must use the wrapped-software fallback (§6.2); API 33+ must probe and may still be software-level. |
| AndroidKeyStore X25519/XDH | API 33+ (no raw private export) | Do not use for POC parity; use software X25519 ephemeral. |
| Keystore AES (and wrapping) | API 23+ | Available on minSdk 26; StrongBox option API 28+ but not for Ed25519; AES StrongBox availability varies. |
| `KeyInfo.getSecurityLevel()` | API 31+ | Below 31 use `isInsideSecureHardware()` (deprecated) or "unknown"; verify per runtime. |
| `setIsStrongBoxBacked` | API 28+ | Do not set for Ed25519; supported hardware varies. |
| `java.util.Base64` | API 26+ | OK at minSdk 26; still validate strictly; `android.util.Base64` is an alternative with the correct flags. |
| Platform HKDF API | not assumed | Implement HKDF-SHA256 with HMAC-SHA256 (or BC) at all levels; test vector. |
| Ed25519 verify | software (BC/Tink/Conscrypt) | Keystore verify is not supported; use software verification. |
| AES-GCM JCA | API 21+ | Available; 128-bit tag, no AAD to match reference. |
| NFC reader/HCE | API 19+ | Hardware-dependent; emulator has no NFC; simulated tap required. |
| Wi-Fi Direct (`WifiP2pManager`) | API 14+ | Permissions vary by release; emulator support unreliable; test on target hardware. |
| TLS/network security config | n/a for raw sockets | The flight is ciphertext; do not add transport TLS and treat it as protocol security; label actual transport. |

BouncyCastle 1.78.1 is a **software** provider; it is not hardware-backed. Do not let its presence be described as secure hardware. If you use its lightweight API for Ed25519/X25519/HKDF, pin the version and test on API 26 and 34; if you use JCA providers, verify the provider and algorithm names at runtime. The emulator's Keystore security level is typically software, so emulator tests cannot prove TEE/hardware claims.

If the project later raises `minSdk` to 33, the fallback may be omitted for supported devices, but the runtime probe and labels remain necessary; this is a POC scope decision, not a protocol change. Keep `compileSdk/targetSdk 34` behavior in mind for permissions/backup changes.

### 6.12 Storage, logging, and lifecycle hygiene

- [ ] `android:allowBackup="false"` and/or `dataExtractionRules`/`fullBackupContent` excluding all app-private security state: identity seed/wrapped seed, Keystore aliases (not backed up anyway), KeySlot(s), wrapped keys, seen-nonce cache, ciphertext, envelopes, temp/plaintext files. The POC should not silently restore a key slot or view budget. Cloud backup is off.
- [ ] App-private storage only (`filesDir`/`noBackupFilesDir`/`cacheDir` with cleanup); no external storage, no `MediaStore` writes of plaintext/ciphertext, no file-provider export unless the user explicitly chooses (and then the policy boundary ends). Use `MODE_PRIVATE`; `MODE_WORLD_READABLE`/world-shared modes are forbidden for secrets.
- [ ] No secret material (identity seed, wrapped seed plaintext, AES key, ephemeral private, shared secret, plaintext) in `Log.*`, crash reporters, analytics, `SharedPreferences`, `DataStore`, intents, UI state saved to `savedInstanceState`, notifications, or clipboards. Remove debug logging of taps/keys/plaintext before release. Release build `debuggable=false`.
- [ ] Plaintext temp/final files: delete on view end/cancel/failure; use `FLAG_SECURE` on plaintext screens if claiming screenshot protection; do not create thumbnails or automatic backups; clear text from memory best-effort; warn that Android may retain copies (GC, swap, keyboard, accessibility).
- [ ] No hardcoded test keys/seeds/issuer private keys in release source/resources/assets. Test vectors are test-only; do not ship `tools/vectors/lethe_vectors.json` (or the vector seeds) in the release APK.
- [ ] Separate debug/demo provisioning from release verification. The release app should not have a hidden "become factory" path.
- [ ] Use a single app version/status label ("POC"); the release notes should carry the limitations (§7.5). Do not sign release with debug keys; the scaffold's debug-signing note is a POC convenience only.
- [ ] Clean up all temp files on startup and after failures; synchronise access; avoid file-name collisions; handle process death.
- [ ] Do not depend on Google Play Services or network access for the protocol core; the offline claim should be true for the crypto/tap/flight (local sockets aside).

### 6.13 Deviations register (pre-populated expected items)

| ID | Reference behaviour | Android POC (expected) | Class | Required disclosure / evidence |
|---|---|---|---|---|
| D1 | Private key stored as owner-only 32-byte seed file; no Android Keystore | API 33+ native Keystore Ed25519 where verified; API 26–32 wrapped software seed | POC-CHOICE (platform) | Mode, security level, wrapped-software limitation. Test both modes; vector signatures. |
| D2 | Raw X25519 ephemeral in Python memory | Software X25519 in app memory on all APIs (Keystore X25519 not used) | POC-CHOICE (platform) | "Ephemeral X25519 keys are generated in software memory; wire format unchanged." Test vectors. |
| D3 | KeySlot stores raw 32-byte key in 68-byte blob | Header + Keystore-wrapped key; `key_len` wrapped length; no raw key at rest (if R2) | POC-CHOICE / INTEGRATION-MUST | On-disk format differs from reference; reference 68-byte codec tested in unit tests; at-rest claim limited to logical crypto-shred. |
| D4 | Lazy destruction after last view | Eager destruction after final view (recommended) or documented lazy | POC-CHOICE | Exact timing, test that the slot is gone at the claimed moment; never say "destroyed on consumption" if lazy. |
| D5 | Tap via file directory; flight via local handoff | Simulated tap (file/socket/QR) and flight (socket/directory) or real NFC/Wi-Fi Direct if implemented | POC-CHOICE | Label actual channel; no radio/proximity/Wi-Fi Direct claim without hardware tests; emulator limitation. |
| D6 | Lazy issuer key generation, no private key in archive | Pinned test issuer; rings pre-provisioned/offline; no issuer private key in release | POC-CHOICE + REF-GAP closure | "Test issuer / pre-provisioned rings; not a manufacturer attestation." Test anchor continuity; artifact scan. |
| D7 | Permissive parsing, no binding, partial output, in-memory replay, receiver omits expiry, receiver does not check tap1.receiver | Strict parsing; envelope `sender_pub` = handshake peer; signed hash = ciphertext; atomic output; persisted replay; expiry propagated; receiver label check; non-finite reject; prefix validation | INTEGRATION-MUST | List each as an app-layer closure/improvement; negative tests; docs must not call these "reference behaviour". |
| D8 | Python-default and compact JSON | Reimplemented exactly; if any JCS/CBOR used, it is a new version | FIDELITY-MUST | Vector tests; no silent canonicalization change. |
| D9 | Same identity signs taps/challenge/PCCP | Same (no separate envelope key) | FIDELITY-MUST | Envelope sender binding test. |
| D10 | "NFC" and "Wi-Fi Direct" are simulated in reference | Actual mode labelled; no radio benchmark | POC-CHOICE | Honest paragraph; no claim of hardware measurements. |
| D11 | View counted before open; failure after key release consumes a view | Same or documented alternative; count at key release/decrypt start | POC-CHOICE | Test failure-after-release; docs describe failed-attempt semantics. |
| D12 | Reference's SHA-256 manifest | Keep manifest plus signed envelope hash; verify both; do not treat manifest as MAC | FIDELITY + INTEGRATION | Hash binding test; docs call manifest unkeyed. |

Add any further decisions (e.g., stricter future-skew window, max file size, QR chunking, AAD) as new rows. For each row: an owner, a test, and a wording change.

### 6.14 Paper roadmap items — not implemented, not verified, not claims

| Item | Reference status | Allowed POC claim | Prohibited implication |
|---|---|---|---|
| **TERA** (monotonic-counter attestation / clone presence) | Specified design only; no code | "TERA is future work; the POC does not implement it." | "Clone-proof ring", "hardware-attested freshness", "TERA enabled". A copied ring remains cloneable; only the private key stops imposture. |
| **CoRDe** (duress PIN / decoy) | Specified design only; no code, no UX study | "CoRDe is future work; no duress mode in this POC." | "Coercion-resistant", "duress PIN supported", "plausibly deniable". Physical coercion is out of scope. |
| **FSKE** (per-chunk forward-secure key evolution) | Designed, deliberately **not enabled**; one session key + random nonces (`lethe/keys.py:13-15`) | "FSKE/ratchet is not enabled; one session key protects the flight." | "Forward-secret chunks", "per-chunk ratcheting", "compromise of one chunk protects others". |
| **AOTBC measurement** | `trust_score` is a caller-supplied float; only a threshold gate (`AOTBC_MIN=0.7`); no RSSI/tap-duration/motion estimator | "Admission score is a supplied test value; no measured trust score; not a relay defence." | "Measured adaptive trust", "relay-resistant", "distance-bounded", UI showing a measured score without a real estimator. |
| **Tamarin** formal model/proofs | No `.spthy`, no proof outputs | "No formal verification; Tamarin is planned future work." | "Formally verified", "proven", "Tamarin-verified", "security proof". |
| Versioned/domain-separated transcript and challenge signing | Paper/Tamarin target; not in v1 | "v1 signs the raw challenge and the canonical concatenation; domain separation is future work." | "Domain-separated signatures", "full-transcript signed" unless implemented as a versioned new protocol. |
| AAD, deterministic nonces, authenticated manifest, chunk index/context | Punch-list P0; not in v1 | "v1 uses AES-256-GCM with empty AAD and an unkeyed ciphertext manifest; frame context is not AEAD-bound." | "Context-bound AEAD", "authenticated manifest", "replay-proof transport". |
| Post-quantum hybrid (ML-KEM/Kyber + X25519) | Not implemented | "Classical Curve25519/Ed25519 (~128-bit classical); not post-quantum." | "Quantum-safe", "post-quantum", "harvest-now-decrypt-later resistant". |
| NIST SP 800-88 physical sanitisation / physical erasure | Not proven; logical key deletion only | "Crypto-shredding of the key in a cooperating app; no media-sanitisation certification." | "NIST SP 800-88 compliant", "forensically unrecoverable", "physical wipe". |
| Hardware attestation of the issuer/ring (real manufacturer) | Not implemented; POC uses test issuer | "Test issuer/demo rings; not manufacturer attestation." | "Manufacturer-attested ring", "factory-provisioned production ring" (unless actually done). |
| Real NFC/NTAG215 + Wi-Fi Direct radio benchmarks | Reference simulates; hardware not procured | "Simulated/QR/socket channel; no radio benchmark." | "Measured 31.1 ms over NFC", "Wi-Fi Direct throughput", "10 cm proximity verified". |
| Android Keystore port (this work) | New POC work | "Android POC port with [native/wrapped] identity; see modes." | "Hardware-backed" without runtime evidence; "production-ready secure element". |

The five the lead asked to separate explicitly — **TERA, CoRDe, FSKE, measured AOTBC, Tamarin** — are all `ROADMAP`: not implemented, not measured, not formally verified. Do not let a POC feature or UI imply otherwise. The dossier's punch list (lines 6742–6775) says the same.

### 6.15 What the POC may skip (and cannot skip)

**May skip / defer:** real NTAG215 procurement and factory provisioning hardware; real Wi-Fi Direct and radio benchmarking; hardware-backed identity on API 26–32; physical sanitisation/NIST claims; TERA/CoRDe/FSKE/AOTBC measurement/Tamarin; post-quantum migration; AAD/deterministic nonces/authenticated manifest; versioned transcripts; backup/rollback protection; a full recovery flow; multi-recipient policy; production signing keys.

**Cannot skip for a conformant POC:** exact v1 bytes for ring/tap/HKDF/frames/manifest/PCCP/KeySlot codec; the audit order and checks; the 15 ported invariants and 15 ported attacks; the vector suite; honest labels for transport/keystore/issuer; the claim ledger; the integration closures in §6.8–§6.10 (envelope binding, signed-hash check, atomic output, persisted replay, expiry to slot, at-rest key handling); and a clear "not formally verified / not a product" statement.

---

## 7. Claim ledger and threat-model language

### 7.1 Threat model: in scope and out of scope

The paper's security model is a **Dolev–Yao-style adversary on both offline channels** (dossier lines 5250–5288): the adversary sees every byte on the tap field (when in range/relaying) and on the flight channel; can drop, reorder, duplicate, inject, modify, or replay messages; can present rogue, cloned, or stolen rings; can capture ciphertext files and envelopes; and can choose arbitrary policy edits, recipient identities, and timing within its capabilities. The adversary cannot break the underlying primitives and cannot read or write device private keys inside an honest keystore without compromising the device.

**Assumptions to state:** an honest, pinned issuer public key; honest devices and cooperating viewer apps; sound Ed25519/X25519/HKDF/AES-GCM implementations and CSPRNG; device clocks within the freshness window; a working out-of-band tap and flight channel; and an app that enforces the policy. No DoS or traffic-analysis resistance is claimed.

**Explicitly out of scope** (dossier lines 5285–5288; README lines 126–129; attack battery docstring lines 5–9):

- device malware or a compromised OS (the reader can read plaintext before encryption or after decryption; a compromised device can extract keys);
- physical coercion without CoRDe (CoRDe is not implemented);
- side-channel attacks (no constant-time claim for Python/Kotlin/Android libraries; hardware isolation not assumed);
- implementation bugs (formal verification/audits are why this is a POC; no code audit claim beyond tests);
- quantum adversaries (Curve25519/Ed25519 are not post-quantum; ML-KEM migration is future work);
- relay/proximity/distance attacks (the AOTBC score is a caller-supplied placeholder, not a measurement; no distance bounding);
- a malicious or captured endpoint that skips the gate, keeps the plaintext, or extracts the key before consumption: **enforcement assumes a cooperating trusted viewer runtime**. A captured device after the last view and before destruction retains the key in the reference's lazy design; eager destruction narrows but does not eliminate this window;
- copies the user makes (screenshots, exports, "open with", backups, clipboard, rooted device); once plaintext is delivered, the policy cannot be enforced against the user or another app;
- issuer private-key compromise (whoever holds the issuer key can vouch for arbitrary rings) and device-key compromise;
- backup/restore or storage rollback that resets view counters; physical media sanitisation;
- network denial of service, battery/thermal/energy, accessibility services, keyboard caches, or multi-user/device-management edge cases.

**Enforcement boundary (quote in app docs):** "Enforcement assumes a cooperating viewer runtime: the battery runs the real gate (`enforce_policy`, `KeySlot`) as a trusted local runtime would. A captured or malicious endpoint that skips the gate is outside what client-side code can enforce." (Paraphrase of `lethe_attacks.py:5-9`; dossier lines 5285–5288.)

**Trust anchors still held by the app/user:** the device OS and Keystore, the issuer public key, the cryptographic libraries and their provider, the viewer app, and the user's judgment. "Zero-trust" is an architectural stance about the channels, not a proof about the endpoint.

### 7.2 Claim ledger

Adapted from the dossier's claim ledger (lines 100–134) with Android-specific obligations. "Status" is what the POC may say **after** the cited checks pass; it is not an assertion that they currently pass.

| Claim | Backing mechanism | Evidence in reference/vectors | Required caveat and Android status |
|---|---|---|---|
| Two devices mutually authenticate across a physical tap | Issuer ring seal → ring-bound device signature on Tap1/Tap2 → signed challenge response | `test_tap_pipeline`, `test_mutual_auth_and_key`, `test_ring_replay_proof`, attacks 4, 5, 6, 7, 8, 10, 11; vectors `tap`, `issuer_and_rings` | Checked in the PC core with a simulated field. **Not relay-resistant**; AOTBC score is caller-supplied; responders are authenticated as issuer-provisioned rings, not pinned to a specific named key; the reference receiver does not check Tap1's receiver label. Android: label the actual tap channel; check the receiver label; persist replay. |
| Session key derived twice, never transmitted | X25519 ECDH + HKDF-SHA256 (session-id salt, fixed context) | `test_ecdhe_agreement`, `test_mutual_auth_and_key`, `test_zero_peer_rejected`; vector `x25519_hkdf` | No computational secrecy proof; X25519/Ed25519 classical ≈ 128 bits, not post-quantum; FSKE ratchet not enabled; the key may be stored at rest (wrapped or raw) — say "never sent on the channel", not "never stored anywhere". |
| Per-chunk authenticated encryption | AES-256-GCM, 64 KiB frames, fresh 96-bit random nonce per frame, empty AAD | `test_transfer`, `test_tamper_rejected`, attacks 1–3; vector `aes_gcm_flight` | Checked tamper/wrong-key rejection. AAD empty; frame index/session/policy not AEAD-bound; manifest unkeyed; partial output on late failure must be removed by the caller; nonce-collision/birthday bound; no end-to-end 256-bit security claim. Android: atomic output; signed envelope hash; no AAD change in v1. |
| Signed policy envelope (PCCP) | Ed25519 signature over compact canonical JSON of filename + policy + sender_pub + ciphertext hash | `test_policy`, `test_policy_recipient_and_expiry`, attacks 12–14; vector `pccp` | Checked policy-edit/recipient/expiry rejection. Enforcement requires a cooperating trusted runtime; `sender_pub` is self-asserted in the reference and must be bound to the handshake peer by the app; `integrity_hash` is not cross-checked by the reference receiver and must be checked by the app; no session id in v1. Android: §6.8 closures; do not call this "reference behaviour". |
| Cryptographic erasure after policy consumption | Key zeroisation + slot overwrite/unlink in a cooperating app | `test_erasure_capacity`, `test_erasure_lock_down`, attack 15; vector `keyslot` | Destruction is **lazy** in the reference (first `try_view()` after the budget is spent, or an expiry check), not instant on the last view. CPython/JVM copies may persist; flash journaling/wear-levelling means NIST SP 800-88 media sanitisation is not proven. Guarantee holds only for a cooperating receiver. Android: wrapped at rest; choose eager or lazy; no NIST claim. |
| 15/15 invariants, 15/15 attacks blocked | `lethe_self_test.py`, `lethe_attacks.py` executed | 15 checks / 15 deterministic scenarios (temp copy: self-tests first 10/15, then 15/15 after a new issuer key was persisted; attacks 15/15 after that; attacks first on a fresh copy abort at the first handshake with the issuer error) | Deterministic scripted checks, one execution each; they validate protocol logic, not statistical robustness, radio, Android, memory safety, or persistence. Do not state "15/15" without naming the suite/date and "scripted". Android must report its own ported counts, not the Python counts. |
| The ring is an issuer-attested root of identity | 128-byte public image + issuer seal; device key answers challenge | `test_ring`, `test_ring_replay_proof`, attack 4, 10; vector `issuer_and_rings` | The ring is public and cloneable; the issuer seal is not clone detection. A copied ring verifies; the device key is the authentication factor. The recovery hash is a commitment only; no recovery flow. POC issuer is a test issuer unless real factory attestation exists. |
| Android identity key is Keystore/hardware protected | AndroidKeyStore Ed25519 or wrapped fallback | Platform notes; app instrumented tests | Only if the app actually uses the mode and the runtime reports it. API 26–32 has no Keystore Ed25519; the fallback seed enters app memory while signing and is not hardware-bound. Do not claim StrongBox for Ed25519. Emulator is software-level. |
| Tap/flight use NFC and Wi-Fi Direct | Reference simulates; POC may or may not implement radios | README honest paragraph lines 149–151 | Unless implemented and tested on hardware, say "simulated/QR/socket". No 10 cm proximity or radio benchmark claim; AOTBC is not measured. |
| AOTBC adaptive trust/relay resistance | Caller-supplied `trust_score`, threshold 0.7 | `test_trust_levels_agree`, attack 9 | The score is supplied, not measured; the gate is fail-closed only for the given value; no relay/distance defence. Do not show a "measured" score. |
| Forward secrecy / per-chunk FSKE | Single session key + random nonces; FSKE designed not enabled | `keys.py:13-15`; no ratchet tests | Do not claim forward secrecy for the session key beyond ephemeral ECDH's session-level property; no per-chunk ratchet. |
| Post-quantum security | none | none | Not claimed. Curve25519/Ed25519 classical. |
| No server, no cloud, no internet | Local reference; no network code | README; dossier | True for the crypto/tap/flight when the app avoids network dependencies; local sockets/Wi-Fi Direct are local network, not cloud. Do not imply the app has no network permission if it uses sockets/AI features. |
| Tamarin/formal verification | none | none | No formal verification; Tamarin planned. Do not say "proven". |

### 7.3 Exact wording that must be preserved

The following quotes are from the reference README/dossier; app docs should reuse the substance and, where quoting, the exact wording:

- README tagline: **"Resistant to all known attack vectors within the stated threat model. Never 'unhackable'."** (`README.md:5`). Keep "within the stated threat model"; never drop the qualifier.
- Dossier evidence discipline: **"Nothing in LETHE is formally verified yet. Tamarin verification is planned work. Do not write 'formally verified', 'Tamarin verified', or 'unhackable' in any draft until the artefacts exist."** (`blog.txt:27-29`).
- Dossier prototype statement: **"The current reference core is a PC prototype. The NFC radio hop is emulated by signed JSON files in a field directory, and the Wi-Fi Direct hop by a local file/socket handoff. All cryptography — Ed25519, X25519, HKDF-SHA256, AES-256-GCM — is the real library implementation. Timings are local-channel prototype timings, not radio benchmarks."** (`blog.txt:30-32`).
- Dossier out-of-scope: **"device malware or compromised OS (the reader can read plaintext before encryption or after decryption), physical coercion without CoRDe, side-channel attacks without constant-time hardware isolation, implementation bugs (why formal verification and audits are needed), and quantum adversaries (Curve25519 is not post-quantum; ML-KEM migration is future work). Enforcement of policy and erasure assumes a cooperating trusted viewer runtime."** (`blog.txt:5285-5288`).
- Dossier thesis caveat: **"No claim of unhackability, post-quantum security, or unconditional physical erasure is made."** (`blog.txt:6897`).
- README ring paragraph: **"The ring is a key, not a container. A photograph is 3,000,000 bytes; the ring could not hold the file if it wanted to. It holds identity. The file flies over Wi-Fi Direct. The ring opens the door; the file walks through."** (`README.md:99`). For the Android POC, replace "Wi-Fi Direct" with the actual channel or qualify it as the paper's design; the ring-cannot-hold-the-file point is literal (128 of 504 bytes).
- README honest paragraph: **"The cryptography is real — ed25519, X25519, HKDF-SHA256, AES-256-GCM, challenge-response, signed policy, key shredding. A genuine file is encrypted, transferred, opened once, then mathematically destroyed. Simulated: the 10 cm NFC radio hop (a signed file stands in for the NDEF read) and the Wi-Fi Direct socket (a local handoff under the identical key). The mathematics cannot tell which radio carried its inputs — bytes are bytes."** (`README.md:149-151`). The Android app must write its own equivalent paragraph naming the actual transport and keystore modes; do not copy "Wi-Fi Direct" if it is a socket/QR.

**Wording to qualify in existing docs:** `README.md:65` says "view 1 granted → key wiped (NIST SP 800-88)"; the dossier (claim ledger; punch list) says NIST-level media sanitisation is not proven and destruction is lazy. The app must not repeat "NIST SP 800-88" as a completed property. `README.md:129` "15 blocked, 0 breaches" must be "15 deterministic scripted scenarios, run once, within the stated model", not a statistical claim. `README.md:144-147` lists 15/15 self-tests; the delivered archive has the issuer-key first-run issue (§0); an Android port's test results must be its own.

### 7.4 Forbidden phrases and replacements

| Do not write | Why | Write instead |
|---|---|---|
| "unhackable", "unbreakable", "100% secure", "military-grade", "bank-level", "hacker-proof" | Not a property any test establishes; contradicted by the threat model | "Designed to resist the specified attack classes within the stated threat model; a POC, not audited or formally verified." |
| "formally verified", "proven secure", "mathematically proven", "Tamarin verified", "security proof" | No formal model/proof exists | "Mechanically checked against 15 deterministic invariants and 15 scripted attacks; no formal verification." |
| "post-quantum", "quantum-safe", "quantum-resistant", "harvest-now-decrypt-later safe" | X25519/Ed25519 are classical | "Classical Curve25519/Ed25519 (~128-bit classical); not post-quantum; PQ migration is future work." |
| "FSKE enabled", "forward-secret chunks", "per-chunk ratchet", "compromise of one chunk exposes no other" | Designed but not enabled; one session key | "One session key with a fresh random nonce per chunk; FSKE is designed, not enabled." |
| "NIST SP 800-88 compliant", "physically erased", "forensically unrecoverable", "media sanitised", "permanently destroyed" | Logical key deletion only; flash/GC copies | "Key material is zeroised/deleted in a cooperating app (crypto-shredding of the key reference); the ciphertext remains and the guarantee is not media sanitisation." |
| "relay-resistant", "distance-bounded", "proximity-verified", "AOTBC measured", "adaptive trust score" | AOTBC is a supplied placeholder; no RF measurement | "Admission score is a supplied test value; the gate is a placeholder; no relay/distance claim." |
| "clone-proof ring", "tamper-proof ring", "secret ring", "secure element ring" | Ring is public and cloneable | "Public issuer-attested identity payload; device key prevents imposture; TERA clone-presence attestation is future work." |
| "real NFC tap", "NFC-verified 10 cm", "Wi-Fi Direct throughput" unless actually implemented/tested | Reference simulates; emulator has no NFC | Name the actual channel ("simulated tap over QR/socket", "ring read over NFC; taps over ...") and say it is not radio-benchmarked. |
| "hardware-backed", "TEE-protected", "StrongBox", "non-exportable" unless the runtime says so | Keystore Ed25519 only API 33+; fallback is wrapped software; StrongBox not for Ed25519 | State the actual mode/security level; e.g., "wrapped software key; seed enters app memory while signing" or "Keystore reports TEE". |
| "zero-trust" as a proof, "trust nothing" without scope | Architectural stance, not a formal property | "Zero implicit trust in the transport/channel; the app still trusts the device, OS, issuer anchor, libraries, and viewer runtime." |
| "AES-256 end-to-end", "256-bit security" | Session key comes from ~128-bit-classical ECDH; overall bound is the weakest primitive | "AES-256-GCM frames protected by a session key derived from X25519/HKDF; classical security ≈ 128 bits, with prototype caveats." |
| "15/15" unqualified | Deterministic, scripted, one run; not statistical | "15/15 deterministic scripted invariants/attacks passed in [suite/date]; not a statistical or hardware evaluation." |
| "key never leaves the device" for the wrapped fallback | Seed enters app memory to sign | "Native Keystore mode: key is non-exportable (verify security level). Fallback: wrapped software seed enters app memory while signing." |
| "destroyed on consumption" (if lazy) | Reference is lazy | "Destroyed on the first attempt after the budget is exhausted (or on expiry)" or implement eager and say "as soon as the final view completes". |
| "manufacturer-attested", "factory-provisioned" for the POC issuer | Test issuer; no manufacturer | "Test/demo issuer and pre-provisioned fixtures; not a manufacturer attestation." |
| "production-ready", "secure messenger", "product" | It is a POC | "Research proof-of-concept; not a product; not for sensitive/real-world use without further work." |

### 7.5 Honest paragraph template for the Android app (README and About screen)

Fill every bracket truthfully; do not leave a bracket implying a stronger mode. This text should appear in the app's Security/Limitations/About screen and in the README.

> **LETHE Android — proof of concept.** This app is a port of the LETHE Python reference core (nine phases: Ed25519 identity → issuer-attested 128-byte ring → signed two-tap challenge–response → X25519/HKDF-SHA256 session key → AES-256-GCM 64 KiB frames with ciphertext manifest → signed PCCP envelope → policy-bound key destruction). It is not a product and is not formally verified; no Tamarin model exists.
>
> **What is real:** Ed25519, X25519, HKDF-SHA256, AES-256-GCM, signed tap messages, challenge–response, the signed policy envelope, the ciphertext manifest, and key-slot destruction are implemented with [BouncyCastle / Android platform crypto]. The Python reference and this port were checked against fixed test vectors.
>
> **What is simulated or platform-dependent:** [the tap channel is a simulated field / QR / local socket / NFC HCE — state actual]; [the flight channel is a local socket / file handoff / Wi-Fi Direct — state actual]. [Identity: on this device the mode is native AndroidKeyStore Ed25519 with reported security level X, or wrapped software seed — state actual; API 26–32 cannot use Keystore Ed25519.] [Issuer: test issuer; rings are pre-provisioned fixtures; not manufacturer attestation.] A ring is public identity data; it can be copied, and the issuer seal does not detect clones.
>
> **Limits:** The admission score is a supplied test value, not a measured trust/relay score. No relay, distance-bounding, or radio claims are made. FSKE, TERA, CoRDe, post-quantum migration, and formal verification are future work; [FSKE is not enabled]. The policy and key destruction are enforced only by this cooperating app: a modified app, rooted/compromised device, backup restore, or plaintext copied after display is outside the threat model. The reference API, recovery hash, and message formats do not provide a recovery flow. Destruction is logical crypto-shredding of the key reference, not NIST SP 800-88 media sanitisation; the ciphertext remains. [Lazy/eager wording: state the exact timing.] The PC reference's 31 ms timing is not an Android or radio measurement.
>
> **Test evidence as of [date]:** [X]/15 ported invariants and [Y]/15 ported scripted attacks passed; all vector sections passed. These are deterministic checks, not a statistical evaluation. No claim of unhackability, post-quantum security, or unconditional physical erasure is made.

The reference's README already says "Resistant to all known attack vectors within the stated threat model. Never 'unhackable'." Keep that stance: the qualifier is part of the claim.

### 7.6 Evidence ladder for the app

Use the dossier's four labels (lines 78–99) in any app-adjacent documentation:

| Label | Meaning | What may be said |
|---|---|---|
| **Specified** | Written as a design obligation; not implemented/measured | "Design/roadmap only." (TERA, CoRDe, FSKE, Tamarin, measured AOTBC, PQ, AAD/transcript hardening.) |
| **Implemented / Checked** | Executed in a prototype/test | "Implemented and checked by [test/vector] in this POC." (Protocol logic, vectors, ported invariants/attacks.) |
| **Statistically evaluated** | Repeated trials with a measurable distribution | Reference timings are PC prototype numbers, not Android; attacks are deterministic single runs, not statistical. Until real Android/radio measurements exist, do not claim this for them. |
| **Formally verified** | Machine-checked proof | **None.** Do not use. |

### 7.7 App documentation obligations

- [ ] An in-app "Security and limitations" / "About" screen with §7.5 filled in, reachable without reading the README. No marketing copy that contradicts it.
- [ ] README/release notes include the status ladder, actual transport/keystore/issuer modes, actual ported test counts, and the roadmap-not-implemented list.
- [ ] The exact denial phrase "Access denied. Cryptographic key has been destroyed." (if the app reproduces the reference UX) must be shown only in the state where the key is actually gone; an error must not claim destruction if nothing was destroyed. Conversely, do not show a softer "access denied" that hides whether the key was destroyed if the claim is central.
- [ ] If any roadmap item is implemented later, update the matrix/tests/claims; do not retroactively call the POC "formally verified" or "post-quantum".
- [ ] Keep a deviations register (§6.13) and a claim ledger (this section) in the repo; reviewers can diff them against the code.
- [ ] Do not ship a "100% secure" or "unhackable" style screenshot/README badge; do not call the POC "end-to-end encrypted messenger" without the caveats.

---

## 8. Review checklist for the finished Kotlin core

Use this as the sign-off checklist. A checkbox passes only with evidence (vector/test name or code reference). "Reference-equivalent" means bytes and checks match; `INTEGRATION-MUST` means it is a deliberate app-level addition. Run the suite first; then inspect.

### Quick gate (one page; use this first)

If any item fails, stop and write the finding against the section that owns it; the detailed checklist below is the evidence trail.

| # | Check | Pass criterion | Section |
|---:|---|---|---|
| Q1 | Vector suite | `tap` (tap1/tap2), `tap_meta_json_formatting`, `pccp`, `aes_gcm_flight`, `keyslot`, `issuer_and_rings`, `x25519_hkdf`, `ed25519` all match the Python oracle. | §8 B, H2 |
| Q2 | Ported batteries | 15/15 invariants and 15/15 attacks ported and green; negative tests added beyond the reference suite. | §8 H1–H3 |
| Q3 | Issuer anchor | No issuer private key/test seeds in the release; pinned anchor verifies rings on a fresh install and after restart; ring-dependent attacks fail for their intended reasons. | §8 G1 |
| Q4 | Canonical JSON | Tap uses Python-default separators/sort/float formatting; PCCP uses compact sorted JSON; non-ASCII/floats pass; not the transport bytes or a generic JSON object dump. | §6.7, §8 B2–B3 |
| Q5 | Envelope binding | `sender_pub` equals the handshake peer key; signed `integrity_hash` equals SHA-256 of the actual ciphertext and the manifest **before** decrypt; current-session envelope only. | §6.8, §8 E1–E2 |
| Q6 | Handshake hygiene | Audit order is ring → signature → freshness → replay → trust; replay memory persists across restart; Tap2 checks complete; receiver label check implemented or pinned design documented. | §8 D1–D3 |
| Q7 | Key schedule | Fresh ephemeral X25519 per handshake; all-zero peer/shared checks; HKDF salt = session id and info = exact context; no trust/policy in the KDF. | §8 B4, C3–C4 |
| Q8 | Transfer/atomicity | Frames match (nonce(12)‖BE32(len sealed)‖ct‖tag; empty AAD; 65,536-byte chunks); manifest lowercase; temp → verify → atomic rename; no partial plaintext on any failure. | §6.9, §8 B5, E4–E5 |
| Q9 | Policy/key slot | `max_views` and `expires_at` from the verified envelope reach the slot; lazy/eager chosen and documented; exact denial string; wrapped at rest (or documented R1 compromise); no NIST claim. | §6.6, §6.8–§6.9, §8 F |
| Q10 | Keystore honesty | API 33+ native probe; StrongBox not set for Ed25519; API 26–32 wrapped software seed; mode persisted; no hardware/TEE claim without a positive security-level check. | §6.2, §8 C2, G4 |
| Q11 | Storage/labels | Backups off; no secrets in logs/prefs/plaintext temp; transport and issuer labels truthful (simulated/QR/socket, test issuer); no NFC/Wi-Fi Direct/radio claim without implementation. | §6.4–§6.5, §6.12, §8 G2–G3 |
| Q12 | Claims | No forbidden phrasing; limitations/About screen filled in; actual counts/modes; TERA/CoRDe/FSKE/AOTBC/Tamarin/PQ not claimed; README "never unhackable" stance preserved. | §7, §8 A3, H6 |

### A. Artefact, dependencies, and claims

- [ ] A1. `minSdk 26`, `compileSdk/targetSdk 34`, BouncyCastle pinned (1.78.1 in the scaffold); no unexpected crypto/network dependencies. Record the actual build config.
- [ ] A2. Release artefact contains **no** issuer private key, test issuer seed, test Ed25519/X25519 seeds, or `tools/vectors/lethe_vectors.json`; grep source, assets, resources, and the unzipped APK. Test fixtures are debug/test-only.
- [ ] A3. No forbidden phrasing (§7.4) in code strings, README, UI, tests, or release notes; "formally verified" only appears in a negated/limitations sentence; "unhackable" does not appear as a claim (the README quote's "never 'unhackable'" is allowed).
- [ ] A4. Deviations register (§6.13) populated and matches code; claim ledger/limitations present (§7.7).
- [ ] A5. The release build is not debug-authored with hidden factory paths; `debuggable=false`; release/debug separation for provisioning and test seeds.

### B. Byte formats and constants (FIDELITY-MUST)

- [ ] B1. Ring pack/unpack: `owner_id(16) ‖ device_pub(32) ‖ recovery_hash(16) ‖ issuer_sig(64)`, total 128; `LAYOUT = !16s32s16s64s`; issuer signs first 64 bytes; `RING_MAX_BYTES=504`; vector `issuer_and_rings` byte-exact; truncated/oversized rejected.
- [ ] B2. Tap canonical: tag ‖ sender_id ‖ ring(128) ‖ eph_pub(32) ‖ nonce(16) ‖ challenge(32) ‖ Python-default `json.dumps(meta, sort_keys=True)` ‖ response (Tap2 only); no length prefixes; Base64 standard padded for transport; vector `tap.tap1`/`tap.tap2` byte-exact.
- [ ] B3. Meta fields/types: `receiver`, `sender`, `session` (32 lowercase hex), `ts` (int), `trust_score` (float rendered as Python float); vector `tap_meta_json_formatting` all samples. Non-ASCII label canonicalization passed; duplicate/non-finite numbers rejected.
- [ ] B4. X25519/HKDF: fresh ephemeral per handshake; 32-byte peer length; all-zero peer and shared secret rejected; salt = session id bytes; info `LETHE:AES256-GCM:v1`; L=32; vector `x25519_hkdf`; `CTX`/`AES_LEN` constants correct.
- [ ] B5. Frame: nonce(12) ‖ BE32(len(sealed)) ‖ sealed(ct‖tag), tag 16, sealed length includes tag, plaintext chunk 65,536, fresh random nonce, empty AAD; empty file → zero frames and SHA-256 of empty; manifest lowercase hex over ciphertext no newline; vector `aes_gcm_flight` (70,064 B, manifest `ea33d4e9…`).
- [ ] B6. PCCP: compact sorted JSON of exactly `{filename, policy{max_views,expires_at,recipient,destruction,note}, sender_pub, integrity_hash}`; no signature in preimage; lowercase hex `sender_pub`; `sha256:`/`ed25519:` prefixes; vector `pccp` canonical bytes/signature; envelope transport is not signed.
- [ ] B7. KeySlot: `>QIQQII` header (36 bytes), magic `0x4C45544845`, created/expires_at uint32, views/max_views uint64, key_len; reference blob 68 B byte-exact vector `keyslot`; lifecycle semantics as implemented/documented.
- [ ] B8. Constants: 60 s window, 128 FIFO replay, 0.7 threshold, exact denial string; check for off-by-one (0.7 passes, 0.69 rejects; expiry `now > expires_at`; 60 s boundary).

### C. Cryptography and key custody

- [ ] C1. Ed25519 signs raw canonical bytes (no prehash); 64-byte signature verifies under the raw 32-byte public key; `ed25519` and `ed25519_rfc8032_test_1` vectors pass; verification uses a software provider (Keystore verify is not assumed).
- [ ] C2. Keystore identity mode: API 33+ native only on a successful runtime probe; TEE level checked with `KeyInfo.getSecurityLevel()` (or conservative unknown below 31); StrongBox not set for Ed25519; raw public key extracted/validated from SPKI; software fallback seed wrapped under a Keystore AES key, unwrapped only to sign, best-effort zero; mode persisted; key loss/invalidation handled.
- [ ] C3. X25519: RFC 7748 vectors; ephemeral generated with `SecureRandom`; private/shared buffers wiped best-effort; no deterministic keys in normal operation; no persistence of ephemeral private keys.
- [ ] C4. HKDF-SHA256 RFC 5869 correctness; AES-GCM tag/nonce handling; no hardcoded production keys/nonces; no (key, nonce) reuse; nonces random 12 B; tag 16 B.
- [ ] C5. No separate envelope key; same identity signs taps, challenge, envelope; no secret material in logs/prefs/intents/UI state.

### D. Handshake state machine

- [ ] D1. `_audit` order: ring issuer seal → tap signature under `ring.device_pub` → freshness `abs(now-ts) > 60` → replay → `trust_score < 0.7` → remember nonce. Missing/invalid types fail closed; non-finite trust scores rejected.
- [ ] D2. Replay memory is persisted, bounded (at least 128 FIFO per reference), per-role/per-peer; nonce remembered only after all checks pass; survives process restart; concurrent duplicates blocked; full 16-byte nonce used.
- [ ] D3. Tap1: responder checks `meta.receiver` against its own advertised label (or documented key-pin design). Tap2: tag `tap2`, `meta.receiver == sender.name`, session equal, non-empty response, challenge equal, audit, response verifies under responder ring key over the original 32-byte challenge. All reference `HandshakeError` paths present.
- [ ] D4. Fresh X25519 keypair per handshake; shared key equality; session id from meta; ephemeral private only memory; no acceptance of a different peer key mid-session; no key confirmation claimed beyond the protocol.
- [ ] D5. Failed handshakes leave no usable key/session; failed audit does not poison the replay cache incorrectly (reference remembers only after all checks pass); retries work after a rejected attempt; out-of-order/own echoes rejected; field/channel cleanup.
- [ ] D6. Tap1/Tap2 canonicalization uses only parsed typed fields; transport wrappers (QR/socket) never signed; response signs the raw challenge, not a transcript (v1); no domain-tag "improvement" in v1.

### E. PCCP envelope, binding, and transfer

- [ ] E1. Envelope parses strictly (types, prefixes, hex lengths, known policy keys, destruction enum); canonical preimage recomputed; signature verified under `sender_pub`; then `sender_pub` equals the authenticated handshake peer key; rejection otherwise; current-session envelope only (or documented gap); policy frozen for UI/gate.
- [ ] E2. Signed `integrity_hash` equals SHA-256 of the received ciphertext and matches any manifest **before** decryption/key release; mismatch rejects with no plaintext; `.sha` alone never trusted; `filename` not used as a path.
- [ ] E3. Policy enforcement: signature, expiry, recipient (label check with `*` semantics), max_views ≥ 1; `max_views` and `expires_at` from the verified envelope are passed to `KeySlot`; unsupported `destruction` rejected; policy edits/expiry/wrong recipient tests pass.
- [ ] E4. Frame parser handles: manifest missing/mismatch, wrong key, single-byte tamper, truncated header/body/length, garbage/trailing bytes, huge length values, empty file, multi-chunk, and late failure; errors normalised; no panic/`struct.error` leak of an ambiguous kind; no OOM from attacker lengths.
- [ ] E5. Atomic output: decrypt to app-private temp, verify whole stream + signed hash, atomic rename only on success, delete temp/partials on any failure/cancel/process-death cleanup; no partial plaintext on late failure; one view consumed at the documented point; failure-after-release semantics tested; large files streamed.
- [ ] E6. Plaintext lifecycle: no backup/clipboard/thumbnail/log; `FLAG_SECURE` if claimed; plaintext deleted at view end where feasible; external share/export labelled as outside enforcement.

### F. KeySlot and erasure

- [ ] F1. KeySlot codec vector passes; magic/counters/created/expires_at/key_len semantics; bad magic/truncation rejected; view limit, expiry, over-budget denial string exact; `views == max_views` behavior matches chosen lazy/eager mode.
- [ ] F2. At-rest: raw 32-byte key not stored in release (wrapped under Keystore by a per-slot/per-install key, or explicit documented R1 compromise); wrap AAD/version; on destruction delete wrapped blob + wrapping key alias + temp; memory wiped best-effort; backup excluded.
- [ ] F3. Lazy vs eager: documented and tested at the exact moment; no "destroyed on consumption" wording if lazy; expiry destroys; the receiver passes expiry into the slot; view counter writes atomic; rollback/restore caveat stated.
- [ ] F4. No NIST/physical erasure claim; no key in logs; denial string used only when true; after destruction the ciphertext remains and no key copy is retained by the app.

### G. Issuer anchor, transport, platform

- [ ] G1. Issuer public key pinned in the app; no issuer private key in release; ring validation works after a fresh install/restart (issuer-key continuity test); all ring-dependent invariants/attacks pass with the pinned anchor; demo/test issuer labelled; vector issuer not shipped.
- [ ] G2. Tap channel labelled honestly; carries only Tap1/Tap2 trust data; QR/socket/NFC adapter matches claim; emulator path stated; no 10 cm/relay/proximity claim; ring read (if any) is separated from tap exchange.
- [ ] G3. Flight channel labelled honestly; transfers exact frames+manifest+envelope; ciphertext only; no transport trust; permissions minimal; no Wi-Fi Direct/radio benchmark claim unless tested on hardware.
- [ ] G4. API-26 path tested (wrapped software identity; software X25519; HKDF; AES-GCM); API 33/34 native path probed where available; emulator security level software; no hardware/TEE claim without positive check; no StrongBox for Ed25519.
- [ ] G5. Backup disabled/excluded for all security state; app-private only; no Google Play Services/network dependency for the core; debug/provisioning separated; release not debug-signed (POC signing note acknowledged in docs).

### H. Tests, vectors, and evidence

- [ ] H1. All 15 invariants ported (same names/semantics, adapted to the Android API) and pass; all 15 attacks ported and blocked; tests fail when a control is broken (mutation sanity check).
- [ ] H2. All vector sections pass (`ed25519`, `ed25519_rfc8032_test_1`, `issuer_and_rings`, `x25519_hkdf`, `tap`, `aes_gcm_flight`, `pccp`, `keyslot`, `tap_meta_json_formatting`) and the checker reports the expected counts; no "generated from Kotlin" substitution for the Python oracle.
- [ ] H3. App-added negative tests pass: sender_pub mismatch, hash/manifest mismatch, tamper-before-decrypt, old-session envelope, wrong recipient, expired policy, tap1 receiver mismatch, persist-restart replay, empty/truncated/large file, malformed Base64/hex/JSON, duplicate keys, non-finite numbers, non-ASCII labels, float formatting, failure after key release, lazy/eager timing.
- [ ] H4. Instrumented tests cover API 26 (fallback) and API 33/34 (native path if supported); if a path isn't available in CI, the limitation is disclosed in the test report. Emulator security level is not reported as TEE.
- [ ] H5. Test fixtures/seeds are not in release; test vector JSON is test-only; test logs do not leak production-like secrets.
- [ ] H6. README/app About report the actual ported counts, actual modes/channels, actual test date, and limitations; no claim contradicts this dossier.

### I. Stop-ship list (any one is a release blocker)

- A vector mismatch in ring, tap, HKDF, frames, manifest, PCCP, or KeySlot codec.
- Envelope `sender_pub` is not checked against the handshake peer, or signed `integrity_hash` is not checked against the actual ciphertext/manifest before decryption.
- Partial plaintext is written/left on a late failure, or a view is granted without the documented decrement/deny semantics.
- Replay memory is memory-only while docs claim persistence; replay survives restart.
- Raw session key/slot on disk is not wrapped or the limitation is not disclosed; erased key can be reconstructed from retained copies the app controls.
- Issuer private key or test private seeds in the release artefact; ring verification relies on a regenerated anchor.
- `unhackable`, `formally verified`, `Tamarin verified`, `post-quantum`, `FSKE enabled`, `NIST SP 800-88 compliant`, `relay-resistant`, `hardware-backed` (unverified), or `real NFC/Wi-Fi Direct` claims without the corresponding implementation/evidence.
- Claims of statistical/radio/Android performance from the PC reference numbers.
- The 15 ported invariants/attacks do not run or do not cover the claimed behaviour; tests are disabled to make them pass.
- StrongBox set for Ed25519; Keystore verification assumed; hardware-backed claim without a positive security-level check.

---

## 9. Top risks and gaps for the Android port (summary)

| # | Severity | Risk / gap | Why it matters | First check / mitigation |
|---:|---|---|---|---|
| 1 | **P0** | Issuer anchor: archive omits `issuer.key`; `provision_ring()` rotates/overwrites `issuer.pub`; first-run self-tests 10/15 in temp run; rings made before the anchor is fixed fail. | Without a durable, shared issuer anchor, ring attestation fails or becomes self-attestation; the two-device POC cannot authenticate. | Pin a test issuer public key; provision rings offline/separate tool; no issuer private key in release; fresh-install + restart ring tests; see §6.3. |
| 2 | **P0** | Canonical JSON: Python-default (tap) vs compact (PCCP) formatting; floats, Unicode escaping/sorting, int/float distinction; generic Kotlin/org.json serializers differ. | Signature verification of reference taps/envelopes fails or only self-consistently works in the app; cross-device interop breaks. | Pass `tap`, `tap_meta_json_formatting`, `pccp` vectors; custom writer; code-point sort; tests with non-ASCII and float samples; §6.7. |
| 3 | **P0** | Reference envelope binding gaps: `sender_pub` self-asserted, `integrity_hash` not checked, no session binding, expiry not passed to `KeySlot`. | A signed envelope is not tied to the authenticated peer or the bytes opened; policy semantics are incomplete. | Android integration MUST §6.8: peer-key equality, hash equality before decrypt, current-session only, freeze policy, pass expiry; negative tests. |
| 4 | **P0** | Atomicity/view semantics: reference writes partial plaintext; view consumed before decrypt; failure after key release. | Partial plaintext persistence and policy-budget inconsistencies; the "one view" claim can be false. | Temp → verify → atomic rename; cleanup; count at key release; test late failure, cancellation, process death; §6.9. |
| 5 | **P0** | Keystore identity on minSdk 26: native Ed25519 only API 33+; StrongBox rejected for Ed25519; Keystore verify unsupported; wrapped fallback is software; emulator is software. | A blanket "hardware-backed/never leaves device" claim is false on most installed devices; key loss/mode migration breaks rings. | Mode persistence and labels; wrapped seed; runtime `KeyInfo`; test API 26 and 33/34; no StrongBox; §6.2. |
| 6 | **P0** | KeySlot at rest and erase timing: raw 32-byte key in 68-byte blob in reference; lazy destruction; counters rollback; backup/GC/flash copies. | Reading app data/backup yields the session key; a captured device in the lazy window retains it; "NIST/unrecoverable" claims are unsupported. | Wrap per-slot under Keystore; delete KEK+file; document lazy/eager; backups off; no NIST claim; §6.6. |
| 7 | **P1** | Replay memory is in-process only in reference. | A replay within 60 s can succeed after process restart; "replay window + nonce memory" is weaker than stated. | Persist full nonces with timestamps, per-role FIFO ≥128, atomic writes, concurrency lock, restart test; §6.10. |
| 8 | **P1** | Transport reality: tap/flight simulated; NFC emulator absent; ring only 128 B (tap JSON 660/746 B); Wi-Fi Direct emulator/permission gaps. | Claims of "NFC tap"/"Wi-Fi Direct" would be false; QR/socket are not proximity channels; ring cannot carry taps. | State actual channel; label simulated/QR/socket; real NFC/Wi-Fi Direct only if hardware-tested; §6.4–§6.5. |
| 9 | **P0** | Claim integrity: README/dossier overclaim traps — "NIST SP 800-88" in README line 65; "15/15" unqualified; FSKE/TERA/CoRDe/Tamarin/AOTBC/PQ/relay; hardware/TEE claims. | A POC that repeats these is misleading; reviewers reject inconsistent claims; "formally verified"/"unhackable" are explicitly forbidden. | Apply §7.2–§7.5; in-app limitations screen; actual counts/modes; remove/qualify NIST and 15/15; no roadmap-as-implemented. |
| 10 | **P1** | Reference gaps not fixed and not to be silently claimed: no AAD/chunk context/authenticated manifest; no domain separation/full transcript; no key confirmation; recipient/name labels not keys; no clone detection; future skew up to +60 s; FIFO 128 bound; no recovery flow. | App docs might describe properties the protocol does not have; future hardening requires a version/domain, not a local tweak. | Keep explicit limitations; v1 bytes unchanged; version any hardening; §4/§5/§6.14. |
| 11 | **P1** | Test coverage gaps: 15/15 is deterministic/single-run; tests do not cover binding, hashing, atomic output, persistence, Keystore, PC-only; the attack battery is sensitive to the issuer anchor state (it aborts on a fresh copy, and prints 15/15 after a self-test run has persisted a new key). | A green port can still have integration failures; the first-run issuer bug shows test results can mask or be masked by anchor state. | Port + add negative tests H1–H4; fresh-install and restart tests; mutation checks; don't rely on pass counts alone. |
| 12 | **P2** | Platform/permission/behaviour: API 26–34 differences, Wi-Fi Direct permissions, `allowBackup`, debug signing, provider/BC version, org.json parsing, no NFC on emulator. | Late-surfacing build/runtime failures and misleading test results. | Test matrix; platform notes; minimal permissions; release hygiene; §6.11–§6.12. |

**Bottom line.** A compliant Android POC can honestly say: it implements the LETHE v1 protocol logic and byte formats, passes the ported deterministic invariants/attacks and the vector suite, and states its actual transport, keystore, issuer, and erasure choices with the limitations above. It cannot honestly claim formal verification, unhackability, post-quantum security, FSKE, measured AOTBC, NIST media sanitisation, or real NFC/Wi-Fi Direct without the missing implementation/measurement. The issuer-anchor defect and the Python JSON canonicalization are the two most likely to break the POC before any security discussion begins.

---

*End of document. This dossier is independent of the Kotlin implementation; when a discrepancy is found, cite the section, the reference symbol/line, and the vector or test. Do not edit signed/wire bytes silently; open a versioned protocol change.*
