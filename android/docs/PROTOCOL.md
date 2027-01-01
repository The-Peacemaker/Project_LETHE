# LETHE Android — protocol and byte formats

This is the implementation reference for the Android port. It mirrors the paper's byte atlas and the reference core under `_reference/` (not committed) and records the Android-specific integration choices. The complete independent requirement matrix is in [SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md); the frozen interop vectors are in [TEST_VECTORS.md](TEST_VECTORS.md).

## 1. Identity — P1

- Ed25519 from RFC 8032, 32-byte raw public key, 64-byte signatures derived from a 32-byte seed. BouncyCastle lightweight API.
- Device identity: 16-byte random UUID + keypair. Name is a UTF-8 human label (max 40 chars on device), signed in taps but not a cryptographic identity.
- On API 33+ the keypair can be an AndroidKeyStore Ed25519 key (`KeyPairGenerator("EC","AndroidKeyStore")` with `ECGenParameterSpec("ed25519")`, `DIGEST_NONE`, `Signature("Ed25519")`). Raw public key = last 32 bytes of the 44-byte SPKI with prefix `302a300506032b6570032100`.
- Fallback: software seed wrapped under Keystore AES-256-GCM. Label disclosed.

## 2. Ring — P2

```
offset  size  field
0       16    owner_id          random 16 bytes
16      32    device_pub        Ed25519 raw public key
48      16    recovery_hash     SHA256(UTF8(recovery_code))[0:16]
64      64    issuer_signature  Ed25519(issuer_sk, owner_id||device_pub||recovery_hash)
= 128 bytes total; NTAG215 user memory is 504 bytes.
```

- Signature preimage is exactly the first 64 bytes.
- `Ring.unpack` accepts 128..504 bytes and ignores bytes after 128; >504 or <128 fails. The NFC path only ever carries the 128-byte payload.
- NDEF format: one record, TNF MIME media, type `application/vnd.lethe.ring`, payload = the 128-byte ring image. Read path requires exactly one record, exact type, exact payload length and a valid POC issuer seal.
- The ring is public data; cloning copies the seal but never the device private key.
- **POC custody deviation:** `PocIssuer` embeds a fixed issuer seed/public key in the app so one APK can provision rings. Production needs an offline factory/HSM and only the public key in verifier builds. See [SECURITY.md](SECURITY.md).

## 3. Tap transcript — P3/P4

### 3.1 Transport shape

```json
{
  "tag": "tap1" | "tap2",
  "sender_id": "alpha",
  "ring": "<base64 of 128-byte ring image>",
  "eph_pub": "<base64 of 32-byte X25519 public key>",
  "nonce": "<base64 of 16 random bytes>",
  "challenge": "<base64 of 32 random bytes>",
  "meta": {
    "receiver": "bravo",
    "sender": "alpha",
    "session": "<32 lowercase hex chars = 16 random bytes>",
    "ts": 1790000000,
    "trust_score": 1.0
  },
  "signature": "<base64 of 64-byte Ed25519 signature>",
  "response": null | "<base64 of 64-byte Ed25519(challenge)>"
}
```

Transport JSON is not signed as a whole; field order there is irrelevant. Base64 is standard with padding. `response` is null on Tap1 and 64 bytes on Tap2.

**v0.2.0 two-phone adaptation.** In the single-phone demo the tap objects move through an in-process `TapField`. In the real two-phone flow the same canonical Tap1/Tap2 objects move as `TAP` frames on the peer link, in the reference direction: the sender (Alpha) emits Tap1 first, the receiver (Bravo) audits it and answers Tap2. Before auditing, the receiver requires `tap1.ring` to equal the ring image it read from the peer's physical NTAG215 (or the documented emulator paste fallback); the sender requires `tap2.ring` to equal the ring it pinned. The ring check is an Android-side pin, not a change to the signed transcript. `sender_pub` in the envelope is likewise required to equal the pinned sender ring's device key.

### 3.1.1 Peer-link framing (v0.2.0)

The peer link is untrusted. Frames are `type(4) | length(4) | payload(length)` big-endian over TCP:

| Type | Name | Payload |
|---|---|---|
| 1 | `HELLO` | JSON: role, name, device_pub hex, nonce, ts (sender → receiver; hints only) |
| 2 | `READY` | JSON: role, name, device_pub hex, nonce, ts (receiver → sender; hints only) |
| 3 | `TAP` | canonical Tap1 or Tap2 JSON, UTF-8 |
| 4 | `ENVELOPE` | JSON object of the signed PCCP envelope |
| 5 | `FLIGHT_META` | JSON: ciphertext_size, chunk_count, manifest_hex, display_name, mime_type, original_size, names |
| 6 | `FLIGHT_CHUNK` | raw bytes of the sealed `payload.enc` stream (already AES-256-GCM framed; 64 KiB pieces) |
| 7 | `ACK` | JSON: status (`tap2_ok` or `received`), optional detail |
| 8 | `ERROR` | JSON error detail; never a success signal |

A frame length above 2 MiB is rejected. Declared ciphertext size above 512 MiB is rejected. The receiver requires the staged byte count to equal the declared size and its SHA-256 to equal the signed manifest before sending `received`. The transport carries no plaintext and no session key.

### 3.2 Canonical signed bytes

```
canon(M) = UTF8(tag) || UTF8(sender_id) || ring(128) || eph_pub(32) ||
           nonce(16) || challenge(32) ||
           json.dumps(meta, sort_keys=True) ||
           (response if present)
signature = Ed25519(device_sk, canon(M))
verify    = Ed25519_verify(ring.device_pub, signature, canon(M))
```

`json.dumps(meta, sort_keys=True)` uses CPython's **default separators** `", "` and `": "` and ASCII escaping. This is the reference v1 format; [PythonJson.kt](../app/src/main/java/com/projectlethe/app/core/PythonJson.kt) reproduces it for the protocol's value domain (strings, integers, booleans, null, and `trust_score` rounded to 3 decimals). Floating values in the signed metadata are restricted to `[0,1]` rounded to three decimals, where JVM and CPython shortest-round-trip rendering agree. The Python oracle vector checks prove byte equality for meta rendering, including 1.0/0.0 and non-integer values.

### 3.3 Android hardening (wire format unchanged)

- Transport decode is strict: unknown tag, wrong field sizes, invalid Base64, missing/ill-typed meta fields, `response` on Tap1 or missing on Tap2 fail closed with `TapError`.
- Receiver checks `meta.receiver == this device name` before answering.
- Tap2 must have `sender_id` equal to the Tap1 receiver label and `meta.sender` equal to its `sender_id`.
- Audit order: issuer seal → transcript signature → ±60 s timestamp → 128-entry nonce replay memory → AOTBC threshold (`>= 0.70`), then remember nonce. A non-finite AOTBC score fails closed.
- Replay memory for this device's sender role is persisted via `ReplayStore` (last 128 nonces); the virtual peer starts fresh each ceremony.
- Tap1 generation defaults `ts` to current Unix seconds, random 16-byte nonce, random 32-byte challenge, random 16-byte session id, fresh X25519 ephemeral keypair, `trust_score = round(value, 3)`. AOTBC is **not** an HKDF input.
- In the app ceremony, Alpha's clock is `now + devSkewSeconds`; Bravo's is real time. This is how the Developer knob simulates stale/future taps.

The reference's P0 notes on transcript domain separation (no version/domain tags around variable-length fields; challenge signatures sign the raw challenge) remain true of this v1 wire format. Changing them would break byte compatibility with the reference vectors and was intentionally not done.

## 4. Key agreement — P5

- X25519 per RFC 7748 via BouncyCastle; ephemeral private key exists in memory only and is wiped after deriving.
- Reject peer key length != 32, all-zero peer public key and all-zero shared secret.
- HKDF-SHA256 (RFC 5869): `IKM = shared_secret(32)`, `salt = session_id(16 decoded bytes)`, `info = UTF8("LETHE:AES256-GCM:v1")`, `L = 32`. Output is the AES-256 session key.
- Both sides derive independently; the app never serializes the AES key to any channel, file, log or UI. The UI shows a SHA-256 prefix fingerprint only to demonstrate equality.

## 5. Flight — P6/P7

```
frame_i = nonce_i(12 random bytes) || BE32(|sealed_i|) || sealed_i
sealed_i = AES-256-GCM(key, nonce_i, plaintext_chunk_i, AAD = empty)  // ciphertext || 16-byte tag
plaintext_chunk_i <= 65536 bytes (64 KiB); last chunk may be shorter
frame overhead = 32 bytes; sealed file size = L + 32 * ceil(L / 65536)
manifest = hex(SHA-256(entire ciphertext file))   // stored beside file as .sha and in the envelope
```

- Sealing reads full 64 KiB chunks (not arbitrary partial InputStream reads), random 96-bit nonce per frame.
- Opening verifies the ciphertext manifest before decryption in the file path, then enforces body length and decrypts every frame, then verifies the manifest again at end of stream. File output goes to a temp file and is atomically renamed on success; any failure deletes the temp.
- Empty files are supported (zero frames, SHA-256 of empty ciphertext).
- The 70,000-byte oracle vector (`frame0 65,568 B + frame1 4,496 B`, manifest `ea33d4e9…40f4`) matches byte-for-byte in Kotlin.

### v1 caveats preserved

The paper lists these known v1 limitations; the Android port keeps the wire format and documents them:

- Empty GCM AAD; frames are not bound to session/file/policy/chunk index.
- Ciphertext manifest is an unkeyed SHA-256 pre-decryption consistency check. The signed envelope binds it to the sender policy, and the viewer checks it before decrypting, but it is not a MAC. A rewritten manifest plus altered ciphertext would still fail GCM tags (unless the attacker has the key).
- Random 96-bit nonces per frame; birthday/collision bound applies (the paper notes `~2^-97` for 320 frames).
- No per-chunk FSKE ratchet; one session key per flight.
- Read order/platform errors are normalized to `TransferError`; late failures still consume a view (slot increments before decryption) and the temp output is discarded.

## 6. PCCP envelope — P8

### 6.1 Canonical preimage

Compact, sorted-key JSON, ASCII escaped:

```json
{"filename":"Mission.enc","integrity_hash":"sha256:<hex>","policy":{"destruction":"cryptographic_erasure","expires_at":null,"max_views":1,"note":"...","recipient":"officer-bravo"},"sender_pub":"<64 hex chars>"}
```

- Keys at top level sort as `filename`, `integrity_hash`, `policy`, `sender_pub`; policy keys sort as `destruction`, `expires_at`, `max_views`, `note`, `recipient`.
- Signature = `"ed25519:" + hex(Ed25519(sender_sk, canon))`.
- Transport/stored envelope adds `signature`; storage uses pretty JSON, canonical bytes are recomputed by the verifier from parsed values, not from file formatting.
- `Policy` fields: `max_views` (int), `expires_at` (Unix seconds or null), `recipient` (string or `"*"`), `destruction` (default `"cryptographic_erasure"`), `note` (string).

### 6.2 Gate

`enforcePolicy(env, viewerId, now)` order:

1. Verify signature over canonical bytes; invalid/tampered → `PolicyError("envelope signature invalid -- policy tampered")`.
2. `expires_at != null && now > expires_at` → `"policy expired -- access denied by timestamp"`.
3. `recipient != "*" && recipient != viewerId` → `"recipient '<id>' not authorised -- access denied"`.
4. `max_views < 1` → `"view limit exhausted -- access denied"`.

### 6.3 Android integration hardening (using existing signed fields)

The reference's P0 notes observed that the envelope's `sender_pub` was self-asserted and the signed hash was not compared with the flight manifest at the receiver. The Android vault enforces, before opening:

- `envelope.sender_pub == device key authenticated in the handshake` (`meta.senderDevicePubHex` stored by the ceremony).
- `envelope.integrity_hash == "sha256:" + meta.manifestHex`, and the flight layer re-verifies the ciphertext manifest against that value before decrypting.

These checks do not change any byte of the envelope. A package created by the upstream reference flow would satisfy them if its sender_pub is the handshake peer key and its hash matches the sealed file — the reference demo uses the same sender identity for both.

The peer key is stored in app-private `meta.json` at ceremony time. That makes the bind a trusted-runtime consistency check rather than a signed handshake transcript; an attacker with write access to app-private storage is in the device-compromise class that is out of scope.

## 7. KeySlot — P9

### 7.1 Reference blob layout (68 bytes for a 32-byte key)

```
>QIQQII big-endian:
  8  magic      0x0000004C45544845 ("LETHE" in a QWORD)
  4  created    uint32 Unix seconds
  8  views      uint64
  8  max_views  uint64
  4  expires_at uint32 Unix seconds, 0 = none
  4  key_len    uint32 = 32
 32  key        raw AES key
= 36-byte header + 32-byte key = 68 bytes
```

Vector blob starts `0000004c455448456955b9...`. Note the reference comment above `HEAD` lists 8-byte `created`/`expires_at`; the actual `struct.Struct(">QIQQII")` is authoritative and is what both implementations use.

### 7.2 Semantics

- `tryView()`: if dead → `AccessError(ACCESS_DENIED)`; if expired → destroy, throw `"policy expired -- Access denied. Cryptographic key has been destroyed."`; if `views >= maxViews` → destroy, throw `ACCESS_DENIED`; else increment, persist, return 32-byte key. If the host's `onDestroy` cannot confirm key deletion, `tryView` throws `StorageError` ("key destruction could not be confirmed") instead of a false access-denied/destroyed claim, and a retry calls `onDestroy` again.
- Core `tryView()` is lazy: the final permitted view is granted and persisted at `views == maxViews`; destruction happens on the next attempt/expiry.
- Backend callback model: `persist(blob)` and `onDestroy()` are injected by the host; the 68-byte blob is never written in clear on Android.

### 7.3 Android wrapped store

- Per package: AndroidKeyStore AES-256-GCM key alias `lethe.slot.<packageId>`; stored file `noBackupFilesDir/slots/<packageId>.slot` = `version(1) || IV(12) || ciphertext+tag` over the 68-byte blob.
- Every load re-wraps with a fresh IV. GCM authenticates header and key, so metadata edits (views/max/expiry) in the blob fail closed.
- `onDestroy`: delete wrapping key, write 64 zero bytes, unlink the file, wipe in-memory key. The core's lazy semantics remain; the app calls `destroyIfConsumed(now)` immediately after the final permitted view; listing/expiry reconciliation also destroys spent/expired slots. If the process dies before eager destroy, the next access destroys.
- **Verified deletion and failure classification:** Keystore alias deletion is retried and confirmed with a strict `containsAlias` check; erasure is only reported when that check and slot-file removal succeed. Transient Keystore/IO errors and a missing slot file with a still-live wrapping key leave the slot intact and surface `StorageError`/`ERROR` for retry. Only confirmed missing keys or authenticated-unusable slots are cleaned up automatically. A spent/expired slot whose cleanup cannot be confirmed is shown as "cleanup pending", not "key destroyed".
- UI/authoritative state: metadata view counts are a cache; `SealedKeySlotStore.inspect` reads the authenticated header, and `VaultStore.listPackages` reconciles them.
- Deleting a package deletes the wrapping key even if views remain.

## 8. Interoperability and deviations summary

**Byte-for-byte matching with reference v1:** Ed25519/RFC 8032, 128-byte ring pack/unpack/provision, Tap1/Tap2 canonical bytes/signatures and transport object, Python meta JSON rendering, X25519 public/shared, HKDF salt/info/output, 64 KiB GCM frame format and ciphertext manifest, PCCP canonical preimage/signature/envelope, KeySlot 68-byte blob.

**Android hardening around the same formats:** strict tap decode, receiver/sender label checks, non-finite AOTBC rejection, persisted sender replay snapshot, sender-pub/hash binding at the vault, atomic plaintext output, wrapped per-package KeySlot and eager final-view destruction, expiry cleanup, no clear-text key logs.

**Deliberate POC deviations:** embedded demo issuer keypair, in-process logical NFC field/flight for the retained single-phone demo, virtual Bravo peer in that demo, caller-supplied AOTBC, debug-signed release APK. The two-phone flow uses a real untrusted TCP link and physical-ring pinning, but physical NFC and Wi-Fi Direct were not hardware-tested in this build; NFC uses a documented pasted-image fallback only on emulators/tests.

**Deliberately not changed from v1:** empty GCM AAD, unkeyed manifest, random nonces, single session key/no FSKE, raw-challenge response signature without extra domain separation, no TERA/CoRDe/Tamarin. These are paper roadmap/caveat items, not hidden.
