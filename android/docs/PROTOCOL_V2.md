# LETHE v2 — Normative Protocol Specification

Status: **normative implementation target** for the Android app in `android/`.
This is a **versioned protocol bump** (v1 wire formats are preserved in
`core/` and the original vector harness; the product flow uses v2).

All integers are big-endian unless stated. `LP(x) = BE32(len(x)) || x`.
`ASCII(s)` is UTF-8/ASCII bytes with no terminator. `concat` is byte
concatenation. `SHA256`, `HMAC-SHA256`, `HKDF-SHA256`, `Ed25519`, `X25519`,
`AES-256-GCM` are the standard primitives (BouncyCastle/JCE). `PythonJson`
means compact, sorted-key, ASCII-escaped JSON exactly like CPython
`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.

Domain strings (exact bytes):

| Name | Bytes |
|---|---|
| TAP | `LETHE-TAP-v2` |
| RESPONSE | `LETHE-RESPONSE-v2` |
| MASTER | `LETHE:v2:master` |
| MANIFEST | `LETHE:v2:manifest` |
| RECEIPT | `LETHE:v2:receipt` |
| FSKE | `LETHE:v2:FSKE` |
| AAD | `LETHE:v2:AAD` |
| POLICY | `LETHE:v2:policy` |
| PCCP | `LETHE:PCCP:v2` |
| TERA | `LETHE:TERA:v2` |
| TERA_MIME | `application/vnd.lethe.tera` |
| RING_MIME | `application/vnd.lethe.ring` |

`PROTOCOL_VERSION = 2`. `AOTBC_MIN = 0.7`. `TP_WINDOW = 60` seconds.
`CHUNK = 65536` bytes. `GCM_NONCE = 12`, `GCM_TAG = 16`.

## 1. Device identity and ring (unchanged 128 B)

Ed25519 identity; 16-byte UUID owner id; ring image is the v1 128-byte layout:

```
owner_id(16) || device_pub(32) || recovery_hash(16) || issuer_sig(64)
issuer_sig = Ed25519(issuer_sk, owner_id || device_pub || recovery_hash)
```

NTAG215 user memory 504 bytes. Ring is public data. Cloning the ring bytes
never yields the device private key.

### 1.1 Factory issuer split

- Verifier builds pin the 32-byte issuer public key only.
- Factory builds (`BuildConfig.LETHE_FACTORY_MODE = true`) additionally hold
  a factory-test issuer seed so one test phone can provision rings for the
  other. Debug builds are factory-enabled; release builds are verifier-only
  and only accept ring images already provisioned by the matching factory.
- `android/tools/issuer_cli.py` is the offline factory tool: `init` generates
  an issuer keypair; `provision` signs a device provisioning request into a
  128-byte ring image. Production generates a fresh issuer keypair offline
  and ships only its public key in the verifier build.
- Test issuer seed (debug factory only, NOT a production secret):
  `5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef`
  public key:
  `95543b1eac77561e58ce8a29290769bcc94342589cdc50acd7de7d733e8dd416`
- Cross-language vector fixture issuer (separate test-only key embedded only in
  `lethe_v2_vectors.json`, never in `BuildConfig` and never accepted by the
  pinned verifier issuer): seed
  `8df43a263d7e2b71538b3819041e9dd74930b595aba24406901355e03f7060e2`,
  public key
  `98e5a656bd340e693042c15fc61593c931e2cf3c1f910b275a2e20b1f90c8642`.

## 2. Tap transcript v2

Transport JSON (field order irrelevant, not signed as a whole):

```json
{
  "version": 2,
  "tag": "tap1" | "tap2",
  "sender_id": "<label>",
  "ring": "<base64 of 128-byte ring>",
  "eph_pub": "<base64 32>",
  "nonce": "<base64 16>",
  "challenge": "<base64 32>",
  "meta": {
    "sender": "<label>",
    "receiver": "<label>",
    "session": "<32 lowercase hex chars = 16 random bytes>",
    "ts": 1790000000,
    "trust_score": 1.0,
    "aotbc": {
      "tap_ms": 420.0,
      "motion_var": 0.02,
      "retries": 0,
      "attestation": true
    }
  },
  "signature": "<base64 64>",
  "response": null | "<base64 64>"
}
```

`meta.aotbc` is **mandatory** in v2 (removed optional/legacy path): strict
decode rejects any tap without a well-formed `aotbc` object, and the gate
recomputes the score and requires it to match `trust_score` (which must be in
`[0,1]`). Hardware flows measure it; self-tests supply an explicit
`AotbcInput`.

Canonical signed bytes (`canonV2`):

```
canonV2(M) =
  ASCII("LETHE-TAP-v2") || 0x00 ||
  LP(UTF8(tag)) ||
  LP(UTF8(sender_id)) ||
  ring(128) ||
  eph_pub(32) ||
  nonce(16) ||
  challenge(32) ||
  LP(UTF8(PythonJson(meta))) ||
  (response(64) if response is not null else nothing)
```

`signature = Ed25519(device_sk, canonV2(M))`; verifier checks under
`ring.device_pub`. `signature` is 64 bytes. `version` must be `2`.
Strict decode rejects unknown tags, wrong lengths, non-finite trust score,
non-integer ts, malformed session hex, tap1 with response, tap2 without
response. `meta.sender == sender_id`; `meta.receiver` equals the addressed
device label.

### 2.1 Challenge response v2 (full-transcript binding)

```
tap1Hash32 = SHA256(canonV2(tap1))
responseCanon =
  ASCII("LETHE-RESPONSE-v2") || 0x00 ||
  tap1Hash32(32) ||
  challenge(32) ||
  LP(UTF8(receiver_id)) ||
  receiver_ring(128) ||
  LP(UTF8(session_hex))
response = Ed25519(receiver_device_sk, responseCanon)   // 64 bytes
```

Tap2 carries `response`. Sender verifies with `tap2.ring.device_pub`,
`receiver_id = tap2.sender_id`, original `tap1` hash, original challenge,
`session_hex`.

### 2.2 Admission gate and AOTBC formula (measured)

```
clamp(x,a,b) = min(max(x,a),b)
s_dur = 1.0 if 80 <= tap_ms <= 1500
        else max(0.0, 1.0 - dist(tap_ms, [80,1500]) / 3000.0)
s_mot = 1.0 / (1.0 + 4.0 * motion_var)      // motion_var >= 0 (m/s^2)^2 variance
s_ret = max(0.0, 1.0 - 0.15 * retries)      // retries >= 0 integer
s_att = 1.0 if attestation else 0.0
score = round3(0.20*s_dur + 0.20*s_mot + 0.20*s_ret + 0.40*s_att)
round3(x) = floor(x*1000.0 + 0.5) / 1000.0
```

Decode/audit validate `meta.aotbc` types/ranges (finite `tap_ms >= 0`,
`motion_var >= 0`, integer `retries >= 0`, boolean `attestation`), require
`trust_score` finite and in `[0,1]`, recompute `score`, and require
`abs(score - trust_score) < 0.0005`. A missing or inconsistent `aotbc` object
is rejected fail-closed. Audit rejects `trust_score < 0.7` fail-closed
("AOTBC fail-closed"). Score is **never** an HKDF input.

Audit order: issuer seal -> tap device signature -> freshness `abs(now - ts)
<= 60` -> replay nonce memory (128 FIFO) -> addressing/sender labels ->
AOTBC gate -> remember nonce. Challenge-response checked in completeHandshake.

## 3. Key schedule v2

```
shared      = X25519(eph_priv, peer_eph_pub)        // reject zero peer/shared
sessionId16 = meta.session bytes (16)
masterKey   = HKDF-SHA256(ikm=shared, salt=sessionId16,
              info=ASCII("LETHE:v2:master"), L=32)
manifestKey = HKDF-SHA256(ikm=masterKey, salt=sessionId16,
              info=ASCII("LETHE:v2:manifest"), L=32)
receiptKey  = HKDF-SHA256(ikm=masterKey, salt=sessionId16,
              info=ASCII("LETHE:v2:receipt"), L=32)
```

Per-chunk FSKE key (`totalChunks` = number of chunks, `i` = 0-based):

```
chunkKey_i = HKDF-SHA256(ikm=masterKey, salt=sessionId16,
             info=ASCII("LETHE:v2:FSKE") || BE32(i) || BE32(totalChunks), L=32)
```

The sender derives chunk keys in order, wipes each after use; the receiver
re-derives the chunk key for each index from masterKey (masterKey is wiped
after the flight). Old subkeys are never retained.

`shared` and all derived keys are wiped after use (best-effort).

## 4. Sealed flight v2 (FSKE + AEAD context + authenticated manifest)

Chunk count `totalChunks = ceil(plaintextBytes / 65536)`; empty file => 0
frames. Frame (v2):

```
frame_i = 0x02 || nonce_i(12) || BE32(len(sealed_i)) || sealed_i
sealed_i = AES-256-GCM(chunkKey_i, nonce_i, plaintext_i, AAD_i)  // ct||tag16
nonce_i = sessionId16[0..3] || BE32(i) || BE32(0)                 // 4+4+4=12
```

AAD (`AAD_i`, exact bytes):

```
AAD_i =
  ASCII("LETHE:v2:AAD") ||
  sessionId16 ||
  sender_pub(32) ||
  receiver_pub(32) ||
  policyDigest32 ||
  filenameHash32 ||
  BE32(i) ||
  BE32(totalChunks)

filenameHash32 = SHA256(UTF8(filename))
```

`filename` is the envelope filename (e.g. `report.pdf.enc`).
`sender_pub` = sender ring device key; `receiver_pub` = receiver ring device
key. `policyDigest` defined in §5. Plaintext chunk max 65536; all chunks
except the last must decrypt to exactly 65536 bytes; the last to 1..65536.
Exact `totalChunks` frames must be consumed; trailing bytes reject.

Ciphertext digest / manifest:

```
ciphertextDigest32 = SHA256(concatenation of all frame bytes)
manifestMacHex = HEX(HMAC-SHA256(
   manifestKey,
   ASCII("LETHE:v2:manifest") || sessionId16 ||
   BE64(ciphertextSize) || BE32(totalChunks) || ciphertextDigest32))
```

`ciphertextSize` = total frame bytes. Receiver verifies digest and MAC before
releasing plaintext, and verifies every GCM tag (pre-accept verification pass
uses a discard sink; it does not persist plaintext).

Receipt ACK (`receiptKey`):

```
macHex = HEX(HMAC-SHA256(receiptKey,
   ASCII("LETHE:v2:receipt") || sessionId16 ||
   UTF8(manifestMacHex) || BE64(ciphertextSize)))
```

## 5. PCCP v2 envelope (policy binding, time lock, multi-policy)

Policy object (`PolicyV2`):

```json
{
  "max_views": 1,
  "not_before": null,
  "expires_at": null,
  "recipient": "bravo",
  "recipient_pub": "<64 lowercase hex ed25519 device pub>" | "*",
  "destruction": "cryptographic_erasure",
  "note": ""
}
```

- `max_views` integer >= 1.
- `not_before` integer Unix seconds or null (time-locked decryption: deny if
  `now < not_before`).
- `expires_at` integer Unix seconds or null (deny if `now > expires_at`).
- `recipient` human label; `recipient_pub` is the **cryptographic** recipient
  binding (hex device pubkey) or `"*"` for any holder of the session key.
- Additional recipient policies (multi-policy) live in `policies` (array of
  the same policy object; may be empty). Enforcement selects the first policy
  whose `recipient_pub` equals the viewer device pubkey hex OR
  (`recipient_pub == "*"` and label matches or `"*"`).

`policySet = {"policy": policy, "policies": policies}`.
`policyDigest32 = SHA256(ASCII("LETHE:v2:policy") || UTF8(PythonJson(policySet)))`
(compact sorted JSON). This exact digest is bound into every frame AAD.

Envelope unsigned map (all keys required; `PCCP` canonical JSON is compact
sorted with Python null handling):

```json
{
  "version": 2,
  "filename": "report.pdf.enc",
  "sender_pub": "<64 hex>",
  "session_id": "<32 hex>",
  "policy_digest": "<64 hex>",
  "integrity_hash": "sha256:<ciphertextDigest32 hex>",
  "manifest_mac": "<64 hex>",
  "ciphertext_size": 12345,
  "chunk_count": 3,
  "policy": { ... },
  "policies": [ ... ]
}
```

Signed bytes:

```
signed = ASCII("LETHE:PCCP:v2") || 0x00 || UTF8(PythonJson(unsignedMap))
signature = "ed25519:" || HEX(Ed25519(sender_device_sk, signed))
```

Transport JSON adds `"signature"`. `fromJson` must reject missing fields,
wrong `version`, malformed hex, list types. `verifySignature()`:
- `sender_pub` is 32 bytes,
- signature prefix `ed25519:` + 128 hex -> 64 bytes,
- Ed25519 verifies over `signed`.

`checkIntegrity(ciphertext)` = `integrity_hash == "sha256:" + hex(SHA256(ciphertext))`.
`checkManifestMac(manifestKeyHex, ciphertextSize, chunkCount, ciphertextDigest)` recomputes
the HMAC and compares constant-time.

Enforcement (`enforcePolicyV2(env, viewerLabel, viewerPub, now, sessionId?)`):
1. verify signature first;
2. if `sessionId` supplied, require `env.session_id == sessionId`;
3. select policy for viewer (pub/label); if none -> PolicyError;
4. `max_views >= 1`;
5. time lock: `now < not_before` -> "policy not yet valid (time-locked)";
6. expiry: `now > expires_at` -> expired;
7. destruction must be `"cryptographic_erasure"`;
8. recipient binding error if no matching policy.
Every access re-verifies. Policy edits break the signature.

## 6. TERA — Tamper-Evident Ring Attestation

Second NDEF MIME record on the same NTAG215 ring tag:
type `application/vnd.lethe.tera`, payload exactly 105 bytes:

```
version(1)=0x02 || owner_id(16) || ring_hash16(16) || counter(8 BE) || signature(64)
ring_hash16 = SHA256(ring.pack())[0:16]
```

Signature preimage:

```
ASCII("LETHE:TERA:v2") || 0x00 || version(1) || owner_id(16) ||
ring_hash16(16) || counter(8 BE)
```

Signed by the **device** Ed25519 key bound in the ring (`ring.devicePub`).

Operations:
- Provisioning writes ring record + TERA record counter=0 signed by device key.
- Owner self-attest (`Device -> Attest ring`): read both records, verify issuer
  seal, ring/owner/ring_hash binding, signature, and `counter == localCounter`;
  then increment counter, sign new record, write both records back, verify by
  read-back, update local counter. A mismatch (`counter != localCounter`)
  reports clone/rollback tamper and fails closed.
- Peer pin read (transfer setup): read both records, verify issuer seal + TERA
  signature; require `counter >= lastSeenCounter(ring)` for this device; first
  contact records it. A lower counter = rollback/clone rejection.
- Reader rejects a tag with a missing/invalid TERA record in the hardware
  flow (attestation=false -> AOTBC score caps at 0.6, below 0.7).
- Local counter stored in app-private prefs keyed by ring_hash16.

Honest limit: TERA detects stale/replayed tag copies; it does not prevent a
simultaneous clone made before the next attestation and does not replace the
device private key.

## 7. CoRDe — Coercion-Resistant Decryption

App-private PIN vault (JSON):
- real and duress PIN each stored as PBKDF2-HMAC-SHA256: salt16 + iterations
  (default 120000) + hash32; compare constant-time.
- `classify(pin) -> NONE | REAL | DURESS`.
- REAL: open real vault normally.
- DURESS: (a) destroy every real package KeySlot via SealedKeySlotStore
  (delete wrapping key + zero/unlink slot) confirming each; (b) unlock/open
  the pre-designated **decoy** package (marked `is_decoy=true`, excluded from
  duress destruction); (c) never reveal the real keys. UI shows the decoy as
  the ordinary vault. CoRDe requires explicit user setup of PIN, duress PIN
  and decoy file; disabled by default. Honest limit: a coerced user who enters
  the real PIN yields the real vault.

## 8. Two-phone session link v2 (untrusted TCP / Wi-Fi Direct)

Framed TCP (`type(4)|len(4)|payload`, max frame 2 MiB) carries only:
- HELLO/READY hints (unauthenticated, never identity),
- TAP (v2 canonical JSON),
- ENVELOPE v2 JSON,
- FLIGHT_META (unsigned hints + manifest_mac/ciphertext digest check),
- FLIGHT_CHUNK (v2 frames),
- ACK (typed JSON with receipt MAC for `received`; sender validates HMAC),
- ERROR.

Each phone first pins the OTHER phone's ring over physical NFC (read ring +
TERA, verify issuer and AOTBC measurement). Sender emits Tap1, receiver audits
+ pins sender ring, emits Tap2; sender audits Tap2 + receiver ring pin,
derives master/manifest/receipt keys; sender seals file (FSKE, AAD, v2
frames), builds v2 envelope (session-bound, policy digest, manifest MAC),
sends envelope + meta + frames. Receiver stages ciphertext, checks size,
digest, manifest MAC, envelope signature, sender pin, recipient pub key,
session id, policy; pre-verifies every GCM tag with a discard sink; sends
authenticated receipt. Receiver accepts into vault under its own Keystore-
wrapped KeySlot; view enforces policy (time lock/expiry/recipient/views),
verifies tags with the same AAD+FSKE, writes plaintext atomically, then
eagerly destroys the slot on final view. No plaintext key in app-private
files; ciphertext remains as noise after destruction.

## 9. Required API surface (for integration)

Package `com.projectlethe.app.core.v2`:

- `object V2` — constants, `round3`, `aotbcScore(tapMs, motionVar, retries, attestation)`, `lp`, `be32/64`.
- `data class AotbcInput(tapMs: Double, motionVar: Double, retries: Int, attestation: Boolean)` with `score()`.
- `data class TapMessageV2(...)` with `canonV2()`, `verify()`, transport JSON `toJson()`/`fromJson()`.
- `object TapCodecV2` — `signMessage(...)`, `fromJson(...)`, `canonicalResponse(tap1Hash, challenge, receiverId, receiverRing, sessionHex)`, `verifyResponse(...)`.
- `data class SessionKeysV2(masterKey, manifestKey, receiptKey, sessionId)` + `object KeysV2` — `derive(...)`, `chunkKey(masterKey, sessionId, index, total)`, `wiped()`.
- `class LetheDeviceV2(...)` - `bootstrapTap(field, receiverId, aotbc: AotbcInput, sessionId)`, `receiveTap(field, aotbc: AotbcInput)`, `completeHandshake(field, eph, original)` with same result shapes as v1 (`BootstrapResult`, `ReceiveResult`, `CompleteResult`) but v2 keys. AOTBC is mandatory in every v2 tap.
- `data class PolicyV2(...)`, `data class EnvelopeV2(...)`, `object PccpV2` (`policyDigest`, `seal`, `fromJson`, `verifySignature`, `checkIntegrity`, `checkManifestMac`, `selectPolicy`, `enforcePolicy`). `enforcePolicy` re-verifies `policyDigest == SHA256(POLICY || canonical(policySet))` in every overload. Time-lock (`not_before`) is enforced at view time; receipt validates signature/digest/session/recipient/expiry/destruction/max_views and accepts a future `not_before` for later view-time denial.
- `data class FlightV2Result(stats...)`, `object TransferV2` — `sealFile`, `openFile` (atomic temp), `sealBytes`, `openBytes`, `verifyStaged` (discard-sink tag verification), `manifestMac`, `receiptMac`, `verifyReceiptMac`.
- `object TeraV2` — `recordSize=105`, `createRecord(ring, deviceIdentity, counter)`, `parseAndVerify(recordPayload, ring)`, `sign`, `verify`, `increment(counter)`.
- `data class PinVaultState`, `object CoRDe` — PBKDF2 verifier create/classify (pure logic; app layer wires destruction).
- `object IssuerV2` or data-layer `FactoryIssuer` — pinned pub + debug factory seed; `provisionRing`.

Tests must cover ≥20 invariants and ≥20 attacks for v2 including: tamper
AAD/chunk index/reorder/truncate, policy edit, time-lock, multi-policy,
wrong recipient pub, wrong session binding, TERA rollback/replay, FSKE key
separation, manifest MAC forgery, receipt MAC forgery, AOTBC formula cases,
CoRDe classification, transcript domain separation, response transcript
binding, all-zero X25519, malformed frames.
