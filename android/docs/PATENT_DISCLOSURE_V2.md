# LETHE v2 — Invention Disclosure Draft

> **Status: technical disclosure draft for attorney / technology-transfer
> review. This is not legal advice and is not a claim, opinion, or
> representation that any subject matter is patentable.** Claim language below
> is illustrative only and must be drafted/validated by a qualified patent
> practitioner after a prior-art search. No novelty, inventiveness, or
> freedom-to-operate conclusion is asserted. No independent legal
> patentability opinion has been obtained. Prior-art characterisations are at
> the level of the project's own notes and must be checked against the cited
> documents before filing.

## 0. Implementation and evidentiary status (2027-01-01)

This disclosure describes the **implemented LETHE v2 Android product flow**
(app `2.0.0`, versionCode 3), not merely a design. Evidence ladder used in
this document:

| Label | Meaning |
|---|---|
| **Implemented/Checked** | Code exists and is exercised by 85/85 JVM tests (58 v2 core = 26 invariants + 32 attacks; self-test suites 22/30/14; `RealSessionV2Test` 10; `DataV2Test` 7; v1 legacy 7), 39/39 instrumentation tests on an API 34 emulator, and 33/33 Python reference checks; vectors 14/14 byte-identical (816,305 B, SHA-256 `4e109aa6…c053ea`). |
| **Statically/empirically evaluated** | Source audit (`docs/REVIEW_V2_FINAL.md`), lint 0 errors/13 warnings, artifact/DEX inspection (release APK has no factory seed), benchmark harness design. |
| **Specified** | Normative text/design requirement not separately implemented or not hardware-exercised. |
| **Formally verified** | **None.** The Tamarin model in `verification/tamarin/lethe_v2.spthy` is a **DRAFT — NOT MACHINE-CHECKED**; no lemma is proved. |

Key final facts for counsel:

- **Product flow:** fully wired v2, hardware-only Android
  (`AppContainer`, `LetheViewModel`, `NfcScreen`, `DeviceScreen`,
  `TransferScreen`, `VaultScreen`, `SettingsScreen`, `DevScreen`,
  `HomeScreen`). `CeremonyScreen.kt` and `domain/CeremonyRunner.kt` were
  deleted; no single-phone simulation and no peer ring-paste fallback in
  product UI. v1 code is retained only as legacy reference/tests.
- **Six named mechanisms** (all implemented in code; hardware validation
  pending): AOTBC, PCCP, FSKE, TERA, CoRDe, external issuer split.
- **Review fixes implemented:** policy-digest recomputation in every
  `PccpV2.enforcePolicy`; mandatory `meta.aotbc` (no legacy trust-score-only
  path; `trust_score` finite in `[0,1]` and matching recomputed score);
  single designated CoRDe decoy invariant + orphan-slot sweep
  (`destroyAllExceptDecoy`); time-lock accepted at receipt and denied at view
  without consuming/destroying the slot; vault create/ingest enforce
  `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")`;
  CoRDe store fails closed on corrupt state (locked, classify NONE); CoRDe
  classify evaluates both PBKDF2 verifiers unconditionally; UI hides
  decoy/duress markers and package lists while locked/enabled, uses neutral
  logs, keeps PINs in `remember` (not saved state), clears opened cache/
  pending keys/staged ciphertext on lock/duress; release verifier build has
  no factory seed and hides v1 legacy suites requiring factory provisioning;
  `verifyStaged(File)` streams frames. Post-review R1: disabling CoRDe/vault
  lock from Settings requires re-entering the real PIN
  (`LetheViewModel.disableCoRDe`; duress/wrong PIN rejected without disabling
  or unlocking); review updated to PASS. Instrumentation 39/39 was recorded
  before this UI-only R1 change; JVM 85/85 re-run after R1; lint 0 errors;
  release seed scan hits=[].
- **Artifacts:** debug APK 21,045,844 B SHA-256
  `33F821232467D01745132A8539B1ED5546FF82A253107468C770A615AA6AB736`;
  release APK 14,864,391 B SHA-256
  `411642CC66E3AA6B9FEE88081E224C86DE2EB290A8A4C2F20ECD0D5F42DAAC15`.
  Release is verifier-only (no factory seed hex/bytes in DEX) but still
  debug-signed and pins the documented test issuer public key; production
  issuer custody is future work.
- **Known limits (must not be overclaimed):** physical NFC
  NTAG215/TERA/AOTBC/Wi-Fi Direct not yet hardware-validated (two-phone run
  pending); AOTBC is a measured admission gate only, not relay/distance
  proof; TERA clone window; CoRDe is not undetectable if the real PIN is
  coerced and the UI is a research prototype; AndroidKeyStore wrapping level
  not exposed; no physical NAND sanitisation; classical crypto/no PQ; no
  formal verification; Tamarin draft not machine-checked; `viewPackage`
  cooperates with app-private metadata defaults; multi-policy additional
  recipients are selected by core/vault tests though the two-phone primary
  policy binds the peer ring key.

## 1. Title

**Policy-Bound, Tap-Authenticated Offline File Transfer with Per-Chunk Key
Evolution, Ring-Counter Attestation, and Coercion-Resistant Decryption**

(Short title: "LETHE v2 — ring-anchored policy-bound offline transfer".)

## 2. Technical field

Computer security; cryptographic protocols; short-range wireless/NFC
authentication; secure data storage and deletion on mobile devices;
coercion-resistant access control.

## 3. Background problem

Offline or infrastructure-free file transfer between personal devices (for
example via NFC-bootstrapped local links) faces a combined problem:

1. **Identity without a server.** Devices must authenticate each other
   without accounts, cloud key directories, or a CA session; a physical tag
   ("ring") can carry a public identity but is copyable.
2. **Transcript and context binding.** Signed handshake messages must be
   domain-separated and length-delimited; encrypted chunks must be bound to
   session, sender, receiver, file, policy and position, or ciphertext can be
   reordered, replayed or transplanted.
3. **Policy that travels with data.** View limits, time locks, expiry and
   recipient identity must be integrity-protected and bound to the
   cryptographic context, not merely stored as mutable metadata.
4. **Deletion that is meaningful on flash.** Physical overwrite on NAND is
   unreliable; deleting a non-exportable wrapping key ("crypto-erase") is the
   practical primitive, and deletion timing (eager vs lazy) matters.
5. **Admission and coercion.** A tap-based admission score can gate
   acceptance without entering key derivation; a user may be coerced to
   reveal a PIN, motivating a duress branch that destroys real keys and opens
   a decoy.
6. **Factory trust split.** The issuer private key should not ship in
   verifier devices; verifiers should pin only the issuer public key.

Prior prototypes (including the project's v1 and the cited related work)
addressed parts of this but left gaps: raw concatenated transcripts, empty
AEAD AAD, unkeyed manifests, random per-frame nonces, no per-chunk keys,
app-layer-only policy/handshake binding, caller-supplied admission scores,
and no ring-counter or duress mechanism. LETHE v2 implements the construction
below in a wired Android flow, with deterministic tests and emulator
instrumentation as evidence; physical hardware validation and formal
verification remain open.

## 4. Summary of the invention

A protocol and system ("LETHE v2") in which:

- a **factory issuer** signs a 128-byte ring binding an owner id, an Ed25519
  device public key and a recovery hash; verifier builds pin only the issuer
  public key and carry no factory private seed (debug builds carry a
  documented public test seed for factory provisioning; `tools/issuer_cli.py`
  models the offline production factory);
- two devices perform a **two-tap handshake** using domain-separated,
  length-prefixed canonical transcripts and a **full-transcript challenge
  response** (Tap2 signs a hash of Tap1 plus challenge, receiver id, receiver
  ring and session id);
- an **admission gate (AOTBC)** requires a measured `meta.aotbc` object,
  recomputes a score from signed tap duration, motion variance, retries and
  attestation, checks `trust_score` is in `[0,1]` and matches the recomputed
  score, fails closed below 0.7, and is excluded from key derivation;
- a **key schedule** derives master, manifest and receipt keys by
  HKDF-SHA256 with a session-id salt and distinct domain strings, and derives
  a **per-chunk key (FSKE)** from `masterKey`, session id, chunk index and
  total chunk count;
- each chunk is sealed with AES-256-GCM under its FSKE key, a deterministic
  nonce (`sessionId[0..3] ‖ BE32(index) ‖ BE32(0)`), and a 164-byte **AAD**
  binding session, sender and receiver public keys, a policy-set digest, a
  filename hash, index and total;
- a **PCCP envelope** signs a canonical multi-policy set (view limit, time
  lock, expiry, recipient public key/label, destruction mode) together with
  session id, ciphertext digest, manifest MAC, size and chunk count; every
  policy enforcement path recomputes and checks the policy digest against the
  signed `policy_digest`, and that digest is bound into every chunk AAD;
- a **keyed manifest MAC** and **receipt MAC** authenticate the complete
  flight and its acknowledgement; opening uses a streaming pre-verification
  pass with a discard sink and atomic temp-file rename;
- a **TERA record** on the same NFC tag carries a device-signed monotonic
  counter bound to the ring hash; owner self-attestation requires equality
  with a local counter, peer pinning requires non-decreasing counters;
- a **CoRDe** PIN vault classifies real/duress PINs with constant-work
  evaluation of both PBKDF2 verifiers; the duress branch destroys all real
  package keyslots except the single pre-designated decoy (including orphan
  slots) and opens the decoy without releasing real keys; corrupt vault state
  fails closed;
- a **vault** wraps each package key in an AndroidKeyStore AES key and
  destroys it on the final permitted view (crypto-erase); a signed
  time-lock policy is accepted/staged at receipt and enforced at view without
  consuming or destroying the slot before the lock time.

## 5. Detailed embodiments (mapped to the nine phases)

### 5.1 Phase 1 — Provisioning and factory split

- Issuer generates Ed25519 keypair offline (`tools/issuer_cli.py init`).
- Device exports `owner_id(16) ‖ device_pub(32) ‖ recovery_code`; issuer
  signs `owner_id ‖ device_pub ‖ SHA256(recovery_code)[:16]`; ring is
  `owner_id ‖ device_pub ‖ recovery_hash(16) ‖ issuer_sig(64)`.
- Verifier pins issuer public key only (`BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX`,
  `IssuerV2.PINNED_PUBLIC_KEY_HEX`). Debug factory builds
  (`LETHE_FACTORY_MODE=true`) carry the documented non-production test seed;
  release builds (`false`, empty seed) are verifier-only, contain no factory
  seed bytes/hex, refuse provisioning and import factory-provisioned 128-byte
  ring images. The vector-fixture issuer is a separate test-only key, not the
  debug factory key and not pinned by verifiers.
- TERA record (`application/vnd.lethe.tera`, 105 B) is written as a second
  NDEF record with `counter=0`, signed by the device key (`NfcRing.writeV2`).
  Two-record NDEF read/write is implemented; physical NTAG215 write/read
  validation is pending.

### 5.2 Phase 2 — Tap1

- Sender generates ephemeral X25519 keypair, 16-byte nonce, 32-byte
  challenge, 16-byte session id, measured AOTBC inputs; builds `meta`
  (sender, receiver, session, ts, trust_score, mandatory aotbc); signs
  `canonV2`:
  `"LETHE-TAP-v2" ‖ 0x00 ‖ LP(tag) ‖ LP(sender_id) ‖ ring(128) ‖ eph(32) ‖
  nonce(16) ‖ challenge(32) ‖ LP(PythonJson(meta)) ‖ [response(64)]`.
- Embodiment variants: different hash/signature algorithms; the length-prefix
  and domain-tag structure is the essential feature, not a specific curve.

### 5.3 Phase 3 — Audit/admission

- Order: issuer seal → device signature → `|now − ts| ≤ 60` → 128-entry FIFO
  nonce memory → addressing/sender labels → AOTBC gate → remember nonce.
- AOTBC: `score = round3(0.20·s_dur + 0.20·s_mot + 0.20·s_ret + 0.40·s_att)`
  with `s_dur` plateau 80–1500 ms and linear falloff /3000, `s_mot =
  1/(1+4·motion_var)`, `s_ret = max(0, 1−0.15·retries)`, `s_att ∈ {0,1}`.
  `meta.aotbc` is mandatory; unknown/missing fields fail closed; recompute and
  require `|score − trust_score| < 0.0005`, `trust_score` finite in `[0,1]`,
  reject `trust_score < 0.7`. Score never enters HKDF.
- Variant: `attestation` is set false when the tag lacks a valid TERA record,
  capping the score at 0.6 (hardware-flow rule, spec §6; `NfcScreen` requires
  a valid TERA read before pinning).

### 5.4 Phase 4 — Tap2 full-transcript response

- Receiver computes `tap1Hash32 = SHA256(canonV2(tap1))`, signs
  `"LETHE-RESPONSE-v2" ‖ 0x00 ‖ tap1Hash32 ‖ challenge(32) ‖
  LP(receiver_id) ‖ receiver_ring(128) ‖ LP(session_hex)`.
- Tap2 carries `response` inside its own `canonV2` and its own signature.
- Sender verifies response under `tap2.ring.device_pub` after checking
  session, challenge, receiver/peer labels and auditing Tap2.

### 5.5 Phase 5 — Key schedule

- `shared = X25519(eph_priv, peer_eph_pub)` with zero peer/shared rejection.
- `masterKey = HKDF-SHA256(shared, salt=sessionId16, info="LETHE:v2:master")`.
- `manifestKey = HKDF(masterKey, sessionId16, "LETHE:v2:manifest")`;
  `receiptKey = HKDF(masterKey, sessionId16, "LETHE:v2:receipt")`.
- `chunkKey_i = HKDF(masterKey, sessionId16, "LETHE:v2:FSKE" ‖ BE32(i) ‖
  BE32(totalChunks))`.
- Shared secret wiped after derive; ephemeral private wiped in `finally`;
  chunk keys wiped after each use. Vault create/ingest re-derive and check
  `manifestKey` from `masterKey`/`sessionId` (instrumentation finding fixed).

### 5.6 Phase 6 — FSKE sealed flight

- Frame: `0x02 ‖ nonce_i(12) ‖ BE32(len(sealed_i)) ‖ sealed_i`;
  `sealed_i = AES-256-GCM(chunkKey_i, nonce_i, plaintext_i, AAD_i)`.
- `nonce_i = sessionId16[0..3] ‖ BE32(i) ‖ BE32(0)`.
- `AAD_i = "LETHE:v2:AAD" ‖ sessionId16 ‖ sender_pub(32) ‖ receiver_pub(32)
  ‖ policyDigest32 ‖ SHA256(UTF8(filename)) ‖ BE32(i) ‖ BE32(totalChunks)`.
- 64 KiB chunks; non-final chunks exactly 64 KiB, final 1..64 KiB; exact
  frame count; trailing bytes rejected.
- Manifest: `HMAC-SHA256(manifestKey, "LETHE:v2:manifest" ‖ sessionId16 ‖
  BE64(ciphertextSize) ‖ BE32(totalChunks) ‖ SHA256(frames))`.
- Receipt: `HMAC-SHA256(receiptKey, "LETHE:v2:receipt" ‖ sessionId16 ‖
  UTF8(manifestMacHex) ‖ BE64(ciphertextSize))`.
- Receiver pre-verifies every GCM tag with a discard sink (streaming
  `verifyStaged(File)`) before sending the receipt ACK; sender verifies the
  receipt MAC.

### 5.7 Phase 7 — PCCP envelope

- `policySet = {"policy": policy, "policies": [...]}`; each policy has
  `max_views`, `not_before`, `expires_at`, `recipient`, `recipient_pub`
  (hex device key or `"*"`), `destruction`, `note`.
- `policyDigest = SHA256("LETHE:v2:policy" ‖ PythonJson(policySet))`.
- Envelope unsigned map: version, filename, sender_pub, session_id,
  policy_digest, integrity_hash (`sha256:<hex>`), manifest_mac,
  ciphertext_size, chunk_count, policy, policies; signed bytes
  `"LETHE:PCCP:v2" ‖ 0x00 ‖ PythonJson(unsignedMap)`; signature
  `ed25519:<hex>`.
- Enforcement order: signature → recompute/compare `policy_digest` → session
  binding → first matching policy (pub or `"*"`+label) → `max_views ≥ 1` →
  `not_before` → `expires_at` → `destruction == "cryptographic_erasure"`.
  Time-lock: receipt/accept accepts a future `not_before` (staged), view-time
  enforcement denies "policy not yet valid (time-locked)" without consuming
  or destroying the slot; expired signed policies destroy the slot.
- Embodiment: view counters stored in an encrypted KeySlot; final view
  deletes the Keystore wrapping key (crypto-erase). The two-phone UI binds the
  primary policy to the pinned peer ring key; additional recipient policies
  are created/signed/selected in core and vault tests.

### 5.8 Phase 8 — Link and receiver staging

- Framed TCP (`type(4) ‖ len(4) ‖ payload`, max 2 MiB): HELLO/READY hints,
  TAP, ENVELOPE, FLIGHT_META, FLIGHT_CHUNK, ACK, ERROR.
- Receiver stages ciphertext; checks size, digest, manifest MAC, envelope
  signature, sender pin, recipient pub, session id and policy; runs
  `verifyStaged` (discard sink, streaming) over every GCM tag; sends
  authenticated receipt; accepts under its own Keystore-wrapped KeySlot.
  Tampered flights delete the staged ciphertext before ACK.
- Opening writes to a random temp sibling and atomically renames only after
  every tag and length check passes; temp is deleted on any failure.

### 5.9 Phase 9 — View, erasure, TERA, CoRDe

- View: enforce policy with `now`, unwrap KeySlot, increment/persist view
  counter before releasing key, decrypt with same AAD+FSKE, atomic write,
  eagerly destroy slot on final view. Signature, peer binding, digest,
  session and manifest MAC are checked before any destructive cleanup;
  tampered/unsigned expiry cannot trigger slot deletion.
- TERA: record `0x02 ‖ owner_id(16) ‖ SHA256(ring)[:16] ‖ counter(8 BE) ‖
  Sig_device("LETHE:TERA:v2" ‖ 0x00 ‖ version ‖ owner ‖ ring_hash ‖
  counter)`. Owner self-attest: verify issuer seal, owner/ring-hash binding,
  signature, `counter == localCounter`, increment, sign, write, read back,
  update local counter. Peer pin: verify, require `counter ≥ lastSeen`.
- CoRDe: `PinVerifier{salt16, iterations, hash32}` via PBKDF2-HMAC-SHA256
  (120 000 default), constant-time compare, **both verifiers evaluated
  unconditionally** (DURESS preferred if both match); DURESS destroys every
  real KeySlot except the single designated decoy id (including orphan slot
  files, confirming each deletion), opens the decoy package, never reveals
  real keys; UI hides decoy/duress markers and shows the decoy as the ordinary
  vault; corrupt state fails closed (locked, classify NONE); lock/duress
  scrubs opened cache, pending keys and staged ciphertext. Disabled by
  default; explicit setup required.

## 6. Novelty / delta vs cited prior art (to be validated)

| Prior art | What it discloses (per project notes; verify) | Delta proposed here |
|---|---|---|
| Maarouf 2024 (LETHE precursor) | Tap-mediated offline transfer, ring identity, PCCP, lazy KeySlot, AOTBC placeholder | v2-specific combination: domain-separated transcript + full-transcript response, FSKE per-chunk keys with AAD binding, keyed manifest/receipt, TERA counter record, CoRDe duress logic, external issuer split |
| Darwish 2026 | (verify) proximity/transfer security | The specific binding of policy digest + session + both public keys + filename hash + index/total into chunk AAD, and counter-attested tag admission |
| Ember 2026 | (verify) ephemeral/offline sharing | Ring-anchored identity with issuer split plus crypto-erase vault and duress branch |
| AirDrop / Quick Share | Proximity transfer, link encryption, account/cloud-assisted discovery | Offline, no-account, policy-bound flight with explicit AAD/FSKE/manifest and ring-counter attestation; not a relay/distance proof |
| Signal | E2E messaging, authenticated key exchange, disappearing messages | File-centric tap handshake with NFC ring pin, policy envelope bound to AEAD context, TERA counter, CoRDe decoy vault |

**Candidate inventive concepts (for attorney assessment, not assertions):**

1. Binding a signed multi-policy/time-lock envelope's policy-set digest and
   session id into *every* AEAD chunk's AAD together with sender/receiver
   keys, filename hash, index and total, where each chunk has a distinct
   HKDF-derived key and deterministic nonce derived from the session id and
   index, and where every policy enforcement path recomputes the policy
   digest.
2. A two-record NDEF tag layout in which the second record is a device-signed
   monotonic counter over the ring hash, with owner-equality self-attestation
   and peer non-decreasing pinning, and where absence/invalidity of the
   record caps an admission score below threshold.
3. A coercion-resistant branch that, on a duress PIN (classified with
   constant-work evaluation of both verifiers), destroys real
   Keystore-wrapped package keys except a single designated decoy (including
   orphan keyslots) and opens the decoy while keeping the real vault
   unreadable, combined with a threshold admission gate excluded from key
   derivation.
4. A full-transcript challenge response in which the responder signs a hash
   of the entire canonical initiator transcript plus challenge, receiver id,
   receiver ring and session id, and the initiator's second tap carries that
   response inside its own signed transcript.

## 7. Illustrative claims (draft only; not legal claims)

**Independent claim 1 (method).** A computer-implemented method for
transferring a file between a sender device and a receiver device, comprising:
generating, by the sender device, an ephemeral key pair, a nonce, a challenge
and a session identifier; forming a first signed transcript comprising a
domain identifier, a length-delimited tag, a sender identifier, a ring image
binding an issuer-attested device public key, the ephemeral public key, the
nonce, the challenge, a canonical encoding of metadata, and optionally a
challenge response; receiving, by the receiver device, the first transcript,
verifying an issuer signature on the ring image and a device signature on the
first transcript, and forming a response signature over a canonical byte
string comprising a response domain identifier, a hash of the first signed
transcript, the challenge, a receiver identifier, a receiver ring image and
the session identifier; forming a second signed transcript carrying the
response signature; deriving, by each device, a shared secret from an
ephemeral key agreement, a master key using a key derivation function with
the session identifier as salt and a first domain string as info, a manifest
key and a receipt key using further domain strings, and a per-chunk key for
each chunk index using a per-chunk domain string together with the chunk
index and total chunk count; sealing each plaintext chunk with an
authenticated encryption algorithm under the respective per-chunk key, a
deterministic nonce derived from the session identifier and the chunk index,
and associated data comprising the session identifier, the sender public key,
the receiver public key, a digest of a policy set, a hash of a filename, the
chunk index and the total chunk count; forming a policy envelope comprising
the policy set and a signature over a canonical encoding thereof, the
envelope binding the session identifier, a ciphertext digest, a manifest
message authentication code, a ciphertext size and a chunk count; forming the
manifest message authentication code over the ciphertext digest, size and
chunk count with the manifest key; transmitting the envelope and chunks;
verifying, by the receiver, the envelope signature, a recomputed policy-set
digest, the session binding, the policy predicates, the manifest message
authentication code, and each chunk authentication tag before releasing
plaintext; and destroying a per-package wrapping key upon a final permitted
view.

**Dependent claim 2.** Wherein the policy set comprises a primary policy and
a list of additional policies, and enforcement selects the first policy whose
cryptographic recipient public key matches a viewer public key or whose
wildcard recipient matches a viewer label.

**Dependent claim 3.** Wherein the policy predicates comprise a maximum view
count, a not-before time, an expiry time, and a destruction mode that must
equal cryptographic erasure; and wherein a future not-before time is accepted
at receipt and enforced at view without consuming a view or destroying the
keyslot.

**Dependent claim 4.** Wherein the deterministic nonce consists of the first
four bytes of the session identifier, a big-endian 32-bit chunk index, and
four zero bytes.

**Dependent claim 5.** Wherein the associated data has the exact byte layout
of `"LETHE:v2:AAD"` followed by session identifier (16), sender public key
(32), receiver public key (32), policy digest (32), filename hash (32),
big-endian chunk index (4) and total chunk count (4).

**Dependent claim 6.** Wherein a second NDEF MIME record on the ring tag
comprises a version, owner identifier, ring hash prefix, monotonic counter
and device signature over a domain-separated preimage; and wherein owner
self-attestation requires the counter to equal a locally stored counter and
increments it, while peer pinning requires the counter to be greater than or
equal to a last-seen counter.

**Dependent claim 7.** Wherein the admission score is recomputed from signed
tap duration, motion variance, retry count and attestation flag, compared to
a signed trust score within a tolerance, rejected below a threshold, and
excluded from the key derivation; wherein the metadata is mandatory; and
wherein absence of a valid attestation record caps the score below the
threshold.

**Dependent claim 8.** Wherein a PIN vault stores PBKDF2-HMAC-SHA256
verifiers for a real PIN and a duress PIN, evaluates both verifiers
unconditionally, classifies the duress PIN with priority over the real PIN,
and on duress destroys every real package keyslot except a single designated
decoy including orphan keyslots, and opens the decoy package without
releasing real keys.

**Dependent claim 9.** Wherein verification of the flight comprises a
pre-acceptance pass decrypting every chunk to a discard sink from a streamed
file, and opening comprises writing decrypted chunks to a temporary sibling
file, verifying all authentication tags and length constraints, and
atomically renaming the temporary file only on success.

**Dependent claim 10.** Wherein a factory issuer private key is held offline
and verifier builds contain only the issuer public key and no factory private
seed, the ring image being 128 bytes with a 64-byte issuer signature over the
owner id, device public key and recovery hash.

## 8. Enablement references (code and spec)

- `docs/PROTOCOL_V2.md` §§1–9: normative formats, constants, audit order,
  policy enforcement, TERA, CoRDe, link flow.
- `core/v2/V2.kt` (`aotbcScore`, `CanonicalJsonV2`, domain constants),
  `TapV2.kt` (`canonV2`, `canonicalResponse`), `KeysV2.kt` (`derive`,
  `chunkKey`, `IssuerV2`), `HandshakeV2.kt` (`LetheDeviceV2`),
  `PolicyV2.kt` (`PccpV2`, `EnvelopeV2`), `TransferV2.kt` (`sealFile`,
  `openFile`, `verifyStaged`, `manifestMac`, `receiptMac`), `TeraV2.kt`,
  `CoRDe.kt`.
- Data/link/UI enablement: `data/PocIssuer.kt`, `RingStore.kt`,
  `NfcRing.kt`, `TeraStore.kt`, `AotbcCollector.kt`, `CoRDeStore.kt`,
  `VaultStoreV2.kt`, `SealedKeySlotStore.kt`, `IdentityStore.kt`,
  `KeystoreCrypto.kt`; `link/RealSessionV2.kt`; `ui/AppContainer`/
  `LetheViewModel`/`NfcScreen`/`DeviceScreen`/`TransferScreen`/`VaultScreen`/
  `SettingsScreen`/`DevScreen`/`HomeScreen`.
- `tools/reference_v2.py`, `tools/generate_v2_vectors.py`,
  `tools/check_v2_reference.py`, `tools/issuer_cli.py`,
  `tools/factory_test_key.json`.
- Tests/evidence: `V2ProtocolTest.kt` (26 invariants, 32 attacks),
  `V2SelfTestTest.kt` (22/30/14), `RealSessionV2Test.kt` (10), `DataV2Test.kt`
  (7), instrumentation 39/39 (v2 data 7, v2 vault 15, loopback 1, Keystore 4,
  v1 12); vectors `tools/vectors/lethe_v2_vectors.json` (816,305 B SHA-256
  `4e109aa6…c053ea`); `docs/test-results/`; `docs/REVIEW_V2_FINAL.md`.
- v1 context: `docs/PROTOCOL.md`, `docs/SECURITY.md`, `docs/STATUS.md`.
- Verification draft: `verification/tamarin/lethe_v2.spthy` +
  `README.md` (**DRAFT — NOT MACHINE-CHECKED**).

## 9. Prior-art risks and mitigation

1. **Authenticated encryption with AAD and per-chunk keys is well known**
   (TLS, age, chunked AEAD). The likely distinguishing combination is the
   *specific* AAD tuple (session + both device keys + policy digest + filename
   hash + index + total) tied to a signed multi-policy envelope and ring
   identity — counsel should assess whether this is merely an obvious
   application of known AEAD practice.
2. **NDEF records with counters** exist in anti-cloning/rollback literature
   and NFC tag authentication. The delta is the two-record layout, device-key
   signature over ring hash + counter, owner-equality vs peer-monotonic
   rules, and coupling to an admission score threshold.
3. **Duress PIN / decoy vaults** are known (e.g., plausible-deniability
   storage). The delta is the specific combination with Keystore-wrapped
   per-package keyslot destruction, single-designated-decoy invariant/orphan
   sweep, constant-work classification and policy-bound flight; avoid
   claiming duress PINs per se.
4. **Domain-separated transcripts and full-transcript challenge responses**
   are standard practice (SIGMA, Noise, TLS 1.3). Claiming them alone is
   risky; treat them as dependent features of the overall construction.
5. **Prior publication risk.** The v1 docs, STATUS, and any public repo
   commits may count as prior disclosure of v1 features. v2-specific
   features should be documented with dates and kept confidential until a
   provisional filing if patent protection is pursued.
6. **Open-source/publication tension.** Conference submission/arXiv before
   filing can destroy novelty in many jurisdictions. File a provisional (or
   at least complete an inventor disclosure and attorney review) **before**
   arXiv/paper submission, and check employer/university IP obligations.

## 10. Filing strategy note

- Prepare an inventor disclosure listing the four candidate concepts in §6
  and the specific v2 code/spec versions (commit hash) with dates.
- Conduct a prior-art search covering: chunked AEAD with AAD policy binding;
  NFC ring/tag rollback counters; duress PIN/decoy storage; offline
  proximity transfer; LETHE v1 and cited works (Maarouf 2024, Darwish 2026,
  Ember 2026, AirDrop/Quick Share, Signal).
- Consider a **provisional application before arXiv/conference submission**
  to secure a priority date; a provisional is not examined and does not
  itself create enforceable rights, but establishes a filing date. Follow
  with a non-provisional/PCT within 12 months if the prior-art search is
  favourable.
- Keep claim 1 focused on the concrete combination (policy-digest + session
  + key binding in per-chunk AAD with FSKE/deterministic nonce; full-transcript
  response; ring-counter TERA; duress branch) and use dependent claims for
  variants; do not rely on "unhackable" or absolute security language.
- Record inventorship (who contributed which mechanism) and check
  ownership/assignment (institution/employer) before filing.
- Do not publish v2-specific implementation details, this disclosure, or the
  paper until counsel confirms the filing date is secured.

## 11. Disclaimer

This document is a technical disclosure draft prepared to support attorney
review. It does not constitute legal advice, a patentability opinion, or a
claim of novelty. No independent legal patentability opinion has been
obtained. Any filing, claim scope, or strategy decision must be made by a
qualified patent professional after a formal prior-art search.
