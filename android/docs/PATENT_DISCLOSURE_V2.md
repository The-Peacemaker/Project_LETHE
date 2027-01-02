> **Final remediation update (2027-01-02):** the remaining SRS/SDD/Report gaps were implemented in code where technically real after the audit/claims rewrite: v3 FSKE ratchet schedule (`fske_ratchet_v3`, v2 wire/vectors preserved), replay-cache freshness/fail-closed hardening, AOTBC hard gates plus signed weak-tap extra verification round bound into v3 keys, per-tap signed TERA binding with pinned/monotonic peer counters, signed issuer revocation list Kotlin core + Android store/import + offline `revoke`/`recover` CLI, CoRDe reserved-package validation and auto-open after confirmed key destruction, release issuer trust-anchor split (`8fe343fc...9f44`, no release private seed stored), release TEE/StrongBox Ed25519 policy + app-level biometric/device-credential signing gate, `FLAG_SECURE`, and eager plaintext-cache clearing. Final evidence: **146/146 JVM, 63/63 API-34 emulator instrumentation, lint 0 errors, Python v2 33/33, v3 10/10, revocation 130/130**; debug/release APK hashes in [TESTING.md](TESTING.md), authoritative status and remaining limits in [STATUS.md](STATUS.md). Where this document still describes pre-remediation gaps (e.g. no v3 ratchet, no FLAG_SECURE, release pins test issuer key, no recovery flow, decoy not auto-opened), **STATUS.md supersedes it**.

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
- **Design elements (NOT asserted as novel mechanisms; audit found low/uncertain
  novelty):** AOTBC, PCCP, per-chunk HKDF subkeys (wire domain `FSKE`), TERA,
  CoRDe, debug-factory/release-verifier split. All are combinations of known
  art plus specific byte layouts/application rules; hardware validation is
  pending. See §6.
- **Review fixes implemented (pre-audit remediation; not a novelty basis):**
  policy-digest recomputation in every `PccpV2.enforcePolicy`; mandatory
  `meta.aotbc` (no legacy trust-score-only path; `trust_score` finite in
  `[0,1]` and matching recomputed score); single designated CoRDe decoy
  invariant + orphan `.slot` sweep (`destroyAllExceptDecoy`); time-lock
  accepted at receipt and denied at view without consuming/destroying the
  slot; vault create/ingest enforce
  `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")`;
  CoRDe store fails closed on corrupt state (locked, classify NONE); CoRDe
  classify evaluates both PBKDF2 verifiers unconditionally; PINs kept in
  `remember` (not saved state), clears opened cache/pending keys/staged
  ciphertext on lock/duress; release verifier build has no factory seed and
  hides v1 legacy suites requiring factory provisioning; `verifyStaged(File)`
  streams frames. Post-review R1: disabling CoRDe/vault lock from Settings
  requires re-entering the real PIN (`LetheViewModel.disableCoRDe`).
  **Audit corrections:** the review was internal AI-assisted (same model
  family), not independent; UI privacy was incomplete at audit (Home locked
  package leak, static copy/logs/Dev gating, no package-list-while-locked);
  instrumentation 39/39 predates R1 and is emulator-only. See
  [AUDIT_SUMMARY_V2.md](AUDIT_SUMMARY_V2.md) and STATUS/TESTING.
- **Artifacts (baseline 2027-01-01; final post-remediation hashes in
  STATUS/TESTING):** debug APK 21,045,844 B SHA-256
  `228C47027C9A1A5A8AFA81FD4B7833458E684464ED6897AADB2A177CD581BAA2`;
  release APK 14,864,387 B SHA-256
  `A56C31BF6ED88A7775406D082A90EC3C05BF5F98A2A3C33E4CE39B7DC2D4356C`.
  Release omits the factory seed but assets contain committed public v1/v2
  vector-fixture test seeds; it is debug-signed and pins a public test issuer
  key whose private seed is public in the repo — **anyone can mint POC rings
  accepted by the release verifier; it is not a trust anchor.** No
  HSM/offline custody/production key rotation is implemented.
- **Known limits (must not be overclaimed; audit-confirmed):** physical NFC
  NTAG215/TERA/AOTBC/Wi-Fi Direct not hardware-validated (two-phone run
  pending); AOTBC is a **sender-reported heuristic**, spoofable by a
  key-owning peer, arbitrary uncalibrated weights, not a relay/distance or
  admission security control; TERA is device-self-signed with TOFU first
  contact and equal counters accepted (not clone-proof); CoRDe is procedural
  and not undetectable (static copy/logs/Dev limits; real PIN coercion
  defeats it; no study); the key schedule is **not forward-secret**
  (masterKey retained wrapped in KeySlot); "time-lock" is app-enforced view
  paste, not cryptographic; erasure is crypto-erase style (wrapping-key
  deletion) with the decrypted viewer copy remaining in app cache until
  cleared, not plaintext erasure/NIST; AndroidKeyStore wrapping level not
  exposed; classical crypto/no PQ; no formal verification; Tamarin draft not
  machine-checked; `viewPackage` cooperates with app-private metadata
  defaults; multi-policy additional recipients are selected by core/vault
  tests though the two-phone primary policy binds the peer ring key.

## 1. Title

**Policy-Bound, Tap-Authenticated Offline File Transfer with Per-Chunk HKDF
Subkeys, Signed Ring-Counter Rollback Evidence, and a Procedural Duress-PIN
Decoy Branch**

(Short title: "LETHE v2 — ring-anchored policy-bound offline transfer".
**Novelty note:** audit verdict is low novel delta; this title describes the
implementation, not an assertion of patentable novelty.)

## 2. Technical field

Computer security; cryptographic protocols; short-range wireless/NFC
authentication; secure data storage and key deletion on mobile devices;
duress/decoy access control (procedural).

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
5. **Admission and coercion.** A sender-reported tap heuristic can gate
   acceptance without entering key derivation (not a security control); a
   user may be coerced to reveal a PIN, motivating a procedural duress branch
   that destroys real keys and exposes a decoy.
6. **Factory build split.** The issuer seed should not ship in verifier
   devices; verifiers pin the issuer public key (in this POC that pinned key
   derives from a public test seed and is not a trust anchor).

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
  device public key and a recovery hash; verifier builds pin a 32-byte issuer
  public key and carry no factory private seed (debug builds carry a
  documented public test seed; `tools/issuer_cli.py` models an offline
  factory CLI). **Not a trust anchor in this POC:** the pinned public key
  derives from the public test seed; no HSM/custody/rotation is implemented;
- two devices perform a **two-tap handshake** using domain-separated,
  length-prefixed canonical transcripts and a **full-transcript challenge
  response** (Tap2 signs a hash of Tap1 plus challenge, receiver id, receiver
  ring and session id);
- an **AOTBC heuristic** requires a signed `meta.aotbc` object, recomputes a
  score from sender-reported tap duration, motion variance, retries and an
  attestation boolean, checks `trust_score` is in `[0,1]` and matches the
  recomputed score, fails closed below 0.7, and is excluded from key
  derivation. **It is a sender-reported heuristic, not a security control:**
  the receiver does not compare it to its own measurement; weights are
  arbitrary/uncalibrated; spoofable by a peer owning its key;
- a **key schedule** derives master, manifest and receipt keys by
  HKDF-SHA256 with a session-id salt and distinct domain strings, and derives
  a **per-chunk HKDF subkey** (wire domain `LETHE:v2:FSKE`) from `masterKey`,
  session id, chunk index and total chunk count. **Not forward-secret:** no
  ratchet; `masterKey` is retained wrapped in the KeySlot until erasure;
  compromise of `masterKey` decrypts all chunks;
- each chunk is sealed with AES-256-GCM under its per-chunk key, a
  deterministic nonce (`sessionId[0..3] ‖ BE32(index) ‖ BE32(0)`), and a
  164-byte **AAD** binding session, sender and receiver public keys, a
  policy-set digest, a filename hash, index and total;
- a **PCCP envelope** signs a canonical multi-policy set (view limit,
  not-before predicate, expiry, recipient public key/label, destruction mode)
  together with session id, ciphertext digest, manifest MAC, size and chunk
  count; every policy enforcement path recomputes and checks the policy
  digest against the signed `policy_digest`, and that digest is bound into
  every chunk AAD. Standard signed-metadata + AAD composition; `"*"` + label
  is label-only; `not_before` is an app-enforced view gate, not cryptographic
  time-lock; additional recipient policies are core/vault-tested only;
- a **keyed manifest MAC** and **receipt MAC** authenticate the complete
  flight and its acknowledgement; opening uses a streaming pre-verification
  pass with a discard sink and atomic temp-file rename;
- a **TERA record** on the same NFC tag carries a device-signed counter bound
  to the ring hash; owner self-attestation requires equality with a local
  counter, peer pinning rejects lower counters. **Not clone-proof:** first
  contact is TOFU; equal counters are accepted; simultaneous clone at the
  current counter passes; counters are plain SharedPreferences; device-signed
  (not issuer-signed); rewritable tag;
- a **CoRDe** PIN vault classifies real/duress PINs with constant-work
  evaluation of both PBKDF2 verifiers; the duress branch destroys all real
  package keyslots except the single pre-designated decoy (including orphan
  `.slot` files) and **exposes/filters the UI to only the decoy (does not
  auto-open it)** without releasing real keys; corrupt vault state fails
  closed. Procedural only; not undetectable; real-PIN coercion defeats it;
- a **vault** wraps each package key in an AndroidKeyStore AES key and
  destroys it on the final permitted view (crypto-erase style). **Not
  plaintext erasure:** the decrypted viewer copy remains in app cache until
  cleared; no NIST SP 800-88 / physical sanitisation claim. A signed
  not-before predicate is accepted/staged at receipt and applied at view
  without consuming or destroying the slot before the predicate time; this is
  an app-enforced view gate, not a cryptographic time-lock (the receiver
  holds the key before not-before).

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
  ring images. **Audit correction:** the pinned public key derives from that
  public test seed, so anyone can mint rings the POC accepts — the issuer seal
  is not a trust anchor. Release assets still contain committed public v1/v2
  vector-fixture test seeds (separate, unpinned). No HSM/offline custody or
  production key rotation is implemented; the release is debug-signed.
- TERA record (`application/vnd.lethe.tera`, 105 B) is written as a second
  NDEF record with `counter=0`, signed by the device key (`NfcRing.writeV2`).
  Two-record NDEF read/write is implemented; physical NTAG215 write/read
  validation is pending.

### 5.2 Phase 2 — Tap1

- Sender generates ephemeral X25519 keypair, 16-byte nonce, 32-byte
  challenge, 16-byte session id, sender-reported AOTBC heuristic inputs; builds `meta`
  (sender, receiver, session, ts, trust_score, mandatory aotbc); signs
  `canonV2`:
  `"LETHE-TAP-v2" ‖ 0x00 ‖ LP(tag) ‖ LP(sender_id) ‖ ring(128) ‖ eph(32) ‖
  nonce(16) ‖ challenge(32) ‖ LP(PythonJson(meta)) ‖ [response(64)]`.
- Embodiment variants: different hash/signature algorithms; the length-prefix
  and domain-tag structure is the essential feature, not a specific curve.

### 5.3 Phase 3 — Audit/admission

- Order: issuer seal → device signature → `|now − ts| ≤ 60` → 128-entry FIFO
  nonce memory → addressing/sender labels → AOTBC gate → remember nonce.
- AOTBC (sender-reported heuristic): `score = round3(0.20·s_dur +
  0.20·s_mot + 0.20·s_ret + 0.40·s_att)` with `s_dur` plateau 80–1500 ms and
  linear falloff /3000, `s_mot = 1/(1+4·motion_var)`, `s_ret = max(0,
  1−0.15·retries)`, `s_att ∈ {0,1}`. `meta.aotbc` is mandatory;
  unknown/missing fields fail closed; recompute and require
  `|score − trust_score| < 0.0005`, `trust_score` finite in `[0,1]`, reject
  `trust_score < 0.7`. Score never enters HKDF. **Heuristic only:** inputs
  are self-reported/signed by the sender; receiver checks only formula
  consistency; spoofable by a key-owning peer; weights/threshold arbitrary;
  one bad component can pass; no calibration.
- Variant/actual behavior: the hardware UI requires a valid TERA record and
  aborts/throws the NFC read when it is missing/invalid; there is **no**
  `attestation=false → score ≤ 0.6` code path. Core `audit` trusts the signed
  `attestation` boolean and does not consult TERA; TERA is not bound into the
  tap transcript. (Previously claimed core/UI cap was not implemented.)

### 5.4 Phase 4 — Tap2 full-transcript response

- Receiver computes `tap1Hash32 = SHA256(canonV2(tap1))`, signs
  `"LETHE-RESPONSE-v2" ‖ 0x00 ‖ tap1Hash32 ‖ challenge(32) ‖
  LP(receiver_id) ‖ receiver_ring(128) ‖ LP(session_hex)`.
- Tap2 carries `response` inside its own `canonV2` and its own signature.
- Sender verifies response under `tap2.ring.device_pub` after checking
  session, challenge, receiver/peer labels and auditing Tap2.

### 5.5 Phase 5 — Key schedule (per-chunk HKDF; not forward-secret)

- `shared = X25519(eph_priv, peer_eph_pub)` with zero peer/shared rejection.
- `masterKey = HKDF-SHA256(shared, salt=sessionId16, info="LETHE:v2:master")`.
- `manifestKey = HKDF(masterKey, sessionId16, "LETHE:v2:manifest")`;
  `receiptKey = HKDF(masterKey, sessionId16, "LETHE:v2:receipt")`.
- `chunkKey_i = HKDF(masterKey, sessionId16, "LETHE:v2:FSKE" ‖ BE32(i) ‖
  BE32(totalChunks))`.
- Shared secret wiped after derive; ephemeral private wiped in `finally`;
  chunk keys wiped after each use. **Audit correction:** deterministic
  per-chunk derivation, **not forward-secure/key evolution**; sender retains
  `masterKey` through the flight, receiver stores the wrapped `masterKey` in
  its KeySlot until erasure; compromise of `masterKey` decrypts all chunks.
  Vault create/ingest re-derive and check `manifestKey` from
  `masterKey`/`sessionId` (instrumentation finding fixed).

### 5.6 Phase 6 — Sealed flight (per-chunk HKDF subkeys + AAD)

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
  receipt MAC. Standard chunked-AEAD/streaming construction (known art).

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
  "Time-lock": receipt/accept accepts a future `not_before` (staged), view-time
  enforcement denies "policy not yet valid (time-locked)" without consuming
  or destroying the slot; expired signed policies destroy the slot. This is a
  signed timestamp predicate against the local wall clock enforced by the
  cooperating app, **not cryptographic time-lock** (the receiver holds the
  key before `not_before`; modified client/clock bypasses it). `"*"` with a
  concrete label is label-only.
- Embodiment: view counters stored in an encrypted KeySlot; final view
  deletes the Keystore wrapping key (crypto-erase style). **Not plaintext
  erasure:** the decrypted viewer copy remains in app cache until cleared;
  slot overwrite is a 64-byte prefix plus unlink; no NIST/physically-erased
  claim. The two-phone UI binds the primary policy to the pinned peer ring
  key; additional recipient policies are created/signed/selected in core and
  vault tests only.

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
  counter before releasing key, decrypt with the same AAD and per-chunk HKDF
  subkeys, atomic write, eagerly destroy slot on final view (key destruction
  only; decrypted viewer cache copy remains until cleared). Signature, peer
  binding, digest, session and manifest MAC are checked before any
  destructive cleanup; tampered/unsigned expiry cannot trigger slot deletion.
- TERA: record `0x02 ‖ owner_id(16) ‖ SHA256(ring)[:16] ‖ counter(8 BE) ‖
  Sig_device("LETHE:TERA:v2" ‖ 0x00 ‖ version ‖ owner ‖ ring_hash ‖
  counter)`. Owner self-attest: verify issuer seal, owner/ring-hash binding,
  signature, `counter == localCounter`, increment, sign, write, read back,
  update local counter. Peer pin: verify, require `counter ≥ lastSeen`.
  **Limits:** device-self-signed (not issuer-signed); first contact is TOFU;
  equal counters accepted; rewritable ordinary NDEF; plain SharedPreferences;
  identity reset clears counters; physical NTAG215 untested; not clone-proof.
- CoRDe: `PinVerifier{salt16, iterations, hash32}` via PBKDF2-HMAC-SHA256
  (120 000 default), constant-time compare, **both verifiers evaluated
  unconditionally** (DURESS preferred if both match); DURESS destroys every
  other KeySlot except the single designated decoy id (including orphan
  `.slot` files, confirming each deletion), **exposes/filters the UI to only
  the designated decoy package (does not auto-open/decrypt it)**, never
  reveals real keys; corrupt state fails closed (locked, classify NONE);
  lock/duress scrubs opened cache, pending keys and staged ciphertext.
  Disabled by default; explicit setup required. **Limits:** procedural, not
  undetectable; static copy/logs/Dev/Settings surfaces (Home locked leak
  etc. at audit — see STATUS); no PIN minimum/throttle at audit unless code
  remediation landed; no coercion study; decoy exemption uses unsigned
  `meta.id`; duress deletion non-atomic. Correction: earlier text said
  "opens the decoy package"; code shows/filters only.

## 6. Novelty / delta assessment (audit-corrected: low / uncertain)

**Honest assessment (see `AUDIT_PATENT_NOVELTY.md` and
`AUDIT_SUMMARY_V2.md`):** the novelty delta is **low**. Every design element
decomposes into known art plus a specific byte layout or application-level
rule. No new cryptographic construction, no new hardness assumption, and no
non-obvious technical effect has been identified. The strongest honest claim
is a specific, reproducible protocol artifact and engineering hardening case
study. The candidate concepts below are **only** possible subjects for an
attorney/prior-art assessment, not assertions of inventiveness; each is
likely obvious over known art.

| Prior art (known art to search/verify) | What it discloses | What LETHE v2 actually adds |
|---|---|---|
| Tink streaming AEAD (`AES-GCM-HKDF-STREAMING`), age STREAM, libsodium secretstream, TLS 1.3 record protection | Per-chunk/segment key derivation with HKDF from a master/file key, segment index/nonce prefix, deterministic nonces, AEAD with context/AAD | Specific HKDF info string/layout and including total chunk count; policy digest + session + both pubkeys + filename hash + index/total in AAD. Application-specific layout, standard composition. |
| JOSE/JWS, COSE, PASETO, JCS (RFC 8785), Macaroons/Biscuit, signed manifests | Signed canonical JSON/capability/policy envelopes | Recomputing policy digest in every enforcement overload and binding it into chunk AAD. Bug-fix/hardening invariant, not a new token design. |
| FIDO/WebAuthn `signCount`, TPM NV monotonic counters, YubiKey/OTP counters, secure-element counters, NFC/NTAG215 anti-cloning | Signed counters for rollback/clone detection; NDEF MIME records | Two-record NDEF layout, ring-hash binding, owner-equality vs peer `>=` rule, coupling to an AOTBC threshold in the UI. Signed counter on a rewritable tag with TOFU/equal-counter caveats; application convention, not a new attestation primitive. |
| Duress PIN codes, hidden/decoy volumes, plausible-deniability vault apps | Duress branch + decoy vault | Single-designated-decoy id invariant + orphan `.slot` sweep + Keystore-wrapped per-package keyslot destruction + constant-work PBKDF2 classification. Engineering combination, not a new coercion-resistant mechanism; procedural and not undetectable. |
| Android Keystore key deletion / crypto-shredding (NIST SP 800-88 cryptographic erase concept) | Deleting a non-exportable wrapping key to render ciphertext unreadable | Policy-gated deletion of a per-package wrapping key on final permitted view. Standard crypto-erase + application rule; plaintext viewer cache remains until cleared; no physical sanitisation. |
| Offline CA / certificate pinning, code-signing key splits | Verifier pins issuer public key; private key offline/HSM; debug test keys | BuildConfig factory flag + debug seed; `issuer_cli.py` CLI model. Standard release engineering/PKI practice, not invention. In this POC the pinned key derives from a public test seed and is not a trust anchor. |
| TLS 1.3 / Noise / SIGMA | Domain-separated handshake transcripts, responder authentication over transcript hash, channel binding | Full-transcript response over `SHA256(canonV2(tap1))`, challenge, receiver id/ring, session carried in Tap2. Standard authenticated handshake practice. |
| Signal Double Ratchet | Forward secrecy / post-compromise security via evolving/deleted chain keys | LETHE v2 has **no ratchet** and is not forward-secret; contrast rather than delta. |
| Layer 1: Maarouf 2024 (LETHE precursor), Darwish 2026, Ember 2026, AirDrop/Quick Share, Signal | v1 tap-mediated transfer, ring identity, PCCP, lazy KeySlot, AOTBC placeholder; proximity transfer; messaging deletion | v2 is implementation hardening/integration of known primitives plus the byte layouts above. Verify citations before filing or publishing. |

**Candidate concepts (for attorney/prior-art assessment only; low expected
value; not asserted):**

1. A narrow combination binding a signed multi-policy/not-before envelope's
   policy-set digest and session id into every AEAD chunk's AAD together with
   sender/receiver keys, filename hash, index and total, with per-chunk HKDF
   keys and deterministic nonces and policy-digest recomputation in every
   enforcement path. Likely obvious over Tink/age + JOSE/COSE practice.
2. A two-record NDEF layout where the second record is a device-signed
   counter over the ring hash with owner-equality self-attestation and peer
   non-decreasing pinning, coupled to an admission heuristic threshold.
   Likely obvious over FIDO/TPM signed-counter art; the "attestation caps
   score below threshold" rule is only a UI flow, not core, and the counter is
   TOFU/equal-counter-accepting, not clone-proof.
3. A single-designated-decoy invariant + orphan `.slot` sweep + per-package
   Keystore wrapping-key deletion tied to signed policy enforcement, with
   constant-work duress classification. Known duress/decoy vaults + standard
   crypto-erase; procedural, not undetectable.
4. A full-transcript challenge response over the canonical initiator
   transcript with the response carried in the second signed tap. Standard
   SIGMA/Noise/TLS-style transcript binding.

**Conclusion:** as claimed in earlier drafts (broad omnibus method claim),
**not worth pursuing**; the delta is close to zero at mechanism level and the
combination produces expected effects. Defensive publication is the more
rational default; a narrow provisional is only defensible after a real
prior-art search and attorney review finds a specific technical improvement
with an unexpected effect. No legal opinion is given here.

## 7. Illustrative claims (draft only; not legal claims; corrected for claim/code mismatches)

> **Warning:** these claims are illustrative only, describe the implementation
> without asserting novelty, and are likely obvious/abstract under §101/§103.
> They must not be filed as drafted. Corrections from the audit:
> - claim 1 previously said the first transcript includes "optionally a
>   challenge response" — code **forbids** a response in Tap1 (response is in
>   Tap2). Removed below.
> - claim 7 previously said absence of a valid attestation caps the score in
>   core — not implemented: core trusts the signed boolean; the UI requires a
>   valid TERA read and aborts if missing. Scoped below to the UI flow only;
>   AOTBC is a sender-reported heuristic.
> - claim 8 previously said "opens the decoy package" — code only
>   exposes/filters the UI to the designated decoy (does not auto-open).
>   Corrected below; orphan sweep covers `.slot` files, not orphan Keystore
>   aliases with no file.
> - claim 10 previously said the factory key is "held offline" and verifier
>   builds contain "only the issuer public key" — no HSM/offline custody is
>   implemented; the pinned issuer key derives from the public test seed;
>   release assets contain public v1/v2 vector test seeds. Scoped below.
> - "forward-secure" is not used; "time-lock" is defined as a signed
>   timestamp predicate enforced by the cooperating app; "cryptographic
>   erasure" is defined as deletion of the per-package Keystore wrapping key
>   (crypto-erase style, not physical erase; plaintext viewer cache remains).

**Illustrative independent claim 1 (method).** A computer-implemented method
for transferring a file between a sender device and a receiver device,
comprising: generating, by the sender device, an ephemeral key pair, a nonce,
a challenge and a session identifier; forming a first signed transcript
comprising a domain identifier, a length-delimited tag, a sender identifier, a
ring image binding an issuer-attested device public key, the ephemeral public
key, the nonce, the challenge, and a canonical encoding of metadata (with no
challenge response in the first transcript); receiving, by the receiver
device, the first transcript, verifying an issuer signature on the ring image
and a device signature on the first transcript, and forming a response
signature over a canonical byte string comprising a response domain
identifier, a hash of the first signed transcript, the challenge, a receiver
identifier, a receiver ring image and the session identifier; forming a second
signed transcript carrying the response signature; deriving, by each device,
a shared secret from an ephemeral key agreement, a master key using a key
derivation function with the session identifier as salt and a first domain
string as info, a manifest key and a receipt key using further domain strings,
and a per-chunk key for each chunk index using a per-chunk domain string
together with the chunk index and total chunk count; sealing each plaintext
chunk with an authenticated encryption algorithm under the respective
per-chunk key, a deterministic nonce derived from the session identifier and
the chunk index, and associated data comprising the session identifier, the
sender public key, the receiver public key, a digest of a policy set, a hash
of a filename, the chunk index and the total chunk count; forming a policy
envelope comprising the policy set and a signature over a canonical encoding
thereof, the envelope binding the session identifier, a ciphertext digest, a
manifest message authentication code, a ciphertext size and a chunk count;
forming the manifest message authentication code over the ciphertext digest,
size and chunk count with the manifest key; transmitting the envelope and
chunks; verifying, by the receiver, the envelope signature, a recomputed
policy-set digest, the session binding, the policy predicates, the manifest
message authentication code, and each chunk authentication tag before
releasing plaintext; and deleting a per-package wrapping key upon a final
permitted view.

**Illustrative dependent claim 2.** Wherein the policy set comprises a
primary policy and a list of additional policies, and enforcement selects the
first policy whose cryptographic recipient public key matches a viewer public
key or whose wildcard recipient matches a viewer label. (Note: wildcard +
concrete label is label-only; additional recipients are core/vault-only in
the current product flow.)

**Illustrative dependent claim 3.** Wherein the policy predicates comprise a
maximum view count, a not-before timestamp predicate, an expiry time, and a
destruction mode that must equal a crypto-erase mode; and wherein a future
not-before timestamp is accepted at receipt and applied at view by the
cooperating application without consuming a view or deleting the keyslot
before the predicate time (a signed timestamp predicate, not cryptographic
time-lock).

**Illustrative dependent claim 4.** Wherein the deterministic nonce consists
of the first four bytes of the session identifier, a big-endian 32-bit chunk
index, and four zero bytes.

**Illustrative dependent claim 5.** Wherein the associated data has the exact
byte layout of `"LETHE:v2:AAD"` followed by session identifier (16), sender
public key (32), receiver public key (32), policy digest (32), filename hash
(32), big-endian chunk index (4) and total chunk count (4).

**Illustrative dependent claim 6.** Wherein a second NDEF MIME record on the
ring tag comprises a version, owner identifier, ring hash prefix, counter and
device signature over a domain-separated preimage; and wherein owner
self-attestation requires the counter to equal a locally stored counter and
increments it, while peer pinning requires the counter to be greater than or
equal to a last-seen counter (TOFU first contact; equal counters accepted;
device-signed, not issuer-signed; not clone-proof).

**Illustrative dependent claim 7 (UI-flow only).** Wherein a sender-reported
admission heuristic score is recomputed from signed tap duration, motion
variance, retry count and attestation flag, compared to a signed trust score
within a tolerance, rejected below a threshold, and excluded from the key
derivation; wherein the metadata is mandatory; and wherein the hardware UI
flow requires a valid ring-counter record before pinning (it rejects the read
if absent; core does not bind the attestation flag to that record). This is a
sender-reported heuristic, not a security control.

**Illustrative dependent claim 8.** Wherein a PIN vault stores
PBKDF2-HMAC-SHA256 verifiers for a real PIN and a duress PIN, evaluates both
verifiers unconditionally, classifies the duress PIN with priority over the
real PIN, and on duress destroys every other package keyslot except a single
designated decoy including orphan `.slot` files, and exposes only the decoy
package without releasing real keys (does not auto-open the decoy).

**Illustrative dependent claim 9.** Wherein verification of the flight
comprises a pre-acceptance pass decrypting every chunk to a discard sink from
a streamed file, and opening comprises writing decrypted chunks to a temporary
sibling file, verifying all authentication tags and length constraints, and
atomically renaming the temporary file only on success.

**Illustrative dependent claim 10 (scoped).** Wherein a verifier build
contains a pinned issuer public key and no factory issuer private seed (debug
builds contain a documented public test seed; the pinned POC issuer key
derives from that public test seed and is not a trust anchor; release assets
still contain public v1/v2 vector-fixture test seeds), the ring image being
128 bytes with a 64-byte issuer signature over the owner id, device public
key and recovery hash.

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
   (Tink streaming AEAD `AES-GCM-HKDF-STREAMING`, age STREAM, libsodium
   secretstream, TLS 1.3). The specific AAD tuple/byte layout is likely an
   obvious application of known AEAD practice; policy digest + session
   binding is standard signed-metadata + AAD composition.
2. **Signed counters** exist in FIDO/WebAuthn `signCount`, TPM NV counters,
   YubiKey counters, secure-element counters and NFC/NTAG215 anti-cloning
   literature. The two-record NDEF layout and owner/peer rules are an
   application convention; the tag is rewritable, TOFU first contact and
   equal counters accepted, and TERA is device-signed, not issuer-attested.
3. **Duress PIN / decoy vaults** are known (plausible-deniability storage).
   The single-designated-decoy invariant/orphan `.slot` sweep and
   Keystore-wrapping-key deletion are engineering hardening over known
   crypto-shredding + duress/decoy art; procedural and not undetectable.
4. **Domain-separated transcripts and full-transcript challenge responses**
   are standard practice (SIGMA, Noise, TLS 1.3). Claiming them alone is not
   defensible.
5. **Signed canonical JSON/capability tokens** are standard (JOSE/JWS, COSE,
   PASETO, JCS RFC 8785, Macaroons/Biscuit).
6. **Offline CA/certificate pinning and debug/test key splits** are standard
   PKI/release practice; the POC's pinned issuer key derives from a public
   test seed and is not a trust anchor; no HSM/offline custody is implemented.
7. **Forward secrecy:** Signal Double Ratchet-style ratchets are known and
   stronger; LETHE v2 has none (per-chunk HKDF only, masterKey retained) — do
   not use "forward-secure".
8. **Prior publication risk.** The v1 docs, STATUS, and any public repo
   commits may count as prior disclosure of v1 features. v2-specific
   features should be documented with dates and kept confidential until a
   provisional filing if patent protection is pursued.
9. **Open-source/publication tension.** Conference submission/arXiv before
   filing can destroy novelty in many jurisdictions. File a provisional (or
   at least complete an inventor disclosure and attorney review) **before**
   arXiv/paper submission, and check employer/university IP obligations.

## 10. Filing strategy note

- **Recommended default: defensive publication**, not filing. Publish the
  protocol spec, implementation, vectors, tests and limitations with a clear
  date after checking employer/university IP obligations and confidentiality.
- **Do not file the broad independent claim 1 as drafted.** It is an omnibus
  combination of known primitives with high §101/§103 exposure and mixed-actor
  method issues; several prior affirmative claims did not match code (see §7
  corrections). A narrow provisional only makes sense if an attorney, after a
  real prior-art search, identifies a specific narrow technical claim with a
  concrete unexpected effect; a provisional is not examined and creates no
  enforceable rights by itself.
- Conduct a prior-art search covering at minimum: Tink streaming AEAD /
  AES-GCM-HKDF-STREAMING; age STREAM; libsodium secretstream; TLS 1.3 record
  protection; JOSE/JWS/COSE/PASETO/JCS; FIDO/WebAuthn signCount; TPM NV
  monotonic counters; YubiKey counters; NFC NDEF/NTAG215 anti-cloning;
  Android Keystore key deletion/crypto-shredding; duress PIN/decoy/hidden
  volume prior art; offline CA/certificate pinning; Signal Double Ratchet;
  LETHE v1/Maarouf 2024 and any Darwish 2026/Ember 2026 citations (verify).
- Check public disclosure dates (repo commits, docs, any arXiv/paper
  submission) and employer/university IP obligations.
- If a provisional is pursued, scope it to a concrete narrow combination
  only (policy-digest/session/key binding in per-chunk AAD with per-chunk
  HKDF/deterministic nonce; full-transcript response; device-signed ring
  counter; single-decoy invariant) and use dependent claims for variants; do
  not rely on "unhackable", "relay-resistant", "formally verified",
  "tamper-evident", "coercion-proof", "HSM/production custody",
  "NIST-compliant", "hardware-backed", or "forward-secure" language.
- Record inventorship (who contributed which element) and check
  ownership/assignment (institution/employer) before filing.
- Do not publish v2-specific implementation details, this disclosure, or the
  paper until counsel confirms any filing date is secured.

## 11. Disclaimer

This document is a technical disclosure draft prepared to support attorney
review. It does not constitute legal advice, a patentability opinion, or a
claim of novelty. No independent legal patentability opinion has been
obtained. Any filing, claim scope, or strategy decision must be made by a
qualified patent professional after a formal prior-art search.
