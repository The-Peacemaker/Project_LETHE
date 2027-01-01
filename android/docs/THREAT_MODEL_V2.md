# LETHE v2 — Threat Model and Security Property Definitions

Status: design/analysis document for the **implemented, fully wired v2 Android
product flow** (app 2.0.0). No property below is formally verified. The
symbolic model that attempts to discharge the proof obligations exists only as
a **DRAFT — NOT MACHINE-CHECKED** in `verification/tamarin/lethe_v2.spthy`
(see `TAMARIN_PLAN_V2.md` and `verification/tamarin/README.md`); no lemma has
been proved. The computational reading is the standard one for Ed25519,
X25519, HKDF-SHA256, HMAC-SHA256 and AES-256-GCM. Code references are to
`app/src/main/java/com/projectlethe/app/core/v2/`, `data/`, `link/RealSessionV2.kt`,
`ui/`, and `tools/reference_v2.py`.

Evidentiary status used here:

- **Implemented/Checked** — code exists and is exercised by 85/85 JVM tests
  (58 v2 core = 26 invariants + 32 attacks; 22/30/14 self-test suites;
  `RealSessionV2Test` 10; `DataV2Test` 7; v1 legacy 7), 39/39 instrumentation
  tests on an API 34 emulator (recorded before the UI-only post-review R1
  change; JVM 85/85 re-run after R1; lint 0 errors; release seed scan
  hits=[]), and 33/33 Python checks; vectors 14/14 byte-identical (816,305 B,
  SHA-256 `4e109aa6…c053ea`). Physical NFC/TERA/AOTBC/Wi-Fi Direct behaviour
  is **not yet hardware-validated**.
- **Specified** — normative text/requirement not separately implemented or
  hardware-exercised.
- **Statically/empirically evaluated** — source review, lint, artifact/DEX
  inspection, benchmarks.
- **Formally verified** — **none**.

## 1. Participants and long-term state

- **Issuer (factory, offline).** Holds Ed25519 signing key `isk`. Verifiers
  pin `ipk` only. `issuer_cli.py` models `init`/`provision`; `PocIssuer` /
  `IssuerV2` source the pinned public key and factory seed from `BuildConfig`.
  Debug builds are factory-enabled with the documented non-production test
  seed (`5e1f…cdef`, pub `95543b1e…e8dd416`); release builds are verifier-only
  (`LETHE_FACTORY_MODE=false`, empty seed) and contain no factory seed in the
  APK. The cross-language vector fixture issuer (seed `8df43a26…60e2`, pub
  `98e5a656…c8642`) is a separate test-only key embedded only in vectors.
- **Device A (sender) / B (receiver).** Each has an Ed25519 identity keypair
  `(sk_A, pk_A)`, `(sk_B, pk_B)` and a 128-byte ring
  `ring_A = owner_A ‖ pk_A ‖ H(recovery_A)[:16] ‖ Sig_isk(owner_A ‖ pk_A ‖
  H(recovery_A)[:16])`. Private keys are assumed uncompromised; rings are
  public.
- **Tag (NTAG215).** Stores the ring record (`application/vnd.lethe.ring`) and
  the TERA record (`application/vnd.lethe.tera`, 105 B:
  `0x02 ‖ owner(16) ‖ SHA256(ring)[:16] ‖ counter(8 BE) ‖ Sig_sk(domain ‖
  payload)`). The tag is copyable; a clone has bytes but not `sk`. Two-record
  NDEF read/write is wired in `NfcRing.kt`; physical NTAG215 behaviour is
  pending.
- **App-private state.** Replay nonce memory (128 FIFO) persisted through
  `ReplayStore`, TERA local counter per `ring_hash16` (`TeraStore`), CoRDe PIN
  vault (`PinVaultState`, `CoRDeStore`), single designated decoy id, wrapped
  KeySlots and per-package Keystore wrapping keys (`SealedKeySlotStore`),
  opened-file cache, pending receiver keys/staged ciphertext.

## 2. Attacker model

### 2.1 Symbolic (Tamarin) attacker

Dolev–Yao with the standard network: the attacker controls all TCP/Wi-Fi
Direct messages, can read, drop, delay, reorder, duplicate, splice and forge
terms built from public values and its own fresh names; can read public tag
contents and copy them; can register/own one or more honest-or-corrupt device
identities and rings it validly obtained (malicious participant); cannot
forge signatures or decrypt AEAD/HMAC without the key; cannot invert hash/KDF.
Corruption rules give the attacker `sk_A`/`sk_B` (device compromise) and/or
the app-private state (vault/counter/replay) for explicitly bounded lemmas.
The CoRDe branch adds a coercion event where the attacker learns the PIN
entered by the user but not the device's secret state. The draft model
implements a subset of these rules (see `verification/tamarin/README.md`) and
has not been run.

### 2.2 Computational notes

- EUF-CMA for Ed25519 on the domain-separated preimages; CDH/DDH-style
  assumption for X25519 (plus low-order/zero-point rejection as implemented
  in `Crypto.x25519Shared` and `reference_v2.x25519_shared`); HKDF-SHA256 as a
  PRF/dual-PRF with the session id as public salt; HMAC-SHA256 EUF; AES-256-GCM
  INT-CTXT and IND-CPA with per-chunk unique keys and nonces; SHA-256
  collision/preimage resistance for digests and filename/ring hashes.
- Deterministic nonces (`chunkNonce`) and deterministic FSKE (`chunkKey`) are
  safe under the per-chunk key uniqueness argument (see `SECURITY_V2.md` §9).
- Canonical JSON (`CanonicalJsonV2` in `V2.kt`, `python_json` in
  `reference_v2.py`) must be injective on the signed structures; the
  cross-language vectors are the evidence, not a proof.
- PBKDF2-HMAC-SHA256 for CoRDe PIN verifiers gives offline guessing cost
  120 000 iterations × salt16 per guess; not a memory-hard KDF.

### 2.3 Out-of-scope attacker capabilities

Device compromise before/during the protocol; malware inside the app process;
rooted/custom runtime; memory dumps; malicious receiver app that skips
`PccpV2.enforcePolicy` or copies plaintext after a permitted view; physical
relay/distance bounding; measured AOTBC authenticity (sender self-reports
`tap_ms`, `motion_var`, `retries`, `attestation`); side channels; flash/NAND
forensics and backups; quantum adversaries; DoS/liveness and clock skew;
production issuer custody; RF/NFC hardware assurance; coercion that forces
the real PIN or inspects app internals.

## 3. Security property definitions

Notation: `⟨x⟩` is a term, `→` an event order, `·` concatenation. Events are
those of the planned/drafted Tamarin model (`TAMARIN_PLAN_V2.md` §3–4). "Honest
run" means both parties execute the code paths named.

### P1 — Mutual authentication and agreement (injective)

**Definition (symbolic).** For every completed responder run `B` with peer
identity `pk_A` and transcript `T = (ring_A, ring_B, eph_A, eph_B, nonce_A,
nonce_B, challenge, session, ts_A, ts_B, meta_A, meta_B)`, there exists a
unique initiator run `A` with the same `T`, and vice versa; no two distinct
runs share the same `(challenge, session, eph_A, eph_B)` from the same
initiator.

**Mechanisms.** Signed `canonV2` taps (`TapV2.kt`); Tap2 challenge response
over `SHA256(canonV2(tap1))`, challenge, receiver id, receiver ring, session
(`TapCodecV2.canonicalResponse`); `completeHandshake` checks session,
challenge, labels and `verifyResponse`; audit order in `HandshakeV2.audit`;
`RealSessionV2` pins the peer ring key from NFC and enforces it on taps and
envelope in both directions.

**Obligations.**
- `Executable` for Tap1/Tap2 and completed handshake.
- `InjectiveAgreement_A` / `InjectiveAgreement_B` over the transcript
  components listed above (including the full Tap1 hash in the response).
- Freshness is a separate lemma (P5) because timestamp/nonce checks are
  stateful and bounded (60 s, 128 FIFO).

**Caveat.** Labels are self-asserted strings; the identity that matters is
`ring.device_pub`. Peer-ring pinning against the NFC-read ring is a link/app
check (`PROTOCOL_V2.md` §8, `RealSessionV2`, `LetheViewModel.requirePinnedPeer`),
not part of `LetheDeviceV2`, so the model states it as an assumption/setup
rule.

### P2 — Key secrecy

**Definition.** For an honest completed session between `A` and `B` with
session id `sid`, the attacker never learns `shared`, `masterKey`,
`manifestKey`, `receiptKey`, or any `chunkKey_i` in the symbolic model, unless
it corrupts `sk_A`/`sk_B` or the ephemeral private key of that session.

**Mechanisms.** Ephemeral X25519 (`bootstrapTap`, `receiveTap`,
`KeysV2.newEphemeral`); zero peer/shared rejection; HKDF-SHA256 with distinct
domain info (`MASTER`, `MANIFEST`, `RECEIPT`, `FSKE`); chunk key includes
`BE32(i)` and `BE32(totalChunks)`; shared wiped after derive; ephemeral
private wiped in `finally`; no key bytes in taps/envelope
(`TapMessageV2.toTransportMap`, `EnvelopeV2.unsignedMap`); vault create/ingest
enforce the manifest-key schedule from `masterKey`/`sessionId`.

**Obligations.** `Secrecy_masterKey`, `Secrecy_manifestKey`,
`Secrecy_receiptKey`, `Secrecy_chunkKey(i,total)`; key independence:
`masterKey ≠ manifestKey ≠ receiptKey` and `chunkKey(i) ≠ chunkKey(j)` for
`i ≠ j` or different `total`, under the PRF assumption / distinct info
strings in the symbolic model.

**Caveat.** Best-effort memory wiping is outside the symbolic model;
compromise-after-use (erasure) is modelled separately in P6.

### P3 — AEAD and stream integrity

**Definition.** If a receiver accepts ciphertext `C` for session `sid`,
filename `fn`, sender `pk_A`, receiver `pk_B`, policy digest `pd` and chunk
count `n`, then `C` is exactly the frame sequence produced by `sealBytes`/
`sealFile` by a holder of the session keys for those parameters; no
modification, reordering, duplication, truncation, extension or cross-context
transplant of frames is accepted.

**Mechanisms.** Per-chunk AES-256-GCM with `chunkKey_i`; AAD =
`"LETHE:v2:AAD" ‖ sid ‖ pk_A ‖ pk_B ‖ pd ‖ SHA256(fn) ‖ BE32(i) ‖ BE32(n)`
(`TransferV2.chunkAad`); nonce check `chunkNonce(sid, i)`; frame version
`0x02`; length bounds 16..65 552 and exact non-final 65 536 / final 1..65 536;
exact frame count, trailing bytes rejected (`parseFlightStream`); manifest
MAC over digest/size/count (`manifestMac`); envelope integrity hash and
manifest MAC checked before release (`checkCiphertextExpectations`,
`checkEnvelopeForCiphertext`); `verifyStaged` discard-sink pass (streams the
staged file through `FileInputStream`, no whole-file read); atomic
`openFile`. `RealSessionV2.runReceiver` verifies every GCM tag before sending
the receipt ACK; `attack14`–`attack19` and `tamperedFlightChunkRejectedBeforeAckAndStagedDeleted`
cover the negative cases.

**Obligations.** `AEAD_Integrity`: accepted plaintext was sealed in the same
`(sid, pk_A, pk_B, pd, fn, i, n)` context. `NoFrameReplayOrReorder`.
`Manifest_Binding`: accepted flight matches the signed envelope's
`manifest_mac`, `ciphertext_size`, `chunk_count`, `integrity_hash`.
`NoCrossSessionFlight`: ciphertext from another session or policy set is
rejected. Note that `pd` is a hash; the model treats `policyDigest(policySet)`
as an injective function and models the recomputation obligation (P4).

### P4 — Policy authorization

**Definition.** If a receiver opens a package and returns plaintext to a
viewer with label `v` and device key `pk_v`, then the sender signed an
envelope containing a policy set in which `selectPolicy` selects a policy
`π` such that `π.max_views ≥ 1`, `now ≥ π.not_before` (if set),
`now ≤ π.expires_at` (if set), `π.destruction = cryptographic_erasure`, and
`π.recipient_pub = pk_v` or (`π.recipient_pub = "*"` and `π.recipient = v`
or `"*"`); and the ciphertext was sealed under the session bound to that
envelope.

**Mechanisms.** PCCP signature over canonical unsigned map with domain
`LETHE:PCCP:v2` (`EnvelopeV2.canonSigned`); `PccpV2.enforcePolicy` recomputes
`policyDigest(env.policy, env.policies)` and compares it with
`env.policyDigest` in every overload, then order signature → digest →
session → selection → max_views → not_before → expires_at → destruction;
multi-policy first-match `selectPolicy`; envelope `session_id` checked
against `keys.sessionId`; `policyDigest` in AAD; view counter and KeySlot are
app/vault state (`VaultStoreV2`). Time-lock (`not_before` in the future) is
accepted and staged at receipt (passing an effective receipt timestamp that
satisfies `not_before` while still rejecting expired/invalid policies); view
enforcement denies "policy not yet valid (time-locked)" without consuming or
destroying the slot. Expired signed policy destroys the slot; time-lock and
recipient-binding denials do not. `attack32` asserts policy-digest mismatch
rejection in all `enforcePolicy` overloads.

**Obligations.** `PolicyAuthorization`: a successful open event implies a
signed matching policy predicate held at open time. `Policy_Tamper`: any edit
to policy fields, `policies`, `policy_digest`, `session_id`, sizes, MAC or
digest invalidates the signature or the binding checks. `Session_Policy_Bind`:
frame AAD `pd` equals the digest of the enforced policy set.

**Caveats.** (a) `now` is caller-supplied; time predicates are modelled as a
trusted clock event. (b) View-count enforcement (`max_views`) is stateful
KeySlot logic in the app; the symbolic model can model a counter slot and a
destroy transition, but Android Keystore semantics are abstracted. (c)
`sender_pub` is verified against the signature in core and against the pinned
NFC peer ring in `RealSessionV2` and `VaultStoreV2.viewPackage`; the draft
model treats pinning as a setup assumption. (d) Additional recipient policies
are created, signed and selected in core/vault tests; the two-phone UI binds
the primary policy to the pinned peer ring key, so the receiver selects the
primary in that flow.

### P5 — Replay and freshness resistance

**Definition.** A tap message accepted by an honest device is either fresh
(within `TP_WINDOW = 60` of the verifier clock) and its nonce was not
previously accepted by that device, or the verifier is outside the model
(clock compromise). Old taps, old Tap2 answers, old envelopes and old frames
cannot be accepted as new sessions.

**Mechanisms.** `|now − ts| ≤ 60` (`HandshakeV2.audit`); 128-entry FIFO
`seenNonces`, remember only after every gate; `meta.session`/challenge
binding in `completeHandshake`; frame index/nonce binding; envelope
`session_id` and manifest MAC. `LetheDeviceV2` accepts a replay snapshot and
exposes `replayMemory`; `RealSessionV2` wires snapshot persistence through
`ReplayStore` (JVM `replayedTap1AcrossSessionsRejectedByReplayMemorySnapshot`).

**Obligations.** `Replay_Reject` (nonce seen ⇒ reject), `Freshness`
(accepted ⇒ `|now − ts| ≤ 60`), `NoCrossSessionReplay` (session id from a
previous run cannot be reused with a new challenge/eph), `BoundedMemory`
(128-entry FIFO; an attacker replaying after 128 newer nonces and within the
60 s window is a known bounded-memory limit — the model exposes it rather
than hiding it). Note: timestamps are not monotonic and a future-skewed `ts`
up to +60 s is accepted; this is a design choice. A failed replay-store
commit is a disclosed persistence limit.

### P6 — Erasure state / no key after destroy

**Definition.** After a package's final permitted view completes its
destruction step (wrapping key deleted, slot zeroed/unlinked, in-memory key
wiped), no sequence of protocol messages to the cooperating runtime yields
the package key or plaintext again; the ciphertext remains but is
unreadable.

**Mechanisms.** `VaultStoreV2.viewPackage` (enforce signed policy → verify
digest/session/manifest/peer before destructive cleanup → consume view before
releasing key → verify/decrypt with same AAD+FSKE → atomic plaintext write →
eager `destroyIfConsumed` on final view), `SealedKeySlotStore` (delete
Keystore wrapping key, confirm alias absence, zero/unlink slot), wipe memory;
`TransferV2.openFile` temp/atomic cleanup prevents partial plaintext
acceptance on failure. Emulator tests cover one-view/two-view erasure,
expiry destruction, tampered ciphertext fail-closed, deletion and CoRDe
destruction/decoy.

**Obligations.** `Erasure_NoKeyAfterDestroy`: once `Destroy(slot)` occurs, no
`KeySlotOpen(slot)` event and no `Plaintext(slot)` event follows without a
corruption event. `Erasure_ViewBound`: at most `max_views` opens per package.
`NoPartialPlaintext`: failed verification leaves no accepted plaintext
(`openFile` deletes temp; model as observable output only on success).

**Caveat.** This is a *cooperating runtime* property. It does not cover a
receiver that keeps a copy, JVM/GC copies, crash dumps, or NAND remnants.
"Zero/unlink" is not physical sanitisation. KeySlot objects loaded on
non-final views may retain copies until GC; wiping is best-effort.

### P7 — TERA monotonicity

**Definition.** For an honest device `A` and its tag, the signed TERA counter
strictly increases across owner self-attestations; a peer that has seen
counter `c` for `ring_A` rejects any later tag presentation with counter
`< c`. A tag missing or failing TERA verification yields `attestation=false`
in the hardware flow and AOTBC score ≤ 0.6 < 0.7.

**Mechanisms.** `TeraV2.createRecord`, `parseAndVerify` (version, owner,
`ringHash16`, Ed25519 over `"LETHE:TERA:v2" ‖ 0x00 ‖ payload`),
`increment` (overflow check), `checkSelfAttest` (`counter == localCounter`),
`checkPeerPin` (`counter ≥ lastSeenCounter`); local counter keyed by
`ring_hash16` in `TeraStore`; `NfcRing` two-record NDEF read/write and
`NfcScreen` modes `READ_PEER`/`READ_VERIFY`/`WRITE_OWN`/`ATTEST_OWN`;
`AotbcInput` formula caps `s_att=0` ⇒ max score `0.20+0.20+0.20+0 = 0.6`.
Physical NTAG215 behaviour is pending.

**Obligations.** `TERA_StrictIncrease` (honest self-attest increments),
`TERA_NoRollback` (peer pin rejects lower counter), `TERA_Binding` (record
verifies only for the ring whose hash/owner it carries),
`TERA_Missing_Caps_AOTBC`. **Not claimed:** clone prevention within the
window before the next increment; rollback of both tag and app-private
counter store (device compromise).

### P8 — CoRDe duress indistinguishability

**Definition (informal, procedural).** Under the coercion model where the
attacker observes the UI outcome and the PIN entered, but not the device's
internal state, a DURESS PIN produces a view indistinguishable from a normal
unlock of the decoy vault: real KeySlots are destroyed, the decoy package
opens, no real key or real plaintext is revealed. A REAL PIN opens the real
vault. A wrong PIN yields NONE. `CoRDe.createState` rejects equal/empty PINs
and requires a non-blank decoy id; `classify` evaluates both PBKDF2 verifiers
unconditionally and prefers DURESS over REAL.

**Obligations (symbolic).** `CoRDe_Classify_Sound` (PIN class matches the
verifier), `CoRDe_Duress_Destroys_Real` (DURESS ⇒ real slots destroyed before
any real plaintext event), `CoRDe_Duress_NoRealKey` (DURESS ⇒ no real key
released), `CoRDe_Real_Opens` (REAL ⇒ normal open), and a weak
`CoRDe_Observational_Equivalence` for the decoy path (same observable events
as a normal decoy open). PBKDF2 is abstracted as a one-way function; guessing
resistance is computational, not symbolic.

**Implementation status.** `CoRDeStore` persists verifiers and fails closed
on corrupt state (`isEnabled` true/locked, `classify` NONE); `VaultStoreV2`
enforces a single designated decoy (`markDecoy`) and `destroyAllExceptDecoy`
destroys every other KeySlot including orphan slots, confirming each;
`LetheViewModel` scrubs cache/pending keys/staged ciphertext on lock/duress
and logs neutral notices; `VaultScreen`/`SettingsScreen` hide decoy/duress
markers and package lists while locked/enabled. Post-review R1:
`LetheViewModel.disableCoRDe` requires re-entering the real PIN to disable
CoRDe/vault lock from Settings; a duress or wrong PIN is rejected without
disabling the lock or unlocking the vault. Emulator tests cover corrupt state
fail-closed, single-decoy invariant, failed-duress retry and decoy survival
(recorded before R1; JVM 85/85 re-run after R1; lint 0 errors; release seed
scan hits=[]). This is **Implemented/Checked** at emulator/logic level; a
physical-phone coercion/usability study has not been done.

**Caveat.** Indistinguishability is not cryptographic zero-knowledge; it is a
procedural/UI property with the honest limit that a coerced user who enters
the real PIN yields the real vault, that a coercer who inspects storage sees
that real KeySlots were destroyed, and that the UI is a research prototype.

## 4. Proof obligations, assumptions and trust

| # | Obligation | Assumptions | Planned lemma (see `TAMARIN_PLAN_V2.md`) |
|---|---|---|---|
| O1 | Tap1/Tap2 agreement (injective) | EUF-CMA Ed25519; canonical encoding injective; rings issuer-valid | `executable`, `agreement_A`, `agreement_B` |
| O2 | Key secrecy (master/manifest/receipt/chunk) | X25519 CDH + zero checks; HKDF PRF; distinct info | `secrecy_master`, `secrecy_manifest`, `secrecy_receipt`, `secrecy_chunk` |
| O3 | AEAD/stream integrity, no reorder/truncate/replay | AES-GCM INT-CTXT; nonce/key uniqueness; AAD canonical | `aead_integrity`, `no_frame_reorder`, `manifest_binding` |
| O4 | Policy authorization | PCCP EUF-CMA; canonical JSON; trusted clock; view counter abstracted; digest recomputation included | `policy_authorization`, `policy_tamper` |
| O5 | Replay/freshness | Trusted clock within model; bounded FIFO explicitly modelled | `replay_reject`, `freshness` |
| O6 | Erasure / no key after destroy | Cooperating runtime; KeySlot destruction atomic in model; no memory copies | `erasure_no_key`, `view_bound` |
| O7 | TERA monotonicity / rollback | Device key uncompromised; app counter not rolled back | `tera_monotonic`, `tera_no_rollback` |
| O8 | CoRDe duress behaviour | App wiring correct; PBKDF2 one-way; attacker observes UI only | `corde_classify`, `corde_duress_destroy`, `corde_no_real_key` |

**Global assumptions.** Issuer private key uncompromised (except a corruption
rule for factory-compromise discussion); device private keys uncompromised
unless a lemma explicitly corrupts them; app-private storage not writable by
the network attacker; AndroidKeystore deletes keys irreversibly (abstracted as
a destroy transition); canonical JSON injective; hash/KDF modelled as
ideal/PRF functions; `now` comes from a trusted clock event; PIN space large
enough that online/offline guessing is out of symbolic scope.

## 5. Adversarial battery mapping

`V2ProtocolTest.kt` has **26 invariants** (`invariant01`–`invariant26`) and
**32 attacks** (`attack01`–`attack32`) = **58 tests**; `V2SelfTestTest` runs
shared self-test suites (22 invariants, 30 attacks, 14 cross-language vector
checks); `tools/check_v2_reference.py` has **33 checks**. The mapping below is
the test-to-property evidence map. JVM results are archived in
`docs/test-results/TEST-com.projectlethe.app.V2ProtocolTest.xml` (58/58) and
`V2SelfTestTest.xml` (22/22, 30/30, 14/14); emulator instrumentation is
archived in `docs/test-results/TEST-smarterphone-test(AVD) - 14-_app-.xml`
(39/39).

| # | Attack (test name) | Mechanism under test | Property |
|---|---|---|---|
| attack01 | `malformedTapJsonRejected` | Strict decode (`TapCodecV2.fromJsonObject`, `AotbcInput.fromMap`) | P1 |
| attack02 | `swappedEphPubFailsSignature` | `canonV2` includes `eph_pub`; Ed25519 verify | P1 |
| attack03 | `replayedNonceRejected` | 128 FIFO nonce memory | P5 |
| attack04 | `staleTimestampRejected` | `|now − ts| ≤ 60` | P5 |
| attack05 | `weakAotbcRejected` | Threshold 0.7 fail-closed | P1/admission |
| attack06 | `aotbcComponentMismatchRejected` | `aotbcScore` recompute vs `trust_score` | Admission integrity |
| attack07 | `forgedRingRejected` | Issuer seal verification | P1 |
| attack08 | `cloneAlienKeystoreRejected` | Device signature under ring key | P1 |
| attack09 | `wrongReceiverLabelRejected` | `meta.receiver == name` in audit | P1 |
| attack10 | `wrongSessionRejected` | Session equality in `completeHandshake` | P1, P4, P5 |
| attack11 | `challengeMismatchRejected` | Challenge equality | P1 |
| attack12 | `responseTranscriptSwapRejected` | Response binds `tap1Hash`, challenge, receiver ring/id, session | P1 |
| attack13 | `zeroX25519PeerRejected` | Zero peer/shared rejection | P2 |
| attack14 | `tamperedAadContextRejected` | AAD binds session/pubs/policy/filename/index/total | P3 |
| attack15 | `reorderedChunksRejected` | Nonce = `chunkNonce(sid, index)`; index in AAD | P3 |
| attack16 | `truncatedAndTrailingBytesRejected` | Exact frame count; trailing bytes reject; length rules | P3 |
| attack17 | `wrongChunkKeyAndTamperedBodyRejected` | FSKE per-index key + GCM tag | P3 |
| attack18 | `manifestMacForgeryRejected` | HMAC manifest with `manifestKey` | P3 |
| attack19 | `receiptMacForgeryRejected` | HMAC receipt with `receiptKey` | P3 |
| attack20 | `policyEditBreaksSignature` | PCCP Ed25519 signature | P4 |
| attack21 | `expiredPolicyRejected` | `expires_at` predicate | P4 |
| attack22 | `notBeforeTimeLockRejected` | `not_before` predicate | P4 |
| attack23 | `wrongRecipientPubRejected` | `recipient_pub` selection | P4 |
| attack24 | `wrongSessionBindingRejected` | Envelope `session_id` vs session | P4, P3 |
| attack25 | `multiPolicyNoMatchRejected` | Multi-policy first-match selection | P4 |
| attack26 | `teraRollbackAndReplayRejected` | `checkSelfAttest`/`checkPeerPin` counter rules | P7 |
| attack27 | `teraTamperAndWrongRingBindingRejected` | TERA signature + owner/ring hash binding | P7 |
| attack28 | `cordeSetupAndClassificationAttacks` | PIN distinctness, duress-first classification | P8 |
| attack29 | `v1V2CrossProtocolSignaturesRejected` | Domain separation / version | P1, downgrade |
| attack30 | `envelopeJsonStrictRejectsMalformed` | Strict envelope decode | P4 |
| attack31 | `tapJsonAotbcMalformedRejected` | Strict AOTBC field/type/range decode, mandatory `meta.aotbc` | Admission |
| attack32 | `policyDigestMismatchRejectedByAllEnforceOverloads` | `policyDigest(env.policy, env.policies) == env.policyDigest` in all `enforcePolicy` overloads | P4 |

**Invariants** cover positive checks: issuer pin/ring (`invariant01`),
constants/primitives (02), canonical JSON vs CPython (03), policy JSON nulls
(04), AOTBC formula cases (05), tap canonical layout (06), identical v2 keys
(07), key schedule formula (08), response layout/binding (09), handshake with
measured AOTBC (10), flight roundtrip all sizes (11), empty file zero frames
(12), frame format/nonce/AAD (13), manifest/receipt formula (14), discard-sink
staging/envelope open (15), atomic temp rename (16), PCCP seal/fromJson/
signature/integrity/manifest (17), time-lock/expiry boundaries (18),
multi-policy selection (19), TERA layout/verify (20), TERA self-attest/peer
pin (21), CoRDe PBKDF2/classify (22), domain separation v1/v2 (23), envelope
session binding/wildcard (24), freshness boundary (25), tap/envelope JSON
roundtrip (26).

**Additional integration evidence beyond the core battery:** `RealSessionV2Test`
(10): full send/receive flight, NFC-pinned ring checks both directions,
replayed Tap1 across sessions via snapshot, tampered chunk rejected before
ACK with staged file deleted, forged receipt MAC, weak AOTBC, recipient-pub
mismatch, time-locked policy accepted at receipt and enforced at view,
FLIGHT_META display-name mismatch. Emulator instrumentation (39): Keystore
identity/wrapping (4), v1 vault (11), v1 loopback (1), v2 data (7 incl.
CoRDe corrupt-state fail-closed and store persistence), v2 vault (15 incl.
single-decoy invariant, failed-duress retry, time-lock denial without slot
consumption, tampered envelope/manifest/peer/ciphertext, expiry, one/two-view
erasure, deletion), v2 two-phone loopback over real sockets (1). `DataV2Test`
(7) covers build-config/issuer split, ring validation, variance computation.

**Not covered by the battery (and therefore not claimed):** physical
hardware validation of measured AOTBC separation/relay, accelerometer
authenticity, TERA simultaneous clone, NTAG215 two-record hardware behaviour,
Wi-Fi Direct group formation; Keystore key deletion irreversibility outside
emulator; clock rollback; memory-dump resistance; side channels; DoS;
downgrade via installing a v1 build; UI coercion indistinguishability study;
production issuer custody; physical flash sanitisation; post-quantum
security. The Tamarin draft has not been machine-checked.

## 6. Explicit out-of-scope list (repeat for reviewers)

1. Compromised device, malware in-process, rooted/custom runtime, memory
   dumps before or after wiping.
2. Malicious receiver that bypasses policy/KeySlot or exfiltrates plaintext
   or keys after a permitted view.
3. Physical relay/distance bounding; authenticity of AOTBC measurements;
   the `attestation` boolean unless tied to TERA by the hardware flow.
4. Side channels (timing, power, EM, cache, NFC RF), fault injection.
5. Flash/NAND sanitisation, wear-levelling, journaling, backups, cloud sync.
6. Quantum adversaries; no post-quantum hybrid in v2.
7. Availability/DoS, liveness under clock skew, replay beyond the 128-entry
   FIFO within the 60 s window.
8. Production issuer custody and APK signing chain; the debug test issuer
   seed is public and debug-only; release is verifier-only but debug-signed.
9. Physical NTAG215 behaviour: tearing, lock bits, write endurance, two-record
   NDEF size limits; Wi-Fi Direct/NFC radio assurance.
10. Coercion that forces the real PIN, inspects storage, or refuses the
    decoy; coercion-resistance is procedural. UI hiding is implemented but
    the UI is a research prototype.
11. Formal verification of Android/JCE/BouncyCastle implementations or of the
    Python reference; the Tamarin model is a draft covering the symbolic
    protocol only (and has not been checked).
12. Any "unhackable", "NIST SP 800-88", "hardware-backed/TEE", or
    "post-quantum" claim.

## 7. Relationship to the v1 model

v1 (`docs/SECURITY.md`) had no domain separation, empty AAD, unkeyed
manifest, random nonces, no per-chunk keys, no TERA/CoRDe/FSKE, and
caller-supplied AOTBC. The v1 threat model remains valid for the historical
v1 code/tests retained for regression; this document supersedes it for the
product. The product UI, `NfcRing.kt` (two NDEF records), `VaultStoreV2`,
`RealSessionV2`, `CoRDeStore`, `TeraStore` and `PocIssuer` now run v2; v1
`core/`, `RealSession.kt`, `VaultStore.kt` and v1 selftests are not reachable
from product navigation. Physical hardware limitations remain as stated in
§5 and §6.
