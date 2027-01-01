# LETHE v2 — Security Analysis, Threat Model and Claim Ledger

Status: **research proof-of-concept, v2 Android product flow fully wired and hardware-only** (app `2.0.0`, versionCode 3). This document covers the v2 core (`app/src/main/java/com/projectlethe/app/core/v2/`), the data/link/UI layers that now run v2 end to end, the normative specification `docs/PROTOCOL_V2.md`, and the Python reference `tools/reference_v2.py`. The earlier v1 product flow is retained only as legacy code/tests for regression; it is not reachable from the shipped UI.

Evidentiary labels used throughout:

| Label | Meaning |
|---|---|
| **Implemented/Checked** | Code exists at the cited path/symbol and is exercised by committed evidence: **85/85 JVM tests** (`V2ProtocolTest` 58 = 26 invariants + 32 attacks; `V2SelfTestTest` 22 invariants / 30 attacks / 14 cross-language vector checks; `RealSessionV2Test` 10; `DataV2Test` 7; v1 legacy `CoreProtocolTest` 4 + `RealSessionTest` 3), **39/39 instrumentation tests** on an API 34 emulator (`KeystoreIntegrationTest` 4, `VaultIntegrationTest` 11, `TwoPhoneLoopbackTest` 1, `V2DataInstrumentationTest` 7, `VaultV2IntegrationTest` 15, `TwoPhoneLoopbackV2Test` 1), and **33/33 Python reference checks**. Logs/XML are archived under `docs/test-results/`. |
| **Statically/empirically evaluated** | Reviewed by source audit (`docs/REVIEW_V2_FINAL.md`), lint (`0 errors, 13 warnings`), build/artifact inspection (APK hashes, release DEX seed check), or microbenchmarks/measurements; not a proof. |
| **Specified** | Normative text in `PROTOCOL_V2.md` or a design requirement; not separately implemented or not hardware-exercised. |
| **Formally verified** | **Nothing.** The Tamarin model in `verification/tamarin/lethe_v2.spthy` is a **DRAFT — NOT MACHINE-CHECKED** (tamarin-prover was unavailable). No lemma has been proved. |

Nothing in this document is a security proof. Deterministic attack batteries, cross-language vectors and emulator instrumentation are engineering evidence, not cryptanalysis. Physical NFC/NTAG215/TERA/AOTBC/Wi-Fi Direct behaviour has not yet been validated on two physical phones; that run is pending with the two test devices.

## 0. Verified snapshot (2027-01-01)

| Item | Final observed value |
|---|---|
| Product flow | Fully wired v2, hardware-only Android: `AppContainer`, `LetheViewModel`, `NfcScreen`, `DeviceScreen`, `TransferScreen`, `VaultScreen`, `SettingsScreen`, `DevScreen`, `HomeScreen`. `CeremonyScreen.kt` and `domain/CeremonyRunner.kt` deleted; no single-phone simulation; no peer ring-paste fallback in product UI. v1 `core/`, `RealSession.kt`, `VaultStore.kt` kept only as legacy reference/tests. |
| JVM tests | **85/85** (58 v2 core = 26 invariants + 32 attacks; 3 self-test methods → 22/22, 30/30, 14/14; `RealSessionV2Test` 10; `DataV2Test` 7; v1 legacy 4 + 3) |
| Instrumentation | **39/39** on API 34 emulator (`smarterphone-test(AVD) - 14`), 0 fail/error/skip; recorded before the UI-only post-review R1 change. Includes `cordeCorruptStateFailsClosedAndCannotUnlock`, `markDecoyEnforcesSingleDesignatedDecoy`, `failedDuressDestructionIsRetriedAndLeavesDecoyIntact`, `timeLockedPolicyDeniesWithoutConsumingOrDestroyingTheSlot`, `TwoPhoneLoopbackV2Test` real sockets. JVM **85/85 re-run after R1**; lint 0 errors; release seed scan hits=[]. |
| Python reference | **33/33** (`tools/check_v2_reference.py`) |
| Vectors | 816,305 B, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`; identical copies in `tools/vectors/`, `app/src/main/assets/`, `app/src/test/resources/` |
| Vector-fixture issuer | Separate test-only key: seed `8df43a263d7e2b71538b3819041e9dd74930b595aba24406901355e03f7060e2`, pub `98e5a656bd340e693042c15fc61593c931e2cf3c1f910b275a2e20b1f90c8642`; never in `BuildConfig` and not the pinned verifier issuer |
| Debug factory issuer | Seed `5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef`, pub `95543b1eac77561e58ce8a29290769bcc94342589cdc50acd7de7d733e8dd416`; compiled into debug DEX only (factory build) |
| Release verifier | `LETHE_FACTORY_MODE=false`, empty seed; release APK contains **no** factory seed hex/bytes and hides v1 legacy suites that require factory provisioning; pins issuer public key only and imports factory-provisioned ring images |
| APKs | Debug: 21,045,844 B, SHA-256 `33F821232467D01745132A8539B1ED5546FF82A253107468C770A615AA6AB736`. Release: 14,864,391 B, SHA-256 `411642CC66E3AA6B9FEE88081E224C86DE2EB290A8A4C2F20ECD0D5F42DAAC15`. Release is still debug-signed (POC convenience). |
| Lint | `0 errors, 13 warnings` |
| Tamarin | Draft model/runner/README in `verification/tamarin/`; **not parsed/proved**; no `output.txt` |

## 1. Assets

| Asset | Where it lives | Confidentiality requirement |
|---|---|---|
| Device Ed25519 identity private key | AndroidKeyStore (API 33+ probe) or wrapped software seed (`IdentityStore.kt`); never exported | Long-term, device-bound |
| Ring image (128 B) | Public NTAG215 NDEF record (`application/vnd.lethe.ring`) and app storage | Public, issuer-authenticated |
| Ephemeral X25519 private keys | Memory only, per handshake (`KeysV2.newEphemeral()`, `HandshakeV2.kt`) | Per-session, wiped in `finally` |
| X25519 shared secret | Memory only (`HandshakeV2.deriveKeys`, `KeysV2.derive`) | Per-session, wiped after HKDF |
| `masterKey`, `manifestKey`, `receiptKey` | Memory only (`SessionKeysV2`, `KeysV2.kt`) | Per-session; `wiped()` is best-effort |
| Per-chunk FSKE keys | Derived on demand, wiped after each chunk (`TransferV2.sealFrame`, `parseFlightStream`) | Single-use per chunk |
| Plaintext file | Sender filesystem before sealing; receiver temp sibling during `openFile`; viewer cache after permitted view | Protected until a permitted view |
| Sealed flight ciphertext | Sender/receiver app storage | Confidentiality + integrity under session keys |
| Wrapped KeySlot + per-package AndroidKeyStore AES wrapping key | App-private storage + AndroidKeyStore | Key destruction = crypto-erase step |
| PCCP envelope (policy, signature, digest, MAC) | Transport + app storage | Integrity and policy authorization |
| TERA record (105 B) | Second NDEF record on the same NTAG215 tag | Integrity/rollback evidence, not secrecy |
| CoRDe PIN verifiers + single designated decoy id | App-private JSON (`PinVaultState`, `CoRDe.kt`, `CoRDeStore.kt`) | Offline-guessing resistance; coercion resistance is procedural |
| Factory issuer private key | Offline only (`tools/issuer_cli.py`, HSM in production model) | Never on verifier devices |
| Pinned issuer public key | Verifier build constant (`BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX` / `IssuerV2.PINNED_PUBLIC_KEY_HEX`) | Integrity of provisioning trust root |

## 2. Trust boundaries

1. **Device boundary.** The app process, APK, and AndroidKeyStore are trusted
   at the stated threat model. Malware in-process, a rooted/custom runtime, or
   a memory dump is outside scope.
2. **NFC OOB boundary.** The ring image and the TERA record are read over
   physical NFC (two NDEF records). `NfcRing.readV2(requireTera=true)` and
   `RealSessionV2` make the physically read ring the identity pin for the
   peer; the product UI has no peer ring-paste fallback. Core `LetheDeviceV2`
   still verifies the issuer seal and signature on the ring carried in the tap;
   pin comparison is enforced by the link/UI layer.
3. **Network boundary.** TCP / Wi-Fi Direct is hostile. `PROTOCOL_V2.md` §8
   restricts the link to HELLO/READY hints, signed v2 taps, the signed v2
   envelope, FLIGHT_META hints, v2 frames, typed ACK with receipt MAC, and
   ERROR. HELLO/READY fields are never identity.
4. **Factory boundary.** Verifier builds pin only the 32-byte issuer public
   key. `BuildConfig.LETHE_FACTORY_MODE` gates the factory seed: debug builds
   are factory-enabled with the documented non-production test seed; release
   builds are verifier-only (`false`, empty seed) and `PocIssuer`/`IssuerV2`
   refuse provisioning. Release DEX inspection confirms the seed is absent.
   `tools/issuer_cli.py` models offline production key generation/custody;
   production issuer custody remains future work.
5. **Cooperation boundary.** Policy enforcement and KeySlot destruction are
   performed by the cooperating receiver runtime. A malicious receiver that
   skips `PccpV2.enforcePolicy`, extracts keys from memory, or exports
   plaintext after a permitted view is outside the guarantee.

## 3. Threat model — in and out of scope

**In scope (v2 product/core):** an active network attacker who can observe,
drop, delay, reorder, duplicate, truncate and modify all link messages; a
participant holding a validly issued ring but not the matching device key
(cloned tag, alien keystore); replay of old taps, envelopes, frames and TERA
records; policy tampering or recipient substitution; AAD/context substitution
across sessions, files, chunks and policies; downgrade/cross-protocol
signature reuse between v1 and v2; offline PIN guessing against CoRDe
verifiers; tag rollback/clone detection by TERA; coercion of the device owner
at the UI level (CoRDe, with stated limits).

**Out of scope:** device compromise, malware with app-process access, rooted
or instrumented runtime, memory dumps before/after best-effort wiping; a
malicious or modified endpoint app; physical relay/distance bounding and
measured AOTBC authenticity (the sender reports its own measurements);
side channels (timing, power, EM, cache); physical NAND/flash sanitisation,
filesystem journal or backup recovery; quantum adversaries; availability/DoS
and clock-skew liveness; production factory custody; RF/NFC radio assurance
on hardware; coercion of a user who reveals the real PIN or is forced to
unlock the device.

## 4. What v2 closes from the v1 punch list

The v1 punch list is `docs/STATUS.md` §5 and `docs/SECURITY.md` §8. All items
below are now **Implemented/Checked** in the wired product flow unless stated.

| v1 punch-list item | v1 state | v2 mechanism (code/spec) | v2 status |
|---|---|---|---|
| Erasure timing (lazy vs eager) | v1 core lazy; app eager `destroyIfConsumed()` | Final view destroys KeySlot eagerly after atomic plaintext write; `TransferV2.openFile` atomic temp→rename; `VaultStoreV2.viewPackage` consumes view before releasing key | **Implemented/Checked** (JVM + emulator instrumentation) |
| Policy ↔ handshake binding | App-private `meta.json` pin; no session field binding | `EnvelopeV2.sessionId`, `PccpV2.enforcePolicy(..., sessionId)`, `TransferV2.checkEnvelopeForCiphertext`, AAD includes `policyDigest` and `sessionId`, `policy_digest` recomputed in every `enforcePolicy` overload | **Implemented/Checked**; `sender_pub` ↔ pinned peer ring enforced in `RealSessionV2` and `VaultStoreV2` |
| Tap addressing / receiver pinning | Receiver label checked; Tap2 labels checked | `HandshakeV2.audit` checks `meta.receiver == name`; `receiveTap`/`completeHandshake` check receiver, sender, expected peer, session, challenge; `RealSessionV2` pins peer ring both ways | **Implemented/Checked** (JVM `RealSessionV2Test`; NFC hardware pending) |
| Transcript domain separation + full-transcript response | Raw concatenation, response signed raw challenge | `canonV2` domain `LETHE-TAP-v2` + 0x00 + LP fields; response domain `LETHE-RESPONSE-v2` over `tap1Hash32`, challenge, receiver id, receiver ring, session; Tap2 signs response | **Implemented/Checked** |
| Manifest/MAC + AAD + FSKE + deterministic nonces | Empty AAD, unkeyed manifest, random 96-bit nonces, no per-chunk keys | `TransferV2.chunkAad` (164 B), `manifestMac` HMAC-SHA256, `receiptMac`, `KeysV2.chunkKey` HKDF per index/total, `chunkNonce` deterministic | **Implemented/Checked** |
| Atomic open / cleanup | Partial plaintext possible in early versions | `TransferV2.openFile` temp sibling + `ATOMIC_MOVE` with fallback, temp deleted on every failure; `verifyStaged` discard sink and streaming `FileInputStream` (no whole-file readBytes) | **Implemented/Checked** |
| Claims hygiene | Overclaiming in older notes | This ledger, `THREAT_MODEL_V2.md`, explicit labels; UI/Settings claim card updated; stale docs rewritten | **Documented** |
| Downgrade/cross-protocol | v1 had no domain tags | v2 version byte, domain strings, frame version `0x02`; `attack29` tests v1/v2 signature non-interchange; no v1 fallback in product UI | **Implemented/Checked** |

## 5. Per-property table

| Property | v2 mechanism | Code reference | Status | Caveats |
|---|---|---|---|---|
| Ring issuer authenticity | Ed25519 issuer sig over `owner_id‖device_pub‖recovery_hash`; verifier pins issuer pub | `Ring.verify`, `IssuerV2.verifyRing`, `PocIssuer`, `HandshakeV2.audit` | Implemented/Checked; factory split in build + UI | Debug seed is public test material; release pins same test pubkey and has no seed; production custody future work |
| Device identity binding | Tap/response/envelope/TERA signed by device key bound in ring | `TapMessageV2.verify`, `TapCodecV2.verifyResponse`, `EnvelopeV2.verifySignature`, `TeraV2.sign` | Implemented/Checked | Cloned ring alone cannot sign; device key custody is platform-dependent |
| Tap transcript authenticity + domain separation | `canonV2` with domain + LP fields; strict decode | `TapV2.kt` `canonV2`, `fromJsonObject` | Implemented/Checked | `meta` canonical JSON must match CPython (`CanonicalJsonV2`); vectors cover |
| Full-transcript challenge response | Response binds Tap1 hash, challenge, receiver id, ring, session; Tap2 signature covers response | `TapCodecV2.canonicalResponse`, `verifyResponse`, `completeHandshake` | Implemented/Checked | Challenge is sender-generated; freshness still needs ts + nonce |
| Tap freshness/replay | ±60 s window (`TP_WINDOW`), 128-entry FIFO nonce memory, remember only after all gates; replay snapshot persistence wired into `RealSessionV2` | `HandshakeV2.audit`, `REPLAY_MEMORY = 128`, `ReplayStore` | Implemented/Checked | Wall-clock; bounded FIFO; persistence commit failure is a disclosed limit |
| Admission gate AOTBC | Measured formula recomputed and checked against `trust_score`; `meta.aotbc` **mandatory** (no legacy trust-score-only path); `trust_score` finite in `[0,1]` and must match recomputed score; threshold 0.7 fail-closed; excluded from HKDF | `V2.aotbcScore`, `AotbcInput`, `HandshakeV2.audit`, `TapCodecV2.validateMetaStructure`, `AotbcCollector` | Implemented/Checked on JVM + emulator; physical tap pending | Inputs are measured by sender and self-reported; `attestation` boolean is not independently verified in core; not a relay/distance proof |
| Key exchange | Ephemeral X25519, zero peer/shared rejection, shared wiped | `KeysV2.derive`, `Crypto.x25519Shared`, `deriveKeys` | Implemented/Checked | Classical only; no PQ hybrid |
| Key schedule | HKDF-SHA256 master/manifest/receipt + per-chunk FSKE with session salt and domain info | `KeysV2.derive`, `KeysV2.chunkKey` | Implemented/Checked | Best-effort wiping only |
| Frame confidentiality/integrity | AES-256-GCM per chunk, 12-byte deterministic nonce, 16-byte tag, 64 KiB chunks | `TransferV2.sealFrame`, `parseFlightStream` | Implemented/Checked | Nonce has 4-byte session prefix + 32-bit counter + 4 zero bytes; safety rests on per-chunk key uniqueness |
| Context binding | 164-byte AAD: AAD domain, session, sender pub, receiver pub, policy digest, filename hash, index, total | `TransferV2.chunkAad` | Implemented/Checked | `policyDigest` recomputation now enforced in every `PccpV2.enforcePolicy`; vault create/ingest enforce `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")` |
| Flight integrity manifest | HMAC-SHA256 `manifestKey` over domain, session, size, chunks, digest; verified before release | `TransferV2.manifestMac`, `verifyManifestMac`, `checkCiphertextExpectations` | Implemented/Checked | Keyed MAC closes v1 unkeyed-manifest gap |
| Receipt acknowledgement | HMAC-SHA256 `receiptKey` over domain, session, manifest MAC hex, size; constant-time verify | `TransferV2.receiptMac`, `verifyReceiptMac`, `RealSessionV2` | Implemented/Checked | Link/ACK framing wired in `RealSessionV2`; sender verifies receipt MAC |
| Envelope/policy integrity | Ed25519 PCCP signature over canonical unsigned map with domain `LETHE:PCCP:v2`; strict decode | `EnvelopeV2.canonSigned`, `PccpV2.seal/fromJson` | Implemented/Checked | `policy_digest` recomputed and compared in every `enforcePolicy` overload (`attack32`) |
| Policy authorization | Recipient pub/label selection (multi-policy), `max_views ≥ 1`, `not_before`, `expires_at`, `destruction == cryptographic_erasure` | `PccpV2.selectPolicy`, `enforcePolicy` | Implemented/Checked | Time-lock is accepted at receipt and enforced at view; expired signed policy destroys slot; time-lock/recipient denial does not consume/destroy slot |
| Policy ↔ handshake/session binding | `session_id` signed in envelope; enforced against session and keys; `policyDigest` in AAD | `EnvelopeV2`, `PccpV2.enforcePolicy`, `TransferV2.checkEnvelopeForCiphertext` | Implemented/Checked | `sender_pub` pinned to NFC ring in `RealSessionV2` and vault view |
| TERA record integrity | 105-byte record signed by device key over version/owner/ring_hash/counter; parsed against ring; two-record NDEF read/write wired | `TeraV2.createRecord`, `parseAndVerify`, `NfcRing`, `TeraStore`, `NfcScreen` | Implemented/Checked on JVM + emulator (store); physical NTAG215 pending | Tag lock/tear behaviour and write endurance unspecified/untested |
| TERA rollback/clone detection | Owner self-attest requires `counter == localCounter`; peer pin requires `counter ≥ lastSeenCounter` | `TeraV2.checkSelfAttest`, `checkPeerPin`, `TeraStore` | Implemented/Checked on JVM + emulator; physical pending | Detect only at next attestation; simultaneous clone before increment is not prevented |
| CoRDe PIN classification | PBKDF2-HMAC-SHA256 (120 000 iters default), salt16, hash32, constant-time compare; **both verifiers evaluated unconditionally**; DURESS preferred over REAL | `CoRDe.createState`, `classify`, `PinVerifier`, `CoRDeStore` | Implemented/Checked (JVM + emulator) | Guessing cost bounded only by PBKDF2 cost; not memory-hard |
| CoRDe duress behavior | On DURESS: `destroyAllExceptDecoy(single designated decoyId)` destroys every other KeySlot including orphan slots (confirming each); opens designated decoy; UI hides decoy/duress markers and shows decoy as ordinary vault; lock/duress scrubs cache, pending keys, staged ciphertext | `PROTOCOL_V2.md` §7; `CoRDeStore`, `VaultStoreV2.markDecoy/destroyAllExceptDecoy`, `LetheViewModel`, `VaultScreen`, `SettingsScreen` | Implemented/Checked (emulator instrumentation; UI behavior statically reviewed) | Coercion revealing real PIN defeats it; UI is a research prototype, not proven indistinguishable; corrupt CoRDe state fails closed (locked, classify NONE) |
| Atomic open/cleanup | Temp sibling, verify all tags, atomic rename; failure deletes temp; streaming verify | `TransferV2.openFile`, `verifyStaged(File)`, `replace`, `tempSibling` | Implemented/Checked | `openBytes` returns in-memory plaintext; flash remnants not erased |
| Erasure timing | Final view: increment view counter before releasing key; destroy wrapping key + zero/unlink slot + wipe memory | `VaultStoreV2.viewPackage`, `SealedKeySlotStore`, `KeySlot` | Implemented/Checked (emulator instrumentation) | No NIST SP 800-88 physical sanitisation; NAND wear-levelling |
| Key custody | AndroidKeyStore Ed25519 (API 33+ probe), wrapped software fallback; per-package AES-GCM wrap | `IdentityStore.kt`, `KeystoreCrypto.kt`, `SealedKeySlotStore.kt` | Implemented/Checked (emulator reports `software`) | No TEE/StrongBox claim; AES wrapping key security level not exposed by public API |

## 6. Security fixes implemented after the final review

`docs/REVIEW_V2_FINAL.md` initially returned PASS WITH FIXES and identified High/Medium findings. The final tree implements those fixes, and after the post-review R1 fix the review is updated to **PASS**.

1. **H1 — single designated decoy.** `VaultStoreV2.markDecoy` clears any stale decoy flags on other packages; `destroyAllExceptDecoy(decoyId)` destroys every slot except the authoritative `decoyId`, including orphan `.slot` files without package metadata; `destroyAllRealKeys()` is deprecated and delegates to `destroyAllExceptDecoy(null)`. `LetheViewModel` calls `destroyAllExceptDecoy(cordeStore.decoyId())` on duress. Emulator tests: `markDecoyEnforcesSingleDesignatedDecoy`, `decoyPackageSurvivesDestroyAllExceptDecoy`, `failedDuressDestructionIsRetriedAndLeavesDecoyIntact`.
2. **H2 — duress UI/opsec.** All screens render `visiblePackages` in duress; Settings hides the package list while CoRDe is enabled/locked and shows a neutral vault-lock card; decoy/duress chips and designations are hidden in duress; logs/notices are neutral ("Vault unlocked", no duress marker); decoy designation logs avoid revealing the designation.
3. **H3 — time-lock delivery.** Receipt/accept validates signature, policy digest, session, recipient, destruction, max views and expiry, but accepts a future `not_before`; view-time `PccpV2.enforcePolicy` denies "policy not yet valid (time-locked)" without consuming or destroying the slot. `RealSessionV2Test.timeLockedPolicyAcceptedAtReceiptAndEnforcedAtView` and emulator `timeLockedPolicyDeniesWithoutConsumingOrDestroyingTheSlot` cover it.
4. **H4 — release issuer split.** Factory seed moved behind `BuildConfig` (`LETHE_FACTORY_MODE`, `LETHE_FACTORY_SEED_HEX`); `PocIssuer`/`IssuerV2` throw in verifier builds. Release APK has no seed hex/bytes and hides v1 legacy suites that require factory provisioning. Vector-fixture issuer is a separate test key, not the debug factory key and not pinned.
5. **M1 — CoRDe fail closed.** `CoRDeStore.isEnabled()` treats a present-but-unreadable/corrupt state key as enabled (vault stays locked) and `classify` returns NONE; missing state (never enabled) remains disabled. Emulator test `cordeCorruptStateFailsClosedAndCannotUnlock`.
6. **M2 — lock/duress scrub.** `unlockVault` (duress), `lockVault`, `disableCoRDe`, and related paths call `scrubLockedState()` / `cleanupTransferResources()` / `clearOpenedCache()`, wiping pending receiver keys, deleting staged ciphertext, clearing opened cache and UI `open` state. Transfer/Settings/Dev sensitive content is gated while locked/duress.
7. **M3 — mandatory measured AOTBC.** Strict decode and `LetheDeviceV2.audit` reject a missing/malformed `meta.aotbc`; `trust_score` must be finite in `[0,1]` and equal the recomputed score within tolerance; the legacy trust-score-only path is removed; `attestation` is a boolean; unknown aotbc fields are rejected.
8. **M4 — PINs not in saved state.** Settings/Vault PIN fields use `remember`, not `rememberSaveable`, and clear on submit; PINs are never stored/logged in plaintext.
9. **M5 — constant-work CoRDe classification.** `CoRDe.classify` evaluates both PBKDF2 verifiers unconditionally before combining results; DURESS wins if both match.
10. **M6/L* — hardening.** `VaultStoreV2` create/ingest enforce `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")`; `verifyStaged(File)` streams frames through `FileInputStream` (no whole-file `readBytes` OOM); `FlightV2Stats.manifestHex` misnomer removed; Settings network wording corrected; vectors/Python output archived; APK/vector hashes updated. Remaining accepted limits are listed in §7 and §10.
11. **R1 — disabling vault lock/CoRDe requires the real PIN.** `LetheViewModel.disableCoRDe` now requires re-entering the real PIN before disabling CoRDe/vault lock from Settings; a duress PIN or wrong PIN is rejected without disabling the lock or unlocking the vault. This is a UI/ViewModel-only fix (instrumentation recorded before R1; JVM re-run 85/85 after R1; lint 0 errors; release seed scan hits=[]). The review is updated to **PASS**.

## 7. Claim ledger (safe wording)

| Claim | Allowed? | Safe wording |
|---|---|---|
| "v2 is implemented in the Android app" | **Yes** | "The Android app (2.0.0) runs the v2 protocol end to end in a hardware-only two-phone flow; v1 code remains only as legacy tests/reference." |
| "The v2 core implements the nine LETHE phases and the v2 hardening suite" | **Yes, as implementation** | "The v2 implementation covers domain-separated transcripts, full-transcript challenge response, session/policy-bound AAD, per-chunk FSKE, authenticated manifest/receipt, TERA, CoRDe and the factory issuer split, exercised by 85 JVM tests, 39 emulator instrumentation tests, 33 Python checks and 14 cross-language vector checks." |
| "Byte-compatible between Kotlin v2 and Python v2" | **Yes** | "Kotlin and Python v2 produce byte-identical outputs for the committed 816,305 B `lethe_v2_vectors.json` fixtures (SHA-256 `4e109aa6…c053ea`); 14 vector groups are checked in JVM and Python." |
| "All 32 scripted v2 attacks are blocked" | **Yes, as a deterministic battery** | "32/32 scripted negative cases are rejected in the JVM suite and Python harness (deterministic; not statistical, not a proof)." |
| "v2 fixes the v1 punch list" | **Qualified** | "At protocol and app-layer level v2 implements X, Y, Z; physical NFC/TERA/AOTBC/Wi-Fi Direct behaviour remains pending on two-phone hardware." |
| "Policy is bound to handshake and ciphertext" | **Qualified** | "`session_id` and `policy_digest` are signed in PCCP, the policy digest is recomputed in every enforcement path and bound into every frame AAD; peer-ring pinning is enforced by the link/vault layer." |
| "AOTBC is measured" | **Qualified** | "The app measures tap timing, accelerometer variance, retries and TERA attestation, and the receiver recomputes the AOTBC formula and fails closed below 0.70; the components are sender-reported and the gate is excluded from the KDF. It is an admission heuristic, not a relay-distance proof." |
| "TERA prevents cloning" | **No** | "TERA detects a stale or rolled-back tag copy at the next self-attestation or peer pin; it does not prevent a simultaneous clone and does not replace the device key." |
| "CoRDe resists coercion" | **Qualified** | "CoRDe provides a duress PIN path that destroys all real KeySlots except the single designated decoy and shows only the decoy, with the stated limit that revealing the real PIN yields the real vault; it is a research prototype, not undetectable." |
| "Release builds carry no issuer private key" | **Yes, with scope** | "Release builds are verifier-only: no factory seed is compiled in and provisioning is disabled; they pin the documented test issuer public key and import factory-provisioned rings. Production issuer custody is future work." |
| "Formally verified / Tamarin-proven" | **No** | "No formal verification has been performed. A Tamarin model exists as a draft and has not been machine-checked." |
| "NIST SP 800-88 / physically erased" | **No** | "Crypto-erase style: deleting the non-exportable wrapping key is the defensible step; flash sanitisation is not achieved." |
| "Hardware-backed / TEE / StrongBox" | **Only with positive runtime evidence** | "No unconditional hardware claim; the API 34 emulator reported `software`; wrapping-key security level is not exposed." |
| "Post-quantum / quantum-safe" | **No** | "Ed25519/X25519/HKDF-SHA256/AES-256-GCM are classical; a PQ hybrid is future work." |
| "Unhackable / relay-resistant / production issuer" | **No** | Not claimed. |

## 8. Residual limitations

1. **Device compromise.** Any attacker with app-process access, a rooted
   runtime, or a pre-wipe memory dump sees plaintext, keys and PINs. LETHE
   protects data at rest and in flight against a network attacker and a
   curious/coerced device holder, not against a compromised device.
2. **Malicious endpoint.** A receiver that ignores `PccpV2.enforcePolicy`,
   skips KeySlot destruction, or copies plaintext after a permitted view is
   outside the guarantee. v2 makes the checks explicit and testable, not
   compulsory for a hostile app.
3. **AOTBC measurement limits.** `meta.aotbc` (`tap_ms`, `motion_var`,
   `retries`, `attestation`) is produced and signed by the sender; v2
   recomputes the formula and rejects inconsistency/missing metadata, but a
   malicious sender can claim favourable values; `attestation=true` is not
   verified against TERA in core (the hardware flow requires a valid TERA
   read and sets `attestation=false` when TERA is missing, capping the score
   at 0.6). The score never enters HKDF, so disagreement cannot split keys,
   but it is also not a cryptographic relay or distance proof. Physical
   accelerometer/tap measurements are not yet hardware-validated.
4. **TERA clone window.** TERA is a monotonic counter in a signed tag record
   with a local expected value. An attacker who copies the tag can use the
   copy until the owner next self-attests and increments; a simultaneous
   clone made before that increment is not distinguishable. Rollback of both
   the tag and the app-private counter store is device compromise. Tag
   tearing/lock bits and NTAG215 write endurance are untested on hardware;
   physical two-record NDEF writes/reads are pending.
5. **CoRDe coercion.** CoRDe is procedural: it assumes the coercer accepts
   the decoy vault and does not force the real PIN or inspect app internals.
   Setup must be explicit and the decoy must look plausible. PIN guessing is
   bounded only by PBKDF2 cost (120 000 iterations default; tune to device).
   The UI hides decoy/duress markers and shows only the decoy in duress, but
   the UI remains a research prototype and has not been subjected to a
   coercion/usability study. Corrupt CoRDe state fails closed (locked, classify
   NONE).
6. **Classical cryptography.** Ed25519, X25519, HKDF-SHA256, HMAC-SHA256 and
   AES-256-GCM. No post-quantum KEM/signature. "Harvest now, decrypt later"
   applies to stored flights if session keys or long-term keys are later
   broken.
7. **Best-effort zeroisation.** `wipe()` / `SessionKeysV2.wiped()` zero
   mutable `ByteArray`s, but ART/JVM GC, JIT, crash dumps and copies made by
   libraries may retain material. No memory-safety or native zeroisation
   proof. Python `bytes` are immutable; the reference's wiping is cosmetic.
   `KeySlot` object copies and early-return wipe gaps remain best-effort.
8. **Android Keystore security level.** Identity keys may be
   `software`-reported; the public API used does not report the per-package
   AES wrapping key's level. StrongBox/TEE is not claimed. `allowBackup=false`
   and no-backup storage are configured; plaintext scratch/cache is cleared at
   process start, on lock/duress, before re-view, on delete and via Settings.
9. **Clock.** `TP_WINDOW = 60 s`, `not_before`/`expires_at` and TERA all rely
   on device wall-clock or caller-supplied `now`; clock rollback is a device
   compromise/assumption, and liveness under skew is out of scope.
10. **Physical hardware untested.** NTAG215 two-record ring+TERA writes/reads,
    TERA increments/rollback, accelerometer AOTBC capture and Wi-Fi Direct
    group formation/transfer have not been exercised on two physical phones.
    Emulator runs covered Keystore identity/wrapping, v2 vault/CoRDe and
    loopback TCP only; the emulator has no NFC and did not test Wi-Fi Direct.
    The two-phone hardware run (the two test phones + two NTAG215 rings) is pending.
11. **Multi-policy and viewPackage defaults.** Additional recipient policies
    are created, signed, enforced and selected in core/vault tests; the
    two-phone UI binds the primary policy to the pinned peer ring key, so the
    receiver selects the primary in that flow. `viewPackage` cooperates with
    app-private metadata defaults when a non-product caller omits
    `viewerId`/`viewerPub` (product `LetheViewModel` passes the local
    identity); local metadata tamper requires app compromise, out of scope.
12. **Formal verification.** The Tamarin draft is not machine-checked; no
    lemma is proved. Deterministic tests and vectors are not proofs.

## 9. Nonce, AAD and key-schedule analysis

**Key schedule (`KeysV2.derive`, `KeysV2.chunkKey`).** All derivations use
HKDF-SHA256 with the 16-byte `sessionId` as salt. The salt is public and
carried in the signed tap `meta.session`; security rests on the X25519 shared
secret as IKM, not on salt secrecy. Distinct domain strings separate
`master`, `manifest`, `receipt`, `FSKE`; `chunkKey_i` additionally encodes
`BE32(i)` and `BE32(totalChunks)`, so the same index under a different total
gives a different key. `masterKey` is only an IKM for manifest/receipt/chunk
keys and is never used directly as an AEAD key. `shared` is wiped after
derive; sender derives chunk keys per index and wipes each in `sealFrame`;
receiver re-derives per index and wipes each in `parseFlightStream`; no
subkey is retained across chunks. `SessionKeysV2.wiped()` zeroes all four
buffers and `isWiped` reports it. `VaultStoreV2` create/ingest re-derive and
check `manifestKey = HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")`.

**Nonce construction (`TransferV2.chunkNonce`).**
`nonce_i = sessionId16[0..3] ‖ BE32(i) ‖ BE32(0)` (12 bytes). Within one
session, the 32-bit index makes each nonce unique and each nonce is paired
with a fresh `chunkKey_i`; a nonce is never reused under the same key. Across
sessions, a 4-byte prefix collision has probability ≈ 2⁻³² per pair, but the
AEAD key also changes because the X25519 shared secret is fresh per handshake
(and the full 16-byte session id enters HKDF), so a `(key, nonce)` pair
collision would require ephemeral-key reuse or compromise. The 4 zero bytes
are deliberate deterministic structure, not entropy; this is safe only while
the per-chunk key uniqueness argument holds. Ephemeral X25519 keypairs are
generated per tap (`Crypto.generateX25519KeyPair`) and private keys are wiped
in `finally`; `sessionId` itself is generated by the sender in
`bootstrapTap` (`Crypto.randomBytes(16)`) and echoed by the receiver. The
receiver contributes freshness via its own ephemeral key and nonce.

**AAD (`TransferV2.chunkAad`).** Exact bytes (164):
`"LETHE:v2:AAD"` (12) ‖ `sessionId16` ‖ `sender_pub` (32) ‖ `receiver_pub`
(32) ‖ `policyDigest32` ‖ `SHA256(UTF8(filename))` ‖ `BE32(index)` ‖
`BE32(totalChunks)`. This binds each ciphertext to session, both identities,
policy set digest, envelope filename, chunk position and flight length.
Frame nonce is checked against `chunkNonce(sessionId, index)` during parsing
(`parseFlightStream`), so reorder/duplicate/truncate fail before or at GCM.
Trailing bytes after `expectedChunkCount` frames are rejected; non-final
chunks must be exactly 65 536 bytes and the final chunk 1..65 536 bytes.
`filename` in AAD is the envelope filename (e.g. `report.pdf.enc`); the
manifest MAC covers the full ciphertext digest, size and chunk count.
`verifyStaged(File)` streams frames from `FileInputStream` rather than
reading the whole staged file into memory.

**Manifest and receipt.** `manifestMac = HMAC-SHA256(manifestKey,
"LETHE:v2:manifest" ‖ sessionId16 ‖ BE64(ciphertextSize) ‖ BE32(totalChunks)
‖ SHA256(frames))`. `receiptMac = HMAC-SHA256(receiptKey,
"LETHE:v2:receipt" ‖ sessionId16 ‖ UTF8(manifestMacHex) ‖ BE64(size))`.
Verification is constant-time ASCII comparison
(`TransferV2.verifyManifestMac`, `verifyReceiptMac`). `verifyStaged`
checks size, digest, MAC and decrypts every frame into a discard sink before
the receiver accepts; `openFile` re-verifies and writes only to a temp
sibling.

**PCCP.** `policyDigest32 = SHA256("LETHE:v2:policy" ‖ PythonJson({"policy":
policy, "policies": policies}))`. The envelope signs `"LETHE:PCCP:v2" ‖ 0x00
‖ PythonJson(unsignedMap)` with the sender device key; `unsignedMap` includes
`session_id`, `policy_digest`, `integrity_hash`, `manifest_mac`,
`ciphertext_size`, `chunk_count`, `policy` and `policies`. Policy edits break
the signature. Every `enforcePolicy` overload recomputes
`policyDigest(env.policy, env.policies)` and compares it to
`env.policyDigest` before enforcement (`attack32`). Enforcement order:
signature → policy digest recomputation → session binding (if supplied) →
policy selection → `max_views ≥ 1` → `not_before` → `expires_at` →
`destruction == "cryptographic_erasure"`. Receipt/accept accepts a future
`not_before` (passing an effective timestamp) while still rejecting expired
and invalid policies; view-time enforcement denies a future time-lock without
consuming/destroying the slot.

**Cross-protocol separation.** v2 uses distinct domain prefixes for taps,
responses, master/manifest/receipt/FSKE/AAD/policy/PCCP/TERA. `attack29` checks
v1/v2 signature non-interchange. The v1 canonicalization has no domain tag;
v2 strict decode rejects `version != 2` and frame version bytes other than
`0x02`.

## 10. Remaining code-audit observations (accepted/disclosed)

1. **`viewPackage` defaults.** The vault view still falls back to stored
   `receiverName`/`receiverDevicePubHex` when a caller omits `viewerId`/
   `viewerPub`. The product ViewModel passes the local identity; non-product
   callers relying on metadata defaults are a defense-in-depth limitation
   (local app-private metadata tamper requires app compromise).
2. **Ingest policy selection.** `ingestReceivedPackage` verifies envelope
   signature, peer key, session, digest, manifest MAC, manifest-key schedule,
   max_views ≥ 1 and selects the policy for the receiver (or accepts a
   membership-checked selected policy); full time/expiry/recipient enforcement
   is re-applied at `viewPackage`. The product path comes from
   `RealSessionV2.runReceiver`, which already enforces policy at receipt.
3. **Strict-decode parity.** Kotlin and Python are byte-identical on vectors;
   Kotlin strict decode was tightened for AOTBC/mandatory meta/trust range and
   unknown aotbc fields. Some general unknown-field/edge-case parity remains
   implementation evidence, not a formal equivalence.
4. **`openBytes` holds plaintext in memory.** `openFile` uses a temp file and
   atomic move; `openBytes` returns a `ByteArray` and cannot zero the
   caller's copy. The vault path uses file/stream operations.
5. **AOTBC `attestation` not tied to TERA in core.** `LetheDeviceV2.audit`
   trusts the signed `attestation` boolean after formula consistency; the
   "missing TERA ⇒ attestation=false ⇒ score ≤ 0.6" rule is a hardware-flow
   obligation enforced by the NFC/UI layer (`NfcScreen`, `LetheViewModel`).
6. **Replay snapshot persistence.** `LetheDeviceV2` accepts a
   `replaySnapshot` and exposes `replayMemory`; `RealSessionV2` wires
   persistence through `ReplayStore`. A failed persistence commit is a
   disclosed availability/replay-window limit (bounded ±60 s window).
7. **Early-return wipe gaps.** Some best-effort wipe paths (e.g. early Tap2
   rejection before `completeHandshake`) may leave an ephemeral private key
   until GC. Memory wiping is best-effort throughout.

## 11. Android platform security notes

- **Identity.** API 33+ probes for AndroidKeyStore Ed25519; private material
  is non-exportable and the app only requests signatures. On the API 34
  emulator the identity screen reported `software`, so no TEE claim is made.
  API 26–32 or a failed probe uses a software seed wrapped by a
  non-exportable Keystore AES-256-GCM key (`IdentityStore.kt`); that path is
  not hardware-backed signing. Missing backing key never rotates identity
  silently; explicit reset only.
- **Per-package wrapping.** Each package has its own Keystore AES-256-GCM
  key; deleting it makes the wrapped slot useless. The public API used does
  not report the AES wrapping key's security level, so the app claims only
  wrapping-key deletion confirmation after strict alias-absence checks.
- **Storage.** `allowBackup=false`, no-backup storage, FileProvider limited
  to `cache/opened`; plaintext scratch is cleared at process start, on
  lock/duress, before re-view, on delete and via Settings. Lock/duress clears
  opened cache, pending receiver keys and staged ciphertext.
- **Transport.** Plain TCP (manual IP or Wi-Fi Direct); no TLS. Link
  encryption is transport-level and not peer authentication; all identity
  comes from rings, signed taps/envelope and pinned keys. `INTERNET` is
  declared for local sockets only; no server endpoint, analytics or cloud.
- **Permissions.** `INTERNET` for local sockets; Wi-Fi/NFC permissions as
  needed; no server endpoint, analytics or cloud.
- **Hardware untested.** Physical NTAG215 reads/writes (two records for
  TERA), accelerometer AOTBC, Wi-Fi Direct group formation and two-phone
  hardware runs remain unvalidated in this tree. Emulator runs covered
  Keystore identity/wrapping, v2 vault/CoRDe and loopback TCP; no NFC and no
  Wi-Fi Direct on the emulator.

## 12. Minimum evidence status before the paper

1. **Done:** `V2ProtocolTest` 58/58, `V2SelfTestTest` 22/30/14,
   `RealSessionV2Test` 10/10, `DataV2Test` 7/7, v1 legacy 7/7; Python
   `check_v2_reference.py` 33/33; vectors 816,305 B SHA-256
   `4e109aa6…c053ea`; instrumentation 39/39 on API 34 emulator; lint 0
   errors/13 warnings; debug/release APKs built (hashes in §0).
2. **Done:** policy digest recomputation, mandatory measured AOTBC, TERA
   two-record NFC code, CoRDe destruction/decoy and fail-closed store, v2
   vault erasure timing, `LETHE_FACTORY_MODE` release split (release DEX
   seed-free), streaming `verifyStaged`, time-lock delivery.
3. **Pending:** two-phone hardware measurements per
   `docs/EVALUATION_PLAN_V2.md` and `docs/HARDWARE_TEST_GUIDE.md` (NFC
   NTAG215, TERA, AOTBC, Wi-Fi Direct, CoRDe physical run).
4. **Not done:** Tamarin model is a draft and not machine-checked; no lemma
   proved. Only after a clean archived run may any "formally verified"
   wording appear, scoped to the model.
