> **Final remediation update (2027-01-02):** the remaining SRS/SDD/Report gaps were implemented in code where technically real after the audit/claims rewrite: v3 FSKE ratchet schedule (`fske_ratchet_v3`, v2 wire/vectors preserved), replay-cache freshness/fail-closed hardening, AOTBC hard gates plus signed weak-tap extra verification round bound into v3 keys, per-tap signed TERA binding with pinned/monotonic peer counters, signed issuer revocation list Kotlin core + Android store/import + offline `revoke`/`recover` CLI, CoRDe reserved-package validation and auto-open after confirmed key destruction, release issuer trust-anchor split (`8fe343fc...9f44`, no release private seed stored), release TEE/StrongBox Ed25519 policy + app-level biometric/device-credential signing gate, `FLAG_SECURE`, and eager plaintext-cache clearing. Final evidence: **146/146 JVM, 63/63 API-34 emulator instrumentation, lint 0 errors, Python v2 33/33, v3 10/10, revocation 130/130**; debug/release APK hashes in [TESTING.md](TESTING.md), authoritative status and remaining limits in [STATUS.md](STATUS.md). Where this document still describes pre-remediation gaps (e.g. no v3 ratchet, no FLAG_SECURE, release pins test issuer key, no recovery flow, decoy not auto-opened), **STATUS.md supersedes it**.

# LETHE v2 — Security Analysis, Threat Model and Claim Ledger

Status: **research proof-of-concept, v2 Android product flow fully wired and hardware-only** (app `2.0.0`, versionCode 3). This document covers the v2 core (`app/src/main/java/com/projectlethe/app/core/v2/`), the data/link/UI layers that run v2 end to end, the normative specification `docs/PROTOCOL_V2.md`, and the Python reference `tools/reference_v2.py`. The v1 wire-protocol code is retained for legacy tests/regression; shared primitives (`core/Crypto.kt`, `core/Ring.kt`, `core/KeySlot.kt`, `LetheException`, helpers) remain on the v2 path.

**Audit-corrected (2027-01-01):** see [AUDIT_SUMMARY_V2.md](AUDIT_SUMMARY_V2.md) and the five `AUDIT_*.md` reports. Several earlier claims in this document and the README/STATUS were overstated: FSKE is not forward-secret (per-chunk HKDF, wrapped `masterKey` retained in the KeySlot); AOTBC is a sender-reported admission heuristic (not a security control; formula arbitrary, spoofable, core defaults fail-open at audit); TERA is a device-signed counter with local rollback evidence only (TOFU first contact, equal counters accepted, not clone-proof); CoRDe is procedural and not undetectable (static copy/log/Home/Dev gating issues at audit); "Transfer/Settings/Dev gated while locked" and "no package list while locked" were false at audit; crypto-erasure leaves the decrypted viewer cache copy until cleared; the pinned issuer public key derives from the public test seed so it is not a trust anchor; "time-lock" is an app-enforced view gate, not cryptographic; the internal review was same-model AI-assisted, not independent. Code-fix and test status is tracked in [STATUS.md](STATUS.md) and [TESTING.md](TESTING.md).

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
| APKs | Debug: 21,045,844 B, SHA-256 `228C47027C9A1A5A8AFA81FD4B7833458E684464ED6897AADB2A177CD581BAA2`. Release: 14,864,387 B, SHA-256 `A56C31BF6ED88A7775406D082A90EC3C05BF5F98A2A3C33E4CE39B7DC2D4356C`. Release is still debug-signed (POC convenience). |
| Lint | `0 errors, 13 warnings` |
| Tamarin | Draft model/runner/README in `verification/tamarin/`; **not parsed/proved**; no `output.txt` |

## 1. Assets

| Asset | Where it lives | Confidentiality requirement |
|---|---|---|
| Device Ed25519 identity private key | AndroidKeyStore (API 33+ probe) or wrapped software seed (`IdentityStore.kt`); never exported | Long-term, device-bound |
| Ring image (128 B) | Public NTAG215 NDEF record (`application/vnd.lethe.ring`) and app storage | Public, issuer-authenticated |
| Ephemeral X25519 private keys | Memory only, per handshake (`KeysV2.newEphemeral()`, `HandshakeV2.kt`) | Per-session, wiped in `finally` |
| X25519 shared secret | Memory only (`HandshakeV2.deriveKeys`, `KeysV2.derive`) | Per-session, wiped after HKDF |
| `masterKey`, `manifestKey`, `receiptKey` | Memory during flight; the receiver persists **wrapped `masterKey`** in the per-package KeySlot until erasure (`VaultStoreV2.ingestReceivedPackage`, `SealedKeySlotStore`) | Per-session in memory; wrapped at rest until final view/erasure; `wiped()` is best-effort |
| Per-chunk HKDF keys (domain string `LETHE:v2:FSKE`) | Derived on demand from `masterKey`, wiped after each chunk (`TransferV2.sealFrame`, `parseFlightStream`) | Single-use per chunk; **not forward-secret** — compromise of `masterKey`/KeySlot+wrapping key reveals all chunks |
| Plaintext file | Sender filesystem before sealing; receiver temp sibling during `openFile`; viewer cache after permitted view | Protected until a permitted view |
| Sealed flight ciphertext | Sender/receiver app storage | Confidentiality + integrity under session keys |
| Wrapped KeySlot + per-package AndroidKeyStore AES wrapping key | App-private storage + AndroidKeyStore | Key destruction = crypto-erase step |
| PCCP envelope (policy, signature, digest, MAC) | Transport + app storage | Integrity and policy authorization |
| TERA record (105 B) | Second NDEF record on the same NTAG215 tag | Integrity/rollback evidence, not secrecy |
| CoRDe PIN verifiers + single designated decoy id | App-private JSON (`PinVaultState`, `CoRDe.kt`, `CoRDeStore.kt`) | Coercion resistance is **procedural**; PIN guessing bounded by PBKDF2 cost (PIN policy/throttling weak at audit unless code remediation landed — see STATUS) |
| Factory issuer private key | Offline model only (`tools/issuer_cli.py`); no HSM/production custody implemented | Never on verifier devices; debug builds compile the public documented test seed |
| Pinned issuer public key | Verifier build constant (`BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX` / `IssuerV2.PINNED_PUBLIC_KEY_HEX`) | **Not a trust anchor in this POC:** it derives from the public documented test seed, so anyone can mint accepted rings; no HSM/offline custody/production rotation |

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
   refuse provisioning. Release DEX inspection confirms the **factory** seed
   is absent, but release assets still contain committed public v1 and v2
   vector-fixture seeds (separate, unpinned) and the pinned issuer public key
   is derived from the public test seed. **Therefore the issuer seal is not an
   admission trust anchor: anyone can mint rings the POC accepts.** No
   HSM/offline custody/production key rotation is implemented; `tools/issuer_cli.py`
   is an offline CLI model only; production issuer custody remains future work.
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
| Admission heuristic AOTBC | Sender-reported formula recomputed and checked against `trust_score`; `meta.aotbc` **mandatory** (no legacy trust-score-only path); `trust_score` finite in `[0,1]` and must match recomputed score; threshold 0.7 fail-closed; excluded from HKDF | `V2.aotbcScore`, `AotbcInput`, `HandshakeV2.audit`, `TapCodecV2.validateMetaStructure`, `AotbcCollector` | Implemented/Checked on JVM + emulator; physical tap pending | **Heuristic only, not an admission security control:** inputs are measured and signed by the sender; receiver only recomputes consistency, never compares to its own measurement; a malicious peer can sign fabricated passing values; `attestation` is not bound to TERA in core; weights/threshold arbitrary and uncalibrated (one bad component can pass); core `DEFAULT_AOTBC` fail-open at audit (remediation tracked in STATUS); not a relay/distance proof |
| Key exchange | Ephemeral X25519, zero peer/shared rejection, shared wiped | `KeysV2.derive`, `Crypto.x25519Shared`, `deriveKeys` | Implemented/Checked | Classical only; no PQ hybrid |
| Key schedule | HKDF-SHA256 master/manifest/receipt + per-chunk HKDF with session salt and domain info | `KeysV2.derive`, `KeysV2.chunkKey` | Implemented/Checked | **Not forward-secret:** no ratchet; `masterKey` persisted wrapped in the KeySlot until erasure; compromise of `masterKey` (or KeySlot + wrapping key) derives all chunk keys. Best-effort wiping only |
| Frame confidentiality/integrity | AES-256-GCM per chunk, 12-byte deterministic nonce, 16-byte tag, 64 KiB chunks | `TransferV2.sealFrame`, `parseFlightStream` | Implemented/Checked | Nonce has 4-byte session prefix + 32-bit counter + 4 zero bytes; safety rests on per-chunk key uniqueness |
| Context binding | 164-byte AAD: AAD domain, session, sender pub, receiver pub, policy digest, filename hash, index, total | `TransferV2.chunkAad` | Implemented/Checked | `policyDigest` recomputation now enforced in every `PccpV2.enforcePolicy`; vault create/ingest enforce `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")` |
| Flight integrity manifest | HMAC-SHA256 `manifestKey` over domain, session, size, chunks, digest; verified before release | `TransferV2.manifestMac`, `verifyManifestMac`, `checkCiphertextExpectations` | Implemented/Checked | Keyed MAC closes v1 unkeyed-manifest gap |
| Receipt acknowledgement | HMAC-SHA256 `receiptKey` over domain, session, manifest MAC hex, size; constant-time verify | `TransferV2.receiptMac`, `verifyReceiptMac`, `RealSessionV2` | Implemented/Checked | Link/ACK framing wired in `RealSessionV2`; sender verifies receipt MAC |
| Envelope/policy integrity | Ed25519 PCCP signature over canonical unsigned map with domain `LETHE:PCCP:v2`; strict decode | `EnvelopeV2.canonSigned`, `PccpV2.seal/fromJson` | Implemented/Checked | `policy_digest` recomputed and compared in every `enforcePolicy` overload (`attack32`) |
| Policy authorization | Recipient pub/label selection (multi-policy), `max_views ≥ 1`, `not_before`, `expires_at`, `destruction == cryptographic_erasure` | `PccpV2.selectPolicy`, `enforcePolicy` | Implemented/Checked | `not_before` is an **app-enforced view gate**, not cryptographic time-lock (receiver holds `masterKey` in KeySlot before `not_before`; receipt accepts and stages future `not_before`); expired signed policy destroys slot; time-lock/recipient denial does not consume/destroy slot; `"*"` + concrete label is label-only; multi-policy additional recipients core/vault tests only; core/vault defense-in-depth gaps disclosed in §10 |
| Policy ↔ handshake/session binding | `session_id` signed in envelope; enforced against session and keys; `policyDigest` in AAD | `EnvelopeV2`, `PccpV2.enforcePolicy`, `TransferV2.checkEnvelopeForCiphertext` | Implemented/Checked | `sender_pub` pinned to NFC ring in `RealSessionV2` and vault view |
| TERA record integrity | 105-byte record signed by device key over version/owner/ring_hash/counter; parsed against ring; two-record NDEF read/write wired | `TeraV2.createRecord`, `parseAndVerify`, `NfcRing`, `TeraStore`, `NfcScreen` | Implemented/Checked on JVM + emulator (store); physical NTAG215 pending | Device-self-signed, **not issuer-signed**; rewritable ordinary NDEF (no lock bits); tag lock/tear behaviour and write endurance untested; physical pending |
| TERA rollback evidence | Owner self-attest requires `counter == localCounter`; peer pin requires `counter ≥ lastSeenCounter` | `TeraV2.checkSelfAttest`, `checkPeerPin`, `TeraStore` | Implemented/Checked on JVM + emulator; physical pending | **Not clone prevention:** first contact is TOFU (accepts any/stale counter); **equal counters accepted**; simultaneous clone at current counter indistinguishable; counters in plain SharedPreferences; identity reset clears counters (remediation tracked); rollback rejected only at next contact after higher counter recorded |
| CoRDe PIN classification | PBKDF2-HMAC-SHA256 (120 000 iters default), salt16, hash32, constant-time compare; **both verifiers evaluated unconditionally**; DURESS preferred over REAL | `CoRDe.createState`, `classify`, `PinVerifier`, `CoRDeStore` | Implemented/Checked (JVM + emulator) | No PIN minimum/throttle at audit (constant-work is one thing; guessing resistance for short PINs is weak); not memory-hard; offline/online guessing cheap for short human PINs; Kotlin draws two salts, Python reference shared salt at audit; remediation tracked |
| CoRDe duress behavior | On DURESS: `destroyAllExceptDecoy(single designated decoyId)` destroys every other KeySlot including orphan `.slot` files (confirming each); **shows/filters UI to only the designated decoy (does not auto-open)**; lock/duress scrubs cache, pending keys, staged ciphertext | `PROTOCOL_V2.md` §7; `CoRDeStore`, `VaultStoreV2.markDecoy/destroyAllExceptDecoy`, `LetheViewModel`, `VaultScreen`, `SettingsScreen` | Implemented/Checked (emulator instrumentation for vault/CoRDe; UI behavior statically reviewed) | **Procedural, not undetectable:** real PIN coercion defeats it; static app copy/claim ledger mentions CoRDe/duress/decoy; audit log cleanup lines and Dev/Settings surfaces exposed metadata at audit; Home leaked package list while locked; Dev/Transfer not gated; no coercion UI study; corrupt state fails closed (locked, classify NONE); duress deletion non-atomic; decoy exemption uses unsigned `meta.id` (local tamper outside model). Fix status in STATUS/TESTING |
| Atomic open/cleanup | Temp sibling, verify all tags, atomic rename; failure deletes temp; streaming verify | `TransferV2.openFile`, `verifyStaged(File)`, `replace`, `tempSibling` | Implemented/Checked | `openBytes` returns in-memory plaintext; flash remnants not erased |
| Erasure timing | Final view: increment view counter before releasing key; destroy wrapping key + zero/unlink slot + wipe memory | `VaultStoreV2.viewPackage`, `SealedKeySlotStore`, `KeySlot` | Implemented/Checked (emulator instrumentation) | **Key destruction only, not plaintext erasure:** decrypted viewer copy remains in `cache/opened/...` until cleared (process start, lock/duress, delete, Settings); 64-byte prefix overwrite then unlink (not full wipe); no NIST SP 800-88 physical sanitisation; NAND wear-levelling; no `FLAG_SECURE` unless fixed |
| Key custody | AndroidKeyStore Ed25519 (API 33+ probe), wrapped software fallback; per-package AES-GCM wrap | `IdentityStore.kt`, `KeystoreCrypto.kt`, `SealedKeySlotStore.kt` | Implemented/Checked (emulator reports `software`) | No TEE/StrongBox claim; AES wrapping key security level not exposed by public API |

## 6. Security fixes implemented after the final review

`docs/REVIEW_V2_FINAL.md` is an **internal AI-assisted review (same provider/model family as the implementation, not an independent human audit)**. Its historical sections record pre-remediation PASS WITH FIXES findings; see its superseding post-audit final section for the current verdict (**PASS WITH FIXES after remediation; remaining accepted limitations listed**). The fixes below were verified for the pre-audit remediation; adversarial audits later found additional overclaims/bugs listed in `AUDIT_SUMMARY_V2.md` and tracked in `STATUS.md`.

1. **H1 — single designated decoy.** `VaultStoreV2.markDecoy` clears any stale decoy flags on other packages; `destroyAllExceptDecoy(decoyId)` destroys every slot except the authoritative `decoyId`, including orphan `.slot` files without package metadata; `destroyAllRealKeys()` is deprecated and delegates to `destroyAllExceptDecoy(null)`. `LetheViewModel` calls `destroyAllExceptDecoy(cordeStore.decoyId())` on duress. Emulator tests: `markDecoyEnforcesSingleDesignatedDecoy`, `decoyPackageSurvivesDestroyAllExceptDecoy`, `failedDuressDestructionIsRetriedAndLeavesDecoyIntact`.
2. **H2 — duress UI/opsec (partially fixed; audit found remaining leaks).** Settings hides its package list while CoRDe is enabled and shows a neutral vault-lock card; decoy/duress chips are hidden in duress; unlock notices are neutral ("Vault unlocked"). **Audit residuals (see STATUS for fix status):** Home rendered recent package cards while locked and the top bar used unfiltered package data; static claim/help copy still mentions CoRDe/duress/decoy; the audit log records `"Vault cleanup: N key(s) destroyed"` and designation updates; Dev/Settings remain reachable while locked; duress disable error distinguishes duress. Do not describe the UI as "no indicators anywhere" unless code remediation closes these.
3. **H3 — time-lock delivery.** Receipt/accept validates signature, policy digest, session, recipient, destruction, max views and expiry, but accepts a future `not_before`; view-time `PccpV2.enforcePolicy` denies "policy not yet valid (time-locked)" without consuming or destroying the slot. `RealSessionV2Test.timeLockedPolicyAcceptedAtReceiptAndEnforcedAtView` and emulator `timeLockedPolicyDeniesWithoutConsumingOrDestroyingTheSlot` cover it.
4. **H4 — release issuer split.** Factory seed moved behind `BuildConfig` (`LETHE_FACTORY_MODE`, `LETHE_FACTORY_SEED_HEX`); `PocIssuer`/`IssuerV2` throw in verifier builds. Release APK has no seed hex/bytes and hides v1 legacy suites that require factory provisioning. Vector-fixture issuer is a separate test key, not the debug factory key and not pinned.
5. **M1 — CoRDe fail closed.** `CoRDeStore.isEnabled()` treats a present-but-unreadable/corrupt state key as enabled (vault stays locked) and `classify` returns NONE; missing state (never enabled) remains disabled. Emulator test `cordeCorruptStateFailsClosedAndCannotUnlock`.
6. **M2 — lock/duress scrub.** `unlockVault` (duress), `lockVault`, `disableCoRDe`, and related paths call `scrubLockedState()` / `cleanupTransferResources()` / `clearOpenedCache()`, wiping pending receiver keys, deleting staged ciphertext, clearing opened cache and UI `open` state. **Correction (audit):** Transfer and Developer were **not** gated while locked/duress, and Settings only swaps its CoRDe card wording; the earlier claim that Transfer/Settings/Dev sensitive content is gated was false. See STATUS for code-fix status.
7. **M3 — mandatory AOTBC heuristic.** Strict decode and `LetheDeviceV2.audit` reject a missing/malformed `meta.aotbc`; `trust_score` must be finite in `[0,1]` and equal the recomputed score within tolerance; the legacy trust-score-only path is removed; `attestation` is a boolean; unknown aotbc fields are rejected. **Audit correction:** inputs are sender-reported/signed; receiver recomputes consistency only; this is a heuristic, not an admission security control. Post-audit added hard range gates and removed passing core defaults (see STATUS).
8. **M4 — PINs not in saved state.** Settings/Vault PIN fields use `remember`, not `rememberSaveable`, and clear on submit; PINs are never stored/logged in plaintext.
9. **M5 — constant-work CoRDe classification.** `CoRDe.classify` evaluates both PBKDF2 verifiers unconditionally before combining results; DURESS wins if both match.
10. **M6/L* — hardening.** `VaultStoreV2` create/ingest enforce `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")`; `verifyStaged(File)` streams frames through `FileInputStream` (no whole-file `readBytes` OOM); `FlightV2Stats.manifestHex` misnomer removed; Settings network wording corrected; APK/vector hashes updated. **Correction:** the earlier claim that vectors/Python output were archived was false at audit; `docs/test-results/v2-python-output.txt` has now been added and the vector-hash/run manifest status is in `TESTING.md`. Remaining accepted limits are listed in §7, §8 and §10.
11. **R1 — disabling vault lock/CoRDe requires the real PIN.** `LetheViewModel.disableCoRDe` now requires re-entering the real PIN before disabling CoRDe/vault lock from Settings; a duress PIN or wrong PIN is rejected without disabling the lock or unlocking the vault. This is a UI/ViewModel-only fix (instrumentation recorded before R1; JVM re-run 85/85 after R1; lint 0 errors; release seed scan hits=[]). The review is an internal AI-assisted review, not an independent audit; see `AUDIT_SUMMARY_V2.md` for the later adversarial audit verdict.

## 7. Claim ledger (safe wording)

| Claim | Allowed? | Safe wording |
|---|---|---|
| "v2 is implemented in the Android app" | **Yes** | "The Android app (2.0.0) runs the v2 protocol end to end in a hardware-only two-phone flow; v1 wire-protocol code remains for legacy tests/reference; shared primitives are used by v2." |
| "The v2 core implements the nine LETHE phases and the v2 hardening suite" | **Yes, as implementation** | "The v2 implementation covers domain-separated transcripts, full-transcript challenge response, session/policy-bound AAD, per-chunk HKDF subkeys, authenticated manifest/receipt, a device-signed TERA counter, procedural CoRDe and the debug-factory/release-verifier build split, exercised by the JVM/Python/emulator test suites (final synced counts in TESTING/STATUS)." |
| "Byte-compatible between Kotlin v2 and Python v2" | **Yes** | "Kotlin and Python v2 produce byte-identical outputs for the committed 816,305 B `lethe_v2_vectors.json` fixtures (SHA-256 `4e109aa6…c053ea`); 14 vector checks are run in JVM and Python (11 vector groups)." |
| "All 32 scripted v2 attacks are blocked" | **Yes, as a deterministic battery** | "32/32 scripted negative cases are rejected in the JVM suite and Python harness (deterministic; not statistical, not a proof)." |
| "v2 fixes the v1 punch list" | **Qualified** | "At protocol and app-layer level v2 implements X, Y, Z; physical NFC/TERA/AOTBC/Wi-Fi Direct behaviour remains pending on two-phone hardware." |
| "Policy is bound to handshake and ciphertext" | **Qualified** | "`session_id` and `policy_digest` are signed in PCCP, the policy digest is recomputed in every enforcement path and bound into every frame AAD; peer-ring pinning is enforced by the link/vault layer. Standard signed metadata + AAD composition, not a novel primitive; `not_before` is an app-enforced view gate, not cryptographic time-lock." |
| "AOTBC is measured" | **No / heavily qualified** | "AOTBC is a sender-reported admission heuristic: the honest app measures tap timing, accelerometer variance, retries and TERA presence, and the receiver recomputes the formula and fails closed below 0.70, but the inputs are signed by the sender and the receiver only checks consistency. It is spoofable by a peer owning its key, weights are arbitrary/uncalibrated, and it is not a relay/distance or physical-tap security control." |
| "AOTBC security control / relay resistance / physically measured admission" | **No** | Not claimed. Mention the heuristic only as telemetry/admission gate with explicit spoofability caveat. |
| "TERA prevents cloning" | **No** | "TERA is a device-signed monotonic counter with local rollback evidence after first contact (TOFU first contact accepts any/stale counter; equal counters are accepted; a simultaneous clone at the current counter passes). It does not prevent cloning and does not replace the device key." |
| "CoRDe resists coercion / undetectable" | **Qualified / No** | "CoRDe provides a procedural duress-PIN path that destroys all real KeySlots except the single designated decoy and shows only the decoy (does not auto-open it), with the stated limit that revealing the real PIN yields the real vault. Static app copy, logs and Dev/Settings surfaces can reveal the feature; no coercion study; not undetectable." |
| "Release builds carry no issuer private key" | **No (scope)** | "Release builds carry no factory issuer seed and are verifier-only; however assets contain committed public v1/v2 vector-fixture test seeds, and the pinned verifier issuer public key derives from the public documented test seed, so anyone can mint rings the POC accepts. It is not a trust anchor; production custody is future work." |
| "Release issuer trust anchor / verifier trust split verified" | **No** | Not claimed. Say "debug-factory / release-verifier build split; pinned test issuer is public/demo-only". |
| "FSKE / forward-secure key evolution / forward secrecy" | **No** | "Per-chunk HKDF-derived subkeys (not forward-secret). There is no ratchet; the receiver stores the wrapped `masterKey` in the KeySlot until erasure, and compromise of `masterKey` decrypts all chunks. True forward secrecy is future work." |
| "Independent review" | **No** | "Internal AI-assisted review (same provider/model family, separate contexts) and five internal adversarial audits; not an independent human/third-party audit." |
| "Formally verified / Tamarin-proven" | **No** | "No formal verification has been performed. A Tamarin model exists as a draft and has not been machine-checked; no lemma is proved." |
| "NIST SP 800-88 / physically erased" | **No** | "Crypto-erase style: deleting the non-exportable wrapping key is the defensible step; the decrypted viewer copy remains in app cache until cleared, and flash sanitisation is not achieved." |
| "Hardware-backed / TEE / StrongBox" | **Only with positive runtime evidence** | "No unconditional hardware claim; the API 34 emulator reported `software`; wrapping-key security level is not exposed." |
| "Post-quantum / quantum-safe" | **No** | "Ed25519/X25519/HKDF-SHA256/AES-256-GCM are classical; a PQ hybrid is future work." |
| "Unhackable / relay-resistant / production issuer" | **No** | Not claimed. |
| "No package list while locked / no decoy/duress indicators anywhere / all screens gated" | **No (at audit)** | Withdraw unless the code remediation and tests in STATUS/TESTING verify it. Describe actual per-screen gating and any remaining static copy/log limitations. |

## 8. Residual limitations

1. **Device compromise.** Any attacker with app-process access, a rooted
   runtime, or a pre-wipe memory dump sees plaintext, keys and PINs. LETHE
   protects data at rest and in flight against a network attacker and a
   curious/coerced device holder, not against a compromised device.
2. **Malicious endpoint.** A receiver that ignores `PccpV2.enforcePolicy`,
   skips KeySlot destruction, or copies plaintext after a permitted view is
   outside the guarantee. v2 makes the checks explicit and testable, not
   compulsory for a hostile app.
3. **AOTBC measurement limits (audit-corrected).** `meta.aotbc` (`tap_ms`,
   `motion_var`, `retries`, `attestation`) is produced and signed by the
   sender; v2 recomputes the formula and rejects inconsistency/missing
   metadata, but a malicious sender can claim favourable values that pass
   (red-team forged score 0.985); `attestation=true` is not verified against
   TERA in core. The hardware UI requires a valid TERA read before pinning and
   **throws/aborts** when TERA is missing/invalid; it does not construct an
   `attestation=false` path scoring 0.6 (the earlier doc claim was wrong).
   The weights/threshold are arbitrary and uncalibrated; one component can be
   arbitrarily bad and pass (e.g. 10 s tap, motion_var=1000, 100 retries with
   attestation=true → 0.8). Core APIs defaulted to a passing `DEFAULT_AOTBC`
   (fail-open API; remediation tracked in STATUS). The score never enters
   HKDF, so disagreement cannot split keys, but it is not a relay or distance
   proof. Physical accelerometer/tap measurements are not hardware-validated.
4. **TERA limits (audit-corrected).** TERA is a device-self-signed counter in
   a rewritable NDEF tag record, not issuer-signed. It detects a **lower**
   counter relative to locally stored counters on later contact: first contact
   is TOFU and accepts any/stale counter; **equal counters are accepted**
   (strict `<` check), so a copied tag at the current counter and simultaneous
   clones pass. Counters are plain SharedPreferences; identity reset clears
   the counter store (including peer last-seen unless code remediation narrows
   it); WRITE_OWN can lower a tag after local rollback; no tag lock bits. Tag
   tearing/endurance and physical two-record NDEF writes/reads are pending.
5. **CoRDe coercion (audit-corrected).** CoRDe is procedural: it assumes the
   coercer accepts the decoy vault and does not force the real PIN or inspect
   app internals. Setup must be explicit and the decoy must look plausible.
   PIN guessing for short human PINs is cheap despite PBKDF2 (120 000
   iterations is not memory-hard); no minimum length/throttle at audit unless
   code remediation landed (see STATUS). Static app copy/claim ledger mention
   CoRDe/duress/decoy; audit log cleanup lines and Dev/Settings surfaces
   exposed metadata; Home leaked package metadata while locked; Dev/Transfer
   were not gated; duress mode shows/filters to the decoy (no auto-open); no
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
   Slot-file overwrite is a 64-byte prefix then unlink, not a full secure
   erase.
8. **Android Keystore security level and plaintext cache.** Identity keys may
   be `software`-reported; the public API used does not report the per-package
   AES wrapping key's level. StrongBox/TEE is not claimed. `allowBackup=false`
   and no-backup storage are configured; the decrypted viewer copy remains in
   `cache/opened/...` until cleared (process start, lock/duress, delete, or
   Settings) — **not plaintext erasure at view completion**; no `FLAG_SECURE`
   unless code remediation adds it; FileProvider exposes `cache/opened/` for
   external viewer copies, which are outside the guarantee.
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
    receiver selects the primary in that flow (core is reachable; UI is a
    dead-letter for extra recipients). `viewPackage` cooperates with
    app-private metadata defaults when a non-product caller omits
    `viewerId`/`viewerPub` (product `LetheViewModel` passes the local
    identity); local metadata tamper requires app compromise, out of scope.
    `ingestReceivedPackage` accepts a membership-checked `selectedPolicy`;
    `"*"` with a concrete label is label-only; KeySlot `expires_at` was
    truncation-prone at 32 bits for far-future policies (product UI limits 30
    days). See §10 and STATUS for any code fixes.
12. **Formal verification.** The Tamarin draft is not machine-checked; no
    lemma is proved; no game-based definitions or reductions exist. Deterministic
    tests and vectors are not proofs.
13. **Issuer/trust-anchor and release-flow limits.** The pinned issuer public
    key derives from the public documented test seed, so anyone can mint rings
    the POC accepts; release assets contain public v1/v2 vector test seeds; the
    release APK is debug-signed; fresh release provisioning may not show the
    device public key and rotating identity in release can strand the ring
    (code-fix status in STATUS); no HSM/offline custody/production rotation.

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
receiver re-derives per index and wipes each in `parseFlightStream`. **Audit
correction:** the per-chunk HKDF schedule is **not forward-secret** (no
ratchet); `masterKey` is retained by the sender through the flight and by the
receiver wrapped in the KeySlot until erasure, and compromise of it derives
every chunk key. The wire domain string `LETHE:v2:FSKE` is retained for
compatibility; docs call it per-chunk HKDF subkeys. `SessionKeysV2.wiped()`
zeroes all four buffers and `isWiped` reports it. `VaultStoreV2` create/ingest
re-derive and check `manifestKey = HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")`.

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
   trusts the signed `attestation` boolean after formula consistency; there
   is no core link to TERA. The hardware UI requires a valid TERA read and
   aborts/throws if TERA is missing (it does not produce a 0.6-scored
   `attestation=false` path). TERA is not carried in/bound to the tap
   transcript. Score is excluded from HKDF and is a sender-reported heuristic.
6. **Replay snapshot persistence.** `LetheDeviceV2` accepts a
   `replaySnapshot` and exposes `replayMemory`; `RealSessionV2` wires
   persistence through `ReplayStore`. A failed persistence commit is a
   disclosed availability/replay-window limit (bounded ±60 s window).
7. **Early-return wipe gaps.** Some best-effort wipe paths (e.g. early Tap2
   rejection before `completeHandshake`) may leave an ephemeral private key
   until GC. Memory wiping is best-effort throughout.
8. **Issuer trust anchor and release flow (audit).** The pinned issuer public
   key derives from the public test seed; anyone can mint POC rings accepted
   by the release verifier. Release assets include public v1/v2 vector test
   seeds. The release is debug-signed; a fresh release install may not show
   the device public key needed to request a ring, and rotate-identity in
   release can discard the old key before the new ring exists. Code-fix status
   in STATUS.
9. **UI privacy/gating (audit).** At audit, Home rendered recent package
   metadata while locked, the top bar used unfiltered package data, static
   app copy mentioned CoRDe/duress/decoy, the audit log exposed cleanup/setup
   metadata via Dev, Dev/Transfer were not gated while locked, and disabling
   the lock distinguished duress from wrong/real PINs. See STATUS/TESTING for
   remediation and test status; do not claim strict indistinguishability.
10. **CoRDe meta-ID tamper and non-atomic duress (red-team).** Duress decoy
    exemption reads unsigned `meta.id`; local tamper of a real package's
    `meta.id` to the decoy id can preserve its slot under duress (requires
    app-private write, outside stated model). `decoyId == null` with enabled
    state destroys all keys; duress deletion is non-atomic across a kill.
11. **Transport hints and DoS (red-team).** `FLIGHT_META` `mime_type` and
    `original_size` are unsigned hints; pre-auth `READY` discloses device name
    and public key to local hosts; a slower/held connection can DoS; peer error
    strings reach UI/log. No MITM bypass of signed data was found.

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
  to `cache/opened`; the decrypted viewer copy remains in `cache/opened/...`
  until cleared at process start, on lock/duress, before re-view, on delete or
  via Settings — it is **not** cleared at view completion, and no NIST
  SP 800-88 / physical-erasure claim is made. Lock/duress clears opened cache,
  pending receiver keys and staged ciphertext. No `FLAG_SECURE` unless code
  remediation adds it.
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

1. **Baseline done (pre-audit remediation; final synced counts in TESTING/STATUS):**
   `V2ProtocolTest` 58/58, `V2SelfTestTest` 22/30/14, `RealSessionV2Test`
   10/10, `DataV2Test` 7/7, v1 legacy 7/7; Python `check_v2_reference.py`
   33/33 (output now archived); vectors 816,305 B SHA-256
   `4e109aa6…c053ea`; instrumentation 39/39 on API 34 emulator; lint 0
   errors/13 warnings; debug/release APKs built (hashes in §0 baseline).
2. **Done (implementation):** policy digest recomputation, mandatory
   `meta.aotbc` (sender-reported heuristic), TERA two-record NFC code, CoRDe
   destruction/decoy and fail-closed store, v2 vault key-destruction timing,
   `LETHE_FACTORY_MODE` release split (release DEX has no factory seed),
   streaming `verifyStaged`, time-lock delivery as app-enforced view gate.
   **Not security guarantees:** see §7/§8 for corrected limits (AOTBC
   spoofable heuristic, TERA TOFU/equal counters, CoRDe procedural, issuer
   public test seed, plaintext cache).
3. **Pending:** two-phone hardware measurements per
   `docs/EVALUATION_PLAN_V2.md` and `docs/HARDWARE_TEST_GUIDE.md` (NFC
   NTAG215, TERA, AOTBC, Wi-Fi Direct, CoRDe physical run). No measurements
   collected yet; AOTBC has no empirical calibration.
4. **Not done:** Tamarin model is a draft and not machine-checked; no lemma
   proved; no game-based definitions/reductions. Only after a clean archived
   run may any "formally verified" wording appear, scoped to the model.
5. **Not a research contribution yet:** no hardware evaluation, baselines,
   performance results, user study, or formal proofs; low novel delta
   (engineering/systematisation report defensible).
