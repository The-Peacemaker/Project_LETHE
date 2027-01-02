# LETHE Android — Independent Conformance and Security Review


> **Provenance note (2027-01-01):** this historical review was an internal AI-assisted review by a delegated subagent using the same provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`), not an independent human/third-party audit. Earlier "independent" wording was corrected. See `AGENT_LOG.md` and `AUDIT_SUMMARY_V2.md`.

**Commit reviewed:** `7c9bf0fa08446b958c60cb72d9e64e1b28cd80ca` ("feat(android): Keystore identity, wrapped vault, nine-phase ceremony UI, NFC ring path, and developer test bench")

**Review date:** 31 Dec 2026
**Reviewer:** conformance (task-4), independent of the implementation work
**Primary references:** `docs/SPEC_CONFORMANCE.md`, the upstream Python reference in `_reference/` (not committed), `tools/vectors/lethe_vectors.json`, `_reference/README.md` and `_reference/blog.txt`.

**Review target note.** The code and tests are at commit `7c9bf0f`. At the time of this review the repository also contained a documentation set in the working tree — `README.md`, `docs/SECURITY.md`, `PROTOCOL.md`, `STATUS.md`, `TESTING.md`, `ARCHITECTURE.md`, `DEV_MODE.md`, `TEST_VECTORS.md`, `ANDROID_PLATFORM_NOTES.md`, `SPEC_CONFORMANCE.md`, `PLATFORM_REVIEW.md`, `AGENT_LOG.md`, and `screenshots/` — which was **untracked** (not part of that commit). I reviewed those documents as the intended companion documentation. The working tree also had uncommitted changes to `IdentityStore.kt`, `KeystoreCrypto.kt`, `KeystoreEd25519.kt`, `SealedKeySlotStore.kt`, `LetheRoot.kt`, `LetheViewModel.kt`, `AndroidManifest.xml`, and new backup/data-extraction XML files; these appear to be post-commit work addressing some High findings. **They are not part of the reviewed commit and are not credited in this review.** The working-tree `LetheViewModel.kt` staging-cleanup change is specifically noted in H4. This file supplies `docs/CONFORMANCE_REVIEW.md`.

**Scope and limits.** I read the protocol core (`app/src/main/java/com/projectlethe/app/core`), the domain/data layers, the self-test suites, the JVM and instrumented tests, the UI code and strings that carry claims, `tools/`, and the docs listed above. I also read the companion `docs/PLATFORM_REVIEW.md` after it appeared and independently verified its four High findings in the committed code; platform-specific items that do not change bytes or v1 semantics are noted there and are not all duplicated here. I did **not** modify app code or run emulator/instrumentation tests, and no NFC-capable hardware was available. I re-ran the JVM tests from scratch:

```text
.\gradlew.bat :app:testDebugUnitTest --rerun-tasks --console=plain
BUILD SUCCESSFUL in 8s
```

The XML report for the rerun (`app/build/test-results/testDebugUnitTest/TEST-com.projectlethe.app.CoreProtocolTest.xml`) records **3 tests, 0 failures, 0 errors**: 15/15 invariants, 15/15 attack scenarios, and 8/8 Python-vector groups. The team's reported 8/8 instrumentation result and manual emulator run are consistent with the test sources and the app's documentation, but they were **not re-run by me**. The 15/15 self-test and attack suites use software identities and the POC issuer, not the Android Keystore; they establish protocol-core logic, not Keystore signing or the UI flow.

---

## 1. Verdict

**PASS for the scoped single-phone POC happy path; FAIL for any unqualified two-device, radio, hardware-backed, or unqualified "key destroyed" claim. No Blocker. Four High findings must be fixed or explicitly qualified.**

The P1–P9 protocol core matches the reference bytes and behaviour that the vector suite covers. The Android-specific closures that the spec required are present: strict tap decoding, the receiver/sender label checks, a persisted replay snapshot, envelope `sender_pub`/manifest binding at the vault, atomic temp-file output, per-package Keystore-wrapped KeySlots, eager final-view destruction, and honest wording in the new security/claim docs. The in-app claim ledger, `SECURITY.md`, `STATUS.md`, and `TESTING.md` correctly label the simulated channels, the embedded demo issuer, the caller-supplied AOTBC, the virtual peer, and the untested hardware/fallback paths. I found no evidence that the implementation relies on the reference's broken issuer fixture or on the Python-default JSON output in an incorrect way.

The four High findings are app-level failure-handling and claim problems, not a discovered failure of the cryptographic wire format. They are the same four High findings independently reached in `docs/PLATFORM_REVIEW.md` §3.2; I trace each to code below. The conditions are:

1. **H1/H2/H3:** a transient Keystore/I/O failure can rotate the device identity, destroy a package KeySlot/wrapping key, or leave a deletion unconfirmed while the UI says "key destroyed". The happy-path tests do not cover these.
2. **H4:** plaintext staging and verification copies can survive process death and are not cleared by startup/Settings/identity reset; the docs' cache-clearing statements must be narrowed or the cleanup implemented.
3. **M1/M2/M3:** the wrapped-software identity path is not runtime-tested; the new integration bindings/persisted replay lack negative and restart tests; the envelope-peer binding at view is metadata-rooted rather than a persisted handshake/session record.
4. **L1/L9:** a few summary/denial lines say "only ciphertext remains" without the viewer-copy caveat; some blanket claims ("Nothing leaves the device", "Keystore custody") need their existing qualifiers adjacent.

Acceptance is for the **POC/demo and the stated threat model**. It is not a production, formally verified, hardware-attested, radio, or two-phone validation. All accepted POC deviations are listed in §4.

---

## 2. What matched (verified)

| Area | Code evidence | Evidence / result |
|---|---|---|
| **P1 — Ed25519 identity** | `core/Crypto.kt:37-62, 170-179`; `core/IdentityStore.kt:21-47, 188-255`; `data/KeystoreEd25519.kt:28-82` | 32-byte public keys, 64-byte signatures; RFC 8032 vector and generated-key vector pass; JVM self-test #1 and vector group 1. Software identities are used by the core tests; Keystore mode is covered by instrumentation on API 34 only (see M1). |
| **P2 — 128-byte ring** | `core/Ring.kt:25-127`; `data/RingStore.kt:19-53`; `data/PocIssuer.kt` | Packed layout, issuer signature over first 64 bytes, recovery hash, issuer verification, 504-byte bound; vector group 2 and self-test #2/#3. The ring is correctly treated as public/cloneable data. POC issuer is embedded by design (accepted deviation, §4). |
| **P3/P4 — tap and handshake** | `core/Tap.kt:28-198`; `core/Handshake.kt:79-319` | Tap canonical concatenation and Python-default meta JSON match the vectors (groups 3–4). Strict decoding rejects wrong tags, field sizes, Base64, missing/mistyped meta, Tap1 `response`, Tap2 missing response. Audit order is issuer seal → signature → freshness → replay → AOTBC. Receiver-name and Tap2 sender-label checks go beyond the reference. Self-tests #4/#5/#8 and the tap/replay attack scenarios (port numbering 4–8 and 13–15) pass; all 15 attacks pass. |
| **P5 — X25519/HKDF** | `core/Crypto.kt:64-118`; `core/Keys.kt:12-31` | X25519 agreement, all-zero peer/shared checks, ephemeral generation, HKDF-SHA256 salt=16-byte session id and info `LETHE:AES256-GCM:v1`; vector group 5 and self-tests #6/#7/#9. AOTBC is not in the KDF. |
| **P6/P7 — frames, manifest, output** | `core/Transfer.kt:32-264, 266-363` | Frame layout, BE32 length including tag, 64 KiB chunk bound, fresh 12-byte nonce, empty AAD, lowercase ciphertext SHA-256, file-side manifest-before-decrypt, temp→rename; vector group 6 and self-tests #10/#11, attacks 1–3. Untrusted length prefixes are bounded before allocation. |
| **P8 — PCCP** | `core/Policy.kt:21-235`; `data/VaultStore.kt:341-441` | Compact sorted canonical preimage and prefixes match vector group 7; policy edit/recipient/expiry tests pass. Vault checks peer binding and the signed hash/manifest chain before releasing the key. |
| **P9 — KeySlot and erasure** | `core/KeySlot.kt:21-173`; `data/SealedKeySlotStore.kt:36-237`; `data/VaultStore.kt:349-441` | Reference 68-byte blob vector group 8; core `tryView()` remains lazy; app calls `destroyIfConsumed()` after successful delivery and on expiry/listing; per-package Keystore wrap/unwrap, GCM-authenticated counters, key deletion + zero/unlink + memory wipe. Instrumentation tests (reported) cover one view, two views, expiry, tamper, delete. |
| **Vault integration** | `data/VaultStore.kt:165-171, 341-441` | `envelope.sender_pub == meta.senderDevicePubHex`; `envelope.integrity_hash == meta.manifestHex`; `FileTransfer.openFile` re-hashes the actual ciphertext before decrypting; expiry passed into the slot; unsupported/bad policy rejected by `enforcePolicy`. |
| **Keystore and at-rest** | `data/KeystoreCrypto.kt:30-127`; `data/IdentityStore.kt:98-255`; `data/SealedKeySlotStore.kt:43-228` | API 33+ probe + native Ed25519; fallback seed wrapped under a non-exportable Keystore AES key and unwrapped only for one signature; no StrongBox request for Ed25519; unknown security level never upgraded to hardware-backed; per-slot wrapping key; `noBackupFilesDir`; `allowBackup=false`. |
| **Claims and product hygiene** | `ui/HomeScreen.kt:184-199`; `ui/SettingsScreen.kt:172-180`; `ui/DeviceScreen.kt:131-140`; `ui/OpenOutcome.kt:73-107`; `README.md`, `SECURITY.md`, `STATUS.md`, `TESTING.md` | The in-app claim ledger and docs state "not formally verified", "not a product", "POC issuer embedded", virtual/simulated channels, caller-supplied AOTBC, no Wi-Fi Direct/QR, no NIST/hardware/radio claim, and roadmap items. I found no "unhackable" or "formally verified" claim outside a negation/limitations statement. |
| **Build / manifest** | `app/build.gradle.kts:11-15, 59-86`; `AndroidManifest.xml` | minSdk 26 / target 34; BouncyCastle 1.78.1; only `NFC` normal permission; NFC feature optional; no INTERNET/LOCATION/STORAGE; `allowBackup=false`; `fullBackupContent=false`; FileProvider exported false and limited to `cache/opened/`. |
| **Tests I re-ran** | `app/src/test/java/com/projectlethe/app/CoreProtocolTest.kt`; `selftest/` | 3 test methods, 0 failures: 15/15 invariants, 15/15 attacks, 8/8 vector groups; vector asset hash `6c296635…` matches `tools/vectors/lethe_vectors.json`. |

The attack battery in `selftest/ProtocolAttackBattery.kt` uses the reference module-docstring order (policy edit 9, recipient 10, expiry 11, view 12, weak tap 13, clone 14, malformed 15); all 15 reference scenarios are present. The implementation is correctly more strict than the reference in several places (unknown tags, field lengths, non-finite AOTBC, receiver labels, Tap2 sender label). These stricter decisions are documented in `docs/PROTOCOL.md` and are compatible with valid reference-generated traffic.

---

## 3. Findings

### Blocker
**None found.**

### High

These are the four findings from `docs/PLATFORM_REVIEW.md` §3.2, re-verified here because they directly affect the spec's identity/erasure claims. They are **not** v1 byte failures; the happy-path code and tests do not exercise these failure modes.

#### H1 — A transient Keystore failure can silently rotate the device identity and delete the old keys

**Evidence.** `IdentityStore.kt:64-71` calls `loadExisting()` and falls through to `createFresh()` on any `null`. `loadExisting` wraps the whole load in `catch (e: Exception) { log(...); null }` (`IdentityStore.kt:98-119`); `loadKeystoreIdentity` and `loadWrappedIdentity` return `null` on any Keystore read/sign/verify/unwrap error without distinguishing "transiently unavailable" from "permanently lost" (`IdentityStore.kt:121-186`). `createFresh()` then deletes `ALIAS_ED25519` and `ALIAS_WRAP` (`IdentityStore.kt:224-226`) and creates a new identity; only a `WARN` log is emitted. `LetheRoot.kt:382-385` tells the user that a start failure "fails closed", but a successful re-create actually replaces the old key.

**Impact.** A transient Keystore `getKey`/`getCertificate`/unwrap failure during load can permanently replace the device identity; the old ring becomes invalid and there is no recovery/backup. This is a data-loss and trust-anchor issue. The fallback mode makes it worse because it deletes the wrapping alias too.

**Recommendation.** Distinguish confirmed absence/invalidation from transient errors with a typed result; do not delete old aliases until a new identity is durably committed; show a blocking retry/error for transient cases; rotate only on explicit user action or confirmed permanent loss. Add fault-injection tests for failing Keystore load and deletion.

#### H2 — A transient Keystore or I/O failure can destroy a package KeySlot and its wrapping key

**Evidence.** `SealedKeySlotStore.loadSlot` calls `hardDelete()` for missing file/alias, file-read errors, unwrap errors, and **any** exception from `KeySlot.load` (`SealedKeySlotStore.kt:76-109`; `hardDelete` at `:183-198`). `hasKey` returns `false` on any exception (`KeystoreCrypto.kt:51-55`), so a transient `containsAlias` failure is treated as "key missing". `KeySlot.load` re-wraps via the `persist` callback in its constructor (`KeySlot.kt:139-172`), so a transient wrap/persist failure lands in the generic catch and hard-deletes the slot. `VaultStore.viewPackage` calls `loadSlot` (`VaultStore.kt:381-387`), and `listPackages`/`summarize` call `destroyIfConsumed` and `inspect` (`VaultStore.kt:295-303`), so listing can also reach the destructive path.

**Impact.** One transient Keystore/IO error can permanently erase a package key and mark a package "Key destroyed" while the ciphertext and original key were intact. One-view packages become unrecoverable. This directly contradicts the "key destroyed" claim in those failure cases.

**Recommendation.** Classify failures; hard-delete only on confirmed GCM/tag authentication failure or confirmed missing/corrupt state. For Keystore-unavailable/IO/transient wrap errors, leave the slot and wrapping key intact, surface a retryable error, and do not call `hardDelete`. Do not use exception-swallowing `hasKey` as proof of absence; use a strict `containsAlias` that propagates errors and add fault-injection tests.

#### H3 — "Wrapping key deleted"/"key destroyed" is asserted without confirming deletion

**Evidence.** `KeystoreCrypto.deleteKey` catches all exceptions and returns `Unit` (`KeystoreCrypto.kt:57-64`). `SealedKeySlotStore.hardDelete` calls it and then overwrites/deletes the file (`SealedKeySlotStore.kt:183-198`); `onDestroy` logs "Keystore wrapping key deleted" before/around the call (`SealedKeySlotStore.kt:207-210`). `KeySlot.destroy` catches `onDestroy` exceptions (`KeySlot.kt:115-127`). UI/log assertions include `VaultScreen.kt:382-384`, `CeremonyScreen.kt:512`, `OpenOutcome.kt:66-70,103`, and `VaultStore.kt:417-420`. The instrumentation tests assert `KeystoreCrypto.hasKey(...) == false` (`VaultIntegrationTest.kt:77,106,125,163`), but `hasKey` returns false when `containsAlias` throws (`KeystoreCrypto.kt:51-55`).

**Impact.** If `deleteEntry` fails (e.g., transient Keystore error), the old wrapping key remains; any wrapped-slot copy could still be decrypted and the central erasure claim is false. The tests can pass without proving the alias is gone.

**Recommendation.** Make `deleteKey` return a Boolean or throw; verify `containsAlias` is false after deletion (with retry); propagate a failure flag through `KeySlot.destroy` and the UI/log; change tests to use a strict `containsAlias` assertion and add a fault-injected `deleteEntry` test. Use "deletion requested/confirmed" wording until confirmed.

#### H4 — Plaintext staging and verification copies can survive process death and are not cleared by startup, Settings, or identity reset

**Evidence.** `AppContainer.init` clears only `vaultStore.clearOpenedCache()` (`AppContainer.kt:45-48`); `VaultStore.clearOpenedCache` deletes only `openedRoot` (`VaultStore.kt:478-481`). `VaultStore.createPackage` writes plaintext to `cacheDir/lethe-verify/<id>/roundtrip.bin` (`VaultStore.kt:205-218`), deleting on normal/catch paths but not on process kill. `LetheViewModel.prepareStaging` copies the selected source into `cacheDir/stage/<uuid>` (`LetheViewModel.kt:369-401`); `startCeremony` deletes staging in `finally` (`LetheViewModel.kt:355-357`) but not on process kill. At commit `7c9bf0f`, a throw inside `prepareStaging` leaves the partially created `stage/<uuid>` because `staging` is assigned only after `prepareStaging` returns (the uncommitted working-tree change wraps this in a cleanup and would fix that sub-case). `SettingsScreen.kt:149-154` clears only `opened`; `LetheViewModel.resetIdentity`/`AppContainer.resetIdentity` do not clear caches.

**Impact.** User-file plaintext can remain at rest in app-private cache after a crash/kill in `stage/` and `lethe-verify/`; it is not exposed through the FileProvider (only `opened/` is), but it contradicts a broad "cache copies cleared" reading and the strong post-view erasure language in summary lines. The accepted viewer-copy deviation (D8/L1) is separate; H4 concerns staging and verification copies too.

**Recommendation.** Add one `clearPlaintextCaches()` that deletes `opened/`, `stage/`, and `lethe-verify/` (and optionally benchmark/dev-test dirs); call it at app start, Settings, identity reset, package delete/clear, and app background/lock if the UX allows. Keep the `prepareStaging` cleanup change. Add a test that leaves files in `stage/`/`lethe-verify/`, restarts the container, and asserts they are gone.

### Medium

#### M1 — The wrapped-software identity path (API 26–32) is not runtime-tested, and the identity instrumentation test assumes native Keystore

**Evidence.** `KeystoreIntegrationTest.kt:67-81` asserts `identity.keyMode == KeyMode.KEYSTORE_ED25519` without an API guard; `KeystoreIntegrationTest.kt:45-65` only exercises the API 33+ probe/native path. The fallback code is in `IdentityStore.kt:194-255` and `KeystoreCrypto.kt:30-93`, but no test forces it and no API 26–32 run was made. The docs acknowledge this: `README.md:93`, `docs/STATUS.md:12`, `docs/TESTING.md:132`, and `docs/SECURITY.md:101`.

**Impact.** `minSdk 26` is a supported range; the code path that must be used on Android 8–12 (and on any API 33+ device whose Keystore probe fails) has no runtime evidence. Running the existing instrumentation suite on API 26–32 would fail at the hard assertion, so the suite as written cannot validate the minSdk contract. The core JVM suites use `SoftwareIdentity`, bypassing `IdentityStore` and Keystore entirely.

**Recommendation.** Add a test-only path to force `WRAPPED_SOFTWARE` (or run on an API 26–32 image) and test create → sign → verify → reload → sign. Split the native-mode assertion on API ≥ 33; assert the fallback on lower levels. This is an accepted, disclosed POC deviation but remains a verification gap.

#### M2 — Integration binding and persisted-replay claims have no negative or restart regression tests

**Evidence.** `CoreProtocolTest.kt:19-45` contains only the three aggregate suites. `VaultIntegrationTest.kt:62-171` covers one/two views, expiry, ciphertext tamper and delete, but no envelope `sender_pub` mismatch, signed-hash/manifest mismatch, wrong session/old package, receiver-label mismatch, or restart-replay case. No test references `ReplayStore`. The relevant checks exist in code (`VaultStore.kt:349-441`; `Handshake.kt:255-287`; `ReplayStore.kt:10-22`), and the docs describe them as checked, but the automated evidence for the negative paths is absent. The 15/15 attack suite is the reference protocol battery, not the Android integration checks.

**Impact.** A regression that removed or weakened the peer binding, the signed-hash check, or the persisted replay snapshot would not be caught by the committed tests. The "checked by code/instrumentation/manual" wording for these items (`README.md:96-97`, `docs/SECURITY.md:51`) overstates the automated evidence.

**Recommendation.** Add JVM/instrumentation tests for: (a) envelope signed by a different key than the stored handshake peer; (b) envelope hash/manifest mismatch and payload tamper before key release; (c) Tap1 addressed to another device; (d) replaying a persisted Tap1/Tap2 after a simulated process restart; (e) second access leaves the key gone. Negative tests are cheap compared with a future regression.

#### M3 — The "handshake peer" binding at view time is an app-metadata consistency check, not a persisted handshake/session record

**Evidence.** `VaultStore.kt:365-373` compares `envelope.senderPub` with `meta.senderDevicePubHex`. That field is written by `CeremonyRunner.kt:246-260` from `identity.publicKey`; `meta.json` is unsigned (`VaultStore.kt:508-510`). `meta.sessionIdHex` is stored (`VaultStore.kt:252`) but never used to gate a view, and the v1 envelope has no session id. `docs/PROTOCOL.md:140` explicitly says the stored value is the "handshake peer" and `docs/SECURITY.md` discloses the virtual peer and device-compromise boundary.

**Impact.** In this single-process, virtual-Bravo POC, the check is sound under the stated assumption that app-private storage is not tampered with: the same identity signs Tap1 and the envelope, and the vault compares the two fields. It does **not** demonstrate a receiver that obtained the key from a live handshake and retained it independently; it is not a session-binding proof. A future two-device receiver must persist the authenticated peer key/session (or authenticate the metadata record) rather than trust a mutable local display/cache field.

**Recommendation.** Keep the check for the POC, but describe it precisely ("envelope.sender_pub equals the sender key recorded from the ceremony") until a real receiver path persists handshake state. Add a test that mismatching `sender_pub` is rejected. This is a design gap for the next phase, not a current remote-attack finding.

### Low

#### L1 — Viewer-copy retention is accepted, but several summary/denial lines say only ciphertext remains

**Evidence.** `VaultStore.kt:398-431` returns the decrypted file in `cacheDir/opened/...`; `clearOpenResult()` only clears UI state (`LetheViewModel.kt:447-449`); the cache is cleared at process start (`AppContainer.kt:45-48`), from Settings (`SettingsScreen.kt:150-154`), on package delete, and before a granted new view. The viewing card discloses this (`OpenOutcome.kt:77-79, 102-107`), and `docs/SECURITY.md:90` and `README.md:78` correctly say the plaintext is not erased. However, `README.md:36` ("after the allowed views only ciphertext remains"), `OpenOutcome.kt:131-137` ("ciphertext remains only as noise"), `CeremonyScreen.kt:568-571`, and the sample brief's "remains only as AES-256-GCM ciphertext" (`LetheViewModel.kt:555-556`) omit the viewer-copy caveat. `docs/STATUS.md:39` already classifies the viewer copy as an accepted POC deviation.

**Impact.** A user reading the summary or the second-access denial could believe no readable copy exists while the app's own cache still holds the permitted view's plaintext. The detailed docs and the viewing card are accurate; this is a consistency/claim precision defect, not a cryptographic gate bypass.

**Recommendation.** Either delete the viewer copy when the viewing session ends (and adjust the viewing-session UX), or change the summary/denial/sample lines to "the package ciphertext remains; a previously viewed plaintext copy is outside the erasure guarantee and is cleared as documented." Keep the cache caveat adjacent to every "only ciphertext" statement.

#### L2 — `PythonJson` is exact for the protocol's current value domain but not a general Python-compatible JSON serializer

**Evidence.** `PythonJson.kt:43` sorts object keys with Kotlin `String` ordering (UTF-16 code units); CPython sorts by Unicode code point. `PythonJson.kt:101-113` converts exponent-form floats to plain decimal strings through `BigDecimal`, whereas CPython emits forms such as `1e-05`. The signed domain is currently fixed ASCII keys and `trust_score` rounded to three decimals; the six float samples in `tap_meta_json_formatting` and all vector groups pass. `ReferenceVectorChecks.kt:221-243` does not test non-ASCII object keys or exponent-form floats.

**Impact.** No current reference-generated tap is affected: its keys are the five fixed names and its trust score is rounded. If a future v1-compatible sender adds arbitrary extra metadata keys or exponent-form floats, the verifier could reject a correctly signed transcript. This is a latent interoperability limitation, not a demonstrated failure.

**Recommendation.** If metadata is ever opened beyond the five fixed fields, implement a code-point comparator and CPython-compatible float formatting, and add vectors with such values. Until then, document the supported value domain (as `PROTOCOL.md:66` does) and consider rejecting extra metadata keys at decode.

#### L3 — Some policy/metadata inputs are more permissive than the spec requires

**Evidence.** `Policy.fromMap` (`Policy.kt:37-68`) reads the five expected fields but does not reject unknown policy keys; `SignedEnvelope.fromJson` (`Policy.kt:196-212`) ignores unknown top-level fields; `Policy.fromMap` accepts any string for `destruction`; `enforcePolicy` (`Policy.kt:220-234`) and `VaultStore.viewPackage` do not reject an unsupported `destruction` value. The reference's `Policy(**d)` rejects unexpected policy keys. The app only creates envelopes with `cryptographic_erasure` and has no external-envelope import path, so this is not currently remotely reachable.

**Impact.** Low. Extra unsigned fields cannot alter the signed preimage, and the app's creation path always uses the supported mode. It is a strict-parsing inconsistency with `SPEC_CONFORMANCE.md` §6.8/§8 E3, not a demonstrated signature bypass.

**Recommendation.** Reject unknown policy keys and unsupported `destruction` values at parse/enforce time, or record explicitly that they are ignored for the POC.

#### L4 — The test-vector bundle (with public test private seeds) is shipped in `src/main/assets`

**Evidence.** `app/src/main/assets/lethe_vectors.json` is byte-identical to `tools/vectors/lethe_vectors.json` (SHA-256 `6c296635…`); it contains the test Ed25519/X25519 seeds and the test issuer seed. It is loaded by `Developer` vector checks (`AppContainer.kt:38-40`; `ReferenceVectorChecks.kt:31-38`) and therefore is in the release APK. It is **not** the app's real identity or the POC issuer key; those are separate and are themselves disclosed POC fixtures.

**Impact.** Low. These are public test fixtures, not production secrets, and the docs' claim ledger identifies the POC issuer as embedded. It does not match `SPEC_CONFORMANCE.md` §8 A2/H5 ("test vectors/seeds not in release") and adds 361 KB of test material to the artifact.

**Recommendation.** If the Developer vector suite must ship, label the asset as public test fixtures and say so in the claims; otherwise move it to debug/test assets and keep release clean. Do not represent the test seeds as active credentials.

#### L5 — Replay persistence is best-effort and single-role

**Evidence.** `ReplayStore.kt:11-22` uses `SharedPreferences.edit().apply()` and one comma-separated list; only the real sender role is loaded/saved (`CeremonyRunner.kt:145, 199`); the virtual receiver's memory is fresh each run. The docs disclose sender-side persistence (`SECURITY.md:133`; `STATUS.md:38`). No restart test exists (see M2).

**Impact.** Low for the POC. `apply()` is asynchronous; an abrupt process death immediately after a handshake may not have persisted the nonce. The single list has no per-role separation, so adding a real receiver in the same app would need separate state. The ±60 s timestamp remains the primary freshness check, and a failed handshake does not save state.

**Recommendation.** Use a durable write for the replay snapshot, keep per-role state when a real receiver is added, and add the restart test from M2.

#### L6 — Expiry cleanup destroys the slot before accepting the envelope signature

**Evidence.** `VaultStore.kt:349-360` reads `envelope.policy.expiresAt` and destroys the slot if expired, before `enforcePolicy(envelope, ...)` at line 363 verifies the signature. A tampered envelope with an expired timestamp and an invalid signature therefore causes key destruction before the tamper is detected. Under the stated threat model, modifying app-private files is device compromise and out of scope; an attacker who can do that already has local control.

**Impact.** Low. No remote path and no key release. It is an ordering/defense-in-depth issue and makes the "every access is re-verified" statement slightly imprecise. If a corrupted envelope happens to carry an expired timestamp, the app destroys a perfectly good slot rather than reporting tamper first.

**Recommendation.** Verify the envelope signature before any destructive expiry cleanup, or make the cleanup conditional on a valid signature and the current package's stored sender binding.

#### L7 — File "atomic replace" is delete-plus-rename and is not crash-durable

**Evidence.** `Transfer.kt:354-361` (`replace`) deletes an existing target then uses `renameTo`; `VaultStore.kt:512-526` (`writeTextAtomic`), and `SealedKeySlotStore.kt:214-228` (`writeAtomic`) use the same pattern. No `fsync`/directory sync is performed. The open path does verify before moving, so partial plaintext is not exposed at the destination on ordinary exceptions.

**Impact.** Low. On a crash between `delete` and `rename`, an existing file can be missing and temp files can be orphaned; on power loss the rename may not be durable. These are availability/durability issues, not confidentiality failures. The tests do not simulate process death.

**Recommendation.** Use a true atomic-replace primitive where available, fsync the temp file and parent directory for metadata/slot updates, and clean orphaned `.tmp-*` files on start. The current same-filesystem delete+rename is acceptable for a POC with the caveat noted.

#### L8 — A failure while persisting an incremented view could leave the on-disk count behind the in-memory count

**Evidence.** `KeySlot.kt:93-95` increments `views` and then calls `persist(toBlob())`, returning the key only if persistence succeeds. `VaultStore.kt:388-395` catches only `LetheException.AccessError` around `tryView`; other persistence/wrapping exceptions propagate without an explicit slot state reconciliation at that point. A write/Keystore failure after the increment but before the write can leave the persisted wrapped blob at the old count while the in-memory key was available (no plaintext returned because the exception aborts before opening).

**Impact.** Low and only on a storage/Keystore failure; the next `listPackages()` may reconcile, but a failure at this point is not a deliberate attack path. It is a fail-closed gap in the counter's transactional semantics.

**Recommendation.** Treat a persist failure as a failed slot (destroy the key/slot) or write the counter before releasing the key in a way that fails closed; add a test with an injected failing persist.

#### L9 — A few user-facing blanket claims need their existing qualifiers next to them

**Evidence.** `README.md:161` says "Nothing leaves the device" although the user can invoke "Open decrypted copy" through the FileProvider and open external links from Settings (`UiFormat.kt:111-132`). `HomeScreen.kt:188-189` says "Android Keystore custody ... are real" without the per-device mode; `HomeScreen.kt:124,132` hardcodes "Ed25519 in Keystore" and "key destroyed after view" even on the wrapped-software fallback or a 2+ view package. `DeviceScreen.kt:131-140` and `SettingsScreen.kt:176-179` do qualify the mode. `SettingsScreen.kt:176` lists NDEF ring read/write code and the wrapped-software fallback under "Implemented and checked on this device", while line 177 and `README.md:93,106` say the fallback was not runtime-tested and NFC is not hardware-validated.

**Impact.** Low. The detailed docs are correct; the short claims can be read more strongly than intended. This is the same class of issue as L1.

**Recommendation.** Qualify "Nothing leaves the device" as "no network egress by the app; user-invoked external viewing/links are outside this statement"; qualify "Keystore custody" with the actual mode; put the NDEF hardware caveat in the same bullet/line as "implemented".

### Nit

- **Attack numbering.** The Android battery is numbered 1–15 in the reference module-docstring order; `lethe_attacks.py main()` and `docs/SPEC_CONFORMANCE.md` §5.2 use a different order. All 15 scenarios are present. Add a one-line mapping note to avoid reviewers thinking an item is missing.
- **IdentityStore comment.** `IdentityStore.kt:48-56` says mode selection is "fixed on first launch"; after the backing key is lost, `createFresh()` re-probes and may choose a different mode with a new identity. That is safe (it does not reuse the old key and the ring is re-provisioned), but the comment should say "fixed for the life of an identity".
- **Build warnings.** The rerun reported deprecation warnings (`isInsideSecureHardware`, several `Icons.Rounded.*` AutoMirrored alternatives) and an always-true condition in `IdentityStore.kt:253`. No functional issue; clean these before release if desired.
- **`README.md` links.** `docs/AGENT_LOG.md` and `docs/PLATFORM_REVIEW.md` were added during the review session, after the code commit; they and this review were untracked at the time of writing. Ensure the full docs set and both reviews are committed together so the README links resolve.

**Cross-review note (platform-specific items).** I independently verified the four High findings in the companion `docs/PLATFORM_REVIEW.md` §3.2 and include them above. I also agree with the platform review's additional items that do not change v1 bytes or the protocol core: NFC adapter-disabled handling and post-write read-back (its M1/M2), display/check of the wrapping key's Keystore security level (M4), `dataExtractionRules` for Android 12+ device transfer (M5), package-summary status not checking sender binding/integrity (M7), silent ring re-provision on an invalid stored ring (M8), and NFC reader lifecycle/debounce (M10). Those should be tracked with the same seriousness as the Low/Medium items above; I did not duplicate all their code evidence here.

---

## 4. Accepted POC deviations — classification

The repository's own `docs/STATUS.md:26-39` lists ten accepted deviations. I agree with the classification for the POC, subject to the conditions below. These are **not** FIDELITY-MUST failures: the byte-level core remains vector-checked.

| ID | Deviation | Evidence | Classification / condition |
|---|---|---|---|
| D1 | **Embedded POC issuer private key** | `PocIssuer.kt:20-36`; `RingStore.kt:40-53`; `README.md:105`; `SECURITY.md:104-106`; `STATUS.md:30`; Home "POC issuer embedded" | **Accepted POC deviation.** The ring's issuer signature is real Ed25519, but anyone with the APK can mint rings this build accepts. It is the largest departure from the paper's factory trust split. Do not claim manufacturer/factory attestation or production issuer trust. |
| D2 | **In-process logical NFC field; physical ring not part of the ceremony** | `InMemoryTapField` (`Handshake.kt:19-40`); `CeremonyRunner.kt:138`; `NfcScreen.kt` is reached only from the Device screen; README/STATUS/SECURITY disclosures | **Accepted as a single-phone simulation.** No radio, no 10 cm proximity, no relay protection. The handshake is real cryptography with a virtual peer. The ceremony uses the stored `ring` and never calls `NfcRing.read`; the NFC ring read/write screen is a separate, untested hardware path (D7). Do not claim a physical ring tap until the read is actually wired into the handshake and tested on hardware. |
| D3 | **In-process logical flight** | `VaultStore.createPackage` (`VaultStore.kt:185-272`); `CeremonyRunner.kt:246-273`; README/STATUS disclosures | **Accepted.** No Wi-Fi Direct/QR/TCP and no radio/energy benchmark. The file is sealed/verified locally; channel separation is architectural only in this build. |
| D4 | **Virtual Bravo peer** | `CeremonyRunner.kt:90-99, 147-153`; `STATUS.md:31, 33`; `SECURITY.md:122` | **Accepted.** A fresh software identity/ring per ceremony; it is not a persistent second device and no independent receiver trust state exists. This is why M3 is a next-phase gap, not a current remote finding. |
| D5 | **Caller-supplied / developer AOTBC** | `DevSettings.kt:13-16`; `CeremonyRunner.kt:48-49, 155`; `LetheViewModel.kt:307`; `SECURITY.md:116-118`; `STATUS.md:32` | **Accepted.** Defaults to 1.0 outside Developer mode; the threshold gate is real but the score is not an RSSI/motion/tap-duration measurement. Do not claim relay resistance, H2, or a measured trust score. |
| D6 | **Vendor-dependent Keystore Ed25519 / wrapped-software fallback** | `KeystoreEd25519.kt:63-82, 34-56`; `IdentityStore.kt:194-255`; `KeystoreCrypto.kt:30-127`; `README.md:92-93`; `STATUS.md:11-12` | **Accepted POC deviation, with a test condition.** On the API 34 emulator the native key was `KeyInfo`-level `software`, not TEE; the app says so. The API 26–32 fallback is implemented and honestly labelled, but untested (M1). No StrongBox or hardware-backed claim without a positive check. |
| D7 | **NDEF NTAG215 path implemented but not hardware-tested** | `NfcRing.kt:26-103`; `NfcScreen.kt:70-153`; `README.md:106`; `TESTING.md:130` | **Accepted as a code path only.** It compiles and is permissioned; no physical NTAG215 read/write, lock/read-only, torn-write or tag-loss test exists. Do not say "NFC validated" without a hardware run. It is not part of the ceremony's tap channel in this build. |
| D8 | **Plaintext viewer copy retained in app cache** | `VaultStore.kt:398-431`; `AppContainer.kt:45-48`; `OpenOutcome.kt:77-79, 102-107`; `SECURITY.md:90`; `STATUS.md:39` | **Accepted POC deviation (already in STATUS #10)**, but align the summary/denial wording (L1). It is cleared at process start, Settings, delete, clear-all, or before a granted new view; it is not cleared by a denied access or by simply dismissing the result. The docs correctly say plaintext delivered is outside the erasure guarantee. |
| D9 | **Debug-signed release APK** | `app/build.gradle.kts:28-31`; `README.md:62, 151`; `STATUS.md:35` | **Accepted for the POC.** Not a production signing/distribution story; install only on test devices. |
| D10 | **Public test-vector asset with test private seeds in release** | `app/src/main/assets/lethe_vectors.json` = tools vector; `README.md:91`; `ReferenceVectorChecks.kt:31` | **Accepted only as public test fixtures**; not a production secret. It conflicts with SPEC §8 A2/H5; label it or move it to debug assets (L4). |
| D11 | **No two-device identity pinning beyond labels** | `STATUS.md:37`; `PROTOCOL.md:140`; `Handshake.kt:221-228`; `VaultStore.kt:365-373` | **Accepted/known v1 limitation.** The responder's name label is signed, not a pre-shared expected key; the envelope is pinned to the sender key recorded from the ceremony. This is the paper's v1 caveat and is not fixed by this POC. |

The app's docs already disclose D1–D11 in some form; the review's conditions are about making the automated evidence and the short wording match those disclosures.

---

## 5. Final checklist (from `SPEC_CONFORMANCE.md` §8)

**Status legend:** PASS = code and available evidence meet the item; PASS with caveat = implemented but with a disclosed limitation/test gap; PARTIAL = some evidence; NOT VERIFIED = not exercised by this review; FAIL = does not meet the item.

### Quick gate

| # | Check | Result | Notes |
|---:|---|---|---|
| Q1 | Vector suite | **PASS** | JVM rerun: 8/8 vector groups; asset hash matches `tools/`. |
| Q2 | Ported batteries | **PASS with caveat** | 15/15 invariants, 15/15 attacks; the spec's "negative tests added beyond the reference suite" is **PARTIAL** (M2), and the failure modes in H1–H4 are untested. |
| Q3 | Issuer anchor | **PASS for POC** | Embedded demo pair is consistent; no external factory; accepted D1. |
| Q4 | Canonical JSON | **PASS current domain** | Current vectors pass; L2 latent non-ASCII-key/exponent limitation. |
| Q5 | Envelope binding | **PASS code / PARTIAL independent proof** | Vault checks sender_pub vs recorded sender key and signed hash vs manifest; M3 explains the metadata root; no dedicated negative test. |
| Q6 | Handshake hygiene | **PASS** | Audit order, receiver/sender label checks, replay snapshot; replay restart is untested (M2). |
| Q7 | Key schedule | **PASS** | Fresh ephemeral, all-zero checks, exact HKDF salt/info, no AOTBC in KDF. |
| Q8 | Transfer/atomicity | **PASS happy path; H4 cleanup caveat** | Temp→verify→rename works; stage/verify plaintext can survive process death and is not cleared by startup/Settings (H4). Viewer copy retained and disclosed (L1/D8). |
| Q9 | Policy/key slot | **PASS happy path; FAIL unqualified "key destroyed" on failures** | `max_views`/`expires_at` reach the slot; eager destruction; wrapped at rest; no NIST claim. H2 (transient failure destroys the slot) and H3 (deletion not verified) break the claim in failure cases. |
| Q10 | Keystore honesty | **PASS labels; High failure-handling and PARTIAL tests** | No StrongBox for Ed25519, no TEE claim on the software-level emulator; fallback untested (M1); H1 (identity rotation on transient load failure), H2/H3 (slot/key failure claims). |
| Q11 | Storage/labels | **PASS labels; H4 and caveats** | Backups off; no network/location/storage permissions; no secrets in logs; NDEF hardware untested; vector test asset in release (L4); H4 staging/verify plaintext caches. |
| Q12 | Claims | **PASS docs; High claim caveats** | In-app claims and README/SECURITY/STATUS/TESTING are candid; H3/H4 and L1/L9 summary wording need alignment; docs not in the reviewed commit. |

### Detailed checklist deltas (items that are not a clean pass)

| Item | Status | Evidence |
|---|---|---|
| A2 — no test seeds/vector JSON in release | **FAIL** | `app/src/main/assets/lethe_vectors.json` is shipped (public fixtures; L4). |
| A4 — deviations register/claim ledger | **PASS** | `STATUS.md:26-39`; `SECURITY.md`; in-app Settings claim ledger. (Docs were untracked at review time.) |
| A5 — release not debug-authored; no hidden factory path | **PARTIAL (accepted POC deviation)** | Release is debug-signed and explicitly labelled; `PocIssuer` is disclosed, not hidden. But the POC issuer private key and the test-vector seeds intentionally ship in the release, so the spec's release/debug separation is not met (D1/L4). |
| B3 — non-ASCII/float canonicalization | **PASS current / latent L2** | Current vectors pass; no non-ASCII-key/exponent test. |
| C2 — Keystore mode/fallback | **PASS code / PARTIAL test** | M1; API 34 emulator native path software-level; fallback not run. H1 is the failure-handling High for the same area. |
| D2 — replay persistence | **PASS code / PARTIAL test** | `ReplayStore` loaded/saved; no restart test (M2); L5 durability. |
| E1 — envelope-to-peer binding | **PASS code / PARTIAL test** | M3 and M2; `VaultStore.kt:365-373`; `meta.json` is unsigned. |
| E2 — signed hash vs actual ciphertext/manifest | **PASS code / PARTIAL test** | `VaultStore.kt:375-378` + `FileTransfer.openFile`; no dedicated mismatch test (M2). |
| E3 — policy edit/recipient/expiry | **PASS** | JVM self-tests/attacks; instrumentation expiry test (reported). |
| E5 — atomic output/cleanup | **PASS happy path / PARTIAL cleanup** | Temp+rename; no late-failure/process-death test; H4 stage/verify plaintext; L7 durability. Viewer copy is accepted D8/L1. |
| F1/F2 — KeySlot/wrapping | **PASS happy path; High H2/H3 on failures** | JVM vector/e2e; instrumentation (reported) one/two views, expiry, tamper, delete; per-slot Keystore key; tests use exception-swallowing `hasKey`. |
| G1 — issuer anchor/pinning | **PASS for POC; H1 identity-loss caveat** | Embedded demo issuer labelled; ring verification; no factory anchor (D1). A transient Keystore load failure can rotate the identity/ring (H1). |
| G2/G3 — transport labels | **PASS** | In-process/virtual disclosed everywhere; no Wi-Fi Direct/QR claim. |
| G4 — API 26–32 runtime | **NOT VERIFIED** | `TESTING.md:132`; M1. |
| G5 — backup/permission hygiene | **PASS** | Manifest and `AppContainer`/`Settings` checks; no INTERNET. |
| Spec H1/H2 — ported suites/vectors | **PASS JVM** | Rerun 3 methods, 15/15 + 15/15 + 8/8. Instrumentation/manual are reported, not rerun. |
| Spec H3 — added negative tests | **PARTIAL** | None for peer/hash mismatch, replay restart; M2. |
| Spec H4 — API 26 & API 33/34 coverage | **PARTIAL/NOT VERIFIED** | API 34 instrumentation reported; no API 26–32. |
| Spec H5 — fixtures not in release | **FAIL** | Public test vector asset in main assets (L4). |
| Spec H6 — docs/claims reflect actual modes/counts | **PASS with caveat** | Strong docs; H3/H4 and L1/L9 wording; docs set was untracked. |
| Spec I — stop-ship items | **High findings H1–H4 open** | H1 identity rotation, H2 slot destruction on transient errors, H3 unverified deletion, H4 plaintext cleanup; the public test asset (L4) is also a non-secret nonconformance. These should be fixed or explicitly qualified before unqualified "key destroyed" claims. |

### Not verified by this review

- The 8 instrumented tests and the manual API 34 emulator flow (reported by the team; test sources and count confirmed; not re-run).
- The Python harness's 10/10 cross-checks (reported in `TESTING.md`; not re-run); the JVM vector suite and the identical asset hash were verified.
- Physical NTAG215 read/write, NFC timing/tag-loss, any second phone, Wi-Fi Direct/QR/TCP, relay/distance, radio/energy benchmarks.
- API 26–32 fallback and any OEM/TEE/StrongBox variation.
- UI at other screen sizes/orientations; battery/energy; accessibility; screenshots of the manual flow were reviewed only as artifacts.
- Formal verification, side-channel testing, memory-dump/flash forensics, and any claim outside the stated threat model.

---

## 6. Bottom line

The protocol core and the Android hardening should be accepted for the **paper proof-of-concept happy path** within the scope stated in `docs/SECURITY.md` and `STATUS.md`. The byte formats, the 15 deterministic invariants/attacks, the 8 reference-vector groups, the signed-envelope/manifest chain, the wrapped KeySlot happy-path lifecycle, and the Keystore/native-plus-fallback design are all present and coherent. No Blocker was found, and no wire-format/crypto failure was found; the four High findings are app-level failure handling and claims (H1–H4), independently reached by the companion platform review.

Before the POC repeats the erasure language without qualification, the lead should fix or explicitly qualify H1–H4: (H1) do not rotate identity on a transient Keystore error; (H2) do not hard-delete a slot on transient Keystore/IO errors; (H3) verify deletion and propagate failure before saying "key destroyed"; (H4) clear `opened/`, `stage/`, and `lethe-verify/` plaintext caches at startup/Settings/identity reset and on package deletion, and update the docs to match. Then close the Medium conditions: (M1) exercise/force the wrapped-software identity path and fix the API assumption in the identity test; (M2) add negative tests for peer/hash binding and restart replay; (M3) describe the envelope-peer check as a ceremony-recorded consistency check until a real receiver persists handshake/session state; (L1) align the "only ciphertext remains" summary and denial lines with the accepted viewer-copy deviation. The documentation's claim ledger, limitations, and roadmap sections are otherwise strong and should be kept intact. The app must not be described as production-ready, formally verified, hardware-backed, relay-resistant, post-quantum, radio-validated, or as using a production issuer without the corresponding implementation and evidence.

*Reviewer confidence: high for the JVM-verified core and code-inspected integration; medium for the reported instrumentation/manual results because those were not re-run; no claim is made about NFC hardware or API 26–32 runtime.*
