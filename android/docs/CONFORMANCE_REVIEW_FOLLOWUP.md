# LETHE Android — Follow-up Conformance Review (`bfb188b`)


> **Provenance note (2027-01-01):** this historical review was an internal AI-assisted review by a delegated subagent using the same provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`), not an independent human/third-party audit. Earlier "independent" wording was corrected. See `AGENT_LOG.md` and `AUDIT_SUMMARY_V2.md`.

**Follow-up target:** commit `bfb188b0549a7fcdf86ee387543dee7af41c36fd` — `fix(android): verify key deletion and preserve identity/slots on transient errors` (on top of `7c9bf0f`).

**Review date:** 31 Dec 2026
**Reviewer:** conformance (task-6), independent of the implementation work
**Baseline:** `docs/CONFORMANCE_REVIEW.md` (task-4), `docs/SPEC_CONFORMANCE.md`, and the task-4 High findings H1–H4.

**Working-tree note.** The code and tests reviewed here are at `bfb188b`; the app source in the working tree matched that commit at the start of review. During/after the review, uncommitted edits appeared in `KeystoreCrypto.kt` (strict `ensureAesKey` lookup), `KeySlot.kt` (a `destroyConfirmed` flag), `IdentityStore.kt` (reset error wording), `VaultStore.kt` (orphan-slot logging) and some UI strings. Those edits appear to address H5, M-B and L-B below, but **they are not part of `bfb188b` and are not credited in this review**. The README/docs set (README.md, `docs/SECURITY.md`, `PROTOCOL.md`, `STATUS.md`, `TESTING.md`, `ARCHITECTURE.md`, `PLATFORM_REVIEW.md`, `CONFORMANCE_REVIEW.md`, screenshots, test-result artefacts) was still **untracked** relative to the code commits. Some of those docs had been updated for the hardening (README/TESTING); others still describe the pre-hardening behaviour (see M-D). This file supplies `docs/CONFORMANCE_REVIEW_FOLLOWUP.md`.

**Verification.** I re-ran the JVM suite from scratch:

```text
.\gradlew.bat :app:testDebugUnitTest --rerun-tasks --console=plain
BUILD SUCCESSFUL in 7s
```

The XML report (`app/build/test-results/testDebugUnitTest/TEST-com.projectlethe.app.CoreProtocolTest.xml`) records **3 tests, 0 failures, 0 errors**: 15/15 invariants, 15/15 attack scenarios, and 8/8 Python-vector groups. The instrumentation artefact `docs/test-results/android-instrumentation.xml` records **14 tests, 0 failures, 0 errors** on `lethe_api34(AVD) - 14`; the lead reports 14/14 passed. I did **not** re-run instrumentation or an emulator, and no physical NFC hardware was available. The new tests are present and their names/coverage are listed below.

---

## 1. Verdict

**PASS WITH CONDITIONS for H1, H3 and H4; H2 is only partially closed. No Blocker; one High (H5) remains at `bfb188b`.**

The hardening is real, not cosmetic:

- **H1** — `loadOrCreate()` no longer creates a fresh identity when existing identity metadata is present but its key cannot be loaded; it throws `IdentityError` ("Nothing was rotated"), and the fatal screen now requires an explicit Retry / ring repair / identity reset. The new instrumentation test deletes the identity alias and confirms no automatic regeneration.
- **H2** — the slot store now distinguishes transient Keystore/IO errors from confirmed unusable state; a missing slot file with a live wrapping key is preserved as `StorageError`/`SlotState.ERROR` instead of being hard-deleted. The missing-file test confirms the wrapping key remains. **However, `KeystoreCrypto.ensureAesKey()` still catches a transient `getKey()` failure as "alias absent" and can generate a new AES wrapping key over the existing alias (H5).**
- **H3** — `deleteKey()` returns a Boolean only after a strict alias-absence check, `hardDelete()` verifies both key absence and file removal, callers propagate failure, and the tests now use `containsKeyStrict` instead of the exception-swallowing `hasKey`. UI/log strings say "confirmed" only after confirmation.
- **H4** — `clearOpenedCache()` now clears `opened`, `stage`, and `lethe-verify`; it is called at process start, Settings, ring repair and identity reset, and the `prepareStaging` failure path cleans its staging directory. The cache test covers all three directories.

No cryptographic/wire-format regression was found; the vector suite and 15/15 + 15/15 JVM suites still pass. The remaining findings are about **one Keystore failure path (H5), ordering/return semantics, test evidence for transient failures, and stale docs**, not a reopened v1 protocol failure. A strict reading of the failure paths still requires H5 plus the four Medium conditions in §3; `H2` is **not fully closed** until `ensureAesKey()` no longer treats a transient `getKey()` failure as absence, and H2/H3 are only partially verified by tests because the new tests do not inject transient Keystore failures or deletion failures.

---

## 2. Task-4 findings — per-finding closure

| Item | Status at `bfb188b` | Evidence | Residual |
|---|---|---|---|
| **H1** — transient Keystore load rotated identity/deleted old keys | **Closed for the reported failure mode** | `IdentityStore.kt:67-81` (throws `IdentityError`; only `createFresh` when mode absent), `:84-103` (explicit reset requires confirmed deletion), `:140,171` (strict alias checks), `:211,241` (delete checks before create); `LetheRoot.kt:119-126, 374-447` (Retry / ring repair / explicit reset with confirms); `LetheViewModel.kt:51-80`; test `KeystoreIntegrationTest.kt:85-105` (missing alias → `IdentityError`, no auto-regeneration; explicit reset only). | No transient-exception fault-injection test; `KEY_MODE` is the sole "identity exists" sentinel (L-A); explicit reset can partially delete two aliases (L-B); security docs still describe old auto-rotation (M-D). |
| **H2** — transient Keystore/IO error hard-deleted a slot | **Partially closed; new High H5** | `SealedKeySlotStore.kt:89-141`: strict alias check, missing file + live key → `StorageError` (not delete), `AEADBadTagException` is the confirmed-corruption path, generic unwrap/wrap/IO errors → `StorageError` without deletion; `:148-205` (`inspect` reports `ERROR`, never silently `DESTROYED` on transient errors); `:214-241` cleanup returns Boolean and defers on `ERROR`; test `VaultIntegrationTest.kt:222-243` removes only the slot file and confirms the wrapping key and `SlotState.ERROR` survive. | **H5:** `KeystoreCrypto.ensureAesKey()` at `KeystoreCrypto.kt:31-49` still converts a `getKey()` exception into "absent" and generates a new AES wrapping key for the same alias, which can orphan the package's wrapped slot. No fault injection for Keystore unavailable / unwrap failure / wrap failure / `destroyIfConsumed`; only the missing-file case is exercised (M-C). |
| **H3** — "key destroyed" was asserted without confirming deletion | **Closed for deletion verification** | `KeystoreCrypto.kt:52-90`: strict `containsKeyStrict`, `deleteKey(): Boolean` retries and verifies alias absence; `SealedKeySlotStore.kt:279-312`: `deleteSlot` throws unless `hardDelete` confirmed key absence and file removal; `KeySlot.kt:112-137`: `destroy()`/`destroyIfConsumed()` return Boolean; `VaultStore.kt:491-519`: `ViewOutcome.deletionConfirmed/deletionError`, UI shows "Cleanup pending" and refuses to claim destruction (`OpenOutcome.kt` diff; `CeremonyScreen.kt:488-580`); tests now use `containsKeyStrict` throughout (`KeystoreIntegrationTest.kt:42-43`, `VaultIntegrationTest.kt:70,79,102,108,124,127,148,163,165`). | No deletion-failure injection test; `KeySlot.destroyIfConsumed()` still returns `true` when `!live` even if the preceding `destroy()` failed (M-B). |
| **H4** — staging/verification plaintext survived process death and was not cleared | **Closed** | `VaultStore.kt:568-572`: clears `opened`, `stage`, `lethe-verify`; callers `AppContainer.kt:47,82,93` (init, ring repair, identity reset) and `SettingsScreen.kt:150`; `LetheViewModel.kt:411-446` cleans staging on failure; test `VaultIntegrationTest.kt:245-264` covers all three dirs. | Viewer copy in `cache/opened` remains the accepted D8/L1 deviation (plaintext already delivered); `clearAllPackages`/`deletePackage` still do not clear the separate `stage`/`lethe-verify` dirs (L-C). No process-death test, only direct method test. |
| **L6** — expiry cleanup before signature (task-4 Low) | **Partially closed** | `VaultStore.kt:417-444`: signature is verified before `destroyForPolicyExpiry`; test `VaultIntegrationTest.kt:175-197` tampers `expires_at` without re-signing and confirms no deletion. | Peer binding is still after the expired-policy cleanup at `VaultStore.kt:452` (M-A): a validly signed envelope with an expired policy from a key that is not the pinned peer can trigger cleanup before rejection. |
| **M2** — no negative/restart tests for integration bindings/replay | **Partially addressed** | New tests: `tamperedPeerRecordAndManifestAreRejectedBeforeSlotUse`, `metadataManifestTamperIsRejectedBeforeSlotUse`, `tamperedUnsignedExpiryCannotDestroyTheSlot`, `missingSlotFileWithLiveWrappingKeyIsLeftForRetryNotDestroyed` (`VaultIntegrationTest.kt:175-286`). | Still no test replaying a persisted Tap1/Tap2 after simulated restart; no payload-hash-tamper **list-status** test; no receiver-label negative test. `ReplayStore` is still untested (M-C). |
| **M1** — wrapped-software/API 26–32 path untested | **Accepted POC residual, unchanged** | `KeystoreIntegrationTest.kt:69-83` still assumes `KEYSTORE_ED25519` without an API guard; native probe tests only; README:93 and STATUS:12 disclose. | API 26–32 fallback remains unvalidated; the test would fail there. Accepted for the POC, but not evidence for minSdk 26. |
| **M3** — peer binding rooted in unsigned `meta.json` | **Accepted residual, unchanged** | `VaultStore.kt:359,452` uses `meta.senderDevicePubHex`; `meta.json` is unsigned; `PROTOCOL.md:140` names it as the stored ceremony value. | App-private consistency record, not a persisted handshake/session binding; v1 envelope has no session id. Must remain stated as such. |
| **Peer/hash/payload in list status** (platform M7) | **Closed** | `VaultStore.kt:359-387`: `peerOk`, `integrityOk`, and actual `payload` SHA-256 checks; status `TAMPERED` on any mismatch; tests for peer and meta-manifest tamper. | No direct test for payload tamper producing `TAMPERED` in `listPackages`; code path is present. |
| **KeySlot return semantics** | **Partially closed** | `KeySlot.kt:80-104`: failed destruction now raises `StorageError` rather than a false AccessError; `VaultStore.kt:491-519` records `deletionConfirmed` and UI handles it. | M-B: `destroyIfConsumed()` returns `true` for `!live` after a failed `destroy()` has already wiped memory. |
| **L7** — delete-then-rename/crash durability | **Closed** | `Transfer.kt:354-365` uses `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)` with fallback; `VaultStore.kt:602-614` and `SealedKeySlotStore.kt:330-342` use Android `AtomicFile`. | No explicit fsync test; not a security finding. |
| **L5** — replay `apply()` durability | **Improved** | `ReplayStore.kt:17` now uses `commit()`. | Still sender-role only and no restart test (accepted POC scope). |
| **Tests** | **Improved, but partial for the hardening** | 8 → 14 instrumentation tests; new names at `KeystoreIntegrationTest.kt:85-105` and `VaultIntegrationTest.kt:175-286`; artefact records 14/14; JVM 15/15 + 15/15 + 8/8 re-run. | No fault-injection for transient Keystore/IO/deletion, no fallback/API 26 test, no restart-replay test, no test for an unconfirmed-deletion return (M-C). |

---

## 3. New / residual findings

### Blocker
**None found.**

### High
#### H5 — `ensureAesKey()` can overwrite an existing slot wrapping key after a transient Keystore `getKey()` failure

**Evidence (target `bfb188b`).** `KeystoreCrypto.kt:30-49`:

```kotlin
val existing = try { keyStore().getKey(alias, null) } catch (_: Exception) { null }
if (existing is SecretKey) return existing
...
return generator.generateKey()
```

A transient Keystore failure on `getKey()` is indistinguishable from "no key exists". The code then runs `KeyGenerator` with the **same alias**. AndroidKeyStore generation with an existing alias replaces the existing key (the Tink Java AndroidKeystore integration explicitly warns: "Existing keys with the same alias will be overwritten"; <https://github.com/tink-crypto/tink-java/blob/main/src/main/java/com/google/crypto/tink/integration/android/AndroidKeystore.java>). `ensureAesKey()` is called by `KeystoreCrypto.wrap()` (`KeystoreCrypto.kt:93-95`), which is called by the per-slot persist callback (`SealedKeySlotStore.kt:314-320`) on every slot load/view persist. A transient `getKey` failure during a persist can therefore replace the per-package AES wrapping key; the existing wrapped slot blob can no longer be unwrapped, and the next `loadSlot()` reaches the tag-mismatch/corruption path and deletes the slot. This loses the package key while the ciphertext is intact.

**Impact.** High: this is the same class of transient-Keystore data loss that H1/H2 were raised for, in the at-rest wrapping layer. It requires a transient Keystore read failure during a slot persist; it does not require an attacker. An attacker with app-private write access is not needed. The working tree currently contains an uncommitted fix that checks `containsKeyStrict(alias)` first and propagates `getKey` errors instead of generating; that fix would address this finding if committed, but it is not part of `bfb188b` and was not reviewed as target code.

**Recommendation.** Never infer absence from a caught `getKey` exception. Use a strict existence check; if the alias exists and `getKey`/cast fails, throw and leave the slot intact. If the alias is absent, generate. Add a fault-injection test for `getKey` failure during `wrap`/slot persist. The existing test suite does not cover this path (M-C).

The four task-4 High findings are otherwise closed or closed in code for their reported failure modes. The remaining issues apart from H5 are Medium/Low; the strict conditions on H2/H3 test evidence are called out in §2.

### Medium

#### M-A — Expired-policy cleanup still precedes peer binding in `viewPackage`

**Evidence.** `VaultStore.kt:417-422` verifies the envelope signature using the envelope's self-asserted `senderPub`. Immediately afterward, `:428-441` calls `destroyForPolicyExpiry(packageId)` when the signed policy is expired. The check that `envelope.senderPub` equals the recorded handshake peer is only at `:446-454`, after destruction. A validly signed envelope generated by any other Ed25519 key, with `recipient` set to the viewer and an expired policy, therefore verifies, triggers slot/wrapping-key deletion, and is rejected later by the expiry gate in `enforcePolicy` (`Policy.kt:225-227`); the peer check is never reached because expiry throws first. The new test (`VaultIntegrationTest.kt:175-197`) covers an **unsigned** expiry tamper only; it does not cover this validly-signed-but-not-the-peer case.

**Impact.** A local attacker able to write the envelope file (or any bug that substitutes an envelope) can force erasure of an otherwise usable package via the peer mismatch path. This requires app-private-storage write access, which the stated threat model treats as device compromise and out of scope, so this is **Medium (defense-in-depth)** rather than a remote finding. It does mean the claim "signature before destructive cleanup" is only partially true: the signature is verified, but the sender is not yet pinned.

**Recommendation.** Move the peer-binding (and ideally the signed-hash/payload) checks before `destroyForPolicyExpiry`, or have the expiry cleanup itself require `envelope.senderPub == meta.senderDevicePubHex`. Add a test with a validly signed non-peer envelope carrying an expired policy and assert the slot survives.

#### M-B — `KeySlot.destroyIfConsumed()` reports confirmed destruction after a failed destruction attempt

**Evidence.** `KeySlot.kt:112-117` returns `true` whenever `!live`. `KeySlot.destroy()` wipes the in-memory key first (`:127-130`) and only then calls the host `onDestroy` (`:131-136`); if the host reports failure, `destroy()` returns `false` but `live` is already false. A subsequent `destroyIfConsumed()` on the same object therefore returns `true` even though persisted key destruction was not confirmed. The current VaultStore call graph does not normally reuse a `KeySlot` after a failed destroy, so this is latent rather than an observed false UI claim; but it violates the new return-value contract in the most security-sensitive boolean in the class.

**Impact.** A future retry path (or a core caller) that reuses the object after a failed destroy could receive `true` and report "key destroyed" while the wrapped key and wrapping key still exist. The current app avoids this by reloading from the store. **Medium (latent API hazard)**.

**Recommendation.** Track a separate `destructionConfirmed` flag (or avoid wiping the in-memory reference before the host confirmation) and base `destroyIfConsumed()`'s return on that flag, not on `!live`. Add a unit test with an `onDestroy` callback that throws: expect `destroy() == false`, and a subsequent `destroyIfConsumed() == false`.

#### M-C — The new tests do not exercise the transient-failure branches that the hardening targets

**Evidence.** The 14-test set (`docs/test-results/android-instrumentation.xml`) covers missing identity alias (`KeystoreIntegrationTest.kt:85-105`), missing slot file with live key (`VaultIntegrationTest.kt:222-243`), strict deletion on the success path (`KeystoreIntegrationTest.kt:40-44`, `VaultIntegrationTest.kt:70-79`), cache cleanup, tampered unsigned expiry, peer/meta tamper and normal lifecycle. It does not inject a Keystore `containsAlias`/`getKey`/`deleteEntry` failure, an unwrap/wrap failure, a slot `onDestroy` failure, or a `StorageError` during expired cleanup. The H1/H2/H3 fixes are therefore code-reviewed but not proven under the transient conditions they were written for. In particular, nothing exercises the H5 `getKey`-failure/overwrite path. There is also still no restart test for the persisted replay snapshot (`ReplayStore.kt:10-22`; no test references it).

**Impact.** A regression in the failure classification (the central H2/H3 change) would not be caught. The happy-path tests can pass while the critical transient branches are broken.

**Recommendation.** Add a Keystore/I/O fault-injection seam (or a fake store) and tests for: unavailable Keystore during identity load; unavailable Keystore during slot load/delete; wrap failure after slot load; `onDestroy` failure; unconfirmed expiry cleanup; `destroyIfConsumed` false; and a simulated process restart replaying a persisted Tap1/Tap2. This is the highest-value remaining test work.

#### M-D — Security/architecture docs still describe the pre-hardening auto-rotation and KeySlot semantics

**Evidence.** `docs/SECURITY.md:102` still says: "Losing the Keystore key invalidates the old ring; the app logs a warning, generates a new identity and ring." `docs/ARCHITECTURE.md:116` says the same ("replaces the identity and re-provisions the ring"). That is the old H1 behavior; `IdentityStore.kt:67-81` now throws and requires explicit reset, and `README.md:99` describes the hardened behavior. `docs/PROTOCOL.md:165` still describes `tryView()` as throwing `AccessError` on failure; the new core can throw `StorageError` when host destruction is unconfirmed. `docs/STATUS.md:3` still labels the snapshot as `7c9bf0f` plus docs, not `bfb188b`.

**Impact.** `SECURITY.md` is the security claim reference; it currently tells a reviewer the app still silently rotates an identity on key loss, which the code no longer does, while the README says the opposite. This is a medium documentation/claim integrity issue, not a runtime defect.

**Recommendation.** Update SECURITY and ARCHITECTURE to "load failure/backing-key absence → fatal Retry/Repair/Reset; no automatic rotation; old ring invalid only after an explicit reset." Update PROTOCOL to note the StorageError path when destruction is unconfirmed and the Boolean return contract. Refresh STATUS to the `bfb188b` snapshot. Keep the README's new failure-path statements as the target wording.

### Low

- **L-A — H1 identity-exists sentinel is only `KEY_MODE`.** `IdentityStore.kt:68` calls `createFresh()` whenever the mode pref is absent, even if other identity prefs (`KEY_PUB`, `KEY_UID`) or an AndroidKeyStore identity alias still exist. A partial-prefs loss with a live alias could therefore still reach `createFresh` and its alias-deletion path. This is not the reported transient-load case, but it is a residual edge of "never silently rotate". Check for any identity metadata/alias before treating the install as first-launch, and throw if only part is present.
- **L-B — Explicit reset is not atomic across both aliases.** `IdentityStore.kt:84-103` deletes `ALIAS_ED25519` and `ALIAS_WRAP` before committing prefs. If the first alias deletion succeeds and the second fails, the error says the old identity was "left in place" even though part of it is already gone. In a consistent install only one of the aliases exists, so this is low probability; the message should say exactly what was confirmed. The explicit user intent makes this an availability rather than a security issue.
- **L-C — Vault-level clear/delete does not clear `stage`/`lethe-verify`.** `VaultStore.kt:547-565` (`deletePackage`, `clearAllPackages`) removes package/opened data, while the new full cache cleanup is in `clearOpenedCache()` (`:568-572`), called at process start, Settings, ring repair and identity reset. A user "clear vault" while a staging/verification directory exists can leave those separate scratch dirs until the next process start. Low; consider calling the full cache clear from the vault-clear path as well.
- **L-D — `KeySlot` view increment/persist ordering is unchanged.** `KeySlot.kt:101-102` increments `views` and then persists. A persistence failure after the increment can leave the on-disk count behind the in-memory count (the prior L8). The new slot store now classifies persist failures as `StorageError`, so no plaintext is returned and no false claim is made, but the counter transactionality remains a low-severity robustness issue.
- **L-E — `VaultStore.summarize` now hashes the entire payload on every listing.** `VaultStore.kt:352-367` reads and SHA-256s each `payload.enc` to validate list status. This is correct and security-positive, but makes package listing O(total ciphertext) I/O; for multi-hundred-MB packages on a phone this is a performance cost. Acceptable for the POC; consider caching the verified hash with invalidation if package sizes grow.
- **L-F — `STATUS` snapshot and test artefact metadata.** `docs/STATUS.md:3` still names the old snapshot; the instrumentation XML places all 14 tests under a `<testsuite name="…KeystoreIntegrationTest">` label even though it includes Vault tests. Cosmetic/reporting only.

### Nit

- The JVM re-run still reports the same deprecation warnings (`isInsideSecureHardware`, `Icons.Rounded.*` AutoMirrored alternatives) and `IdentityStore.kt:270`'s always-true condition. No functional impact.
- `KeystoreCrypto.hasKey()` is now unused by the security/tests (only a convenience); it remains exception-swallowing, so a future caller could misuse it as proof of absence. The KDoc warns against that; consider removing it or renaming `hasKeyForDisplay`.
- The 14-test instrumentation artefact is a single flattened XML; splitting by class would make future coverage reviews easier.

---

## 4. Residual accepted limits (unchanged; keep the wording)

These are accepted for the POC and are **not** counted as defects, provided the docs keep stating them:

- **Peer record is an app-private unsigned consistency record.** `meta.senderDevicePubHex` is written by `CeremonyRunner` from the ceremony identity and compared at the vault (`VaultStore.kt:359,452`). It is **not** a persisted handshake/session binding and the v1 envelope has no session id. Under the stated threat model app-private storage is trusted; a future real receiver must persist/authenticate the handshake result. This is the same M3 residual from task-4 and must not be described as a two-device cryptographic binding.
- **Reference v1 caveats remain:** empty GCM AAD; unkeyed ciphertext manifest (the signed envelope binds it at the app layer); random 96-bit frame nonces with birthday bound; Tap canonical concatenation has no version/domain tags and the challenge response signs the raw challenge; one session key per flight and no FSKE ratchet; no full-transcript domain separation. These are paper/Tamarin/next-version hardening items, not fixed by `bfb188b`.
- **Fallback and hardware:** API 26–32 wrapped-software identity is implemented but not runtime-validated; the API 34 emulator's native Keystore Ed25519 reports `KeyInfo` level **software**, not TEE; there is no StrongBox claim for Ed25519 and no unconditional hardware-backed claim. The NFC NDEF path (now with enabled-state handling and write read-back) still has no physical NTAG215 validation, and the ring is not fed into the ceremony's tap exchange. The backend is still a logical/virtual-peer POC, not a two-device radio implementation.
- **Other POC choices:** embedded demo issuer private key (anyone can mint rings this build accepts); caller-supplied AOTBC with default 1.0 (not measured; no relay/distance claim); plaintext viewer copy in `cache/opened` (viewer copy is outside the key-erasure guarantee; cleared at next process start, Settings, package delete, or vault clear); debug-signed release; public test-vector fixture asset in main assets.
- **No formal verification, no NIST SP 800-88 media-sanitisation claim, no post-quantum claim, no TERA/CoRDe/measured AOTBC/Tamarin implementation.** Nothing in this commit changes that.

---

## 5. Final checklist

### Closure checklist for the task-4 findings

| Check | Result | Evidence |
|---|---|---|
| H1 no-silent-rotation on load/Keystore error | **PASS** | `IdentityStore.kt:67-81`; test `KeystoreIntegrationTest.kt:85-105`. |
| H1 explicit fatal Retry / ring repair / explicit reset (no auto) | **PASS** | `LetheRoot.kt:119-126, 374-447`; `LetheViewModel.kt:51-80`; confirm dialogs. |
| H2 transient vs confirmed-unusable slot classification | **PARTIAL; High H5 open** | `SealedKeySlotStore.kt:89-141,148-205` fixes load/cleanup; `KeystoreCrypto.kt:30-49` still overwrites on `getKey` failure (H5); missing-file test; no fault injection. |
| H2 missing file with live wrapping key preserved | **PASS** | `SealedKeySlotStore.kt:98-101`; test `VaultIntegrationTest.kt:222-243`. |
| H3 verified Keystore deletion | **PASS** | `KeystoreCrypto.kt:66-90`; `SealedKeySlotStore.kt:291-312`; strict tests. |
| H3 unconfirmed deletion never reported as "key destroyed" | **PASS code / one latent core exception** | `VaultStore.kt:491-519`, UI `ViewOutcome`; M-B for `KeySlot.destroyIfConsumed`. |
| H4 all plaintext caches cleared | **PASS** | `VaultStore.kt:568-572`; callers; test `VaultIntegrationTest.kt:245-264`; `prepareStaging` cleanup. |
| Signature before expiry cleanup | **PARTIAL** | Signature `VaultStore.kt:420` before `destroyForPolicyExpiry` at `:431`; peer binding still at `:452` (M-A). |
| Peer/hash/payload binding in list status | **PASS code; tests for peer/meta** | `VaultStore.kt:359-387`; new tests; no dedicated payload-list test. |
| KeySlot return semantics | **PARTIAL** | Boolean/StorageError API and UI handling added; M-B false-success path. |
| New tests for the hardening | **IMPROVED / PARTIAL** | 14/14 instrumentation artefact; 15/15 + 15/15 + 8/8 JVM re-run; no fault-injection/restart tests (M-C). |
| No Blocker/High remains | **FAIL — H5 open at target** | H1/H3/H4 closed; H2 load/cleanup fixed but H5 (wrapping-key overwrite) remains; working tree has an uncommitted apparent fix not part of `bfb188b`. |

### SPEC §8 delta relevant to this commit

- **Quick gate:** Q1 vectors PASS; Q2 batteries PASS; Q3 issuer POC PASS; Q4 canonical PASS current domain; Q5 envelope binding PASS code (metadata-rooted M3); Q6 handshake PASS; Q7 KDF PASS; Q8 transfer/atomicity PASS with accepted viewer copy; Q9 policy/KeySlot PASS happy path (M-B/edge residuals); Q10 Keystore honesty PASS labels; Q11 storage/labels PASS with accepted limits; Q12 claims **needs the M-D doc corrections**.
- **Still FAIL/partial:** H5 (wrapping-key overwrite on transient `getKey` failure), A2/Spec-H5 (public test-vector asset in release assets; public fixtures, not production secrets), C2/G4 (API 26–32 fallback not runtime-tested), H3/H4 checklist (no fault-injection/restart/API 26 coverage). The task-4 guide's "test vectors not in release" and "API 26 coverage" remain the two standing non-code-claim gaps.
- **Closed from the task-4 deltas:** L6 signature-before-expiry is partial (M-A); L7 AtomicFile/Files.move is closed; L5 replay commit improved; F1/F2 happy-path and failure handling improved; G1 H1 identity loss closed; E1/E2 negative tests now present.

### What remains before stronger claims

1. Fix **H5** (`ensureAesKey` must not treat a `getKey` exception as absence; never generate over an existing alias). The uncommitted working-tree version appears to do this; commit and review it.
2. Fix M-A (peer binding before any destructive expiry cleanup) and M-B (confirmed-destruction flag), and add the corresponding tests. The working tree already has a `destroyConfirmed` change for M-B; it is not part of `bfb188b`.
3. Add fault-injection tests for transient Keystore/IO/deletion failures and a restart-replay test (M-C).
4. Update `SECURITY.md`, `ARCHITECTURE.md`, and `PROTOCOL.md` to the hardened behavior (M-D), and refresh `STATUS` to `bfb188b`.
5. Keep the accepted limits in §4 in the README/SECURITY/About screen; do not call the app production-ready, formally verified, hardware-backed, relay-resistant, radio-validated, or unqualified physically erased.

---

## 6. Bottom line

`bfb188b` is a substantive fix, not a cosmetic patch. It closes the task-4 High findings for identity rotation, unverifiable deletion claims, and surviving plaintext caches, and closes the slot-load/cleanup half of H2; the JVM and reported instrumentation suites pass, and the stricter deletion assertions are real. **There is no Blocker; one High (H5) remains at `bfb188b`:** `ensureAesKey()` can overwrite an existing per-package wrapping key after a transient `getKey()` failure. The uncommitted working-tree fix appears to address H5 (and separately M-B/L-B), but it is not part of this commit and must be committed and reviewed. The other remaining gaps are Medium: an ordering hole that lets a validly signed non-peer expired envelope trigger cleanup before peer binding (M-A, local-tamper threat model), a latent `KeySlot.destroyIfConsumed` false-success return (M-B), missing fault-injection tests for the transient branches that motivated H1–H3 (M-C), and stale SECURITY/ARCHITECTURE wording (M-D). These should be fixed or explicitly qualified before repeating unqualified erasure language; none changes the v1 protocol bytes, and the accepted POC limits in §4 remain in force.
