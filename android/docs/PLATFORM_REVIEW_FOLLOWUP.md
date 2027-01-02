# LETHE Android — follow-up platform review


> **Provenance note (2027-01-01):** this historical review was an internal AI-assisted review by a delegated subagent using the same provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`), not an independent human/third-party audit. Earlier "independent" wording was corrected. See `AGENT_LOG.md` and `AUDIT_SUMMARY_V2.md`.

**Review target:** commit `bfb188b` (`fix(android): verify key deletion and preserve identity/slots on transient errors`), compared with the task-5 review of `7c9bf0f` in [PLATFORM_REVIEW.md](PLATFORM_REVIEW.md).

**Method.** Static diff review of `7c9bf0f..bfb188b` and the resulting code. I did not modify app code and did not start an emulator or run instrumentation tests. The lead reports **14/14 instrumentation test methods pass** on the API 34 emulator, including strict `containsAlias` deletion checks, missing-identity no-rotate, missing-slot-file preservation, tampered unsigned expiry, peer/manifest tamper, and cache cleanup. Those results are cited as **lead-reported**; the test source was inspected.

**Working-tree note.** At review time `README.md`, `SECURITY.md`, `STATUS.md`, `TESTING.md`, and other docs were untracked, and `.gitignore` was modified; app code was clean at `bfb188b`. The review references the commit. Documentation observations about the working-tree docs are marked as such.

---

## 1. Verdict

**PASS for the scoped single-phone POC. No High or Blocking finding remains from task-5. H1–H4 are closed on the paths reviewed.**

- **H1–H4:** closed. The identity no longer rotates on a load/Keystore error; slot loading distinguishes transient errors from confirmed destruction; wrapping-key deletion is verified by strict alias-absence checks and surfaced as "Cleanup pending" when unconfirmed; plaintext scratch/cache directories are cleared at process start, Settings, and ring/identity reset.
- **M1, M2, M5, M6, M7:** closed. NFC enabled-state handling and read-back verification are in; backup/data-extraction rules are in; slot/meta/envelope writes use `AtomicFile`/atomic move; vault list status checks peer binding, the signed hash, and the actual ciphertext hash.
- **M3:** closed for the previous contradiction (claim ledger split into "Implemented in code" and "Validated in the 31 Dec 2026 API 34 emulator session"; NDEF/fallback explicitly marked untested). A stale **8/8** instrumentation count remains (R4).
- **M4:** accepted residual. The public API does not report the per-package AES wrapping key's security level; the claim ledger now says so and makes no TEE/StrongBox wrapping claim.
- **M8:** closed. An invalid stored ring is no longer replaced automatically; the fatal screen offers explicit ring repair.
- **M9, M10, L4:** partially closed. Tests grew from 8 to 14 methods and cover the new failure paths; fallback/NFC/fault-injection/FileProvider/backup remain untested, reader mode is still not explicitly toggled in `onPause`/`onResume`, and `DevSettings` still uses `apply()`.
- **L2:** closed. README now says a user-initiated "Open decrypted copy" is the only way a decrypted copy leaves app-private storage.
- **L1, L3, L5:** residual Low items (Home still says "one view" despite multi-view policies; orphan-slot cleanup is still absent; a few wording/edge items remain).

**New findings:** one **Medium** residual (**R1**, `KeystoreCrypto.ensureAesKey` still treats a `getKey` exception as absence) and several **Low** items (R2–R8). There is **no new High/Blocking** issue. The prior scope limits remain: this is still a single-phone simulation, not two devices, a real NFC tap, Wi-Fi Direct/QR transport, or a hardware-backed/TEE implementation.

---

## 2. Per-finding status

| ID | Task-5 finding | Status at `bfb188b` | Evidence / residual |
|---|---|---|---|
| H1 | Transient Keystore failure rotated identity / deleted old keys | **Closed** | `IdentityStore.loadOrCreate` only creates on first launch; existing metadata is loaded or throws `IdentityError` (`IdentityStore.kt:67-81`). `loadExisting` no longer swallows errors (`:114-129`); `createFresh` requires strict alias deletion (`:202-272`); `reset` verifies deletion and commits metadata (`:84-103`). Fatal screen offers Retry, explicit ring repair, and explicit identity reset (`LetheRoot.kt:122-127,392-405`). Test `missingIdentityBackingKeyDoesNotSilentlyRotate` (`KeystoreIntegrationTest.kt:85-105`). Residual R3 (partial reset message), accepted fallback test gap. |
| H2 | Transient Keystore/IO failure destroyed a package KeySlot | **Closed** (core) | `SealedKeySlotStore.loadSlot` uses strict `containsAlias`, preserves a missing file when the wrapping key exists, and only destroys on confirmed absent key / AEAD tag failure / malformed header (`SealedKeySlotStore.kt:89-141`). `inspect` reports `ERROR` rather than "destroyed" (`:148-205`); `destroyIfConsumed` returns false on transient state (`:213-241`); `hardDelete` verifies key and file deletion (`:291-312`). Test `missingSlotFileWithLiveWrappingKeyIsLeftForRetryNotDestroyed` (`VaultIntegrationTest.kt:222-243`). Residual R1 (helper-level). |
| H3 | "Wrapping key deleted"/"key destroyed" claimed without verification | **Closed** | `KeystoreCrypto.deleteKey` returns `Boolean`, retries, and requires strict `containsAlias` absence (`KeystoreCrypto.kt:61-90`). `hardDelete` verifies key + file removal (`SealedKeySlotStore.kt:291-312`); `KeySlot.destroy`/`destroyIfConsumed` return `Boolean` (`KeySlot.kt:112-137`); `VaultStore` only marks `keyDestroyed` when deletion is confirmed (`VaultStore.kt:491-520`); UI shows "Cleanup pending" and retry when unconfirmed (`OpenOutcome.kt:46-106`). Tests use strict `containsKeyStrict` (`VaultIntegrationTest.kt:163-167`; `KeystoreIntegrationTest.kt:92-103`). Residual R2 (edge). |
| H4 | Plaintext stage/verify caches survived and were not cleared | **Closed** | `VaultStore.clearOpenedCache` now deletes `opened`, `stage`, and `lethe-verify` (`VaultStore.kt:568-572`); `AppContainer.init` calls it (`AppContainer.kt:45-48`); Settings and ring/identity reset call it (`LetheViewModel.kt:529-535,549-559`; `AppContainer.kt:79-86,90-98`). `prepareStaging` cleans on failure and caps input at 100 MiB (`LetheViewModel.kt:405-448,594`); `startCeremony` still deletes staging in `finally` (`:391-393`). Test `clearingPlaintextCacheRemovesOpenedStageAndVerificationDirs` (`VaultIntegrationTest.kt:245-264`). Residual: after a process kill, plaintext remains until the next app launch (then cleared); accepted. |
| M1 | NFC disabled state not handled | **Closed** | `rememberNfcState` checks `adapter.isEnabled` on `ON_RESUME` (`NfcScreen.kt:75-101`); Device buttons are gated by `nfcOn` and show a Settings link (`DeviceScreen.kt:56-58,192-233`); the NFC screen shows an "NFC is turned off" card + `ACTION_NFC_SETTINGS` (`NfcScreen.kt:243-257`). Hardware-untested. |
| M2 | NFC write reported success without read-back | **Closed** | `NfcRing.write` reads the tag back, verifies issuer/payload, and compares the image (`NfcRing.kt:103-113`); UI says "written and read-back verified" (`NfcScreen.kt:175-180`). Hardware-untested; see R7 for blank-tag format read-back. |
| M3 | Claim ledger overstated "checked" | **Closed** (prior contradiction) | Ledger split into "Implemented in code" and "Validated in the 31 Dec 2026 API 34 emulator session"; NDEF not exercised and fallback not runtime-tested are explicit (`SettingsScreen.kt:176-178`); Home preview now says "Ed25519 device identity" and "key erased after final view" (`HomeScreen.kt:124,132`). New R4: the ledger still says 8/8 instrumentation; commit has 14 and the lead reports 14/14. |
| M4 | Wrapping-key security level not checked/surfaced | **Accepted residual** | Public API does not report the per-package AES wrapping key's level; the claim ledger now says so and makes no TEE/StrongBox wrapping claim (`SettingsScreen.kt:178`); package UI says "security level not exposed by public API" (`VaultScreen.kt:395`). Working-tree `SECURITY.md:92` still has ambiguous wording ("displayed on the Device screen") — R5. |
| M5 | No `dataExtractionRules`; D2D transfer residual | **Closed** | Manifest now references `dataExtractionRules` and `backup_rules` (`AndroidManifest.xml:13-15`); `res/xml/data_extraction_rules.xml` and `backup_rules.xml` exclude root/file/database/sharedpref/external for cloud backup and device transfer. `allowBackup=false` retained. |
| M6 | Delete-then-rename writes could lose the target | **Closed** | Slot/meta/envelope writes use `android.util.AtomicFile` (`SealedKeySlotStore.kt:330-342`; `VaultStore.kt:603-614`); `Transfer.replace` uses `Files.move(..., ATOMIC_MOVE)` with a non-atomic fallback only when the filesystem reports atomic move unsupported (`Transfer.kt:357-366`). |
| M7 | Vault list status did not verify peer/integrity | **Closed** | `summarize` checks envelope signature, `envelope.senderPub` vs `meta.senderDevicePubHex`, `envelope.checkIntegrityHash(meta.manifestHex)`, and the actual payload SHA-256 (`VaultStore.kt:291-401`). Tests `tamperedPeerRecordAndManifestAreRejectedBeforeSlotUse` and `metadataManifestTamperIsRejectedBeforeSlotUse` (`VaultIntegrationTest.kt:199-220,267-286`). |
| M8 | RingStore silently re-provisioned an invalid ring | **Closed** | `getOrCreate` throws on an invalid stored ring instead of replacing it (`RingStore.kt:19-27`); explicit repair path (`AppContainer.kt:68-87`) and fatal-screen action (`LetheRoot.kt:122-127,400-405`). No dedicated test (M9). |
| M9 | Test coverage gaps | **Partially closed** | 14 instrumentation methods now: 4 Keystore + 10 Vault; new tests cover no-rotate, strict deletion, missing slot file, unsigned expiry, peer/manifest tamper, metadata manifest tamper, cache cleanup. Still no API 26–32/forced fallback, NFC hardware, fault-injected Keystore failure, FileProvider grant, backup/transfer, or reader-mode lifecycle test. |
| M10 | NFC reader mode tied to composition; no debounce | **Partially closed** | `rememberNfcState` refreshes enabled state on `ON_RESUME` (`NfcScreen.kt:75-101`); reader mode enable is guarded and `adapter.ignore(tag, 800, ...)` is called after an operation (`:147-213`). Reader mode is still enabled/disabled by a `DisposableEffect` keyed on `activity/adapter/mode/nfcOn`, not explicitly in `onPause`/`onResume`; a pause/resume with NFC still on does not re-run the effect. Residual Low; hardware test needed. |
| L2 | README "Nothing leaves the device" vs FileProvider | **Closed** | Working-tree `README.md:162` now says the user-initiated "Open decrypted copy" is the only way a decrypted copy leaves app-private storage and is outside the erasure guarantee. Code unchanged: `UiFormat.kt:111-126`, `OpenOutcome.kt:107-118`. |
| L4 | `apply()` persistence could lose security-critical writes | **Partially closed** | `IdentityStore` reset/name/save use `commit` (`IdentityStore.kt:99,108,293`); `RingStore` commit (`RingStore.kt:54`); `ReplayStore.save` commit (`ReplayStore.kt:17`). `DevSettings` still uses `apply()` (`DevSettings.kt:11,16,24`), and `ReplayStore.clear` still uses `apply()` (`ReplayStore.kt:21`); non-security-critical/dev-only residual. |
| L1 | Hardcoded "Keystore"/"one view" wording | **Partially closed** | Home "Ed25519 device identity" / "key erased after final view" (`HomeScreen.kt:124,132`); Ceremony says "final permitted view" (`CeremonyScreen.kt:342,509,607,620`). Home still says "Nine phases, one view" and "One view, then ash" (`HomeScreen.kt:116,277`) although 2/3/5-view policies are selectable; Device still says "Tap2 (when it is the responder)" (`DeviceScreen.kt:135`). |
| L3 | Orphan cleanup and input-size limits | **Partially closed** | Input cap 100 MiB and staging cleanup on failure (`LetheViewModel.kt:405-448,594`); `createPackage` cleanup still uses `runCatching { slotStore.deleteSlot(...) }` and can leave an orphan slot/key if cleanup fails (`VaultStore.kt:269-275`); `listPackages` still skips dirs without meta (`VaultStore.kt:279-288`); no orphan-alias enumeration/cleanup. |
| L5 | Minor NFC/UI robustness | **Mostly closed** | `enableReaderMode` wrapped in try/catch and `adapter.ignore` added (`NfcScreen.kt:196-213`); `attemptView` refresh wrapped in `runCatching` (`LetheViewModel.kt:455-494`); ceremony error message no longer says "before sealing" (`:391-393`). Device "Tap2 (when responder)" wording remains (L1). |
| S1–S4 | Single-phone simulation; ring not in ceremony; software-level emulator Keystore; demo issuer/debug signing | **Accepted scope limits, unchanged** | `CeremonyRunner.kt:62-72,85-108,136-158`; manifest has no INTERNET/location; `PocIssuer.kt`; `DeviceScreen.kt` disclosures; lead-reported software level. Still no two-device/radio/NFC-tap/hardware-backed claim. |

---

## 3. New findings

### R1 (Medium) — `ensureAesKey` still treats a Keystore lookup exception as "key absent"

**Evidence:** `KeystoreCrypto.ensureAesKey` catches any `getKey` exception, returns `null`, and then calls `KeyGenerator.generateKey()` for the same alias (`KeystoreCrypto.kt:31-49`). `wrap` calls `ensureAesKey` on every slot persist (`:93-105`), and `KeySlot.load` calls `persist` in its constructor (`KeySlot.kt:139-172`), so this path runs on slot load.

**Impact:** If `getKey` throws transiently while the wrapping key exists, the helper may generate a replacement key for the alias. Depending on Keystore behavior this either fails (slot preserved as `StorageError`) or replaces the wrapping key. If the process then dies before the re-wrapped slot file is written, the old wrapped file is left under a key that no longer exists, and the slot becomes unreadable. This is the same error-classification class as H2 but much narrower: H2's destructive `loadSlot` path is fixed, and the common happy path is unaffected.

**Fix:** Use `containsKeyStrict`/`getKey` strictly: if the alias exists but `getKey` fails, throw (do not generate). Generate only when a strict existence check confirms the alias is absent. Add a fault-injection test for a failing `getKey` during `wrap`.

### R2 (Low) — `KeySlot.destroyIfConsumed` returns true for `!live`, including after a failed `onDestroy`

**Evidence:** `destroy()` wipes `keyBytes` before calling `onDestroy` and returns false if `onDestroy` throws (`KeySlot.kt:125-137`). A later `destroyIfConsumed()` sees `!live` and returns true immediately (`:112-117`) without retrying. In the `VaultStore` success path, the first call correctly returns false and the UI shows "Cleanup pending"; but if `writeMeta` throws after that, the catch calls `destroyIfConsumed` again and gets true (`VaultStore.kt:522-526`), then writes `keyDestroyed = true` before rethrowing. A later `listPackages` reconciles from the slot state, so the false state is usually corrected.

**Impact:** A transient false "key destroyed" metadata value in an edge path; no confirmed erasure bypass. Low.

**Fix:** Track `destroyConfirmed` on the `KeySlot` instance; `destroyIfConsumed` should retry `onDestroy` when the key was wiped but confirmation failed, not return true solely because `live` is false.

### R3 (Low) — `IdentityStore.reset` can partially delete aliases but says the old identity was "left in place"

**Evidence:** `reset()` deletes `ALIAS_ED25519` and `ALIAS_WRAP` before checking both results (`IdentityStore.kt:84-103`). If the first deletion succeeds and the second fails, it throws "rotation aborted and the old identity was left in place." The old identity is then partially destroyed and may be unloadable until reset is retried. The user can retry; explicit reset is the only path.

**Impact:** Misleading error message and a half-deleted identity after a partial Keystore failure; no automatic rotation. Low.

**Fix:** Make the message accurate ("deletion could not be confirmed; retry reset"), and prefer deleting in a way that reports which alias remains. A retry path already exists.

### R4 (Low) — Claim ledger still says 8/8 instrumentation; commit has 14 methods

**Evidence:** `SettingsScreen.kt:177` says "Android instrumentation: 8/8 test methods" and lists the original six categories. The commit adds 4 Keystore + 10 Vault = 14 methods (`grep @Test`), and the lead reports 14/14. Working-tree `README.md:123` already says 14/14. The app claim is stale, not an overclaim.

**Fix:** Update the in-app ledger to 14/14 (4 Keystore, 10 vault/failure-path) and mention the new no-rotate, strict-deletion, missing-slot-file, unsigned-expiry, peer/manifest, and cache-cleanup cases. Keep the "not hardware-tested" statements.

### R5 (Low) — Working-tree security docs still contain pre-`bfb188b` identity/cache wording

**Evidence:** `docs/SECURITY.md:102` says losing the Keystore key causes the app to "generate a new identity and ring"; at `bfb188b` it throws `IdentityError` and requires an explicit reset (`IdentityStore.kt:67-81`; `LetheRoot.kt:122-127,392-405`). `SECURITY.md:92` says the Keystore software level "is displayed on the Device screen"; the Device screen displays the identity key's level, while the per-package wrapping key's level is not exposed (`SettingsScreen.kt:178`). `SECURITY.md:90` lists app-cache clearing but omits `stage`/`lethe-verify`, which `VaultStore.clearOpenedCache` now clears (`VaultStore.kt:568-572`). These docs were untracked at review time.

**Fix:** Update `SECURITY.md` to the explicit-retry/reset behavior, the wrapping-key disclosure wording, and the three plaintext cache directories.

### R6 (Low) — Home still says "one view" for multi-view policies; Device still mentions future responder signing

**Evidence:** `HomeScreen.kt:116` ("Nine phases, one view") and `:277` ("One view, then ash") are shown regardless of the selected 1/2/3/5-view policy. `DeviceScreen.kt:135` says the app signs "Tap2 (when it is the responder)"; the current ceremony always makes the real device the initiator and the virtual peer the responder. The Ceremony screen was corrected to "final permitted view" (`CeremonyScreen.kt:342,509,607,620`).

**Fix:** Make the Home copy dynamic ("one or more views; final view destroys the key") or use "final permitted view"; change the Device text to "Tap2 when this device is the responder (future/roadmap)" or remove it from the current-build description.

### R7 (Low) — NFC read-back after `NdefFormatable.format` may fail on previously blank tags

**Evidence:** `NfcRing.write` formats a non-NDEF tag with `NdefFormatable.format(message)`, then immediately calls `read(tag, issuerPub)` (`NfcRing.kt:86-113`). `read` uses `Ndef.get(tag)` (`:31-58`). The `Tag` object's tech list is fixed at discovery; after formatting, it may still expose `NdefFormatable` rather than `Ndef`, so the read-back can fail on a tag that was just successfully formatted. Pre-formatted NTAG215 tags are unaffected; this path is hardware-untested.

**Fix:** On the formatable path, test on a blank NTAG215; if `Ndef.get(tag)` is null after format, re-discover the tag (prompt a second tap) or read back via a technology available in the original tech list. Do not simply skip read-back for formatable tags.

### R8 (Low) — `createPackage` cleanup can leave an orphan slot/key if cleanup fails

**Evidence:** The failure handler uses `runCatching { slotStore.deleteSlot(input.packageId) }` and then deletes the package directory (`VaultStore.kt:269-275`). If `deleteSlot` throws (strict deletion could not be confirmed), the exception is swallowed, the directory is removed, and the wrapped slot file/wrapping key can remain. `listPackages` only enumerates directories with `meta.json` (`VaultStore.kt:279-288`), and there is no orphan-alias cleanup.

**Impact:** Orphan Keystore alias/slot file after a failed package creation; no package/ciphertext metadata remains; low confidentiality risk. **Fix:** log/retain the cleanup failure, attempt cleanup on the next list/startup, and add an orphan reconciliation pass.

---

## 4. Accepted residual limits (unchanged)

- **`meta.json` peer record is app-private unsigned consistency data.** The handshake peer key and manifest are now checked against the signed envelope and the actual payload in both `summarize` and `viewPackage` (`VaultStore.kt:291-401,446-459`). Tampering with `meta.json` yields `TAMPERED`/failure, not a key release. An attacker with app-private write access is outside the threat model; this is not a trust boundary.
- **AES wrapping-key security level is not exposed by the public API.** The claims now say so (`SettingsScreen.kt:178`; `VaultScreen.kt:395`); no TEE/StrongBox wrapping claim. The identity key's level is still displayed; software-level emulator results are labelled.
- **NDEF ring path is hardware-untested.** The code now checks NFC enabled state and verifies writes by read-back, but no physical NTAG215 was available. Do not claim a hardware NFC tap.
- **Wrapped-software fallback is not runtime-tested on the API 34 emulator.** The no-rotate logic is shared and tested on the Keystore path; the fallback path itself remains code-reviewed only. Test API 26/27 or a forced fallback.
- **Embedded demo issuer.** Anyone with the APK can mint rings this build accepts. Disclosed; not a production trust anchor.
- **Debug-signed release.** POC only; not a distribution artifact.
- **Single-phone simulation.** No two-device transport, Wi-Fi Direct, QR, TCP, or HCE; virtual Bravo; in-process field/flight. The UI/README disclose this.
- **Opened decrypted cache copy persists for the session** and is outside the key-erasure guarantee; the UI and README disclose it. H4's extra `stage`/`lethe-verify` caches are now cleared at process start, Settings, and ring/identity reset; after a process kill they remain until the next launch.
- **A view is consumed before decryption**; a later failure still burns the view. Tested and disclosed.
- **No NIST SP 800-88 validation, no physical flash sanitisation, no formal verification, no recovery flow.** The wording remains "crypto-erase style".
- **No ring read-only lock**; NDEF only, no raw `NfcA` path. Provisioning policy, not a security property.
- **L4 DevSettings `apply()`**, **L3 orphan cleanup**, **M10 reader-mode lifecycle**, and **M9 test gaps** are accepted Low/partial residuals; none is High/Blocking.

---

## 5. Lead-reported tests and coverage

**Reported:** 14/14 instrumentation test methods pass on the API 34 emulator; 4 Keystore/identity and 10 vault/failure-path tests. The lead also reports the manual API 34 emulator flows from task-5. I did not run them.

**New test methods inspected:**

- `KeystoreIntegrationTest.missingIdentityBackingKeyDoesNotSilentlyRotate` (`KeystoreIntegrationTest.kt:85-105`) — removing the identity alias makes `loadOrCreate` throw; no silent regeneration; explicit reset creates a new key.
- `VaultIntegrationTest.tamperedUnsignedExpiryCannotDestroyTheSlot` (`VaultIntegrationTest.kt:175-197`) — a modified envelope expiry is rejected before any key deletion; slot remains available.
- `VaultIntegrationTest.tamperedPeerRecordAndManifestAreRejectedBeforeSlotUse` (`:199-220`) — modified `sender_device_pub_hex` is rejected before slot use.
- `VaultIntegrationTest.missingSlotFileWithLiveWrappingKeyIsLeftForRetryNotDestroyed` (`:222-243`) — missing slot file preserves the wrapping key and reports ERROR.
- `VaultIntegrationTest.clearingPlaintextCacheRemovesOpenedStageAndVerificationDirs` (`:245-264`) — clears `opened`, `stage`, `lethe-verify`.
- `VaultIntegrationTest.metadataManifestTamperIsRejectedBeforeSlotUse` (`:267-286`) — modified `manifest_hex` is rejected before slot use.
- Existing tests now use strict `containsKeyStrict` for deletion assertions (`VaultIntegrationTest.kt:163-167`; `KeystoreIntegrationTest.kt:92-103`).

**Still not covered:** API 26–32/forced fallback, NFC hardware (read/write/read-back, NFC off, blank tag), fault-injected Keystore failures during `ensureAesKey`/`deleteKey`/`loadSlot`, FileProvider grants, backup/transfer, reader-mode pause/resume, orphan-slot cleanup, and the `IdentityStore.reset` partial-deletion path. These are the residuals above.

---

## 6. Bottom line

**No High/Blocking finding remains from task-5.** The hardening commit closes the four High issues on the reviewed paths and fixes the medium issues around NFC enabled state/read-back, backup rules, atomic writes, list-status binding, and ring replacement. The new tests (lead-reported 14/14) cover the key regressions and use strict alias checks.

The only new **Medium** is **R1**: `KeystoreCrypto.ensureAesKey` still collapses a `getKey` exception into "absent" and may generate a replacement wrapping key during slot persist. It is a narrow helper-level residual of the H2 class, not a re-open of the slot-destruction path. Fix it (strict existence check before generating) before claiming transient-error handling is complete. R2–R8 are Low and can be handled as follow-ups: track destroy confirmation, correct reset messaging, update the stale 8/8 claim and security docs, fix remaining Home/Device wording, test blank-tag read-back, and add orphan cleanup.

**Verdict for the single-phone POC: PASS, with the accepted scope limits and R1 to fix.** **Verdict for two-device/radio/NFC-tap/hardware-backed claims: still FAIL/unsupported** — unchanged from task-5. Do not claim two devices, Wi-Fi Direct/QR, a physical NFC tap, TEE/hardware-backed signing, a production issuer, or NIST media sanitisation.
