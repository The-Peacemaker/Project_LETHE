# LETHE Android — platform and security review


> **Provenance note (2027-01-01):** this historical review was an internal AI-assisted review by a delegated subagent using the same provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`), not an independent human/third-party audit. Earlier "independent" wording was corrected. See `AGENT_LOG.md` and `AUDIT_SUMMARY_V2.md`.

**Review target:** commit `7c9bf0f` (`feat(android): Keystore identity, wrapped vault, nine-phase ceremony UI, NFC ring path, and developer test bench`).

**Method.** Static code review against [ANDROID_PLATFORM_NOTES.md](ANDROID_PLATFORM_NOTES.md), with the protocol constraints in [SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md) and the lead-reported runtime results. I did not modify app code, did not rebuild, and did not start an emulator. The lead reports 8/8 instrumentation tests and manual API 34 emulator flows; those are cited as **lead-reported**, not independently rerun here.

**Working-tree note.** At review time the working tree was not identical to `7c9bf0f`: `LetheViewModel.kt` had an uncommitted `prepareStaging` cleanup change; `AndroidManifest.xml` had an uncommitted switch to `android:dataExtractionRules="@xml/data_extraction_rules"` / `android:fullBackupContent="@xml/backup_rules"` (the XML files exist); `.gitignore` had `*.apk`/`dist/` additions; and `README.md` plus several docs (`SECURITY.md`, `STATUS.md`, `TESTING.md`, etc.) were untracked. All findings below reference the committed code at `7c9bf0f`. The uncommitted `prepareStaging` change would fix one sub-case of H4, and the manifest change would address M5, if committed; neither is part of the reviewed commit.

---

## 1. Verdict

**PASS for the scoped, single-phone, single-APK POC happy path. FAIL for any claim of a two-device/radio/NFC-tap/hardware-backed implementation. Conditional on fixing or qualifying four High findings before using "key destroyed" without qualification.**

The app follows the platform notes on the important happy-path choices:

- API 33+ Keystore Ed25519 is **signer-only**; raw 32-byte verification goes through BouncyCastle. No StrongBox request. No hardware-backed claim when `KeyInfo` says software.
- API 26–32 uses a **Keystore-wrapped software seed**; the seed is unwrapped only for one signature and wiped.
- Each package KeySlot is the 68-byte reference blob wrapped whole under a **per-package AndroidKeyStore AES-256-GCM key**; the wrapping key is deleted on the final view.
- The ring is **one NDEF MIME record** (`application/vnd.lethe.ring`, 128-byte payload), strictly parsed and issuer-verified.
- The manifest has **no INTERNET/location/camera permission**, `allowBackup=false`, and a `FileProvider` limited to `cache/opened`.
- The ceremony is honestly labelled as a single-phone simulation with a virtual peer. There is no Wi-Fi Direct, QR, TCP, or second-device transport, and the UI says so.

The four High findings are not happy-path crypto failures; they are **error-classification, deletion-verification, and plaintext-cleanup** problems that can turn a transient Keystore or I/O failure into identity loss or a false "key destroyed" claim. They should be fixed, or explicitly accepted and qualified, before the paper's erasure language is repeated without caveat.

---

## 2. Code-verified positives

| Area | Verified in code | Notes |
|---|---|---|
| Manifest permissions | `NFC` only; `uses-feature android.hardware.nfc required=false`; no INTERNET, location, camera, or storage permissions | `AndroidManifest.xml:4-9`. Matches the single-phone/offline scope. |
| Backup / cleartext | `allowBackup=false`, `fullBackupContent=false`, `usesCleartextTraffic=false` | `AndroidManifest.xml:11-20`. No `dataExtractionRules` at `7c9bf0f` (M5); the working tree has an uncommitted fix. |
| FileProvider | `exported=false`, `grantUriPermissions=true`, authority `${applicationId}.fileprovider`, only `cache-path opened/` | `AndroidManifest.xml:31-39`, `res/xml/file_paths.xml:3-5`, `UiFormat.kt:111-126`. |
| Keystore Ed25519 | `EC` + `ECGenParameterSpec("ed25519")`, `DIGEST_NONE`, `Signature("Ed25519")`, raw SPKI prefix check, probe deletes its alias | `KeystoreEd25519.kt:24-32,34-56,63-82`. No StrongBox. |
| Identity mode | API 33+ probe then Keystore; otherwise wrapped-software; mode persisted; fallback seed wiped | `IdentityStore.kt:12-19,188-255,257-277`. |
| Keystore verification | Ed25519 signatures verified with BouncyCastle raw keys; Keystore public-key verify not used | `IdentityStore.kt:140,203`, `KeystoreEd25519.kt:18-19`, `Crypto.kt`. |
| Security-level labels | TEE only when `KeyInfo` reports `tee`; software/unknown are labelled amber; wrapped fallback labelled non-hardware | `KeystoreCrypto.kt:100-127`, `IdentityStore.kt:42`, `DeviceScreen.kt:76-82,118`. |
| AES wrapping | Per-alias AES-256-GCM, fresh Keystore IV, version + IV + ciphertext/tag, fail-closed unwrap | `KeystoreCrypto.kt:30-93`. |
| KeySlot storage | 68-byte blob wrapped whole; per-package alias `lethe.slot.<id>`; `noBackupFilesDir/slots`; delete key + zero/unlink file | `SealedKeySlotStore.kt:40,76-109,183-198,200-212,230-232`. |
| KeySlot semantics | Core `tryView` lazy; app `destroyIfConsumed` eager after delivery; expiry/listing reconciliation | `KeySlot.kt:80-127`, `VaultStore.kt:341-441`, `SealedKeySlotStore.kt:162-175`. |
| Vault binding | Envelope `sender_pub` must equal handshake peer; signed integrity hash must equal manifest; verify to temp then replace | `VaultStore.kt:362-378,397-440`, `Transfer.kt:309-349`. |
| Plaintext handling | Decrypted view cache in `cacheDir/opened`, cleared at app start, before re-view, on delete/clear, Settings | `AppContainer.kt:45-48`, `VaultStore.kt:398-400,458-481`. Stage/verify gaps are H4. |
| NFC ring | One MIME record; exact 128-byte payload; strict read; issuer verification; `Ndef` write/format; no raw NfcA; no ring-carried taps | `NfcRing.kt:31-103`, `Ring.kt:73`. |
| NFC reader mode | `FLAG_READER_NFC_A` only (no skip-NDEF); I/O off main thread; disable on dispose | `NfcScreen.kt:95-153`. No hardware test; M1/M2/M10. |
| Transport | In-process `InMemoryTapField`; no network code; virtual peer; no two-device claim | `CeremonyRunner.kt:62-72,85-108,136-158`; manifest. |
| Developer mode | Tab hidden when off; route guard; knobs only applied when enabled; audit log metadata only | `LetheRoot.kt:91-94,310`, `LetheViewModel.kt:306-308`, `DevScreen.kt:111-185`, `DevLog.kt:28-89`. |
| Tests present | 3 Keystore + 5 Vault instrumentation test methods | `KeystoreIntegrationTest.kt:23-81`, `VaultIntegrationTest.kt:62-171`. |

**Lead-reported runtime results (not independently rerun):**

- 8/8 instrumentation test methods passed on the API 34 emulator (`KeystoreIntegrationTest` 3, `VaultIntegrationTest` 5).
- Manual API 34 emulator flows were exercised.
- Keystore Ed25519 probe succeeded; `KeyInfo` reported **software**, not TEE.
- NFC was not exercisable on the emulator (no NFC hardware).
- No INTERNET/location permissions; `allowBackup=false`; Keystore-wrapped fallback implemented.

The happy-path tests cover: AES wrap/unwrap/tamper/missing key; Ed25519 probe/sign/raw verify; identity persistence; one view → wrapping key deleted and slot unlinked; two views; expiry cleanup; tampered ciphertext consumes the view and fails closed; package deletion removes ciphertext/slot/key. They do **not** cover the High findings below.

---

## 3. Findings, ordered by severity

### 3.1 Scope / demo blockers (not code defects; mostly disclosed)

**S1 — The app is a single-phone simulation, not a two-device implementation.**  
Evidence: `CeremonyRunner.kt:62-72` (Alpha real, Bravo fresh virtual peer; NFC field and flight in-process), `:85-108`, `:136-158`; `AndroidManifest.xml` has no INTERNET/location; `SettingsScreen.kt:177-178` explicitly says Wi-Fi Direct/QR transport is not shipped.  
Impact: any paper/demo claim of two devices, Wi-Fi Direct, QR taps, or a real radio hop is unsupported. The UI is honest; keep it that way.  
Mitigation: present the POC as "single-phone protocol simulation"; if a second device is required, implement QR OOB taps + local-only hotspot + TCP (or Wi-Fi Direct) and test on two phones.

**S2 — The physical ring is not used by the ceremony.**  
Evidence: `CeremonyRunner` uses the stored `ring`/`ringStore` value and generates Bravo's ring with the demo issuer; it never calls `NfcRing.read`. The NFC screen is a separate Device-screen path (`DeviceScreen.kt:66-74,190-220`; `NfcScreen.kt`). `SettingsScreen.kt:177` says NFC ring I/O is not exercisable on the emulator; `DeviceScreen.kt:212-220` says the same.  
Impact: a demo script that says "tap the ring to authenticate" is not what the app does. The ring image is real data and the NFC read/write code exists, but the ceremony's "tap" is the logical field.  
Mitigation: show the ring on the Device screen and label the ceremony's field as simulated; only claim an NFC tap after a physical-phone/NTAG215 test that actually feeds the ceremony. Do not present the NFC screen as integrated authentication.

**S3 — Keystore Ed25519 on the API 34 emulator is software-level; the fallback is untested on API 26–32.**  
Evidence: lead-reported `KeyInfo` security level `software`; `DeviceScreen.kt:76-82,118` labels "Keystore · software" and amber; `IdentityStore.kt:42` treats only `tee` as hardware-backed. `KeystoreEd25519.probe` is API 33+ only (`KeystoreEd25519.kt:63-82`); API 26–32 goes to the wrapped-software path (`IdentityStore.kt:188-255`). No instrumentation test forces the fallback.  
Impact: the emulator run cannot support "TEE-backed", "hardware-backed", or "private key never enters app memory" for the fallback. The UI correctly avoids the first two; the fallback seed does enter app memory while signing.  
Mitigation: keep the software/TEE labels; add an API 26/27 (or forced-fallback) test and record it; do not use hardware-backed language for emulator results.

**S4 — The issuer is an embedded demo keypair; the release is debug-signed.**  
Evidence: `PocIssuer.kt:6-18,21-22` (fixed private/public key; explicitly not secret); `DeviceScreen.kt:244-254` discloses it; `build.gradle.kts:29-31` uses debug signing for release.  
Impact: not a factory trust anchor and not a production artifact. This is accepted for a paper POC and disclosed; do not present the issuer as production attestation.  
Mitigation: keep the disclosure; for any external distribution, move issuer key generation to an offline factory and ship only the public key; sign releases with a non-debug key.

### 3.2 High

**H1 — A transient Keystore failure can silently rotate the device identity and delete the old keys.**  
Evidence: `IdentityStore.kt:64-71` calls `loadExisting()`; `loadExisting` catches **any** `Exception` and returns `null` (`:98-119`, catch `:115-118`); `loadOrCreate` then calls `createFresh()` (`:70`), which deletes `ALIAS_ED25519` and `ALIAS_WRAP` (`:224-226`) and creates a new identity (`:188-255`). The only notice is a `WARN` log (`:68`, `:116`) routed to `DevLog`; no user-facing dialog. `KeystoreCrypto.hasKey`/`ensureAesKey` collapse Keystore exceptions into `false`/new-key behavior (`KeystoreCrypto.kt:30-55`). `LetheRoot.kt:382-385` tells the user the app "fails closed" if AndroidKeyStore is temporarily unavailable, which is not what happens when the new-key creation succeeds.  
Impact: a temporary Keystore busy/locked/transient error during load can permanently replace the device key; the old ring becomes invalid, the old identity is gone, and the user may not notice until they compare keys. There is no recovery/backup for the identity. This is a data-loss and trust-anchor issue, not just a log message.  
Fix: distinguish "key absent / permanently invalidated" from "Keystore temporarily unavailable"; do not delete old aliases until a new identity is durably committed; return a typed load result (`Loaded`, `Missing`, `TransientError`) and show a blocking retry/error for transient cases; rotate only on explicit user action or a confirmed permanent loss. Add fault-injection tests for a failing `KeyStore.getKey`/`getCertificate`.

**H2 — A transient Keystore or I/O failure can destroy a package KeySlot and its wrapping key.**  
Evidence: `SealedKeySlotStore.loadSlot` (`:76-109`) calls `hardDelete()` for a missing file/key (`:81-84`), a file read error (`:86-91`), an unwrap error (`:92-97`), and **any** exception from `KeySlot.load` (`:98-105`, generic catch `:103-105`). `hardDelete()` deletes the Keystore alias and the slot file (`:183-198`). `KeystoreCrypto.hasKey` returns `false` on any exception (`KeystoreCrypto.kt:51-55`). `KeySlot.load` re-wraps in its constructor via `persist` (`KeySlot.kt:139-172`), so a transient wrap/persist failure lands in the generic catch. `VaultStore.listPackages` → `summarize` → `destroyIfConsumed` → `loadSlot` runs on every vault listing (`VaultStore.kt:295-303`; `SealedKeySlotStore.kt:162-175`).  
Impact: one transient Keystore/IO error can permanently erase a package key and mark the package "Key destroyed", even though the ciphertext and original key were fine. One-view packages become unrecoverable.  
Fix: classify failures. Hard-delete only on confirmed GCM tag/authentication failure or confirmed missing/corrupt state. For Keystore-unavailable/IO/transient wrap errors, leave the slot and wrapping key intact, surface a retryable error, and do not call `hardDelete`. Do not use `hasKey`'s catch-all as proof of absence; use a strict `containsAlias` that propagates errors. Add fault-injection tests for `getKey`/`unwrap`/`persist` failures during `loadSlot` and `listPackages`.

**H3 — "Wrapping key deleted" / "key destroyed" is asserted without verifying that deletion succeeded.**  
Evidence: `KeystoreCrypto.deleteKey` catches all exceptions and returns `Unit` (`KeystoreCrypto.kt:57-64`). `SealedKeySlotStore.hardDelete` calls it and then overwrites/deletes the file (`:183-198`); `onDestroy` logs "Keystore wrapping key deleted" before calling `hardDelete` (`:207-210`). `KeySlot.destroy` catches `onDestroy` exceptions (`KeySlot.kt:115-127`). UI/log claims: `VaultScreen.kt:382-384` ("Wrapping key deleted; slot file unlinked; in-memory key wiped"), `CeremonyScreen.kt:512` ("destroyed — wrapping key deleted..."), `OpenOutcome.kt:66-70,103`, `VaultStore.kt:417-420`, `SealedKeySlotStore.kt:208`. `IdentityStore.reset` deletes keys silently (`IdentityStore.kt:73-87`); `DeviceScreen.kt:286` tells the user the old key "is deleted ... and cannot be recovered." Tests assert `KeystoreCrypto.hasKey(...) == false` (`VaultIntegrationTest.kt:77,106,125,163`), but `hasKey` returns false when `containsAlias` throws (`KeystoreCrypto.kt:51-55`), so a failed alias check can make the assertion pass while the key still exists.  
Impact: if `deleteEntry` fails (transient Keystore error), the old wrapping key remains; any wrapped-slot copy/backup could still be decrypted; the central erasure claim is false; tests may not catch it. The same issue affects identity rotation.  
Fix: make `deleteKey` return a Boolean or throw; verify `containsAlias` is false after deletion; retry; surface a failure and do not claim deletion until confirmed. Make `KeySlot.destroy` propagate a failure flag to the app. Change tests to use a strict `containsAlias` assertion and add a fault-injected `deleteEntry` test. Update UI/log wording to "deletion requested/confirmed" as appropriate.

**H4 — Plaintext staging and verification copies can survive process death and are not cleared by startup, Settings, or identity reset.**  
Evidence: `AppContainer.init` clears only `vaultStore.clearOpenedCache()` (`AppContainer.kt:45-48`). `VaultStore.clearOpenedCache` deletes only `openedRoot` (`VaultStore.kt:478-481`). `VaultStore.createPackage` writes plaintext to `cacheDir/lethe-verify/<id>/roundtrip.bin` (`:205-218`), deleting on normal/catch paths (`:217,266-271`) but not on process kill. `LetheViewModel.prepareStaging` copies the selected source into `cacheDir/stage/<uuid>` (`:369-401`); `startCeremony` deletes staging in `finally` (`:355-357`) but not on process kill. At `7c9bf0f`, a throw inside `prepareStaging` (for example `openInputStream` returning null at `:388-389` or a copy failure at `:390-392`) leaves the partially created `stage/<uuid>` directory because `staging` is assigned only after `prepareStaging` returns. `SettingsScreen.kt:149-154` only calls `clearOpenedCache`; `LetheViewModel.resetIdentity` (`:500-510`) and `AppContainer.resetIdentity` (`:78-87`) do not clear caches. `OpenOutcome.kt:102-107` says the cache copy is cleared when the app process restarts, from Settings, or on package delete.  
Impact: user-file plaintext can remain at rest in app-private cache after a crash/kill, in `stage/` and `lethe-verify/`; it is not exposed through the FileProvider (which only serves `opened/`), but it is plaintext in the app sandbox and contradicts a broad "cache copies cleared" reading. Identity rotation does not clear an already-open decrypted copy.  
Fix: add one `clearPlaintextCaches()` that deletes `opened/`, `stage/`, and `lethe-verify/` (and optionally benchmark/dev-test dirs); call it at app start, from Settings, on identity reset, on package delete/clear, and on app background/lock if the UX allows. Make `prepareStaging` clean its directory on failure (the uncommitted working-tree change does this). Update the UI/docs to name the caches explicitly. Add a test that leaves files in `stage/` and `lethe-verify/`, restarts the container, and asserts they are gone.

### 3.3 Medium

**M1 — NFC screen does not detect "NFC is off".**  
Evidence: `NfcRing.isAvailable` checks only for an adapter (`NfcRing.kt:27-28`); `DeviceScreen` uses that for the buttons (`DeviceScreen.kt:56,190-220`); `NfcScreen` only handles a null adapter/activity (`NfcScreen.kt:174-182`). It never checks `adapter.isEnabled()` and offers no `Settings.ACTION_NFC_SETTINGS` link.  
Impact: on a physical phone with NFC disabled, the buttons are enabled, the screen says "Reader mode stays active", and taps do nothing. This is a paper-demo blocker on hardware.  
Fix: check `adapter.isEnabled()` on resume; show a banner with a button to NFC settings; disable or gate the read/write controls; re-check after returning from Settings.

**M2 — NFC write reports success without a read-back/verify.**  
Evidence: `NfcRing.write` writes and returns (`NfcRing.kt:61-103`); `NfcScreen.kt:123-127` sets success "Ring written" and tells the user to verify manually. No read-back. The platform notes (§2.7/§2.9) recommend write → read back → verify, especially because tag loss can tear writes.  
Impact: a torn or lost write can be presented as success; hardware demo reliability.  
Fix: after `writeNdefMessage`/`format`, reconnect and read the ring back; verify one MIME record, 128 bytes, issuer seal; only then report "written and verified". Optionally lock after verification. Add a tag-removal test.

**M3 — The claim ledger overstates what was "checked on this device".**  
Evidence: `SettingsScreen.kt:176` labels the block "Implemented and checked on this device" and includes "NDEF ring read/write code"; `:177` immediately says NFC ring I/O is not exercisable on the emulator. The same block includes "wrapped-software fallback otherwise" (not runtime-tested on API 34) and "15 invariants, 15 attacks and Python reference vectors" (the lead-reported run is 8 instrumentation tests; the DevScreen suites may or may not have been run). `HomeScreen.kt:124` hardcodes "Ed25519 in Keystore" for the phase preview, which is not true on the fallback.  
Impact: a paper reviewer can point to an internal contradiction; "checked" should mean exercised, not merely coded.  
Fix: split the ledger into "Implemented in code" and "Exercised on this device (API 34 emulator)"; move NDEF, fallback, and any unrun suite to the first bucket; list the actual commands/results; make the Home preview dynamic ("Ed25519 in Keystore or wrapped fallback") or say "Ed25519 identity".

**M4 — The wrapping key's security level is not checked or surfaced; the crypto-erase claim is conditional.**  
Evidence: `KeystoreCrypto.ensureAesKey` creates AES-GCM without a StrongBox request or security-level check (`KeystoreCrypto.kt:31-49`); `securityLevelOf` is used for the identity key (`IdentityStore.kt:141,206`), not for the per-package wrapping keys. `SealedKeySlotStore.kt:26-35` describes crypto-erase; `VaultScreen.kt:382` says "wrapped under a per-package AndroidKeyStore AES-256-GCM key"; `DeviceScreen.kt:76-82,118` displays the identity key's level, not the wrapping key's. The working-tree `SECURITY.md:92` notes that a software Keystore level weakens the wrapping-key custody claim and says it is "displayed on the Device screen"; the code does not display a wrapping-key level.  
Impact: a reviewer may assume TEE-backed wrapping; on the emulator the wrapping key is likely software. Deletion still removes the key, but the custody claim is weaker.  
Fix: read `KeyInfo` for the AES wrapping key (or attestation) and label it in package detail/Settings; at minimum say "AndroidKeyStore AES-256-GCM key (security level not checked/software/TEE)" rather than implying hardware. Align the docs with what the Device screen actually shows. Consider StrongBox for the AES wrapping key with a TEE fallback.

**M5 — At `7c9bf0f`, no `dataExtractionRules`; `allowBackup=false` does not fully cover Android 12+ device-to-device transfer.**  
Evidence: `AndroidManifest.xml:13-14` sets `allowBackup=false` and `fullBackupContent=false`; there is no `android:dataExtractionRules` at the review commit. The Keystore keys themselves do not travel, so a transferred wrapped blob/identity prefs should be unusable, but the app does not explicitly exclude transfer of wrapped data, ciphertext, or preferences. The working-tree `SECURITY.md:125` cites `allowBackup=false` and no-backup storage; `SPEC_CONFORMANCE.md` asks for data-extraction rules.  
Impact: low confidentiality risk (wrapped data without the Keystore key), but a transferred install can be left with orphaned/unusable state; best practice is explicit exclusion.  
Fix: add `android:dataExtractionRules="@xml/data_extraction_rules"` with cloud-backup and device-transfer excludes for identity/wrapped seed, slots, vault, cache, and logs; keep `noBackupFilesDir`; test restore/transfer. **The working tree already has an uncommitted manifest change plus `res/xml/data_extraction_rules.xml` and `backup_rules.xml` that exclude root/file/database/sharedpref/external for cloud backup and device transfer; commit and test it, and re-review M5 as resolved for that revision.**

**M6 — "Atomic" writes use delete-then-rename; a crash can lose the target.**  
Evidence: `SealedKeySlotStore.writeAtomic` (`:214-228`) writes a temp, deletes the target, then renames; `VaultStore.writeTextAtomic` (`:512-526`) does the same; `FileTransfer.replace` (`Transfer.kt:351-360`) does the same. A crash between delete and rename leaves no target. For a slot, a missing file makes `loadSlot` call `hardDelete` and throw access denied (`SealedKeySlotStore.kt:81-84`); for a package, a missing `meta.json` hides the package (`VaultStore.kt:275-285`).  
Impact: crash/power loss can destroy a slot or hide a package; fail-closed but data-loss. This is a POC-level robustness issue, not a crypto bypass.  
Fix: use `android.util.AtomicFile` or `Files.move(..., ATOMIC_MOVE)` (API 26+) with fsync; do not delete the target before a successful rename; keep a backup; for slot recovery, consider not auto-destroying when the file is missing but the wrapping key still exists.

**M7 — Package-list status does not verify sender binding or ciphertext integrity.**  
Evidence: `VaultStore.summarize` (`:287-333`) verifies the envelope signature (`:314`) but does not check `envelope.senderPub == meta.senderDevicePubHex` or `envelope.checkIntegrityHash(meta.manifestHex)`; those checks happen only in `viewPackage` (`:365-378`). A tampered payload/meta can therefore show "Sealed" until access.  
Impact: misleading status, not a bypass; a demo or screenshot can show a package as valid when it will fail.  
Fix: run the same binding/integrity checks in `summarize` and surface `TAMPERED`; or label the status "Sealed (payload unverified)" until an open attempt.

**M8 — `RingStore` silently re-provisions a new ring when the stored ring is invalid.**  
Evidence: `RingStore.getOrCreate` (`:19-23`) calls `loadValid`; if verification or binding fails (`:28-38`), it provisions a fresh ring (`:40-53`) with only a log. `DeviceScreen.kt:158-159` and `HomeScreen.kt:85` then show "Issuer seal valid"/"Ring attested" for the new ring.  
Impact: a tampered/corrupted stored ring is replaced rather than reported; the "attested" chip reflects the new ring, not the integrity of the old one. For a POC with a demo issuer this is convenient, but it can mask tamper in a security demo.  
Fix: distinguish first launch/missing from invalid existing ring; on invalid, show an error and require an explicit "provision new ring" action (or at least a visible notice); keep the old value for audit; test tamper.

**M9 — Test coverage gaps leave the High findings and the fallback untested.**  
Evidence: 8 instrumentation methods (`KeystoreIntegrationTest.kt` 3, `VaultIntegrationTest.kt` 5) run on the API 34 native Keystore path only. There is no test for API 26–32 fallback, forced fallback, NFC, FileProvider, backup/transfer, cache cleanup, transient Keystore failure, deletion failure, or developer/UI claims. Deletion assertions use `KeystoreCrypto.hasKey == false` (`VaultIntegrationTest.kt:77,106,125,163`), which is exception-swallowing (`KeystoreCrypto.kt:51-55`).  
Impact: H1–H4 and M1–M2 are exactly the cases the current suite cannot catch; "8/8 passed" is a happy-path result. The docs partially disclose the fallback/NFC gaps; the test suite does not enforce them.  
Fix: add API 26/27 (or forced-fallback) tests; fault-injected Keystore tests for load/delete; strict `containsAlias` assertions; FileProvider grant test; cache cleanup test; NFC hardware checklist; backup/transfer test; UI tests for the claim ledger and Home wording.

**M10 — NFC reader mode is tied to composition, not `onResume`/`onPause`, and has no debounce.**  
Evidence: `NfcScreen.kt:95-153` enables reader mode in a `DisposableEffect` and disables on dispose; there is no lifecycle observer and no `NfcAdapter.ignore`. `enableReaderMode` is not wrapped in try/catch.  
Impact: background/foreground transitions may leave the reader state unclear; a tag left on the phone can re-fire the callback and repeat logs/reads. A demo annoyance rather than a security defect.  
Fix: use a `LifecycleEventObserver` (enable on `ON_RESUME`, disable on `ON_PAUSE`), call `NfcAdapter.ignore(tag, debounceMs, ...)` after a successful read/write, and guard `enableReaderMode`.

### 3.4 Low

**L1 — Hardcoded "Keystore"/"one view" wording on fallback and multi-view configurations.**  
Evidence: `HomeScreen.kt:124` ("Ed25519 in Keystore"), `:132` ("key destroyed after view"); `CeremonyScreen.kt:341,430` ("one permitted view"); `DeviceScreen.kt:133` ("Tap2 (when it is the responder)"). The phase preview and some copy are generic, but on an API 26–32 fallback or a 2/3/5-view package they are not literally true.  
Fix: make the preview/copy dynamic ("Ed25519 identity (Keystore or wrapped fallback)", "final permitted view", "when this device is the responder").

**L2 — "Nothing leaves the device" (README, working tree) is broader than the FileProvider behavior.**  
Evidence: `UiFormat.kt:111-126` shares the decrypted cache file via `FileProvider` to an external viewer; `OpenOutcome.kt:89-99,102-107` offers "Open decrypted copy" and notes the cache copy. The app has no network permission, so the statement is true for network/cloud, but not for a user-initiated external open.  
Fix: say "no network permission, no analytics, no cloud; a user-initiated Open decrypted copy shares that file with the chosen viewer." (Working-tree README, not part of `7c9bf0f`; include when docs are committed.)

**L3 — Orphan cleanup and input-size limits.**  
Evidence: `VaultStore.listPackages` skips directories without `meta.json` (`:275-285`); `clearAllPackages` deletes only package directories (`:466-476`); `SealedKeySlotStore` has no orphan-alias cleanup; a crash during `createPackage` can leave ciphertext/envelope/slot without meta (`VaultStore.kt:185-272`). `LetheViewModel.prepareStaging` copies an arbitrarily large file into cache (`:369-401`) with no cap.  
Impact: leftover ciphertext/orphan Keystore aliases and possible disk exhaustion; not a confidentiality issue.  
Fix: add startup/list reconciliation for orphan dirs/slots, a maximum input size (or clear error), and cleanup on `clearAllPackages`.

**L4 — `apply()` persistence for identity/ring/replay/settings can lose a just-written value on immediate process kill.**  
Evidence: `IdentityStore.kt:276`, `RingStore.kt:50`, `ReplayStore.kt:17`, `DevSettings.kt:11,16,24`. The Keystore key may exist while the prefs mode/wrapped seed did not flush, or a replay nonce may not persist.  
Impact: rare, low-probability consistency issue; the identity path can then rotate on next launch (H1).  
Fix: use `commit()` for security-critical writes (or a small atomic file), especially identity mode/ring/replay; accept the blocking cost on those rare paths.

**L5 — Minor NFC/UI robustness.**  
`NfcScreen.kt` does not wrap `enableReaderMode` in try/catch; `NfcRing.write` does not lock the tag (optional per notes); `HomeScreen.kt:85` shows "Ring attested" unconditionally (covered by M8); `LetheViewModel.attemptView` calls `listPackages()` outside `runCatching` (`:415-417`), and `startCeremony`'s catch says "failed before sealing" even if a later phase failed (`:345-354`).  
Fix: guard the reader-mode call; consider an explicit lock action; use the existing `summary.status` for the Home chip; wrap the refresh call or tolerate its failure; make the error message phase-accurate.

---

## 4. Accepted POC limitations (disclosed, not counted as defects)

| Limitation | Code/UI disclosure | Residual risk |
|---|---|---|
| Single-phone ceremony; virtual Bravo; in-process NFC field and flight; no two-device transport | `CeremonyRunner.kt:62-72,85-108,136-158`; `HomeScreen.kt:189`; `SettingsScreen.kt:177`; `CeremonyScreen.kt:126` | No radio, range, relay, or two-device evidence. Keep the simulation label. |
| No Wi-Fi Direct, QR, TCP, HCE, or second-device path | `SettingsScreen.kt:177-178`; manifest has no network/location permissions | A paper claim of two-device/Wi-Fi Direct is unsupported. |
| NFC ring read/write code exists but is not hardware-validated; ring is not used by the ceremony | `NfcRing.kt`; `NfcScreen.kt`; `DeviceScreen.kt:212-220`; `SettingsScreen.kt:177`; README (working tree) | Do not claim a physical NFC tap until tested with an NTAG215 and a phone. |
| Keystore Ed25519 is software-level on the API 34 emulator; no TEE/StrongBox claim | `DeviceScreen.kt:76-82,118`; `KeystoreCrypto.kt:100-127`; lead-reported `software` | No hardware-backed claim; fallback is not hardware-bound. |
| API 26–32 fallback is implemented but not runtime-tested on this emulator | `IdentityStore.kt:188-255`; README/STATUS (working tree) disclose | Add API 26/27 or forced-fallback validation. |
| Embedded demo issuer; not a production factory trust anchor | `PocIssuer.kt:6-18`; `DeviceScreen.kt:244-254`; README (working tree) | Do not trust rings from this build for real use. |
| Debug-signed release | `build.gradle.kts:29-31`; README (working tree) | Not a distribution artifact. |
| Decrypted cache copy persists for the session after a permitted view | `OpenOutcome.kt:102-107`; `SECURITY.md:90` (working tree); `STATUS.md:39` (working tree) | Outside the key-erasure guarantee; clear it or explain it. H4 covers the extra stage/verify copies. |
| A view is consumed before decryption; a later failure still burns the view | `VaultStore.kt:388-440`; `VaultScreen.kt:435`; `VaultIntegrationTest.kt:134-153` | Deliberate fail-closed behavior; documented and tested. |
| No NIST SP 800-88 validation, no physical flash sanitisation, no formal verification, no recovery, no FSKE/TERA/CoRDe/measured AOTBC/Tamarin/PQ | `SettingsScreen.kt:178-179`; `OpenOutcome.kt:102-107`; `SECURITY.md`/README (working tree) | Keep the "crypto-erase-style, not media sanitisation" wording. |
| No ring read-only lock; NDEF only, no raw NfcA path | `NfcRing.kt`; `NfcRing.write` does not call `makeReadOnly` | Provisioning policy, not a security property; optional. |

---

## 5. UI/UX demo blockers and workarounds

| Demo expectation | What the app actually does | Workaround / fix |
|---|---|---|
| Two phones, a real tap, Wi-Fi Direct/QR flight | One phone; Bravo is virtual; no network transport | Use the single-phone simulation script; say so on the slide; implement S1 for a two-phone demo. |
| Tap the physical ring to authenticate | Ceremony uses the stored ring; NFC screen is separate; emulator has no NFC | Show the ring on Device; do not claim a physical tap; use a phone + NTAG215 for the NFC screen and still label the ceremony field as simulated. |
| Hardware-backed/TEE identity | Emulator probe passes but `KeyInfo` reports software; UI shows "Keystore · software" | Do not claim TEE/hardware-backed; show the label; use a TEE device if that claim is needed. |
| NFC works on a phone with NFC off | Buttons enabled if an adapter exists; no disabled-state warning | Turn NFC on before the demo; fix M1. |
| "Ring written" means verified | Write returns success without read-back; UI says verify manually | Read/verify before relying on it; fix M2. |
| One view then plaintext is gone | Key/wrapping key are erased, but the decrypted cache copy remains; stage/verify copies can survive a crash | Clear decrypted cache in Settings or restart; explain the boundary; fix H4. |
| "Key destroyed" is absolute | Deletion failure is swallowed; UI still says deleted | Fix H3 before using the line unqualified; otherwise say "deletion requested/confirmed". |
| Rotate identity/ring and keep using the same ring | Old ring becomes invalid; a new one is provisioned; old packages keep sender binding | Re-provision/write the ring; explain; fix H1/H4. |
| Dev knobs left active | AOTBC <0.7 or clock skew >60 s makes Bravo reject at phase 4 | Reset knobs before the demo; banner already warns. |
| Binary file opened externally | External viewer may be absent on the emulator; preview is text/JSON only | Use the sample text for the demo; the toast reports no viewer. |
| 2/3/5-view package described as "one view" | Wording is hardcoded in places; behavior is correct | Use 1 view for the paper demo; fix L1 wording. |
| API 26–28 device | Fallback path is implemented but not runtime-validated | Use API 34 emulator for the paper demo; validate the fallback separately. |

---

## 6. Lead-reported test results and coverage

**Reported:** 8/8 instrumentation test methods on the API 34 emulator; manual emulator flows; Keystore Ed25519 probe succeeded with `KeyInfo` security level **software**; NFC not exercisable on the emulator.

**Covered by the 8 methods:**

- `KeystoreIntegrationTest`: AES wrapping round-trip, tamper rejection, missing-key fail-closed; Ed25519 probe/sign/raw verify; identity persistence/signing.
- `VaultIntegrationTest`: one-view key deletion; two-view enforcement; expired-policy cleanup; tampered ciphertext fail-closed and view consumed; package deletion removes ciphertext/slot/key.

**Not covered (relevant to the findings):**

- API 26–32 or forced fallback; transient Keystore load/delete failures; deletion-failure verification; plaintext cleanup in `stage/`/`lethe-verify/`; FileProvider grants; backup/data-extraction; NFC disabled/read-back/lifecycle; developer/UI claims; `VaultStore.summarize` tamper status; RingStore invalid-ring handling; atomic-write crash windows.

**Test weakness:** the deletion assertions use `KeystoreCrypto.hasKey == false`, and `hasKey` swallows exceptions (`KeystoreCrypto.kt:51-55`). A transient `containsAlias` error can make the assertion pass without proving the alias is gone. Use a strict check in tests.

---

## 7. Concrete fix order

**Before using the "key destroyed" line without qualification:**

1. H3: make key deletion verifiable; propagate failure; update UI/logs; fix tests.
2. H1: stop rotating identity on transient Keystore errors; require explicit rotation/permanent-loss confirmation.
3. H2: stop hard-deleting slots on transient errors; only destroy on confirmed tag/auth/missing state.
4. H4: central plaintext-cache cleanup (opened + stage + lethe-verify) at start, Settings, identity reset, delete/clear; fix `prepareStaging` failure cleanup (already in working tree, commit it).

**Before a hardware NFC demo:**

5. M1: NFC disabled state + Settings link.
6. M2: read-back/verify after write.

**Before the paper's claims are final:**

7. M3: split "implemented" from "exercised"; remove NDEF/fallback from "checked" until tested.
8. M4: check/label the wrapping key's security level; align docs.
9. M5: add `dataExtractionRules` (already in the working tree; commit and test).
10. M9: add API 26–32/fallback, fault-injection, FileProvider, cache, backup, and NFC-hardware tests.
11. M6/M7/M8/M10 and Low items as time allows.

**Not blocking the scoped single-phone demo:** S1–S4 are scope/disclosure items, not code defects; keep them in the script and slides.

---

## 8. Bottom line

This is a well-scoped, unusually honest POC: the happy-path Keystore, wrapped-KeySlot, NDEF-ring, FileProvider, and offline/no-network choices are code-consistent with the platform notes, and the app repeatedly tells the truth about the virtual peer, software-level emulator Keystore, demo issuer, untested NFC, and non-hardware fallback. The lead-reported 8/8 tests support that happy path.

It is **not** evidence for two devices, a real NFC tap, Wi-Fi Direct, QR transport, TEE/hardware-backed signing, a production issuer, or unqualified "the key is destroyed." The four High findings are fixable and mostly concern what happens when Keystore or storage misbehaves; fixing H3 and H4 (or qualifying the claims) should be the minimum before the erasure language is used in the paper/demo without caveat. The NFC disabled/read-back gaps (M1/M2) should be fixed before any physical-tag demo.
