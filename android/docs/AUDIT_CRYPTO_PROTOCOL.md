# Independent Adversarial Audit — LETHE v2 Crypto & Protocol Claims (Android)

Auditor: adversarial crypto/protocol subagent  
Date: 2027-01-01  
Scope: `android/docs/PROTOCOL_V2.md`, `SECURITY_V2.md`, `THREAT_MODEL_V2.md`, `PAPER_NOTES_V2.md`, `README.md` versus `core/v2/*.kt`, `core/*.kt`, `data/*.kt`, `link/RealSessionV2.kt`, `ui/*.kt`, and `tools/reference_v2.py` / `tools/check_v2_reference.py`.  
No repository code was modified. Throwaway experiments were written under `C:\Users\bened\AppData\Local\Temp\opencode\exp*.py`.

## 0. Evidence run for this audit

| Check | Command / action | Result |
|---|---|---|
| Python reference + vectors | `python tools/check_v2_reference.py` | **33 passed, 0 failed**; vector bundle 816,305 B, SHA-256 `4e109aa6…c053ea` as documented |
| Release APK seed scan | Python `zipfile` scan of `app/build/outputs/apk/release/app-release.apk` and debug APK | Release size/hash match README; release factory-seed hex/raw hits **[]**; debug DEX hits in `classes4/5/6.dex` (expected for factory debug) |
| Archived JVM test XML | Inspected `docs/test-results/TEST-*.xml` | Counts match README (4+7+3+10+58+3 = 85 JVM; instrumentation XML 39 tests) |
| Re-run JVM tests | `.\gradlew.bat :app:testDebugUnitTest --offline` | **Environment failure, not code failure**: local JDK lacks `jlink.exe` for `JdkImageTransform`. Could not independently re-run JVM tests here. |
| Forged AOTBC experiment | `python …/exp2.py` | A validly signed tap1 with fabricated `aotbc={"tap_ms":420.0,"motion_var":0.0,"retries":0,"attestation":true}` and matching `trust_score=1.0` passes `reference_v2.audit_tap` |
| AOTBC formula experiment | `python …/exp6.py` | `(10000,0,0,True)->0.8 pass`; `(420,1000,0,True)->0.8 pass`; `(420,0,100,True)->0.8 pass`; `(0,0,0,True)->0.995 pass`; `(420,0,0,False)->0.6 fail` |
| TERA experiment | `python …/exp3.py` | First-contact counter 0 accepted; equal counter 0 accepted when lastSeen=0; counter 0 rejected when lastSeen=1; stale counter 0 accepted on first contact |
| CoRDe experiment | `python …/exp4.py` | `create_pin_vault("1","2", salt)` succeeds; `"1"` → REAL, `"2"` → DURESS (1-character PINs) |
| Time-lock experiment | `python …/exp4.py` | A future-`not_before` policy's flight decrypts with `masterKey` using `open_bytes` (signature has no time or policy parameter) |

---

## 1. Bottom line

**The core cryptography is real and largely correctly implemented; the major overclaims are about what the surrounding mechanisms prove, not fake primitives.** The docs are unusually candid about many limits (no formal verification, no hardware claim, AOTBC sender-reported, TERA clone window, CoRDe procedural), so most of the suspect claims are explicitly qualified somewhere. However, several headline mechanisms and UI claims are **overstated, misnamed, or contradicted by code**:

- **FSKE is not forward-secure.** It is a per-chunk HKDF key schedule rooted in `masterKey`; the receiver stores that `masterKey` (wrapped) in its KeySlot for the package lifetime. “Forward-Secure Key Evolution” is false, and “masterKey is wiped after the flight” is false for the receiver vault.
- **AOTBC is a self-reported admission heuristic with no adversarial security value.** A malicious peer signs any values and passes; the receiver's own measurement is not used to admit the sender; the formula is ad hoc and threshold 0.7 lets one arbitrarily bad component through. Core APIs even default to a high-scoring `DEFAULT_AOTBC`.
- **TERA is a rollback detector relative to locally stored counters, not general clone detection.** First contact is TOFU, equal counters are accepted, a simultaneous clone at the current counter is undetectable, the tag remains writable, counters are plain SharedPreferences, and identity reset clears all peers' last-seen counters.
- **CoRDe's UI/opsec “indistinguishable” story is broken in several places:** Home shows all package names while the vault is locked; duress mode is memory-only and disappears on lock/restart exposing destroyed real-package metadata; the audit log records “Vault cleanup: N key(s) destroyed”; Dev/Settings remain reachable while locked; PINs may be 1 character with no throttling.
- **Crypto-erasure key destruction works within its runtime model, but the final permitted view leaves the decrypted plaintext file in app cache** until a later clear event; “ciphertext remains as noise” is misleading immediately after “Key destroyed”.
- **“Time-lock” is app-enforced policy, not a cryptographic lock.** The receiver has `masterKey` in its KeySlot before `not_before`, and the flight opener does not consult time or policy.
- **PCCP is standard signed metadata + policy-digest-in-AAD, not a novel cryptographic construction** (PAPER_NOTES itself says “not new cryptography”); the product path binds it correctly, with a few defense-in-depth gaps.
- **Cross-language/vector evidence is genuine for byte layout but partly self-referential and not a security proof.** The Python harness regenerates vectors with the same reference; Kotlin vector checks are meaningful independent byte checks. No formal verification (honestly stated).

the operator's suspicion is **partly confirmed as overclaiming/mislabeling, refuted as fabrication of cryptography**. The wire formats, signatures, HKDF schedule, AEAD/AAD, MACs, and strict parsing match the normative document line-for-line.

---

## 2. Findings

### F1 — HIGH / OVERCLAIM — FSKE is not forward-secure; masterKey persists at rest through the package lifetime

**Claim quoted**
- `docs/PAPER_NOTES_V2.md:80`: “**FSKE** (Forward-Secure Key Evolution / per-chunk key schedule)”
- `docs/PROTOCOL_V2.md:189-191`: “The sender derives chunk keys in order, wipes each after use; the receiver re-derives the chunk key for each index from masterKey (**masterKey is wiped after the flight**). Old subkeys are never retained.”
- `docs/SECURITY_V2.md:40`: “`masterKey`, `manifestKey`, `receiptKey` | Memory only”.

**Code reality**
- `KeysV2.chunkKey` (`core/v2/KeysV2.kt:77-90`) computes every chunk key as `HKDF(masterKey, sessionId, "LETHE:v2:FSKE" || BE32(i) || BE32(total))`. There is no key evolution/ratchet and no one-way update of `masterKey`.
- `TransferV2.sealFrame` (`core/v2/TransferV2.kt:742-765`) and `parseFlightStream` (`TransferV2.kt:805-819`) derive each chunk key from `masterKey` and wipe the derived buffer; the master is retained in memory during flight.
- Receiver vault: `VaultStoreV2.ingestReceivedPackage` calls `slotStore.create(slotId, key = received.masterKey, ...)` (`data/VaultStoreV2.kt:853-859`). The per-package KeySlot stores the `masterKey` wrapped under an AndroidKeyStore AES key (`data/SealedKeySlotStore.kt:55-80`, `core/KeySlot.kt:63-74`) until final view/destruction.
- `RealSessionV2.runReceiver` wipes only its `SessionKeysV2` copy in `finally` (`link/RealSessionV2.kt:587-589`); the copy inside `ReceivedPackageV2.masterKey` survives to `ingestReceivedPackage` (`ui/LetheViewModel.kt:1419-1430`).

**Verdict: Overstated / False as named; Partially supported as a per-chunk key schedule.**
Per-chunk derivation isolates a single compromised `chunkKey_i` from other chunks (HKDF one-way), but:
- compromise of `masterKey` (or the KeySlot + wrapping key, or app memory at view time) derives **all** chunk keys and decrypts the whole file;
- the receiver's `masterKey` is not wiped after the flight; it is stored wrapped in the vault until the last permitted view;
- there is no forward secrecy across time/compromise of later state; the construction is not “Forward-Secure Key Evolution”.

**Fix**
Rename FSKE everywhere to “per-chunk HKDF key schedule (not forward-secret)” (or implement an actual one-way key ratchet with master deletion, which conflicts with random-access view unless per-chunk keys are re-derived). Correct `PROTOCOL_V2.md §3` and `SECURITY_V2.md §1` to state that the receiver retains wrapped `masterKey` in the KeySlot until erasure, and that compromise of masterKey/KeySlot+wrapping key reveals all chunks.

---

### F2 — HIGH / OVERCLAIM — AOTBC is sender-controlled signed metadata, not a meaningful admission security control

**Claim quoted**
- `README.md:22`: “Measured AOTBC (mandatory) | Admission score recomputed from real tap duration, accelerometer motion variance, retries and TERA attestation; fails closed below 0.70… The product flow measures these inputs on the NFC peer-ring read; no caller-supplied score or clock-skew knob.”
- `SECURITY_V2.md:125,169,189-197`: more honest caveat: inputs are sender-reported, `attestation` not independently verified in core, not a relay/distance proof.
- `PAPER_NOTES_V2.md:78`: “Measured admission score … recomputed and fail-closed at 0.7”.

**Code reality**
- `V2.aotbcScore` implements the formula (`core/v2/V2.kt:126-150`), and `HandshakeV2.audit` recomputes it and requires agreement with `trust_score` and `>= 0.7` (`core/v2/HandshakeV2.kt:370-416`). It does **not** check the values against the receiver's own NFC/tap measurement, a signed TERA record, or any hardware evidence. It trusts the peer's signed `meta.aotbc`.
- Both `LetheDeviceV2.bootstrapTap` and `receiveTap` take an `AotbcInput` from the caller and default to `DEFAULT_AOTBC = AotbcInput(420.0, 0.02, 0, true)` (`HandshakeV2.kt:117,163,433`), which scores ~0.985.
- Product UI measures locally: `NfcScreen` starts a timer immediately before the NDEF read and computes `durationMs` after `NfcRing.readV2(...)` (`ui/NfcScreen.kt:193-210`); `attestation = true` is hard-coded on a successful `requireTera=true` read (`NfcScreen.kt:207-210`); accelerometer variance is population variance of acceleration magnitude (`data/AotbcCollector.kt:92-136`); `retries` is a local Compose counter (`NfcScreen.kt:157,331-333`).
- Product handshake: both sender and receiver put **their own** NFC tap measurement of the other phone's ring into their own tap message (`ui/LetheViewModel.kt:903-945, 1253-1280, 1324-1333`). The receiver's audit of Tap1 gates on the sender's self-reported inputs, not the receiver's measurement. The receiver's own measurement only goes into Tap2, which the sender audits (so a weak local receiver measurement causes the sender to abort; it does not gate admission of a malicious sender).
- Experiment (`exp2.py`): a peer holding a valid device key can sign a Tap1 with fabricated `aotbc={"tap_ms":420.0,"motion_var":0.0,"retries":0,"attestation":true}`, `trust_score=1.0`; `reference_v2.audit_tap` accepts it. A modified app can assert any values with no NFC tap at all (only the receiver's own physical read of the sender's ring is checked at pin time).

**Verdict: Implementation real; security claim Overstated / heuristic/demo.**
“Measured” is true only for an honest app's own UI bookkeeping. The gate proves only that the sender's signed metadata is internally consistent and above an arbitrary threshold; a malicious peer trivially bypasses it. The docs' caveat should be the primary wording; “Admission-gated Out-of-band Tap-Bound Check” invites a proximity interpretation that the code does not support.

**Fix**
Either (a) stop presenting AOTBC as a security/admission control and label it an honest-device UX/liveness heuristic (remove “Tap-Bound Check”/“measured” assurance language), or (b) redesign around receiver-side measurement/authenticated proximity evidence (out of current scope). At minimum remove core defaults (`DEFAULT_AOTBC`) and require explicit measurement input; record receiver-measured score separately and bind it to the peer ring read.

---

### F3 — MEDIUM / DESIGN — AOTBC formula weights/threshold are arbitrary and fail to reject a single arbitrarily bad component

**Claim quoted**
- `PROTOCOL_V2.md:145-163` normative formula; `SECURITY_V2.md:125` “fails closed below 0.70”.

**Code/experiment**
- `V2.kt:136-149`: `score = round3(0.20*s_dur + 0.20*s_mot + 0.20*s_ret + 0.40*s_att)`; threshold 0.7.
- Because `s_att=1.0` contributes 0.4, threshold 0.7 needs only 0.3 of the remaining 0.6; any two “good” components suffice. A single component can be arbitrarily bad and the score still passes:
  - `aotbcScore(10000 ms, 0, 0, true) = 0.8` (10-second “tap” passes)
  - `aotbcScore(420 ms, motion_var=1000, 0, true) = 0.8` (huge motion passes)
  - `aotbcScore(420 ms, 0, retries=100, true) = 0.8` (100 retries passes)
  - `aotbcScore(0 ms, 0, 0, true) = 0.995`
- No calibration, empirical validation, or justification for weights/thresholds exists in the docs; `EVALUATION_PLAN_V2.md` lists physical AOTBC as pending. `tap_ms` measures NDEF read wall time (including I/O/scheduling), not physical contact duration; `motion_var` is variance of magnitude (constant motion can have near-zero variance).

**Verdict: Overstated as a meaningful security metric; arbitrary heuristic.**
**Fix:** disclose formula as unvalidated UX heuristic; if retained, calibrate/validate and use a scoring rule where each required measurement can fail the gate, or drop the numeric gate.

---

### F4 — MEDIUM / DOC-CODE MISMATCH — AOTBC `attestation` and missing-TERA behavior differ from the docs

**Claim quoted**
- `SECURITY_V2.md:193-195, 342-345`: “the hardware flow requires a valid TERA read and sets `attestation=false` when TERA is missing, capping the score at 0.6.”
- `PROTOCOL_V2.md:357-358`: “Reader rejects a tag with a missing/invalid TERA record in the hardware flow (attestation=false -> AOTBC score caps at 0.6, below 0.7).”
- `THREAT_MODEL_V2.md:290-291`: “A tag missing or failing TERA verification yields `attestation=false` in the hardware flow”.

**Code reality**
- Core `HandshakeV2.audit` (`HandshakeV2.kt:383-409`) simply trusts the signed boolean after range/type checks; it never consults TERA. (Docs admit this in §10.5.)
- Hardware `NfcScreen` READ_PEER calls `NfcRing.readV2(tag, ..., requireTera = true)` (`ui/NfcScreen.kt:207`). A missing/invalid TERA **throws IOException**; the catch increments `retries` and sets `scannedAotbc = null` (`NfcScreen.kt:327-334`). There is no path that constructs `attestation=false`; `collector.measure(..., attestation = true)` is called only after the successful TERA read (`NfcScreen.kt:210`).

**Verdict: Partially supported; documentation inaccurate.**
The rejection is stricter operationally (no AOTBC object at all), but the documented “attestation=false ≤ 0.6” code path does not exist in the product flow; the core gate can be bypassed by a malicious peer signing `attestation=true` without TERA. Also a valid TERA record is never included in or bound to the tap transcript (only `ring` is carried; TERA is separate NDEF data read locally at pin time).

**Fix:** state the actual behavior (missing/invalid TERA rejects the read; `attestation` is a self-asserted boolean in the signed tap). If TERA is meant to gate AOTBC cryptographically, include/bind the TERA record or counter in the signed tap and verify it in `HandshakeV2.audit`.

---

### F5 — MEDIUM / OVERCLAIM — TERA is a rollback detector with a TOFU first-contact window, not clone prevention/detection

**Claim quoted**
- `README.md:21`: “Peer pin rejects a counter lower than the last seen for that ring.”
- `SECURITY_V2.md:135-136`: “TERA rollback/clone detection… Detect only at next attestation; simultaneous clone before increment is not prevented.”
- `PAPER_NOTES_V2.md:81`: “self-attest equality and peer-pin `≥ lastSeen` detect rollback/clone copies”.

**Code reality**
- Record layout and signature are correct: `TeraV2.createRecord` / `parseAndVerify` (`core/v2/TeraV2.kt:38-120`) implement 105-byte `0x02 || owner(16) || SHA256(ring)[:16] || counter(8 BE) || Ed25519_device(TERA domain || 0x00 || version || owner || ring_hash || counter)`. `parseAndVerify` checks length, version, owner, ring hash, counter non-negative and verifies with `ring.devicePub`.
- Owner self-attest requires `counter == localCounter` and increments by 1 (`TeraV2.kt:140-149`; `ui/NfcScreen.kt:289-324`); the new record is signed/written/read back, then local counter updated.
- Peer pin accepts any `counter >= lastSeenCounter`; `lastSeenCounter == null` (first contact) accepts **any** counter (`TeraV2.kt:155-166`). Equal counters are accepted (strict `<` check), so a copied tag at the current counter is accepted even after the peer has seen it. First contact with a stale copy (e.g., counter 0 after owner incremented to 5) is accepted (`exp3.py`).
- Counter storage: `data/TeraStore.kt:20-67` is plain `SharedPreferences` (`lethe_tera`), keyed by `ring_hash16`; last-seen is monotonic only for observations through `recordSeen`. `AppContainer.resetIdentity` calls `teraStore.clear()` (`AppContainer.kt:99-104`), which clears **all** peer `last_seen` counters as well as the old ring's own counter; `DeviceScreen` only mentions clearing old-ring counters. This reopens rollback acceptance for every peer ring.
- Tag is ordinary writable NDEF (`data/NfcRing.kt:175-213`); code checks `ndef.isWritable` when writing but never locks the tag or sets lock bits. An attacker with physical tag access can overwrite with an older valid record, garbage, or erase it (rollback detection only if `lastSeen`/local counter is higher; otherwise DoS).
- `NfcScreen` WRITE_OWN writes a record at the local own counter without reading/checking the existing tag counter (`NfcScreen.kt:256-287`); if local state is reset it can lower a tag's counter. (Requires local reset/compromise, but undermines monotonicity under state rollback.)
- Honest limits are disclosed in docs (simultaneous clone window, rollback of app counter = device compromise); first-contact TOFU and equal-counter acceptance are not explicitly called out as such.

**Verdict: Partially supported.** Integrity/owner/ring binding is real and sound; “clone detection” is only stale/rollback detection relative to a local counter; no clone prevention, no detection of an equal-counter clone, no first-contact protection. Docs largely qualify this but the mechanism name and summary oversell it.

**Fix:** wording: “rollback-evidence counter (local best-effort, TOFU on first contact; equal-counter clone undetectable)”. Clear only the old-own-ring counter on identity rotation, not all peer `last_seen`; store counters protected against rollback if claiming stronger; consider tag lock bits/read-only provisioning for production and explicitly document physical overwrite DoS.

---

### F6 — HIGH / OVERCLAIM — CoRDe duress indistinguishability is broken by locked-state Home list, non-persistent duress mode, and audit/Dev surfaces

**Claim quoted**
- `README.md:8, 68-69`: “UI privacy pass (no decoy/duress indicators, **no package list while locked**, neutral unlock notices…)”; “duress PIN … shows only the single reserved package, with the same neutral ‘Vault unlocked’ notice and no decoy/duress indicators.”
- `SECURITY_V2.md:138, 148, 152`: “UI hides decoy/duress markers and shows decoy as ordinary vault”; “Transfer/Settings/Dev sensitive content is gated while locked/duress”; “neutral (‘Vault unlocked’, no duress marker)”.
- `THREAT_MODEL_V2.md:309-326` P8 observational equivalence.

**Code reality**
- `LetheUiState.visiblePackages` filters **only** when `vaultDuress` is true (`ui/LetheUiState.kt:171-178`). It does not filter when `vaultLocked` is true.
- `HomeScreen` renders `visiblePackages` (recent package cards with names/status) unconditionally (`ui/HomeScreen.kt:60, 143-183`) while the vault is locked. Thus before PIN entry (the coercion moment), Home displays all real package names/metadata. This directly contradicts “no package list while locked”.
- `vaultDuress` is in-memory UI state only; on process restart `LetheViewModel` loads `coRdeEnabled` and sets `vaultLocked = enabled && !unlocked`, but `vaultDuress` defaults false (`ui/LetheViewModel.kt:136-165, 204-232`). After a duress override, real packages' metadata and `key_destroyed` flags remain on disk (slots deleted, package dirs/meta not removed; `VaultStoreV2.destroyAllExceptDecoy` only deletes slots and sets `keyDestroyed=true` in meta, `VaultStoreV2.kt:973-1034`). Pressing “Lock vault” (`LetheViewModel.lockVault`, lines 779-797) or restarting clears `vaultDuress`; Home/Vault then show all real packages as “Key destroyed” — immediately revealing that a duress/overwrite event occurred.
- Audit log: `VaultStoreV2.destroyAllExceptDecoy` logs `WARN "Vault cleanup: ${destroyed.size} key(s) destroyed"` (`VaultStoreV2.kt:1029-1032`); `unlockVault` duress logs neutral `"Vault unlocked"` but the cleanup log persists. `DevScreen` displays `ui.logs.takeLast(40)` and provides copy (`ui/DevScreen.kt:264-283`). `LetheRoot` routes to `ROUTE_DEV` without any lock check (`ui/LetheRoot.kt:193-238`); the Developer mode switch is in Settings and is available while locked (`SettingsScreen.kt:254-276`). So a coercer can enable developer mode and read the cleanup log / package events.
- `TransferScreen`/`DevScreen` are not gated by `vaultLocked` (no `vaultLocked` checks in those files), contradicting the Security doc's “gated while locked” claim. VaultScreen and PackageDetailScreen do gate on locked (`VaultScreen.kt:163-167, 335-357`), and Settings hides CoRDe setup/package list after enabling (`SettingsScreen.kt:87, 173-211`).
- CoRDe destruction itself is real: `destroyAllExceptDecoy(decoyId)` deletes every package slot except the single authoritative decoy, including orphan `.slot` files, confirms deletion via `deleteSlot`, and fails closed if any deletion is unconfirmed (`VaultStoreV2.kt:973-1034`; `SealedKeySlotStore.kt:279-312`). `unlockVault` DURESS calls it before setting `vaultDuress=true`, and catches failure without unlocking (`LetheViewModel.kt:751-768`).

**Verdict: Overstated.** Core destruction/decoy mechanics Supported; P8/README “indistinguishable/no package list while locked/no duress indicators” is **False** across lock/restart and Home/Dev surfaces.

**Fix:** filter Home and any package listing by `vaultLocked` too (show nothing while locked/duress); persist no real package metadata visible after duress (or keep a persistent duress vault view that survives lock/restart, removing/redacting real package metadata/destroyed chips); sanitize/remove cleanup and per-package logs from duress path (or gate all log/dev access behind real PIN and clear/redact); gate Dev/Transfer while locked; add instrumentation tests for lock transition, app restart, Home list, and Dev log after duress.

---

### F7 — MEDIUM / OVERCLAIM — CoRDe PIN hardness and Python/Kotlin reference divergence

**Claim quoted**
- `README.md:23`: “PBKDF2-HMAC-SHA256 real and duress PIN verifiers (disabled by default, constant-work classification, corrupt state fails closed locked)”.
- `SECURITY_V2.md:47, 137, 207-208`: “Offline-guessing resistance”; “PIN guessing is bounded only by PBKDF2 cost (120 000 iterations default; tune to device).”
- `PROTOCOL_V2.md:367-369`: “salt16 + iterations (default 120000) + hash32; compare constant-time.”

**Code reality**
- `CoRDe.createState` (`core/v2/CoRDe.kt:181-204`) rejects only empty or equal PINs; **there is no minimum length/complexity**. `exp4.py` confirms `"1"` (REAL) and `"2"` (DURESS) are accepted. UI fields limit 64 chars but no min (`SettingsScreen.kt:213-229`); `enableCoRDe` only checks non-empty/different (`LetheViewModel.kt:629-640`).
- `CoRDe.pbkdf2` is PBKDF2-HMAC-SHA256 120,000 iterations, not memory-hard (`CoRDe.kt:145-174`); no unlock attempt throttle or lockout in `unlockVault` (`LetheViewModel.kt:731-777`); verifiers are in plain SharedPreferences (`CoRDeStore.kt:20-33`). For short human PINs, offline/online guessing is cheap despite 120k iterations (10^4–10^6 guesses). Docs note “bounded only by PBKDF2 cost”, but with no PIN policy “offline-guessing resistance” is weak.
- Constant-work classification is genuinely implemented: both PBKDF2 verifiers evaluated unconditionally, DURESS preferred (`CoRDe.kt:220-232`); corrupt store fails closed (`CoRDeStore.kt:41-54, 90-97`); R1 disable-requires-real-PIN is real (`LetheViewModel.kt:685-729`).
- **Conformance divergence:** Python `create_pin_vault(pin_real, pin_duress, salt, iterations)` uses the **same salt** for real and duress verifiers (`tools/reference_v2.py:1687-1707`); Kotlin `CoRDe.createState` generates two independent salts (`CoRDe.kt:196-203`). The vector check constructs `PinVaultState` manually with the same salt for both (`V2VectorChecks.kt:500-520`), so it does not catch the divergence. Not a security break (distinct salts are better), but “byte-compatible reference” and spec don't pin salt strategy.

**Verdict: PBKDF2/classification Supported; “offline-guessing resistance” Overstated given no PIN policy/throttle; Python/Kotlin salt behavior Partially inconsistent.**
**Fix:** enforce a minimum PIN length/entropy and unlock throttling (and/or Keystore-bound secret); align reference and spec on salt-per-verifier vs shared salt; test min-length and throttle paths; consider Argon2/scrypt if memory-hardness is intended.

---

### F8 — HIGH / OVERCLAIM — “Cryptographic erasure” key deletion is real-ish, but decrypted plaintext cache survives the final view; slot overwrite is partial

**Claim quoted**
- `README.md:139`: “The plaintext is shown and the per-package AndroidKeyStore wrapping key is destroyed immediately on the final permitted view (‘Key destroyed’). … **Ciphertext remains on disk as noise**; plaintext cache copies are cleared on process start, from Settings (‘Clear decrypted cache copies’), or on delete.”
- `SECURITY_V2.md:140`: “Final view: increment view counter before releasing key; destroy wrapping key + zero/unlink slot + wipe memory”; claim ledger line 174: “Crypto-erase style: deleting the non-exportable wrapping key is the defensible step; flash sanitisation is not achieved.”
- `PROTOCOL_V2.md:371-378` / `THREAT_MODEL_V2.md:256-283` P6 “no key after destroy; plaintext unreadable”.

**Code reality**
- Key destruction path: `VaultStoreV2.viewPackage` decrypts to `openedFile` in `cacheDir/opened/<packageId>/<displayName>` (`data/VaultStoreV2.kt:615-660`), then `slot.destroyIfConsumed(now)` (`VaultStoreV2.kt:663-680`). `KeySlot.destroy` wipes in-memory `keyBytes` and calls `onDestroy` (`core/KeySlot.kt:132-146`); `SealedKeySlotStore.hardDelete` deletes the Keystore alias, confirms absence, writes 64 zero bytes over the slot file, deletes it and verifies absence (`data/SealedKeySlotStore.kt:287-312`; `KeystoreCrypto.deleteKey`, `data/KeystoreCrypto.kt:61-85`). On final view, master/manifest local copies are wiped (`VaultStoreV2.kt:661-662`). This is a defensible wrapped-key crypto-erase step **within the cooperating-runtime model**.
- **But the decrypted plaintext file is not deleted after the final view.** It remains at `openedFile` (`VaultStoreV2.kt:615-618, 655-693`) until `clearOpenedCache()` is called: app container init (`AppContainer.kt:52-55`), lock/duress scrub (`LetheViewModel.scrubLockedState`/`lockVault`), delete/clearAll (`VaultStoreV2.kt:719-745`), Settings button (`SettingsScreen.kt:289-294`), or before the next view (`VaultStoreV2.kt:615-617`). A one-view file after “Key destroyed” therefore still exists in plaintext in app cache; `FileProvider` is configured to expose `cache/opened/` (`res/xml/file_paths.xml`; `ui/UiFormat.kt:122-138`). README mentions cache-clear events but the same sentence's “ciphertext remains as noise” omits that a decrypted copy currently remains; Security's “plaintext already shown/exported out of scope” doesn't cover plaintext still in internal cache.
- **Partial overwrite:** `hardDelete` writes a fixed `ByteArray(64)` to the wrapped blob file (wrapped blob is at least `1+12+68+16 = 97` bytes for a 68-byte KeySlot), so “zeroed and unlinked” is inaccurate; it is a prefix overwrite then unlink. The Keystore key deletion is the real protection; unlink is not flash sanitisation (docs admit NAND caveat).
- Copies outside app storage: Android `allowBackup="false"` and noBackupFilesDir for slots; wrapped key only in app-private storage; plaintext previously displayed/exported to external viewers is out of scope; JVM/GC copies best-effort (docs admit).

**Verdict: Key erasure Supported within stated runtime bounds; “after final view ciphertext remains as noise” Overstated due to plaintext cache; “zero/unlink slot” Partially accurate.**
**Fix:** delete/overwrite the opened plaintext cache immediately (or as soon as the viewer no longer needs it, e.g., lifecycle onStop/exit; ideally never persist plaintext beyond active display / use app-private ephemeral viewer), and update claims to “key erased, plaintext cache cleared on …” explicitly; change “zero/unlink” wording or implement full-length overwrite; keep hardware/TEE claims qualified.

---

### F9 — MEDIUM / OVERCLAIM — `not_before` “time-lock” is app-level view gating, not cryptographic time-lock

**Claim quoted**
- `PROTOCOL_V2.md:267-269`: “`not_before` integer Unix seconds or null (**time-locked decryption**: deny if now < not_before)”.
- `README.md:20`: “time-lock (`not_before`), expiry …”; `SECURITY_V2.md:133`: “Time-lock is accepted at receipt and enforced at view”.
- `PAPER_NOTES_V2.md:79`: “time-lock accepted at receipt and enforced at view”.

**Code reality**
- `PccpV2.enforcePolicy` checks `now < notBefore` (`core/v2/PolicyV2.kt:552-555`), and `RealSessionV2.runReceiver` passes `receiptNow = maxOf(now, notBefore)` to accept at receipt (`link/RealSessionV2.kt:428-442`); `VaultStoreV2.viewPackage` calls `enforcePolicy` with caller `now` (`VaultStoreV2.kt:575-596`). UI denies time-locked view without consuming slot.
- **But** the receiver creates its KeySlot with `masterKey` at ingest (`VaultStoreV2.kt:853-859`) before `not_before`; `TransferV2.openBytes/openFile` accept keys and ciphertext with no time or policy argument (`core/v2/TransferV2.kt:247-281, 587-671`), and the flight encryption itself has no time-lock primitive. `exp4.py` seals under a future-`not_before` policy and decrypts with `masterKey` immediately (`open_bytes` parameters include no time/policy). A receiver with the slot (or cooperating runtime at a changed clock) can decrypt before `not_before`; the policy string is also only “cryptographic_erasure” check.
- This is honest in `SECURITY_V2.md §9` (“enforced at view time”) but “time-locked decryption” in the normative spec is misleading.

**Verdict: App-level access delay Supported; cryptographic time-lock Overstated.**
**Fix:** call it “policy-enforced view-time delay (cooperating receiver; not cryptographic time-lock)”; document that receipt stores the key and clock rollback/malicious receiver bypasses it.

---

### F10 — MEDIUM / COMPOSITION — PCCP is standard signed metadata + AAD digest binding, not novel; binding has minor defense-in-depth gaps

**Claim quoted**
- `PAPER_NOTES_V2.md:23-24`: “The paper's claim is **not** ‘new cryptography’: it is a systematised construction…”
- `README.md:20`: “PCCP v2 | Signed policy envelope with `policy_digest` (bound into every frame AAD), session binding, time-lock, expiry, multi-policy recipient selection, cryptographic `recipient_pub`… `enforcePolicy` rejects a `policy_digest` that does not match the signed policy set.”
- `PROTOCOL_V2.md:277-326`.

**Code reality (good)**
- `PolicyV2.asMap/toJson/fromMap` canonical policy object (`core/v2/PolicyV2.kt:28-129`); `PccpV2.policyDigest` = SHA256(`"LETHE:v2:policy"` || canonical `{policy, policies}`) (`PolicyV2.kt:310-317`); envelope signs canonical unsigned map under `"LETHE:PCCP:v2" || 0x00` (`PolicyV2.kt:184-223`); `enforcePolicy` verifies signature, **recomputes policyDigest and constant-time compares**, checks session, selects first matching policy (pub hex or `*`+label), `max_views>=1`, `not_before`, `expires_at`, `destruction=="cryptographic_erasure"` (`PolicyV2.kt:521-590`). `policyDigest` is in the 164-byte chunk AAD (`TransferV2.kt:68-95`); envelope sessionId is signed and checked against handshake session in `RealSessionV2` (`RealSessionV2.kt:416-445`); sender_pub is pinned to NFC ring at receiver (`RealSessionV2.kt:419-421`) and vault (`VaultStoreV2.kt:537-544`); filename is signed in envelope and hashed in AAD (`TransferV2.kt:97`, `VaultStoreV2.kt:649-654`). Tests include `attack32_policyDigestMismatchRejectedByAllEnforceOverloads` (V2ProtocolTest) and Python negatives. Policy edits break signature/digest.
- **Minor gaps / caveats:**
  - Core `LetheDeviceV2`/`PccpV2` does not know the pinned peer; pinning is link/vault-layer only (documented). A generic core caller using `PccpV2` alone gets sender_pub self-asserted.
  - `VaultStoreV2.ingestReceivedPackage` verifies signature, peer key, session, digest, manifest MAC and manifest-key schedule but does not itself recompute policyDigest or enforce expiry/time/recipient beyond `selectPolicy` (`VaultStoreV2.kt:760-901`); it calls `selectPolicy` if needed and accepts membership-checked `received.selectedPolicy`. Product path `runReceiver` already enforced policy, and `viewPackage` enforces later, so this is defense-in-depth only (documented §10.2).
  - `VaultStoreV2.viewPackage` passes `envelope.sessionId` into `enforcePolicy(..., sessionId)` (`VaultStoreV2.kt:579`), making the session check tautological at view; real binding happened at receipt/ingest (`RealSessionV2.kt:422-424`, `VaultStoreV2.kt:778-780`). Fine in product, but not an independent view-time binding to the handshake.
  - `viewPackage` does not compare `slot.maxViews` to the selected policy's `maxViews` (slot header came from ingest-time selected policy); if policy selection differed (e.g., rename/label wildcard or a direct local call), slot budget could disagree with current policy. Product primary policy is concrete `recipient_pub`, reducing risk.
  - `PccpV2.seal` and `PolicyV2` do not reject `max_views < 1` at seal time; only enforcement rejects. Not a security break.
  - `recipient_pub == "*"` matches by label or `"*"`; label is not cryptographic identity. Documented as “any holder of the session key”, and session-key possession limits recipients, but if a policy is reused/leaked to another session holder label check is weak; primary UI uses concrete pub.

**Verdict: Standard composition, correctly implemented in product path; “novel” not claimed in paper notes; minor gaps should be closed.**
**Fix:** wording “standard signed policy metadata + AAD binding”; add policyDigest recomputation/session check inside `ingestReceivedPackage` and pass handshake session to `viewPackage`; assert slot maxViews == selected policy.maxViews at view; document core pinning dependency.

---

### F11 — LOW/MEDIUM — KeySlot `expires_at` is truncated to 32 bits while policy uses 64-bit seconds

**Claim quoted**: `PROTOCOL_V2.md:269` `expires_at` integer Unix seconds; `SECURITY_V2.md:133` expiry enforced.
**Code reality:** `PolicyV2.expiresAt: Long?` and `PccpV2.enforcePolicy` compare full Long (`PolicyV2.kt:556-559`), but `KeySlot.toBlob` masks expiry with `(expiresAt ?: 0L) and 0xFFFFFFFFL` into an Int (`core/KeySlot.kt:63-74`) and `KeySlot.load` reads unsigned Int (`KeySlot.kt:172-185`). `VaultStoreV2.ingestReceivedPackage` passes selected `expiresAt` Long into `slotStore.create` (`VaultStoreV2.kt:853-859`). A signed policy with `expires_at` beyond 2106 (2^32 seconds) truncates; depending on residue it can make the slot immediately expired (premature destruction/error) or far later. UI limits expiry to 30 days (`LetheViewModel.kt:843-845`), so product UI is unaffected; malicious sender can create an unusable/early-destroyed package (availability, not confidentiality). `created` is also 32-bit truncated (year 2106).
**Verdict: Supported bug/edge case (Low/Medium).**
**Fix:** store 64-bit expiry (or reject policy expiresAt outside uint32), add boundary test.

---

### F12 — LOW/MEDIUM — AOTBC core defaults and early-return ephemeral-key wipe gap

- `LetheDeviceV2.bootstrapTap`/`receiveTap` default `DEFAULT_AOTBC` (`HandshakeV2.kt:117,163,433`, score ~0.985) and `RealSessionV2.runReceiver` defaults `receiverAotbc = DEFAULT_AOTBC` (`RealSessionV2.kt:346`). A caller of the core that forgets to pass measurement silently passes AOTBC; the product UI passes measured `transfer.peerAotbc`, but the API boundary contradicts “mandatory measured AOTBC”.
- `RealSessionV2.runSender`: if Tap2 parse/ring mismatch/throw occurs before `completeHandshake`, `boot.ephemeral.privateKey` is never wiped (the `finally` that wipes it is inside `completeHandshake`, `HandshakeV2.kt:300-302`; `RealSessionV2.kt:175-191`). `LetheDeviceV2.audit` remembers the nonce before `completeHandshake` verifies the response (`HandshakeV2.kt:275-289`), so a failed challenge response consumes replay state (only reachable by a ring-key holder; DoS). Both are acknowledged best-effort/gen; fix by wiping `boot.ephemeral` in `runSender` finally and moving replay-memory insertion after response verification (or explicitly documenting).
- `RealSessionV2.runSender` logs a warning rather than rejecting label mismatch (`RealSessionV2.kt:203-205`); labels are explicitly non-cryptographic and ring pin is enforced, so acceptable.

**Verdict: Minor/defense-in-depth; fix defaults and cleanup.**

---

### F13 — LOW / EVIDENCE SCOPE — Vector checks are meaningful byte conformance, but Python harness is self-referential; tests do not validate the overclaimed properties

**Claim quoted**
- `SECURITY_V2.md:9,166`: “33/33 Python reference checks”; “32/32 scripted negative cases are rejected… deterministic; not statistical, not a proof.”
- `PAPER_NOTES_V2.md:149-153`: “Cross-language conformance: Kotlin and Python produce byte-identical canonical JSON, tap transcripts, responses, keys, frames, envelope, manifest/receipt MACs, TERA record and CoRDe verifier fixtures.”
- `README.md:179-190`: 85 JVM tests, 39 instrumentation, 33 Python checks.

**Code/experiment reality**
- `tools/check_v2_reference.py:229-234` tests determinism by importing generator + `reference_v2` and comparing regenerated bytes to committed vectors; it does not use an independent implementation. Most negative tests call the same reference implementation. Hardcoded expected values exist for some AOTBC/vectors, giving partial independent anchors.
- Kotlin `V2VectorChecks` (`selftest/V2VectorChecks.kt:78-525`) genuinely compares 14 groups against Python-generated bytes using Kotlin code: canonical JSON, tap signatures/responses, X25519/HKDF/FSKE chunk keys, frame nonces/AAD/ciphertext/digest/MACs, PCCP signature/reseal, TERA record, CoRDe PBKDF2 hashes. This is real byte-level interoperability evidence.
- However, neither vectors nor attack batteries test the key overclaims: fabricated high AOTBC accepted (exp2), formula one-component-bad passes (exp6), TERA first-contact/equal-counter clone accepted (exp3), CoRDe 1-char PINs accepted (exp4), CoRDe Home/restart/Dev-log indistinguishability (no tests found), plaintext cache after final view, time-lock decryption with masterKey. `V2VectorChecks` check 14 manually builds a PinVaultState with the same salt for both verifiers (`V2VectorChecks.kt:500-520`), hiding the Python vs Kotlin salt difference.
- Our environment could not rerun Gradle (missing `jlink.exe`); archived XML counts match README (85 JVM/39 instrumentation). Python ran 33/33. No Tamarin proof exists (draft only; docs admit).

**Verdict: Byte conformance Supported; “validation” of protocol security Partially supported / not proof.**
**Fix:** add regression tests for F2/F3/F5/F6/F8/F9 findings; make at least some vectors independent of `reference_v2.py` (known-answer values from a separate implementation); document that the Python harness is self-consistency plus a few fixed anchors; fix CoRDe salt divergence in reference/spec.

---

## 3. Accurate / genuinely implemented (with minor caveats)

### A1 — Tap v2 transcripts, domain separation, full-transcript response: ACCURATE
- `TapMessageV2.canonV2` (`core/v2/TapV2.kt:34-60`) exactly implements `LETHE-TAP-v2 || 0x00 || LP(tag) || LP(sender_id) || ring(128) || eph_pub(32) || nonce(16) || challenge(32) || LP(PythonJson(meta)) || response(64 if present)`. `TapCodecV2.canonicalResponse` implements `LETHE-RESPONSE-v2 || 0x00 || tap1Hash32 || challenge(32) || LP(receiver_id) || receiver_ring(128) || LP(session_hex)` (`TapV2.kt:244-266`).
- `receiveTap` computes `tap1Hash = msg.canonV2().sha256()` and signs response; `completeHandshake` checks session, challenge, labels, signature, response under tap2 ring and pinned expected ring (`HandshakeV2.kt:163-303`; `RealSessionV2.kt:178-191, 368-388`). Strict decoding checks version/tag/lengths/session/response presence and mandatory AOTBC structure (`TapV2.kt:156-337`). Domain separation v1/v2 tested (`attack29`).

### A2 — Key exchange and key schedule: ACCURATE (classical)
- Ephemeral X25519 per handshake; rejects all-zero peer/shared and wipes shared (`core/Crypto.kt:80-104`; `KeysV2.kt:66-90`; `HandshakeV2.kt:305-322`). HKDF-SHA256 master/manifest/receipt with distinct domains and session salt (`KeysV2.kt:53-64`); manifestKey schedule re-derived and enforced in vault create/ingest (`VaultStoreV2.kt:219-233, 814-834`). Classical only; docs honestly state no PQ.

### A3 — AEAD/stream construction, AAD, manifest/receipt MAC, atomic open: ACCURATE
- `chunkNonce` = sessionId[0:4] || BE32(i) || BE32(0) (`TransferV2.kt:60-65`); per-chunk key unique per (master, session, i, total). Within a session nonce unique and key unique; across sessions fresh X25519 shared secret/session salt; docs' caveat about 4-byte session prefix is moot for `(key,nonce)` uniqueness under fresh master keys.
- **AAD is exactly 164 bytes** as claimed: `"LETHE:v2:AAD"` (12) + session 16 + senderPub 32 + receiverPub 32 + policyDigest 32 + filenameHash 32 + BE32(index) 4 + BE32(total) 4 = 164 (`TransferV2.kt:68-95`). Fields match README/PROTOCOL.
- Frame `0x02 || nonce(12) || BE32(len) || sealed` with AES-256-GCM 128-bit tag (`TransferV2.kt:731-765`); strict parser checks frame version, expected nonce per index, length 16..65552, exact non-final 65536 / final 1..65536, exact chunk count, rejects trailing bytes (`TransferV2.kt:768-853`). Truncation/reorder/tamper rejected (Python and JVM tests; `attack14-17`).
- `manifestMac` = HMAC-SHA256(manifestKey, domain || session || BE64(size) || BE32(count) || SHA256(frames)) (`TransferV2.kt:99-120`); `receiptMac` = HMAC-SHA256(receiptKey, domain || session || ASCII(manifestMacHex) || BE64(size)) (`TransferV2.kt:130-150`); constant-time verify (`TransferV2.kt:159-176, 886-904`). Receiver verifies digest + manifest MAC + every GCM tag via discard sink (`verifyStaged`, `TransferV2.kt:407-467`; `RealSessionV2.kt:511-555`) before sending receipt; sender verifies receipt (`RealSessionV2.kt:275-302`). `openFile` verifies before decrypting, writes temp sibling, atomic move with fallback, deletes temp on failure (`TransferV2.kt:587-671, 1009-1026`).
- `openBytes` returns memory plaintext (no wipe of caller copy) — documented §10.4.

### A4 — Tap freshness/replay/addressing/ring pin: ACCURATE within documented bounds
- Audit order matches doc: ring issuer → device sig → freshness `|now-ts|<=60` → replay nonce lookup → sender/receiver label checks → session parse → AOTBC check → remember nonce (`HandshakeV2.kt:329-421`). Nonces remembered only after all gates; 128 FIFO and persistence wired via `ReplayStore` (`HandshakeV2.kt:417-421`; `data/ReplayStore.kt`; `RealSessionV2.kt:1240-1241`). Bounded 128/FIFO and ±60s wall-clock limits disclosed.
- Ring pin: NFC read validates issuer + TERA; `RealSessionV2` requires Tap1/Tap2 ring equals expected NFC-pinned ring; envelope sender_pub equals pinned peer ring (`RealSessionV2.kt:178-180, 368-370, 416-421`). `LetheDeviceV2` itself does not pin peer ring (documented; product link/vault does). Labels are non-cryptographic by design.
- Missing check only at core library boundary: `LetheDeviceV2` accepts any issuer-valid ring if used without link pin; documented.

### A5 — Issuer split, release seed hygiene, key custody claims: ACCURATE (POC scope)
- Debug factory seed in BuildConfig debug only; release false/empty (`app/build.gradle.kts`). Our APK scan confirms release factory-seed hits `[]`, debug DEX hits expected; release/debug hashes match README. Verifier builds cannot provision rings (`KeysV2.kt:104-188`; `PocIssuer.kt`); import validates issuer seal + device key (`RingStore.kt:60-100`). Debug test seed is public test material; production custody future work (docs admit).
- Identity: Ed25519 via Keystore API 33+ probe with wrapped-software fallback; AES per-package wrapping key non-exportable by API; no StrongBox/TEE claim; docs state emulator reported software and wrapping key level not exposed (`IdentityStore.kt`; `KeystoreCrypto.kt:31-149`; README Honest limits). `allowBackup=false`; noBackupFilesDir for slots/packages.

### A6 — Docs honesty on limitations: ACCURATE
- README/ SECURITY/THREAT_MODEL/PAPER explicitly say not formally verified (Tamarin draft unrun), no PQ, no TEE claim, physical NFC/TERA/AOTBC/Wi-Fi Direct pending, CoRDe procedural, AOTBC self-reported, TERA clone window, no NAND sanitisation, debug seed public. These caveats are real and match code. Where claims conflict with code, it is usually the higher-level/summary wording (F1, F2, F6, F8, F9, F4) rather than hidden crypto.

---

## 4. Bottom-line classification table

| Mechanism / Claim | Implemented? | Cryptographically sound / meaningful? | Verdict |
|---|---|---|---|
| Tap v2 signed transcript, domain sep, LP fields | Yes (`TapV2.kt`) | Yes, signed Ed25519; canonical bytes match vectors | **Accurate** |
| Full-transcript response binds Tap1 hash/challenge/receiver ring/session | Yes (`TapCodecV2`, `HandshakeV2`) | Yes (authenticated handshake) | **Accurate** |
| Ring issuer seal + factory/verifier split | Yes; release seed-free verified | Yes within POC/test issuer; production custody future | **Accurate** |
| X25519 ephemeral ECDH + zero checks + wipe | Yes (`Crypto.kt`, `KeysV2.kt`) | Yes (classical; best-effort wipe) | **Accurate** |
| HKDF master/manifest/receipt domains + session salt | Yes | Yes | **Accurate** |
| FSKE per-chunk keys | Yes (`KeysV2.chunkKey`) | Per-chunk key isolation only; **not forward-secret**; master persisted wrapped in KeySlot | **Overclaim / rename** |
| AAD 164 B / deterministic nonce / AES-GCM frames | Yes; exact length verified | Sound under unique per-chunk keys + fresh sessions | **Accurate** |
| Stream truncation/reorder/trailing rejection | Yes (`parseFlightStream`) | Sound | **Accurate** |
| Manifest HMAC + receipt HMAC + pre-accept verify + atomic open | Yes | Sound; tests cover; `openBytes` memory caveat | **Accurate** |
| PCCP signed envelope + policy digest + session/recipient/multi-policy | Yes; product binding enforced | Standard signed metadata + AAD composition, not novel primitive; minor defense gaps | **Accurate as composition / clarify** |
| Time-lock `not_before` | Yes app-level view gate | **Not cryptographic**; key stored before lock; clock/receiver bypass | **Overstated** |
| TERA record signature/owner/ring binding | Yes; 105 B exact | Sound for integrity/rollback evidence; tag copyable/writable | **Accurate** |
| TERA clone/rollback detection | Yes relative to local counters | TOFU first contact, equal counter accepted, clone window, plain prefs, reset clears peer counters | **Partially supported / overclaimed** |
| AOTBC measured formula | Yes code + NFC measurement on honest device | Sender self-reported; malicious peer signs arbitrary values and passes; formula arbitrary/weak; core defaults | **Overclaim as security / heuristic** |
| CoRDe PBKDF2 real/duress classification | Yes | Constant-work, fail-closed; **1-char PINs, no throttle**, PBKDF2 only; Python salt divergence | **Supported mechanism, weak PIN policy** |
| CoRDe duress KeySlot destruction/decoy | Yes; confirms deletes + orphan sweep | Real within cooperating runtime/device bounds | **Supported** |
| CoRDe indistinguishability / “no package list while locked” | Partial UI gating | Home lists packages while locked; duress state lost on lock/restart; audit/Dev surfaces reveal cleanup | **Overstated / False** |
| “Cryptographic erasure” KeySlot/Keystore deletion | Yes; wrapped master slot + alias deletion confirmed | Key erasure sound-ish in runtime model; **plaintext cache remains after final view**; overwrite only 64 B; no NAND/TEE claim | **Partially supported / overclaim on plaintext** |
| Replay/freshness/addressing/ring pin | Yes | Sound within 60s/128 FIFO/TOFU TERA and wall-clock assumptions | **Accurate (bounded)** |
| “No plaintext key in app-private files” | Yes for key material (wrapped slot) | True; but plaintext cache is a separate issue (F8) | **Accurate for keys** |
| Release seed-free / debug seed public | Verified by APK scan | True | **Accurate** |
| Vector/cross-language checks | Python 33/33; Kotlin 14 groups | Genuine byte conformance; Python partly self-referential; no security proof | **Supported conformance, not validation** |
| 85 JVM / 39 instrumentation tests | Archived XML matches; Python rerun; Gradle blocked by env | Scripted tests, not proof; docs say so | **Accurate (archived evidence)** |
| Formal verification / Tamarin | Draft only | None proved; docs say so | **Accurate (honest limit)** |
| Hardware NFC/TERA/AOTBC/Wi-Fi Direct validation | Pending | Not validated; docs say so | **Accurate (honest limit)** |
| Post-quantum / TEE / StrongBox / NIST sanitisation | Not claimed | Absent; docs qualify | **Accurate (honest limits)** |

---

## 5. Key fixes recommended before any paper/deployment wording

1. **Stop calling the chunk schedule “Forward-Secure Key Evolution”**; state per-chunk derivation and that masterKey persists wrapped in the KeySlot until destruction. Correct “masterKey wiped after flight”.
2. **Stop presenting AOTBC as admission security.** Label it an honest-device UX heuristic/self-report; remove/qualify “Tap-Bound Check”, remove core `DEFAULT_AOTBC`, and add the one-component-bad formula examples as limitations. If security is intended, require receiver-side authenticated evidence (not current design).
3. **TERA wording:** rollback/stale-copy evidence only; note first-contact TOFU and equal-counter acceptance; preserve peer `last_seen` across identity reset; consider protected storage/tag locking.
4. **CoRDe:** gate Home/Dev/Transfer while locked; persist a coherent duress view or redact real metadata after duress; sanitize/remove cleanup logs; enforce PIN minimum length and throttling; align Python/Kotlin salt handling.
5. **Crypto-erase:** delete plaintext cache immediately after the view/lifecycle; do not claim “ciphertext remains as noise” while plaintext is still in cache; fix “zero/unlink” wording or implement full-file overwrite; keep Keystore/TEE caveats.
6. **Time-lock:** rename to app-enforced view-time policy delay; document key availability before `not_before`.
7. **PCCP/core defense-in-depth:** recompute policyDigest in ingest, pass handshake session to view enforcement, bind slot maxViews to selected policy, document core pinning requirement; fix KeySlot 32-bit expiry truncation.
8. **Tests/vectors:** add regression tests for forged AOTBC, formula weak cases, TERA first-contact/equal counter, CoRDe restart/Home/log, plaintext cache post-view, time-lock decrypt; fix Python/Kotlin CoRDe salt vector parity; mark Tamarin/hardware as pending.
