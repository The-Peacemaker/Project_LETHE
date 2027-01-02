# LETHE v2 Android - Adversarial Red-Team Audit

Date: 2027-01-01
Repository: `android/` at commit `4ba3216`
Auditor role: adversarial red-team (read + throwaway probes; **no repository code modified** except this report)

Method:
- Static code-path review of `core/v2/*`, `data/*`, `link/*`, `ui/*`, `AndroidManifest.xml`, backup/FileProvider XML, Gradle build config.
- Executable reproductions using the repository's own Python reference (`tools/reference_v2.py`, same wire format and checks as the Kotlin v2 core) in a throwaway directory:
  `C:\Users\bened\AppData\Local\Temp\opencode\redteam\redteam_probe.py`
  Output saved at `C:\Users\bened\AppData\Local\Temp\opencode\redteam\redteam_probe_output.txt`.
- Baseline: `python tools/check_v2_reference.py` -> 33 passed, 0 failed.
- No physical NFC/accelerometer/Wi-Fi Direct hardware was available; NFC/TERA/AOTBC hardware findings below are code-path + reference-model proofs, and are labelled accordingly.

---

## 0. Executive verdict

The v2 wire protocol is substantially better than v1 and most **tamper/forgery** attempts fail closed. However, several strong claims are **not** cryptographic guarantees in this build:

1. **AOTBC is not spoof-proof and is not an end-to-end measured gate.** It is a sender-signed, self-reported admission heuristic. The receiver recomputes the formula from the sender's own numbers and never compares them to its own measurement. An attacker-forged tap with fabricated `meta.aotbc` passes the full audit gate (score 0.985). Worse, for `tap_ms` in `[80,1500]` with `attestation=true`, the score is `0.6 + 0.2*sMot + 0.2*sRet`: with `retries=0` (the normal case) it is >=0.80 for any `motion_var`, and with low motion variance it is >=0.80 for any `retries`; only simultaneously huge motion variance and many retries can fail (threshold 0.70). Kotlin core also defaults omitted AOTBC to a passing constant (`DEFAULT_AOTBC`, score 0.985).
2. **FSKE is not forward-secret key evolution.** Per-chunk keys are deterministic `HKDF(masterKey, sessionId, ...)`; `masterKey` lives for the whole flight and is persisted (wrapped) in the KeySlot. Knowing `masterKey` (+public `sessionId`) derives every chunk key, manifest key, receipt key and decrypts the whole flight, past and future. X25519 ephemeral agreement provides only ordinary ephemeral-key secrecy, not master-key forward secrecy.
3. **The ring/TERA issuer trust anchor is void in this repo/build.** The pinned issuer public key (`95543b1e...`) is derived from the factory seed published in `app/build.gradle.kts` and docs (`5e1f6b2a...`). The release build omits the seed from its APK, but anyone with the public seed/repo can mint an issuer-sealed ring for any device key that the release verifier build accepts. TERA records are signed only by the device key bound in the ring, not by the issuer. First-contact TERA is TOFU and accepts counter 0 or a stale copied tag; equal counters are accepted.
4. **"No package list while locked" is false on the Home tab and top bar.** `visiblePackages` only filters on `vaultDuress`, not `vaultLocked`; Home renders recent package cards while the vault is locked, and the top-bar subtitle reads unfiltered `ui.packages` (leaks package filename in locked and duress states). Vault/Settings/detail gates are correct, but the privacy claim is incomplete.
5. **"Erasure after one view" is true for the key, not for plaintext.** After the final view the wrapping key is deleted and the slot is unlinked, but the decrypted file remains in `cache/opened/...`, remains in UI state/preview, can be opened externally via FileProvider, and there is no `FLAG_SECURE` (screenshots/recents). It is cleared on process start/lock/duress/delete/Settings, not on view completion. The UI disclosure acknowledges the cache copy, but "erased after view" is still misleading if read as plaintext erasure.
6. **PCCP concrete recipient binding holds in the two-phone product flow**, and tampering with envelope/meta/slot generally fails closed. Latent issues: `viewPackage` defaults viewer identity to unsigned metadata when omitted (product UI passes identity, and this is documented); `"*"` policy with a concrete recipient label is **label-only** and bypassable by renaming a device; `ingestReceivedPackage` accepts a caller-supplied `selectedPolicy` that is merely a member of the signed policy list without re-checking recipient; multi-policy detail UI displays the primary policy even when a secondary policy was selected.
7. **CoRDe duress destruction holds for normal app-private state** (all non-decoy slots + orphan slots destroyed, deletion confirmed, failure keeps vault locked, corrupt state fails closed, no real-key restore path found). Weakness: decoy exemption keys off **unsigned `meta.json` `id`**; tampering a real package's `meta.id` to the decoy id causes its real slot to be skipped by both the main loop and the orphan sweep. This requires local app-storage write (explicitly outside the stated threat model), but it contradicts "authoritative decoy independent of metadata" as an absolute statement.
8. **Transport**: authenticated parts (taps, envelope, ciphertext/GCM, manifest MAC, receipt MAC) survive MITM replay/modification. Unsigned `FLIGHT_META` hints (`mime_type`, `original_size`) can be altered by a MITM; MIME feeds the external-viewer Intent type. There is pre-auth metadata leak (`READY` reveals device name/public key to any LAN host) and an easy connection/read-timeout DoS.

---

## 1. AOTBC - "cannot be spoofed / measured"

### Hypothesis
A malicious peer tap with fabricated `meta.aotbc` and matching `trust_score` passes receiver audit; receiver cannot distinguish real measurement from forged; sender's/receiver's own measurement is not cross-enforced in the two-phone flow.

### Method
- Probe script section 1 (using `reference_v2.audit_tap`, same order/checks as `LetheDeviceV2.audit` in `HandshakeV2.kt`): minted attacker ring (issuer seal valid under pinned pub), Tap1 with `meta.aotbc = {"tap_ms":420.0,"motion_var":0.02,"retries":0,"attestation":true}`, `trust_score=0.985`, signed with attacker device seed.
- Also tested `motion_var=1000` with `attestation=true`.
- Static wiring trace: `LetheViewModel.kt` lines 1253-1281 (sender passes `transfer.peerAotbc` as `config.aotbc` -> Tap1), lines 1324-1333 (`receiverAotbc = aotbc` -> Tap2), `HandshakeV2.kt` `receiveTap`/`completeHandshake` both call `audit(msg)`, `HandshakeV2.kt:433` `DEFAULT_AOTBC`, `RealSessionV2.kt:346` default `receiverAotbc`.

### Result: **BYPASSED** (forgery accepted); claim "measured/enforced" only partial.

Evidence from probe:
```
audit_tap returned score 0.985
PASS | forged Tap1 with self-chosen aotbc inputs passes full receiver audit gate | score=0.985
PASS | nonce was recorded only after passing all gates (replay now rejected)
PASS | absurd motion_var=1000 still passes if attestation=true | score=0.800
Kotlin DEFAULT_AOTBC (HandshakeV2.kt:433) score = 0.985
```
Formula fact (`V2.aotbcScore`, `V2.kt:126-150`): with `tap_ms` in `[80,1500]`, `sDur=1`; score = `0.2*1 + 0.2*sMot + 0.2*sRet + 0.4*sAtt`. With `attestation=true`, score = `0.6 + 0.2*sMot + 0.2*sRet`. Therefore:
- if `retries = 0` (`sRet=1`), score is >= `0.6 + 0.2 = 0.80` for ANY `motion_var` (probe: `motion_var=1000` -> 0.800);
- if `motion_var` is near 0 (`sMot≈1`), score is >= 0.80 for ANY `retries`;
- rejection (`<0.70`) requires BOTH `motion_var` high enough (`sMot < 1 - sRet`) and `retries` >= ~4-7 (or `attestation=false`).
In practice an honest NFC read has low motion and 0 retries, so it always passes near 1.0. The gate is dominated by constants (`0.4*attestation + 0.2*attestation-implied TERA + 0.2*tap-range`), not by motion/retries.

Flow answers (exact):
- Sender's pin AOTBC score IS passed to Tap1: `LetheViewModel.kt:1253-1255,1280` -> `SenderConfigV2.aotbc` -> `bootstrapTap(... aotbc=config.aotbc)` (`RealSessionV2.kt:161-167`).
- Receiver sends its own (locally measured) AOTBC in Tap2: `LetheViewModel.kt:1324-1331` -> `runReceiver(receiverAotbc=...)` -> `receiveTap(... aotbc=receiverAotbc)` -> `replyMeta["aotbc"]`.
- Sender checks receiver's Tap2 AOTBC: `completeHandshake` calls `audit(msg)` (`HandshakeV2.kt:275`), which enforces the AOTBC gate on Tap2.
- Receiver's own measurement is NEVER compared to the sender's Tap1 AOTBC claim. Each side only checks the peer's signed self-report against the formula; the local NFC measurement is used for the local UI gate and for the local device's outgoing tap metadata.
- Kotlin core default `DEFAULT_AOTBC = AotbcInput(420.0, 0.02, 0, true)` (score 0.985) is the default for `bootstrapTap`, `receiveTap`, and `runReceiver`, so an API caller omitting AOTBC gets a passing score, not fail-closed. Product UI passes an explicit measured value, but the core default is fail-open.
- Hardware UI measurement (`AotbcCollector.kt`, `NfcScreen.kt:191-234`): duration measured from NFC reader callback start through coroutine scheduling + full NDEF read (not a tap-force/contact duration); motion variance is accelerometer variance over the whole screen lifetime; retries counts only prior failures in that screen; `attestation=true` is hardcoded because the read requires TERA (which is self-signed by the peer's own device key). Anyone can hold the phone still and tap; score is ~0.99. It is not a relay/distance or fresh-physical-tap proof.

Severity: **Medium** (security gate claim overstates; not a confidentiality break, but an attacker can trivially satisfy the only admission gate; if AOTBC is used as evidence of physical proximity/tap, it is self-asserted).

Fix:
- Either label AOTBC explicitly as an advisory, self-reported UI heuristic (docs partially do) and stop treating it as an enforced gate; or
- Make receiver cross-check the peer's asserted AOTBC against its own independent measurement for the same NFC transaction (e.g., both phones bind a fresh nonce into the TERA record/NDEF read and each signs/records the measurement; receiver checks peer's value is consistent with local observation within tolerance). Even then, a malicious peer can lie locally, so only hardware attestation (TEE/StrongBox + measured boot + sensor provenance) could make it non-spoofable.
- Remove or fail-closed the `DEFAULT_AOTBC` default parameters; require callers to provide an explicit `AotbcInput` and reject missing in `RealSessionV2`/`HandshakeV2` constructors (no silent 0.985).
- Fix the formula/threshold so `motion_var` and `retries` can actually fail the gate; currently with `attestation=true` and tap duration in range the score is `0.6 + 0.2*sMot + 0.2*sRet` (>=0.80 unless both motion is extreme and retries high), dominated by fixed constants.

---

## 2. FSKE / forward secrecy

### Hypothesis
Knowledge of `masterKey` (or session shared secret / session id) derives all chunk keys; master key remains live through flight; therefore no forward secrecy under mid-transfer master-key compromise.

### Method
- Probe script section 2: X25519 sender/receiver agreement -> `derive_session_keys` -> `masterKey`, `manifestKey`, `receiptKey`; seal 4 chunks; open entire ciphertext using ONLY `masterKey + sessionId`; derive all chunk keys from master; verify receipt MAC with receiptKey recomputed from master.
- Static trace: `KeysV2.kt:53-89`, `TransferV2.kt:60-95,731-766,805-820`, `RealSessionV2.kt:194,225,331` (sender keys wiped only in `finally` after flight + receipt), `RealSessionV2.kt:388,576-577,588` (receiver keys wiped in finally, but copies are returned in `ReceivedPackageV2` and persisted in vault KeySlot), `VaultStoreV2.kt:853-859` (`slotStore.create(key=received.masterKey...)`).

### Result: **CLAIM DOES NOT SURVIVE** as forward secrecy; implementation is deterministic per-chunk key separation.

Evidence:
```
PASS | all 4 chunks decrypt with masterKey+sessionId only (no ephemeral key/state)
chunk keys from master alone: ['54486b3d6fb091dd', '3a15f03d8a57d720', 'b5b4e783875606f8', '6cc459a6bee02d1f']
PASS | receipt MAC verifies with receiptKey derived from master
PASS | tampered ciphertext rejected by manifest/GCM
```
Key schedule:
`chunkKey_i = HKDF-SHA256(masterKey, salt=sessionId, info="LETHE:v2:FSKE"||BE32(i)||BE32(totalChunks))`.
No ratchet/evolution state, no erasure of previous keys needed to derive next; after chunk i key is wiped, chunk i+1 is re-derived from the same live `masterKey`. If `masterKey` is compromised at any point during the flight, all chunks (including already-received/decrypted ones and all future ones) are decryptable. `manifestKey`/`receiptKey` are also directly derived from `masterKey`.

What X25519 does provide: a passive network attacker who does not compromise ephemeral private keys/shared secret cannot derive master later. `HandshakeV2` wipes ephemeral private keys in `finally` (`deriveKeys`, `receiveTap`, `completeHandshake`), and `KeysV2.derive` wipes shared secret. So it is standard ephemeral ECDH forward secrecy w.r.t. long-term identity keys only; it is NOT forward-secret w.r.t. `masterKey`, which is the key actually stored and used for flight/vault.

Master live window:
- Sender: `complete.keys` alive from `completeHandshake` return (`RealSessionV2.kt:194`) until `finally { keys.wiped() }` (`:331`), i.e., through sealing, sending, and waiting for receipt ACK.
- Receiver: `receivedTap.keys` alive (`:388`) until `finally { keys.wiped() }` (`:588`); copies placed in `ReceivedPackageV2` (`:576-577`) and survive in `pendingReceived` until accept/discard/lock/process death; after accept, `masterKey` is stored wrapped in KeySlot until final view (`VaultStoreV2.kt:853-859`).
- `VaultStoreV2` KeySlot stores only `masterKey`; view re-derives manifest key (`VaultStoreV2.kt:621-626`), confirming master is retained long-term for package viewing.

Severity: **High for claim/terminology** (if "FSKE"/"forward secrecy" is presented as a security property). Implementation as a domain-separated per-chunk key schedule is sound for nonce/AAD/key separation.

Fix:
- Rename FSKE to "per-chunk domain-separated key derivation" throughout docs/UI; remove "forward secrecy" wording unless a real ratchet is implemented.
- If forward secrecy across transfer is required: derive a chain key and ratchet per chunk, erase prior chain state; for receiver vault, avoid retaining `masterKey` across the full lifetime (re-wrap per-chunk keys or re-encrypt after each view; but multi-view retention still needs a key until final view - document that).
- Minimize live window: derive a flight sealing key and wipe master as soon as possible on sender; receiver should not return raw master copy in result if avoidable (pass through a sealed handle); zero `ReceivedPackageV2` key arrays in place on accept (currently `wipe` called, but object metadata still references zeroed arrays; okay).
- Document that compromise of `masterKey` = full flight compromise; no post-compromise security.

---

## 3. PCCP / recipient enforcement

### Hypothesis
A package addressed to recipient label/pub can be opened by another identity; `viewerPub` default metadata, `"*"` behavior, multi-policy, time-lock, envelope/session binding allow bypass.

### Method
- Probe section 3: concrete envelope addressed to Alice pub; Bob select/enforce; `"*"` recipient_pub with label "Alice"; multi-policy primary Alice + extra Bob; time-lock before/at not_before.
- Static trace: `PolicyV2.kt:497-565`, `RealSessionV2.kt:416-445`, `VaultStoreV2.kt:513-596,760-790`.

### Results

| Sub-attack | Result | Evidence |
|---|---|---|
| Concrete `recipient_pub` (UI primary) - other device key | **BLOCKED** | Probe: Bob `select_policy` None, `enforce_policy` "recipient binding error"; Kotlin same. Two-phone sender pins peer ring and resolves primary `recipientPub = peerRing.devicePub` (`LetheViewModel.kt:1258-1264`), receiver enforces with `viewerPub=identity.publicKey` (`RealSessionV2.kt:425-445`). Ciphertext AAD also binds `receiverPub` (`TransferV2.chunkAad`). |
| `viewPackage` called without `viewerPub` | **WEAK BY DESIGN / disclosed** | `VaultStoreV2.kt:569-573`: `viewerPubBytes = viewerPub ?: meta.receiverDevicePubHex`; `viewer = viewerId ?: meta.receiverName` (`:524`). Policy check uses unsigned metadata. Product `LetheViewModel.kt:464-468` passes identity name/public key, so not reachable through product UI. A non-product caller or null identity would have recipient enforcement reduced to metadata. Docs SECURITY_V2 §8.11 disclose this. |
| `"*"` with concrete label | **BYPASSED (label-only)** | `PolicyV2.kt:506-510`: if `recipientPub == "*"`, matched if `recipient == "*"` or `recipient == viewerLabel`. Any device key with a device name equal to that label matches (rename in Settings is user-controlled; labels are not authenticated). Probe: Bob key + viewer label "Alice" matches a `recipient="Alice", recipient_pub="*"` policy. UI primary always concrete peer key and extra policies require 64-hex pub, so not reachable via current two-phone UI; API/PolicyV2 default (`recipient="*"`, `recipientPub="*"`) is open. |
| Multi-policy selection | **Core reachable; UI dead-letter** | Probe: Bob selects extra policy; Alice selects primary. UI primary bound to pinned peer key; sender sends only to pinned peer ring/session, so other recipients cannot complete handshake in current two-phone flow (acknowledged docs STATUS #12). Bug: `PackageDetailScreen` and `VaultStoreV2.summarize` display/enforce primary `envelope.policy` fields for status/expiry/maxViews even when a secondary policy was selected; recipient detail can misstate actual selected policy. |
| Time-lock | **Enforced at view; local clock only** | `PccpV2.enforcePolicy` `now < not_before` -> "policy not yet valid (time-locked)"; `viewPackage` only destroys slot on message containing "expired" (`VaultStoreV2.kt:578-595`), so time-lock denial does not consume/destroy slot. Receipt accepts future `not_before` by `receiptNow=max(now, not_before)` (`RealSessionV2.kt:434-442`). Probe: denied before, allowed at not_before. Time-lock/expiry/TERA rely on receiver-controlled wall clock (`clock()`), so a malicious recipient/device can set clock forward/back; docs note clock assumption. |
| Envelope/meta/slot tampering | **BLOCKED for crypto fields** | `viewPackage`: verifies envelope signature before using policy; binds `senderPub` to meta `senderDevicePubHex`, integrity hash to meta `manifestHex`, session id to meta `sessionIdHex`, manifest MAC to meta; recipient policy digest recomputed (`PolicyV2.kt:534-539`); payload hashed, manifest MAC, GCM AAD binds session/senderPub/receiverPub/policyDigest/filenameHash/index/total. Slot swap/tamper fails Keystore wrap / AEAD tag -> loadSlot treats as corrupt and deletes (`SealedKeySlotStore.kt:117-123`). Local metadata tamper alone breaks AAD/decryption unless attacker has key (out of scope device compromise). |
| `ingestReceivedPackage` selectedPolicy membership | **Defense-in-depth gap** | `VaultStoreV2.kt:781-784`: if `received.selectedPolicy` equals any policy in envelope, it is accepted without verifying that policy matches `receiverDevicePub`/`receiverName`. Product path comes from `runReceiver` which already enforced recipient; a non-product caller constructing `ReceivedPackageV2` can bypass recipient at ingest, though `viewPackage` re-enforces recipient with actual viewer later. Also ingest does not enforce time-lock/expiry (documented: re-applied at view). |

Severity: **Medium** for `"*"` label semantics/API default; **Low** for `viewPackage` default and ingest gap (product path guarded, documented); **Low** for multi-policy detail mismatch.

Fix:
- For `"*"`: require both `recipientPub == "*"` and `recipient == "*"` to mean open; for a concrete label, still require some authenticated binding or explicitly treat label-only as legacy; disallow `"*"` as default in `PolicyV2` (make recipientPub required with no default, or default to a sentinel that fails validation).
- `VaultStoreV2.viewPackage`: if `viewerPub` is omitted, fail closed rather than substitute metadata; or require an explicit `ViewerIdentity` object; keep metadata fallback only behind a test-only API.
- `ingestReceivedPackage`: always run `PccpV2.enforcePolicy` (including recipient) instead of trusting caller-supplied membership; at minimum verify selected policy matches receiver pub/name.
- Multi-policy UI: compute effective selected policy using `PccpV2.selectPolicy(envelope, local identity label, local pub)` in `summarize` and `PackageDetailScreen`; store selected policy digest/rotation in meta for display.
- Document time-lock/expiry as receiver-clock/cooperating-app policy, not cryptographic enforcement against hostile recipient.

---

## 4. Erasure after one view

### Hypothesis
After one view, plaintext/cache/memory/key can survive; "key destroyed" claim holds only for cached plaintext or decoy flows.

### Method
- Static trace of `VaultStoreV2.viewPackage` (`:607-701`), `KeySlot` (`:80-146`), `SealedKeySlotStore` (`:279-328`), `OpenOutcome.kt`, `UiFormat.kt:123-138`, `LetheViewModel.kt:447-503,538-544`, `AppContainer.kt:44-46,93-96,108-113,124-128`, `AndroidManifest.xml`, `file_paths.xml`.
- No device instrumentation run; code-path proof.

### Result: **PARTIALLY** - key destruction confirmed; plaintext cache/UI/external copies survive.

What happens (maxViews=1):
1. `viewPackage` enforces signed policy before slot load; if denied (recipient/time-lock), slot not consumed (`VaultStoreV2.kt:578-596`).
2. `slotStore.loadSlot` unwraps slot; `slot.tryView(now)` increments views and persists wrapped slot (`KeySlot.kt:107-109`) returning copy of master.
3. `VaultStoreV2` derives manifest key, verifies ciphertext size/hash/manifest MAC, calls `TransferV2.openFile` writing plaintext to temp sibling then atomically rename to `cacheDir/opened/<packageId>/<safe name>` (`VaultStoreV2.kt:615-660`; `TransferV2.kt:628-657`).
4. `wipe(masterKey, manifestKey)`; `slot.destroyIfConsumed(now)` destroys if views>=maxViews or expired -> `KeySlot.destroy()` wipes keyBytes + calls `onDestroy` -> `hardDelete` deletes Keystore alias, verifies absence, overwrites slot file with 64 zero bytes, deletes file, verifies gone (`SealedKeySlotStore.kt:291-312`). Confirmed boolean exposed; if false, UI shows "Cleanup pending"/erasure NOT complete and metadata not marked destroyed (`:663-679`; `OpenOutcome.kt`).
5. **Plaintext survives**: `openedFile` remains under `context.cacheDir/opened/<id>/<name>`. `VaultStoreV2.clearOpenedCache()` deletes opened/stage/verify caches, but is called only at `AppContainer` init (process start), on lock/duress scrub, delete/clear vault, exit/rotate/import ring, or manual Settings button (`LetheViewModel.kt:538-544`). It is NOT called when the view completes or when navigating away. `OpenOutcome` shows "The file is held in app cache for this viewing session" and "cleared when the app process restarts, when you clear it in Settings, or when the package is deleted" - disclosure is present, but "erasure" of plaintext does not happen at view end.
6. **UI memory**: `ViewOutcomeV2.previewText` (text/plain, JSON, <=256KiB) held in `_ui.value.open` until `clearOpenResult`, lock, new attempt, or package delete; snapshot in Compose/architecture state; not wiped. `LetheUiState` not persisted.
7. **External copy**: FileProvider `<cache-path name="opened" path="opened/"/>` exported=false, grantUriPermissions=true; `openDecryptedWith` grants read to any chosen viewer via `ACTION_VIEW` + `FLAG_GRANT_READ_URI_PERMISSION` (`UiFormat.kt:123-137`). External app can copy; outside intended guarantee.
8. **Screenshots/recents**: no `FLAG_SECURE` anywhere (`MainActivity` simple `setContent`; grep no FLAG_SECURE). Recents snapshot/screenshot can capture preview text, filenames, package list; Android recents may retain bitmap in system.
9. **Decoy flows**: same view path/cache; duress/lock calls `scrubLockedState` -> `clearOpenedCache` + cleanup transfer resources (`LetheViewModel.kt:242-263,756,762,782`), so on lock/duress cache is cleared. Previously external-copied plaintext remains (out of scope). Decoy package also goes through same erasure on final view.
10. **KeySlot/memory/key**: wrapped slot file contains master key encrypted under per-package Keystore AES key; deleting alias + zero/unlink file is crypto-erase style. Best-effort ARRAY wiping only; ART/JVM may retain copies; docs disclose. Slot metadata is unsigned but anchored by authenticated data and Keystore wrap. Orphan slots swept on duress; not on normal view failure? If package directory is deleted manually leaving slot, `deletePackage` deletes slot; manual dir deletion leaves orphan slot until duress/orphan? `listPackages` only scans dirs; orphan slot could remain live until duress or clear? `clearAllPackages` iterates dirs and calls deleteSlot for dirs; orphan slots without dir not deleted by clearAllPackages (only duress orphan sweep). Not a normal user path (no UI to orphan). Could mention.
11. **Multi-view**: for maxViews>1, after first view slot remains live; `openedDir` is deleted and recreated on each view (`VaultStoreV2.kt:615-617`), so previous plaintext file is unlinked before new write, but not securely overwritten; external copies/screenshots persist. After final view key destroyed.

Severity: **Medium** (privacy/cache residual; disclosed but claim wording "erasure" / "one view then key erased" may be read as complete; no FLAG_SECURE). Key destruction itself survives.

Fix:
- After the view UI is dismissed (or on navigation away/lifecycle stop), delete `opened/<id>` and clear `OpenFile` preview; ideally provide explicit "Close & wipe copy" and auto-clear on background.
- Add `FLAG_SECURE` to `MainActivity` (blocks screenshots/recents; or a debug flag to opt out).
- Move opened plaintext to `noBackupFilesDir` scratch or a dedicated internal dir and delete eagerly; avoid keeping preview text in long-lived UI state.
- When opening external viewer, pass a one-shot copy and revoke/delete after return (FileProvider grant cannot be revoked reliably once external app copies; state that limit).
- Update claim wording: "cryptographic key erased after final view; plaintext already rendered/cached/exported is outside guarantee" (already in small print; make primary claim match).
- Clear orphan slot files on app start / `clearAllPackages` as defense-in-depth.

---

## 5. CoRDe (duress path / decoy)

### Hypothesis
Duress path destroys all real keys except single designated decoy; find retention/restore of real key; missing/corrupt slot or Keystore error; disable-lock PIN flow; decoy marking/single-decoy race; UI/log leaks.

### Method
- Static review `CoRDe.kt`, `CoRDeStore.kt`, `VaultStoreV2.kt:913-1056`, `LetheViewModel.kt:629-812`, `SettingsScreen.kt`, `VaultScreen.kt`; probe section 5 only checks reference classification (Kotlin reviewed directly: distinct salts, DURESS-first, both verifiers evaluated unconditionally).
- `git status`/manifest/UI grep for logs/leaks.

### Results

| Attack / path | Result | Evidence |
|---|---|---|
| Normal duress unlock destroys all real keys, retains only `decoyId` | **BLOCKED (holds)** | `unlockVault` DURESS calls `destroyAllExceptDecoy(cordeStore.decoyId())` (`LetheViewModel.kt:751-768`); function deletes every package slot except `meta.id == decoyId` plus orphan `.slot` files (`VaultStoreV2.kt:973-1034`). Returns/throws on unconfirmed failure; ViewModel catch logs error, scrubs locked state, does not set `vaultUnlocked`, notifies "Vault cleanup could not be completed; retry". |
| Real key restore/retention through normal flows | **BLOCKED** | No backup (`allowBackup=false` + dataExtractionRules exclusions both cloud/device-transfer); package dirs/slots noBackup; old wrapped slot blob restored after deletion is useless because Keystore alias deleted (`SealedKeySlotStore.hardDelete`); pending receiver keys wiped in `cleanupTransferResources` called by `scrubLockedState`; opened cache cleared. No restore path found. |
| Missing/corrupt slot / Keystore error during duress | **FAIL CLOSED (availability cost)** | `hardDelete` returns false if alias deletion not confirmed; `deleteSlot` throws; `destroyAllExceptDecoy` attempts all targets, then throws `StorageError` listing failures. ViewModel catches: `scrubLockedState`, logs "Vault cleanup could not be completed", `reloadVaultAndLogs`, stays locked (`vaultUnlocked` not set true). Real key for failed target remains but vault stays locked; user can retry. Corrupt CoRDe state: `CoRDeStore.isEnabled()` catches -> true; `classify` catches -> NONE; `disableCoRDe` rejects; vault stays locked (test documented). |
| **Unsigned meta.`id` decoy skip** | **BYPASS under local metadata tamper (outside stated threat model)** | `destroyAllExceptDecoy`: reads `meta.id` from `meta.json`; if `meta.id == decoyId` it `continue`s (`VaultStoreV2.kt:986-991`), after adding `meta.id` and `dir.name` to `processed`; orphan sweep skips slot ids in `processed` (`:1007-1015`). A real package's slot file is named `<dir.name>.slot` with original id; if attacker changes only its `meta.json` `"id"` to the decoy id, the loop skips deleting its slot (believing it is decoy), and orphan sweep skips because `processed` contains `dir.name`. `viewPackage(dirName)` still loads `slotStore.loadSlot(packageId=dirName)` and can view (meta.id mismatch not checked). Result: real key survives duress. Requires write access to app-private `meta.json` (device compromise/app data tamper; stated out of scope, but contradicts "authoritative decoy independent of any stale/mis-set `is_decoy` metadata" if applied to `meta.id`). |
| `decoyId == null` while enabled state | **Fail toward all destroyed / no decoy** | `PinVaultState` init only requires real+duress verifiers when enabled, not decoyId (`CoRDe.kt:89-93`); valid JSON with enabled true, `decoy_id:null` -> classify DURESS -> `destroyAllExceptDecoy(null)` destroys every key including decoy; vault shows empty. No real key retention, but decoy survival claim fails on corrupt/tampered state. |
| Duress destruction atomicity | **Partial (not atomic)** | Process kill mid-loop leaves some real slots destroyed and some live; CoRDe remains enabled; on restart vault locked; user/coercer must re-enter duress to finish. No rollback of destroyed slots; no real key recovery. Availability/coercion plausibility issue, not key-retention bypass. |
| Disable lock PIN flow (R1) | **BLOCKED for duress/wrong PIN in ViewModel** | `disableCoRDe(pin)` checks `_ui.value.coRdeEnabled`; if enabled requires non-empty pin and `cordeStore.classify(pin) == REAL`, else logs "Vault lock change rejected: incorrect PIN" and notifies "Incorrect PIN" (`LetheViewModel.kt:685-705`). Not just UI: core ViewModel enforces. If `_ui.value.coRdeEnabled` is stale false while store enabled, PIN check is skipped and `cordeStore.disable()` clears state; UI gating via LoadingScreen makes this hard to reach, but defense-in-depth fix: re-read `cordeStore.isEnabled()` instead of trusting UI state. |
| Decoy marking / single-decoy race | **Mostly holds** | `markDecoy(true)` clears other `is_decoy` flags and throws if unable (`VaultStoreV2.kt:919-955`); `enableCoRDe` updates metadata then store, with rollback attempt on setup failure. Duress destruction uses store `decoyId` (authoritative), not `meta.is_decoy` flags. UI no decoy marking when enabled. Potential concurrent `enableCoRDe`/`setDecoyMark` no locking around multi-step file ops, but not exposed concurrently in normal UI; low. |
| UI/log leaks of duress/decoy | **No duress marker in logs/notices; but locked/duress package-name leak via Home/top bar** | Logs: both real and duress log "Vault unlocked"; duress failure logs "Vault cleanup could not be completed"; decoy designation log "Package X designation updated". `SettingsScreen` hides decoy list when CoRDe enabled. However `visiblePackages` does not hide while `vaultLocked`; Home shows recent package cards and top-bar subtitle uses unfiltered `ui.packages` even in duress (see section 8). `PackageDetailScreen` guards locked/duress correctly. |

Severity: **Medium** for meta.id tamper bypass (requires local app-private write; out of stated threat model) and **Low** for decoyId null/config robustness, non-atomic duress; **Critical claim holds** for normal duress deletion and corrupt-state fail-closed.

Fix:
- In `destroyAllExceptDecoy`, compare **both** directory name and `meta.id` to `decoyId`; if `meta.id != dir.name`, treat as corrupt and destroy slot/package rather than skip; always destroy slot id `dir.name` unless directory is decoy. Do not add skipped ids to `processed` based on untrusted meta; use directory name as authoritative slot id. Sweep all `.slot` files not matching the actual decoy directory name.
- Validate `PinVaultState`: enabled state must have non-blank `decoyId`; reject/repair otherwise (fail closed as corrupt).
- Make `disableCoRDe` check `cordeStore.isEnabled()` directly; treat missing/blank decoy as error.
- Consider making duress destruction resumable/idempotent with a persisted "duress in progress" marker so a kill mid-way cannot leave partial state; ensure vault stays locked until complete.
- Authenticate `meta.json` (HMAC under a Keystore key or store authoritative fields in signed envelope / separate authenticated store) so `meta.id`/decoy flags cannot be tampered.

---

## 6. TERA / ring attestation

### Hypothesis
Attacker can clone a ring and pass peer pin; first contact vs subsequent; can attacker write earlier counter; TERA issuer-attested or only device-signed; tag missing TERA / read-only / write failure fail closed or allow.

### Method
- Probe section 4 (`reference_v2` `create_tera_record`, `parse_tera_record`, `tera_verify_peer_pin`, `Ring.provision`).
- Static review `TeraV2.kt`, `TeraStore.kt`, `NfcRing.kt`, `NfcScreen.kt:191-368`, `LetheViewModel.kt:903-945`, `Ring.kt`, `PocIssuer.kt`, `build.gradle.kts`.

### Results

1. **Issuer trust anchor is void (High)**:
   - `PocIssuer.PUBLIC_KEY_HEX` = `95543b1e...` in all builds (`build.gradle.kts`). `FACTORY_SEED` = `5e1f6b2a...` in debug build config and published in repo/docs. Probe: `ed_public(FACTORY_SEED) == PINNED_PUB` (true); attacker can call `Ring.provision(owner, attacker_device_pub, ..., issuer_seed=FACTORY_SEED)` and get a ring that verifies under the pinned issuer key (`Ring.kt:verify`). Release APK omits seed from DEX, but seed is public in repo/documented; release verifier accepts rings minted with it. This means the "issuer-attested ring / verifier-only split" is not an admission trust anchor in this POC; any attacker can create a valid ring for their own device key. It does not let attacker forge signatures for a victim's existing ring device key (that private key stays in victim Keystore), but it removes issuer admission control entirely.
   - TERA record is signed only by `ring.devicePub` (the device key inside ring), not by issuer: `TeraV2.sign` checks `deviceIdentity.publicKey == ring.devicePub` and signs `LETHE:TERA:v2` preimage (`TeraV2.kt:60-89`); `parseAndVerify` verifies with `ring.devicePub` (`:96-119`). No issuer signature over TERA/counter. So "TERA issuer-attested" is false; it is device-self-attested.
2. **First contact / rollback (partially holds, disclosed clone window)**:
   - Probe: first contact `lastSeen=None` accepts counter 0 and any stale copied record (TOFU); `lastSeen=5` rejects counter 4, accepts equal 5, accepts attacker-written 999 for attacker-owned ring. `TeraStore.lastSeenCounter` returns null if never seen; `recordSeen` stores monotonic max (`TeraStore.kt:20-40`); `pinPeerRingV2` calls `checkPeerPin(payload, ring, lastSeen)` and then `recordSeen` (`LetheViewModel.kt:912-914`).
   - Attacker can clone the victim's ring bytes + copy its current TERA record onto another tag. On first contact to a receiver (or before victim next increments), `checkPeerPin` accepts equal counter; `checkPeerPin` only rejects `< lastSeen`, not `<=`. But to pass the subsequent handshake attacker still needs the victim's device signing key (not in ring), so this clone is not full authentication; it does pin the victim ring on receiver, which is expected peer identity. If attacker has victim's Keystore/seed, they already own identity.
   - "Write earlier counter": on attacker's own ring they can sign any counter (e.g., 999) and it is accepted as >= lastSeen; on victim's ring writing requires victim device seed. Self-attest `ATTEST_OWN` requires tag counter == local own counter and fails closed on mismatch (`NfcScreen.kt:293-314`; `TeraV2.checkSelfAttest`); mismatch does not rewrite/recover. `WRITE_OWN` writes current local counter without checking tag counter, so owner can reset a rolled-back tag to local counter (owner-only recovery; does not let attacker lower receiver's lastSeen).
3. **Missing TERA / read-only / write failure**:
   - `NfcRing.readV2(..., requireTera=true)` rejects 1-record tag, wrong MIME, wrong length, invalid issuer, invalid TERA (`NfcRing.kt:138-173`). `READ_PEER` calls strict read and only invokes peer pin callback if `!isOwn` and TERA present (`NfcScreen.kt:205-235`; `TransferScreen.kt:148-155` checks payload non-null). Missing TERA -> fail closed, no pin.
   - Write: `NfcRing.write` validates ring issuer seal + TERA before write; `writeMessage` rejects `!ndef.isWritable` and too-small tag; `writeV2` then `verifyReadBack` parses full NDEF message and compares record types/payloads (`NfcRing.kt:84-119,175-236`). `WRITE_OWN` read-back checks TERA counter and ring bytes before success (`NfcScreen.kt:256-287`); `ATTEST_OWN` only updates `ownCounter` after write + read-back verify (`:304-313`). If write fails partway or tag is read-only: exception caught -> `success=false`; own counter not advanced; fail closed. Note: if tag write succeeds but read-back fails, tag may have new counter while local old; next `ATTEST_OWN` fails closed (`checkSelfAttest` mismatch); recovery requires `WRITE_OWN` (owner) or tag replacement. Fail closed, not allow.
   - `TeraStore.clear()` on identity reset clears counters; resetIdentity rotates identity/ring (`AppContainer.kt:104-116`). `RingStore.importRing` checks issuer seal and bound device key; does not validate TERA (ring image only) - owner must write/attest own tag separately. Fine.
4. **Hardware validation**: physical NTAG215 two-record writes/reads and TERA increments untested per docs; code-path only above.

Severity: **High** for issuer trust anchor claim / public factory seed (ring minting + device-signed TERA); **Medium** for TOFU/first-contact clone window (disclosed); write/missing-TERA paths fail closed.

Fix:
- Use a real offline issuer key not published in repo/docs; keep debug test issuer distinct from release pinned key; for release, pin a key whose private half is not public. If current test key must remain, label ring issuer seal as "demo-only, anyone can mint" and stop claiming issuer attestation as admission control.
- Bind TERA to issuer (issuer-signed TERA/counter or issuer-signed ring includes initial counter/epoch) if "attested" is desired; at minimum clarify TERA is device-self-attested.
- For rollback/clone: document first-contact TOFU; consider requiring explicit user confirmation of first-seen counter, or write a high initial counter at provisioning and include counter in ring/tap; current `>=` allows equal replay (needed for same tag before increment) - consider strict `>` after self-attest? would break normal equal read; solve with nonce/challenge in TERA.
- Ensure write failure recovery path is explicit in UI/help (avoid permanently bricking tag attestation).

---

## 7. Transport (untrusted TCP / Wi-Fi Direct)

### Hypothesis
MITM/replay/modify metadata/ACK/link messages; tap replay; ACK MAC; display name, MIME/size, receipt, errors, oversized frames, partial staging cleanup, DoS.

### Method
- Static trace `FrameChannel.kt`, `PeerLink.kt`, `RealSessionV2.kt` full flow, `ReplayStore.kt`, tests summary in docs.
- No live two-device/socket adversarial run beyond existing loopback tests; code-path + reference tests.

### Results

| Vector | Result | Evidence |
|---|---|---|
| Forge/modify Tap1/Tap2 | **BLOCKED** | Issuer seal + device signature over canonical transcript (`TapV2.kt`); receiver checks Tap1 ring == NFC-pinned ring before `receiveTap` (`RealSessionV2.kt:366-370`); sender checks Tap2 ring == pinned ring (`:178-180`); full-transcript response binds `tap1Hash`, challenge, receiver id/ring, session (`TapV2.kt:244-285`; `HandshakeV2.kt:275-289`). |
| Modify/forge envelope/policy | **BLOCKED** | Envelope signature under sender key; receiver checks `senderPub == pinned expectedPeerRing.devicePub` and session (`RealSessionV2.kt:416-424`); policy digest recomputed against policy set (`PolicyV2.kt:534-539`); selected policy recipient re-checked (`RealSessionV2.kt:443-445`). MITM can drop -> DoS only. |
| Modify flight ciphertext/chunk | **BLOCKED** | Manifest MAC + ciphertext SHA-256 + envelope integrity + size/chunk checks before GCM; every frame GCM with AAD; `verifyStaged` discard-sink before ACK (`RealSessionV2.kt:511-542`); tampered chunk deletes staged and no receipt. Probe/chunk tamper rejected. |
| Forge/modify ACK receipt | **BLOCKED (integrity)** | Receipt ACK MAC = HMAC(receiptKey, domain||session||manifest_mac||size); sender verifies constant-time and checks status "received", bytes, manifest_mac (`RealSessionV2.kt:275-302`; `TransferV2.kt:160-176`). MITM cannot forge. Receiver's `tap2_ok` ACK is unsigned hint but does not grant anything; sender still must send signed envelope and ciphertext; forging it only advances receiver to wait for envelope which fails. |
| Modify `FLIGHT_META` fields | **PARTIAL / signed fields blocked; unsigned hints modifiable** | Receiver checks ciphertext_size, chunk_count, manifest_mac, ciphertext_digest hint, display_name against signed envelope (`RealSessionV2.kt:447-484`). `mime_type` and `original_size` are taken from unsigned meta and used for display and `ReceivedPackageV2`/ingest (`:483-484,570-571`); no envelope fields for these. MITM can change MIME and original size. `UiFormat.openDecryptedWith` uses mimeType in `Intent.setDataAndType(uri, mimeType)` -> external viewer selection can be influenced; file content is still authenticated decrypted plaintext, and URI only scoped to opened cache file. UI text acknowledges "MIME and original size are transport hints". Severity Low. |
| HELLO/READY leak / spoof | **PARTIAL** | HELLO/READY unauthenticated hints; sender uses READY `name` as Tap1 receiverId; receiver `receiveTap` rejects if `meta.receiver != identity.name` (`HandshakeV2.kt:167-171`), so name spoof causes handshake failure (DoS) not bypass. Receiver sends READY with identity name, `device_pub`, nonce, ts to any connecting LAN host before authentication (`RealSessionV2.kt:350-357`) -> metadata disclosure (device name + Ed25519 public key) to local network; no plaintext/secret. Low. |
| Replay of old Tap1/Tap2 | **BLOCKED within window/memory, caveats** | Timestamp `|now-ts| <= 60` signed; replay nonce memory 128 FIFO persisted via `ReplayStore` (`HandshakeV2.kt:336-352,417-421`; `RealSessionV2.kt:1240-1241`). Caveats: relies on device wall clock; 128-entry FIFO eviction after 128 valid taps could re-allow replay inside 60s; `ReplayStore.save` commit failure only logged; nonce remembered after all gates. Theoretical/low. |
| Oversized frames / memory DoS | **Bounded but DoS possible** | `FrameType.MAX_FRAME = 2 MiB`, `SocketFrameChannel.receive` rejects length <0 or >MAX; payload allocation bounded 2MiB. Flight total bounded `MAX_FLIGHT_BYTES=512MiB` envelope check (`RealSessionV2.kt:486-488`), per-frame overflow checked `received + payload > ciphertextSize` (`:497-501`). However unauthenticated peer can connect to listening port and hold connection/read up to 180s per read (slowloris; `PeerLink` SO_TIMEOUT 180s), or send 2MB frames slowly; user can cancel; single connection at a time -> DoS. Low. |
| Partial staging cleanup | **PASS** | Receiver writes to `workDir/received-<sessionPrefix>.enc`; any exception in receive block deletes `staged` (`RealSessionV2.kt:581-586`); ViewModel catch deletes `receiveWorkDir` and wipes pending keys (`LetheViewModel.kt:1378-1386`); `discardReceived`/`cancelTransfer` cleanup; AppContainer init clears `transfer-verify`/`stage` (`VaultStoreV2.clearOpenedCache:740-745`). |
| Error handling / log injection | **PARTIAL (low)** | `receiveFrame` on `ERROR` uses peer-supplied `error` string in thrown `HandshakeError` -> UI snackbar/status `Transfer failed: <peer text>` and audit log (`RealSessionV2.kt:641-646`; `LetheViewModel.kt:1533-1551`). Peer can inject text/newlines? JSON log stores via JSONObject so escapes; UI shows arbitrary text length up to 2MB frame; spoofing/annoyance, no secret. Low. |
| APP process pre-auth auth on accept | **No peer confirmation** | Host `openServer` binds 0.0.0.0 port, accepts first TCP client; no IP/identity confirmation before READY; protocol auth happens at Tap signatures/ring pin. If wrong client connects, transfer fails and user must restart. DoS low. |

Severity: **Low/Medium** overall; no MITM bypass of signed data found; unsigned hints and pre-auth leak/DoS are notable.

Fix:
- Put `mime_type` and `original_size` in signed PCCP envelope or verify against signed data; treat `mime_type` as untrusted display hint only, use a safe allowlist when constructing external `ACTION_VIEW` Intent (or default `application/octet-stream`).
- Rate-limit/overall-timeout incoming connections and frames; bound total handshake time; allow parallel/robust listener; don't send device name/public key in READY before peer auth (or send minimal READY and reveal after signed tap).
- Sanitize/limit peer error strings before UI/log.
- Consider persisting replay memory reliably and documenting 60s window/128 FIFO limits.

---

## 8. Android / app surface

### Method
Manifest/XML/Gradle review; UI screens grep; `LetheViewModel`, `LetheUiState`, `HomeScreen`, `VaultScreen`, `LetheRoot`, `SettingsScreen`, `UiFormat`, `DevScreen`, identity/keystore stores.

### Results

| Check | Result | Evidence / notes |
|---|---|---|
| Exported components | **PASS** | Manifest: only `MainActivity` exported=true with LAUNCHER; no deep links/data/extras handling; FileProvider exported=false grantUriPermissions=true. No exported services/receivers. |
| Backup / data extraction | **PASS** | `allowBackup=false`, `fullBackupContent` excludes root/file/database/sharedpref/external, `dataExtractionRules` excludes all for cloud-backup and device-transfer. Storage in `noBackupFilesDir` except cache opened plaintext; identity/CoRDe/replay/TERA prefs app-private. |
| Cleartext | **PASS** | `usesCleartextTraffic=false`; raw TCP sockets are used but payload encrypted; no URLs fetched except external browser intents in Settings (GitHub/blog links). |
| Permissions | **PASS / expected** | INTERNET + Wi-Fi/Direct/NFC/location as needed; no camera/storage/contacts. Location rationale for Wi-Fi Direct. |
| FileProvider path exposure | **SCOPED** | `res/xml/file_paths.xml`: only `<cache-path name="opened" path="opened/"/>`; `openDecryptedWith` uses Uri from FileProvider; no arbitrary path. External viewer gets one URI grant; can copy plaintext (expected). |
| Intent redirects | **PASS** | `openUrl` opens hardcoded https URLs with `ACTION_VIEW`; `openDecryptedWith` uses content URI from own FileProvider; no intent extras/URL from peer. |
| PIN saved state | **PASS** | CoRDe real/duress PIN, disable Pin, Vault unlock PIN use `remember` (composition) not `rememberSaveable` (`SettingsScreen.kt:56-58,72`, `VaultScreen.kt:279`). `rememberSaveable` used for non-PIN UI fields (route/packageId/device name/ring import text/policy fields/extra pub). PIN fields masked; not logged; cleared after submit in Settings/Vault gate. |
| Clipboard | **PASS / low** | Only `copyText` for identity public key, ring image (public), audit log copy (`DeviceScreen.kt`, `DevScreen.kt:267`). Audit log contains metadata (package names/IDs, peer names, NFC events) not keys/plaintext/PIN. No plaintext copy button. External viewer copy possible as above. |
| Logs of secrets | **PASS** | `DevLog` records protocol events/non-secret metadata; reviewed log calls: no master/manifest/receipt keys, plaintext, PIN, seed (factory seed only BuildConfig debug, not logged). AOTBC inputs/timing, package names, hashes/MAC prefixes logged. Note audit log can be copied to clipboard and retained in noBackup `audit.log` (plaintext app-private); not hashed/encrypted; metadata leak if device compromised. |
| Screenshot/cache leaks | **FAIL (privacy)** | No `FLAG_SECURE` anywhere; MainActivity doesn't set it; screenshot/recents can capture decrypted preview (`OpenOutcome` shows previewText), package names, PIN masked field, etc. Cache opened plaintext remains (see section 4). |
| Locked/duress package list | **FAIL** | `LetheUiState.visiblePackages` (`:171-178`) filters only `vaultDuress`, NOT `vaultLocked`. `HomeScreen` uses `ui.visiblePackages` (`:60`) and renders "Recent packages" cards with names/status/size (`:154-180`) while locked; default route is Home, so when CoRDe enabled and locked, up to 2 package names/metadata show. `LetheRoot.kt:146` top-bar subtitle uses `ui.packages` (unfiltered) for ROUTE_PACKAGE, leaking package displayName even locked or in duress (e.g., restored route/packageId after process recreation, or packet detail navigation). VaultScreen and PackageDetailScreen correctly gate with `locked`, and Settings hides decoy list when enabled, but "no package list while locked" claim is false. |
| Decoy marking UI | **PASS in enabled state** | Settings CoRDe setup card with decoy chips/`· decoy` only when `!ui.coRdeEnabled` (`SettingsScreen.kt:62`); when enabled shows neutral vault-lock card; PackageDetail no decoy marking; no duress/decoy chip in normal vault cards. `isDecoy` not shown while duress (filters to decoy only). |
| Package rename residual | **MINOR / check** | Source imports all `com.projectlethe.app`; `BuildConfig.APPLICATION_ID` used for FileProvider authority; manifest namespace/applicationId `com.projectlethe.app`. Release/debug build fields consistent. No old package ID found in code; docs/comments contain personal attribution links only. Not a vulnerability. |
| Debug seed / signing | **WEAK (disclosed)** | Debug APK contains factory seed (expected). Release APK seed-free per docs; both debug/release debug-signed (not production chain). But pinned public key is derived from public factory seed in repo (see TERA section) -> release issuer admission effectively public. Docs disclose POC; still do not deploy. |
| Keystore / key custody | **PARTIAL (disclosed)** | Ed25519 Keystore API 33+ after probe; emulator reported `software`; fallback wrapped software seed; no `setUserAuthenticationRequired`/StrongBox/TEE claim; AES wrapping key per slot, deletion confirmed by alias absence. Identity reset explicit only; missing backing key doesn't rotate silently. No backup. |
| App process memory / recents | **PARTIAL** | `onCleared` cleanup transfer resources; process death drops keys; `AppContainer.init` clears cache/stage. No `FLAG_SECURE`; no screenshot suppression; no memory zeroization beyond best-effort wipe. Fine for stated threat model. |

Severity: **Medium** for locked/duress metadata leak (Home + top bar), **Low** for no FLAG_SECURE/cache wording; others pass/expected.

Fix:
- `visiblePackages` should also filter when `vaultLocked` (or add separate `homeVisiblePackages` that returns empty while locked); or gate Home vault-preview item on `!(ui.coRdeEnabled && !ui.vaultUnlocked)` with neutral placeholder. Top-bar subtitle should use `ui.visiblePackages` and return null while locked/duress.
- Add `FLAG_SECURE` (e.g., `window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, ...)` in MainActivity; optional debug toggle).
- Remove plaintext/filename leakage from recents by clearing sensitive state on `onStop` (optional).
- Ensure `AppContainer.init` clears `audit.log`? No, audit log non-secret; but if metadata considered sensitive, encrypt/limit.
- If release build is ever distributed, use real release signing key and non-public issuer seed.

---

## 9. Claims that survive adversarial scrutiny

1. **Signed tap transcript integrity & mutual challenge-response**: domain-separated `LETHE-TAP-v2`/`LETHE-RESPONSE-v2`, length-prefixed canonical JSON, issuer seal + device signature, full-transcript response binding Tap1 hash/challenge/receiver id/receiver ring/session, both sides pin the NFC-read ring; modifying/replaying (within window & nonce memory) Tap1/Tap2 or swapping rings is blocked.
2. **Mandatory structural AOTBC gate**: missing/malformed `meta.aotbc` rejected at strict decode and audit; `trust_score` must match recomputed score within 0.0005, within [0,1], >=0.70; score never enters HKDF; no legacy trust-score-only path. (Only structural; see section 1 for why the security claim is weak.)
3. **PCCP v2 envelope/policy binding (concrete recipient)**: envelope signature, recomputed `policy_digest`, session binding, concrete `recipient_pub` enforcement in product flow, `max_views >= 1`, time-lock/expiry/destruction enforcement at view; expired signed policy destroys slot; time-lock/recipient denial doesn't consume/destroy slot; envelope/meta/payload swap/tamper fails closed.
4. **Flight confidentiality/integrity against network tamper**: X25519 ephemeral -> HKDF domain-separated master/manifest/receipt/per-chunk keys; deterministic chunk nonce bound to session/index; 164-byte AAD binding session/sender/receiver/policy digest/filename hash/index/total; manifest HMAC; ciphertext SHA-256; GCM tags verified in discard-sink pass before receipt; receipt MAC verified constant-time; tampered/truncated/oversized frames fail closed; staged ciphertext deleted on failure. (FSKE is key separation, not forward secrecy.)
5. **KeySlot erasure mechanism (for the key itself)**: view counter consumed before key release; persist/atomic file; final permitted view eagerly destroys per-package Keystore wrapping key with strict alias-absence confirmation + zero/unlink slot + wipe in-memory key; deletion failure reported and not claimed as destroyed; restored/old wrapped slot useless after Keystore alias deletion; corrupt slot auth failure cleans up fail-closed; missing file with live key is ERROR not destroyed; backup disabled.
6. **CoRDe normal-path policy**: PBKDF2-HMAC-SHA256 real/duress verifiers with distinct salts, both evaluated unconditionally, DURESS precedence, constant-work, corrupt state locked/NONE, wrong/duress PIN cannot disable lock via `disableCoRDe` (VM-level R1), normal duress destroys every non-decoy slot + orphan slots with confirmed deletion, UI hides duress/decoy markers and gates vault/detail screens, lock/duress scrubs opened cache/pending keys/staged ciphertext; no normal-path restore found.
7. **TERA rollback tracking (within assumptions)**: parser strict length/version/owner/ring-hash/device-key signature; self-attest counter==local; peer pin rejects counter < lastSeen; local store monotonic max; missing TERA rejected by strict NFC read; write validates and read-back verifies; failures before read-back do not advance own counter.
8. **Android baseline**: backup disabled/excluded both cloud and D2D; cleartext false; only launcher activity exported; FileProvider unexported scoped to `cache/opened`; PIN fields not in saved instance state; no secrets in logs/clipboard; no old package ID residual.

## 10. Claims that do NOT survive (or are only UI/self-asserted heuristics)

1. **"AOTBC cannot be spoofed / measured enforced"** -> NO. Sender self-reports signed inputs; receiver recomputes formula only; receiver never compares to own measurement; attacker-forged 0.985 tap passes; DEFAULT_AOTBC passing constant; with normal `retries=0` and tap in range score is >=0.80 regardless of `motion_var` (and vice versa), so the gate is practically always satisfied when attestation=true. Only structural consistency is enforced.
2. **"FSKE forward secrecy"** -> NO. No ratchet/evolution; masterKey derives all chunk/manifest/receipt keys; masterKey live through flight and stored in vault KeySlot; mid-transfer masterKey compromise decrypts all chunks (past/future). Rename claim.
3. **"Issuer-attested ring" as admission trust** -> NO in this build/repo. Pinned issuer key derives from public factory seed; anyone can mint valid issuer-sealed rings for any device key accepted by release; TERA is device-self-signed, not issuer-signed. Ring seal proves only "minted by someone with the published seed" (i.e., anyone).
4. **"No package list while locked" / complete privacy pass** -> NO. Home shows recent package cards while locked; top-bar subtitle uses unfiltered packages and leaks filename in locked/duress; no FLAG_SECURE for screenshots/recents.
5. **"Erasure after one view" read as plaintext erasure** -> NO. Key is destroyed/confirmed; decrypted cache file, preview UI state and external copy/recents screenshot survive until explicit clear/process restart; only cryptographic key erasure is guaranteed. (UI small print discloses cache copy, but primary claim overstates.)
6. **PCCP `"*"` recipient binding** -> partially NO. `recipient_pub="*"` with concrete label matches any key whose device label equals the label; labels are user-renamable and not authenticated. Not reachable via current two-phone UI primary policy (concrete peer key), but core/API PolicyV2 defaults are open and `"*"` semantics are label-based, not cryptographic.
7. **`viewPackage` recipient enforcement with omitted viewerPub** -> only metadata/self-asserted (documented as non-product default); product UI passes identity. Not a wire-flow bypass, but not a cryptographic caller-identity check.
8. **CoRDe "authoritative decoy independent of metadata"** -> overstated. Decoy exemption relies on unsigned `meta.id`; local tamper of a real package's `meta.id` to decoy id preserves its real slot through duress (outside stated threat model, but claim as written is too strong); enabled state with null decoy destroys all keys (no decoy shown); duress deletion is non-atomic.
9. **"TERA prevents cloning / issuer-attested TERA"** -> NO (clone window/first-contact TOFU accepted; equal counter accepted; device-signed only; first contact accepts counter 0/stale tag). Docs already disclose simultaneous clone; report adds first-contact TOFU and equal-counter acceptance and issuer-seed trust-anchor issue.
10. **Multi-policy UI reachability / display** -> additional recipient policies not reachable in current two-phone UI; package detail/summarize display primary policy even if secondary selected; ingest caller can supply membership-only selected policy without recipient re-check.

---

## 11. Priority fixes

P0 (before any claim of security):
- Fix AOTBC claim/default: remove `DEFAULT_AOTBC` defaults (or fail closed), state clearly it is self-reported/UI heuristic unless hardware-attested; cross-check local measurement if intended as gate; fix formula so threshold isn't dominated by constants.
- Stop calling FSKE forward-secret; rename to per-chunk key separation; document masterKey compromise = full flight; consider real ratchet if needed.
- Rotate issuer key: remove public factory seed or use separate non-public release issuer key/HSM; do not pin a key whose seed is public; clarify TERA is device-self-attested.
- Fix Home/top-bar locked/duress package-name leak (`visiblePackages` should respect `vaultLocked`; topbar use visible/guard); add `FLAG_SECURE`.
- Fix CoRDe `destroyAllExceptDecoy` to use directory name as authoritative slot id and verify both id/dir; require non-null decoyId for enabled state; re-read `cordeStore.isEnabled()` in `disableCoRDe`.

P1:
- Clear opened plaintext cache + preview state on view close/navigation away; consider noBackup scratch; update erasure wording to key-only; handle external copy disclosure.
- `viewPackage`: fail closed if `viewerPub` omitted (require explicit viewer identity); tighten `"*"` semantics (only both `*` = open; require pub binding for concrete label).
- `ingestReceivedPackage`: always run full `enforcePolicy` including recipient; don't accept membership-only selected policy.
- Signed MIME/original_size in envelope or safe external viewer type default; sanitize peer error messages; pre-auth minimal READY / DoS bounds.
- Multi-policy UI: show selected policy fields not primary; fix summarize expiry/maxViews display.

P2:
- Replay memory eviction/clock assumptions; orphan slot cleanup on app start/clearAll; best-effort wipe documentation; release signing key (debug-signed POC limitation); physical hardware validation for TERA/NFC/AOTBC/Wi-Fi Direct.

---

## Appendix - Key evidence lines

- AOTBC formula / threshold: `core/v2/V2.kt:126-150`; mandatory decode `core/v2/TapV2.kt:323-337`; audit gate `core/v2/HandshakeV2.kt:370-421`; `DEFAULT_AOTBC` `HandshakeV2.kt:433`; receiver default `link/RealSessionV2.kt:346`.
- AOTBC product wiring: `ui/LetheViewModel.kt:1253-1255,1280,1324-1331`; `ui/NfcScreen.kt:191-234`; `data/AotbcCollector.kt:35-111`.
- Key schedule: `core/v2/KeysV2.kt:53-89`; chunk seal/parse `core/v2/TransferV2.kt:731-766,768-853`; master storage `data/VaultStoreV2.kt:621-626,853-859`; live key wipe windows `link/RealSessionV2.kt:194,331,388,576-577,588`.
- PCCP: `core/v2/PolicyV2.kt:497-565`; receiver enforcement `link/RealSessionV2.kt:416-445`; vault view `data/VaultStoreV2.kt:513-596`; ingest `data/VaultStoreV2.kt:760-834`.
- Erasure: `data/VaultStoreV2.kt:599-701`; `core/KeySlot.kt:80-146`; `data/SealedKeySlotStore.kt:279-328`; cache/FileProvider `ui/UiFormat.kt:123-137`, `res/xml/file_paths.xml`; `data/VaultStoreV2.kt:740-745`.
- CoRDe: `core/v2/CoRDe.kt:205-232`; `data/CoRDeStore.kt:23-97`; `data/VaultStoreV2.kt:919-1056`; `ui/LetheViewModel.kt:685-777`; `ui/SettingsScreen.kt:52-73,174-240,250-310`.
- TERA/ring: `core/v2/TeraV2.kt:60-166`; `data/NfcRing.kt:74-236`; `data/TeraStore.kt:20-59`; `data/PocIssuer.kt`; `core/Ring.kt:80-127`; `app/build.gradle.kts` factory seed/public key; `ui/NfcScreen.kt:191-368`; `ui/LetheViewModel.kt:903-945`.
- Transport: `link/RealSessionV2.kt:133-590`; `link/FrameChannel.kt`; `link/PeerLink.kt`; `core/v2/TapV2.kt:244-285`.
- Android/privacy: `AndroidManifest.xml`; `res/xml/backup_rules.xml`; `res/xml/data_extraction_rules.xml`; `ui/LetheUiState.kt:171-178`; `ui/HomeScreen.kt:60,154-180`; `ui/LetheRoot.kt:146`; `ui/VaultScreen.kt:163,335`; `ui/SettingsScreen.kt:52-73`; `ui/OpenOutcome.kt:74-75,95-110`; no `FLAG_SECURE` grep.

Probe output full file: `C:\Users\bened\AppData\Local\Temp\opencode\redteam\redteam_probe_output.txt`.
Probe script: `C:\Users\bened\AppData\Local\Temp\opencode\redteam\redteam_probe.py`.
