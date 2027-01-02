# Two-Phone LETHE Flow — Independent Review


> **Provenance note (2027-01-01):** this historical review was an internal AI-assisted review by a delegated subagent using the same provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`), not an independent human/third-party audit. Earlier "independent" wording was corrected. See `AGENT_LOG.md` and `AUDIT_SUMMARY_V2.md`.

**Verdict: changes required; no Critical authentication bypass found.** The core chain is sound: each side pins the other's full ring, Tap1/Tap2 signatures and the challenge response are checked, the envelope sender key is pinned, the manifest is checked before decrypt, and `viewPackage` checks recipient/expiry/views and every GCM tag. However, two High findings contradict the untrusted-transport and one-view/erasure claims, and the Medium findings below affect delivery claims, replay/acceptance, and failure cleanup. The existing tests pass but do not cover these paths.

**Review basis.** Static review of the listed files; app code was not modified. Existing reports show 3/3 `RealSessionTest`, 4/4 `CoreProtocolTest`, and 16/16 connected instrumentation tests. The instrumentation test is a single-emulator `127.0.0.1` loopback (`TwoPhoneLoopbackTest.kt:57-71`), not a two-device test.

## Critical

None. I found no path for an unpinned party to complete Tap1/Tap2, forge the PCCP envelope, or recover plaintext.

## High

### H1 — Receiver presents and stores unsigned labels as verified

`runReceiver` takes the sender's display name from the unsigned `HELLO` (`RealSession.kt:271-273`), although the signed Tap1 sender ID is already available as `receivedTap.peerName` (`RealSession.kt:296-299`). It takes `display_name`, `mime_type`, `original_size`, and `chunk_count` from the unsigned `FLIGHT_META` (`RealSession.kt:328-330`) and never checks them against the signed envelope filename (`displayName + ".enc"`, built at `RealSession.kt:199-204`). Those values are returned (`RealSession.kt:371-375`), shown as "Received from …" and "File …" (`LetheViewModel.kt:1042-1052`, `TransferScreen.kt:460-464`), and stored in the vault (`VaultStore.kt:616-617`, `634-641`). An on-path attacker can change the displayed sender label, filename, MIME type, size, and frame count while every cryptographic check still passes. The file bytes, sender key, and the sender's signed Tap1 identity remain authentic; the labels do not. Use `receivedTap.peerName`; check/derive the display name from `envelope.filename`; sign any other presentation fields or stop calling them verified.

### H2 — A duplicate of the received AES key is never wiped

`runReceiver` returns `aesKey = key.copyOf()` (`RealSession.kt:379`). `acceptReceived` keeps both `pendingReceived` (holding that copy) and a second `pendingReceivedKey` copy (`LetheViewModel.kt:1032-1033`). On success it wipes only `pendingReceivedKey` and drops `pendingReceived` without wiping its `aesKey` (`LetheViewModel.kt:1109-1111`); discard does the same (`LetheViewModel.kt:1158-1162`). The loopback test explicitly wipes `rx.aesKey` itself (`TwoPhoneLoopbackTest.kt:123`), so it cannot catch this. A 32-byte key copy can remain in heap after accept or discard; if recovered, it decrypts the retained ciphertext even after the KeySlot is destroyed. Docs already disclaim GC/JIT copies, but this is an avoidable app-level copy. Do not duplicate the key; wipe `pendingReceived.aesKey` before dropping it on every path.

## Medium

### M1 — Sender success relies on an unauthenticated ACK

The sender sends `tap2_ok` and later accepts any JSON `ACK` with `status=received` (`RealSession.kt:169`, `227-231`); the receiver's ACK is equally unauthenticated (`RealSession.kt:363`). The UI goes to Done/"Sent to …" and says the signed envelope and policy are held by the receiver (`LetheViewModel.kt:1005-1020`, `TransferScreen.kt:455`). A relay can complete the taps, forge the ACK, and drop the ciphertext while the sender still reports success. Receiver acceptance is never confirmed at all. Authenticate the ACK under the session key or receiver signing key, or label the sender result as unconfirmed.

### M2 — Receiver says "verified" before GCM tags are checked

At receive, only the envelope signature, sender pin, manifest, and ciphertext SHA-256 are checked (`RealSession.kt:310-364`). GCM tags are checked later in `viewPackage` (`VaultStore.kt:487-492`), after `slot.tryView` has consumed a view (`VaultStore.kt:474`). The UI nevertheless says "received and verified" and offers acceptance (`LetheViewModel.kt:1042`, `1063`). A malicious pinned sender can supply manifest-matching ciphertext with invalid tags; the receiver accepts it, then the only view is consumed and the key destroyed when open fails (`VaultStore.kt:525-531`). No unauthenticated content is released, but the "verified" claim and the one-view availability are wrong. Qualify the claim, or verify tags in a staging pass before acceptance.

### M3 — Replay memory is reset for every session

Both `LetheDevice` instances are constructed with `replaySnapshot = emptyList()` (`RealSession.kt:144`, `287`), so the core's 128-entry replay memory (`Handshake.kt:85`, `90`) does not survive a session. Within the 60-second freshness window, an on-path attacker can replay a recorded Tap1, forge the unauthenticated `tap2_ok` ACK, and replay the old envelope and flight. The receiver verifies the old signed artifacts and displays "received and verified" (`RealSession.kt:300-303`, `310-364`); the new session key makes GCM fail at view, consuming a view. This is replay/availability and false-verification, not plaintext compromise. Persist receiver Tap1 nonces across sessions; consider binding the envelope/flight to `sessionId`.

### M4 — Accept can race with itself and with discard

`acceptReceived` reads pending state and launches without a single-flight guard (`LetheViewModel.kt:1083-1088`), and the Accept button remains available. A double tap runs two ingests for the same package ID; one fails and `failTransfer` can overwrite a successful Done (`LetheViewModel.kt:1125-1126`, `1176-1189`). Discard/cancel remains available and wipes `pendingReceivedKey` and deletes the staged file while ingest is running (`LetheViewModel.kt:1131-1162`), which can fail a valid accept or leave a slot created from a zeroed key. Set an accepting state, disable accept/discard, and serialize or cancel the ingest job.

### M5 — Ingest failure after the move destroys the only ciphertext copy

Ingest verifies, then moves the staged file into the vault directory (`VaultStore.kt:621-624`), creates the KeySlot (`VaultStore.kt:627-633`), and writes metadata (`VaultStore.kt:658`). Any exception after the move runs the catch, deletes the slot and the whole directory (`VaultStore.kt:661-664`); the staging copy is already gone. The caller leaves `received.accepted=false` and still offers Accept (`LetheViewModel.kt:1117-1126`), but retry fails because the staged file no longer exists. A transient Keystore or I/O error loses the received package. Copy or keep staging until slot and metadata commit, then remove staging.

## Low / nits

- **Tap-direction comment contradicts the implementation.** The class KDoc says receiver sends Tap1 and sender sends Tap2 (`RealSession.kt:30-35`); the code sends Tap1 from the sender (`138-165`) and Tap2 from the receiver (`275-294`), matching the UI (`TransferScreen.kt:173-174`). The implementation is correct; fix the comment.
- **Ignored configuration/parameters.** `runReceiver`'s `expectedPeerName` is unused (`RealSession.kt:264`). `SenderConfig.trustScore` (`69`) is ignored because `bootstrapTap` is called with `1.0` (`147`), despite the ViewModel passing it (`LetheViewModel.kt:951`, `994`). `SenderConfig.sessionId` (`70`) is not passed to `bootstrapTap` (`147`) and is only used for a temp directory name (`181`).
- **NFC self-read closes with a success state.** `NfcRingScreen` invokes `onRingRead` even when `scannedIsThisDevice` is true (`NfcScreen.kt:169-173`); `TransferScreen` then closes unconditionally (`132-135`), and `pinPeerRing` rejects the own ring (`LetheViewModel.kt:670-672`). The user sees the rejection snackbar, but the reader screen has already closed.
- **Wi-Fi Direct errors are not surfaced.** `p2pError` is set (`LetheViewModel.kt:804-807`) but never rendered in `TransferScreen`; disabling Wi-Fi Direct does not fail the running transfer.
- **Staged ciphertext cleanup gap.** The receive `workDir` is a local (`LetheViewModel.kt:1027-1030`); only manifest mismatch deletes the staged file (`RealSession.kt:357-359`); cleanup only handles `pendingReceived` (`LetheViewModel.kt:1148-1162`); and `clearOpenedCache` does not clear `cache/transfer-verify` (`VaultStore.kt:571-575`). Failed, cancelled, or process-killed receives can leave ciphertext in cache despite the "staged ciphertext were released" message (`LetheViewModel.kt:1142`). The key is wiped, so this is not a plaintext leak, but it compounds H2.
- **Empty directory after accept.** A successful accept moves the ciphertext but does not remove the now-empty `transfer-verify/<uuid>` directory (`LetheViewModel.kt:1109-1123`).

## Honest limits and claim check

- **The core binding is real.** Both sides compare the full ring image (`RealSession.kt:158-160`, `279-281`); `audit` checks the issuer seal, device signature, freshness, replay memory, and AOTBC (`Handshake.kt:255-286`); Tap2's challenge response is verified (`Handshake.kt:230-234`); the receiver pins `envelope.senderPub` and checks the manifest (`RealSession.kt:312-325`); and `viewPackage` rechecks signature, peer key, manifest, expiry, recipient, view budget, and GCM tags (`VaultStore.kt:419-492`).
- **Tests do not cover H1/H2/M1-M5.** The 7 JVM and 16 instrumentation passes cover the happy path, wrong-ring negatives, and the prior core/vault attack tests. There is no test for metadata tampering, the unwiped key copy, forged ACK, cross-session replay, accept races, or post-move ingest failure.
- **Physical NFC is a static ring read, not the signed tap exchange.** The NFC path reads/writes the 128-byte ring image (`NfcRing.kt:17-24`, `NfcScreen.kt:160-173`); Tap1/Tap2 travel over TCP. Prefer "physical NFC ring reads/pinning" over "physical NFC ring taps." It is implemented but not hardware-tested.
- **The proposed claims are otherwise consistent.** "Real TCP over Wi-Fi Direct or manual IP" is implemented, though only the manual-IP path was exercised; the two-emulator manual-IP run is consistent with the supplied screenshots and `docs/WIFI_DIRECT_NOTES.md:3`, but used the pasted-ring fallback (emulators have no NFC), is not an automated test, and I did not rerun it. "Wi-Fi Direct and NFC hardware paths untested" is accurate. "POC issuer embedded and release debug-signed" is accurate (`PocIssuer.kt:21-22`, `app/build.gradle.kts:29-30`).
- **"One view" is key-use erasure, not plaintext erasure.** The decrypted cache copy remains until restart, explicit clear, or package deletion; the UI says so (`OpenOutcome.kt:120-125`). Qualify any one-view claim accordingly. Memory wiping is best-effort; H2 is still an avoidable app-level copy.
- **Recipient is a name label, not a device key.** `viewPackage` compares the signed recipient with the viewer label (`Policy.kt:228`); the label remains self-asserted (`docs/SECURITY.md:56`). This is a documented v1 limitation, not a bypass in this flow.
- **The new docs are mostly aligned, but two statements overreach.** `docs/SECURITY.md` now correctly describes the two-phone flow and the untested hardware (`127-131`, `156-157`); its replay claim (`45`, `139`) is true for the single-phone ceremony, not `RealSession` (M3). `docs/TWO_PHONE_GUIDE.md:88` says a cancelled transfer deletes the receiver's staged ciphertext and wipes pending receiver key bytes, but H2 and the cleanup gap above show that one key copy and possibly staged ciphertext can remain. Fix both statements before publishing.

## Lead response after review (same date, late pass)

The user asked to publish promptly; the fixes below were made after this review and were **not** re-reviewed by the independent reviewer before the v0.2.0-poc push. Treat the reviewer's original findings as the authoritative pre-fix record and this section as the lead's implementation note.

- **H1 addressed.** `runReceiver` now takes the sender label from the signed Tap1 sender id (`receivedTap.peerName`), not from HELLO. The display name is derived from the signed envelope's `filename`; a FLIGHT_META display name that differs is rejected. MIME type, original size, chunk count and timing are still unsigned transport hints and are now labelled as hints in the UI, not as verified fields.
- **H2 addressed.** Removed the duplicate `pendingReceivedKey` copy. The single key copy in `ReceivedPackage.aesKey` is wiped on accept success and on discard/cancel; the duplicate-lifetime path is gone. GC/JIT copies remain outside any zeroisation guarantee.
- **M1 addressed.** The receiver's flight ACK now carries `HMAC-SHA256(sessionKey, "LETHE:flight-received:v1:" + manifest + ":" + byteCount)`. The sender verifies it in constant time before reporting delivery. The UI says the receipt is session-key-authenticated but that vault acceptance is not confirmed back to the sender. A malicious cooperating receiver can still lie, as in the threat model.
- **M2 mitigated, not eliminated.** The transport does not GCM-verify tags before acceptance; `viewPackage` still verifies them and consumes the view. The UI and docs now say the receiver checked envelope signature, ring pin, manifest and ciphertext hash, and that GCM tags are checked on open. Pre-accept tag verification is left as follow-up.
- **M3 addressed.** `RealSession` now accepts a replay snapshot and a save callback; `LetheViewModel` loads/saves `ReplayStore` for both real-session roles. No dedicated cross-session replay test was added in this pass.
- **M4 addressed.** `acceptReceived` is single-flight with an `accepting` state; the Accept button is disabled and Cancel/Discard is blocked while ingest runs.
- **M5 addressed.** `VaultStore.ingestReceivedPackage` copies the staged ciphertext instead of moving it; the staging copy and its directory are deleted only after ingest succeeds. The receiver's staging directory is tracked and cleaned up on failure, and `clearOpenedCache` now includes `cache/transfer-verify`.
- **Low items addressed or accepted.** The Tap-direction KDoc is corrected; `SenderConfig.trustScore` and `sessionId` are now used by `bootstrapTap`; an own-ring read no longer closes the transfer NFC screen; `p2pError` is rendered and Wi-Fi Direct disable fails a running Wi-Fi Direct transfer. `runReceiver`'s `expectedPeerName` remains unused (labels are not identity).
- **Verification after fixes:** JVM suite **7/7** methods (4 core, 3 real-session), instrumentation **16/16** methods, `lintDebug` **0 errors**; release APK rebuilt. The final two-emulator manual-IP E2E was **not** repeated after these fixes (it had passed on the pre-review build). No new automated tests were added for metadata tamper, forged ACK, cross-session replay, accept race, or post-copy ingest failure.
- **Still open:** two-emulator re-run; dedicated tests for the new fixes; pre-accept GCM verification; physical NFC/Wi-Fi Direct validation; `expectedPeerName` cleanup.
