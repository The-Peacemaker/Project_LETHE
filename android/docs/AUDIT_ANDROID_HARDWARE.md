# Adversarial Android / Hardware / UX Audit — LETHE v2 (2027-01-01)

**Auditor role:** adversarial Android/hardware/UX auditor (read-only; no app code modified).  
**Scope:** `android/` v2 code, manifest/build config, tests, and docs (`HARDWARE_TEST_GUIDE.md`, `STATUS.md`, `TESTING.md`, `REVIEW_V2_FINAL.md`).  
**Evidence actually checked:**
- Read all files named in the brief plus `VaultScreen.kt`, `VaultStoreV2.kt`, `CoRDe.kt`, `CoRDeStore.kt`, `SettingsScreen.kt`, `HomeScreen.kt`, `LetheRoot.kt`, `OpenOutcome.kt`, `UiFormat.kt`, `V2.kt`, `PolicyV2.kt`, `HandshakeV2.kt`, `FrameChannel.kt`, `Ring.kt`, `IdentityStore.kt`, `AndroidManifest.xml`, `file_paths.xml`, `tools/issuer_cli.py`, `tools/factory_test_key.json`.
- Inspected final APKs: debug size `21,045,844` / SHA-256 `228C4702…BAA2`; release `14,864,387` / SHA-256 `A56C31BF…356C` — both match docs. Scanned APK entries myself: **factory seed hex+raw bytes present in debug DEX (`classes4/5/6.dex`), zero hits in release APK** (release `assets/lethe_v2_vectors.json` still carries the *vector-fixture* seed `8df43a26…`, which is not the pinned factory issuer).
- Inspected merged release manifest: NFC, INTERNET, ACCESS/CHANGE_WIFI_STATE, ACCESS_NETWORK_STATE, NEARBY_WIFI_DEVICES (`neverForLocation`), COARSE/FINE_LOCATION (no `maxSdkVersion`), optional NFC + wifi.direct features, cleartext disabled, FileProvider cache/opened only.
- Archived evidence verified: JVM XML totals **85/85** (58/3/10/7/4/3), instrumentation XML contains **39 `<testcase>` elements, 0 failures/errors/skipped**, timestamp `2027-01-01T10:23:55`, device `smarterphone-test(AVD) - 14`; one CoRDe test alone took 31.3 s on the emulator. `.\gradlew.bat :app:testDebugUnitTest` reports BUILD SUCCESSFUL (tasks up-to-date). 
- Attached emulator: `emulator-5554`, API 34, **no NFC feature**, Wi-Fi Direct feature present, app not installed. No physical NFC/phone hardware was available; nothing below is a physical-hardware test result.

---

## 1. Blunt bottom line

**What is actually real in code:** the v2 protocol/data layer, the two-phone socket session, pre-accept GCM verification, one-view KeySlot erasure, time-lock enforcement, factory-vs-verifier build split, NDEF ring+TERA read/write/wire-format logic, and the no-simulation product wiring. The docs are also unusually honest about physical hardware being **untested**; I found **no claim that the app was tested on physical hardware**. The 39/39 instrumentation and 85/85 JVM results are real archived emulator/JVM results, not hardware evidence.

**What will actually happen on the two test phones (best estimate):**
- **Likely to work:** debug install → identity + auto-ring; writing/attesting NTAG215 tags *if tags are already NDEF-formatted and held still* (a blank/formattable tag likely produces a false "write failed" after formatting); peer NFC ring read + TERA verification (AOTBC will pass essentially every time); manual-IP/hotspot TCP transfer if the operator picks the correct Wi-Fi/hotspot IP; receiver accept/view/erasure; time-lock denial; CoRDe lock/unlock/duress mechanics (but with privacy leaks); dev suites.
- **Likely to fail / bite:** Wi-Fi Direct on real OEM phones (untested, one-shot discovery UI, location/permission/OEM quirks); **release verifier-only build cannot be provisioned on a fresh install** (device public key is not shown on the recovery screen); unformatted NTAG215 first write false failure; **ATTEST_OWN can permanently desync the tag/local counter after a read-back failure**; **CoRDe locked Home screen leaks the real package list**; CoRDe audit log + static copy reveal duress/decoy despite "no indicators anywhere"; switching role after receiving hides the pending package and wedges transfer; AOTBC gate is a rubber stamp once TERA verifies; TERA rollback rejection happens after the NFC screen auto-closes (guide mismatch).
- **Overclaimed:** "measured AOTBC admission gate" as a meaningful tap/motion gate; "CoRDe privacy pass hides decoy/duress indicators anywhere"; "release verifier-only" as a usable end-to-end provisioning flow; multi-policy as an operable two-phone policy UI (display-only, disclosed in status docs); "39 instrumentation tests" as evidence for the UI/hardware flow (they are not).
- **Overclaimed but honestly qualified in docs:** "hardware-only / nothing simulated" is true of the product code path, but every NFC/hardware step is unvalidated on physical hardware; the guide itself (line 7, 434) says so.

---

## 2. Claim vs reality

| Claim | Verdict | Evidence |
|---|---|---|
| Hardware-only product flow; no simulation, no peer paste fallback | **True in product code**, legacy v1 dev suites remain in debug | No `CeremonyScreen`/virtual peer; `TransferScreen` has no peer paste field; product uses `RealSessionV2`/`VaultStoreV2`; `DevSettings` has dead simulation knobs but is unused except `developerMode` (`AppContainer.kt:28`, `LetheViewModel.kt:139,207,287`); v1 selftests only in debug dev tab (`DevScreen.kt:111-153`). Ring-image paste exists only for provisioning (`DeviceScreen.kt:283-310`). |
| Two-record NDEF write of 128 B ring + 105 B TERA fits NTAG215 | **True by size** | MIME types are 26 chars each; NDEF message ≈ 293–297 bytes incl. TLV/terminator, well under 504 B. `NfcRing.kt:85-104`, `Ring.kt:73-75`, `V2.kt:44-45`. |
| Real NFC read/write/attest works on physical phones | **Untested; two real failure modes found** | See M-2 (unformatted tag read-back) and H-3 (attest counter desync). Reader mode flags are conventional (`NFC_A`, no skip-check) and tag I/O is off-main (`NfcScreen.kt:184-369`). |
| TERA attestation tied to real issuer/TERA; monotonic counter; peer pin rollback check | **Core logic verified on JVM/vectors; hardware untested; UX/desync gaps** | `TeraV2.kt:96-166`; UI requires TERA on every read (`NfcRing.kt:74-77,138-173`); `TeraStore` monotonic max (`TeraStore.kt:32-40`). Equal counters are accepted (`TeraV2.kt:160`), so a replay/unchanged copy passes — documented clone limitation, but "rejects replayed tag copies" is only true for *stale* (lower) counters. |
| "Measured AOTBC" from tap timing, accelerometer motion variance, retries, attestation | **Technically measured; admission claim misleading** | See M-1. Scoring gives `attestation` 40%; with attestation=true and normal motion the gate passes even with arbitrarily many retries/worst timing. Motion is sampled from screen-open, not the tap (`NfcScreen.kt:184-190`; `AotbcCollector.kt:34-67,92-110`). |
| Wi-Fi Direct + manual-IP TCP real transport | **Implemented; only loopback TCP tested on emulator; Wi-Fi Direct never exercised** | `WifiDirectManager.kt`, `PeerLink.kt`, `RealSessionV2.kt`; `TwoPhoneLoopbackV2Test.kt:57-80` binds/connects `127.0.0.1`, not P2P. Docs admit (`STATUS.md:59-60`, `TESTING.md:170`). |
| Factory issuer split: debug factory build vs release verifier build | **True in build config; release standalone flow broken** | `build.gradle.kts:36-51`; debug seed compiled into DEX (verified); release scan hits `[]` (verified). Release fresh-install provisioning cannot obtain device public key — see H-1. |
| Release verifier-only, seed-free | **Seed-free true; verifier-only workflow not usable end-to-end on fresh install** | Same as H-1. Release is debug-signed and same `applicationId` as debug (`build.gradle.kts:40-44`), so installing release over an existing debug install silently inherits the debug-provisioned ring — the guide's "release test" can pass without ever testing import. |
| CoRDe privacy pass hides decoy/duress indicators; setup usable; disable requires real PIN; wrong/duress PIN cannot disable | **Disable logic correct (UI-only R1 untested); privacy claim false/overstated** | `LetheViewModel.kt:685-729` rejects NONE/DURESS; `SettingsScreen.kt:363-409`; R1 not re-instrumented. But Home shows real packages while locked (H-2), audit log + static copy mention CoRDe/duress/decoy (H-4), and disabling with the just-used duress PIN returns "Incorrect PIN" (duress distinction leak). |
| Policy UI exposes time-lock and multi-policy as described | **Time-lock works and is tested; multi-policy is carry/sign/display only in two-phone UI** | Time-lock: `TransferScreen.kt:311-323`; `PolicyV2.kt:552-555`; `VaultStoreV2.kt:578-596`; `VaultV2IntegrationTest` time-lock test. Multi-policy: `TransferScreen.kt:337-441`; `LetheViewModel.kt:858-889`; primary recipient always matches receiver, so additional policies are never selected (`RealSessionV2.kt:207-210`, `PolicyV2.kt:500-514`); docs admit this (`STATUS.md:68`, guide line 148). |
| 39 instrumentation tests | **True count on API 34 emulator, recorded pre-R1; scope narrow** | XML verified 39 testcases; 16 are v1 legacy; 23 v2 = data 7, vault 15, loopback 1; **no NFC, no Wi-Fi Direct, no UI tests**; R1 UI/ViewModel change after run not re-tested. `TESTING.md:156-166`. |
| "Tested on physical hardware" | **Not claimed** | Docs/guide repeatedly say pending (`STATUS.md:28,59`; guide lines 7, 434); no such claim found. Good. |

---

## 3. Severity-rated findings

### H-1 (High) — Release "verifier-only" build is a dead end on a fresh install; rotate-identity trap also loses the key

**Evidence:** `RingStore.kt:28-42` throws on first launch when no ring exists and `factoryMode=false`; `LetheViewModel.refreshAll()` sets `fatalError` and `identity=null` (`LetheViewModel.kt:167-175`); the recovery `FatalScreen` (`LetheRoot.kt:386-454`) has an import field and Retry/Reset buttons **but never displays the device public key**. The Device screen, which does show/copy the public key (`DeviceScreen.kt:155-163`), is unreachable because the app is on `FatalScreen`. The release build is not debuggable (`build.gradle.kts:29-52`), so `run-as` cannot read identity prefs. The guide itself concedes the key "is not shown there" and suggests using the factory build first (guide §3B lines 59-71) — which defeats a standalone verifier flow; because debug and release share the same `applicationId` and debug signing, installing release with `-r` over debug also preserves the debug-provisioned ring and silently skips the import test.
- Worse, **"Rotate device identity & ring"** is offered in release (`DeviceScreen.kt:324-331,370-393`). `AppContainer.resetIdentity()` (`AppContainer.kt:98-113`) deletes the old identity, creates and persists a **new** identity, then calls `ringStore.reset(identity)`, which throws in verifier mode (`RingStore.kt:44-52`). The old key is already gone; the user now has a new identity but no ring and still cannot see the new public key to request a factory ring. The dialog's promise is unusable.

**Impact:** Release verifier build cannot be provisioned from scratch by an operator; rotate in release permanently strands the identity/ring (packages also become unopenable, see M-7).

**Concrete fix:**
1. On `FatalScreen` (and in the rotate dialog / after reset) show and "Copy" the current device public key (`identity.publicKeyHex`) even when the ring is missing. Expose a minimal device public-key read path independent of ring loading.
2. In verifier mode, make reset/rotate start a guided "new identity → export/copy pubkey → import factory ring" flow instead of throwing after key deletion; do not delete identity metadata until ring import succeeds, or show pubkey immediately afterward.
3. Use a distinct `applicationId`/flavor or clearly label the release test as "upgrade from debug" vs "fresh release"; test both paths.

---

### H-2 (High) — CoRDe locked Home screen leaks the real vault's package metadata (names, senders, sizes, status) while locked and after duress/restart

**Evidence:** `LetheUiState.visiblePackages` only filters when `vaultDuress` is true; otherwise it returns **all** packages (`LetheUiState.kt:170-178`). `HomeScreen` uses `visiblePackages` for its Vault preview and renders up to two `PackageCard`s with filename, sender→receiver, size, status, view count, policy chips (`HomeScreen.kt:60,143-183`), **without any locked check**. Only `VaultScreen` (`VaultScreen.kt:163-167`) and `PackageDetailScreen` (`VaultScreen.kt:335-357`) gate on `locked`.  
Consequences:
- After CoRDe is enabled and the vault is locked (including cold start; `refreshAll` sets `vaultLocked=true, vaultUnlocked=false` at `LetheViewModel.kt:145-165`), Home still shows real package titles/metadata. The guide says "no package list rendered while locked" (guide line 226) and "no decoy/duress indicators anywhere" (line 219) — false.
- After a **duress** unlock, `vaultDuress=true` hides non-decoy packages. But if the app is killed/restarted or the user taps "Lock vault", `scrubLockedState`/state reset makes `vaultDuress=false` and `vaultLocked=true`; Home again shows **all real package names**, revealing that the "decoy-only" vault actually had many hidden real packages. That is a direct coercion-indistinguishability failure.

**Impact:** High for the CoRDe privacy claim; locked/duress screen is not private.

**Concrete fix:**
- Change `visiblePackages` to return `emptyList()` while `coRdeEnabled && !vaultUnlocked` (and keep filtering to decoy in duress). Use a single `visiblePackages` authority for Home, Vault, PackageDetail and Settings.
- Add UI tests asserting Home shows no package cards (or only decoy) in locked and duress states, including after process recreation.
- Clear/hide `ui.packages` from UI state while locked (or never populate it into state until unlocked) to prevent accidental future leaks.

---

### H-3 (High) — ATTEST_OWN can permanently desync tag counter vs local counter after a partial/read-back failure

**Evidence:** `NfcScreen.kt:289-325` (`ATTEST_OWN`): reads tag, requires `tag.counter == localCounter` via `TeraV2.checkSelfAttest` (`TeraV2.kt:140-149`), computes `next`, writes the new TERA record to the tag (`NfcScreen.kt:305`), performs read-back verification (`306-311`), and only then persists `tera.setOwnCounter(currentRing, next)` (`312`). If the tag is moved/lost after the write lands but before/during read-back, or the process dies/throws at read-back, the tag is at `next` while local storage remains at `next-1`. On the next "Attest ring", `checkSelfAttest` fails with `TERA rollback/clone tamper: counter next != local counter next-1` and self-attest is **permanently blocked** until the user does WRITE_OWN (which silently rewrites the lower local counter over the tag, potentially regressing a counter peers have already seen) or provisions a new ring (invalidating the tag/peer pins). The guide's troubleshooting advice ("re-provision a fresh ring") is destructive (guide line 279).

**Impact:** Real-phone tag write/read-back is exactly where tag-loss/timeout is most likely; one unlucky ATTEST attempt can brick the legitimate ring's attestation path and produce false "tamper" errors.

**Concrete fix:**
- Persist an "attest in progress / pending next counter" record before writing, and on next ATTEST reconcile: if tag signature is valid and `tag.counter == local+1` (or equals pending), accept it as the completed increment and update local (with user-visible note), instead of reporting tamper.
- Also treat "write succeeded, read-back failed" distinctly from "write failed"; show a clear "re-tap to confirm" state and never surface it as rollback tamper.
- Avoid the extra second read in `NfcRing.writeV2` + `NfcScreen` read (`NfcRing.kt:103`, `NfcScreen.kt:306`); one verified read-back is enough (reduces tag-in-field time and failure window).

---

### H-4 (High/Medium) — CoRDe privacy UI claim broken by audit log, static copy, and duress/disable distinction

**Evidence:**
1. **Audit log reveals setup/decoy:** `CoRDeStore.setup` logs `"CoRDe enabled: real + duress PIN verifiers stored, decoy package designated"` (`CoRDeStore.kt:69-74`) through the AppContainer logger into persistent `no_backup/audit.log` (`AppContainer.kt:30-39`, `DevLog.kt:32-43`); `VaultStoreV2.markDecoy` logs `"Package $packageId designation updated"` (`VaultStoreV2.kt:950-951`). After duress unlock, a coercer can open **Settings → Developer mode** (no PIN needed; `SettingsScreen.kt:254-275`) → **Developer → Audit log** (`DevScreen.kt:254-288`) and read these lines, plus `"Vault cleanup: N key(s) destroyed"` (`VaultStoreV2.kt:1029-1032`). Thus the app itself reveals that CoRDe/duress/decoy is active and which package was reserved.
2. **Static copy still advertises CoRDe/duress/decoy everywhere:** `HomeScreen.kt:191`, `TransferScreen.kt:724`, `SettingsScreen.kt:316-336` (Claim ledger: "CoRDe PBKDF2 duress PIN + pre-designated decoy…", "CoRDe is a duress PIN + pre-designated decoy…"), `DevScreen.kt:190`. These remain visible in locked and duress modes. The guide privacy note says "no decoy, duress or designated-decoy indicators anywhere" (guide line 219) and checklist #20 says "no decoy/duress labels". The prior review already flagged this as R2 residual; it is still unfixed and contradicts the guide's stronger wording.
3. **Disable-lock distinguishes duress from real:** after unlocking with the duress PIN, the user/coercer can open Settings → Disable lock → enter that same PIN; it fails with `"Incorrect PIN"` while the same PIN just unlocked the vault (`LetheViewModel.kt:685-729`). A coercer observing "PIN X unlocked; PIN X cannot disable lock" learns X is a duress PIN. The R1 security fix is correct for preventing disable, but the UX leaks duress.

**Impact:** Medium-to-high for the CoRDe/coercion story; does not affect vault crypto/durability but invalidates "neutral UI / no indicators anywhere" claims.

**Concrete fix:**
- Make setup/markDecoy logs neutral (or do not log CoRDe/decoy specifics at all); scrub existing setup/decoy lines on CoRDe enable and duress unlock; consider clearing/disabling the audit log view while CoRDe is enabled/duress.
- Gate/hide/replace all CoRDe/duress/decoy copy in Home/Transfer/Settings/Dev when CoRDe is enabled (or globally make it neutral; keep technical details only behind an explicit treble-gated diagnostics screen).
- For disable-lock, consider a neutral response that does not confirm/deny the PIN class (e.g., always require the real PIN but do not contrast with unlock; or accept duress only for a locked action? — design tradeoff; at minimum document that "disable" is duress-sensitive and hide the hint "real PIN" from the Vault-lock card: `SettingsScreen.kt:167-172,371` explicitly says "current real PIN", which itself reveals a non-real PIN exists).

---

### M-1 (Medium-High) — AOTBC "measured admission gate" is effectively a rubber stamp when TERA verified; motion/timing claims overstated

**Evidence:**
- `NfcScreen.kt:184-190` starts accelerometer sampling when the **screen opens**; `191-210` measures `tapMs` from reader-callback start to read completion and calls `collector.measure(durationMs, retries, attestation = true)`. `AotbcCollector` computes variance over **all samples collected while the screen is open** (`AotbcCollector.kt:34-67,92-110`), not around the tap; with no accelerometer it returns `1.0` (`:120-136`).
- `V2.aotbcScore` weights: `0.20*sDur + 0.20*sMot + 0.20*sRet + 0.40*sAtt`, with `sAtt = 1.0` when attestation true (`V2.kt:126-150`). With a successful first-try read (`tapMs` 80–1500 ⇒ `sDur=1`), `sAtt=1`, even infinite retries (`sRet=0`) score = `0.4 + 0.2 + 0.2*sMot = 0.6 + 0.2*sMot`; for typical hand motion `motion_var` 0.02–0.25 (`sMot` ~0.93 down to ~0.5) score is **0.785–0.98**, always above the 0.70 gate regardless of retries. Even with zero motion (`sMot=0`), retries alone only drop the score below 0.70 at `retries ≥ 4` *and* worst-case timing/slow tap; with normal motion + `tapMs` 0–1500, even `retries` large never fails (floor with `sMot≥0.5` is 0.70 at `sRet=0`). No accelerometer (`motion_var=1.0`, `sMot=0.2`) still scores ~0.835 on a normal tap. So the 0.70 gate almost never rejects a tag with a valid TERA unless the phone is shaken violently or many retries combine with extreme motion/timing.
- `attestation=true` is just "the static TERA record verified" — not a fresh tap attestation; the same signed tag can be re-read (equal counter accepted, `TeraV2.kt:160`). `retries` reset each time the screen is reopened (`NfcScreen.kt:157,331-333`).
- The guide admits some of this (line 325, table lines 329-333), but labels it "measured tap timing + motion variance" and "admission gate"; Dev notes say "measured, fail-closed below 0.70" (`DevScreen.kt:158-176`). This is a heuristic that is trivially passed, not a meaningful gate.

**Impact:** Users/operators will treat displayed `AOTBC 0.9xx` as evidence of a physical tap; it does not discriminate.

**Concrete fix:**
- If it is only a liveness/telemetry field, rename/reword UI/docs honestly ("tap telemetry, not a gate") or lower attestation weight and require tap-local motion sampling (start sampling on tag callback / stop on completion, using sensor event timestamps in the tap window).
- Do not hardcode `attestation=true` as 40% of the score; define what "attestation" proves (e.g., fresh challenge signed by ring key during tap) or remove it from the score.
- Reset retries only on explicit screen reopen is gameable; count across attempts/attach timestamps; cap score floor and disclose.

---

### M-2 (Medium) — Unformatted NTAG215: format path then immediate read-back on same `Tag` likely reports false failure; blank tags need a second tap

**Evidence:** `NfcRing.writeMessage` falls back to `NdefFormatable.format(message)` for a tag without NDEF (`NfcRing.kt:196-211`), then `NfcRing.write` immediately calls `verifyReadBack(tag, message)` → `readRawMessage(tag)` → `Ndef.get(tag)` (`NfcRing.kt:103,121-136,215-236`). On Android, the `Tag` object's tech list is fixed at discovery; a tag that was only `NdefFormatable` at discovery does not gain `Ndef` in that same `Tag` object, so `Ndef.get(tag)` normally returns `null` after format and the verification throws `"Tag is not NDEF-formatted"` — even though the format+write succeeded. On the next tap a fresh `Tag` has `Ndef` and the write/read works. On a factory-preformatted NTAG215 this path isn't hit; guide says "fresh NTAG215 rings are fine" (line 16) and troubleshooting says app can format formattable tags (line 273), so operators with unformatted tags will see a confusing false error. Additionally every successful write is read back twice (`NfcRing.verifyReadBack` plus `NfcScreen` `readV2`), doubling the window for tag removal/read failure.

**Impact:** False "write failed" on unformatted tags; possible user re-tap confusion; extra tag-in-field time increases chance of ATTEST desync (H-3).

**Concrete fix:** For the `NdefFormatable` branch, treat `format()` success as "formatted; please tap again to verify", or perform verification only after a fresh tag discovery (schedule a re-read); remove the duplicate read-back in `NfcScreen`; surface a distinct "formatted, re-tap to confirm" state.

---

### M-3 (Medium) — Role switch after receiving hides the pending package; transfer becomes wedged and receiver keys stay in memory

**Evidence:** `LetheViewModel.setTransferRole` (`LetheViewModel.kt:815-818`) only checks `!running` and clears `sentSummary`/`received` in `TransferUi`, but does **not** clear `pendingReceived`/`pendingPackageId`/`receiveWorkDir`. `isTransferBusy` (`:947-957`) then blocks any new transfer with "Accept or discard the received package first", while the UI's Accept/Discard controls are only rendered when `received != null` (`TransferScreen.kt:626-714`, discard at `689-692`). Scenario: receive a package (stage `AWAITING_ACCEPT`), tap Home → Send (or tap the Send role chip) → `received` UI is cleared, `pendingReceived` remains, no accept/discard button exists, and no transfer can start until process death/CoRDe lock scrubs. `pendingReceived` master/manifest keys also remain in memory instead of being wiped.

**Impact:** Realistic operator flow (checking the other direction after receiving) can wedge the app; sensitive pending keys not wiped when the operator thinks they abandoned the receive.

**Concrete fix:** Either block role change while `pendingReceived != null` (show "accept/discard first"), or preserve `received` UI across role switches, or call `discardReceived()`/`cleanupTransferResources()` on role switch. Add a UI test for receive → role switch → discard/accept.

---

### M-4 (Medium) — TERA rollback rejection occurs after the NFC screen auto-closes; guide/UX mismatch; equal counters accepted

**Evidence:** `NfcScreen` READ_PEER verifies issuer+TERA but does **not** check `TeraStore.lastSeenCounter` (`NfcScreen.kt:205-234`); it calls `onPeerRead` after showing success. `TransferScreen`'s `onPeerRead` calls `viewModel.pinPeerRingV2(...)` then **unconditionally** sets `showNfc = false` (`TransferScreen.kt:148-156`). `pinPeerRingV2` catches rollback/tamper errors and only shows a snackbar notice (`LetheViewModel.kt:903-945`). So on a rollback tag the NFC screen announces "Ring read…" and closes; the error appears as a transient snackbar on Transfer, not on the NFC screen. The guide §7.2 (line 255) tells the operator to expect the error on the NFC screen and that old copy is not pinned (not pinned is true). Also `TeraV2.checkPeerPin` accepts `counter == lastSeen` (`TeraV2.kt:155-165`); repeated presentation of the same counter is accepted, which is documented as clone limit but contradicts casual "replay rejection" wording.

**Impact:** Confusing operator feedback; rollback rejection may be missed in a quick snackbar; guide mismatch.

**Concrete fix:** Perform the `TeraStore` last-seen check inside `NfcRingScreen` READ_PEER (or have `onPeerRead` return success/failure and only close on success), show rollback/tamper inline on the NFC screen, and show retry/error state. Clarify equal-counter semantics in docs/UI.

---

### M-5 (Medium) — Wi-Fi Direct is untested and has real-device usability traps; manual-IP UI invites wrong-address selection

**Evidence:** `WifiDirectManager.kt` is a plausible `WifiP2pManager` wrapper (permission mapping lines 115-121; createGroup retry 133-179; discover/connect lines 194-260; group role derived from `WifiP2pInfo.isGroupOwner` in `LetheViewModel.kt:1089-1103,1137-1167`; TCP bind `0.0.0.0:8988` in `PeerLink.kt:73-83`). But:
- **Never exercised** on emulator or hardware (`STATUS.md:59-60`). OEM P2P quirks, permission/location and group-owner socket reachability are all unproven.
- `p2pPreflight` refuses Wi-Fi Direct unless **Location services are on even on API 33+** (`LetheViewModel.kt:1130-1133`) — conservative/possibly unnecessary on 13+ (guide documents it, but it will block users who have Nearby Wi-Fi permission with Location off).
- UI: **"Find host phone" is disabled while `transfer.running` is true** (`TransferScreen.kt:484-489`), yet tapping it sets `running=true` and stage `WAITING` (`LetheViewModel.kt:1183-1200`); if the host wasn't hosting yet or the list was empty, the planned "re-discovery while running" code path (`:1184-1190`) is **unreachable from the UI**; user must Cancel and restart. Guide troubleshooting says "retry Find host phone" (line 296) after failure — not directly possible without Cancel.
- The peer list appears only after discovery; Connect button enable expression is odd (`!transfer.running || transfer.groupOwnerAddress == null`, `TransferScreen.kt:498`) and `connectWifiPeer` rejects if not running (`LetheViewModel.kt:1203-1207`), so stale peers after failure produce "Start discovery first".
- Manual IP: `localAddresses` returns Wi-Fi IP plus **all** non-loopback IPv4 interfaces including cellular/p2p (`PeerLink.kt:30-54`); Transfer UI lists them all as "This phone's local IP(s)" (`TransferScreen.kt:534-540`), and the joiner field is pre-filled with `192.168.49.1` (`LetheUiState.kt:84`) — the Wi-Fi Direct default, not a LAN/hotspot IP. On a phone with cellular + Wi-Fi Direct, picking the wrong row is likely; guide warns, but the UI should filter/label by interface (Wi-Fi/hotspot/Wi-Fi Direct) or default to blank/current network IP.
- Wi-Fi Direct has no runtime permission request for `CHANGE_WIFI_STATE` etc. (normal perms), okay; manifest declares location without `maxSdkVersion` (docs claim `maxSdk 32` in ARCHITECTURE.md:175 — mismatch; harmless).

**Impact:** Wi-Fi Direct may work on stock Pixels/Samsungs but is a real risk on the test phones; manual-IP failure is mostly operator error from ambiguous IP list/default.

**Concrete fix:** Filter/label local IPs by `NetworkInterface` name and active `ConnectivityManager` transport; blank or show hint instead of hardcoding 192.168.49.1; allow re-discovery while waiting (don't set running=true for discovery, or keep button enabled and don't require a fresh session); test on two physical phones with both Wi-Fi Direct and hotspot; consider not requiring Location services on API 33+ (or prove need per OEM).

---

### M-6 (Medium) — Multi-policy UI is display-only in the two-phone flow (docs admit it, but UI presents it as operable)

**Evidence:** UI collects additional recipient policies and adds them to `extraPolicies` (`TransferScreen.kt:337-441`; `LetheViewModel.kt:858-889`); sender resolves primary `@peer` to the pinned peer's device key and carries additional policies (`RealSessionV2.kt:207-210,598-607`); receiver selects the **first matching policy**, primary first (`PolicyV2.kt:500-514`), and primary is always bound to the receiver's pinned peer key (`LetheViewModel.kt:1258-1266`), so additional policies never match the peer phone. `addExtraPolicy` also hardcodes `notBefore = null` (`LetheViewModel.kt:875`). Docs disclose (`STATUS.md:68`, guide line 148). It is not broken crypto, but the UI text "additional recipient policies (multi-policy)" implies a usable feature; only display/signing is tested.

**Fix:** Either remove/label as "carried/signed for future multi-recipient flow (not selectable on the peer phone)" or add an explicit recipient-key selector/test flow with a second receiver key.

---

### M-7 (Medium/Low) — Identity rotation in release (and policy-broken packages generally) leaves existing packages unopenable; dialog wording implies otherwise

**Evidence:** Received packages/policies are bound to the receiver's old device public key (`VaultStoreV2.ingestReceivedPackage` stores `recipientPub = selected.recipientPub`; `PolicyV2.selectPolicy` matches viewer public key, `PolicyV2.kt:500-514`). After "Rotate device identity & ring" (`AppContainer.kt:98-113`, `IdentityStore.kt:92-112`), the new identity has a new public key; existing packages' primary policy still targets the old key, so `viewPackage` with the new viewer pub throws "recipient binding error". The rotate dialog (`DeviceScreen.kt:370-393`, `LetheRoot.kt:477-501`) says only "Existing packages keep their original sender key record and per-package slot keys" — technically true but implies they remain usable. Also release rotation strands the ring (H-1). Sender-side history/state doesn't matter; receiver packages do.

**Fix:** State explicitly in the rotate dialog that existing received packages bound to the old device key will no longer open (or re-sign/re-wrap policies if the app owns them; at minimum warn and require explicit acknowledgement). In release, fix H-1 first.

---

### M-8 (Medium/Low) — CoRDe operational limits: no PIN minimum/confirmation, decoy can be the only/deleted/expired package, PBKDF2 cost, disable-PIN wording

**Evidence:** `CoRDe.createState` only checks non-empty and differ (`CoRDe.kt:181-204`); `enableCoRDe` only same (`LetheViewModel.kt:629-641`). Setup can select the only package as decoy; the decoy can later be deleted via PackageDetail or have its slot consumed/expired, leaving duress mode with an empty or "Key destroyed" vault (plausibility fail). Settings setup has no confirm-PIN fields (`SettingsScreen.kt:213-229`), so a typo silently creates an unrecoverable PIN (no recovery flow, no master reset except app data loss). PBKDF2 uses 120,000 iterations × 2 verifiers (`CoRDe.kt:141,220-234`); the emulator's `cordeStoreSetupClassifyPersistAndDisable` test took **31.3 s**, suggesting unlock can be noticeably slow on low-end phones (runs on IO, so UI won't ANR, but feedback latency/UX risk; no progress indicator beyond disabled button). "Disable lock" dialog says "current real PIN" (`SettingsScreen.kt:167-172,371`), leaking that a non-real PIN exists.

**Fix:** Enforce a minimum PIN length (e.g., 4–6+ digits) and confirmation field; require at least one non-decoy package or warn; protect decoy from deletion/expiry while CoRDe enabled or warn on duress if decoy dead; neutralize "real PIN" copy in locked/duress UI; show progress while classifying.

---

### L-1 (Low/Medium) — Configuration change loses picked-file label vs actual source; NFC/role UI state is `remember` not saveable

**Evidence:** `TransferScreen.kt:81` `pickedLabel` is `remember` (not `rememberSaveable`), while the actual `PayloadSource.Picked` lives in the ViewModel (`LetheViewModel.kt:833-835`). Rotating the phone recreates the Activity: UI shows "Sample brief / lethe-brief.txt" while `pendingSendSource` remains the picked file, so the operator may send a different file than displayed. `showNfc` (`TransferScreen.kt:80`), `pendingP2pAction` (`:91`) also reset on rotation. NFC screen state resets are mostly fine.

**Fix:** Derive the displayed label from the ViewModel's current source (and save picked source metadata in `rememberSaveable`), or make picked label saveable together with source identity.

---

### L-2 (Low) — Guide/UI mismatches and minor UI hazards

- **Guide §3B release flow** is not executable on fresh install (H-1); installing release over debug preserves debug ring because same app id/signature, so the "verifier-only import" test can be skipped unknowingly. Guide should specify uninstall or separate app id, and show pubkey on recovery.
- **Guide §7.2** expects rollback error on the NFC screen; actual error is a snackbar after screen auto-closes (M-4).
- **Guide §5.2 step 5** says a below-gate score "will be rejected by the receiver at Tap1"; actually `requirePinnedPeer()` blocks starting the transfer locally (`LetheViewModel.kt:981-988`), so the receiver never sees it unless the operator edits state. Not harmful; update wording.
- **Guide §4.1** implies fresh NTAG215 works on first tap; unformatted tags likely need a second tap (M-2).
- **Guide line 289/300** says ignore cellular IP; UI lists all IPv4 equally (M-5).
- `NfcRingScreen` ignores reader-mode enable failure after logging (`NfcScreen.kt:349-358`) — no on-screen state if reader mode cannot start; card still says reader active.
- `NfcRingScreen` uses `adapter.ignore(tag, 800, null, Handler(main))` (`NfcScreen.kt:341`) with null listener; some OEM implementations may be unhappy (wrapped in try/catch, so not a crash) and `ignore` is called only after the operation rather than while busy; rapid re-discovery can re-enter callback (guarded by `busy` only during operation).
- Fabricated/incorrect docs: `ARCHITECTURE.md:175` says `ACCESS_FINE_LOCATION (max SDK 32)` but manifest has no `maxSdkVersion`; `SettingsScreen.kt:323` claim ledger still says instrumentation tests "compile" not pass (honest understatement, noted in STATUS §13); `RingStore.kt:33` message references a non-existent button `"Provision new ring for this identity"` (actual labels: Device "Provision a new ring for this key", Fatal "Provision new ring for this identity…").
- `NfcRingScreen` keeps reader mode active after successful READ_VERIFY/ATTEST and can re-read if tag remains; `busy` resets; not harmful but could confuse.

---

### L-3 (Low) — Test/evidence scope and timing caveats (accurate but limited)

- 39/39 instrumentation = 16 v1 legacy (`KeystoreIntegrationTest` 4, `VaultIntegrationTest` 11, `TwoPhoneLoopbackTest` 1) + 23 v2 (`V2DataInstrumentationTest` 7, `VaultV2IntegrationTest` 15, `TwoPhoneLoopbackV2Test` 1). **No UI tests, no NFC/Ndef tests, no Wi-Fi Direct tests**; `TwoPhoneLoopbackV2Test` is `127.0.0.1` loopback (`TwoPhoneLoopbackV2Test.kt:57-80`). R1 (disable lock requires real PIN) changed UI/ViewModel after the recorded run and was **not re-run**; I verified code/compile only, not the R1 UI behavior on device.
- Emulator is API 34, Keystore Ed25519 probes as software; no hardware-backed signing claim; no StrongBox/TEE claim (consistent with docs). Instrumentation test `cordeStoreSetupClassifyPersistAndDisable` took 31.3 s (PBKDF2 performance caveat).
- JVM 85/85 and vector/Python 33/33 verified from archived XML only; I did not rerun instrumentation and no NFC hardware was attached. Release seed scan verified independently.

---

## 4. Feature status table

| Feature | Status | Evidence / notes |
|---|---|---|
| Hardware-only product flow (no simulation/virtual peer/peer paste fallback) | **Implemented & wired; hardware flow untested** | `TransferScreen`, `RealSessionV2`, `VaultStoreV2`; v1 legacy retained only for dev/tests; `DevSettings` simulation knobs unused. |
| NDEF 128 B ring + 105 B TERA write/read-back on NTAG215 | **Implemented but hardware-untested** | Fits 504 B; reader mode conventional; **unformatted-tag read-back bug (M-2)**, duplicate read-back, tag-in-field risks. |
| NFC TERA self-attest counter increment | **Implemented but hardware-untested** | Logic + JVM/vector tested; **desync bug after partial write/read-back (H-3)**. |
| NFC peer ring read + TERA verify + rollback pin | **Implemented but hardware-untested; UX bug** | Rollback check happens after screen closes (M-4); equal counters accepted by design; no physical test. |
| Measured AOTBC admission | **Implemented but hardware-untested; claim misleading** | Accelerometer real on device, but gate trivially passes and sampling not tap-local (M-1). |
| Wi-Fi Direct transport | **Implemented but never exercised (emulator or hardware)** | Permissions/GO-role logic plausible; one-shot discovery UI, location requirement, OEM risk (M-5). |
| Manual IP / hotspot TCP | **Implemented & tested on emulator only as loopback TCP; two-device/hotspot untested** | `PeerLink`; `127.0.0.1` loopback test; IP selection confusion (M-5). |
| Factory issuer split (debug factory vs release verifier) | **Implemented & verified in build/APKs** | Debug seed in DEX; release seed scan `[]`; same pinned pub key both builds. |
| Release verifier-only, seed-free | **Seed-free verified; fresh-install flow partially implemented/broken** | H-1: device pubkey not visible on recovery; release debug-signed/same app id; import only works if pubkey obtained elsewhere (e.g., debug install then upgrade). |
| Ring provisioning/import | **Implemented & tested on emulator (debug); release standalone broken** | `RingStore` tests pass; release rotate/initial provisioning trap (H-1, M-7). |
| TERA monotonic counter / rollback check | **Core implemented & JVM/vector tested; hardware untested** | `TeraV2`/`TeraStore`; peer pin rollback check; owner self-attest; documented clone window. |
| Policy UI: time-lock (not-before) | **Implemented & emulator-tested at vault level; full two-phone UI path not physically tested** | Transfer chips, signed policy, receipt accepts future not-before, view denies without consuming slot; guide/vault tests pass. |
| Policy UI: multi-policy | **Partially implemented — carry/sign/display only in two-phone flow** | Additional policies shown/signed but never selected for the peer key; documented in STATUS/guide. |
| CoRDe setup / duress PIN / decoy / disable gating | **Implemented & emulator-tested at store/vault level; UI R1 not re-instrumented; privacy broken** | Setup/enable/classify/duress destruction/disable-real-PIN correct; H-2 Home leak, H-4 audit/static copy, M-8 UX limits. |
| Pre-accept GCM verification / receipt MAC | **Implemented & tested (JVM + loopback emulator)** | `RealSessionV2.runReceiver`; `TransferV2.verifyStaged`; no hardware impact. |
| One-view erasure / KeySlot destruction | **Implemented & emulator-tested (software Keystore on emulator)** | Real phone Keystore hardware/TEE untested; no flash sanitisation claim. |
| 39 instrumentation tests | **Accurate on API 34 emulator, pre-R1; narrow scope** | 39/39 archived; no UI/NFC/Wi-Fi Direct; v1 legacy 16; R1 not re-run. |
| "Tested on physical hardware" | **Not implemented / not claimed (honest)** | Docs explicitly pending; no false hardware-test claim found. |
| Hardware test guide realism | **Partially realistic — mostly matches labels; several flow mismatches** | Matches most labels/checklist; H-1 release flow, H-2/H-4 privacy claims, M-4 rollback location, M-5 Find host disabled, M-2 first-write assumption. |

---

## 5. Prioritized concrete fixes

1. **Fix release provisioning (H-1):** show/copy device public key on FatalScreen and after identity reset; make verifier import flow standalone; fix release rotate so it doesn't delete key before ring import; test fresh release install.
2. **Fix CoRDe lock/duress privacy (H-2/H-4):** use locked-aware `visiblePackages` everywhere (Home included); scrub/hide audit-log CoRDe/decoy lines and static CoRDe copy while CoRDe enabled/duress; remove "real PIN" wording from lock UI; decide/neutralize duress-vs-disable distinction; add UI tests for locked/duress Home & Settings.
3. **Fix ATTEST desync (H-3) + remove duplicate read-back + handle unformatted tag (M-2):** transactional/pending counter reconcile, single read-back, fresh-tag confirmation after format.
4. **Make AOTBC honest or meaningful (M-1):** tap-local motion sampling, stop hardcoding 40% attestation, or relabel as telemetry and remove gate claims; update guide/UI.
5. **Fix receive role-switch wedge (M-3):** preserve/clear `pendingReceived`/received UI on role change; wipe staged keys on discard/role change; add test.
6. **Fix rollback UX (M-4):** check last-seen inside NFC screen, only close on successful pin, show inline error.
7. **Improve Wi-Fi Direct/manual IP (M-5):** allow rediscovery while waiting, filter/label IPs, blank/default LAN IP hint, add two-phone hotspot/E2E test; verify permissions/location behavior on API 33/34 OEMs.
8. **Multi-policy honesty or completion (M-6), rotate warning (M-7), CoRDe setup hardening (M-8), rotation label (L-1), guide copy updates (L-2).**
9. **Re-run instrumentation after R1 and add at least one UI/instrumentation test for CoRDe lock/duress Home visibility, release import UI, and NFC NDEF formatting/read-back using a mocked/robolectric-free fake `Tag` if feasible.**

---

## 6. What will actually work on the test phones vs what is likely broken/untested/overclaimed

**Expected to work (with ordinary care):**
- Debug build first launch, auto-ring, Device/Home labels, writing ring+TERA to **already-formatted** NTAG215, simple read/verify, single-tap attest (if no mid-write failure), CoRDe enable/lock/unlock/duress destruction mechanics, manual-IP/hotspot transfer on a shared LAN/hotspot with the right IP, receiver accept/view/one-view erasure, time-lock denial, dev suites.
- Honest caveat: every NFC/Wi-Fi Direct/manual two-phone step is still **unvalidated on physical hardware**; the guide's "first run" framing is accurate.

**Likely broken or to bite in the first hardware run:**
- Fresh **release** install/rotate (cannot get pubkey on recovery; H-1).
- Unformatted NTAG215 first write false failure (M-2); interrupted ATTEST permanently reports rollback tamper (H-3); tag movement during double read-back.
- **CoRDe privacy**: locked Home lists real package names; after duress, locking/restarting Home again shows real package names; audit log/static copy reveal duress/decoy; disable with duress PIN reveals distinction (H-2/H-4).
- Receiving a package then switching role/Home→Send wedges transfer and keeps receiver keys in memory (M-3).
- Wi-Fi Direct on OEM phones: untested, one-shot Find host UI, location requirement, OEM GO/socket quirks; manual-IP wrong-address selection due to all-IP list + 192.168.49.1 default (M-5).
- TERA rollback operator test: error is snackbar after NFC screen closes, contrary to guide (M-4).
- AOTBC gate gives ~0.8–1.0 on essentially every valid read; cannot be used as evidence of a physical tap (M-1).
- Rotation/identity change makes existing received packages unopenable despite reassuring dialog (M-7).

**Overclaimed / misleading:**
- "measured AOTBC admission gate" (measurable, but not a gate in practice; not tap-local).
- "CoRDe privacy pass hides decoy/duress indicators anywhere / neutral UI" (H-2/H-4; generic copy + leak).
- "release verifier-only" as an end-to-end usable provisioning workflow (seed-free is true; workflow is not).
- Implicit "multi-policy" operability in two-phone UI (display-only, though disclosed).
- "39 instrumentation tests" as coverage of the product/hardware flow (it covers data/vault/loopback/Keystore only, pre-R1).
- "No simulation/no paste" is accurate for the product code; the only paste is factory ring provisioning import, which is explicitly disclosed.

**Honest and accurate claims:** no formal verification, no physical hardware validation, no TEE/StrongBox, no physical NAND sanitisation, no post-quantum, physical hardware tests pending, debug seed is public test material, release factory-seed-free (verified), 39/39 pre-R1 emulator instrumentation count, 85/85 JVM, 33/33 Python. The main problem is not documentation honesty about hardware — it is that the untested hardware/UI paths contain several concrete bugs and a few privacy/flow claims that the code does not actually satisfy.
