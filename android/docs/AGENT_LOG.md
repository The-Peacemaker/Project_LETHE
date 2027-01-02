# Agent and work log

This file records the delegated work, the model/provider used, and the validation loop for the LETHE Android port. It is a factual work log, not a claim that every task completed without gaps.

## 1. Session context

- **Root agent:** `lead` (DeepSeek Harness desktop session).
- **User request:** build the Android app for `The-Peacemaker/Project_LETHE` per the repo and paper, add Developer mode, document as work proceeds, use git, and push to `The-Peacemaker/Lethe-Android-App`.
- **Working directory:** `C:\Users\<user>\Downloads\Lethe` (the workspace itself is the Android repo; upstream reference material lived in the ignored `_reference/` folder).
- **Subagent model requirement:** all delegated subagents were explicitly requested with provider `tokenharbor`, model `deepseek-v4.1-flash-1214` (DeepSeek V4.1 Flash 1214). The DSH profile initially allowed only the parent route; the host subagent model-selection setting was enabled for the single route `tokenharbor/deepseek-v4.1-flash-1214`, and every subagent call used that provider/model.
- **Date:** 31 Dec 2026 (Asia/Calcutta).

## 2. Delegated workstreams

| Agent | Task | Scope / write area | Output | Status |
|---|---|---|---|---|
| `vectors` | task-1 — deterministic Python reference vectors and interop harness | `tools/`, `docs/TEST_VECTORS.md` | `tools/generate_vectors.py`, `tools/vectors/lethe_vectors.json` (361,426 B, SHA-256 `6c296635…92f32`), `tools/check_reference.py`, `docs/TEST_VECTORS.md` | **Completed.** Regeneration byte-identical; 10/10 cross-checks; upstream suites 15/15 with fresh issuer; identified upstream issuer fixture issue. |
| `conformance` | task-2 — independent protocol/security conformance dossier | `docs/SPEC_CONFORMANCE.md` | Full 9-phase requirement matrix, 15 invariants/15 attacks mapping, Android obligations, claim ledger, 12-point checklist | **Completed.** Flagged issuer fixture gap, canonicalization, envelope binding, atomic output, Keystore claims, KeySlot storage, replay persistence, transport reality, claim hygiene. |
| `platform` | task-3 — Android Keystore/NFC/transport/storage feasibility research | `docs/ANDROID_PLATFORM_NOTES.md` | 720-line source-backed notes: Keystore Ed25519 API 33+ probe recipe, wrapped fallback, NDEF MIME record strategy, transport options, KeySlot wrapping design, environment facts | **Completed.** Recommended Keystore-as-signer-only with raw-key BC verification, no StrongBox for Ed25519, per-package Keystore AES wrapping key deletion, NDEF static ring (not tap transport), logical single-device channels + QR/hotspot for future two-phone work. |
| `conformance` | task-4 — independent review of finished implementation | `docs/CONFORMANCE_REVIEW.md` | Review of commit `7c9bf0f` against SPEC_CONFORMANCE, code, tests | **Completed.** PASS for scoped single-phone POC; no Blocker; four High findings (H1–H4). |
| `platform` | task-5 — independent Android platform/security review | `docs/PLATFORM_REVIEW.md` | Review of commit `7c9bf0f` platform code vs notes | **Completed.** PASS for scoped single-phone happy path; four High findings (H1–H4) plus Medium/Low findings. |
| `conformance` | task-6 — follow-up review of hardening commit `bfb188b` | `docs/CONFORMANCE_REVIEW_FOLLOWUP.md` | Per-finding closure/regression review | **Completed.** H1/H3/H4 closed; H2 partial; found H5 (ensureAesKey lookup) High at bfb188b and M-A/M-B/M-C/M-D residuals. |
| `platform` | task-7 — follow-up review of hardening commit `bfb188b` | `docs/PLATFORM_REVIEW_FOLLOWUP.md` | Per-finding closure/regression review | **Completed.** PASS, no High/Blocking; R1 Medium (same ensureAesKey issue) plus Low R2–R8 and partial items. |
| `conformance` | task-8 — final short re-review of residual-fix commit `d0d1e75` | `docs/CONFORMANCE_REVIEW_FINAL.md` | Closure of H5/R1, M-A, M-B, docs/tests | **Completed.** PASS for single-phone POC; no Blocker/High/Medium; re-ran JVM 4/4. |
| `platform` | task-9 — final short re-review of residual-fix commit `d0d1e75` | `docs/PLATFORM_REVIEW_FINAL.md` | Closure of R1–R6/L items | **Completed.** PASS; no High/Blocking; R1–R4/R6 closed; only Low/accepted residuals. |
| `wifi-researcher` | task-1 — Wi-Fi Direct + local-socket transport research for the two-phone flow | `docs/WIFI_DIRECT_NOTES.md` | Permissions API 26–34, host/joiner group flow, socket addressing, pitfalls, two-emulator `adb forward` recipe | **Completed.** Notes delivered and used for the v0.2.0 `WifiDirectManager`/`PeerLink`/manual-IP design; flagged location-mode and stale-group pitfalls. |
| `twophone-review` | v0.2.0 internal AI-assisted review of the real two-phone link, UI, receiver ingestion and tests | `docs/TWO_PHONE_REVIEW.md` | Findings with file:line evidence, verdict, limits | **Completed.** No Critical bypass; 2 High (unsigned labels, duplicate AES key), 5 Medium; lead late-pass response appended. Not re-reviewed. |

All three initial agents were managed subagents using `tokenharbor/deepseek-v4.1-flash-1214`; they shared the filesystem, not the lead's conversation. The lead reviewed their outputs and integrated/implemented the app.

## 3. Lead work (summary)

1. **Recon:** downloaded the upstream archive, read `lethe/*.py`, the 15 self-tests, 15 attacks, the product demo and the full paper/dossier text; located the DSH subagent selection setting, enabled the tokenharbor route; verified GitHub auth as `The-Peacemaker` and the empty target repo; installed the Android emulator and API 34 system image; created AVD `lethe_api34`.
2. **Core port (commit `dc6effe`):** implemented the protocol core in pure Kotlin — Python-compatible JSON canonicalization, Ed25519/X25519/HKDF via BouncyCastle, AES-GCM via JCE, ring, tap transcript, handshake with hardening, streamed flight, PCCP, KeySlot; wrote 15 invariants, 15 attacks and 8 vector-check groups; first JVM run passed all.
3. **Android platform layer:** implemented `KeystoreEd25519` (probe/generate/sign/raw SPKI extraction), `KeystoreCrypto` (versioned AES-GCM wrapping), `IdentityStore` (probe → Keystore Ed25519, else wrapped software; recovery from missing backing key), `RingStore`, `SealedKeySlotStore` (per-package wrapping key, inspect/reconcile/delete), `VaultStore` (creation with dry-run verify, policy/peer/hash binding, atomic open, eager destroy, expiry cleanup, delete), `PocIssuer`, `ReplayStore`, `DevSettings`, `DevLog`, `NfcRing`.
4. **Ceremony runner:** phases 1–8 with real crypto, fresh virtual Bravo, real Keystore signing for Alpha, logical field/flight, phase-7 dry-run, signed envelope, wrapped KeySlot; fail-closed outcomes at AOTBC/freshness failures; stage timestamps for UI cards.
5. **Compose UI:** custom dark theme and ring mark; Home, Ceremony setup/progress/results with 9 phase cards and dynamic phase 9, Vault + package detail, Device & ring, NFC read/write screen, Settings/claim ledger, Developer test bench; one ViewModel/StateFlow, no network.
6. **Verification:** JVM tests (first 3/3 methods, now 4/4 including failed-destruction retry), instrumentation tests (first 8/8 methods on the API 34 emulator, then 14/14 after review hardening, now 15/15 after residual fixes), manual emulator flows with debug and release APKs (one view → destruction → denial; AOTBC fail-closed at phase 4; two-view enforcement; 15/15 and 15/15 and 8/8 on device; four-size benchmark), screenshots captured from the release build.
7. **Documentation and release:** README, ARCHITECTURE, PROTOCOL, SECURITY, DEV_MODE, TESTING, STATUS, this log, final screenshots, GitHub release APK, and review follow-up.
8. **v0.2.0 two-phone flow:** implemented `link/FrameChannel.kt` (length-prefixed TCP frames), `link/PeerLink.kt` (local addresses, host server, client connect), `link/WifiDirectManager.kt` (host/joiner P2P, permission and group handling), `link/RealSession.kt` (sender-first Tap1, receiver Tap2, NFC-pinned peer ring on both sides, signed envelope and AES-GCM flight, staged receiver ciphertext). Added `VaultStore.ingestReceivedPackage` (fresh receiver-local wrapped KeySlot, no decrypt), `TransferScreen` + ViewModel link flow, Home primary action and Developer/demo demotion, NFC read callback for peer pin, manifest Wi-Fi/Internet permissions, JVM `RealSessionTest` (3 methods) and Android `TwoPhoneLoopbackTest`. Ran a full two-emulator manual-IP TCP transfer and receiver one-view erasure.

## 4. Discussion and validation decisions

- **Issuer fixture:** `conformance` and `vectors` both found the upstream `issuer.pub` without matching `issuer.key`. Decision: use a consistent, disclosed embedded demo issuer pair for the single-APK POC; document it as the largest POC trust deviation and the top Phase-2 task. Upstream tests in the harness run only in temp copies.
- **Keystore recipe:** `platform`'s finding that AndroidKeyStore Ed25519 uses `KeyPairGenerator("EC")` + `ECGenParameterSpec("ed25519")` (not an `"Ed25519"` KeyPairGenerator algorithm) was adopted; verification uses BouncyCastle raw keys, never Keystore verify. The API 34 emulator probe passed; `KeyInfo` reported `software`, so no TEE claim is made.
- **Erasure timing:** the core keeps the reference's lazy `tryView()` for semantic/byte fidelity; the app calls `destroyIfConsumed()` after delivering the final view and reconciles on vault listing/expiry. Instrumentation tests cover one view, two views, expiry, tamper and delete.
- **KeySlot storage:** raw 68-byte slot files are never written on Android; per-package Keystore AES-GCM keys wrap the blob and are deleted on destruction.
- **Policy binding:** sender_pub→handshake peer and signed hash→manifest checks are enforced at the vault without changing envelope bytes; the Python vectors still verify the upstream envelope format.
- **Transport:** the v0.1.0 baseline used logical in-process channels on one device with real crypto. For v0.2.0 the user requested real end-to-end operation with two rings and two NFC phones; the lead implemented a real untrusted TCP link (Wi-Fi Direct primary, manual-IP fallback) with the peer ring pinned over NFC. Single-phone simulation is retained only as a labelled demo. Physical NFC/Wi-Fi Direct hardware validation remains to be done on the user's phones; the two-emulator run used manual IP and the documented pasted-ring fallback.
- **Claims:** "15/15 attacks blocked" is treated as a scripted logic battery, not a security proof; "NIST SP 800-88", "formally verified", "unhackable", "TEE-backed" (unless positively reported) and "production issuer" are explicitly avoided.

## 5. Review round

Reviews of commit `7c9bf0f` were requested from the same two teammates with explicit scopes:
- `conformance` → task-4 → `docs/CONFORMANCE_REVIEW.md` (verdict, verified matches, findings with evidence/severity, accepted deviations, checklist).
- `platform` → task-5 → `docs/PLATFORM_REVIEW.md` (Keystore/NFC/storage/UI findings, POC limitations, fixes).

**Outcome:** both task-4/5 reviews and both follow-up rounds (task-6/7 on `bfb188b`, task-8/9 on `d0d1e75`) completed; all reports are in `docs/`. The reviewed code commits are `7c9bf0f`, `bfb188b` and `d0d1e75`; documentation/screenshot/release changes made after each reviewed commit are not part of that reviewed commit.

### Review outcome and hardening pass

Both original reviews were completed and delivered:

- `docs/CONFORMANCE_REVIEW.md` (task-4): PASS for the scoped single-phone POC; no Blocker; four High findings, matching the platform reviewer: H1 silent identity rotation on transient load errors, H2 slot auto-destruction on transient/missing-file errors, H3 unverified wrapping-key deletion claims, H4 plaintext staging/verification cache persistence.
- `docs/PLATFORM_REVIEW.md` (task-5): PASS for the scoped happy path; H1–H4 plus Medium/Low findings on NFC enabled-state and write read-back, claim wording, wrapping-key level, backup rules, atomic writes, list-status verification, ring auto-reprovision, coverage gaps and reader-mode lifecycle.

The lead implemented the fixes in commit `bfb188b` and added six instrumentation methods (14 total):

- Existing identities are never auto-rotated. `loadOrCreate` throws `IdentityError` on any load/Keystore problem; the fatal screen offers Retry, explicit ring repair, and explicit identity reset. Missing-backing-key test verifies that `loadOrCreate` does not recreate the alias.
- Slot store distinguishes transient vs confirmed-unusable states: missing slot file with a live wrapping key throws `StorageError` and leaves the key; confirmed GCM/tag corruption and missing keys clean up; cleanup failure leaves the slot for retry and surfaces ERROR/cleanup-pending rather than "destroyed".
- Keystore `deleteKey` retries and returns a verified Boolean; tests use strict `containsAlias` instead of exception-swallowing `hasKey`; outcomes carry `deletionConfirmed`.
- One cache-clear operation removes `cache/opened`, `cache/stage` and `cache/lethe-verify`; it runs at process start, from Settings, and on ring/identity reset; staging cleans up on failure.
- Additional Medium/Low fixes: signature verified before expiry cleanup; tampered unsigned expiry cannot trigger slot destruction; vault list verifies peer binding, signed hash and actual payload SHA-256; slot/meta/envelope writes use `AtomicFile`; Files.move with atomic/replace fallback for payload; NFC checks enabled state, links to system settings, debounces tags and reads back after write; NFC lifecycle observer; claim ledger split into code vs validated session; ring invalid is no longer silently replaced (fatal repair screen); identity/ring/replay prefs use commit; max 100 MiB input; Home/phase wording generalized.
- Residual accepted limits after the fixes: handshake-peer pin uses app-private unsigned `meta.json` consistency record; AES wrapping-key hardware level not exposed by public API; NDEF hardware untested; wrapped-software fallback not runtime-tested on API 34; embedded demo issuer; debug-signed release; the two High-impact code paths are covered by logic/state tests, not physical fault injection at the Keystore daemon.

Re-review tasks 6 and 7 were run against commit `bfb188b`; their outcomes are recorded in [docs/CONFORMANCE_REVIEW_FOLLOWUP.md](CONFORMANCE_REVIEW_FOLLOWUP.md) and [docs/PLATFORM_REVIEW_FOLLOWUP.md](PLATFORM_REVIEW_FOLLOWUP.md).

### Final round (task-8/task-9) and residual fixes

The follow-up reviews produced two actionable items and a set of Low residuals:

- `CONFORMANCE_REVIEW_FOLLOWUP.md` found **High H5**: `KeystoreCrypto.ensureAesKey` still caught a lookup exception as "absent", and could generate replacement wrapping keys. It also found **M-A** (expiry cleanup before peer pinning), **M-B** (`destroyIfConsumed` returning success after a failed destruction), **M-C** (no fault-injection tests) and **M-D** (stale docs).
- `PLATFORM_REVIEW_FOLLOWUP.md` gave **PASS with no High/Blocking**, with the same `ensureAesKey` issue as Medium **R1**, plus Low R2–R8 (destroy confirmation, reset message, in-app 14/14 count, stale docs, Home wording, blank-tag read-back, orphan cleanup).

Commit `d0d1e75` closed these items:

- `ensureAesKey` now does a strict `containsKeyStrict` check, throws if an existing alias cannot be read as an AES `SecretKey`, and only generates when the alias is confirmed absent; the exception-swallowing `hasKey` helper was removed.
- `VaultStore.viewPackage` now checks the envelope signature, handshake-peer binding and signed integrity hash **before** any expiry-driven slot cleanup (and added an instrumentation test for a validly signed non-peer expired envelope).
- `KeySlot` tracks `destroyConfirmed`; a failed `onDestroy` is retried and never reported as success because memory was wiped. A JVM test covers the failed-destruction retry.
- Partial identity metadata without a key mode throws rather than creating a new identity; the explicit-reset failure message now states that a partial deletion may have occurred.
- Vault delete/clear also clears `stage`/`lethe-verify` scratch; in-app claim wording was updated; Home/Device wording was generalized.
- Tests after this commit: **JVM 4/4 methods** (15/15 invariants, 15/15 attacks, 8/8 vector groups, unconfirmed-destruction retry), **instrumentation 15/15 methods** on the API 34 emulator (new non-peer expired-envelope test).

Final re-review tasks 8/9 against `d0d1e75` returned:

- `CONFORMANCE_REVIEW_FINAL.md`: **PASS for the single-phone POC; no Blocker, High or Medium remains.** H5/R1, M-A, M-B, L-A/L-B/L-C and wording verified in the diff; JVM suite re-run 4 tests, 0 failures. Remaining items are Low documentation/reporting residuals and accepted POC limits.
- `PLATFORM_REVIEW_FINAL.md`: **PASS for the scoped single-phone POC; no High or Blocking finding remains.** R1–R4 and R6 closed; Low/accepted residuals remain (safe-but-broad cache clear on delete, reader-mode lifecycle on hardware, DevSettings `apply()`, logged-only orphan cleanup, no daemon-level fault injection, NDEF/fallback hardware gaps).

A post-review Home chip label was shortened ("Final view erases") to avoid clipping on the 1080×2400 emulator, and documentation/screenshot/release files were finalized; these are not part of the reviewed `d0d1e75` code paths.

### v0.2.0 two-phone round

The user asked for real end-to-end operation rather than the single-phone simulation (two rings and two NFC-enabled phones). Work in this round:

- `wifi-researcher` produced `docs/WIFI_DIRECT_NOTES.md` (permissions, group owner/joiner, `WifiP2pInfo`, location-mode requirement, OEM pitfalls, emulator forwarding recipe).
- Lead implemented the framed socket channel, Wi-Fi Direct manager, manual-IP helper, sender/receiver `RealSession`, peer-ring pinning (NFC read plus documented paste fallback), receiver vault ingestion, transfer UI and Home/navigation changes.
- Tests: JVM **7/7** methods (4 prior + 3 real-session), instrumentation **16/16** (15 prior + real TCP loopback + receiver vault one-view erasure).
- Manual two-emulator run over manual IP / `adb forward` completed send → receive → accept → one view → key destroyed; slots directory empty. NFC and Wi-Fi Direct were **not** exercised on hardware.
- A fourth review (`twophone-review`, internal AI-assisted, same provider/model, not independent) is recorded in [TWO_PHONE_REVIEW.md](TWO_PHONE_REVIEW.md). It returned **changes required** with 2 High and 5 Medium findings and no Critical bypass. The lead made a late-pass fix set and appended a response to that file: H1/H2/M1/M3/M4/M5 and most Low items addressed, M2 by wording. The fixes were not independently re-reviewed, the two-emulator E2E was not repeated after them, and no dedicated tests were added for them. JVM 7/7, instrumentation 16/16 and lint 0 errors passed after the fixes.

## 6. Git history

| Commit | Subject |
|---|---|
| `dc6effe` | feat(core): LETHE protocol core, reference vectors, and conformance docs |
| `7c9bf0f` | feat(android): Keystore identity, wrapped vault, nine-phase ceremony UI, NFC ring path, and developer test bench |
| `bfb188b` | fix(android): verify key deletion and preserve identity/slots on transient errors (review hardening, 14 instrumentation tests) |
| `d0d1e75` | fix(android): close follow-up review residuals (H5/R1, M-A, M-B) — strict AES key lookup, peer/hash before expiry cleanup, confirmed-destruction retry; 15 instrumentation + 4 JVM methods |
| final docs/release commit | README, architecture/protocol/security/dev/testing/status/agent docs, screenshots, reviews/follow-ups, release metadata |
| v0.2.0 commit | real two-phone flow: framed TCP transport, Wi-Fi Direct + manual IP, NFC/pasted peer-ring pin, sender-first Tap1/Tap2, receiver vault ingestion, transfer UI, JVM + loopback tests, docs/release |

The remote is `https://github.com/The-Peacemaker/Project_LETHE/tree/main/android` (branch `main`).

## 7. Reusable verification commands

```powershell
# Core protocol + Python vectors in JVM
.\gradlew.bat :app:testDebugUnitTest

# Real AndroidKeyStore/vault tests on an emulator or device
.\gradlew.bat :app:connectedDebugAndroidTest

# APKs
.\gradlew.bat :app:assembleDebug
.\gradlew.bat :app:assembleRelease

# Reference vectors and Python harness
python tools/generate_vectors.py
python tools/check_reference.py
```

## 8. Adversarial audit and remediation (2027-01-01/02)

- **Provenance:** all delegated review and audit subagents (including the five adversarial audits: crypto/protocol, Android/hardware, claims/evidence, red-team, patent/novelty) used the same provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`) in separate contexts. There is no human reviewer identity, affiliation or signature. Reviews are **internal AI-assisted**, **not independent** human/third-party audits. Earlier wording "independent review" in `REVIEW_V2_FINAL.md` and `PAPER_NOTES_V2.md` was corrected.
- **Audit reports (kept intact as evidence):** `AUDIT_CRYPTO_PROTOCOL.md`, `AUDIT_ANDROID_HARDWARE.md`, `AUDIT_CLAIMS_EVIDENCE.md`, `AUDIT_REDTEAM.md`, `AUDIT_PATENT_NOVELTY.md`; consolidated verdict in `AUDIT_SUMMARY_V2.md`.
- **Headline outcomes:** primitives/wire formats real and byte-consistent; v2 Android flow implemented; several headline claims overclaimed/false (FSKE forward secrecy, measured AOTBC admission security, TERA clone-proof/issuer-attested, CoRDe undetectable/no-indicators/no-package-list-while-locked, issuer trust anchor from public test seed, crypto-erasure vs plaintext cache, cryptographic time-lock, independent review, orphan-sweep emulator validation, root NIST/resistant/v1-green claims); low novel delta/standard composition (engineering/systematisation report defensible; defensive publication preferred over broad patent).
- **Doc remediation:** all target docs updated for honest limits; root README legacy NIST/"resistant"/stale checklist corrected and marked historical; `REVIEW_V2_FINAL.md` relabelled and given a superseding §9 verdict (**PASS WITH FIXES after remediation; remaining accepted limitations listed**); `STATUS.md`/`TESTING.md` synced with verified code fixes and final counts/hashes; `docs/test-results/v2-python-output.txt` archived.
- **Code remediation (parallel agent; status verified in `STATUS.md`):** AOTBC hard range gates + removed passing defaults; CoRDe PIN minimum 6 + confirmation fields + neutralized UI/log copy; `visiblePackages` hides packages while locked (Home/top bar) with `UiStateTest`; Developer route blocked while locked; TERA interrupted-attestation repair; orphan-slot sweep test; recovery/rotate device public key visibility; exact-count assertions. Remaining open items listed in `STATUS.md`.
- **Root fixture remediation (parallel agent):** root v1 Python issuer fixture (`lethe/ring.py`, `lethe/issuer.pub`, `.gitignore`) was updated; final v1 run status recorded in root README / `STATUS.md`.
