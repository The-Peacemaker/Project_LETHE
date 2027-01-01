# LETHE v2 — Android

> **The ring has never seen the file.**
> A wearable-NFC-anchored, offline file exchange whose key is derived twice, never transmitted, and destroyed after the last permitted view.

This is the **LETHE v2** Android research prototype (`versionName 2.0.0`, `applicationId com.projectlethe.app`, versionCode 3). It is the Android port of the protocol described in the [paper build-state dossier](https://blogs.benedictchacko.tech/blog/lethe-cryptographic-erasure) and the upstream Python reference. LETHE v2 keeps the real cryptography of v0.2.0 (Ed25519, X25519, HKDF-SHA256, AES-256-GCM) and replaces the v1 wire protocol with a hardened, versioned v2 protocol, a factory/verifier issuer split, TERA ring attestation, measured AOTBC, CoRDe duress PIN with a decoy, pre-accept GCM verification, and a **hardware-only product flow** (two phones + two NTAG215 rings).

**Status (2027-01-01, after security remediation + UI privacy pass + R1 fix):** the v2 protocol core, data layer, link engine, self-tests, vectors, UI and tests are in the tree and verified: **85/85 JVM tests**, **39/39 Android instrumentation tests on an API 34 emulator** (`smarterphone-test(AVD) - 14`; recorded before the UI-only R1 change), **33/33 Python checks**, lint 0 errors / 13 warnings, debug + release APKs built. The security remediation made `meta.aotbc` mandatory in v2, enforced a single designated CoRDe decoy with `destroyAllExceptDecoy` (including an orphan-slot sweep), made the release build seed-free (no factory seed hex or raw bytes; release seed scan hits=[]), and added a UI privacy pass (no decoy/duress indicators, no package list while locked, neutral unlock notices, PIN fields kept only in composition state). **R1 fix (UI-only):** disabling the vault lock/CoRDe from Settings now requires re-entering the current real PIN (`Current PIN` field, `remember` state); duress or wrong PIN is rejected with "Incorrect PIN" without disabling or unlocking. After R1 the JVM suite (85/85), lint (0/13) and debug/release APK builds were re-verified; instrumentation was not re-run because R1 is UI-only. **Physical NFC ring reads/writes, TERA writes on real NTAG215 tags, measured AOTBC on a real hand tap, and Wi-Fi Direct group formation have not yet been validated on two physical phones** — that test is waiting on the two test rings and two phones. The emulator covered Keystore, the v2 vault and loopback TCP, not NFC or Wi-Fi Direct hardware. See [docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md). Not formally verified, not post-quantum, not safe for real secrets. See [Honest limits](#honest-limits).

---

## What is new in v2 (vs v0.2.0)

| Area | v2 change |
|---|---|
| **Issuer split** | Verifier builds pin only the 32-byte issuer public key. Only **debug factory builds** (`LETHE_FACTORY_MODE=true`) carry the documented test issuer seed so one test phone can provision rings for the other. Release builds are verifier-only: they import a factory-provisioned 128-byte ring image and cannot mint rings. `tools/issuer_cli.py` models the offline factory. |
| **Tap transcripts** | Domain-separated `LETHE-TAP-v2` canonical transcript with length-prefixed fields; strict JSON decode; full-transcript challenge response `LETHE-RESPONSE-v2` binding the Tap1 hash, challenge, receiver id, receiver ring and session id. v1 and v2 signatures do not interchange. |
| **Key schedule / FSKE** | X25519 → HKDF-SHA256 gives `masterKey`, `manifestKey`, `receiptKey` under distinct v2 domains. Each 64 KiB chunk gets a per-chunk FSKE key `HKDF(master, sessionId, "LETHE:v2:FSKE" ‖ index ‖ totalChunks)`; deterministic nonce `sessionId[0..3] ‖ index ‖ 0`; 164-byte AAD binding session, sender pub, receiver pub, policy digest, filename hash, chunk index and total chunks. |
| **Authenticated manifest and receipt** | HMAC-SHA256 `manifestMac` under `manifestKey` over domain, session, size, chunk count and ciphertext digest; receipt MAC under `receiptKey`. Both verified constant-time before plaintext is released. |
| **PCCP v2** | Signed policy envelope with `policy_digest` (bound into every frame AAD), session binding, time-lock (`not_before`), expiry (`expires_at`), multi-policy recipient selection, cryptographic `recipient_pub` (hex device key or `"*"`), and destruction mode. `enforcePolicy` rejects a `policy_digest` that does not match the signed policy set. |
| **TERA** | Tamper-Evident Ring Attestation: a second NDEF MIME record (`application/vnd.lethe.tera`, 105 bytes) on the same NTAG215 tag, signed by the ring's device key, carrying a monotonic counter. Owner self-attest increments it; peer pin rejects a counter lower than the last seen for that ring. |
| **Measured AOTBC (mandatory)** | Admission score recomputed from real tap duration, accelerometer motion variance, retries and TERA attestation; fails closed below 0.70; never an HKDF input. **v2 requires `meta.aotbc` on every tap** — there is no legacy `trust_score`-only path; `trust_score` must be in [0, 1] and equal the recomputed score (missing/weak fails closed). The product flow measures these inputs on the NFC peer-ring read; no caller-supplied score or clock-skew knob. |
| **CoRDe (single designated decoy)** | Coercion-Resistant Decryption: PBKDF2-HMAC-SHA256 real and duress PIN verifiers (disabled by default, constant-work classification, corrupt state fails closed locked). Real PIN unlocks the vault; duress PIN calls `destroyAllExceptDecoy(decoyId)` (destroys every other package KeySlot and sweeps orphan slot files, each confirmed) and shows only the single pre-designated decoy package. `markDecoy` enforces the single-decoy invariant; `destroyAllRealKeys` is deprecated. |
| **Pre-accept GCM verification** | Receiver stages ciphertext, checks size, digest, manifest MAC, envelope signature, peer ring pin, recipient pub, session and policy, then verifies **every GCM tag with a discard sink before sending the authenticated receipt** or accepting into the vault. Time-locked policies (`not_before` in the future) are accepted and staged at receipt; the lock is enforced at view time (`policy not yet valid (time-locked)`) without consuming or destroying the slot. |
| **Seed hygiene** | The vector-fixture issuer (`8df43a26…7060e2` / pub `98e5a656…0c8642`) is distinct from the debug factory issuer (`5e1f6b2a…abcdef` / pub `95543b1e…e8dd416`). The debug factory seed lives only in the debug BuildConfig (and therefore in the debug DEX, expected for a factory build). The **release APK contains no factory seed hex or raw bytes**; its assets contain only the vector-fixture issuer seed in the committed vectors. |
| **Hardware-only flow** | The only product flow is two phones + two NTAG215 rings: NFC ring+TERA pin with measured AOTBC, Wi-Fi Direct or manual-IP TCP, signed v2 taps, envelope + FSKE flight, receiver vault acceptance, one-view erasure, CoRDe PIN gate. Single-phone simulation, virtual peer and the paste-ring fallback are removed; `CeremonyScreen.kt` and `domain/CeremonyRunner.kt` are deleted. |

Full wire specification: [docs/PROTOCOL_V2.md](docs/PROTOCOL_V2.md). Security analysis and claim ledger: [docs/SECURITY_V2.md](docs/SECURITY_V2.md).

---

## Architecture map

```
app/src/main/java/com/projectlethe/app/
  core/        v1 legacy protocol core (reference/regression only; v1 wire formats preserved)
  core/v2/     V2, TapV2, KeysV2, HandshakeV2, PolicyV2, TransferV2, TeraV2, CoRDe
  data/        PocIssuer (factory/verifier split), RingStore, NfcRing (ring + TERA NDEF),
               TeraStore, AotbcCollector, CoRDeStore, VaultStoreV2, SealedKeySlotStore,
               IdentityStore, KeystoreCrypto, VaultStore (v1 legacy), DevLog, DevSettings
  link/        FrameChannel, PeerLink, WifiDirectManager, RealSessionV2 (+ v1 RealSession legacy)
  domain/      empty (CeremonyRunner removed with the single-phone simulation)
  ui/          Compose UI: LetheRoot, LetheViewModel, LetheUiState, Home, Transfer, Nfc,
               Vault/Package, Device, Settings, Dev, OpenOutcome, Components, UiFormat
  selftest/    ProtocolSelfTestV2 (22 invariants), ProtocolAttackBatteryV2 (30 attacks),
               V2VectorChecks (14 vector groups); v1 selftest batteries retained
  app/src/test/java/com/projectlethe/app/
               V2ProtocolTest (58), V2SelfTestTest (3), RealSessionV2Test (10),
               DataV2Test (7), CoreProtocolTest (4, v1), RealSessionTest (3, v1)
  app/src/androidTest/java/com/projectlethe/app/
               V2DataInstrumentationTest (7), VaultV2IntegrationTest (15),
               TwoPhoneLoopbackV2Test (1); v1 KeystoreIntegrationTest (4),
               VaultIntegrationTest (11), TwoPhoneLoopbackTest (1) — 39 methods, all pass on API 34 emulator
tools/         issuer_cli.py, reference_v2.py, check_v2_reference.py, generate_v2_vectors.py,
               vectors/lethe_v2_vectors.json, v1 vector tools
docs/          PROTOCOL_V2, SECURITY_V2, THREAT_MODEL_V2, ARCHITECTURE_V2, TESTING, STATUS,
               CHANGELOG_V2, HARDWARE_TEST_GUIDE, EVALUATION_PLAN_V2, TAMARIN_PLAN_V2,
               PAPER_NOTES_V2, PATENT_DISCLOSURE_V2, test-results/, plus v1 historical docs
```

See [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md) for responsibilities, data flow and trust boundaries.

### What the screens do (v2 UI)

- **Home:** "Send to the other phone", "Receive from the other phone", "Open the vault", device card (ring attested, TERA counter, security level), protocol strip, recent packages, claim card. No single-phone demo.
- **Device & ring:** issuer mode (Factory provisioning enabled / Verifier-only), identity and ring + TERA details, "Write ring + TERA to NFC tag", "Read & verify ring (TERA)", "Attest ring (TERA increment)", "Import ring image" (always available), factory-only "Provision a new ring for this key", "Rotate device identity & ring".
- **Two-phone transfer:** role Send/Receive; "Read the other phone's ring (NFC)" (mode `READ_PEER`, measured AOTBC + TERA pin); sender payload + policy (Allowed views 1/2/3/5, Expiry Never/1 hour/24 hours/7 days, Time-lock · Not before None/+1 min/+5 min/+30 min, policy note, advanced multi-policy recipient public keys); peer link Wi-Fi Direct ("Host", "Find host phone", "Connect to …") or Manual IP / hotspot ("Host: start listening", "Joiner: connect", Host IP + Port 8988); status card with "Pre-accept verified", "Accept into this phone's vault", "Open received package in the vault", "Discard received package".
- **Vault / Package (privacy pass):** **Vault locked** gate ("Enter PIN to unlock vault" + "Unlock") with no package list rendered while locked; unlocked vault shows a "Lock vault" text button when the lock is enabled. Package cards show status, policy-count, "Time-locked" and "Key destroyed" chips — **no decoy/duress indicators**. Package detail has PCCP v2 verification chips, policy fields, KeySlot view button ("Take the permitted view (N left)", "Attempt access (time-locked)", "Attempt access (key destroyed)", "Attempt access again", …), "View granted" / "Key destroyed" outcome, "Ciphertext remains", "Signed PCCP v2 envelope" (Show/Hide JSON), "Delete package". No package-detail decoy marking.
- **Settings (privacy pass + R1):** device name; when CoRDe is disabled: **CoRDe · duress PIN + pre-designated decoy** card with "Reserved decoy package" chips, "Real PIN", "Duress PIN (must differ)", "Enable CoRDe" (PIN fields use `remember`, not `rememberSaveable`); when enabled: neutral **Vault lock** card with "Vault lock active" chip, "Lock vault", "Disable lock" — dialog "Disable vault lock?" has a **Current PIN** field (`remember` state) and **Disable**; only the current real PIN removes the lock (duress/wrong PIN → "Incorrect PIN", lock stays enabled). No decoy/duress indicators. Developer mode switch; "Clear decrypted cache copies", "Clear audit log"; claim ledger; links. Footer corrected: INTERNET is used only for local TCP peer sockets; no server, cloud or analytics.
- **Developer (when enabled):** v2 suites ("v2 invariants (22)", "v2 attack battery (30)", "v2 Python vectors (14)"), AOTBC/TERA/policy notes, v2 file-flight benchmark ("Run 4 sizes"), audit log ("Copy"/"Clear"). The v1 reference suites (15/15/8) are shown only in factory/debug builds; they are hidden in verifier/release builds because v1 selftests require factory ring provisioning.

---

## Build from source

Requirements: **JDK 17 or 21**, Android SDK platform 34 and build-tools 34.0.0, Python 3.11+ with `cryptography` for the vector harness. The Gradle wrapper is committed (Gradle 8.7); AGP 8.5.2, Kotlin 2.0.21, Compose BOM 2024.10.01, BouncyCastle 1.78.1, minSdk 26, compile/target SDK 34.

From `android/` (Windows `gradlew.bat`, macOS/Linux `./gradlew`):

```powershell
# Debug build: factory-enabled (test issuer seed compiled in) — use this for two-phone testing
.\gradlew.bat :app:assembleDebug
# -> app/build/outputs/apk/debug/app-debug.apk

# Release build: verifier-only (no issuer private key/seed) — debug-signed for POC installation
.\gradlew.bat :app:assembleRelease
# -> app/build/outputs/apk/release/app-release.apk

# JVM unit tests (v2 core, v2 self-tests, real v2 session, data, v1 legacy)
.\gradlew.bat :app:testDebugUnitTest

# Lint
.\gradlew.bat :app:lintDebug

# Compile instrumentation tests (no device needed)
.\gradlew.bat :app:compileDebugAndroidTestKotlin
# Run instrumentation tests (requires a connected device/emulator)
.\gradlew.bat :app:connectedDebugAndroidTest

# Python v2 reference + vectors
python tools/check_v2_reference.py
python tools/generate_v2_vectors.py
```

**Signing note:** both APKs are signed with the Android debug key so they install on test devices. This is a research proof, not a production signing chain. The release build is *not* a production release key; it is verifier-only for issuer custody.

**Build artefacts (2027-01-01):**

| APK | Size | SHA-256 |
|---|---|---|
| `app/build/outputs/apk/debug/app-debug.apk` | 21,045,844 bytes | `228C47027C9A1A5A8AFA81FD4B7833458E684464ED6897AADB2A177CD581BAA2` |
| `app/build/outputs/apk/release/app-release.apk` | 14,864,387 bytes | `A56C31BF6ED88A7775406D082A90EC3C05BF5F98A2A3C33E4CE39B7DC2D4356C` |

These are the final builds after the security remediation, UI privacy pass and R1 fix. **Seed scan (final release APK, hits=[]):** the release APK entries contain **no factory seed hex or raw bytes**; the release assets vector file contains only the vector-fixture issuer seed (`8df43a26…7060e2`), not the factory seed (`5e1f6b2a…abcdef`). The debug APK contains the factory seed in its DEX (expected for a debug factory build).

### Install

```powershell
adb install -r app/build/outputs/apk/debug/app-debug.apk
# or, for the verifier-only build:
adb install -r app/build/outputs/apk/release/app-release.apk
```

Android 8.0+ (API 26+), NFC and Wi-Fi required for the product flow.

---

## Quick two-phone flow (hardware-only)

Full zero-brainer steps, exact button labels, troubleshooting and acceptance checklist: **[docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md)**.

1. **Both phones (debug factory build):** first launch creates the Ed25519 device identity and auto-provisions a 128-byte issuer-attested ring. On **Device**, tap **Write ring + TERA to NFC tag** and hold that phone's NTAG215 ring until read-back is verified (writes ring 128 B + TERA 105 B, counter 0). Label rings A and B. Tap **Attest ring (TERA increment)** once to see the counter increment.
2. **Both phones:** Home → **Send to the other phone** (phone A) and **Receive from the other phone** (phone B). Grant Wi-Fi/location permissions when prompted.
3. **Phone A:** pick the file and policy (Allowed views, Expiry, optional Time-lock · Not before, optional advanced multi-policy recipient public key). Defaults are one view, no expiry, no time-lock.
4. **Both phones:** tap **Read the other phone's ring (NFC)** and hold the *other* phone's ring steadily to the NFC antenna. The app verifies issuer + TERA, rejects rollback, measures AOTBC (tap duration, accelerometer motion variance, retries), and pins the peer ring.
5. **Choose a link:** **Wi-Fi Direct** (A: Host; B: Find host phone → Connect to …) or **Manual IP / hotspot** (same Wi-Fi; A: Host: start listening shows its IP; B: enters IP, port `8988`, Joiner: connect).
6. Handshake runs Tap1/Tap2 v2 over the untrusted TCP link. If AOTBC < 0.70 (for example many failed reads while moving) the receiver fails closed.
7. Receiver sees **Pre-accept verified** (envelope signature + sender pin + manifest MAC + ciphertext digest + every GCM tag via discard-sink pass). Tap **Accept into this phone's vault**.
8. Open the package once in **Vault**: tap **Take the permitted view (1 left)**. The plaintext is shown and the per-package AndroidKeyStore wrapping key is destroyed immediately on the final permitted view ("Key destroyed"). The button becomes **Attempt access again**; tapping it returns **“Access denied. Cryptographic key has been destroyed.”** Ciphertext remains on disk as noise; plaintext cache copies are cleared on process start, from Settings ("Clear decrypted cache copies"), or on delete.
9. **CoRDe:** with two packages in the vault, open **Settings → CoRDe · duress PIN + pre-designated decoy**, select the **Reserved decoy package** chip, set a **Real PIN** and a **Duress PIN (must differ)**, and tap **Enable CoRDe** (vault locks immediately; Settings switches to the neutral **Vault lock** card). In the **Vault** tab, enter a PIN in **Enter PIN to unlock vault** and tap **Unlock**: the real PIN shows the full vault; the duress PIN destroys every other package key (confirmed, plus orphan slot sweep) and shows only the single reserved package, with the same neutral "Vault unlocked" notice and no decoy/duress indicators. Disabling the lock (**Settings → Disable lock → Current PIN → Disable**) requires the current real PIN; the duress or a wrong PIN is rejected "Incorrect PIN" without disabling or unlocking.

The ring is the out-of-band identity pin; the TCP link is untrusted. The file bytes never travel over NFC, and the session key is never sent over the link.

---

## Factory issuer CLI

`tools/issuer_cli.py` models the offline factory trust split. Verifier builds pin only the public key; the factory holds the Ed25519 private seed offline.

```powershell
# 1. Generate a fresh issuer keypair offline (issuer.key + issuer.pub)
python tools/issuer_cli.py init --out factory_keys

# 2. Print the public key for a private key file
python tools/issuer_cli.py pub --key factory_keys/issuer.key

# 3. Build a device provisioning request (owner id optional; random 16 bytes if omitted)
python tools/issuer_cli.py request --device-pub <64-hex-device-pub> --recovery-code <code>

# 4. Sign a provisioning request into a 128-byte ring image
python tools/issuer_cli.py provision --key factory_keys/issuer.key `
  --device-pub <64-hex-device-pub> --recovery-code <code> --out ring.hex

# 5. Verify a ring image against an issuer public key
python tools/issuer_cli.py verify --pub <64-hex-issuer-pub> --ring-file ring.hex
```

The debug factory key in `tools/factory_test_key.json` (seed `5e1f…cdef`, public key `95543b1e…e8dd416`) is **documented test material, NOT a secret**. Both debug and release builds pin that public key; only debug builds compile the seed. Production would run `init` offline, ship only the new public key in verifier builds, and never commit the private seed. A release/verifier build cannot mint rings: on first launch it shows the recovery screen with an **Import ring image** field (and the Device screen always has the same import section); paste the factory-provisioned 128-byte ring image (256 hex or base64) and import it.

---

## Verification snapshot — 2027-01-01

All results below were produced from this tree on 2027-01-01. Evidence is archived under `android/docs/test-results/`:
`TEST-com.projectlethe.app.CoreProtocolTest.xml`, `TEST-com.projectlethe.app.DataV2Test.xml`, `TEST-com.projectlethe.app.RealSessionTest.xml`, `TEST-com.projectlethe.app.RealSessionV2Test.xml`, `TEST-com.projectlethe.app.V2ProtocolTest.xml`, `TEST-com.projectlethe.app.V2SelfTestTest.xml`, `TEST-smarterphone-test(AVD) - 14-_app-.xml` (instrumentation), `lint-debug.xml`, plus the older v1 files `jvm-core.xml`, `jvm-real-session.xml`, `android-instrumentation.xml`.

| Check | Result | Notes |
|---|---|---|
| JVM unit tests (`:app:testDebugUnitTest`) | **85/85 pass**, 0 failures / 0 errors / 0 skipped | 6 test classes; see breakdown below |
| — `V2ProtocolTest` | **58/58** | 26 `invariant*` + 32 `attack*` (including `attack32_policyDigestMismatchRejectedByAllEnforceOverloads`) |
| — `V2SelfTestTest` | **3/3 methods** | wraps `ProtocolSelfTestV2` **22/22**, `ProtocolAttackBatteryV2` **30/30**, `V2VectorChecks` **14/14** |
| — `RealSessionV2Test` | **10/10** | full send/receive, ring-pin rejection both ways, replay, tampered chunk, forged receipt, weak AOTBC, recipient/time-lock, meta mismatch |
| — `DataV2Test` | **7/7** | factory/verifier BuildConfig fields, issuer self-check, ring provision/verify, AOTBC variance |
| — `CoreProtocolTest` (v1 legacy) | **4/4** | 15/15 v1 invariants, 15/15 v1 attacks, 8/8 v1 vectors, failed-destruction retry |
| — `RealSessionTest` (v1 legacy) | **3/3** | v1 session, wrong ring pin both ways |
| Python v2 reference (`python tools/check_v2_reference.py`) | **33/33** | vector file 816,305 bytes, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`, identical in `tools/vectors/`, `app/src/main/assets/`, `app/src/test/resources/`. Vector-fixture issuer seed `8df43a26…7060e2` / pub `98e5a656…0c8642` is distinct from the debug factory issuer (`5e1f6b2a…abcdef` / pub `95543b1e…e8dd416`) |
| `:app:lintDebug` | **0 errors, 13 warnings** | report archived at `android/docs/test-results/lint-debug.xml` |
| `:app:assembleDebug` / `:app:assembleRelease` | **Built** | sizes and SHA-256 in the build artefacts table above |
| `:app:compileDebugAndroidTestKotlin` | **Success** | 39 instrumentation test methods compile |
| Android instrumentation (`connectedDebugAndroidTest`, `smarterphone-test(AVD) - 14`, API 34 emulator) | **39/39 pass**, 0 failures / 0 errors / 0 skipped (recorded before the UI-only R1 change) | v1 16: `KeystoreIntegrationTest` 4, `VaultIntegrationTest` 11, `TwoPhoneLoopbackTest` 1. v2 23: `V2DataInstrumentationTest` 7, `VaultV2IntegrationTest` 15, `TwoPhoneLoopbackV2Test` 1. XML archived at `docs/test-results/TEST-smarterphone-test(AVD) - 14-_app-.xml`. Covers Keystore identity/wrapping, v2 vault ingest/view/erasure/time-lock/tamper, single-decoy CoRDe destruction, CoRDe corrupt-state fail-closed, and a real socket loopback; emulator has no NFC and did not test Wi-Fi Direct. R1 is UI-only (disable requires current real PIN); instrumentation was not re-run after R1, while JVM 85/85, lint 0/13 and APK builds were re-verified |
| Release seed scan | **Pass (hits=[])** | Final release APK entries contain no factory seed hex or raw bytes; release assets vector file contains only the vector-fixture issuer seed, not the factory seed. Debug APK contains the factory seed in DEX (expected debug factory build) |
| Physical two-phone NFC + TERA + AOTBC + Wi-Fi Direct | **Pending** | Waiting on two NTAG215 rings + two phones; see [docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md) |

**Fixes landed during verification and remediation:** `VaultStoreV2` `createPackage`/`ingestReceivedPackage` enforce `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")` (only `masterKey` is stored in the KeySlot; `VaultV2IntegrationTest` fixture updated). Security remediation also made `meta.aotbc` mandatory in v2 taps (`trust_score` in [0, 1] and matching the recomputed score; missing/weak fails closed), enforced a single designated CoRDe decoy in `VaultStoreV2.markDecoy`, switched duress destruction to `destroyAllExceptDecoy(decoyId)` with an orphan-slot sweep (`destroyAllRealKeys` deprecated), kept time-locked packages acceptable at receipt but denied at view without consuming/destroying the slot, made CoRDe corrupt state fail closed locked and classify constant-work, and removed the factory seed from the release build. The wire format and Python vector results are unchanged (vector bundle SHA-256 above).

A passing deterministic battery is **not** “unhackable” and not a proof: it is scripted protocol-logic evidence.

---

## Hardware status

- **Implemented and wired in the UI:** NFC read/write of ring + TERA two-record NDEF (`READ_PEER`, `READ_VERIFY`, `WRITE_OWN`, `ATTEST_OWN`), TERA local counter store, accelerometer AOTBC collector on the peer read, CoRDe PIN vault gate and duress destruction/decoy view, `VaultStoreV2`, `RealSessionV2`, pre-accept GCM verification, factory/verifier split.
- **Validated on the API 34 emulator:** Keystore identity/wrapping, v2 vault ingest/view/one-view erasure/time-lock/tamper, single-decoy CoRDe destruction + orphan-slot sweep, CoRDe corrupt-state fail-closed, and a real socket loopback through `RealSessionV2` (39/39 instrumentation tests pass).
- **Not yet validated on physical hardware:** NTAG215 ring write/read-back, TERA increment/write/rollback, accelerometer motion variance on a real tap, Wi-Fi Direct group formation and transfer on two phones. Emulators have no NFC and did not test Wi-Fi Direct.
- **Next evidence:** follow [docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md) and return screenshots, audit logs and the completed acceptance checklist.

---

## Honest limits

- **No formal verification.** There is no Tamarin or other machine-checked model; `docs/TAMARIN_PLAN_V2.md` is a plan only. Deterministic tests and byte-identical vectors are engineering evidence, not proofs.
- **No post-quantum cryptography.** Ed25519, X25519, HKDF-SHA256, HMAC-SHA256 and AES-256-GCM are classical. “Harvest now, decrypt later” applies.
- **No physical flash sanitisation.** Erasure is crypto-erase style: deleting the non-exportable per-package AndroidKeyStore wrapping key and zeroing/unlinking the wrapped slot is the defensible step. NAND wear-levelling, filesystem journals, backups and plaintext already shown/exported are out of scope. No NIST SP 800-88 claim.
- **Device compromise and coercion.** Malware with app-process access, a rooted/instrumented runtime or a memory dump defeats the guarantees. CoRDe is procedural: a coerced user who enters the real PIN yields the real vault, and CoRDe is disabled by default until explicitly set up. The UI privacy pass hides decoy/duress indicators and shows no package list while locked, but app-private storage inspection or device compromise remains out of scope. A corrupt CoRDe state fails closed (vault stays locked).
- **AOTBC is an admission heuristic, not a relay-distance proof.** v2 requires `meta.aotbc` and the receiver recomputes the formula, checks `trust_score` is in [0, 1] and matches the score, and fails closed below 0.70 — but the four inputs are measured on the sender's own phone and signed into the tap, so this is not distance bounding. The score never enters HKDF.
- **TERA clone window.** TERA detects a stale or rolled-back tag copy at the next self-attestation or peer pin; a simultaneous clone made before the next increment is not distinguishable. It does not replace the device private key.
- **Classical key custody.** AndroidKeyStore Ed25519 may report `software` (the API 34 emulator did); no TEE/StrongBox claim. The per-package AES wrapping key's hardware level is not exposed by the public API. Wiping is best-effort at the JVM/Android level.
- **Debug factory seed is public.** The debug factory APK embeds the documented test issuer seed (and therefore can mint rings this POC accepts); the release verifier build is seed-free (no factory seed hex or raw bytes) but still trusts the documented test public key and can only import factory-provisioned rings. The committed vectors contain a separate vector-fixture issuer seed, not the factory seed. Not production factory custody.
- **Debug-signed release APK.** Install only on test devices.
- **No recovery flow, no QR taps, no side-channel analysis.** Out of scope for this proof.

---

## Documentation map

| Document | What it covers |
|---|---|
| [docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md) | Step-by-step two-phone + two-ring test with exact UI labels, troubleshooting, evidence capture, acceptance checklist |
| [docs/PROTOCOL_V2.md](docs/PROTOCOL_V2.md) | Normative v2 wire specification (taps, keys, FSKE flight, PCCP v2, TERA, CoRDe, link) |
| [docs/SECURITY_V2.md](docs/SECURITY_V2.md) | v2 assets, trust boundaries, threat model, per-property table, claim ledger, residuals |
| [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md) | Module map, responsibilities, data flow, trust boundaries |
| [docs/TESTING.md](docs/TESTING.md) | Exact commands, expected outputs, coverage notes, archived evidence paths |
| [docs/STATUS.md](docs/STATUS.md) | 2027-01-01 v2 status, shipped/checked table, deviations, next steps |
| [docs/CHANGELOG_V2.md](docs/CHANGELOG_V2.md) | v2.0.0 changes grouped by protocol/data/link/UI/tools/tests/docs |
| [docs/EVALUATION_PLAN_V2.md](docs/EVALUATION_PLAN_V2.md) | Paper-grade evaluation plan (H1a/H1b/H2/H3/H4/H5) |
| [docs/TAMARIN_PLAN_V2.md](docs/TAMARIN_PLAN_V2.md) | Planned formal model (not executed) |
| [docs/THREAT_MODEL_V2.md](docs/THREAT_MODEL_V2.md) · [docs/PAPER_NOTES_V2.md](docs/PAPER_NOTES_V2.md) · [docs/PATENT_DISCLOSURE_V2.md](docs/PATENT_DISCLOSURE_V2.md) | Supporting research notes |
| [docs/DEV_MODE.md](docs/DEV_MODE.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/PROTOCOL.md](docs/PROTOCOL.md) · [docs/SECURITY.md](docs/SECURITY.md) · [docs/TWO_PHONE_GUIDE.md](docs/TWO_PHONE_GUIDE.md) | v1 / v0.2.0 historical documentation, kept for traceability |

---

## Credits and scope

**Project_LETHE** and the paper/dossier are by Benedict Chacko and the Project_LETHE team; the protocol design, threat model and reference implementation are theirs. This repository is an independent Android research port built for the paper's evaluation and demonstration, not endorsed as production security by the original authors. Do not deploy it against real data.
