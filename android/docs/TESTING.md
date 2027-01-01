# Testing and verification — LETHE v2

Snapshot: **2027-01-01**, Android app `versionName 2.0.0` (`com.projectlethe.app`, versionCode 3). Commands assume the `android/` directory unless noted; the Gradle wrapper is committed (Gradle 8.7). All results below were run on the stated date unless marked **not run**. Physical NFC/TERA/AOTBC and Wi-Fi Direct tests are **pending** (see [HARDWARE_TEST_GUIDE.md](HARDWARE_TEST_GUIDE.md)).

**Evidence archived under `android/docs/test-results/`:** `TEST-com.projectlethe.app.V2ProtocolTest.xml`, `TEST-com.projectlethe.app.V2SelfTestTest.xml`, `TEST-com.projectlethe.app.RealSessionV2Test.xml`, `TEST-com.projectlethe.app.DataV2Test.xml`, `TEST-com.projectlethe.app.CoreProtocolTest.xml`, `TEST-com.projectlethe.app.RealSessionTest.xml`, `TEST-smarterphone-test(AVD) - 14-_app-.xml` (instrumentation), `lint-debug.xml`, plus the older v1 files `jvm-core.xml`, `jvm-real-session.xml`, `android-instrumentation.xml`.

## 1. Environment

| Component | Version / detail |
|---|---|
| OS | Windows 11 (host), PowerShell (CI uses `ubuntu-latest`) |
| JDK | 17 or 21 required (`jvmTarget = 17`); CI uses Eclipse Temurin 21 |
| Gradle wrapper | 8.7 |
| Android Gradle Plugin | 8.5.2 |
| Kotlin / Compose plugin | 2.0.21 |
| Compose BOM | 2024.10.01, Material 3 |
| BouncyCastle | `bcprov-jdk18on` 1.78.1 |
| Android SDK | compile/target 34, build-tools 34.0.0, minSdk 26 |
| Python | 3.11+ (harness re-run with 3.11.9); `cryptography` 51.0.1 |
| Vector file | `tools/vectors/lethe_v2_vectors.json`, 816,305 bytes, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea` |
| Vector-fixture issuer | seed `8df43a263d7e2b71538b3819041e9dd74930b595aba24406901355e03f7060e2` / pub `98e5a656bd340e693042c15fc61593c931e2cf3c1f910b275a2e20b1f90c8642` (distinct from the debug factory issuer) |
| Debug factory issuer (debug BuildConfig only) | seed `5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef` / pub `95543b1eac77561e58ce8a29290769bcc94342589cdc50acd7de7d733e8dd416` |

## 2. Python v2 reference and vectors

Run from `android/` (or from the repo root as `python android/tools/...`; the scripts resolve their own paths).

```powershell
python tools/check_v2_reference.py
```

Expected output (first lines, then one `[ok]` per check):

```
LETHE v2 reference self-check
  python:       3.11.9 (...)
  cryptography: 51.0.1
  vectors:      ...\tools\vectors\lethe_v2_vectors.json (816305 bytes, sha256=4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea)
[ok] vector schema and top-level keys
...
[ok] end-to-end sender/receiver handshake and flight

33 passed, 0 failed
```

Exit code 0 only if all 33 pass. The checks cover: vector schema/copies/determinism, test issuer + ring attestation, identity binding, AOTBC formula and negatives, Tap1/Tap2 canonical bytes/signature/audit/strict decode, X25519 + session key schedule, FSKE chunk keys, flight frames/AAD/manifest/receipt MACs and negative cases (wrong AAD, reorder, truncation/trailing bytes, wrong key/tamper), PCCP signature/policy edit/recipient/session/time-lock/expiry/multi-policy/invalid fields, TERA layout/self-attest/rollback/peer pin, CoRDe classification, and an end-to-end sender/receiver handshake + flight.

**Vector determinism:**

```powershell
python tools/generate_v2_vectors.py
```

Expected: three `wrote ...` lines (for `tools/vectors/`, `app/src/main/assets/`, `app/src/test/resources/`) each with the same byte length and SHA-256:

```
wrote ...\tools\vectors\lethe_v2_vectors.json (816305 bytes, sha256=4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea)
wrote ...\app\src\main\assets\lethe_v2_vectors.json (816305 bytes, sha256=4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea)
wrote ...\app\src\test\resources\lethe_v2_vectors.json (816305 bytes, sha256=4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea)
```

Regeneration is byte-identical; the three copies must match. The vector-fixture issuer (seed `8df43a26…7060e2`, pub `98e5a656…0c8642`) is **distinct from the debug factory issuer** (`5e1f6b2a…abcdef` / pub `95543b1e…e8dd416`). The vector seed is public test fixture material committed in the vectors; the factory seed remains only in the debug BuildConfig. To check without overwriting the committed copies:

```powershell
python tools/generate_v2_vectors.py --output /tmp/lethe_v2_vectors.json
# then compare sha256/cmp against tools/vectors/lethe_v2_vectors.json
```

The v1 vector harness (`python tools/check_reference.py`, `tools/vectors/lethe_vectors.json`, 10/10 cross-checks + upstream 15/15) is retained for v1 regression and documented in the v0.2.0 history.

## 3. JVM unit tests

```powershell
.\gradlew.bat :app:testDebugUnitTest --console=plain
```

Expected: `BUILD SUCCESSFUL`. XML reports land in `app/build/test-results/testDebugUnitTest/`; the archived copies are `docs/test-results/TEST-com.projectlethe.app.*.xml`. Tests are pure-JVM (no emulator, no NFC, no Android Keystore).

**Result (2027-01-01): 85 tests, 85 passed, 0 failures, 0 errors, 0 skipped.**

| Test class | Tests | Checks | Result |
|---|---|---|---|
| `V2ProtocolTest` | 58 | 26 `invariant*` + 32 `attack*` (including `attack32_policyDigestMismatchRejectedByAllEnforceOverloads`) | **58/58** |
| `V2SelfTestTest` | 3 methods | wraps `ProtocolSelfTestV2` (22), `ProtocolAttackBatteryV2` (30), `V2VectorChecks` (14) | **22/22**, **30/30**, **14/14** |
| `RealSessionV2Test` | 10 | full v2 sender/receiver over in-memory framed channel; wrong ring pin both directions; replayed Tap1 across sessions; tampered chunk rejected before ACK + staged deleted; forged receipt MAC rejected; weak AOTBC fail-closed; wrong recipient pub; time-locked policy; FLIGHT_META display-name mismatch | **10/10** |
| `DataV2Test` | 7 | BuildConfig factory/verifier fields, pinned public key matches seed/constants, ring provisioning/verification, malformed/foreign ring rejection, accelerometer variance helper | **7/7** |
| `CoreProtocolTest` (v1 legacy) | 4 | 15/15 v1 invariants, 15/15 v1 attacks, 8/8 v1 vectors, failed-slot-destruction retry | **4/4** |
| `RealSessionTest` (v1 legacy) | 3 | v1 real session over framed channel, wrong-pin both directions | **3/3** |

Run a single class when iterating:

```powershell
.\gradlew.bat :app:testDebugUnitTest --tests "com.projectlethe.app.V2ProtocolTest" --console=plain
.\gradlew.bat :app:testDebugUnitTest --tests "com.projectlethe.app.V2SelfTestTest" --console=plain
```

The self-test / attack / vector suites live in `app/src/main/java/com/projectlethe/app/selftest/` and are shared with Developer mode on device, so the on-device Developer tab runs the same checks (JVM tests assert the counts).

## 4. Builds

```powershell
.\gradlew.bat :app:assembleDebug --console=plain
.\gradlew.bat :app:assembleRelease --console=plain
```

Expected: `BUILD SUCCESSFUL`.

| APK | Path | Size | SHA-256 (2027-01-01) |
|---|---|---|---|
| Debug (factory-enabled) | `app/build/outputs/apk/debug/app-debug.apk` | 21,045,844 bytes | `33F821232467D01745132A8539B1ED5546FF82A253107468C770A615AA6AB736` |
| Release (verifier-only, seed-free) | `app/build/outputs/apk/release/app-release.apk` | 14,864,391 bytes | `411642CC66E3AA6B9FEE88081E224C86DE2EB290A8A4C2F20ECD0D5F42DAAC15` |

These are the final builds after the instrumentation-driven vault fix (`VaultStoreV2` create/ingest enforce `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")`), the security remediation, the UI privacy pass and the R1 fix (disabling the vault lock requires the current real PIN). R1 is UI-only: the JVM suite (85/85), lint (0/13) and both APK builds were re-verified after R1; instrumentation was not re-run after R1 (recorded 39/39 before it).

**Release seed scan (verified on the final release APK, hits=[]):**

- Release APK entries contain **no factory seed hex (`5e1f6b2a…abcdef`) and no raw factory seed bytes**.
- Release `assets/lethe_v2_vectors.json` contains only the vector-fixture issuer seed (`8df43a26…7060e2`), **not** the factory seed.
- The debug APK contains the factory seed in its DEX — expected for a debug factory build that can provision rings locally.
- Reproduce by unzipping the release APK and scanning entries (including `classes*.dex` and `assets/`) for the factory seed hex and its 32 raw bytes; both scans return no match.

```powershell
# Sketch of the check (PowerShell; run from android/)
$apk = 'app/build/outputs/apk/release/app-release.apk'
$hex = '5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef'
# extract to a temp dir, then search text/binary entries for the hex string and raw bytes
```

- Debug: `LETHE_FACTORY_MODE=true`, documented test issuer seed compiled in, factory provisioning enabled.
- Release: `LETHE_FACTORY_MODE=false`, empty seed, verifier-only (imports factory-provisioned rings). Still **debug-signed** for POC installation (`signingConfig = debug`).

## 5. Lint

```powershell
.\gradlew.bat :app:lintDebug --console=plain
```

Result (2027-01-01): **0 errors, 13 warnings**. Report archived at `docs/test-results/lint-debug.xml` (Gradle report also at `app/build/reports/lint-results-debug.html`/`.xml`). The warnings are non-blocking lint warnings, not test failures.

## 6. Instrumentation tests (Android device/emulator)

Compile only (no device needed):

```powershell
.\gradlew.bat :app:compileDebugAndroidTestKotlin --console=plain
```

Result (2027-01-01): **BUILD SUCCESSFUL**.

Run on a connected device/emulator:

```powershell
.\gradlew.bat :app:connectedDebugAndroidTest --console=plain
```

**Result (2027-01-01): 39 tests, 39 passed, 0 failures, 0 errors, 0 skipped** on **`smarterphone-test(AVD) - 14`** (API 34 emulator). Archived report: `docs/test-results/TEST-smarterphone-test(AVD) - 14-_app-.xml`. **Timing note:** this run was recorded before the UI-only R1 fix (Settings disable requires the current real PIN). R1 changed UI/ViewModel wiring only; after R1 the JVM suite (85/85), `lintDebug` (0/13) and `assembleDebug`/`assembleRelease` were re-verified, but instrumentation was **not re-run**. Do not describe the 39/39 result as post-R1.

| Class | Methods | Coverage | Result |
|---|---|---|---|
| `V2DataInstrumentationTest` | 7 | v2 data layer on-device: `RingStore` import/auto-provision, `TeraStore` counters, `AotbcCollector` measure, `CoRDeStore` setup/classify/persist/disable, and `cordeCorruptStateFailsClosedAndCannotUnlock` | **7/7** |
| `VaultV2IntegrationTest` | 15 | `VaultStoreV2` ingest/view/one- and two-view erasure, expiry, time-lock (denies without consuming/destroying slot), tamper (envelope/manifest/digest/MAC/peer/ciphertext), wrong viewer/recipient, delete, cache cleanup, single-decoy enforcement (`markDecoyEnforcesSingleDesignatedDecoy`), `decoyPackageSurvivesDestroyAllExceptDecoy`, failed duress destruction retry | **15/15** |
| `TwoPhoneLoopbackV2Test` | 1 | real socket loopback through `RealSessionV2` + v2 vault one-view erasure | **1/1** |
| `KeystoreIntegrationTest` (v1) | 4 | Keystore AES wrapping / Ed25519 identity / persistence / no silent rotation | **4/4** |
| `VaultIntegrationTest` (v1) | 11 | v1 vault paths (legacy) | **11/11** |
| `TwoPhoneLoopbackTest` (v1) | 1 | v1 socket loopback (legacy) | **1/1** |
| **Total** | **39** | v1 16 + v2 23 | **39/39** |

**Fixes landed during this instrumentation run and the security remediation:** `VaultStoreV2` `createPackage` and `ingestReceivedPackage` enforce that the supplied `manifestKey` equals `HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")` (only `masterKey` is stored in the KeySlot); the `VaultV2IntegrationTest` fixture was updated and the emulator run passes. `VaultStoreV2.markDecoy` enforces a single designated decoy and duress destruction uses `destroyAllExceptDecoy(decoyId)` with an orphan-slot sweep (`destroyAllRealKeys` deprecated). `V2DataInstrumentationTest` grew by the CoRDe corrupt-state fail-closed test and `VaultV2IntegrationTest` by the single-decoy enforcement test. JVM/Python results and the vector hash are unchanged; both APKs were rebuilt after the remediation (hashes in §4).

The emulator covered Keystore, the v2 vault and loopback TCP. It has no NFC, and Wi-Fi Direct group formation was not exercised; physical NFC/TERA/AOTBC and two-phone Wi-Fi Direct/manual-IP validation remain for the hardware run (see [HARDWARE_TEST_GUIDE.md](HARDWARE_TEST_GUIDE.md)). The older v1 instrumentation archive (`docs/test-results/android-instrumentation.xml`, 16/16, 31 Dec 2026) is retained for history.

## 7. Coverage notes

- **Unit (JVM):** protocol logic, byte formats, vectors, adversarial battery, session state machine over an in-memory channel, data-layer BuildConfig/factory checks, v1 legacy regression. No Android framework, no real sockets, no NFC, no Keystore.
- **Instrumentation (run on API 34 emulator, 39/39):** AndroidKeyStore identity/wrapping, `VaultStoreV2` (ingest, policy enforcement, one/two-view erasure, expiry, time-lock, tamper, slot preservation, cache cleanup, single-decoy enforcement, `destroyAllExceptDecoy` + orphan sweep), v2 data stores/collector, CoRDe corrupt-state fail-closed, and a real socket loopback session.
- **Security remediation verified by tests:** mandatory `meta.aotbc` (no trust_score-only path; `trust_score` in [0,1] matching recomputed score; missing/weak fails closed), single designated CoRDe decoy, `destroyAllExceptDecoy` with orphan slot sweep, time-lock accepted at receipt but denied at view without consuming/destroying the slot, CoRDe corrupt-state fail-closed + constant-work classification, release seed-free scan, UI privacy (verified by code review; UI tests are manual/hardware). R1 (disable requires current real PIN; duress/wrong PIN rejected) is verified by code review + JVM/lint/build re-run, not by instrumentation re-run.
- **Manual hardware (pending):** physical NTAG215 ring + TERA write/attest/read, accelerometer AOTBC capture, Wi-Fi Direct group formation, two-phone transfer, CoRDe PIN/decoy on device — see [HARDWARE_TEST_GUIDE.md](HARDWARE_TEST_GUIDE.md).
- **Not covered by any automated test:** RF/NFC radio reliability, torn writes/tag endurance, physical flash remnants, side channels, real coercion, production issuer custody.

## 8. Archived-output guidance

The 2027-01-01 evidence is committed under `android/docs/test-results/`:

```
TEST-com.projectlethe.app.V2ProtocolTest.xml      (58 tests)
TEST-com.projectlethe.app.V2SelfTestTest.xml      (3 methods; 22/22, 30/30, 14/14)
TEST-com.projectlethe.app.RealSessionV2Test.xml   (10 tests)
TEST-com.projectlethe.app.DataV2Test.xml          (7 tests)
TEST-com.projectlethe.app.CoreProtocolTest.xml    (4 tests, v1 legacy)
TEST-com.projectlethe.app.RealSessionTest.xml     (3 tests, v1 legacy)
TEST-smarterphone-test(AVD) - 14-_app-.xml   (39 instrumentation tests, API 34 emulator)
lint-debug.xml                               (0 errors, 13 warnings)
jvm-core.xml, jvm-real-session.xml, android-instrumentation.xml  (older v1 archives)
```

To refresh after a code change:

```powershell
# From android/ after running the tests
Copy-Item app\build\test-results\testDebugUnitTest\TEST-*.xml docs\test-results\
# instrumentation XML (connected test results):
Copy-Item "app\build\outputs\androidTest-results\connected\**\*.xml" docs\test-results\
Copy-Item app\build\reports\lint-results-debug.xml docs\test-results\lint-debug.xml
python tools\check_v2_reference.py | Tee-Object docs\test-results\v2-python.txt
Get-FileHash tools\vectors\lethe_v2_vectors.json -Algorithm SHA256 | Out-File docs\test-results\v2-vectors.sha256.txt
```

Record with every archived run: date/time UTC, git commit, JDK version, Python + `cryptography` version, OS, app `versionName`, and the exact command. Do not edit XML/log outputs after capture. For the hardware run, archive the completed acceptance checklist, audit logs (`no_backup/audit.log`), screenshots and logcat under `docs/eval/raw/` (create with a README describing build + procedure) per [EVALUATION_PLAN_V2.md](EVALUATION_PLAN_V2.md). The old v1 instrumentation archive (`android-instrumentation.xml`) is kept for history; do not overwrite it with the v2 run.

**Honesty note:** deterministic test batteries and byte-identical vectors are engineering evidence, not a security proof. Report counts as “N/N scripted checks passed”, never as “unhackable” or “formally verified”.
