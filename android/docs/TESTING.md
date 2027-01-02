# Testing and evidence — LETHE v2 (final audit-remediated snapshot)

Snapshot: **2027-01-02**, app `com.projectlethe.app`, `versionName 2.0.0` (versionCode 3). All numbers below were produced on the final tree after the audit and SRS/SDD/Report remediation pass. See [STATUS.md](STATUS.md) for the authoritative implemented-vs-limits summary and [AUDIT_SUMMARY_V2.md](AUDIT_SUMMARY_V2.md) for the audit verdict.

**Honesty note:** deterministic vectors and scripted batteries are engineering evidence, not a security proof. They validate byte-level conformance and specific negative cases; they do not establish the security properties, physical/hardware behaviour, or novelty. The adversarial audit reports are kept unchanged as evidence.

## 1. Final verification summary

| Check | Command (from `android/` unless noted) | Final result |
|---|---|---|
| Android JVM tests | `gradlew.bat :app:testDebugUnitTest --console=plain` | **146/146 passed**, 15 suites |
| Android instrumentation | `gradlew.bat :app:connectedDebugAndroidTest --console=plain` | **63/63 passed** on API 34 emulator `smarterphone-test(AVD) - 14` |
| Android lint | `gradlew.bat :app:lintDebug --console=plain` | **0 errors, 15 warnings** |
| Builds | `gradlew.bat :app:assembleDebug :app:assembleRelease :app:compileDebugAndroidTestKotlin --console=plain` | **BUILD SUCCESSFUL** |
| Python v2 reference | `python tools/check_v2_reference.py` | **33/33 passed** |
| Python v3 reference | `python tools/check_v3_reference.py` | **10/10 passed** |
| Revocation/recovery tool tests | `python tools/test_revocation.py` | **130/130 passed** |
| Root legacy v1 tests | from repo root: `python lethe_self_test.py`, `python lethe_attacks.py`, `python self_test.py`, `python attacks.py` | **15/15**, **15/15**, **pass**, **pass** |

Environment: JDK 21, Python 3.11.9 with `cryptography` 51.0.1, Android SDK 34. (`JAVA_HOME=C:\Users\bened\.gradle\jdks\eclipse_adoptium-21-amd64-windows.2` on the build host; any JDK 21 works.)

CI (`.github/workflows/ci.yml`) runs Python v2, v3 and revocation checks, deterministic v2/v3 vector regeneration comparisons, legacy root v1 tests, Android JVM tests, and debug/release builds. CI does not run instrumentation (no emulator) or physical hardware tests.

## 2. JVM unit tests (146 tests, 15 suites)

| Suite | Tests |
|---|---|
| `CoreProtocolTest` (v1 legacy) | 4 |
| `RealSessionTest` (v1 legacy) | 3 |
| `V2ProtocolTest` | 61 |
| `V2SelfTestTest` (exact assertions: 22 invariants / 30 attacks / 14 vector checks) | 3 |
| `DataV2Test` | 7 |
| `RealSessionV2Test` | 11 |
| `UiStateTest` | 5 |
| `HardwarePolicyTest` | 7 |
| `V3ProtocolTest` | 9 |
| `V3SelfTestTest` (v3 vector checks incl. extra/TERA/revocation) | 2 |
| `V3ExtraTeraTest` | 6 |
| `TeraTapBindingTest` | 6 |
| `RevocationV3Test` | 7 |
| `ReplayHardeningTest` | 4 |
| `RealSessionV3ExtraTeraTest` | 11 |

JVM coverage includes: byte formats/vectors, strict parsing, adverse protocol attacks, in-memory session paths (v2 and v3), weak-tap signed extra round (both directions, valid/tamper/replay/stale/wrong ring/stripping), per-tap TERA binding and monotonic counter checks, replay cache freshness/fail-closed behaviour, Kotlin revocation parsing/signing/epoch/fork checks, hardware policy helpers, and UI visibility state. No Android framework, real sockets, NFC, Keystore or Compose UI in JVM tests.

## 3. Android instrumentation tests (63 tests on API 34 emulator)

| Suite | Tests |
|---|---|
| `KeystoreIntegrationTest` | 4 |
| `V2DataInstrumentationTest` | 8 |
| `VaultV2IntegrationTest` | 16 |
| `VaultV3IntegrationTest` | 5 |
| `VaultCoRDeIntegrationTest` | 6 |
| `VaultIntegrationTest` (v1 legacy) | 11 |
| `TwoPhoneLoopbackTest` (v1 legacy) | 1 |
| `TwoPhoneLoopbackV2Test` | 1 |
| `HardwarePolicyInstrumentationTest` | 4 |
| `ReplayStoreInstrumentationTest` | 3 |
| `RevocationStoreInstrumentationTest` | 4 |

Coverage includes Keystore identity/wrapping, v2/v3 vault lifecycle and policy enforcement, orphan-slot sweep, TERA interrupted-attestation repair, decoy validation and auto-open sequence, revocation store persistence/rejection/fail-closed, replay store, hardware policy debug path, v3 vault integration, and loopback TCP. **Not covered:** NFC, Wi-Fi Direct, StrongBox/TEE hardware, BiometricPrompt UI flow, Compose rendering, physical two-phone transfer.

## 4. Vectors and deterministic generation

| Vector file | Size | SHA-256 |
|---|---|---|
| `tools/vectors/lethe_v2_vectors.json` (unchanged from audited baseline) | 816,305 B | `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea` |
| `tools/vectors/lethe_v3_vectors.json` (new: FSKE ratchet, weak-tap extra round, per-tap TERA taps, revocation vector) | 839,547 B | `97436a83ea42f1cc0b5156b0eb16a77aa2e7975ecf53d74b4c4a9a6243f44e06` |

Both files exist byte-identically in three places: `tools/vectors/`, `app/src/main/assets/`, `app/src/test/resources/`.

Regeneration must reproduce the same hashes:

```powershell
python tools/generate_v2_vectors.py
python tools/generate_v3_vectors.py
Get-FileHash tools\vectors\lethe_v2_vectors.json,app\src\main\assets\lethe_v2_vectors.json,app\src\test\resources\lethe_v2_vectors.json -Algorithm SHA256
Get-FileHash tools\vectors\lethe_v3_vectors.json,app\src\main\assets\lethe_v3_vectors.json,app\src\test\resources\lethe_v3_vectors.json -Algorithm SHA256
```

Test-only keys:
- **Debug factory issuer:** seed `5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef`, public key `95543b1eac77561e58ce8a29290769bcc94342589cdc50acd7de7d733e8dd416` (debug BuildConfig only; release build guard rejects this key as release trust anchor).
- **Release default issuer public anchor:** `8fe343fc426934419e3f4e739278fd2826848b227dd5400ba888190d4cb09f44`; its private seed was discarded and is not stored. Override with `-PletheReleaseIssuerPub=<64 hex>` or `LETHE_RELEASE_ISSUER_PUB`.
- **Vector-fixture seeds** in v1/v2/v3 vector files remain public non-production fixture material; they are not pinned issuer keys.
- Root v1 legacy fixture `lethe/issuer.key` + matching `lethe/issuer.pub` is a committed non-production deterministic test issuer (`SHA-256("LETHE Python reference NON-PRODUCTION test issuer fixture v1")`); `lethe/ring.py` fails closed on missing/mismatched key or overwrite. Root v1 tests pass 15/15, 15/15, and root self-test/attacks pass in a fresh copy.

Python reference coverage:
- v2 (33 checks): vector schema/copies/determinism, issuer/ring/identity, AOTBC formula/negatives, Tap1/Tap2, X25519/key schedule/chunks/frames/manifest/receipt, PCCP, TERA, CoRDe, end-to-end.
- v3 (10 checks): Fske ratchet schedule/keys/frames/vectors, weak-tap signed extra round (both directions, key binding, stripping/negatives), per-tap TERA, revocation vector/signature/update policy.
- revocation (130 checks): signed list format/signature/order/duplicates, epoch/rollback/fork, CLI init/request/provision/verify/revoke/recover/verify-revocations/show-revocations, recovery binding.
- Caveat: the Python harnesses partly share reference code with generation (self-referential); independent Kotlin vector checks and the Python revocation test suite provide cross-implementation anchors.

## 5. APK hashes and release seed scan

| Artifact | Size | SHA-256 |
|---|---|---|
| `android/app/build/outputs/apk/debug/app-debug.apk` (published as `Lethe-Android-2.0.0-debug-factory.apk`) | 26,316,949 B | `088EA18176D3CDC0C3D2A652C6E811A968CDCF0D117638B8A8E22E5B50674F3C` |
| `android/app/build/outputs/apk/release/app-release.apk` (published as `Lethe-Android-2.0.0-release-verifier.apk`) | 16,355,552 B | `B81F45A417C6184EC325C710C15EE6815FDD4EACF8E32DEE9E8AB00D76B1DBD1` |

Release APK scan (zip members + raw bytes):
- debug factory seed hex and raw bytes: **absent**;
- debug test issuer public key hex and raw bytes: **absent**;
- release issuer public key hex: **present** in DEX (expected public trust anchor);
- release issuer public key raw bytes: absent;
- public vector-fixture files remain in release assets (non-secret test material; not pinned issuer keys).

Release APK is still debug-signed for installation convenience, not production release signing. Fresh-install release verification requires importing a ring provisioned by the offline authority matching the pinned release issuer key; the default anchor has no corresponding private key in existence by design.

## 6. Lint

`gradlew.bat :app:lintDebug` → **0 errors, 15 warnings**. Report: `app/build/reports/lint-results-debug.txt` (archived copy under `docs/test-results/`).

## 7. Evidence archive

Under `docs/test-results/`:
- `v2-python-output.txt` — 33/33 v2 reference output.
- `v2-vectors.sha256.txt` — v2 vector bundle SHA-256.
- `final-jvm-tests/`, `final-instrumentation/`, `final-lint.txt`, `final-apk-sha256.txt`, `final-v3-python-output.txt`, `final-revocation-test-output.txt` — final post-remediation captures (XML from JVM/emulator runs, lint summary, APK hashes, Python outputs). XML may contain host/build-path strings; no private keys are included.

## 8. Honest scope

- **Manual hardware tests remain pending:** physical NTAG215 ring + TERA write/attest/read, accelerometer AOTBC capture, two-phone NFC + Wi-Fi Direct transfer, StrongBox/TEE identity, BiometricPrompt on a real device, CoRDe/vault-lock flows on device. See [HARDWARE_TEST_GUIDE.md](HARDWARE_TEST_GUIDE.md). No hardware evaluation exists.
- **No formal verification:** Tamarin draft not parsed/run/proved; no game-based definitions/reductions.
- **No performance baselines, energy/side-channel analysis, coercion study or third-party review.**
- **Remaining cryptographic limits** are listed in [STATUS.md](STATUS.md) §3 (multi-view chainRoot FSKE tradeoff, AOTBC device-reported heuristic/extra round not distance proof, TERA simultaneous-clone window/TOFU/plain prefs, offline revocation, CoRDe procedural nature, no physical NAND sanitisation, API 26–32 release Ed25519 unavailable).
