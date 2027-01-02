# LETHE v2 — Adversarial Claims/Evidence Audit

**Audit date:** 2027-01-01
**Repository:** `C:\Users\bened\AppData\Local\Temp\opencode\research\Project_LETHE\android`
**Scope:** every quantitative/status claim in `README.md`, `docs/STATUS.md`, `docs/TESTING.md`, `docs/HARDWARE_TEST_GUIDE.md`, `docs/CHANGELOG_V2.md`, `docs/ARCHITECTURE_V2.md`, `docs/REVIEW_V2_FINAL.md`, `docs/SECURITY_V2.md`, `docs/PAPER_NOTES_V2.md`, `docs/PATENT_DISCLOSURE_V2.md`, and the repository-root `README.md`.
**Constraint:** read-only audit; no application code or docs were edited except creating this report.

## 0. Bottom line

The **core test/artifact evidence is largely real and reproducible**: 85/85 JVM tests, 33/33 Python checks, 39/39 archived emulator instrumentation (with the pre-R1 caveat), lint 0 errors/13 warnings, vector size/hash/copies, APK sizes/hashes, release factory-seed absence, and the Tamarin draft status all check out. Physical hardware is correctly marked pending; no target v2 doc actually claims Tamarin verification, NIST compliance, TEE/StrongBox, or physical two-phone validation.

However, several claims are **false, overstated, stale, or unsupported**, and some would look like fabrication to a reviewer:

1. **“No package list rendered while locked” is false.** `HomeScreen` renders recent package cards (display name, sender, receiver, size, status) from `ui.packages` while CoRDe is enabled and locked. Only the Vault tab, package-detail screen, and Settings hide the list. This also undermines the CoRDe privacy claim: a coercer looking at the locked Home tab sees real package names.
2. **“Transfer/Settings/Dev sensitive content is gated while locked/duress” is false.** `SECURITY_V2.md:152` says this; there is no lock/duress gate in `TransferScreen` or `DevScreen`, and all four bottom tabs remain available.
3. **“No decoy/duress indicators anywhere” is literally false.** Static claim/help copy in `HomeScreen`, `SettingsScreen`, `DevScreen`, and `TransferScreen` still says “CoRDe / duress / decoy” while the lock is enabled. The review admits this as residual R2, but README/STATUS/HARDWARE guide still claim otherwise.
4. **“Orphan-slot sweep validated on the API 34 emulator” is false.** The orphan sweep is implemented in `VaultStoreV2`, but no instrumentation or JVM test creates or asserts an orphan slot. The archived 39/39 run does not cover it.
5. **Release-asset seed wording is false/incomplete.** Release APK assets contain **two** vector files, including v1 `lethe_vectors.json`, which contains additional public test private seeds (v1 issuer seed `1e50d20d…`, identity seeds, etc.). The factory seed is indeed absent, but “release assets contain only the vector-fixture issuer seed” and “release builds carry no issuer private key” are not accurate without scope.
6. **The v1 Python harness/root README “green” claims are false in this tree.** `python tools/check_reference.py` fails with `reference core not found at ...\android\_reference`. Root `python lethe_self_test.py` reports **10 passed, 5 failed** as shipped (issuer fixture mismatch). Root `lethe_attacks.py` and basepaper `attacks.py`/`self_test.py` do pass.
7. **“v1 `core/` … remain only for legacy tests” is false.** `core/Crypto.kt`, `core/KeySlot.kt`, `core/LetheException.kt`, `core/Ring.kt`, `core/Transfer.kt` helpers are used on the v2 product path. Conversely, `core/v2` is **not** “pure JVM, no Android imports”: `KeysV2.kt:3` imports `com.projectlethe.app.BuildConfig`.
8. **“Independent Security & Conformance Review” is unsubstantiated as independent.** `AGENT_LOG.md` records that all delegated review subagents used the same provider/model (`tokenharbor/deepseek-v4.1-flash-1214`) in separate contexts. There is no human/third-party reviewer identity, signature, or affiliation. It is an internal AI-assisted review, not an independent audit.
9. **`REVIEW_V2_FINAL.md` is internally contradictory and stale.** The header says final **PASS**, but the body still says “Several High … issues remain” (`:9`), quotes stale vector hash `bac29aad…` (`:22`), stale APK sizes/hashes (`:24`), “37 methods compile, not run” (`:25`), “All instrumentation is unexecuted (37 methods)” (`:147`), and “Final verdict: PASS WITH FIXES … do not claim release verifier-only, time-lock delivery, or coercive-hiding properties” (`:184`). `PAPER_NOTES_V2.md:102` still cites “PASS WITH FIXES.”
10. **“JVM tests assert the counts” is false.** `V2SelfTestTest.kt:21,31,44` asserts `>= 20`, `>= 20`, `>= 12`, not 22/30/14. The archived XML output does show 22/30/14, but the assertions are lower bounds.
11. **“vectors/Python output archived” is false.** `docs/test-results/` contains XML/lint only; no `v2-python.txt` or vector-hash file exists. `REVIEW_V2_FINAL.md:127` already noted their absence; `SECURITY_V2.md:156` later claims they were archived.
12. **“No Tamarin/other model” is stale.** A draft model exists at `verification/tamarin/lethe_v2.spthy` with draft README/runner; no `output.txt`. `STATUS.md:61` (“No Tamarin/other model”) and `README.md:211` (plan only) ignore it.
13. **Root README still carries legacy overclaims**, including an explicit `NIST SP 800-88` claim (`README.md:95`), “Resistant to all known attack vectors” (`:33`), and an unchecked stale v1 checklist (`:177`) that lists things now implemented in Android v2. Must be marked historical or fixed.

## 1. Method / commands actually run

- `git log`, `git show`, `git status` in `Project_LETHE`; inspected all target docs and UI/data/link/test sources.
- Fresh JVM run: `JAVA_HOME=... .\gradlew.bat :app:testDebugUnitTest --rerun-tasks --console=plain` → `BUILD SUCCESSFUL`; fresh XML counts 4+7+3+10+58+3 = **85/85**, 0 failures/errors/skipped; `V2SelfTestTest` output 22/22, 30/30, 14/14.
- Python: `python tools/check_v2_reference.py` → **33 passed, 0 failed**; vector file `816305` B, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`, all three copies identical.
- Instrumentation compile: `.\gradlew.bat :app:compileDebugAndroidTestKotlin --console=plain` → `BUILD SUCCESSFUL`; source `@Test` count 39.
- Parsed archived XML: `docs/test-results/TEST-smarterphone-test(AVD) - 14-_app-.xml` → 39 testcases, 0 failures/errors/skipped, device `smarterphone-test(AVD) - 14`, timestamp `2027-01-01T10:23:55`, hostname `localhost`; class counts 4+1+1+7+11+15.
- Parsed archived JVM XML: 6 files, counts 4/7/3/10/58/3, timestamps `2027-01-01T11:12:39..44`, hostname `BENEDICT_LAP`.
- Parsed archived lint: 0 `Error`, 13 `Warning`, 2 `Information` (15 issue elements).
- APKs: hashes/sizes computed; unzipped and scanned. Debug `21045844` B `228C4702…BAA2`; release `14864387` B `A56C31BF…356C`; both contain R1 strings `Current PIN` and `Disable vault lock?`; release `classes*.dex` has 0 factory-seed hits and 0 raw factory-seed hits; debug `classes4/5/6.dex` contain the factory seed hex.
- `python tools/check_reference.py` → **failed**: `reference core not found at ...\android\_reference`.
- Root Python: `python lethe_attacks.py` → 15 attacks blocked, 0 breaches; `python lethe_self_test.py` → **10 passed, 5 failed** (issuer fixture mismatch); `python attacks.py` → 14 attacks, all SAFE; `python self_test.py` → all checks passed.
- Tamarin files inspected: `verification/tamarin/lethe_v2.spthy`, `README.md`, `run.sh`, `Makefile`; no `output.txt`.
- Local Markdown link check on all target docs: no missing local Markdown links.

**Side-effect note:** running root `lethe_self_test.py` regenerated `lethe/issuer.pub` and created ignored `lethe/issuer.key`; I restored `lethe/issuer.pub` with `git checkout` and removed the generated `issuer.key`. No tracked files remain modified by this audit (only unrelated untracked `docs/AUDIT_*.md` files from other agents and this report).

## 2. Source-of-truth evidence ledger

Status key: **verified now** = independently reproduced in this audit; **verified earlier** = archived artifact exists and matches, but no fresh execution of that artifact; **unverified** = no artifact/run; **false** = contradicted by tree; **overstated** = partially true but wording overclaims; **pending** = correctly disclosed as not done.

### 2.1 Tests, builds, vectors, lint

| Claim (source) | Evidence / command | Status | Notes |
|---|---|---|---|
| 85/85 JVM tests, 6 classes, 0 fail/error/skip (`README.md:8,179-185`; `STATUS.md:35-41`; `TESTING.md:79-88`) | Fresh `:app:testDebugUnitTest --rerun-tasks`; fresh XML 4+7+3+10+58+3; archived XML same | **verified now** | Counts and breakdown are real. `V2SelfTestTest` actual output 22/30/14. |
| `V2ProtocolTest` 58 = 26 invariants + 32 attacks (`README.md:180`; `TESTING.md:83`) | Source has 26 `invariant*` + 32 `attack*`; XML 58; includes `attack32_policyDigestMismatchRejectedByAllEnforceOverloads` at `V2ProtocolTest.kt:1748` | **verified now** | Accurate. |
| “JVM tests assert the counts” (`TESTING.md:97`) | `V2SelfTestTest.kt:21` asserts `suite.total >= 20`; `:31` `>= 20`; `:44` `>= 12` | **false** | XML output shows 22/30/14, but a regression to 20/20/12 would still pass. Fix assertions to exact 22/30/14. |
| Python v2 reference 33/33 (`README.md:186`; `TESTING.md:43`) | `python tools/check_v2_reference.py` → `33 passed, 0 failed` | **verified now** | Accurate. |
| Vectors 816,305 B, SHA-256 `4e109aa6…c053ea`, 3 identical copies (`README.md:186`; `TESTING.md:20,57-60`; `ARCHITECTURE_V2.md:120`) | `Get-FileHash`/length on `tools/vectors/`, `app/src/main/assets/`, `app/src/test/resources/`; harness copy/determinism check | **verified now** | Accurate. |
| Lint 0 errors, 13 warnings (`README.md:187`; `TESTING.md:138`; `STATUS.md:26`) | Parsed `docs/test-results/lint-debug.xml` | **verified now** | 13 Warning, 0 Error, plus 2 Information (not mentioned). Wording “0 errors, 13 warnings” is true. |
| Debug APK 21,045,844 B `228C4702…BAA2`; release 14,864,387 B `A56C31BF…356C` (`README.md:109-112`; `TESTING.md:108-111`) | `Get-FileHash`/length; `output-metadata.json` applicationId `com.projectlethe.app`, versionCode 3, versionName `2.0.0-debug`/`2.0.0` | **verified now** | Exact match; both contain R1 UI strings. |
| Release seed scan hits=[] for factory seed hex/raw bytes (`README.md:114,191`; `TESTING.md:115-120`; `STATUS.md:46`) | Unzipped release APK; scanned all entries for `5e1f…abcdef` and raw 32 bytes | **verified now** | Factory seed absent. Debug APK has it in `classes4/5/6.dex` (docs say DEX, expected). |
| “Release assets vector file contains only the vector-fixture issuer seed” (`README.md:114,191`; `STATUS.md:46`; `TESTING.md:118`; `CHANGELOG_V2.md:85`) | Release assets list: `lethe_v2_vectors.json` **and** `lethe_vectors.json`; `app/src/main/assets/lethe_vectors.json:126-129` has v1 issuer private seed `1e50d20d…`, plus identity seeds `:85,92,112`; v2 file `:181` has `8df43a26…` | **false / incomplete** | No *factory* seed is present; but “only the vector-fixture issuer seed” is wrong because v1 assets carry additional public test private seeds (including a v1 issuer seed). Still not pinned. |
| “The debug factory seed lives only in the debug BuildConfig” (`README.md:25`) | Source grep: `tools/factory_test_key.json:3` and `DataV2Test.kt:58` also contain it; build.gradle debug BuildConfig has it | **overstated** | It is also committed as documented test material and test fixture. Correct wording: “compiled into the debug BuildConfig only; also present in documented test files, not in release APK.” |
| 39/39 instrumentation on `smarterphone-test(AVD) - 14`, API 34 emulator, 0 failures/errors/skipped (`README.md:8,190`; `STATUS.md:48`; `TESTING.md:156`) | Archived XML: 39 testcases, 0 failures/errors/skipped, device `smarterphone-test(AVD) - 14`, timestamp `2027-01-01T10:23:55`, hostname `localhost`; class counts 4+1+1+7+11+15 | **verified earlier** | XML matches counts/classes. It has no commit hash/JDK/app version; it predates final JVM XML (`11:12`) and final APK mtime (`16:42` local). Docs correctly say recorded before R1 and not re-run. |
| “39 instrumentation methods compile” (`README.md:189`; `TESTING.md:148`; `STATUS.md:47`) | Source `@Test` counts 39; `:app:compileDebugAndroidTestKotlin` BUILD SUCCESSFUL | **verified now** | Accurate. |
| `V2DataInstrumentationTest` 7, `VaultV2IntegrationTest` 15, `TwoPhoneLoopbackV2Test` 1; v1 16 (`README.md:190`; `TESTING.md:160-166`) | XML class counts; source methods | **verified earlier** | Counts accurate. |
| Instrumentation covers “v2 vault ingest/view/erasure/time-lock/tamper” (`README.md:190,203`; `TESTING.md:175`) | `TwoPhoneLoopbackV2Test.kt:112` calls `ingestReceivedPackage` then `viewPackage`/erasure; `VaultV2IntegrationTest.kt` covers create/view/expiry/time-lock/tamper/decoy; `V2DataInstrumentationTest.kt:266` covers corrupt CoRDe | **verified earlier** | Ingest is covered through the loopback test, not VaultV2IntegrationTest’s `create()` fixture. |
| Instrumentation covers “single-decoy CoRDe destruction + orphan-slot sweep” (`README.md:203`; `STATUS.md:60`; `TESTING.md:175`; `CHANGELOG_V2.md:86`) | Orphan sweep code exists at `VaultStoreV2.kt:1005-1021`; tests contain **no** `orphan` reference; `VaultV2IntegrationTest.kt:367-405` tests stray `is_decoy` and decoy survival only | **false** | Orphan sweep is implemented, not tested/validated on emulator. Withdraw the emulator-validation claim or add a test that creates an orphan `.slot` file and asserts removal. |
| `REVIEW_V2_FINAL.md` says instrumentation 39/39 and pre-R1 caveat (`:201,:262`) | Same archived XML | **verified earlier** | Caveat accurate, but earlier sections contradict it (see F8). |
| Hardware NFC/TERA/AOTBC/Wi-Fi Direct pending (`README.md:8,192,204`; `STATUS.md:28,49,59`; `TESTING.md:3,170,177`; `HARDWARE_TEST_GUIDE.md:7,434`) | No hardware run artifact; emulator XML only; no NFC/Wi-Fi Direct test | **pending** | Consistently and honestly disclosed. |

### 2.2 Tamarin / formal verification

| Claim | Evidence | Status | Notes |
|---|---|---|---|
| Tamarin is draft, not machine-checked, no lemma proved, no `output.txt` (`SECURITY_V2.md:12,30`; `PAPER_NOTES_V2.md:6-8,176-179`; `PATENT_DISCLOSURE_V2.md:24`; `HARDWARE_TEST_GUIDE.md:436`) | `verification/tamarin/lethe_v2.spthy`, `verification/tamarin/README.md`, `verification/README.md`; no `output.txt` | **verified now** | Accurate and appropriately worded. |
| “No Tamarin/other model; `TAMARIN_PLAN_V2.md` is a plan” (`STATUS.md:61`) | Draft model files exist | **false / stale** | Should say: “No machine-checked formal verification; draft Tamarin model exists at `verification/tamarin/lethe_v2.spthy`, not parsed/proved.” |
| “There is no Tamarin or other machine-checked model; `TAMARIN_PLAN_V2.md` is a plan only” (`README.md:211`) | Draft model exists; no machine-checked run | **overstated/stale** | If parsed as “no machine-checked model” it is true, but “plan only” omits the draft model. Update wording and documentation map. |
| Any claim “formally verified / Tamarin-proven” in target docs | Search: only negative/non-claim statements | **not claimed** | Good; no target v2 doc overclaims formal verification. |

### 2.3 Security/UI/privacy claims

| Claim | Evidence | Status | Notes |
|---|---|---|---|
| “No package list rendered while locked” (`README.md:8,68`; `STATUS.md:22`; `CHANGELOG_V2.md:48`; `ARCHITECTURE_V2.md:95,202`; `PATENT_DISCLOSURE_V2.md:45`; root `README.md:10`) | `LetheUiState.kt:170-179` `visiblePackages` returns all `packages` unless `vaultDuress`; `HomeScreen.kt:60,154-179` renders `visiblePackages.take(2)`; `LetheViewModel.kt:137,157,205,225,674` loads `listPackages()` while locked; only `VaultScreen.kt:163-167` and `PackageDetailScreen` gate | **false** | Locked Home renders recent package cards (name, sender/receiver, size, status/chips). `LetheRoot.kt:146` also uses `ui.packages` for the package top-bar title. This is a real privacy/coercion issue, not just wording. |
| “Transfer/Settings/Dev sensitive content is gated while locked/duress” (`SECURITY_V2.md:152`) | `TransferScreen.kt` and `DevScreen.kt` have no `vaultLocked`/`coRdeEnabled` gate; `LetheRoot.kt:84-88,330` keeps all tabs available; `SettingsScreen.kt` only swaps CoRDe card wording | **false** | Withdraw or implement gating. Settings does hide its package list when enabled, but Transfer/Dev remain reachable. |
| “No decoy/duress indicators when lock enabled” / “no decoy, duress or designated-decoy indicators anywhere” (`README.md:8,69`; `STATUS.md:22`; `HARDWARE_TEST_GUIDE.md:219,417`; `PATENT_DISCLOSURE_V2.md:45,300`; root `README.md:10`) | Static copy: `HomeScreen.kt:191`, `SettingsScreen.kt:328` (visible claim ledger), `DevScreen.kt:190`, `TransferScreen.kt:724` mention CoRDe/duress/decoy | **overstated / literally false** | `REVIEW_V2_FINAL.md:225,270` admits R2 residual; target docs still say “anywhere”/“no indicators.” Qualify to “no current-mode/decoy-package indicator in vault/settings; static CoRDe/duress help copy remains.” Or gate/remove the copy. |
| Duress UI shows only single designated decoy (`README.md:23,140`; `SECURITY_V2.md:138`; `PATENT_DISCLOSURE_V2.md:300`) | `LetheUiState.kt:170-179` filters to `coRdeDecoyId` when `vaultDuress`; `HomeScreen` uses `visiblePackages`; `SettingsScreen` hides list when enabled; `PackageDetailScreen` gates locked | **verified now (duress mode)** | True in duress mode; but locked non-duress Home leaks all packages (above). |
| Corrupt CoRDe state fails closed locked / classify NONE (`README.md:23,194`; `STATUS.md:21`; `SECURITY_V2.md:151`) | `CoRDeStore.kt:36-54` returns true on present-but-corrupt; `classify` catches and returns NONE; `V2DataInstrumentationTest.kt:266` test; archived XML includes it | **verified now** | Accurate. |
| Constant-work CoRDe classification (`README.md:23`; `SECURITY_V2.md:155`) | `CoRDe.kt:220-234` evaluates both `real.matches` and `duress.matches` before `when`; `V2ProtocolTest` invariant22/collision test | **verified now (code/JVM)** | Accurate; not separately hardware-tested. |
| Single-decoy invariant + `destroyAllExceptDecoy` code (`README.md:23,194`; `SECURITY_V2.md:147`) | `VaultStoreV2.kt:919-1043` (`markDecoy`, `destroyAllExceptDecoy`, orphan sweep, deprecated `destroyAllRealKeys`); tests `VaultV2IntegrationTest.kt:367-460` | **verified now (code; tests cover stray flag/decoy/retry, not orphan)** | Code accurate; orphan sweep test missing (above). |
| Time-lock accepted at receipt, denied at view without consuming/destroying slot (`README.md:24,194`; `STATUS.md:18`; `SECURITY_V2.md:149`) | `RealSessionV2.kt:435-440` uses `maxOf(receiptBaseNow, notBefore)`; `PolicyV2.kt:554` error; `VaultV2IntegrationTest.kt:168`; `RealSessionV2Test` time-lock test | **verified now** | Accurate; residual R4 notes no single end-to-end accept+view test. |
| Mandatory `meta.aotbc`, trust_score range/consistency, fail closed 0.70, never HKDF (`README.md:22,194`; `STATUS.md:11`; `SECURITY_V2.md:125`) | `TapV2.kt:326-336` requires aotbc; `HandshakeV2.kt:372-413` range/recompute/tolerance/gate; `V2.kt:100-150` formula; tests/vectors | **verified now (code/JVM/vectors)** | Code accurate. Caveat: core API defaults `DEFAULT_AOTBC` at `HandshakeV2.kt:117,163,433`; product ViewModel passes measured inputs. `DevSettings.kt:13-31` still defines unused `trustScore`/`senderClockSkewSeconds` fields (no usages found). |
| “The product flow measures these inputs on the NFC peer-ring read; no caller-supplied score or clock-skew knob” (`README.md:22`) | `NfcScreen.kt:165,210`; `LetheViewModel.kt:903-925`; `DevSettings` fields unused | **verified now (product flow)** | True for product flow; legacy fields remain in `DevSettings` but are not wired. Recommend delete or explicitly label unused. |
| “Last-seen counters are recorded on successful peer reads” (`STATUS.md:66`) | `LetheViewModel.kt:913-925`: `recordSeen` at `:914` occurs **before** `aotbc.score()` at `:916`; if score throws, catch notifies failure but counter already advanced | **overstated / minor bug** | Record seen only after AOTBC validation/pin success, or soften wording to “on successful TERA peer read, before AOTBC gate.” |
| PIN fields only in `remember` state, not saved state (`README.md:8,69`; `STATUS.md:22`; `SECURITY_V2.md:154`) | `SettingsScreen.kt:56-57,73` uses `remember`; `VaultScreen.kt:279` uses `remember`; `rememberSaveable` only for non-PIN fields (`confirmDisable`, name, route, etc.) | **verified now** | Accurate. |
| R1: disable lock requires current real PIN; duress/wrong rejected “Incorrect PIN” without disabling/unlocking (`README.md:8,69,140`; `STATUS.md:22`; `HARDWARE_TEST_GUIDE.md:235`; `REVIEW_V2_FINAL.md:246-251`) | `LetheViewModel.kt:685-729` requires `PinClass.REAL`; `SettingsScreen.kt:363-409` dialog `Current PIN`/`Disable`; APK contains R1 strings | **verified now (code/APK)** | No Compose/instrumentation test for dialog; docs/review disclose that. |
| Lock/duress scrubs cache/pending keys/staged ciphertext (`STATUS.md:22`; `SECURITY_V2.md:152`) | `LetheViewModel.kt:242-262` `scrubLockedState` calls `cleanupTransferResources` + `clearOpenedCache`; `cleanupTransferResources` at `:1506` wipes `masterKey/manifestKey`, deletes staged file/dir; `AppContainer.kt:54` clears opened cache at start | **verified now (code)** | Accurate for scrub; does not fix Home metadata leak or tab gating. |
| “No decoy/duress indicators” in UI claim ledger (`SettingsScreen.kt:323`) | UI text says “Android instrumentation tests compile; debug and release APKs build.” | **false/stale UI copy** | `STATUS.md:69` admits this minor mismatch. Update to “39/39 emulator instrumentation passed (recorded pre-R1)” or neutral. |
| Device screen “Release builds … no issuer private key is compiled in” (`DeviceScreen.kt:340`) | Release APK assets include v1/v2 vector test private seeds (`lethe_vectors.json`, `lethe_v2_vectors.json`) | **overstated** | No *factory* seed; assets still contain public test vector issuer seeds. Change to “no factory issuer seed; factory provisioning disabled.” |
| Release builds “carry no issuer private key” (`SECURITY_V2.md:172`) | Same; REVIEW R6 notes v2 vector seed in assets; v1 seed also present | **overstated / needs scope** | Safe wording: “no factory issuer seed; committed public vector fixtures include separate unpinned test issuer seeds.” |
| “No caller-supplied score or clock-skew knob” (`DevScreen.kt:176`; `README.md:22`) | `DevSettings.kt:13-31` defines `trustScore`, `senderClockSkewSeconds`, `knobsActive`, but grep shows no usage outside `DevSettings`/v1 code | **verified now (product flow) / stale dead code** | Product flow has no knob; remove dead fields or say “legacy unused fields exist.” |
| Hardware-backed/TEE/StrongBox claims | No positive claim in v2 docs; `DeviceScreen.kt:84` shows “Keystore · TEE” only if observed `securityLevel == "tee"`; docs say emulator reported `software` | **no overclaim** | Emulator `software` observation is only in `AGENT_LOG.md:45`/historical evidence, not in archived v2 test artifacts; mark “verified earlier/unarchived” if cited. |
| NIST SP 800-88 claims | Target v2 docs all explicitly say no NIST claim (`README.md:213`; `STATUS.md:63`; `SECURITY_V2.md:174`; `PAPER_NOTES_V2.md:404`). **Root `README.md:95` still says `view 1 granted → key wiped (NIST SP 800-88)`** | **false in root README legacy section** | Remove/replace root README line 95; mark v1 section historical. |
| “Resistant to all known attack vectors” (root `README.md:33`) | No proof; v2 docs explicitly avoid “unhackable”/broad claims | **overstated legacy claim** | Qualify/remove; mark legacy section historical. |

### 2.4 Architecture/legacy/no-simulation claims

| Claim | Evidence | Status | Notes |
|---|---|---|---|
| `core/v2` pure Kotlin/JVM, no Android imports (`ARCHITECTURE_V2.md:18,25`) | `KeysV2.kt:3` `import com.projectlethe.app.BuildConfig`; `IssuerV2` reads BuildConfig at `:105-181` | **false** | It has no Android framework API imports, but it is not pure JVM / Android-independent. Say “pure Kotlin/JVM logic except `IssuerV2` BuildConfig wiring.” |
| v1 `core/`, `RealSession.kt`, `VaultStore.kt` “remain only for legacy tests/comparison and are not referenced by the product UI” (`ARCHITECTURE_V2.md:27`; `STATUS.md:23`; `README.md:36`; `PAPER_NOTES_V2.md:128`; `PATENT_DISCLOSURE_V2.md:33`) | `LetheViewModel.kt:9-13,20` imports `core.Crypto`, `core.Ring`, `core.Transfer`, `core.toHex`, `core.wipe`, `core.LetheException`; `VaultStoreV2.kt:5-11` imports `core.Crypto`, `core.Ed25519Signer`, `core.LetheException`, `constantTimeEquals`, `hexToBytes`, `toHex`, `wipe`; `SealedKeySlotStore.kt:7` imports `core.KeySlot`; all `core/v2/*` import `core.Crypto`/`Ring`/`LetheException`; `ARCHITECTURE_V2.md:35,42` itself says Crypto used by both and KeySlot reused by v2 | **false / overstated** | v1 protocol wire code (Tap/Handshake/Keys/Transfer/Policy) is legacy-only, but shared primitives/KeySlot/Transfer.sha256Hex are on the v2 path. Correct wording: “v1 wire protocol code retained for legacy tests; shared primitives/KeySlot remain in `core/`.” |
| Single-phone simulation, virtual peer, peer paste-ring fallback removed; `CeremonyScreen.kt`/`CeremonyRunner.kt` deleted; `domain/` empty (`README.md:26`; `STATUS.md:23`; `CHANGELOG_V2.md:43`; `ARCHITECTURE_V2.md:27`) | `CeremonyScreen.kt` absent; `domain/CeremonyRunner.kt` absent; `domain/` exists empty; UI grep no ceremony/virtual peer; own-ring import paste remains `DeviceScreen.kt:283-308`, `LetheRoot.kt:430-449` | **verified now (product flow) / minor wording** | Product flow has no single-phone/peer-paste; own ring image import is intentionally retained. Say “no peer ring-paste fallback (own ring import remains).” |
| `DevSettings` legacy knobs no longer used by product flow (`ARCHITECTURE_V2.md:73`) | grep: `trustScore`/`senderClockSkewSeconds` only in `DevSettings.kt` and v1 core; no UI/data usage | **verified now** | Accurate, but dead fields remain. |
| Data/link/UI v2 wiring claims (AppContainer uses VaultStoreV2/TeraStore/CoRDeStore; LetheViewModel uses RealSessionV2) | `AppContainer.kt`, `LetheViewModel.kt` imports `RealSessionV2`, `VaultStoreV2`, etc.; no `RealSession`/`VaultStore` imports in ViewModel/AppContainer | **verified now** | Accurate for main flow. |

### 2.5 Root README / v1 Python claims

| Claim | Evidence | Status | Notes |
|---|---|---|---|
| `python lethe_self_test.py # 15 protocol invariants, green` (`../README.md:64`) | Run from repo root: `10 passed, 5 failed` (issuer fixture mismatch: `issuer.pub` without matching `issuer.key`); `tools/check_reference.py` docstring describes this exact fixture state | **false as shipped** | Fix issuer fixture or change README; do not say green. |
| `python lethe_attacks.py # 15 attacks, all blocked` (`../README.md:65`) | Run: `15 attacks blocked, 0 breaches.` | **verified now** | Accurate. |
| basepaper 14/14 attacks rejected / self-test (`../README.md:163,174-175`) | `python attacks.py`: 14 attack entries all SAFE; `python self_test.py`: all checks passed | **verified now** | Accurate (note scripts are at repo root, not inside `basepaper/`). |
| v1 vector harness retained (`python tools/check_reference.py`, 10/10 + upstream 15/15) (`TESTING.md:69`) | Run from `android/`: `reference core not found at ...\android\_reference` (exit nonzero) | **false / broken path** | `_reference` is not in this clone. Either restore/point at root `lethe/` with fixed fixture or remove “retained for v1 regression” claim. |
| Root README v2 status (`../README.md:25`) | Mirrors android README: 85/85, 39/39 pre-R1, 33/33, vector hash, APK hashes, release seed scan | **mostly verified** | Same caveats as android README: Home locked package list false, release assets seed wording false/incomplete, `no package list` false. |
| Root README legacy checklist `- [ ] Wi-Fi Direct socket, Android shell, TERA attestation, CoRDe duress PIN, Tamarin model` (`../README.md:177`) | Android v2 implements Wi-Fi Direct/manual IP, TERA, CoRDe in code; Tamarin draft exists; hardware validation pending | **stale/misleading** | Mark section historical or update checklist to separate “implemented (Android v2)” vs “hardware validated pending” vs “Tamarin draft”. |
| Root README legacy “Simulated: NFC hop … Wi-Fi Direct socket” (`../README.md:181`) | Describes v1 Python demo, while v2 Android is hardware-only (unvalidated) | **historical but confusing** | Add “v1 Python demo (historical)” heading so it does not contradict v2 hardware-only status. |

### 2.6 Review provenance and stale review sections

| Claim | Evidence | Status | Notes |
|---|---|---|---|
| “Independent Security & Conformance Review (Final)” (`REVIEW_V2_FINAL.md:1`; `PAPER_NOTES_V2.md:102`) | `REVIEW_V2_FINAL.md:5` says read-only source audit; no author/affiliation/signature. `AGENT_LOG.md:7-10,29,54-58,109` says all delegated subagents used provider `tokenharbor`, model `deepseek-v4.1-flash-1214`; shared filesystem, separate context; v1 reviews also same model; no human independent reviewer recorded | **overstated provenance** | Relabel as “separate-context AI-assisted internal review (same model family), not an independent human audit.” Do not present as independent in paper/patent without external reviewer. |
| Review final verdict PASS (`REVIEW_V2_FINAL.md:7,280`) | Later sections §7/§8 verify fixes; but earlier body contradicts | **partially verified / contradicted** | Core fix verification in §7/§8 matches code; but see stale rows below. |
| Review section 1 vectors hash `bac29aad…ea04` (`REVIEW_V2_FINAL.md:22`) | Actual `4e109aa6…c053ea`; §7.1/§8 corrected | **stale/false** | Update or mark §1 historical. |
| Review section 1 APK sizes/hashes `21,487,213`/`14,848,003`, `C208BD3E…`/`116AA8E3…` (`REVIEW_V2_FINAL.md:24`) | Actual `21,045,844`/`14,864,387`, `228C4702…`/`A56C31BF…`; §8.2 corrected | **stale/false** | Update or mark historical. |
| Review “37 methods compile, not run” / “All instrumentation is unexecuted (37 methods)” (`REVIEW_V2_FINAL.md:25,147`) | Archived 39/39; source 39 @Test; §7/§8 corrected | **stale/false** | Contradicts final evidence; annotate §§1-6 as pre-remediation. |
| Review line 9 “Several High … issues remain” and line 184 “Final verdict: PASS WITH FIXES … do not claim release verifier-only, time-lock delivery, or coercive-hiding properties” (`REVIEW_V2_FINAL.md:9,184`) | Later §7/§8 says PASS and fixes verified | **stale/contradictory** | Mark initial review sections clearly historical; PAPER line 102 “PASS WITH FIXES” should be updated to final PASS with caveat. |
| Review residual R2 acknowledges static CoRDe copy (`REVIEW_V2_FINAL.md:225,270`) | Static copy exists; docs elsewhere still say “no indicators anywhere” | **verified earlier (residual acknowledged)** | R2 is real and unresolved; do not claim strict indistinguishability. |

### 2.7 Evidence packaging / ignored files

| Claim / observation | Evidence | Status | Notes |
|---|---|---|---|
| “vectors/Python output archived” (`SECURITY_V2.md:156`) | `docs/test-results/` has XML/lint only; no `v2-python.txt` or `v2-vectors.sha256.txt` | **false** | `REVIEW_V2_FINAL.md:127,154` already noted absence; TESTING.md:204-205 gives commands but files are not committed. Archive them or remove claim. |
| TESTING says record commit/JDK/Python/OS/version/command with every archived run (`TESTING.md:208`) | Archived XML has timestamp/hostname only; instrumentation XML has no commit/JDK/app version; no run manifest | **evidence gap** | Add a `run-manifest.md`/log with commit hash, JDK, Python/cryptography, device, command for each archived run. |
| Local Markdown links in target docs exist | Link-check script: no missing local links | **verified now** | Good. |
| `docs/test-results/v2-python.txt`, `v2-vectors.sha256.txt`, `verification/tamarin/output.txt` absent | Filesystem check | **absent as documented for output.txt; falsely claimed archived for v2-python** | `output.txt` absence is correctly documented; Python/vector archive absence is not. |
| APKs ignored by git (`android/.gitignore:13 app/build/`) | `git check-ignore` confirms debug/release APK ignored; files exist locally | **note** | Docs cite paths/hashes but APKs are not committed; reproducible build needed. Fine if intentional, but evidence archive should record hash source. |
| Scrub/personal attribution residue | `docs/test-results/*.xml` contain hostname `BENEDICT_LAP`; lint XML paths `C:\Users\bened\...`; commit `3ddebae` says remove personal attributions | **minor** | Not a claim falsehood, but inconsistent with scrub claim; consider sanitizing evidence metadata. |

## 3. Detailed findings and exact quotes

### F1 (High — false privacy claim / real UI bug): locked Home leaks package list

- Claims: `README.md:8` “**UI privacy pass** … no package list while locked”; `README.md:68` “with no package list rendered while locked”; `STATUS.md:22` “no package list rendered while locked”; `CHANGELOG_V2.md:48` “**no package list is rendered while locked**”; `PATENT_DISCLOSURE_V2.md:45` “hides … package lists while locked/enabled”; root `README.md:10` “shows no package list while locked.”
- Code: `LetheUiState.kt:170-179`:
  ```kotlin
  val visiblePackages: List<PackageSummaryV2>
      get() = if (vaultDuress) { ... } else { packages }
  ```
  `HomeScreen.kt:60` `val visiblePackages = ui.visiblePackages`; `:154-179` renders `visiblePackages.take(2)` with `PackageCard` (display name, sender/receiver, size, status, chips). `LetheViewModel.kt:137,157,205,225,674` populates `packages = vaultStore.listPackages()` even when `vaultLocked=true`. `VaultScreen.kt:163-167` gates only the Vault tab; `PackageDetailScreen` gates; `HomeScreen` does not. `LetheRoot.kt:146` uses `ui.packages` for the package top-bar title.
- Verdict: **false**. After enabling CoRDe (or after app restart with CoRDe enabled), the locked Home tab shows real package names and metadata. This is a real CoRDe privacy/coercion leak, not just doc wording. Fix code (gate Home recent packages when locked or return empty `visiblePackages` while locked non-duress) or withdraw/qualify the claim immediately. Also check `LetheRoot` title.

### F2 (High/Medium — false gating claim): Transfer/Settings/Dev not gated while locked

- Claim: `SECURITY_V2.md:152` “Transfer/Settings/Dev sensitive content is gated while locked/duress.”
- Code: `LetheRoot.kt:84-88` defines Home/Vault/Device/Developer tabs and `:330` only filters Developer by `devEnabled`, not by vault lock. `TransferScreen.kt` and `DevScreen.kt` contain no `vaultLocked`/`coRdeEnabled` checks (grep). `SettingsScreen.kt:137` swaps to a neutral CoRDe card but does not gate Settings content. `VaultScreen` gates only Vault/Package detail.
- Verdict: **false**. Withdraw or implement gating; if not gating, remove the M2 claim and state exactly what `scrubLockedState` does.

### F3 (Medium — overstated evidence): orphan-slot sweep claimed validated on emulator

- Claims: `README.md:203` “**Validated on the API 34 emulator:** … single-decoy CoRDe destruction + orphan-slot sweep”; `STATUS.md:60` “single-decoy CoRDe destruction + orphan sweep”; `TESTING.md:175` “`destroyAllExceptDecoy` + orphan sweep”; `CHANGELOG_V2.md:86` same.
- Code: orphan sweep is implemented at `VaultStoreV2.kt:1005-1021` (`orphanSlots = slotsRoot.listFiles()`, logs “Vault cleanup: orphan slot … destroyed”). Tests: `VaultV2IntegrationTest.kt:367-405` creates real+decoy packages and a stray `is_decoy` flag, calls `destroyAllExceptDecoy`, asserts real slot removed/decoy untouched; `:407-460` tests single-decoy and failed retry. No test creates an orphan `.slot` file; `Select-String -Path app/src/androidTest/... -Pattern orphan` returns nothing; same for JVM tests.
- Verdict: **false** for emulator validation. Code is present; evidence is missing. Add instrumentation test creating `no_backup/slots/orphan-id.slot` (and optionally orphan Keystore alias) and asserting sweep; until then say “implemented; orphan-slot sweep untested.”

### F4 (Medium — false/incomplete seed claim): release assets contain more than one test seed

- Claims: `README.md:114` “release assets vector file contains only the vector-fixture issuer seed (`8df43a26…7060e2`), not the factory seed”; `README.md:191`; `STATUS.md:46`; `TESTING.md:118`; `CHANGELOG_V2.md:85`; `SECURITY_V2.md:27,172`; `ARCHITECTURE_V2.md:62,120`; root `README.md:25`.
- Evidence: Release APK assets contain `lethe_v2_vectors.json` (816,305 B) **and** `lethe_vectors.json` (361,426 B). `app/src/main/assets/lethe_vectors.json:126-129` has `"private_key_seed_hex": "1e50d20d7d048477675e5e6ccd15850570be24d4703d9cfd439d8f9980994f46"` (v1 issuer) and identity seeds at `:85,92,112`; `lethe_v2_vectors.json:181` has `8df43a26…`. Neither is the factory seed `5e1f…abcdef`; neither is pinned (`BuildConfig` pins `95543b1e…e8dd416`).
- Verdict: **factory-seed-free claim is true; “only the vector-fixture issuer seed” / “carry no issuer private key” is false/overstated.** Use: “Release APK contains no factory issuer seed hex or raw bytes; committed public test vector fixtures (v1 and v2, including separate unpinned test issuer seeds) remain in assets and cannot mint rings accepted by the pinned verifier issuer.”

### F5 (Medium — false/broken v1 harness claims): `check_reference.py` missing `_reference`; root self-test not green

- Claim: `TESTING.md:69` “The v1 vector harness (`python tools/check_reference.py`, `tools/vectors/lethe_vectors.json`, 10/10 cross-checks + upstream 15/15) is retained for v1 regression…” Run from `android/`:
  ```
  reference core not found at ...\android\_reference
  ```
  `tools/check_reference.py` expects `--reference _reference` (docstring) absent in this tree.
- Claim: root `README.md:64` `python lethe_self_test.py # 15 protocol invariants, green`. Run from repo root: **10 passed, 5 failed** (issuer fixture: `lethe/issuer.pub` exists without matching `lethe/issuer.key`; `tools/check_reference.py` docstring describes this exact failure mode). `lethe_attacks.py` is green (15 blocked, 0 breaches).
- Verdict: **false/broken as shipped.** Either restore fixture/`_reference` and rerun, or change docs to “v1 Python harness requires upstream `_reference` fixture; not runnable from this clone” and “root v1 self-test currently fails fixture-only tests as shipped.”

### F6 (Medium — false architecture/legacy claims): shared v1 core and BuildConfig dependency

- Claims: `ARCHITECTURE_V2.md:18` “(pure Kotlin/JVM, no Android imports)” and `:25` “`core/` and `core/v2/` are pure JVM”; `ARCHITECTURE_V2.md:27` “v1 `core/` package … remain only for legacy tests/comparison and are not referenced by the product UI”; `STATUS.md:23` “v1 `core/`/`RealSession.kt`/`VaultStore.kt` remain for legacy tests only.”
- Evidence: `KeysV2.kt:3` `import com.projectlethe.app.BuildConfig`; `IssuerV2` reads `BuildConfig` at `KeysV2.kt:105-181`. `LetheViewModel.kt:9-13,20` imports `core.Crypto`, `core.Ring`, `core.Transfer`, `core.toHex`, `core.wipe`, `core.LetheException`; `VaultStoreV2.kt:5-11` imports core primitives; `SealedKeySlotStore.kt:7` imports `core.KeySlot`; all `core/v2/*.kt` import `core.Crypto`/`Ring`/`LetheException`. `ARCHITECTURE_V2.md:35,42` itself says Crypto used by both and KeySlot reused by v2.
- Verdict: **false/overstated.** Correct docs: v1 wire protocol files (Tap/Handshake/Keys/Transfer/Policy) are legacy; shared primitives/KeySlot/exception/JSON helpers are on v2 path; `core/v2` is pure JVM logic except `IssuerV2` BuildConfig wiring.

### F7 (Medium — provenance): “Independent review” is same-model AI subagents

- Claim: `REVIEW_V2_FINAL.md:1` “Independent Security & Conformance Review (Final)”; `PAPER_NOTES_V2.md:102` “Independent security/conformance review (`docs/REVIEW_V2_FINAL.md`: PASS WITH FIXES; core conformance verified).”
- Evidence: `AGENT_LOG.md:7-10` identifies root agent `lead` and says “all delegated subagents were explicitly requested with provider `tokenharbor`, model `deepseek-v4.1-flash-1214`”; `:29` “All three initial agents were managed subagents using `tokenharbor/deepseek-v4.1-flash-1214`; they shared the filesystem, not the lead's conversation.”; `:54-58` review rounds from same teammates; `:109` fourth independent review “same provider/model.” `REVIEW_V2_FINAL.md` has no author/affiliation/signature and does not state human independence.
- Verdict: **overstated.** Relabel “separate-context AI-assisted internal review (same model family)” and do not use “independent” in paper/patent without an external human reviewer. Also `PAPER_NOTES_V2.md:102` still says “PASS WITH FIXES” while final verdict is PASS.

### F8 (Medium — stale/contradictory review doc)

- `REVIEW_V2_FINAL.md:7` “**Verdict: PASS**” vs `:9` “Several **High** integration/product issues remain in CoRDe duress handling, time-lock delivery, and the release issuer split; these should be fixed…” vs `:184` “**Final verdict: PASS WITH FIXES** … do not claim release verifier-only, time-lock delivery, or coercive-hiding properties until H1-H4 are fixed” vs `:280` “**Final verdict: PASS**.”
- `:22` vectors hash `bac29aad…ea04` (actual `4e109aa6…c053ea`); `:24` APK sizes/hashes `21,487,213`/`14,848,003`, `C208BD3E…`/`116AA8E3…` (actual `21,045,844`/`14,864,387`, `228C4702…`/`A56C31BF…`); `:25` “37 methods compile, not run”; `:147` “All instrumentation is unexecuted (37 methods)”; `:123` references old hashes/status.
- Verdict: **internally contradictory/stale.** Mark §§1–6 as historical pre-remediation, or update them; add an explicit “superseded by §8” banner at top of stale sections. Update PAPER line 102 to final verdict and note final PASS still depends on unresolved doc/UI privacy issues (F1–F4).

### F9 (Medium — evidence assertion weakness): JVM tests do not assert exact counts

- Claim: `TESTING.md:97` “the on-device Developer tab runs the same checks (JVM tests assert the counts).”
- Code: `V2SelfTestTest.kt:21` `assertTrue("expected at least 20 v2 invariants...", suite.total >= 20)`; `:31` `>= 20`; `:44` `>= 12`. Actual XML output shows 22/22, 30/30, 14/14, so current claim is factually supported by XML but not guarded by tests.
- Verdict: **false wording / weak assertion.** Change to exact `assertEquals(22, suite.total)` etc., or reword docs: “JVM XML output records 22/30/14; assertions are lower bounds.”

### F10 (Medium — missing evidence archive)

- Claim: `SECURITY_V2.md:156` “vectors/Python output archived.”
- Evidence: `docs/test-results/` contains only XML/lint files (list checked); no `v2-python.txt`, no `v2-vectors.sha256.txt`. `TESTING.md:204-205` commands would create them but they are not present; `REVIEW_V2_FINAL.md:127,154` notes their absence.
- Verdict: **false.** Archive actual output files or change wording. Also add commit/JDK/Python/cryptography/device manifest per `TESTING.md:208`; current XML lacks those fields (instrumentation XML has no commit/app version).

### F11 (Medium — stale formal-verification wording)

- `STATUS.md:61` “**No formal verification.** No Tamarin/other model; `TAMARIN_PLAN_V2.md` is a plan.” **False**: draft `verification/tamarin/lethe_v2.spthy`, `README.md`, `run.sh`, `Makefile` exist; no `output.txt`.
- `README.md:211` “There is no Tamarin or other machine-checked model; `docs/TAMARIN_PLAN_V2.md` is a plan only.” Ambiguous/stale; should mention draft model.
- `SECURITY_V2.md:12,30` and `PAPER_NOTES_V2.md:176-179` are accurate (draft, not machine-checked, no output).
- Verdict: **correct STATUS/README wording; keep SECURITY/PAPER wording.**

### F12 (High for root README — legacy overclaims/NIST)

- Root `README.md:95` Mermaid: “`B->>B: view 1 granted → key wiped (NIST SP 800-88)`” contradicts v2 honest limits and `README.md:213` “No NIST SP 800-88 claim.”
- Root `README.md:33` “Resistant to all known attack vectors within the stated threat model. Never \"unhackable\".” Broad overclaim; no proof.
- Root `README.md:177` unchecked `- [ ] Wi-Fi Direct socket, Android shell, TERA attestation, CoRDe duress PIN, Tamarin model` is stale relative to Android v2 implementation (hardware validation pending; Tamarin draft exists).
- Root `README.md:181` “Simulated: the 10 cm NFC radio hop … and the Wi-Fi Direct socket …” describes v1 Python demo; conflicts superficially with v2 hardware-only section.
- Root `README.md:64` self-test “green” false as shipped (F5).
- Verdict: **root README legacy section must be marked historical or corrected; remove NIST SP 800-88 line; fix self-test claim and stale checklist.** The v2 section above it is mostly consistent with android README (subject to F1/F4).

### F13 (Low/medium — minor doc/UI mismatches)

- `HARDWARE_TEST_GUIDE.md:301` says error “peer link read/write failed”; `RealSessionV2.kt:639` emits “peer link read failed: …” (no `/write`).
- `HARDWARE_TEST_GUIDE.md:137` quotes amber note with em dash/“0.7”; `TransferScreen.kt:261` uses hyphen and `${V2.AOTBC_MIN}`; same meaning, not exact UI text.
- `HARDWARE_TEST_GUIDE.md:334` says wrong/missing AOTBC “Rejected before audit”; malformed structure rejected in decode, but `trust_score`/recomputed-score mismatch is rejected in `HandshakeV2.audit` (`:407`), not before audit.
- `HARDWARE_TEST_GUIDE.md:219,417` “no decoy/duress indicators anywhere” / checklist expects no labels, but static copy remains (F2/F3); operator could fail acceptance item 20 for a reason already known as R2.
- `HARDWARE_TEST_GUIDE.md:432` heading “Implemented and verified offline (… + R1)” then says “Instrumentation was recorded before the UI-only R1 change” — contradictory framing; split into “after R1: JVM/lint/APK; pre-R1: instrumentation.”
- `PAPER_NOTES_V2.md:199` says “10 vector groups + 14 vector checks”; actual vector JSON top-level keys = 11 (`aotbc, corde, flight, identities, pccp, rings, schema, session, taps, tera, test_issuer`) and `V2VectorChecks` has 14 checks (`V2VectorChecks.kt` check 1–14). Line 146 lists 11 group names. Fix to “11 vector groups / 14 checks.”
- `PAPER_NOTES_V2.md:102` says review “PASS WITH FIXES”; final review verdict is PASS (with residual caveats). Update.
- `SettingsScreen.kt:323` claim ledger says “Android instrumentation tests compile” instead of 39/39 pass; `STATUS.md:69` admits this. Update UI copy or explicitly label as stale in UI.
- `DeviceScreen.kt:340` “no issuer private key is compiled in” / `SECURITY_V2.md:172` “carry no issuer private key” — scope to factory seed; vector test seeds remain in assets (F4).
- `README.md:25` “debug factory seed lives only in debug BuildConfig” — also `tools/factory_test_key.json:3`, `DataV2Test.kt:58`; say “compiled only into debug BuildConfig.”
- `README.md:26` “paste-ring fallback removed” — own-ring import paste field remains intentionally (`DeviceScreen.kt:283-308`, `LetheRoot.kt:430-449`); say “no peer ring-paste fallback.”
- `STATUS.md:66` last-seen counters recorded on successful peer reads — `recordSeen` before AOTBC score validation (`LetheViewModel.kt:913-925`); a failed AOTBC read can advance last-seen. Reorder or qualify.
- `TESTING.md:208` asks for commit/JDK/etc per archived run; no manifest file; evidence XML contains hostname `BENEDICT_LAP` and lint XML `C:\Users\bened\...` despite `3ddebae` “remove all personal attributions” (minor scrub/provenance residue).
- `README.md:203` / `STATUS.md:60` / `TESTING.md:175` / `CHANGELOG_V2.md:86` orphan sweep validation false (F3).
- `README.md:8` says “UI … verified” broadly; UI has no Compose/UI tests, only code review/manual/hardware pending. Qualify “UI code present; only statically reviewed, no Compose tests; hardware pending.”

### F14 (What is accurate and should not be weakened)

- 85/85 JVM, 33/33 Python, 39/39 archived instrumentation counts and XML contents (with pre-R1/not re-run caveat) are real; fresh JVM and Python runs reproduced.
- APK sizes/hashes, vector size/hash/three copies, lint 0 errors/13 warnings are real.
- Release APK contains no factory seed hex/raw bytes; debug APK contains it in DEX (expected).
- Tamarin is correctly labeled draft/not machine-checked/no output.txt in SECURITY/PAPER/PATENT/verification README; no target doc claims formal verification.
- Physical NFC/TERA/AOTBC/Wi-Fi Direct remains pending and is consistently disclosed; emulator XML has no NFC/Wi-Fi Direct test.
- No target v2 doc claims NIST SP 800-88 compliance, TEE/StrongBox hardware backing, post-quantum security, or “unhackable”; the only NIST positive claim is legacy root README line 95.
- R1 real-PIN gate is implemented in `LetheViewModel.kt:685-729` and `SettingsScreen.kt:363-409`; APK contains R1 strings; no instrumentation re-run after R1 is honestly disclosed.
- Mandatory `meta.aotbc`, time-lock receipt/view semantics, single-decoy code, `destroyAllExceptDecoy` code, manifestKey HKDF invariant, corrupt CoRDe fail-closed, PIN `remember` state, cache scrub are real in code/tests (except orphan-sweep test gap).
- Root `lethe_attacks.py` (15 blocked), basepaper `attacks.py` (14 SAFE) and `self_test.py` pass.

## 4. Concrete edits / withdrawals

### Must withdraw or fix before calling docs final

1. **Withdraw/qualify “no package list while locked”** everywhere until Home is gated:
   - `README.md:8,68`, `STATUS.md:22`, `CHANGELOG_V2.md:48`, `ARCHITECTURE_V2.md:95,202`, `PATENT_DISCLOSURE_V2.md:45`, root `README.md:10`.
   - Either gate `HomeScreen` recent packages when `coRdeEnabled && (vaultLocked || !vaultUnlocked)` (and `LetheRoot.kt:146` title) or say: “Vault tab, package detail and Settings hide packages while locked; Home currently shows recent package cards while locked.”
2. **Withdraw/implement “Transfer/Settings/Dev sensitive content is gated”** (`SECURITY_V2.md:152`). If not gating, remove sentence; if gating, add checks and tests.
3. **Withdraw “no decoy/duress indicators anywhere” / “no indicators when lock enabled”** (`HARDWARE_TEST_GUIDE.md:219,417`, `README.md:8,69`, `STATUS.md:22`, `PATENT_DISCLOSURE_V2.md:45,300`, root `README.md:10`) until static copy is removed/gated; or qualify “no current-mode/decoy-package indicators; static CoRDe/duress help copy remains (R2).”
4. **Withdraw orphan-slot emulator validation** (`README.md:203`, `STATUS.md:60`, `TESTING.md:175`, `CHANGELOG_V2.md:86`); say “implemented; orphan-slot sweep untested.” Add instrumentation test for orphan slot file (and optionally orphan Keystore alias) if claiming tested.
5. **Correct release-asset seed wording** (`README.md:114,191`, `STATUS.md:46`, `TESTING.md:118`, `CHANGELOG_V2.md:85`, `ARCHITECTURE_V2.md:62,120`, `SECURITY_V2.md:27,172`, root `README.md:25`): “No factory seed; public v1/v2 vector test fixtures (including unpinned v1/v2 test issuer seeds) remain in assets.”
6. **Relabel “Independent review”** (`REVIEW_V2_FINAL.md:1`, `PAPER_NOTES_V2.md:102`) to “separate-context AI-assisted internal review (same model family)”; do not cite as independent human audit.
7. **Remove root README NIST SP 800-88 line** (`../README.md:95`), qualify “Resistant to all known attack vectors” (`:33`), mark legacy section historical, fix `lethe_self_test.py` “green” (`:64`), update stale checklist (`:177`).
8. **Fix v1 harness claims**: `TESTING.md:69` and root `README.md:64`; either restore `_reference`/issuer fixture or state not runnable/green in this clone.
9. **Fix legacy/core claims**: `ARCHITECTURE_V2.md:18,25,27`, `STATUS.md:23`, `README.md:36`, `PAPER_NOTES_V2.md:128`, `PATENT_DISCLOSURE_V2.md:33`.
10. **Fix formal-verification stale wording**: `STATUS.md:61`, `README.md:211`; mention draft Tamarin model exists, not machine-checked.
11. **Withdraw “vectors/Python output archived”** (`SECURITY_V2.md:156`) or add `v2-python.txt` and vector-hash file (plus run manifest per `TESTING.md:208`).
12. **Fix `REVIEW_V2_FINAL.md` stale sections** (`:9,22,24,25,123,147,184`) and `PAPER_NOTES_V2.md:102`; mark §1–6 pre-remediation or update.
13. **Fix JVM assertion claim** (`TESTING.md:97`) and make `V2SelfTestTest` exact 22/30/14 if that is what docs promise.
14. **Fix minor UI/docs copy**: `SettingsScreen.kt:323` “instrumentation tests compile” → passed (pre-R1); `DeviceScreen.kt:340` factory seed scope; `README.md:25` seed location; `README.md:26` own-ring import nuance; `STATUS.md:66` last-seen order; `HARDWARE_TEST_GUIDE.md:301` “read failed”; `:137` exact amber note; `:334` audit vs decode; `:432` R1/instrumentation framing; `PAPER_NOTES_V2.md:199` 11 vector groups; UI present-tense hardware copy (Home/Transfer/Settings/Dev) → “implemented; physical hardware validation pending.”

### Evidence needed before any “validated/verified” upgrade

- A real physical two-phone run per HARDWARE guide: screenshots, audit logs, completed checklist, device models/API/version, NFC/TERA/AOTBC/Wi-Fi Direct results; archive under `docs/eval/raw/` with manifest.
- Orphan-slot sweep instrumentation/JVM test with orphan `.slot` (and alias) assertions.
- Compose/instrumentation test for R1 disable dialog (real/duress/wrong/empty PIN) and for Home locked package hiding if fixed.
- Exact 22/30/14 assertions in `V2SelfTestTest`.
- Archived `v2-python.txt`, vector hash file, and run manifest with commit/JDK/Python/cryptography/OS/app version/command for each run.
- Tamarin run with pinned version and archived `output.txt` + per-lemma status before any “formally verified” wording.
- Human/third-party independent review if the word “independent” is to remain.

## 5. Suggested safe wording examples

- **Privacy:** “Vault tab and package detail require unlock; Settings hides its package list when the lock is enabled. Home currently still renders recent package cards while locked — fix pending.” (Until fixed, do not say “no package list while locked.”)
- **CoRDe UI:** “No current-mode/decoy-package indicator is shown in the vault/settings state UI; static CoRDe/duress help copy remains visible (R2).”
- **Orphan sweep:** “`destroyAllExceptDecoy` implements an orphan `.slot` sweep; this path is not yet covered by the archived 39/39 instrumentation run.”
- **Seeds:** “Release APK contains no factory issuer seed hex/raw bytes; assets contain committed public v1/v2 test vector fixtures (separate unpinned test issuer seeds), so release cannot mint rings accepted by the pinned verifier issuer.”
- **Review:** “Separate-context AI-assisted internal review (same provider/model family; not an independent human audit).”
- **v1 core:** “v1 wire-protocol files remain for legacy tests; shared primitives (`Crypto`, `KeySlot`, `LetheException`, helpers) are used by v2. `core/v2` is pure JVM logic except `IssuerV2` BuildConfig wiring.”
- **Tamarin:** “No machine-checked formal verification. Draft Tamarin model exists at `verification/tamarin/lethe_v2.spthy`; not parsed/proved; no `output.txt`.”

## 6. Claim-by-claim quick verdicts for the target docs

| Document | Overall |
|---|---|
| `README.md` (android) | Test/APK/vector/seed-factory claims verified; **false/overstated**: no package list while locked, no decoy/duress indicators, orphan-sweep emulator validation, release assets only one seed, UI broadly “verified,” debug seed only BuildConfig, own-ring paste wording, Tamarin plan-only. |
| `docs/STATUS.md` | Counts/hashes/R1 verified; **false/overstated**: no package list while locked, no indicators, orphan sweep emulator, “No Tamarin/other model,” v1 core legacy-only, release assets only one seed, last-seen successful reads. |
| `docs/TESTING.md` | Commands/counts/APK/vector/lint verified; **false/overstated**: JVM tests assert counts, v1 `check_reference.py` retained/runnable, instrumentation orphan sweep, archived v2-python/vector hash, release assets only one seed. |
| `docs/HARDWARE_TEST_GUIDE.md` | Labels mostly match UI; **false/overstated**: “no decoy/duress indicators anywhere” (static copy), minor error strings/punctuation, R1 framing contradiction; physical pending honest. |
| `docs/CHANGELOG_V2.md` | Mostly accurate; **false/overstated**: no package list while locked, orphan sweep emulator, release assets only one seed, no indicators; v1 core legacy-only. |
| `docs/ARCHITECTURE_V2.md` | Mostly accurate; **false/overstated**: core/v2 pure JVM/no Android imports (BuildConfig), v1 core not referenced by product UI (shared primitives/KeySlot), release assets only one seed, no package list while locked broad context. |
| `docs/REVIEW_V2_FINAL.md` | Final fix verification mostly real, but **contradictory/stale** §§1–6 (hash, APK sizes, 37/not run, PASS WITH FIXES, High remain), “independent” provenance unsubstantiated. |
| `docs/SECURITY_V2.md` | Strong claim discipline; **false/overstated**: Transfer/Settings/Dev gated, vectors/Python archived, release no issuer private key (scope), UI hides markers (static copy), orphan sweep maybe implied; Tamarin/pending/NIST/TEE honest. |
| `docs/PAPER_NOTES_V2.md` | Mostly honest; **stale/overstated**: review “PASS WITH FIXES”/independent, 10 vector groups, physical pending accurate, Tamarin draft accurate. |
| `docs/PATENT_DISCLOSURE_V2.md` | Mostly honest; **overstated**: package lists while locked/enabled, UI hides markers, release no issuer private key scope; disclaimers strong, counts/hashes accurate. |
| Root `README.md` | v2 section mostly matches android README (same caveats); **legacy section has false/overstated NIST SP 800-88, “Resistant to all known attack vectors,” stale unchecked checklist, v1 self-test “green” false, simulated wording conflicts with v2 hardware-only narrative.** |
