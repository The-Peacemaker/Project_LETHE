# LETHE v2 — Evaluation Plan

Purpose: turn the implemented v2 Android product flow into paper-grade,
reproducible evidence without overclaiming. This plan distinguishes **what is
already run and archived** (Kotlin JVM tests, Python harness, cross-language
vectors, lint, APK builds, API 34 emulator instrumentation) from **what still
requires physical phones/NFC tags** (two-phone NFC/TERA/AOTBC/Wi-Fi Direct
measurements, H2 relay experiment, physical erasure/duress run) and from
**formal verification** (Tamarin model is a **DRAFT — NOT MACHINE-CHECKED**;
no lemma proved). If a mechanism is not exercised on the required hardware,
record "not tested (hardware unavailable)", never a pass.

Final verified snapshot (2027-01-01, app 2.0.0, versionCode 3):

- JVM **85/85**: `V2ProtocolTest` 58 (26 invariants + 32 attacks),
  `V2SelfTestTest` 3 methods → 22 invariants / 30 attacks / 14 vector checks,
  `RealSessionV2Test` 10, `DataV2Test` 7, v1 legacy `CoreProtocolTest` 4 +
  `RealSessionTest` 3.
- Instrumentation **39/39** on API 34 emulator
  (`smarterphone-test(AVD) - 14`; recorded before the UI-only post-review R1
  change; JVM 85/85 re-run after R1; lint 0 errors; release seed scan
  hits=[]): KeystoreIntegrationTest 4,
  VaultIntegrationTest 11, TwoPhoneLoopbackTest 1, V2DataInstrumentationTest
  7 (incl. `cordeCorruptStateFailsClosedAndCannotUnlock`),
  VaultV2IntegrationTest 15 (incl. `markDecoyEnforcesSingleDesignatedDecoy`,
  `failedDuressDestructionIsRetriedAndLeavesDecoyIntact`,
  `timeLockedPolicyDeniesWithoutConsumingOrDestroyingTheSlot`),
  TwoPhoneLoopbackV2Test 1 (real sockets).
- Python reference **33/33**; vectors 816,305 B SHA-256
  `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`
  (identical in `tools/vectors/`, `app/src/main/assets/`,
  `app/src/test/resources/`); lint 0 errors/13 warnings.
- APKs: debug 22,355,486 B SHA-256
  `21B9DBBBB16E8CA4D199AAFB4BA90BC5CE353BD94E50D34DF36C78437793A823`
  (factory build, contains documented test seed); release 14,864,391 B
  SHA-256 `2159172973B958165CFF2514FCA892BC667CBC8AC9714111122B948918329B23`
  (verifier-only, no factory seed hex/bytes in DEX, hides v1 legacy suites
  requiring factory provisioning; still debug-signed).
- Product flow: fully wired v2, hardware-only Android (`AppContainer`,
  `LetheViewModel`, `NfcScreen`, `DeviceScreen`, `TransferScreen`,
  `VaultScreen`, `SettingsScreen`, `DevScreen`, `HomeScreen`).
  `CeremonyScreen.kt` and `domain/CeremonyRunner.kt` deleted; no single-phone
  simulation, no peer ring-paste fallback in product UI; v1 code retained only
  as legacy reference/tests.
- Physical NFC NTAG215/TERA/AOTBC/Wi-Fi Direct: **pending** (the two test
  phones + two NTAG215 rings; procedure in `HARDWARE_TEST_GUIDE.md` and §7).

Hypotheses and their v2 mapping:

| ID | Hypothesis | v2 implementation under test | Evidence type | Status |
|---|---|---|---|---|
| **H1a** | The v2 core rejects the scripted adversarial battery and satisfies the positive invariants | `core/v2/*.kt`; `V2ProtocolTest.kt` (26 invariants, 32 attacks); `V2SelfTestTest.kt` (22/30/14); `check_v2_reference.py` (33 checks) | Deterministic pass/fail (JVM + Python) | **Done and archived** (85/85 JVM, 33/33 Python) |
| **H1b** | Kotlin v2 and Python v2 are byte-identical for all committed wire formats | `TapV2.kt`, `KeysV2.kt`, `TransferV2.kt`, `PolicyV2.kt`, `TeraV2.kt`, `CoRDe.kt` vs `reference_v2.py`; `lethe_v2_vectors.json` | Byte comparison + regenerated vectors | **Done** (14/14 vector checks, 3 identical copies, SHA-256 `4e109aa6…c053ea`) |
| **H1c** | The wired Android flow enforces vault/CoRDe/time-lock/erasure/loopback behaviour on device | `VaultStoreV2`, `CoRDeStore`, `SealedKeySlotStore`, `RealSessionV2`; emulator instrumentation | Instrumented tests on API 34 emulator | **Done on emulator** (39/39); physical phone pending |
| **H2** | A measured AOTBC separates physical-tap sessions from relayed/remote attempts at threshold 0.7 without affecting key derivation | `V2.aotbcScore`, `AotbcInput`, `HandshakeV2.audit`; `AotbcCollector` + `NfcScreen` measured wiring | Controlled experiment, classification metrics | Wiring implemented; **physical experiment pending** |
| **H3** | v2 overhead (FSKE HKDF, deterministic nonce, 164-B AAD, manifest/receipt HMAC, atomic file open) is acceptable on mobile hardware | `TransferV2.sealBytes/openBytes/sealFile/openFile/verifyStaged`, `KeysV2.chunkKey` | Latency, throughput, memory, energy proxy | Harness/spec ready; JVM + phone measurements pending |
| **H4** | Erasure and duress semantics hold in the cooperating runtime: final view destroys the keyslot and denies re-access; duress destroys all real slots except single designated decoy and opens decoy without real plaintext | `VaultStoreV2` (`viewPackage`, `destroyAllExceptDecoy`, `markDecoy`), `CoRDeStore`, `CoRDe.classify`, UI gating | Instrumented device tests, observed state | **Emulator 39/39 covers vault/CoRDe/erasure**; physical phone run pending |
| **H5** | TERA detects rollback/replayed tag copies at next self-attestation/peer pin and caps AOTBC when missing, within its clone-window limit | `TeraV2.checkSelfAttest/checkPeerPin/parseAndVerify`, `NfcRing` two-record NDEF, `TeraStore`, `NfcScreen` | Device tests with NTAG215 tags; counter logs | JVM/emulator store tests done; **physical NTAG215 run pending** |

## 1. H1a — deterministic adversarial battery

**Procedure (already run; re-run for the paper build).**

1. Run `./gradlew testDebugUnitTest` (or
   `--tests "com.projectlethe.app.V2ProtocolTest"` etc.); archived XML under
   `docs/test-results/TEST-com.projectlethe.app.{V2ProtocolTest,V2SelfTestTest,RealSessionV2Test,DataV2Test,CoreProtocolTest,RealSessionTest}.xml`.
2. Run `python tools/check_v2_reference.py`; capture output to
   `docs/test-results/v2-python.txt` if not already archived.
3. Record counts: **85/85 JVM** (58 v2 core = 26 invariants + 32 attacks;
   `V2SelfTestTest` 22/22, 30/30, 14/14; `RealSessionV2Test` 10;
   `DataV2Test` 7; v1 legacy 4 + 3), **33/33 Python checks**, exit codes and
   exact commit hash.
4. Record emulator instrumentation separately (see §5/§8): **39/39** on
   API 34 emulator, 0 failures/errors/skipped; physical hardware not covered.

**Metrics.** pass/fail per test; total pass rate (expected 85/85 and 33/33 if
the tree is consistent); list of any failure with stack trace.

**Sample size.** One deterministic run per build hash; repeat on a second
machine/JDK to catch environment dependence (record OS/JDK/Python/
`cryptography` versions).

**Honesty notes.** These are scripted, deterministic checks authored with
the protocol; they are not independent red-teaming, not statistical, and not
a proof. Report as "32/32 scripted negative cases rejected in the JVM suite",
never "secure against attacks". `attack32` covers policy-digest mismatch in
all `enforcePolicy` overloads.

## 2. H1b — cross-language conformance

**Procedure.**

1. Run `python tools/generate_v2_vectors.py` and compare SHA-256 of the three
   copies (`tools/vectors/`, `app/src/main/assets/`, `app/src/test/resources/`);
   `check_v2_reference.py` verifies byte equality. Final file: 816,305 B,
   SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`.
2. From the Kotlin suite, confirm vector-driven assertions cover: vector
   fixture issuer and rings; identities; AOTBC cases; Tap1/Tap2 canonical
   bytes and signatures; response canonical bytes; session/master/manifest/
   receipt keys; FSKE chunk keys; flight frames (seal/open/staged); manifest
   and receipt MACs; PCCP policy digest, envelope signature, integrity, MAC;
   TERA record; CoRDe verifier/classify fixtures.
3. Record the vector file SHA-256 and schema version (2), and the number of
   vector groups/checks (schema, test_issuer, rings, identities, aotbc, taps,
   session, flight, pccp, tera, corde; 14 checks in `V2VectorChecks`).
4. Note issuer separation: the vector fixture issuer (seed
   `8df43a26…60e2`, pub `98e5a656…c8642`) is distinct from the debug factory
   issuer (seed `5e1f…cdef`, pub `95543b1e…e8dd416`) and is not pinned by the
   verifier.

**Metrics.** number of byte-identical fields/groups; any mismatch; file
hashes. **Sample size.** One canonical fixture set per commit.

**Honesty notes.** Kotlin `createState` draws two independent CoRDe salts
(one per PIN); Python `create_pin_vault` uses one salt; vector fixtures encode
the chosen API (checked). Canonical JSON parity is tested by `invariant03`;
Unicode/float edge cases should be extended before claiming general parity.

## 3. H2 — measured AOTBC (physical experiment pending)

**Current state.** The app measures tap duration, accelerometer motion
variance, retries and TERA attestation (`AotbcCollector`, sampled during the
peer-ring NFC read in `NfcScreen`), signs the mandatory `meta.aotbc`, and the
receiver recomputes the formula and fails closed below 0.7 (`HandshakeV2`).
JVM tests cover formula/negatives/missing-aotbc rejection; emulator tests
cover collector behaviour with/without accelerometer. **No physical relay or
two-phone separation experiment has been run.**

**Design (two-phone hardware run).** Two conditions: (a) physical tap between
two phones with NTAG215 rings; (b) relay/remote attempts (e.g., a third device
bridging or replaying taps without a physical tap; Wi-Fi Direct at distance).
For each attempt record the four inputs, computed score, `attestation` (TERA
present), and outcome at threshold 0.7. Vary: tap duration (fast < 80 ms,
normal 80–1500 ms, slow > 1500 ms), motion variance (still vs walking),
retries (0, 1, 2, 3), TERA present/absent.

**Metrics.** score distribution per condition (median, IQR, min/max);
acceptance rate at 0.7; false-accept (relayed accepted) and false-reject
(physical rejected) rates with Wilson 95% CIs; ROC/AUC if scores vary;
ablation of the 0.20/0.20/0.20/0.40 weights; effect of TERA absence (cap
0.6).

**Sample size.** ≥ 30 physical taps and ≥ 30 relay attempts per condition
cell; ≥ 100 per condition overall if feasible. Pre-register the threshold
(0.7) and avoid tuning on test data; if weights are recalibrated, report the
calibration set separately.

**Honesty notes.** AOTBC is an admission heuristic, not a distance-bounding
or relay-proof mechanism. Inputs are measured by the sender and self-reported
in the signed tap; `attestation` is a signed boolean in core and only tied to
a valid TERA read by the UI flow. Relay success/failure depends on the attack
implementation and environment; report the attack model. Never claim "relay
resistant" from a lab separation; claim "separated in our setup with these
inputs".

## 4. H3 — performance and overhead

**Offline harness spec (`tools/bench_v2.py` or Kotlin JVM harness; not yet
implemented in the tree — DevScreen has a v2 file-flight benchmark).**

- Language: Kotlin/JVM for the implementation under test; Python reference
  for cross-check only (not for performance claims).
- Warmup: 2 000 iterations for micro-ops; 2 full flights for file ops.
- Repetitions: micro-ops ≥ 10 000; file ops ≥ 10 per size (≥ 30 for 1 MiB
  and 10 MiB); report median, p95, min, max, IQR.
- File sizes: 0 B, 1 B, 65 535 B, 65 536 B, 65 537 B, 131 072 B, 1 MiB,
  10 MiB, 100 MiB (100 MiB optional on phone).
- Timed regions: `TapCodecV2.signMessage`, `LetheDeviceV2.audit` (via
  handshake), full handshake (`bootstrapTap`+`receiveTap`+`completeHandshake`),
  `KeysV2.chunkKey`, `TransferV2.sealBytes`, `openBytes`, `verifyStaged`
  (streaming file path), `sealFile`, `openFile`, `PccpV2.seal`,
  `PccpV2.enforcePolicy`, `TeraV2` create/verify, `CoRDe.createVerifier`/
  `classify`.
- Memory: for 100 MiB, measure heap delta after `System.gc()` before/after
  `sealBytes`/`openBytes`; note `openBytes` retains plaintext, `sealBytes`
  retains ciphertext+plaintext, `openFile` streams to disk. On Android use
  `Debug.getNativeHeapAllocatedSize`/profiler and report method.
- Energy proxy (phone): battery percent delta or `dumpsys batterystats` per
  condition; optional, label as coarse.
- Record device/SoC/API/JDK/build hash/governor/temperature.

**Metrics.** ms per op, MB/s (plaintext MB / elapsed s), chunks/s, bytes
overhead per chunk (33 bytes frame overhead), total ciphertext size,
memory peak, CPU time if available.

**Baselines.** v1 flight (`core/Transfer.kt` / v1 tests) for overhead
comparison at the same sizes; optionally raw AES-GCM without FSKE/AAD to
isolate HKDF+AAD cost. Keep v1 baseline clearly labelled (v1 uses random
nonces and a single key).

**Phone procedure.** Use the debug build with the DevScreen benchmark or an
instrumentation test; disable battery saver, keep screen on, record charging
state; run per file size in ascending order; discard first run after install;
note thermal throttling. Do not mix emulator and phone numbers.

**Sample size.** As above; report n per cell.

## 5. H4 — erasure and duress semantics

**Already covered on API 34 emulator (39/39 instrumentation).**

- `VaultV2IntegrationTest` (15): one-view/two-view erasure
  (`oneViewDestroysWrappingKeyAndSlotWhileCiphertextRemains`,
  `twoViewsAreEnforcedAndTheSecondDestroysTheKey`), expiry destruction,
  tampered ciphertext fail-closed and view consumption, tampered envelope/
  manifest/peer rejected before slot use, wrong viewer/recipient rejected,
  time-lock denial without consuming/destroying the slot, single-decoy
  invariant (`markDecoyEnforcesSingleDesignatedDecoy`), decoy survival
  (`decoyPackageSurvivesDestroyAllExceptDecoy`), failed-duress retry
  (`failedDuressDestructionIsRetriedAndLeavesDecoyIntact`), deletion and
  cache clearing.
- `V2DataInstrumentationTest` (7): CoRDe store setup/classify/persist/disable
  and corrupt-state fail-closed (`cordeCorruptStateFailsClosedAndCannotUnlock`).
- Post-review R1 (UI/ViewModel-only, after the 39/39 instrumentation run):
  `LetheViewModel.disableCoRDe` requires re-entering the real PIN before
  disabling CoRDe/vault lock from Settings; duress or wrong PIN is rejected
  without disabling or unlocking. JVM 85/85 re-run after R1; lint 0 errors;
  release seed scan hits=[].
- `VaultIntegrationTest` (11) + `KeystoreIntegrationTest` (4) cover the
  underlying Keystore/wrapping/v1 vault path; `TwoPhoneLoopbackV2Test` (1)
  covers real-socket v2 session → vault one-view erasure.

**Physical phone procedure (pending).**

1. Create a package with `max_views=1`; view once; verify plaintext is
   delivered; verify (a) second view shows access denied/key destroyed; (b)
   the per-package wrapping alias is absent (debug log / strict
   `KeyStore.containsAlias` check); (c) slot file is zeroed/unlinked; (d)
   plaintext cache is cleared per policy. Repeat 5×; also `max_views=2` (two
   views, third denied) and expiry before view.
2. Crash injection: kill the process between successful decrypt and destroy;
   relaunch; confirm no new view and cleanup retry. Repeat 5×.
3. Duress: set real PIN, duress PIN, single designated decoy; enter duress
   PIN; verify all real slots destroyed (debug), decoy only visible/openable,
   real package unreadable, UI hides decoy/duress markers and uses neutral
   notices; then on a fresh package enter real PIN and verify normal open;
   wrong PIN yields NONE; corrupt CoRDe state keeps vault locked. Post-review
   R1: disabling CoRDe/vault lock from Settings requires re-entering the real
   PIN (`LetheViewModel.disableCoRDe`); a duress or wrong PIN is rejected
   without disabling the lock or unlocking the vault — verify this too.
   Repeat 5×.
4. Time-lock: send a package with `not_before` future (+1/+5 min); verify
   receiver accepts/stages and view denies "policy not yet valid
   (time-locked)" without consuming the slot, then succeeds after the time.

**Metrics.** pass/fail per observation; time from final view to confirmed
deletion (ms); number of retries; denial message; decoy-open latency; count
of real plaintext leaks (must be 0 in duress).

**Honesty notes.** Crypto-erase style only: deleting the Keystore key is the
defensible step. No claim that NAND blocks are erased; no NIST SP 800-88
claim; plaintext delivered to the viewer is outside the guarantee. CoRDe is
procedural and not undetectable if the real PIN is coerced; the UI is a
research prototype. Corrupt state fails closed (locked, classify NONE).

## 6. H5 — TERA behaviour (two-record NFC wired; physical run pending)

**Current state.** `NfcRing` reads/writes two NDEF records (ring 128 B + TERA
105 B) with strict validation and read-back; `TeraStore` stores own and
last-seen counters per `ring_hash16`; `NfcScreen` has `READ_PEER`,
`READ_VERIFY`, `WRITE_OWN`, `ATTEST_OWN`; `TeraV2` JVM tests cover layout/
rollback/replay; emulator tests cover the store. **Physical NTAG215 reads/
writes, tearing and clone-window checks are pending.**

**Procedure.**

1. Write ring + TERA(counter=0) to an NTAG215 (Device → Write ring + TERA to
   NFC tag); read back and verify; repeat 5× per tag; record NFC read/write
   ms and failures.
2. Owner self-attest (Device → Attest ring): verify counter equals local,
   increment to 1, write, read back; repeat 10×; record counter progression
   and local store.
3. Rollback: keep a copy of the counter=0 tag (or an old tag image written to
   a second tag); after self-attest to counter=1, present the old copy to
   peer pin; expect `checkPeerPin` rejection ("rollback detected"). Record
   counters and error.
4. Clone window: copy tag at counter=c, use copy at a second peer before
   owner increments; record whether accepted (expected: accepted — this is
   the honest limit); then increment and present copy; expect rejection.
5. Missing/tampered TERA: remove second record or flip a byte; hardware flow
   must set `attestation=false`, AOTBC score ≤ 0.6, rejected at 0.7; record
   error. (Core `LetheDeviceV2` alone does not enforce this link; the
   `NfcScreen`/UI flow requires a valid TERA read before pinning.)
6. Tearing/endurance (optional): interrupt write mid-record, observe NDEF
   validity and recovery; record failures; do not claim atomic tag writes.

**Metrics.** detection rate (expected 100% for stale/rolled-back copies at
next check, deterministic); clone-window acceptance (expected 100% within
window); NFC latency; write failure rate; counter overflow not tested.

**Honesty notes.** TERA detects stale/rolled-back copies at the next check;
it does not prevent simultaneous clones and does not replace the device key.
Tag lock bits only prevent rewrites, not cloning. TERA clone window is a
disclosed limit.

## 7. Two-phone measurement protocol (the two test devices + NTAG215 rings)

**Equipment.** Two physical Android phones; ≥ 2 NTAG215 tags (more for
rollback copies); debug APK (factory-enabled, documented test seed) or
release APK with imported factory-provisioned ring images; USB for logcat;
optional stopwatch. Record: phone models, Android API, SoC, RAM, app build
hash, tag type/UID (public), date/time UTC, clock offsets between phones.

**Run matrix (minimum).**

| Factor | Levels |
|---|---|
| File size | 0 B, 1 B, 65 536 B, 65 537 B, 1 MiB, 10 MiB |
| Direction | A→B and B→A (at least one size each; full sizes one direction) |
| Link | Wi-Fi Direct if available; manual-IP TCP otherwise (record which) |
| Repetitions | ≥ 10 per cell (≥ 30 for 1 MiB and 10 MiB if time) |
| Policy | max_views=1; max_views=2; time-locked (future); expired; wrong recipient |
| Attack spot-checks | tampered frame, reordered frame, truncated file, forged manifest MAC, policy edit, wrong session, replay tap, stale tap, AOTBC < 0.7, TERA rollback |
| Erasure | after each permitted view: second-access denial + alias absence |
| Duress | CoRDe real/duress/decoy, real-slot destruction, decoy-only UI, neutral notices |

**Per-run procedure.** Sync clocks; start logcat with a unique `run_id` tag;
perform NFC pin read of peer ring + TERA (record ms and AOTBC inputs);
Tap1/Tap2 handshake (record ms); seal file (record ms, bytes); send (record
ms); receiver stage/verify (record ms); accept (record ms); view (record ms);
verify destruction (record ms and outcome). Never log keys, PINs or plaintext.
Save logcat + CSV row per run.

**Raw-data format.**

CSV (one row per timed event, or one row per run with JSON `events` column):

```
run_id,date_utc,phone_model,android_api,soc,app_build,keystore_level,
role,peer_model,link_type,tag_id,file_name,file_bytes,chunk_count,
phase,start_elapsed_ms,end_elapsed_ms,duration_ms,result,error_code,
clock_offset_ms,nfc_note,thermal_note,battery_pct,notes
```

JSON lines alternative:

```json
{"run_id":"20270101-001","date_utc":"2027-01-01T20:00:00Z","device":{"model":"...","api":34,"soc":"...","build":"<sha>","keystore_level":"software"},"peer":{"model":"...","link":"wifi_direct"},"tag":{"uid":"...","type":"NTAG215"},"file":{"name":"test-1MiB.bin","bytes":1048576,"chunks":16},"events":[{"phase":"seal","start_ms":1234.5,"end_ms":1260.1,"result":"ok"},{"phase":"send","start_ms":1260.2,"end_ms":1310.0,"result":"ok"}],"result":"ok","notes":""}
```

Store raw files under `docs/eval/raw/` (new directory, not created by this
doc) with a README describing the build and procedure. Compute summaries with
a script and keep the script alongside.

**Sample sizes.** Minimum 10 runs per (size, direction) cell; 30 for headline
sizes (1 MiB, 10 MiB); 30 physical vs 30 relay for H2; 5 repeats for each
erasure/duress/TERA case. Report n, median, IQR, min, max; for pass/fail give
counts and Wilson CI if generalising.

## 8. Device and radio matrix

| Layer | Emulator (existing, API 34) | Two phones (target) | Notes |
|---|---|---|---|
| Android API 34 x86_64 emulator | v2 app + 39/39 instrumentation | — | Keystore reported `software`; no NFC; no Wi-Fi Direct |
| Phone A (API ?, model ?) | — | required | fill in |
| Phone B (API ?, model ?) | — | required | fill in |
| NFC NTAG215 (ring only) | not possible | required | v1 legacy path; v2 uses two records |
| NFC NTAG215 (ring + TERA) | not possible | required for H5 | `NfcRing` two-record code implemented |
| Wi-Fi Direct | untested | preferred | group formation; link encryption is transport-only |
| Manual-IP TCP | exercised on emulators (`TwoPhoneLoopbackV2Test`) | fallback | plain TCP, hostile link |
| Bluetooth/QR | not implemented | not in scope | do not claim |

Record for each: OS/API, SoC, RAM, NFC chipset/NDEF support, Wi-Fi Direct
support, screen state, battery, thermal state, date.

## 9. Offline benchmark harness specification (implementation checklist)

Create `tools/bench_v2.py` (Python reference only for sanity) and a Kotlin
JVM benchmark (e.g. `app/src/test/java/.../V2Benchmark.kt` or a Gradle task);
DevScreen currently has a v2 file-flight benchmark UI for on-device runs.

1. Deterministic fixtures: fixed keys/rings from `generate_v2_vectors.py`
   (public test material only); no randomness in timing loop except where
   the operation requires it (pre-generate ephemeral keys if measuring pure
   seal).
2. Timers: `System.nanoTime()`; wrap each op; subtract nothing; report
   wall-clock; optionally `ThreadMXBean` CPU time.
3. Iterations: warmup 2 000; measure 10 000 for micro-ops; 10/30 for file
   ops; GC hint between file ops; record `Runtime` memory before/after.
4. Output JSON with `{commit, jdk, os, cpu, op, size_bytes, n, median_ms,
   p95_ms, min_ms, max_ms, iqr_ms, throughput_mb_s, mem_delta_bytes}` and a
   CSV twin.
5. Include v1 baseline (`core/Transfer.kt`) and raw-AES baseline if easy;
   label algorithms and whether nonce is random vs deterministic.
6. Do not benchmark the Python reference for performance claims; use it only
   for cross-checks.

## 10. Tamarin / formal verification status

- Draft artefacts: `verification/tamarin/lethe_v2.spthy`, `README.md`,
  `run.sh`, `Makefile`; `verification/README.md`.
- Status: **DRAFT — NOT MACHINE-CHECKED** (tamarin-prover unavailable in the
  build environment; no `output.txt`; no lemma proved). The draft reflects
  implemented fixes (policy-digest recomputation, mandatory/measured AOTBC
  gate, single designated decoy / CoRDe branch, TERA counter, time-lock
  semantics) at symbolic level only.
- Run protocol per `TAMARIN_PLAN_V2.md` §8 once Tamarin is available; archive
  version, command, date, commit and per-lemma results; report failures/
  counterexamples honestly.
- No paper/patent/UI/claim-ledger statement may say "formally verified",
  "Tamarin-proven" or "machine-checked" until a clean archived run exists.

## 11. How this integrates into the paper

- **Table T6** reports two-phone median/IQR per file size for handshake,
  seal, send, stage, accept, view, erase, with n and build hash.
- **Figure** plots throughput vs file size for v1 vs v2 and seal vs open;
  annotate chunk count and 33-byte frame overhead.
- **Table** for H1a/H1b/H1c: test counts (85 JVM, 39 emulator instrumentation,
  33 Python, 22/30/14 self-test, 14 vectors), vector group counts/hash,
  pass/fail, commit.
- **Table** for H2: confusion matrix / acceptance rates with CIs and the
  honest note that AOTBC inputs are measured on the sender's phone and
  self-reported; physical experiment pending.
- **Table** for H4/H5: observed outcomes (destroyed/denied, duress/decoy,
  rollback rejected, clone window accepted) with emulator vs physical phone
  separated and "not tested (hardware unavailable)" where applicable.
- **Limitations** section repeats the honesty notes verbatim: deterministic
  battery ≠ proof; no formal verification (Tamarin draft not checked); AOTBC
  admission heuristic; TERA clone window; CoRDe procedural and UI research
  prototype; crypto-erase not NAND sanitisation; classical crypto;
  best-effort wiping; physical hardware validation pending; viewPackage
  metadata-default cooperation; multi-policy primary binding.

## 12. Execution checklist (ordered)

1. **Done:** archive H1a/H1b/H1c results (85/85 JVM, 39/39 emulator
   instrumentation, 33/33 Python, 14/14 vectors, vector SHA-256
   `4e109aa6…c053ea`, lint 0 errors/13 warnings, APK hashes) with commit hash.
2. **Done:** integration fixes from `REVIEW_V2_FINAL.md` (policy digest
   recompute, mandatory AOTBC, sender pin, TERA two-record NFC code, CoRDe
   wiring/single decoy/fail-closed, release factory gate, v2 vault erasure
   timing, streaming verifyStaged, time-lock delivery).
3. Run offline JVM benchmarks on a laptop/desktop; record JDK/CPU.
4. Run the two-phone plan on the two test phones and NTAG215 tags; save raw CSV/JSON +
   logcat + README (NFC/TERA/AOTBC/Wi-Fi Direct/CoRDe/time-lock).
5. Run H2 relay experiment with measured AOTBC; otherwise mark H2 as future
   work and do not claim it.
6. Run Tamarin when available and archive results; until then mark formal
   verification as not performed / draft only.
7. Summarise in the paper with the claim ledger wording.
