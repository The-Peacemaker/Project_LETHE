# Changelog — LETHE Android v2

## 2.0.0 — 2027-01-01

Versioned protocol bump from v0.2.0-poc (v1 wire) to **LETHE v2**. v1 wire formats and tests are preserved in `core/` for reference/regression; the product flow uses v2 and is hardware-only.

### Protocol (`core/v2/`)

- Added normative v2 protocol core: `V2`, `TapV2`, `KeysV2`, `HandshakeV2`, `PolicyV2`, `TransferV2`, `TeraV2`, `CoRDe`.
- Domain-separated, length-prefixed Tap1/Tap2 transcripts (`LETHE-TAP-v2`) with strict JSON decode; v1/v2 signatures do not interchange.
- Full-transcript challenge response (`LETHE-RESPONSE-v2`) binding Tap1 canonical hash, challenge, receiver id, receiver ring and session id.
- v2 key schedule: X25519 → HKDF-SHA256 `masterKey`, `manifestKey`, `receiptKey` with distinct domains; per-chunk FSKE keys (`LETHE:v2:FSKE ‖ BE32(i) ‖ BE32(totalChunks)`), derived per chunk and wiped after use.
- Deterministic v2 frame nonces (`sessionId[0..3] ‖ BE32(i) ‖ BE32(0)`), 164-byte AAD binding session, sender/receiver pubkeys, policy digest, filename hash, chunk index and total chunks; frame version byte `0x02`.
- Authenticated manifest MAC (HMAC-SHA256 under `manifestKey`) and receipt MAC (HMAC-SHA256 under `receiptKey`), constant-time verification.
- PCCP v2: policy digest, session binding, time-lock (`not_before`), expiry (`expires_at`), multi-policy selection, cryptographic `recipient_pub`, destruction mode; `enforcePolicy` recomputes and rejects a mismatched `policy_digest`.
- Measured AOTBC formula (`0.20*duration + 0.20*motion + 0.20*retries + 0.40*attestation`), recomputed and checked against `trust_score`, fail-closed below 0.70, excluded from HKDF. **Security remediation:** `meta.aotbc` is now **mandatory** on every v2 tap (strict decode rejects missing/malformed metadata; the legacy `trust_score`-only path is removed); `trust_score` must be in [0, 1] and equal the recomputed score (within 0.0005); missing/weak fails closed.
- TERA 105-byte signed record: create/parse/verify/increment, owner self-attest counter check, peer-pin rollback rejection.
- CoRDe PBKDF2-HMAC-SHA256 real/duress PIN verifiers with constant-time comparison and **constant-work classification** (both PBKDF2 verifiers are always evaluated; DURESS wins over REAL if both match); disabled by default.
- **Time-lock semantics:** a valid future-`not_before` package is accepted and staged at receipt (`RealSessionV2` uses `max(now, not_before)` for the receipt-time policy check); the lock is enforced at view time (`PccpV2.enforcePolicy` → `policy not yet valid (time-locked)`) without consuming or destroying the KeySlot.
- `TransferV2.verifyStaged` discard-sink verification for pre-accept GCM checks; atomic temp→rename open with failure cleanup.

### Data layer (`data/`)

- `PocIssuer`: factory/verifier issuer split. Pinned 32-byte issuer public key in all builds; debug builds (`LETHE_FACTORY_MODE=true`) carry the documented test seed; release builds are verifier-only (`LETHE_FACTORY_MODE=false`, empty seed) and cannot mint rings. **Seed hygiene:** the vector-fixture issuer (`8df43a26…7060e2` / pub `98e5a656…0c8642`) is distinct from the debug factory issuer (`5e1f6b2a…abcdef` / pub `95543b1e…e8dd416`); release APK entries contain **no factory seed hex or raw bytes** (release assets contain only the vector-fixture issuer seed); the debug APK contains the factory seed in DEX (expected factory build).
- `RingStore`: debug factory auto-provisions first-launch rings; verifier builds require import of a factory-provisioned 128-byte ring image (hex/base64) validated under the pinned issuer and this device's key; no silent ring replacement.
- `NfcRing`: two-record NDEF read/write — ring (`application/vnd.lethe.ring`, 128 B) + TERA (`application/vnd.lethe.tera`, 105 B); strict validation; `readV2(requireTera=true)`, `writeV2`; read-back verification.
- `TeraStore`: app-private TERA counter store keyed by `ring_hash16` (`lastSeenCounter` monotonic max, `ownCounter`).
- `AotbcCollector`: real accelerometer magnitude variance sampling and `AotbcInput` measurement (tap ms, retries, attestation).
- `CoRDeStore`: app-private PIN vault state storage (`setup`, `classify`, `disable`), plaintext PINs never stored. **Security remediation:** corrupt/unreadable state fails closed (`isEnabled()` true so the vault stays locked; `classify()` returns NONE so it cannot unlock).
- `VaultStoreV2`: v2 vault create/list/view/ingest/delete/clear; envelope signature/peer/session/manifest/policy enforcement; eager final-view destruction; CoRDe `markDecoy`, `destroyAllExceptDecoy`, `listDecoyPackageIds`. **Security remediation:** `markDecoy` enforces a single designated decoy (clears `is_decoy` on all other packages); duress destruction uses `destroyAllExceptDecoy(decoyId)` which destroys every other package KeySlot and sweeps orphan `.slot` files (each deletion confirmed; the designated id is authoritative independent of stale flags); `destroyAllRealKeys` is deprecated (delegates to `destroyAllExceptDecoy(null)`). Time-locked view denial leaves the slot untouched. **Fix found during instrumentation:** `createPackage`/`ingestReceivedPackage` enforce `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")`; the `VaultV2IntegrationTest` fixture was updated and the emulator run passes.
- Pre-accept ingestion: receiver stores ciphertext only (copy, never move) with a fresh receiver-local wrapped KeySlot; plaintext verified only on view.
- Retained v1 `VaultStore`, `IdentityStore`, `KeystoreCrypto`, `SealedKeySlotStore`, `DevLog`, `DevSettings` as the storage/identity foundation.

### Link (`link/`)

- Added `RealSessionV2`: v2 two-phone session engine over `FrameChannel` (HELLO/READY hints, Tap1/Tap2 v2 with NFC-pinned ring checks, ACK `tap2_ok`, PCCP v2 envelope, FLIGHT_META, v2 FLIGHT_CHUNK frames, authenticated receipt ACK, ERROR).
- Receiver stages ciphertext, verifies envelope/peer/session/policy/digest/manifest MAC and every GCM tag with a discard sink **before** sending the receipt; tampered flights delete the staged file before ACK.
- Sender verifies the receipt HMAC, size and manifest MAC; sender results carry no key material.
- Replay memory snapshot persistence wired into the session; ring-pin mismatch rejected in both directions.

### UI (`ui/`) — v2 hardware-only, fully migrated

- **Single-phone simulation removed:** deleted `ui/CeremonyScreen.kt` and `domain/CeremonyRunner.kt` (`domain/` empty). Removed the paste-ring fallback and virtual peer. `AppContainer` now uses `VaultStoreV2`, `TeraStore`, `CoRDeStore`; `LetheViewModel` uses `RealSessionV2`.
- **Home:** "Send to the other phone", "Receive from the other phone", "Open the vault", device card with Ring attested / TERA # / security level, protocol strip, recent packages, claim card.
- **Device & ring:** issuer mode (Factory provisioning enabled + Debug build / Verifier-only); ring + TERA card; **Write ring + TERA to NFC tag**, **Read & verify ring (TERA)**, **Attest ring (TERA increment)**; **Import factory-provisioned ring** (always available, field + **Import ring image**); factory-only **Provision a new ring for this key**; **Rotate device identity & ring**.
- **NFC screen:** `NfcMode` `READ_PEER` (peer ring + TERA + measured AOTBC, pins and closes), `READ_VERIFY`, `WRITE_OWN`, `ATTEST_OWN`; reader-mode lifecycle, NFC-off guidance, accelerometer sampling indicator, retries, strict TERA read, read-back verification.
- **Transfer:** role Send/Receive; **Read the other phone's ring (NFC)**; pinned peer chips (TERA #, AOTBC score) with tap_ms/motion_var/retries/attestation rows; sender policy controls (Allowed views 1/2/3/5, Expiry Never/1 hour/24 hours/7 days, Time-lock · Not before None/+1 min/+5 min/+30 min, policy note, advanced additional recipient policies with recipient label/public key/views/expiry); peer link Wi-Fi Direct (**Host**, **Find host phone**, **Connect to …**) or Manual IP / hotspot (**Host: start listening**, **Joiner: connect**, Host IP, Port 8988); **Pre-accept verified** receiver card, **Accept into this phone's vault**, **Open received package in the vault**, **Discard received package**.
- **Vault / Package (privacy pass):** locked gate **Vault locked** with field **Enter PIN to unlock vault** and button **Unlock**; **no package list is rendered while locked**; unlocked header shows **Lock vault** when the lock is enabled. Package cards show status, policy-count, **Time-locked** and **Key destroyed** chips — no decoy/duress indicators. Package detail with PCCP v2 verification chips, policy fields (max views, recipient pub, not before, time-lock state, expiry, destruction, policies count, additional policies), **Take the permitted view (N left)** / **Attempt access (time-locked)** / **Attempt access (key destroyed)** / **Attempt access again**, **View granted** + **Key destroyed** outcome, **Open decrypted copy**, **Ciphertext remains**, **Signed PCCP v2 envelope** (Show/Hide JSON), **Delete package**. No package-detail decoy designation.
- **Settings (privacy pass + R1):** device name; while CoRDe is disabled: **CoRDe · duress PIN + pre-designated decoy** setup with **Reserved decoy package** chips, **Real PIN**, **Duress PIN (must differ)**, **Enable CoRDe**; PIN fields use `remember` (not `rememberSaveable`). While enabled: neutral **Vault lock** card (**Vault lock active** chip, **Lock vault**, **Disable lock** → dialog **Disable vault lock?** with a **Current PIN** field (`remember` state) and **Disable**; R1: only the current real PIN disables the lock, duress/wrong PIN is rejected "Incorrect PIN" without disabling or unlocking) with no decoy/duress indicators. Developer mode switch; **Clear decrypted cache copies**, **Clear audit log**; claim ledger; links. Footer corrected: INTERNET is used only for local TCP peer sockets (no server/cloud/analytics).
- **Developer:** v2 primary suites (**v2 invariants (22)**, **v2 attack battery (30)**, **v2 Python vectors (14)** with **Run** and results/details), AOTBC/TERA/policy notes, **v2 file-flight benchmark** (**Run 4 sizes**: 0.1/1/5/20 MiB), **Audit log** (**Copy**/**Clear**). v1 reference suites (15/15/8) are shown only in factory/debug builds and hidden in verifier/release builds.
- **CoRDe behavior (privacy pass + R1):** enabling locks the vault immediately and switches Settings to the neutral Vault lock card; real PIN unlocks the full vault; duress PIN calls `destroyAllExceptDecoy(decoyId)` (every other package KeySlot destroyed and confirmed, plus orphan-slot sweep) and shows only the single reserved package; both unlock paths show the same neutral "Vault unlocked" notice and log only "Vault unlocked" / "Vault cleanup: N key(s) destroyed" (no duress/decoy label); unlock state is per app process; wrong PIN shows "Incorrect PIN"; `scrubLockedState()` clears decrypted cache copies, pending receiver keys and staged ciphertext on lock, duress and locked-vault refresh; corrupt CoRDe state fails closed locked. **R1:** disabling the vault lock/CoRDe requires re-entering the current real PIN via `LetheViewModel.disableCoRDe(pin)`; duress or wrong PIN is rejected "Incorrect PIN" without disabling or unlocking; disabling clears PIN verifiers and decoy flag.

### Tools

- Added `tools/issuer_cli.py` offline factory CLI: `init`, `pub`, `request`, `provision`, `verify`.
- Added `tools/factory_test_key.json` (documented debug factory keypair, NOT a secret).
- Added `tools/reference_v2.py` Python reference, `tools/generate_v2_vectors.py` deterministic vector generator, `tools/check_v2_reference.py` 33-check harness.
- Added `tools/vectors/lethe_v2_vectors.json` (816,305 B, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`), mirrored to `app/src/main/assets/` and `app/src/test/resources/`. The vector-fixture issuer seed (`8df43a26…7060e2`) is distinct from the debug factory issuer seed.
- Added `.github/workflows/ci.yml`: Python v2 reference + vector determinism job; Android JVM tests + debug/release APK build job.

### Tests

- Added `V2ProtocolTest` (26 invariants + 32 attacks = 58 tests), `V2SelfTestTest` (3 methods wrapping 22 invariants / 30 attacks / 14 vector checks), `RealSessionV2Test` (10 tests), `DataV2Test` (7 tests).
- Added `ProtocolSelfTestV2` (22 invariants), `ProtocolAttackBatteryV2` (30 attacks), `V2VectorChecks` (14 groups).
- Added v2 instrumentation tests: `V2DataInstrumentationTest` (7, including `cordeCorruptStateFailsClosedAndCannotUnlock`), `VaultV2IntegrationTest` (15, including `markDecoyEnforcesSingleDesignatedDecoy` and `decoyPackageSurvivesDestroyAllExceptDecoy`), `TwoPhoneLoopbackV2Test` (1). All **39/39 instrumentation tests pass** on `smarterphone-test(AVD) - 14` (API 34 emulator), 0 failures/errors/skipped.
- Retained v1 `CoreProtocolTest` (4), `RealSessionTest` (3), v1 self-test/attack/vector suites and instrumentation (16) for regression.
- JVM total: **85/85 pass**, 0 failures/errors/skipped.
- Fixed a vault key-schedule gap found by instrumentation: `VaultStoreV2` enforces `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")` on create/ingest; `VaultV2IntegrationTest` fixture updated.
- Security remediation tests: mandatory `meta.aotbc` and `trust_score` consistency/range cases, single-decoy enforcement, `destroyAllExceptDecoy` with orphan-slot sweep, time-lock accepted at receipt and denied at view without consuming/destroying the slot, CoRDe corrupt-state fail-closed, and constant-work classification.

### Docs

- Added `PROTOCOL_V2.md`, `SECURITY_V2.md`, `THREAT_MODEL_V2.md`, `ARCHITECTURE_V2.md`, `CHANGELOG_V2.md`, `EVALUATION_PLAN_V2.md`, `TAMARIN_PLAN_V2.md`, `PAPER_NOTES_V2.md`, `PATENT_DISCLOSURE_V2.md`, `HARDWARE_TEST_GUIDE.md`.
- Rewrote `README.md`, `docs/TESTING.md`, `docs/STATUS.md` for v2; prepended an Android v2 section to the repository root `README.md` (Python reference docs kept below).
- Synced `HARDWARE_TEST_GUIDE.md` to exact UI labels (`READ_PEER`/`READ_VERIFY`/`WRITE_OWN`/`ATTEST_OWN`, Device actions, Transfer policy/time-lock/multi-policy, Vault lock gate, Dev suites) and to the privacy pass (neutral Vault lock wording, no decoy/duress indicators, time-lock accept-then-deny flow, reserved decoy chosen in Settings).
- Archived evidence under `android/docs/test-results/`: `TEST-com.projectlethe.app.{V2ProtocolTest,V2SelfTestTest,RealSessionV2Test,DataV2Test,CoreProtocolTest,RealSessionTest}.xml`, `TEST-smarterphone-test(AVD) - 14-_app-.xml` (recorded before UI-only R1), `lint-debug.xml`, plus older v1 XMLs.
- Historical v1/v0.2.0 docs, reviews and release notes retained for traceability.

### Verification (2027-01-01 snapshot)

- JVM: **85/85** (V2ProtocolTest 58 = 26 invariants + 32 attacks; V2SelfTestTest 3 methods → 22/22, 30/30, 14/14; RealSessionV2Test 10; DataV2Test 7; CoreProtocolTest 4; RealSessionTest 3).
- Python v2 reference: **33/33**; vector determinism verified (3 identical copies, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`, 816,305 B). Vector-fixture issuer distinct from debug factory issuer.
- `lintDebug`: **0 errors, 13 warnings**.
- Builds (final, rebuilt after R1): debug APK 21,045,844 B SHA-256 `33F821232467D01745132A8539B1ED5546FF82A253107468C770A615AA6AB736`; release APK 14,864,391 B SHA-256 `411642CC66E3AA6B9FEE88081E224C86DE2EB290A8A4C2F20ECD0D5F42DAAC15`.
- Release seed scan: **Pass (hits=[])** — final release APK entries contain no factory seed hex or raw bytes; release assets vector file contains only the vector-fixture issuer seed, not the factory seed; debug APK contains the factory seed in DEX (expected debug factory build).
- Instrumentation: **39/39 pass** on `smarterphone-test(AVD) - 14` (API 34 emulator), recorded **before** the UI-only R1 change (not re-run after R1): v1 16 (`KeystoreIntegrationTest` 4, `VaultIntegrationTest` 11, `TwoPhoneLoopbackTest` 1) + v2 23 (`V2DataInstrumentationTest` 7, `VaultV2IntegrationTest` 15, `TwoPhoneLoopbackV2Test` 1). Covers Keystore, v2 vault (incl. time-lock, tamper, single-decoy enforcement, `destroyAllExceptDecoy` + orphan sweep, failed-duress retry), CoRDe corrupt-state fail-closed and loopback TCP; emulator has no NFC and did not test Wi-Fi Direct. After R1: JVM 85/85 re-run, lint 0/13, APKs rebuilt.
- Hardware: physical NFC/TERA/AOTBC and Wi-Fi Direct validation **pending** (two phones + two NTAG215 rings).
- Not claimed: formal verification, post-quantum security, physical flash sanitisation, TEE/StrongBox, relay-distance proof, production issuer custody, "unhackable".
