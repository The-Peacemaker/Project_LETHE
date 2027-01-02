> **Final remediation update (2027-01-02):** the remaining SRS/SDD/Report gaps were implemented in code where technically real after the audit/claims rewrite: v3 FSKE ratchet schedule (`fske_ratchet_v3`, v2 wire/vectors preserved), replay-cache freshness/fail-closed hardening, AOTBC hard gates plus signed weak-tap extra verification round bound into v3 keys, per-tap signed TERA binding with pinned/monotonic peer counters, signed issuer revocation list Kotlin core + Android store/import + offline `revoke`/`recover` CLI, CoRDe reserved-package validation and auto-open after confirmed key destruction, release issuer trust-anchor split (`8fe343fc...9f44`, no release private seed stored), release TEE/StrongBox Ed25519 policy + app-level biometric/device-credential signing gate, `FLAG_SECURE`, and eager plaintext-cache clearing. Final evidence: **146/146 JVM, 63/63 API-34 emulator instrumentation, lint 0 errors, Python v2 33/33, v3 10/10, revocation 130/130**; debug/release APK hashes in [TESTING.md](android/docs/TESTING.md), authoritative status and remaining limits in [STATUS.md](android/docs/STATUS.md). Where this document still describes pre-remediation gaps (e.g. no v3 ratchet, no FLAG_SECURE, release pins test issuer key, no recovery flow, decoy not auto-opened), **STATUS.md supersedes it**.

# LETHE v2 — Android

> **The ring has never seen the file.**
> A wearable-NFC-anchored, offline file-exchange prototype whose session key is derived on both phones, never transmitted, and whose per-package wrapping key can be destroyed after the last permitted view.

This is the **LETHE v2** Android research prototype (`versionName 2.0.0`, `applicationId com.projectlethe.app`, versionCode 3). It is the Android port of the protocol described in the [paper build-state dossier](https://blogs.benedictchacko.tech/blog/lethe-cryptographic-erasure) and the upstream Python reference. LETHE v2 keeps the real cryptography of v0.2.0 (Ed25519, X25519, HKDF-SHA256, AES-256-GCM) and replaces the v1 wire protocol with a hardened, versioned v2 protocol, a debug-factory / release-verifier build split, a device-signed TERA counter record, a sender-reported AOTBC heuristic, a procedural CoRDe duress PIN + decoy branch, pre-accept GCM verification, and a **hardware-only product flow** (two phones + two NTAG215 rings).

**Audit status (2027-01-01):** five internal adversarial audits (crypto/protocol, Android/hardware, claims/evidence, red-team, patent/novelty) were run on this tree. Read **[docs/AUDIT_SUMMARY_V2.md](docs/AUDIT_SUMMARY_V2.md)** for the consolidated honest verdict and links to all five reports (kept intact in `docs/` as evidence). Bottom line: the primitives and byte formats are real and byte-consistent, the v2 flow is implemented, but several headline claims were overstated or false and have been corrected across these docs. The app is **not** formally verified, **not** post-quantum, **not** hardware-validated, and not safe for real secrets.

**Current verification snapshot:** exact post-remediation test counts, APK hashes and fix status are synced in [docs/STATUS.md](docs/STATUS.md) and [docs/TESTING.md](docs/TESTING.md). Baseline recorded before the audit remediation: **85/85 JVM tests**, **39/39 Android instrumentation tests** on an API 34 emulator (`smarterphone-test(AVD) - 14`; recorded before the UI-only R1 change and not re-run after it; no NFC/Wi-Fi Direct), **33/33 Python checks**, lint 0 errors / 13 warnings, debug + release APKs built. Physical NFC ring reads/writes, TERA writes on real NTAG215 tags, accelerometer AOTBC on a real hand tap, and Wi-Fi Direct group formation have **not** been validated on two physical phones — that test is pending. Emulator coverage was Keystore, the v2 vault and loopback TCP only. See [docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md). **Physical two-phone validation: pending. Formal verification: none (Tamarin model is a draft, not run).**

---

## What is in v2 (vs v0.2.0) — and what it is not

| Area | What is implemented | Honest limits |
|---|---|---|
| **Debug factory / release verifier split** | Verifier builds pin only the 32-byte issuer public key. Only **debug factory builds** (`LETHE_FACTORY_MODE=true`) compile the documented test issuer seed so one test phone can provision rings for the other. Release builds are verifier-only: they import a factory-provisioned 128-byte ring image and cannot mint rings. `tools/issuer_cli.py` models an offline factory CLI workflow. | **The pinned issuer public key is derived from the documented public test seed in this repo.** Anyone can mint POC rings the release verifier accepts, so it is **not a trust anchor**. No HSM, offline custody or production key rotation is implemented. The release APK contains no *factory* seed, but its assets still contain committed **v1/v2 public vector-fixture test seeds** (separate, unpinned). |
| **Tap transcripts** | Domain-separated `LETHE-TAP-v2` canonical transcript with length-prefixed fields; strict JSON decode; full-transcript challenge response `LETHE-RESPONSE-v2` binding the Tap1 hash, challenge, receiver id, receiver ring and session id. v1 and v2 signatures do not interchange. | Byte formats match the Python reference; deterministic tests are not a security proof. |
| **Key schedule / per-chunk subkeys** | X25519 → HKDF-SHA256 gives `masterKey`, `manifestKey`, `receiptKey` under distinct v2 domains. Each 64 KiB chunk gets a per-chunk HKDF subkey `HKDF(master, sessionId, "LETHE:v2:FSKE" ‖ index ‖ totalChunks)`; deterministic nonce `sessionId[0..3] ‖ index ‖ 0`; 164-byte AAD binding session, sender pub, receiver pub, policy digest, filename hash, chunk index and total chunks. | **Not forward-secret.** The old "FSKE / Forward-Secure Key Evolution" label was wrong. There is no ratchet; compromise of `masterKey` (or the KeySlot + wrapping key) derives all chunk keys and decrypts the whole file. The receiver stores the wrapped `masterKey` in its KeySlot until erasure; the sender retains it through the flight. True forward secrecy is future work. |
| **Authenticated manifest and receipt** | HMAC-SHA256 `manifestMac` under `manifestKey` over domain, session, size, chunk count and ciphertext digest; receipt MAC under `receiptKey`. Both verified constant-time before plaintext is released. | Standard keyed MACs; best-effort key wiping only. |
| **PCCP v2** | Signed canonical JSON policy metadata with `policy_digest` (recomputed and bound into every frame AAD), session binding, view/expiry/not-before predicates, multi-policy selection, cryptographic `recipient_pub` (hex device key or `"*"`), destruction mode. `enforcePolicy` rejects a `policy_digest` that does not match the signed policy set. | Standard signed metadata + AAD composition, **not a novel primitive**. Multi-policy additional recipients are exercised in core/vault tests only; the two-phone primary policy is bound to the pinned peer key. `"*"` + concrete label is label-only (labels are not authenticated). The `not_before` "time-lock" is an **app-enforced view gate**, not a cryptographic time-lock: the receiver holds the key before `not_before`. |
| **TERA** | A device-signed counter record (`application/vnd.lethe.tera`, 105 bytes) in a second NDEF record on the same NTAG215 tag. Owner self-attest increments it; peer pin rejects a counter lower than the last seen for that ring. | **Not clone-proof.** It is a signed monotonic counter in a rewritable NDEF tag with local rollback evidence only: first contact is TOFU (accepts any/stale counter), **equal counters are accepted**, a simultaneous clone at the current counter is undetectable, the tag remains writable, counters are stored in plain SharedPreferences, and identity reset clears counters. Physical NTAG215 behaviour is untested. |
| **AOTBC (sender-reported heuristic)** | `meta.aotbc` is mandatory; `trust_score` in [0,1] must equal the recomputed formula score; fail-closed below 0.70; never an HKDF input. The honest app measures NDEF read time, accelerometer variance, retries, and a `attestation` boolean. | **Not a security or admission control.** Inputs are self-reported and signed by the sender; the receiver only recomputes consistency, never compares against its own measurement. A malicious peer holding its key can sign fabricated values that pass. Weights are arbitrary, no empirical calibration, one bad component can still pass (e.g. 10-second tap or high motion with attestation=true), core APIs default to a high-scoring `DEFAULT_AOTBC` (code remediation pending/tracked in STATUS). Not a relay/distance control. |
| **CoRDe (procedural duress PIN + decoy; UI: "Vault lock / two PINs + reserved package")** | PBKDF2-HMAC-SHA256 primary/real and secondary/duress PIN verifiers (disabled by default, constant-work classification, corrupt state fails closed locked). Primary PIN unlocks; secondary PIN calls `destroyAllExceptDecoy(decoyId)` (destroys every other package KeySlot and sweeps orphan `.slot` files, each confirmed) and **shows only** the single pre-designated decoy (does not auto-open it). `markDecoy` enforces the single-decoy invariant; disabling requires the primary/real PIN (R1). **Audit remediation (verified in current code):** PIN min length 6 + confirmation fields; UI/claim/log copy neutralized ("Vault lock", "Primary PIN", "Secondary PIN", "Reserved package", "Vault maintenance completed (N slot(s) cleared)"); `visiblePackages` hides packages while locked (Home/Vault/top bar; `UiStateTest`); Developer route blocked while locked; orphan-slot sweep test added. | **Procedural, not undetectable.** Revealing the primary/real PIN defeats it. Disable error still distinguishes duress; no unlock throttle; decoy exemption uses unsigned `meta.id` (local tamper outside model); duress deletion non-atomic; a coercer inspecting storage sees destroyed keys; no coercion usability study. Verify labels/tests on the built APK and see STATUS/TESTING for final sync. |
| **Pre-accept GCM verification** | Receiver stages ciphertext, checks size, digest, manifest MAC, envelope signature, peer ring pin, recipient pub, session and policy, then verifies **every GCM tag with a discard sink before sending the authenticated receipt** or accepting into the vault. Time-locked policies (`not_before` in the future) are accepted and staged at receipt; the lock is enforced at view time without consuming or destroying the slot. | App-level view gate at receipt; the decrypted viewer plaintext cache remains until cleared (see erasure below). |
| **Seed hygiene** | The vector-fixture issuer (`8df43a26…7060e2` / pub `98e5a656…0c8642`) is distinct from the debug factory issuer (`5e1f6b2a…abcdef` / pub `95543b1e…e8dd416`). The debug factory seed is compiled into the debug BuildConfig (and therefore the debug DEX; also present in documented test files). The release APK contains **no factory seed hex or raw bytes**. | Release assets contain both `lethe_v2_vectors.json` (v2 fixture seed) **and** legacy `lethe_vectors.json` (v1 issuer/identity test seeds), all public and unpinned. The pinned issuer is the public factory test key (see above). Not production custody. |
| **Hardware-only flow** | The only product flow is two phones + two NTAG215 rings: NFC ring+TERA pin with local AOTBC telemetry, Wi-Fi Direct or manual-IP TCP, signed v2 taps, envelope + chunk flight, receiver vault acceptance, one-view key destruction, CoRDe PIN gate. Single-phone simulation, virtual peer and the **peer** ring-paste fallback are removed; `CeremonyScreen.kt` and `domain/CeremonyRunner.kt` are deleted. | Own-ring image import remains for provisioning. Physical hardware never validated. Release verifier-only fresh-install provisioning is incomplete (recovery screen may not show the device public key) unless fixed in code — see STATUS. |

Full wire specification: [docs/PROTOCOL_V2.md](docs/PROTOCOL_V2.md). Security analysis and claim ledger: [docs/SECURITY_V2.md](docs/SECURITY_V2.md). Consolidated audit verdict: [docs/AUDIT_SUMMARY_V2.md](docs/AUDIT_SUMMARY_V2.md).

---

## What the audit said (short version)

See [docs/AUDIT_SUMMARY_V2.md](docs/AUDIT_SUMMARY_V2.md) for evidence tables and remediation status.

- **Real and checked:** Ed25519/X25519/HKDF-SHA256/HMAC-SHA256/AES-256-GCM usage, signed tap transcripts with domain separation and full-transcript response, 164-byte AAD, deterministic per-chunk key/nonce, manifest/receipt MACs, strict stream parsing, pre-accept GCM verification, policy digest/session binding, KeySlot wrapped-master key destruction, fail-closed corrupt CoRDe state, byte-identical Kotlin/Python vectors, and the scripted JVM/Python test counts.
- **Heuristic / procedural:** AOTBC (sender-reported admission heuristic with arbitrary weights), TERA (signed counter with local rollback evidence, TOFU/first-contact and equal-counter caveats), CoRDe (procedural duress PIN + single decoder, not undetectable).
- **Overstated / false (corrected in docs):** "FSKE / Forward-Secure Key Evolution"; "measured AOTBC" as an admission security control; "TERA clone-proof"; "CoRDe undetectable"; "no package list while locked" and "no decoy/duress indicators anywhere" (Home/static copy/logs/Dev gating — see STATUS for code-fix status); "Transfer/Settings/Dev gated while locked"; "orphan-slot sweep validated on emulator" (code exists; test claim was false — see STATUS/TESTING for current test status); release assets "only one vector seed"; "release issuer trust anchor / factory-verifier trust split verified" (pinned issuer is a public test key; anyone can mint POC rings); "crypto-erasure = plaintext erased" (decrypted cache copy remains until cleared); "cryptographic time-lock" (app-enforced view gate); "independent review" (same-model internal AI-assisted review); root README NIST SP 800-88 / "resistant to all known attack vectors" legacy lines removed; v1 "15/15 green" fresh-clone claim corrected (see root README / TESTING for fixture status).
- **Novelty / patent / paper:** low novel delta; standard composition of known art; patent draft overstated (broad omnibus claim, claim/code mismatches, §101/§103 risk); not a proven research contribution without formal proofs, hardware evaluation, baselines and user study. An engineering/systematisation report is defensible. Recommended: defensive publication, or a narrow provisional only after a real prior-art search and attorney review. No legal opinion.

---

## Architecture map

```
app/src/main/java/com/projectlethe/app/
  core/        v1 wire-protocol code (Tap/Handshake/Keys/Transfer/Policy) retained for legacy tests;
               shared primitives Crypto/Ring/KeySlot/LetheException/helpers are used by v2
  core/v2/     V2, TapV2, KeysV2, HandshakeV2, PolicyV2, TransferV2, TeraV2, CoRDe
               (pure JVM logic except KeysV2.IssuerV2 BuildConfig wiring)
  data/        PocIssuer (factory/verifier split), RingStore, NfcRing (ring + TERA NDEF),
               TeraStore, AotbcCollector, CoRDeStore, VaultStoreV2, SealedKeySlotStore,
               IdentityStore, KeystoreCrypto, VaultStore (v1 legacy), DevLog, DevSettings
  link/        FrameChannel, PeerLink, WifiDirectManager, RealSessionV2 (+ v1 RealSession legacy)
  domain/      empty (CeremonyRunner removed with the single-phone simulation)
  ui/          Compose UI: LetheRoot, LetheViewModel, LetheUiState, Home, Transfer, Nfc,
               Vault/Package, Device, Settings, Dev, OpenOutcome, Components, UiFormat
  selftest/    ProtocolSelfTestV2, ProtocolAttackBatteryV2, V2VectorChecks; v1 batteries retained
  app/src/test/java/com/projectlethe/app/
               V2ProtocolTest, V2SelfTestTest, RealSessionV2Test, DataV2Test,
               CoreProtocolTest (v1), RealSessionTest (v1)
  app/src/androidTest/java/com/projectlethe/app/
               V2DataInstrumentationTest, VaultV2IntegrationTest, TwoPhoneLoopbackV2Test,
               KeystoreIntegrationTest (v1), VaultIntegrationTest (v1), TwoPhoneLoopbackTest (v1)
tools/         issuer_cli.py, reference_v2.py, check_v2_reference.py, generate_v2_vectors.py,
               vectors/lethe_v2_vectors.json, v1 vector tools
docs/          PROTOCOL_V2, SECURITY_V2, THREAT_MODEL_V2, ARCHITECTURE_V2, TESTING, STATUS,
               CHANGELOG_V2, HARDWARE_TEST_GUIDE, EVALUATION_PLAN_V2, TAMARIN_PLAN_V2,
               PAPER_NOTES_V2, PATENT_DISCLOSURE_V2, REVIEW_V2_FINAL, AUDIT_*, test-results/,
               plus v1 historical docs
```

See [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md) for responsibilities, data flow and trust boundaries.

### What the screens do (v2 UI)

- **Home:** "Send to the other phone", "Receive from the other phone", "Open the vault", device card (ring attested, TERA counter, security level), protocol strip, recent packages, claim card. No single-phone demo.
- **Device & ring:** issuer mode (Factory provisioning enabled / Verifier-only), identity and ring + TERA details, "Write ring + TERA to NFC tag", "Read & verify ring (TERA)", "Attest ring (TERA increment)", "Import ring image" (always available), factory-only "Provision a new ring for this key", "Rotate device identity & ring".
- **Two-phone transfer:** role Send/Receive; "Read the other phone's ring (NFC)" (mode `READ_PEER`, local AOTBC + TERA pin); sender payload + policy (Allowed views 1/2/3/5, Expiry Never/1 hour/24 hours/7 days, Time-lock · Not before None/+1 min/+5 min/+30 min, policy note, advanced multi-policy recipient public keys); peer link Wi-Fi Direct ("Host", "Find host phone", "Connect to …") or Manual IP / hotspot ("Host: start listening", "Joiner: connect", Host IP + Port 8988); status card with "Pre-accept verified", "Accept into this phone's vault", "Open received package in the vault", "Discard received package".
- **Vault / Package:** when CoRDe/vault lock is enabled and locked, the **Vault** tab shows a **Vault locked** gate ("Enter PIN to unlock vault" + "Unlock"); unlocked vault shows a "Lock vault" text button. Package cards show status, policy-count, "Time-locked" and "Key destroyed" chips. Package detail has PCCP v2 verification chips, policy fields, KeySlot view button, "View granted" / "Key destroyed" outcome, "Ciphertext remains", "Signed PCCP v2 envelope" (Show/Hide JSON), "Delete package". **Audit fix (verified in current code):** `visiblePackages` returns empty while locked/not unlocked, so Home recent-package cards and the top-bar package subtitle no longer expose package metadata; `UiStateTest` covers this state logic. Key destruction is not plaintext erasure — the decrypted viewer copy remains in app cache until cleared.
- **Settings:** device name; vault-lock setup card when off (**"Vault lock · two PINs + reserved package"**, **"Reserved package"** chips, **"Primary PIN (min 6 characters)"** + **"Confirm primary PIN"**, **"Secondary PIN (must differ)"** + **"Confirm secondary PIN"**, **"Enable vault lock"**); when enabled: neutral **Vault lock** card with "Lock vault" and "Disable lock" (dialog "Disable vault lock?" has a **Current PIN** field and **Disable**; only the current primary/real PIN removes the lock — R1). Developer mode switch; "Clear decrypted cache copies", "Clear audit log"; claim ledger (neutralized copy); links. Footer: INTERNET is used only for local TCP peer sockets; no server, cloud or analytics.
- **Developer (when enabled):** v2 suites, AOTBC/TERA/policy notes, v2 file-flight benchmark, audit log ("Copy"/"Clear"). v1 reference suites are shown only in factory/debug builds. **Audit fix (verified in current code):** Developer route/package detail are blocked while the vault is locked; logs/copy are neutralized ("Vault maintenance completed (N slot(s) cleared)"). Audit log still contains package/protocol metadata; no FLAG_SECURE.

---

## Build from source

Requirements: **JDK 17 or 21**, Android SDK platform 34 and build-tools 34.0.0, Python 3.11+ with `cryptography` for the vector harness. The Gradle wrapper is committed (Gradle 8.7); AGP 8.5.2, Kotlin 2.0.21, Compose BOM 2024.10.01, BouncyCastle 1.78.1, minSdk 26, compile/target SDK 34.

From `android/` (Windows `gradlew.bat`, macOS/Linux `./gradlew`):

```powershell
# Debug build: factory-enabled (test issuer seed compiled in) — use this for two-phone testing
.\gradlew.bat :app:assembleDebug
# -> app/build/outputs/apk/debug/app-debug.apk

# Release build: verifier-only (no factory seed) — debug-signed for POC installation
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

**Build artefacts (baseline 2027-01-01, before audit remediation; final post-remediation hashes are synced in `docs/STATUS.md` / `docs/TESTING.md`):**

| APK | Size | SHA-256 |
|---|---|---|
| `app/build/outputs/apk/debug/app-debug.apk` | 21,045,844 bytes | `228C47027C9A1A5A8AFA81FD4B7833458E684464ED6897AADB2A177CD581BAA2` |
| `app/build/outputs/apk/release/app-release.apk` | 14,864,387 bytes | `A56C31BF6ED88A7775406D082A90EC3C05BF5F98A2A3C33E4CE39B7DC2D4356C` |

**Seed scan (baseline release APK, hits=[] for factory seed):** the release APK entries contain **no factory seed hex or raw bytes**; the debug APK contains the factory seed in its DEX (expected for a debug factory build). **Correction:** release assets contain **two** committed public vector fixture files — `lethe_v2_vectors.json` (vector-fixture issuer seed `8df43a26…7060e2`) and `lethe_vectors.json` (v1 issuer/identity test seeds) — not "only the vector-fixture issuer seed". None is the factory seed or pinned verifier issuer.

### Install

```powershell
adb install -r app/build/outputs/apk/debug/app-debug.apk
# or, for the verifier-only build:
adb install -r app/build/outputs/apk/release/app-release.apk
```

Android 8.0+ (API 26+), NFC and Wi-Fi required for the product flow. Note: release and debug are both debug-signed with the same applicationId; installing release over an existing debug install inherits the debug-provisioned ring. Uninstall first to test fresh release import.

---

## Quick two-phone flow (hardware-only)

Full zero-brainer steps, exact button labels, troubleshooting and acceptance checklist: **[docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md)**.

1. **Both phones (debug factory build):** first launch creates the Ed25519 device identity and auto-provisions a 128-byte issuer-attested ring. On **Device**, tap **Write ring + TERA to NFC tag** and hold that phone's NTAG215 ring until read-back is verified (writes ring 128 B + TERA 105 B, counter 0). Label rings A and B. Tap **Attest ring (TERA increment)** once to see the counter increment. (Unformatted tags may need a second tap; see guide.)
2. **Both phones:** Home → **Send to the other phone** (phone A) and **Receive from the other phone** (phone B). Grant Wi-Fi/location permissions when prompted.
3. **Phone A:** pick the file and policy (Allowed views, Expiry, optional Time-lock · Not before, optional advanced multi-policy recipient public key). Defaults are one view, no expiry, no time-lock. Time-lock is an app-enforced view gate, not cryptographic timed-release.
4. **Both phones:** tap **Read the other phone's ring (NFC)** and hold the *other* phone's ring steadily to the NFC antenna. The app verifies issuer + TERA, rejects a lower counter, collects local AOTBC telemetry, and pins the peer ring. First contact is TOFU and equal counters are accepted.
5. **Choose a link:** **Wi-Fi Direct** (A: Host; B: Find host phone → Connect to …) or **Manual IP / hotspot** (same Wi-Fi; A: Host: start listening shows its IP; B: enters IP, port `8988`, Joiner: connect).
6. Handshake runs Tap1/Tap2 v2 over the untrusted TCP link. If the recomputed AOTBC score is < 0.70, the receiver fails closed — but AOTBC is a self-reported heuristic, not proof of a physical tap or distance.
7. Receiver sees **Pre-accept verified** (envelope signature + sender pin + manifest MAC + ciphertext digest + every GCM tag via discard-sink pass). Tap **Accept into this phone's vault**.
8. Open the package once in **Vault**: tap **Take the permitted view (1 left)**. The plaintext is shown and the per-package AndroidKeyStore wrapping key is destroyed on the final permitted view ("Key destroyed"). The button becomes **Attempt access again**; tapping it returns **“Access denied. Cryptographic key has been destroyed.”** Ciphertext remains on disk; the decrypted viewer copy remains in app cache until cleared on process start, lock/duress, delete, or Settings ("Clear decrypted cache copies"). There is no NIST SP 800-88 / physical-erasure claim.
9. **CoRDe / vault lock:** with two packages in the vault, open **Settings → Vault lock · two PINs + reserved package**, select the **Reserved package** chip, set a **Primary PIN** (min 6, with confirmation) and a **Secondary PIN (must differ)** (with confirmation), and tap **Enable vault lock** (vault locks immediately; Settings switches to the neutral **Vault lock** card). In the **Vault** tab, enter a PIN and tap **Unlock**: the primary/real PIN shows the full vault; the secondary/duress PIN destroys every other package key (confirmed, plus orphan `.slot` sweep) and shows only the single reserved package (does not auto-open), with the same neutral "Vault unlocked" notice. CoRDe/vault lock is procedural, not undetectable: logs show neutral maintenance events, disabling distinguishes duress, and revealing the primary/real PIN defeats it. Disabling the lock (**Settings → Disable lock → Current PIN → Disable**) requires the current primary/real PIN; the secondary or a wrong PIN is rejected "Incorrect PIN" without disabling or unlocking.

The ring is the out-of-band identity pin; the TCP link is untrusted. The file bytes never travel over NFC, and the session key is never sent over the link.

---

## Factory issuer CLI

`tools/issuer_cli.py` models an offline factory/verifier workflow: verifier builds pin a 32-byte issuer public key and the factory tool signs provisioning requests into 128-byte ring images.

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

The debug factory key in `tools/factory_test_key.json` (seed `5e1f…cdef`, public key `95543b1e…e8dd416`) is **documented test material, NOT a secret**. Both debug and release builds pin that public key; only debug builds compile the seed. **Therefore the current release verifier accepts rings that anyone can mint with the public seed — it is not a trust anchor.** Production would generate a new keypair offline, ship only the new public key in verifier builds, and never commit the private seed; none of the HSM/offline custody/production rotation is implemented here. A release/verifier build cannot mint rings: on first launch it shows a recovery screen with an **Import ring image** field (and the Device screen always has the same import section); paste the factory-provisioned 128-byte ring image (256 hex or base64) and import it. **Known limitation:** a fresh release install may not display the device public key needed to request a ring, and rotating identity in release can strand the key (code-fix status in `STATUS.md`).

---

## Verification snapshot — baseline 2027-01-01

All results below were produced before the audit remediation unless a later sync is noted in [docs/STATUS.md](docs/STATUS.md) / [docs/TESTING.md](docs/TESTING.md). Evidence is archived under `android/docs/test-results/`: JVM XMLs, instrumentation XML, `lint-debug.xml`, plus `v2-python-output.txt` (33/33 Python output archived after the audit).

| Check | Baseline result | Notes |
|---|---|---|
| JVM unit tests (`:app:testDebugUnitTest`) | **85/85 pass**, 0 failures / 0 errors / 0 skipped | Baseline; final post-remediation counts in TESTING/STATUS |
| — `V2ProtocolTest` | **58/58** | 26 `invariant*` + 32 `attack*` (including `attack32_policyDigestMismatchRejectedByAllEnforceOverloads`) |
| — `V2SelfTestTest` | **3/3 methods** | wraps `ProtocolSelfTestV2` **22/22**, `ProtocolAttackBatteryV2` **30/30**, `V2VectorChecks` **14/14**; prior assertions used lower bounds (`>=20/20/12`) — see TESTING for current assertion status |
| — `RealSessionV2Test` | **10/10** | full send/receive, ring-pin rejection both ways, replay, tampered chunk, forged receipt, weak AOTBC, recipient/time-lock, meta mismatch |
| — `DataV2Test` | **7/7** | factory/verifier BuildConfig fields, issuer self-check, ring provision/verify, AOTBC variance |
| — `CoreProtocolTest` (v1 legacy) | **4/4** | 15/15 v1 invariants, 15/15 v1 attacks, 8/8 v1 vectors, failed-destruction retry |
| — `RealSessionTest` (v1 legacy) | **3/3** | v1 session, wrong ring pin both ways |
| Python v2 reference (`python tools/check_v2_reference.py`) | **33/33** | vector file 816,305 bytes, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`, identical in `tools/vectors/`, `app/src/main/assets/`, `app/src/test/resources/`. Output archived at `docs/test-results/v2-python-output.txt`. Vector-fixture issuer distinct from debug factory issuer |
| `:app:lintDebug` | **0 errors, 13 warnings** | baseline; see TESTING/STATUS for final |
| `:app:assembleDebug` / `:app:assembleRelease` | **Built** | baseline sizes/hashes above; final in TESTING/STATUS |
| `:app:compileDebugAndroidTestKotlin` | **Success** | baseline 39 instrumentation test methods compile |
| Android instrumentation (`connectedDebugAndroidTest`, `smarterphone-test(AVD) - 14`, API 34 emulator) | **39/39 pass** (baseline, recorded before the UI-only R1 change and all audit remediation; not re-run) | v1 16 + v2 23; covers Keystore identity/wrapping, v2 vault ingest/view/erasure/time-lock/tamper, single-decoy CoRDe destruction, corrupt-state fail-closed, and a real socket loopback; **no NFC, no Wi-Fi Direct, no UI tests**. Baseline had no orphan-slot sweep test (audit finding); an orphan-sweep test and TERA-repair test were added to source during remediation (source now 41 methods; final run pending sync — see TESTING). R1 UI behavior is verified by code review/build only |
| Release seed scan | **Pass (hits=[] for factory seed)** | No factory seed hex or raw bytes in release entries; debug APK contains it in DEX (expected). Release assets contain v1 + v2 public vector seeds (corrected wording) |
| Physical two-phone NFC + TERA + AOTBC + Wi-Fi Direct | **Pending** | Waiting on two NTAG215 rings + two phones; see [docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md) |

**Audit-corrected history:** earlier docs claimed "no package list while locked", "no decoy/duress indicators anywhere", "Transfer/Settings/Dev gated while locked", "orphan-slot sweep validated on emulator", "release assets contain only one vector seed", and "independent review". These were false or overstated. Code fixes landed during remediation: Home/top-bar hidden while locked (`visiblePackages`), Dev route blocked while locked, UI copy/logs neutralized, PIN min 6 + confirmations, TERA interrupted-attestation repair, orphan-sweep test added, recovery/rotation key visibility, exact count assertions, and unformatted-tag write handling; see [docs/STATUS.md](docs/STATUS.md) and [docs/AUDIT_SUMMARY_V2.md](docs/AUDIT_SUMMARY_V2.md) for what is verified vs still pending (issuer public test key, plaintext cache, throttle, TERA reset, hardware, final counts/hashes). The prior internal review is a same-model AI-assisted review, not an independent human audit.

A passing deterministic battery is **not** “unhackable” and not a proof: it is scripted protocol-logic evidence.

---

## Hardware status

- **Implemented and wired in the UI:** NFC read/write of ring + TERA two-record NDEF (`READ_PEER`, `READ_VERIFY`, `WRITE_OWN`, `ATTEST_OWN`), TERA local counter store, accelerometer AOTBC collector on the peer read, CoRDe PIN vault gate and duress destruction/decoy view, `VaultStoreV2`, `RealSessionV2`, pre-accept GCM verification, debug-factory/verifier build split.
- **Validated on the API 34 emulator (baseline):** Keystore identity/wrapping, v2 vault ingest/view/one-view key destruction/time-lock/tamper, single-decoy CoRDe destruction, CoRDe corrupt-state fail-closed, and a real socket loopback through `RealSessionV2` (39/39 instrumentation tests pass). This is emulator evidence, not hardware evidence.
- **Not yet validated on physical hardware:** NTAG215 ring write/read-back, TERA increment/write/rollback, accelerometer motion variance on a real tap, Wi-Fi Direct group formation and transfer on two phones. Emulators have no NFC and did not test Wi-Fi Direct.
- **Next evidence:** follow [docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md) and return screenshots, audit logs and the completed acceptance checklist.

---

## Honest limits

- **No formal verification.** No proof exists. A draft Tamarin model exists at `verification/tamarin/lethe_v2.spthy` (README/runner/Makefile); it is **not machine-checked, not parsed/proved, and has no `output.txt`**. [docs/TAMARIN_PLAN_V2.md](docs/TAMARIN_PLAN_V2.md) is the plan. Deterministic tests and byte-identical vectors are engineering evidence, not proofs.
- **No post-quantum cryptography.** Ed25519, X25519, HKDF-SHA256, HMAC-SHA256 and AES-256-GCM are classical. “Harvest now, decrypt later” applies.
- **No physical flash sanitisation; no NIST SP 800-88 claim.** Erasure is crypto-erase style: deleting the non-exportable per-package AndroidKeyStore wrapping key and zeroing/unlinking the wrapped slot is the defensible step. NAND wear-levelling, filesystem journals, backups and plaintext already shown/exported are out of scope. **The decrypted viewer plaintext copy remains in app cache** until cleared (process start, lock/duress, delete, Settings "Clear decrypted cache copies"); this is not plaintext erasure at view completion. Slot overwrite is a 64-byte prefix plus unlink, not full secure erase.
- **Device compromise and coercion.** Malware with app-process access, a rooted/instrumented runtime or a memory dump defeats the guarantees. CoRDe/vault lock is procedural: a coerced user who enters the primary/real PIN yields the real vault, and it is disabled by default until explicitly set up. Code remediation neutralized static copy/logs, hid Home/top-bar packages while locked (`UiStateTest`) and blocked Dev while locked, but disabling still distinguishes duress, there is no unlock throttle, logs/audit metadata remain, and there is no coercion usability study. A corrupt CoRDe state fails closed (vault stays locked). Verify final UI labels on the built APK and see STATUS/TESTING for sync.
- **AOTBC is a sender-reported admission heuristic, not a security control or relay-distance proof.** v2 requires `meta.aotbc` and the receiver recomputes the formula, checks `trust_score` is in [0, 1] and matches the score, and fails closed below 0.70 — but the four inputs are measured on the sender's own phone and signed into the tap; a malicious peer can sign arbitrary passing values. The weights are arbitrary and uncalibrated; `attestation` is not verified against TERA in core; core APIs default to a high-scoring constant (remediation tracked in STATUS). The score never enters HKDF.
- **TERA is a signed counter with local rollback evidence, not clone prevention.** It detects a lower counter relative to locally stored counters on later contact; first contact is TOFU (accepts any/stale counter), equal counters are accepted, a simultaneous clone at the current counter is not distinguishable, the tag is rewritable, counters live in plain SharedPreferences, and identity reset clears counters. It does not replace the device private key.
- **Issuer trust anchor is void in this POC.** The pinned issuer public key derives from the public documented test seed; anyone can mint accepted POC rings. The release build omits the factory seed but still trusts that public test key and contains public v1/v2 vector test seeds in assets. No HSM/offline custody/production key rotation.
- **Private-review provenance.** "Independent review" was overstated: the delegated review subagents used the same provider/model as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`), in separate contexts. It is an internal AI-assisted review, not a human/third-party audit.
- **Classical key custody.** AndroidKeyStore Ed25519 may report `software` (the API 34 emulator did); no TEE/StrongBox claim. The per-package AES wrapping key's hardware level is not exposed by the public API. Wiping is best-effort at the JVM/Android level.
- **Debug-signed release APK.** Install only on test devices.
- **No recovery flow, no QR taps, no side-channel analysis.** Out of scope for this proof. No FLAG_SECURE (screenshots/recents) unless code remediation adds it — see STATUS.

---

## Documentation map

| Document | What it covers |
|---|---|
| [docs/AUDIT_SUMMARY_V2.md](docs/AUDIT_SUMMARY_V2.md) | Consolidated honest audit verdict: what is real, heuristic, overstated, and remediation status; links to all five audit reports |
| [docs/AUDIT_CRYPTO_PROTOCOL.md](docs/AUDIT_CRYPTO_PROTOCOL.md) · [docs/AUDIT_ANDROID_HARDWARE.md](docs/AUDIT_ANDROID_HARDWARE.md) · [docs/AUDIT_CLAIMS_EVIDENCE.md](docs/AUDIT_CLAIMS_EVIDENCE.md) · [docs/AUDIT_REDTEAM.md](docs/AUDIT_REDTEAM.md) · [docs/AUDIT_PATENT_NOVELTY.md](docs/AUDIT_PATENT_NOVELTY.md) | The five adversarial audit reports (evidence, kept intact) |
| [docs/HARDWARE_TEST_GUIDE.md](docs/HARDWARE_TEST_GUIDE.md) | Step-by-step two-phone + two-ring test with exact UI labels, troubleshooting, evidence capture, acceptance checklist |
| [docs/PROTOCOL_V2.md](docs/PROTOCOL_V2.md) | Normative v2 wire specification (taps, keys, per-chunk key schedule, PCCP v2, TERA, CoRDe, link) |
| [docs/SECURITY_V2.md](docs/SECURITY_V2.md) | v2 assets, trust boundaries, threat model, per-property table, claim ledger, residuals |
| [docs/THREAT_MODEL_V2.md](docs/THREAT_MODEL_V2.md) | Property definitions and proof obligations (none proved; no games formally defined) |
| [docs/PAPER_NOTES_V2.md](docs/PAPER_NOTES_V2.md) | Engineering/systematisation report framing; honest contributions and required future work |
| [docs/PATENT_DISCLOSURE_V2.md](docs/PATENT_DISCLOSURE_V2.md) | Technical disclosure draft with low/uncertain novelty assessment and corrected claim/code mismatches (not legal advice) |
| [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md) | Module map, responsibilities, data flow, trust boundaries |
| [docs/TESTING.md](docs/TESTING.md) | Exact commands, expected outputs, coverage notes, archived evidence paths |
| [docs/STATUS.md](docs/STATUS.md) | Current status, shipped/checked table, deviations, audit remediation log, next steps |
| [docs/CHANGELOG_V2.md](docs/CHANGELOG_V2.md) | v2.0.0 changes grouped by protocol/data/link/UI/tools/tests/docs + audit remediation log |
| [docs/EVALUATION_PLAN_V2.md](docs/EVALUATION_PLAN_V2.md) | Evaluation plan (H1a/H1b/H2/H3/H4/H5); no hardware eval or measurements collected yet |
| [docs/TAMARIN_PLAN_V2.md](docs/TAMARIN_PLAN_V2.md) | Draft formal model plan; draft exists in `verification/tamarin/`, not run |
| [docs/REVIEW_V2_FINAL.md](docs/REVIEW_V2_FINAL.md) | Internal AI-assisted review with superseding post-audit final section (historical pre-remediation sections retained) |
| [docs/AGENT_LOG.md](docs/AGENT_LOG.md) | Build/review provenance log |
| [docs/DEV_MODE.md](docs/DEV_MODE.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/PROTOCOL.md](docs/PROTOCOL.md) · [docs/SECURITY.md](docs/SECURITY.md) · [docs/TWO_PHONE_GUIDE.md](docs/TWO_PHONE_GUIDE.md) | v1 / v0.2.0 historical documentation, kept for traceability |

---

## Credits and scope

**Project_LETHE** and the paper/dossier are by Benedict Chacko and the Project_LETHE team; the protocol design, threat model and reference implementation are theirs. This repository is an independent Android research port built for the paper's evaluation and demonstration, not endorsed as production security by the original authors. Do not deploy it against real data.
