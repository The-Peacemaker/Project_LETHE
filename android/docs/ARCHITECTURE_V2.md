> **Final remediation update (2027-01-02):** the remaining SRS/SDD/Report gaps were implemented in code where technically real after the audit/claims rewrite: v3 FSKE ratchet schedule (`fske_ratchet_v3`, v2 wire/vectors preserved), replay-cache freshness/fail-closed hardening, AOTBC hard gates plus signed weak-tap extra verification round bound into v3 keys, per-tap signed TERA binding with pinned/monotonic peer counters, signed issuer revocation list Kotlin core + Android store/import + offline `revoke`/`recover` CLI, CoRDe reserved-package validation and auto-open after confirmed key destruction, release issuer trust-anchor split (`8fe343fc...9f44`, no release private seed stored), release TEE/StrongBox Ed25519 policy + app-level biometric/device-credential signing gate, `FLAG_SECURE`, and eager plaintext-cache clearing. Final evidence: **146/146 JVM, 63/63 API-34 emulator instrumentation, lint 0 errors, Python v2 33/33, v3 10/10, revocation 130/130**; debug/release APK hashes in [TESTING.md](TESTING.md), authoritative status and remaining limits in [STATUS.md](STATUS.md). Where this document still describes pre-remediation gaps (e.g. no v3 ratchet, no FLAG_SECURE, release pins test issuer key, no recovery flow, decoy not auto-opened), **STATUS.md supersedes it**.

# LETHE v2 — Architecture

Scope: Android app in `android/` (`com.projectlethe.app`), version `2.0.0`. This document maps modules to responsibilities and data flow. Normative wire bytes are in [PROTOCOL_V2.md](PROTOCOL_V2.md); trust analysis is in [SECURITY_V2.md](SECURITY_V2.md).

## 1. Layering

```
┌───────────────────────────────────────────────────────────────────────┐
│ ui/  Compose screens + LetheViewModel + LetheUiState                  │
│      (Home, Transfer, Nfc, Vault/Package, Device, Settings, Dev)      │
├───────────────────────────────────────────────────────────────────────┤
│ link/   FrameChannel, PeerLink, WifiDirectManager, RealSessionV2      │
│ data/   IdentityStore, KeystoreCrypto, PocIssuer, RingStore, NfcRing, │
│         TeraStore, AotbcCollector, CoRDeStore, VaultStoreV2,          │
│         SealedKeySlotStore, DevLog, DevSettings                       │
├───────────────────────────────────────────────────────────────────────┤
│ core/v2/  V2, TapV2, KeysV2, HandshakeV2, PolicyV2, TransferV2,       │
│           TeraV2, CoRDe   (pure JVM logic except IssuerV2 BuildConfig)│
├───────────────────────────────────────────────────────────────────────┤
│ core/   v1 wire-protocol code (Tap, Handshake, Keys, Transfer, Policy)│
│         + shared primitives on the v2 path (Crypto, Ring, KeySlot,    │
│         LetheException, helpers, PythonJson) — legacy tests + v2 use  │
└───────────────────────────────────────────────────────────────────────┘
```

`core/` and `core/v2/` have no Android framework API imports and use BouncyCastle + platform JCE, **except `KeysV2.IssuerV2` reads `BuildConfig`** (so `core/v2` is not strictly pure JVM). `data/` and `link/` depend on Android APIs (Keystore, NFC, Wi-Fi P2P, SharedPreferences, no-backup files, sensors); `ui/` is Compose + `AndroidViewModel`. **Audit correction:** v1 wire-protocol files (`Tap`, `Handshake`, `Keys`, `Transfer`, `Policy`, `RealSession.kt`, `VaultStore.kt`) remain for legacy tests/comparison, but shared primitives/helpers/`KeySlot` in `core/` are used by the v2 path (and `core/v2` imports them).

The product flow is **fully v2 and hardware-only**. `CeremonyScreen.kt` and `domain/CeremonyRunner.kt` were removed; `domain/` is empty. `AppContainer` uses `VaultStoreV2`, `TeraStore`, `CoRDeStore`; `LetheViewModel` uses `RealSessionV2`. (Own-ring image import remains for provisioning; there is no peer ring-paste fallback.)

## 2. Module map

### 2.1 `core/` — v1 wire-protocol legacy + shared primitives used by v2

| File | Responsibility |
|---|---|
| `core/Crypto.kt` | Ed25519/X25519/HKDF/HMAC/SHA-256/AES-256-GCM primitives used by both v1 and v2; `wipe` helper |
| `core/Ring.kt` | 128-byte ring format, provision/verify/unpack, NDEF MIME constant `application/vnd.lethe.ring` |
| `core/Tap.kt` | v1 tap transcript (`canon`) and `TapCodec` |
| `core/Handshake.kt` | v1 `LetheDevice`, bootstrap/receive/complete, replay memory |
| `core/Keys.kt` | v1 X25519 → HKDF → single AES key |
| `core/Transfer.kt` | v1 64 KiB GCM frames, unkeyed manifest, file seal/open |
| `core/Policy.kt` | v1 PCCP envelope + `enforcePolicy` |
| `core/KeySlot.kt` | 68-byte self-wiping view-budget slot (`tryView`, `destroyIfConsumed`) reused by v2 vault |
| `core/Bytes.kt`, `PythonJson.kt`, `JsonSupport.kt`, `LetheException.kt` | byte/hex/base64 helpers, Python-compatible canonical JSON (v1), strict error types (`ACCESS_DENIED` exact line) |

### 2.2 `core/v2/` — normative v2 protocol

| File | Responsibility |
|---|---|
| `V2.kt` | Constants (`PROTOCOL_VERSION=2`, domain strings `LETHE-TAP-v2`, `LETHE-RESPONSE-v2`, `LETHE:v2:master/manifest/receipt/FSKE/AAD/policy`, `LETHE:PCCP:v2`, `LETHE:TERA:v2`, MIME types), `AOTBC_MIN=0.7`, hard admission ranges (post-audit: `MIN_TAP_MS=50`, `MAX_TAP_MS=5000`, `MAX_MOTION_VAR=0.5`, `MAX_RETRIES=3`), `TP_WINDOW=60`, `CHUNK=65536`, `round3`, `aotbcScore`, `AotbcInput.requireAdmissionGates`, `lp`/`be32`/`be64`, `CanonicalJsonV2` |
| `TapV2.kt` | `TapMessageV2`, `canonV2` (domain + 0x00 + LP fields + canonical meta + optional response), transport JSON `toJson/fromJson` with strict decode (requires `meta.aotbc`, `trust_score` in [0, 1]; no legacy trust_score-only path), `TapCodecV2.signMessage`, `canonicalResponse`/`verifyResponse` (full-transcript binding) |
| `KeysV2.kt` | `SessionKeysV2`, `KeysV2.newEphemeral/derive/chunkKey` (HKDF master/manifest/receipt + per-chunk HKDF with domain string `FSKE` per index/total; **not forward-secret**), `wiped()`; `IssuerV2` (pinned public key in all builds; debug factory seed from BuildConfig only when `LETHE_FACTORY_MODE=true`; seed accessors throw and `provisionRing` is disabled in verifier/release builds; provision/verify ring). **Audit caveat:** the pinned public key derives from the public documented test seed — not a trust anchor; anyone can mint POC rings |
| `HandshakeV2.kt` | `TapFieldV2`/`InMemoryTapFieldV2`, `LetheDeviceV2.bootstrapTap/receiveTap/completeHandshake`, audit order (issuer seal → tap sig → freshness → replay → labels → AOTBC gate → remember nonce), replay snapshot exposure. AOTBC gate is mandatory: requires `meta.aotbc`, `trust_score` finite in [0, 1], recomputes the score, requires `abs(score - trust_score) < 0.0005`, applies hard range gates (attestation true; tap_ms 50–5000; motion_var ≤ 0.5; retries ≤ 3) and rejects below 0.70 fail-closed. **Post-audit:** default `DEFAULT_AOTBC` parameters were removed from `bootstrapTap`/`receiveTap`/`runReceiver` (callers must pass `AotbcInput`); AOTBC remains a sender-reported heuristic, spoofable by a key-owning peer, not a relay/distance or admission security control |
| `PolicyV2.kt` | `PolicyV2`, `EnvelopeV2`, `PccpV2.policyDigest/seal/fromJson/verifySignature/checkIntegrity/checkManifestMac/selectPolicy/enforcePolicy` (signature → session → recipient select → views → not_before → expires_at → destruction, plus policy_digest recomputation) |
| `TransferV2.kt` | `FlightV2Stats`, `TransferV2.sealFile/openFile/sealBytes/openBytes/verifyStaged/chunkAad/chunkNonce/manifestMac/receiptMac/verifyReceiptMac`; v2 frame `0x02 ‖ nonce(12) ‖ BE32(len) ‖ sealed`; atomic temp→rename; discard-sink pre-accept verify |
| `TeraV2.kt` | 105-byte TERA record create/parse/verify/sign/increment, `ringHash16`, `checkSelfAttest`, `checkPeerPin` (rejects lower counter; equal accepted; TOFU first contact). Post-audit: `checkSelfAttestForUpdate` supports **interrupted-attestation repair** (tag counter == local+1 with valid signature repairs local counter instead of declaring tamper). Token is device-self-signed, not issuer-signed; not clone-proof |
| `CoRDe.kt` | `PinClass`, `PinVerifier` (PBKDF2-HMAC-SHA256 salt16/iterations/hash32, constant-time), `CoRDe.createState/classify/verify`, `PinVaultState` JSON. `classify` is constant-work: it evaluates **both** the real and duress PBKDF2 verifiers unconditionally before combining results (DURESS wins over REAL if both match). Post-audit: `MIN_PIN_LENGTH = 6` and `validatePin` rejects empty/short/all-same-character PINs. Procedural only, not undetectable |

### 2.3 `data/` — Android storage, keys, NFC, sensors

| File | Responsibility |
|---|---|
| `PocIssuer.kt` | BuildConfig issuer split: pinned public key in all builds; factory seed only when `LETHE_FACTORY_MODE=true`; `provisionRing` throws in verifier builds; `selfCheck`. Release BuildConfig has `LETHE_FACTORY_SEED_HEX=""`; the release APK contains no **factory** seed hex or raw bytes, but assets contain committed public v1 and v2 vector-fixture seeds (not just the v2 `8df43a26…7060e2`). **Audit caveat:** the pinned issuer public key derives from the public test seed, so anyone can mint POC rings; not a trust anchor; no HSM/offline custody/rotation |
| `IdentityStore.kt` | First-run Ed25519 identity: API 33+ AndroidKeyStore probe (raw-key verify) else Keystore-wrapped software seed; never silently rotates; explicit reset; reports observed security level (`software`/`tee`/…) |
| `KeystoreCrypto.kt` | AndroidKeyStore AES-256-GCM wrapping helpers (per-alias non-exportable key, envelope `version ‖ IV ‖ ct+tag`, strict alias existence, verified delete) |
| `RingStore.kt` | Persists this device's 128-byte ring; debug factory auto-provisions; verifier builds require `importRing` (hex/base64, issuer + device-key check); no silent replacement |
| `NfcRing.kt` | NDEF read/write for 1 record (legacy ring only) or 2 records (ring + TERA); strict MIME/length/issuer/TERA validation; write requires writable/space and verifies by read-back; `readV2(requireTera=true)`, `writeV2` |
| `TeraStore.kt` | App-private **plain SharedPreferences** (`lethe_tera`) keyed by `ring_hash16`: `lastSeenCounter` (monotonic max for peer rollback), `ownCounter` (owner self-attest), `recordSeen`, `setOwnCounter`, `clear`. Audit caveat: identity reset calls `clear()` and clears all peer last-seen counters too (rollback acceptance reopens) unless code remediation narrows this — see STATUS |
| `AotbcCollector.kt` | Accelerometer magnitude sampling (`SENSOR_DELAY_GAME`, max 4096 samples), population variance (conservative 1.0 if <3 samples), `measure(tapMs, retries, attestation)` → `AotbcInput` |
| `CoRDeStore.kt` | App-private SharedPreferences (`lethe_corde`) storing `PinVaultState` JSON only; `setup(realPin, duressPin, decoyId)`, `classify`, `disable`, `isEnabled`, `decoyId`; disabled by default. Corrupt/unreadable state **fails closed**: `isEnabled()` returns true (vault stays locked) and `classify()` returns NONE (cannot unlock). Audit-remediation notes: logs use neutral "Vault lock state updated/cleared"; no PIN throttle exists at audit unless added in code |
| `VaultStoreV2.kt` | v2 vault: `createPackage` (seal + round-trip verify + envelope + KeySlot), `listPackages` (reconcile slot state, verify envelope/peer/session/manifest/payload), `viewPackage` (verify signature/peer/session/MAC → `enforcePolicy` → `KeySlot.tryView` → verify digest/MAC → `TransferV2.openFile` → eager key destroy), `ingestReceivedPackage` (re-verify and store ciphertext only, copy never move), `deletePackage`, `clearAllPackages`, `clearOpenedCache`, `markDecoy` (single designated decoy: marking one clears `is_decoy` on every other package), `destroyAllExceptDecoy(decoyId)` (destroys every other package KeySlot and sweeps orphan `.slot` files in `slots/`, each confirmed; authoritative vs stale `is_decoy` flags; **audit caveat:** decoy exemption reads unsigned `meta.id`, so local meta tamper can preserve a real slot — device compromise/outside model; orphan `.slot` sweep test added during audit remediation), `destroyAllRealKeys` (deprecated, delegates to `destroyAllExceptDecoy(null)`), `listDecoyPackageIds`. Logs neutralized during audit remediation ("Vault maintenance ..."). `createPackage`/`ingestReceivedPackage` enforce `manifestKey == HKDF-SHA256(masterKey, sessionId, "LETHE:v2:manifest")` (only `masterKey` lives in the KeySlot). Time-locked packages: `viewPackage` → `enforcePolicy` denies `policy not yet valid (time-locked)` without consuming/destroying the slot. **Plaintext caveat:** the decrypted viewer copy remains in `cache/opened/...` until `clearOpenedCache()` (process start, lock/duress, delete, Settings); key destruction is not plaintext erasure; slot overwrite is 64-byte prefix + unlink; no NIST claim |
| `SealedKeySlotStore.kt` | Wrapped 68-byte KeySlot per package in `noBackupFilesDir/slots`; one AndroidKeyStore AES key per slot; `create/loadSlot/inspect/destroyIfConsumed/destroyForPolicyExpiry/deleteSlot`; confirmed deletion (alias absence + file unlinked) before erasure is claimed |
| `VaultStore.kt` | v1 legacy vault (kept for v1 tests; not used by the v2 product UI) |
| `DevLog.kt`, `DevSettings.kt`, `ReplayStore.kt` | In-app non-secret audit log; developer-mode switch (legacy caller-supplied knobs are no longer used by the product flow); v1 replay snapshot store |

### 2.4 `link/` — untrusted peer transport

| File | Responsibility |
|---|---|
| `FrameChannel.kt` | `FrameType` (HELLO 1, READY 2, TAP 3, ENVELOPE 4, FLIGHT_META 5, FLIGHT_CHUNK 6, ACK 7, ERROR 8), `Frame`, `FrameChannel` interface, max frame 2 MiB; TCP framing `type(4) ‖ length(4) ‖ payload` |
| `PeerLink.kt` | TCP helpers: `openServer(port)`, `accept`, `connect(host, port)`, `localAddresses`, `DEFAULT_PORT = 8988` |
| `WifiDirectManager.kt` | WifiP2pManager wrapper: host `createGroup`, joiner `discoverPeers/requestPeers/connect(groupOwnerIntent=0)`, `WifiP2pInfo` group owner address, permissions/location checks, stale-group cleanup |
| `RealSessionV2.kt` | Transport-agnostic v2 sender/receiver engine: HELLO/READY hints → TAP Tap1/Tap2 v2 with NFC-pinned ring checks → ACK `tap2_ok` → ENVELOPE v2 → FLIGHT_META → FLIGHT_CHUNK v2 frames → receiver digest/MAC/envelope/peer/session/policy checks + `TransferV2.verifyStaged` (discard sink) → ACK with receipt MAC (sender verifies HMAC); returns `ReceivedPackageV2` with staged ciphertext + master/manifest keys (caller wipes/ingests). Time-locked policies (future `not_before`) are accepted and staged at receipt (receipt-time policy check uses `max(now, not_before)`); the lock is enforced at view time by `VaultStoreV2.viewPackage` |
| `RealSession.kt` | v1 legacy session engine (retained for v1 tests; not used by the product UI) |

### 2.5 `ui/` — Compose presentation (fully v2)

| File | Responsibility |
|---|---|
| `LetheRoot.kt` | Navigation/tabs (Home, Vault, Device, Developer when enabled), Settings gear, nested routes (Transfer, Package, Settings), fatal recovery screen (“The vault could not open”: Retry, factory-only Provision ring, Import ring image, Reset identity & ring, and — post-audit — copyable device public key). Post-audit: Developer route and package detail are redirected/blocked while CoRDe enabled and locked; top-bar package subtitle uses `visiblePackages` |
| `LetheViewModel.kt` | Single ViewModel: bootstrap identity/ring/TERA counter/vault/logs/CoRDe state; rename/rotate/reset/import ring; transfer state machine (role, link mode, peer ring pin via `pinPeerRingV2` with TERA + sender-reported AOTBC telemetry, host/join manual IP, Wi-Fi Direct host/discover/connect, `RealSessionV2` sender/receiver, `acceptReceived`/`discardReceived`); vault view/delete/clear/cache; CoRDe `enableCoRDe` (single designated decoy)/`unlockVault` (REAL/DURESS/NONE; duress calls `destroyAllExceptDecoy(decoyId)`; neutral "Vault unlocked" notice/log for both)/`lockVault`/`disableCoRDe(pin)` (R1: requires the current real PIN; duress or wrong PIN → "Incorrect PIN" with no disable/unlock; empty PIN → prompt error). `scrubLockedState()` clears decrypted cache copies, pending receiver keys, staged ciphertext and in-flight transfer UI on lock, duress and locked-vault refresh. CoRDe corrupt state classifies NONE and keeps the vault locked; Developer v2 suites, v2 benchmark, audit log |
| `LetheUiState.kt` | Immutable UI state: `TransferUi` (role, mode, stage, peerRing, peerTeraCounter, peerAotbc, notBefore, extraPolicies, received/sent summaries), `ReceivedUi`, `SentSummary`, `LinkMode` (Wi-Fi Direct, Manual IP / hotspot), `LinkRole` (Send, Receive), `TransferStage` (Idle, Waiting, Connecting, Handshaking, Transferring, AwaitingAccept, Done, Failed), CoRDe/vault-lock gate state (`coRdeEnabled`, `coRdeDecoyId`, `vaultLocked`, `vaultUnlocked`, `vaultDuress`); `visiblePackages` is the single UI authority: **empty while CoRDe enabled and locked/not unlocked**, only the single designated decoy while `vaultDuress` (falling back to `is_decoy` flags), otherwise all packages (audit-fix during remediation; covered by `UiStateTest`) |
| `HomeScreen.kt` | Hero card: **Send to the other phone**, **Receive from the other phone**, **Open the vault**; device card (name, key mode, Ring attested, TERA #, 128/504 B); protocol strip; recent packages (uses `visiblePackages`, so hidden while locked after audit fix); claim card (neutralized copy: vault lock / sender-reported AOTBC telemetry / honest limits). No single-phone demo |
| `TransferScreen.kt` | Two-phone flow: 1 role; 2 **Read the other phone's ring (NFC)** (opens `NfcRingScreen` mode `READ_PEER`), pinned peer + TERA + AOTBC details; 3 sender payload + v2 policy (Sample brief / Choose a file, Allowed views 1/2/3/5, Expiry Never/1 hour/24 hours/7 days, Time-lock · Not before None/+1 min/+5 min/+30 min, Policy note, advanced additional recipient policies); 4/3 Peer link (Wi-Fi Direct Host / Find host phone / Connect to …, Manual IP Host: start listening / Joiner: connect / Host IP / Port 8988); Transfer status card with **Pre-accept verified**, **Accept into this phone's vault**, **Open received package in the vault**, **Discard received package**, **Cancel transfer** |
| `NfcScreen.kt` | Real NDEF reader-mode UI for ring + TERA with `NfcMode`: `READ_PEER` (other phone's ring + TERA + sender-reported AOTBC telemetry + hard range gates, pins via callback and closes), `READ_VERIFY`, `WRITE_OWN` (ring + TERA at local counter, read-back verified), `ATTEST_OWN` (counter == local, increment, sign, write, read-back). Handles NFC off/no adapter, accelerometer sampling indicator, retries, result detail |
| `VaultScreen.kt` | Locked gate **Vault locked** (field **Enter PIN to unlock vault**, button **Unlock**); unlocked vault shows a **Lock vault** text button when the lock is enabled. Package cards show status, policy-count, **Time-locked** and **Key destroyed** chips. Package detail has PCCP v2 verification chips, policy fields, **Cryptographic destruction · KeySlot** view button (**Take the permitted view (N left)**, **Attempt access (time-locked)**, **Attempt access (key destroyed)**, **Attempt access again**), **View granted** / **Access denied** cards, **Ciphertext remains**, **Signed PCCP v2 envelope** (Show/Hide JSON), **Delete package** |
| `OpenOutcome.kt` | `ViewOutcomeCard` (**View granted**, **Key destroyed**, preview/decrypted copy ready, recovered stats, **Open decrypted copy**), `OpenDeniedCard` (exact “Access denied. Cryptographic key has been destroyed.”), `OpenErrorCard`. Disclosure mentions the cache copy; key destruction not plaintext erasure |
| `DeviceScreen.kt` | Issuer mode card; identity card; Ring + TERA card (owner, recovery hash, device key, TERA counter, issuer, 128-byte image); actions **Write ring + TERA to NFC tag**, **Read & verify ring (TERA)**, **Attest ring (TERA increment)**, **Import factory-provisioned ring** (field + **Import ring image**), factory-only **Provision a new ring for this key**, **Rotate device identity & ring** (post-audit dialog warns received packages bound to the old key will no longer open); issuer custody note (updated to scope factory seed vs public vector fixtures) |
| `SettingsScreen.kt` | Device name. When vault lock is off: **Vault lock · two PINs + reserved package** setup with **Reserved package** chips, **Primary PIN (min 6 characters)** + **Confirm primary PIN**, **Secondary PIN (must differ)** + **Confirm secondary PIN**, **Enable vault lock** (labels renamed from CoRDe/duress/decoy during audit remediation); PIN fields use `remember`. When enabled: neutral **Vault lock** card (**Vault lock active** chip, **Lock vault**, **Disable lock** with dialog **Disable vault lock?** containing a **Current PIN** field (`remember` state) and **Disable**; only the current primary/real PIN disables the lock — R1). Post-audit claim ledger copy neutralized (no CoRDe/duress/decoy strings; "instrumentation tests exercise ..." wording). Developer mode switch; **Clear decrypted cache copies**, **Clear audit log**; links. Footer states INTERNET is used only for local TCP peer sockets |
| `DevScreen.kt` | v2 primary suites: **v2 invariants**, **v2 attack battery**, **v2 Python vectors** with **Run** (baseline 22/30/14; post-remediation counts in TESTING/STATUS); AOTBC telemetry/TERA/policy notes; **v2 file-flight benchmark** (**Run 4 sizes**); **Audit log** (**Copy**/**Clear**). Post-audit: Developer route blocked while vault locked; v1 reference suites shown only when `PocIssuer.factoryMode` is true; copy neutralized |
| `Components.kt`, `UiFormat.kt`, `theme/Theme.kt` | UI components, formatting, theme |

### 2.6 `selftest/` — shared deterministic batteries

| File | Responsibility |
|---|---|
| `ProtocolSelfTestV2.kt` | 22 v2 invariants (baseline; post-audit additions tracked in TESTING/STATUS): identity, ring, cloned-ring rejection, Tap1 canonical/domain separation, freshness/replay, Tap2 full-transcript response, key agreement/schedule, per-chunk HKDF subkeys, AOTBC formula, flight roundtrip/empty, PCCP multi-policy/time-lock/expiry, KeySlot, TERA, CoRDe, receipt, AOTBC telemetry, envelope session binding, manifest MAC |
| `ProtocolAttackBatteryV2.kt` | 30 scripted v2 attack scenarios (wiretap, v1 downgrade, forged/cloned ring, swapped eph key, wrong labels/session/challenge, response transcript swap, replay, stale, weak/mismatched AOTBC, zero X25519, frame tamper/reorder/truncate/trailing, wrong chunk key, manifest/receipt MAC forgery, policy edit, wrong recipient, time-lock/expiry/zero-view, session mismatch, multi-policy spoof, TERA rollback/tamper, CoRDe wrong PIN/tamper, malformed tap JSON) |
| `V2VectorChecks.kt` | 14 groups of Python↔Kotlin vector checks against `lethe_v2_vectors.json` |
| `ProtocolSelfTest.kt`, `ProtocolAttackBattery.kt`, `ReferenceVectorChecks.kt`, `TestSupport.kt` | v1 legacy suites and shared helpers |

### 2.7 `tools/`

| File | Responsibility |
|---|---|
| `reference_v2.py` | Pure-Python v2 reference implementation (taps, keys, per-chunk HKDF flight with wire domain `FSKE`, PCCP, TERA, CoRDe, end-to-end; partly self-referential for vector determinism) |
| `generate_v2_vectors.py` | Deterministic v2 vector generator; writes the same bytes to `tools/vectors/`, `app/src/main/assets/`, `app/src/test/resources/` (or `--output`) |
| `check_v2_reference.py` | 33-check v2 self-check harness + vector copy/determinism verification |
| `issuer_cli.py` | Offline factory CLI: `init`, `pub`, `request`, `provision`, `verify` |
| `factory_test_key.json` | Documented debug factory keypair (NOT a secret) |
| `vectors/lethe_v2_vectors.json` | Committed vectors (816,305 B, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`); vector-fixture issuer seed `8df43a26…7060e2` / pub `98e5a656…0c8642`, distinct from the debug factory issuer |
| `check_reference.py`, `generate_vectors.py`, `vectors/lethe_vectors.json` | v1 legacy vector tools |

## 3. Data flow

### 3.1 Provisioning (debug factory build)

```
first launch
  IdentityStore.loadOrCreate()  ──► Ed25519 identity (Keystore or wrapped software)
  RingStore.getOrCreate(identity)
       └─ PocIssuer.factoryMode ? Ring.provision(devicePub, recoveryCode, testSeed)
                                 : throw (import required)
  Device → Write ring + TERA to NFC tag
       └─ NfcRingScreen(WRITE_OWN): TeraV2.createRecord(ring, identity, ownCounter)
       └─ NfcRing.writeV2(tag, ring, issuerPub, teraPayload)
            └─ NDEF: [ring MIME 128 B] [TERA MIME 105 B] → read-back verify
```

Verifier build: first launch shows the recovery screen (or the Device screen's import section); `RingStore.importRing(identity, hex/base64)` validates issuer seal under pinned public key and `ring.devicePub == identity.publicKey`.

### 3.2 Ring attestation and peer pin (NFC OOB)

```
Owner self-attest (Device → Attest ring (TERA increment))
  NfcRingScreen(ATTEST_OWN):
    NfcRing.readV2(tag, issuerPub, requireTera=true) → ring + TeraRecord
    tag ring must equal this phone's ring
    TeraV2.checkSelfAttest(payload, ring, TeraStore.ownCounter(ring))
    next = TeraV2.increment(counter)
    newPayload = TeraV2.createRecord(ring, identity, next)
    NfcRing.writeV2(...) → read-back verify (counter == next)
    TeraStore.setOwnCounter(ring, next) → UI teraCounter updated

Peer pin (Transfer → Read the other phone's ring (NFC) → NfcRingScreen(READ_PEER))
  AotbcCollector.startSampling() when screen opens
  tag callback: t0 = nanoTime; NfcRing.readV2(otherTag, issuerPub, requireTera=true); t1
  aotbc = AotbcCollector.measure(t1-t0 ms, retries, attestation=true)
  on success: if ring is own → show "This is this device's ring", do not pin
              else onPeerRead(read, aotbc, ...) →
    ViewModel.pinPeerRingV2(ring, teraPayload, aotbc):
      ring.verify(issuerPub); reject own ring
      TeraV2.checkPeerPin(teraPayload, ring, TeraStore.lastSeenCounter(ring))
        (TOFU first contact accepts any; equal counters accepted; lower rejected)
      TeraStore.recordSeen(ring, record.counter)
      store peerRing, peerTeraCounter, peerAotbc; close NFC screen
  on failure: retries++ (READ_PEER), show error, stay on screen
```

**Audit caveats for this flow:** TERA is a device-signed counter in a rewritable
tag (not issuer-signed, not clone-proof); the rollback rejection currently
happens in `pinPeerRingV2` after the NFC screen announces success and closes
(Transient snackbar — UX/guide mismatch); AOTBC is sender-reported heuristic
telemetry (hard range gates added post-audit), not a physical-tap/distance
proof; recordSeen ordering was noted as advancing before full AOTBC/pin success
in the audit (fix status in STATUS).

### 3.3 Two-phone transfer

```
Phone A (sender)                              Phone B (receiver)
  HELLO {role, name, device_pub, nonce}  ──►
                                          ◄── READY {role, name, device_pub, nonce}
  Tap1 v2 (signed, ring, eph, nonce,          audit Tap1: issuer, sig, freshness, replay,
  challenge, meta{session, ts, aotbc}) ───►   labels, AOTBC ≥ 0.70, ring == NFC pin
                                          ◄── Tap2 v2 (signed + full-transcript response,
  audit Tap2: sig, response, session,             meta with receiver's AOTBC telemetry)
  ring == NFC pin; derive keys
  ACK {tap2_ok}                          ──►
  PCCP v2 envelope (signed, policy:      ──►  verify sig, sender_pub == pinned ring,
  recipient_pub = pinned peer key,            session, policy select + enforce
  views/expiry/not_before/extra policies)     (includes recipient_pub / view-time not-before / expiry)
  FLIGHT_META (size, chunks, MAC, digest)──►  stage ciphertext; verify size, digest,
  FLIGHT_CHUNK* (v2 per-chunk HKDF frames) ─►  manifest MAC; verifyStaged (all GCM tags,
                                               discard sink); send receipt MAC
                                          ◄── ACK {received, bytes, manifest_mac, mac}
  verify receipt MAC                     ◄── (sender checks HMAC, size, manifest MAC)
  (seals to temp dir, deletes after)          ReceivedPackageV2 (staged ciphertext + keys)
                                               └─ UI: Awaiting receiver acceptance,
                                                  chip "Pre-accept verified"
                                               └─ Accept → VaultStoreV2.ingestReceivedPackage
                                                    (copy ciphertext, verify, create local
                                                     wrapped KeySlot; wipe staged keys; no decrypt)
                                               └─ Discard → wipe keys, delete staged ciphertext
```

### 3.4 Vault view and erasure

```
Vault tab
  if CoRDe enabled and locked → VaultLockedGate ("Enter PIN to unlock vault" + "Unlock");
       no package list rendered; Home/top bar also use visiblePackages (post-audit);
       scrubLockedState() already cleared cache/pending keys/staged ciphertext
  else list visiblePackages (duress mode shows only the single designated decoy id)

VaultStoreV2.viewPackage(id, viewer, viewerPub, now)
  verify envelope signature
  sender_pub == meta.senderDevicePubHex (handshake peer pin)
  integrity hash / session / manifest MAC match metadata
  PccpV2.enforcePolicy(env, viewer, viewerPub, now, sessionId)
     ├─ expired → destroyForPolicyExpiry (only after signature/peer checks)
     ├─ time-locked ("policy not yet valid (time-locked)") / wrong recipient → deny,
     │   slot untouched, view not consumed
  SealedKeySlotStore.loadSlot(id).tryView(now)   (consume view, unwrap master key)
  recompute manifestKey; verify ciphertext size, digest, manifest MAC
  TransferV2.openFile(masterKey, manifestKey, ...) → temp file → atomic rename
  wipe master/manifest keys
  slot.destroyIfConsumed(now)  → on final view delete Keystore alias (confirmed) +
                                  64-byte overwrite + unlink slot file → mark keyDestroyed
  return ViewOutcomeV2 (preview text/path, stats, viewsRemaining)
UI: View granted card + Key destroyed; next tap → ACCESS_DENIED
  “Access denied. Cryptographic key has been destroyed.”
```

Audit caveat: the decrypted viewer file remains in `cache/opened/<id>/...`
until `clearOpenedCache()` (process start, lock/duress, delete, Settings), so
"Key destroyed" means the wrapping key is gone, not plaintext erased. No
FLAG_SECURE/screenshot protection at audit unless added in code (see STATUS).

### 3.5 CoRDe / vault-lock duress path (privacy pass + audit remediation)

```
Settings (lock off) → enableCoRDe(realPin, duressPin, decoyId)
  validate PINs: non-empty, differ, min 6 chars, not all same char (post-audit)
  markDecoy(decoyId, true)   (single-decoy invariant: clears is_decoy on all others)
  CoRDeStore.setup(...)      (PBKDF2 real + duress verifiers, decoy id)
  scrubLockedState(); vaultLocked = true, vaultUnlocked = false
  Settings switches to neutral "Vault lock" card (post-audit labels:
  "Vault lock · two PINs + reserved package", Primary/Secondary PIN, Enable vault lock)

Vault gate: enter PIN → unlockVault(pin) → CoRDeStore.classify(pin)  (constant-work)
  REAL   → vaultUnlocked = true, vaultDuress = false; all packages visible;
           notice/log "Vault unlocked"
  DURESS → VaultStoreV2.destroyAllExceptDecoy(CoRDeStore.decoyId())
             (destroy every other package slot + orphan .slot files, each confirmed;
              mark keyDestroyed; post-audit neutral log
              "Vault maintenance completed (N slot(s) cleared)")
           scrubLockedState(); vaultUnlocked = true, vaultDuress = true;
           visiblePackages = only the single designated decoy id (shown/filtered,
           NOT auto-opened); same neutral "Vault unlocked" notice/log; real keys
           never revealed
  NONE   → "Incorrect PIN"; stays locked; no package list
  corrupt CoRDe state → isEnabled()=true (locked), classify()=NONE (cannot unlock)
lockVault() → scrubLockedState(); vaultLocked = true, vaultUnlocked = false, vaultDuress = false
disableCoRDe(pin) → R1: if enabled, require CoRDeStore.classify(pin) == REAL
                    (duress/wrong/empty rejected "Incorrect PIN"/prompt; nothing changes)
                    then clear PIN state, clear decoy flag, unlock normally
```

**Audit caveats:** procedural only, not undetectable; revealing the primary/real
PIN yields the real vault; the disable error distinguishes duress; decoy
exemption keys off unsigned `meta.id` (local tamper outside model); duress
deletion is non-atomic; no unlock throttle; no coercion UI study. Post-audit
`visiblePackages` hides all packages while locked on Home/Vault/top bar;
settings/static copy/logs were neutralized; Developer route blocked while
locked; PIN fields use `remember` not `rememberSaveable`; see STATUS/TESTING
for verified status and tests (`UiStateTest`, orphan-sweep test, PIN min).

## 4. Trust boundaries

| Boundary | Trusted? | Notes |
|---|---|---|
| Device app process + AndroidKeyStore | Trusted at stated threat model | Malware/root/memory dump out of scope. Identity key may be software-level; AES wrapping key level not reported |
| NFC OOB channel (ring + TERA read) | Trusted as identity pin; data is public | Ring image is public; cloning bytes never yields device key. TERA is signed by device key; clone window remains |
| TCP / Wi-Fi Direct link | **Untrusted** | Plain TCP, no TLS. HELLO/READY are hints only. Authenticity from signed v2 taps + PCCP v2 envelope + pinned rings; confidentiality from FSKE AES-256-GCM; receipt authenticated by HMAC |
| Factory issuer | **Not a trust anchor in this POC** (pinned key derives from public test seed); no HSM/offline custody implemented | Verifier builds pin only the 32-byte public key and contain no factory seed hex/raw bytes (verified on the final release APK, seed scan hits=[] for factory seed), but assets contain public v1/v2 vector-fixture seeds and the pinned issuer test key is publicly derivable — anyone can mint POC rings. Debug builds hold the documented test seed in BuildConfig/DEX. `issuer_cli.py` is an offline CLI model only |
| Cooperating receiver runtime | Trusted to enforce policy/erasure | A modified endpoint that skips enforcement, copies plaintext or extracts keys is outside the guarantee |
| Local filesystem / backups | App-private no-backup storage | Ciphertext + envelope remain; wrapped slots in `noBackupFilesDir`; **decrypted viewer copy remains in cache until cleared** (process start, lock/duress, delete, Settings); no FLAG_SECURE unless added; physical NAND sanitisation not claimed |

## 5. Wire summary

See [PROTOCOL_V2.md](PROTOCOL_V2.md) for exact bytes. Summary:

- **Domains:** `LETHE-TAP-v2`, `LETHE-RESPONSE-v2`, `LETHE:v2:master`, `LETHE:v2:manifest`, `LETHE:v2:receipt`, `LETHE:v2:FSKE`, `LETHE:v2:AAD`, `LETHE:v2:policy`, `LETHE:PCCP:v2`, `LETHE:TERA:v2`; MIME `application/vnd.lethe.ring` / `application/vnd.lethe.tera`.
- **Ring:** 128 B `owner_id(16) ‖ device_pub(32) ‖ recovery_hash(16) ‖ issuer_sig(64)`.
- **Tap:** JSON transport (`version:2`, `tag`, `sender_id`, `ring`, `eph_pub`, `nonce`, `challenge`, `meta{sender, receiver, session, ts, trust_score, aotbc}` — `aotbc` is mandatory, `trust_score` in [0, 1] must equal the recomputed score; `signature`, `response?`); canonical bytes domain + LP fields; response signs Tap1 hash, challenge, receiver id, ring, session.
- **Keys:** X25519 → HKDF master/manifest/receipt; per-chunk HKDF subkey (wire domain `LETHE:v2:FSKE`; not forward-secret); deterministic nonce `session[0..3] ‖ BE32(i) ‖ BE32(0)`.
- **Frame:** `0x02 ‖ nonce(12) ‖ BE32(len) ‖ AES-256-GCM(chunk, AAD_i)`; AAD 164 B.
- **Manifest / receipt:** HMAC-SHA256 with manifest/receipt keys over domain, session, size/chunks/digest or manifest MAC hex/size.
- **PCCP v2 envelope:** signed canonical map with `version:2`, `filename`, `sender_pub`, `session_id`, `policy_digest`, `integrity_hash`, `manifest_mac`, `ciphertext_size`, `chunk_count`, `policy`, `policies`, `signature` (`ed25519:` + hex).
- **TERA:** 105 B `version(1)=0x02 ‖ owner_id(16) ‖ ring_hash16(16) ‖ counter(8 BE) ‖ signature(64)`, signed by device key.
- **Link frames:** `type(4) ‖ len(4) ‖ payload`, types HELLO/READY/TAP/ENVELOPE/FLIGHT_META/FLIGHT_CHUNK/ACK/ERROR, max 2 MiB.
