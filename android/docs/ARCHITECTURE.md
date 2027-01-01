# LETHE Android — architecture

This document explains how the Android app is put together. The byte-level protocol and the paper mapping live in [PROTOCOL.md](PROTOCOL.md) and [SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md); this file is the engineering map.

## 1. Shape of the system

```mermaid
flowchart LR
    subgraph UI["Jetpack Compose UI"]
        Home[Home]
        Ceremony[Ceremony setup + 9 phase cards]
        Vault[Vault + package detail]
        Device[Device & ring + NFC read/write]
        Dev[Developer test bench]
        Settings[Settings / about]
    end
    VM[LetheViewModel<br/>StateFlow LetheUiState] --> UI
    UI --> VM
    VM --> Container[AppContainer]
    Container --> ID[IdentityStore]
    Container --> RS[RingStore]
    Container --> VS[VaultStore]
    Container --> SS[SealedKeySlotStore]
    Container --> RS2[ReplayStore]
    Container --> Log[DevLog]
    Container --> DS[DevSettings]
    Container --> Runner[CeremonyRunner]
    Runner --> Core[core: Ring, Tap, Handshake, Keys, Transfer, Policy, KeySlot]
    ID --> KS[AndroidKeyStore]
    ID --> Core
    RS --> Core
    VS --> Core
    VS --> SS
    SS --> KS
    SS --> Core
```

The app is a **single APK, single Android process, single primary Activity**, with a manual `AppContainer` owned by `LetheApp`. There is no network code, no server, no database and no DI framework. `LetheViewModel` is the only caller of mutating container methods; UI reads an immutable `LetheUiState`.

## 2. Module map

| Area | Files | Responsibility |
|---|---|---|
| Protocol core | `core/LetheException.kt`, `Bytes.kt`, `PythonJson.kt`, `Crypto.kt`, `Ring.kt`, `Keys.kt`, `Tap.kt`, `JsonSupport.kt`, `Handshake.kt`, `Transfer.kt`, `Policy.kt`, `KeySlot.kt` | Pure protocol primitives, wire codecs and state machines. No Android imports (except `org.json`, which Android provides and the JVM test classpath supplies via `org.json:json`). |
| Ceremony | `domain/CeremonyRunner.kt` | Runs phases 1–8 on the real core: Alpha = this device's Keystore identity + persistent ring; Bravo = fresh software identity + fresh POC-issuer ring; logical NFC field and flight. Returns `CeremonyOutcome` with per-phase `PhaseResult`s. Phase 9 is left pending until a view. |
| Two-phone link | `link/FrameChannel.kt`, `link/PeerLink.kt`, `link/WifiDirectManager.kt`, `link/RealSession.kt` | Real framed TCP channel; Wi-Fi Direct host/joiner; manual-IP helper; sender/receiver session engine that pins the NFC-read peer ring, runs signed Tap1/Tap2 and streams the signed envelope + AES-GCM flight. Transport is untrusted; no TLS. |
| Platform keys | `data/KeystoreEd25519.kt`, `data/KeystoreCrypto.kt`, `data/IdentityStore.kt` | Probe and use AndroidKeyStore Ed25519 on API 33+; AES-256-GCM wrapping key helpers; wrapped-software identity fallback; persisted device UUID/name and public key. |
| Rings | `data/PocIssuer.kt`, `data/RingStore.kt`, `data/NfcRing.kt`, `ui/NfcScreen.kt` | POC demo issuer keypair, persisted 128-byte ring, NDEF MIME record strict read/write via reader mode. |
| Vault + erasure | `data/SealedKeySlotStore.kt`, `data/VaultStore.kt` | Per-package storage; encrypted KeySlot blobs under per-package Keystore AES-GCM keys; policy and integrity binding; atomic view/open; expiry and crash reconciliation; delete; cache copy management; receiver-side ingestion with a fresh local wrapped slot. |
| Other state | `data/DevSettings.kt`, `data/DevLog.kt`, `data/ReplayStore.kt` | Developer knobs, non-secret audit log, persisted sender-side replay snapshot. |
| Self-tests | `selftest/TestSupport.kt`, `ProtocolSelfTest.kt`, `ProtocolAttackBattery.kt`, `ReferenceVectorChecks.kt` | Shared by JVM tests and Developer mode. Same code path, no duplicate test logic. |
| UI | `ui/theme/`, `ui/Components.kt`, `ui/UiFormat.kt`, `ui/OpenOutcome.kt`, `HomeScreen.kt`, `TransferScreen.kt`, `CeremonyScreen.kt`, `VaultScreen.kt`, `DeviceScreen.kt`, `NfcScreen.kt`, `SettingsScreen.kt`, `DevScreen.kt`, `LetheRoot.kt` | Compose UI, navigation, formatting, cache-open helper, claim displays. |
| Android entry | `LetheApp.kt`, `AppContainer.kt`, `MainActivity.kt`, `AndroidManifest.xml` | Application lifecycle, container, single Activity, manifest permissions/FileProvider. |

## 3. Ceremony data flow

```mermaid
sequenceDiagram
    participant A as Alpha (this phone, Keystore identity)
    participant F as Logical NFC field
    participant B as Bravo (fresh virtual peer, software Ed25519)
    participant V as VaultStore + SealedKeySlotStore
    A->>F: Tap1 (signed; ephemeral X25519 pub, nonce, challenge, session, AOTBC, receiver=bravo)
    F->>B: take tap1
    Note over B: audit: issuer seal, tap signature, ±60 s, replay, AOTBC ≥ 0.70, receiver label
    B->>F: Tap2 (signed; own ephemeral pub, nonce, echoed challenge, Ed25519(challenge), ring)
    F->>A: take tap2
    Note over A: audit + receiver/session/challenge/sender checks + verify challenge response under ring key
    Note over A,B: X25519 → HKDF-SHA256(salt=16 B session id) → both hold the same 32 B AES-256 key
    A->>A: seal source file to payload.enc (64 KiB GCM frames) + ciphertext SHA-256
    A->>A: phase 7 dry-run: open with the peer key, verify manifest + tags + plaintext hash, delete temp
    A->>V: createPackage (seals flight, verifies, signs PCCP envelope, stores metadata, creates wrapped KeySlot)
    V-->>A: packageId + per-phase stats
    Note over A,B: Phase 9 waits for a permitted view
```

`CeremonyRunner` records wall-clock durations at stage boundaries (`sealed`, `verified`, `slot`) and builds the phase cards. A failed Tap1 audit (for example AOTBC < 0.70 or clock skew > 60 s) returns a `CeremonyOutcome(success=false)` at phase 4; no Tap2, package or slot is created. Audit details go to `DevLog` without secrets.

### Real two-phone transport (v0.2.0)

`TransferScreen` (Home → Send to the other phone) drives the real flow. `LetheViewModel` holds the link state and runs blocking socket I/O off the main thread:

1. **Out-of-band pin.** Each phone reads the other's NTAG215 ring (`NfcRing.read`) or, only on an emulator/no-NFC test path, parses a pasted ring image. `Ring.verify(PocIssuer.publicKey)` is checked, the phone's own ring is rejected, and the exact 128-byte ring is stored as `transfer.peerRing`.
2. **Link.** Wi-Fi Direct: host `createGroup()`, joiner `discoverPeers()/requestPeers()/connect(groupOwnerIntent = 0)`. When `WifiP2pInfo.groupFormed` arrives, `LetheViewModel` uses `isGroupOwner` to decide server vs client, opens/accepts or connects on port 8988, then runs the session. Manual: host `ServerSocket` on `0.0.0.0:8988` and shows local Wi-Fi IPs; joiner connects to the entered host/port. Both paths use the same `SocketFrameChannel`.
3. **Session.** `RealSession` exchanges HELLO/READY, the sender (Alpha) sends signed Tap1, the receiver (Bravo) requires `tap1.ring == pinned sender ring`, audits it and answers Tap2, the sender requires `tap2.ring == pinned receiver ring` and completes the handshake. Each side derives the same key. The sender seals a local temp copy, signs the PCCP envelope (`recipient = "@peer"` resolved to the READY receiver label), sends ENVELOPE, FLIGHT_META and raw GCM frames. The receiver checks envelope signature, `sender_pub == pinned sender ring device key`, recipient, signed hash = manifest, declared length and SHA-256 of the staged ciphertext. It never decrypts during receipt.
4. **Accept.** `VaultStore.ingestReceivedPackage` moves the staged ciphertext into `packages/<id>/payload.enc`, writes the envelope/meta, and creates a fresh receiver-local AndroidKeyStore-wrapped KeySlot. The pending AES key is wiped after ingest. The normal `viewPackage` path then enforces policy and destroys the receiver's own key on the final permitted view.
5. **Failure/cancel.** Any session error marks `FAILED`; `cancelTransfer` cancels the job, closes sockets/server, deletes the staged ciphertext, wipes the pending key and removes any Wi-Fi Direct group. Received packages awaiting acceptance are memory-only until accepted.

The link is deliberately plain TCP: authenticity/confidentiality come from the LETHE tap signatures, signed envelope and AES-256-GCM, not from TLS or Wi-Fi Direct link encryption. Wi-Fi Direct ownership and device names are not identities; only the ring's device key is.

## 4. Vault and key lifecycle

### Creation

`VaultStore.createPackage(input)`:

1. `FileTransfer.sealFile` writes `packages/<id>/payload.enc` and `.sha` sidecar using a temp file and atomic replace.
2. A dry-run open verifies manifest + every GCM tag and compares SHA-256 of source vs recovered plaintext. The temp verification copy is deleted.
3. `SignedEnvelope.sealFromManifest` signs filename, policy (max views, expiry, recipient, destruction, note), sender public key and ciphertext hash; stored as `envelope.json`.
4. `SealedKeySlotStore.create` generates a per-package non-exportable AndroidKeyStore AES-256-GCM wrapping key (`lethe.slot.<packageId>`) and a reference-layout `KeySlot` (36-byte header + 32-byte key = 68 bytes), immediately wrapped and stored as `slots/<packageId>.slot`.
5. `meta.json` stores non-secret display/cache metadata, including the handshake peer's device public key and manifest.

### Viewing

`VaultStore.viewPackage(id, viewerId=receiverName, now)`:

1. If the signed policy has expired, try to destroy the slot first, then throw the policy error.
2. `enforcePolicy`: signature valid, not expired, recipient matches, max_views ≥ 1.
3. Pin `envelope.sender_pub` to `meta.senderDevicePubHex` (the key authenticated in Tap1/Tap2) and check the signed hash equals the manifest.
4. Load the wrapped slot, call `KeySlot.tryView(now)` (increments/persists before returning the key; expired or exhausted slot self-destructs).
5. `FileTransfer.openFile` re-checks the ciphertext manifest before decrypting, decrypts to a temp file and atomically renames only after every tag and the final manifest check succeed.
6. `KeySlot.destroyIfConsumed(now)`: if this was the final permitted view (or it expired), delete the Keystore wrapping key, zero and unlink the slot file, wipe the in-memory key. Persist metadata counters. Return plaintext path/preview for the delivered view.
7. On any failure after key extraction, wipe the key, call `destroyIfConsumed`, update metadata and delete the partial output directory.

### Reconciliation and deletion

`listPackages()` (called at start and after actions) inspects each slot, runs cleanup only when a slot is in the `AVAILABLE` state, and surfaces cleanup/inspection failures as `ERROR` instead of turning them into "destroyed". It also verifies the envelope signature, the sender-pub binding to the ceremony's peer record, the signed hash against metadata, and the actual SHA-256 of `payload.enc`; mismatches show `TAMPERED`. A confirmed-absent wrapping key (strict `containsAlias`) is the only automatic "destroyed" state. Deleting a package removes ciphertext, envelope, slot, wrapping key and cache copy, and fails loudly if wrapping-key deletion cannot be confirmed. Clearing decrypted cache copies never changes package state.

`RingStore.getOrCreate` refuses to silently replace a stored ring that fails verification: it throws `RingError`, which surfaces as the fatal retry screen. The fatal screen and the Device screen offer explicit **Provision new ring** (same identity) and **Reset identity & ring** actions. An invalid ring is therefore visible, not masked.

The core `KeySlot.tryView()` remains lazy (reference semantics) for JVM interoperability tests; the app layer's eager `destroyIfConsumed` plus expiry/listing reconciliation is the deliberate Android lifecycle difference. See [PROTOCOL.md](PROTOCOL.md) and [SECURITY.md](SECURITY.md).

## 5. AndroidKeyStore design

### Identity

- **Mode selection:** on first launch, if `Build.VERSION.SDK_INT >= 33`, `KeystoreEd25519.probe()` generates a throwaway EC/`ed25519` key with `DIGEST_NONE`, signs a probe through `Signature("Ed25519")`, verifies the raw 32-byte public key with BouncyCastle, and deletes the probe alias. If it passes, the real identity is another non-exportable Keystore Ed25519 key (`lethe.identity.ed25519.v1`).
- **Raw key extraction:** the Keystore public key is 44-byte SPKI `302a300506032b6570032100 || raw 32 B`; only the 32-byte raw key enters the protocol. Verification never goes through Keystore.
- **Security level:** `KeyInfo` is fetched via the EC KeyFactory (AOSP accepts any AndroidKeyStore private key) and mapped to StrongBox/TEE/software/unknown; failures map to "unknown", never to hardware-backed.
- **Fallback:** a 32-byte software Ed25519 seed wrapped under Keystore AES-256-GCM alias `lethe.identity.wrap.v1`; signing unwraps for one signature and wipes. The UI labels this "wrapped software".
- **Recovery:** an existing identity is never rotated automatically. If metadata exists but the backing key is missing, inconsistent, or Keystore throws while loading, `loadOrCreate` throws `IdentityError`, and the UI shows a retry screen with explicit **Provision new ring for this identity** and **Reset identity & ring** actions. Only a confirmed first launch (`KEY_MODE` absent) or an explicit reset creates a new identity and ring. `reset()` verifies deletion of old aliases before creating anything new.
- **Name:** a human label; changing it does not change the key or ring.

On the API 34 emulator, Keystore Ed25519 passed and `KeyInfo` reported security level `software`. The UI therefore shows "Keystore · software" / "Keystore software key", not TEE-backed.

### AES wrapping keys

`KeystoreCrypto` generates non-exportable AES-256-GCM keys with purpose encrypt/decrypt and no user-auth requirement. Wrapped values are `version(1) || IV(12) || ciphertext+tag`. Every wrap uses the Keystore-generated IV. Tamper or a missing Keystore alias fails closed.

### Why per-package wrapping keys

Deleting one package's wrapping key must not affect another package. The 68-byte reference KeySlot (which contains the raw key) is therefore never written in the clear; it is the plaintext input to `KeystoreCrypto.wrap` and is zeroed from the heap after use. A package's Keystore alias is `lethe.slot.<packageId>`.

## 6. Storage layout

```
noBackupFilesDir/
  packages/<packageId>/
    payload.enc          ciphertext frames
    payload.enc.sha      hex SHA-256 of ciphertext (reference-compatible sidecar)
    envelope.json        signed PCCP envelope (pretty JSON)
    meta.json            non-secret UI/cache metadata
  slots/<packageId>.slot wrapped 68-byte KeySlot blob (version|IV|ciphertext+tag)
  audit.log              bounded JSON-lines audit/event log (non-secret)
cacheDir/
  opened/<packageId>/<name>   decrypted copy for the current view/session
  stage/<uuid>/                copied user file used only for sealing/verification; deleted after ceremony
  lethe-verify/<id>/           temporary phase-7 verification file; deleted
  benchmark/                   temporary benchmark files; deleted
SharedPreferences/
  lethe_identity        name, mode, uid, public key hex, created ts, security level, wrapped seed
  lethe_ring            ring hex, created ts
  lethe_dev             developer mode, AOTBC score, sender clock skew
  lethe_replay          last 128 sender-side peer nonces
AndroidKeyStore aliases:
  lethe.identity.ed25519.v1        (when Keystore mode)
  lethe.identity.wrap.v1           (when wrapped fallback)
  lethe.slot.<packageId>           (one per package/slot)
  lethe.probe.ed25519.v1           (throwaway, deleted after probe)
```

- `android:allowBackup="false"`, `fullBackupContent="false"`; secret/slot/package storage uses `noBackupFilesDir`.
- Plaintext scratch/cache directories (`cache/opened`, `cache/stage`, `cache/lethe-verify`) are cleared in `AppContainer.init` (each process start), from Settings ("Clear decrypted cache copies"), on ring/identity reset, before a new view of the same package, on package delete, and when clearing the vault. A verification or staging copy can survive only if the process is killed mid-operation; the next start removes it.
- FileProvider (`${applicationId}.fileprovider`) exposes only `cache/opened/` read access for opening a decrypted copy in another app. It does not expose package storage.
- No external storage or camera permission. v0.2.0 declares `INTERNET` (required for local TCP sockets; no internet service endpoint), `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`, `ACCESS_NETWORK_STATE`, `NEARBY_WIFI_DEVICES` (`neverForLocation`), `ACCESS_FINE_LOCATION` (max SDK 32), and `NFC`; both NFC and Wi-Fi Direct hardware features are optional.

## 7. State, threading and failure handling

- UI state: a single `MutableStateFlow<LetheUiState>` in `LetheViewModel`, consumed with `collectAsState()`. `LetheUiState` holds identity, ring, package summaries, ceremony progress, last open result, dev settings/results/logs and a one-shot notice for Snackbars.
- All file I/O, KeyStore calls, crypto, hashing, staging and vault reads/writes run on `Dispatchers.IO`; UI observes StateFlow updates.
- User-facing errors are `LetheException` subtypes (`TapError`, `HandshakeError`, `PolicyError`, `AccessError`, `TransferError`, `RingError`, `StorageError`, `IdentityError`, `CryptoError`). Vault view errors are shown in cards with the precise failure; ceremony failures are shown as a fail-closed phase card.
- A fatal identity/Keystore failure on start shows a retry screen instead of falling back to an unencrypted store.
- `DevLog` is bounded (600 lines, keeps last 400 on trim) and logs events/IDs/sizes/manifest prefixes only. It never logs private keys, seeds, session keys, plaintext or decrypted bytes.
- Ceremony failures before sealing return structured outcomes; package creation failures clean partial package dirs/wrapping keys. Crypto operations use best-effort `wipe()` on byte arrays; JVM/ART copies cannot be guaranteed wiped.

## 8. Navigation map

`LetheRoot` keeps a simple `rememberSaveable` route (`home`, `transfer`, `ceremony`, `vault`, `package`, `device`, `dev`, `settings`). Home's primary action opens **Two-phone transfer**; the nine-phase single-phone demo is a secondary link on Home. Bottom navigation: Home, Vault, Device, and Developer (only when enabled). Nested screens (Transfer, Ceremony, Package, Settings) hide the bottom bar and show a back arrow. `BackHandler` and the top-bar back arrow follow the same route logic; NFC read/write is an in-place sub-screen of Device with its own `BackHandler` and is also presented from the transfer screen for the peer-ring read.

The NFC screen enables `NfcAdapter.enableReaderMode` with `FLAG_READER_NFC_A` (no `SKIP_NDEF_CHECK`) while composed and disables it on dispose. `Ndef`/`NdefFormatable` I/O is done on `Dispatchers.IO`; only one tag operation runs at a time. With no NFC adapter (emulator), the ring action buttons are disabled and a note explains the physical requirement.

## 9. Dependencies

- Jetpack Compose BOM 2024.10.01 (Material 3, UI, foundation, icons-extended), Activity Compose 1.9.3, Lifecycle 2.8.6, Navigation not used.
- BouncyCastle `bcprov-jdk18on:1.78.1` for Ed25519/X25519/HKDF lightweight APIs; platform JCE for AES-GCM and SHA-256.
- Coroutines 1.8.1; AndroidX Core 1.13.1.
- JUnit 4.13.2 + `org.json:json` for JVM tests; AndroidX Test Ext JUnit 1.2.1 + runner 1.6.2 for instrumentation tests.
- Python harness: `cryptography` (50.0.2 used; upstream pin 46.0.7 also tested by the vectors teammate), stdlib only otherwise.

No network service client, analytics, advertising, Play Services or ML libraries are included. The app does use local TCP sockets for the two-phone link.

## 10. Extensibility seam

The logical `TapField` is an interface (`put`, `take`, `flush`) with an in-memory implementation for the single-phone ceremony and tests. The two-phone `RealSession` now uses the same `LetheDevice` state machine over a real `FrameChannel`; a QR or NFC-field transport for `TapMessage` objects remains an extension (not implemented). The flight side exposes byte-exact `Transfer` frames and `FileTransfer`, and the framed TCP transport is a separate layer that does not touch the protocol core. A real factory provisioning flow would replace `PocIssuer` with an offline issuer and ship only the public key to verifier builds. Factory custody and QR taps are not in this build.
