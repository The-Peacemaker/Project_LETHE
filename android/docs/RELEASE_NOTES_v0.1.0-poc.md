# LETHE Android v0.1.0-poc

Proof-of-concept Android port of **Project_LETHE**: an offline, wearable-rooted file exchange whose key is derived twice, transmitted never, and erased after the final permitted view.

**This is a research prototype**, not a production product and not formally verified. Read the limits before installing or presenting it.

## Download

- `Lethe-Android-0.1.0-poc.apk` — signed with a debug key for POC installation.
- Android 8.0+ (API 26), compile/target API 34. No internet permission; NFC optional.
- SHA-256: `5C705918CACF4197BDEB0E3515B6A920E6068DC9931F30A9F0AB3001E84985E4` (release APK)

## What is in this release

- The **nine-phase LETHE v1 ceremony** on a real Kotlin protocol core: Ed25519 identity, 128-byte issuer-attested ring, signed Tap1/Tap2, X25519 + HKDF-SHA256, 64 KiB AES-256-GCM frames with ciphertext manifest, signed PCCP envelope, wrapped KeySlot lifecycle.
- **AndroidKeyStore identity** on API 33+ (runtime probe) with a Keystore-wrapped software fallback for API 26–32; the Keystore-reported security level is shown truthfully.
- **Keystore-wrapped per-package KeySlots**: the final permitted view delivers verified plaintext once, then deletes the wrapping key, zeroes/unlinks the slot and wipes the key buffer. A second access returns **"Access denied. Cryptographic key has been destroyed."**
- **App-level hardening**: no silent identity rotation on Keystore errors; transient/missing-file slot errors preserve keys for retry; deletion is confirmed by strict alias checks before erasure is claimed; peer/hash/payload binding in vault status; atomic writes; plaintext scratch caches cleared at process start/Settings/reset; NFC checks enabled state and verifies writes by read-back (physical tag path not hardware-tested in this session).
- **Compose UI**: Home, ceremony setup/results, Vault and package detail, Device & ring, NFC read/write, Settings/claim ledger.
- **Developer mode**: 15 protocol invariants, 15 attack scenarios, 8 Python-reference vector groups, 0.1–20 MiB on-device file-flight benchmark, audit log, AOTBC and clock-skew knobs for fail-closed demos.
- **Verification**: JVM 15/15 invariants, 15/15 attacks, 8/8 vector groups plus an unconfirmed-destruction retry test (4/4 methods); 15/15 Android instrumentation methods on an API 34 emulator; manual release-APK one-view → destruction → denial flow. See `docs/TESTING.md`.

## Honest limits (read before demo)

- **Single-phone simulation:** the NFC field and flight are in-process logical channels and the counterpart is a fresh virtual peer. No Wi-Fi Direct/QR/two-phone transport is included. Do not script "two phones" or "tap the physical ring".
- **Embedded demo issuer:** the issuer private key is in the APK so it can provision rings; this is not production factory custody. The POC issuer is not a real trust anchor.
- **AOTBC is caller-supplied**, not measured; it gates admission only and is excluded from HKDF.
- **NFC ring read/write code** is implemented but was not exercised on physical NTAG215 hardware (the emulator has no NFC); writing now verifies by read-back. The wrapped-software fallback is implemented and its AES wrapping tested, but the fallback identity path was not runtime-tested on API 34.
- **No hardware/TEE claim:** the API 34 emulator's Keystore Ed25519 probe passed with security level **software**. AES wrapping-key security level is not exposed by the public API used and is not claimed.
- **Erasure scope:** ciphertext remains as noise; plaintext already viewed/exported is outside the guarantee. This is crypto-erase style, not NIST SP 800-88 physical sanitisation. A decrypted viewer copy is retained in app cache until cleared/restart.
- **Not implemented:** TERA, CoRDe, per-chunk FSKE, measured AOTBC, Tamarin proofs, post-quantum migration, recovery flow, two-device transport, external factory issuer. Reference v1 caveats remain (empty GCM AAD, unkeyed manifest, random nonces, no transcript domain separation).
- **15/15 attacks blocked** is a deterministic scripted battery, not a proof or a statistical/radio evaluation. Nothing here is "unhackable".

## Try it

1. Install the APK on an Android 8+ device/emulator.
2. **Run the nine-phase ceremony** with the sample brief and default policy.
3. Scroll to **09 · Cryptographic destruction** and **Take the final permitted view and destroy the key**.
4. Tap **Simulate a second access** (or use Vault → package → Attempt access again) to see the access-denied line.
5. Enable **Developer mode** in Settings for the suites, benchmark, log and failure-condition knobs (AOTBC 0.41 fails closed at phase 4).

## Reviews and documentation

- Independent reviews of commit `7c9bf0f`: `docs/CONFORMANCE_REVIEW.md`, `docs/PLATFORM_REVIEW.md`.
- Hardening commit `bfb188b` and follow-up reviews: `docs/CONFORMANCE_REVIEW_FOLLOWUP.md`, `docs/PLATFORM_REVIEW_FOLLOWUP.md`.
- Residual-fix commit `d0d1e75` and final reviews: `docs/CONFORMANCE_REVIEW_FINAL.md`, `docs/PLATFORM_REVIEW_FINAL.md` — both give PASS for the scoped single-phone POC with no remaining High/Blocking finding.
- Start at `README.md`; architecture, protocol, security, dev mode, testing, status and agent log are under `docs/`.

Project_LETHE and the paper/dossier are by Benedict Chacko and the Project_LETHE team. This Android port is a research POC for the paper; no license file was added and no production security is claimed.
