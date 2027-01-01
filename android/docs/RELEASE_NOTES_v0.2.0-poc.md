# LETHE Android v0.2.0-poc

Real two-phone transfer for the LETHE Android proof-of-concept.

## Download

- `Lethe-Android-0.2.0-poc.apk` — release build, debug-signed for POC installation.
- Size: **14,302,741 bytes**
- SHA-256: **`DB4A5837F3EC65AB7A1A69572C803BFC6B717E0C20D686FF9203CE4EE3755541`**
- minSdk 26 (Android 8.0+), compile/target SDK 34.
- Debug build: 20,840,291 bytes, SHA-256 `17487C1F4F023B1A6153577EA2D5C766A9E614327B369D6E1D5AD8F0BE558A85`.

## What changed

- **Real two-phone flow** on Home → **Send to the other phone**:
  - each phone reads/pins the other phone's 128-byte NTAG215 ring over NFC;
  - signed Tap1/Tap2 run in the reference direction (sender Alpha starts, receiver Bravo answers);
  - the receiver's staging and acceptance enforce policy locally under a fresh receiver-local wrapped KeySlot;
  - the receiver's key is destroyed after its last permitted view.
- **Peer link:** framed TCP over a **Wi-Fi Direct** group or **manual IP / shared Wi-Fi/hotspot** fallback. The link is untrusted; no TLS. Authenticity/confidentiality come from the signed taps, signed PCCP envelope and AES-256-GCM.
- **Manual-IP fallback** for phones on the same Wi-Fi/hotspot and for two-emulator testing.
- **Transfer screen** with role selector, NFC peer-ring pin, payload/policy controls, Wi-Fi Direct host/joiner, manual IP host/join, progress, receiver accept and open-in-vault.
- **Home** primary action is now the real two-phone flow. The original single-phone ceremony is retained as a labelled demo.
- **Docs:** [TWO_PHONE_GUIDE.md](TWO_PHONE_GUIDE.md), [WIFI_DIRECT_NOTES.md](WIFI_DIRECT_NOTES.md), updated architecture/protocol/security/testing/status/log, and [TWO_PHONE_REVIEW.md](TWO_PHONE_REVIEW.md).

## Verification

- **JVM:** **7/7 test methods** pass — 15/15 invariants, 15/15 attacks, 8/8 Python-vector groups, failed-destruction retry, plus 3 real-session methods (sender/receiver over the framed channel with key/envelope/flight checks; sender rejects wrong Tap2 ring; receiver rejects wrong Tap1 ring).
- **Android instrumentation (API 34 emulator):** **16/16 methods** pass, including a real TCP loopback session followed by receiver vault ingestion, one view, wrapping-key destruction and second-access denial.
- **Manual two-emulator E2E (pre-review build):** manual IP over `adb forward`, pasted peer rings, signed taps, encrypted flight, receiver accept, one view, receiver key destroyed and slot directory empty. **NFC and Wi-Fi Direct were not used**; emulator has no NFC and emulator Wi-Fi Direct is unreliable.
- **Lint:** `:app:lintDebug` passes with 0 errors.
- **Release build:** `:app:assembleRelease` succeeds (APK above).

## Review and late-pass fixes

An independent review ([TWO_PHONE_REVIEW.md](TWO_PHONE_REVIEW.md)) found **no Critical authentication bypass**, but reported **2 High** and **5 Medium** issues. After the review, the lead fixed H1 (unsigned sender/file labels), H2 (unwiped duplicate AES key), M1 (unauthenticated receipt ACK), M3 (replay memory reset), M4 (accept race), M5 (ingest move-before-slot loses staged ciphertext), and most Low items. M2 (pre-accept GCM tag verification) was addressed by wording only; GCM tags are verified on view.

**Important honesty notes:**

- The **final two-emulator E2E was not repeated** after the late-pass review fixes. It had passed on the pre-review build.
- No new automated tests were added for the late-pass fixes (metadata tamper, forged ACK, cross-session replay, accept race, post-copy ingest failure). JVM and instrumentation suites pass, but do not specifically cover those paths.
- **Physical NFC ring reads/writes and Wi-Fi Direct group formation were not tested on physical phones.** The two-emulator run used the documented pasted-ring fallback and manual IP.
- The independent reviewer did **not** re-review the late-pass fixes before this push.

## Try it on the two phones (quick path)

1. Install the APK on both phones. On each **Device** screen, write that phone's ring to its own NTAG215 and verify the read-back.
2. Phone A: **Home → Send to the other phone → Send**; read **phone B's ring** via NFC. Phone B: **Receive**; read **phone A's ring** via NFC.
3. Choose **Wi-Fi Direct** (host/joiner) or **Manual IP**: host starts listening and shows its IP; joiner enters the IP and port 8988.
4. Receiver taps **Accept into this phone's vault**, then opens the package from the vault and takes the permitted view. On a one-view package the receiver's wrapping key is destroyed.

Full steps, permissions and troubleshooting: [TWO_PHONE_GUIDE.md](TWO_PHONE_GUIDE.md).

## Limits

Still a POC: embedded demo issuer, debug-signed release, no TLS, caller-supplied AOTBC, no measured AOTBC, no formal verification, no factory/HSM issuer, no QR taps, no TERA/CoRDe/FSKE, no NIST SP 800-88 physical-sanitisation claim. Do not use with real secrets. Read [SECURITY.md](SECURITY.md) and [TWO_PHONE_REVIEW.md](TWO_PHONE_REVIEW.md) for the threat model and open findings.
