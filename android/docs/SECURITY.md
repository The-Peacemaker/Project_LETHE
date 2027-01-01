# Security, threat model and claim ledger

This build is a research proof-of-concept. It must not be presented as "unhackable", "formally verified", "NIST compliant", "quantum-safe", or "hardware-backed" unless the specific positive check was observed. The paper's evidentiary discipline is preserved here.

## 1. Trust boundaries and assets

**Assets**

- Device Ed25519 private key (long-term identity)
- Ephemeral X25519 private keys (per handshake, memory only)
- Session AES-256 key (derived on both sides; never transmitted)
- Plaintext file before sealing and after a permitted view
- Wrapped KeySlot and its per-package AndroidKeyStore wrapping key
- Issuer private key (in this POC: embedded demo key; not a real secret)

**Trusted at the stated threat model**

- The Android app process and the installed APK (no malware in-process)
- AndroidKeyStore as a key custodian; its reported security level is displayed truthfully
- The cooperating viewer runtime: the app calls the policy gate and KeySlot on every view. A malicious receiver that skips the gate or exfiltrates the key/plaintext is outside the guarantee
- **v0.2.0:** the peer link (Wi-Fi Direct or shared Wi-Fi/hotspot TCP) is untrusted. Its HELLO/READY fields (names, device public keys) are not authenticated and are never used for identity. The only identity pins are the ring images read out-of-band and the signed taps/envelope.
- The issuer public key pin (in this POC, the embedded demo authority)
- The BouncyCastle/JCE cryptographic implementations

**Out of scope**

- Device compromise, malware with app-process access, rooted/custom runtime, memory dumps before destruction
- Physical coercion or duress (CoRDe is roadmap)
- Side channels (timing, power, EM, cache), relay/distance attacks, AOTBC measurement (currently caller-supplied)
- A malicious endpoint or app that copies plaintext/keys after a permitted view
- Physical flash/media sanitisation, filesystem journal/wear-levelling recovery, backups
- Quantum adversaries (Curve25519/Ed25519 are classical; FSKE/ML-KEM hybrid are roadmap)
- Availability/DoS and liveness under clock skew
- Production factory custody (the POC issuer key is embedded)
- Radio/NFC implementation assurance on physical hardware

## 2. What LETHE v1 checks (and this app adds)

| Property | Mechanism in this app | Status |
|---|---|---|
| Device identity is bound to a key | Ed25519 keypair; raw public key in ring | Checked (JVM, instrumentation, emulator) |
| Ring is issuer-attested | Ed25519 issuer signature over owner_id‖device_pub‖recovery_hash | Checked (JVM/vector/emulator), POC issuer only |
| Cloned ring alone cannot authenticate | Tap/challenge signatures require the bound device private key | Checked |
| Tap transcript/authenticity | Signed canonical Tap1/Tap2; ring signature verified on every audit | Checked (vectors + suites) |
| Replay/freshness | ±60 s timestamps, 128-entry nonce memory. In v0.2.0 the real two-phone session loads and saves the persisted `ReplayStore` snapshot for both the sender and receiver audit roles; the single-phone virtual peer is fresh per run. | Checked for the real-session code path in static review; wall-clock depends on device clocks |
| AOTBC admission gate | Caller-supplied score ≥ 0.70, fail-closed; excluded from HKDF | Checked; **not a measured relay defence** |
| Forward-secret key exchange | Ephemeral X25519 keys, wiped after use; no long-term ECDH | Checked |
| Key never transmitted | Derived locally; Tap JSON/canonical bytes checked in attack 1 for absence of key bytes/hex/base64 | Checked at logic level; no memory-safety proof |
| Per-chunk integrity/confidentiality | AES-256-GCM 64 KiB frames, 96-bit random nonces, 128-bit tags | Checked |
| File integrity / fail-closed | Ciphertext SHA-256 manifest, pre-decryption check, per-frame checks, atomic temp output | Checked; manifest is unkeyed (v1) |
| Policy integrity/recipient/expiry | Ed25519 PCCP envelope; signature checked before policy predicates | Checked |
| Policy ↔ handshake ↔ ciphertext binding | `sender_pub` pinned to handshake peer; signed hash checked against manifest before open | App integration hardening; checked by code/instrumentation/manual |
| Key erasure after views | Wrapped KeySlot; final-view delete wrapping key + zero/unlink slot + wipe memory; second access line | Checked (JVM, instrumentation, emulator) |
| Plain final view then erase | `destroyIfConsumed` immediately after decrypt; expiry/listing cleanup | Checked; plaintext already delivered is outside scope |

**Binding precision:** the "handshake peer" used for the vault pin is the device key recorded in app-private `meta.json` at ceremony time. The pin is a consistency check inside the trusted app runtime, not an additional signed handshake transcript or a protocol-level field. An attacker able to rewrite app-private package records is already inside the device-compromise boundary that LETHE excludes. A peer's human label remains self-asserted, as in the reference.

## 3. The 15 scripted attack scenarios

The same scenarios run on the JVM and on device in Developer mode:

1. Wiretap: AES-GCM noise; AES key bytes/hex/base64 absent from Tap1/Tap2.
2. Tampered ciphertext (one flipped byte) → manifest/GCM rejection.
3. Wrong session key → GCM tag rejection.
4. Forged ring (bad issuer signature) → issuer seal failure.
5. Signature forgery / swapped ephemeral key → tap signature failure.
6. Replayed Tap1 → nonce replay rejection.
7. Stale timestamp → freshness rejection.
8. MITM editing Tap1 without re-signing → signature failure.
9. Post-encryption policy edit → PCCP signature failure.
10. Wrong recipient → policy denial.
11. Expired policy → denial.
12. View-limit exhaustion → key crypto-shred; slot file gone.
13. Weak AOTBC (0.41) → fail-closed at gate.
14. Cloned ring with alien keystore → signature failure.
15. Malformed / truncated tap (non-JSON, truncated ring) → strict decode fails closed.

Results: **15/15 blocked** on the JVM (unit test) and on device (Developer mode). The reference battery's "15/15" is likewise mechanical and scripted; it is not a security proof. The upstream battery has a docstring/main() numbering mismatch (see [SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md)); the Android battery is numbered consistently 1–15.

Attack 1 checks that the session key bytes/hex/base64 do not appear in tap transcripts and that plaintext does not appear in ciphertext. It does not model every possible side channel or memory copy.

## 4. Erasure: exact claim

On the final permitted view, the app:

1. authenticates the PCCP envelope and applies recipient/expiry/view-budget checks;
2. unwraps the per-package KeySlot and increments/persists the view counter **before** releasing the key;
3. verifies the ciphertext manifest before decryption and every GCM tag during decryption;
4. delivers verified plaintext to an app-cache copy/preview for the viewer;
5. calls `destroyIfConsumed()`: for the final view it **deletes the per-package AndroidKeyStore AES-256-GCM wrapping key**, writes zero bytes over the 68-byte wrapped slot file, unlinks it, and wipes the in-memory key;
6. updates non-secret metadata; future views fail with `Access denied. Cryptographic key has been destroyed.` (from a missing wrapping key/slot) — no key is released.

The **ciphertext remains** in app-private storage. It is AES-256-GCM ciphertext with no recoverable package key in the cooperating runtime. The **plaintext file is not erased**; plaintext already delivered to the viewer or exported by the user is outside the erasure guarantee. App-cache copies are cleared at process start, from Settings, before re-viewing the same package, on delete, or on clearing the vault.

This is **crypto-erase style**: deleting a non-exportable Keystore key is the defensible step. Overwriting/unlinking a file on Android flash does not erase NAND blocks because of wear levelling, filesystem journaling and snapshots. No NIST SP 800-88 compliance or physical-sanitisation claim is made. The Identity screen displays the identity key's reported security level (software on the API 34 emulator). The public API used here does not expose a security-level report for the per-package AES wrapping keys, so the app makes no TEE/StrongBox claim for wrapping. 

Erasure is only reported after verification: `deleteKey` retries and confirms alias absence with a strict `containsAlias` check before the app calls the slot file removed, and UI/log outcomes distinguish "deletion confirmed" from "cleanup pending/not confirmed". If Keystore/IO fails transiently, the slot is left intact, the error is surfaced, and cleanup can be retried; the access-denied line is only produced by a confirmed dead/destroyed slot. Plaintext scratch (`cache/opened`, `cache/stage`, `cache/lethe-verify`) is cleared at each process start, from Settings, and on ring/identity reset. A copy already delivered for viewing remains a viewer copy until cleared.

The core KeySlot's `tryView()` is lazy like the reference; the app's eager `destroyIfConsumed()` and expiry/listing reconciliation are the chosen app-layer semantics. If the process dies between a successful final view and eager destruction, the next access/destroy path consumes the slot; a crash cannot grant a new view.

## 5. Key custody and the POC issuer

### Device identity

- API 33+ with a passing runtime probe: AndroidKeyStore Ed25519 key; private material is non-exportable and the app only requests signatures. The emulator's `KeyInfo` reported `software`, so the app does not claim TEE.
- API 26–32 or probe failure: software seed wrapped by non-exportable Keystore AES-256-GCM. The seed is unwrapped into app memory only while signing, then wiped. This is **not** hardware-backed signing.
- The public key is not secret. If the backing key is missing or Keystore errors, an existing identity is never rotated automatically: the app fails into a retry screen with explicit **Provision new ring** and **Reset identity & ring** actions. Losing the Keystore key permanently invalidates the old ring; only an explicit reset creates a new key and ring. There is no key backup/recovery sync.

### Issuer

The POC embeds one fixed issuer keypair (`PocIssuer.PRIVATE_KEY_HEX`/`PUBLIC_KEY_HEX`, also disclosed in the source and docs). Anyone with the APK can extract it and mint rings this build accepts. This is a demo convenience; it is the largest deviation from the paper's factory trust split. The factory model (issuer private key offline/HSM, only public key in verifiers) is documented in [ANDROID_PLATFORM_NOTES.md](ANDROID_PLATFORM_NOTES.md) and is not implemented. The issuer's signature over the ring *is* real Ed25519, and a clone without the device private key still cannot answer a challenge.

### Rings and recovery

The ring is public, copyable data. The 16-byte recovery hash is `SHA256(code)[:16]`; no recovery flow is implemented. Lock bits on a physical tag would only prevent rewrites, not cloning.

### KeySlot wrapping

Each package gets its own Keystore AES-256-GCM key; deleting it is what makes wrapped slot remnants useless. The 68-byte reference blob is never stored in clear. The slot header is encrypted, so editing `views`/`max_views`/`expires_at` in the file fails the GCM tag. Best-effort zeroisation applies to in-memory arrays only; ART/JVM may retain copies in GC/JIT/crash dumps. No memory-safety proof is claimed.

## 6. AOTBC — placeholder, not a relay defence

`trust_score` is supplied by the caller (default 1.0), rounded to 3 decimals and signed into the tap. The receiver enforces a fail-closed threshold of 0.70. It is **not** measured from RSSI, motion, tap duration or retries, and it is deliberately excluded from HKDF so two admitted peers cannot derive different keys. The app's Developer mode exposes the score solely to demonstrate admission behavior. Do not claim relay resistance or H2 evaluation from this build.

## 7. Transport and platform reality

- **v0.2.0 two-phone flow:** sender and receiver run on two devices/emulators over a real TCP link, either a Wi-Fi Direct group or a shared Wi-Fi/hotspot with manual host IP. The transport is plain TCP; there is no TLS. The link is treated as hostile: taps are signed, the envelope is signed, the flight is AES-256-GCM, the sender key is pinned to the receiver's NFC-read ring and the envelope's `sender_pub` must equal the sender ring's device key. Wi-Fi Direct link encryption/group ownership is transport-level only and is **not** peer authentication.
- **What a network attacker can still do:** observe ciphertext and signed public tap transcripts, drop/delay/corrupt frames (fail closed), and try to relay the physical tap (distance/relay is out of scope). They cannot forge a tap, Tap2 challenge response, envelope, or GCM frame without the pinned device keys/session key. A wrong ring, tampered envelope/manifest/ciphertext, wrong recipient, expired policy, or exceeded view budget is rejected.
- **Physical NFC and Wi-Fi Direct hardware untested:** the NTAG215 read/write path is implemented (one NDEF MIME record, strict issuer and ring-pin checks, reader mode). The two-emulator run used the documented **pasted-ring fallback** because the emulator has no NFC; Wi-Fi Direct group formation was not used. Physical phones/rings still need validation. On real phones, use the NFC read, not the paste field, for the OOB pin.
- **Single-phone demo remains logical:** the Home **Single-phone demo** still uses an in-process NFC field and flight with a fresh virtual peer (Bravo). It is labelled as a demo and retained for the Developer bench; it is not the two-phone flow.
- **Permissions:** `INTERNET` is present because Android requires it for local TCP sockets; the app has no server endpoint, analytics or cloud. It also declares Wi-Fi state, `NEARBY_WIFI_DEVICES` (API 33+, `neverForLocation`), `ACCESS_FINE_LOCATION` (max SDK 32), and NFC. Location **services** may need to be on for Wi-Fi Direct discovery. `allowBackup=false`; package/slot data live in no-backup storage; FileProvider is limited to cache/opened.

## 8. Reference v1 limitations still present

- Empty GCM AAD; frames not bound to session/file/policy/chunk index.
- Unkeyed ciphertext manifest; the signed envelope binds it for this app, but it is not a MAC (a manifest rewrite plus ciphertext alteration still fails GCM tags without the key).
- Random 96-bit nonces per frame (birthday bound); no per-chunk FSKE.
- Tap canonical concatenation has no version/domain tags around variable fields; Tap2 response signs the raw challenge. Domain-separated transcript + challenge signing are paper/Tamarin hardening items.
- Replay state is persisted across real two-phone sessions for both audit roles via `ReplayStore` (the session loads the snapshot and saves the device's post-audit replay memory). The single-phone demo's virtual peer is still fresh per run. Timestamps are wall-clock (future skew up to +60 s accepted by the ±60 s window). The cross-session replay fix was not covered by a dedicated automated test in this late pass; see the v0.2.0 review response.
- The upstream issuer fixture (pub without matching key) is fixed in Android by a consistent embedded demo pair; see [SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md).

## 9. Claim ledger (short)

| Claim | Can we make it? |
|---|---|
| "Implements the nine LETHE phases on Android with real Ed25519, X25519, HKDF-SHA256, AES-256-GCM" | **Yes, checked** (subject to stated scope). |
| "Byte-compatible with the Python reference v1 formats" | **Yes, checked** by frozen vectors and signatures. |
| "A second access returns 'Access denied. Cryptographic key has been destroyed.'" | **Yes**, shown in emulator runs and instrumentation tests; the key is gone from the cooperating runtime. |
| "Key never transmitted" | **Checked at protocol level** (not present in tap transcripts; derived locally); not a proof against all side channels/memory attacks. |
| "15/15 attacks blocked" | **Yes as a deterministic scripted battery**; not statistical, radio or formal. |
| "Formally verified / Tamarin-proven" | **No.** No formal model exists. |
| "NIST SP 800-88 compliant / file physically erased" | **No.** Crypto-erase style; flash sanitisation not achieved. |
| "Hardware-backed / TEE-protected signing" | **Only if** `KeyInfo` reports tee/strongbox; on the API 34 emulator it reported software. No claim for the wrapped fallback or without a positive check. |
| "Unhackable / quantum-safe / relay-resistant" | **No.** Out of scope; roadmap. |
| "Production issuer trust" | **No.** Demo issuer key is embedded. |
| "Two-phone flow implemented over a real untrusted link" | **Yes** — real TCP over manual IP was exercised between two emulators and in on-device loopback; framed protocol, ring pin checks, flight and receiver vault are tested. |
| "Two-phone / NFC hardware validated" | **No.** Physical NTAG215 reads/writes and Wi-Fi Direct have not been tested on two physical phones; the two-emulator run used the paste-ring fallback and manual IP. Not validated on hardware. |

See [SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md) for the full matrix and wording guidance, and the independent reviews for the final gap list.
