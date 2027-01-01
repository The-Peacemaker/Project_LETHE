# LETHE on Android — platform feasibility notes

**Scope.** Practical Android constraints for the LETHE proof-of-concept: `minSdk 26`, `compileSdk`/`targetSdk 34`, Kotlin, Jetpack Compose, Android Keystore, NFC (NTAG215 ring), and offline two-device transport. The protocol itself is specified in [SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md); the byte vectors are in [TEST_VECTORS.md](TEST_VECTORS.md).

**Status.** This is guidance for the POC, not a claim that the app implements it. At the time of this survey the app had a BouncyCastle-based protocol core but **no AndroidKeyStore, NFC, or transport implementation**; see §5 for the verified snapshot. Code below is deliberately small and illustrative; it has not been compiled or run on a device as part of this task.

**Evidence date.** 2026-12-31 (Asia/Calcutta).

---

## 0. TL;DR — five recommendations

1. **Keystore Ed25519 only exists from Android 13 (API 33).** Use it on API 33+ after a runtime probe, as a **signer only**; verify raw 32-byte keys with BouncyCastle (already a dependency). On API 26–32, and on any API 33+ device whose probe fails, use a **Keystore-wrapped software Ed25519 key**. Never request StrongBox for Ed25519. Persist and display which mode is in use; never claim hardware backing without a positive check.
2. **The NTAG215 ring is a static 128-byte identity, not the tap transport.** The dynamic Tap1/Tap2 JSON is 660/746 bytes ([SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md)) and cannot fit the ring's 504-byte user memory. For the POC, store the 128-byte ring image as **one NDEF MIME record** (`application/vnd.lethe.ring`), and carry taps by QR or a simulated channel. Use raw `NfcA` pages 4–35 only when you need page-level byte exactness or factory provisioning.
3. **Default single-emulator POC: simulated `TapChannel` + in-memory/loopback `FlightChannel`.** This is the only option that tests the full protocol on one emulator, preserves channel separation, and needs no NFC/Wi-Fi/camera permissions. For two physical devices, use **QR for taps + local-only hotspot + TCP for flight**. Treat Wi-Fi Direct as a stretch goal, not the POC baseline.
4. **Do not persist the raw 68-byte KeySlot.** Wrap the 68-byte blob (or at least the 32-byte key) under a non-exportable AndroidKeyStore AES-256-GCM key, and on the final permitted view **delete the wrapping key** as well as the wrapped file. That is the defensible crypto-erase step. File overwrite/unlink on Android flash is not physical sanitisation; keep memory zeroisation "best effort" and avoid NIST SP 800-88 compliance claims.
5. **Environment:** the SDK has `platforms;android-34`, `build-tools;34.0.0`, and `platform-tools 37.0.3`; emulator 37.3.10 is installed and WHPX acceleration works, but the Android 34 system image is not complete and there is no AVD. Gradle is not on `PATH`; the wrapper targets 8.7 and `_tools/gradle-8.7-bin.zip` is 0 bytes. Java 21 is installed. No physical device is attached, and the emulator has no NFC hardware.

---

## 1. (a) Android Keystore Ed25519

### 1.1 Support matrix (AOSP behavior; probe at runtime)

| API level | Ed25519 keygen via `AndroidKeyStore` | Sign with Keystore key | Verify with Keystore public key | POC path |
|---|---|---|---|---|
| 26–32 | No | No | No | Wrapped-software Ed25519 (seed wrapped by Keystore AES-GCM) |
| 33 | Yes in AOSP (Android 13 added KeyMint v2 Curve25519 for signing and key agreement); device/OEM support must be probed | Yes, `Signature.getInstance("Ed25519")` | **Not through AndroidKeyStore**; use raw-key verification outside Keystore | Keystore signer if probe passes; otherwise fallback |
| 34 | Same as 33; the API 34 framework explicitly rejects StrongBox for Curve25519 | Yes | Same caveat | Same |

Evidence: Android 13 added KeyMint v2 Curve25519 ([AOSP Keystore](https://source.android.com/docs/security/features/keystore)); the AOSP commit that implements Ed25519 signing keys is present on the Android 13 release branch and absent from Android 12 ([commit 143fa393](https://android.googlesource.com/platform/frameworks/base/+/143fa39384d69d4de7a92ce64b2a7a2ac0ba8728); [secondary write-up](https://blog.keiji.dev/2023/11/techbookfest15.html)). The AOSP CTS test exercises key generation and signing ([`Curve25519Test.java`](https://android.googlesource.com/platform/cts/+/refs/heads/main/tests/tests/keystore/src/android/keystore/cts/Curve25519Test.java)).

**Important nuance:** "supported by AOSP" is not "guaranteed on every API 33+ phone." The public `KeyProperties` API does not document Ed25519, and vendor KeyMint implementations vary. Always run the probe in §1.2 and persist the result.

### 1.2 Key generation, signing, and raw public-key extraction

Use `KeyPairGenerator` with algorithm `"EC"` and the curve name `"ed25519"` — not an `"Ed25519"` key-pair algorithm. Android 14's `KeyProperties` has no public Ed25519 algorithm constant. The digest must be `DIGEST_NONE` because Ed25519 is PureEdDSA; do not pre-hash. This matches the AOSP CTS test.

```kotlin
private const val ED25519_ALIAS = "lethe.device.ed25519"

// AndroidKeyStore Ed25519 public keys are X.509 SubjectPublicKeyInfo DER:
// 302a300506032b6570032100 || raw 32-byte key  (44 bytes total).
private val ED25519_SPKI_PREFIX = byteArrayOf(
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
)

private fun keyStore(): KeyStore =
    KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

fun rawEd25519PublicKey(publicKey: PublicKey): ByteArray? {
    val encoded = publicKey.encoded ?: return null
    if (encoded.size != 44) return null
    if (!encoded.copyOfRange(0, 12).contentEquals(ED25519_SPKI_PREFIX)) return null
    return encoded.copyOfRange(12, 44)
}

fun generateKeystoreEd25519(alias: String = ED25519_ALIAS): KeyPair {
    check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        "AndroidKeyStore Ed25519 requires API 33+"
    }
    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
    kpg.initialize(
        KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
            .setDigests(KeyProperties.DIGEST_NONE)
            // Do NOT call setIsStrongBoxBacked(true): Curve25519 is not a StrongBox
            // algorithm, and the API 34 framework rejects it for StrongBox.
            .build()
    )
    return kpg.generateKeyPair()
}

fun signWithKeystoreEd25519(privateKey: PrivateKey, message: ByteArray): ByteArray {
    val signer = Signature.getInstance("Ed25519")
    signer.initSign(privateKey)
    signer.update(message)          // pure Ed25519: sign the message, do not hash it first
    return signer.sign()            // 64 bytes
}
```

The raw 32-byte public key is what goes into the ring image at offset 16 and into the `device_pub` field. The 44-byte SPKI is **not** the ring public key. The AOSP public-key class validates exactly the 12-byte prefix + 32 bytes ([`AndroidKeyStoreEdECPublicKey.java`](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreEdECPublicKey.java)).

### 1.3 Verification: do not route it through AndroidKeyStore

The AOSP Keystore crypto provider registers `Signature.Ed25519` with `SupportedKeyClasses = AndroidKeyStorePrivateKey`; it is a signer path for Keystore private keys ([`AndroidKeyStoreBCWorkaroundProvider.java`](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreBCWorkaroundProvider.java)). The AOSP CTS test has a TODO to verify signatures once Conscrypt supports it ([`Curve25519Test.java`](https://android.googlesource.com/platform/cts/+/refs/heads/main/tests/tests/keystore/src/android/keystore/cts/Curve25519Test.java)). A reported Android 13 behavior was `InvalidKeyException` when calling `initVerify` with the Keystore public-key object ([write-up](https://blog.keiji.dev/2023/11/techbookfest15.html)).

For LETHE this is convenient: the app already verifies **raw** Ed25519 keys with BouncyCastle in `Crypto.ed25519Verify(...)`. Keep that. Use Keystore only for the device's own signing; verify the issuer seal, peer tap signatures, challenge responses, and policy signatures with the raw keys and BouncyCastle. Do not build the ring-verification path on `KeyStore`/`Signature.initVerify(keystorePublicKey)`.

### 1.4 Security level / hardware-backed checks

`KeyInfo.getSecurityLevel()` was added in API 31. On API 31+ it returns `SECURITY_LEVEL_SOFTWARE`, `SECURITY_LEVEL_TRUSTED_ENVIRONMENT`, `SECURITY_LEVEL_STRONGBOX`, `SECURITY_LEVEL_UNKNOWN`, or `SECURITY_LEVEL_UNKNOWN_SECURE`. On API 26–30 use the deprecated-but-available `isInsideSecureHardware()`. See [KeyInfo](https://developer.android.com/reference/android/security/keystore/KeyInfo) and [KeyProperties](https://developer.android.com/reference/android/security/keystore/KeyProperties).

For Ed25519 there is a retrieval wrinkle: the private key's `getAlgorithm()` is `"EdDSA"`, and the AndroidKeyStore provider registers `KeyFactory` only for `EC`, `RSA`, and `XDH` ([`AndroidKeyStoreProvider.java`](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreProvider.java)). The reported Android 13 attempt to get `KeyInfo` via `privateKey.algorithm` failed. However, AOSP's `AndroidKeyStoreKeyFactorySpi` accepts any `AndroidKeyStorePrivateKey` for the `KeyInfo` spec without an algorithm check, and the `EC` factory is registered ([`AndroidKeyStoreKeyFactorySpi.java`](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreKeyFactorySpi.java)). So this is worth trying, but it is an implementation detail, not a documented Ed25519 contract:

```kotlin
fun securityLevelOf(privateKey: PrivateKey): String {
    return try {
        // AOSP KeyInfo path accepts any AndroidKeyStorePrivateKey; "EC" is the
        // registered factory. Not documented for Ed25519 -> failure = unknown.
        val info = KeyFactory.getInstance("EC", "AndroidKeyStore")
            .getKeySpec(privateKey, KeyInfo::class.java) as KeyInfo

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                else -> "unknown"
            }
        } else if (info.isInsideSecureHardware) {
            "tee-or-se"
        } else {
            "software"
        }
    } catch (_: Exception) {
        "unknown"   // never upgrade an unknown result to "hardware-backed"
    }
}
```

**StrongBox is not an option for Ed25519 here.** The Keystore documentation's StrongBox algorithm list is RSA 2048, AES 128/256, ECDSA/ECDH P-256, HMAC-SHA256, and 3DES — no Curve25519 ([Android Keystore](https://developer.android.com/privacy-and-security/keystore)). The API 34 key-pair generator explicitly rejects StrongBox for Curve25519 with `Unsupported StrongBox EC: ed25519` ([`AndroidKeyStoreKeyPairGeneratorSpi.java`](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreKeyPairGeneratorSpi.java)). Do not call `setIsStrongBoxBacked(true)` for the Ed25519 key. If you use StrongBox for the AES wrapping key in §4, that is a different, supported algorithm; still catch `StrongBoxUnavailableException` and fall back.

What hardware backing actually buys: Keystore protects **extraction**; it does not stop a compromised app process from asking Keystore to sign. The Keystore docs say an attacker who compromises the app process might be able to use the keys but cannot extract key material ([Android Keystore](https://developer.android.com/privacy-and-security/keystore)). LETHE's threat model already puts device malware/coercion out of scope; keep that wording.

### 1.5 Runtime probe and the wrapped-software fallback (required for API 26–32)

The fallback is not optional: `minSdk 26` includes API 26–32, where AOSP has no Keystore Ed25519. On API 33+ the probe decides. A probe should generate a throwaway key, sign a test message, verify the signature with the **raw** public key via BouncyCastle, and delete the throwaway key.

```kotlin
fun keystoreEd25519Works(probeAlias: String = "lethe.probe.ed25519"): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
    val ks = keyStore()
    return try {
        ks.deleteEntry(probeAlias)
        val kp = generateKeystoreEd25519(probeAlias)
        val msg = "lethe-probe".toByteArray()
        val sig = signWithKeystoreEd25519(kp.private, msg)
        val rawPub = rawEd25519PublicKey(kp.public) ?: return false
        sig.size == 64 && Crypto.ed25519Verify(rawPub, msg, sig)
    } catch (_: Exception) {
        false
    } finally {
        try { ks.deleteEntry(probeAlias) } catch (_: Exception) {}
    }
}
```

`Crypto.ed25519Verify` is the app's existing BouncyCastle helper. Expected failures include `ProviderException`, `InvalidAlgorithmParameterException`, `NoSuchAlgorithmException`, `StrongBoxUnavailableException`, and `KeyStoreException`; catch them and fall back. Delete the probe alias in `finally` so it does not consume Keystore slots or get mistaken for the real identity.

**Fallback design (Keystore-wrapped software key):**

- Generate a 32-byte Ed25519 seed with a secure RNG (`Crypto.generateEd25519Seed()`), derive the 32-byte public key with BouncyCastle, and store the seed **wrapped** by a non-exportable AndroidKeyStore AES-256-GCM key (the same wrapping primitive as §4).
- On signing, unwrap the seed into a local `ByteArray`, sign with `Crypto.ed25519Sign(seed, message)`, and zero the seed in `finally`. Do not persist the unwrapped seed, do not put it in `SharedPreferences`, and do not hold it longer than one signing operation.
- This is a **software key with at-rest wrapping**: while signing, the seed is in the app process. A compromised process or a memory dump can recover it. It is not equivalent to a hardware-backed Keystore key. Label it "Keystore-wrapped software key (not hardware-backed signing)" in the UI and docs.
- Keystore Ed25519 private key material is not exportable, so the same seed cannot be migrated between hardware and software modes. Pick a mode on first launch, persist it, and never silently switch: a mode change changes `device_pub`, which invalidates the ring.
- Keystore entries are app-scoped and not portable across a reinstall or another device; a restored wrapped blob is useless without the original Keystore wrapping key. Treat reinstall/restore as "re-provision the ring," not "recover the identity." (Backup guidance is in §4.5.)

**Why not just use software Ed25519 everywhere?** That is a legitimate POC simplification, and the current `SoftwareIdentity` is exactly that. But it would make the "private key keystore-only" claim false on every device, including API 33+ where the platform can do better. The defensible POC posture is: Keystore Ed25519 where the probe passes, wrapped-software elsewhere, with the mode shown and documented.

### 1.6 X25519 (for completeness — LETHE's ECDH)

- Android 13+ Keystore can generate X25519 keys for agreement: `KeyPairGenerator.getInstance("EC", "AndroidKeyStore")` with `ECGenParameterSpec("x25519")` and `PURPOSE_AGREE_KEY`, then `KeyAgreement.getInstance("XDH")` ([CTS](https://android.googlesource.com/platform/cts/+/refs/heads/main/tests/tests/keystore/src/android/keystore/cts/Curve25519Test.java); AOSP KeyMint v2 adds Curve25519 agreement).
- Raw X25519 **private** bytes are not exportable from Keystore (`PrivateKey.getEncoded()` is null; PKCS#8 export is rejected). The reference protocol uses raw 32-byte ephemeral scalars. Therefore the POC should keep ephemeral X25519 in software memory (BouncyCastle, as the app does now), zero it after the session, and never persist it. Do not claim "hardware-backed X25519" for the POC.
- If a future version uses Keystore X25519, it needs SPKI↔raw public-key conversion and a different key-lifecycle design; that is not a drop-in for the reference's raw-key API. Keep it out of this POC's critical path.

### 1.7 Keystore pitfalls checklist

- [ ] Probe before use; delete the probe key; persist the chosen mode.
- [ ] Do not use StrongBox for Ed25519; for AES wrapping key, StrongBox is optional with a TEE fallback.
- [ ] Do not pre-hash; use `DIGEST_NONE` and `Signature.getInstance("Ed25519")`.
- [ ] Do not use the Keystore public-key object for verification; convert SPKI → raw 32 bytes and verify with BouncyCastle.
- [ ] Do not treat "Keystore key" as "hardware-backed"; inspect `KeyInfo` or attestation and label "unknown" on failure.
- [ ] Do not export the private key or seed; do not log key material.
- [ ] Persist the mode and alias; a changed `device_pub` invalidates the ring.
- [ ] Keystore operations can be slow; run them off the main thread ([Keystore docs](https://developer.android.com/privacy-and-security/keystore)).
- [ ] Keystore protects extraction, not use under a compromised process; keep LETHE's threat-model wording.

---

## 2. (b) NFC NTAG215 ring

### 2.1 What the ring is — and what it is not

The ring image is exactly 128 bytes: `owner_id(16) || device_pub(32) || recovery_hash(16) || issuer_signature(64)`, with the issuer signature over bytes 0–63. The ring is public, copyable data. It is a static identity, not a secret store and not a file container.

The dynamic tap messages are **not** on the ring. Tap1/Tap2 JSON is 660/746 bytes with the reference's `officer-alpha`/`officer-bravo` labels, and the shortest real tap JSON still exceeds NTAG215's 504-byte user memory ([SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md)). The upstream `NfcField` is a simulated field carrying signed tap files; on Android the ring NFC read supplies the 128-byte identity, while the signed tap exchange needs a separate dynamic channel (QR in this POC). Do not design a flow that tries to write Tap1/Tap2 into the ring.

### 2.2 Tag sizing and NDEF overhead

From the NXP datasheet ([NTAG213/215/216, Rev. 3.2](https://www.nxp.com/docs/en/data-sheet/NTAG213_215_216.pdf)):

| Chip | Total EEPROM / pages | User memory | NDEF area from CC (byte 2) | Raw 128 B image | NDEF-wrapped 128 B image | Recommendation |
|---|---|---|---|---|---|---|
| NTAG213 | 180 B / 45 pages | 144 B (pages 4–39) | 144 B (CC `12h`) | Fits (32 of 36 pages) | **Does not fit** (~160 B on tag) | Not enough for the NDEF ring; only usable for raw experiments |
| NTAG215 | 540 B / 135 pages | 504 B (pages 4–129) | 496 B (CC `3Eh`) | Fits (pages 4–35) | Fits (~160 B on tag) | **Use this** |
| NTAG216 | 924 B / 231 pages | 888 B | 872 B (CC `6Dh`) | Fits | Fits | Overkill |

The README's "504 usable bytes / ~376 B free" is the **raw user-memory** view (504 − 128). With an NDEF MIME record the framing is not free: the record for a 26-byte MIME type and 128-byte payload is 157 bytes (`1 header + 1 type length + 1 payload length + 26 type + 128 payload`), and a Type 2 TLV adds 3 bytes (tag, length, terminator) for ~160 bytes on the tag. That leaves ~336 B of the 496 B NDEF area, not 376 B. The ring still fits comfortably; just use the NDEF numbers when explaining the remaining capacity.

### 2.3 NDEF vs raw `NfcA` page access

| Aspect | NDEF (`Ndef` / `NdefFormatable`) | Raw `NfcA` (`READ 0x30` / `WRITE 0xA2`) |
|---|---|---|
| What is byte-exact | The 128-byte **payload** of the MIME record; the tag also contains NDEF TLV/record framing | The 128 bytes at pages 4–35, exactly as written |
| Platform help | Android parses TLV, formats blank tags, handles ACK/timing, exposes `NdefMessage` | You implement the NTAG command sequence; `NfcA.transceive` handles CRC automatically but not ACK semantics or retries |
| Overhead | ~32 bytes on tag for the ring | None beyond the 128 bytes |
| Tag dispatch | Works with `ACTION_NDEF_DISCOVERED` if using intents | Needs `ACTION_TECH_DISCOVERED` + tech-list, or reader mode |
| NDEF-formatted tag | Natural | Writing pages 4–35 overwrites the NDEF TLV; tag becomes non-NDEF |
| Read-only | `Ndef.makeReadOnly()` | Set lock bits manually; irreversible |
| POC fit | **Recommended default** | Factory provisioning, page-level audits, or a dedicated non-NDEF ring |

**Recommendation for the POC:** use NDEF with a single MIME record. It is the lowest-risk way to get a byte-exact ring image onto an off-the-shelf NTAG215 sticker and read it back on a stock Android phone. Keep raw `NfcA` as an optional provisioning/verification path, not the default. If you need the ring to be non-NDEF (for example, a fixed page layout verified by a reader tool), use raw pages and accept that Android's NDEF stack will no longer see a valid message.

### 2.4 NDEF record strategy and byte-exactness

- **MIME type:** `application/vnd.lethe.ring` — the app core already defines `Ring.NDEF_MIME_TYPE` ([`Ring.kt`](../app/src/main/java/com/projectlethe/app/core/Ring.kt)). Use it as the **only** record. The payload is `Ring.pack()`, exactly 128 bytes. No JSON, no Base64, no URI, no text record.
- **Alternative:** an external type via `NdefRecord.createExternal("lethe.dev", "ring", payload)` is also reasonable for generic tag deployments. It maps to `vnd.android.nfc://ext/lethe.dev:ring`. For this app-owned tag, the MIME type is simpler and matches the existing constant.
- **Do not use an Android Application Record (AAR)** for an offline ring. If the app is missing, an AAR can send the user to Google Play, which contradicts the offline POC. The first/only record is the ring.
- **Strict read:** require exactly one record, `TNF_MIME_MEDIA`, type bytes equal to the MIME string, and payload length exactly 128. Reject anything else. Do not parse the NDEF message bytes as the ring image.
- **Why exactly 128 matters:** the app's `Ring.unpack` accepts 128–504 bytes and ignores the tail, matching the reference. That tail is **not covered by the issuer signature**. If you read a 504-byte raw image, bytes 128–503 are unauthenticated. The Android channel should pass only the 128-byte payload (or explicitly reject anything longer) so the "byte-exact ring image" claim is about the signed bytes.
- **Verification order:** parse 128 bytes → `Ring.unpack` → `Ring.verify(pinnedIssuerPub)` → bind `ring.devicePub` to the right key: for the device's own ring it must equal this device's 32-byte public key; for a peer's ring it must equal the key that verifies that peer's tap signature. Then use it. Do not trust the MIME type or the tag UID as authentication.

```kotlin
// Read: NDEF ring. Use reader mode WITHOUT FLAG_READER_SKIP_NDEF_CHECK.
private fun readRingFromNdef(tag: Tag, issuerPub: ByteArray): Ring {
    val ndef = Ndef.get(tag) ?: throw IOException("tag is not NDEF-formatted")
    ndef.use { n ->
        n.connect()
        val msg = n.ndefMessage ?: throw IOException("empty NDEF message")
        if (msg.records.size != 1) throw IOException("expected exactly one NDEF record")
        val rec = msg.records[0]
        if (rec.tnf != NdefRecord.TNF_MIME_MEDIA) throw IOException("ring record is not MIME")
        if (String(rec.type, Charsets.US_ASCII) != Ring.NDEF_MIME_TYPE) {
            throw IOException("unexpected MIME type")
        }
        val payload = rec.payload
        if (payload.size != Ring.PACKED_BYTES) throw IOException("ring payload must be 128 bytes")
        val ring = Ring.unpack(payload)
        if (!ring.verify(issuerPub)) throw IOException("issuer seal invalid")
        return ring
    }
}

// Write: one MIME record. Call off the main thread; this blocks.
private fun writeRingToNdef(tag: Tag, ring: Ring) {
    val payload = ring.pack()
    require(payload.size == Ring.PACKED_BYTES)
    val msg = NdefMessage(arrayOf(NdefRecord.createMime(Ring.NDEF_MIME_TYPE, payload)))

    val ndef = Ndef.get(tag)
    if (ndef != null) {
        ndef.use { n ->
            n.connect()
            if (!n.isWritable) throw IOException("tag is read-only")
            if (n.maxSize < msg.toByteArray().size) throw IOException("ring does not fit tag")
            n.writeNdefMessage(msg)
        }
    } else {
        val fmt = NdefFormatable.get(tag)
            ?: throw IOException("tag is neither NDEF nor NDEF-formattable")
        fmt.use { f ->
            f.connect()
            f.format(msg)          // or formatReadOnly(msg) once you are sure
        }
    }
}
```

`Ndef.writeNdefMessage`, `Ndef.makeReadOnly`, `NdefFormatable.format`, and `NfcA.transceive` are blocking I/O and must not run on the main thread ([Ndef](https://developer.android.com/reference/android/nfc/tech/Ndef), [NfcA](https://developer.android.com/reference/android/nfc/tech/NfcA)). The `Ndef` APIs are in [the advanced NFC guide](https://developer.android.com/develop/connectivity/nfc/advanced-nfc).

### 2.5 Raw `NfcA` access for the 128-byte image

NTAG215 user memory is pages 4–129 (126 pages × 4 bytes = 504). The 128-byte ring occupies pages 4–35 (32 pages). `READ` (`0x30`, page) returns 16 bytes (four pages); `WRITE` (`0xA2`, page, 4 data bytes) writes one page. Do not touch page 2 (static lock bytes), page 3 (CC), or the configuration/dynamic-lock pages. `NfcA.transceive` automatically appends the CRC; do not add it yourself ([NfcA](https://developer.android.com/reference/android/nfc/tech/NfcA)).

```kotlin
// Reader mode for raw access: FLAG_READER_NFC_A or FLAG_READER_SKIP_NDEF_CHECK.
private fun readRawRing(tag: Tag): ByteArray {
    val nfcA = NfcA.get(tag) ?: throw IOException("tag is not NFC-A")
    return nfcA.use { a ->
        a.connect()
        val out = ByteArray(128)
        var page = 4
        var offset = 0
        while (offset < out.size) {
            val resp = a.transceive(byteArrayOf(0x30, page.toByte()))  // READ 4 pages
            if (resp.size != 16) throw IOException("short NTAG READ response")
            System.arraycopy(resp, 0, out, offset, 16)
            offset += 16
            page += 4
        }
        out
    }
}

private fun writeRawRing(tag: Tag, image: ByteArray) {
    require(image.size == 128)
    val nfcA = NfcA.get(tag) ?: throw IOException("tag is not NFC-A")
    nfcA.use { a ->
        a.connect()
        for (page in 4..35) {
            val off = (page - 4) * 4
            val resp = a.transceive(
                byteArrayOf(
                    0xA2.toByte(), page.toByte(),
                    image[off], image[off + 1], image[off + 2], image[off + 3]
                )
            )
            // NTAG WRITE returns a 4-bit ACK. How it surfaces through NfcA varies
            // by stack/OEM; do not treat "no exception" as proof. Read the page
            // back and compare, and retry the full image on any mismatch.
        }
    }
}
```

**Byte-exactness caveat for raw writes:** an NDEF-formatted NTAG215 has its CC/TLV at pages 3–4. Writing the ring at page 4 destroys the NDEF message. Use raw mode only for a ring you intend to be non-NDEF, and use `FLAG_READER_SKIP_NDEF_CHECK` so the platform does not try to parse it. The alternative — write NDEF and read the 128-byte payload — keeps the tag interoperable. Pick one and document which layer is "byte-exact": the payload or the pages.

`MifareUltralight` can also read/write NTAG21x-style pages (`readPages`/`writePage`), but the Android docs list `MifareUltralight` as an **optional** tag technology; `NfcA` is the more portable primitive. If you use `MifareUltralight`, do not rely on `getType()` to identify NTAG215 — it reports only Ultralight/Ultralight C/unknown. Raw `NfcA` avoids that ambiguity.

### 2.6 Reader mode, foreground dispatch, and permissions

**Reader mode is the recommended path for this POC.** It gives the foreground activity a direct `ReaderCallback.onTagDiscovered(Tag)`, bypasses tag-dispatch intent choosers, and lets you choose whether the platform performs an NDEF check. It disables peer-to-peer/card-emulation while active ([NfcAdapter](https://developer.android.com/reference/android/nfc/NfcAdapter)).

```kotlin
private val adapter get() = NfcAdapter.getDefaultAdapter(context) // may be null

private val ringCallback = NfcAdapter.ReaderCallback { tag ->
    // Binder thread: keep I/O short; post the result to the UI.
    runCatching { readRingFromNdef(tag, pinnedIssuerPub) }
        .onSuccess { ring -> /* post to state */ }
        .onFailure { e -> /* show "tap again" / handle tag loss */ }
}

fun enableRingReader(activity: Activity) {
    adapter?.enableReaderMode(
        activity,
        ringCallback,
        NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS,
        null
    )
}

fun disableRingReader(activity: Activity) {
    adapter?.disableReaderMode(activity)
}
```

- **Flags:** for NDEF reading, use `FLAG_READER_NFC_A` (NTAG215 is NFC-A) and do **not** set `FLAG_READER_SKIP_NDEF_CHECK`; skipping NDEF prevents the `Ndef` tech from being enumerated. For raw `NfcA`, use `FLAG_READER_NFC_A or FLAG_READER_SKIP_NDEF_CHECK`. `FLAG_READER_NO_PLATFORM_SOUNDS` is optional. The NfcAdapter reference recommends `FLAG_READER_NFC_A | FLAG_READER_SKIP_NDEF_CHECK` when reading tags emulated by Android HCE; that is a different use case.
- **Lifecycle:** call `enableReaderMode` in `onResume` and `disableReaderMode` in `onPause`; do not leave it enabled in the background.
- **Foreground dispatch:** `enableForegroundDispatch(Activity, PendingIntent, IntentFilter[], String[][])` is still present and **not deprecated in API 34**; it is an intent-based alternative to reader mode. Use an explicit intent and `PendingIntent.FLAG_MUTABLE` as in the NFC guide. For raw tech, use an `ACTION_TECH_DISCOVERED` filter plus an `android.nfc.action.TECH_DISCOVERED` meta-data tech-list. `ACTION_TAG_DISCOVERED` is only deprecated starting at API 37, which is outside this POC's target. Reader mode is preferred here for control and direct callbacks, not because foreground dispatch is deprecated.
- **Permissions:** declare `<uses-permission android:name="android.permission.NFC" />`. NFC is a normal install-time permission; there is no runtime NFC permission request. If NFC is optional (the emulator and some tablets have none), declare `<uses-feature android:name="android.hardware.nfc" android:required="false" />` and check `NfcAdapter.getDefaultAdapter(context) != null`. If NFC is off, `adapter.isEnabled()` is false; send the user to `Settings.ACTION_NFC_SETTINGS` ([NFC basics](https://developer.android.com/develop/connectivity/nfc/nfc)).

### 2.7 Tag loss, write atomicity, and read-only locking

- **Tag loss is normal.** NTAG215 is passive; removing it from the field powers it off. `NfcA`/`Ndef` I/O then throws `IOException` (including `TagLostException`). Catch it, abort the operation, and ask for a fresh tap; do not cache the `Tag` object or treat a lost tag as an authentication failure. `NfcA.close()` from another thread cancels a blocked `transceive` ([NfcA](https://developer.android.com/reference/android/nfc/tech/NfcA)).
- **Debounce repeated callbacks.** A tag left on the phone may be rediscovered. `NfcAdapter.ignore(tag, debounceMs, OnTagRemovedListener, Handler)` (API 24) can suppress re-dispatch while the tag stays in range; use the listener to update the UI ([NfcAdapter](https://developer.android.com/reference/android/nfc/NfcAdapter)).
- **Writes can tear.** The datasheet guarantees anti-tearing for specific fields (CC, static/dynamic lock bits); general user-memory writes are not guaranteed atomic. For provisioning, write the 32 pages, read all 128 bytes back, and compare to `Ring.pack()`. On any mismatch or exception, rewrite the whole image (not just the failed page) and verify again. The ring is static, so this is a one-time factory step.
- **Read-only is irreversible.** `Ndef.makeReadOnly()` sets the CC read-only indication and, where possible, permanently sets lock bits; it cannot be reverted ([Ndef](https://developer.android.com/reference/android/nfc/tech/Ndef)). NTAG215's static lock bits (page 2) and dynamic lock bits (page `0x82`) are also one-way OR writes ([NXP datasheet](https://www.nxp.com/docs/en/data-sheet/NTAG213_215_216.pdf)). Do not lock development tags. Lock only after a successful read-back and issuer verification, and keep a spare.
- **Locking is not cloning protection or confidentiality.** The ring image is public; a lock bit stops rewrites, not copying. NXP's NTAG21x originality signature (`READ_SIG`) is a vendor-silicon check, not a LETHE authentication mechanism, and Android does not expose a built-in verifier. LETHE's security comes from the issuer signature plus possession of the device private key; a copied ring still cannot answer a challenge without that key.
- **Password protection is optional and not recommended for the POC.** NTAG21x supports 32-bit `PWD_AUTH`/`PACK` with `AUTH0`/`PROT`; the default password is `0xFFFFFFFF` and the datasheet recommends changing it at issuing. It adds provisioning state and a shared secret to manage, and it is not a substitute for the issuer signature. Leave it disabled for the POC; lock after provisioning instead.

### 2.8 Realistic POC without procured rings

- **Buy NTAG215 stickers, not rings.** The NFC behavior is the chip, not the form factor. A sticker on a phone or in a small holder exercises the same NDEF/raw code and the same 128-byte image. Rings are a hardware-industrial-design purchase for the final demo.
- **If there is no NFC phone or no tag:** use a `SimulatedRingSource` that returns a pre-provisioned 128-byte image from the test vectors. The QR tap already carries the ring image, so the full protocol can run without a physical ring. Label the ring channel "simulated" in the UI and docs.
- **Do not use HCE as a fake NTAG215.** Android Host Card Emulation emulates ISO-DEP (APDU) tags, not Type 2/NTAG215 raw pages. A phone-to-phone HCE tap would need an `IsoDep`/`HostApduService` design with its own AID and is not byte-compatible with NTAG215. It is more work than QR and does not validate the ring path. Android Beam/peer-to-peer NFC is deprecated/removed and should not be used.
- **The emulator has no NFC hardware.** The Android Emulator explicitly lists NFC (and Bluetooth) as unavailable virtual hardware ([Advanced emulator usage](https://developer.android.com/studio/run/advanced-emulator-usage)). A single-emulator POC cannot exercise the ring or a real NFC tap; use the simulated channel there.
- **Issuer:** the app currently carries a fixed demo issuer key in `PocIssuer` and labels it as not secret. That is fine for POC provisioning, but do not present it as a factory trust anchor. Production shape: issuer private key in an offline factory/HSM; ship only the 32-byte public key in verifier builds. Do not ship the issuer private key in a release build.

### 2.9 Byte-exactness checklist

- [ ] `Ring.pack()` is the single source of truth; the NDEF payload is exactly those 128 bytes.
- [ ] NDEF read requires one `TNF_MIME_MEDIA` record with type `application/vnd.lethe.ring` and payload length 128.
- [ ] Raw read/write uses pages 4–35 only; never page 2 (locks), page 3 (CC), or config pages.
- [ ] Issuer public key is pinned in the app; it is never read from the tag.
- [ ] `Ring.verify(pinnedIssuerPub)` is checked over bytes 0–63 before the ring is used.
- [ ] The tail of a 128–504 byte raw image is treated as unsigned and ignored/rejected, not parsed.
- [ ] Test with the ring image in [TEST_VECTORS.md](TEST_VECTORS.md): `pack()`, `unpack()`, NDEF round-trip, and raw page round-trip all reproduce the same 128 bytes.
- [ ] Write → read back → verify; then lock. Keep a spare and do not lock development tags.
- [ ] Do not claim the ring is secret, tamper-proof, clone-proof, or that the recovery hash is a recovery mechanism (no recovery flow is implemented).

---

## 3. (c) Offline two-device transport

### 3.1 Keep the channels separate

LETHE's tap channel carries only signed trust information (ring, ephemeral public key, nonce, challenge, metadata, signatures). The flight channel carries ciphertext frames and the manifest. The transport is untrusted; the security comes from ring attestation, tap signatures, the challenge response, and GCM tags. Do not let a transport implementation construct or alter protocol bytes, and do not send file plaintext on the tap channel.

A useful shape (the names are illustrative):

```kotlin
interface TapChannel {
    suspend fun put(message: TapMessage)                 // or display/scan a QR
    suspend fun take(expectedTag: String): TapMessage    // "tap1" / "tap2"
}

interface FlightChannel {
    suspend fun sendCiphertextAndManifest(ciphertext: ByteArray, manifest: ByteArray)
    suspend fun receiveCiphertextAndManifest(): Pair<ByteArray, ByteArray>
}
```

Keep these as separate types/ports. A test should be able to assert that tap messages never travel over the flight socket and that file bytes never travel over the tap channel. The protocol core (`Handshake`, `Transfer`, `Policy`) should not know which transport is in use.

### 3.2 Options and recommendation

| Option | Permissions / setup | Single-emulator test | OEM / user friction | Channel separation | Verdict |
|---|---|---|---|---|---|
| **Fully in-app simulated**: `TapChannel` in memory/file; `FlightChannel` in memory or TCP loopback | None for in-memory; `INTERNET` for a real loopback socket | **Yes** (same app, two roles) | None | Preserved by construction (two distinct channels) | **Default POC** |
| **QR OOB for taps + local-only hotspot + TCP** | `NEARBY_WIFI_DEVICES` (33+), `ACCESS_FINE_LOCATION` (26–32), `CHANGE_WIFI_STATE`, `ACCESS_WIFI_STATE`, `INTERNET`; `CAMERA` for scanning; user joins hotspot (manual on 26–28) | Protocol/socket via loopback; camera/radio not reliably | Medium: hotspot start can fail; user must join; QR must scan | Tap = QR (OOB visual); flight = TCP | **Two-device demo** |
| **Wi-Fi Direct (P2P) + TCP** | `NEARBY_WIFI_DEVICES` (33+), `ACCESS_FINE_LOCATION` (26–32), `CHANGE_WIFI_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_NETWORK_STATE`, `ACCESS_NETWORK_STATE`, `INTERNET`; location mode must be on for discovery | Not reliably (the emulator is not a Wi-Fi Direct test target) | High: permission dialogs, location toggle, group-owner negotiation, OEM variance | Tap = NFC/QR/simulated; flight = P2P socket | **Stretch goal** |
| **NFC HCE for taps + LAN socket** | `NFC`; HCE service/AID; `IsoDep` reader; plus LAN permissions | No (emulator has no NFC) | High: AID selection/default-payment-style UX, HCE not NTAG215-compatible | Tap = HCE APDUs; flight = TCP | Not for this POC |

**Recommendation:** implement the simulated channels first and make them the default for automated tests and the single-emulator demo. They are the reliable way to exercise the full handshake and transfer on one emulator, and they preserve the protocol's channel separation. For a two-phone demo, add QR for the tap and a local-only hotspot + TCP for the flight. Do not make Wi-Fi Direct a POC dependency; its permission/location/OEM friction is disproportionate to a prototype that already has a working offline channel.

### 3.3 Manifest and runtime permissions (only for the transports you actually ship)

The app manifest at the time of this survey was minimal (`<application android:label="LETHE" />`). Add only what the chosen build uses; the simulated default should not ship NFC/Wi-Fi/camera permissions.

```xml
<!-- NFC ring read (normal install-time permission; no runtime request). -->
<uses-permission android:name="android.permission.NFC" />
<uses-feature android:name="android.hardware.nfc" android:required="false" />

<!-- Sockets, including a loopback TCP test. -->
<uses-permission android:name="android.permission.INTERNET" />

<!-- Local-only hotspot / Wi-Fi Direct. -->
<uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
<uses-permission android:name="android.permission.CHANGE_WIFI_STATE" />
<uses-permission android:name="android.permission.CHANGE_NETWORK_STATE" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
<!-- Android 13+ runtime permission for the Wi-Fi APIs below. -->
<uses-permission android:name="android.permission.NEARBY_WIFI_DEVICES"
    android:usesPermissionFlags="neverForLocation" />
<!-- Legacy runtime location permission for API 26-32. -->
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"
    android:maxSdkVersion="32" />

<!-- Only if QR scanning with the camera is enabled. -->
<uses-permission android:name="android.permission.CAMERA" />
```

- On API 33+, `NEARBY_WIFI_DEVICES` is a runtime permission and is required for `WifiManager.startLocalOnlyHotspot()` and for `WifiP2pManager` methods such as `discoverPeers()`, `connect()`, `requestPeers()`, and `requestGroupInfo()` ([Wi-Fi permissions](https://developer.android.com/develop/connectivity/wifi/wifi-permissions)). On API 26–32, request `ACCESS_FINE_LOCATION` at runtime instead.
- **Wi-Fi Direct still needs Location Mode enabled** for `discoverPeers()`, `discoverServices()`, and `requestPeers()`, even on Android 13+ with `NEARBY_WIFI_DEVICES` ([Wi-Fi Direct](https://developer.android.com/develop/connectivity/wifi/wifip2p)). This is a user toggle, not just a runtime permission. If location is off, discovery fails.
- `INTERNET` is required for standard Java sockets even when the traffic never leaves the local network or loopback. `ACCESS_NETWORK_STATE`/`CHANGE_NETWORK_STATE` are for connectivity callbacks and network requests.
- `CAMERA` is a runtime permission for QR scanning. Generation of a QR bitmap needs no camera permission. If scanning is denied or unavailable, offer a text/QR-image fallback rather than blocking the protocol.
- `NFC` is normal/install-time; do not request it at runtime. Check `NfcAdapter.getDefaultAdapter(context)` and `isEnabled()`.
- Use `ActivityResultContracts.RequestPermission` (or the equivalent) for `NEARBY_WIFI_DEVICES`/`ACCESS_FINE_LOCATION`/`CAMERA`, and show the reason before the system dialog. Do not request location permission for the simulated default.

### 3.4 Wi-Fi Direct pitfalls (if you add it)

- Use `WifiP2pManager` with `initialize(activity, mainLooper, listener)`; register a `BroadcastReceiver` for `WIFI_P2P_STATE_CHANGED_ACTION`, `WIFI_P2P_PEERS_CHANGED_ACTION`, `WIFI_P2P_CONNECTION_CHANGED_ACTION`, and `WIFI_P2P_THIS_DEVICE_CHANGED_ACTION`; unregister in `onPause` ([Wi-Fi Direct guide](https://developer.android.com/develop/connectivity/wifi/wifi-direct)).
- Since Android 10, `WIFI_P2P_CONNECTION_CHANGED_ACTION` and `WIFI_P2P_THIS_DEVICE_CHANGED_ACTION` are **non-sticky**. After registering, call `requestConnectionInfo()`, `requestGroupInfo()`, or `requestDeviceInfo()` instead of relying on the broadcast extra.
- `discoverPeers()` only starts discovery; it does not return peers. Wait for `WIFI_P2P_PEERS_CHANGED_ACTION`, then call `requestPeers()`. The `ActionListener.onSuccess()` does not mean a peer was found.
- Group owner negotiation decides which side is the server. Use `WifiP2pInfo.groupFormed` and `isGroupOwner`; the group owner creates the `ServerSocket`, the client connects to `info.groupOwnerAddress` on the chosen port. Do not hardcode a peer IP.
- Wi-Fi Direct uses standard Java sockets, so `INTERNET` is required even though there is no internet access. The link is WPA2-encrypted by Wi-Fi Direct, but that is transport-level only; LETHE's AES-GCM still protects the payload.
- Expect `onFailure(reason)` for `ERROR`, `BUSY`, `UNSUPPORTED`, and similar; surface a retry. OEMs differ in discovery behavior and UI. The Android emulator is not a reliable Wi-Fi Direct test target; use two physical phones for P2P.
- Do not use `WifiManager.addNetwork()`, `enableNetwork()`, `getConfiguredNetworks()`, `removeNetwork()`, or `updateNetwork()` to join a network: these were deprecated in API 29 and, for apps targeting Android 10 (API 29) or higher, `addNetwork()` always fails/returns `-1` and `getConfiguredNetworks()` returns an empty list (except device/profile owner/system apps) ([WifiManager](https://developer.android.com/reference/android/net/wifi/WifiManager)).
- `WifiP2pManager` itself is not deprecated in the API 34 docs; the friction is permissions/location mode/OEM behavior, not a deprecation deadline.

### 3.5 Local-only hotspot + TCP (two-device demo)

- `WifiManager.startLocalOnlyHotspot(callback, handler)` was added in API 26. The network has **no internet access**; the app gets a `LocalOnlyHotspotReservation` whose `SoftApConfiguration` (API 30+) or deprecated `WifiConfiguration` (API 26–29) contains the SSID and passphrase ([WifiManager](https://developer.android.com/reference/android/net/wifi/WifiManager); [local-only hotspot](https://developer.android.com/develop/connectivity/wifi/localonlyhotspot)).
- Each app can have one active request. Multiple apps can share the underlying hotspot. Close the reservation when done; the user can also stop the hotspot from Settings, in which case you receive `onStopped()`. Failure codes include `ERROR_NO_CHANNEL`, `ERROR_GENERIC`, `ERROR_INCOMPATIBLE_MODE`, and `ERROR_TETHERING_DISALLOWED`. Handle all of them with a visible retry/fallback.
- The hotspot is **shared with other apps** on the device; it is not a private network. LETHE's per-session AES-GCM key protects the payload, but do not claim the link itself is private. The docs explicitly say apps are responsible for protecting their own data on this network.
- Client join: on API 29+ you can use `WifiNetworkSpecifier` + `ConnectivityManager.requestNetwork()` (the system shows an approval dialog); on API 26–28 the app-target-34 restriction on `addNetwork()` means the user must join manually via Settings. For a POC, displaying the SSID/passphrase and letting the user join is acceptable and less fragile than programmatic join. Verify the required runtime permissions and the approval-dialog behavior on the target device.
- Host endpoint: do not hardcode `192.168.43.1`. Bind a `ServerSocket` on `0.0.0.0`, read the host's local-only network address from `ConnectivityManager`/`LinkProperties` (or have the host display its IP), and put the endpoint/port in the session QR or UI. If you use mDNS/NSD, test it on the target OEM; it is another variable.
- Socket protocol: use `ServerSocket`/`Socket` on background threads with `soTimeout`; send an explicit length-prefixed package (ciphertext length + ciphertext + manifest length + manifest), enforce a maximum length, and close in `finally`. `Transfer.open_stream` reads frames until EOF, so you need a boundary between ciphertext and manifest; do not rely on "read until close" for two concatenated blobs. The manifest is unkeyed; the app must check it against the signed envelope `integrity_hash` per [SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md).
- No TLS is required for LETHE's confidentiality/integrity: the session key and GCM tags are the protection. TLS would add another certificate/identity problem without authenticating LETHE's ring identity. If you add it for defense in depth, do not present it as replacing LETHE's authentication.
- Keep the transfer in the foreground. If you use a foreground service for a long transfer, Android 14 (target 34) requires a foreground service type and the corresponding permission; a `dataSync` service needs `FOREGROUND_SERVICE_DATA_SYNC` (see §3.7). For the POC, keeping the activity in the foreground avoids that machinery.

### 3.6 QR-code OOB for taps

- Use QR for the **signed tap JSON**, not for the file. `TapMessage.toJson()` already produces compact JSON with Base64 fields ([`Tap.kt`](../app/src/main/java/com/projectlethe/app/core/Tap.kt)). At the reference labels, Tap1 is ~660 bytes and Tap2 ~746 bytes; a single QR at ECC M can carry that, but it is dense. Render with a quiet zone, high contrast, and a generous size; test scanning on the actual phones. If scanning is unreliable, split into two QR frames or offer a copy/paste fallback; do not change the protocol bytes.
- The scanner is an untrusted input: decode JSON, strict-parse it, verify the ring issuer seal and tap signature, and run the same replay/freshness checks as any other transport. A QR is not authentication by itself.
- Generation needs no permission; scanning needs `CAMERA`. Use an on-device/bundled scanner so the POC stays offline (for example, ZXing core for generation and ML Kit's bundled barcode model or a ZXing-based scanner for decoding). The app currently has neither dependency; adding a camera/scanner stack is a real APK-size and permission cost, so keep QR optional behind a build flag if the simulated demo is the default.
- QR scanning on a single emulator is not a reliable test. Unit-test encode/decode and use the simulated tap channel there; test the camera path on two physical devices.
- Do not put the file or the AES key in a QR. The tap QR carries only the signed trust transcript; the flight channel carries ciphertext.

### 3.7 Android 13/14 behavior that affects this POC

| Change | API/target | What to do |
|---|---|---|
| `NEARBY_WIFI_DEVICES` runtime permission replaces `ACCESS_FINE_LOCATION` for many Wi-Fi APIs | 33+ | Request it at runtime for hotspot/P2P; keep `ACCESS_FINE_LOCATION` with `maxSdkVersion="32"` for older devices |
| Wi-Fi Direct discovery still needs Location Mode | 33+ | Check location mode; guide the user to enable it if P2P is used |
| Runtime-registered receivers must specify `RECEIVER_EXPORTED`/`RECEIVER_NOT_EXPORTED` for non-system broadcasts | target 34 | Use `ContextCompat.registerReceiver` with the appropriate flag. Receivers registered only for system broadcasts are exempt; Wi-Fi P2P broadcasts are system broadcasts, but do not rely on that for app-defined broadcasts |
| Foreground service types are required | target 34 | Keep the transfer in a foreground activity; if you must use a service, declare `dataSync` and `FOREGROUND_SERVICE_DATA_SYNC` |
| Implicit intents only reach exported components | target 34 | Use explicit intents for internal navigation/components; the NFC foreground-dispatch `PendingIntent` should be explicit |
| `WifiManager.addNetwork`/`enableNetwork`/`getConfiguredNetworks` deprecated and fail for target Q+ | 29+ | Do not use for joining; use `WifiNetworkSpecifier` (29+) or manual join |
| `WifiManager.getConnectionInfo` deprecated | 31 | Use `ConnectivityManager`/`LinkProperties` for network info |
| `NfcAdapter.enableForegroundDispatch` | not deprecated in API 34 | Still usable; reader mode is preferred for this POC's direct callback/raw access |
| `ACTION_TAG_DISCOVERED` deprecated | 37 | Outside target 34; use `ACTION_NDEF_DISCOVERED`/`ACTION_TECH_DISCOVERED` if using intents |

Sources: [Android 14 behavior changes](https://developer.android.com/about/versions/14/behavior-changes-14); [Wi-Fi permissions](https://developer.android.com/develop/connectivity/wifi/wifi-permissions); [WifiManager](https://developer.android.com/reference/android/net/wifi/WifiManager); [NfcAdapter](https://developer.android.com/reference/android/nfc/NfcAdapter).

### 3.8 Single-emulator test plan (recommended)

1. Run the existing protocol core tests on the JVM (`app/src/test`) first; they need no Android runtime.
2. Add an instrumented test with two `LetheDevice` roles in one process, backed by an in-memory `TapChannel` and an in-memory (or `127.0.0.1` TCP) `FlightChannel`. Assert: both derive the same AES key; the ciphertext decrypts; the tap channel never receives ciphertext; the flight channel never receives plaintext; a tampered frame fails.
3. Use a simulated ring image from [TEST_VECTORS.md](TEST_VECTORS.md) (or provision with the demo issuer). The QR payload can be generated and parsed without a camera; test `TapMessage.toJson()`/`fromJson()` round-trip.
4. On a single emulator, the UI can switch between Alpha and Bravo roles or run both sides in a debug screen. This is a simulation and must be labeled as such; it does not validate radio, NFC, Keystore hardware, or two-device pairing.
5. Only after that add the two-device path: QR scan → hotspot → TCP → transfer. Test on two physical phones with NFC (for the ring) and Wi-Fi.

---

## 4. (d) KeySlot storage and zeroisation

### 4.1 Layout and semantics (what must be preserved)

The reference `KeySlot` blob is 68 bytes: a 36-byte big-endian header `>QIQQII` (magic `0x4C45544845`, created, views, max_views, expires_at, key_len) followed by the 32-byte AES key ([SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md); [`KeySlot.kt`](../app/src/main/java/com/projectlethe/app/core/KeySlot.kt)). The core `tryView()` is lazy: the final permitted view increments and persists `views`, and destruction happens on the next over-budget/expiry access. The app's `destroyIfConsumed()` is the eager app-layer choice to destroy immediately after the final permitted view. There is no background timer; expiry is checked when `tryView()` is called.

The 68-byte raw format is a **reference codec**, not a safe production on-disk format: it contains the raw key. On Android, do not write it directly to a file. Keep the logical layout for interoperability/tests, but wrap it at rest.

### 4.2 Android at-rest design: Keystore-wrapped KeySlot

1. Generate a per-slot non-exportable AES-256-GCM key in AndroidKeyStore (alias e.g. `lethe.slot.<session-id>`). A GCM key needs `PURPOSE_ENCRYPT | PURPOSE_DECRYPT`, `BLOCK_MODE_GCM`, `ENCRYPTION_PADDING_NONE`, and key size 256 ([KeyGenParameterSpec](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec)).
2. Serialize the 68-byte slot blob (`KeySlot.toBlob()`), then encrypt it with the wrapping key. Store `version(1) || iv(12) || ciphertext+tag` in app-private storage (`filesDir` or, preferably, `noBackupFilesDir`). The GCM tag authenticates the whole header+key; any bit flip fails closed.
3. On load, unwrap, check the magic and key length, enforce the policy, increment/persist, and re-wrap. Because the header is inside the ciphertext, an attacker cannot edit `views`/`max_views`/`expires_at` without failing the GCM tag.
4. On destruction, **delete the Keystore wrapping key** (`KeyStore.deleteEntry(alias)`) and unlink the wrapped file. The wrapped blob is now useless even if remnants remain. Zero the in-memory key arrays. The app's `KeySlot.onDestroy` callback is the natural place for the Keystore delete + file unlink.
5. If the device cannot create a Keystore AES key, fail closed rather than falling back to a raw 68-byte file. StrongBox is optional for AES (the Keystore docs list AES 128/256 as supported); catch `StrongBoxUnavailableException` and use TEE/software Keystore.

```kotlin
private const val WRAP_VERSION: Byte = 1
private const val IV_BYTES = 12

private fun keyStore(): KeyStore =
    KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

private fun ensureWrappingKey(alias: String): SecretKey {
    (keyStore().getKey(alias, null) as? SecretKey)?.let { return it }
    val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    val spec = KeyGenParameterSpec.Builder(
        alias,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
    )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        // Optional for AES only:
        // .setIsStrongBoxBacked(true)
        .build()
    kg.init(spec)
    return kg.generateKey()
}

private fun existingWrappingKey(alias: String): SecretKey =
    keyStore().getKey(alias, null) as? SecretKey
        ?: throw IllegalStateException("wrapping key missing; slot cannot be unwrapped")

fun wrapSlot(alias: String, slotBlob68: ByteArray): ByteArray {
    require(slotBlob68.size == 68)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, ensureWrappingKey(alias))
    val iv = cipher.iv
    require(iv.size == IV_BYTES)
    val ct = cipher.doFinal(slotBlob68)
    return byteArrayOf(WRAP_VERSION) + iv + ct
}

fun unwrapSlot(alias: String, stored: ByteArray): ByteArray {
    require(stored.size > 1 + IV_BYTES + 16 && stored[0] == WRAP_VERSION)
    val iv = stored.copyOfRange(1, 1 + IV_BYTES)
    val ct = stored.copyOfRange(1 + IV_BYTES, stored.size)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, existingWrappingKey(alias), GCMParameterSpec(128, iv))
    return cipher.doFinal(ct)   // 68-byte slot blob; tag failure throws
}

fun destroySlot(alias: String, wrappedFile: File) {
    val ks = keyStore()
    try { if (ks.containsAlias(alias)) ks.deleteEntry(alias) } catch (_: Exception) {}
    wrappedFile.delete()
}
```

Notes:

- Use a **separate alias per slot/package** (or derive the alias from the session id). Deleting one slot's wrapping key must not destroy another slot.
- `wrapSlot` uses the Keystore-generated IV (`cipher.iv`); do not reuse an IV with GCM. `unwrapSlot` uses `GCMParameterSpec(128, iv)`.
- The Keystore wrapping key is non-exportable. Keystore docs: key material never enters the app process for Keystore operations, and key material can be bound to secure hardware where supported ([Android Keystore](https://developer.android.com/privacy-and-security/keystore)). The wrapped blob alone is not enough to recover the session key.
- The Keystore key must not be backed up or exported. Keystore keys are non-exportable and are not part of the app's file backup; a restored wrapped blob on another device will not unwrap. Use `noBackupFilesDir` and set `android:allowBackup="false"`. The Auto Backup docs note that on Android 12+ some device-to-device transfer may still occur even with `allowBackup=false`; because the Keystore key does not travel, a restored blob should still be treated as unusable ([Auto Backup](https://developer.android.com/identity/data/autobackup)).
- If `max_views > 1`, the wrapping key must stay alive until the final permitted view; delete it only then. If the app crashes before the eager delete, the next access must destroy it. This is the Android equivalent of the core's lazy/eager distinction; document which one the POC uses.
- The view counter must be persisted **before** releasing the key to the decrypt path; otherwise a crash could replay a view. The core's `tryView()` increments/persists before returning; keep that ordering when wrapping.

### 4.3 Zeroisation limits on Android

- **Flash is not a file.** Android storage sits on NAND/other flash with a flash translation layer, wear levelling, and filesystem journaling. Overwriting a file with zeros and unlinking it does not guarantee the old blocks are physically erased; copies may exist in free blocks, journals, snapshots, or backups. This is why "overwrite 64 zero bytes and unlink" is a logical deletion, not media sanitisation.
- **The defensible step is crypto-erase.** Deleting the non-exportable Keystore wrapping key makes the remaining ciphertext/wrapped blob computationally useless under the threat model. This is the "crypto erase" idea described in NIST SP 800-88 Rev. 1 ([NIST SP 800-88 Rev. 1](https://csrc.nist.gov/pubs/sp/800/88/r1/final)); it is not a claim that this POC has been validated against that standard.
- **Hardware backing matters for the wrapping key.** A TEE/StrongBox-backed wrapping key is harder to extract than a software Keystore key. If `KeyInfo` reports `SECURITY_LEVEL_SOFTWARE`, the crypto-erase claim is weaker; say so. Ed25519 is not StrongBox-backed; the AES wrapping key may be.
- **Memory is not reliably wipeable from Kotlin/Java.** `ByteArray.fill(0)` overwrites the array you control, but the JVM/ART may have copies (GC moves, JIT, `SecretKeySpec`, `Cipher` internals, BouncyCastle internals, crash dumps, logs). A `String` cannot be wiped. There is no guarantee against a pre-destruction memory dump; the reference's `zero_buf` has the same caveat. This is best-effort, not a memory-safety proof.
- **The ciphertext remains.** "Destroyed" means the key is gone; the `.enc` file and envelope are still on disk and are noise without the key. Do not claim the file is erased.
- **A malicious receiver can copy the key.** The guarantee assumes a cooperating receiver that calls the gate and `KeySlot`. Cryptography cannot revoke a key already exfiltrated; that is out of scope.
- **Expiry is lazy.** There is no background timer; an expired slot is destroyed on the next access. If the app never accesses it again, the key may remain until a launch-time check. Add a launch-time expiry check if the POC wants "expired means gone" without waiting for a view.

### 4.4 Wording for the docs / paper

Use precise, conditional language. Suggested replacements:

| Avoid | Use |
|---|---|
| "The key is wiped from the device / NIST SP 800-88 compliant" | "On the final permitted view the app deletes the Keystore wrapping key and unlinks the wrapped slot, making the 32-byte session key unrecoverable from the remaining ciphertext under the stated threat model. In-memory copies are zeroised best-effort. This is crypto-erase-style, not a validated media-sanitisation claim." |
| "The private key never leaves the device" (for the fallback) | "On API 33+ where supported, the device key is a non-exportable AndroidKeyStore Ed25519 key. Elsewhere it is a Keystore-wrapped software key; the seed is unwrapped into app memory only while signing. Neither mode exports the seed off the device." |
| "Hardware-backed key" | "TEE-backed where `KeyInfo` reports TEE; otherwise software/unknown. Ed25519 is not StrongBox-backed. No hardware claim is made when the check fails." |
| "Key destroyed on consumption" | "The core `tryView()` is lazy; the app calls `destroyIfConsumed()` after the final permitted view, which deletes the wrapping key. If the app dies before that call, the next access destroys it." |
| "The ring is tamper-proof / cannot be cloned" | "The ring is public, copyable data. Lock bits prevent rewrites only. Authenticity comes from the issuer signature; authentication comes from possession of the device private key." |
| "The tap is secure / relay-proof" | "The tap/QR is a transport for signed trust information. Authentication comes from ring attestation, tap signatures, and the challenge response. No distance or relay-resistance claim is made." |
| "Offline means no other apps on the network" | "No internet is required. A local-only hotspot can be shared with other apps; LETHE's AES-GCM protects the payload, not the link." |
| "Recovery code" | "A 16-byte recovery hash is stored in the ring; no recovery flow is implemented." |
| "The file is destroyed" | "The ciphertext remains; without the deleted wrapping key it is computationally unrecoverable under the threat model." |

Also avoid: "quantum-safe", "formal verification", "secure element" (unless the key is actually in a secure element and verified), "unhackable", "zero trust" as a proof. The upstream README already says "Never 'unhackable'"; keep that discipline.

### 4.5 Backup, reinstall, and recovery

- Set `android:allowBackup="false"` and store the wrapped slot in `noBackupFilesDir`. Auto Backup may still copy ordinary app files unless excluded; a wrapped blob is useless without its Keystore key, but there is no reason to ship it off-device.
- On normal devices, uninstalling the app removes its app-scoped Keystore entries, and clearing app data typically does too; restoring app data to a new install/device does not restore the Keystore key. The device identity and any wrapped slot become unusable; the ring must be re-provisioned. Verify this on the target device rather than assuming it.
- The ring's recovery hash is not a recovery mechanism. Do not add a "recover access" claim unless a real, tested recovery flow is implemented.
- The POC's demo issuer key (`PocIssuer`) is public/not secret; production must generate the issuer key in an offline factory and ship only the public key.

---

## 5. (e) Verified local environment

Snapshot at 2026-12-31 19:07 IST. The environment is changing while other teammates work; re-check before building.

| Item | Verified result | Implication |
|---|---|---|
| SDK root | `C:\Users\<user>\AppData\Local\Android\Sdk`; `local.properties` points to it; `ANDROID_HOME` and `ANDROID_SDK_ROOT` are empty | Gradle should use `local.properties`; don't rely on environment variables |
| Installed SDK packages | `platforms;android-34` (rev 3), `build-tools;34.0.0`, `platform-tools 37.0.3`, `emulator 37.3.10`, `cmdline-tools;latest` | `compileSdk 34` has a matching platform; no other API platform installed |
| System image | `system-images\android-34\google_apis\x86_64` exists but contains only `.installer`; it is not listed by `sdkmanager --list_installed` | The image is not complete/registered; install it before creating an AVD |
| AVDs | `avdmanager list avd` → none | No emulator instance yet |
| Emulator acceleration | `emulator-check accel` → `WHPX(10.0.26300) is installed and usable` | Hardware acceleration is available on this host once an AVD exists |
| Connected devices | `adb devices` → none | No physical NFC/Keystore testing possible here |
| Java | Temurin `21.0.12.1` (build 21.0.12.1+1-LTS); `javac 21.0.12.1`; `JAVA_HOME` set | Java 21 runtime is available; AGP 8.5.2/Gradle 8.7 support Java 17+ |
| Gradle | `gradle` not on `PATH`; wrapper distribution is `gradle-8.7-bin.zip`; `_tools/gradle-8.7-bin.zip` is 0 bytes | Use `gradlew`/`gradlew.bat` and let it download 8.7; do not use the empty `_tools` zip |
| Network | `sdkmanager` reached the remote repository and listed packages | Installing the system image / Gradle distribution should be possible if the network stays available |
| App baseline | `app/build.gradle.kts`: `minSdk 26`, `compileSdk 34`, `targetSdk 34`, AGP 8.5.2, Kotlin 2.0.21, Compose BOM 2024.10.01, BouncyCastle `bcprov-jdk18on:1.78.1`; `app/src` had 21 files at the snapshot | The core dependencies for Keystore/NFC work are present; QR/camera dependencies are not |
| App implementation state | `AndroidManifest.xml` was minimal (`<application android:label="LETHE" />`); `res/` absent; no NFC, Keystore, transport, or Compose UI code observed; core has `Ed25519Signer`, `SoftwareIdentity`, `Ring.NDEF_MIME_TYPE`, `KeySlot` 68-byte codec, `PocIssuer` demo key | The notes' integration guidance is forward-looking; do not cite it as implemented behavior |
| Docs | `docs/SPEC_CONFORMANCE.md`, `docs/TEST_VECTORS.md`, and this file | Protocol/vector references live there |
| Build/test | No build or instrumented test was run for this task; no NFC/Keystore runtime verification was possible | Treat all Keystore/NFC runtime claims as unverified until tested on hardware |

**Emulator:** the Android Emulator does not include virtual hardware for NFC or Bluetooth ([Advanced emulator usage](https://developer.android.com/studio/run/advanced-emulator-usage)). Even after installing the system image and creating an AVD, NFC ring/tap tests need a physical NFC phone. The emulator is fine for the simulated channels, Compose UI, and JVM/instrumented core tests.

**To make an emulator (commands, not run here):**

```powershell
$sdk = "$env:LOCALAPPDATA\Android\Sdk"
& "$sdk\cmdline-tools\latest\bin\sdkmanager.bat" "system-images;android-34;google_apis;x86_64"
& "$sdk\cmdline-tools\latest\bin\avdmanager.bat" create avd -n lethe34 -k "system-images;android-34;google_apis;x86_64"
& "$sdk\emulator\emulator.exe" -avd lethe34
```

Re-check the snapshot with:

```powershell
& "$env:LOCALAPPDATA\Android\Sdk\cmdline-tools\latest\bin\sdkmanager.bat" --list_installed
& "$env:LOCALAPPDATA\Android\Sdk\cmdline-tools\latest\bin\avdmanager.bat" list avd
& "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" devices
```

---

## 6. Sources

**Android Keystore / Ed25519**

- [Android Keystore system](https://developer.android.com/privacy-and-security/keystore)
- [KeyGenParameterSpec](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec)
- [KeyInfo](https://developer.android.com/reference/android/security/keystore/KeyInfo)
- [KeyProperties](https://developer.android.com/reference/android/security/keystore/KeyProperties)
- [AOSP Keystore / KeyMint v2 Curve25519 (Android 13)](https://source.android.com/docs/security/features/keystore)
- [AOSP commit: Ed25519 signing keys in Android Keystore](https://android.googlesource.com/platform/frameworks/base/+/143fa39384d69d4de7a92ce64b2a7a2ac0ba8728)
- [AOSP CTS Curve25519Test](https://android.googlesource.com/platform/cts/+/refs/heads/main/tests/tests/keystore/src/android/keystore/cts/Curve25519Test.java)
- [AOSP AndroidKeyStoreEdECPublicKey.java](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreEdECPublicKey.java)
- [AOSP AndroidKeyStoreBCWorkaroundProvider.java](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreBCWorkaroundProvider.java)
- [AOSP AndroidKeyStoreKeyPairGeneratorSpi.java](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreKeyPairGeneratorSpi.java)
- [AOSP AndroidKeyStoreKeyFactorySpi.java](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreKeyFactorySpi.java)
- [AOSP AndroidKeyStoreProvider.java](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android14-release/keystore/java/android/security/keystore2/AndroidKeyStoreProvider.java)
- [Keiji: AndroidKeyStore Ed25519 write-up (secondary; Android 13 correction)](https://blog.keiji.dev/2023/11/techbookfest15.html)

**NFC / NTAG215**

- [NFC basics](https://developer.android.com/develop/connectivity/nfc/nfc)
- [Advanced NFC overview](https://developer.android.com/develop/connectivity/nfc/advanced-nfc)
- [NfcAdapter](https://developer.android.com/reference/android/nfc/NfcAdapter)
- [Ndef](https://developer.android.com/reference/android/nfc/tech/Ndef)
- [NdefRecord](https://developer.android.com/reference/android/nfc/NdefRecord)
- [NfcA](https://developer.android.com/reference/android/nfc/tech/NfcA)
- [Host-based card emulation overview](https://developer.android.com/develop/connectivity/nfc/hce)
- [NXP NTAG213/215/216 datasheet, Rev. 3.2](https://www.nxp.com/docs/en/data-sheet/NTAG213_215_216.pdf)

**Wi-Fi / transport / Android 14**

- [Wi-Fi Direct overview](https://developer.android.com/develop/connectivity/wifi/wifip2p)
- [Create P2P connections with Wi-Fi Direct](https://developer.android.com/develop/connectivity/wifi/wifi-direct)
- [Request permission to access nearby Wi-Fi devices](https://developer.android.com/develop/connectivity/wifi/wifi-permissions)
- [Use a local-only Wi-Fi hotspot](https://developer.android.com/develop/connectivity/wifi/localonlyhotspot)
- [WifiManager](https://developer.android.com/reference/android/net/wifi/WifiManager)
- [WifiNetworkSpecifier](https://developer.android.com/reference/android/net/wifi/WifiNetworkSpecifier)
- [Behavior changes: apps targeting Android 14 or higher](https://developer.android.com/about/versions/14/behavior-changes-14)
- [Advanced emulator usage — limitations (no NFC/Bluetooth)](https://developer.android.com/studio/run/advanced-emulator-usage)

**Storage / erasure / backup**

- [NIST SP 800-88 Rev. 1 — Guidelines for Media Sanitization](https://csrc.nist.gov/pubs/sp/800/88/r1/final)
- [Auto Backup for apps](https://developer.android.com/identity/data/autobackup)
- [KeyGenParameterSpec (AES-GCM key generation)](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec)

**Repo references**

- [SPEC_CONFORMANCE.md](SPEC_CONFORMANCE.md) — protocol obligations, tap sizes, KeySlot layout, Android integration requirements.
- [TEST_VECTORS.md](TEST_VECTORS.md) — deterministic ring/tap/key vectors.
- [`app/src/main/java/com/projectlethe/app/core/Ring.kt`](../app/src/main/java/com/projectlethe/app/core/Ring.kt), [`Tap.kt`](../app/src/main/java/com/projectlethe/app/core/Tap.kt), [`KeySlot.kt`](../app/src/main/java/com/projectlethe/app/core/KeySlot.kt), [`Crypto.kt`](../app/src/main/java/com/projectlethe/app/core/Crypto.kt).
- [`app/build.gradle.kts`](../app/build.gradle.kts) — minSdk 26, compile/target 34, BouncyCastle 1.78.1.
