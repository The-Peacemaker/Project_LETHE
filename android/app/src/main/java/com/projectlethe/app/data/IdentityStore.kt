package com.projectlethe.app.data

import android.content.Context
import android.os.Build
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.wipe
import java.security.PrivateKey
import java.util.Base64

enum class KeyMode(val storage: String, val title: String) {
    KEYSTORE_ED25519("keystore_ed25519", "AndroidKeyStore Ed25519"),
    WRAPPED_SOFTWARE("wrapped_software", "Keystore-wrapped software Ed25519");

    companion object {
        fun fromStorage(value: String?): KeyMode? = entries.firstOrNull { it.storage == value }
    }
}

/**
 * A device identity for LETHE. The signer closure either calls the
 * AndroidKeyStore Ed25519 key (private key material never enters the app) or
 * unwraps a software seed under a per-identity Keystore AES key for the
 * duration of one signature.
 */
class DeviceIdentity(
    val name: String,
    val uidHex: String,
    val keyMode: KeyMode,
    val securityLevel: String,
    val createdAt: Long,
    override val publicKey: ByteArray,
    private val signerFn: (ByteArray) -> ByteArray
) : Ed25519Signer {
    override fun sign(data: ByteArray): ByteArray = signerFn(data)

    val publicKeyHex: String get() = publicKey.joinToString("") { "%02x".format(it) }
    val shortPublicKey: String get() = publicKeyHex.take(16) + "…"
    val modeLabel: String get() = keyMode.title
    val securityLabel: String get() = KeystoreCrypto.humanSecurityLevel(securityLevel, keyMode)
    val hardwareBackedSigning: Boolean
        get() = HardwarePolicy.isHardwareBackedSigning(keyMode, securityLevel)

    fun withName(newName: String): DeviceIdentity =
        DeviceIdentity(newName, uidHex, keyMode, securityLevel, createdAt, publicKey, signerFn)
}

/**
 * First-run identity provisioning, persistence, and key recovery.
 *
 * Mode selection is fixed on first launch: AndroidKeyStore Ed25519 is used
 * only on API 33+ when a generate/sign/raw-verify probe succeeds; otherwise a
 * software seed wrapped by a non-exportable Keystore AES-256-GCM key is used.
 * An existing identity is never silently rotated on a load or Keystore error.
 * If the backing key is unavailable or missing while identity metadata exists,
 * loadOrCreate() throws IdentityError and the UI offers Retry plus an explicit
 * "Reset identity & ring" action. A new identity is auto-created only on first
 * launch (or after the user confirms that reset).
 */
class IdentityStore(
    private val context: Context,
    private val log: (String, String) -> Unit = { _, _ -> }
) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    @Synchronized
    fun loadOrCreate(): DeviceIdentity {
        if (!prefs.contains(KEY_MODE)) {
            val partial = prefs.contains(KEY_PUB) || prefs.contains(KEY_UID) ||
                prefs.contains(KEY_CREATED) || prefs.contains(KEY_WRAPPED)
            if (partial) {
                throw LetheException.IdentityError(
                    "Partial device-identity metadata exists without a key mode. Nothing was rotated; use Reset identity & ring to replace it explicitly."
                )
            }
            return createFresh()
        }
        val existing = try {
            loadExisting()
        } catch (e: Exception) {
            log("ERROR", "Device identity load failed; identity was NOT rotated: ${e.message ?: e::class.java.simpleName}")
            throw LetheException.IdentityError(
                "The existing device identity could not be loaded (${e.message ?: e::class.java.simpleName}). Nothing was rotated. Retry; if the problem persists, reset the identity explicitly.",
                e
            )
        }
        return existing ?: throw LetheException.IdentityError(
            "Device identity metadata exists, but its backing key or public key is missing or inconsistent. Nothing was rotated. Retry; if the problem persists, reset the identity explicitly."
        )
    }

    @Synchronized
    fun reset(): DeviceIdentity {
        val deletedEd = KeystoreCrypto.deleteKey(ALIAS_ED25519)
        val deletedWrap = KeystoreCrypto.deleteKey(ALIAS_WRAP)
        if (!deletedEd || !deletedWrap) {
            throw LetheException.IdentityError(
                "Could not confirm deletion of the old AndroidKeyStore identity keys. A partial deletion may have occurred; no new identity was created. Retry the reset (or retry load if the old key is still present)."
            )
        }
        val committed = prefs.edit()
            .remove(KEY_MODE)
            .remove(KEY_UID)
            .remove(KEY_PUB)
            .remove(KEY_CREATED)
            .remove(KEY_SECURITY)
            .remove(KEY_WRAPPED)
            .commit()
        if (!committed) throw LetheException.IdentityError("Could not clear identity metadata; rotation aborted.")
        log("WARN", "Device identity reset requested: old private key deleted, new identity being created.")
        return createFresh()
    }

    @Synchronized
    fun rename(newName: String): DeviceIdentity {
        val clean = sanitizeName(newName)
        check(prefs.edit().putString(KEY_NAME, clean).commit()) { "could not save device name" }
        return loadOrCreate()
    }

    fun deviceName(): String = prefs.getString(KEY_NAME, null)?.let { sanitizeName(it) } ?: DEFAULT_NAME

    private fun loadExisting(): DeviceIdentity? {
        val mode = KeyMode.fromStorage(prefs.getString(KEY_MODE, null)) ?: return null
        val name = prefs.getString(KEY_NAME, null)?.let { sanitizeName(it) } ?: DEFAULT_NAME
        val uid = prefs.getString(KEY_UID, null) ?: return null
        val pubHex = prefs.getString(KEY_PUB, null) ?: return null
        val createdAt = prefs.getLong(KEY_CREATED, 0L).takeIf { it > 0 } ?: return null
        val expectedPub = try {
            hexToBytes(pubHex)
        } catch (e: Exception) {
            throw LetheException.IdentityError("Stored identity public key is malformed", e)
        }
        return when (mode) {
            KeyMode.KEYSTORE_ED25519 -> loadKeystoreIdentity(name, uid, expectedPub, createdAt)
            KeyMode.WRAPPED_SOFTWARE -> loadWrappedIdentity(name, uid, expectedPub, createdAt)
        }
    }

    private fun loadKeystoreIdentity(
        name: String,
        uid: String,
        expectedPub: ByteArray,
        createdAt: Long
    ): DeviceIdentity? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            throw LetheException.IdentityError("This identity was created with AndroidKeyStore Ed25519 (API 33+) and cannot be loaded on this older OS.")
        }
        if (!KeystoreCrypto.containsKeyStrict(ALIAS_ED25519)) return null
        val keystore = KeystoreCrypto.keyStore()
        val privateKey = keystore.getKey(ALIAS_ED25519, null) as? PrivateKey ?: return null
        val certificate = keystore.getCertificate(ALIAS_ED25519) ?: return null
        val raw = KeystoreEd25519.rawPublicKey(certificate.publicKey.encoded) ?: return null
        if (!raw.contentEquals(expectedPub)) return null
        val probe = "lethe-identity-load-probe".toByteArray(Charsets.UTF_8)
        val signature = KeystoreEd25519.sign(privateKey, probe)
        if (!Crypto.ed25519Verify(raw, probe, signature)) {
            throw LetheException.IdentityError("AndroidKeyStore identity self-test failed; refusing to use this key.")
        }
        val level = KeystoreCrypto.securityLevelOf(privateKey)
        if (!HardwarePolicy.acceptsIdentity(KeyMode.KEYSTORE_ED25519, level)) {
            throw LetheException.IdentityError(
                HardwarePolicy.hardwareRequiredMessage(
                    "existing identity key reports security level '$level', not TEE/StrongBox"
                )
            )
        }
        return DeviceIdentity(
            name = name,
            uidHex = uid,
            keyMode = KeyMode.KEYSTORE_ED25519,
            securityLevel = level,
            createdAt = createdAt,
            publicKey = raw,
            signerFn = { data -> KeystoreEd25519.sign(privateKey, data) }
        )
    }

    private fun loadWrappedIdentity(
        name: String,
        uid: String,
        expectedPub: ByteArray,
        createdAt: Long
    ): DeviceIdentity? {
        if (!HardwarePolicy.acceptsIdentity(KeyMode.WRAPPED_SOFTWARE, HardwarePolicy.LEVEL_WRAPPED_SOFTWARE)) {
            throw LetheException.IdentityError(
                HardwarePolicy.hardwareRequiredMessage("stored identity is wrapped software, not a hardware key")
            )
        }
        val encoded = prefs.getString(KEY_WRAPPED, null) ?: return null
        val wrapped = Base64.getDecoder().decode(encoded)
        if (!KeystoreCrypto.containsKeyStrict(ALIAS_WRAP)) return null
        val seed = KeystoreCrypto.unwrap(ALIAS_WRAP, wrapped)
        val raw = try {
            if (seed.size != Crypto.ED25519_KEY_BYTES) {
                throw LetheException.IdentityError("Unwrapped identity seed has the wrong length")
            }
            Crypto.ed25519PublicFromSeed(seed)
        } finally {
            wipe(seed)
        }
        if (!raw.contentEquals(expectedPub)) {
            throw LetheException.IdentityError("Unwrapped identity does not match the stored public key")
        }
        return DeviceIdentity(
            name = name,
            uidHex = uid,
            keyMode = KeyMode.WRAPPED_SOFTWARE,
            securityLevel = "wrapped-software",
            createdAt = createdAt,
            publicKey = raw,
            signerFn = { data ->
                val unwrapped = KeystoreCrypto.unwrap(ALIAS_WRAP, wrapped)
                try {
                    Crypto.ed25519Sign(unwrapped, data)
                } finally {
                    wipe(unwrapped)
                }
            }
        )
    }

    private fun createFresh(): DeviceIdentity {
        val name = deviceName()
        val uid = Crypto.randomBytes(16).joinToString("") { "%02x".format(it) }
        val createdAt = System.currentTimeMillis() / 1000L

        // Release/hardware-required builds: TEE/StrongBox Keystore Ed25519 only.
        // Fail closed with an actionable error; never fall back to wrapped software.
        if (HardwarePolicy.isHardwareRequired()) {
            return createHardwareRequiredIdentity(name, uid, createdAt)
        }

        var seedForWipe: ByteArray? = null

        // Debug/POC path: prefer a non-exportable Keystore Ed25519 key on API 33+
        // after a probe (StrongBox-first, software/TEE accepted in debug only).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val probed = KeystoreEd25519.probeDetailed()
            if (probed.works) {
                try {
                    if (!KeystoreCrypto.deleteKey(ALIAS_ED25519)) {
                        throw LetheException.IdentityError("Could not clear the old Keystore Ed25519 alias")
                    }
                    val pair = KeystoreEd25519.generate(ALIAS_ED25519)
                    val raw = KeystoreEd25519.rawPublicKey(pair.public.encoded)
                        ?: throw LetheException.IdentityError("Keystore returned a non-Ed25519 public key")
                    val probe = "lethe-identity-probe".toByteArray(Charsets.UTF_8)
                    val signature = KeystoreEd25519.sign(pair.private, probe)
                    if (!Crypto.ed25519Verify(raw, probe, signature)) {
                        throw LetheException.IdentityError("Keystore Ed25519 self-test failed")
                    }
                    val level = KeystoreCrypto.securityLevelOf(pair.private)
                    savePrefs(KeyMode.KEYSTORE_ED25519, uid, raw, createdAt, level, null)
                    log("INFO", "Identity created: AndroidKeyStore Ed25519 (security level: $level; hardwareBacked=${HardwarePolicy.isHardwareSecurityLevel(level)})")
                    return DeviceIdentity(
                        name = name,
                        uidHex = uid,
                        keyMode = KeyMode.KEYSTORE_ED25519,
                        securityLevel = level,
                        createdAt = createdAt,
                        publicKey = raw,
                        signerFn = { data -> KeystoreEd25519.sign(pair.private, data) }
                    )
                } catch (e: Exception) {
                    log("WARN", "Keystore Ed25519 unavailable after probe (${e.message ?: e::class.java.simpleName}); using wrapped-software fallback.")
                    KeystoreCrypto.deleteKey(ALIAS_ED25519)
                }
            }
        }

        // Debug/POC-only fallback: software seed wrapped under a non-exportable
        // Keystore AES key. Never hardware-backed signing, never used when
        // LETHE_REQUIRE_HARDWARE_BACKED is true.
        if (!HardwarePolicy.allowsWrappedSoftwareFallback()) {
            throw LetheException.IdentityError(HardwarePolicy.hardwareRequiredMessage("wrapped-software fallback disabled"))
        }
        if (!KeystoreCrypto.deleteKey(ALIAS_ED25519) || !KeystoreCrypto.deleteKey(ALIAS_WRAP)) {
            throw LetheException.IdentityError("Could not clear old AndroidKeyStore identity aliases; refusing to create a new identity.")
        }
        val seed = Crypto.generateEd25519Seed()
        seedForWipe = seed
        try {
            val raw = Crypto.ed25519PublicFromSeed(seed)
            val wrapped = KeystoreCrypto.wrap(ALIAS_WRAP, seed)
            savePrefs(KeyMode.WRAPPED_SOFTWARE, uid, raw, createdAt, HardwarePolicy.LEVEL_WRAPPED_SOFTWARE, wrapped)
            log("INFO", "Identity created: Keystore-wrapped software Ed25519 (not hardware-backed signing)")
            return DeviceIdentity(
                name = name,
                uidHex = uid,
                keyMode = KeyMode.WRAPPED_SOFTWARE,
                securityLevel = HardwarePolicy.LEVEL_WRAPPED_SOFTWARE,
                createdAt = createdAt,
                publicKey = raw,
                signerFn = { data ->
                    val unwrapped = KeystoreCrypto.unwrap(ALIAS_WRAP, wrapped)
                    try {
                        Crypto.ed25519Sign(unwrapped, data)
                    } finally {
                        wipe(unwrapped)
                    }
                }
            )
        } catch (e: Exception) {
            throw LetheException.IdentityError("could not create a device identity: ${e.message}", e)
        } finally {
            if (seedForWipe != null) wipe(seedForWipe)
        }
    }

    /**
     * Hardware-required creation path (release builds). Requires API 33+, a
     * successful Keystore Ed25519 probe, AND a TEE or StrongBox KeyInfo
     * security level on the probe key and on the generated identity key.
     * Any failure fails closed: no keystore alias or metadata is left behind
     * and no wrapped-software fallback is attempted.
     */
    private fun createHardwareRequiredIdentity(
        name: String,
        uid: String,
        createdAt: Long
    ): DeviceIdentity {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            throw LetheException.IdentityError(
                HardwarePolicy.hardwareRequiredMessage(
                    "this device runs API ${Build.VERSION.SDK_INT}; AndroidKeyStore Ed25519 requires API 33+"
                )
            )
        }
        val probed = KeystoreEd25519.probeDetailed()
        if (!probed.works) {
            throw LetheException.IdentityError(
                HardwarePolicy.hardwareRequiredMessage("AndroidKeyStore Ed25519 probe failed")
            )
        }
        if (!HardwarePolicy.isHardwareSecurityLevel(probed.securityLevel)) {
            throw LetheException.IdentityError(
                HardwarePolicy.hardwareRequiredMessage(
                    "probe key security level is '${probed.securityLevel}', not TEE/StrongBox"
                )
            )
        }
        try {
            if (!KeystoreCrypto.deleteKey(ALIAS_ED25519)) {
                throw LetheException.IdentityError("Could not clear the old Keystore Ed25519 alias")
            }
            val pair = KeystoreEd25519.generate(ALIAS_ED25519)
            val raw = KeystoreEd25519.rawPublicKey(pair.public.encoded)
                ?: throw LetheException.IdentityError("Keystore returned a non-Ed25519 public key")
            val probe = "lethe-identity-probe".toByteArray(Charsets.UTF_8)
            val signature = KeystoreEd25519.sign(pair.private, probe)
            if (!Crypto.ed25519Verify(raw, probe, signature)) {
                throw LetheException.IdentityError("Keystore Ed25519 self-test failed")
            }
            val level = KeystoreCrypto.securityLevelOf(pair.private)
            if (!HardwarePolicy.acceptsIdentity(KeyMode.KEYSTORE_ED25519, level, requireHardware = true)) {
                throw LetheException.IdentityError(
                    HardwarePolicy.hardwareRequiredMessage(
                        "generated identity key security level is '$level', not TEE/StrongBox"
                    )
                )
            }
            savePrefs(KeyMode.KEYSTORE_ED25519, uid, raw, createdAt, level, null)
            log("INFO", "Identity created: hardware-backed AndroidKeyStore Ed25519 (security level: $level)")
            return DeviceIdentity(
                name = name,
                uidHex = uid,
                keyMode = KeyMode.KEYSTORE_ED25519,
                securityLevel = level,
                createdAt = createdAt,
                publicKey = raw,
                signerFn = { data -> KeystoreEd25519.sign(pair.private, data) }
            )
        } catch (e: LetheException.IdentityError) {
            KeystoreCrypto.deleteKey(ALIAS_ED25519)
            throw e
        } catch (e: Exception) {
            KeystoreCrypto.deleteKey(ALIAS_ED25519)
            throw LetheException.IdentityError(
                HardwarePolicy.hardwareRequiredMessage(e.message ?: e::class.java.simpleName),
                e
            )
        }
    }

    private fun savePrefs(
        mode: KeyMode,
        uid: String,
        rawPub: ByteArray,
        createdAt: Long,
        security: String,
        wrapped: ByteArray?
    ) {
        val editor = prefs.edit()
            .putString(KEY_MODE, mode.storage)
            .putString(KEY_UID, uid)
            .putString(KEY_PUB, rawPub.joinToString("") { "%02x".format(it) })
            .putLong(KEY_CREATED, createdAt)
            .putString(KEY_SECURITY, security)
        if (wrapped != null) {
            editor.putString(KEY_WRAPPED, Base64.getEncoder().encodeToString(wrapped))
        } else {
            editor.remove(KEY_WRAPPED)
        }
        if (!editor.commit()) {
            throw LetheException.IdentityError("Could not persist the new identity metadata atomically")
        }
    }

    private fun sanitizeName(value: String): String {
        val clean = value.trim().replace(Regex("\\s+"), " ")
        if (clean.isEmpty()) return DEFAULT_NAME
        return clean.take(40)
    }

    private fun hexToBytes(hex: String): ByteArray {
        if (hex.length % 2 != 0) throw IllegalArgumentException("bad hex")
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    companion object {
        const val DEFAULT_NAME = "alpha"
        private const val PREFS = "lethe_identity"
        private const val KEY_NAME = "name"
        private const val KEY_MODE = "mode"
        private const val KEY_UID = "uid"
        private const val KEY_PUB = "public_key"
        private const val KEY_CREATED = "created_at"
        private const val KEY_SECURITY = "security_level"
        private const val KEY_WRAPPED = "wrapped_seed"
        private const val ALIAS_ED25519 = "lethe.identity.ed25519.v1"
        private const val ALIAS_WRAP = "lethe.identity.wrap.v1"
    }
}
