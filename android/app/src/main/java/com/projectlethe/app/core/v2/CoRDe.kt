package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.toHex
import org.json.JSONObject
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/** Result of PIN classification for CoRDe. */
enum class PinClass { NONE, REAL, DURESS }

/**
 * One PBKDF2-HMAC-SHA256 PIN verifier: salt16 + iterations + hash32.
 * Comparison is constant-time; no Android dependencies.
 */
data class PinVerifier(
    val salt: ByteArray,
    val iterations: Int,
    val hash: ByteArray
) {
    init {
        if (salt.size != CoRDe.SALT_BYTES) {
            throw LetheException.AccessError("PIN verifier salt must be 16 bytes")
        }
        if (iterations < 1) {
            throw LetheException.AccessError("PIN verifier iterations must be >= 1")
        }
        if (hash.size != CoRDe.HASH_BYTES) {
            throw LetheException.AccessError("PIN verifier hash must be 32 bytes")
        }
    }

    fun matches(pin: String): Boolean = try {
        constantTimeEquals(CoRDe.pbkdf2(pin, salt, iterations), hash)
    } catch (_: Exception) {
        false
    }

    fun asMap(): Map<String, Any?> = linkedMapOf(
        "salt" to salt.toHex(),
        "iterations" to iterations,
        "hash" to hash.toHex()
    )

    companion object {
        fun fromMap(map: Map<String, Any?>): PinVerifier {
            val saltHex = map["salt"] as? String
                ?: throw LetheException.AccessError("PIN verifier salt must be a string")
            val hashHex = map["hash"] as? String
                ?: throw LetheException.AccessError("PIN verifier hash must be a string")
            if (!isLowerHex(saltHex, CoRDe.SALT_BYTES * 2)) {
                throw LetheException.AccessError("PIN verifier salt must be 32 lowercase hex characters")
            }
            if (!isLowerHex(hashHex, CoRDe.HASH_BYTES * 2)) {
                throw LetheException.AccessError("PIN verifier hash must be 64 lowercase hex characters")
            }
            val iterationsRaw = map["iterations"]
            if (iterationsRaw !is Number) {
                throw LetheException.AccessError("PIN verifier iterations must be an integer")
            }
            val iterationsDouble = iterationsRaw.toDouble()
            if (!iterationsDouble.isFinite() || iterationsDouble != Math.floor(iterationsDouble) ||
                iterationsDouble < 1.0 || iterationsDouble > Int.MAX_VALUE.toDouble()
            ) {
                throw LetheException.AccessError("PIN verifier iterations must be a positive integer")
            }
            return try {
                PinVerifier(saltHex.hexToBytes(), iterationsDouble.toInt(), hashHex.hexToBytes())
            } catch (e: Exception) {
                throw LetheException.AccessError("PIN verifier malformed: ${e.message}")
            }
        }
    }
}

/**
 * App-private CoRDe PIN vault state. Disabled by default; enabling requires
 * explicit real + duress PIN setup and a designated decoy package.
 */
data class PinVaultState(
    val enabled: Boolean = false,
    val real: PinVerifier? = null,
    val duress: PinVerifier? = null,
    val decoyId: String? = null
) {
    init {
        if (enabled && (real == null || duress == null)) {
            throw LetheException.AccessError("enabled CoRDe vault requires real and duress PIN verifiers")
        }
    }

    fun classify(pin: String): PinClass = CoRDe.classify(pin, this)

    fun toJson(): String = CanonicalJsonV2.encode(
        linkedMapOf(
            "version" to V2.PROTOCOL_VERSION,
            "enabled" to enabled,
            "real" to real?.asMap(),
            "duress" to duress?.asMap(),
            "decoy_id" to decoyId
        )
    )

    companion object {
        fun fromJson(json: String): PinVaultState {
            try {
                val obj = JSONObject(json)
                val version = obj.opt("version")
                if (version is Number && version.toInt() != V2.PROTOCOL_VERSION) {
                    throw LetheException.AccessError("unsupported CoRDe vault version: $version")
                }
                val enabled = obj.opt("enabled") as? Boolean
                    ?: throw LetheException.AccessError("CoRDe vault enabled must be a boolean")
                val real = (obj.opt("real") as? JSONObject)?.let { PinVerifier.fromMap(jsonObjectToMap(it)) }
                val duress = (obj.opt("duress") as? JSONObject)?.let { PinVerifier.fromMap(jsonObjectToMap(it)) }
                val decoyRaw = obj.opt("decoy_id")
                val decoyId = when {
                    decoyRaw == null || decoyRaw == JSONObject.NULL -> null
                    decoyRaw is String -> decoyRaw
                    else -> throw LetheException.AccessError("CoRDe decoy_id must be a string or null")
                }
                return PinVaultState(enabled, real, duress, decoyId)
            } catch (e: LetheException.AccessError) {
                throw e
            } catch (e: Exception) {
                throw LetheException.AccessError("CoRDe vault unreadable: ${e.message}")
            }
        }
    }
}

/**
 * CoRDe - Coercion-Resistant Decryption (§7), pure PBKDF2 verifier and
 * classification logic. The app layer wires real-key destruction and decoy
 * opening on a [PinClass.DURESS] result.
 */
object CoRDe {
    const val DEFAULT_ITERATIONS = 120000
    const val SALT_BYTES = 16
    const val HASH_BYTES = 32
    const val MIN_PIN_LENGTH = 6

    /** Reject empty, too-short and trivial (single repeated character) PINs. */
    fun validatePin(pin: String, label: String = "PIN") {
        if (pin.isEmpty()) throw LetheException.AccessError("$label must not be empty")
        if (pin.length < MIN_PIN_LENGTH) {
            throw LetheException.AccessError("$label must be at least $MIN_PIN_LENGTH characters")
        }
        if (pin.all { it == pin[0] }) {
            throw LetheException.AccessError("$label must not be all the same character")
        }
    }

    fun pbkdf2(pin: String, salt: ByteArray, iterations: Int): ByteArray {
        if (salt.size != SALT_BYTES) throw LetheException.AccessError("PIN salt must be 16 bytes")
        if (iterations < 1) throw LetheException.AccessError("PBKDF2 iterations must be >= 1")
        val spec = PBEKeySpec(pin.toCharArray(), salt, iterations, HASH_BYTES * 8)
        try {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            val derived = factory.generateSecret(spec).encoded
            if (derived.size != HASH_BYTES) {
                throw LetheException.AccessError("PBKDF2 output must be 32 bytes")
            }
            return derived
        } catch (e: LetheException.AccessError) {
            throw e
        } catch (e: Exception) {
            throw LetheException.AccessError("PBKDF2 failed: ${e.message}")
        } finally {
            spec.clearPassword()
        }
    }

    fun createVerifier(
        pin: String,
        salt: ByteArray = Crypto.randomBytes(SALT_BYTES),
        iterations: Int = DEFAULT_ITERATIONS
    ): PinVerifier {
        if (pin.isEmpty()) throw LetheException.AccessError("PIN must not be empty")
        if (salt.size != SALT_BYTES) throw LetheException.AccessError("PIN salt must be 16 bytes")
        if (iterations < 1) throw LetheException.AccessError("PBKDF2 iterations must be >= 1")
        return PinVerifier(salt.copyOf(), iterations, pbkdf2(pin, salt, iterations))
    }

    /**
     * Explicit CoRDe setup: distinct real and duress PINs plus the decoy
     * package id. Returns an enabled [PinVaultState]; CoRDe is disabled by
     * default (the empty `PinVaultState()`).
     */
    fun createState(
        realPin: String,
        duressPin: String,
        decoyId: String,
        iterations: Int = DEFAULT_ITERATIONS,
        saltSource: () -> ByteArray = { Crypto.randomBytes(SALT_BYTES) }
    ): PinVaultState {
        if (realPin.isEmpty() || duressPin.isEmpty()) {
            throw LetheException.AccessError("real and duress PINs must not be empty")
        }
        if (realPin == duressPin) {
            throw LetheException.AccessError("duress PIN must differ from the real PIN")
        }
        validatePin(realPin, "real PIN")
        validatePin(duressPin, "duress PIN")
        if (decoyId.isBlank()) throw LetheException.AccessError("CoRDe requires a designated decoy package")
        if (iterations < 1) throw LetheException.AccessError("PBKDF2 iterations must be >= 1")
        val realSalt = saltSource()
        val duressSalt = saltSource()
        return PinVaultState(
            enabled = true,
            real = createVerifier(realPin, realSalt, iterations),
            duress = createVerifier(duressPin, duressSalt, iterations),
            decoyId = decoyId
        )
    }

    fun verify(pin: String, verifier: PinVerifier): Boolean = verifier.matches(pin)

    /**
     * Classify a PIN as NONE / REAL / DURESS. Disabled state always returns
     * NONE. Duress is checked first so an accidental verifier collision fails
     * closed toward protecting the real vault.
     */
    fun classify(pin: String, state: PinVaultState): PinClass {
        if (!state.enabled) return PinClass.NONE
        val real = state.real ?: return PinClass.NONE
        val duress = state.duress ?: return PinClass.NONE
        return classify(pin, real, duress)
    }

    fun classify(pin: String, real: PinVerifier?, duress: PinVerifier?): PinClass {
        // Constant-work classification: evaluate BOTH PBKDF2 verifiers
        // unconditionally (no short-circuit) before combining the results.
        // DURESS wins over REAL if both somehow match (fail closed toward
        // protecting real keys).
        val realMatch = if (real != null) real.matches(pin) else false
        val duressMatch = if (duress != null) duress.matches(pin) else false
        return when {
            duressMatch -> PinClass.DURESS
            realMatch -> PinClass.REAL
            else -> PinClass.NONE
        }
    }
}
