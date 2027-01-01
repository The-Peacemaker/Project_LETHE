package com.projectlethe.app.data

import android.content.Context
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.v2.CoRDe
import com.projectlethe.app.core.v2.PinClass
import com.projectlethe.app.core.v2.PinVaultState

/**
 * App-private CoRDe PIN vault store (PROTOCOL_V2.md §7).
 *
 * Persists only [PinVaultState] JSON (PBKDF2 salts, iteration counts, hashes
 * and the decoy package id). Plaintext PINs are never stored or logged.
 * CoRDe is disabled by default (no state saved).
 */
class CoRDeStore(
    context: Context,
    private val log: (String, String) -> Unit = { _, _ -> }
) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    @Synchronized
    fun load(): PinVaultState {
        val json = prefs.getString(KEY_STATE, null) ?: return PinVaultState()
        return PinVaultState.fromJson(json)
    }

    @Synchronized
    fun save(state: PinVaultState) {
        if (!prefs.edit().putString(KEY_STATE, state.toJson()).commit()) {
            throw LetheException.StorageError("Could not persist CoRDe vault state")
        }
    }

    /**
     * Fail-closed enablement check. A missing state key means CoRDe is
     * disabled; a present-but-unreadable/corrupt state key means the vault
     * must remain locked (treated as enabled) and the error is logged.
     */
    @Synchronized
    fun isEnabled(): Boolean {
        val json = try {
            prefs.getString(KEY_STATE, null)
        } catch (e: Exception) {
            log("ERROR", "CoRDe vault state could not be read; failing closed (locked): ${e.message ?: e::class.java.simpleName}")
            return true
        } ?: return false
        return try {
            PinVaultState.fromJson(json).enabled
        } catch (e: Exception) {
            log("ERROR", "CoRDe vault state unreadable/corrupt; failing closed (vault stays locked): ${e.message ?: e::class.java.simpleName}")
            true
        }
    }

    @Synchronized
    fun decoyId(): String? = try {
        load().decoyId
    } catch (_: Exception) {
        null
    }

    /**
     * Explicit CoRDe setup with fresh random salts for both PIN verifiers.
     * Invalid inputs (empty PINs, identical PINs, blank decoy id) throw
     * [LetheException.AccessError] and leave any existing state untouched.
     */
    @Synchronized
    fun setup(realPin: String, duressPin: String, decoyId: String): PinVaultState {
        val state = CoRDe.createState(realPin, duressPin, decoyId)
        save(state)
        log("INFO", "CoRDe enabled: real + duress PIN verifiers stored, decoy package designated")
        return state
    }

    @Synchronized
    fun disable() {
        if (!prefs.edit().clear().commit()) {
            throw LetheException.StorageError("Could not clear CoRDe vault state")
        }
        log("INFO", "CoRDe disabled: PIN vault state cleared")
    }

    /**
     * Classify a PIN as NONE / REAL / DURESS. A missing vault classifies as
     * NONE (CoRDe disabled); a corrupt/unreadable vault also classifies as
     * NONE so it can never unlock, while [isEnabled] keeps the vault locked.
     */
    @Synchronized
    fun classify(pin: String): PinClass {
        return try {
            load().classify(pin)
        } catch (e: Exception) {
            log("ERROR", "CoRDe classify failed closed (NONE): ${e.message ?: e::class.java.simpleName}")
            PinClass.NONE
        }
    }

    companion object {
        private const val PREFS = "lethe_corde"
        private const val KEY_STATE = "vault_state"
    }
}
