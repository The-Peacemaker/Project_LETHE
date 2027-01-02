package com.projectlethe.app.data

/**
 * App-layer CoRDe duress unlock operations (D-CORDE), factored out of the
 * ViewModel so the real destruction + auto-open sequence can be exercised by
 * instrumentation tests without an AndroidViewModel harness.
 */
object CoRDeVaultOps {
    data class DuressOpenResult(
        /** Package ids whose slot deletion was confirmed by the vault store. */
        val destroyedIds: List<String>,
        /** Decrypted outcome when the reserved package could be auto-opened. */
        val outcome: ViewOutcomeV2?,
        /**
         * Generic failure detail when auto-open failed after confirmed key
         * destruction. Callers must not surface it as a special-vault label.
         */
        val openFailure: String?
    )

    /**
     * Confirmed destruction of every non-reserved package KeySlot, then an
     * immediate policy-enforced view of the reserved package.
     *
     * - If destruction cannot be confirmed, [VaultStoreV2.destroyAllExceptDecoy]
     *   throws and NO auto-open is attempted (fail closed; a real key may exist).
     * - If destruction succeeds, the decoy is opened exactly like a normal view
     *   (policy, slot, manifest MAC/digest and every GCM tag are enforced, one
     *   view is consumed, and the slot is destroyed after the final view).
     * - If auto-open fails (policy exhausted/expired/corrupt), the real keys
     *   stay destroyed and the failure is reported without exposing any real
     *   package data.
     */
    fun destroyRealKeysAndOpenDecoy(
        vaultStore: VaultStoreV2,
        decoyId: String?,
        viewerId: String?,
        viewerPub: ByteArray?,
        now: Long = System.currentTimeMillis() / 1000L
    ): DuressOpenResult {
        val destroyed = vaultStore.destroyAllExceptDecoy(decoyId)
        // Drop any stale plaintext copies before writing the reserved plaintext.
        vaultStore.clearOpenedCache()
        if (decoyId == null || viewerId == null || viewerPub == null) {
            return DuressOpenResult(destroyed, outcome = null, openFailure = "Reserved package unavailable")
        }
        return try {
            val outcome = vaultStore.viewPackage(
                packageId = decoyId,
                viewerId = viewerId,
                viewerPub = viewerPub,
                now = now
            )
            DuressOpenResult(destroyed, outcome = outcome, openFailure = null)
        } catch (e: Exception) {
            DuressOpenResult(
                destroyed,
                outcome = null,
                openFailure = "Reserved package could not be opened"
            )
        }
    }
}
