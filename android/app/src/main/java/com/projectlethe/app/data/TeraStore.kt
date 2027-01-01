package com.projectlethe.app.data

import android.content.Context
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.TeraV2

/**
 * App-private TERA counter store (PROTOCOL_V2.md §6), keyed by ring_hash16.
 *
 * - `last_seen` is the highest peer TERA counter observed for a ring (used to
 *   reject rollback/replayed tag copies on peer pin reads). It is monotonic.
 * - `own_counter` is this device's local counter for owner self-attestation
 *   on rings it owns.
 */
class TeraStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    @Synchronized
    fun lastSeenCounter(ring: Ring): Long? {
        val key = KEY_LAST_SEEN + hashKey(ring)
        return if (prefs.contains(key)) prefs.getLong(key, 0L) else null
    }

    /**
     * Record a verified peer TERA counter. Never lowers a previously recorded
     * counter (monotonic maximum), so a stale observation cannot reopen a
     * rollback window.
     */
    @Synchronized
    fun recordSeen(ring: Ring, counter: Long) {
        if (counter < 0) throw LetheException.RingError("TERA counter must be non-negative")
        val key = KEY_LAST_SEEN + hashKey(ring)
        val existing = if (prefs.contains(key)) prefs.getLong(key, 0L) else null
        val value = if (existing != null && existing > counter) existing else counter
        if (!prefs.edit().putLong(key, value).commit()) {
            throw LetheException.StorageError("Could not persist TERA last-seen counter")
        }
    }

    @Synchronized
    fun ownCounter(ring: Ring): Long =
        prefs.getLong(KEY_OWN_COUNTER + hashKey(ring), 0L)

    @Synchronized
    fun setOwnCounter(ring: Ring, counter: Long) {
        if (counter < 0) throw LetheException.RingError("TERA counter must be non-negative")
        if (!prefs.edit().putLong(KEY_OWN_COUNTER + hashKey(ring), counter).commit()) {
            throw LetheException.StorageError("Could not persist TERA own counter")
        }
    }

    @Synchronized
    fun clear() {
        if (!prefs.edit().clear().commit()) {
            throw LetheException.StorageError("Could not clear TERA counters")
        }
    }

    private fun hashKey(ring: Ring): String = TeraV2.ringHash16(ring).toHex()

    companion object {
        private const val PREFS = "lethe_tera"
        private const val KEY_LAST_SEEN = "last_seen_"
        private const val KEY_OWN_COUNTER = "own_counter_"
    }
}
