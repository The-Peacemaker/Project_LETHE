package com.projectlethe.app.data

import android.content.Context

/** Developer-only knobs. Not used unless Developer mode is enabled. */
class DevSettings(context: Context) {
    private val prefs = context.getSharedPreferences("lethe_dev", Context.MODE_PRIVATE)

    var developerMode: Boolean
        get() = prefs.getBoolean("developer_mode", false)
        set(value) = prefs.edit().putBoolean("developer_mode", value).apply()

    /** Caller-supplied AOTBC admission score; the receiver's gate is 0.7. */
    var trustScore: Double
        get() = prefs.getFloat("trust_score", 1.0f).toDouble().coerceIn(0.0, 1.0)
        set(value) = prefs.edit().putFloat("trust_score", value.coerceIn(0.0, 1.0).toFloat()).apply()

    /**
     * Skew applied to the sender's clock in the next ceremony. The receiver
     * uses real time, so |skew| > 60 simulates a stale/future tap rejection.
     */
    var senderClockSkewSeconds: Long
        get() = prefs.getLong("sender_clock_skew_seconds", 0L).coerceIn(-86_400L, 86_400L)
        set(value) = prefs.edit().putLong("sender_clock_skew_seconds", value.coerceIn(-86_400L, 86_400L)).apply()

    fun resetCeremonyKnobs() {
        trustScore = 1.0
        senderClockSkewSeconds = 0L
    }

    val knobsActive: Boolean get() = trustScore != 1.0 || senderClockSkewSeconds != 0L
}

