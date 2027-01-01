package com.projectlethe.app.data

import android.content.Context

/**
 * Persists the sender-side audit device's last 128 peer nonces so a replay
 * cannot become valid again after an app restart (the reference keeps replay
 * state in memory only). Scoped to the app's real device role.
 */
class ReplayStore(context: Context) {
    private val prefs = context.getSharedPreferences("lethe_replay", Context.MODE_PRIVATE)

    fun load(): List<String> =
        prefs.getString(KEY, "")?.split(',' )?.filter { it.isNotEmpty() }?.takeLast(128) ?: emptyList()

    fun save(nonces: List<String>) {
        prefs.edit().putString(KEY, nonces.takeLast(128).joinToString(",")).commit()
    }

    fun clear() {
        prefs.edit().remove(KEY).apply()
    }

    companion object {
        private const val KEY = "alpha_replay_nonces"
    }
}
