package com.projectlethe.app.data

import android.content.Context
import com.projectlethe.app.core.v2.V2
import org.json.JSONObject

/**
 * Persists the timestamped replay cache (nonce -> first-seen Unix seconds) so
 * a replay cannot become valid again after an app restart.
 *
 * Format on disk (`lethe_replay` prefs key `alpha_replay_nonces`): a JSON
 * object mapping lowercase 32-hex nonces to their first-seen Unix seconds.
 * The legacy comma-separated list of nonce strings is still accepted on load;
 * those entries are assigned the current time so they are retained for one
 * freshness window (60 s) rather than being silently dropped.
 *
 * Public [load]/[save] keep the historical `List<String>` API used by the
 * ViewModel: entries are encoded as `"<nonceHex>@<firstSeenSeconds>"`.
 * [loadEntries]/[saveEntries] expose the map directly. Entries older than
 * [V2.TP_WINDOW] are pruned on load/save; [HandshakeV2]'s device audit fails
 * closed if the fresh cache is full rather than evicting a live nonce.
 */
class ReplayStore(
    context: Context,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L }
) {
    private val prefs = context.getSharedPreferences("lethe_replay", Context.MODE_PRIVATE)

    /** Backward-compatible snapshot list: `"<nonceHex>@<firstSeen>"` tokens. */
    fun load(): List<String> {
        val entries = loadEntries()
        return entries.entries.map { "${it.key}@${it.value}" }
    }

    /**
     * Load fresh timestamped entries. Corrupt persisted JSON is surfaced as an
     * error to fail the transfer closed instead of silently forgetting nonces.
     */
    fun loadEntries(): Map<String, Long> {
        val raw = prefs.getString(KEY, "") ?: ""
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return emptyMap()
        val now = clock()
        val parsed = LinkedHashMap<String, Long>()
        if (trimmed.startsWith("{")) {
            val obj = try {
                JSONObject(trimmed)
            } catch (e: Exception) {
                throw IllegalStateException("replay store is corrupted: ${e.message}", e)
            }
            // A single JSON object; we validate each key/value below.
            val keys = obj.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                if (!isLowerHex(key, NONCE_HEX_LEN)) {
                    throw IllegalStateException("replay store contains a malformed nonce entry")
                }
                val rawTs = obj.opt(key)
                val ts = when (rawTs) {
                    is Number -> rawTs.toLong()
                    is String -> rawTs.toLongOrNull()
                    else -> null
                } ?: throw IllegalStateException("replay store contains a malformed timestamp")
                if (rawTs is Number && rawTs.toDouble() != ts.toDouble()) {
                    throw IllegalStateException("replay store contains a non-integer timestamp")
                }
                parsed.putIfAbsent(key, ts)
            }
        } else {
            // Legacy comma-separated list of plain nonce strings: retain each
            // for one fresh window from now (safe over-retention).
            for (token in trimmed.split(',')) {
                val t = token.trim()
                if (t.isEmpty()) continue
                val (nonce, ts) = parseToken(t, now)
                if (nonce != null) parsed.putIfAbsent(nonce, ts)
            }
        }
        prune(parsed, now)
        return parsed
    }

    /** Backward-compatible save from token list (`nonce` or `nonce@timestamp`). */
    fun save(nonces: List<String>) {
        val now = clock()
        val entries = LinkedHashMap<String, Long>()
        for (raw in nonces) {
            val (nonce, ts) = parseToken(raw, now)
            if (nonce != null) entries[nonce] = ts
        }
        saveEntries(entries)
    }

    fun saveEntries(entries: Map<String, Long>) {
        val now = clock()
        val fresh = LinkedHashMap<String, Long>()
        for ((nonce, ts) in entries) {
            if (!isLowerHex(nonce, NONCE_HEX_LEN)) continue
            fresh[nonce] = ts
        }
        prune(fresh, now)
        val obj = JSONObject()
        for (key in fresh.keys.sorted()) {
            obj.put(key, fresh[key])
        }
        prefs.edit().putString(KEY, obj.toString()).commit()
    }

    fun clear() {
        prefs.edit().remove(KEY).apply()
    }

    private fun prune(entries: MutableMap<String, Long>, now: Long) {
        val it = entries.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (now - entry.value > V2.TP_WINDOW) it.remove()
        }
    }

    private fun parseToken(raw: String, defaultTs: Long): Pair<String?, Long> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null to defaultTs
        val at = trimmed.indexOf('@')
        val nonce = if (at >= 0) trimmed.substring(0, at) else trimmed
        val ts = if (at >= 0) trimmed.substring(at + 1).toLongOrNull() ?: defaultTs else defaultTs
        if (!isLowerHex(nonce, NONCE_HEX_LEN)) return null to defaultTs
        return nonce to ts
    }

    private fun isLowerHex(text: String, length: Int): Boolean =
        text.length == length && text.all { it in '0'..'9' || it in 'a'..'f' }

    companion object {
        const val KEY = "alpha_replay_nonces"
        const val NONCE_HEX_LEN = 32
        const val MAX_ENTRIES = 4096
    }
}
