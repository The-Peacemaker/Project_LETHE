package com.projectlethe.app

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.data.ReplayStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Locale

@RunWith(AndroidJUnit4::class)
class ReplayStoreInstrumentationTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val prefs get() = context.getSharedPreferences("lethe_replay", Context.MODE_PRIVATE)

    @Before
    fun clearPrefs() {
        prefs.edit().clear().commit()
    }

    private fun nonce(i: Int): String = String.format(Locale.ROOT, "%08x", i) + "0".repeat(24)

    @Test
    fun timestampedEntriesPersistAcrossInstancesAndKeepMoreThan128() {
        val now = 5000L
        val store = ReplayStore(context, clock = { now })
        val entries = LinkedHashMap<String, Long>()
        for (i in 0 until 140) entries[nonce(i)] = now - (i % 10)
        store.saveEntries(entries)

        val reloaded = ReplayStore(context, clock = { now }).loadEntries()
        assertEquals(140, reloaded.size)
        assertTrue(reloaded.containsKey(nonce(0)))
        assertEquals(now, reloaded[nonce(0)])
        assertEquals(now - 9, reloaded[nonce(9)])
        // Backward-compatible load() emits timestamped tokens parseable by LetheDeviceV2.
        val tokens = ReplayStore(context, clock = { now }).load()
        assertEquals(140, tokens.size)
        assertTrue(tokens.all { it.contains('@') })
        assertTrue(tokens.contains("${nonce(0)}@$now"))
    }

    @Test
    fun legacyCommaListLoadsWithImplicitNowAndPrunesByWindow() {
        val now = 6000L
        prefs.edit().putString(
            ReplayStore.KEY,
            "${nonce(1)},${nonce(2)}"
        ).commit()
        val store = ReplayStore(context, clock = { now })
        val entries = store.loadEntries()
        assertEquals(2, entries.size)
        assertEquals(now, entries[nonce(1)])
        assertEquals(now, entries[nonce(2)])
        assertEquals(listOf("${nonce(1)}@$now", "${nonce(2)}@$now"), store.load())

        // Entries older than TP_WINDOW are pruned on load/save.
        store.saveEntries(mapOf(nonce(3) to now - 61, nonce(4) to now - 60))
        val fresh = store.loadEntries()
        assertEquals(setOf(nonce(4)), fresh.keys)
        assertTrue(store.load().single() == "${nonce(4)}@${now - 60}")

        // save(List<String>) accepts plain nonces (implicit now) and tokens.
        store.save(listOf(nonce(5), "${nonce(6)}@${now - 5}", "${nonce(7)}@${now - 61}"))
        val saved = store.loadEntries()
        assertEquals(setOf(nonce(5), nonce(6)), saved.keys)
        assertEquals(now, saved[nonce(5)])
        assertEquals(now - 5, saved[nonce(6)])
    }

    @Test
    fun corruptPersistedStateFailsClosedAndClearRemoves() {
        prefs.edit().putString(ReplayStore.KEY, "{not-json").commit()
        val store = ReplayStore(context, clock = { 7000L })
        assertThrows(IllegalStateException::class.java) { store.loadEntries() }
        assertThrows(IllegalStateException::class.java) { store.load() }

        prefs.edit().putString(ReplayStore.KEY, "{\"not-a-nonce\":123}").commit()
        assertThrows(IllegalStateException::class.java) { store.loadEntries() }

        store.clear()
        assertTrue(store.load().isEmpty())
        assertFalse(prefs.contains(ReplayStore.KEY) && prefs.getString(ReplayStore.KEY, "")!!.isNotEmpty())
    }
}
