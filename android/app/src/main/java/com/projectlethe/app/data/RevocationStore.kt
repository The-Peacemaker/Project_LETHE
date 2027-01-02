package com.projectlethe.app.data

import android.content.Context
import android.util.AtomicFile
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.v2.RevocationError
import com.projectlethe.app.core.v2.RevocationList
import com.projectlethe.app.core.v2.RevocationV3
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * App-private store for the issuer-signed revocation list (D-REVOKE).
 *
 * Persistence:
 *  - the verified signed list JSON is written atomically to
 *    `noBackupFilesDir/revocations/list.json`;
 *  - the cached epoch and canonical-list SHA-256 hash are stored in
 *    app-private SharedPreferences and re-checked against the parsed list on
 *    every read.
 *
 * Update rules (fail closed):
 *  - every imported list is strictly parsed and verified under the pinned
 *    issuer public key ([PocIssuer.publicKey]);
 *  - [RevocationV3.checkUpdate] rejects rollback (lower epoch), forks (same
 *    epoch with a different signed list) and issuer mismatch;
 *  - identical epoch + hash is a no-op;
 *  - a missing/corrupt stored list, missing/mismatched cached epoch/hash, or
 *    any parse/verification failure makes [current] throw [RevocationError]
 *    instead of silently behaving as if no list existed.
 *
 * Only public signed data is stored; no private key material is ever read or
 * persisted here. Offline limitation: a revoked ring is rejected only by
 * verifiers that actually hold the current signed list.
 */
class RevocationStore(context: Context) {
    private val appContext = context.applicationContext
    private val dir = File(appContext.noBackupFilesDir, REVOCATION_DIR)
    private val listFile = File(dir, LIST_FILE)
    private val prefs = appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /**
     * Load and verify the stored list. Returns null only when no list has ever
     * been imported. Throws [RevocationError] on corrupt/inconsistent state.
     */
    @Synchronized
    fun current(): RevocationList? {
        if (!listFile.isFile) {
            if (prefs.contains(KEY_EPOCH) || prefs.contains(KEY_HASH)) {
                throw RevocationError("Stored revocation state is corrupt: cached epoch/hash without a list file")
            }
            return null
        }
        val text = try {
            listFile.readText(StandardCharsets.UTF_8)
        } catch (e: Exception) {
            throw RevocationError("Stored revocation list could not be read: ${e.message}", e)
        }
        val parsed = try {
            RevocationV3.parseVerified(text, PocIssuer.publicKey)
        } catch (e: RevocationError) {
            throw RevocationError("Stored revocation list is corrupt: ${e.message}", e)
        }
        if (!prefs.contains(KEY_EPOCH) || !prefs.contains(KEY_HASH)) {
            throw RevocationError("Stored revocation state is corrupt: cached epoch/hash is missing")
        }
        val cachedEpoch = prefs.getLong(KEY_EPOCH, -1L)
        val cachedHash = prefs.getString(KEY_HASH, null)
        if (cachedEpoch != parsed.epoch || cachedHash != parsed.listHash()) {
            throw RevocationError("Stored revocation state is corrupt: cached epoch/hash does not match the signed list")
        }
        return parsed
    }

    @Synchronized
    fun hasList(): Boolean = current() != null

    @Synchronized
    fun epoch(): Long? = current()?.epoch

    @Synchronized
    fun isRevoked(ring: Ring): Boolean = current()?.isRevoked(ring) ?: false

    /**
     * Parse/verify a signed list under the pinned issuer and atomically accept
     * it only if it is a valid update of the stored list. Rejects wrong issuer,
     * bad signature, malformed JSON, rollback, fork, and corrupt prior state.
     */
    @Synchronized
    fun importList(text: String): RevocationList {
        if (text.isBlank()) {
            throw RevocationError("Revocation list is empty")
        }
        val parsed = RevocationV3.parseVerified(text, PocIssuer.publicKey)
        val previous = current()
        val update = RevocationV3.checkUpdate(parsed, previous, PocIssuer.publicKey)
        if (update == "identical") {
            return previous ?: parsed
        }
        val canonical = parsed.canonicalTransportJson()
        val hash = parsed.listHash()
        val oldText = if (listFile.isFile) runCatching { listFile.readText(StandardCharsets.UTF_8) }.getOrNull() else null
        val hadPrefs = prefs.contains(KEY_EPOCH) || prefs.contains(KEY_HASH)
        val oldEpoch = prefs.getLong(KEY_EPOCH, -1L)
        val oldHash = prefs.getString(KEY_HASH, null)
        try {
            writeAtomic(listFile, canonical)
            val committed = prefs.edit()
                .putLong(KEY_EPOCH, parsed.epoch)
                .putString(KEY_HASH, hash)
                .commit()
            if (!committed) {
                throw LetheException.StorageError("Could not persist revocation list epoch/hash")
            }
        } catch (e: Exception) {
            // Best-effort rollback so a failed commit does not leave the
            // cached state pointing at a half-written update.
            runCatching {
                if (oldText != null) {
                    writeAtomic(listFile, oldText)
                } else {
                    listFile.delete()
                }
                val editor = prefs.edit()
                if (hadPrefs) {
                    editor.putLong(KEY_EPOCH, oldEpoch).putString(KEY_HASH, oldHash)
                } else {
                    editor.remove(KEY_EPOCH).remove(KEY_HASH)
                }
                editor.commit()
            }
            if (e is LetheException) throw e
            throw RevocationError("Could not persist revocation list: ${e.message}", e)
        }
        return parsed
    }

    /** Test/administrative reset of the stored list and cache. */
    @Synchronized
    fun clear() {
        runCatching { listFile.delete() }
        runCatching { dir.delete() }
        val committed = prefs.edit().remove(KEY_EPOCH).remove(KEY_HASH).commit()
        if (!committed) {
            throw LetheException.StorageError("Could not clear revocation state")
        }
    }

    private fun writeAtomic(file: File, text: String) {
        file.parentFile?.mkdirs()
        val atomic = AtomicFile(file)
        val out = atomic.startWrite()
        try {
            out.write(text.toByteArray(StandardCharsets.UTF_8))
            atomic.finishWrite(out)
        } catch (e: Exception) {
            atomic.failWrite(out)
            throw e
        }
    }

    companion object {
        private const val PREFS = "lethe_revocations"
        private const val KEY_EPOCH = "epoch"
        private const val KEY_HASH = "list_hash"
        private const val REVOCATION_DIR = "revocations"
        private const val LIST_FILE = "list.json"
    }
}
