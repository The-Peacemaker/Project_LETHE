package com.projectlethe.app.data

import android.content.Context
import android.util.AtomicFile
import com.projectlethe.app.core.ACCESS_DENIED
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.KeySlot
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.wipe
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.AEADBadTagException

enum class SlotState { AVAILABLE, DESTROYED, ERROR }

data class SlotInfo(
    val state: SlotState = SlotState.DESTROYED,
    val live: Boolean = false,
    val views: Long = 0,
    val maxViews: Long = 0,
    val expiresAt: Long? = null,
    val keyLength: Int = 0,
    val error: String? = null
) {
    val exists: Boolean get() = state == SlotState.AVAILABLE
    val viewsRemaining: Long get() = (maxViews - views).coerceAtLeast(0L)
}

/**
 * Android at-rest KeySlot storage with failure classification.
 *
 * The reference's 68-byte KeySlot blob is kept as the logical format, but it
 * is never written in the clear. Each package/slot has its own non-exportable
 * AndroidKeyStore AES-256-GCM wrapping key; the wrapped blob is stored in
 * noBackupFilesDir.
 *
 * Failure handling:
 *  - A missing wrapping key / confirmed unusable slot is the only automatic
 *    "destroyed" path. Deletion is verified (Keystore alias absence AND file
 *    removal) before any caller may claim erasure.
 *  - Transient Keystore/IO errors and missing files with a live wrapping key
 *    are surfaced as StorageError / SlotState.ERROR and leave the slot intact
 *    so the user can retry. They never silently destroy a package.
 *  - The wrapped slot file is written through android.util.AtomicFile.
 */
class SealedKeySlotStore(
    context: Context,
    private val log: (String, String) -> Unit = { _, _ -> }
) {
    private val root = File(context.noBackupFilesDir, "slots")
    private val idPattern = Regex("^[A-Za-z0-9._-]{1,80}$")

    @Synchronized
    fun create(
        slotId: String,
        key: ByteArray,
        maxViews: Long,
        expiresAt: Long?,
        created: Long,
        clock: () -> Long = { System.currentTimeMillis() / 1000L }
    ): KeySlot {
        requireValidId(slotId)
        root.mkdirs()
        // A new package id should never reuse an old wrapping key. Verify cleanup.
        if (!KeystoreCrypto.deleteKey(alias(slotId))) {
            throw LetheException.StorageError("Could not clear a stale Keystore wrapping key for the new slot")
        }
        KeystoreCrypto.ensureAesKey(alias(slotId))
        val (persist, onDestroy) = callbacks(slotId)
        return KeySlot(
            created = created,
            maxViews = maxViews,
            expiresAt = expiresAt,
            key = key,
            initialViews = 0L,
            persist = persist,
            onDestroy = onDestroy,
            clock = clock
        )
    }

    /**
     * Load and unwrap a slot. Transient Keystore/IO failures leave the slot
     * intact and throw StorageError; only confirmed missing keys or tag/corruption
     * failures destroy the slot.
     */
    @Synchronized
    fun loadSlot(slotId: String, clock: () -> Long = { System.currentTimeMillis() / 1000L }): KeySlot {
        requireValidId(slotId)
        val file = fileFor(slotId)
        val alias = alias(slotId)
        val hasKey = try {
            KeystoreCrypto.containsKeyStrict(alias)
        } catch (e: Exception) {
            throw LetheException.StorageError("AndroidKeyStore is unavailable while opening the slot; slot left intact", e)
        }
        if (!file.isFile) {
            if (!hasKey) throw LetheException.AccessError(ACCESS_DENIED)
            throw LetheException.StorageError("Slot file is missing while its wrapping key still exists; refusing to auto-destroy the slot")
        }
        if (!hasKey) {
            // Confirmed absence of the key is the erasure condition. Remove the useless wrapped remnants.
            try {
                if (file.isFile && !file.delete()) {
                    log("WARN", "Wrapping key is confirmed absent but slot file could not be unlinked for $slotId")
                }
            } catch (_: Exception) {
            }
            throw LetheException.AccessError(ACCESS_DENIED)
        }
        val wrapped = try {
            file.readBytes()
        } catch (e: Exception) {
            throw LetheException.StorageError("Slot file could not be read; slot left intact", e)
        }
        val blob: ByteArray = try {
            KeystoreCrypto.unwrap(alias, wrapped)
        } catch (e: AEADBadTagException) {
            if (!hardDelete(slotId)) {
                throw LetheException.StorageError("Slot authenticated as corrupted and cleanup could not be confirmed; wrapped slot left for retry")
            }
            throw LetheException.AccessError("Slot authentication failed; the unusable slot and its wrapping key were removed. $ACCESS_DENIED")
        } catch (e: Exception) {
            throw LetheException.StorageError("Slot could not be unwrapped (Keystore/IO); slot left intact", e)
        }
        val (persist, onDestroy) = callbacks(slotId)
        return try {
            KeySlot.load(blob, persist, onDestroy, clock)
        } catch (e: LetheException.AccessError) {
            // Malformed header/key length: the slot is unusable. Cleanup must be verified.
            if (!hardDelete(slotId)) {
                throw LetheException.StorageError("Corrupt slot cleanup could not be confirmed; wrapped slot left for retry")
            }
            throw e
        } catch (e: Exception) {
            throw LetheException.StorageError("Slot could not be persisted after load; slot left intact", e)
        } finally {
            wipe(blob)
        }
    }

    /**
     * Read slot state without mutating it. Used for the UI's authoritative
     * view counter and for reconciliation after crashes. A transient error is
     * reported as ERROR, never silently converted to "destroyed".
     */
    fun inspect(slotId: String): SlotInfo {
        if (!idPattern.matches(slotId)) return SlotInfo(state = SlotState.ERROR, error = "invalid slot id")
        val file = fileFor(slotId)
        val alias = alias(slotId)
        val hasKey = try {
            KeystoreCrypto.containsKeyStrict(alias)
        } catch (e: Exception) {
            return SlotInfo(state = SlotState.ERROR, error = "AndroidKeyStore unavailable while inspecting slot")
        }
        if (!file.isFile) {
            return if (!hasKey) SlotInfo(state = SlotState.DESTROYED)
            else SlotInfo(state = SlotState.ERROR, error = "slot file is missing while its wrapping key still exists")
        }
        if (!hasKey) return SlotInfo(state = SlotState.DESTROYED)
        val wrapped = try {
            file.readBytes()
        } catch (e: Exception) {
            return SlotInfo(state = SlotState.ERROR, error = "slot file could not be read")
        }
        val blob = try {
            KeystoreCrypto.unwrap(alias, wrapped)
        } catch (e: AEADBadTagException) {
            return SlotInfo(state = SlotState.ERROR, error = "slot authentication failed (tag mismatch); access attempt will clean it up")
        } catch (e: Exception) {
            return SlotInfo(state = SlotState.ERROR, error = "slot could not be unwrapped (Keystore/IO)")
        }
        return try {
            if (blob.size < KeySlot.HEADER_BYTES) {
                return SlotInfo(state = SlotState.ERROR, error = "truncated slot")
            }
            val buffer = ByteBuffer.wrap(blob).order(ByteOrder.BIG_ENDIAN)
            val magic = buffer.long
            if (magic != KeySlot.MAGIC) return SlotInfo(state = SlotState.ERROR, error = "bad slot magic")
            buffer.int // created
            val views = buffer.long
            val maxViews = buffer.long
            val expiresRaw = Integer.toUnsignedLong(buffer.int)
            val keyLen = buffer.int
            if (keyLen != KeySlot.KEY_BYTES || blob.size < KeySlot.HEADER_BYTES + keyLen) {
                return SlotInfo(state = SlotState.ERROR, error = "bad key length")
            }
            val key = blob.copyOfRange(KeySlot.HEADER_BYTES, KeySlot.HEADER_BYTES + keyLen)
            val live = key.any { it != 0.toByte() }
            wipe(key)
            SlotInfo(
                state = SlotState.AVAILABLE,
                live = live,
                views = views,
                maxViews = maxViews,
                expiresAt = if (expiresRaw == 0L) null else expiresRaw,
                keyLength = keyLen
            )
        } catch (e: Exception) {
            SlotInfo(state = SlotState.ERROR, error = e.message ?: "slot inspection failed")
        } finally {
            wipe(blob)
        }
    }

    /**
     * Cleanup a live slot whose budget is spent or whose policy expired.
     * Returns true when the slot is confirmed destroyed (or nothing needed
     * cleanup). Returns false when cleanup could not be confirmed; leaves the
     * slot intact for retry.
     */
    @Synchronized
    fun destroyIfConsumed(slotId: String, now: Long): Boolean {
        val info = inspect(slotId)
        return when (info.state) {
            SlotState.DESTROYED -> true
            SlotState.ERROR -> {
                log("ERROR", "Slot cleanup deferred for $slotId: ${info.error ?: "slot state unavailable"}")
                false
            }
            SlotState.AVAILABLE -> {
                if (!info.live) return true
                val expired = info.expiresAt != null && now > info.expiresAt
                if (!expired && info.views < info.maxViews) return true
                try {
                    val slot = loadSlot(slotId, clock = { now })
                    val confirmed = slot.destroyIfConsumed(now)
                    if (!confirmed) log("ERROR", "Slot cleanup for $slotId could not be confirmed; wrapping key may still exist")
                    confirmed
                } catch (e: LetheException.AccessError) {
                    // loadSlot may have removed a confirmed-unusable slot; confirm state.
                    val after = inspect(slotId)
                    after.state == SlotState.DESTROYED
                } catch (e: Exception) {
                    log("ERROR", "Slot cleanup for $slotId failed and was left for retry: ${e.message}")
                    false
                }
            }
        }
    }

    /**
     * Destroy a slot because the signed PCCP policy has expired, even if the
     * slot's own header expiry differs. Used only after the envelope signature
     * has been verified. Returns true only for confirmed erasure (or an already
     * destroyed slot).
     */
    @Synchronized
    fun destroyForPolicyExpiry(slotId: String): Boolean {
        val info = inspect(slotId)
        return when (info.state) {
            SlotState.DESTROYED -> true
            SlotState.ERROR -> {
                log("ERROR", "Expired-policy cleanup deferred for $slotId: ${info.error ?: "slot state unavailable"}")
                false
            }
            SlotState.AVAILABLE -> {
                try {
                    val slot = loadSlot(slotId)
                    val confirmed = slot.destroy()
                    if (!confirmed) log("ERROR", "Expired-policy cleanup for $slotId could not be confirmed; wrapping key may still exist")
                    confirmed
                } catch (e: LetheException.AccessError) {
                    inspect(slotId).state == SlotState.DESTROYED
                } catch (e: Exception) {
                    log("ERROR", "Expired-policy cleanup for $slotId failed and was left for retry: ${e.message}")
                    false
                }
            }
        }
    }

    /**
     * Explicit package deletion. Throws unless wrapping-key deletion and file
     * removal are confirmed; never silently claims success.
     */
    @Synchronized
    fun deleteSlot(slotId: String) {
        if (!idPattern.matches(slotId)) return
        if (!hardDelete(slotId)) {
            throw LetheException.StorageError("Could not confirm deletion of slot $slotId (wrapping key and/or slot file). The package was left intact; retry.")
        }
        log("INFO", "KeySlot $slotId removed: wrapping-key deletion confirmed; slot file zeroed and unlinked")
    }

    /**
     * Delete the wrapping key first and verify absence, then zero/unlink the
     * file and verify it is gone. Returns true only if all are confirmed.
     */
    private fun hardDelete(slotId: String): Boolean {
        val alias = alias(slotId)
        val file = fileFor(slotId)
        if (!KeystoreCrypto.deleteKey(alias)) {
            log("ERROR", "Keystore refused to delete wrapping key for slot $slotId; slot left intact for retry")
            return false
        }
        try {
            if (file.isFile) file.writeBytes(ByteArray(64))
        } catch (_: Exception) {
            // Best-effort overwrite; removal is verified below.
        }
        try {
            if (file.exists()) file.delete()
        } catch (_: Exception) {
        }
        if (file.exists()) {
            log("ERROR", "Wrapping key deletion confirmed for slot $slotId but slot file could not be unlinked; retry cleanup")
            return false
        }
        return true
    }

    private fun callbacks(slotId: String): Pair<(ByteArray) -> Unit, () -> Unit> {
        val alias = alias(slotId)
        val file = fileFor(slotId)
        val persist: (ByteArray) -> Unit = { blob ->
            val wrapped = KeystoreCrypto.wrap(alias, blob)
            writeAtomic(file, wrapped)
        }
        val onDestroy: () -> Unit = {
            if (!hardDelete(slotId)) {
                throw IllegalStateException("wrapping-key deletion could not be confirmed")
            }
            log("INFO", "KeySlot $slotId destroyed: Keystore wrapping-key deletion confirmed; slot file zeroed and unlinked; in-memory key wiped")
        }
        return persist to onDestroy
    }

    /** AtomicFile writes a temp file, fsyncs, and renames with a backup file. */
    private fun writeAtomic(file: File, bytes: ByteArray) {
        file.parentFile?.mkdirs()
        val atomic = AtomicFile(file)
        val out = atomic.startWrite()
        try {
            out.write(bytes)
            atomic.finishWrite(out)
        } catch (e: Exception) {
            atomic.failWrite(out)
            throw e
        }
    }

    private fun alias(slotId: String): String = "lethe.slot.$slotId"

    private fun fileFor(slotId: String): File = File(root, "$slotId.slot")

    private fun requireValidId(slotId: String) {
        require(idPattern.matches(slotId)) { "invalid slot id" }
    }
}
