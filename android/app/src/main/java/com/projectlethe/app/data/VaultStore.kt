package com.projectlethe.app.data

import android.content.Context
import android.util.AtomicFile
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.FileTransfer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Policy
import com.projectlethe.app.core.SignedEnvelope
import com.projectlethe.app.core.Transfer
import com.projectlethe.app.core.TransferStats
import com.projectlethe.app.core.enforcePolicy
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.wipe
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets

enum class PackageStatus(val label: String) {
    SEALED("Sealed"),
    PARTIALLY_VIEWED("Viewed"),
    DESTROYED("Key destroyed"),
    EXPIRED("Expired"),
    TAMPERED("Tampered"),
    ERROR("Error")
}

/**
 * Non-secret package metadata. Display fields are a cache; the signed PCCP
 * envelope on disk is the authoritative policy, and the sealed KeySlot is the
 * authoritative view counter / key-presence record.
 */
data class PackageMeta(
    val id: String,
    val displayName: String,
    val mimeType: String?,
    val encryptedFilename: String,
    val originalSize: Long,
    val ciphertextSize: Long,
    val chunkCount: Int,
    val manifestHex: String,
    val senderName: String,
    val receiverName: String,
    val senderDevicePubHex: String,
    val receiverDevicePubHex: String,
    val sessionIdHex: String,
    val createdAt: Long,
    val lastViewedAt: Long?,
    val viewsGranted: Long,
    val keyDestroyed: Boolean,
    val maxViews: Int,
    val expiresAt: Long?,
    val recipient: String,
    val destruction: String,
    val note: String
) {
    fun toJson(): String {
        val obj = JSONObject()
            .put("id", id)
            .put("display_name", displayName)
            .put("encrypted_filename", encryptedFilename)
            .put("original_size", originalSize)
            .put("ciphertext_size", ciphertextSize)
            .put("chunk_count", chunkCount)
            .put("manifest_hex", manifestHex)
            .put("sender_name", senderName)
            .put("receiver_name", receiverName)
            .put("sender_device_pub_hex", senderDevicePubHex)
            .put("receiver_device_pub_hex", receiverDevicePubHex)
            .put("session_id_hex", sessionIdHex)
            .put("created_at", createdAt)
            .put("views_granted", viewsGranted)
            .put("key_destroyed", keyDestroyed)
            .put("max_views", maxViews)
            .put("recipient", recipient)
            .put("destruction", destruction)
            .put("note", note)
        if (mimeType != null) obj.put("mime_type", mimeType) else obj.put("mime_type", JSONObject.NULL)
        if (lastViewedAt != null) obj.put("last_viewed_at", lastViewedAt) else obj.put("last_viewed_at", JSONObject.NULL)
        if (expiresAt != null) obj.put("expires_at", expiresAt) else obj.put("expires_at", JSONObject.NULL)
        return obj.toString(2)
    }

    companion object {
        fun fromJson(text: String): PackageMeta {
            val obj = JSONObject(text)
            return PackageMeta(
                id = obj.getString("id"),
                displayName = obj.getString("display_name"),
                mimeType = if (obj.isNull("mime_type")) null else obj.getString("mime_type"),
                encryptedFilename = obj.getString("encrypted_filename"),
                originalSize = obj.getLong("original_size"),
                ciphertextSize = obj.getLong("ciphertext_size"),
                chunkCount = obj.getInt("chunk_count"),
                manifestHex = obj.getString("manifest_hex"),
                senderName = obj.getString("sender_name"),
                receiverName = obj.getString("receiver_name"),
                senderDevicePubHex = obj.getString("sender_device_pub_hex"),
                receiverDevicePubHex = obj.getString("receiver_device_pub_hex"),
                sessionIdHex = obj.getString("session_id_hex"),
                createdAt = obj.getLong("created_at"),
                lastViewedAt = if (obj.isNull("last_viewed_at")) null else obj.getLong("last_viewed_at"),
                viewsGranted = obj.getLong("views_granted"),
                keyDestroyed = obj.getBoolean("key_destroyed"),
                maxViews = obj.getInt("max_views"),
                expiresAt = if (obj.isNull("expires_at")) null else obj.getLong("expires_at"),
                recipient = obj.getString("recipient"),
                destruction = obj.getString("destruction"),
                note = obj.getString("note")
            )
        }
    }
}

data class PackageSummary(
    val meta: PackageMeta,
    val envelope: SignedEnvelope?,
    val slot: SlotInfo?,
    val status: PackageStatus,
    val error: String? = null
)

data class CreatePackageInput(
    val packageId: String,
    val sourceFile: File,
    val displayName: String,
    val mimeType: String?,
    val originalSize: Long,
    val senderName: String,
    val receiverName: String,
    val senderIdentity: Ed25519Signer,
    val senderDevicePub: ByteArray,
    val receiverDevicePub: ByteArray,
    val sessionId: ByteArray,
    val key: ByteArray,
    val policy: Policy,
    val createdAt: Long
)

data class CreatedPackage(
    val meta: PackageMeta,
    val envelope: SignedEnvelope,
    val sealStats: TransferStats,
    val verifyStats: TransferStats,
    val plaintextSha256Hex: String
)

data class ViewOutcome(
    val meta: PackageMeta,
    val envelope: SignedEnvelope,
    val openedFile: String?,
    val previewText: String?,
    val stats: TransferStats,
    val viewsRemaining: Long,
    val maxViews: Long,
    val keyDestroyed: Boolean,
    val deletionConfirmed: Boolean = true,
    val deletionError: String? = null,
    val lastViewedAt: Long
)

/**
 * The on-device vault and app-level integration around PCCP + KeySlot.
 *
 * Integration hardening over the Python v1 reference (no wire-format change):
 *  - envelope.sender_pub must equal the device key that Tap1/Tap2 authenticated
 *    during the handshake (stored on the package as senderDevicePub);
 *  - the signed integrity hash must equal the ciphertext manifest the flight
 *    layer verifies before decrypting;
 *  - plaintext is written to a temp file, verified, then atomically renamed;
 *  - after the final permitted view the app eagerly destroys the slot; a
 *    launch/listing reconciliation also destroys spent or expired slots.
 */
class VaultStore(
    context: Context,
    private val slotStore: SealedKeySlotStore,
    private val log: (String, String) -> Unit = { _, _ -> },
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L }
) {
    private val root = File(context.noBackupFilesDir, "packages")
    private val openedRoot = File(context.cacheDir, "opened")
    private val cacheDir = context.cacheDir
    private val idPattern = Regex("^[A-Za-z0-9._-]{1,80}$")

    // --------------------------------------------------------------- create
    fun createPackage(input: CreatePackageInput, progress: ((String) -> Unit)? = null): CreatedPackage {
        requireValidId(input.packageId)
        if (input.key.size != Crypto.AES_KEY_BYTES) {
            throw LetheException.StorageError("AES key must be 32 bytes")
        }
        val dir = dirFor(input.packageId)
        if (dir.exists()) throw LetheException.StorageError("package id already exists")
        val safeName = safeDisplayName(input.displayName)
        val encryptedFilename = safeFileName(safeName) + ".enc"
        var verifyDir: File? = null
        try {
            dir.mkdirs()
            val payload = File(dir, PAYLOAD_FILE)
            val stats = FileTransfer.sealFile(input.key, input.sourceFile, payload)
            progress?.invoke("sealed")

            // Phase 7 dry run: verify the manifest and every GCM tag by opening
            // the sealed flight with the peer-derived key, then compare the
            // recovered plaintext hash with the source. This is the same path
            // the vault exercises on a real permitted view.
            verifyDir = File(cacheDir, "lethe-verify/${input.packageId}")
            verifyDir.deleteRecursively()
            verifyDir.mkdirs()
            val verifyFile = File(verifyDir, "roundtrip.bin")
            val verifyStats = FileTransfer.openFile(
                key = input.key,
                ciphertext = payload,
                destination = verifyFile,
                expectedManifestHex = stats.manifestHex
            )
            val sourceHash = Transfer.sha256Hex(input.sourceFile)
            val recoveredHash = Transfer.sha256Hex(verifyFile)
            verifyDir.deleteRecursively()
            verifyDir = null
            if (sourceHash != recoveredHash) {
                throw LetheException.TransferError("round-trip verification mismatch -- package rejected")
            }
            progress?.invoke("verified")

            val envelope = SignedEnvelope.sealFromManifest(
                filename = encryptedFilename,
                policy = input.policy,
                manifestHex = stats.manifestHex,
                sender = input.senderIdentity
            )
            writeTextAtomic(File(dir, ENVELOPE_FILE), envelope.toPrettyJson())
            slotStore.create(
                slotId = input.packageId,
                key = input.key,
                maxViews = input.policy.maxViews.toLong(),
                expiresAt = input.policy.expiresAt,
                created = input.createdAt
            )
            progress?.invoke("slot")
            val meta = PackageMeta(
                id = input.packageId,
                displayName = safeName,
                mimeType = input.mimeType,
                encryptedFilename = encryptedFilename,
                originalSize = input.originalSize.takeIf { it >= 0 } ?: stats.plaintextBytes,
                ciphertextSize = stats.ciphertextBytes,
                chunkCount = stats.chunkCount,
                manifestHex = stats.manifestHex,
                senderName = input.senderName,
                receiverName = input.receiverName,
                senderDevicePubHex = input.senderDevicePub.toHex(),
                receiverDevicePubHex = input.receiverDevicePub.toHex(),
                sessionIdHex = input.sessionId.toHex(),
                createdAt = input.createdAt,
                lastViewedAt = null,
                viewsGranted = 0,
                keyDestroyed = false,
                maxViews = input.policy.maxViews,
                expiresAt = input.policy.expiresAt,
                recipient = input.policy.recipient,
                destruction = input.policy.destruction,
                note = input.policy.note
            )
            writeMeta(meta)
            log("INFO", "Package ${input.packageId} sealed: ${safeName}, ${stats.plaintextBytes} B -> ${stats.ciphertextBytes} B in ${stats.chunkCount} AES-256-GCM frames; manifest ${stats.manifestHex.take(16)}…; KeySlot created")
            return CreatedPackage(meta, envelope, stats, verifyStats, recoveredHash)
        } catch (e: Exception) {
            verifyDir?.deleteRecursively()
            // Cleanup must not mask the original failure if Keystore is also unhappy.
            runCatching { slotStore.deleteSlot(input.packageId) }.onFailure {
                log("ERROR", "Package creation failed and slot cleanup could not be confirmed; an orphan wrapped slot/alias may remain for ${input.packageId}: ${it.message}")
            }
            dir.deleteRecursively()
            throw if (e is LetheException) e else LetheException.StorageError("could not seal package: ${e.message}", e)
        }
    }

    // ---------------------------------------------------------------- list
    fun listPackages(now: Long = clock()): List<PackageSummary> {
        root.mkdirs()
        val dirs = root.listFiles()?.filter { it.isDirectory && File(it, META_FILE).isFile } ?: emptyList()
        return dirs.mapNotNull { dir ->
            try {
                summarize(dir, now)
            } catch (e: Exception) {
                null
            }
        }.sortedByDescending { it.meta.createdAt }
    }

    private fun summarize(dir: File, now: Long): PackageSummary {
        var meta = readMeta(dir)
        val envelope = try {
            readEnvelope(dir)
        } catch (_: Exception) {
            null
        }

        // Reconcile slot state (authoritative) and eagerly clean spent/expired
        // slots. A cleanup failure is surfaced as ERROR, never hidden and never
        // converted into a false "key destroyed" state.
        var maintenanceError: String? = null
        try {
            val before = slotStore.inspect(meta.id)
            when (before.state) {
                SlotState.AVAILABLE -> {
                    if (!slotStore.destroyIfConsumed(meta.id, now)) {
                        maintenanceError = "slot cleanup could not be confirmed; the wrapping key may still exist"
                    }
                }
                SlotState.ERROR -> maintenanceError = before.error ?: "slot state unavailable"
                SlotState.DESTROYED -> Unit
            }
        } catch (e: Exception) {
            maintenanceError = e.message ?: "slot reconciliation failed"
        }
        val slot = slotStore.inspect(meta.id)
        var updated = meta
        if (slot.state == SlotState.AVAILABLE) {
            if (updated.viewsGranted != slot.views) updated = updated.copy(viewsGranted = slot.views)
            if (updated.keyDestroyed == slot.live) updated = updated.copy(keyDestroyed = !slot.live)
        } else if (slot.state == SlotState.DESTROYED && !updated.keyDestroyed) {
            updated = updated.copy(keyDestroyed = true)
        }
        if (updated != meta) {
            meta = updated
            try {
                writeMeta(meta)
            } catch (e: Exception) {
                maintenanceError = maintenanceError ?: "could not update package metadata: ${e.message}"
            }
        }

        val effectiveExpiry = envelope?.policy?.expiresAt ?: meta.expiresAt
        var status: PackageStatus
        var error: String? = null
        when {
            envelope == null -> {
                status = PackageStatus.ERROR
                error = "signed envelope missing or unreadable"
            }
            !envelope.verifySignature() -> {
                status = PackageStatus.TAMPERED
                error = "PCCP envelope signature invalid"
            }
            envelope.policy.maxViews < 1 -> {
                status = PackageStatus.ERROR
                error = "invalid view policy"
            }
            else -> {
                // M7: list status must not call a payload "Sealed" unless the
                // envelope is peer-bound, the signed hash matches metadata, and
                // the ciphertext on disk still hashes to that manifest.
                val peerKey = try {
                    meta.senderDevicePubHex.hexToBytes()
                } catch (_: Exception) {
                    null
                }
                val peerOk = peerKey != null && envelope.senderPub.contentEquals(peerKey)
                val integrityOk = envelope.checkIntegrityHash(meta.manifestHex)
                val payload = File(dir, PAYLOAD_FILE)
                val payloadHash = try {
                    if (payload.isFile) Transfer.sha256Hex(payload) else null
                } catch (_: Exception) {
                    null
                }
                val payloadOk = payloadHash != null && payloadHash.equals(meta.manifestHex, ignoreCase = true)
                status = when {
                    !peerOk -> PackageStatus.TAMPERED
                    !integrityOk -> PackageStatus.TAMPERED
                    !payloadOk -> PackageStatus.TAMPERED
                    maintenanceError != null -> PackageStatus.ERROR
                    slot.state == SlotState.ERROR -> PackageStatus.ERROR
                    slot.state == SlotState.AVAILABLE && slot.live -> {
                        when {
                            effectiveExpiry != null && now > effectiveExpiry -> PackageStatus.EXPIRED
                            slot.views > 0 -> PackageStatus.PARTIALLY_VIEWED
                            else -> PackageStatus.SEALED
                        }
                    }
                    effectiveExpiry != null && now > effectiveExpiry -> PackageStatus.EXPIRED
                    else -> PackageStatus.DESTROYED
                }
                error = when {
                    !peerOk -> "envelope sender is not the pinned handshake peer"
                    !integrityOk -> "signed integrity hash does not match the package manifest"
                    !payloadOk -> "ciphertext is missing or does not match the signed manifest"
                    maintenanceError != null -> maintenanceError
                    slot.state == SlotState.ERROR -> slot.error ?: "slot state unavailable"
                    else -> null
                }
            }
        }
        return PackageSummary(
            meta = meta,
            envelope = envelope,
            slot = slot,
            status = status,
            error = error
        )
    }

    // ---------------------------------------------------------------- view
    /**
     * Enforce policy, consume one view, verify + decrypt the payload, and
     * eagerly destroy the slot when the final permitted view was delivered.
     * Throws LetheException.* with precise policy/access/transfer messages.
     */
    fun viewPackage(packageId: String, viewerId: String? = null, now: Long = clock()): ViewOutcome {
        requireValidId(packageId)
        val dir = dirFor(packageId)
        if (!dir.isDirectory) throw LetheException.StorageError("package not found")
        val meta = readMeta(dir)
        val envelope = readEnvelope(dir)
        val viewer = viewerId ?: meta.receiverName

        // Verify the PCCP signature BEFORE using any policy value to destroy a
        // slot. A tampered/unsigned expiry timestamp must never be able to
        // trigger key deletion.
        if (!envelope.verifySignature()) {
            throw LetheException.PolicyError("envelope signature invalid -- policy tampered")
        }

        // Bind the envelope's self-asserted sender_pub to the handshake-peer
        // record and check the signed hash BEFORE any destructive cleanup. A
        // validly signed envelope from a non-peer key must not be able to
        // trigger slot/key deletion.
        val peerKey = try {
            meta.senderDevicePubHex.hexToBytes()
        } catch (_: Exception) {
            throw LetheException.PolicyError("package sender key is malformed")
        }
        if (!envelope.senderPub.contentEquals(peerKey)) {
            throw LetheException.PolicyError("envelope sender is not the authenticated handshake peer")
        }
        if (!envelope.checkIntegrityHash(meta.manifestHex)) {
            throw LetheException.PolicyError("signed integrity hash does not match the package manifest")
        }

        // Expired *signed* policy: attempt to destroy the key slot even if the
        // caller never listed the vault first. No key is released; enforcePolicy
        // below still throws the policy error. Record destruction only when the
        // slot store confirms it.
        val policyExpiry = envelope.policy.expiresAt
        if (policyExpiry != null && now > policyExpiry) {
            val confirmed = try {
                slotStore.destroyForPolicyExpiry(packageId)
            } catch (e: Exception) {
                log("ERROR", "Expired package $packageId: slot cleanup failed and was left for retry: ${e.message}")
                false
            }
            if (confirmed) {
                markSlotGone(meta)
            } else {
                log("ERROR", "Expired package $packageId: key destruction could not be confirmed; not marking it destroyed")
            }
        }

        // 1. Signed envelope gate (signature, expiry, recipient, view-limit sanity).
        enforcePolicy(envelope, viewer, now)

        // 2. Load the authoritative slot and consume a view before releasing a key.
        val slot = try {
            slotStore.loadSlot(packageId, clock = { now })
        } catch (e: LetheException.AccessError) {
            markSlotGone(meta)
            log("WARN", "Access denied for $packageId: ${e.message}")
            throw e
        }
        val key: ByteArray
        try {
            key = slot.tryView(now)
        } catch (e: LetheException.AccessError) {
            markSlotState(meta, slot)
            log("WARN", "Access denied for $packageId: ${e.message}")
            throw e
        }

        // 5. Verify manifest -> decrypt to temp -> atomically rename.
        val openedDir = File(openedRoot, packageId)
        openedDir.deleteRecursively()
        openedDir.mkdirs()
        val openedFile = File(openedDir, safeOutputName(meta.displayName))
        try {
            val stats = FileTransfer.openFile(
                key = key,
                ciphertext = File(dir, PAYLOAD_FILE),
                destination = openedFile,
                expectedManifestHex = meta.manifestHex
            )
            wipe(key)
            val deletionConfirmed = slot.destroyIfConsumed(now)
            val deletionError = if (deletionConfirmed) null else
                "Keystore wrapping-key deletion could not be confirmed; erasure is NOT complete. The slot was left for retry."
            val newMeta = meta.copy(
                viewsGranted = slot.views,
                keyDestroyed = deletionConfirmed && !slot.live,
                lastViewedAt = now
            )
            writeMeta(newMeta)
            if (deletionConfirmed) {
                log(
                    "INFO",
                    "Package $packageId view ${slot.views}/${slot.maxViews} delivered; " +
                        if (slot.live) "slot still live" else "key destruction confirmed immediately, wrapped slot removed"
                )
            } else {
                log("ERROR", "Package $packageId view delivered, but key destruction was NOT confirmed; erasure must not be claimed. ${deletionError}")
            }
            return ViewOutcome(
                meta = newMeta,
                envelope = envelope,
                openedFile = openedFile.absolutePath,
                previewText = previewTextOrNull(openedFile, newMeta.mimeType, stats.plaintextBytes),
                stats = stats,
                viewsRemaining = slot.viewsRemaining,
                maxViews = slot.maxViews,
                keyDestroyed = deletionConfirmed && !slot.live,
                deletionConfirmed = deletionConfirmed,
                deletionError = deletionError,
                lastViewedAt = now
            )
        } catch (e: Exception) {
            wipe(key)
            val confirmed = slot.destroyIfConsumed(now)
            writeMeta(meta.copy(viewsGranted = slot.views, keyDestroyed = confirmed && !slot.live))
            openedDir.deleteRecursively()
            log("WARN", "Package $packageId view failed after key consumption: ${e.message}")
            throw e
        }
    }

    private fun markSlotGone(meta: PackageMeta) {
        try {
            if (!meta.keyDestroyed) writeMeta(meta.copy(keyDestroyed = true))
        } catch (_: Exception) {
        }
    }

    private fun markSlotState(meta: PackageMeta, slot: com.projectlethe.app.core.KeySlot) {
        try {
            writeMeta(meta.copy(viewsGranted = slot.views, keyDestroyed = !slot.live))
        } catch (_: Exception) {
        }
    }

    // -------------------------------------------------------------- delete
    fun deletePackage(packageId: String) {
        if (!idPattern.matches(packageId)) return
        slotStore.deleteSlot(packageId)
        dirFor(packageId).deleteRecursively()
        clearOpenedCache()
        log("INFO", "Package $packageId deleted (ciphertext, envelope, slot and cache copies removed)")
    }

    fun clearAllPackages() {
        root.listFiles()?.filter { it.isDirectory }?.forEach { dir ->
            val id = dir.name
            if (idPattern.matches(id)) {
                slotStore.deleteSlot(id)
            }
            dir.deleteRecursively()
        }
        clearOpenedCache()
        log("WARN", "Vault cleared: all packages, wrapped slots and opened-file cache copies removed")
    }

    /** Clear decrypted cache copies from previous sessions at app start. */
    fun clearOpenedCache() {
        openedRoot.deleteRecursively()
        File(cacheDir, "stage").deleteRecursively()
        File(cacheDir, "lethe-verify").deleteRecursively()
        File(cacheDir, "transfer-verify").deleteRecursively()
    }

    fun readEnvelope(packageId: String): SignedEnvelope = readEnvelope(dirFor(packageId))

    /**
     * Receiver-side package ingestion for a real two-phone session.
     *
     * The ciphertext arrived over the peer link and has already had its
     * manifest checked against the signed envelope and its sender key pinned
     * to the physical ring read over NFC. This stores it as a normal vault
     * package with a fresh local KeySlot (wrapped under a per-package
     * AndroidKeyStore key). It does NOT decrypt: the receiver must later open
     * the package through viewPackage(), which enforces recipient, expiry and
     * view budget, verifies every GCM tag, and destroys the key on the final
     * permitted view.
     */
    fun ingestReceivedPackage(
        packageId: String,
        displayName: String,
        mimeType: String?,
        originalSize: Long,
        chunkCount: Int,
        encryptedCiphertext: File,
        envelope: SignedEnvelope,
        senderName: String,
        receiverName: String,
        senderDevicePub: ByteArray,
        receiverDevicePub: ByteArray,
        sessionId: ByteArray,
        manifestHex: String,
        aesKey: ByteArray,
        now: Long = clock()
    ): PackageMeta {
        requireValidId(packageId)
        if (!envelope.verifySignature()) throw LetheException.PolicyError("PCCP envelope signature invalid")
        if (!envelope.checkIntegrityHash(manifestHex)) throw LetheException.PolicyError("signed integrity hash does not match manifest")
        if (!envelope.senderPub.contentEquals(senderDevicePub)) throw LetheException.PolicyError("envelope sender is not the pinned peer key")
        val actual = Transfer.sha256Hex(encryptedCiphertext)
        if (!actual.equals(manifestHex, ignoreCase = true)) throw LetheException.TransferError("ciphertext manifest mismatch")
        val dir = dirFor(packageId)
        if (dir.exists()) throw LetheException.StorageError("package id already exists")
        val safeName = safeDisplayName(displayName)
        val encryptedFilename = safeFileName(safeName) + ".enc"
        try {
            dir.mkdirs()
            val payload = File(dir, PAYLOAD_FILE)
            // Copy, never move: a transient failure after this point must leave
            // the staged ciphertext available for a retry. The caller deletes
            // the staging copy only after ingest returns successfully.
            java.nio.file.Files.copy(
                encryptedCiphertext.toPath(), payload.toPath(),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING
            )
            writeTextAtomic(File(dir, ENVELOPE_FILE), envelope.toPrettyJson())
            writeTextAtomic(File(payload.path + ".sha"), manifestHex)
            slotStore.create(
                slotId = packageId,
                key = aesKey,
                maxViews = envelope.policy.maxViews.toLong(),
                expiresAt = envelope.policy.expiresAt,
                created = now
            )
            val meta = PackageMeta(
                id = packageId,
                displayName = safeName,
                mimeType = mimeType,
                encryptedFilename = encryptedFilename,
                originalSize = originalSize,
                ciphertextSize = payload.length(),
                chunkCount = chunkCount,
                manifestHex = manifestHex,
                senderName = senderName,
                receiverName = receiverName,
                senderDevicePubHex = senderDevicePub.toHex(),
                receiverDevicePubHex = receiverDevicePub.toHex(),
                sessionIdHex = sessionId.toHex(),
                createdAt = now,
                lastViewedAt = null,
                viewsGranted = 0,
                keyDestroyed = false,
                maxViews = envelope.policy.maxViews,
                expiresAt = envelope.policy.expiresAt,
                recipient = envelope.policy.recipient,
                destruction = envelope.policy.destruction,
                note = envelope.policy.note
            )
            writeMeta(meta)
            log("INFO", "Received package stored: ${safeName} (${payload.length()} B ciphertext, ${envelope.policy.maxViews} view(s), recipient ${envelope.policy.recipient}); local wrapped KeySlot created")
            return meta
        } catch (e: Exception) {
            runCatching { slotStore.deleteSlot(packageId) }
            dir.deleteRecursively()
            throw if (e is LetheException) e else LetheException.StorageError("could not store received package: ${e.message}", e)
        }
    }

    fun readMeta(packageId: String): PackageMeta = readMeta(dirFor(packageId))

    fun envelopeFile(packageId: String): File = File(dirFor(packageId), ENVELOPE_FILE)

    fun payloadFile(packageId: String): File = File(dirFor(packageId), PAYLOAD_FILE)

    fun metaFile(packageId: String): File = File(dirFor(packageId), META_FILE)

    fun openCacheDir(): File = openedRoot

    // ------------------------------------------------------------- helpers
    private fun readEnvelope(dir: File): SignedEnvelope {
        val file = File(dir, ENVELOPE_FILE)
        if (!file.isFile) throw LetheException.StorageError("signed envelope is missing")
        return SignedEnvelope.fromJson(file.readText(StandardCharsets.UTF_8))
    }

    private fun readMeta(dir: File): PackageMeta {
        val file = File(dir, META_FILE)
        if (!file.isFile) throw LetheException.StorageError("package metadata is missing")
        return PackageMeta.fromJson(file.readText(StandardCharsets.UTF_8))
    }

    private fun writeMeta(meta: PackageMeta) {
        writeTextAtomic(File(dirFor(meta.id), META_FILE), meta.toJson())
    }

    private fun writeTextAtomic(file: File, text: String) {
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

    private fun previewTextOrNull(file: File, mimeType: String?, plaintextBytes: Long): String? {
        if (plaintextBytes > 256L * 1024) return null
        if (mimeType != null && !mimeType.startsWith("text/") && mimeType != "application/json") return null
        return try {
            val bytes = file.readBytes()
            val text = String(bytes, StandardCharsets.UTF_8)
            val bad = text.count { it == '\uFFFD' || (it.code < 0x20 && it != '\n' && it != '\r' && it != '\t') }
            if (bad > 0) null else text
        } catch (_: Exception) {
            null
        }
    }

    private fun dirFor(packageId: String): File = File(root, packageId)

    private fun requireValidId(packageId: String) {
        require(idPattern.matches(packageId)) { "invalid package id" }
    }

    private fun safeDisplayName(name: String): String =
        name.trim().replace(Regex("[\\p{Cntrl}]"), "").take(96).ifBlank { "lethe-file" }

    private fun safeFileName(name: String): String =
        name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80).ifBlank { "package" }

    private fun safeOutputName(name: String): String =
        name.substringAfterLast('/').substringAfterLast('\\').replace(Regex("[\\p{Cntrl}]"), "").take(100).ifBlank { "lethe-view.bin" }

    companion object {
        const val PAYLOAD_FILE = "payload.enc"
        const val ENVELOPE_FILE = "envelope.json"
        const val META_FILE = "meta.json"
    }
}
