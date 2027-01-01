package com.projectlethe.app.data

import android.content.Context
import android.util.AtomicFile
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.wipe
import com.projectlethe.app.core.v2.EnvelopeV2
import com.projectlethe.app.core.v2.FlightV2Stats
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.link.ReceivedPackageV2
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/**
 * Non-secret v2 package metadata. Display fields are a cache; the signed PCCP
 * v2 envelope on disk is the authoritative policy, and the sealed KeySlot is
 * the authoritative view counter / key-presence record.
 */
data class PackageMetaV2(
    val id: String,
    val displayName: String,
    val mimeType: String?,
    val encryptedFilename: String,
    val originalSize: Long,
    val ciphertextSize: Long,
    val chunkCount: Int,
    /** Ciphertext SHA-256 digest hex (v2 envelope integrity hash value). */
    val manifestHex: String,
    /** Signed v2 manifest HMAC hex (cannot be recomputed without manifestKey). */
    val manifestMacHex: String,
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
    val notBefore: Long? = null,
    val recipient: String,
    val recipientPub: String,
    val destruction: String,
    val note: String,
    val isDecoy: Boolean = false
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
            .put("manifest_mac_hex", manifestMacHex)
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
            .put("recipient_pub", recipientPub)
            .put("destruction", destruction)
            .put("note", note)
            .put("is_decoy", isDecoy)
        if (mimeType != null) obj.put("mime_type", mimeType) else obj.put("mime_type", JSONObject.NULL)
        if (lastViewedAt != null) obj.put("last_viewed_at", lastViewedAt) else obj.put("last_viewed_at", JSONObject.NULL)
        if (expiresAt != null) obj.put("expires_at", expiresAt) else obj.put("expires_at", JSONObject.NULL)
        if (notBefore != null) obj.put("not_before", notBefore) else obj.put("not_before", JSONObject.NULL)
        return obj.toString(2)
    }

    companion object {
        fun fromJson(text: String): PackageMetaV2 {
            val obj = JSONObject(text)
            return PackageMetaV2(
                id = obj.getString("id"),
                displayName = obj.getString("display_name"),
                mimeType = if (obj.isNull("mime_type")) null else obj.getString("mime_type"),
                encryptedFilename = obj.getString("encrypted_filename"),
                originalSize = obj.getLong("original_size"),
                ciphertextSize = obj.getLong("ciphertext_size"),
                chunkCount = obj.getInt("chunk_count"),
                manifestHex = obj.getString("manifest_hex"),
                manifestMacHex = obj.getString("manifest_mac_hex"),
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
                notBefore = if (obj.isNull("not_before")) null else obj.getLong("not_before"),
                recipient = obj.getString("recipient"),
                recipientPub = obj.getString("recipient_pub"),
                destruction = obj.getString("destruction"),
                note = obj.getString("note"),
                isDecoy = obj.optBoolean("is_decoy", false)
            )
        }
    }
}

data class PackageSummaryV2(
    val meta: PackageMetaV2,
    val envelope: EnvelopeV2?,
    val slot: SlotInfo,
    val status: PackageStatus,
    val error: String? = null
)

data class CreatePackageInputV2(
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
    val masterKey: ByteArray,
    val manifestKey: ByteArray,
    val policy: PolicyV2,
    val policies: List<PolicyV2> = emptyList(),
    val createdAt: Long
)

data class CreatedPackageV2(
    val meta: PackageMetaV2,
    val envelope: EnvelopeV2,
    val sealStats: FlightV2Stats,
    val verifyStats: FlightV2Stats,
    val plaintextSha256Hex: String
)

data class ViewOutcomeV2(
    val meta: PackageMetaV2,
    val envelope: EnvelopeV2,
    val openedFile: String?,
    val previewText: String?,
    val stats: FlightV2Stats,
    val viewsRemaining: Long,
    val maxViews: Long,
    val keyDestroyed: Boolean,
    val deletionConfirmed: Boolean = true,
    val deletionError: String? = null,
    val lastViewedAt: Long
)

/**
 * On-device LETHE v2 vault and app-level integration around PCCP v2 + v2
 * KeySlot/FSKE transfer.
 *
 * Integration hardening:
 *  - envelope.sender_pub must equal the device key authenticated during the
 *    handshake (stored on the package as senderDevicePubHex);
 *  - the signed integrity hash, session id and manifest MAC must match the
 *    package metadata; the ciphertext on disk must hash to that manifest;
 *  - the signed v2 policy is enforced (signature, session binding, recipient
 *    pubkey binding, time-lock not_before, expiry, destruction mode, views);
 *  - plaintext is written to a temp file, verified, then atomically renamed;
 *  - after the final permitted view the app eagerly destroys the slot; a
 *    launch/listing reconciliation also destroys spent or expired slots.
 *  - CoRDe support: a single designated decoy package (enforced by
 *    markDecoy) survives destroyAllExceptDecoy(decoyId); every other key,
 *    including wrongly flagged and orphan slots, is destroyed.
 */
class VaultStoreV2(
    context: Context,
    private val slotStore: SealedKeySlotStore,
    private val log: (String, String) -> Unit = { _, _ -> },
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L }
) {
    private val root = File(context.noBackupFilesDir, "packages")
    private val slotsRoot = File(context.noBackupFilesDir, "slots")
    private val openedRoot = File(context.cacheDir, "opened")
    private val cacheDir = context.cacheDir
    private val idPattern = Regex("^[A-Za-z0-9._-]{1,80}$")

    // --------------------------------------------------------------- create
    fun createPackage(input: CreatePackageInputV2, progress: ((String) -> Unit)? = null): CreatedPackageV2 {
        requireValidId(input.packageId)
        if (input.masterKey.size != V2.KEY_BYTES) {
            throw LetheException.StorageError("masterKey must be 32 bytes")
        }
        if (input.manifestKey.size != V2.KEY_BYTES) {
            throw LetheException.StorageError("manifestKey must be 32 bytes")
        }
        if (input.sessionId.size != V2.SESSION_ID_BYTES) {
            throw LetheException.StorageError("session id must be 16 bytes")
        }
        // v2 key schedule: manifestKey = HKDF-SHA256(masterKey, salt=sessionId,
        // info="LETHE:v2:manifest"). Only masterKey is stored in the KeySlot, so
        // the manifest key must be derivable from it at view time — reject any
        // caller-supplied key that breaks that invariant.
        val derivedManifestKey = Crypto.hkdfSha256(
            input.masterKey,
            input.sessionId,
            V2.MANIFEST_BYTES,
            V2.KEY_BYTES
        )
        if (!constantTimeEquals(derivedManifestKey, input.manifestKey)) {
            wipe(derivedManifestKey)
            throw LetheException.StorageError("manifestKey does not match HKDF(masterKey, sessionId)")
        }
        wipe(derivedManifestKey)
        if (!input.senderDevicePub.contentEquals(input.senderIdentity.publicKey)) {
            throw LetheException.PolicyError("senderDevicePub must match the signing identity public key")
        }
        if (input.policy.maxViews < 1) {
            throw LetheException.PolicyError("policy.max_views must be >= 1")
        }
        val dir = dirFor(input.packageId)
        if (dir.exists()) throw LetheException.StorageError("package id already exists")
        val safeName = safeDisplayName(input.displayName)
        val encryptedFilename = safeName + ".enc"
        var verifyDir: File? = null
        try {
            dir.mkdirs()
            val payload = File(dir, PAYLOAD_FILE)
            val policyDigest = PccpV2.policyDigest(input.policy, input.policies)
            val stats = TransferV2.sealFile(
                masterKey = input.masterKey,
                manifestKey = input.manifestKey,
                sessionId = input.sessionId,
                filename = encryptedFilename,
                senderPub = input.senderDevicePub,
                receiverPub = input.receiverDevicePub,
                policyDigest = policyDigest,
                source = input.sourceFile,
                destination = payload
            )
            progress?.invoke("sealed")

            // Dry run: verify manifest MAC, every FSKE key derivation, AAD and
            // GCM tag by opening the sealed flight into the cache temp dir and
            // comparing the recovered plaintext hash with the source.
            verifyDir = File(cacheDir, "lethe-verify/${input.packageId}")
            verifyDir.deleteRecursively()
            verifyDir.mkdirs()
            val verifyFile = File(verifyDir, "roundtrip.bin")
            val verifyStats = TransferV2.openFile(
                masterKey = input.masterKey,
                manifestKey = input.manifestKey,
                sessionId = input.sessionId,
                filename = encryptedFilename,
                senderPub = input.senderDevicePub,
                receiverPub = input.receiverDevicePub,
                policyDigest = policyDigest,
                ciphertext = payload,
                destination = verifyFile,
                expectedCiphertextSize = stats.ciphertextBytes,
                expectedChunkCount = stats.chunkCount,
                expectedCiphertextDigest = stats.ciphertextDigest,
                expectedManifestMacHex = stats.manifestMacHex
            )
            val sourceHash = sha256FileHex(input.sourceFile)
            val recoveredHash = sha256FileHex(verifyFile)
            verifyDir.deleteRecursively()
            verifyDir = null
            if (sourceHash != recoveredHash) {
                throw LetheException.TransferError("round-trip verification mismatch -- package rejected")
            }
            progress?.invoke("verified")

            val envelope = PccpV2.seal(
                filename = encryptedFilename,
                policy = input.policy,
                policies = input.policies,
                sender = input.senderIdentity,
                sessionId = input.sessionId,
                ciphertextDigest = stats.ciphertextDigest,
                ciphertextSize = stats.ciphertextBytes,
                chunkCount = stats.chunkCount,
                manifestMac = stats.manifestMacHex
            )
            writeTextAtomic(
                File(dir, ENVELOPE_FILE),
                JSONObject(envelope.toJson()).toString(2)
            )
            writeTextAtomic(File(payload.path + ".sha"), stats.ciphertextDigestHex)
            slotStore.create(
                slotId = input.packageId,
                key = input.masterKey,
                maxViews = input.policy.maxViews.toLong(),
                expiresAt = input.policy.expiresAt,
                created = input.createdAt
            )
            progress?.invoke("slot")
            val meta = PackageMetaV2(
                id = input.packageId,
                displayName = safeName,
                mimeType = input.mimeType,
                encryptedFilename = encryptedFilename,
                originalSize = input.originalSize.takeIf { it >= 0 } ?: stats.plaintextBytes,
                ciphertextSize = stats.ciphertextBytes,
                chunkCount = stats.chunkCount,
                manifestHex = stats.ciphertextDigestHex,
                manifestMacHex = stats.manifestMacHex,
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
                notBefore = input.policy.notBefore,
                recipient = input.policy.recipient,
                recipientPub = input.policy.recipientPub,
                destruction = input.policy.destruction,
                note = input.policy.note,
                isDecoy = false
            )
            writeMeta(meta)
            log(
                "INFO",
                "v2 package ${input.packageId} sealed: ${safeName}, ${stats.plaintextBytes} B -> ${stats.ciphertextBytes} B in ${stats.chunkCount} v2 frames; digest ${stats.ciphertextDigestHex.take(16)}…; manifest MAC ${stats.manifestMacHex.take(16)}…; KeySlot created"
            )
            return CreatedPackageV2(meta, envelope, stats, verifyStats, recoveredHash)
        } catch (e: Exception) {
            verifyDir?.deleteRecursively()
            runCatching { slotStore.deleteSlot(input.packageId) }.onFailure {
                log(
                    "ERROR",
                    "v2 package creation failed and slot cleanup could not be confirmed; an orphan wrapped slot/alias may remain for ${input.packageId}: ${it.message}"
                )
            }
            dir.deleteRecursively()
            throw if (e is LetheException) e else LetheException.StorageError("could not seal package: ${e.message}", e)
        }
    }

    // ---------------------------------------------------------------- list
    fun listPackages(now: Long = clock()): List<PackageSummaryV2> {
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

    private fun summarize(dir: File, now: Long): PackageSummaryV2 {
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
                    var confirmed = slotStore.destroyIfConsumed(meta.id, now)
                    if (confirmed && envelope != null && envelope.verifySignature()) {
                        val policyExpiry = envelope.policy.expiresAt
                        if (policyExpiry != null && now > policyExpiry) {
                            confirmed = slotStore.destroyForPolicyExpiry(meta.id)
                        }
                    }
                    if (!confirmed) {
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
                val peerKey = try {
                    meta.senderDevicePubHex.hexToBytes()
                } catch (_: Exception) {
                    null
                }
                val peerOk = peerKey != null && envelope.senderPub.contentEquals(peerKey)
                val integrityOk = envelope.checkIntegrityHash(meta.manifestHex)
                val sessionOk = try {
                    meta.sessionIdHex.hexToBytes().contentEquals(envelope.sessionId)
                } catch (_: Exception) {
                    false
                }
                val manifestMacOk = constantTimeEquals(
                    meta.manifestMacHex.toByteArray(StandardCharsets.US_ASCII),
                    envelope.manifestMac.toByteArray(StandardCharsets.US_ASCII)
                )
                val payload = File(dir, PAYLOAD_FILE)
                val payloadHash = try {
                    if (payload.isFile) sha256FileHex(payload) else null
                } catch (_: Exception) {
                    null
                }
                val payloadOk = payloadHash != null &&
                    payloadHash.equals(meta.manifestHex, ignoreCase = true)
                status = when {
                    !peerOk -> PackageStatus.TAMPERED
                    !integrityOk -> PackageStatus.TAMPERED
                    !sessionOk -> PackageStatus.TAMPERED
                    !manifestMacOk -> PackageStatus.TAMPERED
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
                    !sessionOk -> "package metadata session does not match the signed envelope"
                    !manifestMacOk -> "package metadata manifest MAC does not match the signed envelope"
                    !payloadOk -> "ciphertext is missing or does not match the signed manifest"
                    maintenanceError != null -> maintenanceError
                    slot.state == SlotState.ERROR -> slot.error ?: "slot state unavailable"
                    else -> null
                }
            }
        }
        return PackageSummaryV2(
            meta = meta,
            envelope = envelope,
            slot = slot,
            status = status,
            error = error
        )
    }

    // ---------------------------------------------------------------- view
    /**
     * Enforce the signed v2 policy, consume one view, verify the v2 manifest
     * MAC/digest and every GCM tag, decrypt atomically, and eagerly destroy the
     * slot when the final permitted view was delivered.
     */
    fun viewPackage(
        packageId: String,
        viewerId: String? = null,
        viewerPub: ByteArray? = null,
        now: Long = clock()
    ): ViewOutcomeV2 {
        requireValidId(packageId)
        val dir = dirFor(packageId)
        if (!dir.isDirectory) throw LetheException.StorageError("package not found")
        val meta = readMeta(dir)
        val envelope = readEnvelope(dir)
        val viewer = viewerId ?: meta.receiverName

        // Verify the PCCP v2 signature BEFORE using any policy value to destroy
        // a slot. A tampered/unsigned expiry timestamp must never be able to
        // trigger key deletion.
        if (!envelope.verifySignature()) {
            throw LetheException.PolicyError("envelope signature invalid -- policy tampered")
        }

        // Bind the envelope's self-asserted sender_pub to the handshake-peer
        // record and check the signed digest/session/manifest before any
        // destructive cleanup. A validly signed envelope from a non-peer key
        // must not be able to trigger slot/key deletion.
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
        val metaSession = try {
            meta.sessionIdHex.hexToBytes()
        } catch (_: Exception) {
            throw LetheException.PolicyError("package session id is malformed")
        }
        if (!constantTimeEquals(metaSession, envelope.sessionId)) {
            throw LetheException.PolicyError("session binding mismatch -- cross-wired transfer")
        }
        if (!constantTimeEquals(
                meta.manifestMacHex.toByteArray(StandardCharsets.US_ASCII),
                envelope.manifestMac.toByteArray(StandardCharsets.US_ASCII)
            )
        ) {
            throw LetheException.PolicyError("package metadata manifest MAC does not match the signed envelope")
        }
        val receiverPub = try {
            meta.receiverDevicePubHex.hexToBytes()
        } catch (_: Exception) {
            throw LetheException.PolicyError("package receiver key is malformed")
        }

        val viewerPubBytes: ByteArray = viewerPub ?: try {
            meta.receiverDevicePubHex.hexToBytes()
        } catch (_: Exception) {
            throw LetheException.PolicyError("package receiver key is malformed")
        }

        // Signed v2 policy gate. Expired *signed* policy attempts destroy the
        // key slot even if the caller never listed the vault first. Time-lock
        // and recipient-binding denials must NOT destroy the slot.
        val selectedPolicy = try {
            PccpV2.enforcePolicy(envelope, viewer, viewerPubBytes, now, envelope.sessionId)
        } catch (e: LetheException.PolicyError) {
            if (e.message?.contains("expired") == true) {
                val confirmed = try {
                    slotStore.destroyForPolicyExpiry(packageId)
                } catch (cleanup: Exception) {
                    log("ERROR", "Expired v2 package $packageId: slot cleanup failed and was left for retry: ${cleanup.message}")
                    false
                }
                if (confirmed) {
                    markSlotGone(meta)
                } else {
                    log("ERROR", "Expired v2 package $packageId: key destruction could not be confirmed; not marking it destroyed")
                }
            }
            log("WARN", "Access denied for $packageId: ${e.message}")
            throw e
        }
        log("INFO", "v2 policy selected for $packageId: recipient '${selectedPolicy.recipient}' maxViews=${selectedPolicy.maxViews}")

        // Load the authoritative slot and consume a view before releasing a key.
        val slot = try {
            slotStore.loadSlot(packageId, clock = { now })
        } catch (e: LetheException.AccessError) {
            markSlotGone(meta)
            log("WARN", "Access denied for $packageId: ${e.message}")
            throw e
        }
        val masterKey: ByteArray = try {
            slot.tryView(now)
        } catch (e: LetheException.AccessError) {
            markSlotState(meta, slot)
            log("WARN", "Access denied for $packageId: ${e.message}")
            throw e
        }

        val openedDir = File(openedRoot, packageId)
        openedDir.deleteRecursively()
        openedDir.mkdirs()
        val openedFile = File(openedDir, safeOutputName(meta.displayName))
        var manifestKey: ByteArray? = null
        try {
            manifestKey = Crypto.hkdfSha256(
                masterKey,
                envelope.sessionId,
                V2.MANIFEST_BYTES,
                V2.KEY_BYTES
            )
            val payload = File(dir, PAYLOAD_FILE)
            if (!payload.isFile) throw LetheException.TransferError("sealed file is missing")
            if (payload.length() != envelope.ciphertextSize) {
                throw LetheException.TransferError("ciphertext size mismatch")
            }
            val digestBytes = sha256File(payload)
            val digestHex = digestBytes.toHex()
            if (!envelope.checkIntegrityHash(digestHex)) {
                throw LetheException.TransferError("ciphertext digest mismatch -- envelope integrity failed")
            }
            if (!envelope.checkManifestMac(
                    manifestKey,
                    envelope.ciphertextSize,
                    envelope.chunkCount,
                    digestBytes
                )
            ) {
                throw LetheException.TransferError("manifest MAC invalid -- flight rejected")
            }
            val stats = TransferV2.openFile(
                masterKey = masterKey,
                manifestKey = manifestKey,
                sessionId = envelope.sessionId,
                filename = envelope.filename,
                senderPub = envelope.senderPub,
                receiverPub = receiverPub,
                policyDigest = envelope.policyDigest,
                ciphertext = payload,
                destination = openedFile,
                expectedCiphertextSize = envelope.ciphertextSize,
                expectedChunkCount = envelope.chunkCount,
                expectedCiphertextDigest = digestBytes,
                expectedManifestMacHex = envelope.manifestMac
            )
            wipe(masterKey, manifestKey)
            manifestKey = null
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
                    "v2 package $packageId view ${slot.views}/${slot.maxViews} delivered; " +
                        if (slot.live) "slot still live" else "key destruction confirmed immediately, wrapped slot removed"
                )
            } else {
                log("ERROR", "v2 package $packageId view delivered, but key destruction was NOT confirmed; erasure must not be claimed. $deletionError")
            }
            return ViewOutcomeV2(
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
            wipe(masterKey, manifestKey)
            val confirmed = slot.destroyIfConsumed(now)
            writeMeta(meta.copy(viewsGranted = slot.views, keyDestroyed = confirmed && !slot.live))
            openedDir.deleteRecursively()
            log("WARN", "v2 package $packageId view failed after key consumption: ${e.message}")
            throw e
        }
    }

    private fun markSlotGone(meta: PackageMetaV2) {
        try {
            if (!meta.keyDestroyed) writeMeta(meta.copy(keyDestroyed = true))
        } catch (_: Exception) {
        }
    }

    private fun markSlotState(meta: PackageMetaV2, slot: com.projectlethe.app.core.KeySlot) {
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
        log("INFO", "v2 package $packageId deleted (ciphertext, envelope, slot and cache copies removed)")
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
        log("WARN", "v2 vault cleared: all packages, wrapped slots and opened-file cache copies removed")
    }

    /** Clear decrypted cache copies from previous sessions at app start. */
    fun clearOpenedCache() {
        openedRoot.deleteRecursively()
        File(cacheDir, "stage").deleteRecursively()
        File(cacheDir, "lethe-verify").deleteRecursively()
        File(cacheDir, "transfer-verify").deleteRecursively()
    }

    fun readEnvelope(packageId: String): EnvelopeV2 = readEnvelope(dirFor(packageId))

    /**
     * Receiver-side v2 package ingestion for a real two-phone session.
     *
     * Re-verifies the signed envelope, peer key pin, session binding, selected
     * policy, ciphertext digest and manifest MAC against the staged
     * ciphertext, then stores it as a normal v2 vault package with a fresh
     * local KeySlot (wrapped under a per-package AndroidKeyStore key). It does
     * NOT decrypt: the receiver later opens the package through viewPackage().
     * The staging file is copied (never moved) so a failed ingest can be
     * retried; the caller deletes the staging copy after success.
     */
    fun ingestReceivedPackage(
        packageId: String,
        received: ReceivedPackageV2,
        receiverName: String,
        receiverDevicePub: ByteArray,
        mimeType: String? = null,
        originalSize: Long = -1L,
        now: Long = clock(),
        isDecoy: Boolean = false
    ): PackageMetaV2 {
        requireValidId(packageId)
        val envelope = received.envelope
        if (!envelope.verifySignature()) {
            throw LetheException.PolicyError("PCCP envelope signature invalid")
        }
        if (!envelope.senderPub.contentEquals(received.peerDevicePub)) {
            throw LetheException.PolicyError("envelope sender is not the pinned peer key")
        }
        if (!constantTimeEquals(envelope.sessionId, received.sessionId)) {
            throw LetheException.PolicyError("session binding mismatch -- cross-wired transfer")
        }
        val selected = received.selectedPolicy.takeIf { candidate ->
            candidate == envelope.policy || envelope.policies.any { it == candidate }
        } ?: PccpV2.selectPolicy(envelope, receiverName, receiverDevicePub)
            ?: throw LetheException.PolicyError("recipient binding error -- no policy for '$receiverName'")
        if (selected.maxViews < 1) {
            throw LetheException.PolicyError("policy.max_views must be >= 1")
        }

        val staged = received.ciphertextFile
            ?: throw LetheException.TransferError("received ciphertext file is missing")
        if (!staged.isFile) throw LetheException.TransferError("received ciphertext file is missing")
        if (staged.length() != envelope.ciphertextSize) {
            throw LetheException.TransferError("ciphertext size mismatch")
        }
        val digestBytes = sha256File(staged)
        val digestHex = digestBytes.toHex()
        if (!envelope.checkIntegrityHash(digestHex)) {
            throw LetheException.TransferError("ciphertext digest mismatch -- envelope integrity failed")
        }
        if (!constantTimeEquals(
                received.manifestDigestHex.toByteArray(StandardCharsets.US_ASCII),
                digestHex.toByteArray(StandardCharsets.US_ASCII)
            )
        ) {
            throw LetheException.TransferError("manifest digest mismatch")
        }
        if (!constantTimeEquals(
                received.manifestMacHex.toByteArray(StandardCharsets.US_ASCII),
                envelope.manifestMac.toByteArray(StandardCharsets.US_ASCII)
            )
        ) {
            throw LetheException.TransferError("manifest MAC does not match the signed envelope")
        }
        val derivedManifestKey = Crypto.hkdfSha256(
            received.masterKey,
            received.sessionId,
            V2.MANIFEST_BYTES,
            V2.KEY_BYTES
        )
        if (!constantTimeEquals(derivedManifestKey, received.manifestKey)) {
            wipe(derivedManifestKey)
            throw LetheException.TransferError("manifest key does not match HKDF(masterKey, sessionId)")
        }
        if (!envelope.checkManifestMac(
                derivedManifestKey,
                envelope.ciphertextSize,
                envelope.chunkCount,
                digestBytes
            )
        ) {
            wipe(derivedManifestKey)
            throw LetheException.TransferError("manifest MAC invalid -- flight rejected")
        }
        wipe(derivedManifestKey)

        val dir = dirFor(packageId)
        if (dir.exists()) throw LetheException.StorageError("package id already exists")
        val safeName = safeDisplayName(received.displayName)
        val effectiveMime = mimeType ?: received.mimeType
        val effectiveSize = if (originalSize >= 0) originalSize else received.originalSize
        try {
            dir.mkdirs()
            val payload = File(dir, PAYLOAD_FILE)
            // Copy, never move: a transient failure after this point leaves the
            // staged ciphertext intact for a retry (review M5). The caller
            // deletes the staging copy only after ingest returns successfully.
            Files.copy(staged.toPath(), payload.toPath(), StandardCopyOption.REPLACE_EXISTING)
            writeTextAtomic(
                File(dir, ENVELOPE_FILE),
                JSONObject(envelope.toJson()).toString(2)
            )
            writeTextAtomic(File(payload.path + ".sha"), digestHex)
            slotStore.create(
                slotId = packageId,
                key = received.masterKey,
                maxViews = selected.maxViews.toLong(),
                expiresAt = selected.expiresAt,
                created = now
            )
            val meta = PackageMetaV2(
                id = packageId,
                displayName = safeName,
                mimeType = effectiveMime,
                encryptedFilename = envelope.filename,
                originalSize = effectiveSize,
                ciphertextSize = payload.length(),
                chunkCount = envelope.chunkCount,
                manifestHex = digestHex,
                manifestMacHex = envelope.manifestMac,
                senderName = received.peerName,
                receiverName = receiverName,
                senderDevicePubHex = received.peerDevicePub.toHex(),
                receiverDevicePubHex = receiverDevicePub.toHex(),
                sessionIdHex = envelope.sessionId.toHex(),
                createdAt = now,
                lastViewedAt = null,
                viewsGranted = 0,
                keyDestroyed = false,
                maxViews = selected.maxViews,
                expiresAt = selected.expiresAt,
                notBefore = selected.notBefore,
                recipient = selected.recipient,
                recipientPub = selected.recipientPub,
                destruction = selected.destruction,
                note = selected.note,
                isDecoy = isDecoy
            )
            writeMeta(meta)
            log(
                "INFO",
                "Received v2 package stored: $safeName (${payload.length()} B ciphertext, ${selected.maxViews} view(s), recipient ${selected.recipient}, decoy=$isDecoy); local wrapped KeySlot created"
            )
            return meta
        } catch (e: Exception) {
            runCatching { slotStore.deleteSlot(packageId) }
            dir.deleteRecursively()
            throw if (e is LetheException) e else LetheException.StorageError(
                "could not store received package: ${e.message}", e
            )
        }
    }

    fun readMeta(packageId: String): PackageMetaV2 = readMeta(dirFor(packageId))

    fun envelopeFile(packageId: String): File = File(dirFor(packageId), ENVELOPE_FILE)

    fun payloadFile(packageId: String): File = File(dirFor(packageId), PAYLOAD_FILE)

    fun metaFile(packageId: String): File = File(dirFor(packageId), META_FILE)

    fun openCacheDir(): File = openedRoot

    // ----------------------------------------------------------- decoy/CoRDe
    /**
     * Single designated decoy invariant: marking a package as decoy clears the
     * decoy flag on every other package in the vault. Marking false clears it
     * on that package only.
     */
    fun markDecoy(packageId: String, isDecoy: Boolean) {
        requireValidId(packageId)
        val dir = dirFor(packageId)
        if (!dir.isDirectory) throw LetheException.StorageError("package not found")
        val meta = readMeta(dir)
        if (isDecoy) {
            root.mkdirs()
            val others = root.listFiles()
                ?.filter { it.isDirectory && File(it, META_FILE).isFile }
                ?: emptyList()
            var unmarked = 0
            for (otherDir in others) {
                val other = try {
                    readMeta(otherDir)
                } catch (e: Exception) {
                    log("WARN", "Could not read metadata while clearing decoy flags for ${otherDir.name}: ${e.message}")
                    continue
                }
                if (other.id == packageId) continue
                if (other.isDecoy) {
                    try {
                        writeMeta(other.copy(isDecoy = false))
                        unmarked += 1
                    } catch (e: Exception) {
                        log("ERROR", "Could not clear stale decoy flag on ${other.id}: ${e.message}")
                        throw LetheException.StorageError(
                            "Could not clear stale decoy flag on ${other.id}; single-decoy invariant could not be enforced", e
                        )
                    }
                }
            }
            if (!meta.isDecoy) writeMeta(meta.copy(isDecoy = true))
            log("INFO", "Package $packageId designation updated")
        } else {
            if (meta.isDecoy) writeMeta(meta.copy(isDecoy = false))
            log("INFO", "Package $packageId designation cleared")
        }
    }

    /**
     * CoRDe duress destruction: destroy every package KeySlot EXCEPT the
     * designated decoy id (the authoritative decoy is [decoyId], independent
     * of any stale/mis-set `is_decoy` metadata flag). When [decoyId] is null
     * every key is destroyed.
     *
     * Deletion is confirmed through [SealedKeySlotStore.deleteSlot] and each
     * destroyed package's metadata is marked keyDestroyed. Orphan slot files in
     * `slots/` without package metadata are also destroyed unless their id is
     * [decoyId], so a hidden/corrupt package directory cannot leave a live key.
     *
     * Every target is attempted; if any deletion cannot be confirmed a
     * StorageError is thrown after processing the rest so the caller can retry.
     * Returns the ids whose slot deletion was confirmed.
     */
    fun destroyAllExceptDecoy(decoyId: String?): List<String> {
        root.mkdirs()
        val dirs = root.listFiles()?.filter { it.isDirectory && File(it, META_FILE).isFile } ?: emptyList()
        val destroyed = ArrayList<String>()
        val failures = ArrayList<String>()
        val processed = HashSet<String>()
        for (dir in dirs) {
            val meta = try {
                readMeta(dir)
            } catch (e: Exception) {
                failures += "${dir.name} (unreadable metadata)"
                continue
            }
            processed += meta.id
            processed += dir.name
            if (decoyId != null && meta.id == decoyId) {
                // Reserved package is left intact (no audit detail revealing designation).
                continue
            }
            try {
                slotStore.deleteSlot(meta.id)
                destroyed += meta.id
                try {
                    writeMeta(meta.copy(keyDestroyed = true))
                } catch (e: Exception) {
                    log("ERROR", "Vault cleanup: slot ${meta.id} deleted but metadata update failed: ${e.message}")
                }
            } catch (e: Exception) {
                failures += meta.id
                log("ERROR", "Vault cleanup failed for ${meta.id}; slot left for retry: ${e.message}")
            }
        }
        // Enumerate orphan slot files (no package metadata) so a hidden slot
        // cannot survive duress.
        val orphanSlots = slotsRoot.listFiles()
            ?.filter { it.isFile && it.name.endsWith(".slot") }
            ?: emptyList()
        for (slotFile in orphanSlots) {
            val id = slotFile.name.removeSuffix(".slot")
            if (!idPattern.matches(id)) continue
            if (processed.contains(id)) continue
            if (decoyId != null && id == decoyId) continue
            try {
                slotStore.deleteSlot(id)
                destroyed += id
                log("WARN", "Vault cleanup: orphan slot $id destroyed (no package metadata)")
            } catch (e: Exception) {
                failures += id
                log("ERROR", "Vault cleanup failed for orphan slot $id; left for retry: ${e.message}")
            }
        }
        if (failures.isNotEmpty()) {
            throw LetheException.StorageError(
                "Key destruction could not be confirmed for: ${failures.joinToString(", ")}"
            )
        }
        log(
            "WARN",
            "Vault cleanup: ${destroyed.size} key(s) destroyed"
        )
        return destroyed
    }

    /**
     * Legacy no-designation helper: destroys EVERY package key (equivalent to
     * [destroyAllExceptDecoy] with a null decoy). Callers implementing CoRDe
     * duress MUST use [destroyAllExceptDecoy] with the single designated
     * decoy id instead.
     */
    @Deprecated("Use destroyAllExceptDecoy(decoyId) with the single designated decoy from CoRDeStore")
    fun destroyAllRealKeys(): List<String> = destroyAllExceptDecoy(null)

    /** Package ids currently marked is_decoy=true. */
    fun listDecoyPackageIds(): List<String> {
        root.mkdirs()
        val dirs = root.listFiles()?.filter { it.isDirectory && File(it, META_FILE).isFile } ?: emptyList()
        return dirs.mapNotNull { dir ->
            try {
                if (readMeta(dir).isDecoy) dir.name else null
            } catch (_: Exception) {
                null
            }
        }.sorted()
    }

    // ------------------------------------------------------------- helpers
    private fun readEnvelope(dir: File): EnvelopeV2 {
        val file = File(dir, ENVELOPE_FILE)
        if (!file.isFile) throw LetheException.StorageError("signed envelope is missing")
        return PccpV2.fromJson(file.readText(StandardCharsets.UTF_8))
    }

    private fun readMeta(dir: File): PackageMetaV2 {
        val file = File(dir, META_FILE)
        if (!file.isFile) throw LetheException.StorageError("package metadata is missing")
        return PackageMetaV2.fromJson(file.readText(StandardCharsets.UTF_8))
    }

    private fun writeMeta(meta: PackageMetaV2) {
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

    private fun sha256File(file: File): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
        }
        return digest.digest()
    }

    private fun sha256FileHex(file: File): String = sha256File(file).toHex()

    private fun dirFor(packageId: String): File = File(root, packageId)

    private fun requireValidId(packageId: String) {
        require(idPattern.matches(packageId)) { "invalid package id" }
    }

    private fun safeDisplayName(name: String): String =
        name.trim().replace(Regex("[\\p{Cntrl}]"), "").take(96).ifBlank { "lethe-file" }

    private fun safeOutputName(name: String): String =
        name.substringAfterLast('/').substringAfterLast('\\')
            .replace(Regex("[\\p{Cntrl}]"), "").take(100).ifBlank { "lethe-view.bin" }

    companion object {
        const val PAYLOAD_FILE = "payload.enc"
        const val ENVELOPE_FILE = "envelope.json"
        const val META_FILE = "meta.json"
    }
}
