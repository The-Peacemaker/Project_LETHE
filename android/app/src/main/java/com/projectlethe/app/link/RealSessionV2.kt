package com.projectlethe.app.link

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.EnvelopeV2
import com.projectlethe.app.core.v2.LetheDeviceV2
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.SessionKeysV2
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TapFieldV2
import com.projectlethe.app.core.v2.TapMessageV2
import com.projectlethe.app.core.v2.TransferV2
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest

/** v2 session identity: device label, signing key, ring image and pinned issuer key. */
data class SessionIdentityV2(
    val name: String,
    val signer: Ed25519Signer,
    val ring: Ring,
    val issuerPub: ByteArray
)

/** Sender-side configuration for a v2 session. */
data class SenderConfigV2(
    val sourceFile: File,
    val displayName: String,
    val mimeType: String?,
    val originalSize: Long,
    val policy: PolicyV2,
    val policies: List<PolicyV2> = emptyList(),
    val expectedPeerRing: Ring,
    val expectedPeerName: String?,
    val aotbc: AotbcInput,
    val sessionId: ByteArray = Crypto.randomBytes(16)
)

/**
 * Result of a v2 sender/receiver session.
 *
 * Sender results carry no key material (`masterKey` / `manifestKey` are empty)
 * and `ciphertextFile == null`. Receiver results carry a staged ciphertext
 * file plus copies of the v2 master and manifest keys; callers MUST wipe
 * `masterKey` and `manifestKey` after ingesting/using the package.
 */
data class ReceivedPackageV2(
    val packageId: String,
    val envelope: EnvelopeV2,
    val ciphertextFile: File?,
    val ciphertextSize: Long,
    val chunkCount: Int,
    val manifestDigestHex: String,
    val manifestMacHex: String,
    val displayName: String,
    val mimeType: String?,
    val originalSize: Long,
    val peerName: String,
    val peerDevicePub: ByteArray,
    val peerRing: Ring,
    val sessionId: ByteArray,
    val masterKey: ByteArray,
    val manifestKey: ByteArray,
    val flightElapsedMs: Long,
    val selectedPolicy: PolicyV2
)

/** In-memory v2 field used to move the signed tap messages through the state machine. */
private class OneShotTapFieldV2 : TapFieldV2 {
    private var message: TapMessageV2? = null

    override fun put(message: TapMessageV2) {
        this.message = message
    }

    override fun take(expectedTag: String?): TapMessageV2 {
        val m = message ?: throw LetheException.TapError("field is empty -- no tap detected")
        if (expectedTag != null && m.tag != expectedTag) {
            throw LetheException.TapError("field holds no $expectedTag -- tap missing or out of order")
        }
        return m
    }

    override fun flush() {
        message = null
    }
}

/**
 * Real two-phone LETHE v2 session engine (transport-agnostic; driven over a
 * FrameChannel backed by TCP/Wi-Fi Direct or in-memory loopback in tests).
 *
 * Wire flow over the untrusted peer link:
 *   sender -> HELLO {role, name, device_pub_hex, nonce, ts}
 *   receiver -> READY {role, name, device_pub_hex, nonce, ts}
 *   sender   -> TAP {Tap1 v2}       (Alpha initiates the signed v2 tap)
 *   receiver -> TAP {Tap2 v2}       (Bravo audits Tap1 and answers the challenge)
 *   sender   -> ACK {tap2_ok}       (after Tap2 verified and v2 keys derived)
 *   sender   -> ENVELOPE {PCCP v2}
 *   sender   -> FLIGHT_META {size, chunks, manifest_mac, digest, hints}
 *   sender   -> FLIGHT_CHUNK* {raw v2 GCM frames}
 *   receiver -> ACK {received, bytes, manifest_mac, mac} (receipt MAC)
 *   receiver -> ERROR
 *
 * HELLO / READY are unauthenticated hints only. Identity is pinned by the
 * physical ring read over NFC; authenticity comes from the v2 tap signatures
 * and the PCCP v2 envelope, confidentiality from the FSKE + AES-256-GCM v2
 * flight, and the receipt from the v2 receipt-key HMAC.
 */
class RealSessionV2(
    private val identity: SessionIdentityV2,
    private val log: (String, String) -> Unit = { _, _ -> },
    private val onProgress: (String) -> Unit = {},
    private val replaySnapshot: List<String> = emptyList(),
    private val onReplayMemory: (List<String>) -> Unit = {},
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L }
) {
    // --------------------------------------------------------------- sender
    /**
     * Sender side (Alpha in the reference): announce, send signed Tap1 v2,
     * verify the receiver's signed Tap2 v2 and ring pin, derive v2 keys, then
     * send the PCCP v2 envelope and the sealed v2 flight.
     */
    fun runSender(channel: FrameChannel, config: SenderConfigV2): ReceivedPackageV2 {
        val now = clock()
        val helloNonce = Crypto.randomBytes(16)
        sendJson(
            channel, FrameType.HELLO, linkedMapOf(
                "v" to 2, "role" to SessionRole.SENDER, "name" to identity.name,
                "device_pub" to identity.signer.publicKey.toHex(),
                "nonce" to helloNonce.toHex(), "ts" to now
            )
        )
        val ready = receiveJson(channel, FrameType.READY)
        if (ready.optString("role") != SessionRole.RECEIVER) {
            throw LetheException.HandshakeError("peer did not identify as a LETHE receiver")
        }
        val peerName = ready.optString("name").ifBlank { "peer" }
        log(
            "INFO",
            "Peer link established with receiver '$peerName' (transport messages are hints only; identity is pinned by the NFC-read ring)"
        )

        val senderDevice = LetheDeviceV2(
            name = identity.name,
            identity = identity.signer,
            ring = identity.ring,
            issuerPub = identity.issuerPub,
            clock = clock,
            replaySnapshot = replaySnapshot
        )
        val boot = try {
            senderDevice.bootstrapTap(
                OneShotTapFieldV2(),
                receiverId = peerName,
                sessionId = config.sessionId,
                aotbc = config.aotbc
            )
        } catch (e: LetheException) {
            throw LetheException.HandshakeError(e.message ?: "could not create Tap1")
        }
        onProgress("Sending signed Tap1…")
        val tap1 = boot.message
        sendFrame(channel, FrameType.TAP, tap1.toJson().toByteArray(Charsets.UTF_8))
        onProgress("Waiting for the receiver's signed Tap2…")
        val tap2Frame = receiveFrame(channel, FrameType.TAP)
        val tap2 = TapCodecV2.fromJson(String(tap2Frame.payload, Charsets.UTF_8))
        if (tap2.tag != "tap2") throw LetheException.HandshakeError("expected Tap2 from the receiver")
        if (!tap2.ring.pack().contentEquals(config.expectedPeerRing.pack())) {
            throw LetheException.HandshakeError("Tap2 ring does not match the ring read over NFC")
        }
        val complete = try {
            senderDevice.completeHandshake(
                OneShotTapFieldV2().apply { put(tap2) },
                boot.ephemeral,
                tap1
            )
        } catch (e: LetheException) {
            throw LetheException.HandshakeError(e.message ?: "Tap2 authentication failed")
        } finally {
            onReplayMemory(senderDevice.replayMemory)
        }
        val peerRing = complete.peerRing
        val sessionId = complete.sessionId
        val keys = complete.keys
        val signedPeerName = complete.peerName
        try {
            sendJson(channel, FrameType.ACK, linkedMapOf("status" to "tap2_ok"))
            log(
                "INFO",
                "Tap2 audited (issuer seal, tap signature, challenge response, ring pin, AOTBC); v2 session keys derived locally"
            )
            onProgress("Peer authenticated — sealing v2 flight…")
            if (peerName != config.expectedPeerName && config.expectedPeerName != null) {
                log("WARN", "Receiver label differs from the expected name (labels are not cryptographic identity)")
            }

            val peerPubHex = peerRing.devicePub.toHex()
            val effectivePolicy = resolvePolicy(config.policy, signedPeerName, peerPubHex)
            val effectivePolicies = config.policies.map { resolvePolicy(it, signedPeerName, peerPubHex) }
            val policyDigest = PccpV2.policyDigest(effectivePolicy, effectivePolicies)
            val filename = config.displayName + ".enc"
            val effectiveOriginalSize =
                if (config.originalSize >= 0) config.originalSize else config.sourceFile.length()

            val flightParent = config.sourceFile.parentFile
                ?: File(System.getProperty("java.io.tmpdir") ?: ".")
            val flightDir = File(flightParent, ".lethe-v2-flight-${sessionId.toHex().take(12)}")
            flightDir.deleteRecursively()
            flightDir.mkdirs()
            val sealedFile = File(flightDir, "payload.enc")
            try {
                onProgress("Sealing and sending v2 flight…")
                val sealStats = try {
                    TransferV2.sealFile(
                        masterKey = keys.masterKey,
                        manifestKey = keys.manifestKey,
                        sessionId = sessionId,
                        filename = filename,
                        senderPub = identity.ring.devicePub,
                        receiverPub = peerRing.devicePub,
                        policyDigest = policyDigest,
                        source = config.sourceFile,
                        destination = sealedFile
                    )
                } catch (e: LetheException) {
                    throw e
                } catch (e: Exception) {
                    throw LetheException.TransferError("sealing failed: ${e.message}", e)
                }
                val ciphertextBytes = sealStats.ciphertextBytes
                val envelope = PccpV2.seal(
                    filename = filename,
                    policy = effectivePolicy,
                    policies = effectivePolicies,
                    sender = identity.signer,
                    sessionId = sessionId,
                    ciphertextDigest = sealStats.ciphertextDigest,
                    ciphertextSize = ciphertextBytes,
                    chunkCount = sealStats.chunkCount,
                    manifestMac = sealStats.manifestMacHex
                )
                sendFrame(channel, FrameType.ENVELOPE, envelope.toJson().toByteArray(Charsets.UTF_8))
                sendJson(
                    channel, FrameType.FLIGHT_META, linkedMapOf(
                        "ciphertext_size" to ciphertextBytes,
                        "chunk_count" to sealStats.chunkCount,
                        "manifest_mac" to sealStats.manifestMacHex,
                        "ciphertext_digest" to sealStats.ciphertextDigestHex,
                        "display_name" to config.displayName,
                        "mime_type" to config.mimeType,
                        "original_size" to effectiveOriginalSize
                    )
                )
                onProgress("Sending $ciphertextBytes bytes of ciphertext…")
                val started = System.nanoTime()
                FileInputStream(sealedFile).use { input ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        sendFrame(channel, FrameType.FLIGHT_CHUNK, buffer.copyOf(n))
                    }
                }
                val elapsed = (System.nanoTime() - started) / 1_000_000L
                val ack = receiveJson(channel, FrameType.ACK)
                val status = ack.optString("status")
                val ackBytes = ack.optLong("bytes", -1L)
                val ackManifest = ack.optString("manifest_mac", "")
                val ackMac = ack.optString("mac", "")
                val receiptOk = try {
                    TransferV2.verifyReceiptMac(
                        receiptKey = keys.receiptKey,
                        sessionId = sessionId,
                        manifestMacHex = sealStats.manifestMacHex,
                        ciphertextSize = ciphertextBytes,
                        macHex = ackMac
                    )
                } catch (_: Exception) {
                    false
                }
                if (status != "received" ||
                    ackBytes != ciphertextBytes ||
                    !constantTimeEquals(
                        ackManifest.toByteArray(Charsets.UTF_8),
                        sealStats.manifestMacHex.toByteArray(Charsets.UTF_8)
                    ) ||
                    !receiptOk
                ) {
                    throw LetheException.TransferError(
                        "receiver did not confirm the flight: ${ack.optString("error", "no detail")}"
                    )
                }
                log(
                    "INFO",
                    "v2 flight sent: $ciphertextBytes B in ${sealStats.chunkCount} frames, transfer $elapsed ms; receipt carried a valid v2 receipt-key MAC (manifest + byte count)."
                )
                return ReceivedPackageV2(
                    packageId = "",
                    envelope = envelope,
                    ciphertextFile = null,
                    ciphertextSize = ciphertextBytes,
                    chunkCount = sealStats.chunkCount,
                    manifestDigestHex = sealStats.ciphertextDigestHex,
                    manifestMacHex = sealStats.manifestMacHex,
                    displayName = config.displayName,
                    mimeType = config.mimeType,
                    originalSize = effectiveOriginalSize,
                    peerName = signedPeerName,
                    peerDevicePub = peerRing.devicePub.copyOf(),
                    peerRing = peerRing,
                    sessionId = sessionId.copyOf(),
                    masterKey = ByteArray(0),
                    manifestKey = ByteArray(0),
                    flightElapsedMs = elapsed,
                    selectedPolicy = effectivePolicy
                )
            } finally {
                flightDir.deleteRecursively()
            }
        } finally {
            keys.wiped()
        }
    }

    // ------------------------------------------------------------- receiver
    /**
     * Receiver side (Bravo in the reference): greet, receive Tap1 v2, require
     * its ring to equal the ring read over NFC, answer with signed Tap2 v2 and
     * derive v2 keys, then receive the PCCP v2 envelope + sealed v2 flight into
     * a private staging file. Does NOT create a vault package; the UI decides.
     */
    fun runReceiver(
        channel: FrameChannel,
        expectedPeerRing: Ring,
        expectedPeerName: String?,
        receiverAotbc: AotbcInput = LetheDeviceV2.DEFAULT_AOTBC,
        workDir: File
    ): ReceivedPackageV2 {
        val now = clock()
        val readyNonce = Crypto.randomBytes(16)
        sendJson(
            channel, FrameType.READY, linkedMapOf(
                "v" to 2, "role" to SessionRole.RECEIVER, "name" to identity.name,
                "device_pub" to identity.signer.publicKey.toHex(),
                "nonce" to readyNonce.toHex(), "ts" to now
            )
        )
        val hello = receiveJson(channel, FrameType.HELLO)
        if (hello.optString("role") != SessionRole.SENDER) {
            throw LetheException.HandshakeError("peer did not identify as a LETHE sender")
        }
        val announcedName = hello.optString("name").ifBlank { "peer" }

        onProgress("Waiting for the sender's signed Tap1…")
        val tap1Frame = receiveFrame(channel, FrameType.TAP)
        val tap1 = TapCodecV2.fromJson(String(tap1Frame.payload, Charsets.UTF_8))
        if (tap1.tag != "tap1") throw LetheException.HandshakeError("expected Tap1 from the sender")
        if (!tap1.ring.pack().contentEquals(expectedPeerRing.pack())) {
            throw LetheException.HandshakeError("Tap1 ring does not match the ring read over NFC")
        }
        val receiverDevice = LetheDeviceV2(
            name = identity.name,
            identity = identity.signer,
            ring = identity.ring,
            issuerPub = identity.issuerPub,
            clock = clock,
            replaySnapshot = replaySnapshot
        )
        val receivedTap = try {
            receiverDevice.receiveTap(
                OneShotTapFieldV2().apply { put(tap1) },
                aotbc = receiverAotbc
            )
        } finally {
            onReplayMemory(receiverDevice.replayMemory)
        }
        sendFrame(channel, FrameType.TAP, receivedTap.reply.toJson().toByteArray(Charsets.UTF_8))
        val keys: SessionKeysV2 = receivedTap.keys
        val peerRing = receivedTap.peerRing
        val sessionId = receivedTap.sessionId
        val peerName = receivedTap.peerName
        if (announcedName != peerName) {
            log("INFO", "HELLO label '$announcedName' differs from the signed Tap1 sender id '$peerName'; using the signed id")
        }
        onProgress("Tap1 audited and ring-pinned — signed Tap2 sent")
        log(
            "INFO",
            "Tap1 audited (issuer seal, tap signature, freshness, replay, AOTBC, ring pin); signed Tap2 sent; v2 session keys derived locally"
        )

        try {
            val ack = receiveJson(channel, FrameType.ACK)
            if (ack.optString("status") != "tap2_ok") {
                throw LetheException.HandshakeError("sender rejected Tap2: ${ack.optString("error", "no detail")}")
            }

            onProgress("Waiting for signed policy and ciphertext…")
            val envelopeFrame = receiveFrame(channel, FrameType.ENVELOPE)
            val envelope = try {
                PccpV2.fromJson(String(envelopeFrame.payload, Charsets.UTF_8))
            } catch (e: LetheException) {
                throw e
            } catch (e: Exception) {
                throw LetheException.PolicyError("envelope unreadable: ${e.message}")
            }
            if (!PccpV2.verifySignature(envelope)) {
                throw LetheException.PolicyError("PCCP envelope signature invalid -- policy tampered")
            }
            if (!envelope.senderPub.contentEquals(expectedPeerRing.devicePub)) {
                throw LetheException.PolicyError("envelope sender is not the NFC-pinned peer ring key")
            }
            if (!constantTimeEquals(envelope.sessionId, sessionId)) {
                throw LetheException.PolicyError("session binding mismatch -- cross-wired transfer")
            }
            val viewerPub = identity.signer.publicKey
            val selectedForViewer = PccpV2.selectPolicy(envelope, identity.name, viewerPub)
                ?: throw LetheException.PolicyError("recipient binding error -- no policy for '${identity.name}'")
            // Time-locked policies (not_before in the future) are accepted and
            // staged at receipt time; the lock is enforced at view time by
            // VaultStoreV2.viewPackage -> PccpV2.enforcePolicy. Passing an
            // effective receipt timestamp that satisfies not_before still
            // rejects expired/invalid policies, wrong recipient/session,
            // policy digest, max_views < 1 and unsupported destruction modes.
            val receiptBaseNow = clock()
            val receiptNow = selectedForViewer.notBefore?.let { maxOf(receiptBaseNow, it) } ?: receiptBaseNow
            val selectedPolicy = PccpV2.enforcePolicy(
                envelope,
                identity.name,
                viewerPub,
                receiptNow,
                sessionId
            )
            if (selectedPolicy.recipientPub != "*" && selectedPolicy.recipientPub != viewerPub.toHex()) {
                throw LetheException.PolicyError("recipient binding error -- policy is addressed to another device key")
            }

            val meta = receiveJson(channel, FrameType.FLIGHT_META)
            val metaSize = try {
                meta.getLong("ciphertext_size")
            } catch (e: Exception) {
                throw LetheException.TransferError("flight meta missing ciphertext_size", e)
            }
            val metaChunks = try {
                meta.getInt("chunk_count")
            } catch (e: Exception) {
                throw LetheException.TransferError("flight meta missing chunk_count", e)
            }
            val metaMac = meta.optString("manifest_mac", "")
            if (metaSize != envelope.ciphertextSize) {
                throw LetheException.TransferError("flight meta ciphertext_size does not match the signed envelope")
            }
            if (metaChunks != envelope.chunkCount) {
                throw LetheException.TransferError("flight meta chunk_count does not match the signed envelope")
            }
            if (!constantTimeEquals(
                    metaMac.toByteArray(Charsets.UTF_8),
                    envelope.manifestMac.toByteArray(Charsets.UTF_8)
                )
            ) {
                throw LetheException.TransferError("flight meta manifest_mac does not match the signed envelope")
            }
            val digestHint = meta.optString("ciphertext_digest", "")
            if (digestHint.isNotBlank() &&
                !digestHint.equals(envelope.integrityHash.removePrefix("sha256:"), ignoreCase = true)
            ) {
                throw LetheException.TransferError("flight meta ciphertext_digest does not match the signed envelope")
            }
            val displayName = envelope.filename.removeSuffix(".enc").ifBlank { "received-file" }
            val metaDisplayName = meta.optString("display_name", "")
            if (metaDisplayName.isNotBlank() && metaDisplayName != displayName) {
                throw LetheException.TransferError("flight display name does not match the signed envelope filename")
            }
            val mimeType = if (meta.isNull("mime_type")) null else meta.optString("mime_type")
            val originalSize = meta.optLong("original_size", -1L)
            val ciphertextSize = envelope.ciphertextSize
            if (ciphertextSize < 0 || ciphertextSize > MAX_FLIGHT_BYTES) {
                throw LetheException.TransferError("flight size $ciphertextSize is outside the allowed range")
            }

            workDir.mkdirs()
            val staged = File(workDir, "received-${sessionId.toHex().take(12)}.enc")
            onProgress("Receiving $ciphertextSize bytes of ciphertext…")
            val started = System.nanoTime()
            try {
                var received = 0L
                FileOutputStream(staged).use { out ->
                    while (received < ciphertextSize) {
                        val frame = receiveFrame(channel, FrameType.FLIGHT_CHUNK)
                        if (received + frame.payload.size > ciphertextSize) {
                            throw LetheException.TransferError("flight exceeded its declared size")
                        }
                        out.write(frame.payload)
                        received += frame.payload.size
                    }
                    out.flush()
                }
                val elapsed = (System.nanoTime() - started) / 1_000_000L
                if (staged.length() != ciphertextSize) {
                    throw LetheException.TransferError("flight length mismatch")
                }
                val digestBytes = sha256File(staged)
                val digestHex = digestBytes.toHex()
                if (!envelope.checkIntegrityHash(digestHex)) {
                    throw LetheException.TransferError("ciphertext digest mismatch -- envelope integrity failed")
                }
                if (!envelope.checkManifestMac(
                        keys.manifestKey,
                        envelope.ciphertextSize,
                        envelope.chunkCount,
                        digestBytes
                    )
                ) {
                    throw LetheException.TransferError("manifest MAC invalid -- flight rejected")
                }
                // Pre-accept verification: every FSKE key derivation, AAD and
                // GCM tag is checked with a discard sink BEFORE any ACK/receipt
                // is sent. On failure the staged ciphertext is deleted.
                try {
                    TransferV2.verifyStaged(
                        keys = keys,
                        env = envelope,
                        receiverPub = identity.signer.publicKey,
                        ciphertext = staged
                    )
                } catch (e: LetheException.TransferError) {
                    throw e
                } catch (e: LetheException) {
                    throw LetheException.TransferError(
                        e.message ?: "pre-accept tag verification failed",
                        e
                    )
                }
                val receiptMacHex = TransferV2.receiptMacHex(
                    receiptKey = keys.receiptKey,
                    sessionId = sessionId,
                    manifestMacHex = envelope.manifestMac,
                    ciphertextSize = ciphertextSize
                )
                sendJson(
                    channel, FrameType.ACK, linkedMapOf(
                        "status" to "received",
                        "bytes" to received,
                        "manifest_mac" to envelope.manifestMac,
                        "mac" to receiptMacHex
                    )
                )
                log(
                    "INFO",
                    "v2 flight received: $received B in ${envelope.chunkCount} frames, transfer $elapsed ms, envelope signature/peer pin/session/policy and every GCM tag verified before receipt; staged ciphertext kept for vault ingest."
                )
                return ReceivedPackageV2(
                    packageId = "",
                    envelope = envelope,
                    ciphertextFile = staged,
                    ciphertextSize = ciphertextSize,
                    chunkCount = envelope.chunkCount,
                    manifestDigestHex = digestHex,
                    manifestMacHex = envelope.manifestMac,
                    displayName = displayName,
                    mimeType = mimeType,
                    originalSize = originalSize,
                    peerName = peerName,
                    peerDevicePub = peerRing.devicePub.copyOf(),
                    peerRing = peerRing,
                    sessionId = sessionId.copyOf(),
                    masterKey = keys.masterKey.copyOf(),
                    manifestKey = keys.manifestKey.copyOf(),
                    flightElapsedMs = elapsed,
                    selectedPolicy = selectedPolicy
                )
            } catch (e: Exception) {
                staged.delete()
                throw if (e is LetheException) e else LetheException.TransferError(
                    "receiving flight failed: ${e.message}", e
                )
            }
        } finally {
            keys.wiped()
        }
    }

    // --------------------------------------------------------------- helpers
    /**
     * Resolve the symbolic recipient binding. `recipient_pub` "@peer"/blank is
     * replaced with the peer ring device key hex; a "@peer"/blank human label
     * is replaced with the signed peer name.
     */
    private fun resolvePolicy(policy: PolicyV2, peerName: String, peerPubHex: String): PolicyV2 {
        var out = policy
        if (out.recipientPub == "@peer" || out.recipientPub.isBlank()) {
            out = out.copy(recipientPub = peerPubHex)
        }
        if (out.recipient == "@peer" || out.recipient.isBlank()) {
            out = out.copy(recipient = peerName)
        }
        return out
    }

    private fun sendJson(channel: FrameChannel, type: Int, value: Any) {
        val json = when (value) {
            is JSONObject -> value.toString()
            is Map<*, *> -> JSONObject(value as Map<*, *>).toString()
            else -> value.toString()
        }
        sendFrame(channel, type, json.toByteArray(Charsets.UTF_8))
    }

    private fun receiveJson(channel: FrameChannel, expectedType: Int): JSONObject {
        val frame = receiveFrame(channel, expectedType)
        return try {
            JSONObject(String(frame.payload, Charsets.UTF_8))
        } catch (e: Exception) {
            throw LetheException.TransferError("malformed link message: ${e.message}", e)
        }
    }

    private fun sendFrame(channel: FrameChannel, type: Int, payload: ByteArray) {
        try {
            channel.send(type, payload)
        } catch (e: IOException) {
            throw LetheException.TransferError("peer link write failed: ${e.message}", e)
        }
    }

    private fun receiveFrame(channel: FrameChannel, expectedType: Int): Frame {
        val frame = try {
            channel.receive()
        } catch (e: IOException) {
            throw LetheException.TransferError("peer link read failed: ${e.message}", e)
        }
        if (frame.type == FrameType.ERROR) {
            val message = runCatching {
                JSONObject(String(frame.payload, Charsets.UTF_8)).optString("error")
            }.getOrDefault("")
            throw LetheException.HandshakeError("peer reported an error: ${message.ifBlank { "unknown" }}")
        }
        if (frame.type != expectedType) {
            throw LetheException.HandshakeError("unexpected link message ${frame.type}; expected $expectedType")
        }
        return frame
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

    companion object {
        const val MAX_FLIGHT_BYTES = 512L * 1024 * 1024
    }
}
