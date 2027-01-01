package com.projectlethe.app.link

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.FileTransfer
import com.projectlethe.app.core.LetheDevice
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Policy
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SignedEnvelope
import com.projectlethe.app.core.TapMessage
import com.projectlethe.app.core.TapCodec
import com.projectlethe.app.core.TapField
import com.projectlethe.app.core.Transfer
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.hmacSha256
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.wipe
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.Locale

/**
 * Real two-phone LETHE session engine (transport-agnostic; driven over a
 * FrameChannel backed by TCP/Wi-Fi Direct or in-memory loopback in tests).
 *
 * Wire flow over the untrusted peer link:
 *   sender -> HELLO {role, name, device_pub_hex, nonce, ts}
 *   receiver -> READY {role, name, device_pub_hex, nonce, ts}
 *   sender   -> TAP {Tap1}         (Alpha initiates the signed tap)
 *   receiver -> TAP {Tap2}         (Bravo audits Tap1 and answers the challenge)
 *   sender   -> ACK {tap2_ok}      (after Tap2 verified and the key derived)
 *   sender   -> ENVELOPE {PCCP}    (only after Tap2 verified)
 *   sender   -> FLIGHT_META {size, chunks, manifest}
 *   sender   -> FLIGHT_CHUNK* {raw 64 KiB GCM frames}
 *   receiver -> ACK {received, mac} (session-key HMAC over the receipt)
 *   receiver -> ERROR
 *
 * The physical ring tap is the out-of-band step: each phone reads the OTHER
 * phone's NTAG215 ring over NFC before starting. The read ring image is the
 * pinned expected peer ring (device_pub + issuer seal). Tap1 and Tap2 must
 * carry exactly that ring; the human name is informational and is never the
 * security identity.
 *
 * The transport is untrusted. Authenticity comes from Ed25519 taps and the
 * PCCP envelope; confidentiality of the flight from AES-256-GCM. The HELLO /
 * READY messages are unauthenticated hints only and are not trusted for
 * identity or key binding.
 */
object SessionRole { const val SENDER = "sender"; const val RECEIVER = "receiver" }
object MessageType { const val TAP = "tap"; const val ENVELOPE = "envelope" }

data class SessionIdentity(
    val name: String,
    val signer: Ed25519Signer,
    val ring: Ring,
    val issuerPub: ByteArray
)

data class SenderConfig(
    val sourceFile: File,
    val displayName: String,
    val mimeType: String?,
    val originalSize: Long,
    val policy: Policy,
    val expectedPeerRing: Ring,
    val expectedPeerName: String?,
    val trustScore: Double = 1.0,
    val sessionId: ByteArray = Crypto.randomBytes(16)
)

data class ReceivedPackage(
    val packageId: String,
    val envelope: SignedEnvelope,
    /** Receiver: staged ciphertext file. Sender: null (only the receiver keeps ciphertext). */
    val ciphertextFile: File?,
    val ciphertextSize: Long,
    val chunkCount: Int,
    val manifestHex: String,
    val displayName: String,
    val mimeType: String?,
    val originalSize: Long,
    val peerName: String,
    val peerDevicePub: ByteArray,
    val peerRing: Ring,
    val sessionId: ByteArray,
    /** AES-256 session key; receiver only. Memory-only, wipe after ingest. Sender gets an empty array. */
    val aesKey: ByteArray,
    val flightElapsedMs: Long
)

/** In-memory field used to move the two signed tap messages between the
 *  network thread and the LetheDevice state machine in one process. */
private class OneShotTapField : TapField {
    private var message: TapMessage? = null
    override fun put(message: TapMessage) {
        this.message = message
    }

    override fun take(expectedTag: String?): TapMessage {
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

class RealSession(
    private val identity: SessionIdentity,
    private val log: (String, String) -> Unit = { _, _ -> },
    private val onProgress: (String) -> Unit = {},
    private val replaySnapshot: List<String> = emptyList(),
    private val onReplayMemory: (List<String>) -> Unit = {}
) {
    // --------------------------------------------------------------- sender
    /**
     * Sender side (Alpha in the reference): announce, send the signed Tap1,
     * verify the receiver's signed Tap2 and ring, derive the key, then send
     * the PCCP envelope and the sealed flight. The receiver's ring must equal
     * `config.expectedPeerRing` (read from the physical ring over NFC).
     */
    fun runSender(channel: FrameChannel, config: SenderConfig): ReceivedPackage {
        val now = System.currentTimeMillis() / 1000L
        val helloNonce = Crypto.randomBytes(16)
        sendJson(channel, FrameType.HELLO, linkedMapOf(
            "v" to 1, "role" to SessionRole.SENDER, "name" to identity.name,
            "device_pub" to identity.signer.publicKey.toHex(), "nonce" to helloNonce.toHex(), "ts" to now
        ))
        val ready = receiveJson(channel, FrameType.READY)
        if (ready.optString("role") != SessionRole.RECEIVER) throw LetheException.HandshakeError("peer did not identify as a LETHE receiver")
        val peerName = ready.optString("name").ifBlank { "peer" }
        log("INFO", "Peer link established with receiver '$peerName' (transport messages are hints only; identity is pinned by the NFC-read ring)")

        // We are the tap initiator (Alpha): send Tap1 addressed to the receiver.
        val senderDevice = LetheDevice(
            name = identity.name,
            identity = identity.signer,
            ring = identity.ring,
            issuerPub = identity.issuerPub,
            replaySnapshot = replaySnapshot
        )
        val boot = try {
            senderDevice.bootstrapTap(
                OneShotTapField(),
                receiverId = peerName,
                trustScore = config.trustScore,
                sessionId = config.sessionId
            )
        } catch (e: LetheException) {
            throw LetheException.HandshakeError(e.message ?: "could not create Tap1")
        }
        onProgress("Sending signed Tap1…")
        val tap1 = boot.message
        sendFrame(channel, FrameType.TAP, tap1.toJson().toByteArray(Charsets.UTF_8))
        onProgress("Waiting for the receiver's signed Tap2…")
        val tap2Frame = receiveFrame(channel, FrameType.TAP)
        val tap2 = TapCodec.fromJson(String(tap2Frame.payload, Charsets.UTF_8))
        if (tap2.tag != "tap2") throw LetheException.HandshakeError("expected Tap2 from the receiver")
        if (!tap2.ring.pack().contentEquals(config.expectedPeerRing.pack())) {
            throw LetheException.HandshakeError("Tap2 ring does not match the ring read over NFC")
        }
        val complete = try {
            senderDevice.completeHandshake(OneShotTapField().apply { put(tap2) }, boot.ephemeral, tap1)
        } catch (e: LetheException) {
            throw LetheException.HandshakeError(e.message ?: "Tap2 authentication failed")
        } finally {
            onReplayMemory(senderDevice.replayMemory)
        }
        val peerRing = complete.peerRing
        val sessionId = complete.sessionId
        val key = complete.aesKey
        val signedPeerName = complete.peerName
        sendJson(channel, FrameType.ACK, linkedMapOf("status" to "tap2_ok"))
        log("INFO", "Tap2 audited (issuer seal, tap signature, challenge response, ring pin, AOTBC); session key derived locally")
        onProgress("Peer authenticated — sealing flight…")
        try {
            val expectedPeerPub = peerRing.devicePub
            if (peerName != config.expectedPeerName && config.expectedPeerName != null) {
                log("WARN", "Receiver label differs from the expected name (labels are not cryptographic identity)")
            }

            // Flight: seal the source file to a local ciphertext temp, then stream
            // raw frames over the channel. The receiver verifies every GCM tag.
            onProgress("Sealing and sending flight…")
            val flightDir = File(config.sourceFile.parentFile, ".lethe-flight-${config.sessionId.toHex().take(12)}")
            flightDir.mkdirs()
            val sealedFile = File(flightDir, "payload.enc")
            val manifestFile = File(flightDir, "payload.enc.sha")
            val sealStats = try {
                FileTransfer.sealFile(key, config.sourceFile, sealedFile)
            } catch (e: Exception) {
                throw LetheException.TransferError("sealing failed: ${e.message}", e)
            }
            val ciphertextBytes = sealedFile.length()
            // "@peer" (or blank) means: address the policy to the peer's label
            // as announced in READY. This is a human label; the actual access
            // gate binds the envelope to the peer's NFC-pinned device key.
            val effectivePolicy = if (config.policy.recipient.isBlank() || config.policy.recipient == "@peer") {
                config.policy.copy(recipient = peerName)
            } else {
                config.policy
            }
            val envelope = SignedEnvelope.sealFromManifest(
                filename = config.displayName + ".enc",
                policy = effectivePolicy,
                manifestHex = sealStats.manifestHex,
                sender = identity.signer
            )
            sendJson(channel, FrameType.ENVELOPE, envelope.toDictMap())
            sendJson(channel, FrameType.FLIGHT_META, linkedMapOf(
                "ciphertext_size" to ciphertextBytes,
                "chunk_count" to sealStats.chunkCount,
                "manifest_hex" to sealStats.manifestHex,
                "display_name" to config.displayName,
                "mime_type" to config.mimeType,
                "original_size" to config.originalSize,
                "receiver_name" to (config.expectedPeerName ?: peerName),
                "sender_name" to identity.name
            ))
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
            val ack2 = receiveJson(channel, FrameType.ACK)
            val expectedAckMac = flightReceiptMac(key, sealStats.manifestHex, ciphertextBytes)
            val gotAckMac = ack2.optString("mac", "")
            if (ack2.optString("status") != "received" ||
                !constantTimeEquals(expectedAckMac.toByteArray(Charsets.UTF_8), gotAckMac.toByteArray(Charsets.UTF_8))) {
                throw LetheException.TransferError("receiver did not confirm the flight: ${ack2.optString("error", "no detail")}")
            }
            log("INFO", "Flight sent: $ciphertextBytes B in ${sealStats.chunkCount} frames, transfer ${elapsed} ms; receipt carried a valid session-key MAC (manifest + byte count). Vault acceptance is a separate receiver step.")
            sealedFile.delete()
            manifestFile.delete()
            flightDir.deleteRecursively()
            return ReceivedPackage(
                packageId = "",
                envelope = envelope,
                ciphertextFile = null,
                ciphertextSize = ciphertextBytes,
                chunkCount = sealStats.chunkCount,
                manifestHex = sealStats.manifestHex,
                displayName = config.displayName,
                mimeType = config.mimeType,
                originalSize = config.originalSize,
                peerName = signedPeerName,
                peerDevicePub = expectedPeerPub,
                peerRing = peerRing,
                sessionId = sessionId,
                aesKey = ByteArray(0),
                flightElapsedMs = elapsed
            )
        } finally {
            wipe(key)
        }
    }

    // ------------------------------------------------------------- receiver
    /**
     * Receiver side (Bravo in the reference): greet, receive Tap1, require its
     * ring to equal the ring read over NFC, answer with the signed Tap2 and
     * derive the key, then receive the PCCP envelope + sealed flight into a
     * private staging file. Does NOT create a vault package; the UI decides.
     */
    fun runReceiver(channel: FrameChannel, expectedPeerRing: Ring, expectedPeerName: String?, workDir: File): ReceivedPackage {
        val now = System.currentTimeMillis() / 1000L
        val readyNonce = Crypto.randomBytes(16)
        sendJson(channel, FrameType.READY, linkedMapOf(
            "v" to 1, "role" to SessionRole.RECEIVER, "name" to identity.name,
            "device_pub" to identity.signer.publicKey.toHex(), "nonce" to readyNonce.toHex(), "ts" to now
        ))
        val hello = receiveJson(channel, FrameType.HELLO)
        if (hello.optString("role") != SessionRole.SENDER) throw LetheException.HandshakeError("peer did not identify as a LETHE sender")
        val announcedName = hello.optString("name").ifBlank { "peer" }

        onProgress("Waiting for the sender's signed Tap1…")
        val tap1Frame = receiveFrame(channel, FrameType.TAP)
        val tap1 = TapCodec.fromJson(String(tap1Frame.payload, Charsets.UTF_8))
        if (tap1.tag != "tap1") throw LetheException.HandshakeError("expected Tap1 from the sender")
        if (!tap1.ring.pack().contentEquals(expectedPeerRing.pack())) {
            throw LetheException.HandshakeError("Tap1 ring does not match the ring read over NFC")
        }
        val receiverDevice = LetheDevice(
            name = identity.name,
            identity = identity.signer,
            ring = identity.ring,
            issuerPub = identity.issuerPub,
            replaySnapshot = replaySnapshot
        )
        val key: ByteArray
        val peerRing: Ring
        val sessionId: ByteArray
        val peerName: String
        try {
            val receivedTap = try {
                receiverDevice.receiveTap(OneShotTapField().apply { put(tap1) })
            } finally {
                onReplayMemory(receiverDevice.replayMemory)
            }
            sendFrame(channel, FrameType.TAP, receivedTap.reply.toJson().toByteArray(Charsets.UTF_8))
            key = receivedTap.aesKey
            peerRing = receivedTap.peerRing
            sessionId = receivedTap.sessionId
            peerName = receivedTap.peerName
            if (announcedName != peerName) {
                log("INFO", "HELLO label '$announcedName' differs from the signed Tap1 sender id '$peerName'; using the signed id")
            }
            onProgress("Tap1 audited and ring-pinned — signed Tap2 sent")
            log("INFO", "Tap1 audited (issuer seal, tap signature, freshness, replay, AOTBC, ring pin); signed Tap2 sent; session key derived locally")
            val ack = receiveJson(channel, FrameType.ACK)
            if (ack.optString("status") != "tap2_ok") {
                throw LetheException.HandshakeError("sender rejected Tap2: ${ack.optString("error", "no detail")}")
            }
        } catch (e: LetheException) {
            throw e
        }

        try {
            onProgress("Waiting for signed policy and ciphertext…")
            val envelopeFrame = receiveJson(channel, FrameType.ENVELOPE)
            val envelope = SignedEnvelope.fromJson(envelopeFrame.toString())
            if (!envelope.verifySignature()) {
                throw LetheException.PolicyError("PCCP envelope signature invalid -- policy tampered")
            }
            if (!envelope.senderPub.contentEquals(expectedPeerRing.devicePub)) {
                throw LetheException.PolicyError("envelope sender is not the NFC-pinned peer ring key")
            }
            if (envelope.policy.recipient != "*" && envelope.policy.recipient != identity.name) {
                throw LetheException.PolicyError("this package is addressed to '${envelope.policy.recipient}', not '${identity.name}'")
            }
            val meta = receiveJson(channel, FrameType.FLIGHT_META)
            val manifest = meta.getString("manifest_hex")
            if (!envelope.checkIntegrityHash(manifest)) {
                throw LetheException.PolicyError("signed integrity hash does not match the flight manifest")
            }
            val ciphertextSize = meta.getLong("ciphertext_size")
            val chunkCount = meta.getInt("chunk_count")
            val displayName = envelope.filename.removeSuffix(".enc").ifBlank { "received-file" }
            val metaDisplayName = meta.optString("display_name", "")
            if (metaDisplayName.isNotBlank() && metaDisplayName != displayName) {
                throw LetheException.TransferError("flight display name does not match the signed envelope filename")
            }
            val mimeType = if (meta.isNull("mime_type")) null else meta.optString("mime_type")
            val originalSize = meta.optLong("original_size", -1L)
            if (ciphertextSize < 0 || ciphertextSize > MAX_FLIGHT_BYTES) {
                throw LetheException.TransferError("flight size $ciphertextSize is outside the allowed range")
            }
            workDir.mkdirs()
            val staged = File(workDir, "received-${sessionId.toHex().take(12)}.enc")
            onProgress("Receiving $ciphertextSize bytes of ciphertext…")
            val started = System.nanoTime()
            var received = 0L
            FileOutputStream(staged).use { out ->
                while (received < ciphertextSize) {
                    val frame = channel.receive()
                    if (frame.type != FrameType.FLIGHT_CHUNK) {
                        throw LetheException.TransferError("unexpected link message ${frame.type} during flight")
                    }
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
            if (!Transfer.sha256Hex(staged).equals(manifest, ignoreCase = true)) {
                staged.delete()
                throw LetheException.TransferError("ciphertext manifest mismatch -- file rejected")
            }
            // Do not decrypt yet: the package is opened through the vault's
            // policy gate so views/expiry/erasure are enforced on the receiver.
            sendJson(channel, FrameType.ACK, linkedMapOf(
                "status" to "received",
                "bytes" to received,
                "mac" to flightReceiptMac(key, manifest, received)
            ))
            log("INFO", "Flight received: $received B in $chunkCount frames, transfer ${elapsed} ms, envelope signature/peer pin and ciphertext manifest verified; GCM tags are checked on the permitted view. Display name and sender label come from the signed envelope and signed Tap1.")
            return ReceivedPackage(
                packageId = "",
                envelope = envelope,
                ciphertextFile = staged,
                ciphertextSize = ciphertextSize,
                chunkCount = chunkCount,
                manifestHex = manifest,
                displayName = displayName,
                mimeType = mimeType,
                originalSize = originalSize,
                peerName = peerName,
                peerDevicePub = peerRing.devicePub,
                peerRing = peerRing,
                sessionId = sessionId,
                aesKey = key.copyOf(),
                flightElapsedMs = elapsed
            )
        } finally {
            wipe(key)
        }
    }

    // --------------------------------------------------------------- helpers
    private fun flightReceiptMac(key: ByteArray, manifestHex: String, bytes: Long): String =
        hmacSha256(key, "LETHE:flight-received:v1:$manifestHex:$bytes".toByteArray(Charsets.UTF_8)).toHex()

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
            val message = runCatching { JSONObject(String(frame.payload, Charsets.UTF_8)).optString("error") }.getOrDefault("")
            throw LetheException.HandshakeError("peer reported an error: ${message.ifBlank { "unknown" }}")
        }
        if (frame.type != expectedType) {
            throw LetheException.HandshakeError("unexpected link message ${frame.type}; expected $expectedType")
        }
        return frame
    }

    companion object {
        const val MAX_FLIGHT_BYTES = 512L * 1024 * 1024
    }
}
