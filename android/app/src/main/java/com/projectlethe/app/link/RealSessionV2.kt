package com.projectlethe.app.link

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.CompleteOutcomeV3
import com.projectlethe.app.core.v2.CompleteResult
import com.projectlethe.app.core.v2.EnvelopeV2
import com.projectlethe.app.core.v2.ExtraChallengeV3
import com.projectlethe.app.core.v2.ExtraCompleteResultV3
import com.projectlethe.app.core.v2.KeysV3
import com.projectlethe.app.core.v2.LetheDeviceV2
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.ReceiveOutcomeV3
import com.projectlethe.app.core.v2.SessionKeysV2
import com.projectlethe.app.core.v2.SessionKeysV3
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TapCodecV3Extra
import com.projectlethe.app.core.v2.TapExtraV3
import com.projectlethe.app.core.v2.TapFieldV2
import com.projectlethe.app.core.v2.TapMessageV2
import com.projectlethe.app.core.v2.TapTeraProof
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.TransferV3
import com.projectlethe.app.core.v2.V3
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest

/**
 * v2/v3 session identity: device label, signing key, ring image, pinned issuer
 * key and the device's current own TERA proof for the next tap (D-TERA).
 *
 * [teraCounter] and [teraRecord] come from the host's TeraStore / owner ring
 * attestation (the 105-byte record signed for that counter). They must be
 * supplied together. When both are null (legacy JVM fixtures only) the session
 * builds a real device-signed TERA record at counter 0 so every v3 tap still
 * carries a verifiable `meta.tera`; production callers must persist/increment
 * the owner counter per tap and pass the fresh record here.
 */
data class SessionIdentityV2(
    val name: String,
    val signer: Ed25519Signer,
    val ring: Ring,
    val issuerPub: ByteArray,
    val teraCounter: Long? = null,
    val teraRecord: ByteArray? = null
) {
    fun resolveTeraProof(): TapTeraProof {
        val counter = teraCounter
        val record = teraRecord
        return when {
            record != null && counter != null -> {
                val parsed = try {
                    TeraV2.parseAndVerify(record, ring)
                } catch (e: Exception) {
                    throw LetheException.HandshakeError("TERA fail-closed: own TERA record invalid: ${e.message}")
                }
                if (parsed.counter != counter) {
                    throw LetheException.HandshakeError("TERA fail-closed: own TERA counter does not match record")
                }
                TapTeraProof(parsed.counter, parsed.ringHash16.copyOf(), record.copyOf())
            }
            record != null || counter != null ->
                throw LetheException.HandshakeError(
                    "TERA fail-closed: SessionIdentity requires both teraCounter and teraRecord"
                )
            else -> try {
                TapTeraProof.create(ring, signer, 0L)
            } catch (e: Exception) {
                throw LetheException.HandshakeError("TERA fail-closed: cannot create own TERA proof: ${e.message}")
            }
        }
    }
}

/** Sender-side configuration for a v2/v3 session. */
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
    val sessionId: ByteArray = Crypto.randomBytes(16),
    /**
     * Key schedule for new packages. Defaults to the v3 FSKE ratchet
     * ("fske_ratchet_v3") used by the product flow; pass null for a legacy
     * v2 package (v2 per-chunk HKDF key separation, not forward-secret).
     */
    val schedule: String? = V3.SCHEDULE_RATCHET,
    /**
     * Fresh measured AOTBC input for the signed extra verification round
     * (D-AOTBC). Required when Tap1 scored < 0.70 (valid gates). If null and
     * the extra round is triggered, the session fails closed.
     */
    val extraAotbc: AotbcInput? = null,
    /** Optional per-round provider for a fresh extra measurement; overrides [extraAotbc]. */
    val extraAotbcProvider: (() -> AotbcInput)? = null
)

/**
 * Result of a v2/v3 sender/receiver session.
 *
 * Sender results carry no key material (`masterKey` / `manifestKey` are empty)
 * and `ciphertextFile == null`. Receiver results carry a staged ciphertext
 * file plus copies of the slot key and manifest key; callers MUST wipe
 * `masterKey` and `manifestKey` after ingesting/using the package.
 *
 * `schedule == null` is the legacy v2 path and `masterKey` is the v2 master
 * key. `schedule == "fske_ratchet_v3"` is the v3 ratchet path and `masterKey`
 * carries the 32-byte `chainRoot` (the value persisted in the KeySlot), never
 * the v3 master key, which is wiped immediately after derivation.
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
    val selectedPolicy: PolicyV2,
    /** null = legacy v2 per-chunk HKDF; "fske_ratchet_v3" = v3 ratchet. */
    val schedule: String? = null,
    /** True when a signed AOTBC extra round was verified and bound into the keys. */
    val extraUsed: Boolean = false,
    val extraMessages: Int = 0,
    /** Peer's accepted per-tap TERA counter from the handshake (host persists this). */
    val peerTeraCounter: Long? = null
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
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
    /** Host-persisted last accepted TERA counter for the pinned peer (strict monotonic tap check). */
    private val peerLastSeenTeraCounter: Long? = null,
    /** Pin-read TERA counter baseline for the peer (tap counter must be >= this). */
    private val peerPinnedTeraCounter: Long? = null,
    /** Called only after a peer tap passes every audit gate with its new TERA counter. */
    private val onPeerTeraCounter: (Long) -> Unit = {}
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
            replaySnapshot = replaySnapshot,
            requireTera = true,
            peerLastSeenTeraCounter = peerLastSeenTeraCounter,
            peerPinnedTeraCounter = peerPinnedTeraCounter,
            onPeerTeraCounter = onPeerTeraCounter
        )
        if (!identity.signer.publicKey.contentEquals(identity.ring.devicePub)) {
            throw LetheException.HandshakeError("identity signing key does not match its ring device key")
        }
        val ownTera = identity.resolveTeraProof()
        val boot = try {
            senderDevice.bootstrapTap(
                OneShotTapFieldV2(),
                receiverId = peerName,
                sessionId = config.sessionId,
                aotbc = config.aotbc,
                tapTera = ownTera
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
        val completeOutcome = try {
            senderDevice.completeHandshakeV3(
                OneShotTapFieldV2().apply { put(tap2) },
                boot.ephemeral,
                tap1
            )
        } catch (e: LetheException) {
            throw LetheException.HandshakeError(e.message ?: "Tap2 authentication failed")
        } finally {
            onReplayMemory(senderDevice.replayMemory)
        }
        val complete: CompleteResult
        var extraUsed = false
        var extraMessages = 0
        when (completeOutcome) {
            is CompleteOutcomeV3.Completed -> {
                complete = completeOutcome.result
            }
            is CompleteOutcomeV3.ExtraRequired -> {
                val pending = completeOutcome.pending
                extraUsed = true
                log(
                    "INFO",
                    "AOTBC score below 0.70 with valid gates — signed extra verification round required " +
                        "(tap1Low=${pending.tap1Low}, tap2Low=${pending.tap2Low})"
                )
                // Phase A (tap1 weak): receiver is the verifier and sends fresh
                // EXTRA challenges; sender answers as the Tap1 owner.
                if (pending.tap1Low) {
                    var expectedRound = 1
                    while (true) {
                        onProgress("AOTBC extra verification round $expectedRound (answering receiver)…")
                        val frame = receiveFrame(channel, FRAME_EXTRA)
                        val challenge = try {
                            ExtraChallengeV3.parseJson(String(frame.payload, Charsets.UTF_8))
                        } catch (e: Exception) {
                            throw LetheException.HandshakeError("malformed extra request: ${e.message}")
                        }
                        if (challenge.forTap != "tap1") {
                            throw LetheException.HandshakeError("unexpected extra request direction")
                        }
                        if (challenge.round != expectedRound) {
                            throw LetheException.HandshakeError(
                                "unexpected extra round ${challenge.round}; expected $expectedRound"
                            )
                        }
                        if (!constantTimeEquals(challenge.sessionId, pending.sessionId)) {
                            throw LetheException.HandshakeError("extra request session mismatch")
                        }
                        if (!constantTimeEquals(challenge.tap1Hash, TapCodecV3Extra.tapHash(pending.tap1)) ||
                            !constantTimeEquals(challenge.tap2Hash, TapCodecV3Extra.tapHash(pending.tap2))
                        ) {
                            throw LetheException.HandshakeError("extra request transcript hash mismatch")
                        }
                        val extraAotbc = config.extraAotbcProvider?.invoke() ?: config.extraAotbc
                            ?: throw LetheException.HandshakeError(
                                "AOTBC extra verification required but no extraAotbc supplied -- fail-closed"
                            )
                        val extra = try {
                            senderDevice.bootstrapExtra(challenge, pending.tap1, pending.tap2, extraAotbc)
                        } catch (e: LetheException) {
                            throw LetheException.HandshakeError(e.message ?: "could not create TapExtra")
                        }
                        sendFrame(channel, FRAME_EXTRA, extra.toJson().toByteArray(Charsets.UTF_8))
                        val extraScore = (extra.meta["trust_score"] as Number).toDouble()
                        if (extraScore >= V3.EXTRA_MIN) break
                        expectedRound += 1
                        if (expectedRound > V3.MAX_EXTRA_ROUNDS) {
                            throw LetheException.HandshakeError(
                                "AOTBC extra fail-closed: score below 0.70 after max extra rounds"
                            )
                        }
                    }
                }
                // Phase B (tap2 weak): sender is the verifier and sends fresh
                // EXTRA challenges; receiver answers as the Tap2 owner.
                if (pending.tap2Low) {
                    var challenge = pending.verifierChallenge
                        ?: throw LetheException.HandshakeError("missing extra challenge for tap2 -- fail-closed")
                    while (true) {
                        onProgress("AOTBC extra verification round ${challenge.round} (verifying receiver)…")
                        sendFrame(channel, FRAME_EXTRA, challenge.toJson().toByteArray(Charsets.UTF_8))
                        val replyFrame = receiveFrame(channel, FRAME_EXTRA)
                        val extra = try {
                            TapExtraV3.fromJson(String(replyFrame.payload, Charsets.UTF_8))
                        } catch (e: Exception) {
                            throw LetheException.HandshakeError("malformed tap_extra: ${e.message}")
                        }
                        val verified = try {
                            senderDevice.receiveExtra(
                                extra, challenge, pending.tap1, pending.tap2,
                                expectedSignerRing = config.expectedPeerRing
                            )
                        } catch (e: LetheException) {
                            throw LetheException.HandshakeError(e.message ?: "extra verification failed")
                        }
                        if (verified.retryRequired) {
                            challenge = verified.nextChallenge
                                ?: throw LetheException.HandshakeError("AOTBC extra fail-closed: missing next challenge")
                            continue
                        }
                        break
                    }
                }
                val extraResult = try {
                    senderDevice.completeExtraHandshake()
                } catch (e: LetheException) {
                    throw LetheException.HandshakeError(e.message ?: "extra handshake completion failed")
                }
                extraMessages = extraResult.extraMessages
                complete = CompleteResult(
                    keys = extraResult.keys,
                    sessionId = extraResult.sessionId,
                    peerName = extraResult.peerName,
                    peerDevicePub = extraResult.peerDevicePub,
                    peerRing = extraResult.peerRing,
                    tap2 = extraResult.tap2,
                    extraHash = extraResult.extraHash,
                    extraUsed = true
                )
            }
        }
        val peerRing = complete.peerRing
        val sessionId = complete.sessionId
        val keys = complete.keys
        val signedPeerName = complete.peerName
        val schedule = config.schedule
        if (!V3.isSupportedSchedule(schedule)) {
            keys.wiped()
            throw LetheException.TransferError("unsupported key schedule: $schedule")
        }
        var v3Keys: SessionKeysV3? = null
        try {
            sendJson(channel, FrameType.ACK, linkedMapOf("status" to "tap2_ok"))
            log(
                "INFO",
                "Tap2 audited (issuer seal, tap signature, challenge response, ring pin, AOTBC, per-tap TERA); " +
                    (if (extraUsed) "AOTBC extra round verified; " else "") +
                    "session keys derived locally"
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

            // v3 ratchet schedule: derive chainRoot/manifest/receipt from the
            // transient handshake master now that totalChunks is known. The
            // master key is wiped in the outer finally immediately after.
            if (schedule == V3.SCHEDULE_RATCHET) {
                val totalChunks = TransferV3.chunkCountForBytes(config.sourceFile.length())
                v3Keys = KeysV3.deriveFromMaster(keys.masterKey, sessionId, totalChunks)
            }

            val flightParent = config.sourceFile.parentFile
                ?: File(System.getProperty("java.io.tmpdir") ?: ".")
            val flightDir = File(flightParent, ".lethe-v2-flight-${sessionId.toHex().take(12)}")
            flightDir.deleteRecursively()
            flightDir.mkdirs()
            val sealedFile = File(flightDir, "payload.enc")
            try {
                onProgress("Sealing and sending v2 flight…")
                val sealStats = try {
                    if (schedule == V3.SCHEDULE_RATCHET) {
                        val v3 = v3Keys!!
                        TransferV3.sealFile(
                            chainRoot = v3.chainRoot,
                            manifestKey = v3.manifestKey,
                            sessionId = sessionId,
                            filename = filename,
                            senderPub = identity.ring.devicePub,
                            receiverPub = peerRing.devicePub,
                            policyDigest = policyDigest,
                            source = config.sourceFile,
                            destination = sealedFile
                        )
                    } else {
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
                    }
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
                    manifestMac = sealStats.manifestMacHex,
                    schedule = schedule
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
                    if (schedule == V3.SCHEDULE_RATCHET) {
                        TransferV3.verifyReceiptMac(
                            receiptKey = v3Keys!!.receiptKey,
                            sessionId = sessionId,
                            manifestMacHex = sealStats.manifestMacHex,
                            ciphertextSize = ciphertextBytes,
                            macHex = ackMac
                        )
                    } else {
                        TransferV2.verifyReceiptMac(
                            receiptKey = keys.receiptKey,
                            sessionId = sessionId,
                            manifestMacHex = sealStats.manifestMacHex,
                            ciphertextSize = ciphertextBytes,
                            macHex = ackMac
                        )
                    }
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
                    selectedPolicy = effectivePolicy,
                    schedule = schedule,
                    extraUsed = extraUsed,
                    extraMessages = extraMessages,
                    peerTeraCounter = senderDevice.lastSeenPeerTeraCounter
                )
            } finally {
                flightDir.deleteRecursively()
            }
        } finally {
            v3Keys?.wiped()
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
        receiverAotbc: AotbcInput,
        workDir: File,
        /** Fresh measured AOTBC input used when the receiver must answer a Tap2 extra round. */
        receiverExtraAotbc: AotbcInput? = null,
        /** Optional override of the receiver's own per-tap TERA proof (defaults to identity). */
        receiverTera: TapTeraProof? = null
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
        if (!identity.signer.publicKey.contentEquals(identity.ring.devicePub)) {
            throw LetheException.HandshakeError("identity signing key does not match its ring device key")
        }
        val receiverDevice = LetheDeviceV2(
            name = identity.name,
            identity = identity.signer,
            ring = identity.ring,
            issuerPub = identity.issuerPub,
            clock = clock,
            replaySnapshot = replaySnapshot,
            requireTera = true,
            peerLastSeenTeraCounter = peerLastSeenTeraCounter,
            peerPinnedTeraCounter = peerPinnedTeraCounter,
            onPeerTeraCounter = onPeerTeraCounter
        )
        val ownTera = receiverTera ?: identity.resolveTeraProof()
        val receiveOutcome = try {
            receiverDevice.receiveTapV3(
                OneShotTapFieldV2().apply { put(tap1) },
                aotbc = receiverAotbc,
                tapTera = ownTera
            )
        } finally {
            onReplayMemory(receiverDevice.replayMemory)
        }
        val tap2Reply: TapMessageV2 = when (receiveOutcome) {
            is ReceiveOutcomeV3.Completed -> receiveOutcome.result.reply
            is ReceiveOutcomeV3.ExtraRequired -> receiveOutcome.reply
        }
        sendFrame(channel, FrameType.TAP, tap2Reply.toJson().toByteArray(Charsets.UTF_8))

        val keys: SessionKeysV2
        val peerRing: Ring
        val sessionId: ByteArray
        val peerName: String
        var extraUsed = false
        var extraMessages = 0
        when (receiveOutcome) {
            is ReceiveOutcomeV3.Completed -> {
                keys = receiveOutcome.result.keys
                peerRing = receiveOutcome.result.peerRing
                sessionId = receiveOutcome.result.sessionId
                peerName = receiveOutcome.result.peerName
            }
            is ReceiveOutcomeV3.ExtraRequired -> {
                val pending = receiveOutcome.pending
                extraUsed = true
                log(
                    "INFO",
                    "AOTBC score below 0.70 with valid gates — signed extra verification round required " +
                        "(tap1Low=${pending.tap1Low}, tap2Low=${pending.tap2Low})"
                )
                // Phase A (tap1 weak): receiver is verifier, drives fresh challenges.
                if (pending.tap1Low) {
                    var challenge = pending.verifierChallenge
                        ?: throw LetheException.HandshakeError("missing extra challenge for tap1 -- fail-closed")
                    while (true) {
                        onProgress("AOTBC extra verification round ${challenge.round} (verifying sender)…")
                        sendFrame(channel, FRAME_EXTRA, challenge.toJson().toByteArray(Charsets.UTF_8))
                        val replyFrame = receiveFrame(channel, FRAME_EXTRA)
                        val extra = try {
                            TapExtraV3.fromJson(String(replyFrame.payload, Charsets.UTF_8))
                        } catch (e: Exception) {
                            throw LetheException.HandshakeError("malformed tap_extra: ${e.message}")
                        }
                        val verified = try {
                            receiverDevice.receiveExtra(
                                extra, challenge, pending.tap1, pending.tap2,
                                expectedSignerRing = expectedPeerRing
                            )
                        } catch (e: LetheException) {
                            throw LetheException.HandshakeError(e.message ?: "extra verification failed")
                        }
                        if (verified.retryRequired) {
                            challenge = verified.nextChallenge
                                ?: throw LetheException.HandshakeError("AOTBC extra fail-closed: missing next challenge")
                            continue
                        }
                        break
                    }
                }
                // Phase B (tap2 weak): sender is verifier and sends fresh
                // challenges; receiver answers as the Tap2 owner with a fresh
                // measured receiverExtraAotbc (fails closed if not supplied).
                if (pending.tap2Low) {
                    var expectedRound = 1
                    while (true) {
                        onProgress("AOTBC extra verification round $expectedRound (answering sender)…")
                        val frame = receiveFrame(channel, FRAME_EXTRA)
                        val challenge = try {
                            ExtraChallengeV3.parseJson(String(frame.payload, Charsets.UTF_8))
                        } catch (e: Exception) {
                            throw LetheException.HandshakeError("malformed extra request: ${e.message}")
                        }
                        if (challenge.forTap != "tap2") {
                            throw LetheException.HandshakeError("unexpected extra request direction")
                        }
                        if (challenge.round != expectedRound) {
                            throw LetheException.HandshakeError(
                                "unexpected extra round ${challenge.round}; expected $expectedRound"
                            )
                        }
                        if (!constantTimeEquals(challenge.sessionId, pending.sessionId)) {
                            throw LetheException.HandshakeError("extra request session mismatch")
                        }
                        if (!constantTimeEquals(challenge.tap1Hash, TapCodecV3Extra.tapHash(pending.tap1)) ||
                            !constantTimeEquals(challenge.tap2Hash, TapCodecV3Extra.tapHash(pending.tap2))
                        ) {
                            throw LetheException.HandshakeError("extra request transcript hash mismatch")
                        }
                        val extraAotbc = receiverExtraAotbc
                            ?: throw LetheException.HandshakeError(
                                "AOTBC extra verification required but no receiverExtraAotbc supplied -- fail-closed"
                            )
                        val extra = try {
                            receiverDevice.createExtra(challenge, pending.tap1, pending.tap2, extraAotbc)
                        } catch (e: LetheException) {
                            throw LetheException.HandshakeError(e.message ?: "could not create TapExtra")
                        }
                        sendFrame(channel, FRAME_EXTRA, extra.toJson().toByteArray(Charsets.UTF_8))
                        val extraScore = (extra.meta["trust_score"] as Number).toDouble()
                        if (extraScore >= V3.EXTRA_MIN) break
                        expectedRound += 1
                        if (expectedRound > V3.MAX_EXTRA_ROUNDS) {
                            throw LetheException.HandshakeError(
                                "AOTBC extra fail-closed: score below 0.70 after max extra rounds"
                            )
                        }
                    }
                }
                val extraResult: ExtraCompleteResultV3 = try {
                    receiverDevice.completeExtraHandshake()
                } catch (e: LetheException) {
                    throw LetheException.HandshakeError(e.message ?: "extra handshake completion failed")
                }
                extraMessages = extraResult.extraMessages
                keys = extraResult.keys
                peerRing = extraResult.peerRing
                sessionId = extraResult.sessionId
                peerName = extraResult.peerName
            }
        }
        if (announcedName != peerName) {
            log("INFO", "HELLO label '$announcedName' differs from the signed Tap1 sender id '$peerName'; using the signed id")
        }
        onProgress("Tap1 audited and ring-pinned - signed Tap2 sent")
        log(
            "INFO",
            "Tap1 audited (issuer seal, tap signature, freshness, replay, AOTBC, ring pin, per-tap TERA); signed Tap2 sent; " +
                (if (extraUsed) "AOTBC extra round verified; " else "") +
                "session keys derived locally"
        )

        var v3Keys: SessionKeysV3? = null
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
            val schedule = envelope.schedule
            if (schedule == V3.SCHEDULE_RATCHET) {
                // v3 ratchet: derive chainRoot/manifestKey/receiptKey from the
                // transient handshake master using the signed chunk count.
                v3Keys = KeysV3.deriveFromMaster(keys.masterKey, sessionId, envelope.chunkCount)
            }
            val activeManifestKey: ByteArray = v3Keys?.manifestKey ?: keys.manifestKey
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
                        activeManifestKey,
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
                    if (schedule == V3.SCHEDULE_RATCHET) {
                        val v3 = v3Keys!!
                        TransferV3.verifyStaged(
                            chainRoot = v3.chainRoot,
                            manifestKey = v3.manifestKey,
                            env = envelope,
                            receiverPub = identity.signer.publicKey,
                            ciphertext = staged
                        )
                    } else {
                        TransferV2.verifyStaged(
                            keys = keys,
                            env = envelope,
                            receiverPub = identity.signer.publicKey,
                            ciphertext = staged
                        )
                    }
                } catch (e: LetheException.TransferError) {
                    throw e
                } catch (e: LetheException) {
                    throw LetheException.TransferError(
                        e.message ?: "pre-accept tag verification failed",
                        e
                    )
                }
                val receiptMacHex = if (schedule == V3.SCHEDULE_RATCHET) {
                    TransferV3.receiptMacHex(
                        receiptKey = v3Keys!!.receiptKey,
                        sessionId = sessionId,
                        manifestMacHex = envelope.manifestMac,
                        ciphertextSize = ciphertextSize
                    )
                } else {
                    TransferV2.receiptMacHex(
                        receiptKey = keys.receiptKey,
                        sessionId = sessionId,
                        manifestMacHex = envelope.manifestMac,
                        ciphertextSize = ciphertextSize
                    )
                }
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
                    // v3: masterKey carries chainRoot (the KeySlot key), never master.
                    masterKey = (v3Keys?.chainRoot ?: keys.masterKey).copyOf(),
                    manifestKey = (v3Keys?.manifestKey ?: keys.manifestKey).copyOf(),
                    flightElapsedMs = elapsed,
                    selectedPolicy = selectedPolicy,
                    schedule = schedule,
                    extraUsed = extraUsed,
                    extraMessages = extraMessages,
                    peerTeraCounter = receiverDevice.lastSeenPeerTeraCounter
                )
            } catch (e: Exception) {
                staged.delete()
                throw if (e is LetheException) e else LetheException.TransferError(
                    "receiving flight failed: ${e.message}", e
                )
            }
        } finally {
            v3Keys?.wiped()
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

        /** Next free FrameType after ERROR=8 (see link/FrameChannel.kt): signed AOTBC extra round. */
        const val FRAME_EXTRA = 9
    }
}
