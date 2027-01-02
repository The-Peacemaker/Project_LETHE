package com.projectlethe.app.selftest

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.TapCodec as V1TapCodec
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toBase64
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.CoRDe
import com.projectlethe.app.core.v2.EnvelopeV2
import com.projectlethe.app.core.v2.InMemoryTapFieldV2
import com.projectlethe.app.core.v2.KeysV2
import com.projectlethe.app.core.v2.LetheDeviceV2
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PinClass
import com.projectlethe.app.core.v2.PinVaultState
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.SessionKeysV2
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TapMessageV2
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.V2
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets

private const val V2_ATTACK_NOW = 1_790_000_000L
private const val V2_ATTACK_FILENAME = "report.pdf.enc"

private fun atkV2Identity(label: String): SoftwareIdentity =
    SoftwareIdentity(label.toByteArray(StandardCharsets.UTF_8).sha256())

// Fresh runtime ephemeral issuer key for this attack battery (no factory seed
// is compiled into or needed by the battery).
private val atkV2IssuerSeedHolder = object : ThreadLocal<ByteArray>() {
    override fun initialValue(): ByteArray = Crypto.generateEd25519Seed()
}
private fun atkV2IssuerSeed(): ByteArray = atkV2IssuerSeedHolder.get()
private fun atkV2IssuerPub(): ByteArray = Crypto.ed25519PublicFromSeed(atkV2IssuerSeed())

private fun atkV2Ring(identity: SoftwareIdentity, label: String): Ring =
    Ring.provision(
        devicePublicKey = identity.publicKey,
        recoveryCode = "recovery-$label",
        issuerPrivateSeed = atkV2IssuerSeed(),
        ownerId = label.toByteArray(StandardCharsets.UTF_8).sha256().copyOf(16)
    )

private fun atkV2Device(
    name: String,
    clock: () -> Long = { V2_ATTACK_NOW }
): LetheDeviceV2 {
    val identity = atkV2Identity("identity-$name")
    return LetheDeviceV2(
        name = name,
        identity = identity,
        ring = atkV2Ring(identity, name),
        issuerPub = atkV2IssuerPub(),
        clock = clock
    )
}

private fun atkV2Meta(
    sender: String,
    receiver: String,
    sessionHex: String,
    ts: Long = V2_ATTACK_NOW,
    trust: Double? = null,
    aotbc: AotbcInput = AotbcInput(420.0, 0.02, 0, true)
): Map<String, Any?> {
    val map = linkedMapOf<String, Any?>(
        "sender" to sender,
        "receiver" to receiver,
        "session" to sessionHex,
        "ts" to ts,
        "trust_score" to (trust ?: aotbc.score()),
        "aotbc" to aotbc.asMap()
    )
    return map
}

private fun atkV2Session(offset: Int = 1): ByteArray =
    ByteArray(16) { (it + offset).toByte() }

private fun atkV2Keys(session: ByteArray): SessionKeysV2 =
    KeysV2.derive(ByteArray(32) { (it * 3 + 1).toByte() }, session)

private fun atkV2SenderPub(): ByteArray = atkV2Identity("flight-sender").publicKey
private fun atkV2ReceiverPub(): ByteArray = atkV2Identity("flight-receiver").publicKey
private fun atkV2PolicyDigest(): ByteArray = ByteArray(32) { (it + 0x21).toByte() }

private fun atkV2Envelope(
    policy: PolicyV2,
    policies: List<PolicyV2> = emptyList(),
    sender: SoftwareIdentity = atkV2Identity("policy-sender"),
    session: ByteArray = atkV2Session(),
    ciphertext: ByteArray = ByteArray(64) { (it * 7).toByte() },
    chunkCount: Int = 1
): EnvelopeV2 {
    val digest = ciphertext.sha256()
    val manifestKey = ByteArray(32) { 0x5A }
    val mac = TransferV2.manifestMac(
        manifestKey, session, ciphertext.size.toLong(), chunkCount, digest
    ).toHex()
    return PccpV2.seal(
        filename = V2_ATTACK_FILENAME,
        policy = policy,
        sender = sender,
        sessionId = session,
        ciphertextDigest = digest,
        ciphertextSize = ciphertext.size.toLong(),
        chunkCount = chunkCount,
        manifestMac = mac,
        policies = policies
    )
}

private fun atkV2OpenRecomputed(
    keys: SessionKeysV2,
    ciphertext: ByteArray,
    chunkCount: Int,
    filename: String = V2_ATTACK_FILENAME,
    senderPub: ByteArray = atkV2SenderPub(),
    receiverPub: ByteArray = atkV2ReceiverPub(),
    policyDigest: ByteArray = atkV2PolicyDigest()
): ByteArray {
    val digest = ciphertext.sha256()
    val mac = TransferV2.manifestMac(
        keys.manifestKey, keys.sessionId, ciphertext.size.toLong(), chunkCount, digest
    ).toHex()
    return TransferV2.openBytes(
        keys.masterKey, keys.manifestKey, keys.sessionId, filename,
        senderPub, receiverPub, policyDigest, ciphertext,
        ciphertext.size.toLong(), chunkCount, digest, mac
    )
}

private fun ByteArray.v2ContainsSubsequence(needle: ByteArray): Boolean {
    if (needle.isEmpty() || needle.size > size) return false
    outer@ for (i in 0..(size - needle.size)) {
        for (j in needle.indices) {
            if (this[i + j] != needle[j]) continue@outer
        }
        return true
    }
    return false
}

/**
 * Adversarial battery for the v2 protocol. Every scenario must be rejected
 * cleanly; failures are reported with a `BREACH:` detail.
 */
object ProtocolAttackBatteryV2 {
    fun run(workDir: File): SuiteResult {
        val results = ArrayList<CheckResult>()
        fun attack(id: Int, name: String, block: () -> String) {
            val started = System.nanoTime()
            val result = try {
                CheckResult(id, name, true, block(), (System.nanoTime() - started) / 1_000_000L)
            } catch (t: Throwable) {
                CheckResult(
                    id, name, false,
                    "BREACH: " + (t.message ?: t::class.java.simpleName).take(360),
                    (System.nanoTime() - started) / 1_000_000L
                )
            }
            results += result
        }

        attack(1, "Wiretap sees only ciphertext; session keys absent from taps") {
            val alice = atkV2Device("alice")
            val bob = atkV2Device("bob")
            val session = atkV2Session()
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "bob", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val received = bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val complete = alice.completeHandshake(field, boot.ephemeral, boot.message)
            assertTrue(complete.masterKey.contentEquals(received.masterKey), "honest handshake did not agree")
            val keys = complete.keys
            val marker = "the minutes of the meeting -- eyes only".toByteArray(StandardCharsets.UTF_8)
            val sealed = TransferV2.sealBytes(
                keys, "minutes.txt.enc", alice.ring.devicePub, bob.ring.devicePub,
                atkV2PolicyDigest(), marker
            )
            assertTrue(
                !String(sealed.ciphertext, StandardCharsets.ISO_8859_1).contains("the minutes"),
                "ciphertext leaked plaintext marker"
            )
            for (secret in listOf(keys.masterKey, keys.manifestKey, keys.receiptKey)) {
                val hex = secret.toHex()
                val b64 = secret.toBase64()
                for (tap in listOf(boot.message, received.reply)) {
                    val json = tap.toJson().toByteArray(StandardCharsets.UTF_8)
                    val canon = tap.canonV2()
                    val jsonText = String(json, StandardCharsets.UTF_8)
                    assertTrue(!json.v2ContainsSubsequence(secret), "key bytes found in tap JSON")
                    assertTrue(!canon.v2ContainsSubsequence(secret), "key bytes found in tap canonical bytes")
                    assertTrue(!jsonText.contains(hex), "key hex found in tap JSON")
                    assertTrue(!jsonText.contains(b64), "key base64 found in tap JSON")
                }
            }
            "Ciphertext contains no plaintext marker; master/manifest/receipt keys absent from Tap1/Tap2"
        }

        attack(2, "v1 tap replay / domain downgrade rejected") {
            val identity = atkV2Identity("downgrade")
            val ring = atkV2Ring(identity, "downgrade")
            val eph = ByteArray(32) { 1 }
            val nonce = ByteArray(16) { 2 }
            val challenge = ByteArray(32) { 3 }
            val sessionHex = atkV2Session().toHex()
            val meta = atkV2Meta("alice", "bob", sessionHex)
            val v1 = V1TapCodec.signMessage("tap1", "alice", identity, ring, eph, nonce, challenge, meta, null)
            assertTrue(v1.verify(), "v1 self-signature should verify in v1")
            val asV2 = TapMessageV2("tap1", "alice", ring, eph, nonce, challenge, meta, v1.signature, null)
            assertTrue(!asV2.verify(), "v1 signature verified as v2")
            val field = InMemoryTapFieldV2()
            field.put(asV2)
            val message = failClosed { atkV2Device("bob").receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "signature invalid", "v1 tap replay")
            val v1Transport = JSONObject(v1.toJson()).put("version", 1).toString()
            val downgrade = failClosed { TapCodecV2.fromJson(v1Transport) }
            requireContains(downgrade, "version", "v1 transport downgrade")
            "v1 signature does not verify as v2 and version=1 transport is rejected at decode: $downgrade"
        }

        attack(3, "Tap signature forgery rejected") {
            val alice = atkV2Device("alice")
            val bob = atkV2Device("bob")
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "bob", sessionId = atkV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            val eve = atkV2Identity("eve")
            val forged = TapCodecV2.signMessage(
                "tap1", boot.message.senderId, eve, boot.message.ring,
                KeysV2.newEphemeral().publicKey, boot.message.nonce,
                boot.message.challenge, boot.message.meta, null
            )
            field.put(forged)
            val message = failClosed { bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "tap signature invalid", "signature forgery")
            "Transcript re-signed by a non-ring-bound key is rejected: $message"
        }

        attack(4, "Swapped ephemeral public key rejected on Tap1 and Tap2") {
            val alice = atkV2Device("alice")
            val bob = atkV2Device("bob")
            val session = atkV2Session()
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "bob", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val swapped = boot.message.copy(ephPub = ByteArray(32) { 0x77 })
            assertTrue(!swapped.verify(), "swapped Tap1 eph_pub still verified")
            val field2 = InMemoryTapFieldV2()
            field2.put(swapped)
            val message = failClosed { bob.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "signature invalid", "swapped Tap1 eph pub")
            val field3 = InMemoryTapFieldV2()
            val boot2 = alice.bootstrapTap(field3, "bob", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val received = bob.receiveTap(field3, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val badTap2 = received.reply.copy(ephPub = ByteArray(32) { 0x66 })
            assertTrue(!badTap2.verify(), "swapped Tap2 eph_pub still verified")
            val field4 = InMemoryTapFieldV2()
            field4.put(badTap2)
            val message2 = failClosed { alice.completeHandshake(field4, boot2.ephemeral, boot2.message) }
            requireContains(message2, "signature invalid", "swapped Tap2 eph pub")
            "Both swapped ephemeral keys break the signed transcript: $message"
        }

        attack(5, "Wrong receiver label rejected on Tap1 and Tap2") {
            val alice = atkV2Device("alice")
            val bob = atkV2Device("b")
            val charlie = atkV2Device("charlie")
            val session = atkV2Session()
            val field = InMemoryTapFieldV2()
            alice.bootstrapTap(field, "bravo", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val message = failClosed { charlie.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "addressed to 'bravo'", "wrong receiver Tap1")
            val field2 = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field2, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val received = bob.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val wrongMeta = received.reply.meta.toMutableMap().also { it["receiver"] = "zulu" }
            val wrongTap2 = TapCodecV2.signMessage(
                "tap2", "b", bob.identity, bob.ring,
                received.reply.ephPub, received.reply.nonce, received.reply.challenge,
                wrongMeta, received.reply.response
            )
            val field3 = InMemoryTapFieldV2()
            field3.put(wrongTap2)
            val message2 = failClosed { alice.completeHandshake(field3, boot.ephemeral, boot.message) }
            requireContains(message2, "addressed to someone else", "wrong receiver Tap2")
            "Addressed device label is enforced on both directions: $message"
        }

        attack(6, "Wrong session id rejected on Tap2 completion") {
            val alice = atkV2Device("a")
            val bob = atkV2Device("b")
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "b", sessionId = atkV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            val received = bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val otherSessionHex = ByteArray(16) { 0x42 }.toHex()
            val swappedMeta = received.reply.meta.toMutableMap().also { it["session"] = otherSessionHex }
            val swapped = received.reply.copy(meta = swappedMeta)
            val field2 = InMemoryTapFieldV2()
            field2.put(swapped)
            val message = failClosed { alice.completeHandshake(field2, boot.ephemeral, boot.message) }
            requireContains(message, "session mismatch", "wrong session")
            "Cross-wired session id refused before key derivation: $message"
        }

        attack(7, "Challenge mismatch rejected") {
            val alice = atkV2Device("a")
            val bob = atkV2Device("b")
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "b", sessionId = atkV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            val received = bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val mismatched = received.reply.copy(challenge = ByteArray(32) { 0x55 })
            val field2 = InMemoryTapFieldV2()
            field2.put(mismatched)
            val message = failClosed { alice.completeHandshake(field2, boot.ephemeral, boot.message) }
            requireContains(message, "challenge mismatch", "challenge mismatch")
            "Tap2 must echo the original 32-byte challenge: $message"
        }

        attack(8, "Response transcript swap (tap1 hash binding) rejected") {
            val alice = atkV2Device("a")
            val bob = atkV2Device("b")
            val session = atkV2Session()
            val sessionHex = session.toHex()
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val received = bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val wrongTap1Hash = ByteArray(32) { 0x33 }
            val swappedResponse = bob.identity.sign(
                TapCodecV2.canonicalResponse(
                    wrongTap1Hash, boot.message.challenge, "b", bob.ring, sessionHex
                )
            )
            val maliciousTap2 = TapCodecV2.signMessage(
                "tap2", "b", bob.identity, bob.ring,
                received.reply.ephPub, ByteArray(16) { 0x77 }, boot.message.challenge,
                received.reply.meta, swappedResponse
            )
            val field2 = InMemoryTapFieldV2()
            field2.put(maliciousTap2)
            val message = failClosed { alice.completeHandshake(field2, boot.ephemeral, boot.message) }
            requireContains(message, "challenge-response failed", "response transcript swap")
            "A response signed over another Tap1 hash fails transcript binding: $message"
        }

        attack(9, "Forged ring issuer rejected") {
            val issuerPub = atkV2IssuerPub()
            val identity = atkV2Identity("forged-device")
            val wrongIssuerSeed = ByteArray(32) { 0x11 }
            val forgedRing = Ring.provision(
                identity.publicKey, "recovery", wrongIssuerSeed, ByteArray(16) { 5 }
            )
            val forgedDevice = LetheDeviceV2(
                name = "forger", identity = identity, ring = forgedRing,
                issuerPub = issuerPub, clock = { V2_ATTACK_NOW }
            )
            val field = InMemoryTapFieldV2()
            forgedDevice.bootstrapTap(field, "b", sessionId = atkV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            val message = failClosed { atkV2Device("b").receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "ring signature invalid", "forged issuer ring")
            "Audit rejects a ring not sealed by the pinned issuer: $message"
        }

        attack(10, "Cloned ring with alien keystore cannot authenticate") {
            val victim = atkV2Device("victim")
            val mallory = atkV2Identity("mallory")
            val cloneRing = Ring.unpack(victim.ring.pack())
            assertTrue(cloneRing.verify(atkV2IssuerPub()), "clone should look issuer-valid")
            val clonedTap = TapCodecV2.signMessage(
                "tap1", "mallory", mallory, cloneRing,
                ByteArray(32) { 1 }, ByteArray(16) { 2 }, ByteArray(32) { 3 },
                atkV2Meta("mallory", "b", atkV2Session().toHex()), null
            )
            assertTrue(!clonedTap.verify(), "cloned ring signature unexpectedly verified")
            val field = InMemoryTapFieldV2()
            field.put(clonedTap)
            val message = failClosed { atkV2Device("b").receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "tap signature invalid", "cloned ring")
            "Copied ring bytes lack the bound device private key: $message"
        }

        attack(11, "Replayed nonce rejected on Tap1 and Tap2") {
            val alice = atkV2Device("a")
            val bob = atkV2Device("b")
            val session = atkV2Session()
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
            bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val replayField = InMemoryTapFieldV2()
            replayField.put(boot.message)
            val message = failClosed { bob.receiveTap(replayField, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "replay", "replayed Tap1")
            val field2 = InMemoryTapFieldV2()
            val boot2 = alice.bootstrapTap(field2, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val received = bob.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true))
            alice.completeHandshake(field2, boot2.ephemeral, boot2.message)
            val replayTap2 = InMemoryTapFieldV2()
            replayTap2.put(received.reply)
            val message2 = failClosed {
                alice.completeHandshake(replayTap2, KeysV2.newEphemeral(), boot2.message)
            }
            requireContains(message2, "replay", "replayed Tap2")
            "Nonce replay memory rejects reuse in both directions: $message"
        }

        attack(12, "Stale timestamp rejected") {
            val past = atkV2Device("past", clock = { V2_ATTACK_NOW - 3600L })
            val bob = atkV2Device("bob")
            val field = InMemoryTapFieldV2()
            past.bootstrapTap(field, "bob", sessionId = atkV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            val message = failClosed { bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "stale", "stale timestamp")
            val future = atkV2Device("future", clock = { V2_ATTACK_NOW + 61L })
            val field2 = InMemoryTapFieldV2()
            future.bootstrapTap(field2, "bob", sessionId = atkV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            val message2 = failClosed { bob.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message2, "stale", "future timestamp")
            "Timestamps outside the ±60 s window fail closed: $message"
        }

        attack(13, "Weak AOTBC and missing aotbc fail closed") {
            val alice = atkV2Device("alice")
            val bob = atkV2Device("bob")
            val weak = AotbcInput(420.0, 0.02, 0, false)
            assertTrue(weak.score() < V2.AOTBC_MIN, "weak measured score should be below 0.7")
            val field = InMemoryTapFieldV2()
            alice.bootstrapTap(field, "bob", aotbc = weak, sessionId = atkV2Session())
            val message = failClosed { bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "fail-closed", "weak measured AOTBC")
            // Legacy meta with trust_score but no aotbc must be rejected at audit.
            val session = atkV2Session()
            val legacyMeta = atkV2Meta("alice", "bob", session.toHex()).toMutableMap().also {
                it.remove("aotbc")
                it["trust_score"] = 1.0
            }
            val unsignedLegacy = TapMessageV2(
                "tap1", alice.name, alice.ring, KeysV2.newEphemeral().publicKey,
                Crypto.randomBytes(16), Crypto.randomBytes(32), legacyMeta, ByteArray(0), null
            )
            val signedLegacy = unsignedLegacy.copy(
                signature = alice.identity.sign(unsignedLegacy.canonV2())
            )
            val field2 = InMemoryTapFieldV2()
            field2.put(signedLegacy)
            val message2 = failClosed { bob.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message2, "aotbc", "missing measured aotbc")
            val badMeta = atkV2Meta("alice", "bob", session.toHex()).toMutableMap().also {
                it.remove("aotbc")
            }
            val decodeError = failClosed {
                TapCodecV2.signMessage(
                    "tap1", "alice", alice.identity, alice.ring,
                    ByteArray(32) { 1 }, ByteArray(16) { 2 }, ByteArray(32) { 3 },
                    badMeta, null
                )
            }
            requireContains(decodeError, "aotbc", "missing aotbc sign/decode")
            "Weak measured score ${weak.score()} and legacy tap without meta.aotbc are rejected: $message"
        }

        attack(14, "AOTBC component/trust_score mismatch rejected") {
            val alice = atkV2Device("alice")
            val bob = atkV2Device("bob")
            val mismatchedMeta = atkV2Meta(
                "alice", "bob", atkV2Session().toHex(), trust = 1.0,
                aotbc = AotbcInput(420.0, 0.02, 0, true) // score 0.985 != trust 1.0
            )
            val msg = TapCodecV2.signMessage(
                "tap1", "alice", alice.identity, alice.ring,
                ByteArray(32) { 1 }, ByteArray(16) { 2 }, ByteArray(32) { 3 },
                mismatchedMeta, null
            )
            val field = InMemoryTapFieldV2()
            field.put(msg)
            val message = failClosed { bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "component mismatch", "AOTBC component mismatch")
            val badAotbc = linkedMapOf<String, Any?>(
                "tap_ms" to 420.0, "motion_var" to -0.1, "retries" to 0, "attestation" to true
            )
            val malformed = failClosed { AotbcInput.fromMap(badAotbc) }
            requireContains(malformed, "motion_var", "malformed AOTBC")
            "Reported trust_score must match recomputed AOTBC score, malformed components fail closed"
        }

        attack(15, "All-zero X25519 peer rejected") {
            val alice = atkV2Device("alice")
            val bob = atkV2Device("bob")
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "bob", sessionId = atkV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            val received = bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val unsigned = received.reply.copy(ephPub = ByteArray(32), signature = ByteArray(0))
            val zeroTap2 = unsigned.copy(signature = bob.identity.sign(unsigned.canonV2()))
            val field2 = InMemoryTapFieldV2()
            field2.put(zeroTap2)
            val message = failClosed { alice.completeHandshake(field2, boot.ephemeral, boot.message) }
            requireContains(message, "zero", "zero X25519 peer in Tap2")
            val direct = failClosed { Crypto.x25519Shared(ByteArray(32) { 1 }, ByteArray(32)) }
            requireContains(direct, "zero", "direct zero peer")
            val shortShared = failClosed { KeysV2.derive(ByteArray(31), atkV2Session()) }
            requireContains(shortShared, "32 bytes", "short shared secret")
            "All-zero peer/shared secret rejected before derivation: $message"
        }

        attack(16, "Tampered frame byte rejected by GCM tag") {
            val session = atkV2Session()
            val keys = atkV2Keys(session)
            val plaintext = ByteArray(1000) { (it * 9).toByte() }
            val sealed = TransferV2.sealBytes(
                keys, V2_ATTACK_FILENAME, atkV2SenderPub(), atkV2ReceiverPub(),
                atkV2PolicyDigest(), plaintext
            )
            val tampered = sealed.ciphertext.copyOf()
            tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
            val message = failClosed { atkV2OpenRecomputed(keys, tampered, sealed.stats.chunkCount) }
            requireContains(message, "chunk tag failed", "tampered frame byte")
            "One flipped ciphertext byte with recomputed manifest still fails GCM: $message"
        }

        attack(17, "Swapped chunk index/order rejected via nonce and AAD") {
            val session = atkV2Session()
            val keys = atkV2Keys(session)
            val plaintext = ByteArray(65536 + 100) { 'A'.code.toByte() }
            val sealed = TransferV2.sealBytes(
                keys, V2_ATTACK_FILENAME, atkV2SenderPub(), atkV2ReceiverPub(),
                atkV2PolicyDigest(), plaintext
            )
            val frame0Size = 1 + 12 + 4 + 65536 + 16
            val frame0 = sealed.ciphertext.copyOfRange(0, frame0Size)
            val frame1 = sealed.ciphertext.copyOfRange(frame0Size, sealed.ciphertext.size)
            val reordered = frame1 + frame0
            val message1 = failClosed { atkV2OpenRecomputed(keys, reordered, 2) }
            requireContains(message1, "nonce mismatch", "reordered chunks")
            val tamperedNonce = sealed.ciphertext.copyOf()
            tamperedNonce[1 + 7] = (tamperedNonce[1 + 7].toInt() xor 1).toByte()
            val message2 = failClosed { atkV2OpenRecomputed(keys, tamperedNonce, 2) }
            requireContains(message2, "nonce mismatch", "swapped chunk index")
            val wrongReceiver = atkV2ReceiverPub().copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            val message3 = failClosed {
                atkV2OpenRecomputed(keys, sealed.ciphertext, 2, receiverPub = wrongReceiver)
            }
            requireContains(message3, "chunk tag failed", "AAD receiver binding")
            "Reordering, index tampering and AAD context changes all fail closed: $message1"
        }

        attack(18, "Truncated flight (partial frame / missing frames) rejected") {
            val session = atkV2Session()
            val keys = atkV2Keys(session)
            val plaintext = ByteArray(65536 + 500) { (it * 7).toByte() }
            val sealed = TransferV2.sealBytes(
                keys, V2_ATTACK_FILENAME, atkV2SenderPub(), atkV2ReceiverPub(),
                atkV2PolicyDigest(), plaintext
            )
            val truncated = sealed.ciphertext.copyOf(sealed.ciphertext.size - 10)
            val message1 = failClosed { atkV2OpenRecomputed(keys, truncated, 2) }
            requireContains(message1, "truncated", "truncated frame body")
            val frame0Size = 1 + 12 + 4 + 65536 + 16
            val onlyFirst = sealed.ciphertext.copyOfRange(0, frame0Size)
            val message2 = failClosed { atkV2OpenRecomputed(keys, onlyFirst, 2) }
            requireContains(message2, "truncated flight", "missing frames")
            "Partial frame and missing frames fail closed: $message2"
        }

        attack(19, "Trailing bytes after final frame rejected") {
            val session = atkV2Session()
            val keys = atkV2Keys(session)
            val plaintext = ByteArray(65536 + 500) { (it * 7).toByte() }
            val sealed = TransferV2.sealBytes(
                keys, V2_ATTACK_FILENAME, atkV2SenderPub(), atkV2ReceiverPub(),
                atkV2PolicyDigest(), plaintext
            )
            val trailing = sealed.ciphertext + byteArrayOf(0x02, 0, 0, 0)
            val message = failClosed { atkV2OpenRecomputed(keys, trailing, 2) }
            requireContains(message, "trailing bytes", "trailing bytes")
            "Exact frame count must be consumed; extra bytes reject: $message"
        }

        attack(20, "Wrong chunk key / FSKE index binding rejected") {
            val session = atkV2Session()
            val keys = atkV2Keys(session)
            val plaintext = ByteArray(5000) { (it * 3).toByte() }
            val sealed = TransferV2.sealBytes(
                keys, V2_ATTACK_FILENAME, atkV2SenderPub(), atkV2ReceiverPub(),
                atkV2PolicyDigest(), plaintext
            )
            val wrongMaster = ByteArray(32) { (it + 0x55).toByte() }
            val wrongKeys = SessionKeysV2(wrongMaster, keys.manifestKey, keys.receiptKey, keys.sessionId)
            val message = failClosed {
                atkV2OpenRecomputed(wrongKeys, sealed.ciphertext, sealed.stats.chunkCount)
            }
            requireContains(message, "chunk tag failed", "wrong master / chunk key")
            assertTrue(
                !KeysV2.chunkKey(keys.masterKey, session, 0, 1)
                    .contentEquals(KeysV2.chunkKey(keys.masterKey, session, 0, 2)),
                "FSKE must bind totalChunks"
            )
            val wrongTotal = failClosed {
                atkV2OpenRecomputed(keys, sealed.ciphertext, 2)
            }
            // Claiming two chunks changes manifest key input and frame count.
            assertTrue(wrongTotal.isNotEmpty(), "wrong chunk count was accepted")
            "Wrong master key fails GCM and FSKE totalChunks is bound: $message"
        }

        attack(21, "Manifest MAC tamper rejected") {
            val session = atkV2Session()
            val keys = atkV2Keys(session)
            val ciphertext = ByteArray(64) { (it * 7).toByte() }
            val digest = ciphertext.sha256()
            val goodMac = TransferV2.manifestMac(
                keys.manifestKey, session, ciphertext.size.toLong(), 1, digest
            ).toHex()
            val forgedMac = if (goodMac.last() == '0') {
                goodMac.dropLast(1) + "1"
            } else {
                goodMac.dropLast(1) + "0"
            }
            val message = failClosed {
                TransferV2.openBytes(
                    keys.masterKey, keys.manifestKey, keys.sessionId, V2_ATTACK_FILENAME,
                    atkV2SenderPub(), atkV2ReceiverPub(), atkV2PolicyDigest(),
                    ciphertext, ciphertext.size.toLong(), 1, digest, forgedMac
                )
            }
            requireContains(message, "manifest MAC invalid", "manifest MAC tamper")
            val sender = atkV2Identity("policy-sender")
            val env = PccpV2.seal(
                V2_ATTACK_FILENAME, PolicyV2(recipient = "*", recipientPub = "*"), sender,
                session, digest, ciphertext.size.toLong(), 1, forgedMac
            )
            assertTrue(!env.checkManifestMac(keys.manifestKey, ciphertext.size.toLong(), 1, digest), "forged manifest MAC accepted")
            "Forged manifest MAC fails open and envelope verification: $message"
        }

        attack(22, "Receipt MAC tamper rejected") {
            val session = atkV2Session()
            val keys = atkV2Keys(session)
            val ciphertext = ByteArray(10) { it.toByte() }
            val digest = ciphertext.sha256()
            val manifestHex = TransferV2.manifestMac(
                keys.manifestKey, session, ciphertext.size.toLong(), 1, digest
            ).toHex()
            val receiptHex = TransferV2.receiptMac(
                keys.receiptKey, session, manifestHex, ciphertext.size.toLong()
            ).toHex()
            assertTrue(
                TransferV2.verifyReceiptMac(
                    keys.receiptKey, session, manifestHex, ciphertext.size.toLong(), receiptHex
                ),
                "honest receipt MAC did not verify"
            )
            val flipped = if (receiptHex.last() == '0') {
                receiptHex.dropLast(1) + "1"
            } else {
                receiptHex.dropLast(1) + "0"
            }
            assertTrue(
                !TransferV2.verifyReceiptMac(
                    keys.receiptKey, session, manifestHex, ciphertext.size.toLong(), flipped
                ),
                "tampered receipt MAC accepted"
            )
            assertTrue(
                !TransferV2.verifyReceiptMac(
                    keys.receiptKey, ByteArray(16) { 9 }, manifestHex, ciphertext.size.toLong(), receiptHex
                ),
                "wrong-session receipt MAC accepted"
            )
            assertTrue(
                !TransferV2.verifyReceiptMac(
                    keys.receiptKey, session, manifestHex, ciphertext.size.toLong() + 1, receiptHex
                ),
                "wrong-size receipt MAC accepted"
            )
            assertTrue(
                !TransferV2.verifyReceiptMac(
                    ByteArray(32) { 1 }, session, manifestHex, ciphertext.size.toLong(), receiptHex
                ),
                "wrong-key receipt MAC accepted"
            )
            assertTrue(
                !TransferV2.verifyReceiptMac(
                    keys.receiptKey, session, manifestHex, ciphertext.size.toLong(), "zz"
                ),
                "malformed receipt MAC accepted"
            )
            "Flipped, wrong-session, wrong-size, wrong-key and malformed receipt MACs all fail"
        }

        attack(23, "Policy edit invalidates signature and is denied") {
            val bravo = atkV2Identity("bravo")
            val policy = PolicyV2(maxViews = 1, recipient = "bravo", recipientPub = bravo.publicKey.toHex())
            val env = atkV2Envelope(policy)
            assertTrue(env.verifySignature(), "honest envelope did not verify")
            val edited = env.copy(policy = env.policy.copy(maxViews = 999))
            assertTrue(!edited.verifySignature(), "edited policy still verified")
            val message = failClosed { PccpV2.enforcePolicy(edited, "bravo", bravo.publicKey, V2_ATTACK_NOW) }
            requireContains(message, "policy tampered", "policy edit")
            val editedJson = JSONObject(env.toJson()).also {
                it.getJSONObject("policy").put("max_views", 999)
            }.toString()
            val decoded = PccpV2.fromJson(editedJson)
            assertTrue(!decoded.verifySignature(), "JSON policy edit still verified")
            val message2 = failClosed { PccpV2.enforcePolicy(decoded, "bravo", bravo.publicKey, V2_ATTACK_NOW) }
            requireContains(message2, "policy tampered", "JSON policy edit")
            "Editing max_views from 1 to 999 breaks the PCCP signature: $message"
        }

        attack(24, "Wrong recipient public key rejected") {
            val bravo = atkV2Identity("bravo")
            val other = atkV2Identity("other")
            val policy = PolicyV2(recipient = "bravo", recipientPub = other.publicKey.toHex())
            val env = atkV2Envelope(policy)
            assertTrue(PccpV2.selectPolicy(env, "bravo", bravo.publicKey) == null, "wrong pub key matched policy")
            val message = failClosed { PccpV2.enforcePolicy(env, "bravo", bravo.publicKey, V2_ATTACK_NOW) }
            requireContains(message, "recipient binding", "wrong recipient pub")
            "Cryptographic recipient_pub binding overrides matching label: $message"
        }

        attack(25, "Time-lock future, expired and zero-view policies rejected") {
            val futureEnv = atkV2Envelope(
                PolicyV2(notBefore = V2_ATTACK_NOW + 60, recipient = "*", recipientPub = "*")
            )
            val locked = failClosed { PccpV2.enforcePolicy(futureEnv, "anyone", null, V2_ATTACK_NOW) }
            requireContains(locked, "time-locked", "future time-lock")
            val expiredEnv = atkV2Envelope(
                PolicyV2(expiresAt = V2_ATTACK_NOW - 1, recipient = "*", recipientPub = "*")
            )
            val expired = failClosed { PccpV2.enforcePolicy(expiredEnv, "anyone", null, V2_ATTACK_NOW) }
            requireContains(expired, "expired", "expired policy")
            val zeroEnv = atkV2Envelope(
                PolicyV2(maxViews = 0, recipient = "*", recipientPub = "*")
            )
            val zero = failClosed { PccpV2.enforcePolicy(zeroEnv, "anyone", null, V2_ATTACK_NOW) }
            requireContains(zero, "view limit", "zero max_views")
            "not_before, expires_at and max_views gates deny out-of-policy access: $locked / $expired"
        }

        attack(26, "Session-id binding mismatch rejected (PCCP and flight)") {
            val session = atkV2Session()
            val env = atkV2Envelope(PolicyV2(recipient = "*", recipientPub = "*"), session = session)
            val message = failClosed {
                PccpV2.enforcePolicy(env, "anyone", null, V2_ATTACK_NOW, ByteArray(16) { 0x7F })
            }
            requireContains(message, "session binding mismatch", "PCCP session binding")
            val message2 = failClosed {
                PccpV2.enforcePolicy(env, "anyone", null, V2_ATTACK_NOW, "not-a-session")
            }
            requireContains(message2, "session_id", "malformed session hex")
            val keys = atkV2Keys(session)
            val receiverPub = atkV2ReceiverPub()
            val plaintext = ByteArray(500) { it.toByte() }
            val sealed = TransferV2.sealBytes(
                keys, V2_ATTACK_FILENAME, atkV2SenderPub(), receiverPub, atkV2PolicyDigest(), plaintext
            )
            val flightEnv = PccpV2.seal(
                V2_ATTACK_FILENAME,
                PolicyV2(recipientPub = receiverPub.toHex(), recipient = "receiver"),
                atkV2Identity("flight-sender"), session,
                sealed.ciphertext.sha256(), sealed.stats.ciphertextBytes,
                sealed.stats.chunkCount, sealed.stats.manifestMacHex
            )
            val wrongSessionKeys = SessionKeysV2(
                keys.masterKey, keys.manifestKey, keys.receiptKey, ByteArray(16) { 0x44 }
            )
            val message3 = failClosed {
                TransferV2.openBytes(wrongSessionKeys, flightEnv, receiverPub, sealed.ciphertext)
            }
            requireContains(message3, "session binding mismatch", "flight session binding")
            "Cross-wired session ids denied in PCCP and flight open: $message"
        }

        attack(27, "Multi-policy spoof / no-match rejected") {
            val viewer = atkV2Identity("viewer-nomatch")
            val other1 = atkV2Identity("other1")
            val other2 = atkV2Identity("other2")
            val primary = PolicyV2(recipientPub = other1.publicKey.toHex(), recipient = "x")
            val policies = listOf(
                PolicyV2(recipientPub = other2.publicKey.toHex(), recipient = "y"),
                PolicyV2(recipientPub = "*", recipient = "bravo")
            )
            val env = atkV2Envelope(primary, policies)
            assertTrue(PccpV2.selectPolicy(env, "charlie", viewer.publicKey) == null, "no-match viewer matched")
            val message = failClosed {
                PccpV2.enforcePolicy(env, "charlie", viewer.publicKey, V2_ATTACK_NOW)
            }
            requireContains(message, "recipient binding", "multi-policy no match")
            val labelSpoof = atkV2Envelope(
                PolicyV2(recipient = "viewer-nomatch", recipientPub = other1.publicKey.toHex())
            )
            val message2 = failClosed {
                PccpV2.enforcePolicy(labelSpoof, "viewer-nomatch", viewer.publicKey, V2_ATTACK_NOW)
            }
            requireContains(message2, "recipient binding", "label spoof")
            val spoofedJson = JSONObject(env.toJson()).also { obj ->
                obj.getJSONArray("policies").put(
                    JSONObject()
                        .put("max_views", 99)
                        .put("not_before", JSONObject.NULL)
                        .put("expires_at", JSONObject.NULL)
                        .put("recipient", "charlie")
                        .put("recipient_pub", viewer.publicKey.toHex())
                        .put("destruction", "cryptographic_erasure")
                        .put("note", "")
                )
            }.toString()
            val decoded = PccpV2.fromJson(spoofedJson)
            assertTrue(!decoded.verifySignature(), "spoofed multi-policy list still verified")
            val message3 = failClosed {
                PccpV2.enforcePolicy(decoded, "charlie", viewer.publicKey, V2_ATTACK_NOW)
            }
            requireContains(message3, "policy tampered", "multi-policy injection")
            "No-match, matching-label/wrong-pub, and injected policy list all fail closed: $message"
        }

        attack(28, "TERA rollback, clone counter, tampered record and wrong ring binding rejected") {
            val identity = atkV2Identity("tera-rollback")
            val ring = atkV2Ring(identity, "tera-rollback")
            val rec0 = TeraV2.createRecord(ring, identity, 0)
            val rec1 = TeraV2.createRecord(ring, identity, 1)
            val rec2 = TeraV2.createRecord(ring, identity, 2)
            val rollback = failClosed { TeraV2.checkPeerPin(rec1, ring, 2) }
            requireContains(rollback, "rollback", "TERA peer rollback")
            val clone = failClosed { TeraV2.checkSelfAttest(rec1, ring, 0) }
            requireContains(clone, "tamper", "TERA clone counter")
            TeraV2.checkSelfAttest(rec2, ring, 2)
            val replayOld = failClosed { TeraV2.checkSelfAttest(rec1, ring, 2) }
            requireContains(replayOld, "tamper", "TERA replay old record")
            val record = TeraV2.createRecord(ring, identity, 5)
            for (position in listOf(0, 1, 17, 33, 41, 104)) {
                val tampered = record.copyOf()
                tampered[position] = (tampered[position].toInt() xor 0x01).toByte()
                failClosed { TeraV2.parseAndVerify(tampered, ring) }
                assertTrue(!TeraV2.verify(tampered, ring), "tampered TERA record verified at $position")
            }
            val otherIdentity = atkV2Identity("tera-other")
            val otherRing = atkV2Ring(otherIdentity, "tera-other")
            val wrongRing = failClosed { TeraV2.parseAndVerify(record, otherRing) }
            requireContains(wrongRing, "owner", "TERA wrong ring binding")
            val truncated = failClosed { TeraV2.parseAndVerify(record.copyOf(104), ring) }
            requireContains(truncated, "105", "TERA truncated record")
            "Rollback/replay/tampered bytes/wrong ring binding/truncation all rejected: $rollback"
        }

        attack(29, "CoRDe wrong PIN and tampered verifier rejected") {
            var saltCounter = 0
            val state = CoRDe.createState(
                realPin = "246810",
                duressPin = "135791",
                decoyId = "decoy-pkg",
                iterations = 1000,
                saltSource = {
                    saltCounter += 1
                    ByteArray(16) { (saltCounter * 17 + it).toByte() }
                }
            )
            assertTrue(state.classify("000000") == PinClass.NONE, "wrong PIN classified non-NONE")
            assertTrue(state.classify("246810") == PinClass.REAL, "real PIN classification failed")
            val tamperedHash = state.real!!.hash.copyOf().also {
                it[0] = (it[0].toInt() xor 1).toByte()
            }
            val tamperedReal = state.real!!.copy(hash = tamperedHash)
            assertTrue(
                state.copy(real = tamperedReal).classify("246810") == PinClass.NONE,
                "tampered real verifier still accepted real PIN"
            )
            val tamperedDuress = state.duress!!.copy(hash = ByteArray(32) { 0x11 })
            assertTrue(
                state.copy(duress = tamperedDuress).classify("135791") == PinClass.NONE,
                "tampered duress verifier still accepted duress PIN"
            )
            val dup = failClosed { CoRDe.createState("246810", "246810", "decoy", iterations = 10) }
            requireContains(dup, "differ", "duress equals real")
            val missing = failClosed { PinVaultState(enabled = true, real = null, duress = null) }
            requireContains(missing, "requires", "missing verifiers")
            val malformed = failClosed {
                PinVaultState.fromJson(
                    "{\"version\":2,\"enabled\":true,\"real\":null,\"duress\":null,\"decoy_id\":null}"
                )
            }
            requireContains(malformed, "requires", "malformed vault")
            "Wrong PIN returns NONE; tampered hashes, duplicate PINs and malformed vaults fail closed"
        }

        attack(30, "Malformed / truncated tap JSON rejected") {
            val identity = atkV2Identity("malformed")
            val ring = atkV2Ring(identity, "malformed")
            val valid = TapCodecV2.signMessage(
                "tap1", "alice", identity, ring,
                ByteArray(32) { 1 }, ByteArray(16) { 2 }, ByteArray(32) { 3 },
                atkV2Meta("alice", "bob", atkV2Session().toHex()), null
            ).toJson()
            fun mutated(block: (JSONObject) -> Unit): String =
                JSONObject(valid).also(block).toString()
            val badJsons = listOf(
                "{not json",
                mutated { it.remove("version") },
                mutated { it.put("version", 1) },
                mutated { it.put("tag", "tap3") },
                mutated { it.put("ring", ByteArray(127).toBase64()) },
                mutated { it.put("eph_pub", ByteArray(31).toBase64()) },
                mutated { it.put("nonce", ByteArray(15).toBase64()) },
                mutated { it.put("challenge", ByteArray(31).toBase64()) },
                mutated { it.put("signature", ByteArray(63).toBase64()) },
                mutated { it.put("response", ByteArray(64).toBase64()) },
                mutated { it.getJSONObject("meta").put("ts", 1.5) },
                mutated { it.getJSONObject("meta").put("session", "XYZ") },
                mutated { it.getJSONObject("meta").put("trust_score", "high") },
                mutated { it.getJSONObject("meta").put("trust_score", 1.5) },
                mutated { it.getJSONObject("meta").remove("aotbc") },
                mutated {
                    it.getJSONObject("meta").put(
                        "aotbc",
                        JSONObject()
                            .put("tap_ms", 420.0)
                            .put("motion_var", -1.0)
                            .put("retries", 0)
                            .put("attestation", true)
                    )
                },
                mutated { it.getJSONObject("meta").put("sender", "mallory") },
                mutated { it.remove("response") }
            )
            for (json in badJsons) {
                val message = failClosed { TapCodecV2.fromJson(json) }
                assertTrue(message.isNotEmpty(), "empty decode failure message")
            }
            val tap2Missing = mutated {
                it.put("tag", "tap2")
                it.put("response", JSONObject.NULL)
            }
            val message = failClosed { TapCodecV2.fromJson(tap2Missing) }
            requireContains(message, "response", "tap2 without response")
            val badRing = mutated { it.put("ring", ByteArray(127).toBase64()) }
            val ringErr = failClosed { TapCodecV2.fromJson(badRing) }
            requireContains(ringErr, "128", "truncated ring image")
            "${badJsons.size + 1} malformed/truncated tap transport variants rejected before audit"
        }

        return SuiteResult("LETHE v2 attack battery | within the stated threat model", results)
    }
}
