package com.projectlethe.app

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Keys as V1Keys
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.PythonJson as V1PythonJson
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.TapCodec as V1TapCodec
import com.projectlethe.app.core.TapMessage as V1TapMessage
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.hmacSha256
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.sha256Hex
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.wipe
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.CanonicalJsonV2
import com.projectlethe.app.core.v2.CoRDe
import com.projectlethe.app.core.v2.EnvelopeV2
import com.projectlethe.app.core.v2.FlightV2Stats
import com.projectlethe.app.core.v2.InMemoryTapFieldV2
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.KeysV2
import com.projectlethe.app.core.v2.LetheDeviceV2
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PinClass
import com.projectlethe.app.core.v2.PinVaultState
import com.projectlethe.app.core.v2.PinVerifier
import com.projectlethe.app.core.v2.SelfAttestAction
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.SessionKeysV2
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TapFieldV2
import com.projectlethe.app.core.v2.TapMessageV2
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.core.v2.enforcePolicyV2
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files

/**
 * JVM tests for the LETHE v2 protocol core (docs/PROTOCOL_V2.md).
 * Invariants are prefixed `invariant`, adversarial/negative cases `attack`.
 */
class V2ProtocolTest {
    private val now = 1790000000L
    private val session = ByteArray(16) { (it + 1).toByte() }
    private val sessionHex = session.toHex()
    private val flightFilename = "report.pdf.enc"
    private val flightPolicyDigest = ByteArray(32) { (it + 0x21).toByte() }
    private val flightSender = fixedIdentity("flight-sender").publicKey
    private val flightReceiver = fixedIdentity("flight-receiver").publicKey

    // ------------------------------------------------------------- helpers

    private fun fixedIdentity(label: String): SoftwareIdentity =
        SoftwareIdentity(label.toByteArray(StandardCharsets.UTF_8).sha256())

    private fun fixedRing(identity: SoftwareIdentity, label: String): Ring =
        IssuerV2.provisionRing(
            identity.publicKey,
            "recovery-$label",
            label.toByteArray(StandardCharsets.UTF_8).sha256().copyOf(16)
        )

    private fun newDevice(name: String, clock: () -> Long = { now }): LetheDeviceV2 {
        val identity = fixedIdentity("identity-$name")
        return LetheDeviceV2(
            name = name,
            identity = identity,
            ring = fixedRing(identity, name),
            issuerPub = IssuerV2.publicKey,
            clock = clock
        )
    }

    private fun meta(
        sender: String,
        receiver: String,
        sessionHex: String = this.sessionHex,
        ts: Long = now,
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

    private fun flightKeys(sessionId: ByteArray = session): SessionKeysV2 =
        KeysV2.derive(ByteArray(32) { (it * 3 + 1).toByte() }, sessionId)

    private fun sealFlight(
        plaintext: ByteArray,
        keys: SessionKeysV2 = flightKeys(),
        filename: String = flightFilename,
        senderPub: ByteArray = flightSender,
        receiverPub: ByteArray = flightReceiver,
        policyDigest: ByteArray = flightPolicyDigest
    ) = TransferV2.sealBytes(
        keys, filename, senderPub, receiverPub, policyDigest, plaintext
    )

    private fun openWithRecomputed(
        keys: SessionKeysV2,
        ciphertext: ByteArray,
        chunkCount: Int,
        filename: String = flightFilename,
        senderPub: ByteArray = flightSender,
        receiverPub: ByteArray = flightReceiver,
        policyDigest: ByteArray = flightPolicyDigest
    ): ByteArray {
        val digest = ciphertext.sha256()
        val mac = TransferV2.manifestMac(
            keys.manifestKey, keys.sessionId, ciphertext.size.toLong(), chunkCount, digest
        ).toHex()
        return TransferV2.openBytes(
            keys.masterKey, keys.manifestKey, keys.sessionId,
            filename, senderPub, receiverPub, policyDigest, ciphertext,
            ciphertext.size.toLong(), chunkCount, digest, mac
        )
    }

    private fun envelopeFor(
        policy: PolicyV2 = PolicyV2(
            recipient = "bravo",
            recipientPub = fixedIdentity("bravo").publicKey.toHex()
        ),
        policies: List<PolicyV2> = emptyList(),
        ciphertext: ByteArray = ByteArray(64) { (it * 7).toByte() },
        sender: SoftwareIdentity = fixedIdentity("sender"),
        sessionId: ByteArray = session,
        filename: String = "report.pdf.enc",
        chunkCount: Int = 1
    ): EnvelopeV2 {
        val digest = ciphertext.sha256()
        val manifestKey = ByteArray(32) { 0x5A }
        val mac = TransferV2.manifestMac(
            manifestKey, sessionId, ciphertext.size.toLong(), chunkCount, digest
        ).toHex()
        return PccpV2.seal(
            filename = filename,
            policy = policy,
            sender = sender,
            sessionId = sessionId,
            ciphertextDigest = digest,
            ciphertextSize = ciphertext.size.toLong(),
            chunkCount = chunkCount,
            manifestMac = mac,
            policies = policies
        )
    }

    private fun expectLethe(
        expected: Class<out LetheException>? = null,
        contains: String? = null,
        block: () -> Unit
    ): LetheException {
        try {
            block()
        } catch (e: LetheException) {
            if (expected != null && !expected.isInstance(e)) {
                throw AssertionError(
                    "expected ${expected.simpleName}, got ${e::class.java.simpleName}: ${e.message}", e
                )
            }
            if (contains != null && e.message?.contains(contains) != true) {
                throw AssertionError("expected message containing '$contains', got '${e.message}'", e)
            }
            return e
        }
        throw AssertionError("operation was accepted instead of failing closed")
    }

    // =========================================================== invariants

    @Test
    fun invariant01_issuerPinnedKeyAndRingProvisioning() {
        assertTrue("test seed must derive pinned issuer pub", IssuerV2.selfCheck())
        val identity = fixedIdentity("issuer-ring-device")
        val ring = IssuerV2.provisionRing(identity.publicKey, "recovery", ByteArray(16) { 7 })
        assertTrue(IssuerV2.verifyRing(ring))
        assertTrue(ring.verify(IssuerV2.publicKey))
        assertEquals(128, ring.pack().size)
        assertFalse(ring.verify(ByteArray(32)))
    }

    @Test
    fun invariant02_protocolConstantsAndBytePrimitives() {
        assertEquals(2, V2.PROTOCOL_VERSION)
        assertEquals(0.7, V2.AOTBC_MIN, 0.0)
        assertEquals(60L, V2.TP_WINDOW)
        assertEquals(65536, V2.CHUNK)
        assertEquals(12, V2.GCM_NONCE)
        assertEquals(16, V2.GCM_TAG)
        assertEquals("LETHE-TAP-v2", V2.TAP)
        assertEquals("LETHE-RESPONSE-v2", V2.RESPONSE)
        assertEquals("LETHE:v2:master", V2.MASTER)
        assertEquals("LETHE:v2:manifest", V2.MANIFEST)
        assertEquals("LETHE:v2:receipt", V2.RECEIPT)
        assertEquals("LETHE:v2:FSKE", V2.FSKE)
        assertEquals("LETHE:v2:AAD", V2.AAD)
        assertEquals("LETHE:v2:policy", V2.POLICY)
        assertEquals("LETHE:PCCP:v2", V2.PCCP)
        assertEquals("LETHE:TERA:v2", V2.TERA)
        assertEquals("application/vnd.lethe.tera", V2.TERA_MIME)
        assertEquals("application/vnd.lethe.ring", V2.RING_MIME)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), V2.be32(0x01020304))
        assertArrayEquals(
            byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8),
            V2.be64(0x0102030405060708L)
        )
        val payload = "abc".toByteArray(StandardCharsets.UTF_8)
        assertArrayEquals(
            byteArrayOf(0, 0, 0, 3, 'a'.code.toByte(), 'b'.code.toByte(), 'c'.code.toByte()),
            V2.lp(payload)
        )
        assertEquals(0x01020304, V2.readBe32(byteArrayOf(1, 2, 3, 4), 0))
        assertEquals(0x0102030405060708L, V2.readBe64(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8), 0))
    }

    @Test
    fun invariant03_canonicalJsonMatchesCpython() {
        val value = linkedMapOf<String, Any?>(
            "z" to listOf(true, false, null),
            "a" to null,
            "b" to 1.0,
            "c" to 420.0,
            "d" to 0.02,
            "e" to "caf\u00e9",
            "f" to linkedMapOf("y" to 1, "x" to null)
        )
        val expected = "{\"a\":null,\"b\":1.0,\"c\":420.0,\"d\":0.02," +
            "\"e\":\"caf\\u00e9\",\"f\":{\"x\":null,\"y\":1},\"z\":[true,false,null]}"
        assertEquals(expected, CanonicalJsonV2.encode(value))
        assertEquals("1e-05", CanonicalJsonV2.encode(0.00001))
        assertEquals("0.0001", CanonicalJsonV2.encode(0.0001))
        assertEquals("10000000.0", CanonicalJsonV2.encode(1.0e7))
        assertEquals("1e+16", CanonicalJsonV2.encode(1.0e16))
        assertEquals("-0.0", CanonicalJsonV2.encode(-0.0))
        assertEquals("-1.5e+16", CanonicalJsonV2.encode(-1.5e16))
        assertEquals("\"\\u0000\\n\\t\\\"\\\\\"", CanonicalJsonV2.encode("\u0000\n\t\"\\"))
    }

    @Test
    fun invariant04_policyJsonIncludesNullsAndRoundtrips() {
        val viewer = fixedIdentity("viewer-policy")
        val policy = PolicyV2(
            maxViews = 2,
            notBefore = null,
            expiresAt = null,
            recipient = "bravo",
            recipientPub = viewer.publicKey.toHex(),
            destruction = "cryptographic_erasure",
            note = "n"
        )
        val map = policy.asMap()
        assertTrue(map.containsKey("not_before"))
        assertTrue(map.containsKey("expires_at"))
        assertNull(map["not_before"])
        assertNull(map["expires_at"])
        val json = CanonicalJsonV2.encode(map)
        assertTrue(json.contains("\"not_before\":null"))
        assertTrue(json.contains("\"expires_at\":null"))
        val decoded = PolicyV2.fromMap(map)
        assertEquals(policy, decoded)
        assertEquals(policy.toJson(), decoded.toJson())
    }

    @Test
    fun invariant05_aotbcFormulaCases() {
        assertEquals(1.235, V2.round3(1.2345), 1e-12)
        assertEquals(1.234, V2.round3(1.2344), 1e-12)
        assertEquals(0.985, AotbcInput(420.0, 0.02, 0, true).score(), 1e-12)
        assertEquals(1.0, V2.aotbcScore(80.0, 0.0, 0, true), 1e-12)
        assertEquals(1.0, V2.aotbcScore(1500.0, 0.0, 0, true), 1e-12)
        assertEquals(0.967, V2.aotbcScore(2000.0, 0.0, 0, true), 1e-12)
        assertEquals(0.8, V2.aotbcScore(420.0, 0.0, 10, true), 1e-12)
        assertEquals(0.6, V2.aotbcScore(420.0, 0.0, 0, false), 1e-12)
        assertEquals(0.84, V2.aotbcScore(420.0, 1.0, 0, true), 1e-12)
        assertEquals(0.7, V2.AOTBC_MIN, 0.0)
    }

    @Test
    fun invariant06_tapCanonicalTranscriptLayout() {
        val identity = fixedIdentity("tap-layout")
        val ring = fixedRing(identity, "tap-layout")
        val eph = ByteArray(32) { (it + 11).toByte() }
        val nonce = ByteArray(16) { (it + 3).toByte() }
        val challenge = ByteArray(32) { (it + 5).toByte() }
        val m = meta("alice", "bob")
        val msg = TapCodecV2.signMessage(
            "tap1", "alice", identity, ring, eph, nonce, challenge, m, null
        )
        val expected = V2.concat(
            V2.ascii("LETHE-TAP-v2"),
            byteArrayOf(0),
            V2.lp(V2.utf8("tap1")),
            V2.lp(V2.utf8("alice")),
            ring.pack(),
            eph,
            nonce,
            challenge,
            V2.lp(V2.utf8(CanonicalJsonV2.encode(m)))
        )
        assertArrayEquals(expected, msg.canonV2())
        assertTrue(msg.verify())
        assertTrue(Crypto.ed25519Verify(ring.devicePub, expected, msg.signature))
        val json = msg.toJson()
        assertTrue(json.contains("\"version\":2"))
        assertTrue(json.contains("\"response\":null"))
        val decoded = TapCodecV2.fromJson(json)
        assertArrayEquals(msg.canonV2(), decoded.canonV2())
        assertTrue(decoded.verify())
    }

    @Test
    fun invariant07_handshakeDerivesIdenticalV2Keys() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        assertTrue(boot.message.verify())
        val received = b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        assertTrue(received.reply.verify())
        val complete = a.completeHandshake(field, boot.ephemeral, boot.message)
        assertArrayEquals(received.keys.masterKey, complete.keys.masterKey)
        assertArrayEquals(received.keys.manifestKey, complete.keys.manifestKey)
        assertArrayEquals(received.keys.receiptKey, complete.keys.receiptKey)
        assertArrayEquals(session, complete.sessionId)
        assertArrayEquals(session, received.sessionId)
        assertEquals(32, complete.masterKey.size)
        assertEquals(32, complete.manifestKey.size)
        assertEquals(32, complete.receiptKey.size)
        assertFalse(complete.masterKey.contentEquals(complete.manifestKey))
        assertFalse(complete.manifestKey.contentEquals(complete.receiptKey))

        val field2 = InMemoryTapFieldV2()
        val boot2 = a.bootstrapTap(field2, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val received2 = b.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val complete2 = a.completeHandshake(field2, boot2.ephemeral, boot2.message)
        assertFalse(complete.keys.masterKey.contentEquals(complete2.keys.masterKey))
        assertArrayEquals(received2.keys.masterKey, complete2.keys.masterKey)
    }

    @Test
    fun invariant08_keyScheduleExactFormula() {
        val shared = ByteArray(32) { (it + 9).toByte() }
        val keys = KeysV2.derive(shared, session)
        val master = Crypto.hkdfSha256(shared, session, V2.ascii("LETHE:v2:master"), 32)
        val manifest = Crypto.hkdfSha256(master, session, V2.ascii("LETHE:v2:manifest"), 32)
        val receipt = Crypto.hkdfSha256(master, session, V2.ascii("LETHE:v2:receipt"), 32)
        assertArrayEquals(master, keys.masterKey)
        assertArrayEquals(manifest, keys.manifestKey)
        assertArrayEquals(receipt, keys.receiptKey)
        for (i in 0 until 4) {
            val expected = Crypto.hkdfSha256(
                keys.masterKey,
                session,
                V2.concat(V2.ascii("LETHE:v2:FSKE"), V2.be32(i), V2.be32(4)),
                32
            )
            assertArrayEquals(expected, KeysV2.chunkKey(keys.masterKey, session, i, 4))
        }
        assertFalse(
            KeysV2.chunkKey(keys.masterKey, session, 0, 4)
                .contentEquals(KeysV2.chunkKey(keys.masterKey, session, 1, 4))
        )
        assertFalse(
            KeysV2.chunkKey(keys.masterKey, session, 0, 4)
                .contentEquals(KeysV2.chunkKey(keys.masterKey, session, 0, 5))
        )
        val copy = KeysV2.derive(shared, session)
        assertTrue(copy.wiped())
        assertTrue(copy.isWiped)
        assertTrue(KeysV2.wiped(copy))
    }

    @Test
    fun invariant09_responseCanonicalLayoutAndBinding() {
        val receiverId = fixedIdentity("response-receiver")
        val receiverRing = fixedRing(receiverId, "response-receiver")
        val tap1Hash = ByteArray(32) { (it + 1).toByte() }
        val challenge = ByteArray(32) { (it + 2).toByte() }
        val canon = TapCodecV2.canonicalResponse(tap1Hash, challenge, "receiver", receiverRing, sessionHex)
        val expected = V2.concat(
            V2.ascii("LETHE-RESPONSE-v2"),
            byteArrayOf(0),
            tap1Hash,
            challenge,
            V2.lp(V2.utf8("receiver")),
            receiverRing.pack(),
            V2.lp(V2.utf8(sessionHex))
        )
        assertArrayEquals(expected, canon)
        val response = receiverId.sign(canon)
        assertEquals(64, response.size)
        assertTrue(
            TapCodecV2.verifyResponse(tap1Hash, challenge, "receiver", receiverRing, sessionHex, response)
        )
        assertFalse(
            TapCodecV2.verifyResponse(tap1Hash, ByteArray(32) { 9 }, "receiver", receiverRing, sessionHex, response)
        )
        assertFalse(
            TapCodecV2.verifyResponse(ByteArray(32) { 9 }, challenge, "receiver", receiverRing, sessionHex, response)
        )
        assertFalse(
            TapCodecV2.verifyResponse(tap1Hash, challenge, "other", receiverRing, sessionHex, response)
        )
        assertFalse(
            TapCodecV2.verifyResponse(tap1Hash, challenge, "receiver", fixedRing(fixedIdentity("other"), "other"), sessionHex, response)
        )
        assertFalse(
            TapCodecV2.verifyResponse(tap1Hash, challenge, "receiver", receiverRing, "00".repeat(16), response)
        )
    }

    @Test
    fun invariant10_handshakeWithMeasuredAotbc() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val inputA = AotbcInput(420.0, 0.02, 0, true)
        val boot = a.bootstrapTap(field, "b", aotbc = inputA)
        assertEquals(inputA.score(), (boot.message.meta["trust_score"] as Number).toDouble(), 1e-12)
        assertNotNull(boot.message.meta["aotbc"])
        val inputB = AotbcInput(300.0, 0.01, 1, true)
        val received = b.receiveTap(field, aotbc = inputB)
        assertEquals(inputB.score(), (received.reply.meta["trust_score"] as Number).toDouble(), 1e-12)
        val complete = a.completeHandshake(field, boot.ephemeral, boot.message)
        assertArrayEquals(received.keys.masterKey, complete.keys.masterKey)
    }

    @Test
    fun invariant11_flightSealOpenRoundtripAllSizes() {
        val keys = flightKeys()
        for (size in listOf(0, 1, 65536, 65537, 200000)) {
            val plaintext = ByteArray(size) { (it * 31 + 7).toByte() }
            val sealed = sealFlight(plaintext, keys)
            val expectedChunks = if (size == 0) 0 else ((size.toLong() + 65535) / 65536).toInt()
            assertEquals(expectedChunks, sealed.stats.chunkCount)
            assertEquals(size.toLong(), sealed.stats.plaintextBytes)
            val opened = TransferV2.openBytes(
                keys, flightFilename, flightSender, flightReceiver,
                flightPolicyDigest, sealed.ciphertext, sealed.stats
            )
            assertArrayEquals("size=$size", plaintext, opened)
            val staged = TransferV2.verifyStaged(
                keys, flightFilename, flightSender, flightReceiver,
                flightPolicyDigest, sealed.ciphertext, sealed.stats
            )
            assertEquals(expectedChunks, staged.chunkCount)
            assertEquals(size.toLong(), staged.plaintextBytes)
        }
    }

    @Test
    fun invariant12_emptyFileZeroFrames() {
        val keys = flightKeys()
        val sealed = sealFlight(ByteArray(0), keys)
        assertEquals(0, sealed.stats.chunkCount)
        assertEquals(0, sealed.ciphertext.size)
        assertEquals(0L, sealed.stats.plaintextBytes)
        assertEquals(0L, sealed.stats.ciphertextBytes)
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", sealed.stats.ciphertextDigestHex)
        val expectedMac = hmacSha256(
            keys.manifestKey,
            V2.concat(
                V2.ascii("LETHE:v2:manifest"),
                session,
                V2.be64(0),
                V2.be32(0),
                ByteArray(0).sha256()
            )
        ).toHex()
        assertEquals(expectedMac, sealed.stats.manifestMacHex)
        val opened = TransferV2.openBytes(
            keys, flightFilename, flightSender, flightReceiver,
            flightPolicyDigest, sealed.ciphertext, sealed.stats
        )
        assertEquals(0, opened.size)
    }

    @Test
    fun invariant13_frameFormatNonceAndAad() {
        val keys = flightKeys()
        val plaintext = ByteArray(65536 + 10) { (it * 13).toByte() }
        val sealed = sealFlight(plaintext, keys)
        val ciphertext = sealed.ciphertext
        assertEquals(0x02.toByte(), ciphertext[0])
        val expectedNonce0 = V2.concat(session.copyOfRange(0, 4), V2.be32(0), V2.be32(0))
        assertArrayEquals(expectedNonce0, ciphertext.copyOfRange(1, 13))
        val sealedLen0 = V2.readBe32(ciphertext, 13)
        assertEquals(65536 + 16, sealedLen0)
        val frame0Size = 1 + 12 + 4 + sealedLen0
        assertEquals(0x02.toByte(), ciphertext[frame0Size])
        val expectedNonce1 = V2.concat(session.copyOfRange(0, 4), V2.be32(1), V2.be32(0))
        assertArrayEquals(expectedNonce1, ciphertext.copyOfRange(frame0Size + 1, frame0Size + 13))
        val sealedLen1 = V2.readBe32(ciphertext, frame0Size + 13)
        assertEquals(10 + 16, sealedLen1)
        assertEquals((frame0Size + 1 + 12 + 4 + sealedLen1).toLong(), sealed.stats.ciphertextBytes)
        assertEquals(2, sealed.stats.chunkCount)

        assertArrayEquals(expectedNonce0, TransferV2.chunkNonce(session, 0))
        val fHash = flightFilename.toByteArray(StandardCharsets.UTF_8).sha256()
        val aad = TransferV2.chunkAad(
            session, flightSender, flightReceiver, flightPolicyDigest, fHash, 1, 2
        )
        val expectedAad = V2.concat(
            V2.ascii("LETHE:v2:AAD"),
            session,
            flightSender,
            flightReceiver,
            flightPolicyDigest,
            fHash,
            V2.be32(1),
            V2.be32(2)
        )
        assertArrayEquals(expectedAad, aad)
    }

    @Test
    fun invariant14_manifestAndReceiptMacFormula() {
        val keys = flightKeys()
        val ciphertext = ByteArray(123) { (it * 5).toByte() }
        val digest = ciphertext.sha256()
        val expectedManifest = hmacSha256(
            keys.manifestKey,
            V2.concat(
                V2.ascii("LETHE:v2:manifest"),
                session,
                V2.be64(ciphertext.size.toLong()),
                V2.be32(3),
                digest
            )
        )
        val manifest = TransferV2.manifestMac(
            keys.manifestKey, session, ciphertext.size.toLong(), 3, digest
        )
        assertArrayEquals(expectedManifest, manifest)
        val manifestHex = manifest.toHex()
        val expectedReceipt = hmacSha256(
            keys.receiptKey,
            V2.concat(
                V2.ascii("LETHE:v2:receipt"),
                session,
                V2.utf8(manifestHex),
                V2.be64(ciphertext.size.toLong())
            )
        )
        val receipt = TransferV2.receiptMac(
            keys.receiptKey, session, manifestHex, ciphertext.size.toLong()
        )
        assertArrayEquals(expectedReceipt, receipt)
        assertTrue(
            TransferV2.verifyReceiptMac(
                keys.receiptKey, session, manifestHex, ciphertext.size.toLong(), receipt.toHex()
            )
        )
    }

    @Test
    fun invariant15_verifyStagedDiscardSinkAndEnvelopeOpen() {
        val keys = flightKeys()
        val plaintext = ByteArray(150000) { (it * 17).toByte() }
        val policy = PolicyV2(recipientPub = flightReceiver.toHex(), recipient = "receiver")
        val policyDigest = PccpV2.policyDigest(policy)
        val sealed = sealFlight(plaintext, keys, policyDigest = policyDigest)
        val env = PccpV2.seal(
            filename = flightFilename,
            policy = policy,
            sender = fixedIdentity("flight-sender"),
            sessionId = session,
            ciphertextDigest = sealed.ciphertext.sha256(),
            ciphertextSize = sealed.stats.ciphertextBytes,
            chunkCount = sealed.stats.chunkCount,
            manifestMac = sealed.stats.manifestMacHex
        )
        val staged = TransferV2.verifyStaged(keys, env, flightReceiver, sealed.ciphertext)
        assertEquals(3, staged.chunkCount)
        assertEquals(150000L, staged.plaintextBytes)
        assertTrue(env.checkIntegrity(sealed.ciphertext))
        assertTrue(env.checkManifestMac(keys.manifestKey, env.ciphertextSize, env.chunkCount, sealed.ciphertext.sha256()))
        val opened = TransferV2.openBytes(keys, env, flightReceiver, sealed.ciphertext)
        assertArrayEquals(plaintext, opened)
    }

    @Test
    fun invariant16_fileSealOpenAtomicTempRename() {
        val dir = Files.createTempDirectory("lethe-v2-file-").toFile()
        try {
            val keys = flightKeys()
            val source = File(dir, "plain.bin")
            val dest = File(dir, "cipher.v2")
            val out = File(dir, "out.bin")
            val plaintext = ByteArray(100000) { (it * 3).toByte() }
            source.writeBytes(plaintext)
            val stats = TransferV2.sealFile(
                keys, flightFilename, flightSender, flightReceiver,
                flightPolicyDigest, source, dest
            )
            assertTrue(dest.isFile)
            assertEquals(2, stats.chunkCount)
            assertFalse(dir.listFiles()!!.any { it.name.startsWith(".cipher.v2.tmp-") })
            val openStats = TransferV2.openFile(
                keys, flightFilename, flightSender, flightReceiver,
                flightPolicyDigest, dest, out, stats
            )
            assertTrue(out.isFile)
            assertArrayEquals(plaintext, out.readBytes())
            assertEquals(100000L, openStats.plaintextBytes)
            assertFalse(dir.listFiles()!!.any { it.name.startsWith(".out.bin.tmp-") })

            // Failure must leave an existing destination untouched and remove temp files.
            val keep = File(dir, "keep.bin")
            keep.writeBytes("KEEP".toByteArray())
            val tampered = dest.readBytes()
            tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()
            val bad = File(dir, "bad.v2")
            bad.writeBytes(tampered)
            expectLethe(LetheException.TransferError::class.java) {
                TransferV2.openFile(
                    keys, flightFilename, flightSender, flightReceiver,
                    flightPolicyDigest, bad, keep, stats
                )
            }
            assertEquals("KEEP", keep.readText())
            assertFalse(dir.listFiles()!!.any { it.name.startsWith(".keep.bin.tmp-") })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun invariant17_pccpSealFromJsonSignatureIntegrityManifest() {
        val ciphertext = ByteArray(100) { (it * 11).toByte() }
        val policy = PolicyV2(maxViews = 2, recipient = "bravo", recipientPub = fixedIdentity("bravo").publicKey.toHex())
        val policies = listOf(PolicyV2(recipientPub = "*", recipient = "*"))
        val env = envelopeFor(policy, policies, ciphertext)
        assertTrue(env.verifySignature())
        assertTrue(PccpV2.verifySignature(env))
        assertTrue(env.checkIntegrity(ciphertext))
        assertTrue(PccpV2.checkIntegrity(env, ciphertext))
        assertFalse(env.checkIntegrity(ByteArray(100)))
        val digest = ciphertext.sha256()
        assertTrue(env.checkManifestMac(ByteArray(32) { 0x5A }, ciphertext.size.toLong(), 1, digest))
        assertTrue(env.checkManifestMac(ByteArray(32) { 0x5A }.toHex(), ciphertext.size.toLong(), 1, digest))
        assertFalse(env.checkManifestMac(ByteArray(32) { 0x5B }, ciphertext.size.toLong(), 1, digest))
        assertArrayEquals(PccpV2.policyDigest(policy, policies), env.policyDigest)
        val prefix = V2.ascii("LETHE:PCCP:v2") + byteArrayOf(0)
        assertArrayEquals(prefix, env.canonSigned().copyOfRange(0, prefix.size))
        val decoded = PccpV2.fromJson(env.toJson())
        assertTrue(decoded.verifySignature())
        assertArrayEquals(env.canonSigned(), decoded.canonSigned())
        assertArrayEquals(env.senderPub, decoded.senderPub)
        assertArrayEquals(env.sessionId, decoded.sessionId)
        assertEquals(env.policy, decoded.policy)
        assertEquals(env.policies, decoded.policies)
    }

    @Test
    fun invariant18_policyTimeLockExpiryBoundaries() {
        val policy = PolicyV2(
            maxViews = 1,
            notBefore = 1000,
            expiresAt = 2000,
            recipient = "*",
            recipientPub = "*"
        )
        val env = envelopeFor(policy)
        PccpV2.enforcePolicy(env, "anyone", null, 1000)
        PccpV2.enforcePolicy(env, "anyone", null, 1999)
        PccpV2.enforcePolicy(env, "anyone", null, 2000)
        expectLethe(LetheException.PolicyError::class.java, "expired") {
            PccpV2.enforcePolicy(env, "anyone", null, 2001)
        }
        val locked = envelopeFor(PolicyV2(notBefore = 1001, recipient = "*", recipientPub = "*"))
        expectLethe(LetheException.PolicyError::class.java, "time-locked") {
            PccpV2.enforcePolicy(locked, "anyone", null, 1000)
        }
    }

    @Test
    fun invariant19_multiPolicySelection() {
        val viewerA = fixedIdentity("viewerA")
        val viewerB = fixedIdentity("viewerB")
        val viewerC = fixedIdentity("viewerC")
        val primary = PolicyV2(maxViews = 1, recipient = "b", recipientPub = viewerB.publicKey.toHex())
        val policyA = PolicyV2(maxViews = 2, recipient = "a", recipientPub = viewerA.publicKey.toHex())
        val wildcard = PolicyV2(maxViews = 3, recipient = "*", recipientPub = "*")
        val env = envelopeFor(primary, listOf(policyA, wildcard))
        assertEquals(primary, PccpV2.selectPolicy(env, "b", viewerB.publicKey))
        assertEquals(policyA, PccpV2.selectPolicy(env, "a", viewerA.publicKey))
        assertEquals(wildcard, PccpV2.selectPolicy(env, "c", viewerC.publicKey))
        assertEquals(policyA, PccpV2.enforcePolicy(env, "a", viewerA.publicKey, now))
        assertEquals(wildcard, PccpV2.enforcePolicy(env, "c", viewerC.publicKey, now))
        // First matching policy in order wins (primary, then policies list).
        val firstWins = PolicyV2(maxViews = 4, recipient = "*", recipientPub = viewerA.publicKey.toHex())
        val env2 = envelopeFor(primary, listOf(firstWins, policyA))
        assertEquals(firstWins, PccpV2.selectPolicy(env2, "a", viewerA.publicKey))
        // recipient_pub "*" with a specific label requires the label to match.
        val labelled = PolicyV2(recipient = "bravo", recipientPub = "*")
        val env3 = envelopeFor(labelled)
        assertNotNull(PccpV2.selectPolicy(env3, "bravo", viewerC.publicKey))
        assertNull(PccpV2.selectPolicy(env3, "charlie", viewerC.publicKey))
    }

    @Test
    fun invariant20_teraRecordLayoutAndVerify() {
        val identity = fixedIdentity("tera-device")
        val ring = fixedRing(identity, "tera-device")
        val record = TeraV2.createRecord(ring, identity, 0)
        assertEquals(105, record.size)
        assertEquals(105, TeraV2.recordSize)
        assertEquals(0x02, record[0].toInt() and 0xFF)
        assertArrayEquals(ring.ownerId, record.copyOfRange(1, 17))
        assertArrayEquals(TeraV2.ringHash16(ring), record.copyOfRange(17, 33))
        assertEquals(0L, V2.readBe64(record, 33))
        assertArrayEquals(ring.pack().sha256().copyOf(16), record.copyOfRange(17, 33))
        val parsed = TeraV2.parseAndVerify(record, ring)
        assertEquals(2, parsed.version)
        assertArrayEquals(ring.ownerId, parsed.ownerId)
        assertArrayEquals(TeraV2.ringHash16(ring), parsed.ringHash16)
        assertEquals(0L, parsed.counter)
        assertTrue(TeraV2.verify(record, ring))
        val preimage = V2.concat(
            V2.ascii("LETHE:TERA:v2"),
            byteArrayOf(0),
            byteArrayOf(0x02),
            ring.ownerId,
            TeraV2.ringHash16(ring),
            V2.be64(0)
        )
        assertTrue(Crypto.ed25519Verify(ring.devicePub, preimage, parsed.signature))
        val record7 = TeraV2.createRecord(ring, identity, 7)
        assertEquals(7L, TeraV2.parseAndVerify(record7, ring).counter)
        assertEquals(1L, TeraV2.increment(0))
        assertEquals(42L, TeraV2.increment(41))
    }

    @Test
    fun invariant21_teraSelfAttestAndPeerPin() {
        val identity = fixedIdentity("tera-device-2")
        val ring = fixedRing(identity, "tera-device-2")
        val record3 = TeraV2.createRecord(ring, identity, 3)
        assertEquals(3L, TeraV2.checkSelfAttest(record3, ring, 3).counter)
        assertEquals(3L, TeraV2.checkPeerPin(record3, ring, null).counter)
        assertEquals(3L, TeraV2.checkPeerPin(record3, ring, 3).counter)
        val next = TeraV2.increment(3)
        val record4 = TeraV2.createRecord(ring, identity, next)
        assertEquals(4L, TeraV2.checkPeerPin(record4, ring, 3).counter)
        assertEquals(4L, TeraV2.checkSelfAttest(record4, ring, 4).counter)
    }

    @Test
    fun invariant22_cordePbkdf2AndClassify() {
        var saltCounter = 0
        val state = CoRDe.createState(
            realPin = "246810",
            duressPin = "135791",
            decoyId = "decoy-1",
            iterations = 1000,
            saltSource = {
                saltCounter += 1
                ByteArray(16) { (saltCounter * 17 + it).toByte() }
            }
        )
        assertTrue(state.enabled)
        assertEquals("decoy-1", state.decoyId)
        assertEquals(16, state.real!!.salt.size)
        assertEquals(32, state.real!!.hash.size)
        assertEquals(1000, state.real!!.iterations)
        assertEquals(PinClass.REAL, state.classify("246810"))
        assertEquals(PinClass.DURESS, state.classify("135791"))
        assertEquals(PinClass.NONE, state.classify("000000"))
        assertEquals(PinClass.NONE, state.classify(""))
        assertEquals(PinClass.NONE, PinVaultState().classify("246810"))
        assertEquals(120000, CoRDe.DEFAULT_ITERATIONS)
        val roundtrip = PinVaultState.fromJson(state.toJson())
        assertEquals(PinClass.REAL, roundtrip.classify("246810"))
        assertEquals(PinClass.DURESS, roundtrip.classify("135791"))
        assertTrue(PinVerifier.fromMap(state.real!!.asMap()).matches("246810"))
        assertFalse(PinVerifier.fromMap(state.real!!.asMap()).matches("000000"))
    }

    @Test
    fun invariant23_domainSeparationV1VsV2() {
        val identity = fixedIdentity("domain-device")
        val ring = fixedRing(identity, "domain-device")
        val eph = ByteArray(32) { (it + 4).toByte() }
        val nonce = ByteArray(16) { (it + 5).toByte() }
        val challenge = ByteArray(32) { (it + 6).toByte() }
        val m = meta("alice", "bob")
        val v1 = V1TapCodec.signMessage(
            "tap1", "alice", identity, ring, eph, nonce, challenge, m, null
        )
        val v2 = TapCodecV2.signMessage(
            "tap1", "alice", identity, ring, eph, nonce, challenge, m, null
        )
        assertFalse(v1.canon().contentEquals(v2.canonV2()))
        assertTrue(v1.verify())
        assertTrue(v2.verify())
        val shared = ByteArray(32) { (it + 1).toByte() }
        val v1Key = V1Keys.deriveAesKey(shared, session)
        val v2Keys = KeysV2.derive(shared, session)
        assertFalse(v1Key.contentEquals(v2Keys.masterKey))
        assertFalse(v1Key.contentEquals(v2Keys.manifestKey))
        // v1 response is a raw signature over the challenge; v2 binds the transcript.
        val rawChallengeSig = identity.sign(challenge)
        val v2Canon = TapCodecV2.canonicalResponse(
            ByteArray(32) { 1 }, challenge, "alice", ring, sessionHex
        )
        assertFalse(rawChallengeSig.contentEquals(v2Canon))
        assertFalse(
            TapCodecV2.verifyResponse(
                ByteArray(32) { 1 }, challenge, "alice", ring, sessionHex, rawChallengeSig
            )
        )
    }

    @Test
    fun invariant24_envelopeSessionBindingAndWildcard() {
        val env = envelopeFor(PolicyV2(recipient = "*", recipientPub = "*"))
        PccpV2.enforcePolicy(env, "anyone", null, now)
        PccpV2.enforcePolicy(env, "anyone", null, now, session)
        PccpV2.enforcePolicy(env, "anyone", null, now, session.toHex())
        val pubBound = PolicyV2(
            recipient = "someone-else",
            recipientPub = fixedIdentity("pub-viewer").publicKey.toHex()
        )
        val env2 = envelopeFor(pubBound)
        // Cryptographic recipient binding wins even when the human label differs.
        PccpV2.enforcePolicy(env2, "any-label", fixedIdentity("pub-viewer").publicKey, now)
        expectLethe(LetheException.PolicyError::class.java, "recipient binding") {
            PccpV2.enforcePolicy(env2, "someone-else", fixedIdentity("wrong").publicKey, now)
        }
    }

    @Test
    fun invariant25_tapFreshnessBoundary() {
        val a = newDevice("a", clock = { now - 60 })
        val b = newDevice("b", clock = { now })
        val field = InMemoryTapFieldV2()
        a.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val received = b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        assertNotNull(received.reply)
        val future = newDevice("a2", clock = { now + 60 })
        val field2 = InMemoryTapFieldV2()
        future.bootstrapTap(field2, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        assertNotNull(b.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true)))
    }

    @Test
    fun invariant26_tapAndEnvelopeJsonRoundtrip() {
        val a = newDevice("a")
        val field = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(
            field, "b", aotbc = AotbcInput(420.0, 0.02, 0, true), sessionId = session
        )
        val decoded = TapCodecV2.fromJson(boot.message.toJson())
        assertArrayEquals(boot.message.canonV2(), decoded.canonV2())
        assertTrue(decoded.verify())
        assertEquals(2, decoded.version)
        val env = envelopeFor()
        val decodedEnv = PccpV2.fromJson(env.toJson())
        assertTrue(decodedEnv.verifySignature())
        assertEquals(env.toJson(), decodedEnv.toJson())
        assertEquals(2, decodedEnv.version)
    }

    // ============================================================== attacks

    @Test
    fun attack01_malformedTapJsonRejected() {
        val identity = fixedIdentity("malformed")
        val ring = fixedRing(identity, "malformed")
        val valid = TapCodecV2.signMessage(
            "tap1", "alice", identity, ring,
            ByteArray(32) { 1 }, ByteArray(16) { 2 }, ByteArray(32) { 3 },
            meta("alice", "bob"), null
        ).toJson()
        fun mutated(block: (JSONObject) -> Unit): String =
            JSONObject(valid).also(block).toString()
        val badJsons = listOf(
            "{not json",
            mutated { it.remove("version") },
            mutated { it.put("version", 1) },
            mutated { it.put("tag", "tap3") },
            mutated { it.put("eph_pub", ByteArray(31).toHex()) },
            mutated { it.put("nonce", java.util.Base64.getEncoder().encodeToString(ByteArray(15))) },
            mutated { it.put("ring", java.util.Base64.getEncoder().encodeToString(ByteArray(127))) },
            mutated { it.put("signature", "!!!not-base64!!!") },
            mutated { it.getJSONObject("meta").put("ts", 1.5) },
            mutated { it.getJSONObject("meta").put("session", sessionHex.uppercase()) },
            mutated { it.getJSONObject("meta").put("session", "abc") },
            mutated { it.put("response", java.util.Base64.getEncoder().encodeToString(ByteArray(64))) },
            mutated { it.getJSONObject("meta").put("sender", "mallory") },
            mutated { it.getJSONObject("meta").put("trust_score", "high") },
            valid.replace("\"trust_score\":0.985", "\"trust_score\":1e999"),
            mutated { it.getJSONObject("meta").put("trust_score", 1.5) },
            mutated { it.getJSONObject("meta").remove("aotbc") },
            mutated { it.getJSONObject("meta").put("aotbc", JSONObject().put("tap_ms", 420.0).put("motion_var", -1.0).put("retries", 0).put("attestation", true)) }
        )
        for (json in badJsons) {
            expectLethe(LetheException.TapError::class.java) { TapCodecV2.fromJson(json) }
        }
        // tap2 must carry a response.
        val tap2Missing = mutated {
            it.put("tag", "tap2")
            it.put("response", JSONObject.NULL)
        }
        expectLethe(LetheException.TapError::class.java) { TapCodecV2.fromJson(tap2Missing) }
        // Missing response field entirely.
        val missingResponse = mutated { it.remove("response") }
        expectLethe(LetheException.TapError::class.java) { TapCodecV2.fromJson(missingResponse) }
    }

    @Test
    fun attack02_swappedEphPubFailsSignature() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val swapped = boot.message.copy(ephPub = ByteArray(32) { 0x77 })
        assertFalse(swapped.verify())
        val field2 = InMemoryTapFieldV2()
        field2.put(swapped)
        expectLethe(LetheException.HandshakeError::class.java, "signature invalid") {
            b.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
        // Swap the ephemeral public key in Tap2 after signing.
        val field3 = InMemoryTapFieldV2()
        val boot3 = a.bootstrapTap(field3, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val received = b.receiveTap(field3, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val badTap2 = received.reply.copy(ephPub = ByteArray(32) { 0x66 })
        assertFalse(badTap2.verify())
        val field4 = InMemoryTapFieldV2()
        field4.put(badTap2)
        expectLethe(LetheException.HandshakeError::class.java, "signature invalid") {
            a.completeHandshake(field4, boot3.ephemeral, boot3.message)
        }
    }

    @Test
    fun attack03_replayedNonceRejected() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val replayField = InMemoryTapFieldV2()
        replayField.put(boot.message)
        expectLethe(LetheException.HandshakeError::class.java, "replay") {
            b.receiveTap(replayField, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
        // Tap2 nonce replay at the sender.
        val field2 = InMemoryTapFieldV2()
        val boot2 = a.bootstrapTap(field2, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val received = b.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true))
        a.completeHandshake(field2, boot2.ephemeral, boot2.message)
        val replayTap2 = InMemoryTapFieldV2()
        replayTap2.put(received.reply)
        expectLethe(LetheException.HandshakeError::class.java, "replay") {
            a.completeHandshake(replayTap2, KeysV2.newEphemeral(), boot2.message)
        }
    }

    @Test
    fun attack04_staleTimestampRejected() {
        val b = newDevice("b")
        val future = newDevice("future", clock = { now + 61 })
        val field = InMemoryTapFieldV2()
        future.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        expectLethe(LetheException.HandshakeError::class.java, "stale") {
            b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
        val past = newDevice("past", clock = { now - 61 })
        val field2 = InMemoryTapFieldV2()
        past.bootstrapTap(field2, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        expectLethe(LetheException.HandshakeError::class.java, "stale") {
            b.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
    }

    @Test
    fun attack05_weakAotbcRejected() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val weakMeasured = AotbcInput(420.0, 0.02, 0, false)
        assertEquals(0.585, weakMeasured.score(), 1e-12)
        a.bootstrapTap(field, "b", aotbc = weakMeasured, sessionId = session)
        expectLethe(LetheException.HandshakeError::class.java, "fail-closed") {
            b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
        // Legacy trust_score-only Tap1 (missing measured aotbc) fails closed at audit.
        val legacyMeta = meta("a", "b").toMutableMap().also {
            it.remove("aotbc")
            it["trust_score"] = 0.69
        }
        val unsignedLegacy = TapMessageV2(
            "tap1", "a", a.ring, KeysV2.newEphemeral().publicKey,
            Crypto.randomBytes(16), Crypto.randomBytes(32), legacyMeta, ByteArray(0), null
        )
        val signedLegacy = unsignedLegacy.copy(
            signature = a.identity.sign(unsignedLegacy.canonV2())
        )
        val field2 = InMemoryTapFieldV2()
        field2.put(signedLegacy)
        expectLethe(LetheException.HandshakeError::class.java, "aotbc") {
            b.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
        val field3 = InMemoryTapFieldV2()
        expectLethe(LetheException.HandshakeError::class.java, "finite") {
            a.bootstrapTap(
                field3, "b",
                aotbc = AotbcInput(420.0, Double.NaN, 0, true),
                sessionId = session
            )
        }
    }

    @Test
    fun attack06_aotbcComponentMismatchRejected() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val mismatched = meta(
            "a", "b", trust = 1.0,
            aotbc = AotbcInput(420.0, 0.02, 0, true) // score 0.985 != trust 1.0
        )
        val msg = TapCodecV2.signMessage(
            "tap1", "a", a.identity, a.ring,
            ByteArray(32) { 1 }, ByteArray(16) { 2 }, ByteArray(32) { 3 },
            mismatched, null
        )
        field.put(msg)
        expectLethe(LetheException.HandshakeError::class.java, "component mismatch") {
            b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
        // Malformed AOTBC component types/ranges fail closed at signing/decoding.
        val badAotbc = linkedMapOf<String, Any?>(
            "tap_ms" to 420.0, "motion_var" to -0.1, "retries" to 0, "attestation" to true
        )
        expectLethe(LetheException.TapError::class.java) {
            TapCodecV2.signMessage(
                "tap1", "a", a.identity, a.ring,
                ByteArray(32) { 1 }, ByteArray(16) { 2 }, ByteArray(32) { 3 },
                meta("a", "b").toMutableMap().also { it["aotbc"] = badAotbc }, null
            )
        }
        val badRetries = linkedMapOf<String, Any?>(
            "tap_ms" to 420.0, "motion_var" to 0.1, "retries" to 1.5, "attestation" to true
        )
        expectLethe(LetheException.TapError::class.java) {
            AotbcInput.fromMap(badRetries)
        }
    }

    @Test
    fun attack07_forgedRingRejected() {
        val identity = fixedIdentity("forged-device")
        val wrongIssuerSeed = ByteArray(32) { 0x11 }
        val forgedRing = Ring.provision(
            identity.publicKey, "recovery", wrongIssuerSeed, ByteArray(16) { 5 }
        )
        val forgedDevice = LetheDeviceV2(
            name = "forger", identity = identity, ring = forgedRing,
            issuerPub = IssuerV2.publicKey, clock = { now }
        )
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        forgedDevice.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        expectLethe(LetheException.HandshakeError::class.java, "ring signature invalid") {
            b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
    }

    @Test
    fun attack08_cloneAlienKeystoreRejected() {
        val victim = newDevice("victim")
        val mallory = fixedIdentity("mallory")
        val cloneRing = Ring.unpack(victim.ring.pack())
        assertTrue(cloneRing.verify(IssuerV2.publicKey))
        val clonedTap = TapCodecV2.signMessage(
            "tap1", "mallory", mallory, cloneRing,
            ByteArray(32) { 1 }, ByteArray(16) { 2 }, ByteArray(32) { 3 },
            meta("mallory", "b"), null
        )
        assertFalse(clonedTap.verify())
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        field.put(clonedTap)
        expectLethe(LetheException.HandshakeError::class.java, "tap signature invalid") {
            b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
    }

    @Test
    fun attack09_wrongReceiverLabelRejected() {
        val a = newDevice("a")
        val charlie = newDevice("charlie")
        val field = InMemoryTapFieldV2()
        a.bootstrapTap(field, "bravo", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        expectLethe(LetheException.HandshakeError::class.java, "addressed to 'bravo'") {
            charlie.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        }
        // Tap2 addressed to someone else.
        val b = newDevice("b")
        val field2 = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(field2, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val received = b.receiveTap(field2, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val wrongReceiverMeta = received.reply.meta.toMutableMap().also { it["receiver"] = "zulu" }
        val wrongTap2 = TapCodecV2.signMessage(
            "tap2", "b", b.identity, b.ring,
            received.reply.ephPub, received.reply.nonce, received.reply.challenge,
            wrongReceiverMeta, received.reply.response
        )
        val field3 = InMemoryTapFieldV2()
        field3.put(wrongTap2)
        expectLethe(LetheException.HandshakeError::class.java, "addressed to someone else") {
            a.completeHandshake(field3, boot.ephemeral, boot.message)
        }
    }

    @Test
    fun attack10_wrongSessionRejected() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val received = b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val otherSessionHex = ByteArray(16) { 0x42 }.toHex()
        val swappedMeta = received.reply.meta.toMutableMap().also { it["session"] = otherSessionHex }
        val swapped = received.reply.copy(meta = swappedMeta)
        val field2 = InMemoryTapFieldV2()
        field2.put(swapped)
        expectLethe(LetheException.HandshakeError::class.java, "session mismatch") {
            a.completeHandshake(field2, boot.ephemeral, boot.message)
        }
    }

    @Test
    fun attack11_challengeMismatchRejected() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val received = b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val mismatched = received.reply.copy(challenge = ByteArray(32) { 0x55 })
        val field2 = InMemoryTapFieldV2()
        field2.put(mismatched)
        expectLethe(LetheException.HandshakeError::class.java, "challenge mismatch") {
            a.completeHandshake(field2, boot.ephemeral, boot.message)
        }
    }

    @Test
    fun attack12_responseTranscriptSwapRejected() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val received = b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val wrongTap1Hash = ByteArray(32) { 0x33 }
        val swappedResponse = b.identity.sign(
            TapCodecV2.canonicalResponse(
                wrongTap1Hash, boot.message.challenge, "b", b.ring, sessionHex
            )
        )
        val maliciousTap2 = TapCodecV2.signMessage(
            "tap2", "b", b.identity, b.ring,
            received.reply.ephPub, ByteArray(16) { 0x77 }, boot.message.challenge,
            received.reply.meta, swappedResponse
        )
        val field2 = InMemoryTapFieldV2()
        field2.put(maliciousTap2)
        expectLethe(LetheException.HandshakeError::class.java, "challenge-response failed") {
            a.completeHandshake(field2, boot.ephemeral, boot.message)
        }
    }

    @Test
    fun attack13_zeroX25519PeerRejected() {
        val a = newDevice("a")
        val b = newDevice("b")
        val field = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val received = b.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
        val unsigned = received.reply.copy(ephPub = ByteArray(32), signature = ByteArray(0))
        val zeroTap2 = unsigned.copy(signature = b.identity.sign(unsigned.canonV2()))
        val field2 = InMemoryTapFieldV2()
        field2.put(zeroTap2)
        expectLethe(LetheException.HandshakeError::class.java, "zero") {
            a.completeHandshake(field2, boot.ephemeral, boot.message)
        }
        expectLethe(LetheException.CryptoError::class.java) {
            Crypto.x25519Shared(ByteArray(32) { 1 }, ByteArray(32))
        }
        expectLethe(LetheException.CryptoError::class.java) {
            KeysV2.derive(ByteArray(31), session)
        }
    }

    @Test
    fun attack14_tamperedAadContextRejected() {
        val keys = flightKeys()
        val plaintext = ByteArray(1000) { (it * 9).toByte() }
        val sealed = sealFlight(plaintext, keys)
        val wrongPolicy = flightPolicyDigest.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        val wrongReceiver = flightReceiver.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        val wrongSender = flightSender.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        expectLethe(LetheException.TransferError::class.java, "chunk tag failed") {
            TransferV2.openBytes(
                keys, flightFilename, flightSender, flightReceiver,
                wrongPolicy, sealed.ciphertext, sealed.stats
            )
        }
        expectLethe(LetheException.TransferError::class.java, "chunk tag failed") {
            TransferV2.openBytes(
                keys, "other.pdf.enc", flightSender, flightReceiver,
                flightPolicyDigest, sealed.ciphertext, sealed.stats
            )
        }
        expectLethe(LetheException.TransferError::class.java, "chunk tag failed") {
            TransferV2.openBytes(
                keys, flightFilename, flightSender, wrongReceiver,
                flightPolicyDigest, sealed.ciphertext, sealed.stats
            )
        }
        expectLethe(LetheException.TransferError::class.java, "chunk tag failed") {
            TransferV2.openBytes(
                keys, flightFilename, wrongSender, flightReceiver,
                flightPolicyDigest, sealed.ciphertext, sealed.stats
            )
        }
        // Tamper the chunk index embedded in the deterministic nonce.
        val tampered = sealed.ciphertext.copyOf()
        tampered[1 + 7] = (tampered[1 + 7].toInt() xor 1).toByte()
        expectLethe(LetheException.TransferError::class.java, "nonce mismatch") {
            openWithRecomputed(keys, tampered, sealed.stats.chunkCount)
        }
    }

    @Test
    fun attack15_reorderedChunksRejected() {
        val keys = flightKeys()
        val plaintext = ByteArray(65536 + 100) { 'A'.code.toByte() }
        val sealed = sealFlight(plaintext, keys)
        val frame0Size = 1 + 12 + 4 + 65536 + 16
        val frame0 = sealed.ciphertext.copyOfRange(0, frame0Size)
        val frame1 = sealed.ciphertext.copyOfRange(frame0Size, sealed.ciphertext.size)
        val reordered = frame1 + frame0
        // With the original stats, digest/size checks reject first.
        expectLethe(LetheException.TransferError::class.java) {
            TransferV2.openBytes(
                keys, flightFilename, flightSender, flightReceiver,
                flightPolicyDigest, reordered, sealed.stats
            )
        }
        // With recomputed expectations the parser catches nonce/frame reorder.
        expectLethe(LetheException.TransferError::class.java, "nonce mismatch") {
            openWithRecomputed(keys, reordered, 2)
        }
    }

    @Test
    fun attack16_truncatedAndTrailingBytesRejected() {
        val keys = flightKeys()
        val plaintext = ByteArray(65536 + 500) { (it * 7).toByte() }
        val sealed = sealFlight(plaintext, keys)
        val truncated = sealed.ciphertext.copyOf(sealed.ciphertext.size - 10)
        expectLethe(LetheException.TransferError::class.java, "size mismatch") {
            TransferV2.openBytes(
                keys, flightFilename, flightSender, flightReceiver,
                flightPolicyDigest, truncated, sealed.stats
            )
        }
        expectLethe(LetheException.TransferError::class.java) {
            openWithRecomputed(keys, truncated, 2)
        }
        val trailing = sealed.ciphertext + byteArrayOf(0x02, 0, 0, 0)
        expectLethe(LetheException.TransferError::class.java) {
            openWithRecomputed(keys, trailing, 2)
        }
        // Missing frames: claim two chunks but supply only the first frame.
        val onlyFirst = sealed.ciphertext.copyOfRange(0, 1 + 12 + 4 + 65536 + 16)
        expectLethe(LetheException.TransferError::class.java, "truncated flight") {
            openWithRecomputed(keys, onlyFirst, 2)
        }
    }

    @Test
    fun attack17_wrongChunkKeyAndTamperedBodyRejected() {
        val keys = flightKeys()
        val plaintext = ByteArray(5000) { (it * 3).toByte() }
        val sealed = sealFlight(plaintext, keys)
        val wrongMaster = ByteArray(32) { (it + 0x55).toByte() }
        val wrongKeys = SessionKeysV2(wrongMaster, keys.manifestKey, keys.receiptKey, keys.sessionId)
        expectLethe(LetheException.TransferError::class.java, "chunk tag failed") {
            TransferV2.openBytes(
                wrongKeys, flightFilename, flightSender, flightReceiver,
                flightPolicyDigest, sealed.ciphertext, sealed.stats
            )
        }
        val tampered = sealed.ciphertext.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
        expectLethe(LetheException.TransferError::class.java, "chunk tag failed") {
            openWithRecomputed(keys, tampered, sealed.stats.chunkCount)
        }
        val badVersion = sealed.ciphertext.copyOf()
        badVersion[0] = 0x01
        expectLethe(LetheException.TransferError::class.java, "unsupported frame version") {
            openWithRecomputed(keys, badVersion, sealed.stats.chunkCount)
        }
        // Invalid sealed length header.
        val badLen = sealed.ciphertext.copyOf()
        V2.writeBe32(badLen, 13, 1)
        expectLethe(LetheException.TransferError::class.java, "invalid frame body length") {
            openWithRecomputed(keys, badLen, sealed.stats.chunkCount)
        }
    }

    @Test
    fun attack18_manifestMacForgeryRejected() {
        val ciphertext = ByteArray(64) { (it * 7).toByte() }
        val env = envelopeFor(ciphertext = ciphertext)
        val last = env.manifestMac.last()
        val flipped = if (last == '0') '1' else '0'
        val forgedMac = env.manifestMac.substring(0, 63) + flipped
        val forgedEnv = env.copy(manifestMac = forgedMac)
        assertFalse(forgedEnv.verifySignature())
        val digest = ciphertext.sha256()
        assertFalse(forgedEnv.checkManifestMac(ByteArray(32) { 0x5A }, ciphertext.size.toLong(), 1, digest))
        assertFalse(env.checkManifestMac(ByteArray(32) { 0x5A }, ciphertext.size.toLong() + 1, 1, digest))
        val keys = flightKeys()
        val sealed = sealFlight(ByteArray(100) { it.toByte() }, keys)
        val tamperedStats = sealed.stats.copy(manifestMacHex = forgedMac)
        expectLethe(LetheException.TransferError::class.java, "manifest MAC invalid") {
            TransferV2.openBytes(
                keys, flightFilename, flightSender, flightReceiver,
                flightPolicyDigest, sealed.ciphertext, tamperedStats
            )
        }
    }

    @Test
    fun attack19_receiptMacForgeryRejected() {
        val keys = flightKeys()
        val ciphertext = ByteArray(10) { it.toByte() }
        val digest = ciphertext.sha256()
        val manifestHex = TransferV2.manifestMac(
            keys.manifestKey, session, ciphertext.size.toLong(), 1, digest
        ).toHex()
        val mac = TransferV2.receiptMac(keys.receiptKey, session, manifestHex, ciphertext.size.toLong())
        val macHex = mac.toHex()
        assertTrue(TransferV2.verifyReceiptMac(keys.receiptKey, session, manifestHex, ciphertext.size.toLong(), macHex))
        val flipped = if (macHex.last() == '0') '1' else '0'
        assertFalse(
            TransferV2.verifyReceiptMac(
                keys.receiptKey, session, manifestHex, ciphertext.size.toLong(),
                macHex.substring(0, 63) + flipped
            )
        )
        assertFalse(
            TransferV2.verifyReceiptMac(
                keys.receiptKey, ByteArray(16) { 9 }, manifestHex, ciphertext.size.toLong(), macHex
            )
        )
        assertFalse(
            TransferV2.verifyReceiptMac(
                keys.receiptKey, session, manifestHex, ciphertext.size.toLong() + 1, macHex
            )
        )
        assertFalse(
            TransferV2.verifyReceiptMac(
                keys.receiptKey, session, manifestHex, ciphertext.size.toLong(), "zz"
            )
        )
        assertFalse(
            TransferV2.verifyReceiptMac(
                ByteArray(32) { 1 }, session, manifestHex, ciphertext.size.toLong(), macHex
            )
        )
        assertFalse(
            TransferV2.verifyReceiptMac(
                keys.receiptKey, session, manifestHex.uppercase(), ciphertext.size.toLong(), macHex
            )
        )
    }

    @Test
    fun attack20_policyEditBreaksSignature() {
        val env = envelopeFor()
        val edited = env.copy(policy = env.policy.copy(maxViews = 99))
        assertFalse(edited.verifySignature())
        expectLethe(LetheException.PolicyError::class.java, "policy tampered") {
            PccpV2.enforcePolicy(edited, "bravo", fixedIdentity("bravo").publicKey, now)
        }
        val json = env.toJson()
        assertTrue(json.contains("\"max_views\":1"))
        val editedJson = json.replace("\"max_views\":1", "\"max_views\":99")
        val decoded = PccpV2.fromJson(editedJson)
        assertFalse(decoded.verifySignature())
        expectLethe(LetheException.PolicyError::class.java, "policy tampered") {
            PccpV2.enforcePolicy(decoded, "bravo", fixedIdentity("bravo").publicKey, now)
        }
    }

    @Test
    fun attack21_expiredPolicyRejected() {
        val env = envelopeFor(PolicyV2(expiresAt = now - 1, recipient = "*", recipientPub = "*"))
        expectLethe(LetheException.PolicyError::class.java, "expired") {
            PccpV2.enforcePolicy(env, "anyone", null, now)
        }
        val zeroViews = envelopeFor(PolicyV2(maxViews = 0, recipient = "*", recipientPub = "*"))
        expectLethe(LetheException.PolicyError::class.java, "view limit") {
            PccpV2.enforcePolicy(zeroViews, "anyone", null, now)
        }
        val badDestruction = envelopeFor(
            PolicyV2(destruction = "keep_forever", recipient = "*", recipientPub = "*")
        )
        expectLethe(LetheException.PolicyError::class.java, "destruction") {
            PccpV2.enforcePolicy(badDestruction, "anyone", null, now)
        }
    }

    @Test
    fun attack22_notBeforeTimeLockRejected() {
        val env = envelopeFor(PolicyV2(notBefore = now + 1, recipient = "*", recipientPub = "*"))
        val error = expectLethe(LetheException.PolicyError::class.java, "policy not yet valid (time-locked)") {
            PccpV2.enforcePolicy(env, "anyone", null, now)
        }
        assertTrue(error.message == "policy not yet valid (time-locked)")
    }

    @Test
    fun attack23_wrongRecipientPubRejected() {
        val bravo = fixedIdentity("bravo")
        val other = fixedIdentity("other")
        val policy = PolicyV2(recipient = "bravo", recipientPub = other.publicKey.toHex())
        val env = envelopeFor(policy)
        assertNull(PccpV2.selectPolicy(env, "bravo", bravo.publicKey))
        expectLethe(LetheException.PolicyError::class.java, "recipient binding") {
            PccpV2.enforcePolicy(env, "bravo", bravo.publicKey, now)
        }
        expectLethe(LetheException.PolicyError::class.java) {
            PolicyV2(recipientPub = "ABC")
        }
        expectLethe(LetheException.PolicyError::class.java) {
            PolicyV2(recipientPub = other.publicKey.toHex().uppercase())
        }
        expectLethe(LetheException.PolicyError::class.java) {
            PolicyV2(recipientPub = "00".repeat(31))
        }
    }

    @Test
    fun attack24_wrongSessionBindingRejected() {
        val env = envelopeFor(PolicyV2(recipient = "*", recipientPub = "*"))
        expectLethe(LetheException.PolicyError::class.java, "session binding mismatch") {
            PccpV2.enforcePolicy(env, "anyone", null, now, ByteArray(16) { 0x7F })
        }
        expectLethe(LetheException.PolicyError::class.java, "session_id") {
            PccpV2.enforcePolicy(env, "anyone", null, now, "not-a-session")
        }
        val keys = flightKeys(session)
        val otherSession = ByteArray(16) { 0x44 }
        val wrongSessionKeys = SessionKeysV2(
            keys.masterKey, keys.manifestKey, keys.receiptKey, otherSession
        )
        val plaintext = ByteArray(500) { it.toByte() }
        val sealed = sealFlight(plaintext, keys)
        val policy = PolicyV2(recipientPub = flightReceiver.toHex(), recipient = "receiver")
        val flightEnv = PccpV2.seal(
            flightFilename, policy, fixedIdentity("flight-sender"), session,
            sealed.ciphertext.sha256(), sealed.stats.ciphertextBytes,
            sealed.stats.chunkCount, sealed.stats.manifestMacHex
        )
        expectLethe(LetheException.TransferError::class.java, "session binding mismatch") {
            TransferV2.openBytes(wrongSessionKeys, flightEnv, flightReceiver, sealed.ciphertext)
        }
    }

    @Test
    fun attack25_multiPolicyNoMatchRejected() {
        val viewer = fixedIdentity("viewer-nomatch")
        val other1 = fixedIdentity("other1")
        val other2 = fixedIdentity("other2")
        val primary = PolicyV2(recipientPub = other1.publicKey.toHex(), recipient = "x")
        val policies = listOf(
            PolicyV2(recipientPub = other2.publicKey.toHex(), recipient = "y"),
            PolicyV2(recipientPub = "*", recipient = "bravo")
        )
        val env = envelopeFor(primary, policies)
        assertNull(PccpV2.selectPolicy(env, "charlie", viewer.publicKey))
        expectLethe(LetheException.PolicyError::class.java, "recipient binding") {
            PccpV2.enforcePolicy(env, "charlie", viewer.publicKey, now)
        }
        // A "*" recipient_pub policy with a matching label still applies.
        assertEquals(policies[1], PccpV2.selectPolicy(env, "bravo", viewer.publicKey))
        assertEquals(policies[1], PccpV2.enforcePolicy(env, "bravo", viewer.publicKey, now))
        // Wrong cryptographic recipient pub cannot be bypassed by matching label.
        val env2 = envelopeFor(PolicyV2(recipient = "viewer-nomatch", recipientPub = other1.publicKey.toHex()))
        expectLethe(LetheException.PolicyError::class.java, "recipient binding") {
            PccpV2.enforcePolicy(env2, "viewer-nomatch", viewer.publicKey, now)
        }
    }

    @Test
    fun attack26_teraRollbackAndReplayRejected() {
        val identity = fixedIdentity("tera-rollback")
        val ring = fixedRing(identity, "tera-rollback")
        val rec0 = TeraV2.createRecord(ring, identity, 0)
        val rec1 = TeraV2.createRecord(ring, identity, 1)
        val rec2 = TeraV2.createRecord(ring, identity, 2)
        expectLethe(LetheException.RingError::class.java, "rollback") {
            TeraV2.checkPeerPin(rec1, ring, 2)
        }
        expectLethe(LetheException.RingError::class.java, "rollback") {
            TeraV2.checkPeerPin(rec0, ring, 1)
        }
        expectLethe(LetheException.RingError::class.java, "tamper") {
            TeraV2.checkSelfAttest(rec1, ring, 0)
        }
        expectLethe(LetheException.RingError::class.java, "tamper") {
            TeraV2.checkSelfAttest(rec0, ring, 1)
        }
        // Replaying an old record after a newer attestation is rejected.
        TeraV2.checkSelfAttest(rec2, ring, 2)
        expectLethe(LetheException.RingError::class.java, "tamper") {
            TeraV2.checkSelfAttest(rec1, ring, 2)
        }
    }

    @Test
    fun attack27_teraTamperAndWrongRingBindingRejected() {
        val identityA = fixedIdentity("tera-A")
        val identityB = fixedIdentity("tera-B")
        val ringA = fixedRing(identityA, "tera-A")
        val ringB = fixedRing(identityB, "tera-B")
        val record = TeraV2.createRecord(ringA, identityA, 5)
        for (position in listOf(0, 1, 17, 33, 41, 104)) {
            val tampered = record.copyOf()
            tampered[position] = (tampered[position].toInt() xor 0x01).toByte()
            expectLethe(LetheException.RingError::class.java) {
                TeraV2.parseAndVerify(tampered, ringA)
            }
            assertFalse(TeraV2.verify(tampered, ringA))
        }
        expectLethe(LetheException.RingError::class.java) {
            TeraV2.parseAndVerify(record, ringB)
        }
        expectLethe(LetheException.RingError::class.java) {
            TeraV2.parseAndVerify(record.copyOf(104), ringA)
        }
        expectLethe(LetheException.RingError::class.java) {
            TeraV2.parseAndVerify(record + byteArrayOf(0), ringA)
        }
        expectLethe(LetheException.RingError::class.java, "identity") {
            TeraV2.createRecord(ringA, identityB, 0)
        }
        expectLethe(LetheException.RingError::class.java) {
            TeraV2.createRecord(ringA, identityA, -1)
        }
        expectLethe(LetheException.RingError::class.java, "overflow") {
            TeraV2.increment(Long.MAX_VALUE)
        }
    }

    @Test
    fun attack28_cordeSetupAndClassificationAttacks() {
        var n = 0
        val state = CoRDe.createState(
            "123456", "987654", "decoy", iterations = 500,
            saltSource = { n += 1; ByteArray(16) { (n + it).toByte() } }
        )
        assertEquals(PinClass.NONE, state.classify("432100"))
        expectLethe(LetheException.AccessError::class.java) {
            CoRDe.createState("123456", "123456", "decoy", iterations = 10)
        }
        expectLethe(LetheException.AccessError::class.java) {
            CoRDe.createState("", "987654", "decoy", iterations = 10)
        }
        expectLethe(LetheException.AccessError::class.java) {
            CoRDe.createState("123456", "987654", "  ", iterations = 10)
        }
        expectLethe(LetheException.AccessError::class.java) {
            CoRDe.createState("123456", "987654", "decoy", iterations = 0)
        }
        expectLethe(LetheException.AccessError::class.java, "at least") {
            CoRDe.createState("12345", "987654", "decoy", iterations = 10)
        }
        expectLethe(LetheException.AccessError::class.java, "same") {
            CoRDe.createState("111111", "987654", "decoy", iterations = 10)
        }
        expectLethe(LetheException.AccessError::class.java, "same") {
            CoRDe.createState("123456", "222222", "decoy", iterations = 10)
        }
        val tamperedReal = state.real!!.copy(hash = ByteArray(32) { 0x11 })
        val tamperedState = state.copy(real = tamperedReal)
        assertEquals(PinClass.NONE, tamperedState.classify("123456"))
        assertEquals(PinClass.DURESS, tamperedState.classify("987654"))
        // Both verifiers always run; if both somehow match, DURESS wins
        // (fail closed toward protecting the real vault).
        val collidingReal = CoRDe.createVerifier("1234", ByteArray(16) { 1 }, iterations = 10)
        val collisionState = state.copy(
            real = collidingReal,
            duress = collidingReal.copy()
        )
        assertEquals(PinClass.DURESS, collisionState.classify("1234"))
        expectLethe(LetheException.AccessError::class.java) {
            PinVerifier(ByteArray(15), 100, ByteArray(32))
        }
        expectLethe(LetheException.AccessError::class.java) {
            PinVerifier(ByteArray(16), 0, ByteArray(32))
        }
        expectLethe(LetheException.AccessError::class.java) {
            PinVerifier(ByteArray(16), 100, ByteArray(31))
        }
        expectLethe(LetheException.AccessError::class.java) {
            PinVaultState(enabled = true, real = null, duress = null)
        }
        expectLethe(LetheException.AccessError::class.java) {
            PinVaultState.fromJson("{\"version\":2,\"enabled\":true,\"real\":null,\"duress\":null,\"decoy_id\":null}")
        }
    }

    @Test
    fun attack29_v1V2CrossProtocolSignaturesRejected() {
        val identity = fixedIdentity("cross-device")
        val ring = fixedRing(identity, "cross-device")
        val eph = ByteArray(32) { (it + 7).toByte() }
        val nonce = ByteArray(16) { (it + 8).toByte() }
        val challenge = ByteArray(32) { (it + 9).toByte() }
        val m = meta("alice", "bob")
        val v2 = TapCodecV2.signMessage("tap1", "alice", identity, ring, eph, nonce, challenge, m, null)
        val v1Unsigned = V1TapMessage(
            "tap1", "alice", ring, eph, nonce, challenge, m, ByteArray(0), null
        )
        val v2SigAsV1 = V1TapMessage(
            "tap1", "alice", ring, eph, nonce, challenge, m, v2.signature, null
        )
        assertFalse(v2SigAsV1.verify())
        val v1 = V1TapCodec.signMessage("tap1", "alice", identity, ring, eph, nonce, challenge, m, null)
        val v1SigAsV2 = TapMessageV2(
            "tap1", "alice", ring, eph, nonce, challenge, m, v1.signature, null
        )
        assertFalse(v1SigAsV2.verify())
        assertFalse(v1Unsigned.canon().contentEquals(v2.canonV2()))
        // v1's canonical meta uses default separators; v2 uses compact JSON.
        assertFalse(
            V1PythonJson.encode(m, sortKeys = true, compact = false)
                .contentEquals(CanonicalJsonV2.encode(m))
        )
    }

    @Test
    fun attack30_envelopeJsonStrictRejectsMalformed() {
        val env = envelopeFor()
        val validJson = env.toJson()
        fun mutated(block: (JSONObject) -> Unit): String =
            JSONObject(validJson).also(block).toString()
        val badJsons = listOf(
            "{broken",
            mutated { it.remove("filename") },
            mutated { it.remove("policies") },
            mutated { it.put("version", 1) },
            mutated { it.put("sender_pub", "AB".repeat(32)) },
            mutated { it.put("session_id", "abc") },
            mutated { it.put("policy_digest", "zz".repeat(32)) },
            mutated { it.put("manifest_mac", "00") },
            mutated { it.put("integrity_hash", "sha256:xyz") },
            mutated { it.put("ciphertext_size", -1) },
            mutated { it.put("chunk_count", 1.5) },
            mutated { it.put("policies", JSONObject()) },
            mutated { it.put("policies", JSONArray().put("not-an-object")) },
            mutated { it.put("policy", "not-an-object") },
            mutated { it.getJSONObject("policy").remove("not_before") },
            mutated { it.getJSONObject("policy").put("recipient_pub", "not-hex") },
            mutated { it.put("signature", "ed25519:zz") },
            mutated { it.remove("signature") }
        )
        for (json in badJsons) {
            expectLethe(LetheException.PolicyError::class.java) { PccpV2.fromJson(json) }
        }
    }

    @Test
    fun attack31_tapJsonAotbcMalformedRejected() {
        val a = newDevice("a")
        val field = InMemoryTapFieldV2()
        val boot = a.bootstrapTap(
            field, "b", aotbc = AotbcInput(420.0, 0.02, 0, true), sessionId = session
        )
        val json = boot.message.toJson()
        val badMotion = JSONObject(json).also {
            it.getJSONObject("meta").getJSONObject("aotbc").put("motion_var", -0.5)
        }.toString()
        expectLethe(LetheException.TapError::class.java) {
            TapCodecV2.fromJson(badMotion)
        }
        val badRetries = JSONObject(json).also {
            it.getJSONObject("meta").getJSONObject("aotbc").put("retries", 1.5)
        }.toString()
        expectLethe(LetheException.TapError::class.java) {
            TapCodecV2.fromJson(badRetries)
        }
        val badAttestation = JSONObject(json).also {
            it.getJSONObject("meta").getJSONObject("aotbc").put("attestation", "yes")
        }.toString()
        expectLethe(LetheException.TapError::class.java) {
            TapCodecV2.fromJson(badAttestation)
        }
        val missingField = JSONObject(json).also {
            it.getJSONObject("meta").getJSONObject("aotbc").remove("tap_ms")
        }.toString()
        expectLethe(LetheException.TapError::class.java) {
            TapCodecV2.fromJson(missingField)
        }
        // Negative: missing aotbc metadata is rejected at strict decode.
        val missingAotbc = JSONObject(json).also {
            it.getJSONObject("meta").remove("aotbc")
        }.toString()
        expectLethe(LetheException.TapError::class.java, "aotbc") {
            TapCodecV2.fromJson(missingAotbc)
        }
        // Negative: trust_score outside [0,1] is rejected at strict decode.
        val trustTooHigh = JSONObject(json).also {
            it.getJSONObject("meta").put("trust_score", 1.5)
        }.toString()
        expectLethe(LetheException.TapError::class.java, "within") {
            TapCodecV2.fromJson(trustTooHigh)
        }
    }

    @Test
    fun attack32_policyDigestMismatchRejectedByAllEnforceOverloads() {
        val sender = fixedIdentity("sender")
        val policy = PolicyV2(recipient = "*", recipientPub = "*")
        val ciphertext = ByteArray(64) { (it * 7).toByte() }
        val manifestKey = ByteArray(32) { 0x5A }
        val mac = TransferV2.manifestMac(
            manifestKey, session, ciphertext.size.toLong(), 1, ciphertext.sha256()
        ).toHex()

        fun signedEnvelope(
            policyDigest: ByteArray,
            policyObj: PolicyV2,
            policies: List<PolicyV2>
        ): EnvelopeV2 {
            val unsigned = EnvelopeV2(
                filename = "report.pdf.enc",
                senderPub = sender.publicKey,
                sessionId = session,
                policyDigest = policyDigest,
                integrityHash = "sha256:" + ciphertext.sha256Hex(),
                manifestMac = mac,
                ciphertextSize = ciphertext.size.toLong(),
                chunkCount = 1,
                policy = policyObj,
                policies = policies,
                signature = null
            )
            val signature = sender.sign(unsigned.canonSigned())
            return unsigned.copy(signature = "ed25519:" + signature.toHex())
        }

        val digestMessage =
            "policy digest does not match envelope policy set -- policy/AAD binding broken"

        // Valid sender signature over an unsigned map whose policy_digest does
        // not match the policy set it actually carries.
        val wrongDigest = ByteArray(32) { 0x11 }
        val mismatchedDigest = signedEnvelope(wrongDigest, policy, emptyList())
        assertTrue("signature must verify independently", mismatchedDigest.verifySignature())
        assertFalse(
            mismatchedDigest.policyDigest.contentEquals(PccpV2.policyDigest(policy))
        )

        // Every overload must reject with the dedicated digest message.
        val byteError = expectLethe(LetheException.PolicyError::class.java, digestMessage) {
            PccpV2.enforcePolicy(mismatchedDigest, "anyone", null, now)
        }
        assertEquals(digestMessage, byteError.message)
        expectLethe(LetheException.PolicyError::class.java, digestMessage) {
            PccpV2.enforcePolicy(mismatchedDigest, "anyone", null, now, session)
        }
        expectLethe(LetheException.PolicyError::class.java, digestMessage) {
            PccpV2.enforcePolicy(mismatchedDigest, "anyone", null, now, session.toHex())
        }
        expectLethe(LetheException.PolicyError::class.java, digestMessage) {
            enforcePolicyV2(mismatchedDigest, "anyone", null, now)
        }
        // Digest binding is checked before session binding.
        expectLethe(LetheException.PolicyError::class.java, digestMessage) {
            PccpV2.enforcePolicy(
                mismatchedDigest, "anyone", null, now, ByteArray(16) { 0x7F }
            )
        }

        // Mutate the policy set while keeping a valid sender signature and the
        // original policy_digest: digest recomputation must catch it.
        val policyA = PolicyV2(maxViews = 1, recipient = "*", recipientPub = "*")
        val policyB = policyA.copy(maxViews = 5)
        val digestOfA = PccpV2.policyDigest(policyA)
        val mutatedPolicySet = signedEnvelope(digestOfA, policyB, emptyList())
        assertTrue(mutatedPolicySet.verifySignature())
        expectLethe(LetheException.PolicyError::class.java, digestMessage) {
            PccpV2.enforcePolicy(mutatedPolicySet, "anyone", null, now)
        }

        // Mutate only the additional policies list while keeping the signature.
        val mutatedPoliciesList = signedEnvelope(digestOfA, policyA, listOf(policyB))
        assertTrue(mutatedPoliciesList.verifySignature())
        expectLethe(LetheException.PolicyError::class.java, digestMessage) {
            PccpV2.enforcePolicy(mutatedPoliciesList, "anyone", null, now)
        }

        // Sanity: the correctly bound envelope still passes.
        val correctlyBound = signedEnvelope(digestOfA, policyA, emptyList())
        assertTrue(correctlyBound.verifySignature())
        assertEquals(policyA, PccpV2.enforcePolicy(correctlyBound, "anyone", null, now))
    }

    @Test
    fun aotbcHardAdmissionGatesRejectOutOfRangeEvenWhenScorePasses() {
        val a = newDevice("a")
        val b = newDevice("b")
        val badInputs = listOf(
            "attestation" to AotbcInput(420.0, 0.02, 0, false),
            "tap_ms" to AotbcInput(10.0, 0.02, 0, true),
            "tap_ms" to AotbcInput(6000.0, 0.02, 0, true),
            "motion_var" to AotbcInput(420.0, 0.6, 0, true),
            "retries" to AotbcInput(420.0, 0.02, 4, true)
        )
        for ((field, input) in badInputs) {
            // Several of these still score above 0.70; the hard gate must reject them anyway.
            if (field != "attestation") {
                assertTrue("case $field should score >= 0.70 to exercise the hard gate", input.score() >= V2.AOTBC_MIN)
            }
            val fieldTap = InMemoryTapFieldV2()
            a.bootstrapTap(fieldTap, "b", aotbc = input, sessionId = session)
            expectLethe(LetheException.HandshakeError::class.java, "fail-closed") {
                b.receiveTap(fieldTap, aotbc = AotbcInput(420.0, 0.02, 0, true))
            }
            // Direct helper also rejects with a clear field-specific error.
            expectLethe(LetheException.TapError::class.java, field) {
                input.requireAdmissionGates()
            }
        }
        // A valid measured input passes the hard gates and the score threshold.
        AotbcInput(420.0, 0.02, 0, true).requireAdmissionGates()
    }

    @Test
    fun teraSelfAttestUpdateRepairsInterruptedAttestationAndFailsClosedOtherwise() {
        val identity = fixedIdentity("tera-repair")
        val ring = fixedRing(identity, "tera-repair")
        val rec2 = TeraV2.createRecord(ring, identity, 2)
        val rec3 = TeraV2.createRecord(ring, identity, 3)
        val rec4 = TeraV2.createRecord(ring, identity, 4)

        val normal = TeraV2.checkSelfAttestForUpdate(rec2, ring, 2)
        assertEquals(SelfAttestAction.INCREMENT, normal.action)
        assertEquals(3L, normal.targetCounter)

        // Prior attestation wrote counter 3 but local persistence stayed at 2.
        val repair = TeraV2.checkSelfAttestForUpdate(rec3, ring, 2)
        assertEquals(SelfAttestAction.REPAIR, repair.action)
        assertEquals(3L, repair.targetCounter)

        // Rollback / clone / future counters still fail closed as tamper.
        expectLethe(LetheException.RingError::class.java, "tamper") {
            TeraV2.checkSelfAttestForUpdate(rec2, ring, 3)
        }
        expectLethe(LetheException.RingError::class.java, "tamper") {
            TeraV2.checkSelfAttestForUpdate(rec4, ring, 2)
        }
        expectLethe(LetheException.RingError::class.java, "tamper") {
            TeraV2.checkSelfAttestForUpdate(rec3, ring, 4)
        }
        // A forged record cannot be repaired: signature/ring parse fails first.
        val tampered = rec3.copyOf().also { it[50] = (it[50].toInt() xor 1).toByte() }
        expectLethe(LetheException.RingError::class.java) {
            TeraV2.checkSelfAttestForUpdate(tampered, ring, 2)
        }
        // Existing equal-only helper remains strict.
        expectLethe(LetheException.RingError::class.java, "tamper") {
            TeraV2.checkSelfAttest(rec3, ring, 2)
        }
    }

    @Test
    fun cordePinPolicyRejectsShortAndTrivialPins() {
        expectLethe(LetheException.AccessError::class.java, "at least 6") {
            CoRDe.createState("12345", "987654", "decoy", iterations = 10)
        }
        expectLethe(LetheException.AccessError::class.java, "same") {
            CoRDe.createState("111111", "987654", "decoy", iterations = 10)
        }
        expectLethe(LetheException.AccessError::class.java, "same") {
            CoRDe.createState("123456", "aaaaaaaa", "decoy", iterations = 10)
        }
        val ok = CoRDe.createState("246810", "135791", "decoy", iterations = 10)
        assertEquals(PinClass.REAL, ok.classify("246810"))
        assertEquals(PinClass.DURESS, ok.classify("135791"))
    }
}
