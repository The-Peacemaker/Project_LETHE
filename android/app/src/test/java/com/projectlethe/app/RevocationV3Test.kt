package com.projectlethe.app

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.RevocationEntry
import com.projectlethe.app.core.v2.RevocationEpochError
import com.projectlethe.app.core.v2.RevocationForkError
import com.projectlethe.app.core.v2.RevocationFormatError
import com.projectlethe.app.core.v2.RevocationIssuerError
import com.projectlethe.app.core.v2.RevocationSignatureError
import com.projectlethe.app.core.v2.RevocationV3
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** JVM tests for D-REVOKE signed revocation list core (mirrors tools/revocation.py). */
class RevocationV3Test {
    private val issuerSeed = ByteArray(32) { ((it * 7 + 3) and 0xFF).toByte() }
    private val otherSeed = ByteArray(32) { ((it * 13 + 5) and 0xFF).toByte() }
    private val issuerPub = Crypto.ed25519PublicFromSeed(issuerSeed)
    private val otherPub = Crypto.ed25519PublicFromSeed(otherSeed)

    private val ownerA = ByteArray(16) { (it + 1).toByte() }
    private val ownerB = ByteArray(16) { (it + 20).toByte() }
    private val devA = ByteArray(32) { (it + 2).toByte() }
    private val devB = ByteArray(32) { (it + 40).toByte() }
    private val devC = ByteArray(32) { (it + 80).toByte() }

    private fun entry(owner: ByteArray, device: ByteArray, at: Long = 1000L, reason: String = "lost") =
        RevocationEntry(owner, device, at, reason)

    private fun twoEntriesEpoch1() = RevocationV3.build(
        issuerSeed,
        listOf(entry(ownerA, devA, 1000L, "lost"), entry(ownerB, devB, 1001L, "compromised")),
        epoch = 1,
        issuedAt = 1790000000L
    )

    @Test
    fun validListParsesVerifiesCanonicalizesAndQueries() {
        val list = RevocationV3.build(
            issuerSeed,
            listOf(entry(ownerA, devA, 1000L, "lost"), entry(ownerB, devB, 1001L, "compromised")),
            epoch = 3,
            issuedAt = 1790000100L
        )
        list.verify(issuerPub)
        assertTrue(list.isValid(issuerPub))
        assertFalse(list.isValid(otherPub))
        val json = list.toPrettyJson()
        val parsed = RevocationV3.parse(json, expectedIssuerPub = issuerPub)
        assertEquals(list.listHash(), parsed.listHash())
        assertEquals(list.canonicalTransportJson(), parsed.canonicalTransportJson())
        assertEquals(list.signingPreimage().toHex(), parsed.signingPreimage().toHex())
        assertEquals(3L, parsed.epoch)
        assertEquals(1790000100L, parsed.issuedAt)
        assertEquals(2, parsed.entries.size)
        // Entries sorted by (device_pub, owner_id) ascending.
        assertEquals(devA.toHex(), parsed.entries[0].devicePub.toHex())
        assertEquals(devB.toHex(), parsed.entries[1].devicePub.toHex())
        // Device-key match is authoritative.
        assertTrue(parsed.isRevoked(devicePub = devA))
        assertTrue(parsed.isRevoked(ring = Ring(ownerA, devA, ByteArray(16), ByteArray(64))))
        assertFalse(parsed.isRevoked(devicePub = devC))
        assertTrue(parsed.isOwnerRevoked(ownerA))
        assertFalse(parsed.isOwnerRevoked(devC.copyOfRange(0, 16)))
        // Owner-only query (no device key) matches the entry owner.
        assertTrue(parsed.isRevoked(ownerId = ownerA))
        // A recovered replacement ring keeps owner_id but has a fresh device key:
        // with a device key supplied the owner match must NOT reject it.
        assertFalse(parsed.isRevoked(devicePub = devC, ownerId = ownerA))
        val e = parsed.entryForDevice(devB)
        assertNotNull(e)
        assertEquals(ownerB.toHex(), e!!.ownerId.toHex())
        assertEquals(1001L, e.revokedAt)
        assertEquals("compromised", e.reason)
        assertNull(parsed.entryForDevice(devC))
        // Canonical transport JSON matches CPython canonical JSON layout.
        assertTrue(parsed.canonicalTransportJson().startsWith("{\"entries\":[{\"device_pub\":\""))
        assertTrue(parsed.canonicalTransportJson().endsWith("\"version\":1}"))
        // Rebuilding the same list is deterministic/byte-identical.
        val rebuilt = RevocationV3.build(
            issuerSeed,
            listOf(entry(ownerB, devB, 1001L, "compromised"), entry(ownerA, devA, 1000L, "lost")),
            epoch = 3,
            issuedAt = 1790000100L
        )
        assertEquals(list.canonicalTransportJson(), rebuilt.canonicalTransportJson())
        assertEquals(list.listHash(), rebuilt.listHash())
    }

    @Test
    fun tamperedSignatureOrContentRejected() {
        val list = twoEntriesEpoch1()
        val map = LinkedHashMap(list.toTransportMap())
        // Tampered signature hex.
        map["signature"] = "ed25519:" + "00".repeat(64)
        assertThrows(RevocationSignatureError::class.java) {
            RevocationV3.parse(com.projectlethe.app.core.v2.CanonicalJsonV2.encode(map))
        }
        // Mutated signed field with old signature.
        val tampered = LinkedHashMap(list.toTransportMap())
        val entries = (tampered["entries"] as List<*>).map { m ->
            LinkedHashMap(m as Map<*, *>).also { e ->
                if ((e["device_pub"] as String) == devA.toHex()) e["reason"] = "compromised"
            }
        }
        tampered["entries"] = entries
        assertThrows(RevocationSignatureError::class.java) {
            RevocationV3.parse(com.projectlethe.app.core.v2.CanonicalJsonV2.encode(tampered))
        }
        // Signature with wrong prefix / non-hex / wrong length is malformed.
        for (bad in listOf("00".repeat(64), "ed25519:" + "zz".repeat(64), "ed25519:" + "AB".repeat(64), "ed25519:" + "00".repeat(63))) {
            val m = LinkedHashMap(list.toTransportMap()).also { it["signature"] = bad }
            assertThrows(RevocationSignatureError::class.java) {
                RevocationV3.parse(com.projectlethe.app.core.v2.CanonicalJsonV2.encode(m))
            }
        }
    }

    @Test
    fun wrongIssuerRejectedInParseAndMerge() {
        val list = twoEntriesEpoch1()
        assertThrows(RevocationIssuerError::class.java) {
            RevocationV3.parse(list.canonicalTransportJson(), expectedIssuerPub = otherPub)
        }
        val otherList = RevocationV3.build(
            otherSeed, listOf(entry(ownerA, devA)), epoch = 1, issuedAt = 1790000000L
        )
        assertTrue(otherList.isValid(otherPub))
        assertThrows(RevocationIssuerError::class.java) {
            RevocationV3.parse(otherList.canonicalTransportJson(), expectedIssuerPub = issuerPub)
        }
        // Merging onto a previous list signed by another issuer fails.
        assertThrows(Exception::class.java) {
            RevocationV3.merge(otherList, issuerSeed, listOf(entry(ownerB, devB)), epoch = 2, issuedAt = 2L)
        }
        // Explicit issuer_pub mismatch in build fails.
        assertThrows(RevocationIssuerError::class.java) {
            RevocationV3.build(issuerSeed, listOf(entry(ownerA, devA)), epoch = 1, issuedAt = 1L, issuerPub = otherPub)
        }
    }

    @Test
    fun malformedSchemaJsonAndOrderingRejected() {
        val list = twoEntriesEpoch1()
        val validJson = list.canonicalTransportJson()
        fun mutated(transform: (MutableMap<String, Any?>) -> Unit): String {
            val m = LinkedHashMap(list.toTransportMap())
            transform(m)
            return com.projectlethe.app.core.v2.CanonicalJsonV2.encode(m)
        }
        // Unknown / missing top-level fields.
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it["extra"] = 1 }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it.remove("issued_at") }) }
        // Wrong version / type / ranges / types.
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it["version"] = 2 }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it["type"] = "OTHER" }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it["epoch"] = 0 }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it["epoch"] = "1" }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it["issued_at"] = -1 }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it["issuer_pub"] = "AB".repeat(32) }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it["issuer_pub"] = "zz".repeat(32) }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutated { it["entries"] = "nope" }) }
        // Entry field problems.
        fun mutateEntry(transform: (MutableMap<String, Any?>) -> Unit): String {
            val entries = (list.toTransportMap()["entries"] as List<*>).map { LinkedHashMap(it as Map<*, *>) }.toMutableList()
            @Suppress("UNCHECKED_CAST")
            transform(entries[0] as MutableMap<String, Any?>)
            return mutated { it["entries"] = entries }
        }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutateEntry { it["reason"] = "stolen" }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutateEntry { it["revoked_at"] = -5 }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutateEntry { it["owner_id"] = "00" }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutateEntry { it["device_pub"] = "00".repeat(31) }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutateEntry { it["extra"] = true }) }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(mutateEntry { it.remove("revoked_at") }) }
        // Unsorted entries (swap JSON order) rejected before/independent of signature.
        val unsorted = mutated {
            @Suppress("UNCHECKED_CAST")
            it["entries"] = (it["entries"] as List<*>).reversed()
        }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(unsorted) }
        // Duplicate device_pub rejected.
        val dup = mutated {
            @Suppress("UNCHECKED_CAST")
            val entries = (it["entries"] as List<*>).map { LinkedHashMap(it as Map<*, *>) }.toMutableList()
            val second = LinkedHashMap(entries[1])
            second["device_pub"] = devA.toHex()
            entries[1] = second
            it["entries"] = entries
        }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(dup) }
        // Duplicate JSON key rejected by the strict parser (even if json shape is otherwise valid).
        val dupKeyJson = validJson.replaceFirst("{\"entries\":", "{\"epoch\":1,\"entries\":")
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(dupKeyJson) }
        // Float for an integer field, NaN/Infinity constants, invalid JSON, trailing data.
        assertThrows(RevocationFormatError::class.java) {
            RevocationV3.parse(validJson.replaceFirst("\"epoch\":1", "\"epoch\":1.0"))
        }
        assertThrows(RevocationFormatError::class.java) {
            RevocationV3.parse(validJson.replaceFirst("\"epoch\":1", "\"epoch\":NaN"))
        }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse("{not json") }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse("[]") }
        assertThrows(RevocationFormatError::class.java) { RevocationV3.parse(validJson + " trailing") }
        // Whitespace/indentation differences are fine because verification re-canonicalises.
        val pretty = list.toPrettyJson()
        assertEquals(list.listHash(), RevocationV3.parse(pretty).listHash())
    }

    @Test
    fun rollbackEpochRejected() {
        val epoch1 = twoEntriesEpoch1()
        val epoch2 = RevocationV3.append(
            epoch1, issuerSeed, ownerA, devC, "compromised", 2000L, epoch = 2, issuedAt = 1790000010L
        )
        assertEquals(2L, epoch2.epoch)
        assertTrue(epoch2.isRevoked(devicePub = devC))
        assertTrue(epoch2.isRevoked(devicePub = devA))
        // Parsing with previous requires strictly higher epoch.
        assertThrows(RevocationEpochError::class.java) {
            RevocationV3.parse(epoch1.canonicalTransportJson(), previous = epoch2)
        }
        assertThrows(RevocationEpochError::class.java) {
            RevocationV3.parse(epoch2.canonicalTransportJson(), previous = epoch2)
        }
        assertEquals(epoch2.listHash(), RevocationV3.parse(epoch2.canonicalTransportJson(), previous = epoch1).listHash())
        // Store update policy: rollback rejected, identical accepted as no-op, newer accepted.
        assertThrows(RevocationEpochError::class.java) { RevocationV3.checkUpdate(epoch1, epoch2) }
        assertEquals("identical", RevocationV3.checkUpdate(epoch2, epoch2.copyForTest()))
        assertEquals("identical", RevocationV3.checkUpdate(epoch2, epoch2))
        assertEquals("newer", RevocationV3.checkUpdate(epoch2, epoch1))
        assertEquals("newer", RevocationV3.checkUpdate(epoch1, null))
        // Explicit non-monotonic epoch in append/merge rejected.
        assertThrows(RevocationEpochError::class.java) {
            RevocationV3.append(epoch1, issuerSeed, ownerB, devC, "lost", 2000L, epoch = 1, issuedAt = 5L)
        }
        assertThrows(RevocationEpochError::class.java) {
            RevocationV3.merge(epoch2, issuerSeed, listOf(entry(ownerB, devC)), epoch = 2, issuedAt = 5L)
        }
        assertThrows(RevocationFormatError::class.java) {
            RevocationV3.merge(null, issuerSeed, listOf(entry(ownerA, devA)), epoch = 0, issuedAt = 5L)
        }
        // Default epoch increments by one.
        val epoch3 = RevocationV3.append(epoch2, issuerSeed, ownerB, devB, "recovered", 3000L, issuedAt = 1790000020L)
        assertEquals(3L, epoch3.epoch)
        // Merging keeps earliest revoked_at and updates reason; conflicting owner rejected.
        val merged = RevocationV3.append(epoch2, issuerSeed, ownerA, devA, "recovered", 500L, epoch = 3, issuedAt = 1L)
        val e = merged.entryForDevice(devA)!!
        assertEquals(500L, e.revokedAt)
        assertEquals("recovered", e.reason)
        assertThrows(RevocationFormatError::class.java) {
            RevocationV3.append(epoch2, issuerSeed, ownerB, devA, "lost", 500L, epoch = 3, issuedAt = 1L)
        }
    }

    @Test
    fun forkSameEpochDifferentHashRejected() {
        val base = RevocationV3.build(
            issuerSeed, listOf(entry(ownerA, devA, 1000L, "lost")), epoch = 2, issuedAt = 1790000000L
        )
        val fork = RevocationV3.build(
            issuerSeed, listOf(entry(ownerA, devA, 1000L, "lost")), epoch = 2, issuedAt = 1790000001L
        )
        assertEquals(base.epoch, fork.epoch)
        assertTrue(base.listHash() != fork.listHash())
        val err = assertThrows(RevocationForkError::class.java) {
            RevocationV3.checkUpdate(fork, base, issuerPub)
        }
        assertTrue(err.message?.contains("fork") == true)
        // Same epoch with a different entry set is also a fork.
        val forkEntries = RevocationV3.build(
            issuerSeed, listOf(entry(ownerA, devA, 1000L, "lost"), entry(ownerB, devB, 1L, "lost")),
            epoch = 2, issuedAt = 1790000000L
        )
        assertThrows(RevocationForkError::class.java) {
            RevocationV3.checkUpdate(forkEntries, base, issuerPub)
        }
        // Parsing with previous rejects equal epoch regardless of hash.
        assertThrows(RevocationEpochError::class.java) {
            RevocationV3.parse(fork.canonicalTransportJson(), previous = base)
        }
        // Exact same signed list is identical, higher epoch is newer.
        val same = RevocationV3.parse(base.canonicalTransportJson(), expectedIssuerPub = issuerPub)
        assertEquals("identical", RevocationV3.checkUpdate(same, base, issuerPub))
        val newer = RevocationV3.build(
            issuerSeed, listOf(entry(ownerA, devA, 1000L, "lost")), epoch = 3, issuedAt = 1790000002L
        )
        assertEquals("newer", RevocationV3.checkUpdate(newer, base, issuerPub))
        // Wrong pinned issuer rejected by checkUpdate.
        assertThrows(RevocationIssuerError::class.java) {
            RevocationV3.checkUpdate(newer, base, otherPub)
        }
    }

    @Test
    fun strictParserCorners() {
        val list = twoEntriesEpoch1()
        val json = list.canonicalTransportJson()
        // Unescaped control character in a string field is invalid JSON.
        assertThrows(RevocationFormatError::class.java) {
            RevocationV3.parse(json.replace(devA.toHex(), devA.toHex().dropLast(1) + "\u0001"))
        }
        // Invalid escape.
        assertThrows(RevocationFormatError::class.java) {
            RevocationV3.parse(json.replaceFirst("\"type\":", "\"type\":\"\\x\",").let { it })
        }
        // Unknown entry field / duplicate entry key via raw JSON.
        val badEntryKey = "{\"version\":1,\"type\":\"LETHE_REVOCATION_LIST_V1\",\"issuer_pub\":\"" +
            issuerPub.toHex() + "\",\"epoch\":1,\"issued_at\":0,\"entries\":[{\"owner_id\":\"" +
            ownerA.toHex() + "\",\"device_pub\":\"" + devA.toHex() + "\",\"revoked_at\":0,\"reason\":\"lost\"}],\"signature\":\"ed25519:" +
            "00".repeat(64) + "\"}"
        // Valid schema but bad signature -> signature error (not format error).
        assertThrows(RevocationSignatureError::class.java) { RevocationV3.parse(badEntryKey) }
        // Integer overflow in a number token.
        assertThrows(RevocationFormatError::class.java) {
            RevocationV3.parse("{\"version\":999999999999999999999999999999}")
        }
        // Unicode escape is parsed (yields wrong type string -> issuer hex parse error).
        assertThrows(RevocationFormatError::class.java) {
            RevocationV3.parse(json.replace(ownerA.toHex(), "\\u00" + "30" + ownerA.toHex().drop(2)))
        }
    }
}

/** Small helper to clone a parsed list with identical content (for identical-hash checks). */
private fun com.projectlethe.app.core.v2.RevocationList.copyForTest(): com.projectlethe.app.core.v2.RevocationList =
    com.projectlethe.app.core.v2.RevocationV3.parse(this.canonicalTransportJson())
