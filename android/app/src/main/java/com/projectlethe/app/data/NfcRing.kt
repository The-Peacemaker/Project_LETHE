package com.projectlethe.app.data

import android.content.Context
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.NfcManager
import android.nfc.Tag
import android.nfc.tech.Ndef
import android.nfc.tech.NdefFormatable
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.v2.TeraRecord
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.V2
import java.io.IOException

/** Result of reading a v2 ring tag: ring plus optional validated TERA record. */
data class NfcRingRead(
    val ring: Ring,
    val teraRecord: TeraRecord?,
    val teraPayload: ByteArray?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is NfcRingRead) return false
        if (teraRecord != other.teraRecord) return false
        if (!ring.pack().contentEquals(other.ring.pack())) return false
        val a = teraPayload
        val b = other.teraPayload
        return if (a == null || b == null) a == b else a.contentEquals(b)
    }

    override fun hashCode(): Int {
        var result = ring.pack().contentHashCode()
        result = 31 * result + (teraRecord?.hashCode() ?: 0)
        result = 31 * result + (teraPayload?.contentHashCode() ?: 0)
        return result
    }
}

/**
 * Real NFC path for the static 128-byte ring identity plus the TERA record
 * (PROTOCOL_V2.md §6).
 *
 * The tag holds either:
 *  - 1 NDEF MIME record (`application/vnd.lethe.ring`, payload = Ring.pack()), legacy, or
 *  - 2 NDEF MIME records: ring record + TERA record
 *    (`application/vnd.lethe.tera`, payload = exactly 105 bytes, signed by the
 *    device key bound in the ring).
 *
 * Reading is strict: 1 or 2 records only, correct MIME types, exact payload
 * lengths, issuer seal verified under [issuerPub], and TERA parsed and
 * verified against the ring. Any validation failure surfaces as IOException.
 */
/**
 * Result of a ring write. [formatted] is true when the tag was only
 * NdefFormatable at discovery and had to be formatted first; Android's Tag
 * tech list is static for that discovery, so read-back verification must wait
 * for a fresh tap. [readBackVerified] is true only when the strict read-back
 * comparison ran and matched on the same already-NDEF tag.
 */
data class NfcWriteResult(
    val formatted: Boolean,
    val readBackVerified: Boolean
)

object NfcRing {
    fun isAvailable(context: Context): Boolean =
        (context.getSystemService(Context.NFC_SERVICE) as? NfcManager)?.defaultAdapter != null

    /**
     * Legacy-compatible read: accepts 1 record (ring only) or 2 records
     * (ring + TERA validated) and returns just the ring.
     */
    @Throws(IOException::class)
    fun read(tag: Tag, issuerPub: ByteArray): Ring {
        val message = readRawMessage(tag)
        return parseMessage(message, issuerPub, requireTera = false).ring
    }

    /**
     * Strict v2 read. When [requireTera] is true a tag without a valid TERA
     * record is rejected with IOException.
     */
    @Throws(IOException::class)
    fun readV2(tag: Tag, issuerPub: ByteArray, requireTera: Boolean = true): NfcRingRead {
        val message = readRawMessage(tag)
        return parseMessage(message, issuerPub, requireTera)
    }

    /**
     * Write the ring record, and optionally a validated TERA record as a
     * second MIME record. When [teraPayload] is null exactly one record is
     * written (legacy format).
     */
    @Throws(IOException::class)
    fun write(tag: Tag, ring: Ring, issuerPub: ByteArray, teraPayload: ByteArray? = null): NfcWriteResult {
        if (!ring.verify(issuerPub)) throw IOException("Refusing to write a ring with an invalid issuer seal")
        val ringPayload = ring.pack()
        if (ringPayload.size != Ring.PACKED_BYTES) throw IOException("Ring image must be 128 bytes")

        val records = ArrayList<NdefRecord>(2)
        records.add(NdefRecord.createMime(Ring.NDEF_MIME_TYPE, ringPayload))
        if (teraPayload != null) {
            try {
                TeraV2.parseAndVerify(teraPayload, ring)
            } catch (e: Exception) {
                throw IOException("Refusing to write an invalid TERA record: ${e.message}", e)
            }
            records.add(NdefRecord.createMime(V2.TERA_MIME, teraPayload))
        }
        val message = NdefMessage(records.toTypedArray())

        val formatted = writeMessage(tag, message)
        if (formatted) {
            // The discovered Tag object's tech list is fixed; a tag that was
            // only NdefFormatable does not gain Ndef in this same object, so
            // read-back must wait for a fresh tap instead of reporting a
            // false verification failure.
            return NfcWriteResult(formatted = true, readBackVerified = false)
        }
        verifyReadBack(tag, message)
        return NfcWriteResult(formatted = false, readBackVerified = true)
    }

    /**
     * v2 write requiring a TERA record; validates it before writing and, for
     * already NDEF-formatted tags, strictly verifies by read-back. A newly
     * formatted tag returns [NfcWriteResult.formatted] = true and asks for a
     * second tap to verify.
     */
    @Throws(IOException::class)
    fun writeV2(tag: Tag, ring: Ring, issuerPub: ByteArray, teraPayload: ByteArray): NfcWriteResult {
        if (teraPayload.size != TeraV2.recordSize) {
            throw IOException("TERA payload must be exactly ${TeraV2.recordSize} bytes (found ${teraPayload.size})")
        }
        if (!ring.verify(issuerPub)) throw IOException("Refusing to write a ring with an invalid issuer seal")
        try {
            TeraV2.parseAndVerify(teraPayload, ring)
        } catch (e: Exception) {
            throw IOException("Refusing to write an invalid TERA record: ${e.message}", e)
        }
        return write(tag, ring, issuerPub, teraPayload)
    }

    private fun readRawMessage(tag: Tag): NdefMessage {
        val ndef = Ndef.get(tag) ?: throw IOException("Tag is not NDEF-formatted")
        try {
            ndef.connect()
            return ndef.ndefMessage ?: throw IOException("Tag holds no NDEF message")
        } catch (e: IOException) {
            throw e
        } catch (e: Exception) {
            throw IOException(e.message ?: "Could not read the ring", e)
        } finally {
            try {
                ndef.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun parseMessage(message: NdefMessage, issuerPub: ByteArray, requireTera: Boolean): NfcRingRead {
        val records = message.records
        if (records.size != 1 && records.size != 2) {
            throw IOException("Expected one or two NDEF records on the ring (found ${records.size})")
        }
        val ringRecord = records[0]
        if (ringRecord.tnf != NdefRecord.TNF_MIME_MEDIA) throw IOException("Ring record is not a MIME record")
        val ringType = String(ringRecord.type, Charsets.US_ASCII)
        if (ringType != Ring.NDEF_MIME_TYPE) throw IOException("Unexpected ring MIME type: $ringType")
        val ringPayload = ringRecord.payload
        if (ringPayload.size != Ring.PACKED_BYTES) {
            throw IOException("Ring payload must be exactly 128 bytes (found ${ringPayload.size})")
        }
        val ring = Ring.unpack(ringPayload)
        if (!ring.verify(issuerPub)) throw IOException("Issuer seal invalid — not a LETHE ring for this issuer")

        if (records.size == 1) {
            if (requireTera) throw IOException("Tag is missing the required TERA attestation record")
            return NfcRingRead(ring, null, null)
        }

        val teraRecord = records[1]
        if (teraRecord.tnf != NdefRecord.TNF_MIME_MEDIA) throw IOException("TERA record is not a MIME record")
        val teraType = String(teraRecord.type, Charsets.US_ASCII)
        if (teraType != V2.TERA_MIME) throw IOException("Unexpected second record MIME type: $teraType")
        val teraPayload = teraRecord.payload
        if (teraPayload.size != TeraV2.recordSize) {
            throw IOException("TERA payload must be exactly ${TeraV2.recordSize} bytes (found ${teraPayload.size})")
        }
        val parsed = try {
            TeraV2.parseAndVerify(teraPayload, ring)
        } catch (e: Exception) {
            throw IOException("TERA record invalid: ${e.message}", e)
        }
        return NfcRingRead(ring, parsed, teraPayload.copyOf())
    }

    /** Returns true when the tag had to be formatted from NdefFormatable. */
    private fun writeMessage(tag: Tag, message: NdefMessage): Boolean {
        val ndef = Ndef.get(tag)
        if (ndef != null) {
            try {
                ndef.connect()
                if (!ndef.isWritable) throw IOException("Ring tag is read-only")
                val needed = message.toByteArray().size
                if (ndef.maxSize < needed) {
                    throw IOException("Ring tag is too small: need $needed B of NDEF space, tag has ${ndef.maxSize} B")
                }
                ndef.writeNdefMessage(message)
            } catch (e: IOException) {
                throw e
            } catch (e: Exception) {
                throw IOException(e.message ?: "Could not write the ring", e)
            } finally {
                try {
                    ndef.close()
                } catch (_: Exception) {
                }
            }
            return false
        } else {
            val formatable = NdefFormatable.get(tag)
                ?: throw IOException("Tag is neither NDEF-formatted nor NDEF-formattable")
            try {
                formatable.connect()
                formatable.format(message)
            } catch (e: IOException) {
                throw e
            } catch (e: Exception) {
                throw IOException(e.message ?: "Could not format the ring tag", e)
            } finally {
                try {
                    formatable.close()
                } catch (_: Exception) {
                }
            }
            return true
        }
    }

    private fun verifyReadBack(tag: Tag, expected: NdefMessage) {
        val actual = try {
            readRawMessage(tag)
        } catch (e: IOException) {
            throw IOException("Write could not be verified by read-back: ${e.message}", e)
        }
        val expectedRecords = expected.records
        val actualRecords = actual.records
        if (actualRecords.size != expectedRecords.size) {
            throw IOException("Read-back record count ${actualRecords.size} does not match written ${expectedRecords.size}")
        }
        for (i in expectedRecords.indices) {
            val e = expectedRecords[i]
            val a = actualRecords[i]
            if (a.tnf != e.tnf || !a.type.contentEquals(e.type)) {
                throw IOException("Read-back record $i type does not match the record that was written")
            }
            if (!a.payload.contentEquals(e.payload)) {
                throw IOException("Read-back record $i payload does not match the bytes that were written")
            }
        }
    }
}
