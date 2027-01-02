package com.projectlethe.app

import com.projectlethe.app.core.toHex
import com.projectlethe.app.selftest.V3VectorChecks
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/** JVM-side lead tests for the LETHE v3 FSKE vector checks and vector file stability. */
class V3SelfTestTest {
    private val workDir = File(System.getProperty("java.io.tmpdir") ?: ".", "lethe-android-tests")

    private fun resourceBytes(name: String): ByteArray =
        javaClass.classLoader!!.getResourceAsStream(name)?.use { it.readBytes() }
            ?: error("$name missing from test resources")

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    @Test
    fun pythonReferenceV3Vectors() {
        val json = String(resourceBytes("lethe_v3_vectors.json"), StandardCharsets.UTF_8)
        val suite = V3VectorChecks.run(json, workDir)
        suite.results.forEach { println("[${if (it.passed) "ok" else "FAIL"}] ${it.id}. ${it.name} :: ${it.detail}") }
        println("${suite.title}: passed=${suite.passed} total=${suite.total} failed=${suite.failed}")
        assertEquals("expected exactly 10 v3 vector checks", 10, suite.total)
        assertEquals("all v3 cross-language vector checks must pass", suite.total, suite.passed)
        assertEquals("no v3 vector check may fail", 0, suite.failed)
    }

    @Test
    fun v2VectorHashUnchangedAndV3VectorHashDeterministic() {
        val v2 = resourceBytes("lethe_v2_vectors.json")
        val v3 = resourceBytes("lethe_v3_vectors.json")
        assertEquals(
            "v2 vector file must be unchanged (legacy wire/vectors stay byte-identical)",
            "4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea",
            sha256Hex(v2)
        )
        assertEquals(
            "v3 vector file hash must match the deterministic generator output",
            "97436a83ea42f1cc0b5156b0eb16a77aa2e7975ecf53d74b4c4a9a6243f44e06",
            sha256Hex(v3)
        )
        assertTrue("v2 and v3 vector files must differ", !v2.contentEquals(v3))
        // The v3 vector bundle is self-describing and bound to the v3 schedule.
        assertTrue(String(v3, StandardCharsets.UTF_8).contains("\"schedule\": \"fske_ratchet_v3\""))
    }
}
