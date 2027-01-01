package com.projectlethe.app

import com.projectlethe.app.selftest.ProtocolAttackBatteryV2
import com.projectlethe.app.selftest.ProtocolSelfTestV2
import com.projectlethe.app.selftest.V2VectorChecks
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets

/** JVM-side lead tests for the LETHE v2 self-test, attack battery and vectors. */
class V2SelfTestTest {
    private val workDir = File(System.getProperty("java.io.tmpdir") ?: ".", "lethe-android-tests")

    @Test
    fun selfTestV2Invariants() {
        val suite = ProtocolSelfTestV2.run(workDir)
        suite.results.forEach { println("[${if (it.passed) "ok" else "FAIL"}] ${it.id}. ${it.name} :: ${it.detail}") }
        println("${suite.title}: passed=${suite.passed} total=${suite.total} failed=${suite.failed}")
        assertTrue("expected at least 20 v2 invariants, got ${suite.total}", suite.total >= 20)
        assertEquals("all v2 invariants must pass", suite.total, suite.passed)
        assertEquals("no v2 invariant may fail", 0, suite.failed)
    }

    @Test
    fun attackBatteryV2Scenarios() {
        val suite = ProtocolAttackBatteryV2.run(workDir)
        suite.results.forEach { println("[${if (it.passed) "SAFE" else "BREACH"}] ${it.id}. ${it.name} :: ${it.detail}") }
        println("${suite.title}: passed=${suite.passed} total=${suite.total} failed=${suite.failed}")
        assertTrue("expected at least 20 v2 attack scenarios, got ${suite.total}", suite.total >= 20)
        assertEquals("all v2 attacks must be blocked", suite.total, suite.passed)
        assertEquals("no v2 attack may breach", 0, suite.failed)
    }

    @Test
    fun pythonReferenceV2Vectors() {
        val json = javaClass.classLoader.getResourceAsStream("lethe_v2_vectors.json")?.use {
            String(it.readBytes(), StandardCharsets.UTF_8)
        } ?: error("lethe_v2_vectors.json missing from test resources")
        val suite = V2VectorChecks.run(json, workDir)
        suite.results.forEach { println("[${if (it.passed) "ok" else "FAIL"}] ${it.id}. ${it.name} :: ${it.detail}") }
        println("${suite.title}: passed=${suite.passed} total=${suite.total} failed=${suite.failed}")
        assertTrue("expected at least 12 v2 vector checks, got ${suite.total}", suite.total >= 12)
        assertEquals("all v2 cross-language vector checks must pass", suite.total, suite.passed)
        assertEquals("no v2 vector check may fail", 0, suite.failed)
    }
}
