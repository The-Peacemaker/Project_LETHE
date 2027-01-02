package com.projectlethe.app

import com.projectlethe.app.data.PackageMetaV2
import com.projectlethe.app.data.PackageStatus
import com.projectlethe.app.data.PackageSummaryV2
import com.projectlethe.app.data.SlotInfo
import com.projectlethe.app.data.SlotState
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.ui.LetheUiState
import com.projectlethe.app.ui.TransferUi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** JVM checks for the single UI visibility authority (locked / duress / normal). */
class UiStateTest {
    private fun summary(id: String, isDecoy: Boolean = false): PackageSummaryV2 {
        val meta = PackageMetaV2(
            id = id,
            displayName = "secret-$id.pdf",
            mimeType = "application/pdf",
            encryptedFilename = "secret-$id.pdf.enc",
            originalSize = 1234,
            ciphertextSize = 1300,
            chunkCount = 1,
            manifestHex = "00".repeat(32),
            manifestMacHex = "11".repeat(32),
            senderName = "alpha",
            receiverName = "bravo",
            senderDevicePubHex = "22".repeat(32),
            receiverDevicePubHex = "33".repeat(32),
            sessionIdHex = "44".repeat(16),
            createdAt = 1L,
            lastViewedAt = null,
            viewsGranted = 0L,
            keyDestroyed = false,
            maxViews = 1,
            expiresAt = null,
            recipient = "bravo",
            recipientPub = "33".repeat(32),
            destruction = "cryptographic_erasure",
            note = "",
            isDecoy = isDecoy
        )
        return PackageSummaryV2(
            meta = meta,
            envelope = null,
            slot = SlotInfo(state = SlotState.AVAILABLE, live = true, views = 0, maxViews = 1, keyLength = 32),
            status = PackageStatus.SEALED
        )
    }

    @Test
    fun lockedCoRDeVaultHidesAllPackageMetadata() {
        val p1 = summary("p1")
        val p2 = summary("p2", isDecoy = true)
        val locked = LetheUiState(
            packages = listOf(p1, p2),
            coRdeEnabled = true,
            coRdeDecoyId = "p2",
            vaultLocked = true,
            vaultUnlocked = false,
            vaultDuress = false
        )
        assertTrue("locked vault must not expose any package", locked.visiblePackages.isEmpty())

        // Also hidden when enabled but not explicitly marked locked and not unlocked.
        val notUnlocked = locked.copy(vaultLocked = false, vaultUnlocked = false)
        assertTrue(notUnlocked.visiblePackages.isEmpty())
    }

    @Test
    fun duressUnlockShowsOnlyDesignatedDecoy() {
        val p1 = summary("p1")
        val p2 = summary("p2", isDecoy = true)
        val p3 = summary("p3")
        val duress = LetheUiState(
            packages = listOf(p1, p2, p3),
            coRdeEnabled = true,
            coRdeDecoyId = "p2",
            vaultLocked = false,
            vaultUnlocked = true,
            vaultDuress = true
        )
        assertEquals(listOf("p2"), duress.visiblePackages.map { it.meta.id })

        // Fallback to the isDecoy flag when coRdeDecoyId is absent.
        val fallback = duress.copy(coRdeDecoyId = null)
        assertEquals(listOf("p2"), fallback.visiblePackages.map { it.meta.id })
    }

    @Test
    fun normalUnlockedAndDisabledVaultShowAllPackages() {
        val p1 = summary("p1")
        val p2 = summary("p2")
        val unlocked = LetheUiState(
            packages = listOf(p1, p2),
            coRdeEnabled = true,
            coRdeDecoyId = "p2",
            vaultLocked = false,
            vaultUnlocked = true,
            vaultDuress = false
        )
        assertEquals(listOf("p1", "p2"), unlocked.visiblePackages.map { it.meta.id })

        val disabled = unlocked.copy(
            coRdeEnabled = false,
            coRdeDecoyId = null,
            vaultLocked = false,
            vaultUnlocked = false,
            vaultDuress = false
        )
        assertEquals(listOf("p1", "p2"), disabled.visiblePackages.map { it.meta.id })
    }

    @Test
    fun transferUiTracksExtraVerificationRoundAndOwnTeraAttestation() {
        val defaults = TransferUi()
        assertFalse(defaults.extraRequired)
        assertNull(defaults.extraAotbc)
        assertNull(defaults.extraAotbcScore)
        assertNull(defaults.extraTeraCounter)
        assertFalse(defaults.ownAttestedSincePin)

        val weak = AotbcInput(3000.0, 0.5, 3, true)
        val strongExtra = AotbcInput(300.0, 0.01, 0, true)
        val weakOnly = TransferUi(
            peerAotbc = weak,
            extraRequired = true,
            extraAotbc = null,
            ownAttestedSincePin = false
        )
        assertNotNull(weakOnly.aotbcScore)
        assertTrue(weakOnly.aotbcScore!! < 0.70)
        assertNull("weak first tap without an extra measurement must remain unsatisfied", weakOnly.extraAotbcScore)

        val satisfied = weakOnly.copy(
            extraAotbc = strongExtra,
            extraTeraCounter = 7L,
            ownAttestedSincePin = true
        )
        assertTrue(satisfied.extraAotbcScore!! >= 0.70)
        assertEquals(7L, satisfied.extraTeraCounter)
        assertTrue(satisfied.ownAttestedSincePin)
    }

    @Test
    fun revocationStatusDefaultsAndCorruptStateAreExplicit() {
        val fresh = LetheUiState()
        assertFalse(fresh.revocationLoaded)
        assertNull(fresh.revocationEpoch)
        assertEquals(0, fresh.revocationEntries)
        assertNull(fresh.revocationError)
        assertFalse(fresh.ownRingRevoked)

        val corrupt = fresh.copy(
            revocationLoaded = false,
            revocationError = "Stored revocation list is corrupt",
            ownRingRevoked = false
        )
        assertEquals("Stored revocation list is corrupt", corrupt.revocationError)
    }
}
