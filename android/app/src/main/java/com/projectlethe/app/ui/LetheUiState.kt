package com.projectlethe.app.ui

import android.net.Uri
import android.net.wifi.p2p.WifiP2pDevice
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.data.DeviceIdentity
import com.projectlethe.app.data.LogEntry
import com.projectlethe.app.data.PackageSummaryV2
import com.projectlethe.app.data.ViewOutcomeV2
import com.projectlethe.app.selftest.SuiteResult

data class UiNotice(
    val id: Long,
    val text: String,
    val isError: Boolean = false
)

data class OpenUi(
    val packageId: String,
    val loading: Boolean = false,
    val outcome: ViewOutcomeV2? = null,
    val deniedMessage: String? = null,
    val error: String? = null
)

data class BenchmarkRow(
    val label: String,
    val plaintextBytes: Long,
    val ciphertextBytes: Long,
    val chunkCount: Int,
    val sealMs: Long,
    val openMs: Long
)

sealed interface PayloadSource {
    data object Sample : PayloadSource
    data class Picked(
        val uri: Uri,
        val displayName: String,
        val mimeType: String?,
        val suppliedSize: Long?
    ) : PayloadSource
}

enum class LinkMode(val label: String, val hint: String) {
    WIFI_DIRECT("Wi-Fi Direct", "No router needed. Host creates a group; joiner discovers and connects."),
    MANUAL_IP("Manual IP / hotspot", "Use any shared Wi-Fi or phone hotspot. Host shows its IP; joiner enters it.")
}

enum class LinkRole(val label: String) {
    SEND("Send a file"),
    RECEIVE("Receive a file")
}

enum class TransferStage(val label: String) {
    IDLE("Not started"),
    WAITING("Waiting"),
    CONNECTING("Connecting"),
    HANDSHAKING("Ring-pinned handshake"),
    TRANSFERRING("Transferring"),
    AWAITING_ACCEPT("Awaiting receiver acceptance"),
    DONE("Done"),
    FAILED("Failed")
}

data class TransferUi(
    val mode: LinkMode = LinkMode.WIFI_DIRECT,
    val role: LinkRole = LinkRole.SEND,
    val stage: TransferStage = TransferStage.IDLE,
    val running: Boolean = false,
    val message: String = "",
    val progress: String = "",
    val peerName: String? = null,
    val peerRing: Ring? = null,
    val peerTeraCounter: Long? = null,
    val peerAotbc: AotbcInput? = null,
    /** True when the pinned first-tap AOTBC passed hard gates but scored < 0.70. */
    val extraRequired: Boolean = false,
    /** Fresh second-tap (NFC) AOTBC measurement for the signed extra round. */
    val extraAotbc: AotbcInput? = null,
    /** TERA counter observed on the second verification tap (display only; does not advance the baseline). */
    val extraTeraCounter: Long? = null,
    /** True once this phone's own ring was attested after the current peer pin. */
    val ownAttestedSincePin: Boolean = false,
    val isGroupOwner: Boolean? = null,
    val groupOwnerAddress: String? = null,
    val localIps: List<String> = emptyList(),
    val peers: List<WifiP2pDevice> = emptyList(),
    val p2pError: String? = null,
    val hostAddress: String = "192.168.49.1",
    val port: String = "8988",
    val notBefore: Long? = null,
    val extraPolicies: List<PolicyV2> = emptyList(),
    val received: ReceivedUi? = null,
    val sentSummary: SentSummary? = null,
    val accepting: Boolean = false,
    val error: String? = null
) {
    val active: Boolean get() = running || stage == TransferStage.DONE || stage == TransferStage.FAILED || stage == TransferStage.AWAITING_ACCEPT
    val aotbcScore: Double? get() = peerAotbc?.let { runCatching { it.score() }.getOrNull() }
    val extraAotbcScore: Double? get() = extraAotbc?.let { runCatching { it.score() }.getOrNull() }
}

data class ReceivedUi(
    val packageId: String,
    val displayName: String,
    val mimeType: String?,
    val ciphertextBytes: Long,
    val originalBytes: Long,
    val chunkCount: Int,
    val manifestDigestHex: String,
    val manifestMacHex: String,
    val senderName: String,
    val senderDevicePubHex: String,
    val sessionIdHex: String,
    val maxViews: Int,
    val recipient: String,
    val recipientPub: String,
    val notBefore: Long?,
    val expiresAt: Long?,
    val destruction: String,
    val note: String,
    val policiesCount: Int,
    val transferMs: Long,
    val accepted: Boolean,
    val autoViewed: Boolean = false,
    val extraUsed: Boolean = false
)

data class SentSummary(
    val displayName: String,
    val ciphertextBytes: Long,
    val originalBytes: Long,
    val chunkCount: Int,
    val manifestDigestHex: String,
    val manifestMacHex: String,
    val sessionIdHex: String,
    val receiverName: String,
    val maxViews: Int,
    val recipient: String,
    val recipientPub: String,
    val notBefore: Long?,
    val expiresAt: Long?,
    val policiesCount: Int,
    val transferMs: Long,
    val extraUsed: Boolean = false
)

data class LetheUiState(
    val loading: Boolean = true,
    val fatalError: String? = null,
    val identity: DeviceIdentity? = null,
    val ring: Ring? = null,
    val teraCounter: Long = 0L,
    val packages: List<PackageSummaryV2> = emptyList(),
    val transfer: TransferUi = TransferUi(),
    val open: OpenUi? = null,
    val devEnabled: Boolean = false,
    // CoRDe / vault gate
    val coRdeEnabled: Boolean = false,
    val coRdeDecoyId: String? = null,
    val vaultLocked: Boolean = false,
    val vaultUnlocked: Boolean = false,
    val vaultDuress: Boolean = false,
    // Signed issuer revocation list status (D-REVOKE)
    val revocationLoaded: Boolean = false,
    val revocationEpoch: Long? = null,
    val revocationEntries: Int = 0,
    val revocationHash: String? = null,
    val revocationError: String? = null,
    val ownRingRevoked: Boolean = false,
    // v2 suites (primary)
    val selfTestV2: SuiteResult? = null,
    val attackSuiteV2: SuiteResult? = null,
    val vectorSuiteV2: SuiteResult? = null,
    // v1 reference suites (kept for comparison)
    val selfTest: SuiteResult? = null,
    val attackSuite: SuiteResult? = null,
    val vectorSuite: SuiteResult? = null,
    val runningSuite: String? = null,
    val benchmark: List<BenchmarkRow> = emptyList(),
    val benchmarkRunning: Boolean = false,
    val logs: List<LogEntry> = emptyList(),
    val notice: UiNotice? = null
) {
    /**
     * Single authority for package metadata rendered by the UI.
     *
     * - CoRDe enabled and vault locked (or not unlocked): no package metadata.
     * - Duress unlock: only the single designated package is visible.
     * - Otherwise: all packages.
     */
    val visiblePackages: List<PackageSummaryV2>
        get() = when {
            coRdeEnabled && (vaultLocked || !vaultUnlocked) -> emptyList()
            vaultDuress -> {
                val designated = coRdeDecoyId
                if (designated != null) packages.filter { it.meta.id == designated }
                else packages.filter { it.meta.isDecoy }
            }
            else -> packages
        }
}
