package com.projectlethe.app.ui

import android.app.Application
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pInfo
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.projectlethe.app.LetheApp
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.Transfer
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.PinClass
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.RevocationError
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.core.wipe
import com.projectlethe.app.data.BiometricGate
import com.projectlethe.app.data.CoRDeVaultOps
import com.projectlethe.app.data.DeviceIdentity
import com.projectlethe.app.data.LogEntry
import com.projectlethe.app.data.PackageSummaryV2
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.data.TeraStore
import com.projectlethe.app.link.FrameChannel
import com.projectlethe.app.link.PeerLink
import com.projectlethe.app.link.RealSessionV2
import com.projectlethe.app.link.ReceivedPackageV2
import com.projectlethe.app.link.SenderConfigV2
import com.projectlethe.app.link.SessionIdentityV2
import com.projectlethe.app.link.WifiDirectManager
import com.projectlethe.app.selftest.ProtocolAttackBattery
import com.projectlethe.app.selftest.ProtocolAttackBatteryV2
import com.projectlethe.app.selftest.ProtocolSelfTest
import com.projectlethe.app.selftest.ProtocolSelfTestV2
import com.projectlethe.app.selftest.ReferenceVectorChecks
import com.projectlethe.app.selftest.SuiteResult
import com.projectlethe.app.selftest.V2VectorChecks
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong
import java.util.Locale

class LetheViewModel(application: Application) : AndroidViewModel(application) {
    private val app: LetheApp get() = getApplication()
    private val container get() = app.container
    private val noticeIds = AtomicLong(0L)

    private val _ui = MutableStateFlow(LetheUiState())
    val ui: StateFlow<LetheUiState> = _ui.asStateFlow()

    /** TERA counter store used by the NFC ring screen for owner attestation. */
    val teraStore: TeraStore get() = container.teraStore

    /**
     * Biometric/device-credential gate bound to the current FragmentActivity
     * by the Compose root (D-BIO). In debug builds [BiometricGate.requireUserAuth]
     * returns true immediately; release builds require a real prompt and fail
     * closed when the authenticator is missing or authentication fails.
     */
    private var biometricAuthenticator: (suspend (String, String) -> Boolean)? = null

    fun setBiometricAuthenticator(authenticator: (suspend (String, String) -> Boolean)?) {
        biometricAuthenticator = authenticator
    }

    /**
     * Fail-closed signing gate. Must be awaited before any operation that signs
     * with the device identity (transfer handshake/envelope signing, TERA ring
     * attestation/write).
     */
    suspend fun ensureSigningAuth(
        title: String = TRANSFER_AUTH_TITLE,
        subtitle: String = TRANSFER_AUTH_SUBTITLE
    ): Boolean {
        if (!BiometricGate.isRequired()) return true
        val authenticator = biometricAuthenticator ?: return false
        return try {
            authenticator(title, subtitle)
        } catch (_: Exception) {
            false
        }
    }

    // ------------------------------------------------------- two-phone link
    private var p2p: WifiDirectManager? = null
    private var serverSocket: ServerSocket? = null
    private var activeChannel: FrameChannel? = null
    private var transferJob: Job? = null
    private var pendingSendSource: PayloadSource? = null
    private var pendingReceived: ReceivedPackageV2? = null
    private var receiveWorkDir: File? = null
    private var groupHandled: Boolean = false
    private var p2pWantsHost: Boolean = false
    private var pendingPackageId: String? = null
    private var transferMaxViews: Int = 1
    private var transferExpirySeconds: Long? = null
    private var transferNotBeforeDelaySeconds: Long? = null
    private var transferNote: String = "One view, then the key is erased."
    private var transferExtraPolicies: List<PolicyV2> = emptyList()

    init {
        refreshAll()
    }

    override fun onCleared() {
        cleanupTransferResources()
        super.onCleared()
    }

    // ------------------------------------------------------------ bootstrap
    fun retryLoad() = refreshAll()

    /**
     * Explicit recovery from the fatal identity screen. This is the ONLY path
     * (besides the Device-screen rotate button) that replaces an existing
     * identity when prefs already exist. Nothing rotates automatically.
     */
    fun resetIdentityFromFatal() {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { container.resetIdentity() }
                refreshAll()
                if (PocIssuer.factoryMode) {
                    notify("Device identity and ring reset")
                } else {
                    notify("New device identity created — import a factory-provisioned ring for the public key shown")
                }
            } catch (e: Exception) {
                notify(e.message ?: "Identity reset failed", true)
                refreshAll()
            }
        }
    }

    /** Explicitly replace an invalid/corrupt ring without rotating the identity (factory builds only). */
    fun repairRingFromFatal() {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { container.repairRing() }
                refreshAll()
                notify("Ring re-provisioned for the existing identity")
            } catch (e: Exception) {
                notify(e.message ?: "Ring provisioning failed", true)
            }
        }
    }

    private fun refreshAll() {
        viewModelScope.launch {
            _ui.update { it.copy(loading = true, fatalError = null) }
            try {
                // Load/create the identity first so a missing ring (fresh
                // verifier-only install or post-rotation) still surfaces the
                // device public key on the recovery screen for factory
                // provisioning.
                val identity = withContext(Dispatchers.IO) { container.identityOnly() }
                val loaded = withContext(Dispatchers.IO) {
                    try {
                        val device = container.device()
                        val revocation = loadRevocationStatus()
                        Loaded(
                            identity = device.identity,
                            ring = device.ring,
                            teraCounter = container.teraStore.ownCounter(device.ring),
                            packages = container.vaultStore.listPackages(),
                            logs = container.devLog.tail(240),
                            devEnabled = container.devSettings.developerMode,
                            coRdeEnabled = container.cordeStore.isEnabled(),
                            coRdeDecoyId = container.cordeStore.decoyId(),
                            ringError = null,
                            revocation = revocation,
                            ownRingRevoked = false
                        )
                    } catch (e: Exception) {
                        val revocation = loadRevocationStatus()
                        Loaded(
                            identity = identity,
                            ring = null,
                            teraCounter = 0L,
                            packages = emptyList(),
                            logs = runCatching { container.devLog.tail(240) }.getOrDefault(emptyList()),
                            devEnabled = runCatching { container.devSettings.developerMode }.getOrDefault(false),
                            coRdeEnabled = runCatching { container.cordeStore.isEnabled() }.getOrDefault(false),
                            coRdeDecoyId = runCatching { container.cordeStore.decoyId() }.getOrNull(),
                            ringError = e.message ?: e::class.java.simpleName,
                            revocation = revocation,
                            ownRingRevoked = (e.message ?: "").contains("revoked", ignoreCase = true)
                        )
                    }
                }
                if (loaded.ringError != null || loaded.ring == null) {
                    _ui.update { state ->
                        state.copy(
                            loading = false,
                            fatalError = loaded.ringError ?: "No ring is provisioned for this device identity",
                            identity = loaded.identity,
                            ring = null,
                            packages = emptyList(),
                            logs = loaded.logs,
                            devEnabled = loaded.devEnabled,
                            coRdeEnabled = loaded.coRdeEnabled,
                            coRdeDecoyId = loaded.coRdeDecoyId,
                            vaultUnlocked = false,
                            vaultDuress = false,
                            vaultLocked = loaded.coRdeEnabled,
                            open = null,
                            revocationLoaded = loaded.revocation.loaded,
                            revocationEpoch = loaded.revocation.epoch,
                            revocationEntries = loaded.revocation.entries,
                            revocationHash = loaded.revocation.hash,
                            revocationError = loaded.revocation.error,
                            ownRingRevoked = loaded.ownRingRevoked
                        )
                    }
                    return@launch
                }
                val current = _ui.value
                val unlocked = if (loaded.coRdeEnabled) current.vaultUnlocked else false
                val duress = if (loaded.coRdeEnabled) current.vaultDuress else false
                if (loaded.coRdeEnabled && !unlocked) {
                    scrubLockedState()
                }
                val packages = if (loaded.coRdeEnabled && !unlocked) emptyList() else loaded.packages
                _ui.update { state ->
                    state.copy(
                        loading = false,
                        fatalError = null,
                        identity = loaded.identity,
                        ring = loaded.ring,
                        teraCounter = loaded.teraCounter,
                        packages = packages,
                        logs = loaded.logs,
                        devEnabled = loaded.devEnabled,
                        coRdeEnabled = loaded.coRdeEnabled,
                        coRdeDecoyId = loaded.coRdeDecoyId,
                        vaultUnlocked = unlocked,
                        vaultDuress = duress,
                        vaultLocked = loaded.coRdeEnabled && !unlocked,
                        revocationLoaded = loaded.revocation.loaded,
                        revocationEpoch = loaded.revocation.epoch,
                        revocationEntries = loaded.revocation.entries,
                        revocationHash = loaded.revocation.hash,
                        revocationError = loaded.revocation.error,
                        ownRingRevoked = loaded.ownRingRevoked
                    )
                }
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        loading = false,
                        fatalError = e.message ?: e::class.java.simpleName,
                        identity = null,
                        ring = null,
                        packages = emptyList()
                    )
                }
            }
        }
    }

    private data class Loaded(
        val identity: DeviceIdentity,
        val ring: Ring?,
        val teraCounter: Long,
        val packages: List<PackageSummaryV2>,
        val logs: List<LogEntry>,
        val devEnabled: Boolean,
        val coRdeEnabled: Boolean,
        val coRdeDecoyId: String?,
        val ringError: String?,
        val revocation: RevocationUi,
        val ownRingRevoked: Boolean
    )

    private data class RevocationUi(
        val loaded: Boolean = false,
        val epoch: Long? = null,
        val entries: Int = 0,
        val hash: String? = null,
        val error: String? = null
    )

    private fun loadRevocationStatus(): RevocationUi = try {
        val list = container.revocationStore.current()
        RevocationUi(
            loaded = list != null,
            epoch = list?.epoch,
            entries = list?.entries?.size ?: 0,
            hash = list?.listHash(),
            error = null
        )
    } catch (e: Exception) {
        RevocationUi(error = e.message ?: "Revocation state unavailable")
    }

    /** Error string when [ring] is revoked or revocation state is corrupt; null if clear. */
    private fun revocationErrorFor(ring: Ring, label: String): String? {
        return try {
            if (container.revocationStore.isRevoked(ring)) {
                val epoch = runCatching { container.revocationStore.epoch() }.getOrNull()
                "$label ring is revoked by the signed revocation list" +
                    (if (epoch != null) " (epoch $epoch)" else "")
            } else {
                null
            }
        } catch (e: RevocationError) {
            "Revocation list unavailable or corrupt — failing closed: ${e.message}"
        } catch (e: Exception) {
            "Revocation check failed — failing closed: ${e.message}"
        }
    }

    fun importRevocationList(text: String) {
        if (text.isBlank()) {
            notify("Paste the signed revocation list JSON", true)
            return
        }
        viewModelScope.launch {
            try {
                val imported = withContext(Dispatchers.IO) {
                    val list = container.revocationStore.importList(text)
                    container.devLog.add(
                        "INFO",
                        "device",
                        "Revocation list imported: epoch ${list.epoch}, ${list.entries.size} entry(ies), issuer verified"
                    )
                    container.invalidateDeviceCache()
                    list
                }
                refreshAll()
                notify("Revocation list accepted (epoch ${imported.epoch}, ${imported.entries.size} entr${if (imported.entries.size == 1) "y" else "ies"})")
            } catch (e: Exception) {
                notify(e.message ?: "Revocation list rejected", true)
            }
        }
    }

    private suspend fun reloadVaultAndLogs() {
        val (packages, logs) = withContext(Dispatchers.IO) {
            container.vaultStore.listPackages() to container.devLog.tail(240)
        }
        _ui.update { state ->
            val hidePackages = state.coRdeEnabled && (state.vaultLocked || !state.vaultUnlocked)
            state.copy(packages = if (hidePackages) emptyList() else packages, logs = logs)
        }
    }

    private suspend fun reloadDeviceAndVault() {
        val loaded = withContext(Dispatchers.IO) {
            val d = container.device()
            Loaded(
                identity = d.identity,
                ring = d.ring,
                teraCounter = container.teraStore.ownCounter(d.ring),
                packages = container.vaultStore.listPackages(),
                logs = container.devLog.tail(240),
                devEnabled = container.devSettings.developerMode,
                coRdeEnabled = container.cordeStore.isEnabled(),
                coRdeDecoyId = container.cordeStore.decoyId(),
                ringError = null,
                revocation = loadRevocationStatus(),
                ownRingRevoked = false
            )
        }
        val current = _ui.value
        val unlocked = if (loaded.coRdeEnabled) current.vaultUnlocked else false
        val duress = if (loaded.coRdeEnabled) current.vaultDuress else false
        if (loaded.coRdeEnabled && !unlocked) {
            scrubLockedState()
        }
        val packages = if (loaded.coRdeEnabled && !unlocked) emptyList() else loaded.packages
        _ui.update { state ->
            state.copy(
                fatalError = null,
                loading = false,
                identity = loaded.identity,
                ring = loaded.ring,
                teraCounter = loaded.teraCounter,
                packages = packages,
                logs = loaded.logs,
                devEnabled = loaded.devEnabled,
                coRdeEnabled = loaded.coRdeEnabled,
                coRdeDecoyId = loaded.coRdeDecoyId,
                vaultUnlocked = unlocked,
                vaultDuress = duress,
                vaultLocked = loaded.coRdeEnabled && !unlocked,
                revocationLoaded = loaded.revocation.loaded,
                revocationEpoch = loaded.revocation.epoch,
                revocationEntries = loaded.revocation.entries,
                revocationHash = loaded.revocation.hash,
                revocationError = loaded.revocation.error,
                ownRingRevoked = loaded.ownRingRevoked
            )
        }
    }

    /**
     * Clear all transient plaintext/staging state without touching vault keys:
     * decrypted cache copies, pending receiver keys, staged ciphertext and any
     * in-flight transfer UI.
     */
    private suspend fun scrubLockedState() {
        cleanupTransferResources()
        withContext(Dispatchers.IO) { container.vaultStore.clearOpenedCache() }
        _ui.update { state ->
            state.copy(
                open = null,
                transfer = state.transfer.copy(
                    stage = TransferStage.IDLE,
                    running = false,
                    accepting = false,
                    received = null,
                    sentSummary = null,
                    progress = "",
                    message = "",
                    error = null,
                    peers = emptyList(),
                    localIps = emptyList(),
                    p2pError = null
                )
            )
        }
    }

    fun clearNotice() {
        _ui.update { it.copy(notice = null) }
    }

    private fun notify(text: String, isError: Boolean = false) {
        _ui.update { it.copy(notice = UiNotice(noticeIds.incrementAndGet(), text, isError)) }
    }

    // --------------------------------------------------------------- settings
    fun updateDeviceName(newName: String) {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { container.renameDevice(newName) }
                reloadDeviceAndVault()
                notify("Device name saved")
            } catch (e: Exception) {
                notify(e.message ?: "Could not rename device", true)
            }
        }
    }

    fun setDeveloperMode(enabled: Boolean) {
        container.devSettings.developerMode = enabled
        _ui.update { it.copy(devEnabled = enabled) }
        withContextLog("INFO", "dev", "Developer mode ${if (enabled) "enabled" else "disabled"}")
        notify(if (enabled) "Developer mode enabled" else "Developer mode disabled")
    }

    private fun withContextLog(level: String, event: String, detail: String) {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { container.devLog.add(level, event, detail) }
            reloadVaultAndLogs()
        }
    }

    // ------------------------------------------------------- developer suites
    fun runSelfTestV2() = runSuite("selftest_v2")
    fun runAttackBatteryV2() = runSuite("attacks_v2")
    fun runVectorChecksV2() = runSuite("vectors_v2")

    fun runSelfTest() = runSuite("selftest")
    fun runAttackBattery() = runSuite("attacks")
    fun runVectorChecks() = runSuite("vectors")

    private fun runSuite(kind: String) {
        if (_ui.value.runningSuite != null) return
        _ui.update { it.copy(runningSuite = kind) }
        viewModelScope.launch {
            try {
                val suite: SuiteResult = withContext(Dispatchers.IO) {
                    val work = File(app.cacheDir, "dev-tests").apply { mkdirs() }
                    when (kind) {
                        "selftest_v2" -> ProtocolSelfTestV2.run(work)
                        "attacks_v2" -> ProtocolAttackBatteryV2.run(work)
                        "vectors_v2" -> V2VectorChecks.run(container.v2VectorJson, work)
                        "selftest" -> ProtocolSelfTest.run(work)
                        "attacks" -> ProtocolAttackBattery.run(work)
                        else -> ReferenceVectorChecks.run(container.vectorJson, work)
                    }
                }
                val logs = withContext(Dispatchers.IO) {
                    container.devLog.add(
                        if (suite.ok) "INFO" else "ERROR", "dev",
                        "${suite.title}: ${suite.passed}/${suite.total} passed, ${suite.failed} failed"
                    )
                    container.devLog.tail(240)
                }
                _ui.update { state ->
                    val updated = when (kind) {
                        "selftest_v2" -> state.copy(selfTestV2 = suite)
                        "attacks_v2" -> state.copy(attackSuiteV2 = suite)
                        "vectors_v2" -> state.copy(vectorSuiteV2 = suite)
                        "selftest" -> state.copy(selfTest = suite)
                        "attacks" -> state.copy(attackSuite = suite)
                        else -> state.copy(vectorSuite = suite)
                    }
                    updated.copy(runningSuite = null, logs = logs)
                }
                if (suite.ok) notify("${suite.passed}/${suite.total} checks passed")
                else notify("${suite.failed} check(s) failed — see Developer log", true)
            } catch (e: Exception) {
                _ui.update { it.copy(runningSuite = null) }
                notify(e.message ?: "Suite crashed", true)
            }
        }
    }

    fun runBenchmark() {
        if (_ui.value.benchmarkRunning) return
        _ui.update { it.copy(benchmarkRunning = true) }
        viewModelScope.launch {
            try {
                val rows = withContext(Dispatchers.IO) {
                    val work = File(app.cacheDir, "benchmark").apply {
                        deleteRecursively()
                        mkdirs()
                    }
                    val sizes = listOf(
                        "0.1 MiB" to 104_858L,
                        "1 MiB" to 1_048_576L,
                        "5 MiB" to 5_242_880L,
                        "20 MiB" to 20_971_520L
                    )
                    val result = ArrayList<BenchmarkRow>()
                    for ((label, size) in sizes) {
                        val masterKey = Crypto.randomBytes(32)
                        val manifestKey = Crypto.randomBytes(32)
                        val sessionId = Crypto.randomBytes(16)
                        val senderPub = Crypto.randomBytes(32)
                        val receiverPub = Crypto.randomBytes(32)
                        val policyDigest = Crypto.randomBytes(32)
                        val source = File(work, "src-$label.bin")
                        val payload = File(work, "payload.enc")
                        val opened = File(work, "opened.bin")
                        try {
                            writePattern(source, size)
                            val seal = TransferV2.sealFile(
                                masterKey = masterKey,
                                manifestKey = manifestKey,
                                sessionId = sessionId,
                                filename = "benchmark.bin.enc",
                                senderPub = senderPub,
                                receiverPub = receiverPub,
                                policyDigest = policyDigest,
                                source = source,
                                destination = payload
                            )
                            val open = TransferV2.openFile(
                                masterKey = masterKey,
                                manifestKey = manifestKey,
                                sessionId = sessionId,
                                filename = "benchmark.bin.enc",
                                senderPub = senderPub,
                                receiverPub = receiverPub,
                                policyDigest = policyDigest,
                                ciphertext = payload,
                                destination = opened,
                                expectedCiphertextSize = seal.ciphertextBytes,
                                expectedChunkCount = seal.chunkCount,
                                expectedCiphertextDigest = seal.ciphertextDigest,
                                expectedManifestMacHex = seal.manifestMacHex
                            )
                            val sourceHash = Transfer.sha256Hex(source)
                            val openedHash = Transfer.sha256Hex(opened)
                            if (sourceHash != openedHash) {
                                throw LetheException.TransferError("benchmark round-trip mismatch at $label")
                            }
                            result += BenchmarkRow(
                                label = label,
                                plaintextBytes = seal.plaintextBytes,
                                ciphertextBytes = seal.ciphertextBytes,
                                chunkCount = seal.chunkCount,
                                sealMs = seal.elapsedMs,
                                openMs = open.elapsedMs
                            )
                            payload.delete()
                            opened.delete()
                            source.delete()
                        } finally {
                            wipe(masterKey, manifestKey, sessionId, senderPub, receiverPub, policyDigest)
                        }
                    }
                    work.deleteRecursively()
                    result
                }
                val logs = withContext(Dispatchers.IO) {
                    container.devLog.add(
                        "INFO", "dev",
                        "v2 benchmark on this phone (local files, no radio): " +
                            rows.joinToString("; ") { "${it.label}: ${it.chunkCount} frames, seal ${it.sealMs} ms, open ${it.openMs} ms" }
                    )
                    container.devLog.tail(240)
                }
                _ui.update { it.copy(benchmarkRunning = false, benchmark = rows, logs = logs) }
                notify("v2 benchmark complete")
            } catch (e: Exception) {
                _ui.update { it.copy(benchmarkRunning = false) }
                notify(e.message ?: "Benchmark failed", true)
            }
        }
    }

    // ------------------------------------------------------------------ view
    fun attemptView(packageId: String) {
        if (_ui.value.open?.loading == true) return
        val state = _ui.value
        if (state.coRdeEnabled && state.vaultLocked) {
            notify("Vault is locked — enter a PIN in the Vault tab", true)
            return
        }
        if (state.vaultDuress && state.visiblePackages.none { it.meta.id == packageId }) {
            notify("Package not found", true)
            return
        }
        val identity = state.identity
        _ui.update { it.copy(open = OpenUi(packageId, loading = true)) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    container.vaultStore.viewPackage(
                        packageId = packageId,
                        viewerId = identity?.name,
                        viewerPub = identity?.publicKey
                    )
                }
            }
            val refreshed = withContext(Dispatchers.IO) {
                runCatching { container.vaultStore.listPackages() to container.devLog.tail(240) }
            }
            val packages = refreshed.getOrNull()?.first ?: _ui.value.packages
            val logs = refreshed.getOrNull()?.second ?: _ui.value.logs
            result.fold(
                onSuccess = { outcome ->
                    _ui.update {
                        it.copy(
                            open = OpenUi(packageId, loading = false, outcome = outcome),
                            packages = packages,
                            logs = logs
                        )
                    }
                },
                onFailure = { error ->
                    val denied = error is LetheException.AccessError
                    _ui.update {
                        it.copy(
                            open = OpenUi(
                                packageId = packageId,
                                loading = false,
                                deniedMessage = if (denied) (error.message ?: com.projectlethe.app.core.ACCESS_DENIED) else null,
                                error = if (denied) null else (error.message ?: error::class.java.simpleName)
                            ),
                            packages = packages,
                            logs = logs
                        )
                    }
                }
            )
        }
    }

    fun clearOpenResult() {
        val packageId = _ui.value.open?.packageId
        _ui.update { it.copy(open = null) }
        if (packageId != null) {
            viewModelScope.launch {
                withContext(Dispatchers.IO) {
                    runCatching { container.vaultStore.clearOpenedPackage(packageId) }
                }
            }
        }
    }

    // ---------------------------------------------------------------- manage
    fun deletePackage(packageId: String) {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { container.vaultStore.deletePackage(packageId) }
                _ui.update { state ->
                    state.copy(open = if (state.open?.packageId == packageId) null else state.open)
                }
                reloadVaultAndLogs()
                notify("Package deleted")
            } catch (e: Exception) {
                notify(e.message ?: "Could not delete package", true)
            }
        }
    }

    fun clearAllPackages() {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { container.vaultStore.clearAllPackages() }
                _ui.update { it.copy(open = null) }
                reloadVaultAndLogs()
                notify("Vault cleared")
            } catch (e: Exception) {
                notify(e.message ?: "Could not clear vault", true)
            }
        }
    }

    fun clearOpenedCache() {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { container.vaultStore.clearOpenedCache() }
            _ui.update { it.copy(open = null) }
            notify("Decrypted cache copies cleared")
        }
    }

    fun resetRing() {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { container.resetRing() }
                reloadDeviceAndVault()
                notify("Ring re-provisioned")
            } catch (e: Exception) {
                notify(e.message ?: "Ring provisioning failed", true)
            }
        }
    }

    fun resetIdentity() {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { container.resetIdentity() }
                if (PocIssuer.factoryMode) {
                    reloadDeviceAndVault()
                    notify("Device identity rotated; a new ring was provisioned")
                } else {
                    // Verifier build: no ring is provisioned. refreshAll keeps
                    // the new identity and shows the recovery/import screen
                    // with the new device public key.
                    refreshAll()
                    notify("New device identity created — import a factory-provisioned ring for the public key shown")
                }
            } catch (e: Exception) {
                notify(e.message ?: "Identity rotation failed", true)
                refreshAll()
            }
        }
    }

    fun importRing(text: String) {
        if (text.isBlank()) {
            notify("Paste the 128-byte ring image as 256 hex characters or base64", true)
            return
        }
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { container.importRing(text) }
                reloadDeviceAndVault()
                notify("Factory-provisioned ring imported")
            } catch (e: Exception) {
                notify(e.message ?: "Ring import failed", true)
            }
        }
    }

    fun onOwnTeraCounterUpdated(counter: Long) {
        _ui.update { state ->
            state.copy(
                teraCounter = counter,
                transfer = if (state.transfer.peerRing != null) {
                    state.transfer.copy(ownAttestedSincePin = true)
                } else {
                    state.transfer
                }
            )
        }
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                container.devLog.add("INFO", "nfc", "Own TERA counter updated to $counter")
            }
            reloadVaultAndLogs()
        }
    }

    fun clearLogs() {
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                container.devLog.clear()
                container.devLog.add("INFO", "dev", "Audit log cleared by user")
            }
            reloadVaultAndLogs()
            notify("Audit log cleared")
        }
    }

    fun logNfcEvent(level: String, detail: String) {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { container.devLog.add(level, "nfc", detail) }
            reloadVaultAndLogs()
        }
    }

    private fun writePattern(file: File, size: Long) {
        val block = Crypto.randomBytes(64 * 1024)
        file.outputStream().use { out ->
            var remaining = size
            while (remaining > 0) {
                val n = minOf(remaining, block.size.toLong()).toInt()
                out.write(block, 0, n)
                remaining -= n
            }
        }
        wipe(block)
    }

    // ------------------------------------------------------------------ CoRDe
    fun enableCoRDe(realPin: String, duressPin: String, decoyId: String) {
        if (realPin.isEmpty() || duressPin.isEmpty()) {
            notify("Enter both PINs", true)
            return
        }
        if (realPin == duressPin) {
            notify("The two PINs must differ", true)
            return
        }
        try {
            com.projectlethe.app.core.v2.CoRDe.validatePin(realPin, "PIN")
            com.projectlethe.app.core.v2.CoRDe.validatePin(duressPin, "PIN")
        } catch (e: Exception) {
            notify(e.message ?: "Invalid PIN", true)
            return
        }
        if (decoyId.isBlank()) {
            notify("Select a reserved package first", true)
            return
        }
        val identity = _ui.value.identity
        if (identity == null) {
            notify("Device identity is not loaded", true)
            return
        }
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    // Fail-closed pre-check: the reserved package must be fully
                    // valid and immediately openable right now (signature, peer
                    // binding, session, integrity, manifest, payload digest,
                    // policy time-lock/expiry/views/recipient, live slot with a
                    // remaining view) WITHOUT consuming a view. If it is not,
                    // reject setup and leave existing vault-lock state untouched.
                    container.vaultStore.validateDecoyPackage(
                        packageId = decoyId,
                        viewerId = identity.name,
                        viewerPub = identity.publicKey
                    )
                    val existing = container.vaultStore.listPackages().firstOrNull { it.meta.id == decoyId }
                        ?: throw LetheException.StorageError("Reserved package not found")
                    val wasDecoy = existing.meta.isDecoy
                    val previousDecoy = container.cordeStore.decoyId()
                    container.vaultStore.markDecoy(decoyId, true)
                    if (previousDecoy != null && previousDecoy != decoyId) {
                        runCatching { container.vaultStore.markDecoy(previousDecoy, false) }
                    }
                    try {
                        container.cordeStore.setup(realPin, duressPin, decoyId)
                    } catch (e: Exception) {
                        if (!wasDecoy) runCatching { container.vaultStore.markDecoy(decoyId, false) }
                        if (previousDecoy != null && previousDecoy != decoyId) {
                            runCatching { container.vaultStore.markDecoy(previousDecoy, true) }
                        }
                        throw e
                    }
                }
                scrubLockedState()
                val logs = withContext(Dispatchers.IO) { container.devLog.tail(240) }
                _ui.update {
                    it.copy(
                        coRdeEnabled = true,
                        coRdeDecoyId = decoyId,
                        vaultLocked = true,
                        vaultUnlocked = false,
                        vaultDuress = false,
                        open = null,
                        packages = emptyList(),
                        logs = logs
                    )
                }
                notify("Vault lock enabled — vault locked; enter a PIN to unlock")
            } catch (e: Exception) {
                notify(e.message ?: "Could not enable vault lock", true)
            }
        }
    }

    fun disableCoRDe(pin: String? = null) {
        viewModelScope.launch {
            try {
                if (_ui.value.coRdeEnabled) {
                    if (pin.isNullOrEmpty()) {
                        notify("Enter the current PIN to disable the vault lock", true)
                        return@launch
                    }
                    val pinClass = withContext(Dispatchers.IO) {
                        runCatching { container.cordeStore.classify(pin) }.getOrDefault(PinClass.NONE)
                    }
                    // Only the real PIN may remove the vault lock. A duress or
                    // wrong PIN must never disable protection (and must not
                    // reveal that a duress PIN exists).
                    if (pinClass != PinClass.REAL) {
                        delay(500)
                        withContext(Dispatchers.IO) {
                            container.devLog.add("WARN", "vault", "Vault lock change rejected: incorrect PIN")
                        }
                        notify("Incorrect PIN", true)
                        return@launch
                    }
                }
                withContext(Dispatchers.IO) {
                    val oldDecoys = runCatching { container.vaultStore.listDecoyPackageIds() }.getOrDefault(emptyList())
                    container.cordeStore.disable()
                    oldDecoys.forEach { id ->
                        runCatching { container.vaultStore.markDecoy(id, false) }
                    }
                }
                _ui.update {
                    it.copy(
                        coRdeEnabled = false,
                        coRdeDecoyId = null,
                        vaultLocked = false,
                        vaultUnlocked = false,
                        vaultDuress = false
                    )
                }
                reloadVaultAndLogs()
                notify("Vault lock disabled")
            } catch (e: Exception) {
                notify(e.message ?: "Could not disable vault lock", true)
            }
        }
    }

    fun unlockVault(pin: String) {
        if (!_ui.value.coRdeEnabled) {
            _ui.update { it.copy(vaultLocked = false, vaultUnlocked = true, vaultDuress = false) }
            return
        }
        if (pin.isEmpty()) {
            notify("Incorrect PIN", true)
            return
        }
        viewModelScope.launch {
            val pinClass = withContext(Dispatchers.IO) {
                runCatching { container.cordeStore.classify(pin) }.getOrDefault(PinClass.NONE)
            }
            when (pinClass) {
                PinClass.REAL -> {
                    withContext(Dispatchers.IO) { container.devLog.add("INFO", "vault", "Vault unlocked") }
                    _ui.update { it.copy(vaultUnlocked = true, vaultDuress = false, vaultLocked = false, open = null) }
                    reloadVaultAndLogs()
                    notify("Vault unlocked")
                }
                PinClass.DURESS -> {
                    try {
                        // Clear transient UI/cache state before destruction; no
                        // cache clear may run after the reserved package is
                        // auto-opened or its plaintext would be deleted.
                        scrubLockedState()
                        val identity = _ui.value.identity
                        val reservedId = container.cordeStore.decoyId()
                        val result = withContext(Dispatchers.IO) {
                            val opened = CoRDeVaultOps.destroyRealKeysAndOpenDecoy(
                                vaultStore = container.vaultStore,
                                decoyId = reservedId,
                                viewerId = identity?.name,
                                viewerPub = identity?.publicKey
                            )
                            container.devLog.add("INFO", "vault", "Vault unlocked")
                            opened
                        }
                        val openUi = OpenUi(
                            packageId = result.outcome?.meta?.id ?: reservedId ?: "",
                            loading = false,
                            outcome = result.outcome,
                            error = if (result.outcome == null) {
                                result.openFailure ?: "Package unavailable"
                            } else null
                        )
                        _ui.update {
                            it.copy(
                                vaultUnlocked = true,
                                vaultDuress = true,
                                vaultLocked = false,
                                open = if (openUi.packageId.isNotEmpty()) openUi else null
                            )
                        }
                        reloadVaultAndLogs()
                        notify("Vault unlocked")
                    } catch (e: Exception) {
                        scrubLockedState()
                        withContext(Dispatchers.IO) {
                            container.devLog.add("ERROR", "vault", "Vault maintenance could not be completed")
                        }
                        reloadVaultAndLogs()
                        notify("Vault maintenance could not be completed; retry", true)
                    }
                }
                PinClass.NONE -> {
                    delay(500)
                    withContext(Dispatchers.IO) { container.devLog.add("WARN", "vault", "Vault unlock rejected") }
                    reloadVaultAndLogs()
                    notify("Incorrect PIN", true)
                }
            }
        }
    }

    fun lockVault() {
        val enabled = _ui.value.coRdeEnabled
        viewModelScope.launch {
            scrubLockedState()
            _ui.update {
                it.copy(
                    vaultLocked = enabled,
                    vaultUnlocked = false,
                    vaultDuress = false,
                    open = null,
                    packages = if (enabled) emptyList() else it.packages
                )
            }
            withContext(Dispatchers.IO) {
                container.devLog.add("INFO", "vault", if (enabled) "Vault locked" else "Vault closed")
            }
            reloadVaultAndLogs()
            notify(if (enabled) "Vault locked" else "Vault closed")
        }
    }

    fun setDecoyMark(packageId: String, isDecoy: Boolean) {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    container.vaultStore.markDecoy(packageId, isDecoy)
                    container.devLog.add("INFO", "vault", "Package setting updated")
                }
                reloadVaultAndLogs()
                notify("Package updated")
            } catch (e: Exception) {
                notify(e.message ?: "Could not update package setting", true)
            }
        }
    }

    // ============================================================ two-phone
    /**
     * Wipe and delete any staged received package (keys + ciphertext) without
     * touching an already-accepted vault package.
     */
    private fun cleanupPendingReceiveOnly() {
        pendingReceived?.let { received ->
            runCatching { wipe(received.masterKey, received.manifestKey) }
            received.ciphertextFile?.delete()
            received.ciphertextFile?.parentFile?.deleteRecursively()
        }
        pendingReceived = null
        pendingPackageId = null
        receiveWorkDir?.deleteRecursively()
        receiveWorkDir = null
    }

    /**
     * Abandon a staged-but-not-accepted receive after a role/source/policy/mode
     * change, wiping receiver keys and deleting staged ciphertext so the
     * transfer cannot wedge with invisible pending state.
     */
    private fun abandonPendingReceive(reason: String) {
        if (pendingReceived == null) return
        cleanupPendingReceiveOnly()
        _ui.update { state ->
            val old = state.transfer
            state.copy(
                transfer = old.copy(
                    stage = if (old.stage == TransferStage.AWAITING_ACCEPT) TransferStage.IDLE else old.stage,
                    running = false,
                    accepting = false,
                    received = null,
                    progress = "",
                    message = if (old.stage == TransferStage.AWAITING_ACCEPT) reason else old.message,
                    error = null
                )
            )
        }
    }

    fun setTransferRole(role: LinkRole) {
        val transfer = _ui.value.transfer
        if (transfer.running || transfer.accepting) return
        cleanupPendingReceiveOnly()
        _ui.update { state ->
            val old = state.transfer
            state.copy(
                transfer = TransferUi(
                    mode = old.mode,
                    role = role,
                    peerRing = old.peerRing,
                    peerTeraCounter = old.peerTeraCounter,
                    peerAotbc = old.peerAotbc,
                    extraRequired = old.extraRequired,
                    extraAotbc = old.extraAotbc,
                    extraTeraCounter = old.extraTeraCounter,
                    ownAttestedSincePin = old.ownAttestedSincePin,
                    hostAddress = old.hostAddress,
                    port = old.port,
                    extraPolicies = old.extraPolicies
                )
            )
        }
    }

    fun setTransferMode(mode: LinkMode) {
        val transfer = _ui.value.transfer
        if (transfer.running || transfer.accepting) return
        if (transfer.mode == mode) return
        abandonPendingReceive("Pending received package discarded because the link mode changed.")
        _ui.update {
            it.copy(transfer = it.transfer.copy(mode = mode, p2pError = null))
        }
    }

    fun setHostAddress(text: String) {
        _ui.update { it.copy(transfer = it.transfer.copy(hostAddress = text.trim().take(120))) }
    }

    fun setPort(text: String) {
        _ui.update { it.copy(transfer = it.transfer.copy(port = text.filter { c -> c.isDigit() }.take(5))) }
    }

    fun setTransferSource(source: PayloadSource) {
        val previous = pendingSendSource
        pendingSendSource = source
        if (previous != source) {
            abandonPendingReceive("Pending received package discarded because the send source changed.")
        }
    }

    fun setTransferPolicy(
        maxViews: Int,
        expirySeconds: Long?,
        notBeforeDelaySeconds: Long?,
        note: String
    ) {
        val newMaxViews = maxViews.coerceIn(1, 100)
        val newExpiry = expirySeconds?.let { it.coerceIn(1L, 86_400L * 30) }
        val newNotBefore = notBeforeDelaySeconds?.let { it.coerceIn(1L, 86_400L) }
        val newNote = note.trim().take(120)
        val changed = newMaxViews != transferMaxViews ||
            newExpiry != transferExpirySeconds ||
            newNotBefore != transferNotBeforeDelaySeconds ||
            newNote != transferNote
        if (changed) {
            abandonPendingReceive("Pending received package discarded because the policy settings changed.")
        }
        transferMaxViews = newMaxViews
        transferExpirySeconds = newExpiry
        transferNotBeforeDelaySeconds = newNotBefore
        transferNote = newNote
        val now = System.currentTimeMillis() / 1000L
        _ui.update {
            it.copy(
                transfer = it.transfer.copy(
                    notBefore = transferNotBeforeDelaySeconds?.let { delay -> now + delay },
                    extraPolicies = transferExtraPolicies
                )
            )
        }
    }

    fun addExtraPolicy(
        label: String,
        recipientPubHex: String,
        maxViews: Int,
        expirySeconds: Long?
    ) {
        val pub = recipientPubHex.trim().lowercase(Locale.ROOT)
        if (pub.length != 64 || !pub.all { it in '0'..'9' || it in 'a'..'f' }) {
            notify("Recipient device public key must be 64 hex characters", true)
            return
        }
        val recipient = label.trim().ifBlank { "recipient" }.take(64)
        val now = System.currentTimeMillis() / 1000L
        val expiresAt = expirySeconds?.let { now + it.coerceIn(1L, 86_400L * 30) }
        val policy = try {
            PolicyV2(
                maxViews = maxViews.coerceIn(1, 100),
                notBefore = null,
                expiresAt = expiresAt,
                recipient = recipient,
                recipientPub = pub,
                destruction = "cryptographic_erasure",
                note = "Additional recipient policy"
            )
        } catch (e: Exception) {
            notify(e.message ?: "Invalid additional policy", true)
            return
        }
        transferExtraPolicies = transferExtraPolicies + policy
        _ui.update { it.copy(transfer = it.transfer.copy(extraPolicies = transferExtraPolicies)) }
        notify("Additional recipient policy added")
    }

    fun removeExtraPolicy(index: Int) {
        if (index !in transferExtraPolicies.indices) return
        transferExtraPolicies = transferExtraPolicies.filterIndexed { i, _ -> i != index }
        _ui.update { it.copy(transfer = it.transfer.copy(extraPolicies = transferExtraPolicies)) }
    }

    /**
     * Pin the peer's physical ring from a v2 NFC read: verifies the issuer
     * seal, rejects this phone's own ring, rejects revoked rings, applies the
     * AOTBC hard admission gates (attestation false / out-of-range fail
     * immediately), verifies the TERA record against the last-seen counter
     * (rollback/clone rejection), records the pinned baseline counter, and
     * stores the measured AOTBC input for the transfer.
     *
     * A valid hard-gate measurement scoring below 0.70 is NOT rejected here:
     * it marks the transfer `extraRequired`, requiring a second NFC verification
     * tap (fresh AOTBC >= 0.70) before the signed extra round can run.
     */
    fun pinPeerRingV2(ring: Ring, teraPayload: ByteArray, aotbc: AotbcInput) {
        try {
            if (!ring.verify(PocIssuer.publicKey)) {
                throw LetheException.RingError("ring issuer seal invalid — not a LETHE ring for the pinned issuer")
            }
            val own = _ui.value.identity
            if (own != null && ring.devicePub.contentEquals(own.publicKey)) {
                throw LetheException.RingError("that is this phone's ring — read the OTHER phone's ring")
            }
            revocationErrorFor(ring, "Peer")?.let { throw LetheException.RingError(it) }
            // Hard admission gates fail immediately (no extra round possible).
            aotbc.requireAdmissionGates()
            val score = try {
                aotbc.score()
            } catch (e: Exception) {
                throw LetheException.TapError(e.message ?: "invalid AOTBC measurement")
            }
            val lastSeen = container.teraStore.lastSeenCounter(ring)
            val record = TeraV2.checkPeerPin(teraPayload, ring, lastSeen)
            // Pin read baseline is persisted immediately; the session requires
            // the peer's signed tap counter to be strictly greater than this.
            container.teraStore.recordSeen(ring, record.counter)
            val weak = score < V2.AOTBC_MIN
            _ui.update {
                it.copy(
                    transfer = it.transfer.copy(
                        peerRing = ring,
                        peerTeraCounter = record.counter,
                        peerAotbc = aotbc,
                        extraRequired = weak,
                        extraAotbc = null,
                        extraTeraCounter = null,
                        ownAttestedSincePin = false,
                        message = if (weak) {
                            "Peer ring pinned: owner ${ring.ownerId.toHex().take(16)}… · TERA counter ${record.counter} · " +
                                "AOTBC ${"%.3f".format(score)} is below ${V2.AOTBC_MIN} — second verification tap (NFC) required"
                        } else {
                            "Peer ring pinned: owner ${ring.ownerId.toHex().take(16)}… · TERA counter ${record.counter} · AOTBC ${"%.3f".format(score)}"
                        },
                        error = null
                    )
                )
            }
            viewModelScope.launch {
                withContext(Dispatchers.IO) {
                    container.devLog.add(
                        "INFO", "nfc",
                        "Peer ring pinned: issuer seal valid, TERA counter ${record.counter} (previous last-seen ${lastSeen ?: "none"}), " +
                            "AOTBC ${"%.3f".format(score)} (tap_ms ${"%.1f".format(aotbc.tapMs)}, motion_var ${"%.4f".format(aotbc.motionVar)}, " +
                            "retries ${aotbc.retries}, attestation ${aotbc.attestation})" +
                            if (weak) "; valid gates but score below 0.70 — extra verification tap required" else ""
                    )
                }
                reloadVaultAndLogs()
            }
        } catch (e: Exception) {
            notify(e.message ?: "Could not pin peer ring", true)
        }
    }

    /**
     * Second verification tap (D-AOTBC): a fresh NFC read of the SAME pinned
     * peer ring producing a fresh measured AOTBC input. Hard gates and the
     * >= 0.70 extra-round threshold are enforced here; failures keep the
     * transfer blocked (`extraRequired` with no `extraAotbc`). The pinned TERA
     * baseline is NOT advanced by this read: the extra tap only proves a fresh
     * measurement, and the peer's signed session tap must still be > baseline.
     */
    fun recordExtraAotbc(ring: Ring, teraPayload: ByteArray, aotbc: AotbcInput) {
        try {
            val transfer = _ui.value.transfer
            val pinned = transfer.peerRing
                ?: throw LetheException.RingError("Pin the other phone's ring first")
            if (!transfer.extraRequired) {
                throw LetheException.TapError("Extra verification tap is not required for this pinned ring")
            }
            if (!ring.pack().contentEquals(pinned.pack())) {
                throw LetheException.RingError("Second verification tap ring does not match the pinned peer ring")
            }
            if (!ring.verify(PocIssuer.publicKey)) {
                throw LetheException.RingError("ring issuer seal invalid — not a LETHE ring for the pinned issuer")
            }
            revocationErrorFor(ring, "Peer")?.let { throw LetheException.RingError(it) }
            aotbc.requireAdmissionGates()
            val score = try {
                aotbc.score()
            } catch (e: Exception) {
                throw LetheException.TapError(e.message ?: "invalid AOTBC measurement")
            }
            if (score < V2.AOTBC_MIN) {
                throw LetheException.TapError(
                    "Extra verification AOTBC score ${"%.3f".format(score)} is below ${V2.AOTBC_MIN} — hold steady and tap the peer ring again"
                )
            }
            val lastSeen = container.teraStore.lastSeenCounter(ring)
            val record = TeraV2.checkPeerPin(teraPayload, ring, lastSeen)
            _ui.update {
                it.copy(
                    transfer = it.transfer.copy(
                        extraAotbc = aotbc,
                        extraTeraCounter = record.counter,
                        message = "Second verification tap recorded: TERA counter ${record.counter} · extra AOTBC ${"%.3f".format(score)}",
                        error = null
                    )
                )
            }
            viewModelScope.launch {
                withContext(Dispatchers.IO) {
                    container.devLog.add(
                        "INFO", "nfc",
                        "Second verification tap recorded for pinned peer: TERA counter ${record.counter}, " +
                            "extra AOTBC ${"%.3f".format(score)} (tap_ms ${"%.1f".format(aotbc.tapMs)}, motion_var ${"%.4f".format(aotbc.motionVar)}, " +
                            "retries ${aotbc.retries}, attestation ${aotbc.attestation})"
                    )
                }
                reloadVaultAndLogs()
            }
        } catch (e: Exception) {
            notify(e.message ?: "Extra verification tap failed", true)
        }
    }

    private fun isTransferBusy(): Boolean {
        if (_ui.value.transfer.running) {
            notify("A transfer is already running", true)
            return true
        }
        if (pendingReceived != null) {
            notify("Accept or discard the received package first", true)
            return true
        }
        return false
    }

    private fun requirePinnedPeer(): Ring? {
        val state = _ui.value
        val transfer = state.transfer
        val ring = transfer.peerRing
        if (ring == null) {
            notify("Read the other phone's ring over NFC first", true)
            return null
        }
        if (transfer.peerTeraCounter == null) {
            notify("Pinned ring has no verified TERA counter — re-read the other phone's ring over NFC", true)
            return null
        }
        val aotbc = transfer.peerAotbc
        if (aotbc == null) {
            notify("No measured AOTBC for the pinned ring — re-read the other phone's ring over NFC", true)
            return null
        }
        try {
            aotbc.requireAdmissionGates()
        } catch (e: Exception) {
            notify("Pinned AOTBC measurement failed admission gates: ${e.message}", true)
            return null
        }
        val score = try {
            aotbc.score()
        } catch (e: Exception) {
            notify("Pinned AOTBC measurement is invalid: ${e.message}", true)
            return null
        }
        if (score < V2.AOTBC_MIN) {
            if (!transfer.extraRequired) {
                notify(
                    "Pinned AOTBC score ${"%.3f".format(score)} is below the ${V2.AOTBC_MIN} gate — " +
                        "re-read the ring with a steady tap",
                    true
                )
                return null
            }
            val extra = transfer.extraAotbc
            if (extra == null) {
                notify(
                    "Extra verification tap required: first AOTBC score ${"%.3f".format(score)} is below " +
                        "${V2.AOTBC_MIN} — take the second verification tap (NFC) before starting",
                    true
                )
                return null
            }
            try {
                extra.requireAdmissionGates()
            } catch (e: Exception) {
                notify("Extra verification measurement failed admission gates: ${e.message}", true)
                return null
            }
            val extraScore = try {
                extra.score()
            } catch (e: Exception) {
                notify("Extra verification measurement is invalid: ${e.message}", true)
                return null
            }
            if (extraScore < V2.AOTBC_MIN) {
                notify(
                    "Extra verification AOTBC score ${"%.3f".format(extraScore)} is below the ${V2.AOTBC_MIN} gate — " +
                        "take the second verification tap (NFC) again",
                    true
                )
                return null
            }
        }
        revocationErrorFor(ring, "Peer")?.let {
            notify(it, true)
            return null
        }
        val ownRing = state.ring
        if (ownRing != null) {
            revocationErrorFor(ownRing, "This device")?.let {
                notify(it, true)
                return null
            }
        }
        return ring
    }

    private fun resetLinkUi(role: LinkRole, mode: LinkMode, stage: TransferStage, message: String) {
        _ui.update { state ->
            val old = state.transfer
            state.copy(
                transfer = TransferUi(
                    mode = mode,
                    role = role,
                    stage = stage,
                    running = true,
                    message = message,
                    progress = message,
                    peerRing = old.peerRing,
                    peerTeraCounter = old.peerTeraCounter,
                    peerAotbc = old.peerAotbc,
                    extraRequired = old.extraRequired,
                    extraAotbc = old.extraAotbc,
                    extraTeraCounter = old.extraTeraCounter,
                    ownAttestedSincePin = old.ownAttestedSincePin,
                    hostAddress = old.hostAddress,
                    port = old.port,
                    extraPolicies = old.extraPolicies
                )
            )
        }
    }

    fun startManualHost() {
        if (isTransferBusy() || requirePinnedPeer() == null) return
        val role = _ui.value.transfer.role
        val port = _ui.value.transfer.port.toIntOrNull()?.takeIf { it in 1024..65535 } ?: PeerLink.DEFAULT_PORT
        viewModelScope.launch {
            if (!ensureSigningAuth(TRANSFER_AUTH_TITLE, TRANSFER_AUTH_SUBTITLE)) {
                notify("Authentication required to sign LETHE transfer", true)
                return@launch
            }
            if (isTransferBusy() || requirePinnedPeer() == null) return@launch
            cleanupTransferResources()
            resetLinkUi(role, LinkMode.MANUAL_IP, TransferStage.WAITING, "Listening on port $port — waiting for the other phone…")
            transferJob = viewModelScope.launch {
                try {
                    val ips = withContext(Dispatchers.IO) { PeerLink.localAddresses(app) }
                    val all = (listOfNotNull(ips.wifiIp) + ips.others).distinct()
                    _ui.update {
                        it.copy(
                            transfer = it.transfer.copy(
                                localIps = all,
                                message = "Listening on port $port. Other phone: enter this phone's Wi-Fi IP and port $port."
                            )
                        )
                    }
                    val server = withContext(Dispatchers.IO) { PeerLink.openServer(port) }
                    serverSocket = server
                    val channel = withContext(Dispatchers.IO) { PeerLink.accept(server) }
                    activeChannel = channel
                    runTransferSession(channel)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    failTransfer(e)
                }
            }
        }
    }

    fun joinManual() {
        if (isTransferBusy() || requirePinnedPeer() == null) return
        val role = _ui.value.transfer.role
        val host = _ui.value.transfer.hostAddress.trim()
        val port = _ui.value.transfer.port.toIntOrNull()?.takeIf { it in 1024..65535 } ?: PeerLink.DEFAULT_PORT
        if (host.isEmpty()) {
            notify("Enter the host phone's Wi-Fi IP address", true)
            return
        }
        viewModelScope.launch {
            if (!ensureSigningAuth(TRANSFER_AUTH_TITLE, TRANSFER_AUTH_SUBTITLE)) {
                notify("Authentication required to sign LETHE transfer", true)
                return@launch
            }
            if (isTransferBusy() || requirePinnedPeer() == null) return@launch
            cleanupTransferResources()
            resetLinkUi(role, LinkMode.MANUAL_IP, TransferStage.CONNECTING, "Connecting to $host:$port…")
            transferJob = viewModelScope.launch {
                try {
                    val channel = withContext(Dispatchers.IO) { PeerLink.connect(host, port) }
                    activeChannel = channel
                    runTransferSession(channel)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    failTransfer(e)
                }
            }
        }
    }

    private fun ensureP2p(): WifiDirectManager {
        var manager = p2p
        if (manager == null) {
            manager = WifiDirectManager(app)
            manager.listener = object : WifiDirectManager.Listener {
                override fun onStateChanged(enabled: Boolean, reason: String?) {
                    if (!enabled) {
                        val message = reason ?: "Wi-Fi Direct is disabled"
                        if (_ui.value.transfer.running && _ui.value.transfer.mode == LinkMode.WIFI_DIRECT) {
                            failTransferMessage(message)
                        } else {
                            _ui.update { it.copy(transfer = it.transfer.copy(p2pError = message)) }
                        }
                    }
                }

                override fun onPeersChanged(peers: List<WifiP2pDevice>) {
                    _ui.update { it.copy(transfer = it.transfer.copy(peers = peers)) }
                }

                override fun onGroupInfo(info: WifiP2pInfo?) {
                    if (info == null || !info.groupFormed) return
                    val owner = info.isGroupOwner
                    _ui.update {
                        it.copy(
                            transfer = it.transfer.copy(
                                isGroupOwner = owner,
                                groupOwnerAddress = info.groupOwnerAddress?.hostAddress
                            )
                        )
                    }
                    if (groupHandled || !_ui.value.transfer.running) return
                    groupHandled = true
                    startP2pSocket(owner, info.groupOwnerAddress?.hostAddress)
                }

                override fun onError(message: String) {
                    if (_ui.value.transfer.running) failTransferMessage(message)
                }
            }
            p2p = manager
        }
        manager.start()
        return manager
    }

    private fun p2pPreflight(): WifiDirectManager? {
        val manager = ensureP2p()
        if (!manager.isSupported()) {
            failTransferMessage("Wi-Fi Direct is not supported on this phone — use Manual IP / hotspot")
            return null
        }
        val permission = manager.requiredRuntimePermission()
        if (permission != null && app.checkSelfPermission(permission) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            failTransferMessage("Permission required for Wi-Fi Direct: $permission")
            return null
        }
        if (!manager.isWifiEnabled()) {
            failTransferMessage("Wi-Fi is off — turn it on, or use Manual IP / hotspot")
            return null
        }
        if (!manager.isLocationEnabled()) {
            failTransferMessage("Location services must be on for Wi-Fi Direct peer discovery — enable Location or use Manual IP / hotspot")
            return null
        }
        return manager
    }

    private fun startP2pSocket(isOwner: Boolean, ownerAddress: String?) {
        val port = PeerLink.DEFAULT_PORT
        transferJob = viewModelScope.launch {
            if (!ensureSigningAuth(TRANSFER_AUTH_TITLE, TRANSFER_AUTH_SUBTITLE)) {
                failTransferMessage("Authentication required to sign LETHE transfer")
                return@launch
            }
            try {
                _ui.update {
                    it.copy(
                        transfer = it.transfer.copy(
                            stage = TransferStage.CONNECTING,
                            running = true,
                            message = if (isOwner) "Wi-Fi Direct group ready at ${ownerAddress ?: "192.168.49.1"} — waiting for the joiner…"
                            else "Wi-Fi Direct group joined (owner ${ownerAddress ?: "?"}) — connecting…"
                        )
                    )
                }
                val channel = withContext(Dispatchers.IO) {
                    if (isOwner) {
                        val server = PeerLink.openServer(port)
                        serverSocket = server
                        PeerLink.accept(server)
                    } else {
                        PeerLink.connect(ownerAddress ?: "192.168.49.1", port)
                    }
                }
                activeChannel = channel
                runTransferSession(channel)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failTransfer(e)
            }
        }
    }

    /** Host: create a Wi-Fi Direct group and wait for the joiner's TCP connection. */
    fun startWifiHost() {
        if (isTransferBusy() || requirePinnedPeer() == null) return
        val role = _ui.value.transfer.role
        cleanupTransferResources()
        resetLinkUi(role, LinkMode.WIFI_DIRECT, TransferStage.WAITING, "Creating a Wi-Fi Direct group…")
        val manager = p2pPreflight() ?: return
        p2pWantsHost = true
        groupHandled = false
        manager.createGroup()
    }

    /** Joiner: discover Wi-Fi Direct peers (the host phone should already be hosting). */
    fun discoverWifiPeers() {
        if (_ui.value.transfer.running) {
            // Re-discovery while the joiner is waiting is allowed.
            val manager = p2pPreflight() ?: return
            manager.discoverPeers()
            manager.requestPeers()
            return
        }
        if (requirePinnedPeer() == null) return
        val role = _ui.value.transfer.role
        cleanupTransferResources()
        resetLinkUi(role, LinkMode.WIFI_DIRECT, TransferStage.WAITING, "Searching for the host phone…")
        val manager = p2pPreflight() ?: return
        p2pWantsHost = false
        groupHandled = false
        manager.discoverPeers()
        manager.requestPeers()
    }

    /** Joiner: connect to the selected host device; ownership is read from WifiP2pInfo. */
    fun connectWifiPeer(deviceAddress: String) {
        if (!_ui.value.transfer.running) {
            notify("Start discovery first", true)
            return
        }
        val manager = p2pPreflight() ?: return
        groupHandled = false
        _ui.update {
            it.copy(transfer = it.transfer.copy(stage = TransferStage.CONNECTING, message = "Negotiating a Wi-Fi Direct group with the host…", progress = "Connecting…"))
        }
        manager.connect(deviceAddress)
    }

    private fun closeSessionChannel(channel: FrameChannel) {
        PeerLink.closeQuietly(channel)
        activeChannel = null
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
    }

    private suspend fun runTransferSession(channel: FrameChannel) {
        // D-BIO: callers (startManualHost / joinManual / startP2pSocket) await
        // ensureSigningAuth before launching the session, so release builds
        // have already authenticated before any Tap1/Tap2/TERA/envelope signing.
        val transfer = _ui.value.transfer
        val peerRing = transfer.peerRing
        if (peerRing == null) {
            closeSessionChannel(channel)
            failTransferMessage("peer ring is not pinned")
            return
        }
        revocationErrorFor(peerRing, "Peer")?.let {
            closeSessionChannel(channel)
            failTransferMessage(it)
            return
        }
        val deviceState = try {
            withContext(Dispatchers.IO) { container.device() }
        } catch (e: Exception) {
            closeSessionChannel(channel)
            failTransferMessage(e.message ?: "Device identity unavailable")
            return
        }
        revocationErrorFor(deviceState.ring, "This device")?.let {
            closeSessionChannel(channel)
            failTransferMessage(it)
            return
        }
        val ownRing = deviceState.ring
        val ownCounter = container.teraStore.ownCounter(ownRing)
        val ownRecord = try {
            TeraV2.createRecord(ownRing, deviceState.identity, ownCounter)
        } catch (e: Exception) {
            closeSessionChannel(channel)
            failTransferMessage("TERA fail-closed: ${e.message ?: "could not sign own ring proof"}")
            return
        }
        val identity = SessionIdentityV2(
            name = deviceState.identity.name,
            signer = deviceState.identity,
            ring = ownRing,
            issuerPub = PocIssuer.publicKey,
            teraCounter = ownCounter,
            teraRecord = ownRecord
        )
        // Peer TERA baseline: pinned read counter persisted by pinPeerRingV2;
        // last-seen is re-read from TeraStore and committed only after a peer
        // tap passes every audit gate (callback -> recordSeen).
        val peerLastSeen = container.teraStore.lastSeenCounter(peerRing)
        val peerPinned = transfer.peerTeraCounter
        val session = RealSessionV2(
            identity = identity,
            log = { level, message ->
                // Called on the IO worker; the logger is safe to use there.
                runCatching { container.devLog.add(level, "link", message) }
            },
            onProgress = { progress ->
                val stage = if (
                    progress.contains("flight", true) || progress.contains("ciphertext", true) ||
                    progress.contains("Sealing", true)
                ) TransferStage.TRANSFERRING else TransferStage.HANDSHAKING
                _ui.update {
                    it.copy(transfer = it.transfer.copy(stage = stage, progress = progress, message = progress, error = null))
                }
            },
            replaySnapshot = container.replayStore.load(),
            onReplayMemory = { nonces -> runCatching { container.replayStore.save(nonces) } },
            peerLastSeenTeraCounter = peerLastSeen,
            peerPinnedTeraCounter = peerPinned,
            onPeerTeraCounter = { counter ->
                runCatching { container.teraStore.recordSeen(peerRing, counter) }
            }
        )
        try {
            when (transfer.role) {
                LinkRole.SEND -> {
                    val source = pendingSendSource ?: PayloadSource.Sample
                    val prepared = withContext(Dispatchers.IO) {
                        prepareStaging(source)
                    }
                    try {
                        val peerRing = transfer.peerRing
                            ?: throw LetheException.RingError("peer ring is not pinned")
                        val aotbc = transfer.peerAotbc
                            ?: throw LetheException.TapError("no measured AOTBC for the pinned peer ring")
                        val now = System.currentTimeMillis() / 1000L
                        val notBefore = transferNotBeforeDelaySeconds?.let { now + it }
                        val expiresAt = transferExpirySeconds?.let { now + it }
                        val policy = PolicyV2(
                            maxViews = transferMaxViews,
                            notBefore = notBefore,
                            expiresAt = expiresAt,
                            recipient = "@peer",
                            recipientPub = peerRing.devicePub.toHex(),
                            destruction = "cryptographic_erasure",
                            note = transferNote
                        )
                        val extraPolicies = transferExtraPolicies
                        val received = withContext(Dispatchers.IO) {
                            session.runSender(
                                channel,
                                SenderConfigV2(
                                    sourceFile = prepared.file,
                                    displayName = prepared.displayName,
                                    mimeType = prepared.mimeType,
                                    originalSize = prepared.size,
                                    policy = policy,
                                    policies = extraPolicies,
                                    expectedPeerRing = peerRing,
                                    expectedPeerName = null,
                                    aotbc = aotbc,
                                    extraAotbc = if (transfer.extraRequired) transfer.extraAotbc else null
                                )
                            )
                        }
                        _ui.update {
                            it.copy(
                                transfer = it.transfer.copy(
                                    stage = TransferStage.DONE,
                                    running = false,
                                    peerName = received.peerName,
                                    peerTeraCounter = received.peerTeraCounter ?: it.transfer.peerTeraCounter,
                                    progress = "",
                                    notBefore = received.selectedPolicy.notBefore,
                                    message = "v2 flight delivered to signed peer ${received.peerName}; the receiver's v2 receipt-key MAC confirmed the flight." +
                                        (if (received.extraUsed) " Signed AOTBC extra verification round verified." else "") +
                                        " Vault acceptance is a separate receiver step and is not confirmed back to this phone. This phone sent ciphertext only and kept no plaintext or session key.",
                                    sentSummary = SentSummary(
                                        displayName = received.displayName,
                                        ciphertextBytes = received.ciphertextSize,
                                        originalBytes = received.originalSize,
                                        chunkCount = received.chunkCount,
                                        manifestDigestHex = received.manifestDigestHex,
                                        manifestMacHex = received.manifestMacHex,
                                        sessionIdHex = received.sessionId.toHex(),
                                        receiverName = received.peerName,
                                        maxViews = received.selectedPolicy.maxViews,
                                        recipient = received.selectedPolicy.recipient,
                                        recipientPub = received.selectedPolicy.recipientPub,
                                        notBefore = received.selectedPolicy.notBefore,
                                        expiresAt = received.selectedPolicy.expiresAt,
                                        policiesCount = 1 + received.envelope.policies.size,
                                        transferMs = received.flightElapsedMs,
                                        extraUsed = received.extraUsed
                                    )
                                )
                            )
                        }
                        notify("Flight delivered to ${received.peerName}; receiver must accept it into its vault")
                    } finally {
                        withContext(Dispatchers.IO) { prepared.dir.deleteRecursively() }
                    }
                }

                LinkRole.RECEIVE -> {
                    val workDir = File(app.cacheDir, "transfer-verify/${UUID.randomUUID()}").apply { mkdirs() }
                    receiveWorkDir = workDir
                    val peerRing = transfer.peerRing
                        ?: throw LetheException.RingError("peer ring is not pinned")
                    val aotbc = transfer.peerAotbc
                        ?: throw LetheException.TapError("no measured AOTBC for the pinned peer ring")
                    val received = withContext(Dispatchers.IO) {
                        session.runReceiver(
                            channel = channel,
                            expectedPeerRing = peerRing,
                            expectedPeerName = null,
                            receiverAotbc = aotbc,
                            workDir = workDir,
                            receiverExtraAotbc = if (transfer.extraRequired) transfer.extraAotbc else null
                        )
                    }
                    val packageId = "rx-" + UUID.randomUUID().toString().take(18)
                    pendingReceived = received
                    pendingPackageId = packageId
                    val policy = received.selectedPolicy
                    val envelope = received.envelope
                    _ui.update {
                        it.copy(
                            transfer = it.transfer.copy(
                                stage = TransferStage.AWAITING_ACCEPT,
                                running = false,
                                peerName = received.peerName,
                                peerTeraCounter = received.peerTeraCounter ?: it.transfer.peerTeraCounter,
                                progress = "",
                                message = "Received v2 package from signed peer ${received.peerName}. Pre-accept verified: envelope signature, sender pin, manifest MAC, ciphertext digest and every GCM tag." +
                                    (if (received.extraUsed) " Signed AOTBC extra verification round verified." else "") +
                                    " Accept it into this phone's vault to enforce the policy locally.",
                                received = ReceivedUi(
                                    packageId = packageId,
                                    displayName = received.displayName,
                                    mimeType = received.mimeType,
                                    ciphertextBytes = received.ciphertextSize,
                                    originalBytes = received.originalSize,
                                    chunkCount = received.chunkCount,
                                    manifestDigestHex = received.manifestDigestHex,
                                    manifestMacHex = received.manifestMacHex,
                                    senderName = received.peerName,
                                    senderDevicePubHex = received.peerDevicePub.toHex(),
                                    sessionIdHex = received.sessionId.toHex(),
                                    maxViews = policy.maxViews,
                                    recipient = policy.recipient,
                                    recipientPub = policy.recipientPub,
                                    notBefore = policy.notBefore,
                                    expiresAt = policy.expiresAt,
                                    destruction = policy.destruction,
                                    note = policy.note,
                                    policiesCount = 1 + envelope.policies.size,
                                    transferMs = received.flightElapsedMs,
                                    accepted = false,
                                    extraUsed = received.extraUsed
                                )
                            )
                        )
                    }
                    notify("v2 flight received and pre-verified — accept it into the vault")
                }
            }
            reloadVaultAndLogs()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            pendingReceived?.let { runCatching { wipe(it.masterKey, it.manifestKey) } }
            pendingReceived = null
            pendingPackageId = null
            receiveWorkDir?.deleteRecursively()
            receiveWorkDir = null
            val message = e.message ?: e::class.java.simpleName
            if (transfer.extraRequired && message.contains("extra", ignoreCase = true)) {
                failTransferMessage("Extra verification failed: $message")
            } else {
                failTransfer(e)
            }
        } finally {
            PeerLink.closeQuietly(channel)
            activeChannel = null
            try {
                serverSocket?.close()
            } catch (_: Exception) {
            }
            serverSocket = null
        }
    }

    /** Receiver: ingest the staged v2 package into the local vault with a fresh wrapped KeySlot. */
    fun acceptReceived() {
        if (_ui.value.transfer.accepting || _ui.value.transfer.running) return
        val received = pendingReceived ?: return
        if (received.masterKey.size != 32 || received.manifestKey.size != 32) {
            notify("Pending receiver keys are missing or already wiped — discard and receive again", true)
            return
        }
        val packageId = pendingPackageId ?: return
        val identity = _ui.value.identity ?: return
        _ui.update {
            it.copy(
                transfer = it.transfer.copy(
                    accepting = true,
                    message = "Accepting v2 package into this phone's vault…",
                    progress = "Creating a receiver-local wrapped KeySlot…"
                )
            )
        }
        viewModelScope.launch {
            try {
                val meta = withContext(Dispatchers.IO) {
                    container.vaultStore.ingestReceivedPackage(
                        packageId = packageId,
                        received = received,
                        receiverName = identity.name,
                        receiverDevicePub = identity.publicKey,
                        mimeType = received.mimeType,
                        originalSize = received.originalSize
                    )
                }
                wipe(received.masterKey, received.manifestKey)
                received.ciphertextFile?.delete()
                received.ciphertextFile?.parentFile?.deleteRecursively()
                receiveWorkDir?.deleteRecursively()
                receiveWorkDir = null
                pendingReceived = null
                pendingPackageId = null
                _ui.update {
                    it.copy(
                        transfer = it.transfer.copy(
                            stage = TransferStage.DONE,
                            running = false,
                            accepting = false,
                            progress = "",
                            message = "Stored in this phone's vault as a v2 package. Open it from the Vault to use a permitted view (${meta.maxViews} allowed; selected policy recipient ${meta.recipient}).",
                            received = it.transfer.received?.copy(packageId = meta.id, accepted = true)
                        )
                    )
                }
                reloadVaultAndLogs()
                notify("Received v2 package stored in the vault")
            } catch (e: Exception) {
                failTransfer(e)
            }
        }
    }

    /** Receiver: wipe pending keys and delete the staged ciphertext without accepting. */
    fun discardReceived() {
        if (_ui.value.transfer.accepting) {
            notify("Accept is in progress; wait for it to finish", true)
            return
        }
        cleanupTransferResources()
        _ui.update { state ->
            val old = state.transfer
            state.copy(
                transfer = TransferUi(
                    mode = old.mode,
                    role = old.role,
                    peerRing = old.peerRing,
                    peerTeraCounter = old.peerTeraCounter,
                    peerAotbc = old.peerAotbc,
                    extraRequired = old.extraRequired,
                    extraAotbc = old.extraAotbc,
                    extraTeraCounter = old.extraTeraCounter,
                    ownAttestedSincePin = old.ownAttestedSincePin,
                    hostAddress = old.hostAddress,
                    port = old.port,
                    extraPolicies = old.extraPolicies,
                    message = "Received package discarded. Pending receiver keys were wiped and the staged ciphertext was deleted."
                )
            )
        }
        withContextLog("INFO", "link", "Received package discarded: receiver keys wiped and staged ciphertext deleted")
    }

    fun cancelTransfer() {
        if (_ui.value.transfer.accepting) {
            notify("Accept is in progress; wait for it to finish", true)
            return
        }
        cleanupTransferResources()
        _ui.update { state ->
            val old = state.transfer
            state.copy(
                transfer = TransferUi(
                    mode = old.mode,
                    role = old.role,
                    peerRing = old.peerRing,
                    peerTeraCounter = old.peerTeraCounter,
                    peerAotbc = old.peerAotbc,
                    extraRequired = old.extraRequired,
                    extraAotbc = old.extraAotbc,
                    extraTeraCounter = old.extraTeraCounter,
                    ownAttestedSincePin = old.ownAttestedSincePin,
                    hostAddress = old.hostAddress,
                    port = old.port,
                    extraPolicies = old.extraPolicies,
                    message = "Transfer cancelled. Sockets were closed, the staged ciphertext was deleted and the pending receiver key was wiped."
                )
            )
        }
    }

    private fun cleanupTransferResources() {
        transferJob?.cancel()
        transferJob = null
        PeerLink.closeQuietly(activeChannel)
        activeChannel = null
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        pendingReceived?.let { received ->
            runCatching { wipe(received.masterKey, received.manifestKey) }
            received.ciphertextFile?.delete()
            received.ciphertextFile?.parentFile?.deleteRecursively()
        }
        pendingReceived = null
        receiveWorkDir?.deleteRecursively()
        receiveWorkDir = null
        pendingPackageId = null
        groupHandled = false
        try {
            p2p?.removeGroup()
            p2p?.stop()
        } catch (_: Exception) {
        }
    }

    private fun failTransfer(e: Throwable) {
        failTransferMessage(e.message ?: e::class.java.simpleName)
    }

    private fun failTransferMessage(message: String) {
        _ui.update {
            it.copy(
                transfer = it.transfer.copy(
                    stage = TransferStage.FAILED,
                    running = false,
                    accepting = false,
                    error = message,
                    progress = "",
                    message = "Transfer failed"
                )
            )
        }
        withContextLog("ERROR", "link", "Transfer failed: $message")
        notify("Transfer failed: $message", true)
    }

    fun reportTransferSetupError(message: String) {
        notify(message, true)
    }

    private data class PreparedSource(
        val dir: File,
        val file: File,
        val displayName: String,
        val mimeType: String?,
        val size: Long
    )

    private fun prepareStaging(source: PayloadSource): PreparedSource {
        val id = UUID.randomUUID().toString()
        val dir = File(app.cacheDir, "stage/$id")
        dir.mkdirs()
        return try {
            when (source) {
                PayloadSource.Sample -> {
                    val file = File(dir, SAMPLE_NAME)
                    file.writeText(SAMPLE_BRIEF, StandardCharsets.UTF_8)
                    PreparedSource(dir, file, SAMPLE_NAME, "text/plain", file.length())
                }
                is PayloadSource.Picked -> {
                    val candidate = source.displayName.trim().ifBlank { "lethe-file" }
                    val safeName = candidate.replace(Regex("[\\\\/:*?\"<>|\\p{Cntrl}]"), "_").take(80).ifBlank { "lethe-file" }
                    if (source.suppliedSize != null && source.suppliedSize > MAX_INPUT_BYTES) {
                        throw LetheException.StorageError("Selected file is larger than the POC limit of ${MAX_INPUT_BYTES / (1024 * 1024)} MiB")
                    }
                    val file = File(dir, safeName)
                    val input = app.contentResolver.openInputStream(source.uri)
                        ?: throw LetheException.StorageError("could not open the selected file (permission or provider issue)")
                    input.use { ins ->
                        file.outputStream().use { outs -> ins.copyTo(outs) }
                    }
                    if (file.length() > MAX_INPUT_BYTES) {
                        throw LetheException.StorageError("Selected file is larger than the POC limit of ${MAX_INPUT_BYTES / (1024 * 1024)} MiB")
                    }
                    val mime = source.mimeType ?: app.contentResolver.getType(source.uri)
                    PreparedSource(dir, file, candidate.take(96), mime, file.length())
                }
            }
        } catch (e: Exception) {
            dir.deleteRecursively()
            throw e
        }
    }

    companion object {
        const val SAMPLE_NAME = "lethe-brief.txt"
        private const val TRANSFER_AUTH_TITLE = "Authenticate to sign LETHE transfer"
        private const val TRANSFER_AUTH_SUBTITLE = "Confirm you are the device owner"
        private const val MAX_INPUT_BYTES = 100L * 1024 * 1024
        val SAMPLE_BRIEF = """
            LETHE v2 FIELD DEMO PAYLOAD — SAMPLE ONLY
            ==========================================================
            Memo: Offline clinical handoff, Ward 7B
            Patient rounds summary and medication schedule for the night shift.
            This file must reach the on-call team with no network, no cloud,
            and no central server — trust established by ring pin and signed tap,
            key never sent.

            If you are reading this plaintext, the v2 handshake worked
            and the single permitted view was consumed.
            After the final permitted view the wrapping key is deleted, the slot
            is unlinked, and this payload remains only as AES-256-GCM ciphertext
            sealed with per-chunk FSKE keys.

            This is a proof-of-concept fixture generated by the app, not real
            patient data. -- Team LETHE / VJCET project
        """.trimIndent()
    }
}
