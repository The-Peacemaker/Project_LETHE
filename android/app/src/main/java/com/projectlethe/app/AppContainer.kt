package com.projectlethe.app

import android.content.Context
import com.projectlethe.app.core.Ring
import com.projectlethe.app.data.CoRDeStore
import com.projectlethe.app.data.DevLog
import com.projectlethe.app.data.DevSettings
import com.projectlethe.app.data.DeviceIdentity
import com.projectlethe.app.data.IdentityStore
import com.projectlethe.app.data.ReplayStore
import com.projectlethe.app.data.RingStore
import com.projectlethe.app.data.SealedKeySlotStore
import com.projectlethe.app.data.TeraStore
import com.projectlethe.app.data.VaultStoreV2

data class DeviceState(
    val identity: DeviceIdentity,
    val ring: Ring
)

/**
 * Manual dependency container for this single-module POC. No DI framework is
 * needed; the Application owns one container and the ViewModel is the only
 * caller of its mutating methods.
 */
class AppContainer(context: Context) {
    private val appContext = context.applicationContext
    val devSettings = DevSettings(appContext)
    val devLog = DevLog(appContext)
    private val logger: (String, String) -> Unit = { level, message ->
        devLog.add(level, "device", message)
    }
    val identityStore = IdentityStore(appContext, logger)
    val ringStore = RingStore(appContext, logger)
    val slotStore = SealedKeySlotStore(appContext, logger)
    val vaultStore = VaultStoreV2(appContext, slotStore, logger)
    val replayStore = ReplayStore(appContext)
    val teraStore = TeraStore(appContext)
    val cordeStore = CoRDeStore(appContext, logger)

    val vectorJson: String by lazy {
        appContext.assets.open("lethe_vectors.json").bufferedReader(Charsets.UTF_8).use { it.readText() }
    }

    val v2VectorJson: String by lazy {
        appContext.assets.open("lethe_v2_vectors.json").bufferedReader(Charsets.UTF_8).use { it.readText() }
    }

    @Volatile
    private var cachedDevice: DeviceState? = null

    init {
        // Decrypted preview copies live only in cache and are cleared at process start.
        vaultStore.clearOpenedCache()
    }

    @Synchronized
    fun device(): DeviceState {
        cachedDevice?.let { return it }
        val identity = identityStore.loadOrCreate()
        val ring = ringStore.getOrCreate(identity)
        return DeviceState(identity, ring).also { cachedDevice = it }
    }

    @Synchronized
    fun renameDevice(newName: String): DeviceState {
        val identity = identityStore.rename(newName)
        val ring = ringStore.getOrCreate(identity)
        val state = DeviceState(identity, ring)
        cachedDevice = state
        devLog.add("INFO", "settings", "Device name changed to '${state.identity.name}'. The cryptographic identity and ring are unchanged.")
        return state
    }

    @Synchronized
    fun resetRing(): DeviceState {
        return repairRing()
    }

    /**
     * Explicit ring replacement for the existing identity. This can run when
     * device() is failing because the stored ring is invalid/tampered; it does
     * not silently replace rings on normal loads. Verifier-only builds cannot
     * provision rings and will surface the RingError so the user can import a
     * factory-provisioned image instead.
     */
    @Synchronized
    fun repairRing(): DeviceState {
        val identity = identityStore.loadOrCreate()
        val ring = ringStore.reset(identity)
        vaultStore.clearOpenedCache()
        val state = DeviceState(identity, ring)
        cachedDevice = state
        devLog.add("WARN", "device", "Ring re-provisioned for the existing device identity (new owner id and issuer signature).")
        return state
    }

    @Synchronized
    fun resetIdentity(): DeviceState {
        val identity = identityStore.reset()
        // The old ring's TERA counters and replay memory belong to the old identity.
        teraStore.clear()
        replayStore.clear()
        vaultStore.clearOpenedCache()
        cachedDevice = null
        // Factory builds provision a fresh ring; verifier-only builds throw here
        // and the UI sends the user to import a factory-provisioned ring image.
        val ring = ringStore.reset(identity)
        val state = DeviceState(identity, ring)
        cachedDevice = state
        devLog.add("WARN", "device", "Device identity rotated by user. Old ring invalidated; new ring provisioned. Existing packages keep their original sender binding.")
        return state
    }

    /**
     * Import a factory-provisioned 128-byte ring image (256 hex chars or
     * base64) bound to the current device key. Always available in verifier
     * builds and on the recovery screen.
     */
    @Synchronized
    fun importRing(text: String): DeviceState {
        val identity = identityStore.loadOrCreate()
        val ring = ringStore.importRing(identity, text)
        vaultStore.clearOpenedCache()
        val state = DeviceState(identity, ring)
        cachedDevice = state
        devLog.add("INFO", "device", "Imported factory-provisioned ring for the current device key (owner ${ring.ownerId.joinToString("") { "%02x".format(it) }.take(16)}…).")
        return state
    }
}
