package com.projectlethe.app.link

import android.Manifest
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.location.LocationManager
import android.os.Build
import android.net.wifi.WifiManager
import android.net.wifi.WpsInfo
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Looper
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat

/**
 * Thin wrapper around WifiP2pManager for the real two-phone LETHE flow.
 *
 * Host: createGroup() -> this phone becomes group owner; PeerLink.openServer
 * accepts the TCP connection on 192.168.49.1:8988.
 * Joiner: discoverPeers()/requestPeers() -> user selects the other phone ->
 * connect(groupOwnerIntent = 0) -> group owner address -> TCP connect :8988.
 *
 * If Wi-Fi Direct is unavailable (emulator, OEM restriction, permission
 * denied, Wi-Fi/location off) the app falls back to a manual IP over any
 * shared Wi-Fi/hotspot; this class is then simply unused.
 */
class WifiDirectManager(private val context: Context) {
    interface Listener {
        fun onStateChanged(enabled: Boolean, reason: String?)
        fun onPeersChanged(peers: List<WifiP2pDevice>)
        fun onGroupInfo(info: WifiP2pInfo?)
        fun onError(message: String)
    }

    private val appContext = context.applicationContext
    private val manager: WifiP2pManager? =
        appContext.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
    private var channel: WifiP2pManager.Channel? = null
    private var receiverRegistered = false
    var listener: Listener? = null

    private val filter = IntentFilter().apply {
        addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
        addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
        addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
        addAction(WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION)
    }

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION -> {
                    val state = intent.getIntExtra(WifiP2pManager.EXTRA_WIFI_STATE, -1)
                    val enabled = state == WifiP2pManager.WIFI_P2P_STATE_ENABLED
                    listener?.onStateChanged(enabled, if (enabled) null else "Wi-Fi Direct is disabled")
                }
                WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> requestPeers()
                WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> requestConnectionInfo()
                WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION -> Unit
            }
        }
    }

    fun start() {
        if (manager == null) {
            listener?.onError("Wi-Fi Direct is not supported on this device")
            return
        }
        if (channel == null) {
            channel = manager.initialize(appContext, Looper.getMainLooper(), null)
        }
        if (!receiverRegistered) {
            // These are protected system broadcasts; RECEIVER_EXPORTED is
            // required so they are delivered on Android 13+.
            ContextCompat.registerReceiver(appContext, receiver, filter, ContextCompat.RECEIVER_EXPORTED)
            receiverRegistered = true
        }
    }

    fun stop() {
        if (receiverRegistered) {
            try {
                appContext.unregisterReceiver(receiver)
            } catch (_: Exception) {
            }
            receiverRegistered = false
        }
    }

    fun isSupported(): Boolean = manager != null

    fun isWifiEnabled(): Boolean {
        return try {
            (appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.isWifiEnabled == true
        } catch (_: Exception) {
            false
        }
    }

    fun isLocationEnabled(): Boolean {
        return try {
            val lm = appContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            if (lm == null) true else LocationManagerCompat.isLocationEnabled(lm)
        } catch (_: Exception) {
            true
        }
    }

    /** Runtime permission this OS needs before any Wi-Fi Direct call, or null on API 33+. */
    fun requiredRuntimePermission(): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            Manifest.permission.NEARBY_WIFI_DEVICES
        } else {
            Manifest.permission.ACCESS_FINE_LOCATION
        }

    private fun fail(message: String) {
        listener?.onError(message)
    }

    private fun mapFailure(reason: Int): String = when (reason) {
        WifiP2pManager.P2P_UNSUPPORTED -> "Wi-Fi Direct is not supported on this device"
        WifiP2pManager.BUSY -> "Wi-Fi Direct is busy; try again in a moment"
        else -> "Wi-Fi Direct error (reason $reason)"
    }

    @SuppressLint("MissingPermission")
    fun createGroup() {
        val m = manager
        val c = channel
        if (m == null || c == null) {
            fail("Wi-Fi Direct is not available")
            return
        }
        if (!isWifiEnabled()) {
            fail("Wi-Fi is off — turn it on for Wi-Fi Direct, or use the manual IP / hotspot option")
            return
        }
        try {
            m.createGroup(c, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    requestConnectionInfo()
                }

                override fun onFailure(reason: Int) {
                    // A stale group can make createGroup fail; remove it and retry once.
                    try {
                        m.removeGroup(c, object : WifiP2pManager.ActionListener {
                            override fun onSuccess() {
                                m.createGroup(c, object : WifiP2pManager.ActionListener {
                                    override fun onSuccess() {
                                        requestConnectionInfo()
                                    }

                                    override fun onFailure(reason2: Int) {
                                        fail(mapFailure(reason2))
                                    }
                                })
                            }

                            override fun onFailure(reason2: Int) {
                                fail(mapFailure(reason))
                            }
                        })
                    } catch (_: SecurityException) {
                        fail("Nearby Wi-Fi permission is required for Wi-Fi Direct")
                    }
                }
            })
        } catch (e: SecurityException) {
            fail("Nearby Wi-Fi permission is required for Wi-Fi Direct: ${e.message}")
        }
    }

    @SuppressLint("MissingPermission")
    fun removeGroup() {
        val m = manager ?: return
        val c = channel ?: return
        try {
            m.removeGroup(c, object : WifiP2pManager.ActionListener {
                override fun onSuccess() = Unit
                override fun onFailure(reason: Int) = Unit
            })
        } catch (_: Exception) {
        }
    }

    @SuppressLint("MissingPermission")
    fun discoverPeers() {
        val m = manager
        val c = channel
        if (m == null || c == null) {
            fail("Wi-Fi Direct is not available")
            return
        }
        if (!isWifiEnabled()) {
            fail("Wi-Fi is off — turn it on for Wi-Fi Direct, or use the manual IP / hotspot option")
            return
        }
        try {
            m.discoverPeers(c, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    // WIFI_P2P_PEERS_CHANGED_ACTION follows and triggers requestPeers().
                }

                override fun onFailure(reason: Int) {
                    fail(mapFailure(reason))
                }
            })
        } catch (e: SecurityException) {
            fail("Nearby Wi-Fi permission is required to find peers: ${e.message}")
        }
    }

    @SuppressLint("MissingPermission")
    fun requestPeers() {
        val m = manager ?: return
        val c = channel ?: return
        try {
            m.requestPeers(c) { peers ->
                listener?.onPeersChanged(peers.deviceList.toList())
            }
        } catch (e: SecurityException) {
            fail("Nearby Wi-Fi permission is required to list peers: ${e.message}")
        }
    }

    @SuppressLint("MissingPermission")
    fun connect(deviceAddress: String) {
        val m = manager
        val c = channel
        if (m == null || c == null) {
            fail("Wi-Fi Direct is not available")
            return
        }
        val config = WifiP2pConfig().apply {
            this.deviceAddress = deviceAddress
            groupOwnerIntent = 0 // strongly prefer the other phone (the host) as group owner
            wps.setup = WpsInfo.PBC
        }
        try {
            m.connect(c, config, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    // Wait for WIFI_P2P_CONNECTION_CHANGED_ACTION -> requestConnectionInfo().
                }

                override fun onFailure(reason: Int) {
                    fail(mapFailure(reason))
                }
            })
        } catch (e: SecurityException) {
            fail("Nearby Wi-Fi permission is required to connect: ${e.message}")
        }
    }

    @SuppressLint("MissingPermission")
    fun requestConnectionInfo() {
        val m = manager ?: return
        val c = channel ?: return
        try {
            m.requestConnectionInfo(c) { info ->
                listener?.onGroupInfo(if (info != null && info.groupFormed) info else null)
            }
        } catch (e: SecurityException) {
            fail("Nearby Wi-Fi permission is required for connection info: ${e.message}")
        }
    }
}
