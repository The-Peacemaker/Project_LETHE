package com.projectlethe.app.link

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * Transport selection for the real two-phone flow.
 *
 * Primary: Wi-Fi Direct group (WifiDirectManager). Fallback: any shared local
 * network or phone hotspot, where the host shows its Wi-Fi IP and the client
 * enters it (or uses the pre-filled default). The TCP framing layer is the
 * same for both; LETHE's own signed taps and AEAD frames protect the data.
 */
object PeerLink {
    const val DEFAULT_PORT = 8988

    data class LocalAddresses(val wifiIp: String?, val others: List<String>)

    fun localAddresses(context: Context): LocalAddresses {
        val wifiIp = try {
            @Suppress("DEPRECATION")
            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            val ip = wm?.connectionInfo?.ipAddress ?: 0
            if (ip == 0) null else "${ip and 0xFF}.${(ip shr 8) and 0xFF}.${(ip shr 16) and 0xFF}.${(ip shr 24) and 0xFF}"
        } catch (_: Exception) {
            null
        }
        val others = ArrayList<String>()
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return LocalAddresses(wifiIp, others)
            for (nif in interfaces) {
                if (!nif.isUp || nif.isLoopback) continue
                for (addr in nif.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        val host = addr.hostAddress ?: continue
                        if (host != wifiIp) others += host
                    }
                }
            }
        } catch (_: Exception) {
        }
        return LocalAddresses(wifiIp, others.distinct())
    }

    /** True when a non-cellular network (Wi-Fi or Ethernet) is active. */
    fun hasLocalNetwork(context: Context): Boolean {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val network = cm?.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(network) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Host: listen on all local interfaces. Returns the bound server socket
     * (caller accepts one client) plus the port actually bound.
     */
    fun openServer(port: Int = DEFAULT_PORT, backlog: Int = 2): ServerSocket {
        return try {
            ServerSocket().apply {
                reuseAddress = true
                bind(java.net.InetSocketAddress("0.0.0.0", port), backlog)
                soTimeout = 180_000
            }
        } catch (e: IOException) {
            throw IOException("Could not listen on port $port: ${e.message}", e)
        }
    }

    /** Host: wait for the peer to connect, then wrap the socket in the framed channel. */
    fun accept(server: ServerSocket, timeoutMs: Int = 180_000): SocketFrameChannel {
        server.soTimeout = timeoutMs
        val socket = try {
            server.accept()
        } catch (e: SocketTimeoutException) {
            throw IOException("Timed out waiting for the other phone to connect", e)
        }
        socket.soTimeout = SocketFrameChannel.DEFAULT_READ_TIMEOUT_MS
        return SocketFrameChannel(socket)
    }

    /** Client: connect to the host's IP/port. */
    fun connect(host: String, port: Int = DEFAULT_PORT, timeoutMs: Int = 15_000): SocketFrameChannel {
        val cleanHost = host.trim()
        if (cleanHost.isEmpty()) throw IOException("Host address is empty")
        val socket = Socket()
        try {
            socket.connect(java.net.InetSocketAddress(InetAddress.getByName(cleanHost), port), timeoutMs)
            socket.soTimeout = SocketFrameChannel.DEFAULT_READ_TIMEOUT_MS
            return SocketFrameChannel(socket)
        } catch (e: Exception) {
            try {
                socket.close()
            } catch (_: Exception) {
            }
            throw IOException("Could not connect to $cleanHost:$port: ${e.message}", e)
        }
    }

    /** Best-effort cleanup for a socket channel; never throws. */
    fun closeQuietly(channel: FrameChannel?) {
        try {
            channel?.close()
        } catch (_: Exception) {
        }
    }

    suspend fun openServerAsync(port: Int = DEFAULT_PORT): ServerSocket = withContext(Dispatchers.IO) { openServer(port) }
}
