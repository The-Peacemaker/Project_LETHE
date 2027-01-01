package com.projectlethe.app.link

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.Socket

/**
 * Framing for the real peer-to-peer link (Wi-Fi Direct or a local Wi-Fi /
 * hotspot TCP connection). This link is NOT trusted: every control message is
 * authenticated by the LETHE tap signatures / PCCP envelope, and the flight is
 * AES-256-GCM ciphertext. TLS is deliberately not used; the protocol's own
 * cryptography provides authenticity and confidentiality.
 */
object FrameType {
    const val HELLO = 1
    const val READY = 2
    const val TAP = 3
    const val ENVELOPE = 4
    const val FLIGHT_META = 5
    const val FLIGHT_CHUNK = 6
    const val ACK = 7
    const val ERROR = 8
    const val MAX_FRAME = 2 * 1024 * 1024
}

data class Frame(val type: Int, val payload: ByteArray)

/** Length-prefixed frame channel: type(4) | length(4) | payload(length), big-endian. */
interface FrameChannel : Closeable {
    @Throws(IOException::class)
    fun send(type: Int, payload: ByteArray)

    @Throws(IOException::class)
    fun receive(): Frame
}

/** Blocking socket implementation. One reader and one writer are expected. */
class SocketFrameChannel(
    private val socket: Socket,
    readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS
) : FrameChannel {
    private val input = DataInputStream(BufferedInputStream(socket.getInputStream(), 64 * 1024))
    private val output = DataOutputStream(BufferedOutputStream(socket.getOutputStream(), 64 * 1024))

    init {
        socket.tcpNoDelay = true
        socket.soTimeout = readTimeoutMs
    }

    @Synchronized
    override fun send(type: Int, payload: ByteArray) {
        if (payload.size > FrameType.MAX_FRAME) throw IOException("frame too large: ${payload.size}")
        output.writeInt(type)
        output.writeInt(payload.size)
        output.write(payload)
        output.flush()
    }

    override fun receive(): Frame {
        val type = input.readInt()
        val length = input.readInt()
        if (length < 0 || length > FrameType.MAX_FRAME) throw IOException("invalid frame length $length")
        val payload = ByteArray(length)
        input.readFully(payload)
        return Frame(type, payload)
    }

    override fun close() {
        try {
            socket.close()
        } catch (_: Exception) {
        }
    }

    companion object {
        const val DEFAULT_READ_TIMEOUT_MS = 180_000
    }
}
