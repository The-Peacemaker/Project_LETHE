package com.projectlethe.app.core

/**
 * Error taxonomy for the LETHE protocol core.
 *
 * The Python reference exposes a separate exception type per phase. The
 * Android core keeps the same separation so the UI and tests can tell a bad
 * ring from a bad ciphertext or a policy denial.
 */
sealed class LetheException(message: String, cause: Throwable? = null) : Exception(message, cause) {
    class RingError(message: String, cause: Throwable? = null) : LetheException(message, cause)
    class TapError(message: String, cause: Throwable? = null) : LetheException(message, cause)
    class HandshakeError(message: String) : LetheException(message)
    class TransferError(message: String, cause: Throwable? = null) : LetheException(message, cause)
    class PolicyError(message: String) : LetheException(message)
    class AccessError(message: String) : LetheException(message)
    class CryptoError(message: String, cause: Throwable? = null) : LetheException(message, cause)
    class IdentityError(message: String, cause: Throwable? = null) : LetheException(message, cause)
    class StorageError(message: String, cause: Throwable? = null) : LetheException(message, cause)
}

const val ACCESS_DENIED = "Access denied. Cryptographic key has been destroyed."
