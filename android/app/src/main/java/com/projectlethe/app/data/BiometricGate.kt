package com.projectlethe.app.data

import android.content.Context
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.projectlethe.app.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume

/**
 * App-level biometric / device-credential gate for identity signing (D-BIO).
 *
 * Policy (compiled from BuildConfig):
 *   - Debug/POC (`LETHE_BIOMETRIC_REQUIRED = false`): [requireUserAuth] returns
 *     true immediately so emulator automation and existing JVM/instrumentation
 *     flows work without enrolled biometrics.
 *   - Release (`LETHE_BIOMETRIC_REQUIRED = true`): a real BiometricPrompt
 *     authentication (strong biometric or device credential) must succeed.
 *     Cancellation, lockout, missing enrolment and every error fail closed
 *     (return false / [AuthResult.ok] = false).
 *
 * API 30+: uses BIOMETRIC_STRONG | DEVICE_CREDENTIAL.
 * API 28-29: BiometricPrompt cannot combine biometric + device credential, so
 *            it uses BIOMETRIC_STRONG when available, else DEVICE_CREDENTIAL.
 * API 26-27: BIOMETRIC_STRONG (fingerprint), falling back to BIOMETRIC_WEAK if
 *            the platform reports only weak biometric support.
 *
 * This is an app-level gate (no Keystore CryptoObject and no Keystore-level
 * user-authentication flag). Callers must:
 *   1. `if (!BiometricGate.requireUserAuth(activity, title, subtitle)) return`
 *   2. only then invoke `identity.sign(...)` / the signing flow.
 * No private-key accessor is exposed; UI/ViewModel integration is expected to
 * await [requireUserAuth] before triggering any operation that signs.
 *
 * [FragmentActivity] is required by androidx.biometric; MainActivity extends
 * FragmentActivity, so Compose UI code can pass `activity as FragmentActivity`
 * (or the ViewModel can receive a `suspend (title, subtitle) -> Boolean` gate
 * lambda bound to the Activity in the composable).
 */
object BiometricGate {
    const val DEFAULT_TITLE = "Authenticate to sign"
    const val DEFAULT_SUBTITLE = "Confirm it's you before LETHE signs with this device identity"

    enum class Status {
        AUTHENTICATED,
        NOT_REQUIRED,
        UNAVAILABLE,
        CANCELLED,
        ERROR
    }

    data class AuthResult(
        val ok: Boolean,
        val status: Status,
        val errorCode: Int = 0,
        val message: String? = null
    )

    /** Whether this build requires a real user-authentication prompt before signing. */
    fun isRequired(): Boolean = BuildConfig.LETHE_BIOMETRIC_REQUIRED

    /**
     * Pick the allowed authenticator bitmask for this OS version. Prefers
     * strong biometrics, falls back to device credential / weak biometrics
     * where the platform supports them.
     */
    fun allowedAuthenticators(context: Context): Int {
        val manager = BiometricManager.from(context)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }
        val candidates = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            listOf(
                BiometricManager.Authenticators.BIOMETRIC_STRONG,
                BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                BiometricManager.Authenticators.BIOMETRIC_WEAK
            )
        } else {
            listOf(
                BiometricManager.Authenticators.BIOMETRIC_STRONG,
                BiometricManager.Authenticators.BIOMETRIC_WEAK
            )
        }
        for (candidate in candidates) {
            if (manager.canAuthenticate(candidate) == BiometricManager.BIOMETRIC_SUCCESS) {
                return candidate
            }
        }
        // Nothing is usable: return the preferred mask so callers/prompt fail
        // closed with an explanatory error rather than crashing.
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK
        }
    }

    /** BiometricManager result code for the best available authenticator set. */
    fun availability(context: Context): Int {
        val manager = BiometricManager.from(context)
        val authenticators = allowedAuthenticators(context)
        return try {
            manager.canAuthenticate(authenticators)
        } catch (_: Exception) {
            -1 // fail closed on provider errors
        }
    }

    /** True only when a biometric and/or device credential can be used right now. */
    fun canAuthenticate(context: Context): Boolean =
        availability(context) == BiometricManager.BIOMETRIC_SUCCESS

    /**
     * Suspend until the user authenticates or the prompt fails/cancels.
     * Returns true only on [Status.AUTHENTICATED] or [Status.NOT_REQUIRED].
     */
    suspend fun requireUserAuth(
        activity: FragmentActivity,
        title: String = DEFAULT_TITLE,
        subtitle: String = DEFAULT_SUBTITLE
    ): Boolean = authenticate(activity, title, subtitle).ok

    /**
     * Rich variant for UI: reports why authentication did not succeed so the
     * caller can show a message or offer setup. Never throws for prompt
     * cancellation/errors; fails closed.
     */
    suspend fun authenticate(
        activity: FragmentActivity,
        title: String = DEFAULT_TITLE,
        subtitle: String = DEFAULT_SUBTITLE
    ): AuthResult {
        if (!isRequired()) {
            return AuthResult(ok = true, status = Status.NOT_REQUIRED)
        }
        if (activity.isFinishing || activity.isDestroyed) {
            return AuthResult(false, Status.UNAVAILABLE, message = "Activity is not active")
        }
        if (!canAuthenticate(activity)) {
            return AuthResult(
                ok = false,
                status = Status.UNAVAILABLE,
                message = "No strong biometric or device credential is enrolled/available"
            )
        }
        val authenticators = allowedAuthenticators(activity)
        val includesCredential =
            (authenticators and BiometricManager.Authenticators.DEVICE_CREDENTIAL) != 0
        return withContext(Dispatchers.Main.immediate) {
            suspendCancellableCoroutine { continuation ->
                val completed = AtomicBoolean(false)
                fun finish(result: AuthResult) {
                    if (completed.compareAndSet(false, true) && continuation.isActive) {
                        continuation.resume(result)
                    }
                }
                val callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        result: BiometricPrompt.AuthenticationResult
                    ) {
                        finish(AuthResult(ok = true, status = Status.AUTHENTICATED))
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        val status = when (errorCode) {
                            BiometricPrompt.ERROR_USER_CANCELED,
                            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                            BiometricPrompt.ERROR_CANCELED -> Status.CANCELLED
                            else -> Status.ERROR
                        }
                        finish(AuthResult(false, status, errorCode, errString.toString()))
                    }

                    override fun onAuthenticationFailed() {
                        // Transient non-match: BiometricPrompt keeps the prompt
                        // open for retry; do not resume/cancel here.
                    }
                }
                val prompt = BiometricPrompt(
                    activity,
                    ContextCompat.getMainExecutor(activity),
                    callback
                )
                val infoBuilder = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title)
                    .setSubtitle(subtitle)
                    .setAllowedAuthenticators(authenticators)
                    .setConfirmationRequired(false)
                if (!includesCredential) {
                    // Required only when device credential is not allowed;
                    // combining it with DEVICE_CREDENTIAL throws.
                    infoBuilder.setNegativeButtonText("Cancel")
                }
                continuation.invokeOnCancellation {
                    runCatching { prompt.cancelAuthentication() }
                }
                try {
                    prompt.authenticate(infoBuilder.build())
                } catch (e: Exception) {
                    finish(
                        AuthResult(
                            ok = false,
                            status = Status.ERROR,
                            message = e.message ?: e::class.java.simpleName
                        )
                    )
                }
            }
        }
    }
}
