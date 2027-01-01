package com.projectlethe.app.data

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import com.projectlethe.app.core.v2.AotbcInput
import kotlin.math.sqrt

/**
 * Real Android accelerometer measurement helper for the AOTBC admission gate
 * (PROTOCOL_V2.md §2.2).
 *
 * Samples the acceleration magnitude at [SensorManager.SENSOR_DELAY_GAME] and
 * reports the population variance over the collected window. No permissions
 * are required. If no accelerometer exists (or fewer than 3 samples were
 * collected) the variance is reported conservatively as 1.0, which caps the
 * motion score low.
 */
class AotbcCollector(context: Context) {
    private val appContext: Context = context.applicationContext ?: context
    private val sensorManager: SensorManager? =
        appContext.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
    private val accelerometer: Sensor? =
        sensorManager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)

    private val lock = Any()
    private val samples = ArrayList<Double>()
    private var listener: SensorEventListener? = null

    fun hasAccelerometer(): Boolean = accelerometer != null

    /** Register the accelerometer listener and start a fresh sample window. */
    fun startSampling() {
        val sm = sensorManager ?: return
        val sensor = accelerometer ?: return
        synchronized(lock) {
            samples.clear()
            if (listener != null) return
            val l = object : SensorEventListener {
                override fun onSensorChanged(event: SensorEvent?) {
                    if (event == null || event.sensor?.type != Sensor.TYPE_ACCELEROMETER) return
                    val v = event.values
                    if (v.size < 3) return
                    val x = v[0].toDouble()
                    val y = v[1].toDouble()
                    val z = v[2].toDouble()
                    val magnitude = sqrt(x * x + y * y + z * z)
                    if (!magnitude.isFinite()) return
                    synchronized(lock) {
                        if (samples.size >= MAX_SAMPLES) samples.removeAt(0)
                        samples.add(magnitude)
                    }
                }

                override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {
                }
            }
            val registered = try {
                sm.registerListener(l, sensor, SensorManager.SENSOR_DELAY_GAME)
            } catch (_: Exception) {
                false
            }
            if (registered) listener = l
        }
    }

    /** Unregister the listener. Collected samples are retained for measure(). */
    fun stopSampling() {
        val sm = sensorManager ?: return
        val l = synchronized(lock) {
            val current = listener
            listener = null
            current
        }
        if (l != null) {
            try {
                sm.unregisterListener(l)
            } catch (_: Exception) {
            }
        }
    }

    fun sampleCount(): Int = synchronized(lock) { samples.size }

    /**
     * Population variance of acceleration magnitude over the collected
     * samples, or 1.0 when fewer than 3 samples exist (conservative, fails
     * low AOTBC).
     */
    fun currentMotionVariance(): Double {
        val copy = synchronized(lock) { ArrayList(samples) }
        return varianceMagnitude(copy)
    }

    /**
     * Build an [AotbcInput] from the current samples. Does not stop sampling.
     * Negative/NaN/non-finite tap duration is clamped to 0.0; negative retries
     * are clamped to 0.
     */
    fun measure(tapDurationMs: Double, retries: Int, attestation: Boolean): AotbcInput {
        val tapMs = if (tapDurationMs.isFinite() && tapDurationMs > 0.0) tapDurationMs else 0.0
        val safeRetries = if (retries > 0) retries else 0
        return AotbcInput(
            tapMs = tapMs,
            motionVar = currentMotionVariance(),
            retries = safeRetries,
            attestation = attestation
        )
    }

    companion object {
        private const val MAX_SAMPLES = 4096

        /**
         * Population variance of [samples]. Empty or fewer than 3 samples
         * returns the conservative default 1.0; non-finite input returns 1.0.
         */
        @JvmStatic
        fun varianceMagnitude(samples: List<Double>): Double {
            if (samples.size < 3) return 1.0
            var sum = 0.0
            for (s in samples) {
                if (!s.isFinite()) return 1.0
                sum += s
            }
            val mean = sum / samples.size
            var squared = 0.0
            for (s in samples) {
                val d = s - mean
                squared += d * d
            }
            val variance = squared / samples.size
            return if (variance.isFinite() && variance >= 0.0) variance else 1.0
        }
    }
}
