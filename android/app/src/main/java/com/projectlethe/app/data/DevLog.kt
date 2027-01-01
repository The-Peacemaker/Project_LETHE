package com.projectlethe.app.data

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class LogEntry(
    val timestamp: Long,
    val level: String,
    val event: String,
    val detail: String
) {
    fun formattedTime(): String =
        SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(timestamp * 1000L))

    fun line(): String = "${formattedTime()}  $level  ${if (event.isNotBlank()) "$event: " else ""}$detail"
}

/**
 * Local diagnostic/audit log. It records protocol events and non-secret
 * metadata only: never private keys, seeds, session keys, plaintext or
 * decrypted file bytes. Bounded to a few hundred lines on device.
 */
class DevLog(context: Context) {
    private val file = File(context.noBackupFilesDir, "audit.log")

    @Synchronized
    fun add(level: String, event: String, detail: String) {
        try {
            file.parentFile?.mkdirs()
            val obj = JSONObject()
                .put("ts", System.currentTimeMillis() / 1000L)
                .put("level", level)
                .put("event", event)
                .put("detail", detail)
            file.appendText(obj.toString() + "\n", StandardCharsets.UTF_8)
            val lines = file.readLines(StandardCharsets.UTF_8)
            if (lines.size > MAX_LINES) {
                file.writeText(lines.takeLast(KEEP_LINES).joinToString("\n") + "\n", StandardCharsets.UTF_8)
            }
        } catch (_: Exception) {
            // Logging must never break the protocol flow.
        }
    }

    @Synchronized
    fun tail(limit: Int = 240): List<LogEntry> {
        if (!file.isFile) return emptyList()
        return try {
            file.readLines(StandardCharsets.UTF_8)
                .takeLast(limit)
                .mapNotNull { line ->
                    try {
                        val obj = JSONObject(line)
                        LogEntry(
                            timestamp = obj.optLong("ts", 0L),
                            level = obj.optString("level", "INFO"),
                            event = obj.optString("event", ""),
                            detail = obj.optString("detail", "")
                        )
                    } catch (_: Exception) {
                        null
                    }
                }
        } catch (_: Exception) {
            emptyList()
        }
    }

    @Synchronized
    fun clear() {
        try {
            file.delete()
        } catch (_: Exception) {
        }
    }

    fun exportText(limit: Int = 500): String =
        tail(limit).joinToString("\n") { it.line() }

    companion object {
        private const val MAX_LINES = 600
        private const val KEEP_LINES = 400
    }
}

