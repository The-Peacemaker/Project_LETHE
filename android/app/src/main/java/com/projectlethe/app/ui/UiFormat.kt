package com.projectlethe.app.ui

import android.content.ActivityNotFoundException
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.core.content.FileProvider
import com.projectlethe.app.BuildConfig
import com.projectlethe.app.data.PackageStatus
import com.projectlethe.app.ui.theme.LetheAmber
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheRose
import com.projectlethe.app.ui.theme.LetheTeal
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class PickedFileInfo(
    val name: String,
    val mimeType: String?,
    val size: Long?
)

fun queryFileInfo(context: Context, uri: Uri): PickedFileInfo {
    var name = uri.lastPathSegment?.substringAfterLast('/') ?: "selected-file"
    var size: Long? = null
    try {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIndex >= 0 && !cursor.isNull(nameIndex)) name = cursor.getString(nameIndex)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) size = cursor.getLong(sizeIndex)
            }
        }
    } catch (_: Exception) {
    }
    val mime = try {
        context.contentResolver.getType(uri)
    } catch (_: Exception) {
        null
    }
    return PickedFileInfo(name, mime, size)
}

fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024) return String.format(Locale.US, "%.1f KiB", kb)
    val mb = kb / 1024.0
    if (mb < 1024) return String.format(Locale.US, "%.2f MiB", mb)
    return String.format(Locale.US, "%.2f GiB", mb / 1024.0)
}

fun formatTimestamp(epochSeconds: Long): String =
    SimpleDateFormat("dd MMM yyyy · HH:mm", Locale.US).format(Date(epochSeconds * 1000L))

fun formatTime(epochSeconds: Long): String =
    SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(epochSeconds * 1000L))

fun formatExpiry(expiresAt: Long?, now: Long, compact: Boolean = false): String {
    if (expiresAt == null) return "No expiry"
    return if (now >= expiresAt) "Expired ${formatTimestamp(expiresAt)}"
    else if (compact) "Expires ${formatTimestamp(expiresAt)}"
    else "Expires ${formatTimestamp(expiresAt)}"
}

fun formatNotBefore(notBefore: Long?, now: Long): String {
    if (notBefore == null) return "None"
    return if (now < notBefore) "Time-locked until ${formatTimestamp(notBefore)}"
    else "Time-lock passed (${formatTimestamp(notBefore)})"
}

fun timeLockSummary(notBefore: Long?, now: Long): String {
    if (notBefore == null) return "No time-lock"
    return if (now < notBefore) "Locked" else "Unlocked"
}

fun expirySummary(expiresAt: Long?, now: Long): String {
    if (expiresAt == null) return "No expiry"
    if (now >= expiresAt) return "Expired"
    val diff = expiresAt - now
    return when {
        diff < 3600 -> "${diff / 60} min left"
        diff < 86_400 -> "${diff / 3600} h left"
        else -> "${diff / 86_400} d left"
    }
}

fun shortHex(hex: String, head: Int = 12, tail: Int = 6): String =
    if (hex.length <= head + tail + 1) hex else "${hex.take(head)}…${hex.takeLast(tail)}"

fun statusColor(status: PackageStatus) = when (status) {
    PackageStatus.SEALED -> LetheTeal
    PackageStatus.PARTIALLY_VIEWED -> LetheBlue
    PackageStatus.DESTROYED -> LetheAmber
    PackageStatus.EXPIRED -> LetheMuted
    PackageStatus.TAMPERED -> LetheRose
    PackageStatus.ERROR -> LetheRose
}

fun copyText(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    clipboard?.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "$label copied", Toast.LENGTH_SHORT).show()
}

tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

/** Open the verified decrypted cache copy in an external viewer via FileProvider. */
fun openDecryptedWith(context: Context, path: String, mimeType: String?): Boolean {
    return try {
        val file = File(path)
        val uri = FileProvider.getUriForFile(context, "${BuildConfig.APPLICATION_ID}.fileprovider", file)
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, mimeType ?: "application/octet-stream")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        context.startActivity(Intent.createChooser(intent, "Open decrypted copy"))
        true
    } catch (_: ActivityNotFoundException) {
        false
    } catch (_: Exception) {
        false
    }
}

fun openUrl(context: Context, url: String) {
    try {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
    } catch (_: Exception) {
    }
}
