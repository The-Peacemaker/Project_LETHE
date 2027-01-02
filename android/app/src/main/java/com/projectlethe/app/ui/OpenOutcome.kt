package com.projectlethe.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.projectlethe.app.data.ViewOutcomeV2
import com.projectlethe.app.ui.theme.LetheAmber
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheRose
import com.projectlethe.app.ui.theme.LetheTeal
import com.projectlethe.app.ui.theme.LetheText

@Composable
fun ViewOutcomeCard(
    outcome: ViewOutcomeV2,
    modifier: Modifier = Modifier,
    onOpenExternal: (() -> Unit)? = null
) {
    val cleanupPending = !outcome.deletionConfirmed
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = LetheTeal.copy(alpha = 0.07f),
        shape = MaterialTheme.shapes.large,
        border = BorderStroke(1.dp, LetheTeal.copy(alpha = 0.38f))
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    StatusChip("View granted", LetheTeal, icon = Icons.Rounded.Visibility)
                    Text(
                        "${outcome.maxViews - outcome.viewsRemaining} of ${outcome.maxViews}",
                        style = MaterialTheme.typography.labelMedium,
                        color = LetheMuted
                    )
                }
                StatusChip(
                    if (cleanupPending) "Cleanup pending" else if (outcome.keyDestroyed) "Key destroyed" else "${outcome.viewsRemaining} left",
                    if (cleanupPending) LetheRose else if (outcome.keyDestroyed) LetheAmber else LetheBlue,
                    icon = Icons.Rounded.Lock
                )
            }
            Spacer(Modifier.height(12.dp))
            if (outcome.previewText != null) {
                MonoBlock(outcome.previewText, maxHeight = 300.dp)
            } else {
                Text(
                    "Decrypted copy ready · ${formatBytes(outcome.stats.plaintextBytes)}\n" +
                        "The file is held in app cache only for this viewing session and is deleted when you leave this package view, lock the vault, use the secondary PIN, clear the cache, or restart the app. An external viewer you open may copy it outside the app.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = LetheText
                )
            }
            Spacer(Modifier.height(10.dp))
            Text(
                "Recovered ${outcome.stats.plaintextBytes} B in ${outcome.stats.chunkCount} frame(s); policy, manifest digest, manifest MAC and every FSKE/GCM tag verified.",
                style = MaterialTheme.typography.bodySmall,
                color = LetheMuted
            )
            Spacer(Modifier.height(4.dp))
            Text(
                "Manifest MAC ${outcome.envelope.manifestMac.take(24)}… · session ${outcome.envelope.sessionId.joinToString("") { "%02x".format(it) }.take(16)}…",
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 11.sp),
                color = LetheMuted
            )
            if (cleanupPending) {
                Spacer(Modifier.height(10.dp))
                Surface(
                    color = LetheRose.copy(alpha = 0.1f),
                    shape = MaterialTheme.shapes.medium,
                    border = BorderStroke(1.dp, LetheRose.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        outcome.deletionError
                            ?: "Key deletion could not be confirmed; erasure is NOT complete. Retry cleanup before claiming the key was destroyed.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheText,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }
            if (onOpenExternal != null && outcome.openedFile != null) {
                Spacer(Modifier.height(10.dp))
                OutlinedButton(
                    onClick = onOpenExternal,
                    shape = MaterialTheme.shapes.medium,
                    border = BorderStroke(1.dp, LetheTeal.copy(alpha = 0.55f))
                ) {
                    Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(17.dp), tint = LetheTeal)
                    Spacer(Modifier.width(7.dp))
                    Text("Open decrypted copy", color = LetheTeal)
                }
            }
            Spacer(Modifier.height(10.dp))
            Text(
                "Erasure removes the package key, not plaintext you have already viewed or exported. This cache copy is cleared when the app process restarts, when you clear it in Settings, or when the package is deleted.",
                style = MaterialTheme.typography.bodySmall,
                color = LetheMuted,
                lineHeight = 17.sp
            )
        }
    }
}

@Composable
fun OpenDeniedCard(message: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = LetheAmber.copy(alpha = 0.08f),
        shape = MaterialTheme.shapes.large,
        border = BorderStroke(1.dp, LetheAmber.copy(alpha = 0.42f))
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Rounded.Block, contentDescription = null, tint = LetheAmber, modifier = Modifier.size(19.dp))
                Text("Access denied", style = MaterialTheme.typography.titleMedium, color = LetheAmber)
            }
            Spacer(Modifier.height(8.dp))
            Text(
                message,
                style = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace, fontSize = 14.sp, lineHeight = 21.sp, fontWeight = FontWeight.Medium),
                color = LetheText
            )
            Spacer(Modifier.height(8.dp))
            Text(
                "The package key is gone from the cooperating runtime: the in-memory buffer was zeroed, the wrapped slot was unlinked, and its per-package AndroidKeyStore wrapping key was deleted. The ciphertext remains only as noise.",
                style = MaterialTheme.typography.bodySmall,
                color = LetheMuted,
                lineHeight = 17.sp
            )
        }
    }
}

@Composable
fun OpenErrorCard(
    message: String,
    modifier: Modifier = Modifier,
    title: String = "Could not open package",
    note: String = "The gate failed closed. A view may have been consumed before a later failure; the slot remains authoritative."
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = LetheRose.copy(alpha = 0.08f),
        shape = MaterialTheme.shapes.large,
        border = BorderStroke(1.dp, LetheRose.copy(alpha = 0.4f))
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Rounded.ErrorOutline, contentDescription = null, tint = LetheRose, modifier = Modifier.size(19.dp))
                Text(title, style = MaterialTheme.typography.titleMedium, color = LetheRose)
            }
            Spacer(Modifier.height(8.dp))
            Text(message, style = MaterialTheme.typography.bodyMedium, color = LetheText)
            Spacer(Modifier.height(6.dp))
            Text(
                note,
                style = MaterialTheme.typography.bodySmall,
                color = LetheMuted
            )
        }
    }
}
