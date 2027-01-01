package com.projectlethe.app.ui

import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.InsertDriveFile
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.data.PackageStatus
import com.projectlethe.app.data.PackageSummaryV2
import com.projectlethe.app.data.SlotState
import com.projectlethe.app.data.VaultStoreV2
import com.projectlethe.app.ui.theme.LetheAmber
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheOutline
import com.projectlethe.app.ui.theme.LetheRose
import com.projectlethe.app.ui.theme.LetheSurfaceHigh
import com.projectlethe.app.ui.theme.LetheTeal
import com.projectlethe.app.ui.theme.LetheText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

@Composable
fun fileIcon(mimeType: String?) = when {
    mimeType?.startsWith("image/") == true -> Icons.Rounded.Image
    mimeType?.startsWith("text/") == true || mimeType == "application/json" -> Icons.Rounded.Description
    else -> Icons.Rounded.InsertDriveFile
}

@Composable
fun PackageCard(
    summary: PackageSummaryV2,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val meta = summary.meta
    val color = statusColor(summary.status)
    val now = System.currentTimeMillis() / 1000L
    val policy = summary.envelope?.policy
    val shownMaxViews = policy?.maxViews ?: meta.maxViews
    val shownExpiry = policy?.expiresAt ?: meta.expiresAt
    val shownNotBefore = policy?.notBefore ?: meta.notBefore
    val policiesCount = 1 + (summary.envelope?.policies?.size ?: 0)
    LetheCard(onClick = onClick, modifier = modifier, contentPadding = PaddingValues(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(46.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(color.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(fileIcon(meta.mimeType), contentDescription = null, tint = color, modifier = Modifier.size(22.dp))
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    meta.displayName,
                    style = MaterialTheme.typography.titleMedium,
                    color = LetheText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    "${meta.senderName} → ${meta.receiverName} · ${formatBytes(meta.originalSize)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            StatusChip(summary.status.label, color)
        }
        Spacer(Modifier.height(9.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
            if (policiesCount > 1) StatusChip("$policiesCount policies", LetheBlue)
            if (shownNotBefore != null && now < shownNotBefore) StatusChip("Time-locked", LetheAmber)
            if (meta.keyDestroyed) StatusChip("Key destroyed", LetheAmber)
        }
        Spacer(Modifier.height(9.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "$shownMaxViews view${if (shownMaxViews == 1) "" else "s"} · " +
                    "${if (summary.slot.state == SlotState.AVAILABLE) summary.slot.views else meta.viewsGranted} consumed · ${expirySummary(shownExpiry, now)}",
                style = MaterialTheme.typography.bodySmall,
                color = LetheMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Text(
                formatTimestamp(meta.createdAt).substringBefore(" ·"),
                style = MaterialTheme.typography.labelMedium,
                color = LetheMuted
            )
        }
    }
}

@Composable
fun VaultScreen(
    ui: LetheUiState,
    viewModel: LetheViewModel,
    onOpenPackage: (String) -> Unit,
    onStartTransfer: () -> Unit
) {
    val locked = ui.coRdeEnabled && (ui.vaultLocked || !ui.vaultUnlocked)
    if (locked) {
        VaultLockedGate(viewModel = viewModel)
        return
    }

    var confirmClear by remember { mutableStateOf(false) }
    val visible = ui.visiblePackages
    val totalBytes = visible.sumOf { it.meta.ciphertextSize }
    LazyColumn(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "vault-head") {
            Column {
                SectionLabel("On-device vault · v2")
                Spacer(Modifier.height(5.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.Bottom
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Sealed packages", style = MaterialTheme.typography.headlineMedium, color = LetheText)
                        Spacer(Modifier.height(3.dp))
                        Text(
                            "${visible.size} package(s) · ${formatBytes(totalBytes)} of ciphertext retained",
                            style = MaterialTheme.typography.bodySmall,
                            color = LetheMuted
                        )
                    }
                    if (visible.isNotEmpty()) {
                        TextButton(onClick = { confirmClear = true }) {
                            Text("Clear all", color = LetheRose)
                        }
                    }
                }
                if (ui.coRdeEnabled) {
                    Spacer(Modifier.height(4.dp))
                    TextButton(onClick = { viewModel.lockVault() }) {
                        Text("Lock vault", color = LetheAmber)
                    }
                }
            }
        }

        if (visible.isEmpty()) {
            item(key = "empty") {
                LetheCard(contentPadding = PaddingValues(24.dp)) {
                    Box(
                        modifier = Modifier
                            .size(56.dp)
                            .clip(RoundedCornerShape(18.dp))
                            .background(LetheTeal.copy(alpha = 0.1f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(Icons.Rounded.Lock, contentDescription = null, tint = LetheTeal, modifier = Modifier.size(26.dp))
                    }
                    Spacer(Modifier.height(16.dp))
                    Text("The vault is empty", style = MaterialTheme.typography.titleLarge, color = LetheText)
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Start a two-phone transfer to send a file, or receive a v2 package from the other phone. Only ciphertext, its signed PCCP v2 envelope and a wrapped key slot are stored here.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = LetheMuted
                    )
                    Spacer(Modifier.height(16.dp))
                    Button(onClick = onStartTransfer, shape = MaterialTheme.shapes.medium) {
                        Icon(Icons.Rounded.Visibility, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Go to two-phone transfer")
                    }
                }
            }
        } else {
            items(visible, key = { it.meta.id }) { summary ->
                PackageCard(summary = summary, onClick = { onOpenPackage(summary.meta.id) })
            }
            item(key = "vault-foot") {
                Text(
                    "Views are enforced by a per-package wrapped key slot. After the last permitted view, its AndroidKeyStore wrapping key is deleted and the slot file is unlinked; ciphertext stays as noise.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
            }
        }
    }

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            containerColor = LetheSurfaceHigh,
            title = { Text("Clear the vault?", color = LetheText) },
            text = {
                Text(
                    "This deletes every package's ciphertext, signed envelope, wrapped key slot and Keystore wrapping key. It cannot be undone.",
                    color = LetheMuted
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmClear = false
                    viewModel.clearAllPackages()
                }) { Text("Clear all", color = LetheRose) }
            },
            dismissButton = {
                TextButton(onClick = { confirmClear = false }) { Text("Cancel", color = LetheText) }
            }
        )
    }
}

@Composable
private fun VaultLockedGate(viewModel: LetheViewModel) {
    var pin by remember { mutableStateOf("") }
    LazyColumn(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "gate-head") {
            Column {
                SectionLabel("On-device vault · locked")
                Spacer(Modifier.height(5.dp))
                Text("Vault locked", style = MaterialTheme.typography.headlineMedium, color = LetheText)
                Spacer(Modifier.height(6.dp))
                Text(
                    "This vault is locked. Enter your PIN to unlock. The PIN is checked against PBKDF2 verifiers stored in app-private storage; plaintext PINs are never stored.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = LetheMuted
                )
            }
        }
        item(key = "gate-card") {
            LetheCard {
                OutlinedTextField(
                    value = pin,
                    onValueChange = { pin = it.take(64) },
                    label = { Text("Enter PIN to unlock vault") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = {
                        viewModel.unlockVault(pin)
                        pin = ""
                    },
                    enabled = pin.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Unlock")
                }
            }
        }
    }
}

@Composable
fun PackageDetailScreen(
    ui: LetheUiState,
    packageId: String,
    viewModel: LetheViewModel,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val locked = ui.coRdeEnabled && (ui.vaultLocked || !ui.vaultUnlocked)
    val summary = ui.visiblePackages.firstOrNull { it.meta.id == packageId }
    if (locked || summary == null) {
        LazyColumn(
            modifier = Modifier.fillMaxWidth(),
            contentPadding = PaddingValues(24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                Text(if (locked) "Vault locked" else "Package not found", style = MaterialTheme.typography.headlineSmall, color = LetheText)
                Spacer(Modifier.height(6.dp))
                Text(
                    if (locked) "Unlock the vault in the Vault tab before opening a package."
                    else "It may have been deleted or cleared from the vault.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = LetheMuted
                )
                Spacer(Modifier.height(14.dp))
                OutlinedButton(onClick = onBack, shape = MaterialTheme.shapes.medium) { Text("Back to vault", color = LetheText) }
            }
        }
        return
    }
    val meta = summary.meta
    val now = System.currentTimeMillis() / 1000L
    val envelope = summary.envelope
    val open = ui.open?.takeIf { it.packageId == packageId }
    var showEnvelope by rememberSaveable(packageId) { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    val cipherHead by produceState(initialValue = "", packageId) {
        value = withContext(Dispatchers.IO) { ciphertextHead(context, packageId) }
    }

    val sigValid = envelope?.verifySignature() == true
    val peerOk = envelope != null && runCatching {
        envelope.senderPub.contentEquals(meta.senderDevicePubHex.hexToBytes())
    }.getOrDefault(false)
    val integrityOk = envelope?.checkIntegrityHash(meta.manifestHex) == true
    val sessionOk = envelope != null && runCatching {
        meta.sessionIdHex.hexToBytes().contentEquals(envelope.sessionId)
    }.getOrDefault(false)
    val manifestMacOk = envelope != null && meta.manifestMacHex.equals(envelope.manifestMac, ignoreCase = true)
    val policyDigestOk = envelope != null && runCatching {
        PccpV2.policyDigest(envelope.policy, envelope.policies).toHex() == envelope.policyDigest.toHex()
    }.getOrDefault(false)

    val slot = summary.slot
    val slotState = slot.state
    val live = slotState == SlotState.AVAILABLE && slot.live
    val viewsConsumed = if (slotState == SlotState.AVAILABLE) slot.views else meta.viewsGranted
    val policy = envelope?.policy
    val effectiveExpiry = policy?.expiresAt ?: meta.expiresAt
    val effectiveNotBefore = policy?.notBefore ?: meta.notBefore
    val effectiveRecipient = policy?.recipient ?: meta.recipient
    val effectiveRecipientPub = policy?.recipientPub ?: meta.recipientPub
    val effectiveDestruction = policy?.destruction ?: meta.destruction
    val effectiveNote = policy?.note ?: meta.note
    val effectiveMaxViews = policy?.maxViews ?: meta.maxViews
    val policiesCount = 1 + (envelope?.policies?.size ?: 0)
    val additionalPolicies = envelope?.policies ?: emptyList()
    val timeLockedNow = effectiveNotBefore != null && now < effectiveNotBefore

    LazyColumn(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "header") {
            LetheCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(52.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(statusColor(summary.status).copy(alpha = 0.12f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(fileIcon(meta.mimeType), contentDescription = null, tint = statusColor(summary.status), modifier = Modifier.size(25.dp))
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(meta.displayName, style = MaterialTheme.typography.titleLarge, color = LetheText)
                        Spacer(Modifier.height(2.dp))
                        Text(
                            "${meta.mimeType ?: "application/octet-stream"} · ${formatBytes(meta.originalSize)}",
                            style = MaterialTheme.typography.bodySmall,
                            color = LetheMuted
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    StatusChip(summary.status.label, statusColor(summary.status))
                    if (timeLockedNow) StatusChip("Time-locked", LetheAmber)
                }
                Spacer(Modifier.height(10.dp))
                InfoRow("Sender → recipient", "${meta.senderName} → ${meta.receiverName}")
                InfoRow("Sealed", formatTimestamp(meta.createdAt))
                InfoRow("Last viewed", meta.lastViewedAt?.let { formatTimestamp(it) } ?: "Never")
                InfoRow("Ciphertext", "${formatBytes(meta.ciphertextSize)} in ${meta.chunkCount} v2 frame(s)")
                InfoRow("Manifest digest", shortHex(meta.manifestHex, 16, 8), mono = true, valueColor = LetheBlue)
                InfoRow("Manifest MAC", shortHex(meta.manifestMacHex, 16, 8), mono = true, valueColor = LetheBlue)
                InfoRow("Session id", meta.sessionIdHex, mono = true)
                InfoRow("Handshake peer", shortHex(meta.senderDevicePubHex, 14, 6), mono = true)
                InfoRow("Recipient pub", shortHex(effectiveRecipientPub, 14, 6), mono = true)
            }
        }

        item(key = "policy") {
            LetheCard {
                SectionLabel("Signed access contract · PCCP v2")
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusChip(if (sigValid) "Envelope signature ✓" else "Envelope signature ✗", if (sigValid) LetheTeal else LetheRose)
                    StatusChip(if (peerOk) "Peer-bound ✓" else "Peer mismatch ✗", if (peerOk) LetheTeal else LetheRose)
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusChip(if (integrityOk) "Signed digest = manifest ✓" else "Integrity mismatch ✗", if (integrityOk) LetheTeal else LetheRose)
                    StatusChip(if (sessionOk) "Session-bound ✓" else "Session mismatch ✗", if (sessionOk) LetheTeal else LetheRose)
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusChip(if (manifestMacOk) "Manifest MAC ✓" else "Manifest MAC ✗", if (manifestMacOk) LetheTeal else LetheRose)
                    StatusChip(if (policyDigestOk) "Policy digest ✓" else "Policy digest ✗", if (policyDigestOk) LetheTeal else LetheRose)
                }
                Spacer(Modifier.height(12.dp))
                InfoRow("Max views", effectiveMaxViews.toString())
                InfoRow("Recipient", effectiveRecipient)
                InfoRow("Recipient pub", effectiveRecipientPub, mono = true)
                InfoRow("Not before", formatNotBefore(effectiveNotBefore, now))
                InfoRow(
                    "Time-lock state",
                    timeLockSummary(effectiveNotBefore, now),
                    valueColor = if (timeLockedNow) LetheAmber else LetheTeal
                )
                InfoRow(
                    "Expiry",
                    if (effectiveExpiry == null) "No expiry"
                    else formatExpiry(effectiveExpiry, now) + " · " + expirySummary(effectiveExpiry, now)
                )
                InfoRow("Destruction", effectiveDestruction)
                InfoRow("Note", effectiveNote.ifBlank { "—" })
                InfoRow("Policies", "$policiesCount total (1 primary + ${additionalPolicies.size} additional)")
                if (additionalPolicies.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text("Additional recipient policies", style = MaterialTheme.typography.labelMedium, color = LetheMuted)
                    Spacer(Modifier.height(4.dp))
                    additionalPolicies.forEachIndexed { index, p ->
                        Surface(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
                            color = LetheBlue.copy(alpha = 0.08f),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, LetheBlue.copy(alpha = 0.35f))
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Text(
                                    "#${index + 2} · recipient ${p.recipient} · ${p.maxViews} view(s)",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = LetheText
                                )
                                Text(
                                    "recipient_pub ${shortHex(p.recipientPub, 16, 8)} · not_before ${p.notBefore ?: "null"} · expires ${p.expiresAt ?: "null"}",
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 11.sp),
                                    color = LetheMuted
                                )
                            }
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "Enforcement assumes a cooperating viewer runtime. The Android integration pins envelope.sender_pub to the device key authenticated in Tap1/Tap2, checks the signed policy_digest against the policy set (also bound into every frame AAD), and verifies the signed digest and manifest MAC before decrypting.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
            }
        }

        item(key = "destruction") {
            LetheCard {
                SectionLabel("Cryptographic destruction · KeySlot")
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusChip(
                        when {
                            slotState == SlotState.ERROR -> "Slot state unavailable"
                            live -> "Wrapped key slot armed"
                            else -> "Key destroyed"
                        },
                        when {
                            slotState == SlotState.ERROR -> LetheRose
                            live -> LetheTeal
                            else -> LetheAmber
                        },
                        icon = Icons.Rounded.Lock
                    )
                }
                Spacer(Modifier.height(10.dp))
                InfoRow("Views", "$viewsConsumed of $effectiveMaxViews consumed")
                InfoRow(
                    "Slot",
                    when {
                        slotState == SlotState.ERROR -> "Could not inspect slot: ${slot.error ?: "unknown error"}"
                        live -> "${slot.viewsRemaining} remaining · wrapped under a per-package AndroidKeyStore AES-256-GCM key (security level not exposed by public API)"
                        else -> "Wrapping-key deletion confirmed by absence check; slot file unlinked; in-memory key wiped"
                    }
                )
                InfoRow("Wrapped slot id", shortHex(packageId, 14, 6), mono = true)
                Spacer(Modifier.height(10.dp))

                if (open != null) {
                    when {
                        open.loading -> Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.padding(vertical = 8.dp)
                        ) {
                            CircularProgressIndicator(modifier = Modifier.size(20.dp), color = LetheTeal, strokeWidth = 2.dp)
                            Text("Enforcing v2 policy, opening the slot and verifying manifest MAC + every FSKE/GCM frame…", style = MaterialTheme.typography.bodySmall, color = LetheMuted)
                        }
                        open.outcome != null -> ViewOutcomeCard(
                            outcome = open.outcome,
                            onOpenExternal = {
                                val path = open.outcome.openedFile
                                if (path == null || !openDecryptedWith(context, path, meta.mimeType)) {
                                    Toast.makeText(context, "No app can open this decrypted copy", Toast.LENGTH_LONG).show()
                                }
                            }
                        )
                        open.deniedMessage != null -> OpenDeniedCard(open.deniedMessage)
                        open.error != null -> OpenErrorCard(open.error)
                    }
                    Spacer(Modifier.height(12.dp))
                }

                val buttonLabel = when {
                    live && (slot.viewsRemaining) == 0L -> "Retry key cleanup"
                    live && timeLockedNow -> "Attempt access (time-locked)"
                    live -> {
                        val left = slot.viewsRemaining
                        if (viewsConsumed > 0) "Take next view ($left left)" else "Take the permitted view ($left left)"
                    }
                    slotState == SlotState.ERROR -> "Attempt access (slot unavailable)"
                    summary.status == PackageStatus.EXPIRED -> "Attempt access (expired)"
                    summary.status == PackageStatus.TAMPERED || summary.status == PackageStatus.ERROR -> "Attempt access"
                    open?.deniedMessage != null -> "Attempt access again"
                    else -> "Attempt access (key destroyed)"
                }
                Button(
                    onClick = { viewModel.attemptView(packageId) },
                    enabled = open?.loading != true,
                    modifier = Modifier.fillMaxWidth().height(50.dp),
                    shape = MaterialTheme.shapes.medium
                ) {
                    Icon(if (live) Icons.Rounded.Visibility else Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(19.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(buttonLabel)
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "A view is consumed before decryption; if a later frame fails, the view stays consumed. On the final permitted view the app eagerly destroys the slot. Expired or spent slots are also cleaned up whenever the vault is listed.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
            }
        }

        if (cipherHead.isNotEmpty()) {
            item(key = "cipher") {
                LetheCard {
                    SectionLabel("Ciphertext remains")
                    Spacer(Modifier.height(8.dp))
                    MonoBlock("${VaultStoreV2.PAYLOAD_FILE} · first ${cipherHead.length / 2} bytes\n${cipherHead.chunked(64).joinToString("\n")}", textColor = LetheBlue)
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "After the key is destroyed this blob is still on disk. It is AES-256-GCM ciphertext sealed with per-chunk FSKE keys; there is no recoverable package key in the cooperating runtime.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        lineHeight = 18.sp
                    )
                }
            }
        }

        item(key = "envelope") {
            LetheCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    SectionLabel("Signed PCCP v2 envelope")
                    TextButton(onClick = { showEnvelope = !showEnvelope }) {
                        Text(if (showEnvelope) "Hide JSON" else "Show JSON", color = LetheTeal)
                    }
                }
                if (showEnvelope) {
                    val pretty = envelope?.let {
                        runCatching { org.json.JSONObject(it.toJson()).toString(2) }.getOrElse { _ -> it.toJson() }
                    }
                    MonoBlock(pretty ?: "Envelope is missing or unreadable.", textColor = LetheText)
                } else {
                    Text(
                        "Filename ${meta.encryptedFilename} · signature ${envelope?.signature?.take(24) ?: "missing"}…\nThe full envelope is stored beside the ciphertext and re-verified on every open.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        lineHeight = 18.sp
                    )
                }
            }
        }

        item(key = "delete") {
            OutlinedButton(
                onClick = { confirmDelete = true },
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = MaterialTheme.shapes.medium,
                border = BorderStroke(1.dp, LetheRose.copy(alpha = 0.5f))
            ) {
                Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = LetheRose, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(7.dp))
                Text("Delete package", color = LetheRose)
            }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            containerColor = LetheSurfaceHigh,
            title = { Text("Delete this package?", color = LetheText) },
            text = {
                Text(
                    "This removes the ciphertext, signed envelope, wrapped key slot and its Keystore wrapping key, plus any decrypted cache copy.",
                    color = LetheMuted
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = false
                    viewModel.deletePackage(packageId)
                    onBack()
                }) { Text("Delete", color = LetheRose) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) { Text("Cancel", color = LetheText) }
            }
        )
    }
}

private fun ciphertextHead(context: Context, packageId: String): String {
    val file = File(context.noBackupFilesDir, "packages/$packageId/${VaultStoreV2.PAYLOAD_FILE}")
    if (!file.isFile) return ""
    return try {
        val buffer = ByteArray(96)
        val read = file.inputStream().use { it.read(buffer) }
        if (read <= 0) "" else buffer.copyOf(read).joinToString("") { "%02x".format(it) }
    } catch (_: Exception) {
        ""
    }
}
