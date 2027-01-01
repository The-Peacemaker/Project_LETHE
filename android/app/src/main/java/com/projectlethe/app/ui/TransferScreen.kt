package com.projectlethe.app.ui

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Wifi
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.ui.theme.LetheAmber
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheOutline
import com.projectlethe.app.ui.theme.LetheRose
import com.projectlethe.app.ui.theme.LetheTeal
import com.projectlethe.app.ui.theme.LetheText
import java.util.Locale

private val TRANSFER_EXPIRY = listOf(
    "Never" to null,
    "1 hour" to 3_600L,
    "24 hours" to 86_400L,
    "7 days" to 604_800L
)
private val TRANSFER_NOT_BEFORE = listOf(
    "None" to null,
    "+1 min" to 60L,
    "+5 min" to 300L,
    "+30 min" to 1_800L
)
private val TRANSFER_VIEWS = listOf(1, 2, 3, 5)

@Composable
fun TransferScreen(
    ui: LetheUiState,
    viewModel: LetheViewModel,
    onOpenPackage: (String) -> Unit
) {
    val context = LocalContext.current
    val transfer = ui.transfer
    val ownRing = ui.ring

    var showNfc by remember { mutableStateOf(false) }
    var pickedLabel by remember { mutableStateOf("lethe-brief.txt") }
    var maxViews by rememberSaveable { mutableIntStateOf(1) }
    var expiryIndex by rememberSaveable { mutableIntStateOf(0) }
    var notBeforeIndex by rememberSaveable { mutableIntStateOf(0) }
    var note by rememberSaveable { mutableStateOf("One view, then the key is erased.") }
    var showAdvancedPolicy by rememberSaveable { mutableStateOf(false) }
    var extraLabel by rememberSaveable { mutableStateOf("") }
    var extraPub by rememberSaveable { mutableStateOf("") }
    var extraViews by rememberSaveable { mutableStateOf("1") }
    var extraExpiry by rememberSaveable { mutableStateOf("") }
    var pendingP2pAction by remember { mutableStateOf<(() -> Unit)?>(null) }

    val p2pPermissions = remember {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            arrayOf(Manifest.permission.NEARBY_WIFI_DEVICES)
        } else {
            arrayOf(
                Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.ACCESS_COARSE_LOCATION
            )
        }
    }
    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { result ->
        val action = pendingP2pAction
        pendingP2pAction = null
        if (p2pPermissions.all { result[it] == true }) {
            action?.invoke()
        } else {
            viewModel.reportTransferSetupError("Wi-Fi Direct permission denied — use Manual IP / hotspot instead")
        }
    }
    val withP2pPermission: (() -> Unit) -> Unit = { action ->
        if (p2pPermissions.all {
                ContextCompat.checkSelfPermission(context, it) == android.content.pm.PackageManager.PERMISSION_GRANTED
            }) {
            action()
        } else {
            pendingP2pAction = action
            permissionLauncher.launch(p2pPermissions)
        }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val info = queryFileInfo(context, uri)
            pickedLabel = info.name
            viewModel.setTransferSource(
                PayloadSource.Picked(uri, info.name, info.mimeType, info.size)
            )
        }
    }

    LaunchedEffect(Unit) {
        viewModel.setTransferSource(PayloadSource.Sample)
        viewModel.setTransferPolicy(maxViews, TRANSFER_EXPIRY[expiryIndex].second, TRANSFER_NOT_BEFORE[notBeforeIndex].second, note)
    }
    LaunchedEffect(maxViews, expiryIndex, notBeforeIndex, note) {
        viewModel.setTransferPolicy(maxViews, TRANSFER_EXPIRY[expiryIndex].second, TRANSFER_NOT_BEFORE[notBeforeIndex].second, note)
    }

    if (showNfc && ownRing != null) {
        NfcRingScreen(
            mode = NfcMode.READ_PEER,
            currentRing = ownRing,
            viewModel = viewModel,
            identity = ui.identity,
            onBack = { showNfc = false },
            onLog = viewModel::logNfcEvent,
            onPeerRead = { read, aotbc, _, _ ->
                val payload = read.teraPayload
                if (payload != null) {
                    viewModel.pinPeerRingV2(read.ring, payload, aotbc)
                    showNfc = false
                } else {
                    viewModel.logNfcEvent("ERROR", "NFC read returned no TERA payload; refusing to pin the peer ring")
                }
            }
        )
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "intro") {
            Column {
                SectionLabel("Two phones · two rings · one v2 flight")
                Spacer(Modifier.height(6.dp))
                Text("Real end-to-end transfer", style = MaterialTheme.typography.headlineMedium, color = LetheText)
                Spacer(Modifier.height(6.dp))
                Text(
                    "Each phone reads the OTHER phone's physical NTAG215 ring + TERA record over NFC first and measures AOTBC from the tap. That ring is pinned as the expected peer identity. The peer link carries the signed v2 Tap1/Tap2, the signed PCCP v2 envelope and the FSKE/AES-256-GCM ciphertext; the receiver stores the package under its own wrapped KeySlot and destroys it after its permitted views.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = LetheMuted
                )
            }
        }

        item(key = "role") {
            LetheCard {
                SectionLabel("1 · This phone's role")
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ChoiceChip("Send", transfer.role == LinkRole.SEND) {
                        if (!transfer.running) viewModel.setTransferRole(LinkRole.SEND)
                    }
                    ChoiceChip("Receive", transfer.role == LinkRole.RECEIVE) {
                        if (!transfer.running) viewModel.setTransferRole(LinkRole.RECEIVE)
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    if (transfer.role == LinkRole.SEND) "Sender (Alpha) initiates the signed Tap1 v2 and sends the sealed v2 flight."
                    else "Receiver (Bravo) answers Tap2 v2, pre-verifies every frame, then accepts the package into this phone's vault.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted
                )
            }
        }

        item(key = "peer-ring") {
            LetheCard {
                SectionLabel("2 · Pin the other phone's ring + TERA")
                Spacer(Modifier.height(8.dp))
                Text(
                    "Tap the OTHER phone's ring to the back of this phone. The ring image is checked against the pinned issuer, the TERA counter is verified against the last-seen counter for that ring (rollback/clone rejection), and the tap measures AOTBC. Names are labels only; the ring's device key is the identity.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted
                )
                Spacer(Modifier.height(10.dp))
                if (ownRing != null) {
                    Button(
                        onClick = { showNfc = true },
                        enabled = !transfer.running,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Icon(Icons.Rounded.Nfc, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Read the other phone's ring (NFC)")
                    }
                } else {
                    Text("This device has no ring loaded.", style = MaterialTheme.typography.bodySmall, color = LetheRose)
                }
                val pinned = transfer.peerRing
                if (pinned != null) {
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusChip("Peer ring pinned", LetheTeal)
                        transfer.peerTeraCounter?.let { StatusChip("TERA #$it", LetheBlue) }
                        transfer.aotbcScore?.let { score ->
                            StatusChip(
                                "AOTBC ${String.format(Locale.US, "%.3f", score)}",
                                if (score >= V2.AOTBC_MIN) LetheTeal else LetheAmber
                            )
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    InfoRow(label = "Peer device key", value = pinned.devicePub.toHex().take(32) + "…", mono = true, valueColor = LetheBlue)
                    InfoRow(label = "Issuer seal", value = "valid under pinned issuer", valueColor = LetheTeal)
                    transfer.peerTeraCounter?.let {
                        InfoRow(label = "TERA counter", value = it.toString(), mono = true, valueColor = LetheTeal)
                    }
                    val aotbc = transfer.peerAotbc
                    if (aotbc != null) {
                        val score = transfer.aotbcScore
                        InfoRow(
                            label = "AOTBC score",
                            value = score?.let { String.format(Locale.US, "%.3f", it) } ?: "invalid",
                            mono = true,
                            valueColor = if ((score ?: 0.0) >= V2.AOTBC_MIN) LetheTeal else LetheAmber
                        )
                        InfoRow(label = "tap_ms", value = String.format(Locale.US, "%.1f", aotbc.tapMs), mono = true)
                        InfoRow(label = "motion_var", value = String.format(Locale.US, "%.5f", aotbc.motionVar), mono = true)
                        InfoRow(label = "retries", value = aotbc.retries.toString(), mono = true)
                        InfoRow(label = "attestation", value = aotbc.attestation.toString(), mono = true, valueColor = if (aotbc.attestation) LetheTeal else LetheRose)
                        if (score != null && score < V2.AOTBC_MIN) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "Score is below the ${V2.AOTBC_MIN} admission gate — re-read the ring with a steady tap before starting a transfer.",
                                style = MaterialTheme.typography.bodySmall,
                                color = LetheAmber
                            )
                        }
                    } else {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "No measured AOTBC for this ring — re-read the other phone's ring over NFC before starting a transfer.",
                            style = MaterialTheme.typography.bodySmall,
                            color = LetheAmber
                        )
                    }
                }
            }
        }

        if (transfer.role == LinkRole.SEND) {
            item(key = "payload") {
                LetheCard {
                    SectionLabel("3 · Payload and v2 policy")
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ChoiceChip("Sample brief", pickedLabel == "lethe-brief.txt") {
                            pickedLabel = "lethe-brief.txt"
                            viewModel.setTransferSource(PayloadSource.Sample)
                        }
                        ChoiceChip("Choose a file", pickedLabel != "lethe-brief.txt") {
                            picker.launch(arrayOf("*/*"))
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(pickedLabel, style = MaterialTheme.typography.titleMedium, color = LetheText)
                    Spacer(Modifier.height(12.dp))
                    Text("Allowed views", style = MaterialTheme.typography.labelMedium, color = LetheMuted)
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TRANSFER_VIEWS.forEach { views ->
                            ChoiceChip(views.toString(), maxViews == views) { maxViews = views }
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Text("Expiry", style = MaterialTheme.typography.labelMedium, color = LetheMuted)
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TRANSFER_EXPIRY.forEachIndexed { index, option ->
                            ChoiceChip(option.first, expiryIndex == index) { expiryIndex = index }
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Text("Time-lock · Not before", style = MaterialTheme.typography.labelMedium, color = LetheMuted)
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TRANSFER_NOT_BEFORE.forEachIndexed { index, option ->
                            ChoiceChip(option.first, notBeforeIndex == index) { notBeforeIndex = index }
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "not_before is an absolute Unix timestamp computed as now + the selected delay and signed into the policy; decryption is denied before it.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = note,
                        onValueChange = { note = it.take(120) },
                        label = { Text("Policy note (signed in the envelope)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "The primary policy is bound to the pinned peer's device public key (recipient_pub) and signed in the PCCP v2 envelope with its policy_digest mixed into every frame AAD. It is enforced on the receiver after it accepts the package.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted
                    )
                    Spacer(Modifier.height(10.dp))
                    TextButton(onClick = { showAdvancedPolicy = !showAdvancedPolicy }) {
                        Text(
                            if (showAdvancedPolicy) "Hide additional recipient policies" else "Advanced: add additional recipient policies (multi-policy)",
                            color = LetheBlue
                        )
                    }
                    if (showAdvancedPolicy) {
                        Text(
                            "Additional policies target specific recipient device public keys (64 hex). Enforcement selects the first policy whose recipient_pub matches the viewer device key.",
                            style = MaterialTheme.typography.bodySmall,
                            color = LetheMuted
                        )
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = extraLabel,
                            onValueChange = { extraLabel = it.take(64) },
                            label = { Text("Recipient label (e.g. bravo)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            enabled = !transfer.running
                        )
                        Spacer(Modifier.height(6.dp))
                        OutlinedTextField(
                            value = extraPub,
                            onValueChange = { extraPub = it.trim().take(64) },
                            label = { Text("Recipient device public key (64 hex)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            enabled = !transfer.running
                        )
                        Spacer(Modifier.height(6.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = extraViews,
                                onValueChange = { extraViews = it.filter { c -> c.isDigit() }.take(3) },
                                label = { Text("Max views") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                                enabled = !transfer.running
                            )
                            OutlinedTextField(
                                value = extraExpiry,
                                onValueChange = { extraExpiry = it.filter { c -> c.isDigit() }.take(8) },
                                label = { Text("Expiry sec (opt.)") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                                enabled = !transfer.running
                            )
                        }
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = {
                                viewModel.addExtraPolicy(
                                    label = extraLabel,
                                    recipientPubHex = extraPub,
                                    maxViews = extraViews.toIntOrNull() ?: 1,
                                    expirySeconds = extraExpiry.toLongOrNull()
                                )
                                extraLabel = ""
                                extraPub = ""
                                extraViews = "1"
                                extraExpiry = ""
                            },
                            enabled = !transfer.running && extraPub.isNotBlank(),
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            border = BorderStroke(1.dp, LetheOutline)
                        ) { Text("Add additional recipient policy", color = LetheText) }
                        if (transfer.extraPolicies.isNotEmpty()) {
                            Spacer(Modifier.height(8.dp))
                            transfer.extraPolicies.forEachIndexed { index, policy ->
                                Surface(
                                    modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
                                    color = LetheBlue.copy(alpha = 0.08f),
                                    shape = RoundedCornerShape(12.dp),
                                    border = BorderStroke(1.dp, LetheBlue.copy(alpha = 0.35f))
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                "${policy.recipient} · ${policy.maxViews} view(s)" +
                                                    (policy.expiresAt?.let { " · expires ${formatTimestamp(it)}" } ?: ""),
                                                style = MaterialTheme.typography.bodySmall,
                                                color = LetheText
                                            )
                                            Text(
                                                shortHex(policy.recipientPub, 14, 6),
                                                style = MaterialTheme.typography.bodySmall.copy(
                                                    fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace
                                                ),
                                                color = LetheMuted
                                            )
                                        }
                                        TextButton(onClick = { viewModel.removeExtraPolicy(index) }) {
                                            Text("Remove", color = LetheRose)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        item(key = "link") {
            LetheCard {
                SectionLabel(if (transfer.role == LinkRole.SEND) "4 · Peer link" else "3 · Peer link")
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ChoiceChip(LinkMode.WIFI_DIRECT.label, transfer.mode == LinkMode.WIFI_DIRECT) {
                        if (!transfer.running) viewModel.setTransferMode(LinkMode.WIFI_DIRECT)
                    }
                    ChoiceChip("Manual IP / hotspot", transfer.mode == LinkMode.MANUAL_IP) {
                        if (!transfer.running) viewModel.setTransferMode(LinkMode.MANUAL_IP)
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(transfer.mode.hint, style = MaterialTheme.typography.bodySmall, color = LetheMuted)
                Spacer(Modifier.height(12.dp))

                if (transfer.mode == LinkMode.WIFI_DIRECT) {
                    Text(
                        "Host creates a Wi-Fi Direct group; the joiner discovers it and connects. Both phones must have Wi-Fi on. Location services must be on for peer discovery; Android 13+ asks for Nearby Wi-Fi Devices, Android 8–12 for fine location.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheAmber
                    )
                    transfer.p2pError?.let { p2pError ->
                        Spacer(Modifier.height(6.dp))
                        Text(p2pError, style = MaterialTheme.typography.bodySmall, color = LetheRose)
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { withP2pPermission { viewModel.startWifiHost() } },
                            enabled = !transfer.running,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            Icon(Icons.Rounded.Wifi, contentDescription = null, modifier = Modifier.size(17.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Host")
                        }
                        OutlinedButton(
                            onClick = { withP2pPermission { viewModel.discoverWifiPeers() } },
                            enabled = transfer.peerRing != null && !transfer.running,
                            modifier = Modifier.weight(1.35f),
                            shape = RoundedCornerShape(16.dp)
                        ) { Text("Find host phone") }
                    }
                    if (transfer.peers.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text("Nearby Wi-Fi Direct devices", style = MaterialTheme.typography.labelMedium, color = LetheMuted)
                        Spacer(Modifier.height(4.dp))
                        transfer.peers.forEach { peer ->
                            OutlinedButton(
                                onClick = { viewModel.connectWifiPeer(peer.deviceAddress) },
                                enabled = !transfer.running || transfer.groupOwnerAddress == null,
                                modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, LetheOutline)
                            ) {
                                Text("Connect to ${peer.deviceName.take(28)}", color = LetheText)
                            }
                        }
                    }
                    if (transfer.groupOwnerAddress != null) {
                        Spacer(Modifier.height(6.dp))
                        InfoRow(label = "Group owner", value = transfer.groupOwnerAddress ?: "?", mono = true)
                        InfoRow(label = "This phone is GO", value = if (transfer.isGroupOwner == true) "yes" else "no")
                    }
                } else {
                    Text(
                        "Put both phones on the same Wi-Fi or phone hotspot. The host shows its Wi-Fi IP address below; the joiner enters it. The fallback uses the same signed v2 tap protocol and FSKE/AES-256-GCM flight over plain TCP.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheAmber
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { viewModel.startManualHost() },
                            enabled = !transfer.running,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(16.dp)
                        ) { Text("Host: start listening") }
                        OutlinedButton(
                            onClick = { viewModel.joinManual() },
                            enabled = !transfer.running,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(16.dp)
                        ) { Text("Joiner: connect") }
                    }
                    Spacer(Modifier.height(10.dp))
                    if (transfer.localIps.isNotEmpty()) {
                        Text("This phone's local IP(s)", style = MaterialTheme.typography.labelMedium, color = LetheMuted)
                        transfer.localIps.forEach { ip ->
                            InfoRow(label = "IP", value = "$ip  (port ${transfer.port})", mono = true, valueColor = LetheBlue)
                        }
                        Spacer(Modifier.height(6.dp))
                    }
                    OutlinedTextField(
                        value = transfer.hostAddress,
                        onValueChange = { viewModel.setHostAddress(it) },
                        label = { Text("Host IP (joiner enters the host's IP)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !transfer.running
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = transfer.port,
                        onValueChange = { viewModel.setPort(it) },
                        label = { Text("Port") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !transfer.running
                    )
                }
            }
        }

        if (transfer.stage != TransferStage.IDLE || transfer.error != null) {
            item(key = "status") {
                LetheCard(
                    containerColor = when (transfer.stage) {
                        TransferStage.FAILED -> LetheRose.copy(alpha = 0.08f)
                        TransferStage.DONE -> LetheTeal.copy(alpha = 0.07f)
                        else -> com.projectlethe.app.ui.theme.LetheSurface
                    },
                    borderColor = when (transfer.stage) {
                        TransferStage.FAILED -> LetheRose.copy(alpha = 0.45f)
                        TransferStage.DONE -> LetheTeal.copy(alpha = 0.4f)
                        else -> LetheOutline.copy(alpha = 0.65f)
                    }
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        SectionLabel("Transfer status")
                        StatusChip(
                            transfer.stage.label,
                            when (transfer.stage) {
                                TransferStage.FAILED -> LetheRose
                                TransferStage.DONE -> LetheTeal
                                TransferStage.AWAITING_ACCEPT -> LetheAmber
                                else -> LetheBlue
                            }
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    if (transfer.running || transfer.accepting) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp, color = LetheTeal)
                        Spacer(Modifier.height(8.dp))
                    }
                    if (transfer.message.isNotBlank()) {
                        Text(transfer.message, style = MaterialTheme.typography.bodyMedium, color = LetheText)
                    }
                    if (transfer.progress.isNotBlank() && transfer.progress != transfer.message) {
                        Spacer(Modifier.height(4.dp))
                        Text(transfer.progress, style = MaterialTheme.typography.bodySmall, color = LetheMuted)
                    }
                    transfer.error?.let { error ->
                        Spacer(Modifier.height(6.dp))
                        Text(error, style = MaterialTheme.typography.bodySmall, color = LetheRose)
                    }
                    val sent = transfer.sentSummary
                    if (sent != null) {
                        Spacer(Modifier.height(10.dp))
                        InfoRow(label = "File", value = sent.displayName)
                        InfoRow(label = "Receiver", value = sent.receiverName)
                        InfoRow(label = "Ciphertext", value = "${formatBytes(sent.ciphertextBytes)} · ${sent.chunkCount} v2 frames")
                        InfoRow(label = "Original", value = formatBytes(sent.originalBytes))
                        InfoRow(label = "Policy", value = "${sent.maxViews} view(s) · recipient ${sent.recipient} · ${sent.policiesCount} total polic${if (sent.policiesCount == 1) "y" else "ies"}")
                        InfoRow(label = "Recipient pub", value = shortHex(sent.recipientPub, 14, 6), mono = true)
                        InfoRow(label = "Not before", value = formatNotBefore(sent.notBefore, System.currentTimeMillis() / 1000L))
                        InfoRow(label = "Expiry", value = formatExpiry(sent.expiresAt, System.currentTimeMillis() / 1000L))
                        InfoRow(label = "Transfer", value = "${sent.transferMs} ms")
                        InfoRow(label = "Manifest digest", value = shortHex(sent.manifestDigestHex, 20, 8), mono = true, valueColor = LetheBlue)
                        InfoRow(label = "Manifest MAC", value = shortHex(sent.manifestMacHex, 20, 8), mono = true, valueColor = LetheBlue)
                        InfoRow(label = "Session id", value = sent.sessionIdHex, mono = true)
                        Spacer(Modifier.height(6.dp))
                        Text(
                            "The receiver's v2 receipt-key MAC confirmed the flight arrived and its ciphertext digest/manifest matched. Vault acceptance is a separate receiver step and is not confirmed to this phone. This phone sent ciphertext only and kept no plaintext or session key.",
                            style = MaterialTheme.typography.bodySmall,
                            color = LetheMuted
                        )
                    }
                    val received = transfer.received
                    if (received != null) {
                        Spacer(Modifier.height(10.dp))
                        InfoRow(label = "File", value = received.displayName)
                        InfoRow(label = "Sender signed id", value = received.senderName)
                        InfoRow(label = "Sender / peer key", value = shortHex(received.senderDevicePubHex, 20, 8), mono = true, valueColor = LetheBlue)
                        InfoRow(label = "Ciphertext", value = "${formatBytes(received.ciphertextBytes)} · ${received.chunkCount} v2 frames")
                        InfoRow(label = "MIME (hint)", value = received.mimeType ?: "(not supplied)")
                        InfoRow(label = "Original (hint)", value = formatBytes(received.originalBytes))
                        InfoRow(label = "Manifest digest", value = shortHex(received.manifestDigestHex, 20, 8), mono = true, valueColor = LetheBlue)
                        InfoRow(label = "Manifest MAC", value = shortHex(received.manifestMacHex, 20, 8), mono = true, valueColor = LetheBlue)
                        InfoRow(label = "Session id", value = received.sessionIdHex, mono = true)
                        InfoRow(label = "Selected policy", value = "${received.maxViews} view(s) · recipient ${received.recipient} · ${received.policiesCount} total polic${if (received.policiesCount == 1) "y" else "ies"}")
                        InfoRow(label = "Recipient pub", value = shortHex(received.recipientPub, 14, 6), mono = true)
                        InfoRow(label = "Not before", value = formatNotBefore(received.notBefore, System.currentTimeMillis() / 1000L))
                        InfoRow(label = "Expiry", value = formatExpiry(received.expiresAt, System.currentTimeMillis() / 1000L))
                        InfoRow(label = "Destruction", value = received.destruction)
                        InfoRow(label = "Note", value = received.note.ifBlank { "(none)" })
                        InfoRow(label = "Transfer", value = "${received.transferMs} ms")
                        Spacer(Modifier.height(6.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            StatusChip("Pre-accept verified", LetheTeal)
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "Pre-accept verified: envelope signature + sender pin + manifest MAC + ciphertext digest + every GCM tag (discard-sink pass). MIME and original size are transport hints; filename comes from the signed envelope.",
                            style = MaterialTheme.typography.bodySmall,
                            color = LetheMuted
                        )
                        Spacer(Modifier.height(10.dp))
                        if (!received.accepted) {
                            Button(
                                onClick = { viewModel.acceptReceived() },
                                enabled = !transfer.accepting && !transfer.running,
                                modifier = Modifier.fillMaxWidth().height(48.dp),
                                shape = RoundedCornerShape(16.dp)
                            ) {
                                Text(if (transfer.accepting) "Accepting into vault…" else "Accept into this phone's vault")
                            }
                            Spacer(Modifier.height(6.dp))
                            Text(
                                "Nothing has been stored yet. Accepting writes the ciphertext into this phone's vault with its own wrapped KeySlot and wipes the staged receiver keys. It does not decrypt. Opening the package later grants a view and erases the local key after the last permitted view.",
                                style = MaterialTheme.typography.bodySmall,
                                color = LetheMuted
                            )
                        } else {
                            Button(
                                onClick = { onOpenPackage(received.packageId) },
                                modifier = Modifier.fillMaxWidth().height(48.dp),
                                shape = RoundedCornerShape(16.dp)
                            ) {
                                Text("Open received package in the vault")
                            }
                            Spacer(Modifier.height(6.dp))
                            Text(
                                "Viewing is enforced by this phone's vault: envelope signature, policy digest, recipient binding, time-lock, expiry, view budget, sender binding, manifest MAC, ciphertext digest and every GCM tag. The final permitted view destroys the wrapping key and unlinks the slot.",
                                style = MaterialTheme.typography.bodySmall,
                                color = LetheMuted
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (received != null && !received.accepted && !transfer.accepting) {
                            TextButton(onClick = { viewModel.discardReceived() }) {
                                Text("Discard received package", color = LetheRose)
                            }
                        }
                        if (transfer.running && !transfer.accepting) {
                            TextButton(onClick = { viewModel.cancelTransfer() }) {
                                Text("Cancel transfer", color = LetheRose)
                            }
                        }
                        if (!transfer.running && !transfer.accepting && transfer.stage == TransferStage.FAILED && received == null) {
                            TextButton(onClick = { viewModel.cancelTransfer() }) {
                                Text("Reset", color = LetheRose)
                            }
                        }
                        if (transfer.stage == TransferStage.DONE && transfer.sentSummary != null) {
                            TextButton(onClick = { viewModel.cancelTransfer() }) {
                                Text("Start another transfer", color = LetheTeal)
                            }
                        }
                        if (transfer.stage == TransferStage.DONE && received?.accepted == true) {
                            TextButton(onClick = { viewModel.cancelTransfer() }) {
                                Text("Start another transfer", color = LetheTeal)
                            }
                        }
                    }
                }
            }
        }

        item(key = "claim") {
            LetheCard(containerColor = com.projectlethe.app.ui.theme.LetheSurfaceHigh.copy(alpha = 0.42f)) {
                SectionLabel("Read this first")
                Spacer(Modifier.height(8.dp))
                Text(
                    "Real two-phone v2 transport: TCP over Wi-Fi Direct or a shared Wi-Fi/hotspot carries signed v2 taps, the signed PCCP v2 envelope and FSKE/AES-256-GCM frames. The peer pin is a physical NTAG215 ring + TERA read over NFC with a measured AOTBC admission score; there is no paste fallback in this product flow. The issuer is split: debug builds are factory-enabled with the documented test seed, release builds are verifier-only. This is a research prototype, not formally verified; device compromise, relay/distance attacks, side channels and coercion (beyond CoRDe's duress PIN + pre-designated decoy) are out of scope.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusChip("Real v2 socket flight", LetheTeal)
                    StatusChip("NFC ring + TERA + AOTBC", LetheBlue)
                }
            }
        }
    }
}
