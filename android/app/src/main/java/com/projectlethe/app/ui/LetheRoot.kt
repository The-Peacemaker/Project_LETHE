package com.projectlethe.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.viewmodel.compose.viewModel
import com.projectlethe.app.data.BiometricGate
import com.projectlethe.app.data.DeviceIdentity
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.ui.theme.LetheBg
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheOutline
import com.projectlethe.app.ui.theme.LetheRose
import com.projectlethe.app.ui.theme.LetheSurfaceHigh
import com.projectlethe.app.ui.theme.LetheTeal
import com.projectlethe.app.ui.theme.LetheText

private const val ROUTE_HOME = "home"
private const val ROUTE_VAULT = "vault"
private const val ROUTE_DEVICE = "device"
private const val ROUTE_DEV = "dev"
private const val ROUTE_TRANSFER = "transfer"
private const val ROUTE_PACKAGE = "package"
private const val ROUTE_SETTINGS = "settings"

private data class TabSpec(val route: String, val label: String, val icon: ImageVector)

private val TABS = listOf(
    TabSpec(ROUTE_HOME, "Home", Icons.Rounded.Home),
    TabSpec(ROUTE_VAULT, "Vault", Icons.Rounded.Inventory2),
    TabSpec(ROUTE_DEVICE, "Device", Icons.Rounded.Fingerprint),
    TabSpec(ROUTE_DEV, "Developer", Icons.Rounded.BugReport)
)

@Composable
fun LetheRoot(viewModel: LetheViewModel = viewModel()) {
    val ui by viewModel.ui.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }
    var route by rememberSaveable { mutableStateOf(ROUTE_HOME) }
    var packageId by rememberSaveable { mutableStateOf<String?>(null) }

    // D-BIO: bind the current FragmentActivity to the ViewModel's signing gate.
    val context = LocalContext.current
    val activity = context.findActivity() as? FragmentActivity
    DisposableEffect(activity) {
        viewModel.setBiometricAuthenticator(
            if (activity != null) {
                { title, subtitle -> BiometricGate.requireUserAuth(activity, title, subtitle) }
            } else {
                null
            }
        )
        onDispose { viewModel.setBiometricAuthenticator(null) }
    }

    val locked = ui.coRdeEnabled && ui.vaultLocked
    LaunchedEffect(route, ui.devEnabled, locked, packageId) {
        if (route == ROUTE_DEV && (!ui.devEnabled || locked)) route = ROUTE_HOME
        if (route == ROUTE_PACKAGE && (packageId == null || locked)) route = ROUTE_VAULT
    }
    // After a secondary-PIN unlock the reserved package was auto-decrypted;
    // show its ordinary package view (no special vault labels).
    LaunchedEffect(route, ui.coRdeEnabled, ui.vaultUnlocked, ui.vaultDuress, ui.open?.packageId) {
        if (route == ROUTE_VAULT && ui.coRdeEnabled && ui.vaultUnlocked && ui.vaultDuress) {
            val id = ui.open?.packageId
            if (!id.isNullOrBlank()) {
                packageId = id
                route = ROUTE_PACKAGE
            }
        }
    }

    val notice = ui.notice
    LaunchedEffect(notice?.id) {
        if (notice != null) {
            snackbarHostState.showSnackbar(
                message = notice.text,
                duration = if (notice.isError) SnackbarDuration.Long else SnackbarDuration.Short
            )
            viewModel.clearNotice()
        }
    }

    BackHandler(enabled = route != ROUTE_HOME) {
        if (route == ROUTE_PACKAGE) viewModel.clearOpenResult()
        route = when (route) {
            ROUTE_PACKAGE -> ROUTE_VAULT
            ROUTE_TRANSFER, ROUTE_SETTINGS -> ROUTE_HOME
            else -> ROUTE_HOME
        }
    }

    Box(modifier = Modifier.fillMaxSize().background(LetheBg)) {
        val fatalError = ui.fatalError
        val effectiveDevEnabled = ui.devEnabled && !locked
        when {
            ui.loading && ui.identity == null -> LoadingScreen()
            fatalError != null && (ui.identity == null || ui.ring == null) -> FatalScreen(
                message = fatalError,
                identity = ui.identity,
                factoryMode = PocIssuer.factoryMode,
                onRetry = { viewModel.retryLoad() },
                onRepairRing = { viewModel.repairRingFromFatal() },
                onImportRing = { text -> viewModel.importRing(text) },
                onReset = { viewModel.resetIdentityFromFatal() }
            )
            else -> {
                val title = when (route) {
                    ROUTE_VAULT -> "Vault"
                    ROUTE_DEVICE -> "Device & ring"
                    ROUTE_DEV -> "Developer"
                    ROUTE_TRANSFER -> "Two-phone transfer"
                    ROUTE_PACKAGE -> "Package"
                    ROUTE_SETTINGS -> "Settings"
                    else -> ""
                }
                val subtitle = when (route) {
                    ROUTE_TRANSFER -> "Real ring + TERA pin · AOTBC telemetry · v2 peer link"
                    ROUTE_PACKAGE -> ui.visiblePackages.firstOrNull { it.meta.id == packageId }?.meta?.displayName
                    ROUTE_SETTINGS -> "About this v2 proof"
                    ROUTE_VAULT -> "Ciphertext, PCCP v2 policy, wrapped slots"
                    ROUTE_DEVICE -> "Keystore identity · NTAG215 ring + TERA"
                    else -> null
                }
                val nested = route == ROUTE_TRANSFER || route == ROUTE_PACKAGE || route == ROUTE_SETTINGS
                Scaffold(
                    containerColor = LetheBg,
                    topBar = {
                        LetheTopBar(
                            route = route,
                            title = title,
                            subtitle = subtitle,
                            nested = nested,
                            devEnabled = effectiveDevEnabled,
                            onBack = {
                                if (route == ROUTE_PACKAGE) viewModel.clearOpenResult()
                                route = when (route) {
                                    ROUTE_PACKAGE -> ROUTE_VAULT
                                    else -> ROUTE_HOME
                                }
                            },
                            onSettings = { route = ROUTE_SETTINGS }
                        )
                    },
                    bottomBar = {
                        if (!nested) {
                            LetheBottomBar(
                                route = route,
                                devEnabled = effectiveDevEnabled,
                                onSelect = { selected -> route = selected }
                            )
                        }
                    },
                    snackbarHost = {
                        SnackbarHost(snackbarHostState) { data ->
                            Snackbar(
                                snackbarData = data,
                                containerColor = LetheSurfaceHigh,
                                contentColor = LetheText,
                                shape = RoundedCornerShape(16.dp),
                                actionColor = LetheTeal
                            )
                        }
                    }
                ) { padding ->
                    Box(modifier = Modifier.fillMaxSize().padding(padding)) {
                        when (route) {
                            ROUTE_HOME -> HomeScreen(
                                ui = ui,
                                onStartTransfer = { role ->
                                    viewModel.setTransferRole(role)
                                    route = ROUTE_TRANSFER
                                },
                                onOpenVault = { route = ROUTE_VAULT },
                                onOpenPackage = { id ->
                                    packageId = id
                                    route = ROUTE_PACKAGE
                                },
                                onOpenDevice = { route = ROUTE_DEVICE }
                            )
                            ROUTE_TRANSFER -> TransferScreen(
                                ui = ui,
                                viewModel = viewModel,
                                onOpenPackage = { id ->
                                    packageId = id
                                    route = ROUTE_PACKAGE
                                }
                            )
                            ROUTE_VAULT -> VaultScreen(
                                ui = ui,
                                viewModel = viewModel,
                                onOpenPackage = { id ->
                                    packageId = id
                                    route = ROUTE_PACKAGE
                                },
                                onStartTransfer = { route = ROUTE_TRANSFER }
                            )
                            ROUTE_PACKAGE -> {
                                val id = packageId
                                if (id != null) {
                                    PackageDetailScreen(
                                        ui = ui,
                                        packageId = id,
                                        viewModel = viewModel,
                                        onBack = {
                                            viewModel.clearOpenResult()
                                            route = ROUTE_VAULT
                                        }
                                    )
                                }
                            }
                            ROUTE_DEVICE -> DeviceScreen(ui = ui, viewModel = viewModel)
                            ROUTE_DEV -> DevScreen(ui = ui, viewModel = viewModel)
                            ROUTE_SETTINGS -> SettingsScreen(ui = ui, viewModel = viewModel)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LetheTopBar(
    route: String,
    title: String,
    subtitle: String?,
    nested: Boolean,
    devEnabled: Boolean,
    onBack: () -> Unit,
    onSettings: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (nested) {
            IconButton(onClick = onBack) {
                Icon(Icons.Rounded.ArrowBack, contentDescription = "Back", tint = LetheText)
            }
        }
        if (route == ROUTE_HOME) {
            RingMark(size = 32.dp)
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "LETHE",
                        style = MaterialTheme.typography.titleLarge.copy(
                            fontFamily = FontFamily.Serif,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 3.5.sp,
                            fontSize = 21.sp
                        ),
                        color = LetheText
                    )
                    if (devEnabled) {
                        Spacer(Modifier.width(8.dp))
                        StatusChip("DEV", LetheTeal)
                    }
                }
                Text(
                    "A proof of forgetting",
                    style = MaterialTheme.typography.labelMedium,
                    color = LetheMuted
                )
            }
        } else {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    title,
                    style = if (nested) MaterialTheme.typography.titleLarge else MaterialTheme.typography.headlineSmall,
                    color = LetheText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (!subtitle.isNullOrBlank()) {
                    Text(
                        subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
        if (route != ROUTE_SETTINGS) {
            IconButton(onClick = onSettings) {
                Icon(Icons.Rounded.Settings, contentDescription = "Settings", tint = LetheMuted)
            }
        }
    }
}

@Composable
private fun LetheBottomBar(route: String, devEnabled: Boolean, onSelect: (String) -> Unit) {
    Surface(
        color = LetheSurfaceHigh,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
        border = BorderStroke(1.dp, LetheOutline.copy(alpha = 0.5f)),
        tonalElevation = 0.dp
    ) {
        NavigationBar(containerColor = Color.Transparent, tonalElevation = 0.dp) {
            TABS.filter { it.route != ROUTE_DEV || devEnabled }.forEach { tab ->
                val selected = route == tab.route
                NavigationBarItem(
                    selected = selected,
                    onClick = { onSelect(tab.route) },
                    icon = { Icon(tab.icon, contentDescription = tab.label, modifier = Modifier.size(22.dp)) },
                    label = {
                        Text(
                            tab.label,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium
                        )
                    },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = LetheTeal,
                        selectedTextColor = LetheTeal,
                        indicatorColor = LetheTeal.copy(alpha = 0.14f),
                        unselectedIconColor = LetheMuted,
                        unselectedTextColor = LetheMuted
                    )
                )
            }
        }
    }
}

@Composable
private fun LoadingScreen() {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        RingMark(size = 154.dp)
        Spacer(Modifier.height(24.dp))
        Text(
            "LETHE",
            style = MaterialTheme.typography.titleLarge.copy(
                fontFamily = FontFamily.Serif,
                letterSpacing = 5.sp,
                fontWeight = FontWeight.Bold
            ),
            color = LetheText
        )
        Spacer(Modifier.height(8.dp))
        Text(
            "Provisioning the Keystore identity and opening the vault…",
            style = MaterialTheme.typography.bodyMedium,
            color = LetheMuted
        )
        Spacer(Modifier.height(22.dp))
        CircularProgressIndicator(color = LetheTeal, strokeWidth = 3.dp)
    }
}

@Composable
private fun FatalScreen(
    message: String,
    identity: DeviceIdentity?,
    factoryMode: Boolean,
    onRetry: () -> Unit,
    onRepairRing: () -> Unit,
    onImportRing: (String) -> Unit,
    onReset: () -> Unit
) {
    val context = LocalContext.current
    var confirmReset by rememberSaveable { mutableStateOf(false) }
    var confirmRepair by rememberSaveable { mutableStateOf(false) }
    var importText by rememberSaveable { mutableStateOf("") }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(28.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        RingMark(size = 110.dp)
        Spacer(Modifier.height(22.dp))
        Text("The vault could not open", style = MaterialTheme.typography.headlineSmall, color = LetheText)
        Spacer(Modifier.height(8.dp))
        Text(
            message,
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            color = LetheRose
        )
        Spacer(Modifier.height(8.dp))
        Text(
            "An existing identity is never rotated automatically on a Keystore or storage error. Retry first. If the problem persists, you may explicitly reset the identity and ring; that permanently replaces this device's key.",
            style = MaterialTheme.typography.bodySmall,
            color = LetheMuted
        )
        if (identity != null) {
            Spacer(Modifier.height(16.dp))
            LetheCard {
                SectionLabel("Device public key · 32 B")
                Spacer(Modifier.height(6.dp))
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Give this public key to the offline factory tool to request/provision a ring image for this identity.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = { copyText(context, "Public key", identity.publicKeyHex) }) {
                        Text("Copy", color = LetheTeal)
                    }
                }
                MonoBlock(identity.publicKeyHex.chunked(64).joinToString("\n"), textColor = LetheBlue)
            }
        }
        Spacer(Modifier.height(18.dp))
        Button(onClick = onRetry, shape = RoundedCornerShape(14.dp)) { Text("Retry") }
        if (factoryMode) {
            Spacer(Modifier.height(8.dp))
            OutlinedButton(onClick = { confirmRepair = true }, shape = RoundedCornerShape(14.dp)) {
                Text("Provision new ring for this identity…", color = LetheText)
            }
        }
        Spacer(Modifier.height(12.dp))
        Text(
            if (factoryMode) "Or import a factory-provisioned 128-byte ring image for this device key (256 hex or base64):"
            else "Verifier-only build: import a factory-provisioned 128-byte ring image for this device key (256 hex or base64):",
            style = MaterialTheme.typography.bodySmall,
            color = LetheMuted
        )
        Spacer(Modifier.height(6.dp))
        OutlinedTextField(
            value = importText,
            onValueChange = { importText = it },
            label = { Text("Ring image (256 hex or base64)") },
            modifier = Modifier.fillMaxWidth(),
            minLines = 2,
            maxLines = 4
        )
        Spacer(Modifier.height(6.dp))
        OutlinedButton(
            onClick = { onImportRing(importText) },
            enabled = importText.isNotBlank(),
            shape = RoundedCornerShape(14.dp)
        ) { Text("Import ring image", color = LetheText) }
        Spacer(Modifier.height(4.dp))
        TextButton(onClick = { confirmReset = true }) {
            Text("Reset identity & ring…", color = LetheRose)
        }
    }
    if (confirmRepair) {
        AlertDialog(
            onDismissRequest = { confirmRepair = false },
            containerColor = LetheSurfaceHigh,
            title = { Text("Provision a new ring?", color = LetheText) },
            text = {
                Text(
                    "This explicitly replaces the stored ring with a fresh owner id, recovery hash and issuer signature for the same device key. Existing packages are unaffected.",
                    color = LetheMuted
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmRepair = false
                    onRepairRing()
                }) { Text("Provision", color = LetheTeal) }
            },
            dismissButton = {
                TextButton(onClick = { confirmRepair = false }) { Text("Cancel", color = LetheText) }
            }
        )
    }
    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            containerColor = LetheSurfaceHigh,
            title = { Text("Reset device identity?", color = LetheText) },
            text = {
                Text(
                    if (factoryMode) {
                        "This deletes the old AndroidKeyStore identity aliases and creates a new identity and ring. Existing packages keep their own slot keys and sender-key records, but received packages bound to the old device public key will no longer open, and this device's signing identity and ring change permanently. This cannot be undone."
                    } else {
                        "This deletes the old AndroidKeyStore identity aliases and creates a new identity. In this verifier-only build no ring is provisioned; the new device public key is shown here so you can import a factory-provisioned ring image for it before continuing. Received packages bound to the old device public key will no longer open. This cannot be undone."
                    },
                    color = LetheMuted
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmReset = false
                    onReset()
                }) { Text("Reset identity", color = LetheRose) }
            },
            dismissButton = {
                TextButton(onClick = { confirmReset = false }) { Text("Cancel", color = LetheText) }
            }
        )
    }
}
