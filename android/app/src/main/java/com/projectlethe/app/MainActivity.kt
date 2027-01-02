package com.projectlethe.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import com.projectlethe.app.ui.LetheRoot
import com.projectlethe.app.ui.theme.LetheTheme

// FragmentActivity (extends androidx.activity.ComponentActivity) is required so
// BiometricGate can launch androidx.biometric.BiometricPrompt in release builds.
class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Block screenshots and screen recording of vault plaintext / rings.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContent {
            LetheTheme {
                LetheRoot()
            }
        }
    }
}

