plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// ---------------------------------------------------------------------------
// Release trust anchor (D-TRUSTANCHOR)
//
// The debug/test factory keypair is public, documented, and MUST NEVER be
// accepted by a release verifier:
//   test issuer public key: 95543b1eac77561e58ce8a29290769bcc94342589cdc50acd7de7d733e8dd416
//   test issuer seed:       5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef
//
// Release builds pin a separate production-style issuer public key. The
// matching private seed for the default release public key was generated
// offline and is intentionally NOT stored in this repository, build script,
// Gradle properties, or any APK. Custody is the operator's responsibility
// (offline factory machine / HSM); only its 32-byte public key is pinned.
//
// To build with a different production issuer public key, provide a 64-char
// lowercase/uppercase hex Ed25519 public key via either:
//   - Gradle property:  -PletheReleaseIssuerPub=<64 hex chars>
//                       (or `letheReleaseIssuerPub=<hex>` in ~/.gradle/gradle.properties)
//   - Environment var:  LETHE_RELEASE_ISSUER_PUB=<64 hex chars>
// Gradle property takes precedence over the environment variable, which takes
// precedence over the default below. The build fails if the resolved value is
// missing, malformed, or equals the documented debug/test issuer public key.
// ---------------------------------------------------------------------------
val debugTestIssuerPublicKeyHex =
    "95543b1eac77561e58ce8a29290769bcc94342589cdc50acd7de7d733e8dd416"
val debugTestIssuerSeedHex =
    "5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef"
// Default release trust anchor: fresh production-style issuer public key.
// Its private seed is ephemeral/offline-only and is not present in this repo.
val defaultReleaseIssuerPublicKeyHex =
    "8fe343fc426934419e3f4e739278fd2826848b227dd5400ba888190d4cb09f44"

val releaseIssuerPublicKeyHex: String = (
    providers.gradleProperty("letheReleaseIssuerPub").orNull
        ?: providers.environmentVariable("LETHE_RELEASE_ISSUER_PUB").orNull
        ?: defaultReleaseIssuerPublicKeyHex
).trim().lowercase()

require(releaseIssuerPublicKeyHex.matches(Regex("^[0-9a-f]{64}$"))) {
    "Release trust anchor is missing or malformed: release issuer public key must be " +
        "64 hex characters (32-byte Ed25519 public key). Provide -PletheReleaseIssuerPub=<hex> " +
        "or LETHE_RELEASE_ISSUER_PUB=<hex>."
}
require(releaseIssuerPublicKeyHex != debugTestIssuerPublicKeyHex) {
    "Release trust anchor must not equal the documented debug/test issuer public key " +
        "($debugTestIssuerPublicKeyHex). Generate a production issuer keypair offline and pin " +
        "only its public key via -PletheReleaseIssuerPub=<hex> or LETHE_RELEASE_ISSUER_PUB=<hex>."
}

android {
    namespace = "com.projectlethe.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.projectlethe.app"
        minSdk = 26
        targetSdk = 34
        versionCode = 3
        versionName = "2.0.0"

        // Default is the documented debug/test factory public key. The release
        // build type overrides this with the production trust anchor below.
        buildConfigField(
            "String",
            "LETHE_ISSUER_PUBLIC_KEY_HEX",
            "\"$debugTestIssuerPublicKeyHex\""
        )
        buildConfigField("int", "LETHE_PROTOCOL_VERSION", "2")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables.useSupportLibrary = true
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Verifier-only release build: no factory issuer private key/seed,
            // and a production issuer trust anchor distinct from the test key.
            buildConfigField("boolean", "LETHE_FACTORY_MODE", "false")
            buildConfigField("String", "LETHE_FACTORY_SEED_HEX", "\"\"")
            buildConfigField(
                "String",
                "LETHE_ISSUER_PUBLIC_KEY_HEX",
                "\"$releaseIssuerPublicKeyHex\""
            )
            // Hardware-backed identity policy: release requires API 33+ TEE/StrongBox
            // Ed25519 and never falls back to wrapped-software identity keys.
            buildConfigField("boolean", "LETHE_REQUIRE_HARDWARE_BACKED", "true")
            // Biometric/device-credential gate policy for signing flows (fail closed).
            buildConfigField("boolean", "LETHE_BIOMETRIC_REQUIRED", "true")
            // POC only: debug signing keeps the artifact installable. Never use for production.
            signingConfig = signingConfigs.getByName("debug")
        }
        debug {
            applicationIdSuffix = ""
            versionNameSuffix = "-debug"
            // Debug builds are factory-enabled with the documented non-production test seed.
            buildConfigField("boolean", "LETHE_FACTORY_MODE", "true")
            buildConfigField("String", "LETHE_FACTORY_SEED_HEX", "\"$debugTestIssuerSeedHex\"")
            // Debug/POC only: allow Keystore-software Ed25519 (emulator) and the
            // explicitly-labelled wrapped-software fallback; biometric gate bypassed
            // for emulator automation. Neither policy is acceptable for release.
            buildConfigField("boolean", "LETHE_REQUIRE_HARDWARE_BACKED", "false")
            buildConfigField("boolean", "LETHE_BIOMETRIC_REQUIRED", "false")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    androidTestImplementation(composeBom)

    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.6")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.6")
    // Biometric-gated signing (D-BIO). Fragment 1.8.x ensures FragmentActivity
    // extends androidx.activity.ComponentActivity for Compose + BiometricPrompt.
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.fragment:fragment:1.8.4")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")

    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")

    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
}
