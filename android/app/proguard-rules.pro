# LETHE proof-of-concept: minification is disabled in the POC build.
# Keep BouncyCastle provider classes if minification is enabled later.
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**

