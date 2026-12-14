plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

import java.util.Properties

// Release signing (release): a real release key instead of the debug
// key, so sideloaded builds carry a stable developer identity and
// updates verify. The keystore + passwords live in
// release-keystore/ (gitignored, chmod 600, never printed). If the
// properties file is absent (fresh clone), release is left
// UNSIGNED (fail closed) rather than silently debug-signed.
val releaseKeystoreProps = Properties().apply {
    val f = rootProject.file("release-keystore/keystore.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}
val hasReleaseKey = releaseKeystoreProps.getProperty("storeFile") != null

android {
    namespace = "app.wallweb.vpn"
    compileSdk = 35
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "app.wallweb.vpn"
        minSdk = 29 // Aether v2.5.0 Android builds require API 29+
        targetSdk = 35
        versionCode = 125
        versionName = "1.0"
        // FA/EN only: strip the ~100 library locales
        // (Material/AppCompat/emoji2) from resources.arsc
        // + res/. Other system locales fall back to EN,
        // which is already the app's behaviour (only
        // values/ + values-fa/ exist).
        resourceConfigurations += listOf("en", "fa")
        // Universal + arm64 + armeabi-v7a + x86_64 APKs.
        // All cores ship all three ABIs (x86_64 round,
        // code 124: Aether/Xray/DNSHelper built, Tor +
        // IPtProxy fetched, AmneziaWG/ByeDPI/OpenVPN
        // already present) — no broken partial variant.
        ndk {
            abiFilters += listOf(
                "arm64-v8a", "armeabi-v7a", "x86_64",
            )
        }
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64")
            isUniversalApk = true
        }
    }

    signingConfigs {
        if (hasReleaseKey) {
            create("release") {
                storeFile = rootProject.file(
                    "release-keystore/" + releaseKeystoreProps.getProperty("storeFile")
                )
                storePassword = releaseKeystoreProps.getProperty("storePassword")
                keyAlias = releaseKeystoreProps.getProperty("keyAlias")
                keyPassword = releaseKeystoreProps.getProperty("keyPassword")
                // v1+v2+v3: installable on every supported Android,
                // key rotation possible later without breaking updates.
                enableV1Signing = false // minSdk 29: JAR signing unneeded
                enableV2Signing = true
                enableV3Signing = true
                enableV4Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isDebuggable = false
            isJniDebuggable = false
            isShrinkResources = true
            if (hasReleaseKey) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    // Native cores (phase 2): Aether binary ships as libaether.so in jniLibs so it
    // lands in nativeLibraryDir and can be exec'd; extractNativeLibs must stay true.
    packaging {
        jniLibs {
            useLegacyPackaging = true
            // abiFilters already drop every
            // other ABI incl. IPtProxy libgojni copies.
        }
        resources {
            // POM-only offline resolution pulls KMP JVM-variant jars whose
            // metadata files collide; they are not needed at runtime.
            excludes += setOf(
                "META-INF/AL2.0",
                "META-INF/LGPL2.1",
                "**/*.knm",
                "nonJvmMain/**",
                "commonMain/**",
                "nativeMain/**",
                "META-INF/*.kotlin_module",
                "META-INF/kotlin-project-structure-metadata.json",
            )
            pickFirsts += setOf("META-INF/*")
        }
    }
}

// POM-only local repo (offline VM build) lacks Gradle module metadata that
// normally resolves this capability conflict; align collection-ktx with
// collection 1.4.2. Harmless on normal networked builds.
configurations.all {
    resolutionStrategy {
        force("androidx.collection:collection-ktx:1.4.2")
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    // Aether native binary ships in jniLibs/<abi>/libaether.so (see BUILD-AETHER.md).
    // TUN forwarding is our own Tun2Socks (Kotlin) -> Aether SOCKS5.
    // Phase 3 Tor: pluggable transports (Lyrebird/Snowflake/DNSTT) via
    // IPtProxy AAR; tor itself is vendored (libtor.so in jniLibs/arm64-v8a
    // + TorService/jtorctl sources recompiled in-app — the tor-android AAR
    // needs minCompileSdk 37, see tools-fetch-tor.sh / PHASE3.md).
    // localbroadcastmanager is used by the vendored TorService.
    implementation("com.netzarchitekten:IPtProxy:5.10.0")
    implementation("androidx.localbroadcastmanager:localbroadcastmanager:1.0.0")
}

// Release inputs gate (audit): a fresh clone missing
// gitignored native cores or signing props used to
// build a silently broken/unsigned release APK.
// assemble/bundle release fail closed instead.
tasks.register("verifyReleaseInputs") {
    doLast {
        val libs = listOf(
            "libaether.so", "libamneziawg.so",
            "libbyedpi.so", "libdnshelper.so",
            "libtor.so", "libwallwebovpn.so",
            "libxray.so",
        )
        val missing = mutableListOf<String>()
        for (abi in listOf(
            "arm64-v8a", "armeabi-v7a", "x86_64",
        )) {
            for (lib in libs) {
                val f = file("src/main/jniLibs/$abi/$lib")
                if (!f.isFile || f.length() == 0L) {
                    missing += "$abi/$lib"
                }
            }
        }
        if (missing.isNotEmpty()) {
            throw GradleException(
                "Missing native cores: " +
                    missing.joinToString(", "),
            )
        }
        val props = listOf(
            "storeFile", "storePassword",
            "keyAlias", "keyPassword",
        )
        val blank = props.filter {
            releaseKeystoreProps.getProperty(it)
                .isNullOrBlank()
        }
        if (blank.isNotEmpty()) {
            throw GradleException(
                "Release signing incomplete: " +
                    blank.joinToString(", "),
            )
        }
    }
}
tasks.matching {
    it.name in setOf("assembleRelease", "bundleRelease")
}.configureEach { dependsOn("verifyReleaseInputs") }
