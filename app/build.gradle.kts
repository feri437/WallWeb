plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "app.wallweb.vpn"
    compileSdk = 35
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "app.wallweb.vpn"
        minSdk = 29 // Aether v2.4.0 Android builds require API 29+
        targetSdk = 35
        versionCode = 5
        versionName = "0.2.3"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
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
}
