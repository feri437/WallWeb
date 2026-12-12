# WallWeb ProGuard/R8 rules (release minify ON).

# Native cores call back into Kotlin/Java by exact name via JNI:
# OpenVPN Host callbacks + external funs, vendored TorService.
-keep class app.wallweb.vpn.openvpn.OpenVpnEngine { *; }
-keep interface app.wallweb.vpn.openvpn.OpenVpnEngine$Host { *; }
-keep class * implements app.wallweb.vpn.openvpn.OpenVpnEngine$Host { *; }
-keep class org.torproject.jni.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}

# IPtProxy (Go/gomobile AAR): JNI entry points + callback interfaces.
-keep class IPtProxy.** { *; }
-keep class go.** { *; }

# CorePidFile reflects Process.pid (hidden field, best-effort).
-keepclassmembers class java.lang.Process {
    private int pid;
}

# Keep line numbers for readable crash logs; hide source file names.
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
