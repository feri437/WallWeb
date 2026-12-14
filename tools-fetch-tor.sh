#!/usr/bin/env bash
# Fetch the pinned Tor stack artifacts from Maven Central (phase 3):
#   info.guardianproject:tor-android:0.4.9.18.1  (tor 0.4.9.18, BSD-3)
#   com.netzarchitekten:IPtProxy:5.10.0          (Lyrebird/Snowflake/DNSTT)
#
# Why vendored instead of a plain Gradle dependency on tor-android: its AAR
# declares minCompileSdk=37 and Java-24 bytecode, which our compileSdk 35 /
# AGP 8.7.3 / JDK 17 build rejects. So we take only:
#   - jni/<abi>/libtor.so -> app/src/main/jniLibs/<abi>/
#     for arm64-v8a + armeabi-v7a + x86_64 (per-ABI
#     splits ship, code 124; IPtProxy's AAR likewise
#     carries libgojni for all three ABIs).
#   - res/raw/geoip            -> app/src/main/res/raw/geoip (exit country)
#   - TorService.java + jtorctl sources, recompiled in-app from
#     app/src/main/java/org/torproject/jni + net/freehaven/tor/control
#     (vendored from the -sources jar, BSD headers kept, small documented
#     adaptations in TorService.java).
# IPtProxy AAR is a normal Gradle dependency (minSdk 24, Java-8 bytecode);
# on this VM it is prefetched into ~/workspace/tools/local-maven because
# Java networking is blocked (see tools/prefetch_deps.py SEEDS).
set -euo pipefail
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${TOOLS:-$HOME/workspace/tools}"
TOR_VER="0.4.9.18.1"
IPT_VER="5.10.0"
WORK="$APP_DIR/third_party/tor-artifacts"
mkdir -p "$WORK"
cd "$WORK"

fetch() { # file url
  if [ ! -s "$1" ]; then
    echo "== fetch $1"
    curl -sL --fail --max-time 300 "$2" -o "$1"
  fi
}
fetch "tor-android-$TOR_VER.aar" \
  "https://repo.maven.apache.org/maven2/info/guardianproject/tor-android/$TOR_VER/tor-android-$TOR_VER.aar"
fetch "IPtProxy-$IPT_VER.aar" \
  "https://repo.maven.apache.org/maven2/com/netzarchitekten/IPtProxy/$IPT_VER/IPtProxy-$IPT_VER.aar"
fetch "IPtProxy-$IPT_VER.pom" \
  "https://repo.maven.apache.org/maven2/com/netzarchitekten/IPtProxy/$IPT_VER/IPtProxy-$IPT_VER.pom"

rm -rf extract && mkdir extract
unzip -o -q "tor-android-$TOR_VER.aar" -d extract \
  jni/arm64-v8a/libtor.so jni/armeabi-v7a/libtor.so \
  jni/x86_64/libtor.so res/raw/geoip
mkdir -p "$APP_DIR/app/src/main/res/raw"
for abi in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "$APP_DIR/app/src/main/jniLibs/$abi"
  cp "extract/jni/$abi/libtor.so" \
    "$APP_DIR/app/src/main/jniLibs/$abi/libtor.so"
done
cp extract/res/raw/geoip "$APP_DIR/app/src/main/res/raw/geoip"
ls -lh "$APP_DIR"/app/src/main/jniLibs/*/libtor.so \
  "$APP_DIR/app/src/main/res/raw/geoip"

# Prefetch IPtProxy into the VM local Maven repo (offline Gradle build).
LOCAL_REPO="$TOOLS/local-maven/com/netzarchitekten/IPtProxy/$IPT_VER"
if [ -d "$TOOLS/local-maven" ]; then
  mkdir -p "$LOCAL_REPO"
  cp "IPtProxy-$IPT_VER.aar" "IPtProxy-$IPT_VER.pom" "$LOCAL_REPO/"
  echo "IPtProxy prefetched to $LOCAL_REPO"
fi
echo "OK"
