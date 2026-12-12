#!/usr/bin/env bash
# Build libwallwebovpn.so (OpenVPN3 core 3.11.8 stable, MPL-2.0, + our JNI glue in
# native/openvpn-glue/) for Android ABIs and stage into
# app/src/main/jniLibs/<abi>/ (loaded in-process via System.loadLibrary;
# the core owns the TUN fd directly — no Tun2Socks hop on this route).
#
#   ./tools-build-openvpn.sh            # arm64-v8a armeabi-v7a x86_64
#   ABIS=arm64-v8a ./tools-build-openvpn.sh
#
# Pinned upstreams (source only, everything statically linked):
#   OpenVPN3  git release/3.11.8 = 4f3bdef73245d4ee9e8216c5d65baccc9568f6ef (verified HEAD)
#   Asio      asio-1-30-2        (Boost Software License 1.0, header-only)
#   fmt       11.0.2             (MIT)
#   lz4       v1.10.0            (BSD-2-Clause)
#   mbedTLS   3.6.8              (Apache-2.0)
# License texts ship in app/src/main/assets/licenses/openvpn/.
set -euo pipefail
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${TOOLS:-$HOME/workspace/tools}"
NDK="${NDK:-$TOOLS/android-ndk-r28c}"
API=29
ABIS="${ABIS:-arm64-v8a armeabi-v7a x86_64}"
DEPS="$APP_DIR/third_party/openvpn-deps"
OVPN3="$APP_DIR/third_party/openvpn3"
BUILD="$APP_DIR/third_party/openvpn-build"

mkdir -p "$DEPS" "$BUILD/logs"
cd "$DEPS"
fetch() { # name url file
  if [ ! -d "$1" ]; then
    echo "== fetch $1"
    curl -sL --fail --max-time 300 "$2" -o "$3"
    # Pinned checksums: SHA256SUMS in deps dir; first
    # fetch records (TOFU), later fetches MUST match.
    if [ -f SHA256SUMS ] && grep -q " $3\$" SHA256SUMS; then
      grep " $3\$" SHA256SUMS | sha256sum -c -
    else
      sha256sum "$3" >> SHA256SUMS
      echo "recorded checksum: $(tail -1 SHA256SUMS)"
    fi
    tar --no-same-owner -xf "$3"
    rm -f "$3"
  fi
}
fetch asio-asio-1-30-2 https://github.com/chriskohlhoff/asio/archive/refs/tags/asio-1-30-2.tar.gz asio.tgz
fetch fmt-11.0.2       https://github.com/fmtlib/fmt/archive/refs/tags/11.0.2.tar.gz fmt.tgz
fetch lz4-1.10.0       https://github.com/lz4/lz4/archive/refs/tags/v1.10.0.tar.gz lz4.tgz
fetch mbedtls-3.6.8    https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2 mbedtls.tbz2

OVPN3_PIN=4f3bdef73245d4ee9e8216c5d65baccc9568f6ef
if [ ! -d "$OVPN3" ]; then
  git clone https://github.com/OpenVPN/openvpn3.git "$OVPN3"
fi
git -C "$OVPN3" fetch --tags --quiet origin || true
git -C "$OVPN3" checkout --quiet "$OVPN3_PIN"
HEAD=$(git -C "$OVPN3" rev-parse HEAD)
[ "$HEAD" = "$OVPN3_PIN" ] || { echo "openvpn3 HEAD $HEAD != pin $OVPN3_PIN"; exit 1; }
echo "openvpn3 HEAD verified $HEAD"

# WallWeb patch (mbedTLS expected hostname): OpenVPN3 creates data-
# channel SSL sessions without a hostname, and mbedTLS 3.6 refuses
# client cert verification when mbedtls_ssl_set_hostname() was never
# called ("Attempt to verify a certificate without an expected
# hostname" — every VPN Gate server failed on the phone). The patch
# passes the profile's verify-x509-name (name mode) to
# mbedtls_ssl_set_hostname() and makes the missing-hostname error
# fatal (CERT_VERIFY_FAIL) instead of a reconnect loop. Idempotent:
# a checkout that already carries the patch is left as is.
OVPN3_PATCH="$APP_DIR/native/openvpn-glue/openvpn3-mbedtls-hostname.patch"
if git -C "$OVPN3" apply --reverse --check "$OVPN3_PATCH" 2>/dev/null; then
  echo "openvpn3 hostname patch already applied"
else
  git -C "$OVPN3" apply "$OVPN3_PATCH"
  echo "openvpn3 hostname patch applied"
fi

STRIP="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip"
READELF="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"

for abi in $ABIS; do
  echo "== build $abi"
  cmake -S "$APP_DIR/native/openvpn-glue" -B "$BUILD/$abi" -G "Unix Makefiles" \
    -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM="android-$API" \
    -DANDROID_STL=c++_static -DCMAKE_BUILD_TYPE=Release \
    -DOVPN3_DIR="$OVPN3" -DDEPS_DIR="$DEPS" \
    > "$BUILD/logs/cmake-$abi.log" 2>&1
  cmake --build "$BUILD/$abi" -j"$(nproc)" > "$BUILD/logs/build-$abi.log" 2>&1 || {
    tail -40 "$BUILD/logs/build-$abi.log"; exit 1; }
  stage_dir="$BUILD/stage/$abi"
  mkdir -p "$stage_dir"
  cp "$BUILD/$abi/libwallwebovpn.so" "$stage_dir/libwallwebovpn.so"
  "$STRIP" "$stage_dir/libwallwebovpn.so"
  echo "-- staged $abi: $(stat -c%s "$stage_dir/libwallwebovpn.so") bytes sha256=$(sha256sum "$stage_dir/libwallwebovpn.so" | cut -d' ' -f1)"
  "$READELF" -h "$stage_dir/libwallwebovpn.so" | grep -E 'Class|Machine'
  "$READELF" -d "$stage_dir/libwallwebovpn.so" | grep NEEDED || true
  "$READELF" -l "$stage_dir/libwallwebovpn.so" | grep -A1 LOAD | grep -E 'Align|LOAD' || true
done
# Only stage into jniLibs after ALL ABIs built+verified.
for abi in $ABIS; do
  dest_dir="$APP_DIR/app/src/main/jniLibs/$abi"
  mkdir -p "$dest_dir"
  cp "$BUILD/stage/$abi/libwallwebovpn.so" "$dest_dir/libwallwebovpn.so"
  echo "installed $abi -> $dest_dir ($(stat -c%s "$dest_dir/libwallwebovpn.so") bytes)"
done
echo "OK"
