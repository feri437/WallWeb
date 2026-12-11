#!/usr/bin/env bash
# Build ByeDPI ciadpi (v17.3, MIT, third_party/byedpi) for Android ABIs and
# stage as jniLibs/<abi>/libbyedpi.so (exec from nativeLibraryDir).
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${TOOLS:-$HOME/workspace/tools}"
SRC="$APP_DIR/third_party/byedpi"
NDK_BIN="$TOOLS/android-ndk-r28c/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=29

build_one() {
  local abi="$1" clang_prefix="$2"
  echo "=== $abi ==="
  local dest_dir="$APP_DIR/app/src/main/jniLibs/$abi"
  mkdir -p "$dest_dir"
  ( cd "$SRC" && make clean >/dev/null && \
    make CC="$NDK_BIN/${clang_prefix}${API}-clang" \
         CFLAGS="-I. -std=c99 -O2 -Wall -Wno-unused -Wextra -Wno-unused-parameter -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384" \
         LDFLAGS="-Wl,-z,max-page-size=16384" )
  cp "$SRC/ciadpi" "$dest_dir/libbyedpi.so"
  "$NDK_BIN/llvm-strip" "$dest_dir/libbyedpi.so" || true
  chmod 755 "$dest_dir/libbyedpi.so"
  ls -lh "$dest_dir/libbyedpi.so"
  file "$dest_dir/libbyedpi.so" || true
}

targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(arm64-v8a armeabi-v7a x86_64)
for t in "${targets[@]}"; do
  case "$t" in
    arm64-v8a)   build_one arm64-v8a   aarch64-linux-android ;;
    armeabi-v7a) build_one armeabi-v7a armv7a-linux-androideabi ;;
    x86_64)      build_one x86_64      x86_64-linux-android ;;
    *) echo "unknown target: $t" >&2; exit 2 ;;
  esac
done
echo "DONE"
