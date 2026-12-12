#!/usr/bin/env bash
# Build ByeDPI ciadpi (MIT, third_party/byedpi) for Android ABIs and
# stage as jniLibs/<abi>/libbyedpi.so (exec from nativeLibraryDir).
# Pinned source (PART B): upstream main commit below, whose
# VERSION string is "17.3" (latest release tag v0.17.3,
# 2025-09-22; this commit is newer main, 2026-12-04). The
# script verifies HEAD like tools-build-xray.sh instead of
# building whatever checkout happens to be present.
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${TOOLS:-$HOME/workspace/tools}"
SRC="$APP_DIR/third_party/byedpi"
NDK_BIN="$TOOLS/android-ndk-r28c/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=29
BYEDPI_COMMIT="97bdf6b4735ae0d004bed76aee4af0372cd55ab7"

if [ ! -d "$SRC/.git" ]; then
  git clone https://github.com/hufrea/byedpi.git "$SRC"
  git -C "$SRC" checkout "$BYEDPI_COMMIT"
fi
actual="$(git -C "$SRC" rev-parse HEAD)"
if [ "$actual" != "$BYEDPI_COMMIT" ]; then
  echo "byedpi checkout is $actual, expected $BYEDPI_COMMIT" >&2
  echo "remove $SRC and re-run to fetch the pinned commit" >&2
  exit 1
fi
mkdir -p "$APP_DIR/app/src/main/assets/licenses/byedpi"
cp "$SRC/LICENSE" "$APP_DIR/app/src/main/assets/licenses/byedpi/LICENSE"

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
