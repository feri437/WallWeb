#!/usr/bin/env bash
# Build the AmneziaWG-over-WARP core (native/amneziawg, Go +
# amneziawg-go MIT) for Android and stage it as
# jniLibs/<abi>/libamneziawg.so (exec'd from nativeLibraryDir,
# same pattern as libaether.so).
#
# Toolchain (all under ~/workspace/tools):
#   Go            (~/workspace/tools/go/bin/go)
#   Android NDK   (r28c; only needed as the external linker
#                  for armeabi-v7a / x86_64 — arm64 builds
#                  with CGO_ENABLED=0)
#
# amneziawg-go is pinned by commit and cloned into
# third_party/ (gitignored, same as the Aether core);
# native/amneziawg/go.mod replaces it with that checkout.
#
# Usage: ./tools-build-amneziawg.sh [arm64-v8a|armeabi-v7a|x86_64 ...]
#        (default: all three, sequentially — VM RAM is tight)
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${TOOLS:-$HOME/workspace/tools}"
SRC="$APP_DIR/native/amneziawg"
UPSTREAM="$APP_DIR/third_party/amneziawg-go"
PIN="1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11"
API=29

export PATH="$TOOLS/go/bin:$PATH"
export GOPATH="${GOPATH:-$TOOLS/gopath}"
export GOCACHE="${GOCACHE:-$TOOLS/gocache}"

if [ ! -d "$UPSTREAM/.git" ]; then
  mkdir -p "$APP_DIR/third_party"
  git clone https://github.com/amnezia-vpn/amneziawg-go.git "$UPSTREAM"
fi
git -C "$UPSTREAM" fetch -q origin "$PIN" || true
git -C "$UPSTREAM" checkout -q "$PIN"
echo "amneziawg-go @ $(git -C "$UPSTREAM" rev-parse --short HEAD)"

NDK_BIN="$TOOLS/android-ndk-r28c/toolchains/llvm/prebuilt/linux-x86_64/bin"

build_one() {
  local abi="$1" goarch="$2" cc="$3"
  echo "=== $abi (android/$goarch, API $API) ==="
  local dest_dir="$APP_DIR/app/src/main/jniLibs/$abi"
  mkdir -p "$dest_dir"
  if [ -n "$cc" ]; then
    ( cd "$SRC" && GOOS=android GOARCH="$goarch" GOARM=7 \
        CGO_ENABLED=1 CC="$NDK_BIN/$cc" \
        go build -trimpath -ldflags='-s -w' \
        -o "$dest_dir/libamneziawg.so" . )
  else
    ( cd "$SRC" && GOOS=android GOARCH="$goarch" \
        CGO_ENABLED=0 \
        go build -trimpath -ldflags='-s -w' \
        -o "$dest_dir/libamneziawg.so" . )
  fi
  chmod 755 "$dest_dir/libamneziawg.so"
  ls -lh "$dest_dir/libamneziawg.so"
  file "$dest_dir/libamneziawg.so" || true
}

targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(arm64-v8a armeabi-v7a x86_64)
for t in "${targets[@]}"; do
  case "$t" in
    arm64-v8a)   build_one arm64-v8a   arm64 "" ;;
    armeabi-v7a) build_one armeabi-v7a arm   "armv7a-linux-androideabi${API}-clang" ;;
    x86_64)      build_one x86_64      amd64 "x86_64-linux-android${API}-clang" ;;
    *) echo "unknown target: $t (use arm64-v8a|armeabi-v7a|x86_64)" >&2; exit 2 ;;
  esac
done
echo "DONE"
