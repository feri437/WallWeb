#!/usr/bin/env bash
# Build the Aether core (v2.5.0, default features only -- NO tor feature)
# for Android and stage it as jniLibs/<abi>/libaether.so.
#
# Toolchain (all under ~/workspace/tools, see BUILD-AETHER.md):
#   Rust stable via rustup  (RUSTUP_HOME/CARGO_HOME under ~/workspace/tools)
#   cargo-ndk 4.1.2         (cargo install cargo-ndk --locked)
#   Android NDK r28c        (~/workspace/tools/android-ndk-r28c)
#
# Why cargo-ndk and not plain cargo + CC env: boring-sys builds BoringSSL
# with cmake; with hand-set CC wrappers the google-benchmark feature check
# try_run()s a cross binary and configure aborts. cargo-ndk's env (plain
# clang + --target flags) is the upstream-proven recipe.
# LIBCLANG_PATH must point at the NDK libclang for bindgen.
#
# Usage: ./tools-build-aether.sh [arm64-v8a|armeabi-v7a|x86_64 ...]
#        (default: all three, sequentially -- VM RAM is tight)
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${TOOLS:-$HOME/workspace/tools}"
SRC="$APP_DIR/third_party/aether/aether"
API=29

export RUSTUP_HOME="$TOOLS/rustup"
export CARGO_HOME="$TOOLS/cargo"
export ANDROID_NDK_HOME="$TOOLS/android-ndk-r28c"
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_TERM_COLOR=never
export LIBCLANG_PATH="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/lib"
# Statically bundle libc++ so the binary needs no libc++_shared.so.
export BORING_BSSL_RUST_CPPLIB="static:-bundle=c++"
# 16 KB page-size alignment (Android 15+ devices).
export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"

NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"

build_one() {
  local abi="$1" target="$2"
  echo "=== $abi ($target, API $API) ==="
  local start=$SECONDS
  ( cd "$SRC" && env "BORING_BSSL_RUST_CPPLIB_${target}=static:-bundle=c++" \
      cargo ndk -t "$abi" --platform "$API" build --release --locked --bin aether )
  echo "build time $abi: $((SECONDS - start))s"

  local out="$SRC/target/$target/release/aether"
  local dest_dir="$APP_DIR/app/src/main/jniLibs/$abi"
  mkdir -p "$dest_dir"
  cp "$out" "$dest_dir/libaether.so"
  "$NDK_BIN/llvm-strip" "$dest_dir/libaether.so" || true
  chmod 755 "$dest_dir/libaether.so"
  ls -lh "$dest_dir/libaether.so"
  file "$dest_dir/libaether.so" || true
  "$NDK_BIN/llvm-readelf" -dW "$dest_dir/libaether.so" | grep NEEDED || true
}

targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(arm64-v8a armeabi-v7a x86_64)
for t in "${targets[@]}"; do
  case "$t" in
    arm64-v8a)   build_one arm64-v8a   aarch64-linux-android ;;
    armeabi-v7a) build_one armeabi-v7a armv7-linux-androideabi ;;
    x86_64)      build_one x86_64      x86_64-linux-android ;;
    *) echo "unknown target: $t (use arm64-v8a|armeabi-v7a|x86_64)" >&2; exit 2 ;;
  esac
done
echo "DONE"
