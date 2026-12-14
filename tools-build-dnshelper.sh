#!/usr/bin/env bash
# Build the encrypted-DNS helper (native/dnshelper: DNS-over-QUIC
# via quic-go + DNSCrypt v2/anonymized relays, own code) for
# Android and stage it as jniLibs/<abi>/libdnshelper.so, exec'd
# from nativeLibraryDir as a separate process like libxray.so.
#
# Pure Go build (CGO_ENABLED=0), no NDK needed. Dependencies are
# pinned in native/dnshelper/go.mod (quic-go, x/crypto).
#
# Usage: ./tools-build-dnshelper.sh [arm64-v8a|armeabi-v7a|x86_64 ...]
#        (default: arm64-v8a only, matching libtor/libaether;
#         encrypted DNS services report the helper missing on
#         other ABIs instead of falling back to plain DNS)
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${TOOLS:-$HOME/workspace/tools}"
SRC="$APP_DIR/native/dnshelper"

export PATH="$TOOLS/go/bin:$PATH"
export GOPATH="${GOPATH:-$TOOLS/gopath}"
export GOCACHE="${GOCACHE:-$TOOLS/gocache}"
# /tmp on the build VM is a 512 MB tmpfs; the Go work dir does not fit there.
export TMPDIR="${TMPDIR:-$TOOLS/tmp}"
mkdir -p "$TMPDIR"
export CGO_ENABLED=0
export GOFLAGS="-mod=readonly"
export GOTOOLCHAIN=local
# VM RAM is tight; cap compiler parallelism.
export GOMAXPROCS="${GOMAXPROCS:-2}"
go version

# License texts ship in the APK.
mkdir -p "$APP_DIR/app/src/main/assets/licenses/dnshelper"
# Versions derived from go.mod (PART B): the hardcoded
# pair silently went stale on the next dependency bump.
for mod in \
  "github.com/quic-go/quic-go@$(awk '$1=="github.com/quic-go/quic-go"{print $2}' "$SRC/go.mod")" \
  "golang.org/x/crypto@$(awk '$1=="golang.org/x/crypto"{print $2}' "$SRC/go.mod")"; do
  name="$(echo "$mod" | tr '/@' '__')"
  cp "$GOPATH/pkg/mod/$mod/LICENSE" \
    "$APP_DIR/app/src/main/assets/licenses/dnshelper/$name.LICENSE"
done

build_one() {
  local abi="$1" goarch="$2"
  echo "=== $abi (android/$goarch) ==="
  local dest_dir="$APP_DIR/app/src/main/jniLibs/$abi"
  mkdir -p "$dest_dir"
  local start=$SECONDS
  local cgo=0 cc=""
  if [ "$goarch" = arm ]; then
    # android/arm needs external linking (cgo) even for pure Go.
    cgo=1
    cc="$TOOLS/android-ndk-r28c/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi29-clang"
  elif [ "$goarch" = amd64 ]; then
    # android/amd64 likewise: "requires external (cgo)
    # linking" with CGO_ENABLED=0 (x86_64 round).
    cgo=1
    cc="$TOOLS/android-ndk-r28c/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android29-clang"
  fi
  ( cd "$SRC" && CGO_ENABLED=$cgo CC="$cc" GOOS=android GOARCH="$goarch" GOARM=7 go build \
      -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid= -checklinkname=0 -extldflags=-Wl,--pack-dyn-relocs=android" \
      -o "$dest_dir/libdnshelper.so" . )
  chmod 755 "$dest_dir/libdnshelper.so"
  echo "build time $abi: $((SECONDS - start))s"
  ls -lh "$dest_dir/libdnshelper.so"
  file "$dest_dir/libdnshelper.so" || true
}

targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(arm64-v8a)
for t in "${targets[@]}"; do
  case "$t" in
    arm64-v8a)   build_one arm64-v8a   arm64 ;;
    armeabi-v7a) build_one armeabi-v7a arm   ;;
    x86_64)      build_one x86_64      amd64 ;;
    *) echo "unknown abi $t" >&2; exit 1 ;;
  esac
done
