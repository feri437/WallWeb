#!/usr/bin/env bash
# Build Xray-core (v26.11.9, MPL-2.0, third_party/xray-core) for Android and
# stage it as jniLibs/<abi>/libxray.so, exec'd from nativeLibraryDir as a
# separate process (like libaether.so) with a socks inbound on 127.0.0.1.
#
# Why a standalone binary and not libXray/AndroidLibXrayLite: the app already
# loads IPtProxy's gomobile libgojni.so in-process; a second gomobile AAR
# ships another libgojni.so and two Go runtimes cannot co-load in one
# process. A child-process binary sidesteps the clash entirely.
#
# Toolchain: Go 1.27.5 under ~/workspace/tools/go (Xray v26.11.9 go.mod
# requires go >= 1.27). Downloaded + sha256-verified below if absent.
# Pure Go build (CGO_ENABLED=0), no NDK needed. Flags mirror upstream's
# android release build (.github/workflows/release.yml): -trimpath,
# -gcflags all=-l=4, -ldflags "-s -w -buildid= -checklinkname=0
# -extldflags=-Wl,--pack-dyn-relocs=android" + core.build=<commit>.
#
# Usage: ./tools-build-xray.sh [arm64-v8a|armeabi-v7a|x86_64 ...]
#        (default: arm64-v8a only, matching libtor/libaether)
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="${TOOLS:-$HOME/workspace/tools}"
SRC="$APP_DIR/third_party/xray-core"

XRAY_TAG="v26.11.9"
XRAY_COMMIT="676eaf66f8f05d4d558ee7a74b4736623d3feeb9"
GO_VER="1.27.5"
GO_TARBALL="go${GO_VER}.linux-amd64.tar.gz"
GO_SHA256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"

# --- Go toolchain -----------------------------------------------------------
if [ ! -x "$TOOLS/go/bin/go" ]; then
  echo "== fetch Go $GO_VER"
  mkdir -p "$TOOLS"
  curl -sL --fail --max-time 600 "https://go.dev/dl/$GO_TARBALL" -o "$TOOLS/$GO_TARBALL"
  echo "$GO_SHA256  $TOOLS/$GO_TARBALL" | sha256sum -c -
  tar --no-same-owner -xzf "$TOOLS/$GO_TARBALL" -C "$TOOLS"
  rm -f "$TOOLS/$GO_TARBALL"
fi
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

# --- Source (pinned tag, shallow) ------------------------------------------
if [ ! -d "$SRC/.git" ]; then
  git clone --depth 1 --branch "$XRAY_TAG" \
    https://github.com/XTLS/Xray-core.git "$SRC"
fi
actual="$(git -C "$SRC" rev-parse HEAD)"
if [ "$actual" != "$XRAY_COMMIT" ]; then
  echo "xray-core checkout is $actual, expected $XRAY_COMMIT ($XRAY_TAG)" >&2
  echo "remove $SRC and re-run to fetch the pinned tag" >&2
  exit 1
fi

# License text ships in the APK.
mkdir -p "$APP_DIR/app/src/main/assets/licenses/xray"
cp "$SRC/LICENSE" "$APP_DIR/app/src/main/assets/licenses/xray/LICENSE"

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
      -trimpath -buildvcs=false -gcflags="all=-l=4" \
      -ldflags="-X github.com/xtls/xray-core/core.build=${XRAY_COMMIT} -s -w -buildid= -checklinkname=0 -extldflags=-Wl,--pack-dyn-relocs=android" \
      -o "$dest_dir/libxray.so" ./main )
  chmod 755 "$dest_dir/libxray.so"
  echo "build time $abi: $((SECONDS - start))s"
  ls -lh "$dest_dir/libxray.so"
  file "$dest_dir/libxray.so" || true
}

targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(arm64-v8a)
for t in "${targets[@]}"; do
  case "$t" in
    arm64-v8a)   build_one arm64-v8a   arm64 ;;
    armeabi-v7a) GOARM=7 build_one armeabi-v7a arm ;;
    x86_64)      build_one x86_64      amd64 ;;
    *) echo "unknown target: $t (use arm64-v8a|armeabi-v7a|x86_64)" >&2; exit 2 ;;
  esac
done
echo "DONE"
