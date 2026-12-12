# Building the Aether core for Android

Aether v2.5.0 (CluvexStudio, AGPL-3.0), pinned tag `v2.5.0` commit
`88393a60b4976f334446ce59f125fa7426fa4ec7`, default features only
(no `tor` feature). Source checkout: `third_party/aether/` (gitignored).

## Toolchain (all under ~/workspace/tools/)

- Rust stable via rustup (`RUSTUP_HOME=~/workspace/tools/rustup`,
  `CARGO_HOME=~/workspace/tools/cargo`), targets aarch64/armv7/x86_64-android.
- cargo-ndk 4.1.2: `cargo install cargo-ndk --locked`
- Android NDK r28c: `~/workspace/tools/android-ndk-r28c`
  (16 KB page alignment needs r28+).

## Build

```bash
./tools-build-aether.sh arm64-v8a     # primary, verified
./tools-build-byedpi.sh               # ciadpi, all 3 ABIs, verified
```

The script sets: `ANDROID_NDK_HOME`, `LIBCLANG_PATH` (NDK libclang, needed
by boring-sys bindgen), `BORING_BSSL_RUST_CPPLIB=static:-bundle=c++`
(static libc++, no libc++_shared.so dependency), 16 KB page-size RUSTFLAGS,
`CARGO_BUILD_JOBS=2` (VM RAM; release profile is opt-3 + fat LTO).
Output: `app/src/main/jniLibs/<abi>/libaether.so`, stripped, exec from
nativeLibraryDir at runtime (`useLegacyPackaging=true`).

## Gotchas learned

- Plain `cargo build` with hand-set `CC_<target>` NDK wrappers fails:
  boring-sys passes the compiler to BoringSSL cmake explicitly, the
  google-benchmark feature check try_run()s a cross binary, configure
  aborts ("Failed to determine the source files for the regular expression
  backend"). cargo-ndk's env (plain clang + `--target` flags) works.
- Stale cmake cache after switching compiler env: delete
  `target/<triple>/release/build/boring-sys` + `.fingerprint/boring-sys-*`.
- bindgen needs `LIBCLANG_PATH` → NDK `toolchains/llvm/prebuilt/linux-x86_64/lib`.
- **armeabi-v7a and x86_64 fail** in boring-sys bindgen:
  `unresolved import _bindgen_ty_1` in generated bindings (reproduced after
  cache clean). arm64-v8a builds clean (~8 min). Phase 3: retry with newer
  boring/bindgen or use upstream android release archives with SHA-256 check.
- API level 29 (`--platform 29`): Aether Android builds need API 29+;
  app minSdk is 29 for the same reason.
