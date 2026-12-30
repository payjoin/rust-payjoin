# Contributing

Instructions for building and testing the React Native bindings locally.

## Prerequisites

The `react-native` devshell provides Rust with the Android and iOS
targets, Node.js, `cargo-ndk` and the Android NDK:

```shell
nix develop .#react-native
```

iOS builds also need Xcode, so they run only on macOS, where the devshell
uses Xcode's compiler.

Outside nix you need Rust, Node.js, the Android NDK (set
`ANDROID_NDK_HOME`) and [`cargo-ndk`](https://github.com/bbqsrc/cargo-ndk).
With rustup, the build script adds the Rust targets.

## Build Bindings

Follow these steps to clone the repository and build the bindings.

```shell
git clone https://github.com/payjoin/rust-payjoin.git
cd rust-payjoin/payjoin-ffi/react-native

# Clean out stale generated output
npm run clean
rm -rf node_modules

# Install package dependencies
npm install

# Build the native libraries and generate the Turbo Module bindings
bash ./scripts/generate_bindings.sh
```

The script builds Android for arm64, armv7, x86 and x86_64 and, on macOS, iOS
for devices and arm64 simulators, then compiles the generated TypeScript
with
[react-native-builder-bob](https://github.com/callstack/react-native-builder-bob).

## Testing

On-device tests require an example app (not yet included) plus an iOS simulator
or Android emulator. In a headless environment, typecheck the generated
bindings:

```shell
npm run typecheck
```

## Packaging

The published package ships the native libraries the
[native build contract](../../contrib/native/README.md) produces, not ones
built here: the Android `.so` files from the `payjoin-native` artifact and
the iOS static libraries from `payjoin-native-static`. `contrib/pack.sh`
takes the two artifact directories, has ubrn generate the bindings, the
Turbo Module, the podspec and `PayjoinRnFramework.xcframework` around
those libraries without building any, and writes the tarball to
`artifacts/`. It fails unless the tarball holds each library byte for
byte. The xcframework needs Xcode, so it runs on macOS:

```shell
bash ./contrib/pack.sh <native-dir> <native-static-dir>
```

The React Native workflow packs the release tarball this way from the
native workflow's artifacts.

As a safety net, `prepack` runs `scripts/check_artifacts.sh` on every
`npm pack`/`npm publish`, so an ad-hoc pack that skipped the build fails
instead of shipping a broken tarball.
