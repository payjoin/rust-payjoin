#!/usr/bin/env bash
set -euo pipefail

# Pack the npm tarball around the release's native libraries.
#
# usage: pack.sh <native-dir> <native-static-dir>
#
# The two directories hold the payjoin-native and payjoin-native-static
# artifacts of the native workflow, one directory per target as
# contrib/native/build.sh lays them out. The tarball ships those libraries
# byte for byte: ubrn runs with --no-cargo and only generates the bindings,
# the Turbo Module and the xcframework around them. The xcframework needs
# Xcode, so run this on macOS.

if [[ $# -ne 2 ]]; then
    echo "usage: pack.sh <native-dir> <native-static-dir>" >&2
    exit 1
fi
if [[ $(uname -s) != Darwin ]]; then
    echo "Error: packing needs Xcode for the iOS xcframework; run on macOS." >&2
    exit 1
fi
native="$(cd "$1" && pwd)"
native_static="$(cd "$2" && pwd)"

# Build against the maintained lockfile instead of resolving the dependency
# graph fresh on every run. use_lockfile copies Cargo-recent.lock into place
# and restores the previous state when this script exits.
REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"
source contrib/lockfile.sh
use_lockfile Cargo-recent.lock

cd "$REPO_ROOT/payjoin-ffi/react-native"

# The Android ABIs and iOS targets in ubrn.config.yaml, with the library
# each takes from the native artifacts.
android=(
    arm64-v8a=aarch64-linux-android
    armeabi-v7a=armv7-linux-androideabi
    x86=i686-linux-android
    x86_64=x86_64-linux-android
)
ios=(
    ios-arm64=aarch64-apple-ios
    ios-arm64-simulator=aarch64-apple-ios-sim
)

echo "==> Installing React Native dependencies..."
npm ci
npm run clean

# See scripts/generate_bindings.sh for why this is set.
export CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback

# ubrn finds a target's library at <target-dir>/<triple>/release/, so the
# libraries go in a target dir of their own. ubrn's launcher builds ubrn
# itself with `cargo run`, which would build into that directory too, so
# build it first and call the binary.
stage="$(mktemp -d)"
# This replaces use_lockfile's EXIT trap, so restore the lockfile here too.
trap 'rm -rf "$stage"; _cleanup_lockfile' EXIT
for pair in "${android[@]}"; do
    triple=${pair#*=}
    mkdir -p "$stage/$triple/release"
    cp "$native/$triple/libpayjoin_ffi.so" "$stage/$triple/release/"
done
for pair in "${ios[@]}"; do
    triple=${pair#*=}
    mkdir -p "$stage/$triple/release"
    cp "$native_static/$triple/libpayjoin_ffi.a" "$stage/$triple/release/"
done
# The launcher builds into cargo's target dir, which CARGO_TARGET_DIR or a
# cargo config can move, so name the directory the binary is looked for in.
ubrn_target="$(npm root)/uniffi-bindgen-react-native/target"
CARGO_TARGET_DIR="$ubrn_target" npx ubrn --help >/dev/null
ubrn="$ubrn_target/debug/uniffi-bindgen-react-native"

echo "==> Generating bindings around the native libraries..."
CARGO_TARGET_DIR="$stage" "$ubrn" build android --release --no-cargo \
    --and-generate --config ubrn.config.yaml
# See scripts/generate_bindings.sh for why this is empty.
: >android/proguard-rules.pro
CARGO_TARGET_DIR="$stage" "$ubrn" build ios --release --no-cargo \
    --and-generate --config ubrn.config.yaml
npm run build

# npm pack runs the prepack hook (scripts/check_artifacts.sh), which aborts
# if any generated output is missing.
echo "==> Packing npm tarball..."
rm -rf artifacts
mkdir -p artifacts
npm pack --pack-destination artifacts

# --no-cargo skips a target whose library is missing instead of failing,
# so check that the tarball holds every library, each the input byte for
# byte, and no other.
echo "==> Checking the packed libraries against the native artifacts..."
mkdir "$stage/tarball"
tar -xzf artifacts/*.tgz -C "$stage/tarball"
pkg="$stage/tarball/package"
status=0
check() { # <packed> <input>
    if ! cmp -s "$pkg/$1" "$2"; then
        echo "Error: $1 is missing from the tarball or differs from $2" >&2
        status=1
    fi
}
for pair in "${android[@]}"; do
    check "android/src/main/jniLibs/${pair%%=*}/libpayjoin_ffi.so" \
        "$native/${pair#*=}/libpayjoin_ffi.so"
done
for pair in "${ios[@]}"; do
    check "PayjoinRnFramework.xcframework/${pair%%=*}/libpayjoin_ffi.a" \
        "$native_static/${pair#*=}/libpayjoin_ffi.a"
done
count="$(find "$pkg" -name 'libpayjoin_ffi.*' | wc -l)"
expected=$((${#android[@]} + ${#ios[@]}))
if [[ $count -ne $expected ]]; then
    echo "Error: expected $expected libraries in the tarball, found $count" >&2
    status=1
fi
exit "$status"
