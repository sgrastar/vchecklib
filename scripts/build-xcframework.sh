#!/bin/sh
# Builds packages/swift/VCheckLibFFI.xcframework and regenerates the Swift
# bindings. Needs a Rust toolchain and Xcode; users of the Swift Package need
# neither, because the XCFramework is distributed prebuilt.
#
#   scripts/build-xcframework.sh            # iOS device + simulator + macOS
#   scripts/build-xcframework.sh --macos    # host macOS slice only (fast; for `swift test`)
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
PACKAGE="$ROOT/packages/swift"
BUILD="$ROOT/build/xcframework"
LIB=libvchecklib_ffi.a
MACOS_ONLY=no
[ "${1:-}" = "--macos" ] && MACOS_ONLY=yes

export IPHONEOS_DEPLOYMENT_TARGET=15.0
export MACOSX_DEPLOYMENT_TARGET=12.0

HOST=$(rustc -vV | sed -n 's/^host: //p')
case "$HOST" in
    *-apple-darwin) ;;
    *) echo "error: XCFrameworks can only be built on macOS" >&2; exit 1 ;;
esac

if [ "$MACOS_ONLY" = yes ]; then
    TARGETS="$HOST"
else
    TARGETS="aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios $HOST"
fi

for target in $TARGETS; do
    echo "==> cargo build --release --target $target"
    cargo build --locked --release -p vchecklib-ffi --lib --target "$target"
done

rm -rf "$BUILD"
mkdir -p "$BUILD/headers" "$BUILD/swift"

echo "==> generating Swift bindings"
# Bindings are read from an unstripped debug build: the release profile strips
# the metadata symbols uniffi-bindgen needs. The interface is identical.
cargo build --locked -q -p vchecklib-ffi --lib
cargo run --locked -q -p vchecklib-ffi --features bindgen --bin uniffi-bindgen -- \
    generate target/debug/libvchecklib_ffi.dylib --language swift --no-format \
    --config crates/vchecklib-ffi/bindgen.toml --out-dir "$BUILD/swift"
cp "$BUILD/swift/VCheckLibFFI.h" "$BUILD/headers/"
# SwiftPM and Xcode look for exactly this file name.
cp "$BUILD/swift/VCheckLibFFI.modulemap" "$BUILD/headers/module.modulemap"

mkdir -p "$PACKAGE/Sources/VCheckLibBindings" "$PACKAGE/Sources/VCheckLib/Generated"
cp "$BUILD/swift/VCheckLibBindings.swift" "$PACKAGE/Sources/VCheckLibBindings/VCheckLibBindings.swift"
cargo run --locked -q -p vchecklib-ffi --example reason_codes -- swift \
    > "$PACKAGE/Sources/VCheckLib/Generated/ReasonCodes.swift"

set -- -library "target/$HOST/release/$LIB" -headers "$BUILD/headers"
if [ "$MACOS_ONLY" = no ]; then
    mkdir -p "$BUILD/ios-simulator"
    lipo -create \
        "target/aarch64-apple-ios-sim/release/$LIB" \
        "target/x86_64-apple-ios/release/$LIB" \
        -output "$BUILD/ios-simulator/$LIB"
    set -- "$@" \
        -library "target/aarch64-apple-ios/release/$LIB" -headers "$BUILD/headers" \
        -library "$BUILD/ios-simulator/$LIB" -headers "$BUILD/headers"
fi

rm -rf "$PACKAGE/VCheckLibFFI.xcframework"
echo "==> xcodebuild -create-xcframework"
xcodebuild -create-xcframework "$@" -output "$PACKAGE/VCheckLibFFI.xcframework" >/dev/null
echo "built $PACKAGE/VCheckLibFFI.xcframework"
du -sh "$PACKAGE/VCheckLibFFI.xcframework"/*/ 2>/dev/null || true
