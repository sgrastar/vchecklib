#!/bin/sh
# Generates the Kotlin bindings for the same FFI contract the Swift SDK uses.
# scripts/check-kotlin.sh compiles and runs them. Packaging them into an AAR
# with the Android native libraries is planned for the Kotlin SDK milestone.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
OUT="${1:-$ROOT/build/kotlin}"
case "$(uname -s)" in
    Darwin) LIB=target/debug/libvchecklib_ffi.dylib ;;
    *) LIB=target/debug/libvchecklib_ffi.so ;;
esac
cargo build --locked -q -p vchecklib-ffi --lib
cargo run --locked -q -p vchecklib-ffi --features bindgen --bin uniffi-bindgen -- \
    generate "$LIB" --language kotlin --no-format \
    --config crates/vchecklib-ffi/bindgen.toml --out-dir "$OUT"
find "$OUT" -name '*.kt'
