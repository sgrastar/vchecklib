#!/bin/sh
# Everything CI runs for the Rust workspace. Run it before sending a change.
set -eu
cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; "$@"; }

step cargo fmt --all -- --check
step cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

# Feature matrix: every format must build and pass its unit tests on its own,
# and the core must build with nothing enabled.
step cargo check --locked -p vchecklib-core --no-default-features
for feature in sd-jwt jwt-vc mdoc w3c-di x509 status; do
    step cargo test --locked -q -p vchecklib-core --no-default-features --features "$feature"
done
step cargo test --locked -q -p vchecklib-core --all-features
step cargo check --locked -p vchecklib --no-default-features
step cargo check --locked -p vchecklib --no-default-features --features sd-jwt
step cargo test --locked -q -p vchecklib
step cargo test --locked -q --workspace --all-features

step cargo doc --locked --no-deps -p vchecklib -p vchecklib-core -p vchecklib-crypto --all-features
step python3 scripts/dependencies.py check

# The committed reports must match the code.
mkdir -p build
python3 scripts/dependencies.py report > build/dependency-report.md
cargo run --locked -q -p vchecklib-ffi --example reason_codes -- list > build/reason-codes.txt
if [ -f docs/dependencies/dependency-report.md ]; then
    step diff -u docs/dependencies/dependency-report.md build/dependency-report.md
fi
rm -rf build/sbom
python3 scripts/dependencies.py sbom build/sbom > /dev/null
step diff -ru docs/dependencies/sbom build/sbom
if [ -f docs/reference/reason-codes.txt ]; then
    step diff -u docs/reference/reason-codes.txt build/reason-codes.txt
fi
printf '\nAll checks passed.\n'
