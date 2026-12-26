#!/bin/sh
# Generates the Kotlin bindings, compiles them together with a smoke test and
# runs it on the JVM against the shared fixtures.
#
# Needs: a JDK, `kotlinc` on PATH, and the JNA jar. Point JNA_JAR at the jar,
# or place it at build/kotlin-tools/jna.jar. Nothing is downloaded here.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
JNA_JAR="${JNA_JAR:-$ROOT/build/kotlin-tools/jna.jar}"
command -v kotlinc > /dev/null || { echo "kotlinc not found on PATH" >&2; exit 2; }
[ -f "$JNA_JAR" ] || { echo "JNA jar not found: set JNA_JAR or place it at $JNA_JAR" >&2; exit 2; }

OUT="$ROOT/build/kotlin"
rm -rf "$OUT"
scripts/generate-kotlin-bindings.sh "$OUT" > /dev/null

echo "==> kotlinc (bindings and smoke test)"
kotlinc -nowarn -classpath "$JNA_JAR" -include-runtime -d "$OUT/smoke.jar" \
    "$OUT/io/vchecklib/ffi/vchecklib_ffi.kt" packages/kotlin/smoke/Smoke.kt

echo "==> run"
java -Djna.library.path="$ROOT/target/debug" -classpath "$OUT/smoke.jar:$JNA_JAR" SmokeKt "$ROOT/test-vectors"
