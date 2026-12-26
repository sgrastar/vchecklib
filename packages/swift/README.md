# VCheckLib (Swift)

Swift Package for vchecklib, a verifier-only SDK for digital credentials.
It wraps the Rust verification core through a prebuilt XCFramework and adds
no verification logic of its own.

```swift
import VCheckLib

let verifier = try Verifier()
let report = try await verifier.inspect(.text(rawCredential))
print(report.verdict, report.check(.issuerSignature).code)
```

See the [Swift quickstart](../../docs/quickstart/swift.md).

## Layout

| Path | |
|---|---|
| `Sources/VCheckLib` | The public API, hand written |
| `Sources/VCheckLib/Generated/ReasonCodes.swift` | Generated from the core's reason-code list |
| `Sources/VCheckLibBindings` | Generated UniFFI glue; internal |
| `VCheckLibFFI.xcframework` | The core as a static library. Built, not committed |
| `Tests/VCheckLibTests` | Runs the fixture manifest shared with the Rust SDK |

## Building from source

Needs Rust (with the `aarch64-apple-ios`, `aarch64-apple-ios-sim` and
`x86_64-apple-ios` targets) and Xcode.

```console
$ ../../scripts/build-xcframework.sh           # all slices
$ ../../scripts/build-xcframework.sh --macos   # host only, enough for `swift test`
$ swift test
```
