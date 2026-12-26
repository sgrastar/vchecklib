// swift-tools-version: 6.0
import PackageDescription

// VCheckLibFFI.xcframework contains the Rust verification core. It is built by
// scripts/build-xcframework.sh; release archives ship it prebuilt, so users
// of this package do not need a Rust toolchain.
let package = Package(
    name: "VCheckLib",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "VCheckLib", targets: ["VCheckLib"])
    ],
    targets: [
        .binaryTarget(name: "VCheckLibFFI", path: "VCheckLibFFI.xcframework"),
        // Generated UniFFI glue. An implementation detail: VCheckLib does not
        // re-export it, and its API carries no compatibility promise.
        .target(
            name: "VCheckLibBindings",
            dependencies: ["VCheckLibFFI"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .target(name: "VCheckLib", dependencies: ["VCheckLibBindings"]),
        .testTarget(name: "VCheckLibTests", dependencies: ["VCheckLib"]),
    ]
)
