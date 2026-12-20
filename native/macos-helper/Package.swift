// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "nokvm-macos",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "nokvm-macos", targets: ["NoKVMMacOS"])
    ],
    targets: [
        .executableTarget(
            name: "NoKVMMacOS",
            path: "Sources/NoKVMMacOS",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("ApplicationServices"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("ScreenCaptureKit"),
            ]
        )
    ]
)
