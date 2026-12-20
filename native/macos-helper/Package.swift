// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "t3nokvm-macos",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "t3nokvm-macos", targets: ["T3NoKVMMacOS"])
    ],
    targets: [
        .executableTarget(
            name: "T3NoKVMMacOS",
            path: "Sources/T3NoKVMMacOS",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("ApplicationServices"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("IOKit"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("ScreenCaptureKit"),
                .linkedFramework("Security"),
            ]
        )
    ]
)
