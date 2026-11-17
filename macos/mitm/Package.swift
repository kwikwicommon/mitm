// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "mitm",
    platforms: [
        .macOS("11.0")
    ],
    products: [
        .library(name: "mitm", targets: ["mitm"])
    ],
    dependencies: [
        .package(name: "FlutterFramework", path: "../FlutterFramework")
    ],
    targets: [
        .target(
            name: "mitm",
            dependencies: [
                .product(name: "FlutterFramework", package: "FlutterFramework")
            ]
        )
    ]
)
