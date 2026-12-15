# LegacySwift — iOS ARM64 0.1

Swift 5.6.3 frontends for ARM64 iOS hosts with a compatible jailbreak and execution environment.

- `ios-arm64/toolchains/swift563-legacy/usr/bin/swift-frontend`: legacy target frontend.
- `ios-arm64/toolchains/swift563-arm64/usr/bin/swift-frontend`: ARM64 target frontend.

Use the matching SDK and Swift resource directory for the selected target. Preserve executable permissions and the supplied signing permissions. ARMv7 application builds also require the corresponding runtime and linking tools.
