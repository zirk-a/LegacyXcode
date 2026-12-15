# Swift compiler for Intel Macs

Swift 5.6.3 frontend for macOS x86_64. Download the Intel compiler package and the shared ARMv7 runtime; follow the [installation guide](README.md#install). For standalone compilation, the frontend is `bin/swift-frontend`; supply the matching SDK and resource directory:

```sh
./bin/swift-frontend -target armv7-apple-ios7.0 -sdk "$SDK" -resource-dir "$SWIFT_RESOURCES" -emit-object main.swift -o main.o
```

The legacy linking profile determines the final application deployment version. See [LegacySwift](https://github.com/zirk-a/LegacySwift). Host validation to date covers Apple Silicon only.
