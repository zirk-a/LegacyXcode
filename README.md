# LegacyXcode

Develop native applications for older iPhones, iPads and iPod touch devices directly in Xcode. LegacyXcode extends Xcode 13.4.1 with ARMv7 toolchains, compatibility runtimes and application packaging for iOS versions no longer supported by modern Xcode.

It is intended for developers who want to write new applications for legacy devices, port existing applications, or reuse modern code in a native legacy iOS application. You can work from the Xcode interface instead of assembling a separate build pipeline for every project.

## Features

- Swift 5.6.3, Objective-C, Objective-C++, C, C++, Assembly, Go and Rust in mixed-language native application targets.
- Six project templates and support for existing native Xcode targets configured for the LegacySwift backend.
- Linking and post-linking with target-specific compatibility libraries.
- Optional Adaptive mode: one ARMv7 IPA contains separate iOS 4 and iOS 5+ payloads, selected at launch. Only the matching payload is loaded.
- Embedded WebAssembly using WAMR or CyberKit, with optional JIT for CyberKit where the device and signing configuration permit it.
- IPA generation, build reports, and toolchain management from Xcode.

## Compatibility

| Target | Architecture | Support |
| --- | --- | --- |
| iOS 4.1 | ARMv7 | Experimental; validated on iOS 4.3.5 hardware only |
| iOS 4.3.5–10 | ARMv7 | LegacySwift; validated on representative real devices |
| iOS 11–15.5 | ARM64 | Standard Xcode toolchain and templates, not the ARMv7 compatibility backend |

Requires Xcode 13.4.1, Python 3, Xcode command-line tools, `ldid` for signing where required, and a compatible jailbroken device to install and run the generated legacy IPA. Packages are available for Apple Silicon and Intel Macs. Host validation to date covers Apple Silicon only. For macOS 15.0–15.3 see the [Sequoia compatibility guide](Sequoia/README.md).

## Install

1. Download [the installer](https://github.com/zirk-a/LegacyXcode/releases/download/v0.3/Install-LegacyXcode.command) and the required runtime below.
2. Download the compiler for your Mac and any optional components you need. Keep all `.tar.gz` packages compressed in the same folder.
3. Open the installer, select Xcode 13.4.1, the package folder, the components and the installation location (an external disk is supported).
4. Open Xcode after installation completes.

| Package | Apple Silicon | Intel |
| --- | --- | --- |
| Required ARMv7 runtime | [Download](https://github.com/zirk-a/LegacySwift/releases/download/v0.1/LegacySwift-0.1-runtime-ios-armv7.tar.gz) | Same runtime |
| Swift compiler | [Download](https://github.com/zirk-a/LegacyXcode/releases/download/v0.1/LegacySwift-0.1-macos-arm64.tar.gz) | [Download](https://github.com/zirk-a/LegacyXcode/releases/download/v0.1/LegacySwift-0.1-macos-x86_64.tar.gz) |
| Go compiler (optional) | [Download](https://github.com/zirk-a/LegacyGo/releases/download/v0.1/LegacyGo-0.1-macos-arm64.tar.gz) | [Download](https://github.com/zirk-a/LegacyGo/releases/download/v0.1/LegacyGo-0.1-macos-x86_64.tar.gz) |
| Rust compiler (optional) | [Download](https://github.com/zirk-a/LegacyRust/releases/download/v0.1/LegacyRust-0.1-macos-arm64.tar.gz) | [Download](https://github.com/zirk-a/LegacyRust/releases/download/v0.1/LegacyRust-0.1-macos-x86_64.tar.gz) |
| WAMR (optional) | [Download](https://github.com/zirk-a/LegacyWasm/releases/download/v0.1/LegacyWASM-0.1-ios-armv7.tar.gz) | Same runtime |
| CyberKit (optional) | [Download](https://github.com/zirk-a/LegacyWasm/releases/download/v0.3/LegacyCyberKit-0.3-ios-armv7.tar.gz) | Same runtime |

LegacyXcode 0.3 requires CyberKit 0.3. The compilers and the other packages are unchanged: packages already downloaded for 0.1 can be reused.

### Update from 0.2

Quit Xcode, download the [CyberKit 0.3 package](https://github.com/zirk-a/LegacyWasm/releases/download/v0.3/LegacyCyberKit-0.3-ios-armv7.tar.gz) and [the updater](https://github.com/zirk-a/LegacyXcode/releases/download/v0.3/Update-LegacyXcode.command) to your Downloads folder, then run:

```sh
bash ~/Downloads/Update-LegacyXcode.command
```

Your projects and the other packages are not touched. The previous version is kept, and `--undo` restores it.

The LegacyXcode Core is embedded in the installer. Standalone iOS-hosted Swift frontends are available separately in the [release](https://github.com/zirk-a/LegacyXcode/releases/tag/v0.1); they are not required to install LegacyXcode on a Mac.

## Create and build an application

1. Create a new Xcode project using a **Legacy Swift App**, **Legacy Objective-C App**, **Legacy Mixed App**, **Legacy Rust App**, **Legacy Go App** or **Legacy Full Stack App** template (availability depends on installed components).
2. Set **iOS Deployment Target** in the project settings.
3. Open the native application target's **Build Settings → Legacy Build Settings**.

| Setting | Recommended starting value |
| --- | --- |
| Build Backend | LegacySwift |
| Linking Backend | Automatic |
| Post-Linking Backend | Automatic |
| WebAssembly Runtime | Automatic, WAMR or CyberKit |
| Enable JIT | No, unless required and supported by the device |
| WebAssembly Startup | Normal. Fast (CyberKit only) makes large modules start much sooner |
| Keep Prepared WebAssembly Functions | No. Yes reuses the prepared functions at the next launch, with Fast |
| Keep WebAssembly Instance | No. Yes (CyberKit only) preserves memory and globals between calls |
| Hide Expected Deployment Warnings | Optional; full diagnostics remain in the report |

4. Select the **Legacy Build** scheme and press **⌘B**. The IPA and TXT build report are saved to Downloads. Install the IPA with your usual compatible legacy-device installation tools.

For one IPA spanning iOS 4 and later versions, select the experimental iOS 4.1 deployment target and set both linking and post-linking to **Adaptive**. Use **Automatic** for a conventional single-payload build. Existing native projects may use the same backend; external static dependencies can be supplied through the project dependency manifest. Third-party dependency compilation remains project-dependent.

Use **Legacy Build → Manage Toolchains…** to add components and access the installation and build cache. To remove LegacyXcode, run [the uninstaller](https://github.com/zirk-a/LegacyXcode/releases/download/v0.3/Uninstall-LegacyXcode.command); it allows you to retain installed packages. Restore any Sequoia patch separately after uninstalling LegacyXcode.

## Limitations

LegacyXcode does not backport all modern Apple frameworks or language/runtime features. Use APIs appropriate for your deployment target and validate applications on real hardware. Modern storyboards, scenes, arbitrary dependencies, and JIT availability are not guaranteed. Compatibility layers do not make an old operating system as secure as a modern one. JIT-enabled signing is distinct from verified JIT execution.

## Related projects

| Project | Purpose |
| --- | --- |
| [LegacyXcode](https://github.com/zirk-a/LegacyXcode) | Xcode integration, project templates and application packaging |
| [LegacySwift](https://github.com/zirk-a/LegacySwift) | Swift runtime and compatibility linkers |
| [LegacyGo](https://github.com/zirk-a/LegacyGo) | Go compiler and ARMv7 runtime |
| [LegacyRust](https://github.com/zirk-a/LegacyRust) | Rust compiler and ARMv7 target |
| [LegacyWasm](https://github.com/zirk-a/LegacyWasm) | WAMR and CyberKit embedded runtimes |

## Credits and licenses

See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and the `licenses/` directory for upstream components and their respective licenses. Apple SDKs and tools must be obtained separately through legitimate installations.

Special thanks to [J_W_I_](https://j-w-i.org/swiftios6.html) for the original Swift on iOS 6 research and inspiration. See also the [original guide](https://j-w-i.org/swiftonios6guidepart1.html).
LegacyXcode integration code is available under the [MIT License](LICENSE).
