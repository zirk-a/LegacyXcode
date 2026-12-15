# macOS Sequoia Patch

Xcode 13.4.1 compatibility for ARM64 and x86_64 Macs running macOS 15.0–15.3. The patch adapts AppKit compatibility and localized strings.

## Installation

Open `Install-Sequoia-Patch.command` and select Xcode 13.4.1. Keep Xcode and its backup on the same volume. Install LegacyXcode after applying this patch.

## Restoration

Uninstall LegacyXcode first if installed, then open `Restore-Sequoia-Patch.command` and select Xcode.

The universal patch is checked for installation, individual Mach-O signatures and restoration on Apple Silicon. Native Intel GUI compatibility remains unverified.
