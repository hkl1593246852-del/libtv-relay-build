#!/bin/bash
# Build liblibtvrelay.dylib for arm64 iOS 15.6+ on macOS with Xcode command line tools.
set -euo pipefail
cd "$(dirname "$0")"

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
xcrun --sdk iphoneos clang \
  -arch arm64 \
  -miphoneos-version-min=15.6 \
  -isysroot "$SDK" \
  -dynamiclib \
  -fobjc-arc \
  -framework Foundation \
  -framework UIKit \
  -install_name @executable_path/liblibtvrelay.dylib \
  -o liblibtvrelay.dylib \
  LibTVRelayHook.m

lipo -info liblibtvrelay.dylib
echo "built: $(pwd)/liblibtvrelay.dylib"
