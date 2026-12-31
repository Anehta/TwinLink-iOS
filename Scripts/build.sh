#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/.."
sdk="${1:-iphoneos}"
arch=arm64
goarch=arm64
case "$sdk" in
  iphoneos) triple=arm64-apple-ios16.0; destination='generic/platform=iOS' ;;
  iphonesimulator)
    case "$(uname -m)" in
      arm64) ;;
      x86_64) arch=x86_64; goarch=amd64 ;;
      *) echo "Unsupported simulator host architecture" >&2; exit 2 ;;
    esac
    triple="$arch-apple-ios16.0-simulator"
    destination='generic/platform=iOS Simulator'
    ;;
  *) echo "Choose iphoneos or iphonesimulator" >&2; exit 2 ;;
esac
command -v xcodegen >/dev/null || { echo "Install XcodeGen with brew install xcodegen"; exit 2; }
export GOTOOLCHAIN=local
export GOMAXPROCS="${GOMAXPROCS:-3}"
root="$PWD"
mkdir -p "build/$sdk"
(
  export GOOS=ios GOARCH="$goarch" CGO_ENABLED=1
  export CC="$(xcrun --sdk "$sdk" -f clang)"
  export CXX="$(xcrun --sdk "$sdk" -f clang++)"
  export CGO_CFLAGS="-target $triple -isysroot $(xcrun --sdk "$sdk" --show-sdk-path)"
  export CGO_CXXFLAGS="$CGO_CFLAGS"
  export CGO_LDFLAGS="$CGO_CFLAGS"
  cd Core
  go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w" -buildmode=c-archive \
    -o "$root/build/$sdk/libtwinlink.a" ./cmd/twinlink
  go mod verify
  cd ..
  python3 Scripts/notices.py
)
cp LICENSE build/LICENSE.txt
xcrun swift Scripts/icon.swift
xcodegen generate --spec project.yml
xcodebuild -project TwinLink.xcodeproj -scheme TwinLink -configuration Release \
  -sdk "$sdk" -destination "$destination" -derivedDataPath "$root/build/Derived-$sdk" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO ARCHS="$arch" ONLY_ACTIVE_ARCH=YES \
  COMPILER_INDEX_STORE_ENABLE=NO -quiet build
app="$root/build/Derived-$sdk/Build/Products/Release-$sdk/TwinLink.app"
python3 Scripts/verify.py "$app" "$sdk"
if [[ "$sdk" == "iphoneos" ]]; then
  temp="$(mktemp -d "$root/build/stage.XXXXXX")"
  mkdir -p "$temp/Payload"
  ditto "$app" "$temp/Payload/TwinLink.app"
  ditto -c -k --norsrc --keepParent "$temp/Payload" "$root/build/TwinLink-unsigned.ipa"
  shasum -a 256 "$root/build/TwinLink-unsigned.ipa"
fi
