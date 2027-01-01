#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/.."
bash Scripts/build.sh iphonesimulator
app="$PWD/build/Derived-iphonesimulator/Build/Products/Release-iphonesimulator/TwinLink.app"
bundle="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Info.plist")"
device="$(xcrun simctl list devices available --json | python3 -c '
import json, sys
devices=json.load(sys.stdin)["devices"]
for runtime in sorted(devices, reverse=True):
    if ".iOS-" not in runtime:
        continue
    phones=[p for p in devices[runtime] if p["name"].startswith("iPhone ") and p["state"]=="Shutdown"]
    if phones:
        chosen=next((p for p in phones if p["name"].endswith(" Pro")),phones[0])
        print(chosen["udid"])
        break
')"
[[ -n "$device" ]] || { echo "No available iPhone simulator" >&2; exit 1; }
trap 'xcrun simctl shutdown "$device" >/dev/null 2>&1 || true' EXIT
xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" "$app"
xcrun simctl ui "$device" appearance light
xcrun simctl status_bar "$device" override --time '9:41' --batteryState charged --batteryLevel 100
data="$(xcrun simctl get_app_container "$device" "$bundle" data)"
result="$data/Documents/bridge-check"
[[ ! -e "$result" ]] || { echo "Unexpected prior simulator state"; exit 1; }
xcrun simctl launch "$device" "$bundle" --core-smoke -AppleLanguages '(zh-Hans)' -AppleLocale zh_CN
for attempt in {1..60}; do
  if [[ -f "$result" ]] && grep -Fxq 'Swift-C-Go-AnyTLS-OK' "$result"; then
    echo "Native Swift to Go AnyTLS inspection and validation passed"
    sleep 3
    xcrun simctl io "$device" screenshot --type=png build/TwinLink-simulator.png
    xcrun simctl terminate "$device" "$bundle"
    result="$data/Documents/diagnostic-check"
    [[ ! -e "$result" ]] || { echo "Unexpected diagnostic state"; exit 1; }
    xcrun simctl launch "$device" "$bundle" --core-smoke --diagnostic-screen -AppleLanguages '(zh-Hans)' -AppleLocale zh_CN
    for retry in {1..40}; do
      if [[ -f "$result" ]] && grep -Fxq 'Swift-C-Go-AnyTLS-OK' "$result"; then
        sleep 2
        xcrun simctl io "$device" screenshot --type=png build/TwinLink-diagnostics.png
        echo "Diagnostic report, field allowlist and synthetic view passed"
        exit 0
      fi
      sleep 1
    done
    echo "The simulator did not finish the diagnostic check" >&2
    exit 1
  fi
  sleep 1
done
echo "The simulator did not complete its native bridge check" >&2
exit 1
