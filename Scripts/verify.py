#!/usr/bin/env python3
"""Validate the actual Xcode product before it can be packaged."""
import plistlib
import platform
from pathlib import Path
import subprocess
import sys

def read(file):
    with file.open("rb") as f:
        return plistlib.load(f)

def verify(app, sdk):
    assert sdk in ("iphoneos", "iphonesimulator")
    arch = "arm64" if sdk == "iphoneos" else platform.machine()
    assert arch in ("arm64", "x86_64")
    ext = app / "PlugIns" / "PacketTunnel.appex"
    a = read(app / "Info.plist")
    b = read(ext / "Info.plist")
    assert b["CFBundleIdentifier"] == a["CFBundleIdentifier"] + ".PacketTunnel"
    assert a["CFBundleVersion"] == b["CFBundleVersion"]
    assert a["CFBundleShortVersionString"] == b["CFBundleShortVersionString"]
    assert a["TwinKeychainGroup"] == b["TwinKeychainGroup"]
    assert b["NSExtension"]["NSExtensionPointIdentifier"] == "com.apple.networkextension.packet-tunnel"
    assert b["NSExtension"]["NSExtensionPrincipalClass"].endswith(".PacketTunnelProvider")
    for folder, info in [(app,a), (ext,b)]:
        executable = folder / info["CFBundleExecutable"]
        assert executable.is_file() and executable.stat().st_size > 1024*1024
        assert info["DTPlatformName"] == sdk
        subprocess.run(["xcrun","lipo",str(executable),"-verify_arch",arch], check=True)
        print(info["CFBundleName"], sdk, arch, executable.stat().st_size, "bytes")
    assert (app/"LICENSE.txt").is_file() and (app/"ThirdParty.txt").is_file()
    assert (app/"Assets.car").is_file()
    for file in app.rglob("*"):
        if file.name == "_CodeSignature" and sdk == "iphoneos":
            raise RuntimeError("Unexpected device signature")
        if file.suffix.lower() in {".p12", ".p8", ".pem", ".mobileprovision", ".key", ".pub", ".yaml", ".yml", ".conf"}:
            raise RuntimeError("Unexpected private or configuration file")
    print("App, embedded packet tunnel, shared access group and resources verified")

if __name__=="__main__":
    verify(Path(sys.argv[1]), sys.argv[2])
