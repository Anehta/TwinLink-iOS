#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check two Apple development or Ad Hoc profiles without printing account or device identifiers."""
from dataclasses import dataclass
from datetime import datetime, timezone
import plistlib
from pathlib import Path
import re
import subprocess
import sys

TUNNEL = "com.apple.developer.networking.networkextension"
KIND = "packet-tunnel-provider"
SUFFIX = ".PacketTunnel"


class ProfileError(ValueError):
    pass


def require(value, message):
    if not value:
        raise ProfileError(message)


def decode(path):
    # Only the temporary Mac signing job relies on security(1) to decode a CMS.
    # Windows uses SignedCms to check the embedded signature for offline inspection.
    path = Path(path).resolve(strict=True)
    require(path.is_file() and 0 < path.stat().st_size < 2_000_000, "描述文件大小异常")
    if sys.platform == "darwin":
        args = ["/usr/bin/security", "cms", "-D", "-i", str(path)]
        data = None
    elif sys.platform == "win32":
        cmd = """
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$buffer = [System.IO.MemoryStream]::new()
[Console]::OpenStandardInput().CopyTo($buffer)
$cms = [System.Security.Cryptography.Pkcs.SignedCms]::new()
$cms.Decode($buffer.ToArray())
if ($cms.SignerInfos.Count -lt 1) { exit 2 }
$cms.CheckSignature($true)
$content = $cms.ContentInfo.Content
[Console]::OpenStandardOutput().Write($content, 0, $content.Length)
"""
        args = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd]
        data = path.read_bytes()
    else:
        raise ProfileError("读取描述文件请使用 macOS 或 Windows")
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    require(result.returncode == 0 and result.stdout, "无法解码描述文件或校验签名")
    return plistlib.loads(result.stdout)


@dataclass(frozen=True, repr=False)
class Pair:
    base: str
    tunnel: str
    prefix: str
    team: str
    debug: bool
    certificates: frozenset

    @property
    def group(self):
        return self.prefix + "." + self.base + ".shared"

    def entitlements(self, extension):
        name = self.tunnel if extension else self.base
        return {
            "application-identifier": self.prefix + "." + name,
            "com.apple.developer.team-identifier": self.team,
            "get-task-allow": self.debug,
            TUNNEL: [KIND],
            "keychain-access-groups": [self.group],
        }


def verify_pair(app, extension):
    now = datetime.now(timezone.utc)
    parsed = []
    for label, doc in [("主 App", app), ("VPN 扩展", extension)]:
        require("iOS" in doc.get("Platform", []), label + " 不是 iOS 描述文件")
        date = doc.get("ExpirationDate")
        require(isinstance(date, datetime), label + " 缺少到期时间")
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        require(date > now, label + " 描述文件已过期")
        require(doc.get("ProvisionedDevices") and not doc.get("ProvisionsAllDevices"), label + " 须为已注册设备的开发或 Ad Hoc 描述文件")
        team = doc.get("TeamIdentifier", [])
        prefix = doc.get("ApplicationIdentifierPrefix", [])
        require(len(team) == len(prefix) == 1, label + " 团队标识不明确")
        ent = doc["Entitlements"]
        require(ent.get("com.apple.developer.team-identifier") == team[0], label + " 团队标识不匹配")
        caps = ent.get(TUNNEL, [])
        require(isinstance(caps, list) and KIND in caps, label + " 缺少 packet-tunnel-provider 权限")
        app_id = ent.get("application-identifier", "")
        require(app_id.startswith(prefix[0] + "."), label + " App ID 前缀无效")
        bundle = app_id[len(prefix[0]) + 1:]
        require(re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", bundle), label + " 需要明确的 App ID，不能用通配符")
        parsed.append((team[0], prefix[0], bundle, bool(ent.get("get-task-allow", False))))
    team, prefix, base, debug = parsed[0]
    require(parsed[1][:2] == (team, prefix), "两个目标必须来自同一团队且有相同 App ID 前缀")
    tunnel = parsed[1][2]
    require(tunnel.startswith(base + "."), "VPN 扩展须有独立的 Bundle ID，以主 App 的完整 ID 和点号开头")
    require(parsed[1][3] == debug, "两个描述文件的签名类型不同")
    require(set(app["ProvisionedDevices"]) & set(extension["ProvisionedDevices"]), "两个描述文件没有共同的测试设备")
    certs = frozenset(app.get("DeveloperCertificates", [])) & frozenset(extension.get("DeveloperCertificates", []))
    require(certs and all(isinstance(c, bytes) and c for c in certs), "两个描述文件没有共同的签名证书")
    pair = Pair(base, tunnel, prefix, team, debug, certs)
    for doc in (app, extension):
        groups = doc["Entitlements"].get("keychain-access-groups", [])
        require(pair.group in groups or prefix + ".*" in groups, "描述文件不允许共享相同的钥匙串组")
    return pair


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("python Scripts/profiles.py App.mobileprovision PacketTunnel.mobileprovision")
    try:
        verify_pair(decode(sys.argv[1]), decode(sys.argv[2]))
    except ProfileError as error:
        sys.exit(str(error))
    except Exception:
        sys.exit("读取失败。请确认两份文件均为原始 iOS 描述文件。")
    print("两份描述文件的权限、团队、证书及设备范围相容。仍需确认本机在设备列表内、证书受信任且与私钥匹配。")
