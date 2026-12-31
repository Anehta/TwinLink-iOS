#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in, single-use Mac runner only. Publish only the age-encrypted output."""
import base64
import hashlib
import os
from pathlib import Path
import plistlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile
from profiles import decode, verify_pair, require, ProfileError


def run(*args):
    proc = subprocess.run([str(v) for v in args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
    require(proc.returncode == 0, "签名工具运行失败。请核对证书、密码、描述文件和加密收件人。")
    return proc.stdout


def extract(ipa, tmp):
    # Only unpack the device archive produced by this workflow run.
    with zipfile.ZipFile(ipa) as archive:
        entries = archive.infolist()
        total = sum(i.file_size for i in entries)
        require(0 < total < 512 * 1024 * 1024, "安装包大小异常")
        for item in entries:
            path = Path(item.filename)
            require(not path.is_absolute() and ".." not in path.parts and path.parts[0] == "Payload", "安装包目录异常")
            require((item.external_attr >> 16) & 0o170000 != 0o120000, "安装包中含符号链接")
        archive.extractall(tmp)
    app = tmp / "Payload" / "TwinLink.app"
    ext = app / "PlugIns" / "PacketTunnel.appex"
    require(set((tmp / "Payload").iterdir()) == {app} and set((app / "PlugIns").iterdir()) == {ext}, "安装包目标不符")
    for directory, executable in [(app, "TwinLink"), (ext, "PacketTunnel")]:
        binary = directory / executable
        require(binary.is_file(), "安装包不完整")
        binary.chmod(0o755)
    return app, ext


def configure(folder, profile, pair, extension, tmp):
    info = folder / "Info.plist"
    values = plistlib.loads(info.read_bytes())
    if extension:
        require(values["NSExtension"]["NSExtensionPointIdentifier"] == "com.apple.networkextension.packet-tunnel", "扩展类型错误")
    values["CFBundleIdentifier"] = pair.base + (".PacketTunnel" if extension else "")
    values["TwinKeychainGroup"] = pair.group
    info.write_bytes(plistlib.dumps(values, fmt=plistlib.FMT_BINARY))
    shutil.copyfile(profile, folder / "embedded.mobileprovision")
    ent_file = tmp / ("extension.plist" if extension else "app.plist")
    ent_file.write_bytes(plistlib.dumps(pair.entitlements(extension)))
    return ent_file


def sign_and_encrypt(ipa, output):
    require(sys.platform == "darwin", "签名只能在 Mac 上执行")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "需要手动发起的 GitHub 托管构建")
    require(os.environ.get("GITHUB_REF") == "refs/heads/main", "仅支持 main 分支")
    env = {k: os.environ.pop(k, "") for k in ("P12_BASE64", "P12_PASSWORD", "APP_PROFILE_BASE64", "TUNNEL_PROFILE_BASE64", "AGE_RECIPIENT")}
    require(all(env.values()), "受保护环境的签名参数不完整")
    recipient = env["AGE_RECIPIENT"].strip()
    require(re.fullmatch("age1[a-z0-9]{58}", recipient), "需要独立的 age 公钥")
    require(not output.exists() and output.name.endswith(".ipa.age"), "输出文件名不正确")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"], prefix="codesign-") as workdir:
        tmp = Path(workdir)
        cert = tmp / "identity.p12"
        app_profile = tmp / "app.mobileprovision"
        ext_profile = tmp / "ext.mobileprovision"
        for key, dest in [("P12_BASE64", cert), ("APP_PROFILE_BASE64", app_profile), ("TUNNEL_PROFILE_BASE64", ext_profile)]:
            dest.write_bytes(base64.b64decode("".join(env.pop(key).split()), validate=True))
        pair = verify_pair(decode(app_profile), decode(ext_profile))
        app, ext = extract(ipa, tmp)
        chain = tmp / "one-use.keychain-db"
        password = secrets.token_urlsafe(32)
        security = "/usr/bin/security"
        codesign = "/usr/bin/codesign"
        run(security, "create-keychain", "-p", password, chain)
        try:
            run(security, "set-keychain-settings", "-lut", "600", chain)
            run(security, "unlock-keychain", "-p", password, chain)
            run(security, "import", cert, "-k", chain, "-P", env.pop("P12_PASSWORD"), "-T", codesign)
            cert.unlink()
            run(security, "set-key-partition-list", "-S", "apple-tool:,apple:", "-s", "-k", password, chain)
            valid = run(security, "find-identity", "-v", "-p", "codesigning", chain).decode()
            # Match the identifiers printed by macOS, never display them.
            candidates = {hashlib.sha1(c).hexdigest().upper() for c in pair.certificates}
            matched = set(re.findall(r"\b[0-9A-F]{40}\b", valid)) & candidates
            require(len(matched) == 1, "签名身份和描述文件不匹配，或证书不受信任")
            identity = matched.pop()
            for folder, profile, is_extension in [(ext, ext_profile, True), (app, app_profile, False)]:
                ent = configure(folder, profile, pair, is_extension, tmp)
                run(codesign, "--force", "--sign", identity, "--keychain", chain, "--generate-entitlement-der",
                    "--timestamp=none", "--entitlements", ent, folder)
                run(codesign, "--verify", "--strict", folder)
                actual = plistlib.loads(run(codesign, "--display", "--entitlements", "-", folder))
                require(actual == pair.entitlements(is_extension), "签名后的权限与目标不一致")
            run(codesign, "--verify", "--deep", "--strict", app)
        finally:
            run(security, "delete-keychain", chain)
        signed = tmp / "TwinLink.ipa"
        run("/usr/bin/ditto", "-c", "-k", "--norsrc", "--keepParent", tmp / "Payload", signed)
        run("age", "-r", recipient, "-o", output, signed)
        with output.open("rb") as stream:
            require(stream.readline() == b"age-encryption.org/v1\n", "签名包加密失败")
    print("Both targets signed and checked. Only ciphertext is retained.")


if __name__ == "__main__":
    try:
        sign_and_encrypt(Path("input/TwinLink-unsigned.ipa"), Path("TwinLink.ipa.age"))
    except ProfileError as error:
        sys.exit(str(error))
    except Exception:
        # In particular, never display subprocess arguments, profile data or paths.
        sys.exit("签名未完成。为避免输出敏感信息已省略工具参数。")
