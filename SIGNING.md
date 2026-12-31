# Windows 用户的可选签名流程

通常只需要构建未签名包。先确认签名团队、证书来源和权限，再决定是否启用签名。项目不需要用户的 Apple ID 密码、SSH 密钥或代理订阅。

## 核对两个目标

个人开发或 Ad Hoc 测试需要有效的苹果开发者团队、带私钥的签名证书和两个独立的 iOS 描述文件。

| 项目 | 主 App | 扩展 |
| --- | --- | --- |
| 显式 Bundle ID 示例 | `org.example.twinlink` | `org.example.twinlink.PacketTunnel` |
| Network Extensions | Packet Tunnel | Packet Tunnel |
| Keychain Access Group | 同一 App ID 前缀 + 主 Bundle ID + `.shared` | 与主 App 一致 |
| 设备 | 包含目标 iPhone | 包含同一台 iPhone |

两份文件的团队、App ID 前缀和签名类型需一致。新团队可以自行选择主 App 的 ID 和扩展后缀。例如主 App 使用 `org.example.twinlink` 时，扩展可使用 `org.example.twinlink.vpn`。签名脚本按两份描述文件写入包内标识和共享钥匙串组，启动时从内置的 PacketTunnel.appex 读取实际扩展标识。无需改动苹果签发的描述文件。

两个程序可以共用同一张签名证书。一个固定 App ID 的描述文件只授权对应的程序。请保留两个目标、各自的独立 ID 和 Packet Tunnel 权限。请勿将同一个描述文件重复使用或删掉扩展。参考 [Apple 对 App ID 的说明](https://developer.apple.com/help/glossary/app-id/)。

在 Windows 或 Mac 用 Python 3.10+ 运行下列检查。路径指向仓库外自己的文件。

```powershell
py -3 -B Scripts/profiles.py C:\Signing\App.mobileprovision C:\Signing\PacketTunnel.mobileprovision
```

Windows 通过系统 SignedCms 读取签名内容，检查内嵌签名完整性。工具只输出是否相容，没有联网、上传文件或打印设备标识的步骤。它检查共同设备、有效期、共同证书、Bundle ID 和权限。仍须确认特定 iPhone 已登记、证书受信任且持有匹配的私钥。它无法保证苹果未撤销证书。

## 可选的 GitHub 签名

只使用你有权使用且信任的签名身份。签名任务会在 GitHub 的临时 Mac 上处理证书和描述文件，签名期间有权限接触它们的代码必须可信。若不接受这个条件，只做无签名构建。

1. 在本机安装 [age](https://github.com/FiloSottile/age)，在仓库外运行 `age-keygen -o TwinLink.agekey`。妥善备份此文件，只使用输出里以 `age1` 开头的收件人公钥。不要把解密私钥交给 GitHub。
2. 在 GitHub 的 **Settings → Environments** 创建 `ios-signing`，限制部署分支为 `main`，设置 Required reviewers。若自己发起和审批，选用与实际审核人匹配的自审规则。检查工作流及 Scripts 变更再批准。不要把签名凭据置于普通仓库变量或提交历史。
3. 在该环境的 **Environment secrets** 单独添加以下五项。Base64 只是编码。每项须符合 GitHub 的大小限制。不要用公开文件存储大文件。

| 名称 | 内容 |
| --- | --- |
| `P12_BASE64` | 签名证书与私钥的 .p12 文件编码 |
| `P12_PASSWORD` | .p12 导出密码 |
| `APP_PROFILE_BASE64` | 主 App 的 .mobileprovision 文件编码 |
| `TUNNEL_PROFILE_BASE64` | 扩展的 .mobileprovision 文件编码 |
| `AGE_RECIPIENT` | 本地生成的独立 age 收件人公钥 |

4. 由个人仓库所有者在 **Actions → TwinLink iOS → Run workflow** 选择 main，勾选签名选项。测试和无签名打包通过后，独立的签名任务才会请求环境授权。签名脚本检查描述文件、临时导入证书，依次签扩展和 App，再检查签名与权限。普通构建的未签名包仍公开可下载。
5. 从 `TwinLink-private-delivery` 下载密文并解压，用本机保管的私钥运行 `age -d -i TwinLink.agekey -o TwinLink.ipa TwinLink.ipa.age`。签名包内有设备登记信息，不要公开。分发仍受苹果相应渠道与测试设备限制。

如果使用其他签名服务，先确认它能保留扩展、两个 App ID、两套权限和共享钥匙串。不要提供仓库写权限、服务器凭据、订阅或 Apple ID 密码。

参考 [Apple 的描述文件说明](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)、[GitHub 环境保护](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)及 [Secrets 限制](https://docs.github.com/en/actions/reference/security/secrets)。
