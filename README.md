# TwinLink · iPhone

TwinLink 在一个 iOS Packet Tunnel 中组合 NetBird 和 Mihomo。使用自建 NetBird 管理服务登录，通过 HTTPS 导入 Clash Meta YAML，外网可以选择直连、单节点或订阅规则。支持 AnyTLS。界面为简体中文。

**实验版本** · iOS 16+ · ARM64 · 本项目与上游项目无隶属关系。

## 使用

1. 在已正确签名的设备上打开 TwinLink，填写可信的 NetBird HTTPS 管理地址和设备名。使用网页登录或一次性 Setup Key。服务器需允许设备码登录才能用网页登录。
2. 先选「直连」，连接并允许添加 VPN。用浏览器访问自己的私网服务，再打开「私网设备」查看握手时间和私网接收量。「空闲」的设备在有流量时才会尝试连接。「中继」表示使用的传输方式，仍需完成 WireGuard 握手才能传输私网数据。
3. 断开后进入「Clash 订阅」，粘贴 HTTPS 链接。要求 UTF-8、4 MiB 以内、包含内联 `proxies` 列表。刷新失败会保留现有配置。
4. 选择「单节点」并按 AnyTLS 筛选，或选择「订阅规则」并设置策略组。重新连接，分别测试私网和外网。不要同时启动另一个系统 VPN。

## 路由与隐私

- 同一个 `NEPacketTunnelFlow` 接收 IPv4 和 IPv6 包。NetBird 地址段和收到的私网路由优先。其余流量交给 Mihomo 的用户态网络栈。连接中私网未就绪时丢弃对应包，未匹配的运营商共享地址段也会丢弃。断开系统 VPN 后不提供系统级断网保护。
- 启动时将 NetBird 分配的 IPv4 和 IPv6 接口网段与默认路由一起交给 iOS。NetBird iOS SDK 通过进程内有界队列适配 WireGuard TUN，主应用不读取系统私有文件描述符。私网与外网分开排队，中继接收缓冲满时等待消费，关闭隧道时取消等待。
- 连接时提取可见私网设备的域名，私有 DNS 后缀使用本地响应。设备变更后请重新连接以更新域名。可用私网 IP 直接访问。自定义 NetBird DNS 区、出口节点和复杂动态路由未做完整支持。
- 订阅内的系统 TUN、端口、控制面、脚本和自定义根证书不参与接管。代理提供者专用订阅、部分本地文件选项和自建隧道协议不支持。规则集可为内联或 HTTPS 来源，地理规则可能需要额外数据下载。只使用可信订阅，留意证书验证提示。
- 默认外网 DNS 使用 Cloudflare 和阿里 DNS，部分可由订阅配置。钥匙串仅在同一设备的主 App 和扩展间共享。扩展可能在受保护的沙盒缓存网络状态和规则，正常停止时会清理。
- 不要提交个人订阅、管理地址、私钥、证书、配置文件或含敏感信息的日志。公开构建无须任何用户凭据。

## 连接诊断

连接后，用 Safari 访问私网服务。复现问题后保持 VPN 开启，回到首页打开「连接诊断」，确认时间已经刷新，点击「复制诊断日志」。也可以从「私网设备」或「设置」进入。复制使用本机剪贴板，10 分钟后过期。跨设备传送可以用「分享脱敏日志」自行选择去向。

- 报告按本次连接累计计数，每 5 秒在扩展内存采样，保留最近 60 组和 48 条事件。主应用仅在前台请求设备状态，断开时可在同一进程内查看上次成功取回的记录。强制退出后可能无法找回。
- 导出使用固定计数项和事件类别。只显示当前设备列表中的 P 编号、传输方式、握手距今秒数、WireGuard 字节和私网包数。不会导出主机名、地址、订阅、证书、账号、密钥、数据包内容或 SDK 原始日志，不自动上传。
- 发送方向中，`in` 是系统提交的私网包，`take` 是 TUN 取走的包，`tx` 是 WireGuard 交给传输层的包。回程中，`relay` 是中继交给接收队列的包，`wg` 是从队列交给 WireGuard 的包，`udp` 是直连收到的包，`out` 是交给 TUN 的解密包，`ios` 是提交给系统的私网包。系统拒绝写入时单独增加 `privateReject`。
- `pressure` 记录中继缓冲满载次数，`fullIn` 和 `fullOut` 记录私网队列溢出丢包，`blocked` 记录控制连接未就绪的丢包，`source` 记录源地址不匹配，`timeouts` 记录 NetBird 报告的握手检查超时。传输层包含握手及保活，不能直接用相邻层的差值计算丢包率。所有设备共用计数，无法单靠这些数字判定某个网站的状态。

## 构建和签名

公开仓库可手动运行 **Actions → TwinLink iOS → Run workflow**。仅使用标准托管运行器。默认不签名。构建在设备 SDK 上链接主 App 和扩展，验证两份 Info.plist 及 arm64 程序。下载产物 `TwinLink-unsigned.ipa`。**未签名 IPA 无法直接在普通 iPhone 安装。**

如果已有开发或 Ad Hoc 证书，可先在 Windows 离线核对两份描述文件，再按[可选签名指南](SIGNING.md)配置受保护的签名环境。签名任务在独立的 Mac 上运行，仅上传加密后的签名包。请勿启用缺少审核保护的签名任务。

Apple 芯片运行器排队过长时，可选择标准运行器 `macos-26-intel`。无论构建主机使用哪种处理器，真机包均为 arm64。

勾选 `simulator` 会再按构建主机的架构编译模拟器版本。模拟器从内置扩展读取 VPN 标识，使用内存中的示例 YAML，经 Swift、C 和 Go 接口检查 AnyTLS 订阅解析与配置校验，验证诊断日志脱敏，并保存首次启动和模拟诊断界面的截图。这个检查不会访问钥匙串、登录账号或启动系统 VPN。

macOS 需要完整 Xcode、Go 1.27.5、Python 3 和 XcodeGen。项目由 `project.yml` 生成。

```sh
brew install xcodegen
bash Scripts/build.sh iphoneos
```

真机需要有 Network Extensions 权限的 Apple 开发者团队。生成工程后，可在 Xcode 为两个目标选择自己的团队，设置唯一的 `BASE_BUNDLE_ID`，分别启用 Packet Tunnel 和共享 Keychain Access Group，使用匹配的证书和描述文件签名。普通免费个人团队不能签发该扩展权限。为开发或 Ad Hoc 分发签名时，两个描述文件都要包括测试设备。勿将签名材料或带设备标识的产物放入公开仓库。

- [Apple 的 Network Extension 配置说明](https://developer.apple.com/documentation/xcode/configuring-network-extensions/)
- [Apple 的 iOS 能力表](https://developer.apple.com/help/account/reference/supported-capabilities-ios/)
- [GitHub 的 Xcode 签名说明](https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications)

## 测试

```sh
cd Core
go test -mod=readonly -race -v ./...
```

Linux 集成测试临时创建两个 WireGuard 端点、一个启用 TLS 校验的 AnyTLS 回显端和一个用户态 IP 客户端。单节点和订阅策略组模式分别测试私网与外网 TCP 回显、AnyTLS UDP、私网 DNS、未知名称及断线时的数据隔离。中继回归测试使用与 iOS 端相同的 WireGuard 缓冲区配置，通过 NetBird 中继适配器和本地模拟链路连续请求私网 HTTPS 服务，校验证书和响应。还会在满载时验证私网队列隔离、中继顺序、取消阻塞、重新绑定和日志字段。测试不需要真实账户。构建和回环测试均不能替代 iPhone 上的 VPN 权限、实际管理服务、内存、漫游和后台稳定性测试。

## 许可

TwinLink 以 GPL-3.0-or-later 发布。使用 [NetBird](https://github.com/netbirdio/netbird) 客户端与 iOS SDK、[Mihomo](https://github.com/MetaCubeX/mihomo)、[sing-tun](https://github.com/MetaCubeX/sing-tun) 和其他开源组件。固定依赖和校验值见 Core/go.mod 和 Core/go.sum。构建时从实际依赖生成第三方许可清单并随应用打包。
