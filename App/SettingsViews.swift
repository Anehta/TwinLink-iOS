// SPDX-License-Identifier: GPL-3.0-or-later
import SwiftUI

struct MeshView: View {
    @EnvironmentObject private var model: LinkModel
    @Environment(\.dismiss) private var dismiss
    @State private var url = ""
    @State private var name = ""
    @State private var key = ""
    @State private var method = "sso"
    @State private var confirm = false

    var body: some View {
        Form {
            if model.ready {
                Section {
                    Label("设备身份已保存在本机", systemImage: "checkmark.shield.fill").foregroundStyle(Color.accentTeal)
                }
            }
            Section {
                TextField("https://管理服务器", text: $url)
                    .keyboardType(.URL).autocorrectionDisabled().textInputAutocapitalization(.never)
                    .privacySensitive()
                TextField("设备名称", text: $name).autocorrectionDisabled().textInputAutocapitalization(.never)
            } header: { Text("管理地址与设备名称") }
            footer: { Text("地址应与 NetBird 中的管理服务器一致。可包含端口，须有受信任的 HTTPS 证书。") }
                .disabled(model.locked)
            Section {
                Picker("登录方式", selection: $method) {
                    Text("网页登录").tag("sso")
                    Text("Setup Key").tag("key")
                }.pickerStyle(.segmented).disabled(model.locked)
                if method == "key" {
                    SecureField("一次性 Setup Key", text: $key)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().privacySensitive().disabled(model.locked)
                }
                if model.working {
                    if let link = model.loginLink {
                        if !model.loginCode.isEmpty {
                            LabeledContent("设备码") {
                                Text(model.loginCode).font(.body.monospaced().bold()).textSelection(.enabled).privacySensitive()
                            }
                        }
                        Link("打开登录页", destination: link)
                        Text("核对页面和设备码，授权完成后返回 TwinLink。").font(.footnote).foregroundStyle(.secondary)
                    } else { HStack { ProgressView(); Text("正在连接管理服务…") } }
                    Button("取消登录", role: .cancel) { model.cancelLogin() }
                } else {
                    Button(model.ready ? "重新认证" : "添加设备") {
                        let secret = key
                        key = ""
                        Task {
                            if await model.login(management: url, device: name, method: method, key: secret) { dismiss() }
                        }
                    }.disabled(model.locked || url.isEmpty || name.isEmpty || (method == "key" && key.isEmpty))
                }
            } footer: {
                Text(method == "key" ? "建议创建短期、一次性密钥。注册完成后无需再次输入。" : "自建服务器需允许设备码登录。若未启用，可改用 Setup Key。")
            }
            if model.ready {
                Section {
                    NavigationLink("额外私网路由") { RoutesView() }
                NavigationLink("连接诊断") { DiagnosticsView() }.disabled(model.locked)
                    Button("移除本机身份", role: .destructive) { confirm = true }.disabled(model.locked)
                }
            }
        }
        .navigationTitle("NetBird 私网").navigationBarTitleDisplayMode(.inline)
        .onAppear { url = model.profile.management; name = model.profile.device }
        .onDisappear { if model.working { model.cancelLogin() }; key = "" }
        .confirmationDialog("只移除本机保存的身份。管理服务中的设备记录仍会保留。", isPresented: $confirm, titleVisibility: .visible) {
            Button("移除", role: .destructive) { model.forgetMesh(); dismiss() }
        }
    }
}

struct SubscriptionView: View {
    @EnvironmentObject private var model: LinkModel
    @State private var url = ""
    @State private var confirm = false
    @State private var showNodes = false

    var body: some View {
        Form {
            Section {
                SecureField("粘贴 HTTPS 订阅链接", text: $url)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).privacySensitive()
                Button {
                    Task {
                        if await model.importProfile(link: url.isEmpty ? model.profile.subscription : url) {
                            url = ""
                            showNodes = true
                        }
                    }
                } label: {
                    if model.busy { ProgressView() }
                    else { Text(url.isEmpty && model.summary != nil ? "刷新当前订阅" : "导入并选择节点") }
                }.disabled(model.locked || (url.isEmpty && model.summary == nil))
            } header: { Text("Clash / Mihomo YAML") }
            footer: { Text("使用包含 proxies 的完整订阅。链接和节点密码只保存在设备上。导入失败时保留原配置。") }
            if let summary = model.summary {
                Section("当前订阅") {
                    LabeledContent("节点", value: String(summary.nodes.count))
                    LabeledContent("AnyTLS", value: String(summary.anytls))
                    LabeledContent("规则", value: String(summary.rules))
                    if let date = model.profile.lastImport {
                        LabeledContent("上次更新") { Text(date, format: .dateTime.month().day().hour().minute()) }
                    }
                    NavigationLink("选择分流方式") { RoutingView() }
                }
                if summary.nodes.contains(where: { $0.unverified }) {
                    Section {
                        Label("部分节点关闭了证书校验。建议选择开启校验的节点。", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange).font(.footnote)
                    }
                }
                Section { Button("移除订阅", role: .destructive) { confirm = true }.disabled(model.locked) }
            }
        }
        .navigationTitle("Clash 订阅").navigationBarTitleDisplayMode(.inline)
        .navigationDestination(isPresented: $showNodes) { RoutingView() }
        .confirmationDialog("移除后外网改为直连，NetBird 身份会保留。", isPresented: $confirm, titleVisibility: .visible) {
            Button("移除", role: .destructive) { model.forgetSubscription() }
        }
    }
}

struct RoutingView: View {
    @EnvironmentObject private var model: LinkModel
    @State private var filter = ""
    @State private var anyOnly = false

    var body: some View {
        List {
            Section {
                Picker("外网模式", selection: Binding(get: { model.profile.routing.mode }, set: { model.update(mode: $0) })) {
                    Text("直连").tag("direct")
                    if let summary = model.summary {
                        Text("单节点").tag("node")
                        if summary.ruleError.isEmpty { Text("订阅规则").tag("rules") }
                    }
                }.pickerStyle(.segmented).disabled(model.locked)
            } footer: {
                Text(model.locked ? "断开后可以修改分流设置。" : "所有模式都优先处理 NetBird 私网。直连模式不使用订阅节点。")
            }
            if let view = model.summary {
                if model.profile.routing.mode == "node" {
                    Section {
                        Toggle("只看 AnyTLS", isOn: $anyOnly)
                        TextField("搜索节点", text: $filter).textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                    Section("可用配置") {
                        ForEach(view.nodes.filter {
                            (!anyOnly || $0.kind == "anytls") && (filter.isEmpty || $0.name.localizedCaseInsensitiveContains(filter))
                        }) { node in
                            Button { model.update(node: node.name) } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 5) {
                                        Text(node.name).foregroundStyle(.primary)
                                        Text(node.kind == "anytls" ? "AnyTLS" : node.kind.uppercased())
                                            .font(.caption.monospaced()).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if node.unverified { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
                                    if node.name == model.profile.routing.node { Image(systemName: "checkmark.circle.fill").foregroundStyle(Color.accentTeal) }
                                }.contentShape(Rectangle())
                            }.buttonStyle(.plain).disabled(model.locked)
                        }
                    }
                } else if model.profile.routing.mode == "rules" {
                    Section("策略组") {
                        ForEach(view.groups) { group in
                            Picker(group.name, selection: Binding(
                                get: { model.profile.routing.selection[group.name] ?? group.choices.first ?? "" },
                                set: { model.update(group: (group.name, $0)) })) {
                                ForEach(group.choices, id: \.self) { Text($0).tag($0) }
                            }.disabled(model.locked)
                        }
                        Text("共 \(view.rules) 条订阅规则").foregroundStyle(.secondary)
                    }
                }
                if !view.ruleError.isEmpty { Text(view.ruleError).font(.footnote).foregroundStyle(.secondary) }
            } else {
                NavigationLink("导入 Clash 订阅") { SubscriptionView() }
            }
        }.navigationTitle("外网分流").navigationBarTitleDisplayMode(.inline)
    }
}

struct RoutesView: View {
    @EnvironmentObject private var model: LinkModel
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    var body: some View {
        Form {
            Section {
                TextEditor(text: $text).font(.body.monospaced()).frame(minHeight: 140)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
            } header: { Text("额外 CIDR，每行一个") }
            footer: { Text("NetBird 地址段和下发的子网会自动处理。这里只补充已授权的子网。留空即可。不支持默认路由。") }
            Button("保存") {
                let routes = text.split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(String.init)
                Task {
                    do {
                        _ = try await Core.query(Request(op: "validate", settings: Routing(privateRoutes: routes)))
                        model.update(routes: routes)
                        if model.issue == nil { dismiss() }
                    } catch { model.report(error) }
                }
            }.disabled(model.locked)
        }
        .navigationTitle("额外路由").navigationBarTitleDisplayMode(.inline)
        .onAppear { text = model.profile.routing.privateRoutes.joined(separator: "\n") }
    }
}

struct PeersView: View {
    @EnvironmentObject private var model: LinkModel
    var body: some View {
        List {
            Section {
                LabeledContent("本机地址", value: model.stats?.ip ?? "—")
                LabeledContent("私网发送", value: bytes(model.stats?.meshTx))
                LabeledContent("私网接收", value: bytes(model.stats?.meshRx))
                LabeledContent("丢弃的数据包", value: String(model.stats?.dropped ?? 0))
            }
            Section {
                if model.delayed || model.stats?.fresh == false {
                    Text("握手状态暂不可用，诊断页仍可查看已采集的计数。").font(.footnote).foregroundStyle(.orange)
                }
                ForEach(Array((model.stats?.peers ?? []).enumerated()), id: \.element.id) { index, peer in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            Text(peer.name.isEmpty ? peer.ip : peer.name).font(.callout.weight(.medium))
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 4)
                            Text(peer.label).font(.caption.weight(.medium))
                                .foregroundStyle(peer.linked ? Color.accentTeal : Color.secondary)
                                .fixedSize(horizontal: true, vertical: false)
                        }
                        Text(peer.ip).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                        Text("P\(index + 1) · 私网发 \(peer.appTx ?? 0) 包 · 收 \(peer.appRx ?? 0) 包")
                            .font(.caption).monospacedDigit().foregroundStyle(.secondary)
                        if let tx = peer.wgTx, let rx = peer.wgRx {
                            Text("WireGuard 发 \(bytes(tx)) · 收 \(bytes(rx))")
                                .font(.caption).monospacedDigit().foregroundStyle(.secondary)
                        }
                        if peer.linked {
                            if let time = peer.handshakeTime {
                                Text("上次握手 \(time.formatted(date: .omitted, time: .standard))\(peer.hasRecentHandshake ? "" : " · 较早")")
                                    .font(.caption).monospacedDigit().foregroundStyle(peer.hasRecentHandshake ? Color.secondary : Color.orange)
                            } else {
                                Text(peer.lastHandshake == nil ? "握手状态未知" : "等待 WireGuard 握手")
                                    .font(.caption).foregroundStyle(.orange)
                            }
                        }
                    }.padding(.vertical, 3)
                }
            } header: {
                Text("私网设备")
            } footer: {
                Text("空闲时，访问私网地址会触发连接。直连和中继表示传输方式。打开私网页面时，可观察上方的私网接收量是否增加。")
            }
            NavigationLink("连接诊断") { DiagnosticsView() }
        }.navigationTitle("私网设备").navigationBarTitleDisplayMode(.inline)
    }
}

struct PreferencesView: View {
    @EnvironmentObject private var model: LinkModel
    @State private var confirm = false
    var body: some View {
        Form {
            Section("连接") {
                NavigationLink("NetBird 私网") { MeshView() }
                NavigationLink("Clash 订阅") { SubscriptionView() }
                NavigationLink("外网分流") { RoutingView() }
                NavigationLink("额外私网路由") { RoutesView() }
            }
            Section("关于") {
                LabeledContent("TwinLink", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")
                Text("一个系统 VPN 同时处理 NetBird 私网和 Mihomo 代理。请仅导入信任的订阅，首次使用需允许添加 VPN 配置。")
                NavigationLink("开源许可") { LicenseView() }
            }
            Section {
                Button("清除本机配置", role: .destructive) { confirm = true }.disabled(model.locked)
            } footer: {
                Text("删除钥匙串中的身份、订阅及 TwinLink 的系统 VPN 配置。不会删除管理服务中的设备。")
            }
        }
        .navigationTitle("设置").navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("清除所有本机配置？", isPresented: $confirm, titleVisibility: .visible) {
            Button("清除", role: .destructive) { Task { await model.clearAll() } }
        }
    }
}

struct LicenseView: View {
    var body: some View {
        List {
            ForEach(["LICENSE", "ThirdParty"], id: \.self) { name in
                if let url = Bundle.main.url(forResource: name, withExtension: "txt"),
                   let text = try? String(contentsOf: url, encoding: .utf8) {
                    NavigationLink(name == "LICENSE" ? "GNU GPL v3" : "Third-party notices") {
                        ScrollView { Text(text).font(.footnote).padding().textSelection(.enabled) }
                    }
                }
            }
        }.navigationTitle("开源许可")
    }
}
