// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import NetworkExtension
import SwiftUI

private final class HTTPSOnly: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        let url = request.url
        completionHandler(url?.scheme?.lowercased() == "https" && url?.user == nil && url?.password == nil ? request : nil)
    }
}

enum Subscription {
    static func download(_ link: String) async throws -> String {
        guard let url = URL(string: link), url.scheme?.lowercased() == "https",
              url.host != nil, url.user == nil, url.password == nil else {
            throw LinkError("请输入 HTTPS 格式的 Clash / Mihomo 订阅链接")
        }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 22
        config.timeoutIntervalForResource = 45
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.urlCache = nil
        let session = URLSession(configuration: config, delegate: HTTPSOnly(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        req.setValue("clash.meta/TwinLink", forHTTPHeaderField: "User-Agent")
        do {
            let (bytes, result) = try await session.bytes(for: req)
            guard let http = result as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                throw LinkError("订阅服务器拒绝了请求，请确认链接是否有效")
            }
            let limit = 4 * 1024 * 1024
            guard result.expectedContentLength <= Int64(limit) else { throw LinkError("订阅超过 4 MiB") }
            var data = Data()
            for try await byte in bytes {
                guard data.count < limit else { throw LinkError("订阅超过 4 MiB") }
                data.append(byte)
            }
            guard let text = String(data: data, encoding: .utf8), !text.isEmpty else {
                throw LinkError("订阅内容不是有效的 UTF-8 文本")
            }
            return text
        } catch let issue as LinkError { throw issue }
        catch { throw LinkError("订阅下载失败，请检查网络、证书或链接") }
    }
}

@MainActor final class LinkModel: ObservableObject {
    @Published private(set) var profile = Profile()
    @Published private(set) var summary: Preview?
    @Published private(set) var stats: Reply?
    @Published private(set) var diagnostic: DiagnosticSnapshot?
    @Published private(set) var delayed = false
    private var pollID: UInt64 = 0
    @Published private(set) var status: NEVPNStatus = .disconnected
    @Published private(set) var busy = false
    @Published private(set) var working = false
    @Published private(set) var loginLink: URL?
    @Published private(set) var loginCode = ""
    @Published var issue: String?
    private var manager: NETunnelProviderManager?
    private var loginGeneration = 0
    private var lastStats = Date.distantPast
    private var awaitingConnection = false
    // A different signing team can supply its own explicit child identifier.
    // Take the identifier from our embedded provider, never from a subscription.
    private static let providerID: String? = {
        guard let parent = Bundle.main.bundleIdentifier,
              let plugins = Bundle.main.builtInPlugInsURL,
              let child = Bundle(url: plugins.appendingPathComponent("PacketTunnel.appex")),
              let id = child.bundleIdentifier, id.hasPrefix(parent + "."),
              let ext = child.object(forInfoDictionaryKey: "NSExtension") as? [String: Any],
              ext["NSExtensionPointIdentifier"] as? String == "com.apple.networkextension.packet-tunnel"
        else { return nil }
        return id
    }()

    var active: Bool { status == .connected || status == .reasserting }
    var locked: Bool { busy || working || (status != .disconnected && status != .invalid) }
    var title: String {
        switch status {
        case .connected:
            if delayed { return "状态待更新" }
            return stats?.online == false ? "私网重连中" : "VPN 已连接"
        case .connecting, .reasserting: return "连接中"
        case .disconnecting: return "正在断开"
        default: return profile.identity.isEmpty ? "等待设置" : "未连接"
        }
    }
    var modeText: String {
        switch profile.routing.mode {
        case "rules": return "订阅规则"
        case "node": return profile.routing.node
        default: return "直连"
        }
    }
    var ready: Bool { !profile.identity.isEmpty }

    func load() async {
        #if targetEnvironment(simulator)
        if ProcessInfo.processInfo.arguments.contains("--core-smoke") {
            await simulatorCheck()
            return
        }
        #endif
        do {
            profile = try Vault.load()
            if !profile.routing.yaml.isEmpty {
                summary = try await Core.query(Request(op: "inspect", settings: profile.routing)).summary
            }
        } catch { report(error) }
        await refreshManager()
    }
    #if targetEnvironment(simulator)
    // Exercise the real Swift -> C -> Go bridge without registering a peer,
    // reading the device keychain or asking the simulator for VPN access.
    private func simulatorCheck() async {
        let probe = "proxies: [{name: Test, type: anytls, server: node.test, port: 443, password: example}]"
        let routing = Routing(yaml: probe, mode: "node", node: "Test")
        do {
            guard Self.providerID != nil else { throw LinkError("无法识别内置 VPN 扩展") }
            let result = try await Core.query(Request(op: "inspect", settings: routing))
            guard result.summary?.anytls == 1, result.summary?.nodes.first?.name == "Test" else {
                throw LinkError("网络核心自检失败")
            }
            _ = try await Core.query(Request(op: "validate", settings: routing))
            let sample = """
            {"peers":[
                {"name":"private-fixture.invalid","ip":"192.0.2.19","state":"idle","relayed":false},
                {"name":"b","ip":"","state":"connecting","relayed":false},
                {"name":"c","ip":"","state":"connected","relayed":true,"lastHandshake":0,"wgTx":148,"wgRx":92,"appTx":4,"appRx":0},
                {"name":"d","ip":"","state":"connected","relayed":false,"lastHandshake":1234567890}
            ],"meshRx":456,"fresh":true,"online":true,
              "diagnostics":{"counts":{"format":1,"ok":1,"t":45,"system":39,"in":4,"take":4,"tx":8,"out":0,"ios":0,
                "relay":3,"wg":3,"timeouts":1,"capacity":128,"relayCap":64,"private-fixture.invalid":4321},
              "samples":[{"t":0,"ok":1},{"t":40,"ok":1,"in":4,"take":4,"relay":3,"wg":3,"timeouts":1}],
              "events":[[0,1],[2,2],[3,9],[33,11]]}}
            """
            let status = try JSONDecoder().decode(Reply.self, from: Data(sample.utf8))
            guard let peers = status.peers, peers.map(\.label) == ["空闲", "连接中", "中继", "直连"],
                  peers[2].handshakeTime == nil, peers[3].handshakeTime != nil, status.meshRx == 456,
                  let report = DiagnosticSnapshot(status), report.eventLines.count == 4,
                  report.export.contains("P3 中继 无 148/92 4/0"), report.summary.contains("握手超时"),
                  !report.export.contains("private-fixture"), !report.export.contains("192.0.2.19") else {
                throw LinkError("私网诊断自检失败")
            }
            if ProcessInfo.processInfo.arguments.contains("--diagnostic-screen") {
                diagnostic = report
            }
            let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            let marker = diagnostic == nil ? "bridge-check" : "diagnostic-check"
            try Data("Swift-C-Go-AnyTLS-OK".utf8).write(to: docs.appendingPathComponent(marker), options: .atomic)
        } catch { report(error) }
    }
    #endif
    func refreshManager() async {
        guard let providerID = Self.providerID else {
            issue = "未找到匹配的 VPN 扩展，请检查安装包及两个目标的签名。"
            return
        }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = managers.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID }
            changed()
        } catch { issue = "无法读取 VPN 配置。请确认当前签名包含 Network Extension 权限。" }
    }
    func changed() {
        let new = manager?.connection.status ?? .disconnected
        if status != new {
            status = new
            pollID &+= 1
            lastStats = .distantPast
            delayed = false
            if new == .connected { diagnostic = nil }
        }
        if active {
            awaitingConnection = false
            fetchStats()
        } else {
            if stats != nil { stats = nil }
            if awaitingConnection && new == .disconnected {
                awaitingConnection = false
                if #available(iOS 16.0, *) {
                    manager?.connection.fetchLastDisconnectError { [weak self] error in
                        guard error != nil else { return }
                        Task { @MainActor in
                            self?.issue = "VPN 启动未完成。请检查 NetBird 登录、网络和订阅，或先选直连测试私网。"
                        }
                    }
                }
            }
        }
    }
    func fetchStats(force: Bool = false) {
        guard active, (force || Date().timeIntervalSince(lastStats) > 1.5),
              let session = manager?.connection as? NETunnelProviderSession else { return }
        lastStats = Date()
        pollID &+= 1
        let poll = pollID
        if let last = diagnostic, Date().timeIntervalSince(last.captured) > 7 {
            stats = nil
            delayed = true
        }
        do {
            try session.sendProviderMessage(Data("stats".utf8)) { [weak self] data in
                let reply = data.flatMap { try? JSONDecoder().decode(Reply.self, from: $0) }
                Task { @MainActor in
                    guard let self, self.active, self.pollID == poll else { return }
                    guard let reply, reply.ended != true, reply.error == nil else {
                        self.delayed = true
                        self.stats = nil
                        return
                    }
                    self.stats = reply
                    if let sample = DiagnosticSnapshot(reply) {
                        self.diagnostic = sample
                        self.delayed = false
                    } else {
                        self.delayed = true
                    }
                }
            }
        } catch {
            delayed = true
            stats = nil
        }
    }
    func report(_ error: Error) {
        issue = (error as? LinkError)?.detail ?? "操作未完成，请检查设备权限和网络"
    }
    private func save(_ updated: Profile) throws {
        try Vault.save(updated)
        profile = updated
    }
    func cancelLogin() {
        loginGeneration += 1
        loginCode = ""
        loginLink = nil
        working = false
        _ = try? Core.call(Request(op: "cancel"))
    }
    func login(management: String, device: String, method: String, key: String) async -> Bool {
        guard !locked else { return false }
        working = true
        loginGeneration += 1
        let attempt = loginGeneration
        let url = management.trimmingCharacters(in: .whitespacesAndNewlines)
        let device = device.trimmingCharacters(in: .whitespacesAndNewlines)
        let previous = url == profile.management ? profile.identity : ""
        defer {
            if attempt == loginGeneration { cancelLogin() }
        }
        do {
            _ = try Core.call(Request(op: "login", identity: previous, management: url, device: device, key: key, method: method))
            while attempt == loginGeneration {
                try await Task.sleep(nanoseconds: 750_000_000)
                guard attempt == loginGeneration else { return false }
                let state = try Core.call(Request(op: "status"))
                if let link = state.link, !link.isEmpty, let value = URL(string: link), value.scheme == "https" {
                    loginLink = value
                    loginCode = state.code ?? ""
                }
                if let identity = state.identity, !identity.isEmpty {
                    var next = profile
                    next.management = url
                    next.device = device
                    next.identity = identity
                    try save(next)
                    diagnostic = nil
                    return true
                }
            }
        } catch {
            if attempt == loginGeneration && !(error is CancellationError) { report(error) }
        }
        return false
    }
    func forgetMesh() {
        guard !locked else { return }
        do {
            var next = profile
            next.identity = ""
            next.management = ""
            next.device = Profile().device
            next.routing.privateRoutes = []
            try save(next)
            diagnostic = nil
        } catch { report(error) }
    }
    func clearAll() async {
        guard !locked else { return }
        do {
            try Vault.clear()
            profile = Profile()
            diagnostic = nil
            summary = nil
            if let manager {
                try await manager.removeFromPreferences()
                self.manager = nil
            }
            changed()
        } catch { report(error) }
    }
    func importProfile(link: String) async -> Bool {
        guard !locked else { return false }
        busy = true
        defer { busy = false }
        do {
            let link = link.trimmingCharacters(in: .whitespacesAndNewlines)
            let raw = try await Subscription.download(link)
            var next = profile
            next.subscription = link
            next.routing.yaml = raw
            guard let view = try await Core.query(Request(op: "inspect", settings: next.routing)).summary else {
                throw LinkError("无法读取节点")
            }
            let previous = summary
            if !view.nodes.contains(where: { $0.name == next.routing.node }) {
                next.routing.node = view.nodes.first(where: { $0.kind == "anytls" && !$0.unverified })?.name
                    ?? view.nodes.first(where: { !$0.unverified })?.name ?? view.nodes.first?.name ?? ""
            }
            next.routing.selection = next.routing.selection.filter { name, value in
                view.groups.contains { $0.name == name && $0.choices.contains(value) }
            }
            if previous == nil || (next.routing.mode == "rules" && !view.ruleError.isEmpty) {
                next.routing.mode = "node"
            }
            next.lastImport = Date()
            try save(next)
            summary = view
            return true
        } catch { report(error); return false }
    }
    func forgetSubscription() {
        guard !locked else { return }
        do {
            var next = profile
            next.subscription = ""
            next.lastImport = nil
            let routes = next.routing.privateRoutes
            next.routing = Routing()
            next.routing.privateRoutes = routes
            try save(next)
            summary = nil
        } catch { report(error) }
    }
    func update(mode: String? = nil, node: String? = nil, group: (String, String)? = nil, routes: [String]? = nil) {
        guard !locked else { return }
        var next = profile
        if let mode { next.routing.mode = mode }
        if let node { next.routing.node = node }
        if let group { next.routing.selection[group.0] = group.1 }
        if let routes { next.routing.privateRoutes = routes }
        do { try save(next) } catch { report(error) }
    }
    func toggle() async {
        guard !busy && !working else { return }
        if active || status == .connecting {
            awaitingConnection = false
            manager?.connection.stopVPNTunnel()
            changed()
            return
        }
        guard !locked && ready else { return }
        busy = true
        defer { busy = false }
        do {
            guard let providerID = Self.providerID else { throw LinkError("无法识别内置 VPN 扩展，请检查安装包") }
            _ = try await Core.query(Request(op: "validate", settings: profile.routing))
            let m = manager ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = providerID
            proto.serverAddress = "TwinLink"
            proto.disconnectOnSleep = false
            m.localizedDescription = "TwinLink"
            m.protocolConfiguration = proto
            m.isEnabled = true
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
            manager = m
            try m.connection.startVPNTunnel()
            awaitingConnection = true
            changed()
        } catch {
            awaitingConnection = false
            if error is LinkError { report(error) }
            else { issue = "无法启动 VPN。请允许添加 VPN 配置，并检查主应用和扩展的签名权限。" }
        }
    }
}
