// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Security

struct LinkError: LocalizedError {
    let detail: String
    init(_ text: String) { detail = text }
    var errorDescription: String? { detail }
}

struct Routing: Codable {
    var yaml = ""
    var mode = "direct"
    var node = ""
    var selection: [String: String] = [:]
    var privateRoutes: [String] = []
}

struct Profile: Codable {
    var management = ""
    var device = "TwinLink-iPhone"
    var identity = ""
    var subscription = ""
    var lastImport: Date?
    var routing = Routing()
}

struct ProxyNode: Decodable, Identifiable {
    let name: String
    let kind: String
    let unverified: Bool
    var id: String { name }
}
struct ProxyGroup: Decodable, Identifiable {
    let name: String
    let choices: [String]
    var id: String { name }
}
struct Preview: Decodable {
    let nodes: [ProxyNode]
    let groups: [ProxyGroup]
    let rules: Int
    let anytls: Int
    let ruleError: String
}

struct MeshPeer: Decodable, Identifiable {
    let name: String
    let ip: String
    let state: String
    let relayed: Bool
    let lastHandshake: Int64?
    let wgTx: Int64?
    let wgRx: Int64?
    let appTx: Int64?
    let appRx: Int64?
    var id: String { name + "/" + ip }
    var linked: Bool { state == "connected" }
    var label: String {
        switch state {
        case "connected": return relayed ? "中继" : "直连"
        case "connecting": return "连接中"
        case "idle": return "空闲"
        default: return "状态未知"
        }
    }
    var hasRecentHandshake: Bool {
        guard let time = handshakeTime else { return false }
        return (0...210).contains(Date().timeIntervalSince(time))
    }
    var handshakeTime: Date? {
        guard let lastHandshake, lastHandshake > 0 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(lastHandshake))
    }
}

struct OverlayRoute: Decodable {
    let destination: String
    let mask: String
    let bits: Int
}

struct Reply: Decodable {
    var routes: [OverlayRoute]?
    var diagnostics: TunnelDiagnostics?
    var fresh: Bool?
    var error: String?
    var summary: Preview?
    var link: String?
    var code: String?
    var identity: String?
    var ip: String?
    var ipv6: String?
    var ended: Bool?
    var online: Bool?
    var peers: [MeshPeer]?
    var meshTx: Int64?
    var meshRx: Int64?
    var internetTx: Int64?
    var rx: Int64?
    var dropped: Int64?

    var peerSummary: String {
        guard let peers else { return "正在读取连接状态" }
        if online == false { return "私网正在重连" }
        if fresh == false { return "握手状态暂不可用" }
        let recent = peers.filter { $0.linked && $0.hasRecentHandshake }.count
        return "\(peers.count) 台设备，\(recent) 台近期握手"
    }
}

struct Request: Encodable {
    let op: String
    var settings: Routing?
    var identity: String?
    var management: String?
    var device: String?
    var key: String?
    var method: String?
    var directory: String?
    var version: String?
    var available: Bool?
    var changed: Bool?
}

enum Core {
    static func call(_ request: Request) throws -> Reply {
        let data = try JSONEncoder().encode(request)
        let text = String(decoding: data, as: UTF8.self)
        guard let p = text.withCString({ TLRequest($0) }) else {
            throw LinkError("网络核心没有响应")
        }
        defer { TLFree(p) }
        let reply = try JSONDecoder().decode(Reply.self, from: Data(bytes: p, count: strlen(p)))
        if let message = reply.error { throw LinkError(message) }
        return reply
    }

    static func query(_ request: Request) async throws -> Reply {
        try await Task.detached(priority: .userInitiated) {
            try call(request)
        }.value
    }
}

// One keychain item is shared only by our two signed targets. The URL,
// subscription contents and peer identity never enter NetworkExtension preferences.
enum Vault {
    private static func base() throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "TwinKeychainGroup") as? String,
              !group.isEmpty else { throw LinkError("缺少共享钥匙串权限") }
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccessGroup as String: group,
                kSecAttrService as String: "TwinLink.Profile",
                kSecAttrAccount as String: "current-v1",
                kSecAttrSynchronizable as String: false]
    }

    static func load() throws -> Profile {
        var query = try base()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return Profile() }
        guard status == errSecSuccess, let data = result as? Data else {
            throw LinkError("无法打开钥匙串。请先解锁设备，并检查 App 和 VPN 扩展的签名权限。")
        }
        return try PropertyListDecoder().decode(Profile.self, from: data)
    }

    static func save(_ profile: Profile) throws {
        let query = try base()
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let attrs: [String: Any] = [
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: try encoder.encode(profile)
        ]
        var status = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query.merging(attrs) { _, new in new } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw LinkError("钥匙串写入失败，原配置保持不变。请检查签名权限或精简订阅。") }
    }

    static func clear() throws {
        let status = SecItemDelete(try base() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw LinkError("无法清除钥匙串") }
    }
}
