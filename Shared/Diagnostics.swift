// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation

// The extension publishes only numeric counters and enumerated events in this
// section. Do not encode the full IPC reply, which also contains device names.
struct TunnelDiagnostics: Decodable {
    let counts: [String: Int64]
    let samples: [[String: Int64]]
    let events: [[Int64]]
}

struct DiagnosticSnapshot {
    let captured: Date
    let counters: [String: Int64]
    let export: String
    let eventLines: [String]
    let refreshed: Bool

    private static let eventNames: [Int64: String] = [
        1: "启动隧道", 2: "私网控制连接就绪", 3: "控制连接重连", 4: "控制连接断开",
        5: "没有网络", 6: "网络接口切换", 7: "网络不可用", 8: "网络可用",
        9: "开始中继连接", 10: "检测到首次握手", 11: "握手检查超时", 12: "中继读取失败",
        13: "握手状态读取失败", 14: "握手状态读取超时", 15: "网络核心退出", 16: "收到私网路由"
    ]
    // Use fixed fields for both display and export. Unknown strings from the
    // SDK, addresses, hostnames and server-supplied peer labels never appear.
    private static let groups: [(String, [String])] = [
        ("状态", ["t","ok","system","in","take","out","ios","lost"]),
        ("传输", ["tx","relay","wg","udp","firstWG","timeouts","relayErr"]),
        ("缓冲", ["capacity","qIn","qOut","fullIn","fullOut","fullProxy","poolLimit","relayCap","pressure"]),
        ("接口", ["tunOpen","tunClose","bindOpen","bindErr","statsErr"]),
        ("异常", ["blocked","policy","source","oversize","badReturn","wireInvalid","readErr","writeErr","reject","privateReject"])
    ]
    private static let columns = ["t","ok","in","take","tx","relay","wg","udp","out","ios","qIn","qOut","lost","timeouts"]

    init?(_ status: Reply, at now: Date = Date()) {
        guard let data = status.diagnostics, data.counts["format"] == 1 else { return nil }
        let counts = data.counts
        counters = counts
        captured = now
        refreshed = status.fresh == true
        let events: [String] = data.events.suffix(48).compactMap { event in
            guard event.count == 2, let description = Self.eventNames[event[1]] else { return nil }
            return "+\(event[0])s  \(description)"
        }
        eventLines = events
        let version = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")
            .filter { "0123456789.".contains($0) }.prefix(18)
        var lines = ["TwinLink iOS \(version) / D1", "UTC \(ISO8601DateFormatter().string(from: now))",
                     "WG 统计刷新 \(refreshed ? "成功" : "不可用")"]
        for (name, keys) in Self.groups {
            let values = keys.map { "\($0)=\(counts[$0] ?? 0)" }
            lines.append(name + "  " + values.joined(separator: " "))
        }
        lines.append("设备  路径 / 握手距今秒 / WG 发收字节 / 私网发收包")
        for (index, peer) in (status.peers ?? []).prefix(200).enumerated() {
            let age: String
            if let time = peer.handshakeTime {
                age = "\(Int64(now.timeIntervalSince(time)))"
            } else { age = peer.lastHandshake == 0 ? "无" : "未知" }
            let tx = peer.wgTx.map(String.init) ?? "-"
            let rx = peer.wgRx.map(String.init) ?? "-"
            lines.append("P\(index+1) \(peer.label) \(age) \(tx)/\(rx) \(peer.appTx ?? 0)/\(peer.appRx ?? 0)")
        }
        lines += ["事件  连接后秒数"] + events
        lines.append("累计计数  " + Self.columns.joined(separator: " "))
        for point in Array(data.samples.suffix(60)) + [counts] {
            lines.append(Self.columns.map { String(point[$0] ?? 0) }.joined(separator: " "))
        }
        export = lines.joined(separator: "\n")
    }

    func value(_ key: String) -> Int64 { counters[key] ?? 0 }
    var summary: String {
        if value("ok") == 0 { return "控制连接正在恢复，私网包会暂时丢弃。" }
        if !refreshed { return "暂时读不到握手状态，收发计数仍可查看。" }
        if value("privateReject") > 0 { return "本次连接中，iOS 曾拒绝写回私网数据包。" }
        if value("in") == 0 { return "还没收到发往私网的数据。请切到 Safari 访问私网地址，再回到这里。" }
        if value("take") == 0 { return "已收到私网请求，WireGuard 尚未取走数据。" }
        if value("out") == 0 && value("timeouts") > 0 { return "已记录握手超时，尚未收到解密后的私网回包。" }
        if value("out") == 0 { return "已收到私网请求，正在等私网回包。" }
        if value("timeouts") > 0 { return "收到过私网回包，也出现过握手超时。请按设备查看握手时间。" }
        return "收到过私网回包。具体服务是否可用，请以实际访问结果为准。"
    }
}
