// SPDX-License-Identifier: GPL-3.0-or-later
import Foundation
import Network
import NetworkExtension
import UIKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let work = DispatchQueue(label: "TwinLink.Lifecycle", qos: .userInitiated)
    private let reader = DispatchQueue(label: "TwinLink.Packets", qos: .userInitiated)
    private let pathQueue = DispatchQueue(label: "TwinLink.Path")
    private let diagnosticsQueue = DispatchQueue(label: "TwinLink.Diagnostics", qos: .utility)
    private var monitor: NWPathMonitor?
    private var lastPath: String?
    private let lock = NSLock()
    private var epoch: UInt64 = 0

    private func advance() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        epoch &+= 1
        return epoch
    }
    private func isCurrent(_ token: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return token == epoch
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let token = advance()
        work.async { [self] in
            do {
                let profile = try Vault.load()
                guard !profile.identity.isEmpty else { throw LinkError("请先在 TwinLink 登录 NetBird") }
                let folder = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
                    .appendingPathComponent("Tunnel", isDirectory: true)
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                    attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
                guard isCurrent(token) else { throw LinkError("连接已取消") }
                let response = try Core.call(Request(op: "start", settings: profile.routing, identity: profile.identity,
                                                       device: profile.device, directory: folder.path,
                                                       version: UIDevice.current.systemVersion))
                guard isCurrent(token), let ip = response.ip, !ip.isEmpty else { throw LinkError("未取得私网地址") }
                let config = makeSettings(ip, response.ipv6 ?? "", response.routes ?? [])
                setTunnelNetworkSettings(config) { [self] error in
                    work.async { [self] in
                        guard isCurrent(token), error == nil else {
                            if isCurrent(token) { _ = try? Core.call(Request(op: "stop")) }
                            completionHandler(error ?? LinkError("连接已取消"))
                            return
                        }
                        startMonitoring(token)
                        receiveFromSystem(token)
                        reader.async { [self] in sendToSystem(token) }
                        completionHandler(nil)
                    }
                }
            } catch {
                if isCurrent(token) { _ = try? Core.call(Request(op: "stop")) }
                completionHandler(error as? LinkError ?? LinkError("VPN 初始化失败"))
            }
        }
    }

    private func makeSettings(_ ip: String, _ ipv6: String, _ routes: [OverlayRoute]) -> NEPacketTunnelNetworkSettings {
        let result = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let v4 = NEIPv4Settings(addresses: [ip], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = [NEIPv4Route.default()] + routes.compactMap { route -> NEIPv4Route? in
            guard !route.mask.isEmpty, (2..<32).contains(route.bits) else { return nil }
            return NEIPv4Route(destinationAddress: route.destination, subnetMask: route.mask)
        }
        result.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: [ipv6.isEmpty ? "fdfe:dcba:9876::1" : ipv6],
                                networkPrefixLengths: [128])
        v6.includedRoutes = [NEIPv6Route.default()] + routes.compactMap { route -> NEIPv6Route? in
            guard route.mask.isEmpty, (2..<128).contains(route.bits) else { return nil }
            return NEIPv6Route(destinationAddress: route.destination, networkPrefixLength: NSNumber(value: route.bits))
        }
        result.ipv6Settings = v6
        let dns = NEDNSSettings(servers: ["198.18.0.2", "fdfe:dcba:9876::2"])
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        result.dnsSettings = dns
        result.mtu = 1280
        return result
    }

    private func receiveFromSystem(_ token: UInt64) {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.isCurrent(token) else { return }
            for data in packets where !data.isEmpty && data.count <= 65535 {
                data.withUnsafeBytes { bytes in TLSend(bytes.baseAddress, Int32(bytes.count)) }
            }
            self.receiveFromSystem(token)
        }
    }

    private func sendToSystem(_ token: UInt64) {
        var buf = [UInt8](repeating: 0, count: 65535)
        while isCurrent(token) {
            var mesh: Int32 = 0
            let count = buf.withUnsafeMutableBytes { TLRead($0.baseAddress, Int32($0.count), &mesh) }
            guard count > 0, isCurrent(token) else { break }
            autoreleasepool {
                let family = buf[0] >> 4 == 6 ? AF_INET6 : AF_INET
                let data = Data(buf.prefix(Int(count)))
                if !packetFlow.writePackets([data], withProtocols: [NSNumber(value: family)]) {
                    TLRejected(mesh)
                }
            }
        }
    }

    private func startMonitoring(_ token: UInt64) {
        let monitor = NWPathMonitor()
        self.monitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self, self.isCurrent(token) else { return }
            let marker = path.availableInterfaces.filter { path.usesInterfaceType($0.type) }
                .map(\.name).sorted().joined(separator: "|")
            let changed = self.lastPath != nil && self.lastPath != marker
            self.lastPath = marker
            _ = try? Core.call(Request(op: "network", available: path.status == .satisfied, changed: changed))
        }
        monitor.start(queue: pathQueue)
        checkLiveness(token)
    }

    private func checkLiveness(_ token: UInt64) {
        work.asyncAfter(deadline: .now() + 5) { [weak self] in
            guard let self, self.isCurrent(token) else { return }
            if (try? Core.call(Request(op: "alive")).ended) != false {
                self.cancelTunnelWithError(LinkError("NetBird 已退出或地址已变更。请重新连接。"))
                return
            }
            self.checkLiveness(token)
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard messageData == Data("stats".utf8) else { completionHandler?(nil); return }
        diagnosticsQueue.async {
            let out = "{\"op\":\"stats\"}".withCString { TLRequest($0) }
            guard let out else { completionHandler?(nil); return }
            defer { TLFree(out) }
            completionHandler?(Data(bytes: out, count: strlen(out)))
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        _ = advance()
        // Interrupt a pending login even if startTunnel is still waiting for an address.
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            _ = try? Core.call(Request(op: "stop"))
            work.async { [self] in
                monitor?.cancel()
                monitor = nil
                let folder = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
                    .appendingPathComponent("Tunnel", isDirectory: true)
                try? FileManager.default.removeItem(at: folder)
                completionHandler()
            }
        }
    }
}
