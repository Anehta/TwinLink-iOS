// SPDX-License-Identifier: GPL-3.0-or-later
import SwiftUI
import NetworkExtension

@main struct TwinLinkApp: App {
    @StateObject private var model = LinkModel()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            ZStack {
                NavigationStack {
                    #if targetEnvironment(simulator)
                    if ProcessInfo.processInfo.arguments.contains("--diagnostic-screen") {
                        DiagnosticsView()
                    } else { Dashboard() }
                    #else
                    Dashboard()
                    #endif
                }
                    .tint(Color.accentTeal)
                    .environmentObject(model)
                    .task { await model.load() }
                    .onChange(of: phase) { value in
                        if value == .active { model.changed() }
                    }
                    .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in model.changed() }
                    .onReceive(Timer.publish(every: 2, on: .main, in: .common).autoconnect()) { _ in
                        if phase == .active { model.changed() }
                    }
                if phase != .active {
                    Color(.systemBackground).ignoresSafeArea()
                    Image(systemName: "lock.shield.fill").font(.largeTitle).foregroundStyle(Color.accentTeal)
                }
            }
            .alert("TwinLink", isPresented: Binding(get: { model.issue != nil }, set: { if !$0 { model.issue = nil } })) {
                Button("知道了", role: .cancel) { model.issue = nil }
            } message: { Text(model.issue ?? "") }
        }
    }
}

extension Color {
    static let accentTeal = Color(red: 0.01, green: 0.54, blue: 0.49)
    static let greenLink = Color(red: 0.35, green: 0.95, blue: 0.80)
    static let blueLink = Color(red: 0.49, green: 0.72, blue: 1)
    static let ink = Color(red: 0.045, green: 0.10, blue: 0.16)
}

func bytes(_ value: Int64?) -> String {
    guard let value else { return "—" }
    return ByteCountFormatter.string(fromByteCount: value, countStyle: .binary)
}

struct Dashboard: View {
    @EnvironmentObject private var model: LinkModel
    @State private var confirmInsecure = false

    private var unsafeNode: Bool {
        let route = model.profile.routing
        return model.summary?.nodes.contains { $0.unverified && (route.mode == "rules" || (route.mode == "node" && $0.name == route.node)) } == true
    }
    private var action: String {
        if model.status == .connecting { return "取消连接" }
        if model.status == .disconnecting { return "正在断开" }
        if model.active { return "断开连接" }
        return "连接"
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack {
                    Image(systemName: "point.3.connected.trianglepath.dotted")
                        .foregroundStyle(Color.accentTeal).font(.title2.weight(.bold))
                    Text("TwinLink").font(.system(.title, design: .rounded, weight: .bold))
                    Spacer()
                    NavigationLink { PreferencesView() } label: {
                        Image(systemName: "gearshape").font(.title3).padding(10)
                            .background(Color(.secondarySystemGroupedBackground), in: Circle())
                    }.accessibilityLabel("设置")
                }
                VStack(spacing: 0) {
                    HStack {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                Circle().fill(model.active ? Color.greenLink : Color.white.opacity(0.45)).frame(width: 9, height: 9)
                                Text(model.title).font(.title2.bold())
                            }
                            Text(model.stats?.ip ?? (model.ready ? model.profile.device : "先添加一台 NetBird 设备"))
                                .font(.subheadline).foregroundStyle(.white.opacity(0.7)).lineLimit(1)
                        }
                        Spacer()
                        Text("VPN").font(.caption.bold().monospaced()).tracking(1)
                            .padding(.horizontal, 11).padding(.vertical, 6)
                            .background(.white.opacity(0.11), in: Capsule())
                    }
                    TwinPath(active: model.active)
                        .frame(height: 106).padding(.vertical, 4).accessibilityHidden(true)
                    HStack {
                        RouteMetric(name: "私网发送", value: bytes(model.stats?.meshTx), color: .greenLink)
                        Spacer()
                        RouteMetric(name: "外网发送", value: bytes(model.stats?.internetTx), color: .blueLink)
                        Spacer()
                        RouteMetric(name: "总接收", value: bytes(model.stats?.rx), color: .white)
                    }.padding(.bottom, 22)
                    if model.ready {
                        Button {
                            if !model.locked && unsafeNode { confirmInsecure = true }
                            else { Task { await model.toggle() } }
                        } label: {
                            HStack {
                                if model.busy { ProgressView().tint(.ink) }
                                else { Image(systemName: "power") }
                                Text(action)
                            }.font(.headline).frame(maxWidth: .infinity).frame(minHeight: 50)
                                .foregroundStyle(Color.ink)
                                .background(model.active ? Color.white : .greenLink, in: RoundedRectangle(cornerRadius: 16))
                        }.disabled(model.busy || model.status == .disconnecting)
                    } else {
                        NavigationLink {
                            MeshView()
                        } label: {
                            Label("设置 NetBird", systemImage: "plus")
                                .font(.headline).frame(maxWidth: .infinity).frame(minHeight: 50)
                                .foregroundStyle(Color.ink).background(Color.greenLink, in: RoundedRectangle(cornerRadius: 16))
                        }
                    }
                }
                .foregroundStyle(.white)
                .padding(20)
                .background(LinearGradient(colors: [Color.ink, Color(red: 0.045, green: 0.18, blue: 0.22)],
                                           startPoint: .topLeading, endPoint: .bottomTrailing),
                            in: RoundedRectangle(cornerRadius: 28, style: .continuous))

                Text("连接配置").font(.headline).padding(.leading, 4)
                VStack(spacing: 0) {
                    NavigationLink { MeshView() } label: {
                        LinkRow(icon: "point.3.filled.connected.trianglepath.dotted", color: .accentTeal,
                                title: "NetBird 私网", subtitle: model.ready ? model.profile.device : "登录自建管理服务",
                                detail: model.ready ? "已添加" : "设置")
                    }
                    Divider().padding(.leading, 66)
                    NavigationLink { SubscriptionView() } label: {
                        LinkRow(icon: "globe.asia.australia.fill", color: .blue, title: "Clash 订阅",
                                subtitle: model.summary.map { "\($0.nodes.count) 个节点 · \($0.anytls) 个 AnyTLS" } ?? "导入 Mihomo YAML 链接",
                                detail: model.summary == nil ? "导入" : "管理")
                    }
                    Divider().padding(.leading, 66)
                    NavigationLink { RoutingView() } label: {
                        LinkRow(icon: "arrow.triangle.branch", color: .indigo,
                                title: "外网分流", subtitle: model.modeText, detail: "选择")
                    }
                }.buttonStyle(.plain).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
                if model.active {
                    NavigationLink { PeersView() } label: {
                        LinkRow(icon: "desktopcomputer", color: .orange, title: "私网设备",
                                subtitle: model.stats?.peerSummary ?? "正在读取连接状态", detail: "查看")
                    }.buttonStyle(.plain).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
                }
                if model.active || model.diagnostic != nil {
                    NavigationLink { DiagnosticsView() } label: {
                        LinkRow(icon: "waveform.path.ecg", color: .accentTeal, title: "连接诊断",
                                subtitle: model.active ? "收发、握手和缓冲记录" : "查看上次连接的记录", detail: "查看")
                    }.buttonStyle(.plain).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
                }
                Label("私网流量优先交给 NetBird。更换节点或策略前请先断开。", systemImage: "lock.shield")
                    .font(.footnote).foregroundStyle(.secondary).padding(.horizontal, 4)
            }.padding(.horizontal, 20).padding(.vertical, 14)
        }
        .background(Color(.systemGroupedBackground).ignoresSafeArea())
        .toolbar(.hidden, for: .navigationBar)
        .confirmationDialog("订阅中有节点关闭了证书校验，可能无法确认节点身份。", isPresented: $confirmInsecure, titleVisibility: .visible) {
            Button("继续连接", role: .destructive) { Task { await model.toggle() } }
            Button("取消", role: .cancel) {}
        }
    }
}

struct RouteMetric: View {
    let name: String
    let value: String
    let color: Color
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 5) {
                Circle().fill(color).frame(width: 6, height: 6)
                Text(name).foregroundStyle(.white.opacity(0.75)).font(.caption)
            }
            Text(value).font(.system(.subheadline, design: .rounded, weight: .semibold)).monospacedDigit()
                .lineLimit(1).minimumScaleFactor(0.65)
        }
    }
}

struct LinkRow: View {
    let icon: String
    let color: Color
    let title: String
    let subtitle: String
    let detail: String
    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon).font(.system(size: 19, weight: .medium))
                .frame(width: 40, height: 40).foregroundStyle(color)
                .background(color.opacity(0.1), in: RoundedRectangle(cornerRadius: 13))
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.body.weight(.semibold))
                Text(subtitle).font(.footnote).lineLimit(1).foregroundStyle(.secondary)
            }
            Spacer(minLength: 2)
            Text(detail).font(.footnote).foregroundStyle(.secondary)
            Image(systemName: "chevron.right").font(.caption2.weight(.bold)).foregroundStyle(.tertiary)
        }.padding(15).contentShape(Rectangle())
    }
}

struct TwinPath: View {
    let active: Bool
    var body: some View {
        ZStack {
            Canvas { context, size in
                let mid = size.height / 2
                for i in stride(from: CGFloat(0), through: size.width, by: 14) {
                    for j in stride(from: CGFloat(8), through: size.height, by: 14) {
                        context.fill(Path(ellipseIn: CGRect(x: i, y: j, width: 1.5, height: 1.5)), with: .color(.white.opacity(0.13)))
                    }
                }
                for (side, color) in [(CGFloat(-1),Color.greenLink), (CGFloat(1),Color.blueLink)] {
                    let start = size.width / 2
                    let delta = (start - 24) * side
                    var path = Path()
                    path.move(to: .init(x: start, y: mid))
                    path.addCurve(to: .init(x: start + delta, y: mid),
                                  control1: .init(x: start + delta * 0.38, y: mid + side * 56),
                                  control2: .init(x: start + delta * 0.70, y: mid - side * 56))
                    context.stroke(path, with: .color(color.opacity(0.12)), lineWidth: 10)
                    context.stroke(path, with: .color(color), style: StrokeStyle(lineWidth: 2.5, lineCap: .round, dash: active ? [] : [4, 6]))
                }
            }
            HStack {
                badge("server.rack", .greenLink)
                Spacer()
                badge("iphone", .white, center: true)
                Spacer()
                badge("globe", .blueLink)
            }
        }
    }
    private func badge(_ symbol: String, _ color: Color, center: Bool = false) -> some View {
        Image(systemName: symbol).font(.system(size: center ? 27 : 19, weight: .medium))
            .foregroundStyle(color).frame(width: center ? 62 : 48, height: center ? 62 : 48)
            .background(Color.ink, in: Circle())
            .overlay(Circle().stroke(color.opacity(0.48), lineWidth: 1.5))
            .shadow(color: color.opacity(0.18), radius: 10)
    }
}
