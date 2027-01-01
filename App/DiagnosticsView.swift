// SPDX-License-Identifier: GPL-3.0-or-later
import SwiftUI
import UIKit

struct DiagnosticsView: View {
    @EnvironmentObject private var model: LinkModel
    @State private var copiedAt: Date?
    @State private var showingExport = false
    @State private var preview = ""

    var body: some View {
        List {
            if let sample = model.diagnostic {
                summary(sample)
                flow(sample)
                buffers(sample)
                Section("最近事件") {
                    if sample.eventLines.isEmpty {
                        Text("尚无连接事件").foregroundStyle(.secondary)
                    }
                    ForEach(Array(sample.eventLines.suffix(12).reversed().enumerated()), id: \.offset) { item in
                        Text(item.element).font(.callout.monospacedDigit())
                    }
                }
                Section {
                    Button("预览脱敏日志") {
                        preview = sample.export
                        showingExport = true
                    }
                    ShareLink(item: sample.export) { Label("分享脱敏日志", systemImage: "square.and.arrow.up") }
                } footer: {
                    Text("仅在内存中保留。设备用 P 编号代替，编号对应当前私网设备列表。不含地址、账号、订阅、密钥或数据包内容。只有你点复制或分享才会导出。")
                }
            } else {
                Section {
                    Label(model.active ? "等待读取 VPN 扩展" : "请先连接 TwinLink", systemImage: "waveform.path.ecg")
                        .font(.headline)
                    Text(model.active ? "没有读到诊断记录时，请检查主应用和扩展是否都已更新，然后重新连接。" : "连接后，在 Safari 打开私网网页，再回到这里复制诊断日志。")
                        .foregroundStyle(.secondary)
                    if model.active {
                        Button("重新读取") { model.fetchStats(force: true) }
                    }
                }
            }
        }
        .navigationTitle("连接诊断")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { model.fetchStats(force: true) }
        .toolbar {
            if model.active {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button { model.fetchStats(force: true) } label: {
                        Image(systemName: "arrow.clockwise")
                    }.accessibilityLabel("刷新")
                }
            }
        }
        .sheet(isPresented: $showingExport) {
            NavigationStack {
                ScrollView([.vertical, .horizontal]) {
                    Text(preview).font(.caption.monospaced()).textSelection(.enabled).padding()
                }
                .navigationTitle("脱敏日志").navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("完成") { showingExport = false } }
                    ToolbarItem(placement: .primaryAction) {
                        Button("复制") { copy(preview); showingExport = false }
                    }
                }
            }
        }
    }

    private func copy(_ text: String) {
        let now = Date()
        UIPasteboard.general.setItems([["public.utf8-plain-text": text]],
                                      options: [.localOnly: true, .expirationDate: now.addingTimeInterval(600)])
        copiedAt = now
    }

    private func summary(_ sample: DiagnosticSnapshot) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Image(systemName: "waveform.path.ecg").foregroundStyle(Color.greenLink)
                    Text(model.active ? (model.delayed ? "记录待刷新" : "本次连接") : "上次记录")
                        .font(.headline)
                    Spacer()
                    Text(sample.captured.formatted(date: .omitted, time: .standard))
                        .font(.caption.monospacedDigit()).foregroundStyle(.white.opacity(0.8))
                }
                Text(sample.summary).font(.callout).fixedSize(horizontal: false, vertical: true)
                Button { copy(sample.export) } label: {
                    Label("复制诊断日志", systemImage: "doc.on.doc")
                        .font(.headline).frame(maxWidth: .infinity).frame(minHeight: 46)
                        .foregroundStyle(Color.ink)
                        .background(Color.greenLink, in: RoundedRectangle(cornerRadius: 13))
                }.buttonStyle(.plain)
                if let time = copiedAt {
                    Text("已于 \(time.formatted(date: .omitted, time: .standard)) 复制，剪贴板保留 10 分钟。")
                        .font(.caption).foregroundStyle(.white.opacity(0.85))
                }
            }.padding(18).foregroundStyle(.white)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.ink)
        } footer: {
            Text("在 Safari 重现问题后回到这里。每 5 秒采样，日志包含最近约 5 分钟的收发情况。")
        }
    }

    private func flow(_ sample: DiagnosticSnapshot) -> some View {
        Section {
            metric("iOS 发往私网", "in", sample)
            metric("从私网队列取走", "take", sample)
            metric("WireGuard 发出", "tx", sample)
            metric("中继收到", "relay", sample)
            metric("WireGuard 取走中继包", "wg", sample)
            metric("直连收到", "udp", sample)
            metric("解密后回包", "out", sample)
            metric("提交给 iOS", "ios", sample)
            metric("iOS 拒收私网包", "privateReject", sample, warn: true)
            metric("握手超时", "timeouts", sample, warn: true)
        } header: {
            Text("收发记录")
        } footer: {
            Text("本次连接中全部设备的累计包数。握手超时按次计。WireGuard 计数包括握手和保活，和网页请求数不同。")
        }
    }

    private func buffers(_ sample: DiagnosticSnapshot) -> some View {
        Section("缓冲与丢包") {
            LabeledContent("私网发送队列", value: "\(sample.value("qIn")) / \(sample.value("capacity"))")
            LabeledContent("私网接收队列", value: "\(sample.value("qOut")) / \(sample.value("capacity"))")
            metric("中继缓冲满载", "pressure", sample, warn: true)
            metric("私网发送队列丢包", "fullIn", sample, warn: true)
            metric("私网接收队列丢包", "fullOut", sample, warn: true)
            metric("控制连接未就绪丢包", "blocked", sample, warn: true)
            metric("源地址不匹配", "source", sample, warn: true)
            metric("中继读取错误", "relayErr", sample, warn: true)
        }
    }

    private func metric(_ label: String, _ key: String, _ sample: DiagnosticSnapshot, warn: Bool = false) -> some View {
        LabeledContent(label) {
            Text(String(sample.value(key))).monospacedDigit()
                .foregroundStyle(warn && sample.value(key) != 0 ? Color.orange : Color.secondary)
        }
    }
}
