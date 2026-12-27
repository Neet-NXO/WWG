import ServiceManagement
import SwiftUI

/// 没有加入网络之前的各种情形，都用这一种版式：说明现在怎样，下一步做什么。
struct Intro<Content: View>: View {
    let title: String
    let text: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            MarkView().frame(width: 56, height: 56).padding(.leading, -5)
            Text(title).font(.system(size: 26, weight: .semibold)).padding(.top, 14)
            Text(text).foregroundStyle(.secondary).padding(.top, 6).fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 14) { content }.padding(.top, 24)
        }
        .frame(maxWidth: 440, alignment: .leading)
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct SetupPage: View {
    @EnvironmentObject var model: Model
    var body: some View {
        Intro(title: "安装后台服务", text: "WWG 需要一个以管理员身份运行的后台服务来管理虚拟网卡和路由。只在安装和更新时要输入密码，之后开机自动启动。") {
            Button("安装") { model.service("install") }.buttonStyle(InkButton()).disabled(model.busy).keyboardShortcut(.defaultAction)
        }
    }
}
struct DownPage: View {
    @EnvironmentObject var model: Model
    var body: some View {
        if model.stage == .denied {
            Intro(title: "需要管理员帐户", text: "只有这台 Mac 的管理员能使用 WWG。请换用管理员帐户登录。") {}
        } else {
            Intro(title: "后台服务没有运行", text: "它装上了，但是没有回应。重新安装一次通常就能恢复，身份和设置不会丢。日志在 /Library/Logs/WWG/wwg.log。") {
                Button("重新安装") { model.service("install") }.buttonStyle(InkButton()).disabled(model.busy)
            }
        }
    }
}
struct OffPage: View {
    @EnvironmentObject var model: Model
    var body: some View {
        Intro(title: "WWG 已关闭", text: "这台 Mac 现在不在网络里，其他设备连不上它。重新开机后也保持关闭。") {
            Button("打开") { model.power(true) }.buttonStyle(InkButton()).disabled(model.busy).keyboardShortcut(.defaultAction)
        }
    }
}

struct JoinPage: View {
    @EnvironmentObject var model: Model
    @State private var code = ""
    @State private var name = ""
    @State private var listening = false

    var body: some View {
        Intro(title: "加入网络", text: "粘贴加入码。它来自网络的管理员，或者另一台设备上的“生成加入码”。") {
            VStack(alignment: .leading, spacing: 10) {
                TextField("加入码", text: $code, axis: .vertical).lineLimit(3 ... 5).font(.body.monospaced())
                TextField("这台设备叫什么，默认是 \(Host.current().localizedName ?? "电脑名称")", text: $name)
            }
            .textFieldStyle(.roundedBorder)
            HStack(spacing: 12) {
                Button("加入") {
                    let code = code.trimmingCharacters(in: .whitespacesAndNewlines)
                    model.act { _ = try await Daemon.call(["cmd": "join", "code": code, "name": name]) }
                }
                .buttonStyle(InkButton())
                .keyboardShortcut(.defaultAction)
                .disabled(code.isEmpty || model.busy)
                Button("粘贴") { code = NSPasteboard.general.string(forType: .string) ?? "" }
            }
            Divider().padding(.vertical, 6)
            VStack(alignment: .leading, spacing: 8) {
                Text("没有控制器，只想把两台设备连起来？").foregroundStyle(.secondary)
                Button("让另一台设备连到这台 Mac…") { listening = true }
            }
        }
        .sheet(isPresented: $listening) { InviteSheet() }
    }
}
struct WaitingPage: View {
    @EnvironmentObject var model: Model
    var body: some View {
        Intro(title: "正在加入", text: model.status.state.text) {
            HStack(spacing: 14) {
                ProgressView().controlSize(.small)
                Button("取消") { model.act { _ = try await Daemon.call(["cmd": "leave"]) } }.disabled(model.busy)
            }
        }
    }
}

/// 双端直连：给出一张加入码，让另一台设备连过来。
struct InviteSheet: View {
    @EnvironmentObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var host = ""
    @State private var made: JSON?
    @State private var why: String?
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("让另一台设备连到这台 Mac").font(.title2.weight(.semibold))
            if let made {
                let code = made.code.code.text
                Text("在另一台设备上加入网络时填这张加入码，或者运行 wwg connect 加上它：").fixedSize(horizontal: false, vertical: true)
                Text(code).font(.callout.monospaced()).textSelection(.enabled).padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
                Text("\(made.code.once.yes ? "只能用一次，" : "")24 小时内有效。路由器或防火墙要放行 UDP \(made.port.text) 端口。").foregroundStyle(.secondary)
                if !made.public.yes { Notice(text: "没有找到能从外网连过来的地址。对方不在同一个局域网时，请填写这台 Mac 的公网地址或域名，再生成一次。") }
                HStack {
                    Button("复制加入码") { copy(code) }.buttonStyle(InkButton())
                    Spacer()
                    Button("完成") { dismiss() }.keyboardShortcut(.cancelAction)
                }
            } else {
                Text("两台设备直接相连，不需要控制器。这台 Mac 要能被对方找到：在同一个局域网里，或者有公网地址。")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                TextField("公网地址或域名，不填就自动查找", text: $host).textFieldStyle(.roundedBorder)
                if let why { Notice(text: why, color: .bad) }
                HStack {
                    Button("生成加入码", action: make).buttonStyle(InkButton()).disabled(working).keyboardShortcut(.defaultAction)
                    if working { ProgressView().controlSize(.small) }
                    Spacer()
                    Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                }
            }
        }
        .padding(24)
        .frame(width: 460)
    }
    private func make() {
        (working, why) = (true, nil)
        let hosts = host.split(separator: " ").map(String.init)
        Task {
            do { made = try await Daemon.call(["cmd": "listen", "hosts": hosts, "minutes": 24 * 60]) } catch { why = error.localizedDescription }
            working = false
            await model.refresh()
        }
    }
}

struct OverviewPage: View {
    @EnvironmentObject var model: Model
    @State private var inviting = false

    var body: some View {
        let now = model.flows.last ?? Flow(id: 0)
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(model.status.network.text.isEmpty ? "WWG" : model.status.network.text).font(.system(size: 26, weight: .semibold))
                        Text(model.status.state.text).foregroundStyle(model.status.control.up.yes || model.status.listen.exists ? Color.secondary : Color.warn)
                    }
                    Spacer()
                    PowerSwitch()
                }
                HStack(spacing: 28) {
                    RateLabel(name: "发出", bytes: now.up, color: .sent, big: true).frame(minWidth: 150, alignment: .leading)
                    RateLabel(name: "收到", bytes: now.down, color: .received, big: true)
                }
                .padding(.top, 26)
                Ribbon(flows: model.flows).frame(height: 120).padding(.top, 8)

                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 20, verticalSpacing: 10) {
                    row("本机") {
                        HStack(spacing: 14) {
                            Text(model.status.me.name.text)
                            ForEach(model.status.me.addrs.texts, id: \.self) { Copyable(text: $0) }
                        }
                    }
                    row("出口") { Text(exitText) }
                    row("外部地址") { Text([model.status.public.text, nat].filter { !$0.isEmpty }.joined(separator: "，")).monospacedDigit() }
                    if model.status.listen.exists {
                        row("监听") {
                            HStack(spacing: 14) {
                                Text("UDP \(model.status.listen.port.text)").monospacedDigit()
                                Button("再接一台设备…") { inviting = true }
                            }
                        }
                    }
                }
                .padding(.top, 26)

                VStack(alignment: .leading, spacing: 8) {
                    ForEach(notices, id: \.self) { Notice(text: $0) }
                }
                .padding(.top, 22)
            }
            .padding(30)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .sheet(isPresented: $inviting) { InviteSheet() }
    }
    private func row(_ name: String, @ViewBuilder _ value: () -> some View) -> some View {
        GridRow {
            Text(name).foregroundStyle(.secondary)
            value()
        }
    }
    private var nat: String { ["open": "没有 NAT", "cone": "NAT 类型 1–3，容易直连", "symmetric": "NAT 类型 4，直连较难"][model.status.nat.text] ?? "" }
    private var exitText: String {
        let g = model.status.egress.global, lost = model.status.egress.fallback.yes ? "正在使用本地网络" : "上网流量已阻断"
        if !g.exists { return "没有使用，直接上网" }
        if g.name.text.isEmpty { return "找不到选定的出口，\(lost)" }
        return g.online.yes ? "\(g.name.text)，域名也由它解析" : "\(g.name.text) 离线，\(lost)"
    }
    private var notices: [String] {
        var s = model.status.warnings.texts
        s += model.status.idle.texts.map { "网络的规定要求运行 \($0)，它没有在运行，所以有的地方不能访问" }
        if model.status.uncertified.exists { s.append("控制台要求出示证书，\(model.status.uncertified.text) 里没有合适的证书和私钥") }
        if model.status.logged.yes { s.append("管理员打开了流量记录：这台 Mac 与其他设备之间有过哪些连接会报给控制台") }
        return s
    }
}
struct PowerSwitch: View {
    @EnvironmentObject var model: Model
    var body: some View {
        Toggle("WWG", isOn: Binding(get: { model.on }, set: { model.power($0) }))
            .toggleStyle(.switch).tint(.good).labelsHidden().disabled(model.busy).help(model.on ? "关闭 WWG" : "打开 WWG")
    }
}

struct DevicePage: View {
    @EnvironmentObject var model: Model
    let device: Device
    @StateObject private var trial = Trial()

    var body: some View {
        let f = model.rates[device.id] ?? Flow(id: 0)
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Dot(online: device.online)
                    Text(device.name).font(.system(size: 26, weight: .semibold))
                }
                HStack(spacing: 16) { ForEach(device.v.addrs.texts, id: \.self) { Copyable(text: $0) } }.padding(.top, 6)
                Line(device: device).padding(.top, 28)
                if device.linked {
                    HStack(spacing: 28) {
                        RateLabel(name: "发出", bytes: f.up, color: .sent)
                        RateLabel(name: "收到", bytes: f.down, color: .received)
                    }
                    .padding(.top, 14)
                }
                if !device.v.routes.list.isEmpty {
                    Text("它提供的内网：\(device.v.routes.texts.joined(separator: "、"))").foregroundStyle(.secondary).padding(.top, 18)
                }
                Divider().padding(.vertical, 24)
                TrialView(trial: trial, device: device)
            }
            .padding(30)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .id(device.id)
    }
}
/// 这台 Mac 到对方的线路：实线为直连，经中继的画成虚线。
struct Line: View {
    let device: Device
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Text("这台 Mac")
                ZStack {
                    GeometryReader { g in
                        Path { p in
                            p.move(to: CGPoint(x: 0, y: g.size.height / 2))
                            p.addLine(to: CGPoint(x: g.size.width, y: g.size.height / 2))
                        }
                        .stroke(device.linked ? Color.ink : Color.secondary.opacity(0.5), style: StrokeStyle(lineWidth: 2, dash: device.linked && !device.relayed ? [] : [5, 4]))
                    }
                    if let d = device.delay {
                        Text(delayText(d)).font(.callout.weight(.medium)).monospacedDigit().padding(.horizontal, 8).background(Color(nsColor: .windowBackgroundColor))
                    }
                }
                .frame(height: 20)
                Text(device.name)
            }
            Text(how).foregroundStyle(.secondary).font(.callout)
        }
        .frame(maxWidth: 480, alignment: .leading)
    }
    private var how: String {
        guard device.online else { return "对方离线" }
        guard let p = device.path else { return "现在没有连接，有流量或者测速时自动连上" }
        let kind = ["udp": "UDP", "tcp": "TCP", "tls": "TLS"][p.kind.text] ?? p.kind.text
        let n = device.v.link.active.number
        let many = n > 1 ? "，\(Int(n)) 条线路同时传输" : ""
        return (device.relayed ? "经中继转发，走 \(kind)" : "直接相连，走 \(kind)，对方在 \(p.to.text)") + many
    }
}

@MainActor
final class Trial: ObservableObject {
    @Published var running = false
    @Published var phase = ""
    @Published var speed = 0.0
    @Published var report: JSON?
    @Published var why: String?

    func start(_ id: String) {
        (running, report, why, phase, speed) = (true, nil, nil, "正在连接", 0)
        Task {
            defer { running = false }
            for i in 0 ..< 60 {
                do {
                    let r = try await Daemon.call(["cmd": "test", "node": id, "secs": 6, "kbps": 0, "up": true, "down": true]) { v in
                        Task { @MainActor in
                            self.phase = ["up": "正在测发出的速率", "down": "正在测收到的速率"][v.phase.text] ?? "正在测延迟"
                            self.speed = v.mbps.number
                        }
                    }
                    report = r.report
                    return
                } catch {
                    // 平时不保持会话，第一次要先连上。
                    guard error.localizedDescription.contains("正在连接"), i < 59 else { why = error.localizedDescription; return }
                    try? await Task.sleep(for: .milliseconds(250))
                }
            }
        }
    }
}
struct TrialView: View {
    @ObservedObject var trial: Trial
    let device: Device

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 14) {
                Button("测速") { trial.start(device.id) }.buttonStyle(InkButton()).disabled(trial.running || !device.online)
                if trial.running {
                    ProgressView().controlSize(.small)
                    Text(trial.speed > 0 ? "\(trial.phase)，\(Int(trial.speed)) Mbps" : trial.phase).monospacedDigit().foregroundStyle(.secondary)
                } else if trial.report == nil {
                    Text("大约 15 秒，会占满到对方的带宽").foregroundStyle(.secondary)
                }
            }
            if let why = trial.why { Notice(text: why, color: .bad) }
            if let r = trial.report {
                Grid(alignment: .trailing, horizontalSpacing: 26, verticalSpacing: 9) {
                    GridRow {
                        Text("").gridColumnAlignment(.leading)
                        ForEach(["速率", "线上丢包", "补回之后", "延迟", "最慢的 1%", "抖动"], id: \.self) { Text($0).foregroundStyle(.secondary) }
                    }
                    line("空闲", .primary, nil, r.idle)
                    if r.up.exists { line("发出", .sent, r.up, r.up.delay) }
                    if r.down.exists { line("收到", .received, r.down, r.down.delay) }
                }
                .monospacedDigit()
            }
        }
    }
    private func line(_ name: String, _ color: Color, _ w: JSON?, _ d: JSON) -> some View {
        GridRow {
            Text(name).foregroundStyle(color)
            Text(w.map { "\($0.rate.text) Mbps" } ?? "")
            Text(w.map { "\($0.loss.text)%" } ?? "")
            Text(w.map { "\($0.after_fec.text)%" } ?? "")
            Text(delayText(d.mean.number))
            Text(delayText(d.p99.number))
            Text(delayText(d.jitter.number))
        }
    }
}

struct ExitPage: View {
    @EnvironmentObject var model: Model
    var body: some View {
        Page(title: "出口", text: "选一台设备，让这台 Mac 的全部上网流量和域名查询都从它那里出去。") {
            Picker("", selection: Binding(get: { model.exit }, set: { model.exit = $0 })) {
                if model.managed { Text("听从网络的安排").tag("") }
                Text("不用，直接上网").tag(model.managed ? "off" : "")
                if !model.managed { Text("自动选择").tag("auto") }
                ForEach(model.exits) { e in
                    HStack(spacing: 10) {
                        Text(e.name)
                        Text(e.note).foregroundStyle(.secondary)
                    }
                    .tag(e.id)
                }
            }
            .pickerStyle(.radioGroup).labelsHidden().disabled(model.busy)
            if model.exits.isEmpty { Text("网络里还没有能当出口的设备。").foregroundStyle(.secondary) }
            Divider().padding(.vertical, 4)
            Option("使用出口时仍能访问本地网络", "打印机、路由器和家里的其他设备。", "lan")
            Option("出口断开时改用本地网络", "默认是断网：宁可上不了网，也不让流量从本地漏出去。", "fallback")
        }
    }
}
struct LanPage: View {
    @EnvironmentObject var model: Model
    var body: some View {
        Page(title: "内网", text: "经其他设备访问它们所在的局域网。与这台 Mac 所在的网段相同时，以本地的为准。") {
            if model.lans.isEmpty {
                Text(model.managed ? "网络没有给这台 Mac 安排内网。" : "还没有设备提供内网。在那台设备上运行 wwg offer --route 网段，再由管理员批准。").foregroundStyle(.secondary)
            }
            ForEach(model.lans) { x in
                Toggle(isOn: Binding(get: { x.on }, set: { model.join(lan: x, $0) })) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(x.name)
                        Text(x.note).foregroundStyle(.secondary).font(.callout)
                    }
                }
                .disabled(model.busy)
            }
        }
    }
}

struct SettingsPage: View {
    @EnvironmentObject var model: Model
    @State private var login = SMAppService.mainApp.status == .enabled
    @State private var leaving = false
    @State private var removing = false
    @State private var exporting = false

    var body: some View {
        Page(title: "设置", text: "") {
            Toggle("登录时打开 WWG 的菜单栏图标", isOn: Binding(get: { login }, set: { on in
                do { on ? try SMAppService.mainApp.register() : try SMAppService.mainApp.unregister() } catch { model.trouble = error.localizedDescription }
                login = SMAppService.mainApp.status == .enabled
            }))
            Option("使用网络下发的域名解析", "用设备名就能访问其他设备。", "dns")
            Option("允许管理员从控制台测速", "", "remote_test")
            Option("允许管理员收集诊断资料", "状态、设置、日志、路由和防火墙规则，里面没有密钥。", "remote_jobs")
            Option("请路由器打开端口", "更容易与其他设备直接相连。", "portmap")
            Divider().padding(.vertical, 4)
            HStack(spacing: 12) {
                Button("导出诊断资料…", action: export).disabled(exporting)
                if exporting { ProgressView().controlSize(.small) }
            }
            HStack(spacing: 12) {
                if model.stage == .joined { Button("离开网络…") { leaving = true } }
                Button("卸载后台服务…") { removing = true }
            }
            Text("版本 \(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "")").foregroundStyle(.secondary).font(.callout)
        }
        .confirmationDialog("离开“\(model.status.network.text)”？", isPresented: $leaving) {
            Button("离开网络", role: .destructive) { model.act { _ = try await Daemon.call(["cmd": "leave"]) } }
        } message: {
            Text(model.status.listen.exists ? "这台 Mac 是监听端，它离开之后整个网络随之解散。" : "要再加入，得有新的加入码。")
        }
        .confirmationDialog("卸载后台服务？", isPresented: $removing) {
            Button("卸载", role: .destructive) { model.service("remove") }
        } message: {
            Text("这台 Mac 会断开网络，路由和域名设置都还原。身份和设置留在本机，重新安装后接着用。")
        }
    }
    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "wwg-debug.zip"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        exporting = true
        Task {
            do {
                try? FileManager.default.removeItem(at: url) // 保存面板已经问过要不要替换
                _ = try await Daemon.run(["debug", url.path])
                NSWorkspace.shared.activateFileViewerSelecting([url])
            } catch { model.trouble = error.localizedDescription }
            exporting = false
        }
    }
}

struct Page<Content: View>: View {
    let title: String
    let text: String
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(title).font(.system(size: 26, weight: .semibold))
                    if !text.isEmpty { Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
                }
                .padding(.bottom, 8)
                content
            }
            .frame(maxWidth: 520, alignment: .leading)
            .padding(30)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
/// 设置里的一个开关。
struct Option: View {
    @EnvironmentObject var model: Model
    let title: String, note: String, key: String

    init(_ title: String, _ note: String, _ key: String) { (self.title, self.note, self.key) = (title, note, key) }
    var body: some View {
        Toggle(isOn: Binding(get: { model.prefs[key].yes }, set: { model.set([key: $0]) })) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                if !note.isEmpty { Text(note).foregroundStyle(.secondary).font(.callout) }
            }
        }
        .disabled(model.busy || !model.prefs.exists)
    }
}
