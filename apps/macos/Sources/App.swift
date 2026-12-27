import SwiftUI

@main
struct WWGApp: App {
    @NSApplicationDelegateAdaptor(Delegate.self) private var delegate
    @StateObject private var model = Model()

    var body: some Scene {
        Window("WWG", id: "main") {
            MainView().environmentObject(model).frame(minWidth: 720, minHeight: 500)
        }
        .defaultSize(width: 860, height: 600)
        .commands { CommandGroup(replacing: .newItem) {} }
        MenuBarExtra {
            MenuPanel().environmentObject(model)
        } label: {
            Image(nsImage: Mark.menu(on: model.on)).accessibilityLabel(model.on ? "WWG 已打开" : "WWG 已关闭")
        }
        .menuBarExtraStyle(.window)
    }
}

/// 窗口开着时是普通的应用；都关了就只剩菜单栏上的图标。
final class Delegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_: Notification) {
        if CommandLine.arguments.contains("--dark") { NSApp.appearance = NSAppearance(named: .darkAqua) } // 截图用
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { n in
            MainActor.assumeIsolated {
                guard (n.object as? NSWindow)?.identifier?.rawValue.contains("main") == true else { return }
                _ = NSApp.setActivationPolicy(.accessory)
            }
        }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { false }
}

enum Place: Hashable {
    case overview, exits, lans, settings
    case device(String)
}

struct MainView: View {
    @EnvironmentObject var model: Model
    @State private var place: Place? = Place(argument: "--page")
    @State private var shown = false

    var body: some View {
        // 不用 onDisappear：换到另一页时，旧的一页消失也会触发它。
        page
            .alert("没有成功", isPresented: Binding(get: { model.trouble != nil }, set: { if !$0 { model.trouble = nil } })) {
                Button("好") {}
            } message: {
                Text(model.trouble ?? "")
            }
            .onAppear { show(true) }
            .onReceive(NotificationCenter.default.publisher(for: NSWindow.didChangeOcclusionStateNotification)) { n in
                guard ours(n) else { return }
                show((n.object as? NSWindow)?.occlusionState.contains(.visible) == true) // 被完全挡住时也不必刷新
            }
            .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) { if ours($0) { show(false) } }
    }
    private func ours(_ n: Notification) -> Bool {
        (n.object as? NSWindow)?.identifier?.rawValue.contains("main") == true
    }
    private func show(_ on: Bool) {
        guard on != shown else { return }
        shown = on
        model.watch(on)
    }

    @ViewBuilder private var page: some View {
        switch model.stage {
        case .loading: Color.clear
        case .missing: SetupPage()
        case .down, .denied: DownPage()
        case .off: noted(OffPage())
        case .alone: noted(JoinPage())
        case .waiting: noted(WaitingPage())
        case .joined:
            NavigationSplitView {
                List(selection: $place) {
                    Label("这台 Mac", systemImage: "laptopcomputer").tag(Place.overview)
                    Label("出口", systemImage: "arrow.up.forward.circle").tag(Place.exits)
                    Label("内网", systemImage: "network").tag(Place.lans)
                    Label("设置", systemImage: "gearshape").tag(Place.settings)
                    Section("设备") {
                        ForEach(model.devices) { DeviceRow(device: $0).tag(Place.device($0.id)) }
                        if model.devices.isEmpty { Text("网络里还没有别的设备").foregroundStyle(.secondary).font(.callout) }
                    }
                }
                .navigationSplitViewColumnWidth(min: 200, ideal: 230, max: 320)
            } detail: {
                noted(Group {
                    switch place ?? .overview {
                    case .overview: OverviewPage()
                    case .exits: ExitPage()
                    case .lans: LanPage()
                    case .settings: SettingsPage()
                    case let .device(id):
                        if let d = model.devices.first(where: { $0.id == id }) { DevicePage(device: d) } else { OverviewPage() }
                    }
                })
            }
            .navigationTitle("")
            .toolbarBackground(.hidden, for: .windowToolbar) // macOS 15 上不藏起来，页面顶上会多一条白的
        }
    }
    /// 在页面上方提醒更新后台服务。不能包在 NavigationSplitView 外面，否则侧栏到不了窗口顶部。
    private func noted(_ page: some View) -> some View {
        page.safeAreaInset(edge: .top, spacing: 0) {
            if model.outdated {
                HStack {
                    Text("后台服务与这个版本的应用不一致。")
                    Button("更新后台服务") { model.service("install") }.disabled(model.busy)
                    Spacer()
                }
                .padding(.horizontal, 16).padding(.vertical, 9)
                .background(.bar)
            }
        }
    }
}
extension Place {
    /// 启动时直接打开某一页，截图用：--page exits，或者设备名。
    init?(argument: String) {
        let all = CommandLine.arguments
        guard let i = all.firstIndex(of: argument), i + 1 < all.count else { self = .overview; return }
        switch all[i + 1] {
        case "exits": self = .exits
        case "lans": self = .lans
        case "settings": self = .settings
        case let x where x.count == 64: self = .device(x)
        default: self = .overview
        }
    }
}
struct DeviceRow: View {
    let device: Device
    var body: some View {
        HStack(spacing: 8) {
            Dot(online: device.online)
            Text(device.name).lineLimit(1)
            Spacer()
            if let d = device.delay {
                Text(delayText(d)).monospacedDigit().foregroundStyle(.secondary).font(.callout)
                if device.relayed { Text("中继").foregroundStyle(.secondary).font(.caption) }
            }
        }
    }
}

/// 点菜单栏图标弹出的面板。
struct MenuPanel: View {
    @EnvironmentObject var model: Model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(model.stage == .joined ? model.status.network.text : "WWG").font(.headline)
                    Text(state).foregroundStyle(.secondary).font(.callout).lineLimit(2)
                }
                Spacer()
                if model.on || model.stage == .off { PowerSwitch() }
            }
            if model.stage == .joined {
                HStack {
                    RateLabel(name: "发出", bytes: model.flows.last?.up ?? 0, color: .sent)
                    Spacer()
                    RateLabel(name: "收到", bytes: model.flows.last?.down ?? 0, color: .received)
                }
                Ribbon(flows: model.flows).frame(height: 44)
                if !model.exits.isEmpty {
                    Picker("出口", selection: Binding(get: { model.exit }, set: { model.exit = $0 })) {
                        if model.managed { Text("听从网络的安排").tag("") }
                        Text("不用").tag(model.managed ? "off" : "")
                        if !model.managed { Text("自动选择").tag("auto") }
                        ForEach(model.exits) { Text($0.name).tag($0.id) }
                    }
                    .disabled(model.busy)
                }
                Divider()
                HStack { Text(model.status.me.name.text); Spacer(); Copyable(text: model.addr) }
                ForEach(model.devices.filter(\.online).prefix(8)) { d in
                    HStack(spacing: 8) {
                        Dot(online: true)
                        Text(d.name).lineLimit(1)
                        Spacer()
                        Copyable(text: d.addr)
                    }
                }
            }
            Divider()
            HStack {
                Button("打开 WWG") {
                    NSApp.setActivationPolicy(.regular)
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
                Spacer()
                Button("退出") { NSApp.terminate(nil) }.help("只关掉图标和窗口，后台的连接不受影响")
            }
        }
        .padding(14)
        .frame(width: 290)
        .onAppear { model.watch(true) }
        .onDisappear { model.watch(false) }
    }
    private var state: String {
        switch model.stage {
        case .loading: "正在读取状态"
        case .missing: "还没有安装后台服务"
        case .down: "后台服务没有运行"
        case .denied: "需要管理员帐户"
        case .off: "已关闭"
        case .alone: "还没有加入网络"
        case .waiting, .joined: model.status.state.text
        }
    }
}
