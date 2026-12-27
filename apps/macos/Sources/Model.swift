import Network
import SwiftUI

/// 一秒里的流量，字节每秒。
struct Flow: Identifiable {
    let id: Int
    var up = 0.0, down = 0.0
}

struct Device: Identifiable {
    let v: JSON
    var id: String { v.id.text }
    var name: String { v.name.text }
    var addr: String { v.addrs.texts.first ?? "" }
    var online: Bool { v.online.yes }
    var linked: Bool { path != nil }
    /// 正在用的那条线路。
    var path: JSON? { v.link.paths.list.first { !$0.dead.yes } }
    var relayed: Bool { path?.relay.yes ?? false }
    var delay: Double? { (v.link.srtt_ms.number > 0 && linked) ? v.link.srtt_ms.number : nil }
    var exits: Bool { v.exit.v4.yes || v.exit.v6.yes }
}

/// 可以选的一项：出口或内网。
struct Choice: Identifiable, Hashable {
    let id: String
    let name: String
    var note = ""
    var on = false
}

@MainActor
final class Model: ObservableObject {
    enum Stage { case loading, missing, down, denied, off, alone, waiting, joined }

    @Published var stage = Stage.loading
    @Published var status = JSON(nil)
    @Published var prefs = JSON(nil)
    @Published var devices: [Device] = []
    @Published var flows = (0 ..< Model.span).map { Flow(id: $0) }
    /// 各设备现在的速率。
    @Published var rates: [String: Flow] = [:]
    @Published var outdated = false
    @Published var busy = false
    @Published var trouble: String?

    /// 流量图有多少秒。
    static let span = 90
    private var before: (at: Date, bytes: [String: (Double, Double)])?
    private var ticks = Model.span
    private var loop: Task<Void, Never>?
    private let network = NWPathMonitor()
    /// 正开着的窗口和面板；都关着时不必每秒去问。
    private var watchers = 0

    init() {
        outdated = Daemon.installed && Daemon.outdated
        network.pathUpdateHandler = { [weak self] _ in Task { @MainActor in await self?.refresh() } }
        network.start(queue: .global())
        run()
    }

    func watch(_ on: Bool) {
        watchers += on ? 1 : -1
        run()
    }
    private func run() {
        loop?.cancel()
        let shown = watchers > 0
        loop = Task {
            while !Task.isCancelled {
                await refresh()
                // 没有人看时，只为菜单栏上的图标偶尔看一眼。
                try? await Task.sleep(for: .seconds(shown ? 1 : 60), tolerance: .seconds(shown ? 0.05 : 30))
            }
        }
    }

    func refresh() async {
        guard let v = try? await Daemon.call(["cmd": "status"]) else {
            stage = !Daemon.installed ? .missing : Daemon.reach() == .denied ? .denied : .down
            (devices, before) = ([], nil)
            return
        }
        status = v
        stage = v.off.yes ? .off : v.joined.yes ? .joined : v.network.exists ? .waiting : .alone
        devices = v.members.list.map(Device.init).sorted {
            ($0.online ? 0 : 1, $0.name.lowercased()) < ($1.online ? 0 : 1, $1.name.lowercased())
        }
        measure()
        if stage != .off, let p = try? await Daemon.call(["cmd": "prefs"]) { prefs = p.prefs }
    }
    private func measure() {
        let now = Date()
        var bytes: [String: (Double, Double)] = [:]
        for d in devices where d.v.link.exists { bytes[d.id] = (d.v.link.inner_tx.number, d.v.link.inner_rx.number) }
        defer { before = (now, bytes) }
        guard let old = before, now.timeIntervalSince(old.at) < 5 else { return }
        let dt = max(now.timeIntervalSince(old.at), 0.1)
        var all = Flow(id: ticks)
        rates = [:]
        for (id, b) in bytes {
            // 重新连接之后从头数起。
            guard let o = old.bytes[id], b.0 >= o.0, b.1 >= o.1 else { continue }
            let f = Flow(id: 0, up: (b.0 - o.0) / dt, down: (b.1 - o.1) / dt)
            rates[id] = f
            all.up += f.up
            all.down += f.down
        }
        ticks += 1
        flows = flows.suffix(Model.span - 1) + [all]
    }

    /// 做一件事，出错时显示出来，做完马上刷新。
    func act(_ work: @escaping () async throws -> Void) {
        Task {
            busy = true
            do { try await work() } catch { trouble = error.localizedDescription }
            await refresh()
            busy = false
        }
    }
    func set(_ new: [String: Any]) {
        act { _ = try await Daemon.call(["cmd": "set", "prefs": new]) }
    }
    /// 装上、更新或删除后台服务。
    func service(_ op: String) {
        act {
            guard try Daemon.asRoot("service \(op)") else { return }
            // 等它开始答应，免得界面闪回安装页。
            for _ in 0 ..< 50 where op == "install" && Daemon.reach() != .up { try await Task.sleep(for: .milliseconds(100)) }
            self.outdated = Daemon.installed && Daemon.outdated
        }
    }
    func power(_ on: Bool) {
        act {
            _ = try await Daemon.call(["cmd": on ? "start" : "stop"])
            // 服务要重新运行一遍。
            for _ in 0 ..< 50 {
                try await Task.sleep(for: .milliseconds(100))
                if let v = try? await Daemon.call(["cmd": "status"]), v.off.yes != on { return }
            }
        }
    }

    var on: Bool { stage == .alone || stage == .waiting || stage == .joined }
    var addr: String { status.me.addrs.texts.first ?? "" }
    var managed: Bool { status.managed.yes }

    // 出口

    var exits: [Choice] {
        if managed { return status.exits.list.map { Choice(id: $0.id.text, name: $0.name.text, note: $0.online.yes ? "由 \($0.routers.texts.joined(separator: "、")) 转发" : "离线", on: $0.online.yes) } }
        return devices.filter(\.exits).map { Choice(id: $0.id, name: $0.name, note: $0.online ? $0.addr : "离线", on: $0.online) }
    }
    /// 现在选的：空为默认，"off" 为不用，"auto" 为自动，其余是编号。
    var exit: String {
        get {
            let e = prefs.exit.text
            return exits.first { $0.id == e || $0.name == e }?.id ?? (e == "off" && !managed ? "" : e)
        }
        set { set(["exit": newValue]) }
    }
    /// 正在使用的出口的名称。
    var exitName: String { status.egress.global.name.text }

    // 内网

    var lans: [Choice] {
        if managed {
            return status.reach.list.map { x in
                let via = x.via.text, used = x.used.yes
                return Choice(id: x.id.text, name: x.name.text, note: x.to.texts.joined(separator: "、") + (!used ? "" : via.isEmpty ? "，转发它的设备都不在线" : "，经 \(via)"), on: used)
            }
        }
        return devices.filter { !$0.v.routes.list.isEmpty }.map {
            Choice(id: $0.id, name: $0.name, note: $0.v.routes.texts.joined(separator: "、"), on: !$0.v.using.list.isEmpty)
        }
    }
    func join(lan: Choice, _ on: Bool) {
        let all = lans
        if managed {
            let known = Set(all.flatMap { [$0.id, $0.name] })
            var skip = prefs.skip.texts.filter { $0 != "*" && !known.contains($0) }
            skip += all.filter { $0.id == lan.id ? !on : !$0.on }.map(\.id)
            set(["skip": skip])
        } else {
            let known = Set(all.flatMap { [$0.id, $0.name] })
            var keep = prefs.lans.texts.filter { $0 != "*" && !known.contains($0) }
            keep += all.filter { $0.id == lan.id ? on : $0.on }.map(\.id)
            set(["lans": keep])
        }
    }
}

/// 速率的写法：1.2 Mbps。
func rate(_ bytes: Double) -> (String, String) {
    let bits = bytes * 8
    if bits < 1e3 { return ("0", "Kbps") }
    let (v, unit) = bits < 1e6 ? (bits / 1e3, "Kbps") : bits < 1e9 ? (bits / 1e6, "Mbps") : (bits / 1e9, "Gbps")
    return (v < 10 ? String(format: "%.1f", v) : String(format: "%.0f", v), unit)
}
func rateText(_ bytes: Double) -> String {
    let (v, u) = rate(bytes)
    return "\(v) \(u)"
}
func delayText(_ ms: Double) -> String {
    ms < 10 ? String(format: "%.1f ms", ms) : String(format: "%.0f ms", ms)
}
func copy(_ s: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(s, forType: .string)
}
