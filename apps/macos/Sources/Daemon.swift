import Foundation

/// 后台服务给出的 JSON。缺少的字段读出来是空，不同版本的服务和界面可以混用。
@dynamicMemberLookup
struct JSON {
    let raw: Any?

    init(_ raw: Any?) { self.raw = raw is NSNull ? nil : raw }
    subscript(dynamicMember key: String) -> JSON { self[key] }
    subscript(key: String) -> JSON { JSON((raw as? [String: Any])?[key]) }
    var exists: Bool { raw != nil }
    var text: String { raw as? String ?? (raw as? NSNumber)?.stringValue ?? "" }
    var number: Double { (raw as? NSNumber)?.doubleValue ?? 0 }
    var yes: Bool { (raw as? NSNumber)?.boolValue ?? false }
    var list: [JSON] { (raw as? [Any] ?? []).map(JSON.init) }
    var texts: [String] { list.map(\.text) }
}

struct Failure: LocalizedError {
    let why: String
    var errorDescription: String? { why }
    init(_ why: String) { self.why = why }
}

/// 与后台服务通话。每次一个连接，一行一个 JSON；最后一行带 "end"。
enum Daemon {
    static let socket = "/var/run/wwg/sock"
    static let program = "/Library/PrivilegedHelperTools/wwg"
    static let plist = "/Library/LaunchDaemons/io.github.neet-nxo.wwg.plist"
    static let bundled = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/wwg").path

    enum Reach { case up, denied, down }

    /// 服务在不在，本用户能不能用它。
    static func reach() -> Reach {
        guard let fd = try? dial() else { return errno == EACCES || errno == EPERM ? .denied : .down }
        close(fd)
        return .up
    }
    static var installed: Bool { FileManager.default.fileExists(atPath: plist) }
    /// 装着的与这个应用里带的不是同一个版本。
    static var outdated: Bool { !FileManager.default.contentsEqual(atPath: program, andPath: bundled) }

    static func call(_ req: [String: Any], each: @escaping (JSON) -> Void = { _ in }) async throws -> JSON {
        let line = try JSONSerialization.data(withJSONObject: req) + [10]
        return try await withCheckedThrowingContinuation { done in
            DispatchQueue.global(qos: .userInitiated).async {
                done.resume(with: Result { try talk(line, each) })
            }
        }
    }

    private static func dial() throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure("无法连接后台服务") }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, 4)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: socket.utf8) }
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard ok == 0 else {
            let why = errno
            close(fd)
            errno = why
            throw Failure(why == EACCES || why == EPERM ? "没有权限：只有本机的管理员能使用 WWG" : "后台服务没有运行")
        }
        return fd
    }
    private static func talk(_ line: Data, _ each: (JSON) -> Void) throws -> JSON {
        let fd = try dial()
        defer { close(fd) }
        // 一行很短，套接字的缓冲放得下，不会只写进去一半。
        guard line.withUnsafeBytes({ write(fd, $0.baseAddress, $0.count) }) == line.count else { throw Failure("后台服务中断了连接") }
        var rest = Data(), some = [UInt8](repeating: 0, count: 1 << 16)
        while true {
            // 不用 FileHandle 读：它要等到读满或者对方断开。
            let n = read(fd, &some, some.count)
            if n < 0, errno == EINTR { continue }
            if n <= 0 { break }
            rest += some[..<n]
            while let end = rest.firstIndex(of: 10) {
                let v = JSON(try? JSONSerialization.jsonObject(with: rest[..<end]))
                rest = Data(rest[(end + 1)...])
                guard v.end.yes else { each(v); continue }
                if v.error.exists { throw Failure(v.error.text) }
                return v
            }
        }
        throw Failure("后台服务中断了连接")
    }

    /// 用管理员身份运行自带的 wwg。系统会弹窗要密码，用户取消时返回 false。
    @MainActor static func asRoot(_ args: String) throws -> Bool {
        let quote = { (s: String) in "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        // 从网上下载的应用，里面每个文件都带着记号；用户已经允许打开这个应用了，去掉它，系统才肯运行里面的程序。
        let clear = "/usr/bin/xattr -dr com.apple.quarantine \(quote(Bundle.main.bundlePath)) 2>/dev/null"
        let shell = "\(clear); \(quote(bundled)) \(args) 2>&1"
        let text = shell.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        var error: NSDictionary?
        NSAppleScript(source: "do shell script \"\(text)\" with administrator privileges")?.executeAndReturnError(&error)
        guard let error else { return true }
        if error[NSAppleScript.errorNumber] as? Int == -128 { return false }
        throw Failure(error[NSAppleScript.errorMessage] as? String ?? "没有成功")
    }
    /// 用自己的身份运行自带的 wwg，返回它的输出。
    static func run(_ args: [String]) async throws -> String {
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: bundled)
        p.arguments = args
        (p.standardOutput, p.standardError) = (out, out)
        try p.run()
        let data = await Task.detached { out.fileHandleForReading.readDataToEndOfFile() }.value
        p.waitUntilExit()
        let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard p.terminationStatus == 0 else { throw Failure(text) }
        return text
    }
}
