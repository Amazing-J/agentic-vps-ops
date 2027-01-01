// VPSMonitor • build with swiftc -O -target arm64-apple-macosx12.0 VPSMonitor.swift -o VPSMonitor
// Offline tests: copy this file as main.swift, compile it and MonitorTests.swift with -D MONITOR_TESTS.
import Cocoa
import SwiftUI

enum ServerLinkState: String, Equatable {
    case warmingUp = "warming_up", normal, degraded, inboundAnomaly = "inbound_anomaly"
    case attackSuspected = "attack_suspected", unknown
}

struct HealthInfo: Decodable {
    let xray_active: Bool
    let load1: Double
    let uptime_secs: Int
    let mem_used_mb: Int
    let mem_total_mb: Int
    let disk_pct: Double
    let conns_443: Int
    let conns_443_v4: Int?
    let conns_443_v6: Int?
    let link_window_secs: Int?
    let tcp_out_segs: Int?
    let tcp_retrans_pct: Double?
    let net_rx_mib_5m: Double?
    let rx_tx_ratio: Double?
    let link_state: String?

    var link: ServerLinkState { ServerLinkState(rawValue: link_state ?? "") ?? .unknown }
    var validLink: Bool {
        guard (conns_443_v4 ?? 0) >= 0, (conns_443_v6 ?? 0) >= 0,
              (tcp_out_segs ?? 0) >= 0, (1...3600).contains(link_window_secs ?? 1),
              (0...100).contains(tcp_retrans_pct ?? 0) else { return false }
        return [net_rx_mib_5m, rx_tx_ratio].compactMap { $0 }.allSatisfy { $0.isFinite && $0 >= 0 }
    }
}


import Network
import Darwin

struct MonitorConfig: Decodable {
    let bundleIdentifier, shortLabel, serverTitle, serverSubtitle: String
    let sshHostAlias, remoteStatsCommand, localHTTPProxy, clashSocketPath: String
    let selectorGroup, failoverGroup, primaryNode, secondaryNode: String
    let primaryLineLabel, secondaryLineLabel, resetTimezoneLabel: String
    let directProbeURLs: [String]
    let expectedExitIPs: Set<String>
    let defaultQuotaGiB: Double
    let billingResetDay: Int?

    static let template = #"""
{
  "bundleIdentifier": "com.example.vpsmonitor",
  "shortLabel": "VPS",
  "serverTitle": "VPS Edge Server",
  "serverSubtitle": "Dual-Stack VLESS-REALITY",
  "sshHostAlias": "vps",
  "remoteStatsCommand": "/usr/local/sbin/xray-stats-collect.py --json",
  "expectedExitIPs": [
    "203.0.113.10",
    "2001:db8:abcd::10"
  ],
  "localHTTPProxy": "http://127.0.0.1:8888",
  "clashSocketPath": "/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock",
  "selectorGroup": "PROXY",
  "failoverGroup": "⚡ VPS 自动主备",
  "primaryNode": "VPS-IPv6-Primary",
  "secondaryNode": "VPS-IPv4-Fallback",
  "primaryLineLabel": "IPv6-Primary",
  "secondaryLineLabel": "IPv4-Fallback",
  "directProbeURLs": [
    "https://223.5.5.5/",
    "https://1.12.12.12/"
  ],
  "defaultQuotaGiB": 1000.0,
  "billingResetDay": null,
  "resetTimezoneLabel": "08:00 · 北京"
}
"""#
    static let `default` = try! decode(Data("{}".utf8))
    enum Failure: Error { case invalidSettings, unsafeFile, unknownOption }

    static func decode(_ data: Data) throws -> Self {
        guard data.count <= 32768,
              let overrides = try JSONSerialization.jsonObject(with: data) as? [String:Any],
              var fields = try JSONSerialization.jsonObject(with: Data(template.utf8)) as? [String:Any],
              Set(overrides.keys).isSubset(of: Set(fields.keys)) else { throw Failure.invalidSettings }
        fields.merge(overrides) { _, supplied in supplied }
        if let socket = fields["clashSocketPath"] as? String {
            fields["clashSocketPath"] = socket.replacingOccurrences(of: "{uid}", with: String(getuid()))
        }
        let decoded = try JSONDecoder().decode(Self.self, from: JSONSerialization.data(withJSONObject: fields))
        try decoded.validate()
        return decoded
    }

    private func validate() throws {
        func matches(_ s: String, _ pattern: String) -> Bool {
            s.range(of: pattern, options: .regularExpression) != nil
        }
        func validIP(_ ip: String) -> Bool {
            var v4 = in_addr(), v6 = in6_addr()
            return !ip.utf8.contains(0) && (inet_pton(AF_INET, ip, &v4) == 1 || inet_pton(AF_INET6, ip, &v6) == 1)
        }
        let labels = [shortLabel, serverTitle, serverSubtitle, selectorGroup, failoverGroup,
                      primaryNode, secondaryNode, primaryLineLabel, secondaryLineLabel, resetTimezoneLabel]
        guard labels.allSatisfy({ !$0.isEmpty && $0.count <= 128 && $0.rangeOfCharacter(from: .controlCharacters) == nil }),
              matches(bundleIdentifier, #"^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+){2,}\z"#),
              !bundleIdentifier.hasPrefix("com.apple."),
              matches(sshHostAlias, #"^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}\z"#),
              matches(remoteStatsCommand, #"^/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+ --json\z"#),
              !remoteStatsCommand.contains("/../"),
              matches(localHTTPProxy, #"^http://(?:127\.0\.0\.1|localhost):[0-9]{1,5}\z"#),
              let port = URL(string: localHTTPProxy)?.port, (1...65535).contains(port),
              clashSocketPath.hasPrefix("/"), !clashSocketPath.contains("/../"),
              clashSocketPath.rangeOfCharacter(from: .controlCharacters) == nil,
              !expectedExitIPs.isEmpty, expectedExitIPs.allSatisfy(validIP),
              (1...6).contains(directProbeURLs.count),
              directProbeURLs.allSatisfy({ text in
                  guard let url = URLComponents(string: text), url.scheme == "https", url.user == nil,
                        url.password == nil, let host = url.host, !host.isEmpty,
                        !text.contains("\n"), !text.contains("\r") else { return false }
                  return true
              }), defaultQuotaGiB.isFinite, defaultQuotaGiB > 0,
              (1...31).contains(billingResetDay ?? 1) else { throw Failure.invalidSettings }
    }

    static func read(_ path: String) throws -> Self {
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Failure.unsafeFile }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(),
              info.st_mode & 0o022 == 0, info.st_size <= 32768,
              let body = try handle.read(upToCount: 32769), body.count == info.st_size else {
            throw Failure.unsafeFile
        }
        return try decode(body)
    }

    static func load(injected: Self? = nil, environment: [String:String] = ProcessInfo.processInfo.environment,
                     home: String = FileManager.default.homeDirectoryForCurrentUser.path) throws -> Self {
        if let value = injected { try value.validate(); return value }
        if let path = environment["VPS_MONITOR_CONFIG"] { return try read(path) }
        for path in [home + "/Library/Application Support/VPSMonitor/config.json", home + "/.config/vps-monitor/config.json"] {
            var info = stat()
            if lstat(path, &info) == 0 { return try read(path) }
            if errno != ENOENT { throw Failure.unsafeFile }
        }
        return .default
    }
}

#if MONITOR_TESTS
let config = try! MonitorConfig.load(injected: .default)
#else
let config: MonitorConfig = {
    let args = Array(CommandLine.arguments.dropFirst())
    if args == ["--print-default-config"] { print(MonitorConfig.template); exit(0) }
    do {
        if args.first == "--validate-config" && args.count == 2 {
            _ = try MonitorConfig.read(args[1])
            print("PASS configuration validation")
            exit(0)
        }
        guard args.isEmpty || args.first?.hasPrefix("-psn_") == true else { throw MonitorConfig.Failure.unknownOption }
        return try MonitorConfig.load()
    } catch {
        fputs("Invalid VPSMonitor arguments or configuration. Check ownership, permissions and field values.\n", stderr)
        exit(2)
    }
}()
#endif

enum Beijing {
    static let zone = TimeZone(identifier: "Asia/Shanghai")!
    static func formatter(_ format: String) -> DateFormatter {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = zone
        f.dateFormat = format
        return f
    }
    static func date(_ text: String?) -> Date? {
        guard let text = text else { return nil }
        if let epoch = Double(text), epoch > 0 && epoch < 1e11 { return Date(timeIntervalSince1970: epoch) }
        let iso = ISO8601DateFormatter()
        if let d = iso.date(from: text) { return d }
        iso.formatOptions.insert(.withFractionalSeconds)
        if let d = iso.date(from: text) { return d }
        return formatter("yyyy-MM-dd HH:mm:ss").date(from: text.replacingOccurrences(of: " CST", with: ""))
            ?? formatter("yyyy-MM-dd HH:mm:ssXXXXX").date(from: text)
    }
    static func display(_ date: Date?) -> String {
        guard let date = date else { return "未知" }
        return formatter("MM-dd HH:mm:ss").string(from: date)
    }
    static func boundary(_ day: String) -> Date? {
        let f = formatter("yyyy-MM-dd HH:mm:ss")
        guard day.count == 10, let d = f.date(from: day + " 08:00:00"),
              formatter("yyyy-MM-dd").string(from: d) == day else { return nil }
        return d
    }
}

struct Stamp: Decodable {
    let date: Date?
    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let n = try? c.decode(Double.self), n > 0 && n < 1e11 { date = Date(timeIntervalSince1970: n) }
        else { date = Beijing.date(try? c.decode(String.self)) }
    }
}

struct QuotaInfo: Decodable {
    let cycle_start, cycle_end: String
    let used_gib: Double
    let avg_daily_gib, proj_cycle_gib, trend_daily_gib, proj_trend_gib: Double?
    let metered_at: Stamp?
    let complete: Bool?
    let proj_high_gib, alert_gib: Double?
    let quota_gib: Double?
    var effectiveQuotaGiB: Double { quota_gib ?? config.defaultQuotaGiB }
    var pct: Double { used_gib / effectiveQuotaGiB * 100 }
    var resetLabel: String { "每月 \(Int(cycle_end.suffix(2)) ?? 1) 日 \(config.resetTimezoneLabel) 重置" }
    var remaining_gib: Double { max(0, effectiveQuotaGiB - used_gib) }
    var hasMetering: Bool { metered_at?.date != nil && complete != false }
    // Legacy trend values counted calendar days. Never describe them as a 72-hour rate.
    var trend: Double? { hasMetering ? proj_trend_gib : nil }
    var average: Double? { complete == false ? nil : proj_cycle_gib }
    var high: Double? { [average, trend, hasMetering ? proj_high_gib : nil].compactMap { $0 }.max() }
    static func tier(_ value: Double, quota: Double = 1000.0) -> Double {
        for fraction in [0.95, 0.85, 0.70] where value >= fraction * quota {
            return fraction * quota
        }
        return 0
    }
    var threshold: Double {
        let server = hasMetering ? alert_gib ?? 0 : 0
        return max(server, Self.tier(max(used_gib, high ?? used_gib), quota: effectiveQuotaGiB))
    }
    var warning: Bool { threshold > 0 }
    var valid: Bool { validCycle(resetDay: config.billingResetDay) }
    func validCycle(resetDay: Int?) -> Bool {
        guard effectiveQuotaGiB.isFinite, effectiveQuotaGiB > 0, pct.isFinite,
              let start = Beijing.boundary(cycle_start), let end = Beijing.boundary(cycle_end),
              (27...32).contains(end.timeIntervalSince(start) / 86400) else { return false }
        if let day = resetDay {
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = Beijing.zone
            for date in [start, end] {
                guard let range = calendar.range(of: .day, in: .month, for: date),
                      calendar.component(.day, from: date) == min(day, range.count) else { return false }
            }
        }
        return [used_gib, avg_daily_gib, proj_cycle_gib, trend_daily_gib, proj_trend_gib, proj_high_gib]
            .compactMap { $0 }.allSatisfy { $0.isFinite && $0 >= 0 }
    }
    static func value(_ n: Double?) -> String {
        n.map { String(format: "~%.1f GiB", $0) } ?? "待更新"
    }
    func detail(_ forecast: Double?, _ rate: Double?) -> String {
        guard let forecast = forecast else { return "暂无有效预测" }
        return String(format: "%.1f%%", forecast / effectiveQuotaGiB * 100) + (rate.map { String(format: " · %.2f GiB/天", $0) } ?? "")
    }
}

enum CollectionError: Error, Equatable {
    case ssh, remote, invalid, local, busy
    var title: String {
        switch self {
        case .ssh: return "SSH 受限或超时"
        case .remote: return "远端取数失败"
        case .invalid: return "采集数据无效"
        case .local: return "本机采集不可用"
        case .busy: return "另一实例正在刷新"
        }
    }
    static func classify(_ status: Int32?) -> Self {
        guard let code = status else { return .ssh }
        return code == 255 ? .ssh : .remote
    }
}

extension MonitorPayload {
    var collected: Date? { collected_at?.date ?? Beijing.date(updated_at_cst) }
    static func parse(_ data: Data, now: Date) throws -> Self {
        guard let p = try? JSONDecoder().decode(Self.self, from: data),
              p.quota.valid, p.health.validLink, p.health.mem_total_mb > 0, p.health.mem_used_mb >= 0,
              p.health.conns_443 >= 0, p.health.uptime_secs >= 0, p.health.load1 >= 0,
              (0...100).contains(p.health.disk_pct),
              p.users.allSatisfy({ $0.today_bytes >= 0 && $0.cycle_bytes >= 0 }),
              Set(p.users.map(\.id)).count == p.users.count,
              let collected = p.collected, collected <= now.addingTimeInterval(120),
              (p.quota.metered_at?.date ?? collected) <= now.addingTimeInterval(120)
        else { throw CollectionError.invalid }
        var today: Int64 = 0
        for u in p.users {
            let next = today.addingReportingOverflow(u.today_bytes)
            guard !next.overflow else { throw CollectionError.invalid }
            today = next.partialValue
        }
        return p
    }
    func stale(_ now: Date, _ interval: TimeInterval) -> Bool {
        guard let d = collected else { return true }
        let limit = max(600, interval * 2)
        return now.timeIntervalSince(d) >= limit ||
            (quota.metered_at?.date.map { now.timeIntervalSince($0) >= max(1200, limit) } ?? false) ||
            (Beijing.boundary(quota.cycle_end).map { now >= $0 } ?? false)
    }
    var historicGap: Bool { (gaps ?? []).contains("historical_gap") }
    var incomplete: Bool {
        let unknownGap = (gaps ?? []).contains { $0 != "historical_gap" }
        return quota.complete == false || unknownGap || (gap == true && !historicGap)
    }
}

enum Line: String, Equatable {
    case v6 = "IPv6", v4 = "IPv4"
}
enum Sample: Equatable { case ok, suspect, failed, unknown }
struct Routes {
    var via: Line?
    var v6: Sample = .unknown
    var v4: Sample = .unknown
    var v6Delay: Int?
    var v4Delay: Int?
    var groupSelected = false
    var selected: Bool { via != nil || groupSelected }
    var degraded: Line? {
        guard selected else { return nil }
        if v6 == .failed && v4 == .ok { return .v6 }
        if v4 == .failed && v6 == .ok { return .v4 }
        return nil
    }
    var fault: Bool { via == nil || v6 != .ok || v4 != .ok }
    var bothFailed: Bool { v6 == .failed && v4 == .failed }
}

enum Verification: Equatable {
    case idle, confirmed, unknown, refused, transport, noListener
    var text: String {
        switch self {
        case .idle: return ""
        case .confirmed: return "\(config.shortLabel) 出口已验证"
        case .refused: return "HTTP 拒绝，代理状态未知"
        default: return "\(config.shortLabel) 代理状态未知"
        }
    }
}

enum DirectStatus: Equatable {
    case idle, ok(Int), slow(Int), down
    var slow: Bool { if case .slow = self { return true }; return false }
    var text: String {
        switch self {
        case .idle: return "待测"
        case .ok(let n): return "正常 · \(n) ms"
        case .slow(let n): return "偏慢 · \(n) ms"
        case .down: return "中断"
        }
    }
}

struct ProxyCheck: Equatable {
    let verification: Verification
    let latencyMs: Int?
}

enum DirectProbe {
    static func milliseconds(_ seconds: Substring) -> Int? {
        guard let value = Double(seconds), (0...60).contains(value) else { return nil }
        return Int((value * 1000).rounded())
    }

    static func classify(_ response: Command) -> DirectStatus {
        guard response.code == 0, let s = String(data: response.output, encoding: .utf8) else { return .down }
        let fields = s.split(whereSeparator: { $0.isWhitespace })
        guard fields.count == 4, fields[0] == "HTTP", let code = Int(fields[1]),
              (200...499).contains(code), fields[2] == "0", let ms = milliseconds(fields[3]) else { return .down }
        return ms >= 800 ? .slow(ms) : .ok(ms)
    }

    static func check(interface: String?, execute: Collector.Execute = Command.run) -> DirectStatus {
        guard let name = interface, name.range(of: #"^[a-z]+[0-9]+\z"#, options: .regularExpression) != nil,
              !name.hasPrefix("utun"), !name.hasPrefix("lo") else { return .down }
        let args = ["-q", "-sS", "-I", "--interface", name, "--noproxy", "*", "--proto", "=https",
                    "--connect-timeout", "2", "--max-time", "3", "--max-filesize", "4096",
                    "-o", "/dev/null", "--write-out", "HTTP %{response_code} %{ssl_verify_result} %{time_total}"]
        for url in config.directProbeURLs {
            let result = classify(execute("/usr/bin/curl", args + [url], 3.5, true))
            if result != .down { return result }
        }
        return .down
    }
}

struct Diagnosis {
    var routes = Routes()
    var check: Verification = .idle
    var repeated = 0
    var direct: DirectStatus = .idle
    var latencyMs: Int?
    var server: ServerLinkState = .unknown
    var xrayStopped = false

    var unavailable: Bool {
        if direct == .down || xrayStopped { return true }
        guard repeated >= 2 else { return false }
        return check == .noListener || (check == .transport &&
            ((routes.selected && routes.bothFailed) || server == .attackSuspected))
    }

    mutating func record(_ r: Routes, _ result: Verification, latency: Int? = nil) {
        let negative = result == .noListener || (result == .transport &&
            ((r.selected && r.bothFailed) || server == .attackSuspected))
        repeated = negative ? (result == check ? min(2, repeated + 1) : 1) : 0
        routes = r
        check = result
        latencyMs = latency
    }

    var code: String {
        if direct == .down { return "home_down" }
        if direct.slow { return "home_slow" }
        switch server {
        case .attackSuspected: return "edge_attack"
        case .degraded: return "edge_loss"
        case .inboundAnomaly: return "rx_asym"
        default: break
        }
        if routes.selected && routes.bothFailed { return "dual_down" }
        return routes.degraded == nil ? "-" : "degraded"
    }

    var suffix: String {
        if direct == .down { return "家宽断" }
        if check == .noListener && repeated >= 2 { return "代理关" }
        if xrayStopped { return "Xray 异常" }
        if server == .attackSuspected { return "疑似攻击" }
        if unavailable { return "代理断" }
        if server == .degraded { return "链路降级" }
        if server == .inboundAnomaly { return "入站异常" }
        if routes.degraded == .v6 && routes.via == .v4 { return "切IPv4" }
        if routes.degraded != nil { return "单栈降级" }
        if direct.slow { return "家宽慢" }
        return ""
    }

    func summary(_ failure: CollectionError?, offline: Bool, waking: Bool, xray: Bool?, stale: Bool) -> String? {
        if waking { return "Mac 唤醒中 · 等待网络恢复" }
        if offline { return "Mac 网络未就绪 · 请检查 Wi-Fi 或网线" }
        if direct == .down { return "家宽直连中断 · 非 \(config.shortLabel) 服务器故障（请检查路由器/光猫）" }
        let prefix = direct == .idle ? "" : direct.slow ? "本机家宽直连延迟偏高 · " : "家宽正常 · "
        let current = !stale && failure == nil
        if check == .noListener && repeated >= 2 { return prefix + "本机 \(URL(string: config.localHTTPProxy)?.port ?? 0) 代理未运行" }
        if current && xray == false { return prefix + "服务器在线 · Xray 服务异常停止" }
        if current && xray == true {
            switch server {
            case .attackSuspected: return prefix + "服务器在线 · 疑似 链路受攻击/清洗"
            case .degraded: return prefix + "服务器在线 · 跨境链路丢包/降级"
            case .inboundAnomaly:
                return prefix + (check == .confirmed ? "代理可用" : "服务器在线") + " · 服务端单向入站流量偏高"
            default: break
            }
            if check == .transport && direct != .idle {
                return prefix + "服务器在线 · 跨境链路丢包/降级（疑似）"
            }
        }
        if failure == .ssh && routes.selected && routes.bothFailed && check == .transport && repeated >= 2 {
            return prefix + "\(config.shortLabel) 远端不可达（跨境阻断或服务器离线）"
        }
        var labels: [String] = []
        if let bad = routes.degraded {
            if bad == .v6 && routes.via == .v4 {
                labels.append("IPv6 降级，已切换 \(config.secondaryLineLabel)")
            } else if bad == .v4 && routes.via == .v6 {
                labels.append("主用 \(config.primaryLineLabel) 正常（备用 IPv4 降级）")
            } else { labels.append("\(bad.rawValue) 线路降级") }
        } else if routes.bothFailed { labels.append("双栈探测超时") }
        else if check == .confirmed && routes.fault { labels.append("双栈线路待确认") }
        if check == .confirmed {
            if !labels.isEmpty || failure != nil || stale { labels.append(check.text) }
            else if direct.slow && xray == true { labels.append("服务器与代理在线") }
        } else if check != .idle { labels.append(check.text) }
        if let failure = failure { labels.append(failure == .ssh ? "SSH 采集受限/缓存" : failure.title) }
        if stale { labels.append("数据已过期") }
        if labels.isEmpty { return direct.slow ? "本机家宽直连延迟偏高" : nil }
        return prefix + labels.joined(separator: " · ")
    }
}

// All changes to the gate happen on the main queue. Manual refresh cannot bypass a failure.
struct RefreshGate {
    private(set) var busy = false
    private(set) var failures = 0
    private(set) var earliest = Date.distantPast
    mutating func begin(_ now: Date) -> Bool {
        guard !busy, now >= earliest else { return false }
        busy = true
        return true
    }
    static func delay(_ failures: Int) -> TimeInterval {
        [45.0, 90, 180, 300][min(3, max(0, failures - 1))]
    }
    mutating func finish(_ now: Date, success: Bool) {
        busy = false
        failures = success ? 0 : min(4, failures + 1)
        earliest = now.addingTimeInterval(success ? 5 : Self.delay(failures))
    }
}

struct Snapshot {
    var payload: MonitorPayload?
    var success: Date?
    var failure: CollectionError?
    var diagnosis = Diagnosis()
    mutating func apply(_ result: Result<MonitorPayload, CollectionError>, at now: Date) {
        switch result {
        case .success(let p):
            if let old = payload?.collected, let incoming = p.collected, incoming < old {
                failure = .invalid
                return
            }
            payload = p
            success = now
            failure = nil
        case .failure(let reason):
            failure = reason
        }
    }
}
struct UserUsage: Decodable, Identifiable {
    let id: String
    let label: String
    let today_bytes: Int64
    let today_fmt: String
    let cycle_bytes: Int64
    let cycle_fmt: String
    let cycle_up_fmt: String
    let cycle_down_fmt: String
    let expiry_mode: String?
    let expires_date: String?
    let expiry_days_left: Int?
    let expiry_state: String?

    var isDisabled: Bool { expiry_state == "disabled" }
    var isExpiringSoon: Bool { expiry_state == "expiring_soon" }
    var expiryBadgeText: String? {
        switch expiry_state {
        case "permanent": return "永久"
        case "disabled": return "已停用"
        case "expiring_soon":
            guard let d = expiry_days_left else { return "即将到期" }
            return d == 0 ? "今日到期" : "剩 \(d) 天"
        case "active":
            guard let d = expiry_days_left else { return nil }
            return "剩 \(d) 天"
        default: return nil
        }
    }
    var expiryHelpText: String {
        switch expiry_state {
        case "permanent": return "永久有效"
        case "disabled": return expires_date.map { "\($0) 到期已停用" } ?? "已停用"
        case "expiring_soon", "active": return expires_date.map { "\($0) 23:59 到期" } ?? ""
        default: return ""
        }
    }
}

struct MonitorPayload: Decodable {
    let updated_at_cst: String?
    let collected_at: Stamp?
    let gap: Bool?
    let gaps: [String]?
    let health: HealthInfo
    let quota: QuotaInfo
    let users: [UserUsage]
}


// Bounded subprocesses run off the main queue. Only the collector uses the serial worker.
// No shell, proxy environment, terminal prompts, or diagnostic streams in the UI.
struct Command {
    var code: Int32?
    var output = Data()
    static func run(_ executable: String, _ args: [String], timeout: Double, capture: Bool = true) -> Command {
        #if MONITOR_TESTS
        precondition(executable == "/usr/bin/printf", "unexpected external command during offline tests")
        #endif
        let task = Process()
        task.executableURL = URL(fileURLWithPath: executable)
        task.arguments = args
        task.standardInput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        let pipe = Pipe()
        if capture { task.standardOutput = pipe }
        else { task.standardOutput = FileHandle.nullDevice }
        do { try task.run() } catch { return Command(code: nil) }
        let deadline = DispatchTime.now() + timeout
        let reader = pipe.fileHandleForReading
        defer { try? reader.close() }
        let fd = reader.fileDescriptor
        let flags = fcntl(fd, F_GETFL)
        var out = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        var ended = !capture
        if capture && (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            task.terminate()
            return Command(code: nil)
        }
        repeat {
            if DispatchTime.now() >= deadline || out.count > 512 * 1024 {
                if task.isRunning { kill(task.processIdentifier, SIGKILL) }
                return Command(code: nil)
            }
            if !ended {
                let n = read(fd, &buffer, buffer.count)
                if n > 0 { out.append(buffer, count: n); continue }
                ended = n == 0 || (errno != EAGAIN && errno != EINTR)
            }
            if !task.isRunning && ended { break }
            Thread.sleep(forTimeInterval: 0.025)
        } while true
        return Command(code: task.terminationStatus, output: out)
    }
}

final class Collector {
    typealias Execute = (String, [String], Double, Bool) -> Command
    private let execute: Execute
    private let directory: String
    init(directory: String = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Caches/\(config.bundleIdentifier)/ssh", isDirectory: true).path,
         execute: @escaping Execute = { Command.run($0, $1, timeout: $2, capture: $3) }) {
        self.directory = directory
        self.execute = execute
    }
    func record(_ evidence: MonitorEvidence, at now: Date) {
        if directoryOK() { evidence.save(directory: directory, now: now) }
    }
    private var socket: String { directory + "/master" }
    private var options: [String] {
        ["-nT", "-S", socket, "-o", "BatchMode=yes", "-o", "ConnectionAttempts=1",
         "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=8",
         "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2", "-o", "ForwardAgent=no",
         "-o", "ClearAllForwardings=yes", "-o", "LogLevel=QUIET"]
    }
    private func control(_ action: String) -> Bool {
        execute("/usr/bin/ssh", options + ["-O", action, config.sshHostAlias], 2, false).code == 0
    }
    private func directoryOK() -> Bool {
        guard socket.utf8.count < 86 else { return false } // Leave space for OpenSSH's temporary suffix.
        do {
            try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            var st = stat()
            return lstat(directory, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR &&
                st.st_uid == getuid() && st.st_mode & 0o777 == 0o700
        } catch { return false }
    }
    private func socketSafe() -> Bool {
        var st = stat()
        if lstat(socket, &st) != 0 { return errno == ENOENT }
        return st.st_uid == getuid() && (st.st_mode & S_IFMT) == S_IFSOCK
    }
    // Persist only the minimum next-attempt time, never the response or family usage.
    private func deferUntil(_ date: Date, _ fd: Int32) -> Bool {
        var stamp = date.timeIntervalSince1970
        return pwrite(fd, &stamp, MemoryLayout<Double>.size, 0) == MemoryLayout<Double>.size
    }
    func readSnapshot(reset: Bool) -> Result<MonitorPayload, CollectionError> {
        guard directoryOK(), socketSafe() else { return .failure(.local) }
        let lock = open(directory + "/refresh", O_NOFOLLOW | O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard lock >= 0 else { return .failure(.local) }
        defer { close(lock) }
        guard flock(lock, LOCK_EX | LOCK_NB) == 0 else { return .failure(.busy) }
        var stamp: Double = 0
        if pread(lock, &stamp, MemoryLayout<Double>.size, 0) == MemoryLayout<Double>.size,
           stamp > Date().timeIntervalSince1970 { return .failure(.busy) }
        guard deferUntil(Date().addingTimeInterval(45), lock) else { return .failure(.local) }
        var ok = false
        defer { _ = deferUntil(Date().addingTimeInterval(ok ? 5 : 45), lock) }
        if reset { _ = control("exit") }
        if !control("check") {
            if FileManager.default.fileExists(atPath: socket) {
                guard socketSafe(), unlink(socket) == 0 else { return .failure(.local) }
            }
            let master = execute("/usr/bin/ssh", options + ["-MNf", "-o", "ControlPersist=1200", config.sshHostAlias],
                                     13, false)
            guard master.code == 0, control("check") else { return .failure(.ssh) }
        }
        // Multiplex only. A dead socket must not silently trigger a second TCP login.
        let result = execute("/usr/bin/ssh", options + ["-o", "ControlMaster=no",
            "-o", "ProxyCommand=/usr/bin/false", config.sshHostAlias, config.remoteStatsCommand], 25, true)
        guard result.code == 0 else { return .failure(CollectionError.classify(result.code)) }
        guard let payload = try? MonitorPayload.parse(result.output, now: Date()) else { return .failure(.invalid) }
        ok = true
        return .success(payload)
    }
}

enum Clash {
    static let primary = config.primaryNode, secondary = config.secondaryNode
    static let group = config.failoverGroup
    struct Node: Decodable {
        struct Entry: Decodable { let time: String; let delay: Int }
        let now: String?
        let alive: Bool?
        let history: [Entry]?
        struct ExtraNode: Decodable {
            let alive: Bool?
            let history: [Entry]?
        }
        let extra: [String: ExtraNode]?

        init(now: String? = nil, alive: Bool? = nil, history: [Entry]? = nil,
             extra: [String: ExtraNode]? = nil) {
            self.now = now
            self.alive = alive
            self.history = history
            self.extra = extra
        }

        private struct Reading {
            let time: Date
            let delay: Int
            let alive: Bool?
            let repeated: Bool
        }

        private func latest(_ date: Date) -> Reading? {
            func candidate(_ entries: [Entry]?, _ active: Bool?) -> Reading? {
                let recent = (entries ?? []).compactMap { entry -> (Date, Int)? in
                    guard let time = Beijing.date(entry.time), (-30...360).contains(date.timeIntervalSince(time))
                    else { return nil }
                    return (time, entry.delay)
                }.sorted { $0.0 < $1.0 }
                guard let last = recent.last else { return nil }
                let previous = recent.dropLast().last
                let repeated = previous.map { $0.0 < last.0 && last.0.timeIntervalSince($0.0) <= 360 &&
                    (($0.1 > 0 && last.1 > 0) || ($0.1 == 0 && last.1 == 0)) } ?? false
                return Reading(time: last.0, delay: last.1, alive: active, repeated: repeated)
            }
            var readings = (extra ?? [:]).values.compactMap { candidate($0.history, $0.alive) }
            if let main = candidate(history, alive) { readings.append(main) }
            // A zero at the same instant cannot be superseded by a positive probe.
            return readings.max {
                if $0.time != $1.time { return $0.time < $1.time }
                if ($0.delay == 0) != ($1.delay == 0) { return $1.delay == 0 }
                if $0.repeated != $1.repeated { return $1.repeated }
                return $0.alive != true && $1.alive == true
            }
        }

        func delayMs(at date: Date) -> Int? {
            guard let sample = latest(date), sample.delay > 0 else { return nil }
            return sample.delay
        }

        func quality(_ date: Date) -> Sample {
            guard let last = latest(date) else { return .unknown }
            if last.delay > 0 && (last.alive != false || last.repeated) { return .ok }
            if last.delay == 0 && last.repeated && last.alive == false { return .failed }
            return .suspect
        }
    }
    private static func node(_ name: String) -> Node? {
        let path = config.clashSocketPath
        var st = stat()
        guard lstat(path, &st) == 0, st.st_uid == getuid(), (st.st_mode & S_IFMT) == S_IFSOCK,
              let encoded = name.addingPercentEncoding(withAllowedCharacters: .alphanumerics) else { return nil }
        let p = Command.run("/usr/bin/curl", ["-q", "-fsS", "--max-time", "1", "--noproxy", "*",
                               "--unix-socket", path, "http://localhost/proxies/" + encoded], timeout: 1.5)
        return p.code == 0 ? try? JSONDecoder().decode(Node.self, from: p.output) : nil
    }
    struct RouteSnapshot {
        let groupSelected: Bool
        let via: Line?
        init(_ read: (String) -> Node?) {
            let proxy = read(config.selectorGroup)?.now
            groupSelected = proxy == group
            // The group history and alive flag are manual tests, not child health.
            let name = groupSelected ? read(group)?.now : proxy
            via = name == primary ? .v6 : name == secondary ? .v4 : nil
        }
    }

    static func routes(at date: Date = Date(), read: (String) -> Node? = node) -> Routes {
        let selection = RouteSnapshot(read)
        // COMPATIBLE/empty is still our group, but neither line is actually active.
        guard selection.groupSelected || selection.via != nil else { return Routes() }
        let six = read(primary), four = read(secondary)
        return Routes(via: selection.via, v6: six?.quality(date) ?? .unknown, v4: four?.quality(date) ?? .unknown,
                      v6Delay: six?.delayMs(at: date), v4Delay: four?.delayMs(at: date),
                      groupSelected: selection.groupSelected)
    }

    static func classify(_ response: Command, trace: Bool) -> Verification {
        classifyTimed(response, trace: trace).verification
    }
    static func classifyTimed(_ response: Command, trace: Bool) -> ProxyCheck {
        let body = String(decoding: response.output, as: UTF8.self)
        let delimiter = body.range(of: "\nHTTP ", options: .backwards)
        let fields = delimiter.map { body[$0.upperBound...].split(whereSeparator: { $0.isWhitespace }) } ?? []
        let ms = fields.count == 3 ? DirectProbe.milliseconds(fields[2]) : nil
        func result(_ status: Verification) -> ProxyCheck { ProxyCheck(verification: status, latencyMs: ms) }
        guard let code = response.code else { return result(.unknown) }
        if code == 7 { return result(.noListener) }
        if code == 56 && fields.count >= 2 && fields[0] == "000" && fields[1].hasPrefix("4") { return result(.refused) }
        if [28,35,52,55,56].contains(code) { return result(.transport) }
        guard code == 0, let delimiter = delimiter, fields.count == 2 || (fields.count == 3 && ms != nil)
        else { return result(.unknown) }
        if fields[0].hasPrefix("4") || fields[0].hasPrefix("5") { return result(.refused) }
        guard fields[0] == "200", fields[1] == "200" else { return result(.unknown) }
        let text = body[..<delimiter.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
        let verified = trace ? text.split(whereSeparator: { $0.isNewline }).contains {
            $0.hasPrefix("ip=") && config.expectedExitIPs.contains(String($0.dropFirst(3)))
        } : config.expectedExitIPs.contains(text)
        return result(verified ? .confirmed : .unknown)
    }

    static func verifyTimed(execute: Collector.Execute = Command.run) -> ProxyCheck {
        func probe(_ url: String, trace: Bool) -> ProxyCheck {
            let p = execute("/usr/bin/curl", ["-q", "-sS", "--proxy", config.localHTTPProxy,
                "--noproxy", "", "--proto", "=https", "--connect-timeout", "3", "--max-time", "5",
                "--max-filesize", "4096", "--write-out", "\nHTTP %{response_code} %{http_connect} %{time_total}", url], 6, true)
            return classifyTimed(p, trace: trace)
        }
        let first = probe("https://www.cloudflare.com/cdn-cgi/trace", trace: true)
        if first.verification == .confirmed { return first }
        let second = probe("https://api.ipify.org", trace: false)
        if second.verification == .confirmed || second.verification == .refused { return second }
        if first.verification == .refused { return first }
        return first.verification == second.verification ? second : ProxyCheck(verification: .unknown, latencyMs: nil)
    }
}

// Rolling local evidence.  Only coarse state codes are accepted, never messages, identities,
// endpoints, transfer counters or payloads. One record per result or status transition.
struct MonitorEvidence {
    enum Event: String { case refresh, transition }
    enum Fetch: String { case ok, offline, waking, waiting, ssh, remote, invalid, busy, local }
    enum Proxy: String { case idle, confirmed, unknown, refused, transport, noListener }
    enum Status: String { case normal, caution, unavailable }
    let event: Event
    let fetch: Fetch
    let proxy: Proxy
    let status: Status
    let stale: Bool
    let linkCode: String
    let legacy: Bool
    let gap: Bool

    init(_ event: Event, _ snapshot: Snapshot, network: Bool?, waking: Bool, stale: Bool, caution: Bool, unavailable: Bool) {
        self.event = event
        if network == false { fetch = .offline }
        else if waking { fetch = .waking }
        else if let e = snapshot.failure {
            switch e {
            case .ssh: fetch = .ssh
            case .remote: fetch = .remote
            case .invalid: fetch = .invalid
            case .busy: fetch = .busy
            case .local: fetch = .local
            }
        } else { fetch = snapshot.payload == nil ? .waiting : .ok }
        switch snapshot.diagnosis.check {
        case .idle: proxy = .idle
        case .confirmed: proxy = .confirmed
        case .unknown: proxy = .unknown
        case .refused: proxy = .refused
        case .transport: proxy = .transport
        case .noListener: proxy = .noListener
        }
        status = unavailable ? .unavailable : (caution ? .caution : .normal)
        self.stale = stale
        var diagnosis = snapshot.diagnosis
        if stale || snapshot.failure != nil || network != true || waking { diagnosis.server = .unknown }
        linkCode = diagnosis.code
        legacy = snapshot.payload?.historicGap == true
        gap = snapshot.payload?.incomplete == true
    }
    var codes: String {
        [status.rawValue, fetch.rawValue, proxy.rawValue, stale ? "stale" : "-",
         linkCode, legacy ? "history" : "-", gap ? "gap" : "-"].joined(separator: "\t")
    }
    func save(directory: String, now: Date) {
        var meta = stat()
        guard lstat(directory, &meta) == 0, meta.st_uid == getuid(), (meta.st_mode & S_IFMT) == S_IFDIR,
              meta.st_mode & 0o777 == 0o700 else { return }
        let dest = URL(fileURLWithPath: directory).appendingPathComponent("status.tsv")
        let current = Int(now.timeIntervalSince1970)
        let cutoff = current - 7*86400
        var lines: [Substring] = []
        if lstat(dest.path, &meta) == 0 {
            guard meta.st_uid == getuid(), (meta.st_mode & S_IFMT) == S_IFREG, meta.st_size <= 2_000_000,
                  let s = try? String(contentsOf:dest,encoding:.utf8) else { return }
            lines = s.split(separator:"\n").filter {
                let fields = $0.split(separator:"\t", omittingEmptySubsequences:false).map(String.init)
                guard fields.count == 9, let stamp = Int(fields[0]), String(stamp) == fields[0],
                      Event(rawValue: fields[1]) != nil, Status(rawValue: fields[2]) != nil,
                      Fetch(rawValue: fields[3]) != nil, Proxy(rawValue: fields[4]) != nil,
                      ["-", "stale"].contains(fields[5]),
                      ["-", "degraded", "home_down", "home_slow", "dual_down", "edge_attack",
                       "edge_loss", "rx_asym"].contains(fields[6]),
                      ["-", "history"].contains(fields[7]), ["-", "gap"].contains(fields[8]) else { return false }
                return stamp > cutoff && stamp <= current
            }
        } else if errno != ENOENT { return }
        let line = "\(current)\t\(event.rawValue)\t\(codes)\n"
        let text = lines.suffix(19999).map { String($0) + "\n" }.joined() + line
        let temp = directory + "/status.\(getpid()).part"
        let fd = open(temp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd); unlink(temp) }
        let bytes = Data(text.utf8)
        let n = bytes.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
        if n == bytes.count { _ = rename(temp, dest.path) }
    }
}
// Each task writes a separate slot once. Only read them after the group completes.
private final class ProbeResults {
    var direct: DirectStatus = .idle
    var routes = Routes()
    var proxy = ProxyCheck(verification: .idle, latencyMs: nil)
}

final class MonitorViewModel: ObservableObject {
    @Published var isFetching: Bool = false
    @Published var refreshInterval: Double
    @Published var autoStartEnabled: Bool

    var onBarUpdate: ((String) -> Void)?
    private var refreshTimer: Timer?
    private let defaults = UserDefaults.standard
    private let intervalKey = "RefreshIntervalSeconds"

    private let launchAgentPath: String = {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/Library/LaunchAgents/\(config.bundleIdentifier).plist"
    }()
    private let appExecutablePath: String = {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return Bundle.main.executablePath ?? "\(home)/Applications/VPSMonitor.app/Contents/MacOS/VPSMonitor"
    }()

    init() {
        let saved = UserDefaults.standard.double(forKey: "RefreshIntervalSeconds")
        self.refreshInterval = [60.0, 300.0, 900.0].contains(saved) ? saved : 300.0
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let plistPath = "\(home)/Library/LaunchAgents/\(config.bundleIdentifier).plist"
        self.autoStartEnabled = FileManager.default.fileExists(atPath: plistPath)
    }


    @Published private var state = Snapshot()
    @Published private var online: Bool?
    @Published private(set) var physicalInterface: String? = "en0"
    var cached: Bool { expired || state.failure != nil || online != true || waking }
    var diagnosis: Diagnosis {
        var d = state.diagnosis
        if cached { d.server = .unknown; d.xrayStopped = false }
        return d
    }
    var connectionSummary: String {
        if let message = errorMessage { return message }
        guard payload != nil else { return "正在检查连接 · 等待 SSH 采集" }
        let d = diagnosis
        guard d.check == .confirmed, !d.routes.fault, let via = d.routes.via else { return "正在检查连接…" }
        let link = d.server == .normal ? "服务端链路正常" : d.server == .warmingUp ? "服务端采集中" : "服务端链路待确认"
        return "家宽正常 · 双栈就绪（主用 \(via.rawValue)）· " + link
    }
    @Published private var waking = false
    @Published private var clock = Date()
    private let worker = DispatchQueue(label: "\(config.bundleIdentifier).collection", qos: .utility)
    private let reachability = NWPathMonitor()
    private let collector = Collector()
    private var gate = RefreshGate()
    private var retry: DispatchWorkItem?
    private var ageTimer: Timer?
    private var epoch = 0
    private var resetMaster = false
    #if MONITOR_TESTS
    func setFixture(_ snapshot: Snapshot, at now: Date) {
        state = snapshot
        clock = now
        online = true
    }
    #endif

    var payload: MonitorPayload? { state.payload }
    var expired: Bool { payload?.stale(clock, refreshInterval) ?? false }
    var lastSuccess: Date? { state.success }
    var errorMessage: String? {
        if online == nil { return "正在检查 Mac 网络…" }
        return diagnosis.summary(state.failure, offline: online == false, waking: waking,
                                       xray: payload?.health.xray_active, stale: expired)
    }
    var unavailable: Bool { online == true && !waking && diagnosis.unavailable }
    var caution: Bool { errorMessage != nil || payload?.incomplete == true || payload?.quota.warning == true }
    var routeText: String {
        if online != true || waking || state.diagnosis.routes.via == nil { return "线路未知" }
        return "主组 " + (state.diagnosis.routes.via?.rawValue ?? "未知")
    }
    var retrySeconds: Int {
        gate.failures > 0 ? max(0, Int(ceil(gate.earliest.timeIntervalSince(clock)))) : 0
    }
    var canRefresh: Bool { !isFetching && online == true && !waking && retrySeconds == 0 }

    var barIcon: String { unavailable ? "🔴" : (caution ? "🟡" : "🟢") }
    private var lastEvidence: String?
    private func drawBar(_ event: MonitorEvidence.Event = .transition) {
        clock = Date()
        let icon = barIcon
        let fault = diagnosis.suffix
        let suffix = !fault.isEmpty ? " · " + fault : expired ? " · 过期" : cached ? " · 缓存" : ""
        if let p = payload {
            onBarUpdate?(String(format: "%@ %@ %.1fG · %.1f%%", icon, config.shortLabel, p.quota.used_gib, p.quota.pct) + suffix)
        } else {
            onBarUpdate?(isFetching && fault.isEmpty ? "⏳ \(config.shortLabel) ..." : "\(icon) \(config.shortLabel) 待更新" + suffix)
        }
        let evidence = MonitorEvidence(event, state, network: online, waking: waking, stale: expired,
                                       caution: caution, unavailable: unavailable)
        if event == .refresh || evidence.codes != lastEvidence {
            lastEvidence = evidence.codes
            let now = clock
            worker.async { [collector] in collector.record(evidence, at: now) }
        }
    }

    func start() {
        scheduleTimer()
        ageTimer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in self?.drawBar() }
        reachability.pathUpdateHandler = { [weak self] path in
            let ready = path.status == .satisfied
            let interface = path.availableInterfaces.first {
                [.wiredEthernet, .wifi, .cellular].contains($0.type)
            }?.name
            DispatchQueue.main.async { self?.network(ready, interface: interface) }
        }
        reachability.start(queue: DispatchQueue(label: "\(config.bundleIdentifier).path"))
        let center = NSWorkspace.shared.notificationCenter
        center.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            self?.invalidateNetwork()
            self?.waking = true
        }
        center.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            self?.wake()
        }
    }
    private func invalidateNetwork() {
        epoch += 1
        retry?.cancel()
        retry = nil
        resetMaster = true
        state.diagnosis = Diagnosis()
    }
    private func network(_ ready: Bool, interface: String?) {
        guard online != ready || physicalInterface != interface else { return }
        physicalInterface = interface
        let initial = online == nil
        online = ready
        if !ready {
            invalidateNetwork()
            waking = false
        } else if !waking {
            if initial { fetchNow() } else { wake() }
        }
        drawBar()
    }
    private func wake() {
        invalidateNetwork()
        waking = true
        let revision = epoch
        drawBar()
        DispatchQueue.main.asyncAfter(deadline: .now() + 8) { [weak self] in
            guard let s = self, revision == s.epoch else { return }
            s.waking = false
            s.online = s.reachability.currentPath.status == .satisfied
            s.fetchNow()
            s.drawBar()
        }
    }
    func setInterval(_ secs: Double) {
        refreshInterval = secs
        defaults.set(secs, forKey: intervalKey)
        scheduleTimer()
    }

    func toggleAutoStart() {
        let fm = FileManager.default
        if fm.fileExists(atPath: launchAgentPath) {
            try? fm.removeItem(atPath: launchAgentPath)
            autoStartEnabled = false
        } else {
            let dir = (launchAgentPath as NSString).deletingLastPathComponent
            try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
            let plist: [String:Any] = ["Label": config.bundleIdentifier, "ProgramArguments": [appExecutablePath],
                                      "RunAtLoad": true, "KeepAlive": false]
            if let data = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0) {
                try? data.write(to: URL(fileURLWithPath: launchAgentPath), options: .atomic)
            }
            autoStartEnabled = fm.fileExists(atPath: launchAgentPath)
        }
    }

    private func scheduleTimer() {
        refreshTimer?.invalidate()
        refreshTimer = Timer.scheduledTimer(withTimeInterval: refreshInterval, repeats: true) { [weak self] _ in
            self?.fetchNow()
        }
    }


    private func scheduleRetry() {
        guard retry == nil && online == true && !waking else { return }
        let job = DispatchWorkItem { [weak self] in
            self?.retry = nil
            self?.fetchNow()
        }
        retry = job
        DispatchQueue.main.asyncAfter(deadline: .now() + max(1, gate.earliest.timeIntervalSinceNow + 0.2), execute: job)
    }

    func fetchNow() {
        guard !isFetching, online == true, !waking else { return }
        guard gate.begin(Date()) else {
            if gate.failures > 0 || resetMaster { scheduleRetry() }
            return
        }
        retry?.cancel()
        retry = nil
        isFetching = true
        let revision = epoch
        let reset = resetMaster
        resetMaster = false
        let interface = physicalInterface
        drawBar()
        let probes = ProbeResults()
        let group = DispatchGroup()
        let queue = DispatchQueue.global(qos: .utility)
        queue.async(group: group) { probes.direct = DirectProbe.check(interface: interface) }
        queue.async(group: group) { probes.routes = Clash.routes() }
        queue.async(group: group) { probes.proxy = Clash.verifyTimed() }
        // A long initial SSH timeout must not hide the independent local checks.
        if payload == nil {
            group.notify(queue: .main) { [weak self] in
                guard let vm = self, vm.epoch == revision, vm.isFetching, vm.payload == nil else { return }
                var pending = vm.state.diagnosis
                pending.direct = probes.direct
                pending.routes = probes.routes
                pending.latencyMs = probes.proxy.latencyMs
                if pending.check != probes.proxy.verification { pending.repeated = 0 }
                pending.check = probes.proxy.verification
                vm.state.diagnosis = pending
            }
        }
        worker.async { [weak self] in
            guard let self = self else { return }
            let result = self.collector.readSnapshot(reset: reset)
            group.notify(queue: .main) {
                let finished = Date()
                self.isFetching = false
                if self.epoch != revision {
                    self.gate.finish(Date(), success: false)
                    self.scheduleRetry()
                    self.drawBar()
                    return
                }
                self.clock = finished
                self.state.apply(result, at: finished)
                let health = self.cached ? nil : self.payload?.health
                var diagnosis = self.state.diagnosis
                diagnosis.server = health?.link ?? .unknown
                diagnosis.xrayStopped = health?.xray_active == false
                diagnosis.direct = probes.direct
                diagnosis.record(probes.routes, probes.proxy.verification, latency: probes.proxy.latencyMs)
                self.state.diagnosis = diagnosis
                self.gate.finish(Date(), success: self.state.failure == nil)
                if let reason = self.state.failure {
                    if reason == .ssh || (reset && reason == .busy) { self.resetMaster = true }
                    self.scheduleRetry()
                }
                self.drawBar(.refresh)
            }
        }
    }
}
struct DashboardView: View {
    @ObservedObject var vm: MonitorViewModel
    @State private var showSettings = false
    var height: CGFloat = 660

    private func formatUptime(_ secs: Int) -> String {
        let d = secs / 86400
        let h = (secs % 86400) / 3600
        let m = (secs % 3600) / 60
        if d > 0 { return "\(d)天\(h)小时" }
        if h > 0 { return "\(h)小时\(m)分" }
        return "\(m)分"
    }

    private func barColor(pct: Double) -> Color {
        if pct >= 85 { return .red }
        if pct >= 65 { return .orange }
        return Color(red: 0.14, green: 0.68, blue: 0.96)
    }

    private func userColor(index: Int) -> Color {
        let palette: [Color] = [
            Color(red: 0.20, green: 0.65, blue: 0.98),
            Color(red: 0.25, green: 0.80, blue: 0.56),
            Color(red: 0.68, green: 0.48, blue: 0.98),
            Color(red: 0.96, green: 0.65, blue: 0.24),
        ]
        return palette[index % palette.count]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Header
            HStack(spacing: 8) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 9, height: 9)
                    .shadow(color: statusColor.opacity(0.6), radius: 3)
                VStack(alignment: .leading, spacing: 1) {
                    Text(config.serverTitle)
                        .font(.system(size: 13.5, weight: .semibold))
                    Text(config.serverSubtitle)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button(action: { vm.fetchNow() }) {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(vm.isFetching ? .accentColor : .primary)
                        .frame(width: 26, height: 26)
                        .background(Color.primary.opacity(0.06))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
                .disabled(!vm.canRefresh)
                .help(vm.retrySeconds > 0 ? "退避中，稍后重试" : "立即刷新")

                Button(action: { withAnimation(.easeInOut(duration: 0.15)) { showSettings.toggle() } }) {
                    Image(systemName: showSettings ? "xmark" : "gearshape")
                        .font(.system(size: 12, weight: .medium))
                        .frame(width: 26, height: 26)
                        .background(Color.primary.opacity(showSettings ? 0.12 : 0.06))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
                .help("设置")
            }

            ScrollView(.vertical) {
                VStack(alignment: .leading, spacing: 10) {
                    if showSettings { settingsCard }
                    connectionCard
                    if let p = vm.payload {
                        quotaCard(p.quota)
                        healthStrip(p.health)
                        usersCard(p.users)
                    } else if vm.isFetching {
                        HStack {
                            Spacer()
                            ProgressView().controlSize(.small)
                            Text("正在拉取实时数据…").font(.system(size: 12)).foregroundColor(.secondary)
                            Spacer()
                        }.padding(.vertical, 24)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.trailing, 6)
            }
            footerBar
        }
        .padding(14)
        .frame(width: 392, height: height)
    }

    private func linePill(_ line: Line, _ quality: Sample, _ delay: Int?) -> some View {
        let color: Color = quality == .ok ? .green : quality == .failed ? .red : quality == .suspect ? .orange : .secondary
        let value = quality == .failed ? "超时" : delay.map { "\($0) ms" } ?? (quality == .suspect ? "待确认" : "待测")
        return HStack(spacing: 3) {
            Circle().fill(color).frame(width: 6, height: 6)
            Text(line == .v6 ? config.primaryLineLabel : config.secondaryLineLabel)
            if vm.diagnosis.routes.via == line {
                Text("主").foregroundColor(.accentColor).fontWeight(.bold)
            }
            Spacer(minLength: 1)
            Text(value).monospacedDigit()
        }
        .font(.system(size: 10))
        .lineLimit(1).minimumScaleFactor(0.8)
        .padding(.horizontal, 5).padding(.vertical, 4)
        .background(color.opacity(0.1)).clipShape(Capsule())
    }

    private var proxyText: String {
        let d = vm.diagnosis
        switch d.check {
        case .idle: return "待测"
        case .confirmed:
            guard let ms = d.latencyMs else { return "已验证" }
            return "已验证 · " + (ms < 1000 ? "\(ms) ms" : String(format: "%.1f s", Double(ms)/1000))
        case .noListener: return "端口未监听"
        case .refused: return "HTTP 拒绝"
        case .transport: return "连接失败"
        case .unknown: return "出口待确认"
        }
    }

    private func serverLink(_ h: HealthInfo) -> some View {
        let split: String
        if let six = h.conns_443_v6, let four = h.conns_443_v4 {
            split = ":443 v6 \(six) / v4 \(four)"
        } else { split = ":443 \(h.conns_443) 连接" }
        let loss = h.tcp_retrans_pct.map { String(format: "重传 %.2f%%", $0) }
            ?? (h.link == .warmingUp ? "采集中" : h.link == .unknown ? "待确认" : "空闲")
        let warning: String
        switch h.link {
        case .attackSuspected: warning = "疑似攻击/清洗"
        case .degraded: warning = "丢包偏高"
        case .inboundAnomaly: warning = h.net_rx_mib_5m.map { String(format: "净入 +%.1fM", $0) } ?? "入站异常"
        default: warning = ""
        }
        return HStack(spacing: 5) {
            Text(split + " · " + loss).monospacedDigit()
            if !warning.isEmpty {
                Text(warning).font(.system(size: 10, weight: .medium))
                    .padding(.horizontal, 5).padding(.vertical, 2)
                    .foregroundColor(.orange).background(Color.orange.opacity(0.14)).clipShape(Capsule())
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func linkRow<Content: View>(_ label: String, @ViewBuilder content: () -> Content) -> some View {
        HStack(spacing: 5) {
            Text(label).foregroundColor(.secondary).frame(width: 60, alignment: .leading)
            content()
        }.font(.system(size: 11))
    }

    private var connectionCard: some View {
        let d = vm.diagnosis
        let color: Color = vm.unavailable ? .red : vm.errorMessage != nil ? .orange :
            d.check == .confirmed && d.server == .normal ? .green : .secondary
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("连接与链路质量").font(.system(size: 12, weight: .semibold))
                Spacer()
                if vm.retrySeconds > 0 {
                    Text("\(vm.retrySeconds) 秒后重试").font(.system(size: 10)).foregroundColor(.secondary)
                }
            }
            HStack(spacing: 5) {
                Circle().fill(color).frame(width: 7, height: 7)
                Text(vm.connectionSummary).font(.system(size: 11, weight: .medium))
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(7).frame(maxWidth: .infinity, alignment: .leading)
            .background(color.opacity(0.12)).clipShape(RoundedRectangle(cornerRadius: 6))
            linkRow("家宽直连") {
                if let interface = vm.physicalInterface {
                    Text(interface).font(.system(size: 10, design: .monospaced)).foregroundColor(.secondary)
                }
                Text(d.direct.text).monospacedDigit()
            }
            linkRow("双栈线路") {
                linePill(.v6, d.routes.v6, d.routes.v6Delay)
                linePill(.v4, d.routes.v4, d.routes.v4Delay)
            }
            linkRow("端到端代理") { Text(proxyText).monospacedDigit() }
            linkRow("服务端链路") {
                if let h = vm.payload?.health {
                    if vm.cached { Text("(缓存)").font(.system(size: 10)).foregroundColor(.orange) }
                    serverLink(h)
                } else { Text("等待 SSH 采集").foregroundColor(.secondary) }
            }
        }
        .padding(10)
        .background(Color.primary.opacity(0.055))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private var statusColor: Color {
        if vm.unavailable { return .red }
        if vm.caution { return .orange }
        return vm.payload == nil ? .gray : .green
    }

    private func quotaCard(_ q: QuotaInfo) -> some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(alignment: .firstTextBaseline) {
                Text("月度流量配额（双向）")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(.secondary)
                Spacer()
                Text(q.resetLabel)
                    .font(.system(size: 10.5))
                    .foregroundColor(.secondary)
            }

            HStack(alignment: .firstTextBaseline, spacing: 5) {
                Text(String(format: "%.2f", q.used_gib))
                    .font(.system(size: 24, weight: .bold, design: .rounded))
                    .monospacedDigit()
                Text(String(format: "/ %g GiB", q.effectiveQuotaGiB))
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(.secondary)
                Spacer()
                Text(String(format: "%.2f%%", q.pct))
                    .font(.system(size: 12, weight: .semibold, design: .rounded))
                    .monospacedDigit()
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(barColor(pct: q.pct).opacity(0.16))
                    .foregroundColor(barColor(pct: q.pct))
                    .clipShape(Capsule())
            }

            // Progress Bar
            GeometryReader { geo in
                let ratio = min(1.0, max(0.015, q.pct / 100.0))
                ZStack(alignment: .leading) {
                    RoundedRectangle(cornerRadius: 4)
                        .fill(Color.primary.opacity(0.09))
                    RoundedRectangle(cornerRadius: 4)
                        .fill(
                            LinearGradient(
                                colors: [barColor(pct: q.pct).opacity(0.85), barColor(pct: q.pct)],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: geo.size.width * ratio)
                }
            }
            .frame(height: 8)

            HStack {
                Text(String(format: "剩余 %.2f GiB", q.remaining_gib))
                    .font(.system(size: 10.5))
                    .foregroundColor(.secondary)
                Spacer()
                Text("\(q.cycle_start.suffix(5)) → \(q.cycle_end.suffix(5))")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(.secondary)
            }

            if q.warning || vm.payload?.incomplete == true || vm.payload?.historicGap == true {
                HStack {
                    if q.warning {
                        Text(String(format: "用量或预测达到 %g GiB", q.threshold))
                            .foregroundColor(q.threshold >= 0.95 * q.effectiveQuotaGiB ? .red : .orange)
                    }
                    Spacer()
                    if vm.payload?.incomplete == true { Text("采集有缺口").foregroundColor(.orange) }
                    else if vm.payload?.historicGap == true { Text("历史记录有缺口").foregroundColor(.secondary) }
                }
                .font(.system(size: 10.5, weight: .medium))
            }
            // Dual projection pills
            HStack(spacing: 8) {
                projectionTile(
                    title: "周期末预测（日均）",
                    value: QuotaInfo.value(q.average),
                    sub: q.detail(q.average, q.avg_daily_gib),
                    warn: (q.average ?? 0) >= 0.7 * q.effectiveQuotaGiB
                )
                projectionTile(
                    title: "近 72 小时预测",
                    value: QuotaInfo.value(q.trend),
                    sub: q.detail(q.trend, q.trend_daily_gib),
                    warn: (q.trend ?? 0) >= 0.7 * q.effectiveQuotaGiB
                )
            }
        }
        .padding(11)
        .background(Color.primary.opacity(0.045))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.primary.opacity(0.07), lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private func projectionTile(title: String, value: String, sub: String, warn: Bool) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.system(size: 10))
                .foregroundColor(.secondary)
            Text(value)
                .font(.system(size: 13.5, weight: .semibold, design: .rounded))
                .monospacedDigit()
                .foregroundColor(warn ? .orange : .primary)
            Text(sub)
                .font(.system(size: 10))
                .monospacedDigit()
                .foregroundColor(.secondary)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.04))
        .clipShape(RoundedRectangle(cornerRadius: 7))
    }

    private func healthStrip(_ h: HealthInfo) -> some View {
        let memPct = h.mem_total_mb > 0 ? (Double(h.mem_used_mb) / Double(h.mem_total_mb) * 100.0) : 0.0
        return HStack(spacing: 8) {
            miniStatCard(
                icon: "bolt.horizontal.circle.fill",
                iconColor: vm.cached ? .orange : (h.xray_active ? .green : .red),
                label: vm.cached ? "Xray 上次采集" : (h.xray_active ? "Xray 运行" : "Xray 异常"),
                value: "\(h.conns_443) 连接",
                sub: "运行 \(formatUptime(h.uptime_secs))",
                progress: nil
            )
            miniStatCard(
                icon: "memorychip",
                iconColor: .blue,
                label: "内存",
                value: String(format: "%.0f%%", memPct),
                sub: "\(h.mem_used_mb)/\(h.mem_total_mb)M",
                progress: memPct / 100.0
            )
            miniStatCard(
                icon: "internaldrive",
                iconColor: .purple,
                label: "磁盘 / 负载",
                value: String(format: "%.0f%%", h.disk_pct),
                sub: String(format: "负载 %.2f", h.load1),
                progress: h.disk_pct / 100.0
            )
        }
    }

    private func miniStatCard(icon: String, iconColor: Color, label: String, value: String, sub: String, progress: Double?) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.system(size: 10.5))
                    .foregroundColor(iconColor)
                Text(label)
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }
            Text(value)
                .font(.system(size: 13, weight: .semibold, design: .rounded))
                .monospacedDigit()
            if let prog = progress {
                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        RoundedRectangle(cornerRadius: 2).fill(Color.primary.opacity(0.08))
                        RoundedRectangle(cornerRadius: 2).fill(iconColor.opacity(0.75))
                            .frame(width: geo.size.width * min(1.0, max(0.03, prog)))
                    }
                }
                .frame(height: 4)
            }
            Text(sub)
                .font(.system(size: 9.5))
                .monospacedDigit()
                .foregroundColor(.secondary)
                .lineLimit(1)
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.045))
        .overlay(RoundedRectangle(cornerRadius: 9).stroke(Color.primary.opacity(0.06), lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 9))
    }

    private func expiryBadgeColors(_ state: String?) -> (Color, Color) {
        switch state {
        case "disabled": return (.red, Color.red.opacity(0.14))
        case "expiring_soon": return (.orange, Color.orange.opacity(0.16))
        case "active": return (Color(red: 0.14, green: 0.68, blue: 0.96), Color(red: 0.14, green: 0.68, blue: 0.96).opacity(0.14))
        default: return (.secondary, Color.primary.opacity(0.06))
        }
    }

    private func usersCard(_ users: [UserUsage]) -> some View {
        let sorted = users.sorted { $0.cycle_bytes > $1.cycle_bytes }
        let maxBytes = max(1, sorted.first?.cycle_bytes ?? 1)
        let todayTotal = users.reduce(Int64(0)) { $0 + $1.today_bytes }
        let expiryAlerts: [String] = sorted.compactMap { u in
            if u.isDisabled { return "\(u.label)已到期停用" }
            if u.isExpiringSoon {
                let rem = u.expiry_days_left == 0 ? "今日到期" : "剩 \(u.expiry_days_left ?? 0) 天"
                return "\(u.label)\(rem)"
            }
            return nil
        }

        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(vm.expired || vm.errorMessage != nil ? "成员用量与有效期（上次）" : "成员用量与有效期")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(.secondary)
                Spacer()
                Text("今日合计 \(formatBytes(todayTotal))")
                    .font(.system(size: 10.5, weight: .medium))
                    .monospacedDigit()
                    .foregroundColor(.secondary)
            }

            if !expiryAlerts.isEmpty {
                HStack(spacing: 5) {
                    Image(systemName: "clock.badge.exclamationmark")
                        .font(.system(size: 10.5))
                        .foregroundColor(.orange)
                    Text("到期提示：" + expiryAlerts.joined(separator: " · "))
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundColor(.orange)
                        .lineLimit(2)
                }
                .padding(.horizontal, 7)
                .padding(.vertical, 5)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }

            ForEach(Array(sorted.enumerated()), id: \.element.id) { idx, u in
                let ratio = u.cycle_bytes > 0 ? max(0.03, Double(u.cycle_bytes) / Double(maxBytes)) : 0.0
                let dotColor: Color = u.isDisabled ? .red.opacity(0.75) : (u.today_bytes > 0 ? .green : (u.cycle_bytes > 0 ? .yellow : .gray.opacity(0.45)))

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 5) {
                        Circle()
                            .fill(dotColor)
                            .frame(width: 6.5, height: 6.5)
                        Text(u.label)
                            .font(.system(size: 12, weight: .medium))
                            .lineLimit(1)
                        if let badge = u.expiryBadgeText {
                            let (fg, bg) = expiryBadgeColors(u.expiry_state)
                            Text(badge)
                                .font(.system(size: 9.5, weight: .semibold))
                                .monospacedDigit()
                                .foregroundColor(fg)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background(bg)
                                .clipShape(Capsule())
                                .help(u.expiryHelpText)
                        }
                        Spacer(minLength: 4)
                        Text("今日 \(u.today_fmt)")
                            .font(.system(size: 10))
                            .monospacedDigit()
                            .foregroundColor(u.today_bytes > 0 ? .primary : .secondary)
                            .padding(.horizontal, 5.5)
                            .padding(.vertical, 1.5)
                            .background(Color.primary.opacity(u.today_bytes > 0 ? 0.06 : 0.03))
                            .clipShape(Capsule())
                            .lineLimit(1)
                        Text(u.cycle_fmt)
                            .font(.system(size: 11.5, weight: .semibold, design: .rounded))
                            .monospacedDigit()
                            .frame(width: 66, alignment: .trailing)
                    }

                    GeometryReader { geo in
                        ZStack(alignment: .leading) {
                            RoundedRectangle(cornerRadius: 2.5)
                                .fill(Color.primary.opacity(0.07))
                            if ratio > 0 {
                                RoundedRectangle(cornerRadius: 2.5)
                                    .fill(u.isDisabled ? Color.gray.opacity(0.5) : userColor(index: idx))
                                    .frame(width: geo.size.width * ratio)
                            }
                        }
                    }
                    .frame(height: 5)
                }
                .opacity(u.isDisabled ? 0.62 : 1.0)
            }
        }
        .padding(11)
        .background(Color.primary.opacity(0.045))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.primary.opacity(0.07), lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private var settingsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("自动刷新频率")
                    .font(.system(size: 11.5))
                Spacer()
                HStack(spacing: 4) {
                    ForEach([(60.0, "1分"), (300.0, "5分"), (900.0, "15分")], id: \.0) { secs, title in
                        let selected = abs(vm.refreshInterval - secs) < 1.0
                        Button(title) {
                            vm.setInterval(secs)
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11, weight: selected ? .semibold : .regular))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(selected ? Color.accentColor : Color.primary.opacity(0.07))
                        .foregroundColor(selected ? .white : .primary)
                        .clipShape(RoundedRectangle(cornerRadius: 5))
                    }
                }
            }
            HStack {
                Text("开机自动启动")
                    .font(.system(size: 11.5))
                Spacer()
                Toggle("", isOn: Binding(
                    get: { vm.autoStartEnabled },
                    set: { _ in vm.toggleAutoStart() }
                ))
                .toggleStyle(.switch)
                .controlSize(.small)
                .labelsHidden()
            }
        }
        .padding(10)
        .background(Color.primary.opacity(0.06))
        .clipShape(RoundedRectangle(cornerRadius: 9))
    }

    private var footerBar: some View {
        HStack(spacing: 4) {
            VStack(alignment: .leading, spacing: 2) {
                Text("服务器采集 \(Beijing.display(vm.payload?.collected)) · \(vm.routeText)")
                Text("上次成功 \(Beijing.display(vm.lastSuccess)) · 每\(Int(vm.refreshInterval / 60))分 · 北京")
            }
            .font(.system(size: 10))
            .monospacedDigit()
            .foregroundColor(vm.expired ? .orange : .secondary)
            Spacer()
            Button("退出") {
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.plain)
            .font(.system(size: 10.5, weight: .medium))
            .foregroundColor(.secondary)
        }
        .padding(.top, 2)
    }

    private func formatBytes(_ b: Int64) -> String {
        var val = Double(b)
        for unit in ["B", "KiB", "MiB", "GiB", "TiB"] {
            if val < 1024 || unit == "TiB" {
                return unit == "B" ? "\(Int(val)) B" : String(format: "%.2f %@", val, unit)
            }
            val /= 1024.0
        }
        return "0 B"
    }
}

class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var popover: NSPopover!
    private let vm = MonitorViewModel()
    private var eventMonitor: Any?

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        setBarTitle("⏳ \(config.shortLabel) ...")
        if let btn = statusItem.button {
            btn.action = #selector(togglePopover(_:))
            btn.target = self
        }

        popover = NSPopover()
        popover.behavior = .transient
        popover.animates = true
        popover.contentViewController = NSHostingController(rootView: DashboardView(vm: vm))

        vm.onBarUpdate = { [weak self] title in
            self?.setBarTitle(title)
        }
        vm.start()

        eventMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            if let pop = self?.popover, pop.isShown {
                pop.performClose(nil)
            }
        }
    }

    private func setBarTitle(_ text: String) {
        if let button = statusItem.button {
            let font = NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .medium)
            button.attributedTitle = NSAttributedString(string: text, attributes: [.font: font])
        }
    }

    @objc private func togglePopover(_ sender: AnyObject?) {
        guard let button = statusItem.button else { return }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            let screen = button.window?.screen ?? NSScreen.main
            let height = min(700, (screen?.visibleFrame.height ?? 720) - 54)
            if let host = popover.contentViewController as? NSHostingController<DashboardView> {
                host.rootView = DashboardView(vm: vm, height: height)
            }
            popover.contentSize = NSSize(width: 392, height: height)
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}

#if MONITOR_TESTS
runMonitorTests()
#else
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()

#endif
