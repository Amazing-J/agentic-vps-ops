#if MONITOR_TESTS
import Foundation

func runMonitorTests() {
    var passed = 0
    func check(_ value: @autoclosure () -> Bool, _ label: String) {
        guard value() else { fatalError("VPSMonitor test failed: \(label)") }
        passed += 1
    }
    let date = Beijing.date("2026-12-26 12:00:00 CST")!
    let cycleEnd = Beijing.date("2027-01-18 08:00:00 CST")!
    let epoch = date.timeIntervalSince1970
    let family: [[String:Any]] = (1...4).map { ["id": "test\($0)", "label": "匿名\($0)",
            "today_bytes": 100, "today_fmt":"100 B", "cycle_bytes": 128, "cycle_fmt":"128 B",
            "cycle_up_fmt": "64 B", "cycle_down_fmt": "64 B"] }
    let health: [String:Any] = ["xray_active":true,"load1":0.2,"uptime_secs":1000,"mem_used_mb":100,
                                 "mem_total_mb":1024,"disk_pct":40.2,"conns_443":0]
    let quota: [String:Any] = ["cycle_start":"2026-12-18","cycle_end":"2027-01-18","used_gib":120,
                     "quota_gib":1000,"avg_daily_gib":14.7,"proj_cycle_gib":455.51,
                     "trend_daily_gib":31.97,"proj_trend_gib":850.1, "metered_at":epoch, "complete":true]
    func fixture(_ q: [String:Any], legacy: Bool = false, gap: Bool = false, offset: Double = 0) -> Data {
        var obj: [String:Any] = ["health":health,"quota":q,"users":family,"updated_at_cst":"2026-12-26 12:00:00 CST"]
        if !legacy {
            obj["collected_at"] = epoch + offset
            obj["gap"] = gap
            obj["gaps"] = gap ? ["synthetic_gap"] : []
        }
        return try! JSONSerialization.data(withJSONObject: obj)
    }
    func decode(_ data: Data) -> MonitorPayload? { try? MonitorPayload.parse(data, now: date) }
    let current = decode(fixture(quota))!
    check(current.users.count == 4, "family kept")
    check(current.health.conns_443 == 0 && current.health.xray_active, "zero 443 not downtime")
    check(current.quota.pct == 12 && current.quota.remaining_gib == 880, "dual quota 1000")
    check(current.quota.high == 850.1 && current.quota.threshold == 850, "higher 72h wins")
    check(current.collected == date && current.quota.metered_at?.date == date, "server epoch")
    check(Beijing.boundary("2027-01-18") == cycleEnd, "08:00 reset")
    check(!current.stale(date.addingTimeInterval(599), 300) && current.stale(date.addingTimeInterval(600), 300), "stale after 10 minutes")
    check(current.stale(cycleEnd, 1e8), "stale across reset")
    check(decode(fixture(quota, gap: true))!.incomplete, "gap")
    check(decode(fixture(quota, offset: 300)) == nil, "future sample rejected")
    check(decode(Data("{}".utf8)) == nil && decode(fixture([:])) == nil, "invalid data rejected")
    var old = quota
    old.removeValue(forKey:"complete")
    old.removeValue(forKey:"metered_at")
    let legacy = decode(fixture(old, legacy: true))!
    check(legacy.collected == date && legacy.users.count == 4, "legacy time and family")
    check(legacy.quota.trend == nil && legacy.quota.average == 455.51, "legacy calendar trend not labeled rolling")
    var q = quota
    q["proj_high_gib"] = NSNull()
    q["alert_gib"] = NSNull()
    q["proj_trend_gib"] = NSNull()
    q["trend_daily_gib"] = NSNull()
    check(decode(fixture(q))!.quota.trend == nil, "null optional forecast")
    q["proj_cycle_gib"] = 951
    check(decode(fixture(q))!.quota.threshold == 950, "cycle average wins")
    q["complete"] = false
    check(decode(fixture(q))!.quota.high == nil, "incomplete projection not invented")
    q["used_gib"] = 1001
    check(decode(fixture(q))!.quota.remaining_gib == 0 && decode(fixture(q))!.quota.threshold == 950, "usage floor")
    q["used_gib"] = -1
    check(decode(fixture(q)) == nil, "counter underflow")
    q = quota
    q["proj_high_gib"] = 951
    check(decode(fixture(q))!.quota.threshold == 950, "server high")
    q["alert_gib"] = 950
    q["proj_high_gib"] = 949.99
    check(decode(fixture(q))!.quota.threshold == 950, "unrounded server alert")
    for (n, tier) in [(0.0,0),(699.999,0),(700.0,700),(849.99,700),(850.0,850),(949.999,850),(950.0,950),(1001.0,950)] {
        check(QuotaInfo.tier(n) == Double(tier), "threshold \(n)")
    }
    var state = Snapshot()
    state.apply(.success(current), at:date)
    state.apply(.failure(.ssh), at:date.addingTimeInterval(60))
    check(state.success == date && state.payload?.users.count == 4 && state.failure == .ssh, "retain after SSH")
    state.apply(.failure(.remote), at:date.addingTimeInterval(100))
    check(state.success == date && state.payload?.collected == date && state.failure == .remote, "retain after collector exit")
    state.apply(.success(decode(fixture(quota,offset:-30))!), at:date.addingTimeInterval(200))
    check(state.success == date && state.failure == .invalid, "old response cannot overwrite newer")
    check(CollectionError.classify(255) == .ssh && CollectionError.classify(1) == .remote, "SSH vs remote")
    var gate = RefreshGate()
    check(gate.begin(date), "initial refresh")
    check(!gate.begin(date), "serialize")
    var next = date
    for delay in [45.0,90,180,300,300] {
        gate.finish(next, success:false)
        check(!gate.begin(next.addingTimeInterval(delay-1)), "backoff")
        next = next.addingTimeInterval(delay)
        check(gate.begin(next), "retry")
    }
    gate.finish(next,success:true)
    check(gate.failures == 0 && !gate.begin(next) && gate.begin(next.addingTimeInterval(5)), "deduplicate and recover")
    var d = Diagnosis()
    let healthy = Routes(via:.v6,v6:.ok,v4:.ok)
    d.record(healthy,.idle)
    func message(_ failure: CollectionError? = nil, offline: Bool = false, waking: Bool = false) -> String {
        d.summary(failure,offline:offline,waking:waking,xray:true,stale:false) ?? ""
    }
    check(message().isEmpty && !d.unavailable, "healthy")
    check(message(.ssh,offline:true).contains("Mac") && message(.ssh,waking:true).contains("唤醒"), "offline/wake")
    d.record(Routes(via:.v4,v6:.failed,v4:.ok),.confirmed)
    check(message(.ssh).contains("IPv6") && message(.ssh).contains("SSH") && message(.ssh).contains("已验证") && !d.unavailable, "degraded primary")
    check(Routes(via:.v6,v6:.ok,v4:.failed).degraded == .v4, "degraded fallback")
    let down = Routes(via:.v4,v6:.failed,v4:.failed)
    d.record(down,.transport)
    check(!d.unavailable && message().contains("未知"), "single failure inconclusive")
    d.record(down,.transport)
    check(d.unavailable, "two failures and both lines unhealthy")
    d.record(down,.refused)
    check(!d.unavailable && message().contains("HTTP"), "HTTP refusal not offline")
    d.record(Routes(),.transport)
    d.record(Routes(),.transport)
    check(!d.unavailable, "unknown route")
    d.record(Routes(),.noListener)
    check(!d.unavailable, "one local failure")
    d.record(Routes(),.noListener)
    check(d.unavailable && message().contains("8888"), "local proxy unavailable")
    d.record(healthy,.confirmed)
    check(!d.unavailable && d.repeated == 0, "recovery")
    func probe(_ s: String) -> Verification { Clash.classify(Command(code:0,output:Data(s.utf8)),trace:true) }
    check(probe("ip=203.0.113.10\nHTTP 200 200") == .confirmed, "exit match")
    check(probe("ip=203.0.113.10\nHTTP 200 000") == .unknown, "exclude direct")
    check(probe("ip=192.0.2.1\nHTTP 200 200") == .unknown, "exclude unrelated exit")
    check(probe("ip=203.0.113.10\nHTTP 403 200") == .refused, "HTTP refusal")
    check(Clash.classify(Command(code:35),trace:true) == .transport, "TLS failure")
    let first = Clash.Node.Entry(time:"2026-12-26T03:58:00Z",delay:0)
    let second = Clash.Node.Entry(time:"2026-12-26T04:00:00.123456789Z",delay:0)
    let samples = Clash.Node(now:nil,alive:false,history:[first,second])
    check(samples.quality(date) == .failed && samples.quality(date.addingTimeInterval(380)) == .unknown, "fresh history only")
    check(Clash.Node(now:nil,alive:false,history:[second]).quality(date) == .suspect, "one health miss")
    let small = Command.run("/usr/bin/printf", ["fixture"], timeout:2)
    check(small.code == 0 && small.output == Data("fixture".utf8), "bounded pipe")

    check(Clash.classify(Command(code:56,output:Data("\nHTTP 000 403".utf8)),trace:true) == .refused, "proxy refused CONNECT")
    let fs = FileManager.default
    let scratch = ".monitor-test-\(getpid())"
    guard !fs.fileExists(atPath: scratch) else { fatalError("Choose an empty test folder") }
    try! fs.createDirectory(atPath:scratch,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
    defer { try? fs.removeItem(atPath:scratch) }
    var master = false, starts = 0, stops = 0, reads = 0
    var returnCode: Int32 = 0
    let simulated = Collector(directory:scratch) { executable, args, _, capture in
        check(executable == "/usr/bin/ssh" && args.contains("vps") && args.contains(scratch + "/master"), "private SSH alias")
        if args.contains("-O") {
            if args.contains("exit") { master = false; stops += 1; return Command(code:0) }
            return Command(code:master ? 0 : 255)
        }
        if args.contains("-MNf") {
            check(!capture && args.contains("ControlPersist=1200"), "private master")
            starts += 1
            master = true
            return Command(code:0)
        }
        check(capture && master && args.contains("ProxyCommand=/usr/bin/false"), "cannot bypass mux")
        reads += 1
        return Command(code:returnCode,output:fixture(quota))
    }
    func sample(_ reset: Bool) -> CollectionError? {
        if case .failure(let e) = simulated.readSnapshot(reset:reset) { return e }
        return nil
    }
    let scratchLock = URL(fileURLWithPath:scratch+"/refresh")
    func advance() { try! Data().write(to:scratchLock) }
    check(sample(false) == nil && starts == 1 && reads == 1, "create once")
    check(sample(false) == .busy && reads == 1, "skip duplicate read")
    advance()
    check(sample(false) == nil && starts == 1 && reads == 2, "reuse after interval")
    advance()
    check(sample(true) == nil && stops == 1 && starts == 2, "recreate on wake")
    advance()
    returnCode = 2
    check(sample(false) == .remote, "collector failed through healthy master")
    let waitUntil = try! Data(contentsOf:scratchLock).withUnsafeBytes { $0.loadUnaligned(as:Double.self) }
    check(waitUntil - Date().timeIntervalSince1970 > 30 && sample(false) == .busy, "cross-process cooldown")
    advance()
    returnCode = 255
    check(sample(false) == .ssh && starts == 2, "no immediate second SSH on failure")
    var obj = try! JSONSerialization.jsonObject(with:fixture(quota,gap:true)) as! [String:Any]
    obj["gaps"] = ["historical_gap"]
    let historic = decode(try! JSONSerialization.data(withJSONObject:obj))!
    check(historic.historicGap && !historic.incomplete, "legacy gap is informational")
    obj["gaps"] = ["historical_gap","test"]
    check(decode(try! JSONSerialization.data(withJSONObject:obj))!.incomplete, "additional gap warning")
    var journalState = Snapshot()
    journalState.apply(.success(historic),at:date)
    let evidence = MonitorEvidence(.refresh,journalState,network:true,waking:false,stale:false,caution:false,unavailable:false)
    evidence.save(directory:scratch,now:date.addingTimeInterval(-604801))
    evidence.save(directory:scratch,now:date.addingTimeInterval(-604799))
    evidence.save(directory:scratch,now:date)
    let lines = try! String(contentsOfFile:scratch+"/status.tsv",encoding:.utf8).split(separator:"\n")
    check(lines.count == 2, "seven day local retention")
    check(lines.allSatisfy { $0.hasSuffix("\trefresh\tnormal\tok\tidle\t-\t-\thistory\t-") }, "only status and time recorded")
    let attrs = try! fs.attributesOfItem(atPath:scratch+"/status.tsv")
    check((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600, "private evidence")

    let expiryUsers: [[String:Any]] = [
        ["id":"u1","label":"A","today_bytes":10,"today_fmt":"10 B","cycle_bytes":100,"cycle_fmt":"100 B","cycle_up_fmt":"50 B","cycle_down_fmt":"50 B","expiry_mode":"permanent","expiry_state":"permanent"],
        ["id":"u2","label":"B","today_bytes":10,"today_fmt":"10 B","cycle_bytes":90,"cycle_fmt":"90 B","cycle_up_fmt":"45 B","cycle_down_fmt":"45 B","expiry_mode":"expires","expires_date":"2027-12-18","expiry_days_left":356,"expiry_state":"active"],
        ["id":"u3","label":"C","today_bytes":10,"today_fmt":"10 B","cycle_bytes":80,"cycle_fmt":"80 B","cycle_up_fmt":"40 B","cycle_down_fmt":"40 B","expiry_mode":"expires","expires_date":"2026-12-28","expiry_days_left":2,"expiry_state":"expiring_soon"],
        ["id":"u4","label":"D","today_bytes":0,"today_fmt":"0 B","cycle_bytes":70,"cycle_fmt":"70 B","cycle_up_fmt":"35 B","cycle_down_fmt":"35 B","expiry_mode":"expires","expires_date":"2026-12-25","expiry_days_left":0,"expiry_state":"disabled"]
    ]
    let expObj: [String:Any] = ["health":health,"quota":quota,"users":expiryUsers,"updated_at_cst":"2026-12-26 12:00:00 CST","collected_at":epoch,"gap":false,"gaps":[]]
    let expDecoded = decode(try! JSONSerialization.data(withJSONObject: expObj))!
    check(expDecoded.users[0].expiryBadgeText == "永久", "permanent badge")
    check(expDecoded.users[1].expiryBadgeText == "剩 356 天", "active days badge")
    check(expDecoded.users[2].expiryBadgeText == "剩 2 天" && expDecoded.users[2].isExpiringSoon, "expiring soon badge")
    check(expDecoded.users[3].expiryBadgeText == "已停用" && expDecoded.users[3].isDisabled, "disabled badge")
    // Link telemetry remains optional across staged server/app upgrades.
    var goodQuota = quota
    goodQuota["proj_trend_gib"] = 520.0
    func linked(_ fields: [String:Any]) -> MonitorPayload? {
        var root = try! JSONSerialization.jsonObject(with:fixture(goodQuota)) as! [String:Any]
        root["health"] = health.merging(fields) { _, v in v }
        return decode(try! JSONSerialization.data(withJSONObject:root))
    }
    let modern = linked(["conns_443_v4":3,"conns_443_v6":2,"conns_443":5,"link_state":"normal",
                         "tcp_retrans_pct":0.38,"tcp_out_segs":1337,"link_window_secs":301,
                         "net_rx_mib_5m":0.8,"rx_tx_ratio":1.2])!
    check(legacy.health.link == .unknown && legacy.health.conns_443_v4 == nil, "legacy health")
    check(modern.health.link == .normal && modern.health.conns_443_v6 == 2, "dual stack")
    check(modern.health.tcp_retrans_pct == 0.38 && modern.health.link_window_secs == 301, "window")
    check(linked(["link_state":"future"])?.health.link == .unknown, "future enum")
    check(linked(["link_state":"warming_up","tcp_retrans_pct":NSNull()])?.health.link == .warmingUp, "warming")
    for key in ["conns_443_v4","conns_443_v6","tcp_out_segs","link_window_secs","tcp_retrans_pct","net_rx_mib_5m","rx_tx_ratio"] {
        check(linked([key:-1]) == nil, "reject negative \(key)")
    }
    check(linked(["tcp_retrans_pct":100.01]) == nil, "reject >100%")
    check(linked(["tcp_retrans_pct":"NaN"]) == nil, "reject NaN")
    check(linked(["rx_tx_ratio":"Infinity"]) == nil, "reject infinity")
    check(linked(["conns_443_v6":true]) == nil, "reject boolean")

    func direct(_ text: String, _ code: Int32? = 0) -> DirectStatus {
        DirectProbe.classify(Command(code:code,output:Data(text.utf8)))
    }
    check(direct("HTTP 404 0 0.033") == .ok(33), "IP SAN HEAD")
    check(direct("HTTP 302 0 0.950") == .slow(950), "slow home")
    check(direct("HTTP 200 0 0.800") == .slow(800), "slow boundary")
    check(direct("HTTP 200 60 0.1") == .down, "TLS untrusted")
    check(direct("HTTP 500 0 0.1") == .down, "server failed")
    check(direct("HTTP 200 0 nan") == .down, "NaN timing")
    check(direct("HTTP 200 0 1e99") == .down, "extreme timing")
    check(direct("",28) == .down && direct("",45) == .down && direct("",nil) == .down, "timeout or bind")
    for interface in [nil, "utun4", "lo0", "en0\n", "en 0", "-en0"] as [String?] {
        let result = DirectProbe.check(interface:interface) { _,_,_,_ in fatalError("invalid interface executed") }
        check(result == .down, "no physical interface")
    }
    var urls: [String] = []
    let fallback = DirectProbe.check(interface:"en0") { bin,args,timeout,capture in
        check(bin == "/usr/bin/curl" && args.first == "-q" && args.contains("-I") && timeout == 3.5 && capture, "HEAD flags")
        check(args.joined(separator:" ").contains("--interface en0 --noproxy * --proto =https"), "direct binding")
        urls.append(args.last!)
        return urls.count == 1 ? Command(code:28) : Command(code:0,output:Data("HTTP 302 0 0.032".utf8))
    }
    check(urls == ["https://223.5.5.5/","https://1.12.12.12/"] && fallback == .ok(32), "healthy fallback")
    urls.removeAll()
    _ = DirectProbe.check(interface:"en1") { _,args,_,_ in
        urls.append(args.last!)
        return Command(code:0,output:Data("HTTP 404 0 0.020".utf8))
    }
    check(urls.count == 1, "no redundant fallback")

    let ok1 = Clash.Node.Entry(time:first.time, delay:133)
    let ok2 = Clash.Node.Entry(time:second.time, delay:138)
    let recovered = Clash.Node(alive:false,history:[ok1,ok2])
    check(recovered.quality(date) == .ok && recovered.delayMs(at:date) == 138, "stale alive recovers")
    check(recovered.delayMs(at:date.addingTimeInterval(361)) == nil, "expired delay")
    check(recovered.delayMs(at:date.addingTimeInterval(-400)) == nil, "future delay")
    let extra = Clash.Node(alive:false,history:[first],extra:["health":.init(alive:true,history:[ok2])])
    check(extra.quality(date) == .ok && extra.delayMs(at:date) == 138, "newer healthcheck")
    let older = Clash.Node(alive:false,history:[first,second],extra:["health":.init(alive:true,history:[ok1])])
    check(older.quality(date) == .failed && older.delayMs(at:date) == nil, "newer timeout wins")
    let parent = Clash.routes(at:date) { key in
        if key == "PROXY" { return Clash.Node(now:Clash.group) }
        if key == Clash.group { return Clash.Node(now:Clash.primary,alive:false,history:[first,second]) }
        return key == Clash.primary ? extra : recovered
    }
    check(parent.via == .v6 && !parent.fault && parent.groupSelected, "stale parent ignored")
    check(parent.v6Delay == 138 && parent.v4Delay == 138, "child delays")
    for value in ["COMPATIBLE",""] {
        let routes = Clash.routes(at:date) { key in
            if key == "PROXY" { return Clash.Node(now:Clash.group) }
            if key == Clash.group { return Clash.Node(now:value,alive:false) }
            return samples
        }
        check(routes.groupSelected && routes.via == nil && routes.bothFailed, "empty fallback")
        var outage = Diagnosis()
        outage.record(routes,.transport)
        check(!outage.unavailable, "one timeout")
        outage.record(routes,.transport)
        check(outage.unavailable && outage.code == "dual_down", "two timeouts")
    }
    let timed = Command(code:0,output:Data("ip=203.0.113.10\nHTTP 200 200 0.312".utf8))
    check(Clash.classifyTimed(timed, trace:true) == ProxyCheck(verification:.confirmed, latencyMs:312), "timed proxy")
    check(Clash.classify(timed, trace:true) == .confirmed, "timed legacy API")
    check(Clash.classify(Command(code:56,output:Data("\nHTTP 000 403 0.032".utf8)),trace:true) == .refused, "timed CONNECT refusal")
    check(Clash.classifyTimed(Command(code:0,output:Data("203.0.113.10\nHTTP 200 200".utf8)),trace:false).latencyMs == nil, "legacy latency absent")
    let endToEnd = Clash.verifyTimed { _,args,_,_ in
        check(args.contains("\nHTTP %{response_code} %{http_connect} %{time_total}"), "curl timing")
        return timed
    }
    check(endToEnd.latencyMs == 312 && endToEnd.verification == .confirmed, "end-to-end verification")

    var diag = Diagnosis(direct:.ok(37),server:.normal)
    diag.record(healthy,.confirmed,latency:312)
    func summary(_ reason: CollectionError? = nil, stale: Bool = false, active: Bool = true) -> String {
        diag.summary(reason, offline:false,waking:false,xray:active,stale:stale) ?? ""
    }
    check(summary().isEmpty && !diag.unavailable, "all healthy stays green")
    diag.direct = .down
    check(diag.unavailable && summary().contains("家宽直连中断") && diag.suffix == "家宽断", "local outage")
    diag.direct = .ok(35)
    diag.record(Routes(),.noListener)
    check(!diag.unavailable, "listener debounce")
    diag.record(Routes(),.noListener)
    check(diag.unavailable && summary().contains("8888") && diag.suffix == "代理关", "listener down")
    diag.record(healthy,.confirmed)
    diag.xrayStopped = true
    check(diag.unavailable && summary(active:false).contains("Xray 服务异常停止"), "service stopped")
    check(!summary(stale:true,active:false).contains("异常停止"), "stale service status")
    diag.xrayStopped = false
    diag.server = .attackSuspected
    check(!diag.unavailable && summary().contains("攻击") && summary().contains("服务器在线"), "attack")
    check(!summary(.ssh).contains("攻击") && !summary(stale:true).contains("攻击"), "cached link not live")
    diag.record(healthy,.transport)
    diag.record(healthy,.transport)
    check(diag.unavailable && summary().contains("攻击"), "attack plus proxy failures")
    diag.record(healthy,.confirmed)
    diag.server = .degraded
    check(!diag.unavailable && summary().contains("丢包"), "loss")
    diag.server = .inboundAnomaly
    check(summary().contains("单向入站") && summary().contains("代理可用"), "asymmetry")
    diag.server = .normal
    diag.record(down,.transport)
    check(summary().contains("跨境链路"), "live service transport loss")
    diag.record(down,.transport)
    check(diag.unavailable && summary(.ssh).contains("远端不可达"), "dual stack unavailable")
    diag.record(Routes(via:.v4,v6:.failed,v4:.ok),.confirmed)
    check(summary().contains("已切换 IPv4") && diag.suffix == "切IPv4", "failover")
    diag.record(Routes(via:.v6,v6:.ok,v4:.failed),.confirmed)
    check(summary().contains("备用 IPv4 降级"), "backup degraded")
    diag.record(healthy,.confirmed)
    diag.direct = .slow(987)
    check(summary().contains("延迟偏高") && summary().contains("服务器与代理在线"), "home slow")
    diag.direct = .ok(33)
    check(summary(.ssh).contains("SSH") && summary(.ssh).contains("已验证"), "SSH stale")
    check(summary(stale:true).contains("过期"), "old snapshot")
    check(summary().isEmpty && !diag.unavailable, "full recovery")
    var snapshot = Snapshot(payload:modern,success:date,diagnosis:diag)
    let vm = MonitorViewModel()
    vm.setFixture(snapshot, at:date)
    check(vm.errorMessage == nil && vm.barIcon == "🟢" && !vm.caution && vm.connectionSummary.contains("双栈就绪"), "healthy UI")
    snapshot.diagnosis.server = .attackSuspected
    vm.setFixture(snapshot, at:date)
    check(vm.barIcon == "🟡" && vm.caution, "attack warning UI")
    vm.setFixture(snapshot, at:date.addingTimeInterval(2000))
    check(vm.cached && vm.diagnosis.server == .unknown && vm.errorMessage?.contains("攻击") == false, "expired UI")
    snapshot.diagnosis.direct = .down
    vm.setFixture(snapshot, at:date)
    check(vm.barIcon == "🔴" && vm.unavailable, "down UI")
    for (home,link,route,code) in [
        (DirectStatus.down,ServerLinkState.normal,healthy,"home_down"),(.slow(812),.normal,healthy,"home_slow"),
        (.ok(99),.attackSuspected,healthy,"edge_attack"),(.ok(99),.degraded,healthy,"edge_loss"),
        (.ok(99),.inboundAnomaly,healthy,"rx_asym"),(.ok(99),.normal,down,"dual_down"),
        (.ok(99),.normal,Routes(via:.v6,v6:.ok,v4:.failed),"degraded"),(.ok(99),.normal,healthy,"-")] {
        snapshot.diagnosis = Diagnosis(routes:route,check:.confirmed,direct:home,latencyMs:1234,server:link)
        let record = MonitorEvidence(.refresh,snapshot,network:true,waking:false,stale:false,caution:false,unavailable:false)
        check(record.linkCode == code, "evidence \(code)")
        record.save(directory:scratch,now:date)
    }
    let records = try! String(contentsOfFile:scratch+"/status.tsv",encoding:.utf8).split(separator:"\n")
    check(records.count == 10 && records.allSatisfy { $0.split(separator:"\t").count == 9 }, "nine columns")
    check(records.allSatisfy { $0.dropFirst(11).rangeOfCharacter(from:CharacterSet(charactersIn:"0123456789.:/")) == nil },
          "no IP, URL, latency or numeric identity")
    check(records.allSatisfy { !$0.contains("匿名") && !$0.contains("test") }, "no PII")
    let baseline = passed
    let defaults = MonitorConfig.default
    check(defaults.sshHostAlias == "vps" && defaults.defaultQuotaGiB == 1000, "config defaults")
    check(defaults.clashSocketPath.contains("/\(getuid())/"), "per-user socket")
    let testHome = URL(fileURLWithPath: scratch).path
    let settings = testHome + "/settings.json"
    let badEnv = ["VPS_MONITOR_CONFIG": testHome + "/nonexistent"]
    let injected = try? MonitorConfig.load(injected: defaults, environment: badEnv, home: testHome)
    check(injected?.primaryNode == defaults.primaryNode, "explicit injection wins")
    check((try? MonitorConfig.load(environment: badEnv, home: testHome)) == nil, "explicit path fail closed")
    check((try? MonitorConfig.load(environment: [:], home: testHome))?.sshHostAlias == "vps", "no local config")
    func settingsFile(_ path: String, _ alias: String) {
        try! fs.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try! JSONSerialization.data(withJSONObject:["sshHostAlias": alias,"billingResetDay":31])
            .write(to:URL(fileURLWithPath:path))
    }
    settingsFile(testHome + "/.config/vps-monitor/config.json","fallback")
    check((try? MonitorConfig.load(environment: [:], home:testHome))?.sshHostAlias == "fallback", "XDG config")
    settingsFile(testHome + "/Library/Application Support/VPSMonitor/config.json","first")
    check((try? MonitorConfig.load(environment: [:], home:testHome))?.sshHostAlias == "first", "app support precedence")
    settingsFile(settings, "environment")
    let override = try! MonitorConfig.load(environment:["VPS_MONITOR_CONFIG":settings],home:testHome)
    check(override.sshHostAlias == "environment" && override.billingResetDay == 31, "environment precedence")
    try! fs.setAttributes([.posixPermissions:0o666],ofItemAtPath:settings)
    check((try? MonitorConfig.read(settings)) == nil,"unsafe permissions")
    for alias in ["", "-oProxyCommand=bad", "-V", "bad alias", "x;y", "x\n", "guest@host", "x|y", "$(echo)"] {
        let data = try! JSONSerialization.data(withJSONObject:["sshHostAlias":alias])
        check((try? MonitorConfig.decode(data)) == nil, "invalid SSH alias")
    }
    for bad in [["billingResetDay":0],["billingResetDay":32],["defaultQuotaGiB":0],
                ["remoteStatsCommand":"/bin/echo --json; echo"],["localHTTPProxy":"http://example.com:80"],
                ["directProbeURLs":["http://example.com"]],["expectedExitIPs":["invalid"]],
                ["bundleIdentifier":"../other"],["unknown":1]] as [[String:Any]] {
        let data = try! JSONSerialization.data(withJSONObject:bad)
        check((try? MonitorConfig.decode(data)) == nil,"invalid settings")
    }
    check(probe("ip=2001:db8:abcd::10\nHTTP 200 200") == .confirmed,"IPv6 exit")
    var custom = quota
    custom["quota_gib"] = 2000
    custom["cycle_start"] = "2028-01-31"
    custom["cycle_end"] = "2028-02-29"
    let leap = decode(fixture(custom))!.quota
    check(leap.pct == 6 && leap.remaining_gib == 1880, "custom quota")
    check(leap.threshold == 0 && QuotaInfo.tier(1900,quota:2000) == 1900,"scaled threshold")
    check(QuotaInfo.tier(350,quota:500) == 350 && QuotaInfo.tier(425,quota:500) == 425,"scaled warnings")
    check(leap.validCycle(resetDay:31) && !leap.validCycle(resetDay:18),"clamped reset")
    check(leap.resetLabel.contains("29 日"),"dynamic day")
    custom["cycle_start"] = "2027-01-31"
    for (end, allowed) in [("2027-02-26",false),("2027-02-27",true),("2027-02-28",true),
                           ("2027-03-04",true),("2027-03-05",false),("2027-02-29",false)] {
        custom["cycle_end"] = end
        check((decode(fixture(custom)) != nil) == allowed,"cycle boundary \(end)")
    }
    custom = quota
    custom.removeValue(forKey:"quota_gib")
    check(decode(fixture(custom))!.quota.effectiveQuotaGiB == 1000,"legacy quota fallback")
    custom["quota_gib"] = 0
    check(decode(fixture(custom)) == nil,"invalid quota")
    print("PASS \(passed) offline checks (\(baseline) baseline + \(passed-baseline) new)")
}
#endif
