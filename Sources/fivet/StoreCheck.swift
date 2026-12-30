import Foundation

#if !DISTRIBUTION
/// `FiveT --check-store` and `FiveT --check-log`: test builds only. Both work in a throwaway folder, never in
/// the real app's data or ~/Library/Logs/fivet. Print PASS/FAIL lines.
enum StoreCheck {
    private static let samples: [(name: String, text: String, keptAside: Bool)] = [
        ("damaged file", "{ this is not json", true),
        ("one connection FiveT cannot read", #"{"version":1,"connections":[{"kind":"a-kind-from-a-newer-fivet"}]}"#, true),
        ("empty list (old, fine)", #"{"version":1,"connections":[]}"#, false),
        ("oldest format (no settings at all)", "{}", false),
        ("a menu bar icon only a newer FiveT has", #"{"version":3,"menuBarIcon":"dragon","connections":[]}"#, false),
    ]

    /// Parent: one child process for each sample, because ConnectionStore.shared loads its file only once per process.
    static func run() -> Int32 {
        guard let exe = Bundle.main.executableURL else { print("FAIL: no executable path"); return 2 }
        var failed = 0
        for (i, s) in samples.enumerated() {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("fivet-check-store-\(UUID().uuidString)")
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: dir) }
            let file = dir.appendingPathComponent("connections.json")
            try? Data(s.text.utf8).write(to: file)
            let p = Process()
            p.executableURL = exe
            p.arguments = ["--check-store-child"]
            p.environment = ["FIVET_DATA_DIR": dir.path, "FIVET_LOG_DIR": dir.appendingPathComponent("log").path]
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            do { try p.run() } catch { print("FAIL \(s.name): cannot start the check (\(error))"); failed += 1; continue }
            p.waitUntilExit()
            let kept = (try? FileManager.default.contentsOfDirectory(atPath: dir.path))?
                .filter { $0.hasPrefix("connections.unreadable-") } ?? []
            let sameBytes = kept.first.flatMap { try? String(contentsOf: dir.appendingPathComponent($0), encoding: .utf8) } == s.text
            let rewritten = (try? Data(contentsOf: file)).flatMap { try? JSONSerialization.jsonObject(with: $0) } != nil
            let ok = p.terminationStatus == 0 && rewritten
                && (s.keptAside ? (kept.count == 1 && sameBytes) : kept.isEmpty)
            print((ok ? "PASS " : "FAIL ") + "sample \(i + 1) (\(s.name)): " + (s.keptAside
                  ? "the file as it was is kept aside, byte for byte" : "no copy kept, nothing to hide") + ", connections.json readable again")
            if !ok { failed += 1 }
        }
        failed += logSwitches(exe) + directSites(exe)
        print(failed == 0 ? "store: all checks passed" : "store: \(failed) check(s) FAILED")
        return failed == 0 ? 0 : 1
    }

    /// Child: loads the store (the init does the work), arms the troubleshooting switches as a launch does, and
    /// prints their state for `logSwitches()`.
    static func child() -> Int32 {
        let st = ConnectionStore.shared
        st.armLogSwitches()
        Thread.sleep(forTimeInterval: 0.3)   // its log line goes out on a queue
        let hours = st.verboseLoggingUntil.map { Int(($0.timeIntervalSinceNow / 3600).rounded()) } ?? -1
        print("switches packets=\(st.verbosePackets) logging=\(st.verboseLogging) hours=\(hours) directSites=\(st.serverlessSites)")
        return 0
    }

    /// Packet traces whose end time has passed are off after a launch; Detailed log saved on without an end time (a file
    /// from before 1.34.3.3) stays on and gets its full 24 hours.
    private static func logSwitches(_ exe: URL) -> Int {
        let text = childState(exe, file: #"{"version":3,"verboseLogging":true,"verbosePackets":true,"verbosePacketsUntil":0}"#)
        let ok = text.contains("switches packets=false logging=true hours=24")
        print((ok ? "PASS " : "FAIL ") + "troubleshooting switches: packet traces past their hour are off at launch, an old Detailed log gets 24 h"
              + (ok ? "" : " (got: \(text))"))
        return ok ? 0 : 1
    }

    /// Open Some Filtered Sites Directly goes off once for everyone (settings version 4), then the saved choice stays.
    private static func directSites(_ exe: URL) -> Int {
        let cases: [(name: String, file: String?, on: Bool)] = [
            ("a new Mac", nil, false),
            ("an update from before the switch", #"{"version":2,"connections":[]}"#, false),
            ("turned on by 1.36.0", #"{"version":3,"serverlessSites":true,"connections":[]}"#, false),
            ("turned on again after that", #"{"version":4,"serverlessSites":true,"connections":[]}"#, true),
            ("saved off", #"{"version":4,"serverlessSites":false,"connections":[]}"#, false),
        ]
        var failed = 0
        for c in cases {
            let text = childState(exe, file: c.file)
            let ok = text.contains("directSites=\(c.on)")
            print((ok ? "PASS " : "FAIL ") + "Open Some Filtered Sites Directly, \(c.name): \(c.on ? "on" : "off")" + (ok ? "" : " (got: \(text))"))
            if !ok { failed += 1 }
        }
        return failed
    }

    /// What `child()` prints when it starts with this settings file (nil: none).
    private static func childState(_ exe: URL, file: String?) -> String {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("fivet-check-store-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        if let file { try? Data(file.utf8).write(to: dir.appendingPathComponent("connections.json")) }
        let p = Process(), out = Pipe()
        p.executableURL = exe
        p.arguments = ["--check-store-child"]
        p.environment = ["FIVET_DATA_DIR": dir.path, "FIVET_LOG_DIR": dir.appendingPathComponent("log").path]
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return "cannot start the check" }
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// The log keeps events when a flood of debug lines arrives, and a debug read still sees the flood.
    static func runLog() -> Int32 {
        var failed = 0
        func check(_ ok: Bool, _ what: String) { print((ok ? "PASS " : "FAIL ") + what); if !ok { failed += 1 } }
        // Forti carries only the company's networks, also for a connection saved with the old switch off.
        let off = try? JSONDecoder().decode(Connection.self, from: Data(#"{"name":"Off","host":"vpn.example","kind":"fortinet","companyOnly":false}"#.utf8))
        let config = off.map { VPNManager.openfortivpnConfig($0, password: "pw", otp: nil) } ?? ""
        let saved = off.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) } ?? "companyOnly"
        check(config.contains("half-internet-routes = 1") && !saved.contains("companyOnly"), "company networks only: always, a switch saved off is forgotten")
        check(ConnectionStore.needsMigration(fileVersion: 1, hasFile: true) && ConnectionStore.needsMigration(fileVersion: nil, hasFile: true)
              && ConnectionStore.needsMigration(fileVersion: 3, hasFile: true)
              && !ConnectionStore.needsMigration(fileVersion: 4, hasFile: true) && !ConnectionStore.needsMigration(fileVersion: 1, hasFile: false),
              "older settings get the one-time changes (v2: kill switch off, Anti Ban for Claude; v4: Open Some Filtered Sites Directly off); a new Mac or a newer file does not")
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("fivet-check-log-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = Log(directory: dir)
        log.write("[Office] tunnel is up")
        log.write("[Office] something failed", level: .error)
        for i in 0..<5000 { log.write("[Office] [Info] connection \(i)", level: .debug) }
        log.write("[Office] last event")
        let events = log.entries(level: .info, last: 100).map(\.message)
        check(events == ["[Office] tunnel is up", "[Office] something failed", "[Office] last event"],
              "5,000 debug lines did not push the events out (\(events.count) kept)")
        let all = log.entries(level: .debug, last: 100_000)
        check(all.count >= 2000 && all.count <= 2250, "a debug read still holds the recent tail (\(all.count) lines)")
        check(all.last?.message == "[Office] last event", "a debug read ends with the newest line")
        check(log.entries(level: .info, connection: "office", last: 2).map(\.message) == ["[Office] something failed", "[Office] last event"],
              "the connection filter and the last-N limit work on events")
        check(log.recentText().contains("tunnel is up") && !log.recentText().contains("connection 4999"), "diagnostics text shows events only")
        let onDisk = (try? String(contentsOf: log.fileURL, encoding: .utf8)) ?? ""
        check(onDisk.split(separator: "\n").count >= 5003, "the file still gets every line")
        print(failed == 0 ? "log: all checks passed" : "log: \(failed) check(s) FAILED")
        return failed == 0 ? 0 : 1
    }
}
#endif
