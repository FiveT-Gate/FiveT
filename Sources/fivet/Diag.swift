import Foundation

/// Detailed diagnostics for the maintainer's beta, to find why a drop or a wake was felt: one JSON object per line in
/// ~/Library/Logs/fivet/diag/diag-<day>.jsonl, kept 14 days and 200 MB at most; `Tools/beta-review.py` reads them.
/// Off unless the hidden setting is on (`defaults write app.fivet diagnostics -bool true`) or the app is a beta: a
/// four-part version such as 1.34.1.1, which `./build.sh --beta` makes. Public users therefore log what they always
/// did. Never passwords, keys, one-time codes or profiles: callers pass names, addresses, timings and reasons only.
enum Diag {
    static let enabled: Bool = {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        return UserDefaults.standard.bool(forKey: "diagnostics") || isBeta(version)
    }()

    /// 1.34.1.1 is a beta of 1.34.1; 1.34.1 is not. Pure, for the self-check.
    static func isBeta(_ version: String) -> Bool { version.split(separator: ".").count >= 4 }

    private static let queue = DispatchQueue(label: "fivet.diag", qos: .utility)
    private static let keepDays = 14
    private static let maxBytes: UInt64 = 200_000_000
    private static var handle: FileHandle?
    private static var day = ""
    private static var written: UInt64 = 0

    static let folder: URL = {
        var dir = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask)[0].appendingPathComponent("Logs/fivet/diag", isDirectory: true)
        #if !DISTRIBUTION
        if let test = ProcessInfo.processInfo.environment["FIVET_LOG_DIR"], !test.isEmpty {
            dir = URL(fileURLWithPath: test, isDirectory: true).appendingPathComponent("diag", isDirectory: true)
        }
        #endif
        return dir
    }()

    private static let stamp: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        f.timeZone = .current
        return f
    }()

    /// Records `kind` with `fields`. Cheap when off. `up` is the time since the Mac started, without sleep: two
    /// events' gap in it is how long the Mac was awake between them.
    static func event(_ kind: String, _ fields: [String: Any] = [:]) {
        guard enabled else { return }
        let now = Date(), up = ProcessInfo.processInfo.systemUptime
        queue.async {
            var line: [String: Any] = ["t": stamp.string(from: now), "up": (up * 1000).rounded() / 1000, "k": kind]
            for (key, value) in fields where line[key] == nil { line[key] = jsonSafe(value) }   // t, up and k are the review's clock
            guard JSONSerialization.isValidJSONObject(line),
                  var data = try? JSONSerialization.data(withJSONObject: line, options: [.sortedKeys, .withoutEscapingSlashes]) else { return }
            data.append(0x0A)
            write(data, at: now)
        }
    }

    /// Numbers, text, true/false, lists and maps of those pass; anything else becomes its description.
    static func jsonSafe(_ v: Any) -> Any {
        switch v {
        case let s as String: return s
        case let b as Bool: return b
        case let i as Int: return i
        case let d as Double: return d.isFinite ? (d * 1000).rounded() / 1000 : String(describing: d)
        case let d as Date: return stamp.string(from: d)
        case let a as [Any]: return a.map(jsonSafe)
        case let m as [String: Any]: return m.mapValues(jsonSafe)
        default: return String(describing: v)
        }
    }

    private static func write(_ data: Data, at now: Date) {
        let today = String(stamp.string(from: now).prefix(10))
        if today != day || handle == nil {
            try? handle?.close(); handle = nil
            day = today
            let fm = FileManager.default
            try? fm.createDirectory(at: folder, withIntermediateDirectories: true)
            prune()
            let url = folder.appendingPathComponent("diag-\(today).jsonl")
            let fd = open(url.path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0o600)
            guard fd >= 0 else { return }
            handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            written = (try? handle?.seekToEnd()) ?? 0
        }
        // A runaway day stops at the cap instead of filling the disk; the next day starts again.
        guard written < maxBytes / 4 else { return }
        try? handle?.write(contentsOf: data)
        written += UInt64(data.count)
    }

    /// Drops days older than `keepDays`, then the oldest until the folder is under `maxBytes`.
    private static func prune() {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(at: folder, includingPropertiesForKeys: [.fileSizeKey], options: [.skipsHiddenFiles]) else { return }
        let logs = files.filter { $0.lastPathComponent.hasPrefix("diag-") && $0.pathExtension == "jsonl" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        let cutoff = String(stamp.string(from: Date().addingTimeInterval(-Double(keepDays) * 86_400)).prefix(10))
        var kept: [(URL, UInt64)] = []
        for f in logs {
            let name = f.deletingPathExtension().lastPathComponent.dropFirst("diag-".count)
            if name < cutoff { try? fm.removeItem(at: f); continue }
            kept.append((f, UInt64((try? f.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)))
        }
        var total = kept.reduce(0) { $0 + $1.1 }
        for (f, size) in kept where total > maxBytes {
            try? fm.removeItem(at: f)
            total -= size
        }
    }
}
