import Foundation
import AppKit
import Combine

// FiveT as an MCP server (Model Context Protocol), so AI assistants such as Claude Desktop,
// Claude Code or Cursor can see and control the VPN. Shell scripts get the same tools through
// the CLI (`FiveT status`, `FiveT connect Office`, …), see FiveTCLI at the bottom.
//
// How the pieces fit:
//
//   assistant ──spawns──▶ `FiveT --mcp` (MCPBridge, plain stdio)      shell ──▶ `FiveT status` (FiveTCLI)
//                              │  Unix socket, mode 0600                              │
//                              ▼◀───────────────────────────────────────────────────────┘
//                        FiveT.app (MCPServer, the process that owns the tunnel)
//
// MCP clients start a fresh process per session and talk JSON-RPC 2.0 over its stdin/stdout,
// one JSON object per line. The VPN state lives in the running menu bar app, so that process
// is only a bridge: it forwards the bytes to the app's socket (starting the app if needed).
// The app itself answers `initialize`, `tools/list` and `tools/call`.

// MARK: - Socket location

enum MCPPaths {
    /// The socket lives inside the 0700 app-support folder and is itself 0600, so only
    /// programs running under this macOS account can reach it.
    /// `FIVET_SOCKET=/path` overrides it (used to test a second copy of the app side by side). A test copy without it
    /// keeps its socket in its own data folder, never the installed app's.
    static var socketPath: String {
        if let override = ProcessInfo.processInfo.environment["FIVET_SOCKET"], !override.isEmpty { return override }
        if ConnectionStore.testCopy, let dir = ProcessInfo.processInfo.environment["FIVET_DATA_DIR"] { return dir + "/mcp.sock" }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("fivet/mcp.sock").path
    }

    /// Fills a `sockaddr_un` for `path`, or nil when the path is too long for one (104 bytes).
    static func address(for path: String) -> sockaddr_un? {
        var addr = sockaddr_un()
        let bytes = Array(path.utf8CString)
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in bytes.enumerated() { raw[i] = UInt8(bitPattern: b) }
        }
        return addr
    }

    static var appVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev"
    }
}

// MARK: - JSON-RPC plumbing

struct RPCError: Error {
    let code: Int
    let message: String
    let data: [String: Any]?
    init(_ code: Int, _ message: String, data: [String: Any]? = nil) { self.code = code; self.message = message; self.data = data }
}

enum MCPJSON {
    static func data(_ object: Any, pretty: Bool = false) -> Data? {
        var opts: JSONSerialization.WritingOptions = [.sortedKeys]
        if pretty { opts.insert(.prettyPrinted) }
        return try? JSONSerialization.data(withJSONObject: object, options: opts)
    }

    /// Readable JSON for the text half of a tool result. JSONSerialization escapes "/" as "\/",
    /// which is valid but ugly for a model to read, so undo that.
    static func pretty(_ object: Any) -> String {
        guard let d = data(object, pretty: true), let s = String(data: d, encoding: .utf8) else { return "{}" }
        return s.replacingOccurrences(of: "\\/", with: "/")
    }

    static let iso: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    /// Accepts "2026-09-05T19:25:38Z", "...+03:30", fractional seconds, or "2026-09-05 19:25:38" (local time).
    static func date(from s: String) -> Date? {
        let t = s.trimmed
        if let d = iso.date(from: t) { return d }
        let frac = ISO8601DateFormatter()
        frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = frac.date(from: t) { return d }
        return Log.formatter.date(from: t)
    }
}

/// Writes whole lines to a file descriptor, serialised so concurrent replies never interleave.
final class LineWriter {
    let fd: Int32
    private let lock = NSLock()

    init(fd: Int32) { self.fd = fd }

    func send(_ object: [String: Any]) {
        guard var data = MCPJSON.data(object) else { return }
        data.append(0x0A)
        write(data)
    }

    private var closed = false

    /// Closes the descriptor; later writes do nothing. A reply still being worked out when its client
    /// hangs up (connect waits up to 5 minutes) would otherwise go to whatever reuses the number.
    func close() {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return }
        closed = true
        Darwin.close(fd)
    }

    func write(_ data: Data) {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return }
        data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let base = raw.baseAddress else { return }
            var off = 0
            while off < raw.count {
                let n = Darwin.write(fd, base + off, raw.count - off)
                if n < 0 && errno == EINTR { continue }
                if n <= 0 { return }
                off += n
            }
        }
    }
}

/// Reads newline-delimited JSON objects from a file descriptor.
struct LineReader {
    let fd: Int32
    private var buffer = Data()
    private var chunk = [UInt8](repeating: 0, count: 65536)

    init(fd: Int32) { self.fd = fd }

    /// Next complete line, or nil at EOF / error.
    mutating func nextLine() -> Data? {
        while true {
            if let nl = buffer.firstIndex(of: 0x0A) {
                let line = Data(buffer[buffer.startIndex..<nl])
                buffer = Data(buffer[buffer.index(after: nl)...])
                return line
            }
            let n = read(fd, &chunk, chunk.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return nil }
            buffer.append(contentsOf: chunk[0..<n])
        }
    }
}

/// One connected assistant.
final class MCPClientSession {
    let fd: Int32
    let writer: LineWriter
    var clientName = "assistant"

    /// A request that is being answered.
    final class Call { fileprivate var cancelled = false }
    private let lock = NSLock()
    private var calls: [AnyHashable: Call] = [:]

    init(fd: Int32) { self.fd = fd; writer = LineWriter(fd: fd) }
    func send(_ object: [String: Any]) { writer.send(object) }

    func begin(_ id: AnyHashable) -> Call {
        let call = Call()
        lock.lock(); calls[id] = call; lock.unlock()
        return call
    }
    /// The assistant no longer waits for this answer: it must not get one. What the tool started goes on.
    func cancel(_ id: AnyHashable) {
        lock.lock(); calls[id]?.cancelled = true; lock.unlock()
    }
    /// Whether the answer is still wanted.
    func finish(_ id: AnyHashable, _ call: Call) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if calls[id] === call { calls[id] = nil }
        return !call.cancelled
    }
}

// MARK: - Server

/// Listens on the Unix socket and answers MCP requests. Start/stop on the main thread;
/// every request is handled on a background queue and hops onto the main thread only
/// for the moments it touches VPNManager / ConnectionStore.
final class MCPServer: ObservableObject {
    static let shared = MCPServer()
    /// The versions that start with `initialize`; the newest is what an unknown one gets.
    static let protocolVersion = "2025-11-25"
    static let supportedVersions: Set<String> = ["2024-11-05", "2025-03-26", "2025-06-18", protocolVersion]
    /// The version without a handshake: every request names its version and its sender in `_meta`.
    static let modernVersion = "2026-07-28"
    static var allVersions: [String] { [modernVersion] + supportedVersions.sorted(by: >) }
    private static let meta = "io.modelcontextprotocol/"
    private static var serverInfo: [String: Any] { ["name": "fivet", "title": "FiveT VPN", "version": MCPPaths.appVersion] }

    @Published private(set) var isListening = false
    @Published private(set) var clientCount = 0

    private var listenFD: Int32 = -1
    /// Woken when someone connects, so the server costs nothing while nobody does.
    private var acceptSource: DispatchSourceRead?
    /// Bumped by every start() and stop(); a wake-up of the accept source acts only while it still
    /// holds the current value, so an off/on cannot leave the old one taking connections.
    private var generation = 0
    private let lock = NSLock()
    private var clients: [Int32: MCPClientSession] = [:]
    /// When acceptPending last logged an accept error (the accept queue only).
    private var acceptErrorLogged = Date.distantPast

    /// Which file is at the socket's path. Another copy of FiveT can put its own there (2026-12-27: an old build did, and
    /// the command line was dead for 15 hours), so the path alone does not say whose it is.
    private struct FileID: Equatable {
        let dev: dev_t, ino: ino_t
        init?(_ path: String) {
            var st = stat()
            guard lstat(path, &st) == 0 else { return nil }
            dev = st.st_dev; ino = st.st_ino
        }
    }
    private var ownFile: FileID?
    private var ownsPath: Bool { ownFile != nil && FileID(MCPPaths.socketPath) == ownFile }
    private var started = false
    /// Tells when a file in the socket's folder is made or removed, so a lost socket costs no timer.
    private var folderSource: DispatchSourceFileSystemObject?
    /// The next look when no change in the folder will tell: the socket could not be made, or another copy has the path.
    private var nextLook: DispatchWorkItem?
    private var failures = 0
    private var recheckPending = false
    /// Only the installed app takes the path from a copy that answers there; every other copy waits until it is free.
    var isInstalledApp = Bundle.main.bundlePath == "/Applications/FiveT.app"
    /// When the socket was made again, at most `maxRetakes` an hour: two copies must not take it from each other forever.
    var retakes: [Date] = []
    static let maxRetakes = 10

    private init() {}

    func start() {
        guard !started else { return }
        let path = MCPPaths.socketPath
        guard MCPPaths.address(for: path) != nil else {
            Log.shared.write("[mcp] cannot listen: socket path is too long (\(path))", level: .error)
            return
        }
        started = true
        watchFolder((path as NSString).deletingLastPathComponent)
        if othersAnswer(path) {
            Log.shared.write("[mcp] not listening: another FiveT answers on \(path)")
            look(after: 300)
        } else if !listen(at: path) {
            lookAfterFailure()
        }
    }

    private func look(after seconds: Double) {
        nextLook?.cancel()
        let item = DispatchWorkItem { [weak self] in self?.nextLook = nil; self?.recheckSoon() }
        nextLook = item
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: item)
    }

    /// After 30 s, then twice as long each time, at most an hour.
    private func lookAfterFailure() {
        look(after: min(30 * pow(2, Double(failures)), 3600))
        failures += 1
    }

    private func othersAnswer(_ path: String) -> Bool {
        guard !isInstalledApp else { return false }
        let fd = MCPSocket.connect(to: path)
        if fd >= 0 { close(fd) }
        return fd >= 0
    }

    private func watchFolder(_ folder: String) {
        folderSource?.cancel()
        folderSource = nil
        let fd = open(folder, O_EVTONLY)
        guard fd >= 0 else { return }
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .delete, .rename], queue: .main)
        source.setEventHandler { [weak self] in self?.recheckSoon() }
        source.setCancelHandler { close(fd) }
        folderSource = source
        source.resume()
    }

    /// Looks again after a second: a copy that starts removes the file first and makes its own right after.
    private func recheckSoon() {
        guard started, !recheckPending, !ownsPath else { return }
        recheckPending = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [self] in
            recheckPending = false
            if started, !ownsPath { retake() }
        }
    }

    private func retake() {
        let path = MCPPaths.socketPath
        let why = FileID(path) == nil ? "gone" : "other"
        let wasListening = isListening
        closeListener()   // the assistants already connected stay: only the way in is new
        watchFolder((path as NSString).deletingLastPathComponent)   // the folder itself can be a new one
        if othersAnswer(path) { look(after: 300); return }
        retakes.removeAll { -$0.timeIntervalSinceNow > 3600 }
        // A free path is always taken: the limit is for a copy that keeps taking it.
        guard why == "gone" || retakes.count < Self.maxRetakes else {
            look(after: 3601)
            guard wasListening else { return }   // said once, not at every change in the folder
            Log.shared.write("[mcp] another copy keeps taking \(path): left to it for an hour, no assistant or command line reaches this one", level: .error)
            Diag.event("mcp.socket", ["why": why, "back": false])
            return
        }
        if why == "other" { retakes.append(Date()) }
        let back = listen(at: path)
        if !back { lookAfterFailure() }
        Log.shared.write("[mcp] the socket was \(why == "gone" ? "removed" : "replaced by another copy's"), \(back ? "listening again" : "could not listen again")")
        Diag.event("mcp.socket", ["why": why, "back": back])
    }

    @discardableResult
    private func listen(at path: String) -> Bool {
        guard var addr = MCPPaths.address(for: path) else { return false }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            Log.shared.write("[mcp] socket() failed: \(String(cString: strerror(errno)))", level: .error)
            return false
        }
        unlink(path)   // a stale file from an earlier crash would make bind() fail
        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) }
        }
        guard bound == 0 else {
            Log.shared.write("[mcp] bind() failed: \(String(cString: strerror(errno)))", level: .error)
            close(fd)
            return false
        }
        chmod(path, 0o600)
        ownFile = FileID(path)
        guard Darwin.listen(fd, 8) == 0 else {
            Log.shared.write("[mcp] listen() failed: \(String(cString: strerror(errno)))", level: .error)
            close(fd)
            unlink(path)
            return false
        }
        listenFD = fd
        failures = 0
        nextLook?.cancel()
        nextLook = nil
        lock.lock(); generation += 1; let gen = generation; lock.unlock()
        isListening = true
        Log.shared.write("[mcp] listening on \(path)")
        // Woken by a connection, not by a timer: the thread this replaces polled every 500 ms for as
        // long as FiveT ran. The socket is non-blocking so one wake-up takes every connection that
        // waits (accept answers EAGAIN after the last one).
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        // User-initiated: the client threads started from this queue take its priority, as they did from
        // the accept thread this replaces, so an assistant's request is not served at a background priority.
        let source = DispatchSource.makeReadSource(fileDescriptor: fd,
                                                   queue: DispatchQueue(label: "fivet.mcp.accept", qos: .userInitiated))
        source.setEventHandler { [weak self, weak source] in
            guard let source else { return }
            self?.acceptPending(fd, gen, source)
        }
        source.setCancelHandler { close(fd) }
        acceptSource = source
        source.resume()
        return true
    }

    func stop() {
        guard started else { return }
        started = false
        Log.shared.write("[mcp] stopping")
        folderSource?.cancel()
        folderSource = nil
        nextLook?.cancel()
        nextLook = nil
        failures = 0
        closeListener()
        lock.lock(); let open = Array(clients.keys); lock.unlock()
        // shutdown() wakes each client thread out of read(); the thread closes its own fd.
        for fd in open { shutdown(fd, SHUT_RDWR) }
    }

    /// Stops taking connections, and removes the socket file only when it is this copy's.
    private func closeListener() {
        lock.lock(); generation += 1; lock.unlock()
        if ownsPath { unlink(MCPPaths.socketPath) }
        ownFile = nil
        acceptSource?.cancel()   // its cancel handler closes the listening socket
        acceptSource = nil
        listenFD = -1
        isListening = false
    }

    private func isCurrent(_ gen: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return generation == gen
    }

    private func acceptPending(_ fd: Int32, _ gen: Int, _ source: DispatchSourceRead) {
        while isCurrent(gen) {
            let c = accept(fd, nil, nil)
            if c < 0 {
                switch errno {
                case EINTR, ECONNABORTED: continue   // the caller hung up before we got to it
                case EAGAIN: return                  // the last one is taken
                default:
                    // The source fires again for as long as a connection waits, so an error that does not
                    // go away at once (out of descriptors) would spin a core: pause it for a moment. Said
                    // once in a while, not four times a second for as long as it lasts.
                    let now = Date()
                    if now.timeIntervalSince(acceptErrorLogged) > 30 {
                        acceptErrorLogged = now
                        Log.shared.write("[mcp] accept() failed, pausing 250 ms at a time: \(String(cString: strerror(errno)))", level: .error)
                    }
                    source.suspend()
                    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.25) { source.resume() }
                    return
                }
            }
            // stop() came in between the check above and the accept: nobody is left to serve this one.
            guard isCurrent(gen) else { close(c); return }
            // macOS gives an accepted socket the listening socket's O_NONBLOCK; a client thread reads blocking.
            _ = fcntl(c, F_SETFL, fcntl(c, F_GETFL) & ~O_NONBLOCK)
            var one: Int32 = 1
            setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            let session = MCPClientSession(fd: c)
            register(session)
            let t = Thread { [weak self] in self?.serve(session) }
            t.name = "fivet.mcp.client"
            t.start()
        }
    }

    private func register(_ s: MCPClientSession) {
        lock.lock(); clients[s.fd] = s; let n = clients.count; lock.unlock()
        DispatchQueue.main.async { self.clientCount = n }
        Log.shared.write("[mcp] assistant connected (\(n) total)", level: .debug)
    }

    private func unregister(_ s: MCPClientSession) {
        lock.lock(); clients[s.fd] = nil; let n = clients.count; lock.unlock()
        DispatchQueue.main.async { self.clientCount = n }
        Log.shared.write("[mcp] \(s.clientName) disconnected (\(n) left)", level: .debug)
    }

    func serve(_ session: MCPClientSession) {
        var reader = LineReader(fd: session.fd)
        while let line = reader.nextLine() {
            handle(line: line, session: session)
        }
        unregister(session)
        session.writer.close()
    }

    private func handle(line: Data, session: MCPClientSession) {
        if line.allSatisfy({ $0 == 0x20 || $0 == 0x09 || $0 == 0x0D }) { return }
        guard let obj = try? JSONSerialization.jsonObject(with: line) else {
            session.send(errorReply(id: NSNull(), RPCError(-32700, "Parse error")))
            return
        }
        if let batch = obj as? [[String: Any]] {
            for m in batch { dispatch(m, session) }
        } else if let msg = obj as? [String: Any] {
            dispatch(msg, session)
        } else {
            session.send(errorReply(id: NSNull(), RPCError(-32600, "Invalid request")))
        }
    }

    private func dispatch(_ msg: [String: Any], _ session: MCPClientSession) {
        let id = msg["id"]
        let isNotification = id == nil || id is NSNull
        guard let method = msg["method"] as? String else {
            // Either a response to a request we never sent, or junk. Nothing to answer.
            return
        }
        let params = msg["params"] as? [String: Any] ?? [:]
        if isNotification {
            if method == "notifications/initialized" { Log.shared.write("[mcp] \(session.clientName) ready", level: .debug) }
            if method == "notifications/cancelled", let asked = params["requestId"] as? AnyHashable { session.cancel(asked) }
            return
        }
        let key = (id as? AnyHashable) ?? AnyHashable(""), call = session.begin(key)
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            let reply: [String: Any]
            do {
                let result = try handle(method: method, params: params, session: session)
                reply = ["jsonrpc": "2.0", "id": id!, "result": result]
            } catch let e as RPCError {
                reply = errorReply(id: id!, e)
            } catch {
                reply = errorReply(id: id!, RPCError(-32603, "\(error)"))
            }
            if session.finish(key, call) { session.send(reply) }
        }
    }

    private func errorReply(id: Any, _ e: RPCError) -> [String: Any] {
        var error: [String: Any] = ["code": e.code, "message": e.message]
        error["data"] = e.data
        return ["jsonrpc": "2.0", "id": id, "error": error]
    }

    static let instructions = """
        FiveT is a macOS menu bar app that manages FortiGate SSL-VPN (via openfortivpn), OpenVPN, WireGuard, V2Ray and Outline connections. \
        Use list_connections to see the saved connections and get_status for the current state, including \
        the tunnel interface, the DNS servers and routes the gateway pushed. connect starts a tunnel and by \
        default waits until it is up or has failed (about 1 s when the gateway answers; up to timeout_seconds); \
        it is idempotent. One VPN (OpenVPN, WireGuard, V2Ray, Outline) is up at a time, next to Forti connections: connect \
        disconnects the VPN that is up first, the same as clicking another VPN in the menu, and leaves Forti \
        connections alone. disconnect stops it, with or without a name. \
        NetBird (the mesh VPN app, when installed) is reached by the name "NetBird" in connect and disconnect \
        (FiveT types its SSO login when needed; it runs next to the other VPNs); get_status and \
        list_connections show it under "netbird". \
        get_status reports the most recent tunnel at the top level and every tunnel under "sessions". \
        With the kill switch on (Settings → General), a WireGuard, V2Ray, Outline or full-tunnel OpenVPN connection that \
        drops leaves the Mac's internet blocked until it is back or disconnect is called: get_status then has \
        "kill_switch_blocking": true, and that, not the network, is why nothing is reachable. \
        DNS caveat: macOS installs the gateway's DNS as a resolver scoped to the tunnel interface. When another \
        VPN owns the default route, normal apps (curl, Python, browsers) do not use it and internal host names \
        fail to resolve while `nslookup` against the pushed DNS server works. The fix is split DNS: FiveT writes \
        /etc/resolver/<domain> while connected for the DNS suffixes the gateway pushes and for the domains \
        listed under the connection's "DNS domains" (Settings → Connections); add internal domains the \
        gateway does not push. Use resolve and check_reachability to diagnose "VPN up but \
        host unreachable" in one call; they report both the tunnel DNS and the system resolver. \
        fetch_direct loads one web address over the Mac's Wi-Fi or Ethernet, around the VPN, without turning \
        the VPN off: only that one request skips it, so use it to test a site directly while every other app \
        stays on the VPN. \
        get_log returns event lines (info and errors) by default; ask for level "debug" for openfortivpn chatter. \
        get_settings and set_settings read and change the switches (kill switch, Anti Ban, Block Ads and Trackers, Bypass Iranian Websites, Open Some Filtered Sites Directly, Detailed log, which VPNs take part in Smart Connect); set_network_rule says what FiveT does by itself on a network; get_data_usage tells how much data each VPN carried; unblock_internet lifts a kill switch block; export_settings and import_settings write and read a .fivet backup file (all connections and settings). These protect the user's privacy: change only what they asked for. Lowering protection (kill switch off, Anti Ban off, Block Ads and Trackers off, Bypass Iranian Websites on, Open Some Filtered Sites Directly on, unblock_internet) makes FiveT ask the user in a dialog on the Mac; if they decline, nothing changes.
        smart_connect picks the best VPN for what the user wants to do (calls, gaming, YouTube, streaming, download, upload, chatbots, developer work, office work, social apps, or any sites they name) by testing every VPN switched on in Smart Connect, and connects it; connect=false only ranks them. It also brings up the Forti connections and NetBird switched on under "Company" (never tested or used for the internet).
        Passwords and one-time-code secrets are never returned in a reply: the backup file holds them, encrypted so only FiveT can read it, so export_settings and import_settings always ask the user in a dialog on the Mac first.
        Side lines are for a script that has to leave through several servers at once while the Mac stays as it is: list_servers shows the servers of one V2Ray or Outline connection, open_side_lines opens a local HTTP proxy through each (up to \(SideLines.most) at once), list_side_lines tells which still answer, close_side_lines ends them. They never change the Mac's VPN, routes or DNS and ask nothing. Close them when the job is done.
        """

    private func handle(method: String, params: [String: Any], session: MCPClientSession) throws -> [String: Any] {
        let meta = params["_meta"] as? [String: Any] ?? [:]
        guard let named = meta[Self.meta + "protocolVersion"] else {
            if method == "server/discover" { throw RPCError(-32602, "'_meta' must name the protocol version (\(Self.meta)protocolVersion)") }
            return try answer(method, params, session, client: session.clientName)
        }
        guard let version = named as? String else { throw RPCError(-32602, "\(Self.meta)protocolVersion must be a text") }
        if Self.supportedVersions.contains(version) { return try answer(method, params, session, client: session.clientName) }
        guard version == Self.modernVersion else {
            throw RPCError(-32022, "Unsupported protocol version", data: ["supported": Self.allVersions, "requested": version])
        }
        guard meta[Self.meta + "clientCapabilities"] is [String: Any] else { throw RPCError(-32602, "'_meta' must have \(Self.meta)clientCapabilities") }
        let info = meta[Self.meta + "clientInfo"] as? [String: Any]
        let client = [info?["name"], info?["version"]].compactMap { $0 as? String }.joined(separator: " ")
        var reply: [String: Any]
        switch method {
        case "initialize", "ping": throw RPCError(-32601, "Method not found: \(method)")   // gone in this version
        case "server/discover":
            Log.shared.write("[mcp] discover from \(client) (protocol \(version))", level: .debug)
            reply = ["supportedVersions": Self.allVersions, "capabilities": ["tools": [:] as [String: Any]], "instructions": Self.instructions]
        default: reply = try answer(method, params, session, client: client.isEmpty ? "assistant" : client)
        }
        reply["resultType"] = "complete"
        reply["_meta"] = [Self.meta + "serverInfo": Self.serverInfo]
        // Five minutes: an update of FiveT may bring other tools, and nothing tells this client.
        if method == "server/discover" || method == "tools/list" { reply["ttlMs"] = 300_000; reply["cacheScope"] = "public" }
        return reply
    }

    private func answer(_ method: String, _ params: [String: Any], _ session: MCPClientSession, client: String) throws -> [String: Any] {
        switch method {
        case "initialize":
            let requested = params["protocolVersion"] as? String ?? Self.protocolVersion
            let version = Self.supportedVersions.contains(requested) ? requested : Self.protocolVersion
            if let info = params["clientInfo"] as? [String: Any], let name = info["name"] as? String {
                let v = (info["version"] as? String).map { " \($0)" } ?? ""
                session.clientName = name + v
            }
            Log.shared.write("[mcp] initialize from \(session.clientName) (protocol \(requested) → \(version))", level: .debug)
            return [
                "protocolVersion": version,
                "capabilities": ["tools": ["listChanged": true]],
                "serverInfo": Self.serverInfo,
                "instructions": Self.instructions,
            ]
        case "ping":
            return [:]
        case "tools/list":
            return ["tools": MCPTools.definitions]
        case "tools/call":
            guard let name = params["name"] as? String else { throw RPCError(-32602, "Missing tool name") }
            let args = params["arguments"] as? [String: Any] ?? [:]
            let shown = args.map { "\($0.key)=\($0.value)" }.sorted().joined(separator: " ").split(whereSeparator: \.isWhitespace).joined(separator: " ")
            Log.shared.write("[mcp] \(client) → \(name) \(shown)")
            // A wrong argument goes back as the tool's own answer: assistants read that and try again, a protocol error they do not.
            do { return try MCPTools.call(name, args) }
            catch let e as RPCError where e.code == -32602 && MCPTools.definitions.contains(where: { $0["name"] as? String == name }) {
                return MCPTools.result(["message": e.message], isError: true)
            }
        default:
            throw RPCError(-32601, "Method not found: \(method)")
        }
    }
}

// MARK: - Tools

/// What an assistant may do. Read-only tools never block; connect/disconnect wait for the
/// tunnel to settle so the assistant gets a real outcome instead of "started".
enum MCPTools {
    static let definitions: [[String: Any]] = [
        tool("get_status",
             "Current VPN state (disconnected / connecting / connected / disconnecting), which connection, uptime, progress detail, last error, and once connected the network facts: interface, tunnel IP, DNS servers, search domains, routes pushed by the gateway, the Mac's own interface and address the tunnel runs over (outer_interface / outer_ip; when that address disappears, e.g. on a move to another Wi-Fi network, FiveT reconnects the tunnel), and split-DNS state. The top level describes one tunnel (one that is changing state first, else the most recently connected); \"sessions\" lists every tunnel the same way and \"active_connections\" their names. \"kill_switch_blocking\" is true while the kill switch blocks the Mac's internet because a VPN dropped. \"netbird\" is NetBird's state when its app is installed.",
             properties: ["exit_ip": ["type": "boolean", "default": false, "description": "true also asks checkip.amazonaws.com twice (an outside request: that service sees the Mac's address): the normal way (\"exit_ip.vpn\", the address through the VPN) and over Wi-Fi/Ethernet around the VPN (\"exit_ip.direct\")."]],
             readOnly: true),
        tool("list_connections",
             "The saved VPN connections: name, gateway, username, one-time-code mode, split-DNS domains, last successful connect time, last error, and each one's state (one Forti connection and one VPN can be connected together; two VPNs cannot). \"netbird\" describes NetBird when its app is installed (connect it with the name \"NetBird\"). Never includes passwords.",
             readOnly: true),
        tool("connect",
             "Connect to a saved VPN connection by name, or to NetBird with the name \"NetBird\" (when its app is installed; FiveT types its SSO login if needed, and other VPNs stay up). One VPN (OpenVPN, WireGuard, V2Ray, Outline) is up at a time: another VPN that is up is disconnected first; Forti connections are not touched. Idempotent: if that connection is already up it returns outcome \"already_connected\" with the uptime and does not reconnect. By default waits until the tunnel is up or the attempt failed and returns the resulting status with network facts. After failed logins to a gateway FiveT stops (one more failure gets the Mac's internet address banned there): it then returns outcome \"login_limit_reached\" without logging in. Never retry that; the user decides, in FiveT's menu.",
             properties: [
                "name": ["type": "string", "description": "Connection name as shown by list_connections (case-insensitive; the id also works)."],
                "timeout_seconds": ["type": "integer", "minimum": 5, "maximum": 300, "default": 60, "description": "How long to wait for the tunnel before returning outcome \"still_connecting\"."],
                "wait": ["type": "boolean", "default": true, "description": "false returns immediately with outcome \"started\"; poll get_status afterwards."],
             ],
             required: ["name"]),
        tool("smart_connect",
             "Finds the best VPN for a job and, unless connect is false, connects it. Give the user's goal in \"goal\": call (Zoom, Meet, Teams, WhatsApp calls: steady line, upload), gaming (steady, low delay), video (YouTube), streaming (Netflix, Disney+, Spotify, Twitch), download (big files, updates), upload (backups, sending files), chatbot (ChatGPT, Claude, Gemini and their APIs), dev (GitHub, npm, PyPI, Docker), work (Google Drive, Office, Slack, email), social (Telegram, Instagram, X, WhatsApp, Facebook), or general (the best all-round VPN). Any word the user used works (\"youtube\", \"torrent\", \"chatgpt\"); for something else (\"netflix\", a bank's site) add the host names in \"sites\" and they must open through the VPN. FiveT tests every VPN switched on in Settings → VPN → Smart Connect (My VPNs, Windscribe, Express; never Forti) without changing the Mac's connection: do the goal's sites open, how fast does a page answer, the download (and for upload the upload) speed. It then connects the best one, or keeps the one that is up unless another is clearly better; one VPN at a time, so the VPN that was up is disconnected. connect=false only ranks them and changes nothing: use it for \"which VPN is best for X?\". Takes about 20-60 s. Returns the outcome (connected, kept, ranked, failed, stopped), the best VPN and a ranking with each VPN's score, page time, speeds, blocked sites and failure. OpenVPN VPNs, Windscribe and Express cannot be tested without connecting: they use their last measurement or scan, marked in \"note\".",
             properties: [
                "goal": ["type": "string", "description": "call, gaming, video, streaming, download, upload, chatbot, dev, work, social or general; or the user's own words, e.g. \"youtube\", \"best for uploading backups\", \"chatgpt\". Omit with \"sites\" to test only those sites."],
                "sites": ["type": "array", "items": ["type": "string"], "maxItems": 10, "description": "Extra host names that must open through the VPN, e.g. [\"netflix.com\"]. No scheme or path."],
                "connect": ["type": "boolean", "default": true, "description": "false: rank only, connect nothing."],
                "timeout_seconds": ["type": "integer", "minimum": 30, "maximum": 600, "default": 180, "description": "How long to wait before returning outcome \"still_running\" (the run goes on; call get_status)."],
             ]),
        tool("disconnect",
             "Disconnect the VPN connection (by name, or without a name whatever is up; NetBird only by the name \"NetBird\"). Also stops a reconnect loop and lifts a kill switch block. Waits until the tunnel is down and returns the resulting status. Safe to call when nothing is connected.",
             properties: [
                "name": ["type": "string", "description": "Connection name as shown by list_connections (case-insensitive; the id also works). Omit to disconnect all."],
             ]),
        tool("get_data_usage",
             "How much data each VPN carried, by day, newest day first, and the total: downloaded and uploaded megabytes. Only totals: FiveT keeps no sites and no times. Its \"note\" says what is not counted. Use it for \"which VPN uses the most?\" or \"how much did I use this week?\".",
             properties: ["days": ["type": "integer", "minimum": 1, "maximum": DataUse.keepDays, "default": 7, "description": "How many days back, today included."]],
             readOnly: true),
        tool("get_settings",
             "FiveT's switches as they are now: kill_switch, anti_ban_claude and anti_ban_chatgpt (Anti Ban: Claude and Claude Code / ChatGPT and Codex reach the internet only through a VPN), block_ads_and_trackers, bypass_iranian_websites, open_filtered_sites_directly (YouTube, Facebook, Reddit and a few more go out without the VPN, so they see the Mac's own address), detailed_log (switches itself off after a day), smart_connect_vpns (which VPNs, and which company connections, take part in Smart Connect and failover), share_vpn (\"off\", \"on\" or what it waits for: other devices on the Wi-Fi use this Mac's VPN; only the user switches it, in Settings → Sharing), failover (always true: a VPN that stays down hands over to the next VPN switched on in Smart Connect), auto_reconnect and watchdog (always true: a VPN that drops or stops answering is reconnected), show_name_in_menu_bar. Also \"network\" (the network the Mac is on, by name) and \"network_rules\" (what FiveT does by itself when the Mac comes to a network; change them with set_network_rule).",
             readOnly: true),
        tool("set_network_rule",
             "What FiveT does by itself when the Mac comes to a network (Wi-Fi or Ethernet): \"at the office no VPN\", \"at home Smart Connect\", \"in the cafe connect Germany\". One rule for each network; it is followed at each arrival, not now, and what the user does by hand afterwards stays. smart_connect: finds and connects the best VPN when none is up. connect: that connection (\"vpn\"). vpn_off: disconnects the internet VPN (Forti stays); only for the network the Mac is on now, and FiveT asks the user first. none: removes the rule. FiveT shows rules nowhere, so tell the user what you set. get_settings lists them.",
             properties: [
                "action": ["type": "string", "enum": ["smart_connect", "connect", "vpn_off", "none"]],
                "vpn": ["type": "string", "description": "With action connect: the connection's name as shown by list_connections."],
                "network": ["type": "string", "description": "The network's name as get_settings shows it. Omit for the network the Mac is on now."],
                "network_name": ["type": "string", "description": "Gives this network a name the user knows, e.g. \"Office\" (macOS often hides the Wi-Fi name, it is then called \"Network 192.168.1.1\")."],
             ],
             required: ["action"]),
        tool("set_settings",
             "Change the switches get_settings lists: only the ones given. These protect the user's privacy (the kill switch, Anti Ban), so change only what the user asked for, and say what you changed. Passwords, certificate trust, connections and updates are not available here: the user does those in FiveT. Turning protection on needs nothing; lowering it (kill_switch off, anti_ban_claude or anti_ban_chatgpt off, block_ads_and_trackers off, bypass_iranian_websites on, open_filtered_sites_directly on) makes FiveT ask the user in a dialog on the Mac, and nothing changes unless they allow it.",
             properties: [
                "kill_switch": ["type": "boolean"], "anti_ban_claude": ["type": "boolean"], "anti_ban_chatgpt": ["type": "boolean"], "bypass_iranian_websites": ["type": "boolean"],
                "block_ads_and_trackers": ["type": "boolean", "description": "In WireGuard, V2Ray and Outline connections; applies at the next connect."],
                "open_filtered_sites_directly": ["type": "boolean", "description": "In WireGuard, V2Ray and Outline connections; applies at the next connect."],
                "detailed_log": ["type": "boolean", "description": "More lines in the log, for finding a fault; applies at the next connect."],
                "smart_connect_vpns": ["type": "object", "additionalProperties": ["type": "boolean"], "description": "Which VPNs take part in Smart Connect and failover, by name as get_settings lists them: {\"Germany\": false} takes one out, the others stay as they are. It disconnects nothing."],
                "bypass_domains": ["type": "array", "items": ["type": "string"], "description": "Domains (and their subdomains) that skip the VPN server like .ir names (WireGuard, V2Ray, Outline), e.g. [\"example.com\"]. Replaces the whole list; applies at the next connect."],
                "direct_proxy_minutes": ["type": "integer", "minimum": 1, "maximum": 240, "description": "With direct_proxy true: switch the proxy off by itself after this many minutes (also after FiveT restarts), so a crashed test cannot leave it open. Always give it."],
                "direct_proxy": ["type": "boolean", "description": "Run a local SOCKS5 proxy on 127.0.0.1:1090 whose connections always leave over Wi-Fi/Ethernet, around the VPN (for Lighthouse: --chrome-flags=\"--proxy-server=socks5://127.0.0.1:1090\")."],
                "show_name_in_menu_bar": ["type": "boolean"],
             ], destructive: true),
        tool("unblock_internet",
             "Lifts the kill switch block that is holding the Mac's internet shut because a VPN dropped (the same as Unblock Internet in FiveT's menu). Without a VPN the Mac's traffic then goes out unprotected, so use it only when the user asks. FiveT asks the user in a dialog on the Mac first, and nothing is lifted unless they allow it.",
             properties: [:], destructive: true),
        tool("export_settings",
             "Writes every connection, setting, SSO code, the NetBird login, network names, Smart Connect results and Max scans to a .fivet backup file at the given path (the same as Settings → General → Export Settings). The file is encrypted: only FiveT can read it. It holds the connections' passwords and one-time-code secrets, so FiveT always asks the user in a dialog on the Mac first and nothing is written unless they allow it. Never read the file's contents unless the user asked you to. Refuses a path that already exists.",
             properties: [
                "path": ["type": "string", "description": "Full path of the file to create, ending in .fivet, in a folder that exists. Omit it for the default: ~/Desktop/YYYY-MM-DD_FiveT-backup.fivet (today's date, then the backup name)."],
             ], destructive: true),
        tool("import_settings",
             "Reads a .fivet backup file (the same as Settings → General → Import Settings): its settings replace this Mac's and its connections are added; one with the same id as a saved connection replaces it. That can switch protection off and add connections that send traffic elsewhere, so FiveT always asks the user in a dialog on the Mac first and nothing changes unless they allow it. Returns how many connections were added and replaced.",
             properties: [
                "path": ["type": "string", "description": "Full path of a .fivet file exported from FiveT."],
             ],
             required: ["path"], destructive: true),
        tool("get_log",
             "Recent lines of FiveT's log: connect/disconnect events, authentication, tunnel up, DNS and routes, errors, MCP calls. Default level \"info\" hides openfortivpn's DEBUG chatter; packet traces are never stored unless enabled in Settings.",
             properties: [
                "lines": ["type": "integer", "minimum": 1, "maximum": 1000, "default": 60, "description": "How many trailing lines to return (after filtering)."],
                "level": ["type": "string", "enum": ["error", "info", "debug"], "default": "info", "description": "Minimum level: error = failures only; info = events; debug = everything."],
                "connection": ["type": "string", "description": "Only lines tagged with this connection name."],
                "since": ["type": "string", "description": "Only lines at or after this time (ISO 8601, e.g. 2026-09-05T19:25:00Z, or \"2026-09-05 19:25:00\" local time)."],
                "grep": ["type": "string", "description": "Only lines containing this text (case-insensitive)."],
             ],
             readOnly: true),
        tool("get_diagnostics",
             "Full diagnostics text: setup checks (openfortivpn, helper, split-DNS helper), app version, status, network facts, connections without secrets, and the recent event log.",
             readOnly: true),
        tool("resolve",
             "Resolve a host name two ways: directly against the tunnel's DNS servers (what nslookup does) and through the system resolver (what curl, Python and apps use). Different answers mean split DNS is needed for that domain.",
             properties: ["host": ["type": "string", "description": "Host name, e.g. wiki.corp.example."]],
             required: ["host"],
             readOnly: true),
        tool("check_reachability",
             "One-call diagnosis of \"VPN up but host unreachable\": resolves the host via tunnel DNS and system DNS, checks whether the address is covered by a pushed route, then tries a TCP connect to host:port (3 s timeout) and returns a plain-language diagnosis.",
             properties: [
                "host": ["type": "string", "description": "Host name or IP address."],
                "port": ["type": "integer", "minimum": 1, "maximum": 65535, "default": 443],
             ],
             required: ["host"],
             readOnly: true),
        tool("fetch_direct",
             "Load one web address around the VPN, over the Mac's Wi-Fi or Ethernet, without turning the VPN off: only this one request skips the VPN, the rest of the Mac stays on it. Returns the HTTP status, the address connected to, timings, the response headers and the redirect target, so you can test a site directly (is it the site or the VPN?). Redirects are not followed. The host name is looked up through the router's DNS when it answers, else through the Mac's normal DNS (\"dns\" says which).",
             properties: [
                "url": ["type": "string", "description": "http or https address, e.g. https://example.com/health. A bare host name means https."],
                "timeout_seconds": ["type": "integer", "minimum": 1, "maximum": 60, "default": 15],
                "include_body_bytes": ["type": "integer", "minimum": 0, "maximum": 8192, "default": 0, "description": "Return the first this-many bytes of the response body as \"body\" (text; e.g. an IP-echo page shows which address the site sees)."],
             ],
             required: ["url"],
             readOnly: true),
    ] + sideLineTools

    static func tool(_ name: String, _ description: String,
                             properties: [String: Any] = [:], required: [String] = [],
                             readOnly: Bool = false, destructive: Bool = false, idempotent: Bool = true) -> [String: Any] {
        var schema: [String: Any] = ["type": "object", "properties": properties, "additionalProperties": false]
        if !required.isEmpty { schema["required"] = required }
        let annotations: [String: Any] = readOnly
            ? ["readOnlyHint": true, "openWorldHint": false]
            : ["readOnlyHint": false, "destructiveHint": destructive, "idempotentHint": idempotent, "openWorldHint": false]
        return ["name": name, "description": description, "inputSchema": schema, "annotations": annotations]
    }

    static func call(_ name: String, _ args: [String: Any]) throws -> [String: Any] {
        switch name {
        case "get_status":
            var d = withSessions(statusDict(currentStatus()))
            if let n = netbirdNow() { d["netbird"] = n }
            if args["exit_ip"] as? Bool == true { d["exit_ip"] = NetTools.exitIPs(killSwitchBlocking: onMain { VPNManager.shared.killSwitchActive }) }
            return result(d)

        case "list_connections":
            let (conns, states, up, failed) = onMain {
                (ConnectionStore.shared.connections,
                 ConnectionStore.shared.connections.map { VPNManager.shared.status(for: $0.id) },
                 VPNManager.shared.connected.compactMap(\.connectionName),
                 ConnectionStore.shared.connections.map { LoginGuard.shared.count(for: $0.loginGuardKey) })
            }
            var d: [String: Any] = ["connections": conns.indices.map { summary(conns[$0], states[$0], failedLogins: failed[$0]) },
                                    "active": up.last ?? NSNull(), "active_connections": up]
            if let n = netbirdNow() { d["netbird"] = n }
            return result(d)

        case "connect":
            guard let raw = args["name"] as? String, !raw.trimmed.isEmpty else {
                throw RPCError(-32602, "'name' is required")
            }
            let timeout = Double(min(max(intArg(args["timeout_seconds"]) ?? 60, 5), 300))
            let wait = (args["wait"] as? Bool) ?? true
            let conns = onMain { ConnectionStore.shared.connections }
            if resolve(raw, in: conns) == nil, isNetBird(raw) {
                return netbirdConnect(wait: wait, timeout: args["timeout_seconds"] == nil ? 120 : timeout)
            }
            guard let c = resolve(raw, in: conns) else {
                let names = conns.map { "'\($0.name)'" }.joined(separator: ", ")
                return result(["outcome": "unknown_connection", "message": "No connection called '\(raw)'. Saved connections: \(names)."], isError: true)
            }
            let before = status(for: c.id)
            if let before, before.phase == .connected {
                var d = withSessions(statusDict(before)); d["outcome"] = "already_connected"
                d["message"] = "\(c.name) has been connected for \(VPNStatus.durationText(before.uptimeSeconds ?? 0))."
                return result(d)
            }
            if let before, before.phase == .connecting && !wait {
                var d = withSessions(statusDict(before)); d["outcome"] = "started"; d["message"] = "\(c.name) is already connecting."
                return result(d)
            }
            let others = c.isOtherVPN ? onMain { VPNManager.shared.connected.filter { $0.connectionID != c.id && ConnectionStore.shared.connection(id: $0.connectionID ?? UUID())?.isOtherVPN == true }.compactMap(\.connectionName) } : []
            onMain { VPNManager.shared.connect(c) }
            if !wait {
                var d = withSessions(statusDict(status(for: c.id) ?? currentStatus())); d["outcome"] = "started"
                d["message"] = "Connecting to \(c.name); poll get_status."
                return result(d)
            }
            // Watch this connection's own tunnel (the one that was up is on its way down).
            let st = waitSession(id: c.id, timeout: timeout) { $0 == nil || $0?.phase == .connected }
            if let st, st.phase == .connected {
                var d = withSessions(statusDict(st))
                d["outcome"] = "connected"
                if !others.isEmpty { d["message"] = "\(c.name) is up; \(others.joined(separator: ", ")) was disconnected (one VPN at a time)." }
                return result(d)
            }
            guard let st else {
                var d = withSessions(statusDict(currentStatus()))
                // This connection's own error (another tunnel starting would have cleared the global one).
                let after = onMain { ConnectionStore.shared.connection(id: c.id) }
                if onMain({ LoginGuard.shared.isLimited(c.loginGuardKey) }) {
                    // Retrying is exactly what must not happen: one more failure bans the address.
                    d["outcome"] = "login_limit_reached"
                    d["message"] = (after?.lastError ?? "The last logins to \(c.name)'s gateway failed.")
                        + " Do not retry and do not loop: only the user can decide to log in again, by clicking \(c.name) in FiveT's menu (FiveT asks them first)."
                } else if after?.hasPendingReview == true {
                    // Only the user can answer this, in FiveT's menu; retrying cannot.
                    d["outcome"] = "certificate_review_needed"
                    d["message"] = (after?.lastError ?? "\(c.name)'s gateway showed a certificate FiveT does not trust.")
                        + " Ask the user to choose Review New Certificate… in FiveT's menu; no tool can trust a certificate."
                } else {
                    d["outcome"] = "failed"
                    d["message"] = after?.lastError ?? onMain { VPNManager.shared.lastError } ?? "\(c.name) did not connect."
                }
                return result(d, isError: true)
            }
            var d = withSessions(statusDict(st))
            d["outcome"] = "still_connecting"
            d["message"] = "Still connecting after \(Int(timeout)) s. Call get_status to follow it, or disconnect to stop."
            return result(d)

        case "smart_connect":
            return try smartConnect(args)

        case "disconnect":
            if let raw = args["name"] as? String, !raw.trimmed.isEmpty {
                let conns = onMain { ConnectionStore.shared.connections }
                if resolve(raw, in: conns) == nil, isNetBird(raw) { return netbirdDisconnect() }
                guard let c = resolve(raw, in: conns) else {
                    let names = conns.map { "'\($0.name)'" }.joined(separator: ", ")
                    return result(["outcome": "unknown_connection", "message": "No connection called '\(raw)'. Saved connections: \(names)."], isError: true)
                }
                guard status(for: c.id) != nil else {
                    var d = withSessions(statusDict(currentStatus())); d["outcome"] = "not_connected"
                    d["message"] = "\(c.name) is not connected."
                    return result(d)
                }
                onMain { VPNManager.shared.disconnect(id: c.id) }
                let left = waitSession(id: c.id, timeout: 12) { $0 == nil }
                var d = withSessions(statusDict(currentStatus()))
                d["outcome"] = left == nil ? "disconnected" : "still_disconnecting"
                let up = onMain { VPNManager.shared.connected.compactMap(\.connectionName) }
                d["message"] = left == nil
                    ? "\(c.name) disconnected" + (up.isEmpty ? "." : "; \(up.joined(separator: ", ")) still connected.")
                    : "\(c.name) is still disconnecting."
                return result(d)
            }
            let before = currentStatus()
            if before.phase == .idle {
                onMain { MainActor.assumeIsolated { SmartConnect.shared.stop() } }   // nothing is up, but a Smart Connect try may be waiting: it must not connect later
                var d = statusDict(before); d["outcome"] = "not_connected"
                return result(d)
            }
            onMain { VPNManager.shared.disconnect() }
            let st = self.wait(timeout: 12) { $0.phase == .idle }
            var d = withSessions(statusDict(st))
            d["outcome"] = st.phase == .idle ? "disconnected" : "still_disconnecting"
            return result(d)

        case "get_log":
            let n = min(max(intArg(args["lines"]) ?? 60, 1), 1000)
            let level = LogLevel(rawValue: ((args["level"] as? String) ?? "info").lowercased()) ?? .info
            var since: Date? = nil
            if let s = args["since"] as? String, !s.trimmed.isEmpty {
                guard let d = MCPJSON.date(from: s) else { throw RPCError(-32602, "'since' is not an ISO 8601 timestamp: \(s)") }
                since = d
            }
            let entries = Log.shared.entries(level: level, connection: args["connection"] as? String,
                                             since: since, grep: args["grep"] as? String, last: n)
            // Same JSON in text and structuredContent, like every other tool.
            return result(["lines": entries.map(\.line), "count": entries.count, "level": level.rawValue])

        case "get_data_usage":
            let days = min(max(intArg(args["days"]) ?? 7, 1), DataUse.keepDays)
            return result(onMain { VPNManager.shared.countData(); return MainActor.assumeIsolated { DataUseStore.shared.report(days: days) } })

        case "get_settings":
            return result(onMain { settingsDict() })

        case "set_network_rule":
            guard let what = args["action"] as? String, what == "none" || NetworkRule.Action(rawValue: what) != nil else {
                throw RPCError(-32602, "'action' must be smart_connect, connect, vpn_off or none")
            }
            let named = (args["network"] as? String)?.trimmed ?? ""
            guard let key = onMain({ MainActor.assumeIsolated { named.isEmpty ? NetworkIdentity.shared.current?.key : NetworkRules.shared.key(named: named) } }) else {
                return result(["outcome": "unknown_network", "message": named.isEmpty ? "The Mac is on no network now." : "FiveT knows no network (or more than one) called '\(named)'. The Mac has to be on it once: then omit 'network'."], isError: true)
            }
            var rule: NetworkRule?
            if let action = NetworkRule.Action(rawValue: what) {
                rule = NetworkRule(action: action, vpn: nil, network: "")
                if action == .connect {
                    guard let raw = args["vpn"] as? String, let c = resolve(raw, in: onMain { ConnectionStore.shared.connections }) else {
                        throw RPCError(-32602, "'connect' needs 'vpn': the name of a saved connection (see list_connections)")
                    }
                    rule?.vpn = c.id
                }
            }
            if rule?.action == .vpnOff {
                // Only where the Mac is now, and named by what the network itself says: an assistant can rename a network.
                guard let here = onMain({ MainActor.assumeIsolated { NetworkIdentity.shared.current } }), here.key == key else {
                    return result(["outcome": "not_here", "message": "vpn_off can be set only for the network the Mac is on now."], isError: true)
                }
                guard NetworkRule.certain(key: key) else {
                    return result(["outcome": "network_not_certain", "message": "macOS does not say which router this is, so FiveT could mistake another network for it. vpn_off is not possible here."], isError: true)
                }
                let wifi = here.ssid.isEmpty ? "" : "Wi-Fi \(NetworkRule.plain(here.ssid)), "
                guard userAllows("turn the VPN off by itself each time this Mac comes to the network it is on now (\(wifi)router \(here.routerIP)), also when the Kill Switch is on") else {
                    return result(["denied": true, "message": "The user did not allow this in FiveT's dialog. Nothing was changed."], isError: true)
                }
                rule?.ssid = here.ssid
            }
            return result(onMain { MainActor.assumeIsolated {
                if let n = (args["network_name"] as? String)?.trimmed, !n.isEmpty { NetworkIdentity.shared.setName(NetworkRule.plain(n), for: key) }
                let name = NetworkRules.shared.name(key)
                rule?.network = name
                NetworkRules.shared.set(rule, for: key)
                let text = rule.map(NetworkRules.text) ?? "no rule"
                Log.shared.write("[mcp] network rule for \(name): \(text)")
                return ["network": name, "rule": text, "network_rules": NetworkRules.shared.described,
                        "message": rule == nil ? "FiveT does nothing by itself on \(name)." : "Followed from the next time the Mac comes to \(name); nothing changes now."]
            } })

        case "set_settings":
            var minutes: Int?
            if args["direct_proxy_minutes"] != nil {
                guard let m = intArg(args["direct_proxy_minutes"]), (1...240).contains(m) else { throw RPCError(-32602, "'direct_proxy_minutes' must be 1 to 240") }
                guard args["direct_proxy"] as? Bool == true else { throw RPCError(-32602, "'direct_proxy_minutes' needs \"direct_proxy\": true in the same call") }
                minutes = m
            }
            var domains: [String]?
            if let raw = args["bypass_domains"] {
                guard let list = raw as? [String] else { throw RPCError(-32602, "'bypass_domains' must be a list of domain names") }
                var clean: [String] = []
                for d in list {
                    guard let c = ConnectionStore.cleanDomain(d) else { throw RPCError(-32602, "'\(d)' is not a domain name such as example.com") }
                    if !clean.contains(c) { clean.append(c) }
                }
                domains = clean
            }
            var smart: [(entry: SmartConnect.Entry, on: Bool)] = []
            if let raw = args["smart_connect_vpns"] {
                guard let wanted = raw as? [String: Bool] else { throw RPCError(-32602, "'smart_connect_vpns' must give true or false for each VPN's name") }
                let all = sc { $0.entries + $0.keptEntries }
                for (name, on) in wanted {
                    let found = all.filter { $0.name.caseInsensitiveCompare(name.trimmed) == .orderedSame }
                    guard !found.isEmpty else { throw RPCError(-32602, "Smart Connect has no VPN called '\(name)'. It has: \(all.map { "'\($0.name)'" }.joined(separator: ", ")).") }
                    smart += found.map { ($0, on) }
                }
            }
            let flags = switches
            var values: [(String, ReferenceWritableKeyPath<ConnectionStore, Bool>, Bool)] = []
            for (key, path) in flags where args[key] != nil {
                guard let v = args[key] as? Bool else { throw RPCError(-32602, "'\(key)' must be true or false") }
                values.append((key, path, v))
            }
            guard !values.isEmpty || domains != nil || minutes != nil || !smart.isEmpty else { throw RPCError(-32602, "give at least one setting to change (see get_settings)") }
            // Lowering protection from outside the app (an assistant, the command line) needs the user's yes,
            // asked by FiveT itself, so a prompt-injected assistant cannot switch it off on its own.
            // What lowers protection, read from the settings as they are at this moment (main thread).
            func lowering() -> [(key: String, text: String)] {
                let st = ConnectionStore.shared
                var out: [(key: String, text: String)] = []
                if let domains, !Set(domains).isSubset(of: Set(st.bypassDomains)) {
                    out.append(("bypass_domains", "send \(Set(domains).subtracting(st.bypassDomains).sorted().joined(separator: ", ")) around the VPN"))
                }
                if let minutes, st.directProxy {
                    out.append(("direct_proxy_minutes", "keep the local direct proxy (127.0.0.1:1090, skips the VPN) open for \(minutes) minutes"))
                }
                return out + values.compactMap { key, path, v in
                    guard st[keyPath: path] != v, let text = whatItLowers(key, v) else { return nil }
                    return (key, text + (key == "direct_proxy" ? minutes.map { " for \($0) minutes" } ?? "" : ""))
                }
            }
            let asked = onMain { lowering() }
            if !asked.isEmpty, !userAllows(asked.map(\.text).joined(separator: " and ")) {
                return result(["changed": [], "denied": true, "message": "The user did not allow this change in FiveT's dialog. Nothing was changed."], isError: true)
            }
            // Applied in one step that re-reads the settings: a change that lowers protection and was not
            // in what the user allowed (the setting moved while the dialog was open) is refused, not applied.
            let outcome: [String]? = onMain {
                let st = ConnectionStore.shared
                guard Set(lowering().map(\.key)).isSubset(of: Set(asked.map(\.key))) else { return nil }
                var changed: [String] = []
                for (key, path, v) in values where st[keyPath: path] != v {
                    st[keyPath: path] = v
                    changed.append(key)
                    if key == "kill_switch" { VPNManager.shared.killSwitchChanged() }
                    if key.hasPrefix("anti_ban") { AntiBan.apply() }
                }
                if let minutes {
                    st.directProxyUntil = Date().addingTimeInterval(Double(minutes) * 60)
                    changed.append("direct_proxy_minutes")
                }
                if let domains, domains != st.bypassDomains { st.bypassDomains = domains; changed.append("bypass_domains") }
                for (e, on) in smart where st.smartOff.contains(e.id) == on {
                    sc { $0.setOn(on, e) }
                    if !changed.contains("smart_connect_vpns") { changed.append("smart_connect_vpns") }
                }
                return changed
            }
            guard let changed = outcome else {
                return result(["changed": [], "denied": true, "message": "A setting changed while this request was being checked. Nothing was changed: ask again."], isError: true)
            }
            Log.shared.write("[mcp] settings changed: \(changed.isEmpty ? "nothing (already so)" : changed.joined(separator: ", "))")
            var d = onMain { settingsDict() }
            d["changed"] = changed
            return result(d)

        case "unblock_internet":
            let was = onMain { VPNManager.shared.killSwitchActive }
            if was, !userAllows("lift the Kill Switch block and let the Mac's internet out without the VPN") {
                return result(["was_blocked": true, "denied": true, "kill_switch_blocking": true,
                               "message": "The user did not allow this in FiveT's dialog. The block stays."], isError: true)
            }
            onMain { VPNManager.shared.releaseKillSwitch() }
            return result(["was_blocked": was, "kill_switch_blocking": onMain { VPNManager.shared.killSwitchActive }])

        case "export_settings":
            let url = try backupURL(args["path"] ?? NSHomeDirectory() + "/Desktop/" + BackupFile.defaultName(), mustExist: false)
            guard userAllows("save all your connections, with their passwords and one-time-code secrets, and all settings, encrypted, to the file \(url.path)", lowersProtection: false) else {
                return result(["exported": false, "denied": true, "message": "The user did not allow this in FiveT's dialog. Nothing was written."], isError: true)
            }
            do {
                // Without .atomic's overwrite surprise: a file that appeared during the dialog is refused.
                guard !FileManager.default.fileExists(atPath: url.path) else { throw RPCError(-32602, "'\(url.path)' already exists: choose another path") }
                let data = try onMain { try ConnectionStore.shared.backupData() }
                try data.write(to: url, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            } catch let e as RPCError { throw e }
            catch { return result(["exported": false, "message": error.localizedDescription], isError: true) }
            Log.shared.write("[mcp] settings exported to \(url.path)")
            return result(["exported": true, "path": url.path])

        case "import_settings":
            let url = try backupURL(args["path"], mustExist: true)
            let data: Data
            do { data = try Data(contentsOf: url); _ = try BackupFile.open(data) }   // a damaged file is refused before the user is asked
            catch { return result(["imported": false, "message": error.localizedDescription], isError: true) }
            guard userAllows("replace FiveT's settings and add the connections from the file \(url.path). This can switch the Kill Switch off and add VPN connections to servers you may not know", lowersProtection: true) else {
                return result(["imported": false, "denied": true, "message": "The user did not allow this in FiveT's dialog. Nothing was changed."], isError: true)
            }
            do {
                let message = try onMain { try ConnectionStore.shared.restore(from: data) }
                Log.shared.write("[mcp] settings imported from \(url.path)")
                return result(["imported": true, "message": message, "settings": onMain { settingsDict() }])
            } catch { return result(["imported": false, "message": error.localizedDescription], isError: true) }

        case "get_diagnostics":
            let checks = Setup.checks()   // runs processes: here, not on the main thread
            return text(onMain { Diagnostics.text(checks: checks) })

        case "resolve":
            guard let host = (args["host"] as? String)?.trimmed, !host.isEmpty else { throw RPCError(-32602, "'host' is required") }
            return result(NetTools.resolve(host: host, status: mergedStatus()))

        case "check_reachability":
            guard let host = (args["host"] as? String)?.trimmed, !host.isEmpty else { throw RPCError(-32602, "'host' is required") }
            let port = min(max(intArg(args["port"]) ?? 443, 1), 65535)
            let r = NetTools.checkReachability(host: host, port: port, status: mergedStatus())
            return result(r, isError: (r["reachable"] as? Bool) == false)

        case "fetch_direct":
            guard let raw = (args["url"] as? String)?.trimmed, let url = NetTools.directURL(raw) else {
                throw RPCError(-32602, "'url' must be an http or https address")
            }
            let r = NetTools.fetchDirect(url: url, timeout: min(max(intArg(args["timeout_seconds"]) ?? 15, 1), 60),
                                         bodyBytes: min(max(intArg(args["include_body_bytes"]) ?? 0, 0), 8192),
                                         killSwitchBlocking: onMain { VPNManager.shared.killSwitchActive })
            return result(r, isError: r["error"] != nil)

        default:
            if let r = try sideLines(name, args) { return r }
            throw RPCError(-32602, "Unknown tool: \(name)")
        }
    }

    // MARK: helpers

    /// Asks the user, in a dialog of FiveT's own on the Mac, whether to allow `what`. The default button is Don't Allow.
    private static func userAllows(_ what: String, lowersProtection: Bool = true) -> Bool {
        onMain {
            NSApp.activate(ignoringOtherApps: true)
            let a = NSAlert()
            a.messageText = "Allow this change?"
            a.informativeText = "An assistant or the command line asked FiveT to \(what)."
                + (lowersProtection ? " This lowers the protection FiveT gives you." : " Keep the file private.")
                + " Allow it only if you asked for it."
            a.addButton(withTitle: "Don't Allow")
            a.addButton(withTitle: "Allow")
            return a.runModal() == .alertSecondButtonReturn
        }
    }

    /// The .fivet path an assistant gave: absolute, ending in .fivet; for a read an ordinary file under 10 MB,
    /// for a write a new file in a folder that exists.
    private static func backupURL(_ raw: Any?, mustExist: Bool) throws -> URL {
        guard let p = (raw as? String)?.trimmed, p.hasPrefix("/"), p.lowercased().hasSuffix(".fivet") else {
            throw RPCError(-32602, "'path' must be a full path ending in .fivet, e.g. /path/to/2026-11-13_FiveT-backup.fivet")
        }
        let url = URL(fileURLWithPath: p).standardizedFileURL
        let fm = FileManager.default
        if mustExist {
            let attrs = try? fm.attributesOfItem(atPath: url.path)
            guard let attrs, attrs[.type] as? FileAttributeType == .typeRegular else { throw RPCError(-32602, "'\(url.path)' is not a file") }
            guard (attrs[.size] as? Int ?? 0) < 10_000_000 else { throw RPCError(-32602, "'\(url.path)' is too big for a FiveT settings file") }
        } else {
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: url.deletingLastPathComponent().path, isDirectory: &isDir), isDir.boolValue else {
                throw RPCError(-32602, "the folder '\(url.deletingLastPathComponent().path)' does not exist")
            }
            guard !fm.fileExists(atPath: url.path) else { throw RPCError(-32602, "'\(url.path)' already exists: choose another path") }
        }
        return url
    }

    /// The on/off settings set_settings takes and get_settings shows.
    static let switches: [(String, ReferenceWritableKeyPath<ConnectionStore, Bool>)] = [
        ("kill_switch", \.killSwitch), ("anti_ban_claude", \.antiBanClaude), ("anti_ban_chatgpt", \.antiBanChatGPT), ("bypass_iranian_websites", \.bypassIran),
        ("block_ads_and_trackers", \.adBlock), ("open_filtered_sites_directly", \.serverlessSites), ("detailed_log", \.verboseLogging),
        ("show_name_in_menu_bar", \.showNameInMenuBar), ("direct_proxy", \.directProxy),
    ]

    /// What setting this switch to `on` takes away, for the dialog that asks the user; nil: nothing, no dialog.
    static func whatItLowers(_ key: String, _ on: Bool) -> String? {
        switch (key, on) {
        case ("kill_switch", false): return "turn the Kill Switch off"
        case ("anti_ban_claude", false): return "turn Anti Ban off for Claude (Claude could then reach the internet without a VPN)"
        case ("anti_ban_chatgpt", false): return "turn Anti Ban off for ChatGPT (ChatGPT could then reach the internet without a VPN)"
        case ("block_ads_and_trackers", false): return "stop blocking ads and trackers"
        case ("bypass_iranian_websites", true): return "send Iranian websites around the VPN"
        case ("open_filtered_sites_directly", true): return "open YouTube, Facebook, Reddit and some other filtered sites without the VPN (they then see your own address)"
        case ("direct_proxy", true): return "open a local proxy on 127.0.0.1:1090 whose traffic skips the VPN"
        // Alone it records no sites; together with the packet traces it does.
        case ("detailed_log", true): return ConnectionStore.shared.verbosePackets ? "write the sites you open into FiveT's log" : nil
        default: return nil
        }
    }

    /// Call on the main thread.
    private static func settingsDict() -> [String: Any] {
        let st = ConnectionStore.shared
        let smart = sc { s in Dictionary((s.entries + s.keptEntries).map { ($0.name, !st.smartOff.contains($0.id)) }, uniquingKeysWith: { $0 || $1 }) }
        let share: String
        switch MainActor.assumeIsolated({ SharedVPN.shared.state }) {   // never its password or QR code
        case .off: share = "off"
        case .on: share = "on"
        case .waiting(let why): share = "waiting: \(why)"
        }
        return switches.reduce(into: [:]) { $0[$1.0] = st[keyPath: $1.1] }.merging([
                "failover": true, "auto_reconnect": true, "watchdog": true,
                "smart_connect_vpns": smart, "share_vpn": share, "bypass_domains": st.bypassDomains,
                "network": MainActor.assumeIsolated { NetworkIdentity.shared.current.map { NetworkRules.shared.name($0.key) } } ?? NSNull(),
                "network_rules": MainActor.assumeIsolated { NetworkRules.shared.described },
                "direct_proxy_until": st.directProxyUntil.map { MCPJSON.iso.string(from: $0) } ?? NSNull(),
                "direct_proxy_address": st.directProxy ? "socks5://127.0.0.1:\(DirectProxy.port)" : NSNull()]) { $1 }
    }

    /// The goal of a `smart_connect` call: a name or words, plus the sites the person named.
    private static func smartGoal(_ args: [String: Any]) throws -> SmartGoal {
        let said = (args["goal"] as? String)?.trimmed ?? ""
        let extra = ((args["sites"] as? [String]) ?? []).map { $0.trimmed.lowercased() }.filter { !$0.isEmpty }
        if let bad = extra.first(where: { !SmartGoal.validSite($0) }) { throw RPCError(-32602, "'\(bad)' is not a host name: give e.g. netflix.com, no scheme or path") }
        if said.isEmpty { return extra.isEmpty ? .general : .custom(extra) }
        if let g = SmartGoal.match(said) { return g.adding(extra) }
        // Words FiveT does not know are fine when the sites say what matters.
        if !extra.isEmpty { return .custom(extra) }
        throw RPCError(-32602, "No goal matches '\(said)'. Use call, gaming, video, streaming, download, upload, chatbot, dev, work, social or general, or name the sites that must open in 'sites'.")
    }

    /// Smart Connect lives on the main actor; the MCP server runs on its own thread.
    private static func sc<T>(_ body: @MainActor (SmartConnect) -> T) -> T {
        onMain { MainActor.assumeIsolated { body(SmartConnect.shared) } }
    }

    /// Runs Smart Connect for a goal and waits for the end of the run (or the timeout).
    private static func smartConnect(_ args: [String: Any]) throws -> [String: Any] {
        let goal = try smartGoal(args)
        let apply = (args["connect"] as? Bool) ?? true
        let timeout = Double(min(max(intArg(args["timeout_seconds"]) ?? 180, 30), 600))
        if sc({ $0.running }) {
            let step = sc { $0.step }
            return result(["outcome": "busy", "message": "Smart Connect is already running (\(step)). Wait for it, then ask again."], isError: true)
        }
        sc { $0.start(goal: goal, rankOnly: !apply) }
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if sc({ !$0.running && !$0.looking && $0.notice != nil }) { break }   // `looking`: the full ranking is still coming
            Thread.sleep(forTimeInterval: 0.5)
        }
        return sc { sc in
            guard !sc.running, let message = sc.notice else {
                return result(["outcome": "still_running", "goal": goal.name,
                               "message": "Still working (\(sc.step)). It goes on in FiveT; call get_status to see the result."])
            }
            let names = Dictionary(uniqueKeysWithValues: sc.entries.map { ($0.id, $0) })
            let scored = sc.results.filter { $0.value.failure == nil }.map {
                (id: $0.key, score: $0.value.score, speed: $0.value.speed, web: $0.value.web, siteGap: $0.value.siteGap)
            }
            // Ranked ones first (best first), then the rest by name.
            let order = SmartConnect.rank(scored) + sc.results.keys.filter { id in !SmartConnect.rank(scored).contains(id) }.sorted { (names[$0]?.name ?? "") < (names[$1]?.name ?? "") }
            let ranking: [[String: Any]] = order.compactMap { id in
                guard let e = names[id], let m = sc.results[id] else { return nil }
                var d: [String: Any] = ["name": e.name, "connected": sc.isUp(id)]
                if let v = m.score { d["score"] = v }
                if let v = m.web { d["page_ms"] = Int(v) }
                if let v = m.speed { d["download_mbps"] = (v * 10).rounded() / 10 }
                if let v = m.upload { d["upload_mbps"] = (v * 10).rounded() / 10 }
                if let v = m.siteMs { d["site_page_ms"] = Int(v) }
                if let v = m.rtt { d["round_trip_ms"] = Int(v) }
                if let v = m.rttP95 { d["round_trip_p95_ms"] = Int(v) }
                if let v = m.jitter { d["jitter_ms"] = Int(v) }
                if let v = m.loss { d["lost_requests_percent"] = Int(v) }
                if let v = m.bloat { d["bufferbloat_ms"] = Int(v) }
                if let v = m.sustained { d["worst_download_mbps"] = (v * 10).rounded() / 10 }
                if let v = m.exitCountry { d["exit_country"] = v }
                if let v = m.exitColo, !v.isEmpty { d["exit_datacenter"] = v }
                if let v = m.sitesFailed, !v.isEmpty { d["blocked_sites"] = v }
                if let v = m.failure { d["failure"] = v }
                if let v = m.note { d["note"] = v }
                return d
            }
            var d = withSessions(statusDict(VPNManager.shared.status))
            d["outcome"] = sc.outcomeName
            d["goal"] = goal.name
            d["tested_sites"] = goal.sites.map(SmartGoal.host)
            d["methods"] = goal.methods
            d["best"] = sc.winner.flatMap { names[$0]?.name } ?? NSNull()
            d["message"] = message
            d["ranking"] = ranking
            return result(d, isError: sc.noticeIsError)
        }
    }

    // MARK: NetBird (a built-in row, not a saved connection)

    private static func nb<T>(_ body: @MainActor (NetBird) -> T) -> T {
        onMain { MainActor.assumeIsolated { body(NetBird.shared) } }
    }

    private static func isNetBird(_ raw: String) -> Bool {
        let r = raw.trimmed.lowercased()
        return r == "netbird" || r == NetBird.rowID.uuidString.lowercased()
    }

    /// NetBird's state, asked fresh (one `netbird status`); nil when NetBird is not installed.
    private static func netbirdNow() -> [String: Any]? {
        guard NetBird.binary != nil else { return nil }
        let done = DispatchSemaphore(value: 0)
        Task { @MainActor in await NetBird.shared.refresh(); done.signal() }
        _ = done.wait(timeout: .now() + 5)
        return nb { n in
            var d: [String: Any] = ["name": "NetBird", "connected": n.connected, "summary": n.summary,
                                    "state": n.state?.daemon ?? "no_answer", "login_saved": n.account.complete]
            if let b = n.busy { d["busy"] = b }
            if let s = n.state {
                if !s.address.isEmpty { d["address"] = s.address }
                if !s.name.isEmpty { d["host_name"] = s.name }
                if !s.peers.isEmpty { d["peers"] = s.peers }
                if let e = s.sessionEnds { d["login_ends"] = MCPJSON.iso.string(from: e) }
            }
            if let note = n.notice, note.isError { d["last_error"] = note.text }
            return d
        }
    }

    /// Like clicking NetBird in the menu: `netbird up`, FiveT typing the SSO login if NetBird asks for it.
    private static func netbirdConnect(wait: Bool, timeout: Double) -> [String: Any] {
        guard let d = netbirdNow() else {
            return result(["outcome": "not_installed", "message": "NetBird is not installed on this Mac."], isError: true)
        }
        if d["connected"] as? Bool == true {
            return result(["netbird": d, "outcome": "already_connected", "message": "NetBird is already connected."])
        }
        Log.shared.write("[mcp] NetBird: connect")
        nb { $0.connect() }   // does nothing while NetBird is already busy
        if !wait { return result(["netbird": netbirdNow() ?? [:], "outcome": "started", "message": "Connecting NetBird; poll get_status."]) }
        let began = Date()
        while Date().timeIntervalSince(began) < timeout {
            Thread.sleep(forTimeInterval: 0.5)
            let (up, busy) = nb { ($0.connected, $0.busy != nil) }
            if up || (!busy && Date().timeIntervalSince(began) > 2) { break }
        }
        let n = netbirdNow() ?? [:]
        if n["connected"] as? Bool == true { return result(["netbird": n, "outcome": "connected", "message": "NetBird is connected."]) }
        if n["busy"] != nil {
            return result(["netbird": n, "outcome": "still_connecting", "message": "NetBird is still connecting after \(Int(timeout)) s. Call get_status to follow it, or disconnect to stop."])
        }
        let why = (n["last_error"] as? String) ?? "NetBird did not connect (\(n["summary"] as? String ?? "no answer"))."
        return result(["netbird": n, "outcome": "failed", "message": why], isError: true)
    }

    private static func netbirdDisconnect() -> [String: Any] {
        guard let now = netbirdNow() else {
            return result(["outcome": "not_installed", "message": "NetBird is not installed on this Mac."], isError: true)
        }
        let state = now["state"] as? String
        if now["busy"] == nil, now["connected"] as? Bool != true, state != "Connecting" {
            return result(["netbird": now, "outcome": "not_connected", "message": "NetBird is not connected."])
        }
        Log.shared.write("[mcp] NetBird: disconnect")
        nb { $0.cancel() }   // stops a connect or login that is under way
        var began = Date()
        while nb({ $0.busy != nil }), Date().timeIntervalSince(began) < 10 { Thread.sleep(forTimeInterval: 0.3) }
        nb { $0.disconnect() }
        began = Date()
        Thread.sleep(forTimeInterval: 0.3)
        while nb({ $0.busy != nil }), Date().timeIntervalSince(began) < 35 { Thread.sleep(forTimeInterval: 0.3) }
        let n = netbirdNow() ?? [:]
        let down = n["connected"] as? Bool != true && n["busy"] == nil
        return result(["netbird": n, "outcome": down ? "disconnected" : "still_disconnecting",
                       "message": down ? "NetBird disconnected." : (n["last_error"] as? String ?? "NetBird is still disconnecting.")],
                      isError: !down && n["last_error"] != nil)
    }

    static func onMain<T>(_ body: () throws -> T) rethrows -> T {
        if Thread.isMainThread { return try body() }
        return try DispatchQueue.main.sync(execute: body)
    }

    static func currentStatus() -> VPNStatus {
        onMain { VPNManager.shared.status }
    }

    static func status(for id: UUID) -> VPNStatus? {
        onMain { VPNManager.shared.status(for: id) }
    }

    /// Every connected tunnel folded into one status: the DNS servers and routes of all of them,
    /// so resolve / check_reachability look at the whole picture when two tunnels are up.
    static func mergedStatus() -> VPNStatus {
        let up = onMain { VPNManager.shared.connected }
        guard up.count > 1, var st = up.last else { return currentStatus() }
        var n = NetworkInfo()
        for s in up {
            guard let x = s.network else { continue }
            if !x.interface.isEmpty { n.interface += (n.interface.isEmpty ? "" : "+") + x.interface }
            if n.tunnelIP.isEmpty { n.tunnelIP = x.tunnelIP; n.peerIP = x.peerIP }
            for d in x.dnsServers where !n.dnsServers.contains(d) { n.dnsServers.append(d) }
            for d in x.searchDomains where !n.searchDomains.contains(d) { n.searchDomains.append(d) }
            for r in x.routes where !n.routes.contains(r) { n.routes.append(r) }
        }
        st.network = n
        st.connectionName = up.compactMap(\.connectionName).joined(separator: " + ")
        st.splitDNS = up.compactMap(\.splitDNS).first
        return st
    }

    /// Adds "sessions" (every active tunnel) and "active_connections" to a status payload.
    static func withSessions(_ d: [String: Any]) -> [String: Any] {
        var d = d
        let all = onMain { VPNManager.shared.sessions }
        d["sessions"] = all.map { statusDict($0) }
        d["active_connections"] = all.filter { $0.phase == .connected }.compactMap(\.connectionName)
        d["kill_switch_blocking"] = onMain { VPNManager.shared.killSwitchActive }
        return d
    }

    static func intArg(_ v: Any?) -> Int? {
        if let i = v as? Int { return i }
        if let d = v as? Double { return Int(d) }
        if let s = v as? String { return Int(s) }
        return nil
    }

    /// Polls the status until `done` is true or the timeout passes; returns the last status seen.
    private static func wait(timeout: TimeInterval, until done: (VPNStatus) -> Bool) -> VPNStatus {
        let deadline = Date().addingTimeInterval(timeout)
        var st = currentStatus()
        while !done(st) && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.25)
            st = currentStatus()
        }
        return st
    }

    /// Polls one connection's tunnel until `done` is true or the timeout passes; nil means
    /// the tunnel is gone (never started, failed, or disconnected).
    private static func waitSession(id: UUID, timeout: TimeInterval, until done: (VPNStatus?) -> Bool) -> VPNStatus? {
        let deadline = Date().addingTimeInterval(timeout)
        var st = status(for: id)
        while !done(st) && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.25)
            st = status(for: id)
        }
        return st
    }

    /// Exact name (case-insensitive) first, then the UUID, then a unique prefix.
    private static func resolve(_ raw: String, in conns: [Connection]) -> Connection? {
        ConnectionStore.find(raw, in: conns)
    }

    static func statusDict(_ st: VPNStatus) -> [String: Any] {
        var d: [String: Any] = ["state": st.stateName, "connection": st.connectionName ?? NSNull(),
                                "needs_setup": st.needsSetup, "summary": st.summary]
        if let id = st.connectionID { d["connection_id"] = id.uuidString }
        if let since = st.since {
            d["connected_since"] = MCPJSON.iso.string(from: since)
            d["uptime_seconds"] = st.uptimeSeconds ?? 0
        }
        if let detail = st.detail { d["detail"] = detail }
        if st.phase == .connected { d["health"] = st.health ?? "ok" }
        if let err = st.lastError { d["last_error"] = err }
        if let n = st.network {
            d["interface"] = n.interface
            d["dns_servers"] = n.dnsServers
            d["network"] = [
                "interface": n.interface,
                "tunnel_ip": n.tunnelIP,
                "peer_ip": n.peerIP,
                "dns_servers": n.dnsServers,
                "search_domains": n.searchDomains,
                "routes": n.routes,
                "outer_interface": n.outerInterface,
                "outer_ip": n.outerIP,
            ]
        }
        if let s = st.splitDNS {
            d["split_dns"] = ["domains": s.domains, "state": s.state, "detail": s.detail]
        }
        return d
    }

    private static func summary(_ c: Connection, _ st: VPNStatus?, failedLogins: Int) -> [String: Any] {
        let state = st?.stateName ?? "disconnected"
        return [
            "id": c.id.uuidString,
            "name": c.name,
            "type": V2RayConfig.isWireGuard(c.v2rayOutbound) && !c.isSubscription ? "wireguard" : c.isV2Ray ? "v2ray" : c.isOpenVPN ? "openvpn" : "fortigate",
            "gateway": c.gatewayDescription,
            "username": c.username,
            "one_time_code": c.otpMode.rawValue,
            "certificate_trusted": c.knowsGateway,
            // A gateway certificate FiveT did not trust by itself waits for the user (FiveT's menu →
            // Review New Certificate…); no tool can trust it.
            "certificate_review_needed": c.hasPendingReview,
            "dns_domains": c.dnsDomainList,
            // Failed logins in a row to this connection's gateway. At login_limit_reached FiveT logs
            // in only when the user clicks the connection and confirms: one more failure gets the
            // Mac's internet address banned at the gateway.
            "failed_logins": failedLogins,
            "login_limit_reached": failedLogins >= LoginGuard.limit,
            "last_connected_at": c.lastConnectedAt.map { MCPJSON.iso.string(from: $0) } ?? NSNull(),
            "last_error": c.lastError ?? NSNull(),
            "state": state,
        ]
    }

    static func result(_ payload: [String: Any], isError: Bool = false) -> [String: Any] {
        [
            "content": [["type": "text", "text": MCPJSON.pretty(payload)]],
            "structuredContent": payload,
            "isError": isError,
        ]
    }

    private static func text(_ s: String) -> [String: Any] {
        ["content": [["type": "text", "text": s]], "isError": false]
    }
}

// MARK: - Network diagnosis (resolve / check_reachability)

enum NetTools {
    /// Ask one DNS server directly, like nslookup does, bypassing the system resolver.
    static func query(host: String, server: String, seconds: Int = 2) -> (addresses: [String], error: String?) {
        let r = Setup.run("/usr/bin/dig", digArguments(host: host, server: server, seconds: seconds))
        let lines = r.output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        let addrs = lines.filter { isIPv4($0) }
        if r.status != 0 {
            let msg = lines.first { $0.contains("timed out") || $0.contains("connection") || $0.hasPrefix(";;") } ?? "dig exited \(r.status)"
            return ([], msg)
        }
        return (addrs, addrs.isEmpty ? "no A record" : nil)
    }

    /// The VPN's own DNS (Xray) is asked like smart DNS asks it: from a port of its own, and with time for a silent router
    /// before the VPN's answer. At 2 s a working Iranian name was reported as timed out (report 44).
    static func digArguments(host: String, server: String, seconds: Int) -> [String] {
        let port = SmartDNS.sourcePort(for: server)
        return ["+short", "+time=\(port == 0 ? seconds : max(seconds, 5))", "+tries=1", "@" + server] + (port == 0 ? [] : ["-b", "0.0.0.0#\(port)"]) + [host, "A"]
    }

    /// The system resolver (getaddrinfo), which is what curl, Python and apps use.
    static func systemResolve(host: String) -> (addresses: [String], error: String?) {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(host, nil, &hints, &res)
        guard rc == 0 else { return ([], String(cString: gai_strerror(rc))) }
        defer { freeaddrinfo(res) }
        var out: [String] = []
        var p = res
        while let ai = p {
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(ai.pointee.ai_addr, ai.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                let s = String(cString: buf)
                if !out.contains(s) { out.append(s) }
            }
            p = ai.pointee.ai_next
        }
        return (out, out.isEmpty ? "no address" : nil)
    }

    static func isIPv4(_ s: String) -> Bool {
        let o = s.split(separator: ".", omittingEmptySubsequences: false)
        return o.count == 4 && o.allSatisfy { UInt8($0) != nil }
    }

    static func resolve(host: String, status st: VPNStatus) -> [String: Any] {
        var d: [String: Any] = ["host": host]
        let servers = st.network?.dnsServers ?? []
        var tunnelAddrs: [String] = []
        if isIPv4(host) {
            d["tunnel_dns"] = ["addresses": [host], "note": "already an IP address"]
            d["system_dns"] = ["addresses": [host]]
            tunnelAddrs = [host]
        } else {
            if servers.isEmpty {
                d["tunnel_dns"] = ["error": st.phase == .connected ? "the gateway pushed no DNS servers" : "VPN is not connected"]
            } else {
                var last: [String: Any] = [:]
                for s in servers {
                    let q = query(host: host, server: s)
                    last = ["server": s, "addresses": q.addresses]
                    if let e = q.error { last["error"] = e }
                    if !q.addresses.isEmpty { tunnelAddrs = q.addresses; break }
                }
                d["tunnel_dns"] = last
            }
            let sys = systemResolve(host: host)
            var sd: [String: Any] = ["addresses": sys.addresses]
            if let e = sys.error { sd["error"] = e }
            d["system_dns"] = sd
            d["system_resolver_ok"] = !sys.addresses.isEmpty
            if sys.addresses.isEmpty && !tunnelAddrs.isEmpty {
                d["hint"] = splitDNSHint(host: host, status: st)
            }
        }
        d["addresses"] = tunnelAddrs
        return d
    }

    /// TCP connect with a 3 s timeout (via nc -z, which needs no resolver when given an IP).
    static func tcpConnect(ip: String, port: Int) -> (ok: Bool, ms: Int, error: String?) {
        let t0 = Date()
        let r = Setup.run("/usr/bin/nc", ["-z", "-G", "3", "-w", "3", ip, String(port)])
        let ms = Int(Date().timeIntervalSince(t0) * 1000)
        if r.status == 0 { return (true, ms, nil) }
        let msg = r.output.trimmed
        return (false, ms, msg.isEmpty ? "connection failed or timed out" : msg)
    }

    static func checkReachability(host: String, port: Int, status st: VPNStatus) -> [String: Any] {
        var d = resolve(host: host, status: st)
        d["port"] = port
        d["vpn_state"] = st.stateName
        let tunnelAddrs = (d["addresses"] as? [String]) ?? []
        let sysAddrs = ((d["system_dns"] as? [String: Any])?["addresses"] as? [String]) ?? []
        let candidates = tunnelAddrs.isEmpty ? sysAddrs.filter(isIPv4) : tunnelAddrs
        var diagnosis: [String] = []
        var reachable = false

        if st.phase != .connected { diagnosis.append("The VPN is \(st.stateName).") }
        if candidates.isEmpty {
            diagnosis.append("\(host) does not resolve via the tunnel DNS or the system resolver.")
        } else {
            let ip = candidates[0]
            let routes = st.network?.routes ?? []
            let viaTunnel = VPNManager.ipv4(ip, isCoveredBy: routes)
            d["address_used"] = ip
            d["route_via_tunnel"] = viaTunnel
            let tcp = tcpConnect(ip: ip, port: port)
            var t: [String: Any] = ["address": ip, "port": port, "connected": tcp.ok, "latency_ms": tcp.ms]
            if let e = tcp.error { t["error"] = e }
            d["tcp"] = t
            reachable = tcp.ok
            if tcp.ok {
                diagnosis.append("TCP \(ip):\(port) is open (\(tcp.ms) ms)\(viaTunnel ? ", routed through the tunnel" : "").")
                if sysAddrs.isEmpty && !isIPv4(host) {
                    diagnosis.append("But the system resolver cannot resolve \(host), so apps will still fail by name. " + splitDNSHint(host: host, status: st))
                }
            } else {
                diagnosis.append("TCP connect to \(ip):\(port) failed: \(tcp.error ?? "timeout").")
                if st.phase == .connected && !viaTunnel {
                    diagnosis.append("\(ip) is not covered by any route the gateway pushed (\(routes.count) routes), so traffic goes out the normal interface. The gateway may not publish that subnet, or the host is not behind this VPN.")
                } else if st.phase == .connected {
                    diagnosis.append("The address is routed through the tunnel; the service may be down, the port closed, or filtered by the FortiGate policy.")
                }
            }
        }
        d["reachable"] = reachable
        d["diagnosis"] = diagnosis.joined(separator: " ")
        return d
    }

    private static func splitDNSHint(host: String, status st: VPNStatus) -> String {
        let parts = host.lowercased().split(separator: ".")
        let domain = parts.count >= 2 ? parts.suffix(2).joined(separator: ".") : host.lowercased()
        var s = "Split DNS needed: add \"\(domain)\" to the connection's DNS domains (FiveT → Settings → Connections), then reconnect."
        if let sd = st.splitDNS {
            if sd.state == "helper_needed" { s = "Split DNS is configured but the helper is missing: " + sd.detail }
            else if sd.domains.contains(where: { host.lowercased().hasSuffix($0) }) { s = "Split DNS is \(sd.state) for \(domain)\(sd.detail.isEmpty ? "" : " (" + sd.detail + ")"); the resolver file may need a few seconds, or the DNS server has no record for this host." }
        }
        return s
    }

    // MARK: fetch_direct

    /// The public address seen through the Mac's normal route (the VPN when one carries the traffic) and over the
    /// physical card. Each is a string or an error text.
    static func exitIPs(killSwitchBlocking: Bool) -> [String: Any] {
        let url = "https://checkip.amazonaws.com"
        func clean(_ s: String) -> String? { let t = s.trimmingCharacters(in: .whitespacesAndNewlines); return t.isEmpty || t.count > 45 || t.contains(" ") || t.contains("<") ? nil : t }
        let via = Setup.run("/usr/bin/curl", ["-sS", "--max-time", "8", "--proto", "=https", url])
        var d: [String: Any] = ["vpn": clean(via.output) ?? "unknown: " + via.output.prefix(80)]
        if killSwitchBlocking { d["direct"] = "unknown: the kill switch is blocking the Mac's internet"; return d }
        let direct = fetchDirect(url: URL(string: url)!, timeout: 8, bodyBytes: 64, killSwitchBlocking: false)
        d["direct"] = (direct["body"] as? String).flatMap(clean) ?? "unknown: " + ((direct["error"] as? String) ?? "no answer")
        return d
    }

    /// The address fetch_direct loads: http(s) only, a bare host means https. nil for anything else.
    static func directURL(_ raw: String) -> URL? {
        let s = raw.contains("://") ? raw : "https://" + raw
        guard let u = URL(string: s), let scheme = u.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = u.host, !host.isEmpty, !host.hasPrefix("-") else { return nil }
        return u
    }

    /// One HTTP request bound to the Wi-Fi/Ethernet card with curl --interface (seen 2026-12-10: it leaves with
    /// the ISP's address while a full-tunnel VPN owns the default route). Nothing on the Mac changes.
    static func fetchDirect(url: URL, timeout: Int, bodyBytes: Int = 0, killSwitchBlocking: Bool) -> [String: Any] {
        var d: [String: Any] = ["url": url.absoluteString]
        guard let card = NetworkIdentity.physicalInterface() else {
            d["error"] = "No Wi-Fi or Ethernet with a router: there is no direct path to use."
            return d
        }
        d["interface"] = card
        if killSwitchBlocking {
            d["error"] = "The kill switch is blocking the Mac's internet (a VPN dropped), so the direct path is closed too."
            return d
        }
        let bodyFile = NSTemporaryDirectory() + "fivet-body-" + UUID().uuidString
        defer { try? FileManager.default.removeItem(atPath: bodyFile) }
        let host = url.host ?? ""
        let port = url.port ?? (url.scheme?.lowercased() == "http" ? 80 : 443)
        var args = ["-sS", "--interface", card, "--proto", "=http,https", "--max-time", String(timeout),
                    "--connect-timeout", String(min(timeout, 8)), "-o", bodyBytes > 0 ? bodyFile : "/dev/null", "-D", "-",
                    "-w", "\n__FIVET__ %{http_code} %{remote_ip} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}"]
        // shortcut: only the router is asked (it is on the LAN, so off the VPN); a router that does not
        // answer DNS falls back to the system resolver, which may go through the VPN. Upgrade: DoH over the card.
        if !isIPv4(host), let router = NetworkIdentity.read()?.routerIP,
           let ip = query(host: host, server: router).addresses.first {
            args += ["--resolve", "\(host):\(port):\(ip)"]
            d["dns"] = "router \(router)"
        } else {
            d["dns"] = isIPv4(host) ? "none (IP address)" : "system resolver (may go through the VPN)"
        }
        let r = Setup.run("/usr/bin/curl", args + [url.absoluteString])
        let parts = r.output.components(separatedBy: "\n__FIVET__ ")
        let headerText = parts[0]
        let w = parts.count > 1 ? parts[1].split(separator: " ").map(String.init) : []
        if w.count >= 7, let code = Int(w[0]), code > 0 {
            d["status"] = code
            d["remote_ip"] = w[1]
            func ms(_ s: String) -> Int { Int((Double(s) ?? 0) * 1000) }
            d["timing_ms"] = ["dns": ms(w[2]), "connect": ms(w[3]), "tls": ms(w[4]), "first_byte": ms(w[5]), "total": ms(w[6])]
            var headers: [String: String] = [:]
            for line in headerText.components(separatedBy: "\r\n").dropFirst() {
                let kv = line.split(separator: ":", maxSplits: 1)
                if kv.count == 2 { headers[kv[0].lowercased()] = kv[1].trimmingCharacters(in: .whitespaces) }
            }
            d["headers"] = headers
            if let loc = headers["location"] { d["redirect_to"] = loc }
            if bodyBytes > 0, let h = FileHandle(forReadingAtPath: bodyFile) {
                d["body"] = String(decoding: h.readData(ofLength: bodyBytes), as: UTF8.self)
                try? h.close()
            }
        } else {
            let msg = r.output.components(separatedBy: "\n").first { $0.hasPrefix("curl:") } ?? "no answer"
            d["error"] = "Direct request failed: \(msg)"
        }
        return d
    }
}

// MARK: - Socket client (shared by the bridge and the CLI)

enum MCPSocket {
    /// Connects to the app's socket, starting FiveT.app first if nothing is running.
    /// Returns the fd, or -1 after printing a reason to stderr.
    static func connectOrLaunch() -> Int32 {
        let path = MCPPaths.socketPath
        var fd = connect(to: path)
        if fd < 0 {
            // Only launch when no FiveT is running: `open -a` on a second copy of the bundle would
            // start a second instance (two menu bar icons) instead of activating the running one.
            let alreadyRunning = Setup.run("/usr/bin/pgrep", ["-x", "FiveT"]).status == 0
            if !alreadyRunning { launchApp() }
            let deadline = Date().addingTimeInterval(alreadyRunning ? 3 : 15)
            while fd < 0 && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.4)
                fd = connect(to: path)
            }
            if fd < 0 {
                if alreadyRunning {
                    warn("FiveT is running but not answering. Either it is an older version "
                         + "(quit it from its menu bar menu and open it again) or \"Let AI assistants control FiveT\" "
                         + "is off in FiveT → Settings → General → MCP.")
                } else {
                    warn("could not start FiveT.app (expected socket at \(path)). Open FiveT once by hand, then try again.")
                }
            }
        }
        return fd
    }

    static func connect(to path: String) -> Int32 {
        guard var addr = MCPPaths.address(for: path) else { return -1 }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return -1 }
        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, len) }
        }
        if ok != 0 { close(fd); return -1 }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        return fd
    }

    private static func launchApp() {
        // Running from inside FiveT.app → open that bundle; otherwise fall back to /Applications.
        let bundle = Bundle.main.bundleURL
        let app = bundle.pathExtension == "app" ? bundle.path : "/Applications/FiveT.app"
        _ = Setup.run("/usr/bin/open", ["-g", "-a", app])
    }

    static func warn(_ s: String) {
        FileHandle.standardError.write(("fivet: " + s + "\n").data(using: .utf8)!)
    }
}

// MARK: - Bridge (`FiveT --mcp`)

/// Runs when the binary is started with `--mcp`: no windows, no menu bar, just stdin/stdout
/// forwarded to the app's socket. Starts FiveT.app first if it is not running.
enum MCPBridge {
    private final class State {
        let lock = NSLock()
        var sock: Int32
        var initLine: Data?      // the client's `initialize` and `notifications/initialized`, replayed to a restarted app
        var initedLine: Data?
        var stdinDone = false
        init(sock: Int32) { self.sock = sock }
    }

    /// Forwards lines between the assistant (stdin/stdout) and the app. When the app goes away (an update
    /// restarts it) the bridge waits for the new one, repeats the handshake silently and tells the assistant
    /// `notifications/tools/list_changed`, so it reads the new version's tool list instead of keeping the old one.
    static func run() -> Int32 {
        signal(SIGPIPE, SIG_IGN)
        let first = MCPSocket.connectOrLaunch()
        guard first >= 0 else { return 1 }
        let st = State(sock: first)
        let t = Thread {
            var r = LineReader(fd: 0)
            while let line = r.nextLine() {
                let method = ((try? JSONSerialization.jsonObject(with: line)) as? [String: Any])?["method"] as? String
                st.lock.lock()
                if method == "initialize" { st.initLine = line }
                if method == "notifications/initialized" { st.initedLine = line }
                st.lock.unlock()
                forward(line, st)
            }
            st.lock.lock(); st.stdinDone = true; let fd = st.sock; st.lock.unlock()
            shutdown(fd, SHUT_WR)   // stdin closed: tell the app we are done, keep reading replies
        }
        t.name = "fivet.mcp.stdin"
        t.start()
        while true {
            st.lock.lock(); let fd = st.sock; st.lock.unlock()
            var reader = LineReader(fd: fd)
            while let line = reader.nextLine() {
                // The reply to our own repeated handshake is not for the assistant.
                if (((try? JSONSerialization.jsonObject(with: line)) as? [String: Any])?["id"] as? String) == "fivet-resync" { continue }
                writeAll(1, line + [0x0A])
            }
            st.lock.lock(); let done = st.stdinDone; st.lock.unlock()
            close(fd)
            if done { return 0 }
            // The app went away while the assistant is still here: wait for the new one (up to ~40 s).
            var next: Int32 = -1
            for _ in 0..<3 where next < 0 { next = MCPSocket.connectOrLaunch() }
            guard next >= 0 else { return 0 }
            st.lock.lock()
            st.sock = next
            let hello = st.initLine, inited = st.initedLine
            st.lock.unlock()
            if let hello, var obj = (try? JSONSerialization.jsonObject(with: hello)) as? [String: Any] {
                obj["id"] = "fivet-resync"
                if let d = MCPJSON.data(obj) { writeAll(next, d + [0x0A]) }
                if let inited { writeAll(next, inited + [0x0A]) }
                if let d = MCPJSON.data(["jsonrpc": "2.0", "method": "notifications/tools/list_changed"]) { writeAll(1, d + [0x0A]) }
            }
        }
    }

    /// One assistant line to the app; if the app just went away, once more to the next one.
    private static func forward(_ line: Data, _ st: State) {
        for attempt in 0..<2 {
            st.lock.lock(); let fd = st.sock; st.lock.unlock()
            if writeAll(fd, line + [0x0A]) { return }
            if attempt == 0 {
                let deadline = Date().addingTimeInterval(45)
                while Date() < deadline {
                    st.lock.lock(); let changed = st.sock != fd; st.lock.unlock()
                    if changed { break }
                    Thread.sleep(forTimeInterval: 0.2)
                }
            }
        }
    }

    @discardableResult
    private static func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return false }
            var off = 0
            while off < data.count {
                let w = write(fd, base + off, data.count - off)
                if w < 0 && errno == EINTR { continue }
                if w <= 0 { return false }
                off += w
            }
            return true
        }
    }
}

// MARK: - CLI (`FiveT status`, `FiveT connect Office`, …)

/// A plain command line for shell scripts. It is an MCP client of the running app, so it
/// sees exactly what assistants see. Exit codes: 0 success, 1 the action failed (or the host
/// is unreachable), 2 usage error, 3 FiveT.app could not be reached.
enum FiveTCLI {
    static let usage = """
        FiveT \(MCPPaths.appVersion) — VPN connections from the command line

        usage: FiveT <command> [options]

          status                      current state, tunnel interface, DNS, routes
          list                        saved connections
          connect <name>              connect (a VPN replaces the VPN that is up; Forti stays; waits; idempotent)
              [--timeout N] [--no-wait]
          disconnect [name]           disconnect one connection, or all of them
          log [--lines N] [--level error|info|debug] [--connection NAME]
              [--since ISO-TIME] [--grep TEXT]
          resolve <host>              resolve via the tunnel DNS and the system resolver
          check <host> [port]         DNS + route + TCP connect diagnosis (default port 443)
          diagnostics                 full diagnostics text
          settings                    the switches (kill switch, Anti Ban, ad blocker, …)
          set <setting> <on|off>      change one switch
          unblock                     lift a kill switch block
          export [file.fivet]         save all connections and settings to an encrypted backup file, by default
                                      ~/Desktop/YYYY-MM-DD_FiveT-backup.fivet (FiveT asks you first)
          import <file.fivet>         read a backup file (FiveT asks you first)
          --mcp                       run as an MCP server over stdio (for AI assistants)
          --version, --help

        Add --json to any command for the same JSON the MCP tools return.
        Exit codes: 0 ok, 1 failed/unreachable, 2 usage, 3 FiveT.app not reachable.
        """

    static func run(_ argv: [String]) -> Int32 {
        var args = argv
        let json = args.contains("--json")
        args.removeAll { $0 == "--json" }
        guard let command = args.first else { print(usage); return 2 }
        args.removeFirst()

        let tool: String
        var params: [String: Any] = [:]
        do {
            switch command {
            case "status": tool = "get_status"
            case "list", "connections": tool = "list_connections"
            case "connect", "up":
                guard let name = args.first, !name.hasPrefix("--") else { throw RPCError(2, "connect needs a connection name") }
                tool = "connect"; params["name"] = name
                if let t = option("--timeout", in: args) { params["timeout_seconds"] = Int(t) ?? 60 }
                if args.contains("--no-wait") { params["wait"] = false }
            case "disconnect", "down":
                tool = "disconnect"
                if let name = args.first, !name.hasPrefix("--") { params["name"] = name }
            case "log", "logs":
                tool = "get_log"
                if let v = option("--lines", in: args) { params["lines"] = Int(v) ?? 60 }
                else if let n = args.first, let i = Int(n) { params["lines"] = i }
                if let v = option("--level", in: args) { params["level"] = v }
                if let v = option("--connection", in: args) { params["connection"] = v }
                if let v = option("--since", in: args) { params["since"] = v }
                if let v = option("--grep", in: args) { params["grep"] = v }
            case "resolve":
                guard let host = args.first else { throw RPCError(2, "resolve needs a host name") }
                tool = "resolve"; params["host"] = host
            case "check", "reach":
                guard let host = args.first else { throw RPCError(2, "check needs a host name") }
                tool = "check_reachability"; params["host"] = host
                if args.count > 1, let p = Int(args[1]) { params["port"] = p }
                if let v = option("--port", in: args) { params["port"] = Int(v) ?? 443 }
            case "settings": tool = "get_settings"
            case "set":
                guard args.count >= 2 else { throw RPCError(2, "set needs a setting and a value, e.g. set kill_switch on") }
                tool = "set_settings"
                if ["on", "true", "yes"].contains(args[1]) { params[args[0]] = true }
                else if ["off", "false", "no"].contains(args[1]) { params[args[0]] = false }
                else { throw RPCError(2, "the value must be on or off") }
            case "unblock": tool = "unblock_internet"
            case "export", "import":
                tool = command == "export" ? "export_settings" : "import_settings"
                if let path = args.first { params["path"] = path.hasPrefix("/") ? path : FileManager.default.currentDirectoryPath + "/" + path }
                else if command == "import" { throw RPCError(2, "import needs a .fivet file path") }
            case "diagnostics", "diag": tool = "get_diagnostics"
            default: throw RPCError(2, "unknown command '\(command)'")
            }
        } catch let e as RPCError {
            MCPSocket.warn(e.message + "\n\n" + usage)
            return 2
        } catch { return 2 }

        signal(SIGPIPE, SIG_IGN)
        let fd = MCPSocket.connectOrLaunch()
        guard fd >= 0 else { return 3 }
        defer { close(fd) }
        let writer = LineWriter(fd: fd)
        var reader = LineReader(fd: fd)

        func call(_ id: Int, _ method: String, _ p: [String: Any]) -> [String: Any]? {
            writer.send(["jsonrpc": "2.0", "id": id, "method": method, "params": p])
            while let line = reader.nextLine() {
                guard let obj = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else { continue }
                if (obj["id"] as? Int) == id { return obj }
            }
            return nil
        }

        guard call(1, "initialize", ["protocolVersion": MCPServer.protocolVersion, "capabilities": [:],
                                     "clientInfo": ["name": "fivet-cli", "version": MCPPaths.appVersion]]) != nil else {
            MCPSocket.warn("no answer from FiveT.app"); return 3
        }
        writer.send(["jsonrpc": "2.0", "method": "notifications/initialized"])
        guard let reply = call(2, "tools/call", ["name": tool, "arguments": params]) else {
            MCPSocket.warn("connection to FiveT.app closed"); return 3
        }
        if let err = reply["error"] as? [String: Any] {
            MCPSocket.warn((err["message"] as? String) ?? "error")
            return 1
        }
        let res = reply["result"] as? [String: Any] ?? [:]
        let isError = (res["isError"] as? Bool) ?? false
        let payload = res["structuredContent"] as? [String: Any]
        if isError, payload?.count == 1, let why = payload?["message"] as? String { MCPSocket.warn(why); return 1 }   // a wrong argument
        let text = ((res["content"] as? [[String: Any]])?.first?["text"] as? String) ?? ""
        if json {
            print(payload.map { MCPJSON.pretty($0) } ?? text)
        } else if let payload {
            print(human(tool, payload))
        } else {
            print(text)
        }
        return isError ? 1 : 0
    }

    private static func option(_ name: String, in args: [String]) -> String? {
        guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
        return args[i + 1]
    }

    /// Short, readable output for humans; --json gives the full structure.
    private static func human(_ tool: String, _ p: [String: Any]) -> String {
        func statusLine(_ p: [String: Any]) -> String {
            var s = (p["summary"] as? String) ?? (p["state"] as? String ?? "?")
            if let n = p["network"] as? [String: Any] {
                let iface = n["interface"] as? String ?? "?", ip = n["tunnel_ip"] as? String ?? "?"
                let dns = (n["dns_servers"] as? [String] ?? []).joined(separator: ", ")
                let routes = (n["routes"] as? [String] ?? []).count
                s += "\n  tunnel: \(iface) \(ip)   dns: \(dns.isEmpty ? "-" : dns)   routes: \(routes)"
                if let sd = (n["search_domains"] as? [String]), !sd.isEmpty { s += "   search: \(sd.joined(separator: ", "))" }
                if let o = n["outer_ip"] as? String, !o.isEmpty { s += "   over: \(n["outer_interface"] as? String ?? "?") \(o)" }
            }
            if let sd = p["split_dns"] as? [String: Any] {
                s += "\n  split dns: \(sd["state"] ?? "?") [\((sd["domains"] as? [String] ?? []).joined(separator: ", "))]"
                if let d = sd["detail"] as? String, !d.isEmpty { s += " — \(d)" }
            }
            return s
        }
        /// One block per tunnel when several are up; the plain status line otherwise.
        func statusLine() -> String {
            let sessions = p["sessions"] as? [[String: Any]] ?? []
            guard sessions.count > 1 else { return statusLine(p) }
            return sessions.map { statusLine($0) }.joined(separator: "\n")
        }
        switch tool {
        case "get_status": return statusLine()
        case "connect", "disconnect":
            var s = "\(p["outcome"] ?? "?"): " + statusLine()
            if let m = p["message"] as? String { s += "\n  \(m)" }
            return s
        case "list_connections":
            let conns = p["connections"] as? [[String: Any]] ?? []
            return conns.map { c in
                let mark = (c["state"] as? String) == "connected" ? "●" : ((c["state"] as? String) == "connecting" ? "◐" : "○")
                var s = "\(mark) \(c["name"] ?? "?")  \(c["gateway"] ?? "")  \(c["username"] ?? "")  \(c["state"] ?? "")"
                if let d = c["dns_domains"] as? [String], !d.isEmpty { s += "  dns: \(d.joined(separator: ", "))" }
                if let e = c["last_error"] as? String { s += "\n    last error: \(e)" }
                return s
            }.joined(separator: "\n")
        case "get_log":
            return (p["lines"] as? [String] ?? []).joined(separator: "\n")
        case "resolve":
            var s = "\(p["host"] ?? "?")"
            if let t = p["tunnel_dns"] as? [String: Any] {
                s += "\n  tunnel dns\(t["server"].map { " (\($0))" } ?? ""): " + ((t["addresses"] as? [String])?.joined(separator: ", ") ?? "") + (t["error"].map { " — \($0)" } ?? "")
            }
            if let t = p["system_dns"] as? [String: Any] {
                s += "\n  system resolver: " + ((t["addresses"] as? [String])?.joined(separator: ", ") ?? "") + (t["error"].map { " — \($0)" } ?? "")
            }
            if let h = p["hint"] as? String { s += "\n  \(h)" }
            return s
        case "check_reachability":
            var s = human("resolve", p)
            if let t = p["tcp"] as? [String: Any] {
                s += "\n  tcp \(t["address"] ?? "?"):\(t["port"] ?? "?") " + (((t["connected"] as? Bool) ?? false) ? "open" : "closed/timeout") + " (\(t["latency_ms"] ?? 0) ms)"
            }
            if let r = p["route_via_tunnel"] as? Bool { s += "   route via tunnel: \(r ? "yes" : "no")" }
            s += "\n  " + ((p["diagnosis"] as? String) ?? "")
            return s
        default:
            return MCPJSON.pretty(p)
        }
    }
}

// MARK: - Registering FiveT with assistants

/// Writes the `fivet` server entry into the assistants' config files (Settings → General → MCP).
enum MCPClientSetup {
    /// The command an assistant runs. Inside the bundle this is FiveT.app/Contents/MacOS/FiveT.
    static var command: String {
        Bundle.main.executableURL?.path ?? "/Applications/FiveT.app/Contents/MacOS/FiveT"
    }

    static var serverEntry: [String: Any] { ["command": command, "args": ["--mcp"]] }

    static var snippet: String { MCPJSON.pretty(["mcpServers": ["fivet": serverEntry]]) }

    private static var home: URL { FileManager.default.homeDirectoryForCurrentUser }
    static var claudeDesktopConfig: URL {
        home.appendingPathComponent("Library/Application Support/Claude/claude_desktop_config.json")
    }
    static var cursorConfig: URL { home.appendingPathComponent(".cursor/mcp.json") }

    /// Merges the entry into a `{"mcpServers": {...}}` file, keeping everything else in it.
    static func add(to url: URL, appName: String) -> String {
        var root: [String: Any] = [:]
        if let data = try? Data(contentsOf: url) {
            guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                return "\(url.lastPathComponent) is not valid JSON. Fix or remove it, then try again."
            }
            root = obj
        }
        var servers = root["mcpServers"] as? [String: Any] ?? [:]
        servers["fivet"] = serverEntry
        root["mcpServers"] = servers
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try MCPJSON.pretty(root).write(to: url, atomically: true, encoding: .utf8)
            Log.shared.write("[mcp] registered in \(url.path)")
            return "Added to \(appName). Restart \(appName) so it picks up the new server."
        } catch {
            return "Could not write \(url.path): \(error.localizedDescription)"
        }
    }

    /// For one day (1.16.0) the app was /Applications/FiveX.app. An assistant's `fivet` entry that still runs
    /// that path is rewritten to this copy (Claude Desktop and Cursor: their own files; Claude Code: its CLI).
    static func repairAfterRename() {
        let old = "/Applications/FiveX.app/Contents/MacOS/FiveT"
        func mentionsOldPath(_ url: URL) -> Bool {
            (try? String(contentsOf: url, encoding: .utf8))?.contains(old) == true
        }
        for url in [claudeDesktopConfig, cursorConfig] where mentionsOldPath(url) {
            Log.shared.write("[mcp] \(url.lastPathComponent): \(add(to: url, appName: url.lastPathComponent))")
        }
        if mentionsOldPath(home.appendingPathComponent(".claude.json")) {
            Log.shared.write("[mcp] Claude Code: \(addToClaudeCode())")
        }
    }

    /// Uses the `claude` CLI so the entry lands wherever Claude Code keeps user-scope servers.
    static func addToClaudeCode() -> String {
        let candidates = [
            "/opt/homebrew/bin/claude", "/usr/local/bin/claude",
            home.appendingPathComponent(".claude/local/claude").path,
            home.appendingPathComponent(".local/bin/claude").path,
            home.appendingPathComponent(".npm-global/bin/claude").path,
        ]
        let manual = "claude mcp add -s user fivet -- \"\(command)\" --mcp"
        guard let claude = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            return "Claude Code CLI not found. In a terminal run:  \(manual)"
        }
        _ = Setup.run(claude, ["mcp", "remove", "-s", "user", "fivet"])   // replace an older entry, if any
        let r = Setup.run(claude, ["mcp", "add", "-s", "user", "fivet", "--", command, "--mcp"])
        if r.status == 0 {
            Log.shared.write("[mcp] registered with Claude Code via \(claude)")
            return "Added to Claude Code. New sessions can use it (/mcp to check)."
        }
        return "claude mcp add failed: \(r.output.trimmed)\nTry in a terminal:  \(manual)"
    }
}
