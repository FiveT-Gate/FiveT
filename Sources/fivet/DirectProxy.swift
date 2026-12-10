import Foundation
import Darwin

/// A local SOCKS5 proxy (127.0.0.1:1090) whose connections always leave over the Wi-Fi/Ethernet card,
/// around any VPN. For tools such as Lighthouse (`--proxy-server=socks5://127.0.0.1:1090`) that load a
/// whole page directly. Off unless the user turns "direct_proxy" on. CONNECT only, no UDP, no login:
/// it listens on the loopback address only.
final class DirectProxy {
    static let shared = DirectProxy()
    static let port: UInt16 = 1090
    private var listenFD: Int32 = -1
    private let lock = NSLock()
    private var offTimer: DispatchWorkItem?

    /// (Re)starts the switch-off timer from `directProxyUntil`; an expired time switches the proxy off now. Main thread.
    func arm() {
        offTimer?.cancel(); offTimer = nil
        let st = ConnectionStore.shared
        guard st.directProxy, let until = st.directProxyUntil else { return }
        let off = DispatchWorkItem {
            Log.shared.write("[direct-proxy] time is up, switching it off")
            st.directProxy = false
        }
        offTimer = off
        DispatchQueue.main.asyncAfter(deadline: .now() + max(0, until.timeIntervalSinceNow), execute: off)
    }
    var running: Bool { lock.lock(); defer { lock.unlock() }; return listenFD >= 0 }

    /// Starts or stops the listener; returns an error text when it cannot listen.
    @discardableResult
    func set(on: Bool) -> String? {
        lock.lock(); defer { lock.unlock() }
        if !on {
            if listenFD >= 0 { close(listenFD); listenFD = -1; Log.shared.write("[direct-proxy] stopped") }
            return nil
        }
        if listenFD >= 0 { return nil }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return "no socket" }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = Self.port.bigEndian
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ok = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
        }
        guard ok, listen(fd, 64) == 0 else {
            close(fd)
            return "port \(Self.port) is in use"
        }
        listenFD = fd
        Log.shared.write("[direct-proxy] listening on 127.0.0.1:\(Self.port), traffic leaves over the Wi-Fi/Ethernet card")
        Thread.detachNewThread { [weak self] in self?.accept(fd) }
        return nil
    }

    private func accept(_ fd: Int32) {
        while true {
            let c = Darwin.accept(fd, nil, nil)
            if c < 0 { return }   // listener closed
            Thread.detachNewThread { Self.serve(c) }
        }
    }

    private static func readExact(_ fd: Int32, _ n: Int) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: n)
        var got = 0
        while got < n {
            let r = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, n - got) }
            if r <= 0 { return nil }
            got += r
        }
        return buf
    }

    private static func send(_ fd: Int32, _ b: [UInt8]) { _ = b.withUnsafeBytes { write(fd, $0.baseAddress, b.count) } }

    /// A write to a connection the peer already closed must fail, not kill FiveT with SIGPIPE
    /// (Lighthouse closes connections mid-page; seen 2026-12-10: FiveT died silently with the proxy on).
    private static func noSigPipe(_ fd: Int32) {
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    private static func serve(_ c: Int32) {
        defer { close(c) }
        noSigPipe(c)
        var tv = timeval(tv_sec: 15, tv_usec: 0)
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        // Greeting: VER NMETHODS METHODS...; only "no authentication" (0) is offered back.
        guard let h = readExact(c, 2), h[0] == 5, let m = readExact(c, Int(h[1])), m.contains(0) else { send(c, [5, 0xFF]); return }
        send(c, [5, 0])
        guard let q = readExact(c, 4), q[0] == 5, q[1] == 1 else { send(c, [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]); return }
        var host = ""
        switch q[3] {
        case 1:
            guard let a = readExact(c, 4) else { return }
            host = a.map(String.init).joined(separator: ".")
        case 3:
            guard let l = readExact(c, 1), let n = readExact(c, Int(l[0])) else { return }
            host = String(decoding: n, as: UTF8.self)
        case 4:
            guard let a = readExact(c, 16) else { return }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            _ = a.withUnsafeBytes { inet_ntop(AF_INET6, $0.baseAddress, &buf, socklen_t(buf.count)) }
            host = String(cString: buf)
        default: send(c, [5, 8, 0, 1, 0, 0, 0, 0, 0, 0]); return
        }
        guard let p = readExact(c, 2) else { return }
        let port = UInt16(p[0]) << 8 | UInt16(p[1])
        guard let out = openDirect(host: host, port: port) else { send(c, [5, 4, 0, 1, 0, 0, 0, 0, 0, 0]); return }
        defer { close(out) }
        send(c, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        var none = timeval(tv_sec: 0, tv_usec: 0)
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &none, socklen_t(MemoryLayout<timeval>.size))
        Thread.detachNewThread { pipe(out, c) }
        pipe(c, out)
    }

    /// Copies until either side closes, then shuts both so the twin loop ends too.
    private static func pipe(_ from: Int32, _ to: Int32) {
        var buf = [UInt8](repeating: 0, count: 16384)
        while true {
            let n = buf.withUnsafeMutableBytes { read(from, $0.baseAddress, $0.count) }
            if n <= 0 { break }
            var sent = 0
            while sent < n {
                let w = buf.withUnsafeBytes { write(to, $0.baseAddress! + sent, n - sent) }
                if w <= 0 { shutdown(from, SHUT_RDWR); shutdown(to, SHUT_RDWR); return }
                sent += w
            }
        }
        shutdown(from, SHUT_RDWR); shutdown(to, SHUT_RDWR)
    }

    /// A connected socket to host:port bound to the physical card, or nil.
    private static func openDirect(host: String, port: UInt16) -> Int32? {
        guard let card = NetworkIdentity.physicalInterface() else { return nil }
        let idx = if_nametoindex(card)
        guard idx != 0 else { return nil }
        var addrs = [host]
        if !NetTools.isIPv4(host) && !host.contains(":") {
            // The router's DNS first (it is on the LAN, so off the VPN), like fetch_direct.
            if let router = NetworkIdentity.read()?.routerIP, let ip = NetTools.query(host: host, server: router).addresses.first {
                addrs = [ip]
            } else {
                addrs = NetTools.systemResolve(host: host).addresses
            }
        }
        for a in addrs {
            var hints = addrinfo(); hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_NUMERICHOST
            var res: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(a, String(port), &hints, &res) == 0, let ai = res else { continue }
            defer { freeaddrinfo(res) }
            let s = socket(ai.pointee.ai_family, SOCK_STREAM, 0)
            if s < 0 { continue }
            noSigPipe(s)
            var i = idx
            let isV6 = ai.pointee.ai_family == AF_INET6
            setsockopt(s, isV6 ? IPPROTO_IPV6 : IPPROTO_IP, isV6 ? IPV6_BOUND_IF : IP_BOUND_IF, &i, socklen_t(MemoryLayout<UInt32>.size))
            if Darwin.connect(s, ai.pointee.ai_addr, ai.pointee.ai_addrlen) == 0 { return s }
            close(s)
        }
        return nil
    }
}
