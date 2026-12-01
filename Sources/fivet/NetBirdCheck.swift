import AppKit

#if !DISTRIBUTION
/// `FiveT --check-netbird-login URL EMAIL PASSWORD [SECRET]`: runs the login driver on a page (a local stand-in for NetBird's
/// login service) and prints how it ended. Never touches NetBird itself.
enum NetBirdLoginCheck {
    static func run(_ a: [String]) -> Never {
        guard a.count >= 3, let url = URL(string: a[0]) else { print("usage: --check-netbird-login URL EMAIL PASSWORD [SECRET]"); exit(2) }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        Task { @MainActor in
            let d = NetBirdLogin(email: a[1], password: a[2], secret: a.count > 3 ? a[3] : "")
            let r = await d.run(url: url, until: { false }, timeout: 45)
            print(r.map { "FAIL: \($0)" } ?? "PASS: the login page was filled in and finished")
            exit(r == nil ? 0 : 1)
        }
        app.run()
        exit(0)
    }
}
#endif
