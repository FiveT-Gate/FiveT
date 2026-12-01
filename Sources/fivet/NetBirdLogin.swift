import AppKit
import WebKit

/// Types NetBird's SSO login into its web page, in a hidden web view that keeps no cookies: the page asks for an email and
/// a password, then (when the account has one) a one-time code, then maybe a "Grant access" button. The page is read
/// every 0.7 s and answered by what it shows now, so a different order or an extra step still works. Each answer is sent
/// once: a page that asks again for the password means it was refused, and the driver stops instead of trying again
/// (a login service locks an account after a few wrong tries). The password and the code are never logged.
@MainActor
final class NetBirdLogin: NSObject {
    private let email: String
    private let password: String
    private let secret: String
    private var web: WKWebView?
    private var window: NSWindow?
    private var stopped = false

    init(email: String, password: String, secret: String) {
        self.email = email
        self.password = password
        self.secret = secret
    }

    func stop() { stopped = true }

    /// The login link in NetBird's output ("…use this URL to log in: https://host/oauth2/device/auth?user_code=ABCD-EFGH").
    nonisolated static func loginURL(in text: String) -> URL? {
        for raw in text.split(whereSeparator: { $0.isWhitespace }) where raw.hasPrefix("http") {
            let s = raw.trimmingCharacters(in: CharacterSet(charactersIn: ".,;)\"'"))
            if s.contains("user_code") || s.contains("/oauth2/") || s.contains("device"), let u = URL(string: s) { return u }
        }
        return nil
    }

    /// What the page shows, as the probe script reports it.
    struct Page: Equatable {
        var url = ""
        var title = ""
        var text = ""
        var hasPassword = false
        var hasEmail = false
        var hasCode = false
        var button = ""
    }

    /// Runs the login. Returns nil when the page is done (NetBird's own command decides whether the login worked: `until`
    /// turns true when that command has ended), otherwise the reason it gave up.
    func run(url: URL, until finished: @escaping () -> Bool, timeout: TimeInterval = 150) async -> String? {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let w = WKWebView(frame: NSRect(x: 0, y: 0, width: 900, height: 700), configuration: config)
        // A web view that is in no window may stop running scripts: it sits in a window that is never shown.
        let win = NSWindow(contentRect: NSRect(x: -3000, y: -3000, width: 900, height: 700), styleMask: [.borderless], backing: .buffered, defer: false)
        win.contentView = w
        win.isReleasedWhenClosed = false
        web = w
        window = win
        defer { w.stopLoading(); win.contentView = nil; win.close(); web = nil; window = nil }
        w.load(URLRequest(url: url))

        var sentCredentials: Date?
        var sentEmail: Date?
        var sentCode: Date?
        var codesSent = 0
        var approved = false
        var unknownSince: Date?
        let started = Date()
        while !stopped, !finished(), Date().timeIntervalSince(started) < timeout {
            try? await Task.sleep(nanoseconds: 700_000_000)
            guard let page = await probe() else { continue }
            // The page's own "done" message (NetBird's command also ends, which is what really counts).
            if !page.hasPassword, !page.hasCode, !page.hasEmail, page.button.isEmpty, sentCredentials != nil || sentCode != nil,
               page.text.range(of: "success|logged in|you can (now )?close|authentication complete|is connected", options: [.regularExpression, .caseInsensitive]) != nil { return nil }

            if page.hasPassword {
                if let at = sentCredentials, Date().timeIntervalSince(at) > 12 { return "The login page refused the email or password. Check them in FiveT." }
                if sentCredentials == nil {
                    sentCredentials = Date()
                    await fill(email: email, password: password)
                }
                unknownSince = nil
            } else if page.hasCode {
                guard !secret.isEmpty else { return "The login page asks for a one-time code, and no 2FA secret is saved in FiveT." }
                if let at = sentCode, Date().timeIntervalSince(at) < 6 { continue }   // still waiting for the answer to the last one
                if codesSent >= 2 { return "The login page refused the one-time code twice. Check the 2FA secret and the Mac's clock." }
                // A code in its last seconds may run out before the page checks it: wait for the next one.
                if TOTP.secondsRemaining() <= 4 { try? await Task.sleep(nanoseconds: 4_500_000_000) }
                guard let code = TOTP.code(secret: secret) else { return "The saved 2FA secret is not a valid secret." }
                sentCode = Date()
                codesSent += 1
                await fill(code: code)
                unknownSince = nil
            } else if page.hasEmail, sentEmail == nil {
                // An email first, the password on the next page.
                sentEmail = Date()
                await fill(email: email, password: "")
            } else if !page.button.isEmpty, !approved {
                approved = true
                await click(text: page.button)
                unknownSince = nil
            } else {
                if unknownSince == nil { unknownSince = Date() }
                // A page that shows nothing to answer for 50 s: tell what it is, so the cause can be seen.
                if let u = unknownSince, Date().timeIntervalSince(u) > 50, sentCredentials != nil || approved {
                    return "The login page stopped at: \(page.title) \(page.text.prefix(120))"
                }
                if let u = unknownSince, Date().timeIntervalSince(u) > 50 {
                    return "The login page showed nothing FiveT could fill in: \(page.title) \(page.text.prefix(120))"
                }
            }
        }
        if stopped || finished() { return nil }
        return "The login did not finish in \(Int(timeout)) seconds."
    }

    // MARK: Page scripts

    private static let probeScript = """
    (function(){
      function vis(e){var r=e.getBoundingClientRect();var s=getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none';}
      var ins=[].slice.call(document.querySelectorAll('input')).filter(vis);
      var pass=ins.some(function(e){return e.type==='password';});
      function isCode(e){
        if(e.type==='password'||e.type==='hidden'||e.type==='checkbox'||e.type==='submit')return false;
        var k=(e.name+' '+e.id+' '+(e.autocomplete||'')+' '+(e.placeholder||'')+' '+(e.getAttribute('aria-label')||'')).toLowerCase();
        return /one-time|otp|totp|2fa|mfa|token|verification|code|passcode|authenticator/.test(k)||(e.inputMode==='numeric'&&e.maxLength>=1&&e.maxLength<=8);
      }
      var code=!pass&&ins.some(isCode);
      var email=!pass&&!code&&ins.some(function(e){return e.type==='email'||e.type==='text'||/login|user|email/.test((e.name+e.id).toLowerCase());});
      var btn='';
      if(!pass&&!code&&!email){
        var bs=[].slice.call(document.querySelectorAll('button,input[type=submit],a.btn,a[role=button]')).filter(vis);
        var want=/grant|allow|approve|authori[sz]e|accept|continue|confirm|yes/i;
        for(var i=0;i<bs.length;i++){var t=(bs[i].innerText||bs[i].value||'').trim();if(want.test(t)&&t.length<40){btn=t;break;}}
      }
      return JSON.stringify({url:location.href,title:document.title,text:(document.body?document.body.innerText:'').replace(/\\s+/g,' ').slice(0,300),hasPassword:pass,hasEmail:email,hasCode:code,button:btn});
    })()
    """

    private func probe() async -> Page? {
        guard let w = web, let raw = try? await w.evaluateJavaScript(Self.probeScript) as? String,
              let data = raw.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        return Page(url: o["url"] as? String ?? "", title: o["title"] as? String ?? "", text: o["text"] as? String ?? "",
                    hasPassword: o["hasPassword"] as? Bool ?? false, hasEmail: o["hasEmail"] as? Bool ?? false,
                    hasCode: o["hasCode"] as? Bool ?? false, button: o["button"] as? String ?? "")
    }

    /// Quotes a value for a script (JSON string syntax is valid JavaScript).
    private func quoted(_ s: String) -> String {
        guard let d = try? JSONSerialization.data(withJSONObject: [s]), let t = String(data: d, encoding: .utf8) else { return "\"\"" }
        return String(t.dropFirst().dropLast())
    }

    private static let setter = """
    function nbSet(e,v){var d=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value');d.set.call(e,v);
      e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));}
    function nbVis(e){var r=e.getBoundingClientRect();var s=getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none';}
    function nbSubmit(from){
      var f=from&&from.form;
      var b=(f?[].slice.call(f.querySelectorAll('button,input[type=submit]')):[].slice.call(document.querySelectorAll('button,input[type=submit]'))).filter(nbVis);
      var pick=b.filter(function(x){return x.type==='submit'||!x.type||x.type==='button';})[0];
      if(pick){pick.click();}else if(f){f.requestSubmit?f.requestSubmit():f.submit();}
    }
    """

    private func fill(email: String, password: String) async {
        let js = Self.setter + """
        var ins=[].slice.call(document.querySelectorAll('input')).filter(nbVis);
        var pw=ins.filter(function(e){return e.type==='password';})[0];
        var em=ins.filter(function(e){return e.type==='email'||e.type==='text'||/login|user|email/.test((e.name+e.id).toLowerCase());})[0];
        if(em){nbSet(em,\(quoted(email)));}
        if(pw){nbSet(pw,\(quoted(password)));}
        nbSubmit(pw||em);
        """
        _ = try? await web?.evaluateJavaScript("(function(){" + js + "})()")
    }

    private func fill(code: String) async {
        let js = Self.setter + """
        var ins=[].slice.call(document.querySelectorAll('input')).filter(nbVis).filter(function(e){return e.type!=='hidden'&&e.type!=='checkbox'&&e.type!=='submit'&&e.type!=='password';});
        var boxes=ins.filter(function(e){return e.maxLength===1;});
        var code=\(quoted(code));
        if(boxes.length>=code.length){for(var i=0;i<code.length;i++){nbSet(boxes[i],code[i]);}}
        else if(ins[0]){nbSet(ins[0],code);}
        nbSubmit(ins[0]);
        """
        _ = try? await web?.evaluateJavaScript("(function(){" + js + "})()")
    }

    private func click(text: String) async {
        let js = """
        (function(){var t=\(quoted(text));
          var bs=[].slice.call(document.querySelectorAll('button,input[type=submit],a.btn,a[role=button]'));
          for(var i=0;i<bs.length;i++){if(((bs[i].innerText||bs[i].value||'').trim())===t){bs[i].click();return;}}})()
        """
        _ = try? await web?.evaluateJavaScript(js)
    }
}
