import Cocoa
import WebKit

// Native macOS Frosted-Glass Floating Sidecar Panel for `tapy dock`.
// Uses NSVisualEffectView (.hudWindow) + transparent WKWebView + fullSizeContentView
// for a true Apple-native Spotlight/Raycast floating utility look.

let cliArgs = CommandLine.arguments
if cliArgs.contains("--check") {
    print("ok")
    exit(0)
}

guard let urlIdx = cliArgs.firstIndex(of: "--url"), urlIdx + 1 < cliArgs.count,
      let targetURL = URL(string: cliArgs[urlIdx + 1]) else {
    fputs("Usage: tapy-dock --url http://127.0.0.1:<port>\n", stderr)
    exit(1)
}

@MainActor
final class DockDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate {
    let targetURL: URL
    var panel: NSPanel!
    var webView: WKWebView!
    var lastAppBundle = ""
    var lastAppName = ""
    var pageLoaded = false

    init(targetURL: URL) {
        self.targetURL = targetURL
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let width: CGFloat = 396
        let height: CGFloat = 660
        let screenFrame = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let originX = screenFrame.maxX - width - 18
        let originY = screenFrame.midY - (height / 2)
        let rect = NSRect(x: originX, y: originY, width: width, height: height)

        let style: NSWindow.StyleMask = [
            .titled,
            .closable,
            .resizable,
            .fullSizeContentView,
            .nonactivatingPanel
        ]
        panel = NSPanel(contentRect: rect, styleMask: style, backing: .buffered, defer: false)
        panel.title = "tapy"
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.standardWindowButton(.miniaturizeButton)?.isHidden = true
        panel.standardWindowButton(.zoomButton)?.isHidden = true
        panel.isFloatingPanel = true
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.appearance = NSAppearance(named: .darkAqua)
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.minSize = NSSize(width: 340, height: 480)
        panel.isMovableByWindowBackground = true
        panel.delegate = self

        let visualEffect = NSVisualEffectView(frame: NSRect(origin: .zero, size: rect.size))
        visualEffect.autoresizingMask = [.width, .height]
        visualEffect.material = .hudWindow
        visualEffect.blendingMode = .behindWindow
        visualEffect.state = .active
        visualEffect.wantsLayer = true
        visualEffect.layer?.cornerRadius = 14
        visualEffect.layer?.masksToBounds = true
        panel.contentView = visualEffect

        let config = WKWebViewConfiguration()
        webView = WKWebView(frame: visualEffect.bounds, configuration: config)
        webView.autoresizingMask = [.width, .height]
        webView.navigationDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
        visualEffect.addSubview(webView)

        if let front = NSWorkspace.shared.frontmostApplication {
            let name = front.localizedName ?? ""
            let bundle = front.bundleIdentifier ?? ""
            if !name.lowercased().contains("tapy-dock") {
                lastAppName = name
                lastAppBundle = bundle
            }
        }

        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] note in
            guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else {
                return
            }
            let name = app.localizedName ?? ""
            let bundle = app.bundleIdentifier ?? ""
            if name.isEmpty || name.lowercased().contains("tapy-dock") {
                return
            }
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                self.lastAppName = name
                self.lastAppBundle = bundle
                self.pushActiveAppToWebView()
            }
        }

        webView.load(URLRequest(url: targetURL))
        panel.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        pageLoaded = true
        pushActiveAppToWebView()
    }

    func pushActiveAppToWebView() {
        guard pageLoaded, !lastAppName.isEmpty else { return }
        let escBundle = lastAppBundle
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "'", with: "\\'")
        let escName = lastAppName
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "'", with: "\\'")
        let js = "if (window.__tapyActiveAppChanged) window.__tapyActiveAppChanged('\(escBundle)', '\(escName)');"
        webView.evaluateJavaScript(js, completionHandler: nil)
    }

    func windowWillClose(_ notification: Notification) {
        NSApp.terminate(nil)
    }
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let delegate = DockDelegate(targetURL: targetURL)
    app.delegate = delegate
    app.run()
}
