import Cocoa
import Carbon
import WebKit

// Native macOS Menu Bar + Global Hotkey + Frosted-Glass Floating Sidecar Panel for `tapy dock`.
// - Lives cleanly in the macOS Menu Bar (NSStatusItem)
// - System-wide global toggle hotkey via Carbon RegisterEventHotKey (default: ⌘⇧T, or --hotkey opt-space)
// - Closing the panel hides it back to the Menu Bar for instant <10ms toggle!

let cliArgs = CommandLine.arguments
if cliArgs.contains("--check") {
    print("ok")
    exit(0)
}

guard let urlIdx = cliArgs.firstIndex(of: "--url"), urlIdx + 1 < cliArgs.count,
      let targetURL = URL(string: cliArgs[urlIdx + 1]) else {
    fputs("Usage: tapy-dock --url http://127.0.0.1:<port> [--hotkey cmd-shift-t|opt-space] [--start-hidden] [--no-menubar]\n", stderr)
    exit(1)
}

let hotkeySpec = cliArgs.firstIndex(of: "--hotkey")
    .flatMap { $0 + 1 < cliArgs.count ? cliArgs[$0 + 1] : nil } ?? "cmd-shift-t"
let startHidden = cliArgs.contains("--start-hidden")
let disableMenubar = cliArgs.contains("--no-menubar")

// Global toggle bridge for Carbon C callback
nonisolated(unsafe) var globalToggleHandler: (() -> Void)?

private func carbonHotKeyCallback(
    _ nextHandler: EventHandlerCallRef?,
    _ theEvent: EventRef?,
    _ userData: UnsafeMutableRawPointer?
) -> OSStatus {
    DispatchQueue.main.async {
        globalToggleHandler?()
    }
    return noErr
}

@MainActor
final class DockDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate {
    let targetURL: URL
    let hotkeySpec: String
    let startHidden: Bool
    let disableMenubar: Bool

    var panel: NSPanel!
    var webView: WKWebView!
    var statusItem: NSStatusItem?
    var hotKeyRef: EventHotKeyRef?
    var lastAppBundle = ""
    var lastAppName = ""
    var pageLoaded = false

    init(targetURL: URL, hotkeySpec: String, startHidden: Bool, disableMenubar: Bool) {
        self.targetURL = targetURL
        self.hotkeySpec = hotkeySpec
        self.startHidden = startHidden
        self.disableMenubar = disableMenubar
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupPanel()
        if !disableMenubar {
            setupMenuBar()
        }
        registerGlobalHotkey()
        setupWorkspaceObserver()

        webView.load(URLRequest(url: targetURL))
        if !startHidden {
            showPanel()
        }
    }

    private func setupPanel() {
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
    }

    private func makeMenuBarIcon() -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let img = NSImage(size: size, flipped: false) { _ in
            NSColor.labelColor.set()
            let center = NSPoint(x: 9.0, y: 9.0)

            // Outer sweeping tap ripple arc (~322 deg, tight symmetrical gap cradling the 45 deg orbit dot)
            let outer = NSBezierPath()
            outer.appendArc(withCenter: center, radius: 7.3, startAngle: 64, endAngle: 26, clockwise: false)
            outer.lineWidth = 1.35
            outer.lineCapStyle = .round
            outer.stroke()

            // Inner 4-segment signal ring
            for startDeg in [18.0, 108.0, 198.0, 288.0] {
                let seg = NSBezierPath()
                seg.appendArc(withCenter: center, radius: 4.65, startAngle: startDeg, endAngle: startDeg + 50.0, clockwise: false)
                seg.lineWidth = 1.25
                seg.lineCapStyle = .round
                seg.stroke()
            }

            // Center solid node
            let core = NSBezierPath(ovalIn: NSRect(x: center.x - 2.15, y: center.y - 2.15, width: 4.3, height: 4.3))
            core.fill()

            // Top-right live orbit dot (45 deg)
            let rad = 45.0 * Double.pi / 180.0
            let dx = CGFloat(cos(rad) * 7.3)
            let dy = CGFloat(sin(rad) * 7.3)
            let dot = NSBezierPath(ovalIn: NSRect(x: center.x + dx - 1.25, y: center.y + dy - 1.25, width: 2.5, height: 2.5))
            dot.fill()

            return true
        }
        img.isTemplate = true
        img.accessibilityDescription = "tapy"
        return img
    }

    private func setupMenuBar() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = item.button {
            button.image = makeMenuBarIcon()
            button.toolTip = "tapy sidecar (\(hotkeyLabel()))"
            button.action = #selector(statusBarClicked(_:))
            button.target = self
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }
        statusItem = item
    }

    private func buildStatusMenu() -> NSMenu {
        let menu = NSMenu()
        let toggleTitle = panel.isVisible ? "Hide Sidecar (\(hotkeyLabel()))" : "Show Sidecar (\(hotkeyLabel()))"
        let toggleItem = NSMenuItem(title: toggleTitle, action: #selector(menuTogglePanel), keyEquivalent: "")
        toggleItem.target = self
        menu.addItem(toggleItem)

        let resniffItem = NSMenuItem(title: "Refresh Context", action: #selector(menuResniff), keyEquivalent: "")
        resniffItem.target = self
        menu.addItem(resniffItem)

        menu.addItem(NSMenuItem.separator())

        let quitItem = NSMenuItem(title: "Quit tapy", action: #selector(menuQuit), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)
        return menu
    }

    @objc private func statusBarClicked(_ sender: NSStatusBarButton) {
        if let ev = NSApp.currentEvent, ev.type == .rightMouseUp || ev.modifierFlags.contains(.control) {
            let menu = buildStatusMenu()
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.height + 4), in: sender)
        } else {
            togglePanel()
        }
    }

    @objc private func menuTogglePanel() {
        togglePanel()
    }

    @objc private func menuResniff() {
        webView.evaluateJavaScript("if (typeof refreshContext === 'function') refreshContext();", completionHandler: nil)
    }

    @objc private func menuQuit() {
        NSApp.terminate(nil)
    }

    private func hotkeyLabel() -> String {
        hotkeySpec == "opt-space" ? "⌥Space" : "⌘⇧T"
    }

    private func registerGlobalHotkey() {
        globalToggleHandler = { [weak self] in
            Task { @MainActor [weak self] in
                self?.togglePanel()
            }
        }

        var eventSpec = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )
        InstallEventHandler(
            GetApplicationEventTarget(),
            carbonHotKeyCallback,
            1,
            &eventSpec,
            nil,
            nil
        )

        let (keyCode, modifiers): (UInt32, UInt32) = hotkeySpec == "opt-space"
            ? (UInt32(kVK_Space), UInt32(optionKey))
            : (UInt32(kVK_ANSI_T), UInt32(cmdKey | shiftKey))

        let hotKeyID = EventHotKeyID(signature: OSType(0x54415059), id: 1) // "TAPY"
        RegisterEventHotKey(
            keyCode,
            modifiers,
            hotKeyID,
            GetApplicationEventTarget(),
            0,
            &hotKeyRef
        )
    }

    func togglePanel() {
        if panel.isVisible {
            panel.orderOut(nil)
        } else {
            showPanel()
        }
    }

    func showPanel() {
        panel.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        webView.evaluateJavaScript("document.getElementById('promptInput')?.focus();", completionHandler: nil)
    }

    private func setupWorkspaceObserver() {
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

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if disableMenubar {
            NSApp.terminate(nil)
            return true
        }
        // Hide back into Menu Bar so ⌘⇧T / menu click reopens instantaneously
        panel.orderOut(nil)
        return false
    }
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let delegate = DockDelegate(
        targetURL: targetURL,
        hotkeySpec: hotkeySpec,
        startHidden: startHidden,
        disableMenubar: disableMenubar
    )
    app.delegate = delegate
    app.run()
}
