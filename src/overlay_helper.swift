import Cocoa
import Carbon
import WebKit
import ApplicationServices
import Vision
import ImageIO

// Native macOS Menu Bar + Global Hotkeys (⌘⇧T Dock, ⌘⇧H Hover Lens, ⌘⇧X Area Select) + Frosted-Glass Sidecar & Cursor Tooltip.
// - Lives cleanly in the macOS Menu Bar (NSStatusItem)
// - Hover Lens tracks mouse movement at 60fps: hides on move, reads element under cursor on stop (~320ms dwell)
//   via macOS Accessibility API (~4ms) + cropped 360x110 Apple Vision Neural Engine OCR fallback (~80ms),
//   then displays a humanized 1-line summary right beside the cursor without stealing focus or clicks!
// - Area Select (⌘⇧X or ✂️ Area) opens macOS native crosshair drag-selection, runs instant Neural Engine OCR
//   (with automatic cropped Vision LLM fallback for charts/UI/images), shows the explanation right at the cursor,
//   and syncs the turn into the Dock chat for follow-up questions.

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

// Global toggle bridges for Carbon C callback (id 1 = Dock, id 2 = Hover Lens, id 3 = Area Select)
nonisolated(unsafe) var globalToggleHandler: (() -> Void)?
nonisolated(unsafe) var globalHoverToggleHandler: (() -> Void)?
nonisolated(unsafe) var globalRegionHandler: (() -> Void)?

private func carbonHotKeyCallback(
    _ nextHandler: EventHandlerCallRef?,
    _ theEvent: EventRef?,
    _ userData: UnsafeMutableRawPointer?
) -> OSStatus {
    var hkID = EventHotKeyID()
    if let ev = theEvent {
        GetEventParameter(
            ev,
            EventParamName(kEventParamDirectObject),
            EventParamType(typeEventHotKeyID),
            nil,
            MemoryLayout<EventHotKeyID>.size,
            nil,
            &hkID
        )
    }
    DispatchQueue.main.async {
        if hkID.id == 2 {
            globalHoverToggleHandler?()
        } else if hkID.id == 3 {
            globalRegionHandler?()
        } else {
            globalToggleHandler?()
        }
    }
    return noErr
}

// MARK: - Accessibility & Cropped Cursor OCR Helpers (off main-actor safe)

private func axStringAttr(_ elem: AXUIElement, _ attr: String) -> String {
    var ref: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, attr as CFString, &ref) == .success, let val = ref else {
        return ""
    }
    if let s = val as? String {
        return s.trimmingCharacters(in: .whitespacesAndNewlines)
    }
    if let num = val as? NSNumber {
        return num.stringValue
    }
    return ""
}

private struct CursorReadResult: Sendable {
    let app: String
    let role: String
    let text: String
    let preview: String
}

private func readAccessibilityAt(cgX: Float, cgY: Float) -> CursorReadResult {
    let sysWide = AXUIElementCreateSystemWide()
    var hit: AXUIElement?
    let err = AXUIElementCopyElementAtPosition(sysWide, cgX, cgY, &hit)
    guard err == .success, let elem = hit else {
        return CursorReadResult(app: "", role: "", text: "", preview: "")
    }

    var pid: pid_t = 0
    AXUIElementGetPid(elem, &pid)
    let appName = NSRunningApplication(processIdentifier: pid)?.localizedName ?? ""

    let rawRole = axStringAttr(elem, kAXRoleAttribute)
    let role = rawRole.replacingOccurrences(of: "AX", with: "")
    let title = axStringAttr(elem, kAXTitleAttribute)
    let desc = axStringAttr(elem, kAXDescriptionAttribute)
    let help = axStringAttr(elem, kAXHelpAttribute)
    let selected = axStringAttr(elem, kAXSelectedTextAttribute)
    let value = axStringAttr(elem, kAXValueAttribute)

    var parts: [String] = []
    for p in [selected, title, desc, help, value] {
        let clean = p.trimmingCharacters(in: .whitespacesAndNewlines)
        if !clean.isEmpty && !parts.contains(clean) {
            parts.append(String(clean.prefix(260)))
        }
    }

    // Walk up 1 parent if element itself had no label (common on icon buttons & links).
    if parts.isEmpty {
        var parentRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(elem, kAXParentAttribute as CFString, &parentRef) == .success,
           let pRef = parentRef {
            let parent = pRef as! AXUIElement
            for attr in [kAXTitleAttribute, kAXDescriptionAttribute, kAXValueAttribute] {
                let s = axStringAttr(parent, attr)
                if !s.isEmpty {
                    parts.append(String(s.prefix(240)))
                    break
                }
            }
        }
    }

    let joined = parts.joined(separator: " — ")
    let preview = parts.first.map { String($0.prefix(44)) } ?? (role.isEmpty ? appName : "\(appName) · \(role)")
    return CursorReadResult(app: appName, role: role, text: String(joined.prefix(400)), preview: preview)
}

private func downscaleJPEGInPlace(at path: String, maxPixelSize: Int = 640) {
    let url = URL(fileURLWithPath: path)
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil) else { return }
    let opts: [CFString: Any] = [
        kCGImageSourceCreateThumbnailFromImageAlways: true,
        kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
        kCGImageSourceCreateThumbnailWithTransform: true
    ]
    guard let thumb = CGImageSourceCreateThumbnailAtIndex(src, 0, opts as CFDictionary),
          let dest = CGImageDestinationCreateWithURL(url as CFURL, "public.jpeg" as CFString, 1, nil) else {
        return
    }
    let saveOpts: [CFString: Any] = [kCGImageDestinationLossyCompressionQuality: 0.68]
    CGImageDestinationAddImage(dest, thumb, saveOpts as CFDictionary)
    CGImageDestinationFinalize(dest)
}

private func ocrImageFile(at path: String, maxChars: Int) -> String {
    let url = URL(fileURLWithPath: path)
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
          let img = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
        return ""
    }

    var lines: [(y: CGFloat, text: String)] = []
    let req = VNRecognizeTextRequest { r, _ in
        guard let obs = r.results as? [VNRecognizedTextObservation] else { return }
        for item in obs {
            if let top = item.topCandidates(1).first {
                let t = top.string.trimmingCharacters(in: .whitespacesAndNewlines)
                if !t.isEmpty { lines.append((item.boundingBox.origin.y, t)) }
            }
        }
    }
    req.recognitionLevel = .fast
    req.usesLanguageCorrection = false
    let handler = VNImageRequestHandler(cgImage: img, options: [:])
    try? handler.perform([req])
    lines.sort { $0.y > $1.y }
    return String(lines.map { $0.text }.joined(separator: "\n").prefix(maxChars))
}

private func readCroppedCursorOCR(cgX: Int, cgY: Int) -> String {
    let w = 360
    let h = 110
    let rx = max(0, cgX - w / 2)
    let ry = max(0, cgY - h / 2)
    let tmp = "/tmp/tapy-hover-\(ProcessInfo.processInfo.processIdentifier)-\(Int.random(in: 1000...9999)).jpg"
    defer { try? FileManager.default.removeItem(atPath: tmp) }

    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    proc.arguments = ["-x", "-R", "\(rx),\(ry),\(w),\(h)", "-t", "jpg", tmp]
    do {
        try proc.run()
        proc.waitUntilExit()
    } catch {
        return ""
    }
    guard proc.terminationStatus == 0 else { return "" }
    return ocrImageFile(at: tmp, maxChars: 340).replacingOccurrences(of: "\n", with: " ")
}

// MARK: - Floating Frosted-Glass Cursor Tooltip (60fps Mouse Tracker)

@MainActor
final class HoverLensController {
    let baseURL: URL
    var authToken: String = ""
    private(set) var enabled: Bool = false

    private var hud: NSPanel!
    private var dotView: NSView!
    private var label: NSTextField!
    private var globalMonitor: Any?
    private var localMonitor: Any?
    private var dwellTimer: Timer?
    private var anchorPoint: NSPoint = .zero
    private var hoverGeneration: Int = 0
    private var currentTask: URLSessionDataTask?
    private var regionSelectionInFlight: Bool = false
    private var regionDismissGlobal: Any?
    private var regionDismissLocal: Any?
    private var regionDismissTimer: Timer?
    weak var dockPanel: NSPanel?
    var onStateChanged: ((Bool) -> Void)?
    var onHoverResult: ((String, String, String) -> Void)?
    var onRegionResult: ((String, String, String, Double) -> Void)?
    var onRegionCancelled: (() -> Void)?

    init(baseURL: URL) {
        self.baseURL = baseURL
        setupHUD()
    }

    private func setupHUD() {
        let rect = NSRect(x: 0, y: 0, width: 240, height: 34)
        hud = NSPanel(
            contentRect: rect,
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        hud.isFloatingPanel = true
        hud.level = .statusBar
        hud.ignoresMouseEvents = true
        hud.hasShadow = true
        hud.isOpaque = false
        hud.backgroundColor = .clear
        hud.hidesOnDeactivate = false
        hud.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        hud.appearance = NSAppearance(named: .darkAqua)

        let fx = NSVisualEffectView(frame: rect)
        fx.autoresizingMask = [.width, .height]
        fx.material = .hudWindow
        fx.blendingMode = .behindWindow
        fx.state = .active
        fx.wantsLayer = true
        fx.layer?.cornerRadius = 10
        fx.layer?.masksToBounds = true
        fx.layer?.borderWidth = 1
        fx.layer?.borderColor = NSColor(calibratedRed: 0.13, green: 0.83, blue: 0.93, alpha: 0.38).cgColor
        hud.contentView = fx

        dotView = NSView(frame: NSRect(x: 11, y: 14, width: 7, height: 7))
        dotView.wantsLayer = true
        dotView.layer?.cornerRadius = 3.5
        dotView.layer?.backgroundColor = NSColor(calibratedRed: 0.13, green: 0.83, blue: 0.93, alpha: 1.0).cgColor
        fx.addSubview(dotView)

        label = NSTextField(wrappingLabelWithString: "")
        label.font = NSFont.systemFont(ofSize: 12, weight: .medium)
        label.textColor = NSColor(calibratedWhite: 0.95, alpha: 1.0)
        label.backgroundColor = .clear
        label.isBezeled = false
        label.isEditable = false
        label.isSelectable = false
        label.maximumNumberOfLines = 3
        label.lineBreakMode = .byWordWrapping
        fx.addSubview(label)
    }

    func setEnabled(_ on: Bool, token: String? = nil) {
        if let t = token, !t.isEmpty {
            self.authToken = t
        }
        guard enabled != on else { return }
        enabled = on
        if on {
            startMonitoring()
            showTransientBadge("Hover Lens ON — rest cursor to explain (⌘⇧H off)")
        } else {
            stopMonitoring()
            hideHUD()
        }
        onStateChanged?(enabled)
    }

    func toggle() {
        setEnabled(!enabled)
    }

    private func startMonitoring() {
        stopMonitoring()
        globalMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.mouseMoved, .leftMouseDragged, .scrollWheel]) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handleMouseActivity()
            }
        }
        localMonitor = NSEvent.addLocalMonitorForEvents(matching: [.mouseMoved, .leftMouseDragged, .scrollWheel]) { [weak self] ev in
            Task { @MainActor [weak self] in
                self?.handleMouseActivity()
            }
            return ev
        }
    }

    private func stopMonitoring() {
        if let m = globalMonitor { NSEvent.removeMonitor(m); globalMonitor = nil }
        if let m = localMonitor { NSEvent.removeMonitor(m); localMonitor = nil }
        dwellTimer?.invalidate()
        dwellTimer = nil
        currentTask?.cancel()
        currentTask = nil
    }

    private func handleMouseActivity() {
        guard enabled, !regionSelectionInFlight else { return }
        let pt = NSEvent.mouseLocation
        let dist = hypot(pt.x - anchorPoint.x, pt.y - anchorPoint.y)
        if dist > 8 {
            hideHUD()
            currentTask?.cancel()
            currentTask = nil
            hoverGeneration += 1
        }
        anchorPoint = pt
        dwellTimer?.invalidate()
        dwellTimer = Timer.scheduledTimer(withTimeInterval: 0.34, repeats: false) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.triggerHoverInspect()
            }
        }
    }

    private func triggerHoverInspect() {
        guard enabled else { return }
        let pt = NSEvent.mouseLocation

        // Skip hovering over tapy's own Dock window so it never gets in the way while chatting.
        if let dock = dockPanel, dock.isVisible, dock.frame.contains(pt) {
            return
        }

        let gen = hoverGeneration
        let primaryHeight = NSScreen.screens.first?.frame.height ?? 900
        let cgX = Float(pt.x)
        let cgY = Float(primaryHeight - pt.y)

        // Step 1: Fast native macOS Accessibility lookup (~4ms)
        var read = readAccessibilityAt(cgX: cgX, cgY: cgY)
        if !read.preview.isEmpty {
            showHUD(text: "\(read.preview) …", at: pt, loading: true)
        }

        let token = self.authToken
        let hoverEndpoint = self.baseURL.appendingPathComponent("api/hover")
        let fallbackApp = NSWorkspace.shared.frontmostApplication?.localizedName ?? ""

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            // Step 2: If AX had little/no text (e.g., canvas, web element, PDF), run fast cropped 360x110 Vision OCR (~75ms)
            if read.text.count < 8 {
                let ocr = readCroppedCursorOCR(cgX: Int(cgX), cgY: Int(cgY))
                if !ocr.isEmpty {
                    let app = read.app.isEmpty ? fallbackApp : read.app
                    read = CursorReadResult(
                        app: app,
                        role: read.role.isEmpty ? "screen-region" : read.role,
                        text: ocr,
                        preview: String(ocr.prefix(42))
                    )
                }
            }

            guard !read.text.isEmpty || !read.role.isEmpty else {
                Task { @MainActor [weak self] in
                    if self?.hoverGeneration == gen { self?.hideHUD() }
                }
                return
            }

            Task { @MainActor [weak self] in
                guard let self = self, self.enabled, self.hoverGeneration == gen else { return }
                if !read.preview.isEmpty {
                    self.showHUD(text: "\(read.preview) …", at: pt, loading: true)
                }
                self.requestAISummary(read: read, at: pt, gen: gen, endpoint: hoverEndpoint, token: token)
            }
        }
    }

    private func requestAISummary(read: CursorReadResult, at pt: NSPoint, gen: Int, endpoint: URL, token: String) {
        guard !token.isEmpty else {
            showHUD(text: read.text.isEmpty ? read.preview : String(read.text.prefix(90)), at: pt, loading: false)
            return
        }
        var req = URLRequest(url: endpoint)
        req.httpMethod = "POST"
        req.timeoutInterval = 8
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(token, forHTTPHeaderField: "X-Tapy-Token")

        let payload: [String: String] = [
            "app": read.app,
            "role": read.role,
            "text": read.text
        ]
        req.httpBody = try? JSONSerialization.data(withJSONObject: payload)

        currentTask?.cancel()
        let task = URLSession.shared.dataTask(with: req) { [weak self] data, _, _ in
            guard let data = data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let ok = obj["ok"] as? Bool, ok,
                  let summary = obj["summary"] as? String, !summary.isEmpty else {
                return
            }
            Task { @MainActor [weak self] in
                guard let self = self, self.enabled, self.hoverGeneration == gen else { return }
                self.showHUD(text: summary, at: pt, loading: false)
                self.onHoverResult?(read.app, read.preview, summary)
            }
        }
        currentTask = task
        task.resume()
    }

    private func showTransientBadge(_ msg: String) {
        let pt = NSEvent.mouseLocation
        showHUD(text: msg, at: pt, loading: false)
        let gen = hoverGeneration
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) { [weak self] in
            if self?.hoverGeneration == gen {
                self?.hideHUD()
            }
        }
    }

    func selectScreenRegion(fallbackApp: String) {
        guard !regionSelectionInFlight else { return }
        regionSelectionInFlight = true
        clearRegionDismissMonitors()
        hideHUD()
        currentTask?.cancel()
        currentTask = nil
        hoverGeneration += 1
        let gen = hoverGeneration

        let frontApp = NSWorkspace.shared.frontmostApplication?.localizedName ?? ""
        let appName = (frontApp.isEmpty || frontApp.lowercased().contains("tapy-dock"))
            ? fallbackApp
            : frontApp
        let token = self.authToken
        let endpoint = self.baseURL.appendingPathComponent("api/region")
        let tmp = "/tmp/tapy-region-\(ProcessInfo.processInfo.processIdentifier)-\(Int.random(in: 10000...99999)).jpg"

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
            proc.arguments = ["-i", "-x", "-t", "jpg", tmp]
            do {
                try proc.run()
                proc.waitUntilExit()
            } catch {
                try? FileManager.default.removeItem(atPath: tmp)
                Task { @MainActor [weak self] in
                    self?.regionSelectionInFlight = false
                }
                return
            }

            let attrs = try? FileManager.default.attributesOfItem(atPath: tmp)
            let fileSize = (attrs?[.size] as? NSNumber)?.intValue ?? 0
            guard proc.terminationStatus == 0, fileSize > 0 else {
                try? FileManager.default.removeItem(atPath: tmp)
                Task { @MainActor [weak self] in
                    self?.regionSelectionInFlight = false
                    self?.onRegionCancelled?()
                }
                return
            }

            // Immediately show "Reading selection..." right where the user released the mouse
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                let releasePt = NSEvent.mouseLocation
                self.showHUD(text: "Reading selection …", at: releasePt, loading: true, maxLines: 2)

                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    let ocr = ocrImageFile(at: tmp, maxChars: 1800)
                    // Shrink 2x Retina crop to <=640px JPEG (~8ms) for 3-5x faster Vision LLM fallback
                    downscaleJPEGInPlace(at: tmp, maxPixelSize: 640)
                    let firstLine = ocr
                        .split(separator: "\n")
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .first(where: { !$0.isEmpty }) ?? ""
                    let preview = firstLine.isEmpty
                        ? "Visual area (\(appName.isEmpty ? "macOS" : appName))"
                        : String(firstLine.prefix(68))

                    guard !token.isEmpty else {
                        try? FileManager.default.removeItem(atPath: tmp)
                        Task { @MainActor [weak self] in
                            guard let self = self else { return }
                            self.regionSelectionInFlight = false
                            let fallback = ocr.isEmpty ? "Selection captured." : String(ocr.prefix(120))
                            self.showRegionHUD(text: fallback, at: releasePt, gen: gen)
                        }
                        return
                    }

                    var req = URLRequest(url: endpoint)
                    req.httpMethod = "POST"
                    req.timeoutInterval = 25
                    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
                    req.setValue(token, forHTTPHeaderField: "X-Tapy-Token")
                    let payload: [String: String] = [
                        "app": appName,
                        "text": ocr,
                        "image_path": tmp
                    ]
                    req.httpBody = try? JSONSerialization.data(withJSONObject: payload)

                    let task = URLSession.shared.dataTask(with: req) { [weak self] data, _, err in
                        if err != nil {
                            try? FileManager.default.removeItem(atPath: tmp)
                        }
                        guard let data = data,
                              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                              let ok = obj["ok"] as? Bool, ok,
                              let answer = obj["answer"] as? String, !answer.isEmpty else {
                            let errMsg = (data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }?["error"] as? String)
                                ?? "Couldn't read that selection."
                            try? FileManager.default.removeItem(atPath: tmp)
                            Task { @MainActor [weak self] in
                                guard let self = self else { return }
                                self.regionSelectionInFlight = false
                                self.showRegionHUD(text: errMsg, at: releasePt, gen: gen)
                            }
                            return
                        }
                        let source = (obj["source"] as? String) ?? "region"
                        let elapsedMs = (obj["elapsed_ms"] as? Double) ?? 0
                        Task { @MainActor [weak self] in
                            guard let self = self else { return }
                            self.regionSelectionInFlight = false
                            self.showRegionHUD(text: answer, at: releasePt, gen: gen)
                            self.onRegionResult?(preview, answer, source, elapsedMs)
                        }
                    }
                    Task { @MainActor [weak self] in
                        self?.currentTask = task
                    }
                    task.resume()
                }
            }
        }
    }

    private func showRegionHUD(text: String, at anchor: NSPoint, gen: Int) {
        showHUD(text: text, at: anchor, loading: false, maxLines: 5)
        clearRegionDismissMonitors()
        regionDismissTimer = Timer.scheduledTimer(withTimeInterval: 8.5, repeats: false) { [weak self] _ in
            Task { @MainActor [weak self] in
                if self?.hoverGeneration == gen {
                    self?.hideHUD()
                }
            }
        }
        regionDismissGlobal = NSEvent.addGlobalMonitorForEvents(matching: [.mouseMoved, .leftMouseDown, .rightMouseDown]) { [weak self] _ in
            Task { @MainActor [weak self] in
                let pt = NSEvent.mouseLocation
                if hypot(pt.x - anchor.x, pt.y - anchor.y) > 36 {
                    self?.hideHUD()
                }
            }
        }
        regionDismissLocal = NSEvent.addLocalMonitorForEvents(matching: [.mouseMoved, .leftMouseDown, .rightMouseDown]) { [weak self] ev in
            Task { @MainActor [weak self] in
                let pt = NSEvent.mouseLocation
                if hypot(pt.x - anchor.x, pt.y - anchor.y) > 36 {
                    self?.hideHUD()
                }
            }
            return ev
        }
    }

    private func clearRegionDismissMonitors() {
        regionDismissTimer?.invalidate()
        regionDismissTimer = nil
        if let m = regionDismissGlobal { NSEvent.removeMonitor(m); regionDismissGlobal = nil }
        if let m = regionDismissLocal { NSEvent.removeMonitor(m); regionDismissLocal = nil }
    }

    private func showHUD(text: String, at cursor: NSPoint, loading: Bool, maxLines: Int = 3) {
        label.maximumNumberOfLines = maxLines
        label.stringValue = text
        label.textColor = loading
            ? NSColor(calibratedWhite: 0.72, alpha: 1.0)
            : NSColor(calibratedWhite: 0.97, alpha: 1.0)
        dotView.layer?.backgroundColor = loading
            ? NSColor(calibratedRed: 0.13, green: 0.83, blue: 0.93, alpha: 0.7).cgColor
            : NSColor(calibratedRed: 0.20, green: 0.83, blue: 0.60, alpha: 1.0).cgColor

        let maxTextW: CGFloat = maxLines > 3 ? 316 : 276
        let maxTextH: CGFloat = maxLines > 3 ? 110 : 58
        let measured = (text as NSString).boundingRect(
            with: NSSize(width: maxTextW, height: maxTextH + 16),
            options: [.usesLineFragmentOrigin, .usesFontLeading],
            attributes: [.font: label.font!]
        )
        let textW = min(maxTextW, max(72, ceil(measured.width) + 6))
        let textH = max(16, min(maxTextH, ceil(measured.height) + 2))
        let boxW = textW + 34
        let boxH = textH + 16

        let screenFrame = NSScreen.screens.first(where: { $0.frame.contains(cursor) })?.visibleFrame
            ?? NSScreen.main?.visibleFrame
            ?? NSRect(x: 0, y: 0, width: 1440, height: 900)

        var x = cursor.x + 18
        var y = cursor.y - boxH - 14
        if x + boxW > screenFrame.maxX - 8 {
            x = cursor.x - boxW - 14
        }
        if y < screenFrame.minY + 8 {
            y = cursor.y + 18
        }

        hud.setFrame(NSRect(x: x, y: y, width: boxW, height: boxH), display: true)
        dotView.frame = NSRect(x: 11, y: boxH - 15, width: 7, height: 7)
        label.frame = NSRect(x: 24, y: 8, width: textW, height: textH)
        hud.orderFrontRegardless()
    }

    private func hideHUD() {
        clearRegionDismissMonitors()
        hud.orderOut(nil)
    }
}

// MARK: - Main Dock Delegate

@MainActor
final class DockDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    let targetURL: URL
    let hotkeySpec: String
    let startHidden: Bool
    let disableMenubar: Bool

    var panel: NSPanel!
    var webView: WKWebView!
    var statusItem: NSStatusItem?
    var hotKeyRef: EventHotKeyRef?
    var hoverHotKeyRef: EventHotKeyRef?
    var regionHotKeyRef: EventHotKeyRef?
    var hoverLens: HoverLensController!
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
        hoverLens = HoverLensController(baseURL: targetURL)
        setupPanel()
        hoverLens.dockPanel = panel
        hoverLens.onStateChanged = { [weak self] on in
            self?.pushHoverStateToWebView(on)
        }
        hoverLens.onHoverResult = { [weak self] app, preview, summary in
            self?.pushHoverResultToWebView(app: app, preview: preview, summary: summary)
        }
        hoverLens.onRegionResult = { [weak self] preview, answer, source, elapsedMs in
            self?.pushRegionResultToWebView(preview: preview, answer: answer, source: source, elapsedMs: elapsedMs)
        }
        hoverLens.onRegionCancelled = { [weak self] in
            guard let self = self, self.pageLoaded else { return }
            self.webView.evaluateJavaScript("if (window.__tapyRegionCancelled) window.__tapyRegionCancelled();", completionHandler: nil)
        }
        if !disableMenubar {
            setupMenuBar()
        }
        registerGlobalHotkeys()
        setupWorkspaceObserver()

        webView.load(URLRequest(url: targetURL))
        if !startHidden {
            showPanel()
        }
    }

    private func setupPanel() {
        let width: CGFloat = 408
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
        panel.minSize = NSSize(width: 356, height: 480)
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
        config.userContentController.add(self, name: "tapyHover")
        config.userContentController.add(self, name: "tapyRegion")
        webView = WKWebView(frame: visualEffect.bounds, configuration: config)
        webView.autoresizingMask = [.width, .height]
        webView.navigationDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
        visualEffect.addSubview(webView)
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == "tapyRegion" {
            if let dict = message.body as? [String: Any],
               let token = dict["token"] as? String, !token.isEmpty {
                hoverLens.authToken = token
            }
            hoverLens.selectScreenRegion(fallbackApp: lastAppName)
            return
        }
        guard message.name == "tapyHover", let dict = message.body as? [String: Any] else { return }
        let token = dict["token"] as? String
        if let token = token, !token.isEmpty {
            hoverLens.authToken = token
        }
        if let enabled = dict["enabled"] as? Bool {
            hoverLens.setEnabled(enabled, token: token)
        }
    }

    private func pushHoverStateToWebView(_ enabled: Bool) {
        guard pageLoaded else { return }
        webView.evaluateJavaScript("if (window.__tapyHoverChanged) window.__tapyHoverChanged(\(enabled ? "true" : "false"));", completionHandler: nil)
    }

    private func pushHoverResultToWebView(app: String, preview: String, summary: String) {
        guard pageLoaded else { return }
        let payload: [String: Any] = [
            "app": app,
            "preview": preview,
            "summary": summary
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else { return }
        webView.evaluateJavaScript("if (window.__tapyHoverResult) window.__tapyHoverResult(\(json));", completionHandler: nil)
    }

    private func pushRegionResultToWebView(preview: String, answer: String, source: String, elapsedMs: Double) {
        guard pageLoaded else { return }
        let payload: [String: Any] = [
            "preview": preview,
            "answer": answer,
            "source": source,
            "elapsedMs": elapsedMs
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else { return }
        webView.evaluateJavaScript("if (window.__tapyRegionResult) window.__tapyRegionResult(\(json));", completionHandler: nil)
    }

    private func makeMenuBarIcon() -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let img = NSImage(size: size, flipped: false) { _ in
            NSColor.labelColor.set()
            let center = NSPoint(x: 9.0, y: 9.0)

            let outer = NSBezierPath()
            outer.appendArc(withCenter: center, radius: 7.3, startAngle: 64, endAngle: 26, clockwise: false)
            outer.lineWidth = 1.35
            outer.lineCapStyle = .round
            outer.stroke()

            for startDeg in [18.0, 108.0, 198.0, 288.0] {
                let seg = NSBezierPath()
                seg.appendArc(withCenter: center, radius: 4.65, startAngle: startDeg, endAngle: startDeg + 50.0, clockwise: false)
                seg.lineWidth = 1.25
                seg.lineCapStyle = .round
                seg.stroke()
            }

            let core = NSBezierPath(ovalIn: NSRect(x: center.x - 2.15, y: center.y - 2.15, width: 4.3, height: 4.3))
            core.fill()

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

        let hoverTitle = hoverLens.enabled ? "✓ Hover Lens ON (⌘⇧H)" : "Enable Hover Lens (⌘⇧H)"
        let hoverItem = NSMenuItem(title: hoverTitle, action: #selector(menuToggleHover), keyEquivalent: "")
        hoverItem.target = self
        menu.addItem(hoverItem)

        let regionItem = NSMenuItem(title: "Select Screen Area (⌘⇧X)", action: #selector(menuSelectRegion), keyEquivalent: "")
        regionItem.target = self
        menu.addItem(regionItem)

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

    @objc private func menuTogglePanel() { togglePanel() }
    @objc private func menuToggleHover() { hoverLens.toggle() }
    @objc private func menuSelectRegion() { hoverLens.selectScreenRegion(fallbackApp: lastAppName) }

    @objc private func menuResniff() {
        webView.evaluateJavaScript("if (typeof refreshContext === 'function') refreshContext();", completionHandler: nil)
    }

    @objc private func menuQuit() {
        NSApp.terminate(nil)
    }

    private func hotkeyLabel() -> String {
        hotkeySpec == "opt-space" ? "⌥Space" : "⌘⇧T"
    }

    private func registerGlobalHotkeys() {
        globalToggleHandler = { [weak self] in
            Task { @MainActor [weak self] in
                self?.togglePanel()
            }
        }
        globalHoverToggleHandler = { [weak self] in
            Task { @MainActor [weak self] in
                self?.hoverLens.toggle()
            }
        }
        globalRegionHandler = { [weak self] in
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                self.hoverLens.selectScreenRegion(fallbackApp: self.lastAppName)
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

        let hotKeyID = EventHotKeyID(signature: OSType(0x54415059), id: 1) // "TAPY" Dock
        RegisterEventHotKey(keyCode, modifiers, hotKeyID, GetApplicationEventTarget(), 0, &hotKeyRef)

        let hoverKeyID = EventHotKeyID(signature: OSType(0x54415059), id: 2) // "TAPY" Hover Lens (⌘⇧H)
        RegisterEventHotKey(UInt32(kVK_ANSI_H), UInt32(cmdKey | shiftKey), hoverKeyID, GetApplicationEventTarget(), 0, &hoverHotKeyRef)

        let regionKeyID = EventHotKeyID(signature: OSType(0x54415059), id: 3) // "TAPY" Area Select (⌘⇧X)
        RegisterEventHotKey(UInt32(kVK_ANSI_X), UInt32(cmdKey | shiftKey), regionKeyID, GetApplicationEventTarget(), 0, &regionHotKeyRef)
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
        // Sync session token into HoverLensController so ⌘⇧H works immediately even before clicking Dock button!
        webView.evaluateJavaScript("typeof TAPY_TOKEN === 'string' ? TAPY_TOKEN : ''") { [weak self] res, _ in
            if let tok = res as? String, !tok.isEmpty {
                Task { @MainActor [weak self] in
                    self?.hoverLens.authToken = tok
                }
            }
        }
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
