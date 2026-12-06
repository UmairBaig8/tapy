import Foundation
import Vision
import ImageIO

// Fast Apple Neural Engine OCR helper for tapy (~120-250ms offline, $0 tokens).
// Compatible with macOS 13 through macOS 26+ (uses screencapture + ImageIO + Vision).
// Usage: tapy-ocr [--image PATH] [--max-chars N]

var imagePath: String? = nil
var maxChars: Int = 2600

var i = 1
while i < CommandLine.arguments.count {
    let arg = CommandLine.arguments[i]
    if arg == "--image", i + 1 < CommandLine.arguments.count {
        imagePath = CommandLine.arguments[i + 1]
        i += 2
        continue
    } else if arg == "--max-chars", i + 1 < CommandLine.arguments.count {
        if let n = Int(CommandLine.arguments[i + 1]), n > 100 {
            maxChars = n
        }
        i += 2
        continue
    }
    i += 1
}

var tempPath: String? = nil
let targetPath: String
if let p = imagePath {
    targetPath = p
} else {
    let tmp = "/tmp/tapy-ocr-\(ProcessInfo.processInfo.processIdentifier).jpg"
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    proc.arguments = ["-x", "-t", "jpg", tmp]
    do {
        try proc.run()
        proc.waitUntilExit()
    } catch {
        fputs("screencapture failed: \(error.localizedDescription)\n", stderr)
        exit(2)
    }
    if proc.terminationStatus != 0 {
        fputs("screencapture exited \(proc.terminationStatus) (grant Screen Recording permission)\n", stderr)
        exit(2)
    }
    tempPath = tmp
    targetPath = tmp
}

defer {
    if let tmp = tempPath {
        try? FileManager.default.removeItem(atPath: tmp)
    }
}

let url = URL(fileURLWithPath: targetPath)
guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
      let img = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
    fputs("failed decoding captured image at \(targetPath)\n", stderr)
    exit(1)
}

var recognizedLines: [(y: CGFloat, x: CGFloat, text: String)] = []
let request = VNRecognizeTextRequest { req, err in
    if let err = err {
        fputs("vision ocr error: \(err.localizedDescription)\n", stderr)
        return
    }
    guard let obs = req.results as? [VNRecognizedTextObservation] else { return }
    for item in obs {
        if let top = item.topCandidates(1).first {
            let text = top.string.trimmingCharacters(in: .whitespacesAndNewlines)
            if !text.isEmpty {
                recognizedLines.append((y: item.boundingBox.origin.y, x: item.boundingBox.origin.x, text: text))
            }
        }
    }
}
request.recognitionLevel = .fast
request.usesLanguageCorrection = false

let handler = VNImageRequestHandler(cgImage: img, options: [:])
do {
    try handler.perform([request])
} catch {
    fputs("vision perform error: \(error.localizedDescription)\n", stderr)
    exit(3)
}

// Sort top-to-bottom (Vision origin is bottom-left), then left-to-right.
recognizedLines.sort { a, b in
    if abs(a.y - b.y) > 0.015 {
        return a.y > b.y
    }
    return a.x < b.x
}

var out = ""
out.reserveCapacity(min(maxChars, 4096))
for entry in recognizedLines {
    if !out.isEmpty { out.append("\n") }
    out.append(entry.text)
    if out.count >= maxChars {
        out = String(out.prefix(maxChars))
        break
    }
}

print(out)
