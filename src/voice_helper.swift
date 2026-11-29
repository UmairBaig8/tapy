import Foundation
import AVFoundation
import Speech

// Zero-dependency macOS native Speech-to-Text helper for `tapy listen`.
// Streams live mic VU level + partial transcript to stderr and prints final transcript to stdout.

let args = CommandLine.arguments
if args.contains("--check") {
    print("ok")
    exit(0)
}

func parseDoubleArg(_ flag: String, defaultValue: Double) -> Double {
    if let idx = args.firstIndex(of: flag), idx + 1 < args.count, let v = Double(args[idx + 1]) {
        return v
    }
    return defaultValue
}

let silenceTimeout = max(0.6, parseDoubleArg("--silence", defaultValue: 1.6))
let maxDuration = max(3.0, parseDoubleArg("--max", defaultValue: 18.0))
let requestedLocale = args.firstIndex(of: "--locale").flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil }

func writeStderr(_ msg: String) {
    if let data = msg.data(using: .utf8) {
        FileHandle.standardError.write(data)
    }
}

func vuBar(_ rms: Float) -> String {
    let levels = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"]
    let scaled = min(1.0, max(0.0, rms * 14.0))
    let idx = min(levels.count - 1, Int(scaled * Float(levels.count - 1)))
    return levels[idx]
}

// Keep strong top-level reference so ARC never deallocates AVAudioEngine while RunLoop runs!
nonisolated(unsafe) var activeSession: SpeechSession?

final class SpeechSession: @unchecked Sendable {
    let audioEngine = AVAudioEngine()
    let recognizer: SFSpeechRecognizer
    var request: SFSpeechAudioBufferRecognitionRequest?
    var task: SFSpeechRecognitionTask?
    var latestText = ""
    var lastChange = Date()
    let startedAt = Date()
    var lastMeterPrint = Date.distantPast
    var finished = false
    let lock = NSLock()
    var timer: DispatchSourceTimer?

    init?(preferredLocale: String?) {
        let candidates: [SFSpeechRecognizer?] = [
            preferredLocale.flatMap { SFSpeechRecognizer(locale: Locale(identifier: $0)) },
            SFSpeechRecognizer(locale: Locale.current),
            SFSpeechRecognizer(locale: Locale(identifier: "en-US")),
            SFSpeechRecognizer()
        ]
        guard let rec = candidates.compactMap({ $0 }).first(where: { $0.isAvailable })
            ?? candidates.compactMap({ $0 }).first else {
            return nil
        }
        self.recognizer = rec
    }

    func start() {
        if !recognizer.isAvailable {
            writeStderr("Speech recognizer is currently unavailable. Check System Settings -> Keyboard -> Dictation.\n")
            exit(3)
        }

        let req = SFSpeechAudioBufferRecognitionRequest()
        req.shouldReportPartialResults = true
        self.request = req

        let inputNode = audioEngine.inputNode
        let format = inputNode.outputFormat(forBus: 0)
        if format.sampleRate == 0 || format.channelCount == 0 {
            writeStderr("No active microphone input device detected.\n")
            exit(4)
        }

        inputNode.installTap(onBus: 0, bufferSize: 1024, format: format) { [weak self] buffer, _ in
            req.append(buffer)
            guard let self = self, let chData = buffer.floatChannelData?[0] else { return }
            let frameLen = Int(buffer.frameLength)
            if frameLen == 0 { return }
            var sum: Float = 0
            for i in 0..<frameLen {
                let s = chData[i]
                sum += s * s
            }
            let rms = sqrtf(sum / Float(frameLen))

            self.lock.lock()
            let now = Date()
            let shouldPrint = !self.finished && self.latestText.isEmpty && now.timeIntervalSince(self.lastMeterPrint) >= 0.12
            if shouldPrint {
                self.lastMeterPrint = now
            }
            self.lock.unlock()

            if shouldPrint {
                writeStderr("\r\u{001B}[2K  \u{001B}[1;36m🎙 \(vuBar(rms))\u{001B}[0m \u{001B}[2mListening… speak now\u{001B}[0m")
            }
        }

        audioEngine.prepare()
        do {
            try audioEngine.start()
        } catch {
            writeStderr("Could not start microphone (enable Microphone access for your terminal in System Settings -> Privacy & Security -> Microphone): \(error.localizedDescription)\n")
            exit(4)
        }

        writeStderr("\r\u{001B}[2K  \u{001B}[1;36m🎙 ▁\u{001B}[0m \u{001B}[2mListening… speak now\u{001B}[0m")

        task = recognizer.recognitionTask(with: req) { [weak self] result, error in
            guard let self = self else { return }
            if let result = result {
                let text = result.bestTranscription.formattedString.trimmingCharacters(in: .whitespacesAndNewlines)
                self.lock.lock()
                if !text.isEmpty && text != self.latestText {
                    self.latestText = text
                    self.lastChange = Date()
                    let preview = text.count > 72 ? String(text.suffix(72)) : text
                    writeStderr("\r\u{001B}[2K  \u{001B}[1;36m🎙\u{001B}[0m \(preview)")
                }
                let isFinal = result.isFinal
                self.lock.unlock()
                if isFinal {
                    self.finish(errorMsg: nil)
                }
            }
            if let error = error {
                let nsErr = error as NSError
                // Ignore normal cancellation/no-speech errors if we already got text or are finishing
                self.lock.lock()
                let hasText = !self.latestText.isEmpty
                let alreadyDone = self.finished
                self.lock.unlock()
                if alreadyDone { return }
                if hasText {
                    self.finish(errorMsg: nil)
                } else if nsErr.code == 1110 || nsErr.code == 203 {
                    // Apple Speech "No speech detected" -> clean silence timeout
                    self.finish(errorMsg: nil)
                } else {
                    self.finish(errorMsg: "Apple Speech error (\(nsErr.domain) \(nsErr.code)): \(error.localizedDescription)")
                }
            }
        }

        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global())
        t.schedule(deadline: .now() + 0.2, repeating: 0.2)
        t.setEventHandler { [weak self] in
            guard let self = self else { return }
            self.lock.lock()
            let now = Date()
            let hasSpeech = !self.latestText.isEmpty
            let silentFor = now.timeIntervalSince(self.lastChange)
            let elapsed = now.timeIntervalSince(self.startedAt)
            let alreadyDone = self.finished
            self.lock.unlock()

            if alreadyDone { return }
            if (hasSpeech && silentFor >= silenceTimeout) || elapsed >= maxDuration {
                self.finish(errorMsg: nil)
            }
        }
        self.timer = t
        t.resume()
    }

    func finish(errorMsg: String?) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        let transcript = latestText
        lock.unlock()

        timer?.cancel()
        audioEngine.stop()
        audioEngine.inputNode.removeTap(onBus: 0)
        request?.endAudio()
        task?.cancel()

        writeStderr("\r\u{001B}[2K")
        if !transcript.isEmpty {
            print(transcript)
            fflush(stdout)
            exit(0)
        } else if let msg = errorMsg {
            writeStderr("\(msg)\n")
            exit(6)
        } else {
            exit(2)
        }
    }
}

SFSpeechRecognizer.requestAuthorization { status in
    switch status {
    case .authorized:
        DispatchQueue.main.async {
            guard let session = SpeechSession(preferredLocale: requestedLocale) else {
                writeStderr("Failed to initialize Apple SFSpeechRecognizer.\n")
                exit(3)
            }
            activeSession = session
            session.start()
        }
    case .denied, .restricted:
        writeStderr("Speech Recognition permission denied. Enable it for your terminal in System Settings -> Privacy & Security -> Speech Recognition.\n")
        exit(5)
    case .notDetermined:
        writeStderr("Speech Recognition permission was not granted.\n")
        exit(5)
    @unknown default:
        writeStderr("Unknown Speech Recognition authorization state.\n")
        exit(5)
    }
}

RunLoop.main.run()
