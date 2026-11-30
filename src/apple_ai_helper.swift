import Foundation

#if canImport(FoundationModels)
import FoundationModels
#endif

// Native on-device Apple Intelligence brain helper for `tapy` (macOS 26+ Apple Silicon).
// Supports:
//   --check     -> exits 0 and prints "available" if SystemLanguageModel.default is ready
//   (stdin)     -> reads prompt (with optional <<<TAPY_SYSTEM>>> / <<<TAPY_USER>>> sections)
//                  and prints the on-device LanguageModelSession response to stdout.

let args = CommandLine.arguments
let checkOnly = args.contains("--check")

#if canImport(FoundationModels)
if #available(macOS 26.0, *) {
    let model = SystemLanguageModel.default
    switch model.availability {
    case .available:
        if checkOnly {
            print("available")
            exit(0)
        }
    case .unavailable(let reason):
        fputs("unavailable: \(reason)\n", stderr)
        exit(2)
    }

    let inputData = FileHandle.standardInput.readDataToEndOfFile()
    guard let rawInput = String(data: inputData, encoding: .utf8),
          !rawInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
        fputs("error: empty prompt on stdin\n", stderr)
        exit(1)
    }

    let (instructions, prompt): (String?, String) = {
        let sysTag = "<<<TAPY_SYSTEM>>>\n"
        let usrTag = "\n<<<TAPY_USER>>>\n"
        if rawInput.hasPrefix(sysTag), let range = rawInput.range(of: usrTag) {
            let sysPart = String(rawInput[rawInput.index(rawInput.startIndex, offsetBy: sysTag.count)..<range.lowerBound])
            let usrPart = String(rawInput[range.upperBound...])
            return (sysPart.trimmingCharacters(in: .whitespacesAndNewlines), usrPart.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return (nil, rawInput.trimmingCharacters(in: .whitespacesAndNewlines))
    }()

    Task {
        do {
            let session: LanguageModelSession
            if let inst = instructions, !inst.isEmpty {
                session = LanguageModelSession(instructions: inst)
            } else {
                session = LanguageModelSession()
            }
            let response = try await session.respond(to: prompt)
            print(response.content)
            exit(0)
        } catch {
            fputs("Apple Intelligence error: \(error)\n", stderr)
            exit(1)
        }
    }
    dispatchMain()
} else {
    fputs("unavailable: requires macOS 26.0 or newer\n", stderr)
    exit(2)
}
#else
fputs("unavailable: FoundationModels SDK not present\n", stderr)
exit(2)
#endif
