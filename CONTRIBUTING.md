# Contributing to tapy

Thank you for your interest in contributing to **tapy**! Whether you are fixing a bug, adding a new universal driver, improving macOS/Linux support, or sharpening docs, every contribution helps make `tapy` faster, safer, and more useful.

Please take a moment to review our [Code of Conduct](./CODE_OF_CONDUCT.md) and [Security Policy](./SECURITY.md) before getting started.

---

## Core Design Principles (Please Keep These Sacred)

Before opening a PR, make sure your changes honor `tapy`'s four architectural invariants:

1. **Zero External Cargo Crates (`0` dependencies in `Cargo.toml`):** Pure Rust `std` only. Fast builds, tiny ~1.2 MB binaries, zero supply-chain bloat.
2. **Universal 3-Tier Safety Gate:** Every driver action **must** classify itself into `SafetyTier::Read`, `SafetyTier::Mutate`, or `SafetyTier::Destructive`. Never bypass confirmation gates, and never allow `Destructive` actions over MCP or HTTP.
3. **Zero-Config First:** Users should never need to write config files or set environment variables just to get started. Auto-detect gracefully and fail with clear, actionable messages.
4. **Low-Token Discipline:** Never inject raw logs or unbounded chat histories into LLM prompts. Summarize, filter, and cap outputs deterministically in Rust.

---

## Local Development Setup

### Prerequisites
- **Rust stable** (`rustup` / `cargo`, edition 2021)
- **macOS (optional, for native Swift helpers):** Xcode Command Line Tools (`swiftc`)

### Build & Test

```bash
git clone https://github.com/UmairBaig8/tapy.git
cd tapy

# Run all unit tests
cargo test

# Check formatting & lints
cargo fmt --check
cargo clippy --all-targets

# Build optimized release binary (~1.2 MB)
cargo build --release
./target/release/tapy --help
```

### Verify Native macOS Swift Helpers (macOS Only)

If you modify `src/overlay_helper.swift` or `src/apple_ai_helper.swift`, verify both compile with zero warnings:

```bash
swiftc -O src/overlay_helper.swift -o /tmp/tapy-overlay-check
swiftc -O src/apple_ai_helper.swift -o /tmp/tapy-apple-ai-check
```

---

## Architecture Map

```text
src/
├── main.rs               # CLI entry point & subcommand routing
├── agent.rs              # ReAct tool loop, passive learning, duplicate-call breaker
├── llm.rs                # Multi-brain auto-detection, intent routing & fallback chains
├── memory.rs             # Unlimited distilled memory + top-K relevance retriever (~150 tok)
├── setup.rs              # Interactive brain routing & autostart wizard
├── sniff.rs              # Parallel context sniffers (<60ms, $0 tokens)
├── safety.rs             # Universal 3-tier safety gate (Read / Mutate / Destructive)
├── watch.rs              # $0-idle reactive watcher
├── vision.rs             # Retina screen capture + multimodal vision
├── voice.rs              # Native macOS speech recognition & TTS
├── dock.rs / server.rs   # Loopback hardened bridge + macOS Menu Bar NSPanel
├── overlay.html          # App-aware floating HUD frontend
├── mcp_server.rs         # Stdio MCP server (7 tools, destructive blocked)
├── update.rs             # SHA-256 verified self-updater
└── drivers/              # 23 built-in drivers + custom TOML loader
```

---

## How to Add a New Built-In Driver

1. Create `src/drivers/<name>.rs` implementing the `Driver` trait (`can_handle`, `introspect`, `act`, `safety_tier`).
2. Enforce strict credential redaction and read-only safety defaults where applicable.
3. Export the module in `src/drivers/mod.rs` and register it in `DriverRegistry::default()`.
4. Add unit tests covering URI parsing, safety-tier classification (`Read` / `Mutate` / `Destructive`), and edge cases (no network/loopback binding required in unit tests).
5. Document the new `scheme://` in `README.md`, `docs/index.html`, and `skills/tapy/SKILL.md`.

> **Tip:** Want to prototype a target without writing Rust first? Try `tapy drivers --create` or `tapy drivers --init <name>` to build a TOML driver under `~/.tapy/drivers/`.

---

## Pull Request Checklist

- [ ] `cargo test` passes with **0 warnings**
- [ ] `cargo fmt --check` passes cleanly
- [ ] `Cargo.toml` still has **0 external dependencies**
- [ ] New driver actions properly enforce `Read` / `Mutate` / `Destructive` safety tiers
- [ ] Sensitive values (tokens, passwords, `.env` secrets) are redacted before returning output
- [ ] Docs (`README.md` / `CHANGELOG.md`) updated if user-facing behavior changed
- [ ] Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`)

### AI-Assisted Contributions

Contributions built with AI coding assistants (such as **Antigravity (`agy`)**, Claude Code, Codex, etc.) are warmly welcome — as long as you understand, test, and stand behind every line in your PR. Feel free to credit your assistant with a `Co-authored-by:` trailer in commits!
