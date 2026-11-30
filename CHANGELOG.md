# Changelog

All notable changes to **tapy** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.0] — 2026-11-30

### Added
- **12 New Built-In Drivers (23 Total):**
  - `postgres://` — PostgreSQL tables, schema, and read-only transaction SQL queries
  - `redis://` — Pure-Rust RESP2 client (`PING`, `INFO`, `GET`, `KEYS`, `SET`, `PUBLISH`, etc.)
  - `mqtt://` — Pure-Rust MQTT v3.1.1 broker pub/sub for IoT and sensors
  - `docker://` — Container status, logs, stats, redacted env inspection, start/stop/restart
  - `k8s://` — Kubernetes pods, warning events, logs, describe, nodes, scale/rollout
  - `aws://` — EC2, S3, Lambda, CloudWatch logs, ECS, RDS, Alarms, and monthly Cost Explorer
  - `ssh://` — Remote server status, disk, memory, systemd services, and log tailing via `~/.ssh/config`
  - `gh://` — GitHub PRs, diffs, CI runs, failed logs, and issue workflows
  - `file://` — Streaming log error extraction, CSV/JSON stats, and PDF/DOCX reading
  - `apple://` — Native macOS Calendar, Reminders, Notes, Finder, and Mail integration
  - `proc://` — CPU/RAM hogs, port-to-process lookup, and PID-safe signaling
  - `net://` — DNS lookup, TCP latency, TLS certificate expiry, HTTP headers, and LAN scan
- **Custom User Drivers (`~/.tapy/drivers/*.toml`):** Interactive AI driver builder (`tapy drivers --create`) and template scaffolding (`tapy drivers --init`) — tap any internal API or webhook with zero Rust code.
- **Zero-Config Multi-Brain Routing & Apple Intelligence:**
  - Native macOS 26+ on-device Apple Intelligence (`apple-ai`, `$0 · offline` via `FoundationModels`)
  - Expanded CLI auto-detection: `agy`, `claude`, `codex`, `gemini`, `opencode`, `command-code`, `hermes`, `goose`, `amp`, custom `TAPY_CLI_CMD`, and multi-model Ollama discovery
  - Intent-based routing (`quick`, `coding`, `vision`) with ordered comma-separated fallback chains and automatic failover
  - Interactive `tapy setup` wizard in TTY
- **Native macOS Menu Bar + App-Aware Sidecar (`tapy dock`):**
  - Custom Retina Concentric Tap Ripple Menu Bar template icon
  - Global hotkey (`⌘⇧T` / `⌥Space`), default background detach, `tapy dock --stop`, and 1-command login autostart (`tapy dock --autostart` / `--no-autostart`)
  - Live App-Aware dynamic context adapting to active Browser tab, Terminal `cwd`, Finder folder, IDE window, Apple personal apps, or macOS Desktop
- **Ultra-Low-Token Distilled Memory (`src/memory.rs`):**
  - Unlimited distilled global (`~/.tapy/profile.mem`) and per-project memories with pure-Rust top-K relevance retrieval (~150 tokens injected, never raw chat dumps)
  - Passive zero-extra-call learning on final answers + `tapy remember --global` / `tapy memory`
- **Continuous Reactive Watch (`tapy watch`):** `$0` tokens while unchanged; wakes AI only when target state changes.
- **Native Screen Vision (`tapy see`):** Retina capture (`sips -Z 1440`) and multimodal vision routing across providers and CLIs.
- **SHA-256 Verified Self-Updater (`tapy update`):** Verifies GitHub Release checksums and prompts to refresh detected brains.
- **WebMCP Discovery:** Automatic detection of declarative `[toolname]` forms and `navigator.modelContext` in browser targets.
- **Brand Kit & Landing Page:** Concentric Tap Ripple SVG icon system, `1200×630` OG card, and GitHub Pages site.

### Fixed
- Duplicate-call breaker, step-7 convergence nudge, and graceful final synthesis in `src/agent.rs` (eliminates max-step errors on SPA/Vite dev servers).
- SPA-aware `/` probing in `src/drivers/http.rs`.
- Single-pass TOML escape parser in `src/drivers/custom.rs`.
- Linux borrow-lifetime issue in `src/drivers/proc.rs`.
- Silent stale-PID cleanup during `tapy dock --autostart`.

---

## [0.1.0] — 2026-11-29

### Added
- Initial pure-Rust zero-dependency release of `tapy`.
- Parallel context sniffing (`folder`, `git`, `ports`, `hardware`, `mcp`, `app`, `cli`).
- Initial 11 built-in drivers: `workspace://`, `git://`, `project://`, `db://sqlite://`, `http(s)://`, `app://`, `cdp://`, `sys://macos`, `serial://`, `mcp://`, `cli://`.
- Universal 3-tier safety gate (`Read`, `Mutate`, `Destructive`).
- Stdio MCP server (`tapy mcp`), `tapy skill`, `tapy hub`, and native macOS voice loop (`tapy listen`).
- Cross-platform GitHub Release pipeline (`aarch64`/`x86_64` macOS & Linux) and Homebrew tap (`UmairBaig8/homebrew-tap`).
