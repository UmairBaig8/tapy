# Changelog

All notable changes to **tapy** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [0.5.1] — 2026-12-13

### Added
- **Live Browser DevTools (`web` / `web://`) Superpowers & Wiretap (`src/drivers/browser.rs`, `src/tap.rs`):**
  - Promoted `web` / `web://` as the primary zero-config browser target (`tapy act web ...`, `tapy inspect web`, `tapy tap web`), with `web://:9333` custom-port shorthand and full backward compatibility for `browser://` and `cdp://`.
  - Upgraded the zero-dependency RFC 6455 WebSocket client into a reusable `CdpSession` with 16 MiB frame support, fragmented multi-frame reassembly (`FIN == 0` / continuation `0x0`), automatic Ping→Pong handling, and timeout-aware event buffering.
  - Added 6 new `BrowserDriver` DevTools actions:
    - `launch` (`open`, `Mutate`) — auto-detects Chrome/Chromium/Brave/Edge (macOS & Linux), launches an isolated `--user-data-dir` profile with `--remote-debugging-port` (visible or `headless`), and waits until CDP is ready; `navigate` also auto-launches local Chrome when CDP isn't running yet.
    - `console` (`logs`/`errors`, `Read`) — captures `Runtime.consoleAPICalled`, `Runtime.exceptionThrown`, and `Log.entryAdded` with secret redaction and optional `errors` filter + duration/tab selection.
    - `network` (`net`/`requests`, `Read`) — captures `Network.requestWillBeSent`, `Network.responseReceived`, and `Network.loadingFailed` with optional `errors` filter (4xx/5xx/failed).
    - `wait_for` (`wait`, `Read`) — polls a CSS selector until present in DOM, or disappears/hides with `!selector` (supports custom timeout and `tab=N`).
    - `screenshot` (`shot`, `Mutate`) — captures viewport or `full`-page PNG via `Page.captureScreenshot` using pure-Rust base64 decoding.
    - `press` (`key`, `Mutate`) — dispatches real `Input.dispatchKeyEvent` (`keyDown` + `keyUp`) for `Enter`, `Tab`, `Escape`, arrows, `Backspace`, `Space`, and characters.
  - Added live browser DevTools wiretap (`tapy tap web`, aliases `browser`/`chrome`/`cdp`, plus `--tab N`) streaming console errors, uncaught JS exceptions, and 4xx/5xx/failed network requests to stdout and `~/.tapy/audit.jsonl`.
- **Warm Persistent CLI Sessions & Faster Agent Loop (`src/llm.rs`, `src/agent.rs`):**
  - Added `LlmSession` reusing a single warm `agy --input-format stream-json --output-format stream-json --effort low` process across ReAct steps and `tapy chat` turns (with `--resume <conversation_id>` / `claude --output-format json --resume <session_id>` delta fallback and cached `agy models` detection) — eliminating per-turn CLI cold starts and hitting server-side prompt caches (~85% cache read hit on Turn 2+).
  - Added terminal `"then_final"` short-circuiting on `act` and `batch` calls (skips the trailing summary LLM round-trip when a terminal action succeeds) and tightened driver hints to avoid redundant `introspect` turns.
- **MCP Auto-Installer & `tapy_discover` Tool (`src/mcp.rs`, `src/main.rs`):**
  - Added `tapy_discover` MCP tool (bringing `tapy mcp` to **12 tools + 3 live resources**) for zero-token offline task discovery directly from coding agents.
  - Added `tapy mcp install [agy|claude|cursor|vscode|project|all]`, `tapy mcp uninstall`, and `tapy mcp status` with automatic `.tapy.bak` backups and non-destructive JSON merging.
- **Existing macOS Browser `tabs` Action (`src/drivers/app.rs`):**
  - Added read-only `tabs` (`list_tabs`, supports `all` for multi-window) to `app://` for Chrome, Safari, Brave, Arc, and Edge — lists all open tabs in 1 zero-prompt call without needing `osascript` workarounds.

---

## [0.5.0] — 2026-12-11

### Added
- **Universal 4-Kind Offline Task Discovery (`tapy discover`, `src/taskfiles/`):**
  - Modular pure-Rust `std` discovery engine (`mod.rs`, `conventions.rs`, `explicit.rs`) classifying project tasks honestly into `Explicit`, `Native`, `Ci`, and `Convention` with `ready` / `needs-config` / `preview-only` readiness states and explicit `diagnostics`. Declared tasks always sort first and never get shadowed by inferred conventions.
  - **11 Ecosystem Build Conventions:** Rust (`Cargo.toml` + explicit `.cargo/config.toml` aliases), Go (`go.mod`/`go.work`), Maven (`pom.xml` + `./mvnw`), Gradle (`build.gradle(.kts)` + `./gradlew`), .NET (`*.sln`/`*.slnx`/`*.csproj` at root & `src/*/`), Python (`pyproject.toml` `poe`/`pdm`/`hatch`/legacy-`rye` + conditional `uv`/`pytest`), CMake (`CMakeLists.txt` + `CMakePresets.json`), Flutter/Dart (`pubspec.yaml`), Swift (`Package.swift`), Elixir (`mix.exs`), and Docker/Compose (`Dockerfile`, `compose.yml`/`docker-compose.yml`).
  - **Explicit Runners, IDEs, Scripts, Native HTTP & CI Previews:** `.vscode/tasks.json` (JSONC + cycle-safe `dependsOn`), `.zed/tasks.json`, `Makefile`, `justfile`, `package.json`, `turbo.json` (`turbo run`), `nx.json` + depth-2 `project.json`, `deno.json(c)`, `Taskfile.yml`, `mise.toml` + `mise-tasks/`, `composer.json`, `Procfile`, `scripts/*.{sh,ps1,bat,cmd}`, static HTTP request files (`*.http`/`*.rest` → native `http://` driver with `required_vars`), and `.github/workflows/*.yml` + `.gitlab-ci.yml` (`[preview-only]` with skipped `uses:`/`matrix:`/`include:`/`extends:` counts).
  - Supports `tapy discover [--json] [--explain] [--dir DIR]`.
- **Deterministic Zero-Token Workflow Engine & Universal Compiler (`tapy run`, `tapy import`, `src/workflow.rs`):**
  - Execute repeatable multi-target `.tapy/workflows/*.toml` pipelines or any discovered project task with template piping (`{{vars.key}}`, `{{prev}}`, `{{steps.<id>.output}}`, `{{env.VAR}}`, `{{root}}`), substring assertions (`assert_contains`, `assert_not_contains`), `--dry-run`, `--rollback-on-fail` (automatic Shadow Git checkpoint & restore), `--diagnose` (`$0` tokens on pass; AI diagnosis only on failure), `--var K=V`, and `--json`.
  - Interactive AI Workflow Builder (`tapy run --create "<desc>" [--global] [-y]`) that sniffs real project targets & scripts, validates TOML strictly, previews `--dry-run`, and saves on confirmation.
  - Universal Compiler (`tapy import <task|file> [name] [--dry-run] [--no-ai] [--refresh]`): compiles deterministically at `$0` tokens first, with a fail-closed, security-hardened AI fallback for arbitrary configs (`Jenkinsfile`, CircleCI, Postman, Earthfile, etc.) featuring secret-file blocking, pre-AI credential redaction, `<UNTRUSTED_SOURCE_DATA>` prompt-injection fencing, unsupported-construct reporting, ungrounded-command warnings, and `[import]` SHA-256 provenance with automatic stale-source drift detection at runtime.
- **MCP Server v2 (`tapy mcp` — 11 Tools + 3 Live Resources, `src/mcp.rs`):**
  - Added `tapy_checkpoint` (Shadow Git snapshots & status), `tapy_undo` (`list`, `diff`, `lines`, and `approve_mutate`-gated surgical `--pick`/`--lines` or full rollback), `tapy_audit` (filtered ledger + SHA-256 chain verify), `tapy_run` (list/create-validated `save_toml`/dry-run/execute workflows & discovered tasks), and `dry_run: true` on `tapy_act`.
  - Added MCP `resources/list` and `resources/read` exposing `tapy://context`, `tapy://memory`, and `tapy://audit/recent`.
- **Parallel Read-Only Agent Batching & Chat Workflow Controls (`src/agent.rs`):**
  - Added `"batch"` tool execution in the ReAct loop: `introspect` and `SafetyTier::Read` calls run concurrently via `std::thread::scope`, while state-changing calls run sequentially through the confirmation gate in deterministic order.
  - Added `/checkpoint`, `/diff`, `/undo`, `/audit`, and `/run [--create]` slash commands inside `tapy chat`, `"create_workflow"` in-agent tool, and updated the prompt to all 27 built-in schemes.
- **Action Dry-Run Preview (`tapy act --dry-run`, `src/drivers/mod.rs`, `src/main.rs`):**
  - Previews resolved driver, `SafetyTier`, unified `TapPolicy` verdict, gate behavior, and predicted undo backend without executing.

### Security
- **Unified `TapPolicy` Enforcement & Monotonic Repo `.tapy.toml` (`src/tap.rs`, `src/drivers/mod.rs`):**
  - Enforced `~/.tapy/policy.toml` (`block_mutate` Read-Only Lock, `protected_paths` checked against both URI and payload, `block_tools`, `block_patterns`) centrally inside `DriverRegistry::execute_in()` across CLI, Agent, MCP, and Workflows.
  - Added strictly monotonic (stricter-only) project-local `.tapy.toml` / `.tapy-policy.toml` layering so repositories can tighten protections without ever weakening global locks or injecting `allow_tools`.

---

## [0.4.2] — 2026-12-10

### Added
- **Scoped Context Sniffing (`--scope local|global|all`, `src/model.rs`, `src/sniffers/`, `src/main.rs`, `src/mcp.rs`):**
  - Tagged every discovered target with `TargetScope::Local` (folder/project/git/local `.mcp.json`) vs. `TargetScope::Global` (ambient localhost ports, active macOS app, hardware, global MCPs, CLIs).
  - Segregated pretty CLI and `--prompt` Context Map outputs into clean `[LOCAL]` and `[GLOBAL]` sections (omitting empty sections) and added `"scope": "local" | "global"` to `--json` output.
  - Added `--scope local|global|all` CLI flag (and optional `scope` parameter on the `tapy_sniff` MCP tool), plus local-only short-circuiting so `--scope local` / `--folder-only` skip unnecessary global sniffers.
- **Interactive 3D Sci-Fi Website Upgrades (`docs/index.html`, `docs/boot-loader.webp`, `docs/gate-blocked.webp`, `assets/tapy-boot-loader.blend`):**
  - Replaced the 2D CSS boot overlay with a Blender-rendered transparent 3D sci-fi Arc-Reactor tap-clamp animation that flies and docks into the navbar logo (`⌘K` replayable) with zero-asset Web Audio SFX.
  - Added a crimson 3D geodesic containment shield lockdown HUD inside the interactive hero terminal when destructive commands (`rm -rf /`, `DROP TABLE`, `write .env`) are blocked.
  - Rebuilt the 10-demo showcase (`#demo`) as a unified `.demo-deck` card with an aligned 2×5 pill matrix and high-contrast light/dark active states.

### Fixed
- **macOS AirPlay False-Positive Filter (`src/sniffers/ports.rs`):** Skips macOS AirPlay Receiver (`AirTunes`) bound to `:5000` so it no longer appears as a local web server during port sniffing.

---

## [0.4.1] — 2026-12-07

### Added
- **Curated Agent & Skill Hub Directory (`tapy hub search`, `src/registry.rs`, `src/catalog.rs`, `registry/manifest.json`):**
  - Added 28 live-verified GitHub skill/agent hubs (`humanizer`, `superpowers`, `anthropic-skills`, `openai-skills`, `vercel-skills`, `trailofbits-skills`, `cloudflare-skills`, `supabase-skills`, `wshobson-agents`, and more) with `tapy hub search [query]` and short-ID multi-install (`tapy hub add humanizer superpowers`).
  - Upgraded `scan_repo_items` in `src/catalog.rs` to detect root-level `SKILL.md`, `CLAUDE.md`, `.claude/{skills,agents,commands}`, nested `skills/<group>/<name>/SKILL.md`, top-level `<skill>/SKILL.md`, and multiline YAML `description: |` frontmatter.
- **417 SHA-256 Verified Community TOML Drivers (`registry/drivers/*.toml`, `docs/index.html`, `docs/registry.json`):**
  - Expanded the Git TOML driver registry from 10 to 417 verified drivers across Cloud, Data, Infra, Code, AI/ML, Security, Observability, Comms, Payments, Issues, Network, Storage, Media, and Desktop — keeping the compiled binary at ~1.6 MB with 0 external crates.
  - Added an interactive searchable Registry Explorer (`#registry`) on the landing page for all 417 drivers and 28 hubs.
- **Automated Homebrew Tap Releases (`.github/workflows/release.yml`):**
  - Added an `update-homebrew` job that automatically updates `UmairBaig8/homebrew-tap/Formula/tapy.rb` with exact release SHA-256 checksums on every `v*` tag when `HOMEBREW_TAP_TOKEN` is set.

---

## [0.4.0] — 2026-12-07

### Added
- **SHA-256 Verified Git Registry for Live Demos & Community TOML Drivers (`src/registry.rs`, `registry/`, `docs/recipes/README.md`):**
  - **Live Runnable Demos (`tapy demo`):** Added `tapy demo list`, `tapy demo inspect <name>`, `tapy demo <name> [-y]`, and `tapy demo clean` fetching 10 SHA-256 verified live demos (5 safe `/tmp` engineering demos + 5 isolated visible-Chrome `cdp://` stress tests) with zero binary bloat, plus local/offline `TAPY_REGISTRY_URL` override and full recipe playbooks in `docs/recipes/README.md`.
  - **Community TOML Driver Registry (`tapy drivers search|install|remove|update`):** Ships 10 starter TOML drivers (`stripe://`, `linear://`, `jira://`, `slack://`, `cf://`, `supabase://`, `tf://`, `gcp://`, `sentry://`, `ha://`) verified by pure-Rust SHA-256 and strictly TOML-validated before installing into `~/.tapy/drivers/`.
  - **10 Studio 1080p Live Demo Videos (`docs/index.html`, `README.md`):** Interactive 2-row showcase separating Core Product Proof (Firewall, Line Undo, SQLite CoW, Web QA, MCP Benchmark) from Zero-Playwright `cdp://` stress tests (Minesweeper CSP, Wordle Entropy, Flappy Bird 60Hz, 2048, Chrome Dino), each with click-to-copy `$ tapy demo <name>` and script links.
- **Human & AI Numbered Line-by-Line Undo (`src/shadow.rs`, `src/audit.rs`):**
  - Added interactive numbered line undo (`tapy undo <file> -p`), non-interactive AI/CLI selectors (`--pick N`, `--lines 3,5-7`), `--dir DIR` targeting, and auto-baseline checkpoints on `tapy setup` for clean new folders.
- **Zero-Setup Automatic Per-Project Shadow Git (`src/shadow.rs`, `src/audit.rs`, `src/drivers/mod.rs`, `src/tap.rs`, `src/server.rs`, `src/overlay.html`):**
  - **Under-the-Hood Auto-Routing (Zero Setup Prompts):** Automatically initializes `~/.tapy/shadows/<project-hash>.git` (`--work-tree=<project_root>`) lazily before mutations inside eligible projects (never touches `$HOME`, `/`, `/tmp`, multi-repo workspaces, or the user's real `.git/`), excluding `.git/`, `node_modules/`, `target/`, `.venv/`, and binary/DB files (which route to 0-byte APFS CoW).
  - **Sees Everything (Manual + Bash + LLM):** Captures automatic shadow checkpoints before `tapy` file/project/CLI mutations AND before tapped agent `Write`/`Edit`/`Bash` tool calls (`tapy tap --hook`), enabling unified `tapy undo --diff`, single-file `tapy undo <file>`, and full-project `tapy undo --checkpoint [sha]`.
  - **Explicit Controls & Dock UI:** Added `tapy checkpoint ["msg"]` (alias `snap`), `tapy shadow [status|on|off|log|diff|restore]`, optional `shadow_undo = false` in `~/.tapy/config.toml`, and a 1-click `+ Checkpoint` button + live Shadow Git timeline in the macOS Dock **Undo** tab (`POST /api/checkpoint`).
- **Native-First Undo Engine (`src/audit.rs`, `src/drivers/mod.rs`, `src/server.rs`, `src/overlay.html`):**
  - **Detached Shadow Git Object Store (`~/.tapy/undo.git`):** Regular file snapshots delegate to native `git hash-object -w` / `git cat-file blob` for zlib-compressed, deduplicated storage across dirty/untracked/non-Git files without ever touching the user's real `.git/`, `HEAD`, `index`, or `git stash`.
  - **0-Byte Native Copy-on-Write Clones (`~/.tapy/undo-cow/`):** SQLite, DuckDB, and large/binary files delegate to macOS APFS `cp -c` (or Linux `cp --reflink=always`) for instant zero-extra-byte snapshots with no 4 MiB ceiling, falling back cleanly to shadow Git or pure-Rust inline snapshots when unavailable.
  - **Native Driver Rollback Delegation:** Captures allowlisted native rollbacks for `git://` (`reset --soft`, `checkout`, `stash pop`), `docker://` (`start` ↔ `stop`), `k8s://` (`rollout undo`, `scale --replicas=<prev>`, `cordon` ↔ `uncordon`), `vercel://` / `fly://` (`rollback`), `aws://` (`ec2 start` ↔ `stop`), `tailscale://` (`up` ↔ `down`), `gh://` (`issue`/`pr` `reopen`), `sys://macos` (volume, mute, dark mode), `db://sqlite://`, and `duckdb://` alongside `file://`, `project://`, agent hooks, and `redis://`.
  - **New Undo CLI Flags:** `tapy undo --diff [id]` (unified `git diff` for text files or SHA-256 size comparison for binary/DB files), `tapy undo --gc` (runs native `git gc` on `~/.tapy/undo.git` and prunes restored CoW clones), and storage backend badges (`[git-blob]`, `[cow-clone]`, `[native-git]`, `[native-docker]`, `[redis]`) in both CLI `--list` and the macOS Dock Undo tab.
- **3-Tab Native macOS Dock HUD (`src/overlay.html`, `src/overlay_helper.swift`, `src/server.rs`):**
  - Segmented **`tapy` · `Wiretap` · `Undo`** tabs with live audit stream, detected agent badges, 1-click **Read-Only Lock** (`/api/policy/lock` toggling `block_mutate` in `~/.tapy/policy.toml`), and 1-click rollback (`/api/undo`).
  - **Hands-Free Live Talk (`⌘⇧V`):** Interactive voice orb with cancellable barge-in TTS (`src/voice.rs`) and natural plain-text completions (`complete_text_with_fallback` + 30s cached brain discovery in `src/llm.rs`).
  - **Hover Lens (`⌘⇧H`) & Drag Area Select (`⌘⇧X`):** Native macOS cursor hover explanation (`/api/hover`) and drag-to-select region capture (`/api/region`) displayed in a single live focus card.
  - **Fast Offline Apple Neural Engine OCR (`src/screen_ocr_helper.swift`, `src/vision.rs`):** `~80–150 ms` `$0`-token Apple Vision OCR (`~/.tapy/bin/tapy-ocr`) used automatically for text-heavy screen questions before invoking full multimodal vision.
- **Expanded macOS App & System Actions (`src/drivers/app.rs`, `src/drivers/system.rs`):** Added window `minimize`, `maximize`, `hide`, browser tab switching, and native media playback controls.

### Security & Hardening
- **HTTP Tap Full-Body Scanning (`src/tap.rs`):** Scans full `Content-Length` HTTP request bodies beyond preview truncation for destructive patterns and returns proper HTTP error frames on malformed headers.
- **Audit & Undo Hardening (`src/audit.rs`, `src/drivers/redis.rs`):** Private `0600` Unix permissions on undo snapshot files, Redis undo preserves remaining `PTTL` expiry (`PX`), and `tapy audit --verify` distinguishes missing vs. unreadable audit logs.

---

## [0.3.0] — 2026-12-04

### Added
- **Universal Developer Wiretap (`tapy tap`, `src/tap.rs`):**
  - 1-command status dashboard (`tapy tap`) discovering MCP servers (`~/.claude.json`, `~/.cursor/mcp.json`, `~/.gemini/settings.json`, Antigravity, `.mcp.json`), coding agents (`Claude Code`, `Cursor`, `Gemini CLI`, `Antigravity`), live localhost services/ports (Ollama, Redis, dev servers), and running Docker containers.
  - Whole or single-target enable/disable (`tapy tap on [name|mcp|agents]` / `tapy tap off [name|mcp|agents]`) with automatic `.tapy.bak` config backups.
  - Live protocol wiretaps: stdio JSON-RPC MCP proxy (`tapy tap mcp://...` / `-- <cmd>`), `0ms` coding agent `PreToolUse` hook (`tapy tap --hook`), HTTP/1.1 reverse-proxy tap (`tapy tap http://...` / `ollama` / `:3000`), Redis RESP2 TCP tap (`tapy tap redis://...` / `redis`), Docker log stream (`docker://`), Kubernetes log/event stream (`k8s://`), file/log tail (`file://`), macOS active app stream (`app`), CLI subprocess tap (`run -- <cmd>`), raw TCP tap (`tcp://`), and a universal `$0`-token SHA-256 live diff fallback covering all 27+ built-in and custom TOML drivers.
  - Shared `~/.tapy/policy.toml` (`tapy tap --init-policy`) with `block_destructive`, `destructive_action` (`"deny"` | `"ask"`), `block_mutate`, `redact_responses`, `block_patterns`, `protected_paths`, `allow_tools`, and `block_tools`.
  - Real-time colorized live stream (`tapy tap --live`).
- **Tamper-Evident Audit Ledger & 1-Command Undo (`tapy audit`, `tapy undo`, `src/audit.rs`):**
  - Pure-Rust FIPS 180-4 SHA-256 hash-chained `~/.tapy/audit.jsonl` recording actions across `tapy`, wrapped MCPs, agent hooks, and live wiretaps with automatic secret redaction and integrity verification (`tapy audit --verify`).
  - Automatic pre-mutation rollback snapshots (`~/.tapy/undo/*.json`) for file writes/edits (`file://`, `project://`, and agent `Write`/`Edit` hooks) and Redis `SET`/`DEL`, restorable in 1 command via `tapy undo`.
- **4 New Built-In Drivers (27 Total):**
  - `mysql://` / `mariadb://` (`src/drivers/mysql.rs`) — MySQL/MariaDB tables, schema, `MYSQL_PWD` credential isolation, URI redaction, and read-only session transactions.
  - `duckdb://` / `db://duckdb://` (`src/drivers/duckdb.rs`) — DuckDB `.duckdb`, Parquet, CSV, and JSON querying (`tables`, `schema`, `summarize`, `-readonly` on reads).
  - `tailscale://` / `ts://` (`src/drivers/tailscale.rs`) — Tailnet status, peers, IP, `netcheck`, `ping`, `whois`, and gated `up`/`exit-node`/`down`/`logout`/`funnel`.
  - `vercel://` / `fly://` / `cf://` (`src/drivers/deploy.rs`) — Vercel, Fly.io, and Cloudflare Wrangler deployments & logs (auto-detected via `vercel.json`, `fly.toml`, `wrangler.toml`).

### Changed
- **~3x Faster `tapy sniff` (`src/sniffers/git.rs`):** Replaced 3 sequential `git` subprocess spawns with direct `.git/HEAD` + `.git/config` reads (including worktree/submodule `commondir`) and parallelized `git status` + `git log`, cutting warm sniff from `~41ms` to `~13ms` (`git` sniffer `40.3ms → 10.9ms`).

### Security
- **Hardened Pure-`std` JSON Parser (`src/json.rs`):** Fixed UTF-16 low-surrogate `u32` underflow panic (`\uD800\u0041`) and UTF-8 boundary panic in `\u` hex slicing (`\ué`), added `MAX_JSON_DEPTH = 128`, strict RFC 8259 number validation, and control-character rejection.
- **Hardened Pure-`std` Redis RESP2 Client (`src/drivers/redis.rs`):** Added bounded line (`64 KiB`), bulk (`8 MiB`), array (`10,000`), and nesting (`32`) caps, strict `\r\n` validation, and moved `EVAL`, `EVALSHA`, `SCRIPT`, `MODULE`, `ACL`, `SLAVEOF`, `REPLICAOF`, `MIGRATE`, `RESTORE`, `SWAPDB` to `SafetyTier::Destructive`.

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
