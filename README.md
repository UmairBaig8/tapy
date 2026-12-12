<div align="center">

<a href="https://umairbaig8.github.io/tapy/">
  <img src="./docs/logo-wordmark.svg" alt="tapy" width="210" />
</a>

### **Tap into anything. Talk to it.**

**One ~1.8 MB, zero-dependency Rust binary** that auto-sniffs your machine in `~13 ms`, connects your AI brains to **27+ local, cloud, database, container, browser, macOS, hardware, and custom targets**, and **wiretaps** MCP servers, coding agents, HTTP APIs, and Redis with a compiled 3-tier safety gate, SHA-256 audit log, and 1-command undo.

<p>
  <a href="https://github.com/UmairBaig8/tapy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/UmairBaig8/tapy/ci.yml?branch=main&style=flat-square&label=CI&labelColor=14161D&color=34D399" alt="CI" /></a>
  <a href="https://crates.io/crates/tapy"><img src="https://img.shields.io/crates/v/tapy?style=flat-square&label=crates.io&labelColor=14161D&color=22D3EE" alt="crates.io" /></a>
  <a href="https://github.com/UmairBaig8/tapy/releases/latest"><img src="https://img.shields.io/github/v/release/UmairBaig8/tapy?style=flat-square&labelColor=14161D&color=22D3EE" alt="Release" /></a>
  <a href="./Cargo.toml"><img src="https://img.shields.io/badge/Cargo%20Deps-0-22D3EE?style=flat-square&labelColor=14161D" alt="Zero Dependencies" /></a>
  <a href="#built-in-universal-drivers-27--custom"><img src="https://img.shields.io/badge/Drivers-27%20%2B%20Custom-34D399?style=flat-square&labelColor=14161D" alt="27+ Drivers" /></a>
  <a href="https://umairbaig8.github.io/tapy/"><img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Linux-818CF8?style=flat-square&labelColor=14161D" alt="Platforms" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-989EAB?style=flat-square&labelColor=14161D" alt="MIT License" /></a>
</p>

<p>
  <a href="https://umairbaig8.github.io/tapy/"><strong>Website</strong></a> ·
  <a href="https://umairbaig8.github.io/tapy/docs.html"><strong>Full Docs</strong></a> ·
  <a href="https://dev.to/umairbaig8/zero-external-crates-building-a-12-mb-23-driver-ai-sidecar-in-pure-rust-std-6dj"><strong>Architecture Deep Dive</strong></a> ·
  <a href="#install-zero-prerequisites">Install</a> ·
  <a href="#universal-wiretap-audit--undo-tapy-tap">Wiretap &amp; Undo</a> ·
  <a href="#universal-workflow-compiler--zero-token-discovery-tapy-discover--import--run">Workflows</a> ·
  <a href="#complete-cli-reference-31-commands">CLI Reference</a> ·
  <a href="#built-in-universal-drivers-27--custom">27+ Drivers</a> ·
  <a href="#security--3-tier-safety-gate">Safety</a> ·
  <a href="./CONTRIBUTING.md">Contributing</a>
</p>

<br />

<a href="https://umairbaig8.github.io/tapy/">
  <img src="./docs/hero-banner.png" alt="tapy — Universal Zero-Config Rust Sidecar Agent & macOS Menu Bar HUD" width="100%" />
</a>

</div>

<br />

| `0` Cargo Crates | `~1.8 MB` Binary | `~13 ms` Sniff (`$0`) | `0 ms` Wiretap Gate | `~150` Token Memory | `27+` Drivers + Custom |
| :---: | :---: | :---: | :---: | :---: | :---: |
| Pure Rust `std` only | Instant cold starts | 7 parallel sniffers (warm) | MCP, Agents, HTTP & Redis | Top-K distilled recall | Built-in + TOML AI builder |

---

## Official Launch Film & Live Demo (Choreographed by `tapy` Itself)

> [!NOTE]
> Every real macOS scene inside our **39-second 1080p 60fps Narrated Launch Film** was driven live by `tapy act`: **Multi-Brain Setup (`tapy setup --status`) → Parallel Context Sniff → TLS Cert Read + Interactive `[confirm:mutate] [y/N]` Safety Gate → Apple Reminders & 526+ Runtime Agents/Skills (`tapy hub`) → Chrome-to-Terminal App-Aware Dock Morph + `$0` On-Device Apple Intelligence → 23 Drivers & MCP Config**.

<div align="center">
  <a href="https://umairbaig8.github.io/tapy/launch.mp4">
    <img src="./docs/launch-thumbnail.png" alt="Watch the 39-second 1080p 60fps tapy launch film" width="100%" />
  </a>
  <p><sub><a href="https://umairbaig8.github.io/tapy/launch.mp4"><strong>▶ Watch 1080p 60fps Launch Film (with Audio) →</strong></a> · <a href="https://umairbaig8.github.io/tapy/demo.mp4">Raw Unedited Footage</a> · <a href="https://dev.to/umairbaig8/zero-external-crates-building-a-12-mb-23-driver-ai-sidecar-in-pure-rust-std-6dj">Zero-Crates Technical Walkthrough</a> · <a href="https://umairbaig8.github.io/tapy/docs.html">Full 22-Command Docs</a></sub></p>
</div>

<details>
<summary><strong>Preview inline animated GIF (raw self-driven macOS recording)</strong></summary>

<br />

<div align="center">
  <a href="https://umairbaig8.github.io/tapy/launch.mp4">
    <img src="./docs/demo.gif" alt="tapy v0.2.0 live macOS demo GIF" width="100%" />
  </a>
</div>

</details>

---

## 10 Live Demos — Watch or Run on Your Own Machine (`tapy demo`)

Every demo below is **SHA-256 verified from Git** and runnable live on your own machine with `tapy demo <name>` (or read the full source first with `tapy demo inspect <name>`). See [docs/recipes/README.md](./docs/recipes/README.md) for walkthroughs and how to adapt each pattern to your own workflow.

### Core Product Proof (5 Engineering & Safety Demos — Safe `/tmp` Sandbox)
| Demo | Watch (1080p) | Run Live | What It Proves |
| :--- | :--- | :--- | :--- |
| **Prompt-Injection Firewall** | [▶ Watch (27s)](https://umairbaig8.github.io/tapy/demo-firewall.mp4) | `tapy demo firewall` | Compiled Rust `SafetyTier::Destructive` blocks `DROP TABLE` in 0 ms + verifies SHA-256 audit chain |
| **Line-by-Line Undo** | [▶ Watch (27s)](https://umairbaig8.github.io/tapy/demo-line-undo.mp4) | `tapy demo line-undo` | Zero-setup Shadow Git checkpoint, numbered line diff & rollback with real `.git` untouched |
| **0-Byte SQLite CoW** | [▶ Watch (27s)](https://umairbaig8.github.io/tapy/demo-sqlite-cow.mp4) | `tapy demo sqlite-cow` | Instant APFS/reflink copy-on-write snapshot before SQLite write + 1-command `tapy undo` |
| **Full-Stack Web QA** | [▶ Watch (26.5s)](https://umairbaig8.github.io/tapy/demo-web-qa.mp4) | `tapy demo web-qa` | Drives live Chrome form via `cdp://` and asserts backend SQLite row — zero Playwright/Node |
| **MCP Bloat Benchmark** | [▶ Watch (26.5s)](https://umairbaig8.github.io/tapy/demo-mcp-benchmark.mp4) | `tapy demo mcp-benchmark` | Measures live `tapy mcp` cold-start (`~7.5 ms`), `7` tools, and `~826` tokens vs 10 MCP servers |

### Zero-Playwright Browser Stress Tests (`cdp://` Live Web Games)
> [!NOTE]
> **What do the game demos actually show?** Not a "game bot" — they are visual stress tests proving `tapy`'s built-in pure-Rust `cdp://` engine drives live DOM, React transitions, mouse left/right clicks, and 60 Hz canvas UIs from a **1.8 MB binary with 0 Playwright and 0 Node**.

| Demo | Watch (1080p) | Run Live (Visible Chrome) | Real-World Pattern |
| :--- | :--- | :--- | :--- |
| **Expert Minesweeper (16×30)** | [▶ Watch (26.5s)](https://umairbaig8.github.io/tapy/demo-minesweeper.mp4) | `tapy demo minesweeper` | 480 live DOM cells + precision left/right clicks (legacy admin portals & tables) |
| **Wordle Entropy Solver** | [▶ Watch (26.5s)](https://umairbaig8.github.io/tapy/demo-wordle.mp4) | `tapy demo wordle` | Dynamic React transition polling — solved 2 live puzzles back-to-back |
| **Flappy Bird 60 Hz** | [▶ Watch (26.6s)](https://umairbaig8.github.io/tapy/demo-flappy.mp4) | `tapy demo flappy` | 60 Hz `getBoundingClientRect()` geometry tracking (14 pipes · 0 deaths) |
| **2048 Live Expectimax** | [▶ Watch (26.5s)](https://umairbaig8.github.io/tapy/demo-2048.mp4) | `tapy demo 2048` | Structured CSS-class grid parsing + multi-step loop (174 moves · 2,232 pts) |
| **Chrome Dino Autopilot** | [▶ Watch (26s)](https://umairbaig8.github.io/tapy/dino-demo.mp4) | `tapy demo dino` | 60 Hz canvas lookahead & keyboard actuation (23 jumps · score 331 · 0 crashes) |

---

## Why `tapy`?

Most AI agent frameworks require a Python `venv` or `node_modules` tree, a pile of API keys, dozens of brittle MCP server processes, and dump raw history into every prompt. **`tapy` is built like a native systems tool:**

| Capability | `tapy` (Rust) | Typical Python / JS Agents | Standalone MCP Servers |
| :--- | :--- | :--- | :--- |
| **Install & Footprint** | **Single ~1.8 MB binary, `0` crates** | `venv` / `node_modules` (100–500 MB+) | Dozens of separate runtimes & JSON configs |
| **Context Discovery** | **`~13 ms` warm, `$0` tokens** (7 parallel sniffers) | Slow startup, burns tokens probing | Manual per-server wiring |
| **API Key Friction** | **Zero** — uses Apple Intelligence, `agy`, `claude`, `codex`, `gemini`, `ollama`, or keys | Mandatory paid API keys | Depends on host client |
| **Multi-Brain Routing** | **Built-in 3-lane router + auto-failover** (`quick`, `coding`, `vision`) | Single model for everything | N/A |
| **Safety Enforcement** | **Hard Rust 3-tier gate** (`Read` / `[y/N]` / `CONFIRM`, destructive blocked over MCP) | Prompt-only guardrails | Inconsistent per server |
| **Native macOS Sidecar** | **Menu Bar + App-Aware `⌘⇧T` HUD** (Browser, Terminal, Finder, IDE, Desktop) | Terminal-only or heavy Electron app | None |
| **Continuous Monitoring** | **`tapy watch` (`$0` tokens while unchanged)** | Expensive polling loops | None |
| **Personalization & Memory** | **Unlimited distilled store, `~150` tok top-K injection** (never raw logs) | Bloated raw chat dumps | Stateless |

---

## Install (Zero Prerequisites)

> [!TIP]
> No Python `venv`, no `node_modules`, and no API keys required to start — `tapy` runs as a single native binary and auto-detects Apple Intelligence, Ollama, or your existing coding CLIs (`agy`, `claude`, `codex`, `gemini`).

### Homebrew (macOS & Linux)
```bash
brew install UmairBaig8/tap/tapy
```

### 1-Line Prebuilt Binary (SHA-256 Verified — No Rust or Git Needed)
```bash
curl -fsSL https://umairbaig8.github.io/tapy/install.sh | sh
```

### Cargo (crates.io)
```bash
cargo install tapy
```

### Self-Update Anytime
```bash
tapy update            # downloads latest GitHub Release & verifies SHA-256
tapy update --check    # dry-run version check
```

---

## 30-Second Quick Start

```bash
# 1. Auto-detect installed AI brains & pick your routing in 1 keypress
tapy setup

# 2. Sniff everything relevant around you (~13 ms warm, $0 tokens)
tapy
tapy --all

# 3. Talk to any combination of local, cloud, DB, browser, or macOS targets
tapy "compare my git diff with docker://api errors and check postgres://localhost/app"
tapy "check aws://cost for this month and list any firing aws://alarms"
tapy "what is on apple://calendar today and list open apple://reminders"
tapy "what process is hogging RAM or holding port 3000?"

# 4. Launch the macOS Menu Bar + App-Aware Floating Sidecar (returns prompt immediately)
tapy dock                      # Menu Bar icon + ⌘⇧T floating HUD
tapy dock --hotkey opt-space   # switch & remember ⌥Space
tapy dock --autostart          # start automatically in Menu Bar on macOS login
tapy dock --stop               # cleanly stop background dock

# 5. Continuous Reactive Watch ($0 tokens while unchanged)
tapy watch http://127.0.0.1:8000/health --every 15s --on "notify me if unhealthy" -y
tapy watch docker://api --every 10s --on "notify me on 500 error" -y

# 6. Native Screen Vision & Voice
tapy see "explain the stack trace on my screen and suggest the fix"
tapy listen --once -y
```

---

## Flagship Capabilities

### Native macOS Menu Bar + App-Aware Sidecar (`tapy dock`)
Press **`⌘⇧T`** (or **`⌥Space`**) from any app to summon a lightweight frosted-glass native `NSPanel` HUD — no Electron, zero memory bloat — organized into 3 live tabs (**`tapy` · `Wiretap` · `Undo`**):
- **Live Talk (`⌘⇧V`), Hover Lens (`⌘⇧H`) & Drag Area Select (`⌘⇧X`):** Speak hands-free with barge-in TTS interruption, rest your cursor on anything for instant in-place explanation, or drag any screen region to inspect—backed by fast offline Apple Neural Engine OCR (`~80–150 ms`, `$0` tokens) before falling back to multimodal vision.
- **Live Wiretap & 1-Click Read-Only Lock:** Watch every wiretapped agent/MCP/HTTP/Redis call stream in real time, flip `~/.tapy/policy.toml` into `Read-Only ON` with one click, and trigger 1-click rollback from the **Undo** tab.
- **Chrome / Safari / Arc / Brave:** Shows the active page title, URL, WebMCP tools, tab switching, and clickable page actions.
- **Terminal / iTerm / Ghostty / Warp:** Reads the live shell `cwd` and surfaces that project's Git status, dev servers, and databases.
- **VS Code / Cursor / Antigravity / JetBrains / Xcode / Zed:** Matches your active IDE window to its workspace folder.
- **Finder & Apple Apps:** Adapts to your front Finder folder, Calendar, Reminders, Notes, or Mail.
- **macOS Desktop (No App Open):** Switches cleanly to OS-level controls (battery, audio, media playback, processes, network, calendar, screen vision).

### Zero-Config Multi-Brain Routing
Don't pay frontier prices for simple checks — and don't get stuck when one provider hits a rate limit. `tapy setup` auto-detects every brain on your machine and lets you assign **ordered comma-separated failover chains** across 3 intent lanes:
- **Quick / Watch (`$0` local first):** On-device **Apple Intelligence** (macOS 26+ `FoundationModels`, `$0 · offline`), **Ollama** multi-model (`ollama:phi4`, `ollama:qwen2.5`), **LM Studio**.
- **Coding / Deep:** Your already-authenticated CLIs — **`agy`** (Antigravity), **`claude`**, **`codex`**, **`gemini`**, **`opencode`**, **`command-code`**, **`hermes`**, **`goose`**, **`amp`**, or any custom `TAPY_CLI_CMD`.
- **Vision (`tapy see`):** Multimodal routing across Anthropic, OpenAI, Gemini, Ollama vision models, or vision-capable CLIs.
- **Automatic Failover:** If the first brain is offline, unauthenticated, or rate-limited, `tapy` transparently falls through to the next brain in your chain.

### Ultra-Low-Token Distilled Memory
Dumping raw chat logs into every turn wastes tokens and degrades accuracy. `tapy` uses a **two-layer distilled memory architecture** built in pure Rust:
- **Unlimited Distilled Storage:** Global preferences (`~/.tapy/profile.mem`) + per-project facts & 1-line turn summaries.
- **Passive `$0` Extra-Call Learning:** Extracts reusable user & project facts directly alongside each final answer — zero extra LLM calls.
- **Pure-Rust Top-K Relevance Retrieval:** Scores and injects only the most relevant facts for your current prompt, hard-capped to **`~150` tokens** (never raw chat history).
- **Full Transparency & Control:** `tapy remember --global "prefer bun over npm"`, `tapy remember "staging DB runs on port 5433"`, `tapy memory` (shows exact injected token estimate), `tapy memory --clear`.

### Universal Wiretap, Audit & Undo (`tapy tap`)
Put `tapy`'s compiled Rust safety gate, `~/.tapy/policy.toml`, secret redaction, SHA-256 hash-chained audit ledger, and 1-command rollback in front of **any wire on your machine** — not just calls inside `tapy`:

```bash
tapy tap                              # Status dashboard (MCPs, coding agents, live ports, Docker)
tapy tap on [name|mcp|agents]         # 1-command wrap for existing MCPs & agent hooks (auto .tapy.bak)
tapy tap off [name|mcp|agents]        # Cleanly untap & restore configs
tapy tap --live                       # Real-time colorized stream across ALL active taps

tapy tap ollama                       # Wiretap local Ollama LLM HTTP traffic (:11435 -> :11434)
tapy tap :3000 --read-only            # Wiretap any local HTTP API (blocks DELETE / mutations with 403)
tapy tap redis                        # Wiretap local Redis RESP2 TCP (blocks FLUSHALL/DEL on the wire)
tapy tap docker://api                 # Live container log stream with secret redaction & error audit
tapy tap k8s://prod/api-pod           # Live Kubernetes pod logs or cluster events
tapy tap web                          # Live browser DevTools stream (console errors, exceptions, 4xx/5xx network)
tapy tap run -- <cmd> [args...]       # Guard & audit any CLI subprocess

tapy audit --verify                   # Verify SHA-256 hash-chain integrity across ~/.tapy/audit.jsonl
tapy checkpoint "before refactor"     # Optional manual Shadow Git checkpoint (real .git untouched; also runs auto!)
tapy undo                             # 1-command native rollback (auto Shadow Git, 0-byte CoW DB clones, Git/Docker/Redis)
tapy undo --diff                      # Unified git diff of all changes since last checkpoint (manual, Bash & LLM)
tapy undo --gc                        # Pack ~/.tapy/shadows/*.git & undo.git via native `git gc` + prune CoW clones
```

### Universal Workflow Compiler & Zero-Token Discovery (`tapy discover` · `import` · `run`)
Discover existing project tasks offline at `$0` tokens, compile unknown config files once into fingerprinted workflows, and execute deterministically through `tapy`'s unified safety gate & Shadow Git rollback:

```bash
# 1. Zero-token offline discovery across 4 honest kinds: Explicit, Native HTTP, CI Preview & Conventions
tapy discover                                  # Grouped: Declared -> CI Previews -> Build Conventions
tapy discover --explain                        # Show source files, readiness badges & skipped-directive diagnostics
tapy discover --json                           # Machine-readable JSON for coding agents

# 2. Run any discovered task OR .tapy/workflows/*.toml directly ($0 tokens)
tapy run vscode:build --dry-run                # Preview driver, SafetyTier, policy & undo backend without running
tapy run cargo:test -y --diagnose              # $0 tokens on pass; AI diagnoses ONLY if a step fails
tapy run deploy-check --rollback-on-fail       # Auto Shadow Git checkpoint + automatic rollback on assertion failure
tapy run --create "verify git, tests & api"    # AI workflow builder (sniffs real project targets & validates TOML)

# 3. Universal Compiler: deterministic first ($0 tokens), security-hardened AI fallback for arbitrary files
tapy import gha:ci --dry-run                   # Deterministic compile with [import] SHA-256 provenance
tapy import ./Jenkinsfile --dry-run            # AI fallback: redacts secrets, fences prompt injection, checks grounding
tapy import ci --refresh                       # Recompile when [import] SHA-256 drift warning fires
```

- **4-Kind Bounded Discovery (zero recursive walks):**
  - **Explicit (`[explicit]`):** `.vscode/tasks.json` (JSONC + `dependsOn`), `.zed/tasks.json`, `Makefile`, `justfile`, `package.json`, `turbo.json` (`turbo run`), `nx.json` + depth-2 `project.json`, `deno.json(c)`, `Taskfile.yml`, `mise.toml` + `mise-tasks/`, `composer.json`, `Procfile`, `scripts/*.{sh,ps1,bat,cmd}`, `.cargo/config.toml` `[alias]`, `CMakePresets.json`, `pyproject.toml` (`poe`/`pdm`/`hatch`/`rye`).
  - **Native HTTP (`[native]`):** Static subset of `*.http` / `*.rest` files (root, `http/`, `requests/`) mapped directly to `tapy`'s built-in `http://` driver with `required_vars` detection.
  - **CI Local Previews (`[ci]`):** `.github/workflows/*.yml` and `.gitlab-ci.yml` tagged `[preview-only]` with explicit counts of skipped `uses:`, `matrix:`, `include:`, or `extends:` directives.
  - **Build Conventions (`[convention]`):** Rust (`Cargo.toml`), Go (`go.mod`), Maven (`pom.xml` / `./mvnw`), Gradle (`build.gradle(.kts)` / `./gradlew`), .NET (`*.sln`/`*.csproj`), Python (`uv`/`pytest`), CMake (`CMakeLists.txt`), Flutter/Dart (`pubspec.yaml`), Swift (`Package.swift`), Elixir (`mix.exs`), Docker/Compose (`Dockerfile`, `compose.yml`). Declared tasks always take precedence over conventions.

### Continuous Reactive Watch, Screen Vision & Voice
- **`tapy watch`:** Polls any Read-tier target (`http://`, `docker://`, `k8s://`, `aws://`, `postgres://`, `redis://`, `mqtt://`, `file://`, `custom://`) at your interval. Spends **$0 tokens while state is unchanged** and invokes your AI brain only when a diff triggers.
- **`tapy see`:** Captures a Retina screenshot (auto-scaled via `sips -Z 1440`) or inspects `--image <path>` with multimodal vision.
- **`tapy listen`:** Hands-free macOS voice loop powered by native Apple `SFSpeechRecognizer` and TTS.

---

## Complete CLI Reference (31 Commands)

> Browse searchable docs with every flag, `config.toml` key, and env var at **[umairbaig8.github.io/tapy/docs.html](https://umairbaig8.github.io/tapy/docs.html)**.

| Command | Aliases & Key Flags | What It Does |
| :--- | :--- | :--- |
| `tapy [PATH]` | `sniff`, `--scope local\|global\|all`, `--all`, `--folder-only`, `--prompt`, `--json`, `--no-{git,ports,app,cli}` | Parallel 7-sniffer context discovery with `[LOCAL]`/`[GLOBAL]` segregation (`~13 ms` warm, `$0` tokens) |
| `tapy "<prompt>"` | `ask`, `--agent NAME`, `--skill NAME`, `-y`, `--non-interactive`, `--dir DIR` | One-shot ReAct agent with parallel read batching, lazy driver binding & passive learning |
| `tapy chat [DIR]` | `/checkpoint`, `/diff`, `/undo`, `/audit`, `/run`, `/targets`, `/resniff` | Multi-turn interactive REPL with distilled top-K memory & inline workflow/undo controls |
| `tapy setup` | `--status`, `--reset` | Interactive multi-brain 3-lane router wizard & login autostart |
| `tapy dock` | `ui`, `--hotkey cmd-shift-t\|opt-space`, `--autostart`, `--no-autostart`, `--stop`, `--start-hidden`, `--foreground`, `--web`, `--port N` | Native macOS Menu Bar + App-Aware frosted-glass HUD |
| `tapy inspect <uri>` | `--dir DIR` | Lazily bind any driver & introspect live capabilities/schema |
| `tapy act <uri> <act> [body]` | `--dry-run`, `-y`, `--non-interactive`, `--dir DIR` | Execute (or dry-run preview) any driver action through the unified 3-tier safety gate & policy engine |
| `tapy discover [DIR]` | `--json`, `--explain`, `--dir DIR` | Zero-token offline discovery across declared tasks, static `.http`/`.rest` files, CI previews & 11 build-system conventions |
| `tapy import <src> [name]` | `--dry-run`, `--no-ai`, `--refresh`, `--global`, `-y` | Universal workflow compiler: deterministic `$0`-token import first, security-hardened AI fallback with SHA-256 drift fingerprinting |
| `tapy run [name\|task]` | `workflow`, `--list`, `--init NAME`, `--create "<desc>"`, `--dry-run`, `--rollback-on-fail`, `--diagnose`, `--var K=V`, `--json`, `-y` | Deterministic `$0`-token workflow & discovered-task runner with template piping, assertions, stale-source checks & auto Shadow Git rollback |
| `tapy watch <target> [act]` | `--every 10s`, `--on "rule"`, `-y` | Continuous reactive polling (`$0` tokens while unchanged) |
| `tapy tap [target]` | `on\|off [name]`, `--live`, `--hook`, `--listen`, `--read-only`, `--init-policy`, `run -- <cmd>` | Universal wiretap & safety firewall (MCP, agents, HTTP, Redis, Docker, K8s, CLI, TCP & all drivers) |
| `tapy audit` | `--last N`, `--blocked`, `--mutations`, `--source SRC`, `--verify`, `--live`, `--json` | Tamper-evident SHA-256 hash-chained action log (`~/.tapy/audit.jsonl`) |
| `tapy undo [id\|file]` | `--list`, `--diff`, `-p`, `--pick N`, `--lines N`, `--checkpoint`, `--gc`, `--dir DIR`, `-y` | 1-command native rollback: auto Shadow Git (human & AI line undo), 0-byte APFS/reflink CoW DB clones, plus native Git/Docker/Redis undo |
| `tapy checkpoint ["msg"]` | `snap`, `--dir DIR` | Save an instant per-project Shadow Git checkpoint (manual, Bash & LLM changes; zero project dotfiles) |
| `tapy shadow [sub]` | `status`, `on`, `off`, `log`, `diff`, `restore`, `--dir DIR` | Inspect, explicitly toggle, diff, or cleanly delete a project's Shadow Git timeline |
| `tapy see [question]` | `vision`, `--image PATH` | Retina screen capture or image file multimodal vision |
| `tapy listen` | `voice`, `--ptt`, `--once`, `--quiet`, `-y` | Hands-free macOS voice loop (`SFSpeechRecognizer` + TTS) |
| `tapy speak "<text>"` | `--voice NAME` | Speak text aloud via native macOS TTS |
| `tapy drivers` | `search [q]`, `install <name...>`, `remove <name>`, `update`, `--create [desc]`, `--init NAME` | Manage 27 built-in + SHA-256 verified Git TOML drivers, AI-build or scaffold your own |
| `tapy demo [name]` | `list`, `inspect <name>`, `clean`, `-y` | List, inspect source, or run SHA-256 verified live demos & recipes |
| `tapy remember "<note>"` | `--global` / `-g`, `--dir DIR` | Save distilled global user preference or project fact |
| `tapy memory` | `--dir DIR`, `--clear`, `--clear-global` | View stored distilled memory & exact injected token budget (`~150` cap) |
| `tapy radar [DIR]` | `--dirty`, `--json` | Parallel multi-repo Git & tech stack radar |
| `tapy find <query>` | `--dir DIR`, `--fresh` | Cached (`~2 ms`) cross-project search across stacks & READMEs |
| `tapy bloat [DIR]` | `--top N` | Rank reclaimable `node_modules` / `target` / `.venv` caches |
| `tapy clean <rel_cache>` | `--dir DIR` | Allowlisted cache deletion (always requires typing `CONFIRM`) |
| `tapy mcp [install\|status]` | `agy\|claude\|cursor\|vscode\|project` | Stdio JSON-RPC MCP server (12 tools + 3 live resources: sniff, discover, act/dry-run, checkpoint, line-undo, audit, workflows) or 1-command agent installer |
| `tapy skill` | `--mcp-config`, `--install DIR` | Print `SKILL.md`, print MCP config JSON, or install into coding agents |
| `tapy hub` | `search [q]`, `add <id\|owner/repo>`, `list [q]`, `match`, `update`, `remove` | Browse 28 curated agent/skill hubs (`humanizer`, `superpowers`, `anthropic-skills`, `trailofbits-skills`…) & manage installed catalogs |
| `tapy update` | `upgrade`, `--check` | SHA-256 verified self-updater from GitHub Releases |

<details>
<summary><strong>Configuration (<code>~/.tapy/config.toml</code>) &amp; Environment Variables</strong></summary>

```toml
# ~/.tapy/config.toml (override home with $TAPY_HOME)
brain_mode = "split"                    # "auto" | "split" | "single"
fast_brain = "apple-ai,ollama:phi4"     # Quick / Watch priority chain
coding_brain = "agy,claude,codex"       # Coding / Deep priority chain
vision_brain = "agy,gemini-api"         # Screen Vision (`tapy see`) priority chain
dock_hotkey = "cmd-shift-t"             # "cmd-shift-t" (⌘⇧T) | "opt-space" (⌥Space)
auto_approve_mutate = false             # Auto-approve MUTATE actions (never destructive)
# model = "claude-sonnet-4-5"           # Optional default model override
# cli_cmd = "my-cli -p {{prompt}}"      # Optional custom CLI brain template
```

**Environment Variables:** `TAPY_HOME`, `TAPY_PROVIDER`, `TAPY_MODEL`, `TAPY_CLI_CMD`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`.

</details>

---

## Architecture

```mermaid
flowchart LR
    U["CLI · macOS Dock (⌘⇧T) · Voice · MCP Server"] --> S["7 Parallel Sniffers<br/>(~13ms warm · $0 tokens)"]
    S --> A["ReAct Agent Loop<br/>(Slim Context + Passive Learning)"]
    M["Distilled Memory Store<br/>(Global + Project · ~150 tok Top-K)"] --> A
    R["Multi-Brain Router<br/>quick -> apple-ai/ollama<br/>coding/vision -> agy/claude/codex<br/>(+ auto failover chains)"] <--> A
    A --> G{"Universal 3-Tier<br/>Safety Gate (Rust)"}
    G -->|"Read (Auto)"| D["27 Built-In Drivers<br/>+ Custom ~/.tapy/drivers/*.toml"]
    G -->|"Mutate ([y/N])"| D
    G -->|"Destructive (CONFIRM)<br/>Blocked over MCP/HTTP"| D
```

---

## Built-In Universal Drivers (27 + Custom)

Every built-in and custom driver implements the same lazy `introspect()` + safety-gated `act()` contract (and works with `tapy tap <uri>`):

| Category | Driver | URI Scheme | Read (Auto) | Mutate (`[y/N]`) | Destructive (`CONFIRM`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Code** | **Workspace** | `workspace:///path` | `radar`, `dirty`, `find`, `bloat` | — | `clean <cache>` |
| **Code** | **Git** | `git:///repo` | `status`, `diff`, `log`, `branches` | `add`, `commit`, `stash`, `checkout` | `reset --hard`, `clean`, `-D` |
| **Code** | **GitHub** | `gh://[owner/repo]` | `prs`, `pr_diff`, `runs`, `run_logs`, `issues` | `issue_create`, `pr_comment`, `run_rerun` | `pr_merge`, `pr_close`, `issue_close` |
| **Code** | **Project** | `project://...` | `list`, `read`, `scripts` | `run_script`, root-jailed `write` | — |
| **Data** | **SQLite** | `db://sqlite:///app.db` | `SELECT`, `PRAGMA` (`-readonly`) | `INSERT`, `UPDATE`, `CREATE` | `DROP`, `DELETE`, `ALTER` |
| **Data** | **DuckDB** | `duckdb:///app.duckdb` | `tables`, `schema`, `summarize`, `SELECT` (`-readonly`) | `INSERT`, `UPDATE`, `CREATE`, `COPY` | `DROP`, `DELETE`, `TRUNCATE`, `ATTACH` |
| **Data** | **PostgreSQL** | `postgres://...` | `tables`, `schema`, `SELECT` (read-only tx) | `INSERT`, `UPDATE`, `CREATE` | `DROP`, `DELETE`, `ALTER` |
| **Data** | **MySQL / MariaDB** | `mysql://...` | `tables`, `schema`, `SHOW`, `SELECT` (read-only tx) | `INSERT`, `UPDATE`, `CREATE` | `DROP`, `DELETE`, `TRUNCATE`, `GRANT`, `FLUSH` |
| **Data** | **Redis** | `redis://host[:port]` | `PING`, `INFO`, `GET`, `KEYS`, `LRANGE` | `SET`, `LPUSH`, `PUBLISH`, `EXPIRE` | `DEL`, `FLUSHDB`, `FLUSHALL`, `EVAL`, `SCRIPT`, `ACL`, `MODULE` |
| **Data** | **MQTT** | `mqtt://host[:port]` | `ping`, `sub <topic> [secs]` | `pub <topic> <msg>` | — |
| **Infra** | **Docker** | `docker://[container]` | `ps`, `logs`, `stats`, `env` (redacted), `top` | `start`, `stop`, `restart`, `exec` | `rm`, `kill`, `prune` |
| **Infra** | **Kubernetes** | `k8s://[ns[/pod]]` | `pods`, `events`, `logs`, `describe`, `nodes` | `restart`, `scale`, `apply` | `delete`, `drain` |
| **Cloud** | **AWS** | `aws://[prof@]svc` | `whoami`, `ec2`, `s3`, `lambda`, `logs`, `ecs`, `rds`, `alarms`, `cost` | `ec2_start`, `ec2_stop`, `lambda_invoke`, `s3_cp`, `ecs_redeploy` | `ec2_terminate`, `s3_rm`, `rds_delete`, `lambda_delete` |
| **Cloud** | **Deploy (Edge/PaaS)** | `vercel://` · `fly://` · `cf://` | `status`, `ls`, `logs`, `whoami`, `kv`, `d1` | `deploy`, `restart`, `scale`, `rollback` | `deploy --prod`, `destroy`, `rm`, `delete` |
| **Network** | **Tailscale** | `tailscale://[peer]` | `status`, `peers`, `ip`, `netcheck`, `ping`, `whois` | `up`, `set`, `exit-node` | `down`, `logout`, `funnel` |
| **Infra** | **SSH** | `ssh://[user@]host` | `status`, `disk`, `mem`, `ps`, `services`, `logs`, `tail` | `run <cmd>`, `restart_service` | `reboot`, destructive shell cmds |
| **System** | **Processes** | `proc://[top\|port:N]` | `top`, `mem`, `find`, `port`, `ports`, `info` | `term`, `reload` | `kill` (blocks PID `<= 1`) |
| **System** | **Network** | `net://[host[:port]]` | `dns`, `tcp`, `cert` (TLS expiry), `ping`, `headers`, `lan`, `ip` | — | — |
| **Files** | **Files & Logs** | `file:///path` | `tail`, `head`, `grep`, `errors`, `csv`, `stats`, `read` (PDF/DOCX) | `append` | `truncate`, `delete` |
| **macOS** | **Apple Apps** | `apple://calendar\|...` | `today`, `upcoming`, `list`, `search`, `read`, `selection`, `unread` | `add`, `create`, `complete`, `open`, `reveal` | `delete`, `send` |
| **macOS** | **Desktop & Web** | `app://<bundle_id>` | `windows`, `menus`, `ui_tree`, `tabs`, `active_tab`, `read_page` | `click`, `menu`, `type`, `shortcut`, `minimize`, `maximize`, `hide`, `switch_tab`, `click_page`, `fill_page`, `eval_js` | `quit` |
| **macOS** | **System & Mouse** | `sys://macos` | `info`, `mouse_pos`, `volume`, `battery`, `clipboard`, `accessories` | `mouse_*`, `type`, `shortcut`, `set_volume`, `media_*`, `dark_mode`, `notify`, `screenshot` | `sleep`, `lock` |
| **Web** | **HTTP / OpenAPI** | `http(s)://...` | OpenAPI/Swagger probe, `GET`, `HEAD` | `POST`, `PUT`, `PATCH` | `DELETE` |
| **Web** | **Live Browser (DevTools)** | `web://` (aliases `browser://`, `cdp://`) | `tabs`, `read_dom`, `console`, `network`, `wait_for`, WebMCP discovery | `launch` (visible/headless), `navigate`, `click`, `fill`, `eval`, `press`, `screenshot` | `close_tab` |
| **Hardware** | **Arduino / Serial** | `serial:///dev/...` | `read`, `boards`, sketch `read` | `send`, `baud`, `compile` | `upload` |
| **Bridge** | **External MCP** | `mcp://<server>` | `tools/list`, read-like tools | state-changing MCP tools | delete/drop/reset tools |
| **Bridge** | **Any CLI** | `cli://<bin>` | `--help`, read-only subcommands | general execution | `rm`, `--force`, `prune` |
| **Custom** | **User Drivers** | `~/.tapy/drivers/*.toml` | Any `tier = "read"` action | Any `tier = "mutate"` action | Any `tier = "destructive"` action |

---

## Community TOML Drivers (417) & Curated Skill Hubs (28) — Zero Binary Bloat

Keep the core `tapy` binary at **~1.8 MB** while installing **417 SHA-256 verified TOML drivers** from [`registry/drivers/`](./registry/drivers) and **28 curated GitHub skill/agent hubs** from [`registry/manifest.json`](./registry/manifest.json) on demand:

```bash
# Browse & install from 417 SHA-256 verified community TOML drivers into ~/.tapy/drivers/
tapy drivers search                   # browse all 417 community TOML drivers
tapy drivers search ai                # filter by category or keyword (cloud, data, security, ai…)
tapy drivers install stripe linear cloudflare supabase terraform
tapy drivers update

# Browse & install from 28 curated GitHub agent/skill hubs (by short ID or owner/repo)
tapy hub search                       # humanizer, superpowers, anthropic-skills, openai-skills, trailofbits-skills…
tapy hub add humanizer superpowers
tapy --skill humanizer "rewrite this launch post"

# Or build your own TOML driver interactively with AI (never asks for raw secrets)
tapy drivers --create "tap my Slack webhook in $SLACK_WEBHOOK_URL to send alerts"
tapy drivers --init mytool
```

| Registry Category | Examples (`tapy drivers install <id>`) |
| :--- | :--- |
| **Cloud & Hosting (33)** | `gcp`, `azure`, `cloudflare`, `digitalocean`, `hetzner`, `heroku`, `railway`, `render`, `netlify`, `firebase`, `kamal`, `coolify`, `aws-lambda`, `aws-ecs` |
| **Data, Vector & ORM (42)** | `supabase`, `neon`, `planetscale`, `turso`, `mongodb`, `clickhouse`, `snowflake`, `bigquery`, `qdrant`, `pinecone`, `elasticsearch`, `meilisearch`, `prisma`, `dbt` |
| **Infra & K8s (27)** | `terraform`, `opentofu`, `pulumi`, `ansible`, `helm`, `argocd`, `flux`, `podman`, `colima`, `orbstack`, `nomad`, `consul`, `vault`, `velero` |
| **Code & CI/CD (41)** | `gitlab`, `github-actions`, `circleci`, `buildkite`, `jenkins`, `dagger`, `cargo`, `npm`, `pnpm`, `uv`, `homebrew`, `nix`, `jj`, `sonarqube` |
| **Security & Auth (38)** | `1password`, `bitwarden`, `doppler`, `sops`, `trivy`, `grype`, `syft`, `semgrep`, `gitleaks`, `cosign`, `opa`, `auth0`, `clerk`, `okta`, `certbot` |
| **AI & GPU Ops (28)** | `ollama`, `openai`, `anthropic`, `gemini`, `huggingface`, `replicate`, `groq`, `openrouter`, `modal`, `runpod`, `vllm`, `nvidia-smi`, `mlx`, `wandb` |
| **Observability, Comms & SaaS (65+)** | `sentry`, `datadog`, `grafana`, `prometheus`, `pagerduty`, `posthog`, `slack`, `discord`, `resend`, `linear`, `jira`, `notion`, `stripe`, `shopify`, `paddle` |
| **Network, Storage, Media & Desktop (90+)** | `ngrok`, `wireguard`, `caddy`, `nginx`, `traefik`, `rclone`, `restic`, `zfs`, `ffmpeg`, `yt-dlp`, `homeassistant`, `adb`, `tmux`, `aerospace`, `systemd` |

<details>
<summary><strong>Example: <code>~/.tapy/drivers/slack.toml</code> (works across CLI, Dock, Watch, Voice & MCP)</strong></summary>

```toml
name = "slack"
scheme = "slack://"
summary = "Send messages to a Slack incoming webhook"

[actions.send]
tier = "mutate"
description = "Post a message to Slack"
cmd = "curl -fsSL -X POST -H 'Content-type: application/json' -d \"{\\\"text\\\":\\\"$TAPY_PAYLOAD\\\"}\" \"$SLACK_WEBHOOK_URL\""
```

</details>

---

## Real-World Playbooks

<details>
<summary><strong>Workspace Superpowers (Multi-Repo Radar, Instant Search & Bloat Cleaner)</strong></summary>

```bash
tapy radar ~/WSpace --dirty               # Parallel multi-repo Git status
tapy find "tauri sqlite" --dir ~/WSpace   # Cached (~2ms) cross-project search
tapy bloat ~/WSpace --top 15              # Rank reclaimable node_modules / target / .venv
tapy clean "old-app/.venv" --dir ~/WSpace # Allowlisted cache deletion (requires CONFIRM)
```

</details>

<details>
<summary><strong>Use <code>tapy</code> From Any AI Coding Agent (MCP Server, SKILL.md & Agent Hub)</strong></summary>

```bash
# Install universal SKILL.md into Antigravity, Claude Code, Codex, OpenCode, or Cursor
tapy skill --install ~/.agents/skills

# Print MCP server config JSON (exposes 7 stdio tools; destructive actions always blocked)
tapy skill --mcp-config

# Pull specialist agent/skill catalogs on demand (zero bundled third-party code)
tapy hub add wshobson/agents
tapy hub match
tapy --agent rust-pro "review src/server.rs for concurrency edge cases"
```

</details>

<details>
<summary><strong>DevOps, Cloud & Incident Triage</strong></summary>

```bash
tapy "check k8s://prod for crashing pods and show their last 40 log lines"
tapy "check net://api.myapp.com TLS certificate expiry and HTTP headers"
tapy "inspect ssh://prod-box disk usage and failed systemd services"
tapy watch aws://alarms --every 30s --on "send macOS notification if any alarm fires" -y
```

</details>

---

## Security & 3-Tier Safety Gate

> [!IMPORTANT]
> Safety rules live in a compiled Rust `SafetyTier` enum match — **not in system prompts**. Every driver classifies its action before touching a subprocess, SQL query, or network socket, so prompt injection cannot talk its way past the gate. Unrecognized commands fail closed to `Mutate` (never `Read`).

- **Universal 3-Tier Gate & Unified Policy:** `Read` (auto) · `Mutate` (`[y/N]`) · `Destructive` (must type `CONFIRM`, **unconditionally blocked** over `tapy mcp` & local HTTP). Both `~/.tapy/policy.toml` (including Read-Only Lock `block_mutate = true`, `protected_paths`, `block_tools`) and repo-local `.tapy.toml` (strictly monotonic, stricter-only) are enforced centrally across CLI, Agent, MCP, Workflows, and Wiretaps.
- **Read-Only DB Locks:** SQLite opens with `-readonly`; PostgreSQL runs queries in `default_transaction_read_only=on`.
- **Hardened Pure-`std` Wire Parsers:** Strict RFC 8259 JSON parser (depth limit `128`, strict UTF-16 surrogate validation) and bounded Redis RESP2 wire framing (`8 MiB` bulk cap, `64 KiB` line cap, nesting limit `32`, strict CRLF checks).
- **Automatic Credential Redaction:** `.env` values, Postgres passwords, Docker secret env vars, Git remote tokens, and AI-compiler inputs are scrubbed before returning output or contacting any model; secret files (`.env`, `*.pem`, `id_rsa`) are refused outright by `tapy import`.
- **Hardened Loopback Bridge:** `127.0.0.1` only, per-session 128-bit `/dev/urandom` `X-Tapy-Token`, strict `Origin` / `Sec-Fetch-Site` CSRF checks.
- **Tamper-Evident Audit & 1-Command Undo:** Every call across `tapy`, wrapped MCPs, agent hooks, workflows, and live wiretaps is SHA-256 hash-chained in `~/.tapy/audit.jsonl` (`tapy audit --verify`), with pre-edit Shadow Git, 0-byte APFS CoW, and native driver rollback snapshots (`tapy undo`).
- **Zero Supply-Chain Bloat:** `0` external Cargo crates — pure Rust `std` with 96 unit tests.

See [SECURITY.md](./SECURITY.md) for our vulnerability disclosure policy.

---

## Contributing & Community

We welcome PRs for new built-in drivers, Linux/macOS polish, custom driver templates, and documentation improvements!

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) for local setup, architecture map, and how to add a driver in one Rust file.
- Review our [Code of Conduct](./CODE_OF_CONDUCT.md) and [Changelog](./CHANGELOG.md).
- Join [GitHub Discussions](https://github.com/UmairBaig8/tapy/discussions) to share your `~/.tapy/drivers/*.toml` recipes or request drivers.

### Built By

Created by **[@UmairBaig8](https://github.com/UmairBaig8)** and co-authored with **[Antigravity (`agy`)](https://github.com/UmairBaig8/tapy)** — engineered together from zero lines of code to 23+ universal drivers with `0` external crates.

<div align="center">

<br />

If `tapy` saves you time or simplifies your workflow, consider giving it a **Star** — it helps more developers discover zero-dependency native AI tooling!

[![Star History Chart](https://api.star-history.com/svg?repos=UmairBaig8/tapy&type=Date)](https://star-history.com/#UmairBaig8/tapy&Date)

**Licensed under [MIT](./LICENSE)**

</div>
