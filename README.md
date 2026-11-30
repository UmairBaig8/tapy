<div align="center">

<img src="./docs/logo-wordmark.svg" alt="tapy" width="200" />

### **Tap into anything. Talk to it.**

A **1.1 MB** zero-dependency Rust sidecar agent that auto-sniffs your machine in milliseconds and safely talks to **23+ local, cloud, database, container, browser, macOS, hardware, and custom targets**.

[![Website](https://img.shields.io/badge/Website-umairbaig8.github.io%2Ftapy-22D3EE?style=flat-square&labelColor=14161D)](https://umairbaig8.github.io/tapy/)
[![Release](https://img.shields.io/github/v/release/UmairBaig8/tapy?style=flat-square&color=34D399&labelColor=14161D)](https://github.com/UmairBaig8/tapy/releases)
[![Zero Dependencies](https://img.shields.io/badge/Cargo%20Deps-0-22D3EE?style=flat-square&labelColor=14161D)](#)
[![Drivers](https://img.shields.io/badge/Built--in%20Drivers-23%20%2B%20Custom-34D399?style=flat-square&labelColor=14161D)](#built-in-universal-drivers-23--custom)
[![License: MIT](https://img.shields.io/badge/License-MIT-989EAB?style=flat-square&labelColor=14161D)](./LICENSE)

</div>

---

## Highlights

* **Zero External Cargo Crates (~1.1 MB Native Binary):** Pure Rust `std` only. No Python `venv`, no `node_modules`, no heavy runtime.
* **Instant Context Sniffing (< 60ms, $0 Tokens):** Runs 7 sniffers in parallel (`folder`, `git`, `ports`, `hardware`, `mcp`, `app`, `cli`), walks up to the true project root, and hides unrelated noise by default (`--all` to see everything).
* **Zero API Key Friction:** Auto-detects **Apple Intelligence** (on-device macOS 26+ `FoundationModels`, $0 offline), installed AI CLIs (**`agy`**, **`claude`**, **`codex`**, **`gemini`**, **`opencode`**, **`command-code`**, **`hermes`**, **`goose`**, **`amp`**, or any custom `TAPY_CLI_CMD`), local LLMs (**Ollama**, **LM Studio**), and cloud API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`).
* **23 Built-In Drivers + Custom User Drivers:** Talk to workspaces, Git, GitHub, SQLite, Postgres, Redis, MQTT, Docker, Kubernetes, AWS, SSH, processes, network/TLS, local files/CSV/logs, Apple Calendar/Reminders/Notes/Finder/Mail, HTTP/OpenAPI, browsers, macOS apps/mouse/audio, Arduino serial, external MCP servers, CLIs — **plus your own custom `scheme://` drivers** built interactively with `tapy drivers --create`.
* **Native macOS Menu Bar + App-Aware Sidecar (`tapy dock`):** Custom Retina Menu Bar icon + frosted-glass `NSPanel` toggled from any app via **`⌘⇧T`** (or **`⌥Space`**), automatically adapts to your active Browser tab, Terminal `cwd`, Finder folder, IDE project, or macOS Desktop, and supports 1-command login auto-start (`tapy dock --autostart`).
* **Smart Multi-Brain Routing & Distilled Low-Token Memory:** Auto-routes Quick/Watch turns to `$0` local models (`apple-ai`, Ollama `phi4`), Coding/Vision turns to your coding CLIs (`agy`, `claude`, `codex`, `command-code`, `hermes`), with automatic fallback chains and unlimited distilled global + project memory (`~150 tokens` relevant top-K injection, never raw chat dumps).
* **Continuous Reactive Watch (`tapy watch`):** Polls any Read-tier target for **$0 tokens while unchanged** and triggers your AI brain only on state change.
* **Native Screen Vision (`tapy see`) & Voice (`tapy listen`):** Capture your screen or inspect `--image` files with multimodal vision, or talk hands-free with Apple `SFSpeechRecognizer` + TTS.
* **Universal 3-Tier Safety Gate:** Every built-in and custom driver enforces `read` (auto), `mutate` (`[y/N]`), and `destructive` (explicit `CONFIRM`, always blocked over MCP/HTTP).

---

## Install (Zero Prerequisites)

### Homebrew (macOS & Linux)
```bash
brew install UmairBaig8/tap/tapy
```

### 1-Line Prebuilt Binary (No Rust or Git Required)
```bash
curl -fsSL https://umairbaig8.github.io/tapy/install.sh | sh
```

### Cargo (Rust Users)
```bash
cargo install --git https://github.com/UmairBaig8/tapy
```

### Self-Update Anytime (SHA-256 Verified)
```bash
tapy update            # downloads latest GitHub Release & verifies SHA-256
tapy update --check    # dry-run version check
```

---

## Quick Start

```bash
# 1. Check detected AI brains & drivers (1-keypress authorization)
tapy setup

# 2. Sniff nearby context (< 60ms, $0 tokens)
tapy
tapy --all

# 3. Talk to anything in natural language
tapy "what is this project and how do I run it?"
tapy "check aws://cost for this month and list any running EC2 instances"
tapy "what is on apple://calendar today and list open apple://reminders"
tapy "what is hogging RAM or port 3000 right now?"

# 4. Launch the macOS Menu Bar + Global Hotkey Sidecar (returns prompt immediately)
tapy dock                      # Menu Bar icon + ⌘⇧T floating HUD
tapy dock --hotkey opt-space   # switch & remember ⌥Space
tapy dock --autostart          # optional: launch in Menu Bar on macOS login
tapy dock --stop               # stop background dock

# 5. Continuous Reactive Watch ($0 tokens when idle)
tapy watch http://127.0.0.1:8000/health --every 15s --on "notify me if unhealthy" -y
tapy watch docker://api --every 10s --on "notify me on 500 error" -y
tapy watch aws://alarms --every 30s --on "send macOS notification if any alarm fires" -y

# 6. Screen Vision & Voice
tapy see "what error is on my screen right now?"
tapy listen --once -y
```

---

## Built-In Universal Drivers (23 + Custom)

| Category | Driver | URI Scheme | Read (Auto) | Mutate (`[y/N]`) | Destructive (`CONFIRM`) |
|---|---|---|---|---|---|
| **Code** | **Workspace** | `workspace:///path` | `radar`, `dirty`, `find`, `bloat` | — | `clean <cache>` |
| **Code** | **Git** | `git:///repo` | `status`, `diff`, `log`, `branches` | `add`, `commit`, `stash`, `checkout` | `reset --hard`, `clean`, `-D` |
| **Code** | **GitHub** | `gh://[owner/repo]` | `prs`, `pr_diff`, `runs`, `run_logs`, `issues` | `issue_create`, `pr_comment`, `run_rerun` | `pr_merge`, `pr_close`, `issue_close` |
| **Code** | **Project** | `project://...` | `list`, `read`, `scripts` | `run_script`, root-jailed `write` | — |
| **Data** | **SQLite** | `db://sqlite:///app.db` | `SELECT`, `PRAGMA` (`-readonly`) | `INSERT`, `UPDATE`, `CREATE` | `DROP`, `DELETE`, `ALTER` |
| **Data** | **PostgreSQL** | `postgres://...` | `tables`, `schema`, `SELECT` (read-only tx) | `INSERT`, `UPDATE`, `CREATE` | `DROP`, `DELETE`, `ALTER` |
| **Data** | **Redis** | `redis://host[:port]` | `PING`, `INFO`, `GET`, `KEYS`, `LRANGE` | `SET`, `LPUSH`, `PUBLISH`, `EXPIRE` | `DEL`, `FLUSHDB`, `FLUSHALL` |
| **Data** | **MQTT** | `mqtt://host[:port]` | `ping`, `sub <topic> [secs]` | `pub <topic> <msg>` | — |
| **Infra** | **Docker** | `docker://[container]` | `ps`, `logs`, `stats`, `env` (redacted), `top` | `start`, `stop`, `restart`, `exec` | `rm`, `kill`, `prune` |
| **Infra** | **Kubernetes** | `k8s://[ns[/pod]]` | `pods`, `events`, `logs`, `describe`, `nodes` | `restart`, `scale`, `apply` | `delete`, `drain` |
| **Cloud** | **AWS** | `aws://[prof@]svc` | `whoami`, `ec2`, `s3`, `lambda`, `logs`, `ecs`, `rds`, `alarms`, `cost` | `ec2_start`, `ec2_stop`, `lambda_invoke`, `s3_cp`, `ecs_redeploy` | `ec2_terminate`, `s3_rm`, `rds_delete`, `lambda_delete` |
| **Infra** | **SSH** | `ssh://[user@]host` | `status`, `disk`, `mem`, `ps`, `services`, `logs`, `tail` | `run <cmd>`, `restart_service` | `reboot`, destructive shell cmds |
| **System** | **Processes** | `proc://[top\|port:N]` | `top`, `mem`, `find`, `port`, `ports`, `info` | `term`, `reload` | `kill` (blocks PID `<= 1`) |
| **System** | **Network** | `net://[host[:port]]` | `dns`, `tcp`, `cert` (TLS expiry), `ping`, `headers`, `lan`, `ip` | — | — |
| **Files** | **Files & Logs** | `file:///path` | `tail`, `head`, `grep`, `errors`, `csv`, `stats`, `read` (PDF/DOCX) | `append` | `truncate`, `delete` |
| **macOS** | **Apple Apps** | `apple://calendar\|...` | `today`, `upcoming`, `list`, `search`, `read`, `selection`, `unread` | `add`, `create`, `complete`, `open`, `reveal` | `delete`, `send` |
| **macOS** | **Desktop & Web** | `app://<bundle_id>` | `windows`, `menus`, `ui_tree`, `active_tab`, `read_page` | `click`, `menu`, `type`, `shortcut`, `click_page`, `fill_page`, `eval_js` | `quit` |
| **macOS** | **System & Mouse** | `sys://macos` | `info`, `mouse_pos`, `volume`, `battery`, `clipboard`, `accessories` | `mouse_*`, `type`, `shortcut`, `set_volume`, `dark_mode`, `notify`, `screenshot` | `sleep`, `lock` |
| **Web** | **HTTP / OpenAPI** | `http(s)://...` | OpenAPI probe, `GET`, `HEAD` | `POST`, `PUT`, `PATCH` | `DELETE` |
| **Web** | **Chrome CDP** | `cdp://127.0.0.1:9222` | `tabs`, `read_dom` | `navigate`, `click`, `fill`, `eval` | `close_tab` |
| **Hardware** | **Arduino / Serial** | `serial:///dev/...` | `read`, `boards`, sketch `read` | `send`, `baud`, `compile` | `upload` |
| **Bridge** | **External MCP** | `mcp://<server>` | `tools/list`, read-like tools | state-changing MCP tools | delete/drop/reset tools |
| **Bridge** | **Any CLI** | `cli://<bin>` | `--help`, read-only subcommands | general execution | `rm`, `--force`, `prune` |
| **Custom** | **User Drivers** | `~/.tapy/drivers/*.toml` | Any `tier = "read"` action | Any `tier = "mutate"` action | Any `tier = "destructive"` action |

---

## Custom User Drivers (Zero Rust Needed)

Tap any internal company API, Slack webhook, Home Assistant instance, or custom script without touching Rust:

```bash
# Interactive AI builder (clarifies URL & env vars, previews TOML & safety tiers before saving)
tapy drivers --create "tap my Slack webhook in $SLACK_WEBHOOK_URL to send alerts"

# Or scaffold a starter template directly
tapy drivers --init mytool
tapy drivers
```

### Example: `~/.tapy/drivers/slack.toml`
```toml
name = "slack"
scheme = "slack://"
summary = "Send messages to a Slack incoming webhook"

[actions.send]
tier = "mutate"
description = "Post a message to Slack"
cmd = "curl -fsSL -X POST -H 'Content-type: application/json' -d \"{\\\"text\\\":\\\"$TAPY_PAYLOAD\\\"}\" \"$SLACK_WEBHOOK_URL\""
```
Once saved, `slack://` works automatically in `tapy act`, `tapy watch`, `tapy chat`, `tapy dock`, `tapy listen`, and `tapy mcp`.

---

## Multi-Project Workspace Superpowers

```bash
tapy radar ~/WSpace --dirty               # Parallel multi-repo Git status
tapy find "tauri sqlite" --dir ~/WSpace   # Cached (~2ms) cross-project search
tapy bloat ~/WSpace --top 15              # Rank reclaimable node_modules / target / .venv
tapy clean "old-app/.venv" --dir ~/WSpace # Allowlisted cache deletion (requires CONFIRM)
```

---

## Use `tapy` From Any AI Coding Agent (MCP & Skill)

```bash
# Install universal SKILL.md into Antigravity, Claude Code, Codex, OpenCode, or Cursor
tapy skill --install ~/.agents/skills

# Print MCP server config JSON (exposes 7 stdio tools; destructive always blocked)
tapy skill --mcp-config

# Pull specialist agent/skill catalogs on demand (zero bundled third-party code)
tapy hub add wshobson/agents
tapy hub match
tapy --agent rust-pro "review src/server.rs for concurrency edge cases"
```

---

## Security & Architecture

* **3-Tier Safety Gate** enforced in Rust before every action (`Read` / `Mutate` / `Destructive`).
* **Read-only DB protection:** SQLite opens with `-readonly`; Postgres sets `PGOPTIONS="-c default_transaction_read_only=on"`.
* **Credential redaction:** `.env` values, Postgres passwords, Docker secret env vars, and Git remote tokens are redacted automatically.
* **Hardened Sidecar Bridge:** Loopback-only HTTP server with per-session 128-bit `/dev/urandom` `X-Tapy-Token` CSRF protection and strict `Origin` / `Sec-Fetch-Site` validation.
* **Zero External Cargo Crates:** Pure Rust `std` — ~1.1 MB release binary with 44+ unit tests.

## License

[MIT](./LICENSE)
