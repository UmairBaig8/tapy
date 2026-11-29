# tapy

**Tap into anything on your machine and talk to it.**  
[Website & Demo](https://umairbaig8.github.io/tapy/) · [Source](https://github.com/UmairBaig8/tapy)

`tapy` is a universal, zero-config sidecar agent written in pure Rust with **zero external crate dependencies** (~900 KB standalone binary). Point it at a project, a 50-repo workspace, a SQLite database, a running HTTP API, a live Chrome/Safari webpage, a macOS desktop app, an Arduino over USB serial, an external MCP server, or your Mac's mouse/audio/accessories — `tapy` auto-discovers what's nearby in milliseconds, lazily binds only the relevant driver, and protects every action behind a 3-tier safety gate.

---

## Highlights

* **Zero Prerequisites, Zero External Crates:** Single ~900 KB native Rust binary. No Python `venv`, no `node_modules`, no Docker required.
* **Zero-Config Context Sniffing (< 30ms):** Runs 7 sniffers in parallel (`folder`, `git`, `ports`, `hardware`, `mcp`, `app`, `cli`), walks upward to the true project root, detects unified tech stacks, and hides unrelated noise by default (`--all` to view everything).
* **Zero API Key Friction:** Auto-detects already-authenticated AI CLIs (**`agy`**, **`claude`**, **`codex`**, **`gemini`**, **`opencode`**), local runtimes (**Ollama**, **LM Studio**), and cloud API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`) — asks one-time permission on first run.
* **11 Built-In Universal Drivers:** One `TargetDriver` trait (`introspect` + `classify_safety` + `act`) across workspaces, Git, SQLite, HTTP/OpenAPI, live Chrome/Safari pages, CDP, macOS desktop apps, macOS system/mouse/accessories, Arduino/serial, external MCP servers, CLIs, and projects.
* **3-Tier Safety Gate:**
  * `read` — runs automatically (`SELECT`, `GET`, `git diff`, `read_page`, `battery`, `mouse_pos`)
  * `mutate` — asks `[y/N]` (or `-y` / `tapy setup --auto-approve`)
  * `destructive` — requires explicit interactive `CONFIRM` (`DROP`, `DELETE`, `quit`, `upload`, `clean`, `sleep`) and is **always blocked over MCP and HTTP**
* **Floating macOS Sidecar (`tapy dock`) & Native Voice (`tapy listen`):** Frosted-glass always-on-top `NSPanel` (`NSVisualEffectView` + `WKWebView`) and native Apple Speech Recognition (`SFSpeechRecognizer`) + TTS (`say`), both auto-compiled once on demand with zero external packages.
* **MCP Server + Universal Skill + Runtime Git Hub:** Plug `tapy` into Antigravity, Cursor, Claude Desktop, Claude Code, Codex, or OpenCode — and dynamically pull specialist agents/skills from GitHub repos like `wshobson/agents` at runtime without bundling third-party code.

---

## Quick Start

### Option 1: 1-Line Prebuilt Install (Zero Prerequisites — No Rust or Git Needed)
```bash
curl -fsSL https://umairbaig8.github.io/tapy/install.sh | sh
```

### Option 2: Homebrew (macOS & Linux)
```bash
brew install UmairBaig8/tap/tapy
```

### Option 3: Cargo (Rust users — no `git clone` needed)
```bash
cargo install --git https://github.com/UmairBaig8/tapy
```

### 1. Check detected AI brains & sniffers
```bash
tapy setup
```

### 2. Sniff anything nearby (~15ms, offline & $0)
```bash
tapy                         # Context-filtered view of your current project or workspace
tapy --all                   # Show every raw target on the machine
tapy --prompt                # Compact ~150-token LLM Context Map
tapy inspect <uri-or-name>   # Lazily introspect a DB, API, Git repo, app, CLI, or MCP server
```

### 3. Talk to anything in natural language
```bash
tapy "what is this project and how do I run it?"
tapy "what is my battery level, volume, and connected Bluetooth accessories?"
tapy "read the current webpage in Chrome and list all buttons"
tapy -y "pause the YouTube video in Chrome"
tapy chat
```

### 4. Launch the Floating Sidecar or Voice Mode (macOS)
```bash
tapy dock                    # Always-on-top frosted-glass macOS sidecar panel
tapy dock --web              # Open the same sidecar UI in your browser
tapy listen --once -y        # One-shot Apple Speech voice command + spoken reply
tapy listen --ptt            # Push-to-talk voice loop
```

---

## Multi-Project Workspace Superpowers

If you keep dozens of projects in one folder (like `~/WSpace`):

```bash
tapy radar ~/WSpace --dirty            # Parallel multi-repo Git status: dirty & unpushed repos
tapy find "tauri sqlite" --dir ~/WSpace # Cached (~2ms) search across names, stacks, manifests & READMEs
tapy bloat ~/WSpace --top 15           # Rank reclaimable node_modules / target / .venv caches
tapy clean "old-app/.venv" --dir ~/WSpace # Allowlisted cache deletion (requires typing CONFIRM)
```

---

## Built-In Universal Drivers (11)

| Driver | URI Scheme | Read (Auto) | Mutate (`[y/N]` / `-y`) | Destructive (`CONFIRM`) |
|---|---|---|---|---|
| **Workspace** | `workspace:///path` | `radar`, `dirty`, `find`, `bloat` | — | `clean <cache>` |
| **Git** | `git:///repo` | `status`, `diff`, `log`, `branches` | `add`, `commit`, `stash`, `checkout` | `reset --hard`, `clean`, `-D` |
| **Project** | `project://...`, `fs://...` | `list`, `read`, `scripts` | `run_script`, root-jailed `write` | — |
| **SQLite** | `db://sqlite:///app.db` | `SELECT`, `PRAGMA`, `EXPLAIN` (`-readonly`) | `INSERT`, `UPDATE`, `CREATE` | `DROP`, `DELETE`, `ALTER` |
| **HTTP / OpenAPI** | `http(s)://...` | OpenAPI probe, `GET`, `HEAD` | `POST`, `PUT`, `PATCH` | `DELETE` |
| **macOS Apps & Browser** | `app://<bundle_id>` | `info`, `windows`, `menus`, `ui_tree`, `active_tab`, `read_page` | `focus`, `click`, `menu`, `type`, `shortcut`, `click_page`, `fill_page`, `eval_js`, `open_url` | `quit` |
| **Chrome CDP** | `cdp://127.0.0.1:9222` | `tabs`, `read_dom` | `navigate`, `click`, `fill`, `eval` | `close_tab` |
| **macOS System & Mouse** | `sys://macos` | `info`, `mouse_pos`, `volume`, `battery`, `clipboard`, `accessories` | `mouse_move`, `mouse_click`, `mouse_double_click`, `mouse_right_click`, `mouse_scroll`, `type`, `shortcut`, `set_volume`, `mute`, `unmute`, `clipboard_set`, `dark_mode`, `notify`, `screenshot` | `sleep`, `lock` |
| **Arduino / Serial** | `serial:///dev/...`, `hardware://sketch/...` | `read`, `boards`, sketch `read` | `send`, `baud`, `compile` | `upload` |
| **External MCP Client** | `mcp://<name>`, `mcp://cmd/...` | `tools/list`, read-like MCP tools | state-changing MCP tools | delete/drop/reset MCP tools |
| **Any CLI** | `cli://<bin>` | `--help`, read-only subcommands | general command execution | `rm`, `--force`, `prune` |

*(For in-page Chrome actions without restarting Chrome with `--remote-debugging-port=9222`, toggle once in Chrome's menu: **View → Developer → Allow JavaScript from Apple Events**.)*

---

## Use `tapy` From Any AI Coding Agent (MCP & Skill)

### Install as an Agent Skill (Antigravity, Claude Code, Codex, OpenCode, Cursor)
```bash
tapy skill --install ~/.agents/skills
tapy skill --install ~/.gemini/skills
```

### Run as a Stdio MCP Server (7 Tools)
```bash
tapy skill --mcp-config
```
Exposes `tapy_sniff`, `tapy_introspect`, `tapy_act`, `tapy_radar`, `tapy_find`, `tapy_bloat`, and `tapy_remember` over JSON-RPC 2.0 stdio.

---

## Runtime Git Agents & Skills Hub

Keep third-party agents & skills out of your repo — pull them shallowly on demand into `~/.tapy/catalog/`:

```bash
tapy hub add wshobson/agents
tapy hub match                                        # Match specialists to current project's stack
tapy hub list rust                                    # Search downloaded agents & skills
tapy --agent rust-pro "review src/server.rs"          # Run any query wearing a specialist persona
tapy hub update                                       # Pull latest from Git
```

---

## Local Memory & Configuration

All local state stays human-readable in `~/.tapy/` (override via `TAPY_HOME`):
* `~/.tapy/config.toml` — authorized default AI brain, optional model pin (`tapy setup --model <id>`), optional `--auto-approve`
* `~/.tapy/projects/<slug>-<hash>.md` — per-project notes (`tapy remember "..."`, `tapy memory`)
* `~/.tapy/projects/<slug>-<hash>.history.jsonl` — rolling last 12 turns per project
* `~/.tapy/cache/` — mtime-fingerprinted workspace index for ~2ms `tapy find`

---

## Architecture & Security

* **Pure Rust `std` core:** Zero third-party Cargo crates (`Cargo.toml` has no `[dependencies]`).
* **Localhost Hardening (`tapy dock`):** Per-session 128-bit random `X-Tapy-Token` CSRF protection from `/dev/urandom`, strict `Origin` & `Sec-Fetch-Site` checks, bounded concurrency, strict HTTP framing (`400`/`413`/`429`), and read/write deadlines.
* **Secret Redaction:** `.env` scanning reports scheme references (`postgres://***`) without ever printing credentials.
* **Root-Jailed Writes & Cache Allowlist:** `project://` blocks `..` traversal and `.git/` writes; `tapy clean` only removes allowlisted cache directories (`node_modules`, `target`, `.venv`, `venv`, `dist`, `build`, `.next`, `__pycache__`) and refuses symlinks.

---

## License

[MIT](LICENSE)
