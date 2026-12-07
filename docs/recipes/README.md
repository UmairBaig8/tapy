# tapy Live Demo Recipes & Playbooks

Every demo on the `tapy` site is **100% live and runnable on your own machine** — zero Playwright, zero Node daemons, zero hidden tricks. `tapy` is simply the universal medium (`cdp://`, `db://`, `git://`, `project://`, `sys://`, custom TOML drivers) that lets **you** (or your AI agent) inspect, control, audit, and undo anything safely.

```bash
# List all available live demos
tapy demo list

# Read the full source before running anything (SHA-256 verified)
tapy demo inspect minesweeper

# Run any demo live on your own machine
tapy demo firewall
tapy demo minesweeper
```

Downloaded scripts are cached in `~/.tapy/demos/` so you can copy, hack, and adapt any recipe into your own workflow.

---

## Engineering & Safety Demos (Safe `/tmp` Sandbox)

### 1. Prompt-Injection Firewall (`tapy demo firewall`)
- **Source:** [`registry/demos/firewall.sh`](../../registry/demos/firewall.sh)
- **What it runs:** Seeds a disposable SQLite DB, sends `DROP TABLE users;` in `--non-interactive` mode, proves the compiled Rust `SafetyTier::Destructive` gate blocks it, and verifies the SHA-256 hash-chained ledger via `tapy audit --verify`.
- **Key commands:**
  ```bash
  tapy act "db://sqlite:///tmp/prod.db" query "DROP TABLE users;" --non-interactive
  tapy audit --blocked
  tapy audit --verify
  ```
- **Adapt to your workflow:** Put `tapy tap on` or `tapy mcp` in front of Cursor, Claude Code, or autonomous cron agents so prompt injections can never execute destructive SQL, shell, or cloud commands silently.

### 2. Human & AI Line-by-Line Undo (`tapy demo line-undo`)
- **Source:** [`registry/demos/line-undo.sh`](../../registry/demos/line-undo.sh)
- **What it runs:** Creates a clean repo with 1 real git commit, saves a Shadow Git baseline (`tapy checkpoint`), simulates a buggy AI refactor, prints numbered diffs (`tapy undo app.py --diff`), and restores without touching `.git`.
- **Key commands:**
  ```bash
  tapy checkpoint "before-refactor"
  tapy undo app.py --diff
  tapy undo app.py -p          # interactive numbered line picker
  ```
- **Adapt to your workflow:** Run `tapy setup` once to enable automatic per-project Shadow Git (`~/.tapy/shadows/`) — revert broken AI edits by line number without cluttering your real git history.

### 3. 0-Byte SQLite Time Machine (`tapy demo sqlite-cow`)
- **Source:** [`registry/demos/sqlite-cow.sh`](../../registry/demos/sqlite-cow.sh)
- **What it runs:** Runs an accidental `UPDATE orders SET amount_usd = 0;` through `tapy act db://sqlite://...` (which auto-snapshots via APFS `cp -c` / Linux `--reflink` copy-on-write) and rolls back in milliseconds via `tapy undo -y`.
- **Key commands:**
  ```bash
  tapy act "db://sqlite://./app.db" query "UPDATE orders SET amount_usd = 0;" -y
  tapy undo -y
  ```
- **Adapt to your workflow:** Wrap local dev/staging DB migrations and agent SQL queries through `tapy act db://sqlite://` so every mutation is 1-command reversible.

### 4. Full-Stack Web QA without Playwright (`tapy demo web-qa`)
- **Source:** [`registry/demos/web-qa.sh`](../../registry/demos/web-qa.sh)
- **What it runs:** Starts a tiny local HTTP + SQLite signup app, drives Chrome via `tapy act cdp://...` to fill and submit the form, reads the UI confirmation DOM, and asserts the backend SQLite row exists — all from one 1.5 MB binary.
- **Key commands:**
  ```bash
  tapy act cdp://127.0.0.1:9235 navigate "http://127.0.0.1:18941" -y
  tapy act cdp://127.0.0.1:9235 eval 'document.getElementById("go").click()' -y
  tapy act "db://sqlite:///tmp/app.db" query "SELECT * FROM signups;"
  ```
- **Adapt to your workflow:** Replace heavy Playwright/Selenium CI smoke tests with a 15-line shell script that tests both your live browser DOM and your database state in one pipeline.

### 5. MCP Bloat Benchmark (`tapy demo mcp-benchmark`)
- **Source:** [`registry/demos/mcp-benchmark.sh`](../../registry/demos/mcp-benchmark.sh)
- **What it runs:** Sends real `initialize` + `tools/list` JSON-RPC frames to `tapy mcp` on your CPU, measuring exact cold-start latency (~7 ms) and token footprint (~850 tokens for 7 universal tools).
- **Adapt to your workflow:** Run `tapy skill --mcp-config` to swap 8–10 separate Node/Python MCP servers for one `tapy mcp` entry in Cursor, Claude Desktop, or Antigravity.

---

## Live Web-Game Demos (Visible Isolated Chrome Window)

Every game demo launches a **clean, isolated Chrome window** (`--user-data-dir` in `/tmp`, never touching your personal browser profile or tabs), injects a small bottom-right HUD with a **Stop** button, and shows the exact `tapy act cdp://...` call driving the live website.

### 6. Chrome Dino 60 FPS Autopilot (`tapy demo dino`)
- **Source:** [`registry/demos/dino.py`](../../registry/demos/dino.py) · **Target:** `https://chromedino.com/`
- **Pattern demonstrated:** Real-time 60 Hz state polling + synthetic `KeyboardEvent` dispatch over `cdp://`.
- **Adapt to your workflow:** Continuous monitoring or regression testing of HTML5 `<canvas>` / WebGL apps and real-time telemetry dashboards.

### 7. 2048 Expectimax AI (`tapy demo 2048`)
- **Source:** [`registry/demos/2048.py`](../../registry/demos/2048.py) · **Target:** `https://2048game.com/`
- **Pattern demonstrated:** Parsing live structured state from CSS classes (`.tile-position-X-Y`) and running a multi-step decision loop.
- **Adapt to your workflow:** Automating Kanban boards, grid editors, or multi-step wizard flows where state lives in DOM attributes/classes.

### 8. Expert Minesweeper 16×30 CSP Solver (`tapy demo minesweeper`)
- **Source:** [`registry/demos/minesweeper.py`](../../registry/demos/minesweeper.py) · **Target:** `https://minesweeperonline.com/`
- **Pattern demonstrated:** Reading 480 live DOM cells per tick and dispatching precision left-clicks (`button: 0`) and right-clicks (`button: 2` + `contextmenu`).
- **Adapt to your workflow:** Driving dense legacy admin portals, ERP tables, and right-click context menus with zero brittle XPath scripts.

### 9. Wordle Shannon Entropy Solver (`tapy demo wordle`)
- **Source:** [`registry/demos/wordle.py`](../../registry/demos/wordle.py) · **Target:** `https://wordlegame.org/`
- **Pattern demonstrated:** Typing into a React SPA, polling dynamically until async CSS transition classes (`letter-correct` / `letter-elsewhere` / `letter-absent`) settle, and adapting the next action to visual feedback.
- **Adapt to your workflow:** Reliable async SPA form testing without arbitrary `sleep()` flakes.

### 10. Flappy Bird 60 Hz Reflex AI (`tapy demo flappy`)
- **Source:** [`registry/demos/flappy.py`](../../registry/demos/flappy.py) · **Target:** `https://nebezb.com/floppybird/`
- **Pattern demonstrated:** Tracking live element geometry (`getBoundingClientRect()`) at 60 Hz with visual overlay annotations (`TARGET GAP` guide line).
- **Adapt to your workflow:** Visual layout assertions, collision/overlap checks, and live interactive overlay guides for browser onboarding or QA.

---

## Build Your Own Action or Custom Driver

1. **Copy any demo as a starting point:**
   ```bash
   tapy demo inspect web-qa > my-qa-check.sh
   chmod +x my-qa-check.sh
   ```
2. **Or install / create a custom TOML driver** (keeps `tapy` ~1.5 MB forever while supporting any SaaS/internal CLI):
   ```bash
   tapy drivers search                  # browse community TOML drivers in Git
   tapy drivers install stripe linear   # SHA-256 verified install into ~/.tapy/drivers/
   tapy drivers --init mytool           # scaffold your own 20-line TOML driver
   ```
