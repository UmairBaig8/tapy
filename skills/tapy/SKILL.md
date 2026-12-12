---
name: tapy
description: Universal zero-config sidecar agent for instant context discovery, zero-token task discovery & deterministic workflows (discover/import/run), continuous reactive watch, screen vision, lazy target inspection, Shadow Git line-undo, and safety-gated actions across 27 built-in targets + custom ~/.tapy/drivers/*.toml schemes.
---

# tapy — Universal Sidecar Agent Skill

`tapy` is a single-binary (~1.8 MB), zero-dependency Rust sidecar that discovers nearby context & project tasks in milliseconds and exposes uniform `introspect` + 3-tier safety-gated `act` + deterministic workflow execution across **27 built-in drivers + custom user drivers**.

## Quick Orientation (Always Run First)

```bash
tapy --prompt
```
Walks upward to the true project root, detects the unified tech stack and scripts, summarizes Git status (branch, dirty count, unpushed commits), and lists only context-relevant targets (pass `--all` to show everything).

## Multi-Project Workspace Commands (Zero Tokens, < 500ms)

```bash
tapy radar <workspace_dir> --dirty           # Dirty & unpushed Git repos across all projects
tapy find "<keywords>" --dir <workspace_dir> # Cached (~2ms) cross-project search (stacks, manifests, READMEs)
tapy bloat <workspace_dir> --top 15          # Rank reclaimable node_modules / target / .venv caches
tapy clean "<rel_cache>" --dir <dir>         # Delete allowlisted cache only (requires interactive CONFIRM)
```

## Lazy Target Introspection, Watch, Vision & Safety-Gated Actions

```bash
tapy inspect <uri-or-name> [--dir PATH]
tapy act <uri-or-name> <action> [payload] [--dry-run] [--dir PATH] [--non-interactive]
tapy discover [--json] [--explain] [--dir PATH]
tapy import <task-id|file-path> [name] [--dry-run] [--no-ai] [--refresh] [--global] [-y]
tapy run [<name|task>|--list|--init NAME|--create "<desc>"] [--dry-run] [--rollback-on-fail] [--diagnose] [--var K=V] [-y]
tapy watch <uri-or-name> [action] [payload] [--every 10s] [--on "<rule>"] [-y]
tapy see "<question>" [--image PATH]
tapy drivers [--create "<desc>" | --init NAME]
```

### Supported Universal Target URIs (27 Built-In + Custom Drivers)
* **Workspace (`workspace:///path`)** — `radar`, `dirty`, `find`, `bloat` (`read`), `clean` (`destructive`)
* **Git (`git:///repo`)** — `status`, `diff`, `log`, `branches` (`read`), `add`/`commit`/`stash` (`mutate`), `reset`/`clean` (`destructive`)
* **GitHub (`gh://[owner/repo]`)** — `prs`, `pr_view`, `pr_diff`, `runs`, `run_logs`, `issues` (`read`); `issue_create`, `pr_comment`, `run_rerun` (`mutate`); `pr_merge`, `pr_close`, `issue_close` (`destructive`)
* **Project (`project://...`, `fs://...`)** — `list`, `read`, `scripts` (`read`), `run_script`, `write` (`mutate`, root-jailed)
* **SQLite (`db://sqlite:///path.db`)** — `query` (`SELECT`/`PRAGMA` = `read` `-readonly`, `INSERT`/`UPDATE` = `mutate`, `DROP`/`DELETE` = `destructive`)
* **DuckDB (`duckdb:///app.duckdb`)** — `tables`, `schema`, `summarize`, `SELECT` (`-readonly`)
* **PostgreSQL (`postgres://...`)** — `tables`, `schema`, `query` (`SELECT` in read-only tx = `read`, `INSERT`/`UPDATE` = `mutate`, `DROP`/`DELETE` = `destructive`)
* **MySQL / MariaDB (`mysql://...`)** — `tables`, `schema`, `SHOW`, `SELECT` (read-only tx)
* **Deploy / Edge (`vercel://`, `fly://`, `cf://`)** — `status`, `ls`, `logs` (`read`); `deploy`, `scale`, `rollback` (`mutate`); `deploy --prod`, `destroy` (`destructive`)
* **Tailscale (`tailscale://[peer]`)** — `status`, `peers`, `ip`, `netcheck`, `ping` (`read`); `up`, `set`, `exit-node` (`mutate`); `down`, `logout`, `funnel` (`destructive`)
* **Redis (`redis://host[:port]`)** — pure-Rust RESP2: `PING`/`INFO`/`GET`/`KEYS`/`LRANGE` (`read`), `SET`/`LPUSH`/`PUBLISH` (`mutate`), `DEL`/`FLUSHALL` (`destructive`)
* **MQTT (`mqtt://host[:port]`)** — pure-Rust MQTT v3.1.1: `ping`, `sub` (`read`), `pub` (`mutate`)
* **Docker (`docker://[container]`)** — `ps`, `logs`, `stats`, `env` (redacted), `top` (`read`); `start`/`stop`/`restart`/`exec` (`mutate`); `rm`/`kill`/`prune` (`destructive`)
* **Kubernetes (`k8s://[ns[/pod]]`)** — `pods`, `events`, `logs`, `describe`, `nodes` (`read`); `restart`/`scale`/`apply` (`mutate`); `delete`/`drain` (`destructive`)
* **AWS Cloud (`aws://[profile@]svc[/res]`)** — `whoami`, `ec2`, `s3`, `lambda`, `logs`, `ecs`, `rds`, `alarms`, `cost`, `raw` (`describe-/list-/get-` = `read`, writes = `mutate`, `ec2_terminate`/`s3_rm`/`delete-*` = `destructive`)
* **SSH (`ssh://[user@]host[:port]`)** — `status`, `disk`, `mem`, `ps`, `services`, `logs`, `tail` (`read`); `run`, `restart_service` (`mutate`); `reboot` & destructive shell cmds (`destructive`)
* **Processes (`proc://[top|port:N|name|pid]`)** — `top`, `mem`, `find`, `port`, `ports`, `info` (`read`); `term`/`reload` (`mutate`); `kill` (`destructive`)
* **Network (`net://[host[:port]|lan]`)** — `dns`, `tcp`, `cert` (TLS expiry), `ping`, `headers`, `lan`, `ip` (`read`)
* **Local Files & Logs (`file:///path`)** — `tail`, `head`, `grep`, `errors`, `csv`, `stats`, `read` (`read`); `append` (`mutate`); `truncate`/`delete` (`destructive`)
* **Apple Personal Apps (`apple://calendar|reminders|notes|finder|mail`)** — `today`, `upcoming`, `list`, `search`, `read`, `selection`, `unread` (`read`); `add`, `create`, `complete`, `open`, `reveal` (`mutate`); `delete`, `send` (`destructive`)
* **HTTP / OpenAPI (`http(s)://...`)** — auto-probes `/openapi.json` & `/swagger.json`; `GET`/`HEAD` (`read`), `POST`/`PUT`/`PATCH` (`mutate`), `DELETE` (`destructive`)
* **macOS Desktop Apps & Active Browser (`app://<bundle_id>`)** — `info`, `windows`, `menus`, `ui_tree`, `tabs` (`all`), `active_tab`, `read_page` (`read`); `focus`, `click`, `menu`, `type`, `shortcut`, `click_page`, `fill_page`, `eval_js`, `open_url` (`mutate`); `quit` (`destructive`)
* **Live Browser / Web DevTools (`web` / `web://`, aliases `browser://`, `cdp://`)** — `tabs`, `read_dom`, `console`, `network`, `wait_for` (`read`); `launch` (visible/`headless`), `navigate` (auto-launches Chrome if closed), `click`, `fill`, `eval`, `press`, `screenshot` (`mutate`); `close_tab` (`destructive`); live DevTools wiretap via `tapy tap web`
* **macOS System, Mouse & Accessories (`sys://macos`)** — `info`, `mouse_pos`, `volume`, `battery`, `clipboard`, `accessories` (`read`); `mouse_*`, `type`, `shortcut`, `set_volume`, `dark_mode`, `notify`, `screenshot` (`mutate`); `sleep`, `lock` (`destructive`)
* **Arduino / Serial Hardware (`serial:///dev/...`, `hardware://sketch/...`)** — `read`, `boards` (`read`); `send`, `baud`, `compile` (`mutate`); `upload` (`destructive`)
* **External MCP Servers (`mcp://<name>`, `mcp://cmd/<cmd>`)** — auto-discovers `.mcp.json`, `~/.tapy/mcp.json`, `~/.cursor/mcp.json`, `~/.claude.json`
* **Any CLI (`cli://<bin>`)** — dynamic `--help` introspection and quote-aware non-shell execution
* **Custom User Drivers (`~/.tapy/drivers/*.toml`)** — user-defined schemes loaded automatically

## Persistent Per-Project Memory, Dock & Runtime Agents Hub

```bash
tapy remember "<fact>" [--dir PATH]          # Save fact scoped to project root
tapy memory [--dir PATH] [--clear]           # Inspect or clear saved project memory
tapy dock [--hotkey opt-space] [--autostart] # macOS Menu Bar + global hotkey sidecar
tapy hub add wshobson/agents                 # Shallow-clone Git agents/skills catalog on demand
tapy hub match                               # Recommend specialist agents/skills for current stack
tapy --agent <name> "<prompt>"               # Run with specialist persona at runtime
tapy update [--check]                        # SHA-256 verified self-updater
```

## Universal Task Discovery, Workflows & Compiler ($0 Tokens)

```bash
tapy discover [--json] [--explain]                         # 4-kind offline discovery: Explicit, Native HTTP, CI Preview, Conventions
tapy import <task|file> [name] [--dry-run] [--no-ai] [--refresh]  # Deterministic first ($0); redacted AI fallback + SHA-256 provenance
tapy run <name|task> [--dry-run] [--rollback-on-fail] [--diagnose] [--var K=V] [-y]
tapy run --create "<desc>" [--global] [-y]                 # AI workflow builder (sniffs real targets & validates TOML)
```

- Discovers `.vscode/tasks.json`, `.zed/tasks.json`, `Makefile`, `justfile`, `package.json`, `turbo.json`, `nx.json`/`project.json`, `deno.json(c)`, `Taskfile.yml`, `mise.toml`, `composer.json`, `Procfile`, `scripts/*.{sh,ps1,bat,cmd}`, static `*.http`/`*.rest`, `.github/workflows/*.yml`, `.gitlab-ci.yml`, and 11 build-system conventions (`Cargo.toml`, `go.mod`, `pom.xml`, `build.gradle`, `*.sln`/`*.csproj`, `pyproject.toml`/`uv`, `CMakeLists.txt`, `pubspec.yaml`, `Package.swift`, `mix.exs`, `Dockerfile`/`compose.yml`).
- Workflows support `[import]` SHA-256 staleness warnings, `{{vars.*}}` / `{{prev}}` / `{{steps.<id>.output}}` / `{{env.VAR}}` / `{{root}}` piping, assertions, and Shadow Git auto-rollback.

## MCP Server Mode (12 Tools + 3 Live Resources)

Run `tapy mcp` over stdio JSON-RPC (or register automatically with `tapy mcp install [agy|claude|cursor|vscode|project]`) to expose:
- **Core targets:** `tapy_sniff`, `tapy_introspect`, `tapy_act` (supports `dry_run: true`), `tapy_radar`, `tapy_find`, `tapy_bloat`, `tapy_remember`
- **Agent workflow & safety net:** `tapy_discover` (zero-token offline project task discovery), `tapy_checkpoint` (Shadow Git snapshots), `tapy_undo` (diff, numbered line inspection, and surgical `--pick`/`--lines` rollback), `tapy_audit` (filtered ledger + SHA-256 chain verify), and `tapy_run` (list discovered tasks + workflows, validated `save_toml` creation, dry-run, or execute with optional auto-rollback)
- **Live MCP Resources (`resources/list`, `resources/read`):** `tapy://context`, `tapy://memory`, `tapy://audit/recent`

Destructive actions are always blocked over MCP, and both `~/.tapy/policy.toml` and repo-local `.tapy.toml` (monotonic stricter-only) are enforced uniformly. Install or print config with:

```bash
tapy mcp install              # 1-command register into detected agents (with .tapy.bak backup)
tapy mcp status               # Check registration across Antigravity, Claude Code, Cursor, VS Code
tapy skill --mcp-config       # Print raw JSON config
```

## Safety Rules
* Always run `tapy --prompt`, `tapy discover`, `tapy inspect`, or `--dry-run` before mutating a target.
* Never pass `--allow-destructive` without explicit human confirmation.
* For `tapy clean`, always run `tapy bloat` first and confirm exact paths with the user.
