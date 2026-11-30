---
name: tapy
description: Universal zero-config sidecar agent for instant context discovery, continuous reactive watch, screen vision, lazy target inspection, and safety-gated actions across 23+ built-in targets (workspaces, Git, GitHub, SQLite, Postgres, Redis, MQTT, Docker, Kubernetes, AWS, SSH, processes, network/TLS, local files/CSV/logs, Apple Calendar/Reminders/Notes/Finder/Mail, HTTP/OpenAPI, live Chrome/Safari webpages, macOS apps & mouse/audio, Arduino/serial, external MCP servers, CLIs) plus custom ~/.tapy/drivers/*.toml schemes.
---

# tapy — Universal Sidecar Agent Skill

`tapy` is a single-binary (~1.1 MB), zero-dependency Rust sidecar that discovers nearby context in milliseconds and exposes uniform `introspect` + 3-tier safety-gated `act` operations across **23 built-in drivers + custom user drivers**.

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
tapy act <uri-or-name> <action> [payload] [--dir PATH] [--non-interactive]
tapy watch <uri-or-name> [action] [payload] [--every 10s] [--on "<rule>"] [-y]
tapy see "<question>" [--image PATH]
tapy drivers [--create "<desc>" | --init NAME]
```

### Supported Universal Target URIs (23 Built-In + Custom Drivers)
* **Workspace (`workspace:///path`)** — `radar`, `dirty`, `find`, `bloat` (`read`), `clean` (`destructive`)
* **Git (`git:///repo`)** — `status`, `diff`, `log`, `branches` (`read`), `add`/`commit`/`stash` (`mutate`), `reset`/`clean` (`destructive`)
* **GitHub (`gh://[owner/repo]`)** — `prs`, `pr_view`, `pr_diff`, `runs`, `run_logs`, `issues` (`read`); `issue_create`, `pr_comment`, `run_rerun` (`mutate`); `pr_merge`, `pr_close`, `issue_close` (`destructive`)
* **Project (`project://...`, `fs://...`)** — `list`, `read`, `scripts` (`read`), `run_script`, `write` (`mutate`, root-jailed)
* **SQLite (`db://sqlite:///path.db`)** — `query` (`SELECT`/`PRAGMA` = `read` `-readonly`, `INSERT`/`UPDATE` = `mutate`, `DROP`/`DELETE` = `destructive`)
* **PostgreSQL (`postgres://...`)** — `tables`, `schema`, `query` (`SELECT` in read-only tx = `read`, `INSERT`/`UPDATE` = `mutate`, `DROP`/`DELETE` = `destructive`)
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
* **macOS Desktop Apps & Active Browser (`app://<bundle_id>`)** — `info`, `windows`, `menus`, `ui_tree`, `active_tab`, `read_page` (`read`); `focus`, `click`, `menu`, `type`, `shortcut`, `click_page`, `fill_page`, `eval_js`, `open_url` (`mutate`); `quit` (`destructive`)
* **Live Chrome CDP (`cdp://127.0.0.1:9222`)** — `tabs`, `read_dom` (`read`); `navigate`, `click`, `fill`, `eval` (`mutate`); `close_tab` (`destructive`)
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

## MCP Server Mode (7 Tools)

Run `tapy mcp` over stdio JSON-RPC to expose `tapy_sniff`, `tapy_introspect`, `tapy_act`, `tapy_radar`, `tapy_find`, `tapy_bloat`, and `tapy_remember` (`destructive` actions are always blocked over MCP). Print copy-paste client config with:

```bash
tapy skill --mcp-config
```

## Safety Rules
* Always run `tapy --prompt` or `tapy inspect` before mutating a target.
* Never pass `--allow-destructive` without explicit human confirmation.
* For `tapy clean`, always run `tapy bloat` first and confirm exact paths with the user.
