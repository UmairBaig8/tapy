---
name: tapy
description: Universal zero-config sidecar agent for instant context discovery, lazy target inspection, and safety-gated actions across projects, workspaces, Git repos, SQLite DBs, HTTP/OpenAPI servers, live Chrome/Safari webpages, macOS desktop apps, macOS system/mouse/accessories, Arduino/serial hardware, external MCP servers, and CLIs. Use whenever orienting in a project, scanning multi-repo Git status, searching a workspace, inspecting local DBs/APIs/webpages/apps, controlling macOS/browser/hardware safely, or reclaiming build-cache bloat.
---

# tapy — Universal Sidecar Agent Skill

`tapy` is a single-binary, zero-dependency Rust sidecar that discovers nearby context in milliseconds and exposes uniform `introspect` + 3-tier safety-gated `act` operations across **11 built-in drivers**.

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

## Lazy Target Introspection & Safety-Gated Actions

```bash
tapy inspect <uri-or-name> [--dir PATH]
tapy act <uri-or-name> <action> [payload] [--dir PATH] [--non-interactive]
```

### Supported Universal Target URIs (11 Drivers)
* **Workspace (`workspace:///path`)** — `radar`, `dirty`, `find`, `bloat` (`read`), `clean` (`destructive`)
* **Git (`git:///repo`)** — `status`, `diff`, `log`, `branches` (`read`), `add`/`commit`/`stash` (`mutate`), `reset`/`clean` (`destructive`)
* **Project (`project://...`, `fs://...`)** — `list`, `read`, `scripts` (`read`), `run_script`, `write` (`mutate`, root-jailed)
* **SQLite (`db://sqlite:///path.db`)** — `query` (`SELECT`/`PRAGMA` = `read` `-readonly`, `INSERT`/`UPDATE` = `mutate`, `DROP`/`DELETE` = `destructive`)
* **HTTP / OpenAPI (`http(s)://...`)** — auto-probes `/openapi.json` & `/swagger.json`; `GET`/`HEAD` (`read`), `POST`/`PUT`/`PATCH` (`mutate`), `DELETE` (`destructive`)
* **macOS Desktop Apps & Active Browser (`app://<bundle_id>`)** — `info`, `windows`, `menus`, `ui_tree`, `active_tab`, `read_page` (`read`); `focus`, `click`, `menu`, `type`, `shortcut`, `click_page`, `fill_page`, `eval_js`, `open_url` (`mutate`); `quit` (`destructive`)
* **Live Chrome CDP (`cdp://127.0.0.1:9222`)** — `tabs`, `read_dom` (`read`); `navigate`, `click`, `fill`, `eval` (`mutate`); `close_tab` (`destructive`)
* **macOS System, Mouse & Accessories (`sys://macos`)** — `info`, `mouse_pos`, `volume`, `battery`, `clipboard`, `accessories` (`read`); `mouse_move`, `mouse_click`, `mouse_double_click`, `mouse_right_click`, `mouse_scroll`, `type`, `shortcut`, `set_volume`, `mute`, `unmute`, `clipboard_set`, `dark_mode`, `notify`, `screenshot` (`mutate`); `sleep`, `lock` (`destructive`)
* **Arduino / Serial Hardware (`serial:///dev/...`, `hardware://sketch/...`)** — `read`, `boards` (`read`); `send`, `baud`, `compile` (`mutate`); `upload` (`destructive`)
* **External MCP Servers (`mcp://<name>`, `mcp://cmd/<cmd>`)** — auto-discovers `.mcp.json`, `~/.tapy/mcp.json`, `~/.cursor/mcp.json`, `~/.claude.json`; runs `tools/list` and `tools/call`
* **Any CLI (`cli://<bin>`)** — dynamic `--help` introspection and quote-aware non-shell execution

## Persistent Per-Project Memory & Runtime Agents Hub

```bash
tapy remember "<fact>" [--dir PATH]          # Save fact scoped to project root
tapy memory [--dir PATH] [--clear]           # Inspect or clear saved project memory
tapy hub add wshobson/agents                 # Shallow-clone Git agents/skills catalog on demand
tapy hub match                               # Recommend specialist agents/skills for current stack
tapy --agent <name> "<prompt>"               # Run with specialist persona at runtime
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
