use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use crate::audit::{
    apply_undo_snapshot_in, diff_undo_snapshot_in, list_undo_snapshots_in, read_audit_entries,
    verify_audit_chain_in,
};
use crate::context::resolve_context;
use crate::drivers::{truncate, ActionRequest, DriverRegistry, SafetyPolicy};
use crate::json::{parse_json, JsonValue};
use crate::memory::{format_memory_for_prompt, remember_note, tapy_home};
use crate::shadow::{
    create_checkpoint_in, format_file_changes_list, list_file_changes_in, partial_undo_file_in,
    restore_shadow_in, shadow_diff_in, shadow_log_in, shadow_status_in,
};
use crate::sniffers::{sniff_all, ScopeFilter, SniffOptions};
use crate::workflow::{
    execute_workflow_in, list_workflows, parse_workflow_toml, resolve_any_workflow,
    save_workflow_toml_in, WorkflowRunOptions,
};
use crate::workspace::{
    format_bloat_text, format_radar_text, format_search_text, scan_workspace,
    scan_workspace_cached, search_workspace,
};

const SERVER_NAME: &str = "tapy";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runs the zero-dependency MCP JSON-RPC 2.0 server over stdin/stdout (newline-delimited JSON).
/// Diagnostic output goes strictly to stderr so stdout stays pure JSON-RPC.
pub fn run_mcp_server() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("MCP stdin read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(resp) = handle_mcp_message(trimmed) {
            writeln!(out, "{}", resp.to_json_string())
                .map_err(|e| format!("MCP stdout write error: {e}"))?;
            out.flush()
                .map_err(|e| format!("MCP stdout flush error: {e}"))?;
        }
    }
    Ok(())
}

/// Pure message handler (easily unit-testable without spawning stdio pipes).
pub fn handle_mcp_message(raw_line: &str) -> Option<JsonValue> {
    handle_mcp_message_in(&tapy_home(), raw_line)
}

/// Hermetic message handler allowing tests to isolate `TAPY_HOME` cleanly.
pub fn handle_mcp_message_in(home: &Path, raw_line: &str) -> Option<JsonValue> {
    let msg = match parse_json(raw_line) {
        Ok(v) => v,
        Err(e) => {
            return Some(json_error(
                JsonValue::Null,
                -32700,
                &format!("Parse error: {e}"),
            ));
        }
    };

    let id = msg.get("id").cloned();
    let method = match msg.get_str("method") {
        Some(m) => m,
        None => {
            return id.map(|req_id| json_error(req_id, -32600, "Missing JSON-RPC method"));
        }
    };

    // Notifications (no `id` field) must not receive a response per JSON-RPC 2.0 / MCP spec.
    let Some(req_id) = id else {
        return None;
    };

    let params = msg.get("params");

    let response = match method {
        "initialize" => {
            let proto = params
                .and_then(|p| p.get_str("protocolVersion"))
                .unwrap_or("2024-11-05");
            json_result(req_id, build_initialize_result(proto))
        }
        "ping" => json_result(req_id, JsonValue::Object(BTreeMap::new())),
        "tools/list" => json_result(req_id, build_tools_list()),
        "tools/call" => handle_tool_call(home, req_id, params),
        "resources/list" => json_result(req_id, build_resources_list()),
        "resources/read" => handle_resource_read(home, req_id, params),
        other => json_error(req_id, -32601, &format!("Method not found: {other}")),
    };

    Some(response)
}

fn build_initialize_result(protocol_version: &str) -> JsonValue {
    let mut tools_cap = BTreeMap::new();
    tools_cap.insert("listChanged".into(), JsonValue::Bool(false));

    let mut resources_cap = BTreeMap::new();
    resources_cap.insert("subscribe".into(), JsonValue::Bool(false));
    resources_cap.insert("listChanged".into(), JsonValue::Bool(false));

    let mut caps = BTreeMap::new();
    caps.insert("tools".into(), JsonValue::Object(tools_cap));
    caps.insert("resources".into(), JsonValue::Object(resources_cap));

    let mut info = BTreeMap::new();
    info.insert("name".into(), JsonValue::String(SERVER_NAME.to_string()));
    info.insert(
        "version".into(),
        JsonValue::String(SERVER_VERSION.to_string()),
    );

    let mut res = BTreeMap::new();
    res.insert(
        "protocolVersion".into(),
        JsonValue::String(protocol_version.to_string()),
    );
    res.insert("capabilities".into(), JsonValue::Object(caps));
    res.insert("serverInfo".into(), JsonValue::Object(info));
    JsonValue::Object(res)
}

fn build_resources_list() -> JsonValue {
    let make_res = |uri: &str, name: &str, desc: &str| {
        let mut obj = BTreeMap::new();
        obj.insert("uri".into(), JsonValue::String(uri.to_string()));
        obj.insert("name".into(), JsonValue::String(name.to_string()));
        obj.insert("description".into(), JsonValue::String(desc.to_string()));
        obj.insert("mimeType".into(), JsonValue::String("text/plain".into()));
        JsonValue::Object(obj)
    };
    let resources = vec![
        make_res(
            "tapy://context",
            "Live Context Map",
            "Auto-sniffed project root, stack, scripts, targets, and distilled project memory.",
        ),
        make_res(
            "tapy://memory",
            "Distilled Memory",
            "Global user preferences and per-project distilled memory facts.",
        ),
        make_res(
            "tapy://audit/recent",
            "Recent Audit Ledger",
            "Last 25 SHA-256 hash-chained audit entries plus chain integrity status.",
        ),
    ];
    let mut out = BTreeMap::new();
    out.insert("resources".into(), JsonValue::Array(resources));
    JsonValue::Object(out)
}

fn handle_resource_read(home: &Path, req_id: JsonValue, params: Option<&JsonValue>) -> JsonValue {
    let Some(uri) = params.and_then(|p| p.get_str("uri")) else {
        return json_error(req_id, -32602, "Missing required parameter 'uri'");
    };

    let cwd = resolve_dir(None);
    let content: Result<String, String> = match uri {
        "tapy://context" => {
            let ctx = sniff_all(&cwd, SniffOptions::default());
            let mut out = ctx.to_prompt_context();
            let mem = format_memory_for_prompt(Path::new(&ctx.root));
            if !mem.is_empty() {
                out.push('\n');
                out.push_str(&mem);
            }
            Ok(out)
        }
        "tapy://memory" => {
            let root = resolve_context(&cwd).root;
            let mem = format_memory_for_prompt(&root);
            if mem.is_empty() {
                Ok("(no distilled memory saved yet)".into())
            } else {
                Ok(mem)
            }
        }
        "tapy://audit/recent" => Ok(format_audit_summary(home, 25, false, false, None, true)),
        other => Err(format!("Unknown tapy MCP resource URI '{other}'")),
    };

    match content {
        Ok(text) => {
            let mut item = BTreeMap::new();
            item.insert("uri".into(), JsonValue::String(uri.to_string()));
            item.insert("mimeType".into(), JsonValue::String("text/plain".into()));
            item.insert("text".into(), JsonValue::String(text));

            let mut res = BTreeMap::new();
            res.insert(
                "contents".into(),
                JsonValue::Array(vec![JsonValue::Object(item)]),
            );
            json_result(req_id, JsonValue::Object(res))
        }
        Err(err) => json_error(req_id, -32602, &err),
    }
}

fn build_tools_list() -> JsonValue {
    let tools = vec![
        tool_schema(
            "tapy_sniff",
            "Auto-resolve project/workspace root, detect stack & scripts, and return context-relevant talkable targets.",
            &[
                ("path", "string", "Optional directory path to sniff (defaults to cwd)."),
                ("all", "boolean", "If true, include all targets without relevance filtering."),
                ("scope", "string", "Optional scope filter: 'local', 'global', or 'all'."),
            ],
            &[],
        ),
        tool_schema(
            "tapy_introspect",
            "Lazily bind any driver (workspace, git, sqlite, postgres, redis, docker, k8s, http, web, app, cli, project, custom) to inspect live schemas/capabilities.",
            &[
                ("target", "string", "Target URI (e.g. web://, db://sqlite:///..., git:///..., http://127.0.0.1:8000) or fuzzy target name."),
                ("dir", "string", "Optional working directory used to resolve fuzzy names."),
            ],
            &["target"],
        ),
        tool_schema(
            "tapy_act",
            "Execute or dry-run a driver action through tapy's 3-tier safety gate and unified policy. Destructive actions are always blocked over MCP.",
            &[
                ("target", "string", "Target URI or fuzzy name."),
                ("action", "string", "Driver action (e.g. query, GET /health, diff, status, read, list, run)."),
                ("payload", "string", "Optional SQL query, JSON body, CLI args, file path, or search query."),
                ("dir", "string", "Optional working directory."),
                ("approve_mutate", "boolean", "Must be true to execute state-mutating actions."),
                ("dry_run", "boolean", "If true, preview driver, safety tier, policy verdict, and undo strategy without executing."),
            ],
            &["target", "action"],
        ),
        tool_schema(
            "tapy_checkpoint",
            "Create a Shadow Git checkpoint (real .git untouched) before risky edits, or inspect existing checkpoints.",
            &[
                ("message", "string", "Optional label for the checkpoint (e.g. 'before auth refactor')."),
                ("dir", "string", "Optional project directory."),
                ("status", "boolean", "If true, inspect Shadow Git status & recent checkpoints instead of creating one."),
            ],
            &[],
        ),
        tool_schema(
            "tapy_undo",
            "Inspect diffs, numbered changed lines, or surgically roll back files/projects via Shadow Git or native CoW/driver snapshots.",
            &[
                ("mode", "string", "'list' (default), 'diff', 'lines' (numbered line changes for file), or 'restore'."),
                ("file", "string", "Optional file path for diff, numbered lines, or single-file / partial line undo."),
                ("pick", "string", "1-based change indices to undo (e.g. '1,3', '1-3', 'all') with mode='restore'."),
                ("lines", "string", "Current line numbers to undo (e.g. '5,10-13') with mode='restore'."),
                ("rev", "string", "Optional Shadow Git checkpoint SHA/rev (default HEAD)."),
                ("id", "string", "Optional native undo snapshot ID from mode='list'."),
                ("dir", "string", "Optional project directory."),
                ("dry_run", "boolean", "Preview undo without modifying files."),
                ("approve_mutate", "boolean", "Must be true to execute mode='restore' when dry_run is false."),
            ],
            &[],
        ),
        tool_schema(
            "tapy_audit",
            "Inspect recent SHA-256 hash-chained audit entries, filter blocked/mutating calls, or verify ledger integrity.",
            &[
                ("last", "number", "Max recent entries to show (default 20, max 100)."),
                ("blocked_only", "boolean", "If true, show only blocked/cancelled actions."),
                ("mutations_only", "boolean", "If true, show only mutate/destructive actions."),
                ("source", "string", "Filter by source (cli, mcp, hook, http, redis, workflow, undo)."),
                ("verify", "boolean", "If true, verify SHA-256 hash-chain integrity across audit.jsonl."),
            ],
            &[],
        ),
        tool_schema(
            "tapy_discover",
            "Zero-token offline discovery of all project tasks & conventions (Explicit runners, IDEs, static .http/.rest, CI previews, and 11 language/build conventions) plus .tapy/workflows/*.toml.",
            &[
                ("dir", "string", "Optional project directory (defaults to cwd)."),
                ("explain", "boolean", "If true, include source file paths, readiness states, and diagnostics."),
                ("json", "boolean", "If true, return structured JSON instead of compact text."),
            ],
            &[],
        ),
        tool_schema(
            "tapy_run",
            "List, create (validated), dry-run, or execute deterministic zero-token workflows (.tapy/workflows/*.toml) AND auto-discovered project tasks (.vscode/tasks.json, Makefile, justfile, package.json, deno.json, Taskfile.yml, pyproject.toml, .github/workflows/*.yml, Procfile).",
            &[
                ("workflow", "string", "Workflow name/path or project task ID (e.g. 'deploy-check', 'vscode:build', 'make:test', 'pkg:build', 'gha:ci'). Omit or set list=true to list all."),
                ("save_toml", "string", "Optional workflow TOML to validate, preview, and save into .tapy/workflows/<workflow>.toml (requires approve_mutate=true unless dry_run=true)."),
                ("global", "boolean", "When saving a workflow via save_toml, save under ~/.tapy/workflows/ instead of project-local."),
                ("dir", "string", "Optional project directory."),
                ("vars", "string", "Optional comma-separated KEY=VAL overrides (e.g. 'env=staging,port=8080')."),
                ("dry_run", "boolean", "Preview all workflow steps, tiers, and policy checks without executing (or validate save_toml without writing)."),
                ("rollback_on_fail", "boolean", "Auto-restore Shadow Git checkpoint if any step fails."),
                ("approve_mutate", "boolean", "Must be true to save a workflow or execute mutating workflow steps."),
                ("list", "boolean", "If true, list discovered tapy workflows AND native project tasks."),
            ],
            &[],
        ),
        tool_schema(
            "tapy_radar",
            "Parallel multi-repo Git & stack radar across all projects in a workspace directory.",
            &[
                ("dir", "string", "Workspace root directory path."),
                ("dirty_only", "boolean", "If true, show only dirty or unpushed Git repos."),
            ],
            &[],
        ),
        tool_schema(
            "tapy_find",
            "Fast cross-project search across project names, stacks, manifests, scripts, DBs, and READMEs.",
            &[
                ("query", "string", "Space-separated search terms (e.g. 'tauri sqlite')."),
                ("dir", "string", "Workspace root directory path."),
            ],
            &["query"],
        ),
        tool_schema(
            "tapy_bloat",
            "Measure and rank reclaimable build/dependency cache directories (node_modules, target, .venv, dist) across a workspace.",
            &[
                ("dir", "string", "Workspace root directory path."),
                ("top", "number", "Maximum number of top cache folders to show (default 15)."),
            ],
            &[],
        ),
        tool_schema(
            "tapy_remember",
            "Save a concise persistent memory note scoped to the resolved project root.",
            &[
                ("note", "string", "Fact to remember for this project (e.g. 'dev server runs on :5173')."),
                ("dir", "string", "Optional directory inside the project."),
            ],
            &["note"],
        ),
    ];

    let mut obj = BTreeMap::new();
    obj.insert("tools".into(), JsonValue::Array(tools));
    JsonValue::Object(obj)
}

fn handle_tool_call(home: &Path, req_id: JsonValue, params: Option<&JsonValue>) -> JsonValue {
    let Some(p) = params else {
        return json_error(req_id, -32602, "Missing params for tools/call");
    };
    let Some(name) = p.get_str("name") else {
        return json_error(req_id, -32602, "Missing tool name");
    };
    let args = p.get("arguments");

    let outcome: Result<String, String> = match name {
        "tapy_sniff" => {
            let dir = resolve_dir(arg_str(args, "path"));
            let show_all = arg_bool(args, "all").unwrap_or(false);
            let scope = arg_str(args, "scope")
                .and_then(ScopeFilter::parse)
                .unwrap_or(ScopeFilter::All);
            let opts = SniffOptions {
                show_all,
                scope,
                ..SniffOptions::default()
            };
            let ctx = sniff_all(&dir, opts);
            let mut out = ctx.to_prompt_context();
            let mem = format_memory_for_prompt(Path::new(&ctx.root));
            if !mem.is_empty() {
                out.push('\n');
                out.push_str(&mem);
            }
            Ok(out)
        }
        "tapy_introspect" => match arg_str(args, "target") {
            Some(target) if !target.trim().is_empty() => {
                let dir = resolve_dir(arg_str(args, "dir"));
                let ctx = sniff_all(&dir, SniffOptions::default());
                let uri = ctx.resolve_uri(target);
                let registry = DriverRegistry::default();
                registry.introspect(&uri).map(|i| i.format_for_llm())
            }
            _ => Err("Missing required argument 'target'".to_string()),
        },
        "tapy_act" => {
            let target = arg_str(args, "target").unwrap_or("").trim();
            let action = arg_str(args, "action").unwrap_or("").trim();
            if target.is_empty() || action.is_empty() {
                Err("Missing required arguments 'target' and 'action'".to_string())
            } else {
                let payload = arg_str(args, "payload").unwrap_or("").to_string();
                let dir = resolve_dir(arg_str(args, "dir"));
                let approve_mutate = arg_bool(args, "approve_mutate").unwrap_or(false);
                let dry_run = arg_bool(args, "dry_run").unwrap_or(false);

                let ctx = sniff_all(&dir, SniffOptions::default());
                let uri = ctx.resolve_uri(target);
                let req = ActionRequest {
                    uri,
                    action: action.to_string(),
                    payload,
                };
                // Destructive actions are ALWAYS blocked over MCP (`allow_destructive: false`, `non_interactive: true`).
                let policy = SafetyPolicy {
                    auto_approve_mutate: approve_mutate,
                    allow_destructive: false,
                    non_interactive: true,
                };
                let registry = DriverRegistry::default();
                if dry_run {
                    registry.preview(&req, policy, Some(&dir)).map(|prev| {
                        format!(
                            "[dry-run allowed:{} tier:{}]\n{}",
                            prev.policy_allowed,
                            prev.effective_tier,
                            prev.format_text()
                        )
                    })
                } else {
                    registry.execute_in(&req, policy, Some(&dir)).and_then(|res| {
                        let formatted = format!("[tier:{} ok:{}]\n{}", res.tier, res.ok, res.output);
                        if res.ok {
                            Ok(formatted)
                        } else {
                            Err(formatted)
                        }
                    })
                }
            }
        }
        "tapy_checkpoint" => handle_mcp_checkpoint(home, args),
        "tapy_undo" => handle_mcp_undo(home, args),
        "tapy_audit" => {
            let last = arg_usize(args, "last").unwrap_or(20).clamp(1, 100);
            let blocked_only = arg_bool(args, "blocked_only").unwrap_or(false);
            let mutations_only = arg_bool(args, "mutations_only").unwrap_or(false);
            let source = arg_str(args, "source");
            let verify = arg_bool(args, "verify").unwrap_or(false);
            Ok(format_audit_summary(
                home,
                last,
                blocked_only,
                mutations_only,
                source,
                verify,
            ))
        }
        "tapy_discover" => handle_mcp_discover(args),
        "tapy_run" => handle_mcp_run(home, args),
        "tapy_radar" => {
            let dir = resolve_dir(arg_str(args, "dir"));
            let dirty_only = arg_bool(args, "dirty_only").unwrap_or(false);
            let scan = scan_workspace(&dir, false);
            Ok(format_radar_text(&scan, dirty_only))
        }
        "tapy_find" => match arg_str(args, "query") {
            Some(query) if !query.trim().is_empty() => {
                let dir = resolve_dir(arg_str(args, "dir"));
                let (scan, _) = scan_workspace_cached(&dir, false);
                let hits = search_workspace(&scan, query);
                Ok(format_search_text(&scan, query, &hits))
            }
            _ => Err("Missing required argument 'query'".to_string()),
        },
        "tapy_bloat" => {
            let dir = resolve_dir(arg_str(args, "dir"));
            let top = arg_usize(args, "top").unwrap_or(15).max(1);
            let scan = scan_workspace(&dir, true);
            Ok(format_bloat_text(&scan, top))
        }
        "tapy_remember" => match arg_str(args, "note") {
            Some(note) if !note.trim().is_empty() => {
                let dir = resolve_dir(arg_str(args, "dir"));
                let resolved = resolve_context(&dir);
                remember_note(&resolved.root, note).map(|p| {
                    format!(
                        "Saved memory note for {} ({})",
                        resolved.root.display(),
                        p.display()
                    )
                })
            }
            _ => Err("Missing required argument 'note'".to_string()),
        },
        unknown => Err(format!("Unknown MCP tool '{unknown}'")),
    };

    let (text, is_error) = match outcome {
        Ok(t) => (t, false),
        Err(e) => (e, true),
    };

    let mut text_block = BTreeMap::new();
    text_block.insert("type".into(), JsonValue::String("text".into()));
    text_block.insert("text".into(), JsonValue::String(text));

    let mut result = BTreeMap::new();
    result.insert(
        "content".into(),
        JsonValue::Array(vec![JsonValue::Object(text_block)]),
    );
    result.insert("isError".into(), JsonValue::Bool(is_error));

    json_result(req_id, JsonValue::Object(result))
}

fn handle_mcp_discover(args: Option<&JsonValue>) -> Result<String, String> {
    let dir = resolve_dir(arg_str(args, "dir"));
    let root = resolve_context(&dir).root;
    let explain = arg_bool(args, "explain").unwrap_or(false);
    let as_json = arg_bool(args, "json").unwrap_or(false);
    let tasks = crate::taskfiles::discover_external_tasks(&root);
    if as_json {
        return Ok(crate::taskfiles::format_discovered_json(&root, &tasks));
    }
    let wfs = list_workflows(&root);
    let mut out = String::new();
    out.push_str(&format!(
        "Project root: {}\nWorkflows: {} | Discovered tasks: {} ($0 tokens)\n",
        root.display(),
        wfs.len(),
        tasks.len()
    ));
    if !wfs.is_empty() {
        out.push_str("\nSaved workflows (.tapy/workflows/*.toml):\n");
        for (name, desc, _path, scope) in &wfs {
            out.push_str(&format!("  [{scope}] {name} — {desc}\n"));
        }
    }
    if !tasks.is_empty() {
        out.push_str("\nDiscovered project tasks:\n");
        for t in tasks.iter().take(60) {
            if explain {
                out.push_str(&format!(
                    "  [{}|{}|{}] {} — {} (from {})\n",
                    t.kind.as_str(),
                    t.readiness.as_str(),
                    t.source,
                    t.qualified,
                    t.description,
                    t.file_path.display()
                ));
                for d in &t.diagnostics {
                    out.push_str(&format!("      note: {d}\n"));
                }
            } else {
                out.push_str(&format!(
                    "  [{}|{}] {} — {}\n",
                    t.kind.as_str(),
                    t.readiness.as_str(),
                    t.qualified,
                    t.description
                ));
            }
        }
    }
    Ok(out)
}

fn handle_mcp_checkpoint(home: &Path, args: Option<&JsonValue>) -> Result<String, String> {
    let dir = resolve_dir(arg_str(args, "dir"));
    let status_only = arg_bool(args, "status").unwrap_or(false);
    let root = resolve_context(&dir).root;

    if status_only {
        let st = shadow_status_in(home, &root)?;
        let mut out = format!(
            "Shadow Git for {}: active={} disabled={} checkpoints={} dirty={}\n",
            st.root.display(),
            st.active,
            st.disabled,
            st.commits.len(),
            st.dirty_files.len()
        );
        if !st.dirty_files.is_empty() {
            out.push_str("Dirty files:\n");
            for f in st.dirty_files.iter().take(25) {
                out.push_str(&format!("  {f}\n"));
            }
        }
        if !st.commits.is_empty() {
            out.push_str("Recent checkpoints:\n");
            for c in st.commits.iter().take(10) {
                out.push_str(&format!("  {}  {}\n", c.short_sha, c.message));
            }
        }
        return Ok(out);
    }

    let msg = arg_str(args, "message")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mcp checkpoint");

    match create_checkpoint_in(home, &root, msg, "mcp")? {
        Some(commit) => Ok(format!(
            "Saved Shadow Git checkpoint {} for {} (\"{}\"). Real .git untouched.",
            commit.short_sha,
            root.display(),
            commit.message
        )),
        None => {
            let recent = shadow_log_in(home, &root, 1);
            let head = recent
                .first()
                .map(|c| format!("{} (\"{}\")", c.short_sha, c.message))
                .unwrap_or_else(|| "HEAD".into());
            Ok(format!(
                "No changes since latest checkpoint {head} in {}.",
                root.display()
            ))
        }
    }
}

fn handle_mcp_undo(home: &Path, args: Option<&JsonValue>) -> Result<String, String> {
    let dir = resolve_dir(arg_str(args, "dir"));
    let root = resolve_context(&dir).root;
    let mode = arg_str(args, "mode")
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();
    let file_arg = arg_str(args, "file").map(str::trim).filter(|s| !s.is_empty());
    let pick_spec = arg_str(args, "pick").map(str::trim).filter(|s| !s.is_empty());
    let lines_spec = arg_str(args, "lines").map(str::trim).filter(|s| !s.is_empty());
    let rev = arg_str(args, "rev").map(str::trim).filter(|s| !s.is_empty());
    let snap_id = arg_str(args, "id").map(str::trim).filter(|s| !s.is_empty());
    let dry_run = arg_bool(args, "dry_run").unwrap_or(false);
    let approve_mutate = arg_bool(args, "approve_mutate").unwrap_or(false);

    let file_path = file_arg.map(|f| {
        let p = PathBuf::from(f);
        if p.is_absolute() { p } else { root.join(p) }
    });

    match mode.as_str() {
        "list" => {
            let mut out = String::new();
            let commits = shadow_log_in(home, &root, 10);
            out.push_str(&format!(
                "Shadow Git checkpoints for {} ({}):\n",
                root.display(),
                commits.len()
            ));
            if commits.is_empty() {
                out.push_str("  (none yet — call tapy_checkpoint before editing)\n");
            } else {
                for c in &commits {
                    out.push_str(&format!("  {}  {}\n", c.short_sha, c.message));
                }
            }
            let snaps = list_undo_snapshots_in(home);
            out.push_str(&format!("\nNative undo snapshots ({}):\n", snaps.len()));
            if snaps.is_empty() {
                out.push_str("  (none recorded)\n");
            } else {
                for s in snaps.iter().take(15) {
                    out.push_str(&format!(
                        "  {}  [{}]  {}  ({})\n",
                        s.id, s.storage, s.label, s.source
                    ));
                }
            }
            Ok(out)
        }
        "diff" => {
            if let Some(id) = snap_id {
                let snaps = list_undo_snapshots_in(home);
                let snap = snaps
                    .iter()
                    .find(|s| s.id == id || s.id.starts_with(id))
                    .ok_or_else(|| format!("Undo snapshot '{id}' not found."))?;
                return diff_undo_snapshot_in(home, snap);
            }
            let diff = shadow_diff_in(home, &root, rev, file_path.as_deref())?;
            if diff.trim().is_empty() {
                Ok("No changes since checkpoint.".into())
            } else {
                Ok(truncate(&diff, 8000))
            }
        }
        "lines" => {
            let Some(ref fp) = file_path else {
                return Err("mode='lines' requires argument 'file'.".into());
            };
            let (_, short_sha, items) = list_file_changes_in(home, &root, rev, fp)?;
            if items.is_empty() {
                Ok(format!(
                    "No line changes in {} since checkpoint {short_sha}.",
                    file_arg.unwrap_or("")
                ))
            } else {
                Ok(format_file_changes_list(
                    file_arg.unwrap_or(""),
                    &short_sha,
                    &items,
                ))
            }
        }
        "restore" => {
            if !dry_run && !approve_mutate {
                return Err(
                    "Blocked MUTATE undo restore over MCP: pass approve_mutate=true (or dry_run=true to preview)."
                        .into(),
                );
            }
            // Enforce Read-Only Lock (`block_mutate = true`) before mutating files!
            if !dry_run {
                let tap_pol = crate::tap::load_effective_policy(Some(&root));
                if tap_pol.block_mutate {
                    return Err(
                        "Blocked undo restore by Read-Only Lock (block_mutate = true in policy.toml)."
                            .into(),
                    );
                }
            }

            if let Some(id) = snap_id {
                let snaps = list_undo_snapshots_in(home);
                let snap = snaps
                    .iter()
                    .find(|s| s.id == id || s.id.starts_with(id))
                    .ok_or_else(|| format!("Undo snapshot '{id}' not found."))?;
                return apply_undo_snapshot_in(home, snap, dry_run);
            }

            if pick_spec.is_some() || lines_spec.is_some() {
                let Some(ref fp) = file_path else {
                    return Err(
                        "Partial line undo ('pick' or 'lines') requires argument 'file'.".into(),
                    );
                };
                return partial_undo_file_in(
                    home,
                    &root,
                    rev,
                    fp,
                    pick_spec,
                    lines_spec,
                    dry_run,
                );
            }

            restore_shadow_in(home, &root, rev, file_path.as_deref(), dry_run)
        }
        other => Err(format!(
            "Invalid undo mode '{other}'. Use: list | diff | lines | restore."
        )),
    }
}

fn handle_mcp_run(home: &Path, args: Option<&JsonValue>) -> Result<String, String> {
    let dir = resolve_dir(arg_str(args, "dir"));
    let list_only = arg_bool(args, "list").unwrap_or(false);
    let wf_arg = arg_str(args, "workflow")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let save_toml = arg_str(args, "save_toml")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let dry_run = arg_bool(args, "dry_run").unwrap_or(false);
    let approve_mutate = arg_bool(args, "approve_mutate").unwrap_or(false);

    if let Some(raw_toml) = save_toml {
        let spec = parse_workflow_toml(raw_toml, None)?;
        let wf_name = wf_arg.unwrap_or(&spec.name);
        let global = arg_bool(args, "global").unwrap_or(false);
        let preview_opts = WorkflowRunOptions {
            dry_run: true,
            source_tag: "mcp-workflow".into(),
            ..WorkflowRunOptions::default()
        };
        let preview_policy = SafetyPolicy {
            auto_approve_mutate: approve_mutate,
            allow_destructive: false,
            non_interactive: true,
        };
        let preview = execute_workflow_in(home, &spec, &dir, preview_policy, &preview_opts)?;

        if dry_run {
            return Ok(format!(
                "[dry-run] Workflow '{wf_name}' TOML is valid ({} step(s)).\n\n{}",
                spec.steps.len(),
                preview.format_text()
            ));
        }
        if !approve_mutate {
            return Err(
                "Blocked MUTATE workflow save over MCP: pass approve_mutate=true (or dry_run=true to validate & preview)."
                    .into(),
            );
        }
        let (saved_path, _) = save_workflow_toml_in(home, &dir, wf_name, raw_toml, global)?;
        return Ok(format!(
            "Saved validated workflow to {}.\n\n{}",
            saved_path.display(),
            preview.format_text()
        ));
    }

    if list_only || wf_arg.is_none() {
        let items = list_workflows(&dir);
        let ext_tasks = crate::taskfiles::discover_external_tasks(&dir);
        if items.is_empty() && ext_tasks.is_empty() {
            return Ok(
                "No workflows or project task files found. Create one with `tapy run --init <name>` or `tapy_run(save_toml=...)`."
                    .into(),
            );
        }
        let mut out = format!(
            "Discovered {} workflow(s) + {} auto-discovered project task(s):\n",
            items.len(),
            ext_tasks.len()
        );
        for (name, desc, path, scope) in items {
            out.push_str(&format!(
                "  [{scope}] {name} — {}\n",
                if desc.is_empty() {
                    path.display().to_string()
                } else {
                    desc
                }
            ));
        }
        for t in ext_tasks.iter().take(40) {
            let diag = if t.diagnostics.is_empty() {
                String::new()
            } else {
                format!(" ({})", t.diagnostics[0])
            };
            out.push_str(&format!(
                "  [{}|{}] {} — {}{}\n",
                t.kind.as_str(),
                t.readiness.as_str(),
                t.qualified,
                truncate(&t.description, 88),
                diag
            ));
        }
        return Ok(out);
    }

    let spec = resolve_any_workflow(wf_arg.unwrap(), &dir)?;

    let mut opts = WorkflowRunOptions {
        dry_run: arg_bool(args, "dry_run").unwrap_or(false),
        rollback_on_fail: arg_bool(args, "rollback_on_fail").unwrap_or(false),
        diagnose_on_fail: false,
        json_output: false,
        var_overrides: BTreeMap::new(),
        source_tag: "mcp-workflow".into(),
    };
    if let Some(vars_str) = arg_str(args, "vars") {
        for pair in vars_str.split(',') {
            let trimmed = pair.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                opts.var_overrides
                    .insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }

    let policy = SafetyPolicy {
        auto_approve_mutate: arg_bool(args, "approve_mutate").unwrap_or(false),
        allow_destructive: false,
        non_interactive: true,
    };

    let report = execute_workflow_in(home, &spec, &dir, policy, &opts)?;
    let text = report.format_text();
    if report.ok {
        Ok(text)
    } else {
        Err(text)
    }
}

fn format_audit_summary(
    home: &Path,
    last: usize,
    blocked_only: bool,
    mutations_only: bool,
    source_filter: Option<&str>,
    verify: bool,
) -> String {
    let mut out = String::new();
    if verify {
        match verify_audit_chain_in(home) {
            Ok(n) => out.push_str(&format!(
                "Audit SHA-256 chain: VERIFIED ({n} entries intact)\n"
            )),
            Err((line, msg)) => out.push_str(&format!(
                "Audit SHA-256 chain: TAMPER/ERROR at entry #{line}: {msg}\n"
            )),
        }
    }
    let entries = read_audit_entries();
    let filtered: Vec<_> = entries
        .into_iter()
        .filter(|e| {
            if blocked_only && e.decision != "blocked" && e.decision != "cancelled" {
                return false;
            }
            if mutations_only && e.tier == "read" {
                return false;
            }
            if let Some(src) = source_filter {
                if !src.is_empty() && !e.source.eq_ignore_ascii_case(src) {
                    return false;
                }
            }
            true
        })
        .collect();

    let start = filtered.len().saturating_sub(last);
    let slice = &filtered[start..];
    out.push_str(&format!(
        "Audit entries (showing {} of {} matching):\n",
        slice.len(),
        filtered.len()
    ));
    if slice.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for e in slice {
            let reason = if e.reason.is_empty() {
                String::new()
            } else {
                format!(" · {}", e.reason)
            };
            let undo = e
                .undo_id
                .as_deref()
                .map(|u| format!(" [undo:{u}]"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  [{}] [{}] [{}] {} -> {} ({}ms){}{}\n",
                e.decision, e.source, e.tier, e.target, e.action, e.duration_ms, undo, reason
            ));
        }
    }
    out
}

fn resolve_dir(opt: Option<&str>) -> PathBuf {
    let raw = opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    raw.canonicalize().unwrap_or(raw)
}

fn arg_str<'a>(args: Option<&'a JsonValue>, key: &str) -> Option<&'a str> {
    args?.get_str(key)
}

fn arg_bool(args: Option<&JsonValue>, key: &str) -> Option<bool> {
    match args?.get(key)? {
        JsonValue::Bool(b) => Some(*b),
        _ => None,
    }
}

fn arg_usize(args: Option<&JsonValue>, key: &str) -> Option<usize> {
    match args?.get(key)? {
        JsonValue::Number(n) if *n >= 0.0 => Some(*n as usize),
        _ => None,
    }
}

fn tool_schema(
    name: &str,
    description: &str,
    props: &[(&str, &str, &str)],
    required: &[&str],
) -> JsonValue {
    let mut properties = BTreeMap::new();
    for (p_name, p_type, p_desc) in props {
        let mut prop = BTreeMap::new();
        prop.insert("type".into(), JsonValue::String((*p_type).to_string()));
        prop.insert(
            "description".into(),
            JsonValue::String((*p_desc).to_string()),
        );
        properties.insert((*p_name).to_string(), JsonValue::Object(prop));
    }

    let mut input_schema = BTreeMap::new();
    input_schema.insert("type".into(), JsonValue::String("object".into()));
    input_schema.insert("properties".into(), JsonValue::Object(properties));
    if !required.is_empty() {
        input_schema.insert(
            "required".into(),
            JsonValue::Array(
                required
                    .iter()
                    .map(|r| JsonValue::String((*r).to_string()))
                    .collect(),
            ),
        );
    }

    let mut tool = BTreeMap::new();
    tool.insert("name".into(), JsonValue::String(name.to_string()));
    tool.insert(
        "description".into(),
        JsonValue::String(description.to_string()),
    );
    tool.insert("inputSchema".into(), JsonValue::Object(input_schema));
    JsonValue::Object(tool)
}

fn json_result(id: JsonValue, result: JsonValue) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    obj.insert("id".into(), id);
    obj.insert("result".into(), result);
    JsonValue::Object(obj)
}

fn json_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
    let mut err = BTreeMap::new();
    err.insert("code".into(), JsonValue::Number(code as f64));
    err.insert("message".into(), JsonValue::String(message.to_string()));

    let mut obj = BTreeMap::new();
    obj.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    obj.insert("id".into(), id);
    obj.insert("error".into(), JsonValue::Object(err));
    JsonValue::Object(obj)
}

// ---------------------------------------------------------------------------
// 1-Command MCP Client Installer (`tapy mcp install | uninstall | status`)
// ---------------------------------------------------------------------------

struct McpClientTarget {
    id: &'static str,
    label: &'static str,
    config_path: PathBuf,
    root_key: &'static str,
    detected: bool,
}

fn mcp_client_targets(home: &Path, cwd: &Path) -> Vec<McpClientTarget> {
    let agy_dir = home.join(".gemini/antigravity");
    let agy_cli_dir = home.join(".gemini/antigravity-cli");
    let claude_json = home.join(".claude.json");
    let claude_dir = home.join(".claude");
    let cursor_dir = home.join(".cursor");
    let vscode_dir = cwd.join(".vscode");
    let proj_mcp = cwd.join(".mcp.json");

    vec![
        McpClientTarget {
            id: "agy",
            label: "Antigravity IDE / App",
            config_path: agy_dir.join("mcp_config.json"),
            root_key: "mcpServers",
            detected: agy_dir.exists(),
        },
        McpClientTarget {
            id: "agy-cli",
            label: "Antigravity CLI",
            config_path: agy_cli_dir.join("mcp_config.json"),
            root_key: "mcpServers",
            detected: agy_cli_dir.join("mcp_config.json").exists(),
        },
        McpClientTarget {
            id: "claude",
            label: "Claude Code",
            config_path: claude_json.clone(),
            root_key: "mcpServers",
            detected: claude_json.exists() || claude_dir.exists(),
        },
        McpClientTarget {
            id: "cursor",
            label: "Cursor",
            config_path: cursor_dir.join("mcp.json"),
            root_key: "mcpServers",
            detected: cursor_dir.exists(),
        },
        McpClientTarget {
            id: "vscode",
            label: "VS Code (.vscode/mcp.json)",
            config_path: vscode_dir.join("mcp.json"),
            root_key: "servers",
            detected: false, // explicit only so we don't mutate repo files unasked
        },
        McpClientTarget {
            id: "project",
            label: "Project (.mcp.json)",
            config_path: proj_mcp,
            root_key: "mcpServers",
            detected: false, // explicit only
        },
    ]
}

fn pretty_json(val: &JsonValue, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    let inner = "  ".repeat(indent + 1);
    match val {
        JsonValue::Object(map) => {
            if map.is_empty() {
                return "{}".into();
            }
            let mut out = String::from("{\n");
            for (i, (k, v)) in map.iter().enumerate() {
                let k_str = JsonValue::String(k.clone()).to_json_string();
                out.push_str(&format!("{inner}{k_str}: {}", pretty_json(v, indent + 1)));
                if i + 1 < map.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&format!("{pad}}}"));
            out
        }
        JsonValue::Array(arr) => {
            if arr.is_empty() {
                return "[]".into();
            }
            if arr.iter().all(|v| matches!(v, JsonValue::String(_) | JsonValue::Number(_) | JsonValue::Bool(_))) {
                let items: Vec<String> = arr.iter().map(|v| v.to_json_string()).collect();
                return format!("[{}]", items.join(", "));
            }
            let mut out = String::from("[\n");
            for (i, v) in arr.iter().enumerate() {
                out.push_str(&format!("{inner}{}", pretty_json(v, indent + 1)));
                if i + 1 < arr.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&format!("{pad}]"));
            out
        }
        other => other.to_json_string(),
    }
}

fn upsert_mcp_entry(
    config_path: &Path,
    root_key: &str,
    command: &str,
    uninstall: bool,
) -> Result<String, String> {
    let existed = config_path.exists();
    let mut root_map = if existed {
        let raw = fs::read_to_string(config_path)
            .map_err(|e| format!("cannot read {}: {e}", config_path.display()))?;
        if raw.trim().is_empty() {
            BTreeMap::new()
        } else {
            let parsed = parse_json(&raw).map_err(|e| {
                format!(
                    "refusing to modify invalid JSON at {}: {e}",
                    config_path.display()
                )
            })?;
            match parsed {
                JsonValue::Object(m) => m,
                _ => {
                    return Err(format!(
                        "expected top-level JSON object in {}",
                        config_path.display()
                    ))
                }
            }
        }
    } else {
        if uninstall {
            return Ok("not installed".into());
        }
        BTreeMap::new()
    };

    let mut servers_map = match root_map.remove(root_key) {
        Some(JsonValue::Object(m)) => m,
        None => BTreeMap::new(),
        Some(_) => {
            return Err(format!(
                "expected '{root_key}' to be a JSON object in {}",
                config_path.display()
            ))
        }
    };

    if uninstall {
        if servers_map.remove("tapy").is_none() {
            return Ok("not installed".into());
        }
    } else {
        let mut entry = BTreeMap::new();
        entry.insert("command".into(), JsonValue::String(command.to_string()));
        entry.insert(
            "args".into(),
            JsonValue::Array(vec![JsonValue::String("mcp".into())]),
        );
        servers_map.insert("tapy".into(), JsonValue::Object(entry));
    }

    root_map.insert(root_key.to_string(), JsonValue::Object(servers_map));

    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    if existed {
        let bak = PathBuf::from(format!("{}.tapy.bak", config_path.display()));
        if !bak.exists() {
            let _ = fs::copy(config_path, &bak);
        }
    }
    let rendered = format!("{}\n", pretty_json(&JsonValue::Object(root_map), 0));
    fs::write(config_path, rendered)
        .map_err(|e| format!("cannot write {}: {e}", config_path.display()))?;
    Ok(if uninstall {
        "removed".into()
    } else {
        "installed".into()
    })
}

fn is_tapy_installed_in(config_path: &Path, root_key: &str) -> bool {
    let Ok(raw) = fs::read_to_string(config_path) else {
        return false;
    };
    let Ok(JsonValue::Object(map)) = parse_json(&raw) else {
        return false;
    };
    map.get(root_key)
        .and_then(|v| match v {
            JsonValue::Object(m) => Some(m.contains_key("tapy")),
            _ => None,
        })
        .unwrap_or(false)
}

pub fn install_mcp_clients_in(
    home: &Path,
    cwd: &Path,
    target_filter: Option<&str>,
    command: &str,
    uninstall: bool,
) -> Result<Vec<(String, PathBuf, String)>, String> {
    let targets = mcp_client_targets(home, cwd);
    let selected: Vec<McpClientTarget> = match target_filter.map(|s| s.to_ascii_lowercase()) {
        None => targets.into_iter().filter(|t| t.detected).collect(),
        Some(ref f) if f == "all" => targets,
        Some(ref f) => targets
            .into_iter()
            .filter(|t| {
                t.id == f
                    || (f == "antigravity" && (t.id == "agy" || t.id == "agy-cli"))
                    || (f == "agy" && (t.id == "agy" || (t.id == "agy-cli" && t.detected)))
            })
            .collect(),
    };

    if selected.is_empty() {
        return Err(match target_filter {
            Some(name) => format!(
                "Unknown MCP client '{name}'. Supported: agy, claude, cursor, vscode, project, all"
            ),
            None => "No installed AI agent config directories detected (~/.gemini/antigravity, ~/.claude.json, ~/.cursor). Pass an explicit target: `tapy mcp install agy|claude|cursor|vscode|project`.".to_string(),
        });
    }

    let mut results = Vec::new();
    for t in selected {
        let status = upsert_mcp_entry(&t.config_path, t.root_key, command, uninstall)?;
        results.push((t.label.to_string(), t.config_path, status));
    }
    Ok(results)
}

pub fn run_mcp_cmd(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return run_mcp_server();
    };
    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    match sub {
        "status" => {
            println!("\x1b[1;36mtapy mcp status\x1b[0m (12 tools · 3 live resources)\n");
            for t in mcp_client_targets(&home, &cwd) {
                let installed = is_tapy_installed_in(&t.config_path, t.root_key);
                let badge = if installed {
                    "\x1b[1;32m[INSTALLED]    \x1b[0m"
                } else if t.detected {
                    "\x1b[1;33m[NOT INSTALLED]\x1b[0m"
                } else {
                    "\x1b[2m[not detected] \x1b[0m"
                };
                println!(
                    "  {badge} {:<26} \x1b[2m{}\x1b[0m",
                    t.label,
                    t.config_path.display()
                );
            }
            println!("\nRun `tapy mcp install` to register detected agents, or `tapy mcp install agy|claude|cursor|vscode|project`.");
            Ok(())
        }
        "install" | "uninstall" | "remove" => {
            let uninstall = sub != "install";
            let mut target: Option<&str> = None;
            let mut custom_bin: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--bin" {
                    i += 1;
                    if let Some(b) = args.get(i) {
                        custom_bin = Some(b.clone());
                    }
                } else if !args[i].starts_with('-') && target.is_none() {
                    target = Some(args[i].as_str());
                }
                i += 1;
            }
            let cmd = custom_bin.unwrap_or_else(|| "tapy".to_string());
            let outcomes = install_mcp_clients_in(&home, &cwd, target, &cmd, uninstall)?;
            for (label, path, status) in outcomes {
                let icon = if status == "installed" || status == "removed" {
                    "\x1b[1;32m✓\x1b[0m"
                } else {
                    "\x1b[2m·\x1b[0m"
                };
                println!("  {icon} {label:<26} [{status}] \x1b[2m{}\x1b[0m", path.display());
            }
            Ok(())
        }
        other => Err(format!(
            "Unknown `tapy mcp` subcommand '{other}'. Usage: `tapy mcp` (stdio server), `tapy mcp status`, `tapy mcp install [agy|claude|cursor|vscode|project|all]`, `tapy mcp uninstall [target]`."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tapy_mcp_{label}_{nanos}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn handles_initialize_resources_tools_list_dry_run_and_blocks_destructive_act() {
        // 1. initialize advertises tools + resources capabilities
        let init_resp = handle_mcp_message(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        )
        .expect("initialize should respond");
        assert_eq!(
            init_resp.get("result").and_then(|r| r.get_str("protocolVersion")),
            Some("2025-03-26")
        );
        assert!(init_resp
            .get("result")
            .and_then(|r| r.get("capabilities"))
            .and_then(|c| c.get("resources"))
            .is_some());

        // 2. notification (no id -> None)
        let notif_resp =
            handle_mcp_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert!(notif_resp.is_none());

        // 3. tools/list returns all 12 tools including discover, checkpoint, undo, audit, run
        let list_resp = handle_mcp_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .expect("tools/list should respond");
        let tools = list_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .expect("should return tools array");
        assert_eq!(tools.len(), 12);
        let names: Vec<&str> = tools.iter().filter_map(|t| t.get_str("name")).collect();
        for expected in [
            "tapy_discover",
            "tapy_checkpoint",
            "tapy_undo",
            "tapy_audit",
            "tapy_run",
        ] {
            assert!(names.contains(&expected), "missing MCP tool {expected}");
        }

        // 4. resources/list and resources/read work
        let res_list = handle_mcp_message(r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#)
            .expect("resources/list should respond");
        let resources = res_list
            .get("result")
            .and_then(|r| r.get("resources"))
            .and_then(|r| r.as_array())
            .expect("should return resources array");
        assert_eq!(resources.len(), 3);

        let res_read = handle_mcp_message(
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"tapy://memory"}}"#,
        )
        .expect("resources/read should respond");
        assert!(res_read
            .get("result")
            .and_then(|r| r.get("contents"))
            .and_then(|c| c.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false));

        // 5. dry_run preview on tapy_act succeeds without executing
        let dry_resp = handle_mcp_message(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tapy_act","arguments":{"target":"db://sqlite:///tmp/fake.db","action":"query","payload":"DROP TABLE users","dry_run":true}}}"#,
        )
        .expect("dry_run should respond");
        let dry_text = dry_resp
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
            .and_then(|b| b.get_str("text"))
            .unwrap_or("");
        assert!(dry_text.contains("[dry-run allowed:false"));

        // 6. destructive SQL action is ALWAYS blocked over MCP
        let act_resp = handle_mcp_message(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"tapy_act","arguments":{"target":"db://sqlite:///tmp/fake.db","action":"query","payload":"DROP TABLE users","approve_mutate":true}}}"#,
        )
        .expect("tools/call should respond");
        let res = act_resp.get("result").unwrap();
        assert_eq!(res.get("isError"), Some(&JsonValue::Bool(true)));
    }

    #[test]
    fn mcp_checkpoint_undo_gating_and_workflow_run_work_end_to_end() {
        let home = unique_tmp_dir("home");
        let proj = unique_tmp_dir("proj");
        fs::write(proj.join("Cargo.toml"), "[package]\nname = \"mcpdemo\"\n").unwrap();
        let file = proj.join("app.txt");
        fs::write(&file, "line1\nline2\nline3\n").unwrap();

        let proj_str = proj.display().to_string().replace('\\', "\\\\");
        let file_str = file.display().to_string().replace('\\', "\\\\");

        // 1. Create Shadow Git checkpoint via MCP
        let cp_req = format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"tapy_checkpoint","arguments":{{"dir":"{proj_str}","message":"before edit"}}}}}}"#
        );
        let cp_resp = handle_mcp_message_in(&home, &cp_req).unwrap();
        assert_eq!(
            cp_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(false))
        );

        // 2. Edit file
        fs::write(&file, "line1\nline2_bad\nline3\nline4_good\n").unwrap();

        // 3. List numbered line changes via MCP tapy_undo(mode="lines")
        let lines_req = format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"tapy_undo","arguments":{{"dir":"{proj_str}","mode":"lines","file":"app.txt"}}}}}}"#
        );
        let lines_resp = handle_mcp_message_in(&home, &lines_req).unwrap();
        assert_eq!(
            lines_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(false))
        );

        // 4. Restore without approve_mutate MUST be blocked
        let blocked_undo = format!(
            r#"{{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{{"name":"tapy_undo","arguments":{{"dir":"{proj_str}","mode":"restore","file":"app.txt","pick":"1"}}}}}}"#
        );
        let blocked_resp = handle_mcp_message_in(&home, &blocked_undo).unwrap();
        assert_eq!(
            blocked_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(true))
        );

        // 5. Surgical line undo with approve_mutate=true reverts ONLY item 1 (keeps line4_good)
        let ok_undo = format!(
            r#"{{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{{"name":"tapy_undo","arguments":{{"dir":"{proj_str}","mode":"restore","file":"app.txt","pick":"1","approve_mutate":true}}}}}}"#
        );
        let ok_resp = handle_mcp_message_in(&home, &ok_undo).unwrap();
        assert_eq!(
            ok_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(false))
        );
        let after = fs::read_to_string(&file).unwrap();
        assert!(after.contains("line2\n"), "line2 should be restored");
        assert!(after.contains("line4_good"), "line4_good should be kept");

        // 6. Create & run a deterministic zero-token workflow via MCP tapy_run (save_toml)
        let wf_toml = format!(
            "name = \\\"smoke\\\"\\n[[steps]]\\nid = \\\"read\\\"\\nuri = \\\"file://{file_str}\\\"\\naction = \\\"head\\\"\\npayload = \\\"10\\\"\\nassert_contains = \\\"line4_good\\\"\\n"
        );
        // 6a. Validate via dry_run without writing
        let save_dry_req = format!(
            r#"{{"jsonrpc":"2.0","id":140,"method":"tools/call","params":{{"name":"tapy_run","arguments":{{"dir":"{proj_str}","workflow":"smoke","save_toml":"{wf_toml}","dry_run":true}}}}}}"#
        );
        let save_dry_resp = handle_mcp_message_in(&home, &save_dry_req).unwrap();
        assert_eq!(
            save_dry_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(false))
        );
        assert!(!proj.join(".tapy/workflows/smoke.toml").exists());

        // 6b. Saving without approve_mutate MUST be blocked
        let save_blocked_req = format!(
            r#"{{"jsonrpc":"2.0","id":141,"method":"tools/call","params":{{"name":"tapy_run","arguments":{{"dir":"{proj_str}","workflow":"smoke","save_toml":"{wf_toml}"}}}}}}"#
        );
        let save_blocked_resp = handle_mcp_message_in(&home, &save_blocked_req).unwrap();
        assert_eq!(
            save_blocked_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(true))
        );

        // 6c. Saving with approve_mutate=true writes validated TOML, then run it
        let save_ok_req = format!(
            r#"{{"jsonrpc":"2.0","id":142,"method":"tools/call","params":{{"name":"tapy_run","arguments":{{"dir":"{proj_str}","workflow":"smoke","save_toml":"{wf_toml}","approve_mutate":true}}}}}}"#
        );
        let save_ok_resp = handle_mcp_message_in(&home, &save_ok_req).unwrap();
        assert_eq!(
            save_ok_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(false))
        );
        assert!(proj.join(".tapy/workflows/smoke.toml").is_file());

        let run_req = format!(
            r#"{{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{{"name":"tapy_run","arguments":{{"dir":"{proj_str}","workflow":"smoke"}}}}}}"#
        );
        let run_resp = handle_mcp_message_in(&home, &run_req).unwrap();
        assert_eq!(
            run_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(false))
        );

        // 7. Discover tool finds Cargo/Makefile tasks offline ($0 tokens) in text & JSON
        let disc_req = format!(
            r#"{{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{{"name":"tapy_discover","arguments":{{"dir":"{proj_str}","explain":true}}}}}}"#
        );
        let disc_resp = handle_mcp_message_in(&home, &disc_req).unwrap();
        assert_eq!(
            disc_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(false))
        );
        let disc_text = disc_resp
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
            .and_then(|b| b.get_str("text"))
            .unwrap_or("");
        assert!(disc_text.contains("cargo:test"), "got: {disc_text}");

        // 8. Audit tool responds cleanly against isolated home
        let audit_resp = handle_mcp_message_in(
            &home,
            r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"tapy_audit","arguments":{"last":5,"verify":true}}}"#,
        )
        .unwrap();
        assert_eq!(
            audit_resp.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(false))
        );

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&proj);
    }

    #[test]
    fn mcp_installer_merges_backs_up_and_uninstalls_cleanly() {
        let home = unique_tmp_dir("inst_home");
        let cwd = unique_tmp_dir("inst_cwd");
        let agy_cfg = home.join(".gemini/antigravity/mcp_config.json");
        fs::create_dir_all(agy_cfg.parent().unwrap()).unwrap();
        fs::write(
            &agy_cfg,
            r#"{"mcpServers":{"other":{"command":"npx","args":["other-mcp"]}}}"#,
        )
        .unwrap();

        let res = install_mcp_clients_in(&home, &cwd, Some("agy"), "tapy", false).unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].2, "installed");
        assert!(PathBuf::from(format!("{}.tapy.bak", agy_cfg.display())).is_file());
        assert!(is_tapy_installed_in(&agy_cfg, "mcpServers"));
        let content = fs::read_to_string(&agy_cfg).unwrap();
        assert!(content.contains("\"other\""), "must preserve existing MCP servers");
        assert!(content.contains("\"tapy\""));

        // VS Code uses "servers" root key
        let vs_res = install_mcp_clients_in(&home, &cwd, Some("vscode"), "tapy", false).unwrap();
        assert_eq!(vs_res[0].2, "installed");
        assert!(is_tapy_installed_in(&cwd.join(".vscode/mcp.json"), "servers"));

        // Uninstall cleanly removes only "tapy" while preserving "other"
        let un_res = install_mcp_clients_in(&home, &cwd, Some("agy"), "tapy", true).unwrap();
        assert_eq!(un_res[0].2, "removed");
        assert!(!is_tapy_installed_in(&agy_cfg, "mcpServers"));
        let after = fs::read_to_string(&agy_cfg).unwrap();
        assert!(after.contains("\"other\""), "uninstall must preserve existing MCP servers");

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&cwd);
    }
}
