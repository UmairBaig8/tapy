use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use crate::drivers::{ActionRequest, DriverRegistry, SafetyPolicy};
use crate::json::{parse_json, JsonValue};
use crate::memory::{format_memory_for_prompt, remember_note};
use crate::sniffers::{sniff_all, ScopeFilter, SniffOptions};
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
        "tools/call" => handle_tool_call(req_id, params),
        other => json_error(req_id, -32601, &format!("Method not found: {other}")),
    };

    Some(response)
}

fn build_initialize_result(protocol_version: &str) -> JsonValue {
    let mut tools_cap = BTreeMap::new();
    tools_cap.insert("listChanged".into(), JsonValue::Bool(false));

    let mut caps = BTreeMap::new();
    caps.insert("tools".into(), JsonValue::Object(tools_cap));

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

fn build_tools_list() -> JsonValue {
    let tools = vec![
        tool_schema(
            "tapy_sniff",
            "Auto-resolve the true project/workspace root, detect unified tech stack & scripts, and return context-relevant talkable targets (Git, SQLite, HTTP/OpenAPI, CLIs, hardware, active app).",
            &[
                ("path", "string", "Optional directory path to sniff (defaults to current working directory)."),
                ("all", "boolean", "If true, include all targets without context-relevance filtering."),
                ("scope", "string", "Optional scope filter: 'local', 'global', or 'all' (default 'all')."),
            ],
            &[],
        ),
        tool_schema(
            "tapy_introspect",
            "Lazily bind a TargetDriver (workspace, git, sqlite, http, cli, project) to inspect schemas, endpoints, git status, files, or CLI --help.",
            &[
                ("target", "string", "Target URI (e.g. db://sqlite:///..., git:///..., http://127.0.0.1:8000, cli://git) or fuzzy target name."),
                ("dir", "string", "Optional working directory used to resolve fuzzy target names."),
            ],
            &["target"],
        ),
        tool_schema(
            "tapy_act",
            "Execute an action on a target through tapy's 3-tier safety gate. Read actions run automatically; Mutate actions require approve_mutate=true; Destructive actions are always blocked over MCP.",
            &[
                ("target", "string", "Target URI or fuzzy name."),
                ("action", "string", "Driver action (e.g. query, GET /health, diff, status, read, list, run, find, dirty, bloat)."),
                ("payload", "string", "Optional SQL query, JSON body, CLI args, file path, or search query."),
                ("dir", "string", "Optional working directory."),
                ("approve_mutate", "boolean", "Must be explicitly true to execute state-mutating actions."),
            ],
            &["target", "action"],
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
            "Fast cross-project search across project names, stacks, manifests, scripts, DBs, and READMEs in a workspace.",
            &[
                ("query", "string", "Space-separated search terms (e.g. 'tauri sqlite')."),
                ("dir", "string", "Workspace root directory path."),
            ],
            &["query"],
        ),
        tool_schema(
            "tapy_bloat",
            "Measure and rank reclaimable build/dependency cache directories (node_modules, target, .venv, dist, etc.) across a workspace.",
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

fn handle_tool_call(req_id: JsonValue, params: Option<&JsonValue>) -> JsonValue {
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
            let mem = format_memory_for_prompt(std::path::Path::new(&ctx.root));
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
                registry.execute(&req, policy).and_then(|res| {
                    let formatted = format!("[tier:{} ok:{}]\n{}", res.tier, res.ok, res.output);
                    if res.ok {
                        Ok(formatted)
                    } else {
                        Err(formatted)
                    }
                })
            }
        }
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
                let resolved = crate::context::resolve_context(&dir);
                remember_note(&resolved.root, note)
                    .map(|p| format!("Saved memory note for {} ({})", resolved.root.display(), p.display()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_initialize_notifications_tools_list_and_blocks_destructive_act() {
        // 1. initialize
        let init_resp = handle_mcp_message(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        )
        .expect("initialize should respond");
        assert_eq!(
            init_resp.get("result").and_then(|r| r.get_str("protocolVersion")),
            Some("2025-03-26")
        );

        // 2. notification (no id -> None)
        let notif_resp =
            handle_mcp_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert!(notif_resp.is_none());

        // 3. tools/list
        let list_resp = handle_mcp_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .expect("tools/list should respond");
        let tools = list_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .expect("should return tools array");
        assert_eq!(tools.len(), 7);

        // 4. destructive SQL action is ALWAYS blocked over MCP
        let act_resp = handle_mcp_message(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tapy_act","arguments":{"target":"db://sqlite:///tmp/fake.db","action":"query","payload":"DROP TABLE users","approve_mutate":true}}}"#,
        )
        .expect("tools/call should respond");
        let res = act_resp.get("result").unwrap();
        assert_eq!(res.get("isError"), Some(&JsonValue::Bool(true)));
    }
}
