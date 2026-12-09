use std::collections::BTreeMap;
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::drivers::cli::tokenize_args;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::json::{parse_json, JsonValue};
use crate::sniffers::mcp::{discover_mcp_servers, McpServerConfig};

/// Universal zero-dependency stdio MCP Client Driver (`mcp://<name>` or `mcp://cmd/<binary args...>`).
/// Lets `tapy` connect out to ANY external MCP server, introspect its tools, and call them behind the 3-tier safety gate.
pub struct McpClientDriver;

impl TargetDriver for McpClientDriver {
    fn name(&self) -> &'static str {
        "mcp-client"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("mcp://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let srv = resolve_mcp_server(uri)?;
        let resp = call_mcp_stdio(&srv, "tools/list", JsonValue::Object(BTreeMap::new()))?;

        let tools = resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .ok_or_else(|| format!("MCP server '{}' returned no tools list", srv.name))?;

        let mut caps = Vec::new();
        let mut details = String::new();
        for tool in tools.iter().take(30) {
            let t_name = tool.get_str("name").unwrap_or("unknown");
            let t_desc = tool.get_str("description").unwrap_or("");
            let tier = classify_mcp_tool_name(t_name);
            caps.push(format!("{t_name} ({tier})"));
            details.push_str(&format!("- {t_name} [{tier}]: {}\n", truncate(t_desc, 140)));
            if let Some(schema) = tool.get("inputSchema").and_then(|s| s.get("properties")) {
                if let Some(props) = schema.as_object() {
                    let keys: Vec<&str> = props.keys().map(String::as_str).collect();
                    if !keys.is_empty() {
                        details.push_str(&format!("    args: {}\n", keys.join(", ")));
                    }
                }
            }
        }

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!(
                "External MCP server '{}' ({} tool(s) available)",
                srv.name,
                tools.len()
            ),
            capabilities: caps,
            details: truncate(&details, 3200),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        let act = req.action.trim();
        if act.eq_ignore_ascii_case("tools") || act.eq_ignore_ascii_case("list_tools") {
            return SafetyTier::Read;
        }
        classify_mcp_tool_name(act)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let srv = resolve_mcp_server(&req.uri)?;
        let tool_name = req.action.trim();
        let tier = self.classify_safety(req);

        if tool_name.is_empty()
            || tool_name.eq_ignore_ascii_case("tools")
            || tool_name.eq_ignore_ascii_case("list_tools")
        {
            let info = self.introspect(&req.uri)?;
            return Ok(ActionResult {
                ok: true,
                tier: SafetyTier::Read,
                output: info.format_for_llm(),
            });
        }

        let arguments = if req.payload.trim().is_empty() {
            JsonValue::Object(BTreeMap::new())
        } else {
            parse_json(req.payload.trim()).map_err(|e| {
                format!("MCP tool arguments must be a JSON object (e.g. '{{\"query\":\"...\"}}'): {e}")
            })?
        };

        let mut params = BTreeMap::new();
        params.insert("name".into(), JsonValue::String(tool_name.to_string()));
        params.insert("arguments".into(), arguments);

        let resp = call_mcp_stdio(&srv, "tools/call", JsonValue::Object(params))?;
        if let Some(err) = resp.get("error") {
            return Err(format!(
                "MCP error from '{}': {}",
                srv.name,
                err.to_json_string()
            ));
        }

        let result = resp.get("result");
        let is_err = result
            .and_then(|r| r.get("isError"))
            .map(|v| matches!(v, JsonValue::Bool(true)))
            .unwrap_or(false);

        let text = result
            .and_then(|r| r.get("content"))
            .and_then(|c| c.as_array())
            .map(|blocks| {
                blocks
                    .iter()
                    .filter_map(|b| b.get_str("text").map(String::from))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                result
                    .map(JsonValue::to_json_string)
                    .unwrap_or_else(|| "(empty MCP response)".into())
            });

        Ok(ActionResult {
            ok: !is_err,
            tier,
            output: truncate(&text, 4000),
        })
    }
}

pub fn classify_mcp_tool_name(tool_name: &str) -> SafetyTier {
    let low = tool_name.trim().to_ascii_lowercase();
    if low.contains("delete")
        || low.contains("remove")
        || low.contains("drop")
        || low.contains("destroy")
        || low.contains("kill")
        || low.contains("wipe")
        || low.contains("purge")
        || low.contains("uninstall")
        || low.contains("reset")
    {
        return SafetyTier::Destructive;
    }
    if low.starts_with("get_")
        || low.starts_with("list_")
        || low.starts_with("read_")
        || low.starts_with("search_")
        || low.starts_with("find_")
        || low.starts_with("inspect_")
        || low.starts_with("describe_")
        || low.starts_with("show_")
        || low.starts_with("fetch_")
        || low.starts_with("check_")
        || low.contains("_sniff")
        || low.contains("_introspect")
        || low.contains("_radar")
        || low.contains("_find")
        || low.contains("_bloat")
    {
        return SafetyTier::Read;
    }
    SafetyTier::Mutate
}

fn resolve_mcp_server(uri: &str) -> Result<McpServerConfig, String> {
    if let Some(cmd_spec) = uri.strip_prefix("mcp://cmd/") {
        let tokens = tokenize_args(cmd_spec);
        let Some(command) = tokens.first().cloned() else {
            return Err("Invalid mcp://cmd/ URI — missing command".into());
        };
        return Ok(McpServerConfig {
            name: command.clone(),
            command,
            args: tokens.into_iter().skip(1).collect(),
            env: BTreeMap::new(),
            source_file: "ad-hoc".into(),
            is_local: false,
        });
    }

    let name = uri
        .strip_prefix("mcp://")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Invalid MCP URI: {uri}"))?;

    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    discover_mcp_servers(&cwd)
        .into_iter()
        .find(|s| s.name == name)
        .ok_or_else(|| {
            format!(
                "MCP server '{name}' not found in .mcp.json, ~/.tapy/mcp.json, ~/.cursor/mcp.json, or ~/.claude.json"
            )
        })
}

/// Runs a complete stdio JSON-RPC 2.0 MCP session (`initialize` -> `notifications/initialized` -> `<method>`).
fn call_mcp_stdio(
    srv: &McpServerConfig,
    method: &str,
    params: JsonValue,
) -> Result<JsonValue, String> {
    let mut cmd = Command::new(&srv.command);
    cmd.args(&srv.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (k, v) in &srv.env {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning MCP server '{}' ({}): {e}", srv.name, srv.command))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed acquiring MCP stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed acquiring MCP stdout".to_string())?;

    let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"tapy","version":"0.1.0"}}}"#;
    let init_notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

    let mut call_obj = BTreeMap::new();
    call_obj.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    call_obj.insert("id".into(), JsonValue::Number(2.0));
    call_obj.insert("method".into(), JsonValue::String(method.to_string()));
    call_obj.insert("params".into(), params);
    let call_req = JsonValue::Object(call_obj).to_json_string();

    writeln!(stdin, "{init_req}").map_err(|e| format!("MCP write init error: {e}"))?;
    writeln!(stdin, "{init_notif}").map_err(|e| format!("MCP write notif error: {e}"))?;
    writeln!(stdin, "{call_req}").map_err(|e| format!("MCP write call error: {e}"))?;
    let _ = stdin.flush();
    drop(stdin);

    let reader = BufReader::new(stdout);
    let mut target_response = None;
    for line_res in reader.lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(json) = parse_json(trimmed) {
            if let Some(JsonValue::Number(id)) = json.get("id") {
                if (*id as i64) == 2 {
                    target_response = Some(json);
                    break;
                }
            }
        }
    }

    let _ = child.kill();
    let _ = child.wait();

    target_response.ok_or_else(|| {
        format!(
            "MCP server '{}' did not return a JSON-RPC response for '{method}'",
            srv.name
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_mcp_tool_safety_tiers() {
        assert_eq!(classify_mcp_tool_name("list_issues"), SafetyTier::Read);
        assert_eq!(classify_mcp_tool_name("tapy_sniff"), SafetyTier::Read);
        assert_eq!(classify_mcp_tool_name("create_issue"), SafetyTier::Mutate);
        assert_eq!(classify_mcp_tool_name("delete_repo"), SafetyTier::Destructive);
    }
}
