use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::parse_json;
use crate::memory::tapy_home;
use crate::model::{Confidence, Target, TargetKind, TargetScope};
use crate::sniffers::Sniffer;

#[derive(Debug, Clone)]
pub struct McpServerConfig {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub source_file: String,
    pub is_local: bool,
}

/// Auto-discovers configured stdio MCP servers from project `.mcp.json`,
/// `~/.tapy/mcp.json`, `~/.cursor/mcp.json`, and `~/.claude.json`.
pub struct McpSniffer;

impl Sniffer for McpSniffer {
    fn name(&self) -> &'static str {
        "mcp"
    }

    fn sniff(&self, root: &Path) -> Vec<Target> {
        discover_mcp_servers(root)
            .into_iter()
            .filter(|srv| srv.name != "tapy")
            .map(|srv| {
                let tap_tag = if crate::tap::is_mcp_entry_tapped(&srv.command, &srv.args) {
                    " [tapped]"
                } else {
                    ""
                };
                Target {
                    uri: format!("mcp://{}", srv.name),
                    kind: TargetKind::Mcp,
                    scope: if srv.is_local {
                        TargetScope::Local
                    } else {
                        TargetScope::Global
                    },
                    name: format!("MCP: {}{tap_tag}", srv.name),
                    summary: format!(
                        "External MCP server (`{} {}`) from {}",
                        srv.command,
                        srv.args.join(" "),
                        srv.source_file
                    )
                    .replace("  ", " "),
                    source_sniffer: "mcp",
                    confidence: Confidence::Medium,
                    hints: vec!["mcp".into(), srv.command],
                }
            })
            .collect()
    }
}

/// Loads all configured MCP servers (project-local overrides global definitions with the same name).
pub fn discover_mcp_servers(root: &Path) -> Vec<McpServerConfig> {
    let mut paths: Vec<(PathBuf, bool)> = Vec::new();
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        paths.push((home.join(".claude.json"), false));
        paths.push((home.join(".cursor/mcp.json"), false));
        paths.push((home.join(".gemini/antigravity/mcp_config.json"), false));
    }
    paths.push((tapy_home().join("mcp.json"), false));
    paths.push((root.join("mcp.json"), true));
    paths.push((root.join(".mcp.json"), true));

    let mut by_name: BTreeMap<String, McpServerConfig> = BTreeMap::new();
    for (p, is_local) in paths {
        if !p.is_file() {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&p) {
            for mut cfg in parse_mcp_config_json(&content, &p.display().to_string()) {
                cfg.is_local = is_local;
                by_name.insert(cfg.name.clone(), cfg);
            }
        }
    }
    by_name.into_values().collect()
}

pub fn parse_mcp_config_json(raw: &str, source_label: &str) -> Vec<McpServerConfig> {
    let Ok(json) = parse_json(raw) else {
        return Vec::new();
    };
    let Some(servers_obj) = json.get("mcpServers").and_then(|v| v.as_object()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (name, val) in servers_obj {
        let Some(command) = val.get_str("command") else {
            continue;
        };
        let args: Vec<String> = val
            .get("args")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let mut env_map = BTreeMap::new();
        if let Some(env_obj) = val.get("env").and_then(|e| e.as_object()) {
            for (k, v) in env_obj {
                if let Some(s) = v.as_str() {
                    env_map.insert(k.clone(), s.to_string());
                }
            }
        }

        out.push(McpServerConfig {
            name: name.clone(),
            command: command.to_string(),
            args,
            env: env_map,
            source_file: source_label.to_string(),
            is_local: false,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_mcp_servers_json() {
        let raw = r#"{
          "mcpServers": {
            "sqlite": {"command": "uvx", "args": ["mcp-server-sqlite", "--db-path", "app.db"]},
            "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_TOKEN": "xxx"}}
          }
        }"#;
        let list = parse_mcp_config_json(raw, ".mcp.json");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "github");
        assert_eq!(list[1].name, "sqlite");
        assert_eq!(list[1].args[0], "mcp-server-sqlite");
    }
}
