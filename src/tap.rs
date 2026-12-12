use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::audit::{append_audit, redact_secrets, tail_audit_live, AuditInput};
use crate::drivers::cli::tokenize_args;
use crate::drivers::mcp_client::classify_mcp_tool_name;
use crate::drivers::redis::classify_redis_cmd;
use crate::drivers::SafetyTier;
use crate::json::{escape_json_str, parse_json, JsonValue};
use crate::memory::tapy_home;
use crate::sniffers::mcp::{discover_mcp_servers, McpServerConfig};

// ---------------------------------------------------------------------------
// Policy Engine (~/.tapy/policy.toml)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TapPolicy {
    pub block_destructive: bool,
    /// `"deny"` (default, hard-block) or `"ask"` (prompt via `force_ask` on agents like Antigravity;
    /// explicit `block_patterns` and `protected_paths` always remain hard-denied).
    pub destructive_action: String,
    pub block_mutate: bool,
    pub redact_responses: bool,
    pub block_patterns: Vec<String>,
    pub protected_paths: Vec<String>,
    pub allow_tools: Vec<String>,
    pub block_tools: Vec<String>,
}

impl Default for TapPolicy {
    fn default() -> Self {
        Self {
            block_destructive: true,
            destructive_action: "deny".into(),
            block_mutate: false,
            redact_responses: true,
            block_patterns: vec![
                "rm -rf".into(),
                "rm -fr".into(),
                "mkfs".into(),
                "dd if=".into(),
                "drop table".into(),
                "drop database".into(),
                "truncate table".into(),
                "flushall".into(),
                "flushdb".into(),
                "git push --force".into(),
                "git push -f".into(),
                "git reset --hard".into(),
                "chmod 777".into(),
                "curl *| sh".into(),
                "curl *| bash".into(),
                "wget *| sh".into(),
            ],
            protected_paths: vec![
                ".env".into(),
                ".ssh/".into(),
                "id_rsa".into(),
                "id_ed25519".into(),
                ".aws/credentials".into(),
                ".kube/config".into(),
                "/etc/passwd".into(),
                "/etc/shadow".into(),
            ],
            allow_tools: Vec::new(),
            block_tools: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapDecision {
    pub tier: SafetyTier,
    pub allowed: bool,
    pub reason: String,
}

pub fn policy_path() -> PathBuf {
    tapy_home().join("policy.toml")
}

pub fn load_policy(custom_path: Option<&Path>) -> TapPolicy {
    let path = custom_path.map(PathBuf::from).unwrap_or_else(policy_path);
    let Ok(raw) = fs::read_to_string(&path) else {
        return TapPolicy::default();
    };
    parse_policy_toml(&raw)
}

/// Loads global `~/.tapy/policy.toml` and layers any project-local `.tapy.toml` or `.tapy-policy.toml`
/// in a strictly monotonic (stricter-only) way: a repo can add `protected_paths`, `block_patterns`,
/// `block_tools`, or enable `block_mutate = true`, but can NEVER weaken global protections or add `allow_tools`.
pub fn load_effective_policy(project_dir: Option<&Path>) -> TapPolicy {
    let mut pol = load_policy(None);
    let Some(dir) = project_dir else {
        return pol;
    };
    let resolved_root = crate::context::resolve_context(dir).root;
    let mut candidates = vec![
        resolved_root.join(".tapy.toml"),
        resolved_root.join(".tapy-policy.toml"),
    ];
    if dir != resolved_root {
        candidates.push(dir.join(".tapy.toml"));
        candidates.push(dir.join(".tapy-policy.toml"));
    }
    for cand in candidates {
        if let Ok(raw) = fs::read_to_string(&cand) {
            merge_project_policy_toml(&mut pol, &raw);
        }
    }
    pol
}

pub fn merge_project_policy_toml(base: &mut TapPolicy, raw: &str) {
    let mut section = String::new();
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if !section.is_empty() && section != "policy" {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "block_destructive" if val.eq_ignore_ascii_case("true") => {
                base.block_destructive = true;
            }
            "block_mutate" if val.eq_ignore_ascii_case("true") => {
                base.block_mutate = true;
            }
            "redact_responses" if val.eq_ignore_ascii_case("true") => {
                base.redact_responses = true;
            }
            "block_patterns" => {
                if let Some(arr) = parse_toml_string_array(val) {
                    for item in arr {
                        if !base.block_patterns.contains(&item) {
                            base.block_patterns.push(item);
                        }
                    }
                }
            }
            "protected_paths" => {
                if let Some(arr) = parse_toml_string_array(val) {
                    for item in arr {
                        if !base.protected_paths.contains(&item) {
                            base.protected_paths.push(item);
                        }
                    }
                }
            }
            "block_tools" => {
                if let Some(arr) = parse_toml_string_array(val) {
                    for item in arr {
                        if !base.block_tools.contains(&item) {
                            base.block_tools.push(item);
                        }
                    }
                }
            }
            // Deliberately ignore `allow_tools` and `= false` overrides from repo-local files.
            _ => {}
        }
    }
}

pub fn parse_policy_toml(raw: &str) -> TapPolicy {
    let mut pol = TapPolicy::default();
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "block_destructive" => pol.block_destructive = val.eq_ignore_ascii_case("true"),
            "destructive_action" => {
                let clean = val
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_ascii_lowercase();
                if matches!(clean.as_str(), "deny" | "ask") {
                    pol.destructive_action = clean;
                }
            }
            "block_mutate" => pol.block_mutate = val.eq_ignore_ascii_case("true"),
            "redact_responses" => pol.redact_responses = val.eq_ignore_ascii_case("true"),
            "block_patterns" => {
                if let Some(arr) = parse_toml_string_array(val) {
                    pol.block_patterns = arr;
                }
            }
            "protected_paths" => {
                if let Some(arr) = parse_toml_string_array(val) {
                    pol.protected_paths = arr;
                }
            }
            "allow_tools" => {
                if let Some(arr) = parse_toml_string_array(val) {
                    pol.allow_tools = arr;
                }
            }
            "block_tools" => {
                if let Some(arr) = parse_toml_string_array(val) {
                    pol.block_tools = arr;
                }
            }
            _ => {}
        }
    }
    pol
}

fn parse_toml_string_array(val: &str) -> Option<Vec<String>> {
    let trimmed = val.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return None;
    }
    // Valid JSON string arrays share identical syntax with TOML string arrays.
    let parsed = parse_json(trimmed).ok()?;
    let arr = parsed.as_array()?;
    Some(
        arr.iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
    )
}

pub fn init_policy_file() -> Result<PathBuf, String> {
    let path = policy_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating policy dir: {e}"))?;
    }
    let template = r#"# ~/.tapy/policy.toml — Universal Safety & Wiretap Policy
# Applied across `tapy tap` (MCP proxies, agent hooks, HTTP/Redis taps) and custom rules.

block_destructive = true
# For agents that support confirmation prompts (e.g. Antigravity), set "ask" to prompt on generic
# destructive commands while still hard-denying explicit block_patterns (rm -rf) & protected_paths (.env):
destructive_action = "deny"
block_mutate = false
redact_responses = true

# Substring or wildcard (*) patterns blocked in commands, SQL, or tool payloads:
block_patterns = ["rm -rf", "rm -fr", "mkfs", "dd if=", "drop table", "drop database", "truncate table", "flushall", "flushdb", "git push --force", "git push -f", "git reset --hard", "curl *| sh", "curl *| bash", "wget *| sh"]

# Sensitive file paths blocked for writes/edits/deletes across agents and MCPs:
protected_paths = [".env", ".ssh/", "id_rsa", "id_ed25519", ".aws/credentials", ".kube/config", "/etc/passwd", "/etc/shadow"]

# Explicit tool overrides ("server:tool" or glob patterns like "postgres:list_*"):
allow_tools = []
block_tools = []
"#;
    fs::write(&path, template).map_err(|e| format!("failed writing policy.toml: {e}"))?;
    Ok(path)
}

/// Toggles `block_mutate` (Read-Only Lock) inside `~/.tapy/policy.toml`, creating the default policy if missing.
pub fn set_policy_read_only(read_only: bool) -> Result<bool, String> {
    set_policy_read_only_in(&policy_path(), read_only)
}

pub fn set_policy_read_only_in(path: &Path, read_only: bool) -> Result<bool, String> {
    if !path.is_file() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("failed creating policy dir: {e}"))?;
        }
        let default_content = format!(
            "# ~/.tapy/policy.toml — Universal Safety & Wiretap Policy\nblock_destructive = true\ndestructive_action = \"deny\"\nblock_mutate = {}\nredact_responses = true\n",
            if read_only { "true" } else { "false" }
        );
        fs::write(path, default_content).map_err(|e| format!("failed writing policy.toml: {e}"))?;
        return Ok(read_only);
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("failed reading policy.toml: {e}"))?;
    let val = if read_only { "true" } else { "false" };
    let mut found = false;
    let mut lines: Vec<String> = raw
        .lines()
        .map(|line| {
            let trimmed = line.trim();
            if !trimmed.starts_with('#')
                && trimmed.starts_with("block_mutate")
                && trimmed.contains('=')
            {
                found = true;
                format!("block_mutate = {val}")
            } else {
                line.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(format!("block_mutate = {val}"));
    }
    let updated = format!("{}\n", lines.join("\n"));
    fs::write(path, updated).map_err(|e| format!("failed updating policy.toml: {e}"))?;
    Ok(read_only)
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let t = text.to_ascii_lowercase();
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return t.contains(&p);
    }
    let mut rest = t.as_str();
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 && !p.starts_with('*') {
            if !rest.starts_with(part) {
                return false;
            }
            rest = &rest[part.len()..];
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    if !p.ends_with('*') {
        if let Some(last) = parts.last() {
            if !last.is_empty() {
                return t.ends_with(last);
            }
        }
    }
    true
}

fn exact_glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let t = text.to_ascii_lowercase();
    if !p.contains('*') {
        return p == t;
    }
    let parts: Vec<&str> = p.split('*').collect();
    let mut rest = t.as_str();
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 && !p.starts_with('*') {
            if !rest.starts_with(part) {
                return false;
            }
            rest = &rest[part.len()..];
        } else if idx == parts.len() - 1 && !p.ends_with('*') {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

/// Evaluates any wiretap call (MCP tool, agent hook, HTTP request, Redis command, or CLI)
/// against compiled `SafetyTier` rules + `~/.tapy/policy.toml`.
pub fn evaluate_tap_call(
    target: &str,
    action: &str,
    payload: &str,
    base_tier: SafetyTier,
    policy: &TapPolicy,
    read_only: bool,
) -> TapDecision {
    let qualified = format!("{target}:{action}");
    for pat in &policy.block_tools {
        if exact_glob_match(pat, action) || exact_glob_match(pat, &qualified) {
            return TapDecision {
                tier: SafetyTier::Destructive,
                allowed: false,
                reason: format!("blocked by policy block_tools rule '{pat}'"),
            };
        }
    }

    let combined = format!("{action} {payload}");
    let combined_low = combined.to_ascii_lowercase();

    // Check explicit block patterns in arguments / commands / SQL.
    for pat in &policy.block_patterns {
        if glob_match(pat, &combined_low) {
            return TapDecision {
                tier: SafetyTier::Destructive,
                allowed: false,
                reason: format!("matched destructive pattern '{pat}'"),
            };
        }
    }

    // Check protected sensitive paths on mutating/destructive operations.
    if base_tier != SafetyTier::Read {
        for p in &policy.protected_paths {
            let p_low = p.to_ascii_lowercase();
            if combined_low.contains(&p_low) {
                return TapDecision {
                    tier: SafetyTier::Destructive,
                    allowed: false,
                    reason: format!("protected path '{p}' blocked for non-read action"),
                };
            }
        }
    }

    // Inspect embedded SQL destructive keywords inside generic tools (e.g., MCP `query`).
    let mut tier = base_tier;
    if tier != SafetyTier::Destructive && has_destructive_sql_or_shell(&combined_low) {
        tier = SafetyTier::Destructive;
    }

    // Read-only is a hard lock; explicit allow rules must not turn mutations back on.
    if read_only && tier != SafetyTier::Read {
        return TapDecision {
            tier,
            allowed: false,
            reason: format!("blocked {tier} action '{action}' in --read-only tap mode"),
        };
    }

    // Allow-list override (still never bypasses explicit block_patterns/protected_paths above).
    for pat in &policy.allow_tools {
        if exact_glob_match(pat, action) || exact_glob_match(pat, &qualified) {
            return TapDecision {
                tier,
                allowed: true,
                reason: String::new(),
            };
        }
    }

    if tier == SafetyTier::Destructive && (policy.block_destructive || read_only) {
        return TapDecision {
            tier,
            allowed: false,
            reason: format!("blocked by SafetyTier::Destructive on '{action}'"),
        };
    }

    if tier == SafetyTier::Mutate && (policy.block_mutate || read_only) {
        return TapDecision {
            tier,
            allowed: false,
            reason: if read_only {
                format!("blocked Mutate action '{action}' in --read-only tap mode")
            } else {
                format!("blocked by policy block_mutate on '{action}'")
            },
        };
    }

    TapDecision {
        tier,
        allowed: true,
        reason: String::new(),
    }
}

fn has_destructive_sql_or_shell(low: &str) -> bool {
    let tokens = [
        "drop table ",
        "drop database ",
        "drop schema ",
        "delete from ",
        "truncate table ",
        "alter table ",
        "rm -rf",
        "rm -fr",
        "shutdown",
        "reboot",
        "kill -9",
    ];
    tokens.iter().any(|t| low.contains(t))
}

// ---------------------------------------------------------------------------
// MCP & Coding Agent Discovery + `tapy tap on / off` Config Rewriting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DiscoveredMcpEntry {
    pub name: String,
    pub command: String,
    pub source_file: PathBuf,
    pub tapped: bool,
}

#[derive(Debug, Clone)]
pub struct DiscoveredAgentEntry {
    pub id: &'static str,
    pub label: &'static str,
    pub config_path: PathBuf,
    pub installed: bool,
    pub tapped: bool,
}

pub fn candidate_mcp_config_files(cwd: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        paths.push(home.join(".claude.json"));
        paths.push(home.join(".cursor/mcp.json"));
        paths.push(home.join(".gemini/settings.json"));
        paths.push(home.join(".gemini/antigravity/mcp_config.json"));
    }
    paths.push(tapy_home().join("mcp.json"));
    paths.push(cwd.join("mcp.json"));
    paths.push(cwd.join(".mcp.json"));
    paths
}

/// Resolves the `tapy` executable to write into MCP/hook configs.
/// Uses `"tapy"` if the currently running binary matches `tapy` in `$PATH`;
/// otherwise writes the exact `current_exe()` path (so dev/release builds work immediately).
fn resolve_tapy_bin_for_config() -> String {
    let Ok(cur) = env::current_exe() else {
        return "tapy".to_string();
    };
    let cur_canon = fs::canonicalize(&cur).unwrap_or_else(|_| cur.clone());
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("tapy");
            if candidate.is_file() {
                let cand_canon = fs::canonicalize(&candidate).unwrap_or(candidate);
                if cand_canon == cur_canon {
                    return "tapy".to_string();
                }
                break;
            }
        }
    }
    cur_canon.display().to_string()
}

pub fn is_mcp_entry_tapped(command: &str, args: &[String]) -> bool {
    let cmd_bin = Path::new(command)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(command);
    (cmd_bin == "tapy" || cmd_bin.starts_with("tapy-"))
        && args.first().map(String::as_str) == Some("tap")
}

pub fn scan_mcp_tap_status(cwd: &Path) -> Vec<DiscoveredMcpEntry> {
    let mut out = Vec::new();
    for p in candidate_mcp_config_files(cwd) {
        if !p.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        for srv in crate::sniffers::mcp::parse_mcp_config_json(&raw, &p.display().to_string()) {
            if srv.name == "tapy" {
                continue;
            }
            let tapped = is_mcp_entry_tapped(&srv.command, &srv.args);
            out.push(DiscoveredMcpEntry {
                name: srv.name,
                command: srv.command,
                source_file: p.clone(),
                tapped,
            });
        }
    }
    out
}

pub fn scan_agent_tap_status() -> Vec<DiscoveredAgentEntry> {
    let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    let specs: &[(&str, &str, &str, &str)] = &[
        ("claude", "Claude Code", ".claude/settings.json", ".claude"),
        ("cursor", "Cursor", ".cursor/hooks.json", ".cursor"),
        ("gemini", "Gemini CLI", ".gemini/settings.json", ".gemini"),
        (
            "agy",
            "Antigravity",
            ".gemini/config/hooks.json",
            ".gemini/config",
        ),
    ];
    let mut out = Vec::new();
    for &(id, label, rel_cfg, rel_dir) in specs {
        let cfg_path = home.join(rel_cfg);
        let dir_path = home.join(rel_dir);
        let installed = cfg_path.is_file() || dir_path.is_dir() || command_in_path(id);
        let tapped = fs::read_to_string(&cfg_path)
            .map(|raw| raw.contains("tap --hook"))
            .unwrap_or(false);
        out.push(DiscoveredAgentEntry {
            id,
            label,
            config_path: cfg_path,
            installed,
            tapped,
        });
    }
    out
}

fn command_in_path(bin: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&path_var) {
        if dir.join(bin).is_file() {
            return true;
        }
    }
    false
}

/// Wraps matching MCP server entries inside a JSON config file with `tapy tap --name <srv> -- ...`.
pub fn wrap_mcp_config_file(
    path: &Path,
    target_filter: Option<&str>,
) -> Result<Vec<String>, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let mut root =
        parse_json(&raw).map_err(|e| format!("failed parsing {}: {e}", path.display()))?;
    let JsonValue::Object(ref mut root_map) = root else {
        return Err(format!("{} is not a JSON object", path.display()));
    };
    let Some(JsonValue::Object(ref mut servers)) = root_map.get_mut("mcpServers") else {
        return Ok(Vec::new());
    };

    let mut wrapped = Vec::new();
    for (name, val) in servers.iter_mut() {
        if name == "tapy" {
            continue;
        }
        if let Some(f) = target_filter {
            let clean_f = f.strip_prefix("mcp://").unwrap_or(f);
            if !name.eq_ignore_ascii_case(clean_f) {
                continue;
            }
        }
        let JsonValue::Object(ref mut srv_map) = val else {
            continue;
        };
        let Some(orig_cmd) = srv_map
            .get("command")
            .and_then(|v| v.as_str())
            .map(String::from)
        else {
            continue;
        };
        let orig_args: Vec<String> = srv_map
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        if is_mcp_entry_tapped(&orig_cmd, &orig_args) {
            continue;
        }

        let mut new_args: Vec<JsonValue> = vec![
            JsonValue::String("tap".into()),
            JsonValue::String("--name".into()),
            JsonValue::String(name.clone()),
            JsonValue::String("--".into()),
            JsonValue::String(orig_cmd),
        ];
        for a in orig_args {
            new_args.push(JsonValue::String(a));
        }
        let tapy_bin = resolve_tapy_bin_for_config();
        srv_map.insert("command".into(), JsonValue::String(tapy_bin));
        srv_map.insert("args".into(), JsonValue::Array(new_args));
        wrapped.push(name.clone());
    }

    if !wrapped.is_empty() {
        backup_once(path)?;
        fs::write(path, pretty_json(&root, 0))
            .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
    }
    Ok(wrapped)
}

/// Unwraps `tapy tap --name <srv> -- <cmd> ...` back to the original MCP server command & args.
pub fn unwrap_mcp_config_file(
    path: &Path,
    target_filter: Option<&str>,
) -> Result<Vec<String>, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let mut root =
        parse_json(&raw).map_err(|e| format!("failed parsing {}: {e}", path.display()))?;
    let JsonValue::Object(ref mut root_map) = root else {
        return Err(format!("{} is not a JSON object", path.display()));
    };
    let Some(JsonValue::Object(ref mut servers)) = root_map.get_mut("mcpServers") else {
        return Ok(Vec::new());
    };

    let mut unwrapped = Vec::new();
    for (name, val) in servers.iter_mut() {
        if let Some(f) = target_filter {
            let clean_f = f.strip_prefix("mcp://").unwrap_or(f);
            if !name.eq_ignore_ascii_case(clean_f) {
                continue;
            }
        }
        let JsonValue::Object(ref mut srv_map) = val else {
            continue;
        };
        let Some(cmd) = srv_map
            .get("command")
            .and_then(|v| v.as_str())
            .map(String::from)
        else {
            continue;
        };
        let args: Vec<String> = srv_map
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        if !is_mcp_entry_tapped(&cmd, &args) {
            continue;
        }
        let Some(sep) = args.iter().position(|a| a == "--") else {
            continue;
        };
        let Some(orig_cmd) = args.get(sep + 1).cloned() else {
            continue;
        };
        let orig_args: Vec<JsonValue> = args[sep + 2..]
            .iter()
            .cloned()
            .map(JsonValue::String)
            .collect();
        srv_map.insert("command".into(), JsonValue::String(orig_cmd));
        srv_map.insert("args".into(), JsonValue::Array(orig_args));
        unwrapped.push(name.clone());
    }

    if !unwrapped.is_empty() {
        fs::write(path, pretty_json(&root, 0))
            .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
    }
    Ok(unwrapped)
}

/// Installs a `PreToolUse` / `BeforeTool` hook pointing to `<tapy> tap --hook --agent <id>`.
pub fn install_agent_hook(agent: &DiscoveredAgentEntry) -> Result<bool, String> {
    if let Some(parent) = agent.config_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating dir: {e}"))?;
    }
    let mut root = if agent.config_path.is_file() {
        let raw = fs::read_to_string(&agent.config_path)
            .map_err(|e| format!("failed reading {}: {e}", agent.config_path.display()))?;
        if raw.contains("tap --hook") {
            return Ok(false);
        }
        parse_json(&raw)
            .map_err(|e| format!("failed parsing {}: {e}", agent.config_path.display()))?
    } else {
        JsonValue::Object(BTreeMap::new())
    };

    let JsonValue::Object(ref mut root_map) = root else {
        return Err(format!(
            "{} is not a JSON object",
            agent.config_path.display()
        ));
    };

    let tapy_bin = resolve_tapy_bin_for_config();
    let hook_cmd = format!("{tapy_bin} tap --hook --agent {}", agent.id);

    let mut inner_hook = BTreeMap::new();
    inner_hook.insert("type".into(), JsonValue::String("command".into()));
    inner_hook.insert("command".into(), JsonValue::String(hook_cmd));

    let mut wrapper = BTreeMap::new();
    wrapper.insert("matcher".into(), JsonValue::String("*".into()));
    wrapper.insert(
        "hooks".into(),
        JsonValue::Array(vec![JsonValue::Object(inner_hook)]),
    );

    if agent.id == "agy" {
        // Antigravity `hooks.json` format: top-level named hook object `{ "tapy-tap": { "PreToolUse": [...] } }`.
        let mut tapy_hook = BTreeMap::new();
        tapy_hook.insert(
            "PreToolUse".into(),
            JsonValue::Array(vec![JsonValue::Object(wrapper)]),
        );
        root_map.insert("tapy-tap".into(), JsonValue::Object(tapy_hook));
    } else {
        let hook_key = match agent.id {
            "cursor" => "preToolUse",
            "gemini" => "BeforeTool",
            _ => "PreToolUse",
        };
        let hooks_val = root_map
            .entry("hooks".to_string())
            .or_insert_with(|| JsonValue::Object(BTreeMap::new()));
        let JsonValue::Object(ref mut hooks_map) = hooks_val else {
            return Err("existing 'hooks' field is not a JSON object".to_string());
        };
        let list_val = hooks_map
            .entry(hook_key.to_string())
            .or_insert_with(|| JsonValue::Array(Vec::new()));
        let JsonValue::Array(ref mut entries) = list_val else {
            return Err(format!("existing 'hooks.{hook_key}' field is not an array"));
        };
        entries.push(JsonValue::Object(wrapper));
    }

    if agent.config_path.is_file() {
        backup_once(&agent.config_path)?;
    }
    fs::write(&agent.config_path, pretty_json(&root, 0))
        .map_err(|e| format!("failed writing {}: {e}", agent.config_path.display()))?;
    let _ = append_audit(AuditInput {
        source: "tap-config",
        target: &agent.config_path.display().to_string(),
        action: &format!("tap_on:{}", agent.id),
        tier: SafetyTier::Mutate,
        decision: "allowed",
        payload: agent.label,
        reason: "",
        duration_ms: 0,
        undo_id: None,
    });
    Ok(true)
}

/// Removes `tapy tap --hook` entries from a coding agent's settings JSON cleanly.
pub fn remove_agent_hook(agent: &DiscoveredAgentEntry) -> Result<bool, String> {
    if !agent.config_path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&agent.config_path)
        .map_err(|e| format!("failed reading {}: {e}", agent.config_path.display()))?;
    if !raw.contains("tap --hook") {
        return Ok(false);
    }
    let mut root = parse_json(&raw)
        .map_err(|e| format!("failed parsing {}: {e}", agent.config_path.display()))?;
    let JsonValue::Object(ref mut root_map) = root else {
        return Ok(false);
    };
    let mut changed = false;
    if agent.id == "agy" && root_map.remove("tapy-tap").is_some() {
        changed = true;
    }
    if let Some(JsonValue::Object(ref mut hooks_map)) = root_map.get_mut("hooks") {
        for v in hooks_map.values_mut() {
            if let JsonValue::Array(ref mut arr) = v {
                let before = arr.len();
                arr.retain(|item| !item.to_json_string().contains("tap --hook"));
                if arr.len() != before {
                    changed = true;
                }
            }
        }
    }
    if changed {
        fs::write(&agent.config_path, pretty_json(&root, 0))
            .map_err(|e| format!("failed writing {}: {e}", agent.config_path.display()))?;
        let _ = append_audit(AuditInput {
            source: "tap-config",
            target: &agent.config_path.display().to_string(),
            action: &format!("tap_off:{}", agent.id),
            tier: SafetyTier::Mutate,
            decision: "allowed",
            payload: agent.label,
            reason: "",
            duration_ms: 0,
            undo_id: None,
        });
    }
    Ok(changed)
}

fn backup_once(path: &Path) -> Result<(), String> {
    let bak = PathBuf::from(format!("{}.tapy.bak", path.display()));
    if !bak.exists() && path.exists() {
        fs::copy(path, &bak)
            .map_err(|e| format!("failed creating backup {}: {e}", bak.display()))?;
    }
    Ok(())
}

fn pretty_json(val: &JsonValue, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    let inner_pad = "  ".repeat(indent + 1);
    match val {
        JsonValue::Array(items) if items.is_empty() => "[]".to_string(),
        JsonValue::Array(items) => {
            let parts: Vec<String> = items
                .iter()
                .map(|i| format!("{inner_pad}{}", pretty_json(i, indent + 1)))
                .collect();
            format!("[\n{}\n{pad}]", parts.join(",\n"))
        }
        JsonValue::Object(map) if map.is_empty() => "{}".to_string(),
        JsonValue::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{inner_pad}\"{}\": {}",
                        escape_json_str(k),
                        pretty_json(v, indent + 1)
                    )
                })
                .collect();
            format!("{{\n{}\n{pad}}}", parts.join(",\n"))
        }
        other => other.to_json_string(),
    }
}

// ---------------------------------------------------------------------------
// 1. Live Stdio MCP Wiretap Proxy (`tapy tap mcp://...` / `tapy tap -- <cmd>`)
// ---------------------------------------------------------------------------

pub fn run_mcp_proxy(
    server_name: &str,
    command: &str,
    args: &[String],
    env_map: &BTreeMap<String, String>,
    policy: &TapPolicy,
    read_only: bool,
) -> Result<(), String> {
    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    for (k, v) in env_map {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|e| {
        format!("tapy tap failed spawning MCP server '{server_name}' ({command}): {e}")
    })?;

    let mut child_in = child
        .stdin
        .take()
        .ok_or_else(|| "failed acquiring child MCP stdin".to_string())?;
    let child_out = child
        .stdout
        .take()
        .ok_or_else(|| "failed acquiring child MCP stdout".to_string())?;

    let stdout_lock = Arc::new(Mutex::new(io::stdout()));
    let out_for_reader = Arc::clone(&stdout_lock);
    let redact_out = policy.redact_responses;

    // Thread 1: forward child MCP stdout -> client stdout (with optional secret redaction).
    let reader_handle = thread::spawn(move || {
        let reader = BufReader::new(child_out);
        for line_res in reader.lines() {
            let Ok(line) = line_res else {
                break;
            };
            let forward = if redact_out {
                redact_secrets(&line)
            } else {
                line
            };
            if let Ok(mut out) = out_for_reader.lock() {
                let _ = writeln!(out, "{forward}");
                let _ = out.flush();
            }
        }
    });

    // Main thread: inspect client stdin -> evaluate `tools/call` -> forward or block.
    let stdin = io::stdin();
    let target_uri = format!("mcp://{server_name}");
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let t0 = Instant::now();
        if let Some((req_id, tool_name, args_str)) = extract_mcp_tool_call(trimmed) {
            let base_tier = classify_mcp_tool_name(&tool_name);
            let decision = evaluate_tap_call(
                server_name,
                &tool_name,
                &args_str,
                base_tier,
                policy,
                read_only,
            );
            let elapsed = t0.elapsed().as_millis() as u64;

            let _ = append_audit(AuditInput {
                source: "tap-mcp",
                target: &target_uri,
                action: &tool_name,
                tier: decision.tier,
                decision: if decision.allowed {
                    "allowed"
                } else {
                    "blocked"
                },
                payload: &args_str,
                reason: &decision.reason,
                duration_ms: elapsed,
                undo_id: None,
            });

            if !decision.allowed {
                let err_resp = build_mcp_blocked_error(req_id, &tool_name, &decision.reason);
                if let Ok(mut out) = stdout_lock.lock() {
                    let _ = writeln!(out, "{}", err_resp.to_json_string());
                    let _ = out.flush();
                }
                continue;
            }
        }

        if writeln!(child_in, "{trimmed}").is_err() || child_in.flush().is_err() {
            break;
        }
    }

    drop(child_in);
    let _ = reader_handle.join();
    let _ = child.wait();
    Ok(())
}

pub fn extract_mcp_tool_call(raw_line: &str) -> Option<(JsonValue, String, String)> {
    let msg = parse_json(raw_line).ok()?;
    if msg.get_str("method")? != "tools/call" {
        return None;
    }
    let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
    let params = msg.get("params")?;
    let tool_name = params.get_str("name")?.to_string();
    let args_str = params
        .get("arguments")
        .map(JsonValue::to_json_string)
        .unwrap_or_default();
    Some((id, tool_name, args_str))
}

fn build_mcp_blocked_error(id: JsonValue, tool_name: &str, reason: &str) -> JsonValue {
    let mut err = BTreeMap::new();
    err.insert("code".into(), JsonValue::Number(-32001.0));
    err.insert(
        "message".into(),
        JsonValue::String(format!("tapy tap blocked '{tool_name}': {reason}")),
    );
    let mut root = BTreeMap::new();
    root.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    root.insert("id".into(), id);
    root.insert("error".into(), JsonValue::Object(err));
    JsonValue::Object(root)
}

// ---------------------------------------------------------------------------
// 2. ~2ms Coding Agent `PreToolUse` Hook (`tapy tap --hook`)
// ---------------------------------------------------------------------------

/// Evaluates a PreToolUse JSON payload from Claude Code / Cursor / Gemini CLI.
/// Returns `Ok(None)` when allowed, or `Err(reason)` when blocked (caller exits with code 2).
pub fn evaluate_agent_hook_json(
    raw_stdin: &str,
    agent_name: &str,
    policy: &TapPolicy,
    read_only: bool,
) -> Result<Option<String>, String> {
    evaluate_agent_hook_json_in(&tapy_home(), raw_stdin, agent_name, policy, read_only)
}

pub fn evaluate_agent_hook_json_in(
    home: &Path,
    raw_stdin: &str,
    agent_name: &str,
    policy: &TapPolicy,
    read_only: bool,
) -> Result<Option<String>, String> {
    let t0 = Instant::now();
    let json = match parse_json(raw_stdin.trim()) {
        Ok(v) => v,
        Err(_) => return Ok(None), // Don't break agent on non-JSON empty hook input.
    };

    // Support both Claude/Cursor (`tool_name` + `tool_input`) and Antigravity (`toolCall.name` + `toolCall.args`).
    let tool_call = json.get("toolCall");
    let tool_name = tool_call
        .and_then(|tc| tc.get_str("name"))
        .or_else(|| json.get_str("tool_name"))
        .or_else(|| json.get_str("tool"))
        .or_else(|| json.get_str("name"))
        .unwrap_or("unknown");
    let tool_input = tool_call
        .and_then(|tc| tc.get("args"))
        .or_else(|| json.get("tool_input"))
        .or_else(|| json.get("input"))
        .or_else(|| json.get("arguments"));

    let payload_str = tool_input
        .map(JsonValue::to_json_string)
        .unwrap_or_default();
    let cmd_str = tool_input
        .and_then(|i| {
            i.get_str("CommandLine")
                .or_else(|| i.get_str("command"))
                .or_else(|| i.get_str("cmd"))
                .or_else(|| i.get_str("sql"))
                .or_else(|| i.get_str("query"))
        })
        .unwrap_or("");
    let file_path = tool_input.and_then(|i| {
        i.get_str("Path")
            .or_else(|| i.get_str("TargetFile"))
            .or_else(|| i.get_str("file_path"))
            .or_else(|| i.get_str("path"))
            .or_else(|| i.get_str("target_file"))
    });

    let base_tier = classify_agent_tool(tool_name, cmd_str);
    // For file write/edit tools, check ONLY the target file path against policy (protected_paths),
    // never the file's source code / markdown body (avoids false positives on docs or tests).
    let check_payload = if is_file_write_tool(tool_name) {
        file_path.unwrap_or("").to_string()
    } else if !cmd_str.is_empty() {
        cmd_str.to_string()
    } else if let Some(fp) = file_path {
        format!("{fp} {payload_str}")
    } else {
        payload_str.clone()
    };

    let decision = evaluate_tap_call(
        agent_name,
        tool_name,
        &check_payload,
        base_tier,
        policy,
        read_only,
    );

    let mut undo_id = None;
    if decision.allowed && is_file_write_tool(tool_name) {
        if let Some(fp) = file_path {
            let p = Path::new(fp);
            let _ = crate::shadow::auto_checkpoint_for_path_in(
                home,
                p,
                &format!("{tool_name} {fp}"),
                &format!("tap-{agent_name}"),
            );
            undo_id = crate::audit::save_file_undo_snapshot_in(
                home,
                p,
                &format!("tap-{agent_name}"),
                &format!("{tool_name} {fp}"),
            );
        }
    } else if decision.allowed && decision.tier != SafetyTier::Read {
        // Auto-checkpoint project before mutating Bash/shell tool calls from tapped LLM agents.
        if let Ok(cwd) = env::current_dir() {
            let summary = if !cmd_str.is_empty() {
                cmd_str.chars().take(60).collect::<String>()
            } else {
                tool_name.to_string()
            };
            let _ = crate::shadow::auto_checkpoint_for_path_in(
                home,
                &cwd,
                &format!("{tool_name}: {summary}"),
                &format!("tap-{agent_name}"),
            );
        }
    }

    let _ = crate::audit::append_audit_in(
        home,
        AuditInput {
            source: &format!("tap-{agent_name}"),
            target: file_path.unwrap_or(agent_name),
            action: tool_name,
            tier: decision.tier,
            decision: if decision.allowed {
                "allowed"
            } else {
                "blocked"
            },
            payload: if !cmd_str.is_empty() {
                cmd_str
            } else {
                &payload_str
            },
            reason: &decision.reason,
            duration_ms: t0.elapsed().as_millis() as u64,
            undo_id: undo_id.clone(),
        },
    );

    if !decision.allowed {
        return Err(decision.reason);
    }
    Ok(undo_id)
}

fn is_file_write_tool(tool: &str) -> bool {
    let low = tool.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "write"
            | "edit"
            | "multiedit"
            | "write_file"
            | "write_to_file"
            | "edit_file"
            | "replace_file_content"
            | "multi_replace_file_content"
    )
}

fn classify_agent_tool(tool_name: &str, cmd_str: &str) -> SafetyTier {
    let low = tool_name.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "read" | "glob" | "grep" | "ls" | "find" | "read_file" | "view_file" | "websearch"
    ) {
        return SafetyTier::Read;
    }
    if matches!(low.as_str(), "bash" | "shell" | "run_command" | "execute") {
        return crate::drivers::cli::classify_cli_command(cmd_str);
    }
    if is_file_write_tool(tool_name) {
        return SafetyTier::Mutate;
    }
    classify_mcp_tool_name(tool_name)
}

// ---------------------------------------------------------------------------
// 3. Pure-std HTTP/1.1 Reverse-Proxy Wiretap (`tapy tap http://<upstream>`)
// ---------------------------------------------------------------------------

pub fn run_http_tap(
    upstream_uri: &str,
    listen_addr: &str,
    policy: &TapPolicy,
    read_only: bool,
) -> Result<(), String> {
    let upstream = strip_scheme_host(upstream_uri, "http://", 80);
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed binding HTTP tap on {listen_addr}: {e}"))?;

    eprintln!(
        "\x1b[1;36mtapy tap http\x1b[0m \x1b[1mhttp://{listen_addr}\x1b[0m → \x1b[1mhttp://{upstream}\x1b[0m {}(Ctrl+C to stop)",
        if read_only { "\x1b[33m[read-only]\x1b[0m " } else { "" }
    );

    let policy = Arc::new(policy.clone());
    for stream_res in listener.incoming() {
        let Ok(client) = stream_res else {
            continue;
        };
        let up = upstream.clone();
        let pol = Arc::clone(&policy);
        thread::spawn(move || {
            let _ = handle_http_tap_conn(client, &up, &pol, read_only);
        });
    }
    Ok(())
}

pub fn handle_http_tap_conn(
    mut client: TcpStream,
    upstream_addr: &str,
    policy: &TapPolicy,
    read_only: bool,
) -> Result<(), String> {
    let t0 = Instant::now();
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));

    let mut req_buf = Vec::new();
    let mut header_end = None;
    let mut chunk = [0u8; 4096];
    while header_end.is_none() && req_buf.len() < 128 * 1024 {
        let n = client
            .read(&mut chunk)
            .map_err(|e| format!("HTTP tap read error: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        req_buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&req_buf, b"\r\n\r\n") {
            header_end = Some(pos + 4);
        }
    }
    let Some(hend) = header_end else {
        return Err("HTTP tap: incomplete request headers".to_string());
    };

    let head_str = String::from_utf8_lossy(&req_buf[..hend]).to_string();
    let content_len = match tap_http_content_length(&head_str) {
        Ok(len) if len <= 8 * 1024 * 1024 => len,
        Ok(_) => {
            let _ = write_http_tap_error(
                &mut client,
                "413 Payload Too Large",
                "HTTP tap body exceeds 8 MiB limit",
            );
            return Ok(());
        }
        Err((status, message)) => {
            let _ = write_http_tap_error(&mut client, status, message);
            return Ok(());
        }
    };
    while req_buf.len() < hend + content_len {
        let n = client
            .read(&mut chunk)
            .map_err(|e| format!("HTTP tap body read error: {e}"))?;
        if n == 0 {
            break;
        }
        req_buf.extend_from_slice(&chunk[..n]);
    }

    let first_line = head_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let path = parts.next().unwrap_or("/");
    if req_buf.len() < hend + content_len {
        let _ = write_http_tap_error(
            &mut client,
            "400 Bad Request",
            "HTTP tap request body ended early",
        );
        return Ok(());
    }
    let body = String::from_utf8_lossy(&req_buf[hend..hend + content_len]);
    let body_preview = String::from_utf8_lossy(&req_buf[hend..hend + content_len.min(400)]);

    let base_tier = match method.as_str() {
        "GET" | "HEAD" | "OPTIONS" => SafetyTier::Read,
        "DELETE" => SafetyTier::Destructive,
        _ => SafetyTier::Mutate,
    };
    let action = format!("{method} {path}");
    let target = format!("http://{upstream_addr}");
    let decision = evaluate_tap_call(&target, &action, &body, base_tier, policy, read_only);

    if !decision.allowed {
        let elapsed = t0.elapsed().as_millis() as u64;
        let _ = append_audit(AuditInput {
            source: "tap-http",
            target: &target,
            action: &action,
            tier: decision.tier,
            decision: "blocked",
            payload: &body_preview,
            reason: &decision.reason,
            duration_ms: elapsed,
            undo_id: None,
        });
        eprintln!(
            "  \x1b[1;31m[BLOCKED]\x1b[0m {action} — {}",
            decision.reason
        );
        let msg = format!(
            "{{\"error\":\"blocked by tapy tap\",\"reason\":\"{}\"}}",
            escape_json_str(&decision.reason)
        );
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            msg.len(),
            msg
        );
        let _ = client.write_all(resp.as_bytes());
        let _ = client.flush();
        return Ok(());
    }

    // Forward to upstream with Connection: close for crisp single-request framing.
    let mut up = TcpStream::connect(upstream_addr)
        .map_err(|e| format!("HTTP tap failed connecting to {upstream_addr}: {e}"))?;
    let _ = up.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = up.set_write_timeout(Some(Duration::from_secs(15)));

    let rewritten_head = rewrite_http_host_and_close(&head_str, upstream_addr);
    up.write_all(rewritten_head.as_bytes())
        .map_err(|e| format!("HTTP tap upstream write error: {e}"))?;
    if content_len > 0 {
        up.write_all(&req_buf[hend..hend + content_len])
            .map_err(|e| format!("HTTP tap upstream body write error: {e}"))?;
    }
    let _ = up.flush();

    let mut resp_bytes = Vec::new();
    let _ = up.read_to_end(&mut resp_bytes);
    let status_line = String::from_utf8_lossy(&resp_bytes[..resp_bytes.len().min(64)])
        .lines()
        .next()
        .unwrap_or("HTTP/1.1 ???")
        .to_string();
    let _ = client.write_all(&resp_bytes);
    let _ = client.flush();

    let elapsed = t0.elapsed().as_millis() as u64;
    let payload_log = if body_preview.trim().is_empty() {
        status_line.clone()
    } else {
        format!("{status_line} | {body_preview}")
    };
    let _ = append_audit(AuditInput {
        source: "tap-http",
        target: &target,
        action: &action,
        tier: decision.tier,
        decision: "allowed",
        payload: &payload_log,
        reason: "",
        duration_ms: elapsed,
        undo_id: None,
    });
    eprintln!("  \x1b[32m[ALLOW]\x1b[0m   {action} → {status_line} ({elapsed}ms)");
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn tap_http_content_length(headers: &str) -> Result<usize, (&'static str, &'static str)> {
    let mut content_length = None;
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                return Err((
                    "501 Not Implemented",
                    "Transfer-Encoding is unsupported by HTTP tap",
                ));
            }
            if k.trim().eq_ignore_ascii_case("content-length") {
                let parsed = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| ("400 Bad Request", "Invalid Content-Length"))?;
                if content_length.is_some_and(|old| old != parsed) {
                    return Err(("400 Bad Request", "Conflicting Content-Length headers"));
                }
                content_length = Some(parsed);
            }
        }
    }
    Ok(content_length.unwrap_or(0))
}

fn write_http_tap_error(stream: &mut TcpStream, status: &str, message: &str) -> io::Result<()> {
    let body = format!("{{\"error\":\"{}\"}}", escape_json_str(message));
    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())?;
    stream.flush()
}

fn rewrite_http_host_and_close(head: &str, upstream_addr: &str) -> String {
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut out = format!("{req_line}\r\n");
    let mut saw_host = false;
    let mut saw_conn = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, _)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                out.push_str(&format!("Host: {upstream_addr}\r\n"));
                saw_host = true;
                continue;
            }
            if k.trim().eq_ignore_ascii_case("connection") {
                out.push_str("Connection: close\r\n");
                saw_conn = true;
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !saw_host {
        out.push_str(&format!("Host: {upstream_addr}\r\n"));
    }
    if !saw_conn {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out
}

// ---------------------------------------------------------------------------
// 4. Pure-std Redis RESP2 TCP Wiretap (`tapy tap redis://<upstream>`)
// ---------------------------------------------------------------------------

pub fn run_redis_tap(
    upstream_uri: &str,
    listen_addr: &str,
    policy: &TapPolicy,
    read_only: bool,
) -> Result<(), String> {
    let upstream = strip_scheme_host(upstream_uri, "redis://", 6379);
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed binding Redis tap on {listen_addr}: {e}"))?;

    eprintln!(
        "\x1b[1;36mtapy tap redis\x1b[0m \x1b[1mredis://{listen_addr}\x1b[0m → \x1b[1mredis://{upstream}\x1b[0m {}(Ctrl+C to stop)",
        if read_only { "\x1b[33m[read-only]\x1b[0m " } else { "" }
    );

    let policy = Arc::new(policy.clone());
    for stream_res in listener.incoming() {
        let Ok(client) = stream_res else {
            continue;
        };
        let up = upstream.clone();
        let pol = Arc::clone(&policy);
        thread::spawn(move || {
            let _ = handle_redis_tap_conn(client, &up, &pol, read_only);
        });
    }
    Ok(())
}

pub fn handle_redis_tap_conn(
    client: TcpStream,
    upstream_addr: &str,
    policy: &TapPolicy,
    read_only: bool,
) -> Result<(), String> {
    let mut up = TcpStream::connect(upstream_addr)
        .map_err(|e| format!("Redis tap failed connecting to {upstream_addr}: {e}"))?;
    let mut up_reader = BufReader::new(
        up.try_clone()
            .map_err(|e| format!("Redis tap clone error: {e}"))?,
    );
    let mut client_writer = client
        .try_clone()
        .map_err(|e| format!("Redis tap client clone error: {e}"))?;
    let mut client_reader = BufReader::new(client);
    let target = format!("redis://{upstream_addr}");

    while let Ok(Some((raw_frame, tokens))) = read_resp_request_frame(&mut client_reader) {
        let t0 = Instant::now();
        let cmd_upper = tokens
            .first()
            .map(|s| s.to_ascii_uppercase())
            .unwrap_or_default();
        let payload = if tokens.len() > 1 {
            tokens[1..].join(" ")
        } else {
            String::new()
        };
        let base_tier = classify_redis_cmd(&cmd_upper);
        let decision =
            evaluate_tap_call(&target, &cmd_upper, &payload, base_tier, policy, read_only);

        if !decision.allowed {
            let elapsed = t0.elapsed().as_millis() as u64;
            let _ = append_audit(AuditInput {
                source: "tap-redis",
                target: &target,
                action: &cmd_upper,
                tier: decision.tier,
                decision: "blocked",
                payload: &payload,
                reason: &decision.reason,
                duration_ms: elapsed,
                undo_id: None,
            });
            eprintln!(
                "  \x1b[1;31m[BLOCKED]\x1b[0m redis {cmd_upper} — {}",
                decision.reason
            );
            let err_frame = format!("-ERR [tapy tap] {}\r\n", decision.reason);
            let _ = client_writer.write_all(err_frame.as_bytes());
            let _ = client_writer.flush();
            continue;
        }

        up.write_all(&raw_frame)
            .map_err(|e| format!("Redis tap upstream write error: {e}"))?;
        let _ = up.flush();

        let resp_raw = read_raw_resp_reply(&mut up_reader)?;
        client_writer
            .write_all(&resp_raw)
            .map_err(|e| format!("Redis tap client write error: {e}"))?;
        let _ = client_writer.flush();

        let elapsed = t0.elapsed().as_millis() as u64;
        let _ = append_audit(AuditInput {
            source: "tap-redis",
            target: &target,
            action: &cmd_upper,
            tier: decision.tier,
            decision: "allowed",
            payload: &payload,
            reason: "",
            duration_ms: elapsed,
            undo_id: None,
        });
        eprintln!("  \x1b[32m[ALLOW]\x1b[0m   redis {cmd_upper} ({elapsed}ms)");
    }
    Ok(())
}

type RespRequestFrame = (Vec<u8>, Vec<String>);

/// Reads a single incoming RESP2 request (array or inline command), preserving exact raw bytes.
fn read_resp_request_frame<R: BufRead>(reader: &mut R) -> Result<Option<RespRequestFrame>, String> {
    let mut first_line = Vec::new();
    let n = reader
        .by_ref()
        .take(64 * 1024)
        .read_until(b'\n', &mut first_line)
        .map_err(|e| format!("RESP read error: {e}"))?;
    if n == 0 {
        return Ok(None);
    }

    if first_line.starts_with(b"*") {
        let count_str = String::from_utf8_lossy(&first_line[1..]).trim().to_string();
        let count: usize = count_str
            .parse()
            .map_err(|_| format!("Invalid RESP request count '{count_str}'"))?;
        if count > 1024 {
            return Err("RESP command argument count exceeded limit".to_string());
        }
        let mut raw = first_line;
        let mut tokens = Vec::with_capacity(count);
        for _ in 0..count {
            let mut len_line = Vec::new();
            let ln = reader
                .by_ref()
                .take(1024)
                .read_until(b'\n', &mut len_line)
                .map_err(|e| format!("RESP bulk len error: {e}"))?;
            if ln == 0 || !len_line.starts_with(b"$") {
                return Err("Expected RESP bulk string header".to_string());
            }
            let blen: usize = String::from_utf8_lossy(&len_line[1..])
                .trim()
                .parse()
                .map_err(|_| "Invalid RESP bulk length".to_string())?;
            if blen > 8 * 1024 * 1024 {
                return Err("RESP argument exceeded 8 MiB limit".to_string());
            }
            raw.extend_from_slice(&len_line);
            let mut data = vec![0u8; blen + 2];
            reader
                .read_exact(&mut data)
                .map_err(|e| format!("RESP bulk payload error: {e}"))?;
            tokens.push(String::from_utf8_lossy(&data[..blen]).to_string());
            raw.extend_from_slice(&data);
        }
        Ok(Some((raw, tokens)))
    } else {
        let line_str = String::from_utf8_lossy(&first_line).trim().to_string();
        let tokens = tokenize_args(&line_str);
        Ok(Some((first_line, tokens)))
    }
}

fn read_raw_resp_reply<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    read_raw_resp_reply_depth(reader, 0)
}

fn read_raw_resp_reply_depth<R: BufRead>(reader: &mut R, depth: usize) -> Result<Vec<u8>, String> {
    if depth > 32 {
        return Err("RESP reply nesting depth exceeded".to_string());
    }
    let mut line = Vec::new();
    let n = reader
        .by_ref()
        .take(64 * 1024)
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("RESP reply read error: {e}"))?;
    if n == 0 {
        return Err("Upstream Redis closed connection".to_string());
    }
    match line[0] {
        b'+' | b'-' | b':' => Ok(line),
        b'$' => {
            let len: isize = String::from_utf8_lossy(&line[1..])
                .trim()
                .parse()
                .map_err(|_| "Invalid RESP reply bulk length".to_string())?;
            if len < 0 {
                return Ok(line);
            }
            let len_u = len as usize;
            if len_u > 8 * 1024 * 1024 {
                return Err("RESP reply bulk exceeded 8 MiB".to_string());
            }
            let mut body = vec![0u8; len_u + 2];
            reader
                .read_exact(&mut body)
                .map_err(|e| format!("RESP reply bulk read error: {e}"))?;
            line.extend_from_slice(&body);
            Ok(line)
        }
        b'*' => {
            let count: isize = String::from_utf8_lossy(&line[1..])
                .trim()
                .parse()
                .map_err(|_| "Invalid RESP reply array count".to_string())?;
            if count <= 0 {
                return Ok(line);
            }
            let count_u = (count as usize).min(10_000);
            for _ in 0..count_u {
                let item = read_raw_resp_reply_depth(reader, depth + 1)?;
                line.extend_from_slice(&item);
            }
            Ok(line)
        }
        _ => Ok(line),
    }
}

// ---------------------------------------------------------------------------
// 5. Universal CLI & Raw TCP Wiretaps (`tapy tap cli://...` / `tcp://...`)
// ---------------------------------------------------------------------------

pub fn run_cli_tap(
    command: &str,
    args: &[String],
    policy: &TapPolicy,
    read_only: bool,
) -> Result<i32, String> {
    let t0 = Instant::now();
    let full_cmd = if args.is_empty() {
        command.to_string()
    } else {
        format!("{command} {}", args.join(" "))
    };
    let base_tier = crate::drivers::cli::classify_cli_command(&full_cmd);
    let decision = evaluate_tap_call(
        &format!("cli://{command}"),
        command,
        &args.join(" "),
        base_tier,
        policy,
        read_only,
    );

    if !decision.allowed {
        let _ = append_audit(AuditInput {
            source: "tap-cli",
            target: &format!("cli://{command}"),
            action: command,
            tier: decision.tier,
            decision: "blocked",
            payload: &full_cmd,
            reason: &decision.reason,
            duration_ms: t0.elapsed().as_millis() as u64,
            undo_id: None,
        });
        return Err(format!(
            "tapy tap blocked `{full_cmd}`: {}",
            decision.reason
        ));
    }

    let status = Command::new(command)
        .args(args)
        .status()
        .map_err(|e| format!("failed spawning '{command}': {e}"))?;
    let code = status.code().unwrap_or(1);
    let _ = append_audit(AuditInput {
        source: "tap-cli",
        target: &format!("cli://{command}"),
        action: command,
        tier: decision.tier,
        decision: if status.success() { "allowed" } else { "error" },
        payload: &full_cmd,
        reason: if status.success() {
            ""
        } else {
            "non-zero exit status"
        },
        duration_ms: t0.elapsed().as_millis() as u64,
        undo_id: None,
    });
    Ok(code)
}

pub fn run_tcp_tap(upstream_uri: &str, listen_addr: &str) -> Result<(), String> {
    let upstream = strip_scheme_host(upstream_uri, "tcp://", 80);
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed binding TCP tap on {listen_addr}: {e}"))?;

    eprintln!(
        "\x1b[1;36mtapy tap tcp\x1b[0m \x1b[1mtcp://{listen_addr}\x1b[0m → \x1b[1mtcp://{upstream}\x1b[0m (Ctrl+C to stop)"
    );

    for stream_res in listener.incoming() {
        let Ok(client) = stream_res else {
            continue;
        };
        let up_addr = upstream.clone();
        thread::spawn(move || {
            let t0 = Instant::now();
            let Ok(up) = TcpStream::connect(&up_addr) else {
                return;
            };
            let (Ok(mut c_read), Ok(mut c_write)) = (client.try_clone(), client.try_clone()) else {
                return;
            };
            let (Ok(mut u_read), Ok(mut u_write)) = (up.try_clone(), up.try_clone()) else {
                return;
            };
            let (up_bytes, down_bytes) = thread::scope(|s| {
                let h1 = s.spawn(move || io::copy(&mut c_read, &mut u_write).unwrap_or(0));
                let h2 = s.spawn(move || io::copy(&mut u_read, &mut c_write).unwrap_or(0));
                (h1.join().unwrap_or(0), h2.join().unwrap_or(0))
            });
            let elapsed = t0.elapsed().as_millis() as u64;
            let _ = append_audit(AuditInput {
                source: "tap-tcp",
                target: &format!("tcp://{up_addr}"),
                action: "stream",
                tier: SafetyTier::Read,
                decision: "allowed",
                payload: &format!("tx={up_bytes}B rx={down_bytes}B"),
                reason: "",
                duration_ms: elapsed,
                undo_id: None,
            });
            eprintln!("  \x1b[36m[TCP]\x1b[0m tcp://{up_addr} tx={up_bytes}B rx={down_bytes}B ({elapsed}ms)");
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Live Docker, File/Log & macOS App Wiretaps
// ---------------------------------------------------------------------------

/// Streams `docker logs -f --tail 20 <container>`, redacting secrets and auditing error spikes.
pub fn run_docker_tap(uri: &str) -> Result<(), String> {
    let container = uri
        .strip_prefix("docker://")
        .unwrap_or(uri)
        .trim()
        .trim_matches('/');
    if container.is_empty() {
        return Err("Usage: tapy tap docker://<container_name>".to_string());
    }
    eprintln!(
        "\x1b[1;36mtapy tap docker\x1b[0m \x1b[1mdocker://{container}\x1b[0m (Ctrl+C to stop)"
    );
    let mut child = Command::new("docker")
        .args(["logs", "-f", "--tail", "20", container])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed running `docker logs -f {container}`: {e}"))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let target = format!("docker://{container}");

    let handle_stream = |stream: Box<dyn Read + Send>, tag: &'static str, tgt: String| {
        thread::spawn(move || {
            let reader = BufReader::new(stream);
            for line_res in reader.lines() {
                let Ok(line) = line_res else {
                    break;
                };
                let clean = redact_secrets(&line);
                let is_err = is_error_log_line(&clean);
                if is_err {
                    eprintln!("  \x1b[1;31m[{tag}:ERR]\x1b[0m {clean}");
                    let _ = append_audit(AuditInput {
                        source: "tap-docker",
                        target: &tgt,
                        action: "log_error",
                        tier: SafetyTier::Read,
                        decision: "error",
                        payload: &clean,
                        reason: "",
                        duration_ms: 0,
                        undo_id: None,
                    });
                } else {
                    println!("  \x1b[2m[{tag}]\x1b[0m {clean}");
                }
            }
        })
    };

    let h1 = stdout.map(|s| handle_stream(Box::new(s), "out", target.clone()));
    let h2 = stderr.map(|s| handle_stream(Box::new(s), "err", target.clone()));
    if let Some(h) = h1 {
        let _ = h.join();
    }
    if let Some(h) = h2 {
        let _ = h.join();
    }
    let _ = child.wait();
    Ok(())
}

/// Real-time `tail -f` wiretap for any local file or log (`tapy tap file:///path/to/app.log`).
pub fn run_file_tap(uri: &str) -> Result<(), String> {
    let path_str = uri.strip_prefix("file://").unwrap_or(uri).trim();
    let path = PathBuf::from(path_str);
    if !path.is_file() {
        return Err(format!("File not found: {}", path.display()));
    }
    eprintln!(
        "\x1b[1;36mtapy tap file\x1b[0m \x1b[1m{}\x1b[0m (Ctrl+C to stop)",
        path.display()
    );
    let target = format!("file://{}", path.display());

    // Print last 10 lines for immediate context.
    if let Ok(raw) = fs::read_to_string(&path) {
        let lines: Vec<&str> = raw.lines().collect();
        for l in &lines[lines.len().saturating_sub(10)..] {
            println!("  \x1b[2m{}\x1b[0m", redact_secrets(l));
        }
    }

    let mut pos = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let mut partial = String::new();
    loop {
        thread::sleep(Duration::from_millis(200));
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() < pos {
            pos = 0;
            partial.clear();
        }
        if meta.len() == pos {
            continue;
        }
        let Ok(mut f) = fs::File::open(&path) else {
            continue;
        };
        use std::io::{Seek, SeekFrom};
        if f.seek(SeekFrom::Start(pos)).is_err() {
            continue;
        }
        let mut chunk = String::new();
        if f.read_to_string(&mut chunk).is_err() {
            continue;
        }
        pos += chunk.len() as u64;
        partial.push_str(&chunk);
        while let Some(nl) = partial.find('\n') {
            let line = partial[..nl].trim_end_matches('\r').to_string();
            partial.drain(..=nl);
            let clean = redact_secrets(&line);
            if is_error_log_line(&clean) {
                eprintln!("  \x1b[1;31m[ERR]\x1b[0m {clean}");
                let _ = append_audit(AuditInput {
                    source: "tap-file",
                    target: &target,
                    action: "log_error",
                    tier: SafetyTier::Read,
                    decision: "error",
                    payload: &clean,
                    reason: "",
                    duration_ms: 0,
                    undo_id: None,
                });
            } else {
                println!("  {clean}");
            }
        }
    }
}

/// Streams live macOS frontmost app switches into terminal & `~/.tapy/audit.jsonl`.
pub fn run_app_tap() -> Result<(), String> {
    use crate::sniffers::Sniffer;
    eprintln!(
        "\x1b[1;36mtapy tap app\x1b[0m \x1b[2m· streaming frontmost desktop app switches (Ctrl+C to stop)\x1b[0m"
    );
    let sniffer = crate::sniffers::window::WindowSniffer;
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut last_uri = String::new();
    loop {
        let targets = sniffer.sniff(&cwd);
        if let Some(t) = targets.first() {
            if t.uri != last_uri {
                last_uri = t.uri.clone();
                println!(
                    "  \x1b[36m[APP]\x1b[0m \x1b[1m{}\x1b[0m \x1b[2m({})\x1b[0m",
                    t.name, t.uri
                );
                let _ = append_audit(AuditInput {
                    source: "tap-app",
                    target: &t.uri,
                    action: "focus",
                    tier: SafetyTier::Read,
                    decision: "allowed",
                    payload: &t.name,
                    reason: "",
                    duration_ms: 0,
                    undo_id: None,
                });
            }
        }
        thread::sleep(Duration::from_millis(800));
    }
}

/// Streams live Kubernetes pod logs (`k8s://ns/pod`) or cluster events (`k8s://[ns]`).
pub fn run_k8s_tap(uri: &str) -> Result<(), String> {
    let rest = uri
        .strip_prefix("k8s://")
        .unwrap_or(uri)
        .trim()
        .trim_matches('/');
    let mut cmd = Command::new("kubectl");
    if let Some((ns, pod)) = rest.split_once('/') {
        cmd.args(["logs", "-f", "--tail=20", "-n", ns, pod]);
    } else if !rest.is_empty() {
        cmd.args(["get", "events", "-w", "-n", rest]);
    } else {
        cmd.args(["get", "events", "-w", "--all-namespaces"]);
    }
    eprintln!("\x1b[1;36mtapy tap k8s\x1b[0m \x1b[1m{uri}\x1b[0m (Ctrl+C to stop)");
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning kubectl for {uri}: {e}"))?;

    let target = uri.to_string();
    let stdout = child.stdout.take();
    if let Some(s) = stdout {
        let reader = BufReader::new(s);
        for line_res in reader.lines() {
            let Ok(line) = line_res else {
                break;
            };
            let clean = redact_secrets(&line);
            if is_error_log_line(&clean) || clean.contains("Warning") || clean.contains("BackOff") {
                eprintln!("  \x1b[1;31m[K8S:WARN]\x1b[0m {clean}");
                let _ = append_audit(AuditInput {
                    source: "tap-k8s",
                    target: &target,
                    action: "event",
                    tier: SafetyTier::Read,
                    decision: "error",
                    payload: &clean,
                    reason: "",
                    duration_ms: 0,
                    undo_id: None,
                });
            } else {
                println!("  \x1b[2m[k8s]\x1b[0m {clean}");
            }
        }
    }
    let _ = child.wait();
    Ok(())
}

/// Streams live Chrome/Chromium DevTools console messages, uncaught JS exceptions,
/// and network responses/failures over CDP WebSocket (`cdp://127.0.0.1:9222`).
/// Errors, exceptions, and 4xx/5xx/failed network requests are mirrored into `~/.tapy/audit.jsonl`.
pub fn run_cdp_tap(uri: &str, tab_index: usize) -> Result<(), String> {
    use crate::drivers::browser::{
        format_console_event, format_network_event, list_cdp_tabs_for_uri, CdpSession, NetPending,
    };
    use crate::json::JsonValue;

    let tabs = list_cdp_tabs_for_uri(uri)?;
    if tabs.is_empty() {
        return Err(format!("no inspectable page tabs found at {uri}"));
    }
    let tab = tabs.get(tab_index).ok_or_else(|| {
        format!(
            "tab index {tab_index} out of range ({} open page tab(s))",
            tabs.len()
        )
    })?;
    if tab.ws_url.is_empty() {
        return Err(format!(
            "tab #{tab_index} ({}) has no webSocketDebuggerUrl (is DevTools already attached?)",
            tab.url
        ));
    }

    let mut sess = CdpSession::connect(&tab.ws_url)?;
    let _ = sess.send_command("Runtime.enable", JsonValue::Object(BTreeMap::new()));
    let _ = sess.send_command("Log.enable", JsonValue::Object(BTreeMap::new()));
    let _ = sess.send_command("Network.enable", JsonValue::Object(BTreeMap::new()));

    let title = if tab.title.is_empty() {
        "(untitled)"
    } else {
        tab.title.as_str()
    };
    eprintln!(
        "\x1b[1;36mtapy tap web\x1b[0m \x1b[1m{uri}\x1b[0m \x1b[2m[tab {tab_index}: {title}] {} (Ctrl+C to stop)\x1b[0m",
        tab.url
    );

    let mut pending: BTreeMap<String, NetPending> = BTreeMap::new();
    loop {
        match sess.next_event(Duration::from_millis(500)) {
            Ok(Some(ev)) => {
                if let Some((level, text)) = format_console_event(&ev) {
                    let clean = redact_secrets(&text);
                    if level == "error" || level == "exception" {
                        let tag = level.to_ascii_uppercase();
                        eprintln!("  \x1b[1;31m[CDP:{tag}]\x1b[0m {clean}");
                        let _ = append_audit(AuditInput {
                            source: "tap-cdp",
                            target: uri,
                            action: &level,
                            tier: SafetyTier::Read,
                            decision: "error",
                            payload: &clean,
                            reason: "",
                            duration_ms: 0,
                            undo_id: None,
                        });
                    } else if level == "warning" || level == "warn" {
                        eprintln!("  \x1b[1;33m[CDP:WARN]\x1b[0m {clean}");
                        let _ = append_audit(AuditInput {
                            source: "tap-cdp",
                            target: uri,
                            action: "console_warn",
                            tier: SafetyTier::Read,
                            decision: "allowed",
                            payload: &clean,
                            reason: "",
                            duration_ms: 0,
                            undo_id: None,
                        });
                    } else {
                        println!("  \x1b[2m[cdp:{level}]\x1b[0m {clean}");
                    }
                } else if let Some(net) = format_network_event(&ev, &mut pending) {
                    let clean = redact_secrets(&net.line);
                    if net.is_error {
                        eprintln!("  \x1b[1;31m[CDP:NET]\x1b[0m {clean}");
                        let _ = append_audit(AuditInput {
                            source: "tap-cdp",
                            target: uri,
                            action: "network_error",
                            tier: SafetyTier::Read,
                            decision: "error",
                            payload: &clean,
                            reason: "",
                            duration_ms: 0,
                            undo_id: None,
                        });
                    } else {
                        println!("  \x1b[36m[cdp:net]\x1b[0m {clean}");
                    }
                }
            }
            Ok(None) => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Universal fallback wiretap for ANY remaining built-in or custom `~/.tapy/drivers/*.toml` driver
/// (`git://`, `gh://`, `aws://`, `ssh://`, `proc://`, `net://`, `db://sqlite:///`, `apple://`,
/// `serial://`, `sys://`, `cdp://`, `workspace://`, `project://`, and custom TOML schemes).
/// Probes on an interval, hashes state with SHA-256 ($0 LLM tokens), and streams/audits live diffs.
pub fn run_driver_tap(uri: &str, interval_secs: u64) -> Result<(), String> {
    let registry = crate::drivers::DriverRegistry::default();
    let driver = registry
        .find(uri)
        .ok_or_else(|| format!("No built-in or custom driver handles '{uri}'"))?;
    let drv_name = driver.name().to_string();
    let source = format!("tap-{drv_name}");

    eprintln!(
        "\x1b[1;36mtapy tap {drv_name}\x1b[0m \x1b[1m{uri}\x1b[0m \x1b[2m(every {interval_secs}s · $0 tokens · Ctrl+C to stop)\x1b[0m"
    );

    let mut last_hash = String::new();
    loop {
        let t0 = Instant::now();
        match driver.introspect(uri) {
            Ok(info) => {
                let text = format!("{}\n{}", info.summary, info.details);
                let hash = crate::audit::sha256_hex(text.as_bytes());
                if hash != last_hash {
                    let is_first = last_hash.is_empty();
                    last_hash = hash;
                    let clean_summary = redact_secrets(&info.summary);
                    let elapsed = t0.elapsed().as_millis() as u64;
                    if is_first {
                        println!(
                            "  \x1b[36m[INIT]\x1b[0m    {drv_name} → \x1b[1m{clean_summary}\x1b[0m ({elapsed}ms)"
                        );
                    } else {
                        println!(
                            "  \x1b[1;33m[CHANGE]\x1b[0m  {drv_name} → \x1b[1m{clean_summary}\x1b[0m ({elapsed}ms)"
                        );
                    }
                    let _ = append_audit(AuditInput {
                        source: &source,
                        target: uri,
                        action: if is_first { "tap_init" } else { "tap_change" },
                        tier: SafetyTier::Read,
                        decision: "allowed",
                        payload: &clean_summary,
                        reason: "",
                        duration_ms: elapsed,
                        undo_id: None,
                    });
                }
            }
            Err(err) => {
                let elapsed = t0.elapsed().as_millis() as u64;
                eprintln!("  \x1b[31m[ERR]\x1b[0m     {drv_name} → {err}");
                let _ = append_audit(AuditInput {
                    source: &source,
                    target: uri,
                    action: "tap_error",
                    tier: SafetyTier::Read,
                    decision: "error",
                    payload: &err,
                    reason: "",
                    duration_ms: elapsed,
                    undo_id: None,
                });
            }
        }
        thread::sleep(Duration::from_secs(interval_secs.max(1)));
    }
}

fn is_error_log_line(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    low.contains("error")
        || low.contains("panic")
        || low.contains("fatal")
        || low.contains("exception")
        || low.contains(" 500 ")
        || low.contains(" 502 ")
        || low.contains(" 503 ")
}

/// Expands convenient shortcuts like `ollama`, `lmstudio`, `redis`, `:3000`, `:6379`, `:5432`
/// into a canonical target URI and non-colliding default listen address.
pub fn resolve_tap_shortcut(raw: &str) -> (String, Option<String>) {
    let s = raw.trim();
    match s.to_ascii_lowercase().as_str() {
        "ollama" => (
            "http://127.0.0.1:11434".into(),
            Some("127.0.0.1:11435".into()),
        ),
        "lmstudio" => (
            "http://127.0.0.1:1234".into(),
            Some("127.0.0.1:1235".into()),
        ),
        "redis" => (
            "redis://127.0.0.1:6379".into(),
            Some("127.0.0.1:6380".into()),
        ),
        "postgres" | "pg" => ("tcp://127.0.0.1:5432".into(), Some("127.0.0.1:5433".into())),
        "mqtt" => ("tcp://127.0.0.1:1883".into(), Some("127.0.0.1:1884".into())),
        "web" | "browser" | "chrome" | "cdp" => ("web://127.0.0.1:9222".into(), None),
        _ => {
            if let Some(port_str) = s.strip_prefix(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    let listen = format!("127.0.0.1:{}", port.saturating_add(1));
                    let uri = if port == 6379 {
                        format!("redis://127.0.0.1:{port}")
                    } else if matches!(
                        port,
                        80 | 1234
                            | 3000
                            | 3001
                            | 4000
                            | 5000
                            | 5173
                            | 8000
                            | 8080
                            | 8888
                            | 9000
                            | 9222
                            | 11434
                    ) {
                        format!("http://127.0.0.1:{port}")
                    } else {
                        format!("tcp://127.0.0.1:{port}")
                    };
                    return (uri, Some(listen));
                }
            }
            (s.to_string(), None)
        }
    }
}

fn strip_scheme_host(uri: &str, scheme: &str, default_port: u16) -> String {
    let rest = uri.strip_prefix(scheme).unwrap_or(uri).trim();
    let host_only = rest.split('/').next().unwrap_or("127.0.0.1");
    if host_only.contains(':') {
        host_only.to_string()
    } else {
        format!("{host_only}:{default_port}")
    }
}

// ---------------------------------------------------------------------------
// Top-Level CLI Router (`tapy tap ...`)
// ---------------------------------------------------------------------------

pub fn run_tap_cmd(args: &[String]) {
    let read_only = args.iter().any(|a| a == "--read-only");
    let custom_policy = flag_value(args, "--policy").map(PathBuf::from);
    let policy = load_policy(custom_policy.as_deref());

    // `tapy tap --init-policy`
    if args.iter().any(|a| a == "--init-policy") {
        match init_policy_file() {
            Ok(p) => println!(
                "\x1b[1;32m✓\x1b[0m Created policy template: {}",
                p.display()
            ),
            Err(e) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    // `tapy tap --live`
    if args.iter().any(|a| a == "--live" || a == "-f") {
        let src = flag_value(args, "--source");
        if let Err(e) = tail_audit_live(src.as_deref()) {
            eprintln!("\x1b[1;31merror:\x1b[0m {e}");
            std::process::exit(1);
        }
        return;
    }

    // `tapy tap --hook [--agent claude|cursor|gemini|agy]`
    if args.iter().any(|a| a == "--hook" || a == "hook") {
        let agent = flag_value(args, "--agent").unwrap_or_else(|| "agent".to_string());
        let mut raw = String::new();
        let _ = io::stdin().read_to_string(&mut raw);
        let is_agy = agent.eq_ignore_ascii_case("agy") || raw.contains("\"toolCall\"");
        match evaluate_agent_hook_json(&raw, &agent, &policy, read_only) {
            Ok(_) => {
                if is_agy {
                    println!(r#"{{"decision":"allow"}}"#);
                }
            }
            Err(reason) => {
                if is_agy {
                    let hard_rule = reason.starts_with("matched destructive pattern")
                        || reason.starts_with("protected path")
                        || reason.starts_with("blocked by policy block_tools");
                    let decision = if !hard_rule && policy.destructive_action == "ask" {
                        "force_ask"
                    } else {
                        "deny"
                    };
                    println!(
                        r#"{{"decision":"{decision}","reason":"tapy tap: {}"}}"#,
                        escape_json_str(&reason)
                    );
                } else {
                    eprintln!("[tapy tap] BLOCKED: {reason}");
                    std::process::exit(2);
                }
            }
        }
        return;
    }

    // `tapy tap [--name <srv>] [--read-only] -- <cmd> [args...]` -> Ad-hoc stdio MCP proxy
    if let Some(sep) = args.iter().position(|a| a == "--") {
        let is_run = args[..sep].iter().any(|a| a == "run");
        let Some(cmd) = args.get(sep + 1) else {
            eprintln!("Usage: tapy tap [--name <srv>] -- <command> [args...]");
            std::process::exit(1);
        };
        let cmd_args = &args[sep + 2..];
        if is_run {
            match run_cli_tap(cmd, cmd_args, &policy, read_only) {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                    std::process::exit(2);
                }
            }
        }
        let srv_name = flag_value(&args[..sep], "--name").unwrap_or_else(|| cmd.clone());
        if let Err(e) = run_mcp_proxy(
            &srv_name,
            cmd,
            cmd_args,
            &BTreeMap::new(),
            &policy,
            read_only,
        ) {
            eprintln!("\x1b[1;31merror:\x1b[0m {e}");
            std::process::exit(1);
        }
        return;
    }

    let first_raw = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str);

    match first_raw {
        None | Some("status") => {
            print_tap_status();
            return;
        }
        Some("on") => {
            run_tap_toggle(true, args);
            return;
        }
        Some("off") => {
            run_tap_toggle(false, args);
            return;
        }
        Some("app") | Some("app://macos") => {
            if let Err(e) = run_app_tap() {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
            return;
        }
        _ => {}
    }

    let (resolved_target, shortcut_listen) = resolve_tap_shortcut(first_raw.unwrap_or(""));

    match resolved_target.as_str() {
        uri if uri.starts_with("http://") => {
            let default_listen = shortcut_listen.unwrap_or_else(|| "127.0.0.1:8080".into());
            let listen = flag_value(args, "--listen").unwrap_or(default_listen);
            if let Err(e) = run_http_tap(uri, &listen, &policy, read_only) {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        uri if uri.starts_with("redis://") => {
            let default_listen = shortcut_listen.unwrap_or_else(|| "127.0.0.1:6380".into());
            let listen = flag_value(args, "--listen").unwrap_or(default_listen);
            if let Err(e) = run_redis_tap(uri, &listen, &policy, read_only) {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        uri if uri.starts_with("tcp://")
            || uri.starts_with("postgres://")
            || uri.starts_with("mysql://")
            || uri.starts_with("mqtt://") =>
        {
            let scheme = uri.split("://").next().unwrap_or("tcp");
            let tcp_uri = format!(
                "tcp://{}",
                uri.strip_prefix(&format!("{scheme}://")).unwrap_or(uri)
            );
            let default_listen = shortcut_listen.unwrap_or_else(|| "127.0.0.1:9000".into());
            let listen = flag_value(args, "--listen").unwrap_or(default_listen);
            if let Err(e) = run_tcp_tap(&tcp_uri, &listen) {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        uri if uri.starts_with("docker://") => {
            if let Err(e) = run_docker_tap(uri) {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        uri if uri.starts_with("k8s://") => {
            if let Err(e) = run_k8s_tap(uri) {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        uri if uri.starts_with("web://")
            || uri.starts_with("cdp://")
            || uri.starts_with("browser://") =>
        {
            let tab_idx: usize = flag_value(args, "--tab")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if let Err(e) = run_cdp_tap(uri, tab_idx) {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        uri if uri.starts_with("file://") => {
            if let Err(e) = run_file_tap(uri) {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        uri if uri.starts_with("mcp://") => {
            let name = uri.strip_prefix("mcp://").unwrap_or(uri).trim();
            let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let Some(srv) = discover_mcp_servers(&cwd)
                .into_iter()
                .find(|s| s.name == name)
            else {
                eprintln!("\x1b[1;31merror:\x1b[0m MCP server '{name}' not found in local/global configs.");
                std::process::exit(1);
            };
            let (cmd, cmd_args) = unwrap_inline_if_tapped(&srv);
            if let Err(e) = run_mcp_proxy(&srv.name, &cmd, &cmd_args, &srv.env, &policy, read_only)
            {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        uri if uri.starts_with("cli://") => {
            let spec = uri.strip_prefix("cli://").unwrap_or(uri).trim();
            let tokens = tokenize_args(spec);
            let Some(cmd) = tokens.first() else {
                eprintln!("Usage: tapy tap \"cli://<command> [args...]\"");
                std::process::exit(1);
            };
            match run_cli_tap(cmd, &tokens[1..], &policy, read_only) {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                    std::process::exit(2);
                }
            }
        }
        other => {
            // Universal driver fallback: tap ANY of the 23+ built-in or custom TOML drivers by URI.
            if other.contains("://")
                && crate::drivers::DriverRegistry::default()
                    .find(other)
                    .is_some()
            {
                let interval: u64 = flag_value(args, "--every")
                    .and_then(|v| v.trim_end_matches('s').parse().ok())
                    .unwrap_or(3);
                if let Err(e) = run_driver_tap(other, interval) {
                    eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                    std::process::exit(1);
                }
                return;
            }
            eprintln!("\x1b[1;31mUnknown tap target:\x1b[0m '{other}'");
            eprintln!("Usage:");
            eprintln!("  tapy tap                           Show MCPs, agents, live local ports & containers");
            eprintln!("  tapy tap on [target|mcp|agents]    Tap existing MCPs and/or agent hooks");
            eprintln!("  tapy tap off [target|mcp|agents]   Untap and restore configs cleanly");
            eprintln!("  tapy tap --live                    Stream live calls across all taps");
            eprintln!("  tapy tap ollama | :3000 | http://  Wiretap local LLM or HTTP API (--listen, --read-only)");
            eprintln!("  tapy tap redis  | :6379 | redis:// Wiretap local Redis RESP2 (--listen, --read-only)");
            eprintln!(
                "  tapy tap docker://<container>      Stream & audit live Docker container logs"
            );
            eprintln!("  tapy tap k8s://[ns[/pod]]          Stream & audit live Kubernetes logs or events");
            eprintln!("  tapy tap web | web://host:9222     Stream & audit live browser console/network errors (--tab N)");
            eprintln!("  tapy tap file:///path/to/app.log   Stream & audit live file/log errors");
            eprintln!("  tapy tap app                       Stream live macOS active app switches");
            eprintln!("  tapy tap <any-driver-uri>          Live diff tap for ANY of the 23+ or custom TOML drivers");
            eprintln!("  tapy tap mcp://<server> | -- <cmd> Wiretap stdio MCP server");
            eprintln!("  tapy tap run -- <cmd> [args...]    Wiretap any CLI subprocess");
            eprintln!("  tapy tap tcp://host:port | :5432   Wiretap any raw TCP port");
            std::process::exit(1);
        }
    }
}

fn unwrap_inline_if_tapped(srv: &McpServerConfig) -> (String, Vec<String>) {
    if is_mcp_entry_tapped(&srv.command, &srv.args) {
        if let Some(sep) = srv.args.iter().position(|a| a == "--") {
            if let Some(orig) = srv.args.get(sep + 1) {
                return (orig.clone(), srv.args[sep + 2..].to_vec());
            }
        }
    }
    (srv.command.clone(), srv.args.clone())
}

fn print_tap_status() {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mcps = scan_mcp_tap_status(&cwd);
    let agents = scan_agent_tap_status();
    let pol_file = policy_path();
    let audit_entries = crate::audit::read_audit_entries();
    let blocked = audit_entries
        .iter()
        .filter(|e| e.decision == "blocked")
        .count();

    println!("\x1b[1;36mtapy tap\x1b[0m \x1b[2m· universal wiretap & safety firewall\x1b[0m\n");

    println!("\x1b[1mMCP Servers ({}):\x1b[0m", mcps.len());
    if mcps.is_empty() {
        println!("  \x1b[2m(no external MCP servers found in ~/.claude.json, ~/.cursor/mcp.json, Antigravity, or .mcp.json)\x1b[0m");
    } else {
        for m in &mcps {
            let badge = if m.tapped {
                "\x1b[1;32m[TAPPED]  \x1b[0m"
            } else {
                "\x1b[1;33m[UNTAPPED]\x1b[0m"
            };
            println!(
                "  {badge} \x1b[1m{:<18}\x1b[0m \x1b[2m({}) {}\x1b[0m",
                m.name,
                m.command,
                m.source_file.display()
            );
        }
    }

    println!("\n\x1b[1mCoding Agents:\x1b[0m");
    for a in &agents {
        if !a.installed && !a.tapped {
            continue;
        }
        let badge = if a.tapped {
            "\x1b[1;32m[TAPPED]  \x1b[0m"
        } else {
            "\x1b[1;33m[UNTAPPED]\x1b[0m"
        };
        let name_col = format!("{} ({})", a.label, a.id);
        println!(
            "  {badge} \x1b[1m{:<22}\x1b[0m \x1b[2m{}\x1b[0m",
            name_col,
            a.config_path.display()
        );
    }

    println!("\n\x1b[1mLive Local Services & Ports:\x1b[0m");
    let live_ports = {
        use crate::sniffers::Sniffer;
        crate::sniffers::ports::PortSniffer.sniff(&cwd)
    };
    if live_ports.is_empty() {
        println!("  \x1b[2m(no common local servers/DBs listening right now — you can still tap `:PORT`, `http://...`, `redis://...`)\x1b[0m");
    } else {
        for p in &live_ports {
            let cmd_hint = if p.uri.ends_with(":11434") {
                "tapy tap ollama".to_string()
            } else if p.uri.ends_with(":6379") {
                "tapy tap redis".to_string()
            } else if let Some(port) = p.uri.rsplit(':').next() {
                format!("tapy tap :{port}")
            } else {
                format!("tapy tap {}", p.uri)
            };
            println!(
                "  \x1b[1;36m[PORT]    \x1b[0m \x1b[1m{:<26}\x1b[0m → \x1b[2m{cmd_hint}\x1b[0m",
                p.name
            );
        }
    }

    // Running Docker containers (if Docker daemon is reachable).
    let containers = list_running_docker_containers();
    if !containers.is_empty() {
        println!(
            "\n\x1b[1mRunning Docker Containers ({}):\x1b[0m",
            containers.len()
        );
        for (name, image) in containers.iter().take(8) {
            println!(
                "  \x1b[1;34m[DOCKER]  \x1b[0m \x1b[1m{:<26}\x1b[0m → \x1b[2mtapy tap docker://{name} ({image})\x1b[0m",
                name
            );
        }
    }

    println!(
        "\n\x1b[1mPolicy:\x1b[0m {} {}",
        pol_file.display(),
        if pol_file.exists() {
            "\x1b[32m(custom)\x1b[0m"
        } else {
            "\x1b[2m(built-in defaults · run `tapy tap --init-policy` to customize)\x1b[0m"
        }
    );
    println!(
        "\x1b[1mAudit:\x1b[0m  {} total event(s), {} blocked · `tapy audit` · `tapy tap --live` · `tapy undo`",
        audit_entries.len(),
        blocked
    );
    println!("\n\x1b[2mTap anything: `tapy tap on [name]` · `tapy tap ollama` · `tapy tap :3000` · `tapy tap redis` · `tapy tap docker://<name>` · `tapy tap file://<log>` · `tapy tap app` · `tapy tap run -- <cmd>`\x1b[0m");
}

fn list_running_docker_containers() -> Vec<(String, String)> {
    let Ok(out) = Command::new("docker")
        .args(["ps", "--format", "{{.Names}}\t{{.Image}}"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let (name, img) = l.split_once('\t')?;
            Some((name.trim().to_string(), img.trim().to_string()))
        })
        .collect()
}

fn run_tap_toggle(enable: bool, args: &[String]) {
    let auto_yes = args.iter().any(|a| a == "-y" || a == "--yes");
    let verb = if enable { "on" } else { "off" };
    let target_arg = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .nth(1)
        .map(String::as_str);

    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mcps = scan_mcp_tap_status(&cwd);
    let agents = scan_agent_tap_status();

    let (want_mcps, mcp_filter, want_agents, agent_filter) = match target_arg {
        None => (true, None, true, None),
        Some("mcp") | Some("mcps") => (true, None, false, None),
        Some("agent") | Some("agents") => (false, None, true, None),
        Some(t)
            if matches!(
                t.to_ascii_lowercase().as_str(),
                "claude" | "cursor" | "gemini" | "agy" | "antigravity"
            ) =>
        {
            let norm = if t.eq_ignore_ascii_case("antigravity") {
                "agy"
            } else {
                t
            };
            (false, None, true, Some(norm))
        }
        Some(t) => (true, Some(t), false, None),
    };

    let target_mcps: Vec<&DiscoveredMcpEntry> = if want_mcps {
        mcps.iter()
            .filter(|m| m.tapped != enable)
            .filter(|m| {
                mcp_filter.is_none_or(|f| {
                    let clean = f.strip_prefix("mcp://").unwrap_or(f);
                    m.name.eq_ignore_ascii_case(clean)
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let target_agents: Vec<&DiscoveredAgentEntry> = if want_agents {
        agents
            .iter()
            .filter(|a| (a.installed || a.tapped) && a.tapped != enable)
            .filter(|a| agent_filter.is_none_or(|f| a.id.eq_ignore_ascii_case(f)))
            .collect()
    } else {
        Vec::new()
    };

    if target_mcps.is_empty() && target_agents.is_empty() {
        println!(
            "Nothing to turn {verb}{}. Run `tapy tap` to view current status.",
            target_arg
                .map(|t| format!(" for '{t}'"))
                .unwrap_or_default()
        );
        return;
    }

    println!("\x1b[1;36mtapy tap {verb}\x1b[0m — planned changes (backups saved as `.tapy.bak`):");
    for m in &target_mcps {
        println!(
            "  • {} MCP \x1b[1m{}\x1b[0m in {}",
            if enable { "Wrap" } else { "Unwrap" },
            m.name,
            m.source_file.display()
        );
    }
    for a in &target_agents {
        println!(
            "  • {} \x1b[1m{}\x1b[0m hook in {}",
            if enable { "Install" } else { "Remove" },
            a.label,
            a.config_path.display()
        );
    }

    if !auto_yes {
        eprint!("Proceed? [y/N]: ");
        let _ = io::stderr().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_err()
            || !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        {
            println!("Cancelled.");
            return;
        }
    }

    // Deduplicate MCP files to touch.
    let mut mcp_files: Vec<PathBuf> = Vec::new();
    for m in &target_mcps {
        if !mcp_files.contains(&m.source_file) {
            mcp_files.push(m.source_file.clone());
        }
    }
    for file in &mcp_files {
        let res = if enable {
            wrap_mcp_config_file(file, mcp_filter)
        } else {
            unwrap_mcp_config_file(file, mcp_filter)
        };
        match res {
            Ok(names) => {
                for n in names {
                    println!(
                        "  \x1b[32m✓\x1b[0m {} MCP '{}' ({})",
                        if enable { "Tapped" } else { "Untapped" },
                        n,
                        file.display()
                    );
                }
            }
            Err(e) => eprintln!("  \x1b[31m✗\x1b[0m {}: {e}", file.display()),
        }
    }

    for a in &target_agents {
        let res = if enable {
            install_agent_hook(a)
        } else {
            remove_agent_hook(a)
        };
        match res {
            Ok(true) => println!(
                "  \x1b[32m✓\x1b[0m {} {} hook ({})",
                if enable { "Tapped" } else { "Untapped" },
                a.label,
                a.config_path.display()
            ),
            Ok(false) => {}
            Err(e) => eprintln!("  \x1b[31m✗\x1b[0m {}: {e}", a.config_path.display()),
        }
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_blocks_destructive_patterns_protected_paths_and_tool_rules() {
        let pol = TapPolicy::default();

        let d1 = evaluate_tap_call(
            "postgres",
            "query",
            r#"{"sql":"DROP TABLE users;"}"#,
            SafetyTier::Mutate,
            &pol,
            false,
        );
        assert!(!d1.allowed);
        assert_eq!(d1.tier, SafetyTier::Destructive);

        let d2 = evaluate_tap_call(
            "claude",
            "Write",
            r#"{"file_path":"/app/.env","content":"SECRET=1"}"#,
            SafetyTier::Mutate,
            &pol,
            false,
        );
        assert!(!d2.allowed);
        assert!(d2.reason.contains(".env"));

        let d3 = evaluate_tap_call(
            "postgres",
            "list_tables",
            "{}",
            SafetyTier::Read,
            &pol,
            true,
        );
        assert!(d3.allowed);

        // Read-only tap mode blocks Mutate actions.
        let d4 = evaluate_tap_call(
            "http://127.0.0.1:3000",
            "POST /orders",
            "{}",
            SafetyTier::Mutate,
            &pol,
            true,
        );
        assert!(!d4.allowed);

        let mut allow_everything = TapPolicy::default();
        allow_everything.allow_tools.push("*".into());
        let locked = evaluate_tap_call(
            "postgres",
            "query",
            "SELECT 1",
            SafetyTier::Mutate,
            &allow_everything,
            true,
        );
        assert!(!locked.allowed);
        assert_eq!(locked.tier, SafetyTier::Mutate);
    }

    #[test]
    fn wraps_and_unwraps_single_or_all_mcp_entries_cleanly() {
        let tmp = std::env::temp_dir().join(format!("tapy_tap_mcp_{}", crate::audit::now_ms()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let cfg = tmp.join(".mcp.json");
        fs::write(
            &cfg,
            r#"{
  "mcpServers": {
    "postgres": {"command": "npx", "args": ["-y", "mcp-postgres", "postgres://localhost/db"]},
    "github": {"command": "npx", "args": ["-y", "mcp-github"]}
  }
}"#,
        )
        .unwrap();

        // Single target wrap: only postgres.
        let wrapped = wrap_mcp_config_file(&cfg, Some("postgres")).unwrap();
        assert_eq!(wrapped, vec!["postgres"]);
        let after = fs::read_to_string(&cfg).unwrap();
        assert!(after.contains(r#""--name""#));
        assert!(after.contains(r#""postgres""#));
        assert!(PathBuf::from(format!("{}.tapy.bak", cfg.display())).exists());

        // Single target unwrap restores original command/args.
        let unwrapped = unwrap_mcp_config_file(&cfg, Some("postgres")).unwrap();
        assert_eq!(unwrapped, vec!["postgres"]);
        let restored = parse_json(&fs::read_to_string(&cfg).unwrap()).unwrap();
        let pg = restored.get("mcpServers").unwrap().get("postgres").unwrap();
        assert_eq!(pg.get_str("command"), Some("npx"));
        assert_eq!(
            pg.get("args").unwrap().as_array().unwrap()[1].as_str(),
            Some("mcp-postgres")
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn agent_hook_blocks_rm_rf_and_snapshots_safe_file_writes() {
        let tmp = std::env::temp_dir().join(format!("tapy_tap_hook_{}", crate::audit::now_ms()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let pol = TapPolicy::default();
        let bad = r#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/prod"}}"#;
        assert!(evaluate_agent_hook_json_in(&tmp, bad, "claude", &pol, false).is_err());

        // Antigravity (`agy`) camelCase `toolCall` contract also enforced.
        let agy_bad =
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"rm -rf /tmp/prod"}}}"#;
        assert!(evaluate_agent_hook_json_in(&tmp, agy_bad, "agy", &pol, false).is_err());

        let target_file = tmp.join("app.rs");
        fs::write(&target_file, "fn main() {}").unwrap();
        // Editing a normal source file whose *body* mentions "rm -rf" or ".env" must be allowed (no false positive).
        let edit = format!(
            r#"{{"tool_name":"Edit","tool_input":{{"file_path":"{}","new_string":"// blocks rm -rf and .env"}}}}"#,
            escape_json_str(&target_file.display().to_string())
        );
        let undo_id = evaluate_agent_hook_json_in(&tmp, &edit, "claude", &pol, false)
            .unwrap()
            .expect("should capture undo snapshot");
        assert!(undo_id.starts_with("undo_"));

        // Writing to an actual protected path (.env) must still be blocked.
        let env_edit =
            r#"{"tool_name":"Write","tool_input":{"file_path":"/app/.env","content":"KEY=1"}}"#;
        assert!(evaluate_agent_hook_json_in(&tmp, env_edit, "claude", &pol, false).is_err());
        assert_eq!(crate::audit::verify_audit_chain_in(&tmp).unwrap(), 4);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_resp_wire_frames_and_rewrites_http_headers() {
        let mut c = std::io::Cursor::new(b"*2\r\n$3\r\nSET\r\n$3\r\nfoo\r\n");
        let (raw, tokens) = read_resp_request_frame(&mut c).unwrap().unwrap();
        assert_eq!(tokens, vec!["SET", "foo"]);
        assert_eq!(raw, b"*2\r\n$3\r\nSET\r\n$3\r\nfoo\r\n");

        let mut inline = std::io::Cursor::new(b"FLUSHALL\r\n");
        let (_, inline_toks) = read_resp_request_frame(&mut inline).unwrap().unwrap();
        assert_eq!(inline_toks, vec!["FLUSHALL"]);
        assert_eq!(classify_redis_cmd(&inline_toks[0]), SafetyTier::Destructive);

        let rewritten = rewrite_http_host_and_close(
            "GET /api HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: keep-alive\r\n\r\n",
            "127.0.0.1:3000",
        );
        assert!(rewritten.contains("Host: 127.0.0.1:3000\r\n"));
        assert!(rewritten.contains("Connection: close\r\n"));
        assert_eq!(
            tap_http_content_length("POST / HTTP/1.1\r\nContent-Length: 12\r\n\r\n"),
            Ok(12)
        );
        assert_eq!(
            tap_http_content_length("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err((
                "501 Not Implemented",
                "Transfer-Encoding is unsupported by HTTP tap"
            ))
        );

        assert_eq!(
            resolve_tap_shortcut("ollama"),
            (
                "http://127.0.0.1:11434".into(),
                Some("127.0.0.1:11435".into())
            )
        );
        assert_eq!(
            resolve_tap_shortcut("redis"),
            (
                "redis://127.0.0.1:6379".into(),
                Some("127.0.0.1:6380".into())
            )
        );
        assert_eq!(
            resolve_tap_shortcut(":3000"),
            (
                "http://127.0.0.1:3000".into(),
                Some("127.0.0.1:3001".into())
            )
        );
        assert_eq!(
            resolve_tap_shortcut(":5432"),
            ("tcp://127.0.0.1:5432".into(), Some("127.0.0.1:5433".into()))
        );
        assert_eq!(
            resolve_tap_shortcut("web"),
            ("web://127.0.0.1:9222".into(), None)
        );
        assert_eq!(
            resolve_tap_shortcut("browser"),
            ("web://127.0.0.1:9222".into(), None)
        );
        assert_eq!(
            resolve_tap_shortcut("chrome"),
            ("web://127.0.0.1:9222".into(), None)
        );
        assert_eq!(
            resolve_tap_shortcut("cdp"),
            ("web://127.0.0.1:9222".into(), None)
        );
    }

    #[test]
    fn http_tap_blocks_delete_and_allows_get_end_to_end() {
        // Spin up a tiny mock upstream HTTP server on ephemeral port (skips cleanly in no-bind sandboxes).
        let upstream = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("unexpected bind error: {e}"),
        };
        let up_addr = upstream.local_addr().unwrap().to_string();
        let up_handle = thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });

        let pol = TapPolicy::default();

        // 1. DELETE must be blocked with 403 before reaching upstream.
        let proxy1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let p1_addr = proxy1.local_addr().unwrap();
        let up_clone1 = up_addr.clone();
        let pol1 = pol.clone();
        let h1 = thread::spawn(move || {
            let (c, _) = proxy1.accept().unwrap();
            let _ = handle_http_tap_conn(c, &up_clone1, &pol1, false);
        });
        let mut c1 = match TcpStream::connect(p1_addr) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("unexpected connect error: {e}"),
        };
        c1.write_all(b"DELETE /users/1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp1 = String::new();
        let _ = c1.read_to_string(&mut resp1);
        let _ = h1.join();
        assert!(resp1.contains("403 Forbidden"));

        // 2. GET must be forwarded to upstream and return 200 OK.
        let proxy2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let p2_addr = proxy2.local_addr().unwrap();
        let up_clone2 = up_addr.clone();
        let h2 = thread::spawn(move || {
            let (c, _) = proxy2.accept().unwrap();
            let _ = handle_http_tap_conn(c, &up_clone2, &pol, false);
        });
        let mut c2 = TcpStream::connect(p2_addr).unwrap();
        c2.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp2 = String::new();
        let _ = c2.read_to_string(&mut resp2);
        let _ = h2.join();
        let _ = up_handle.join();
        assert!(resp2.contains("200 OK"));
        assert!(resp2.ends_with("ok"));
    }

    #[test]
    fn http_tap_checks_destructive_payload_beyond_preview() {
        let upstream = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("unexpected bind error: {e}"),
        };
        upstream.set_nonblocking(true).unwrap();
        let up_addr = upstream.local_addr().unwrap().to_string();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let client = match TcpStream::connect(proxy_addr) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("unexpected connect error: {e}"),
        };
        let (server, _) = proxy.accept().unwrap();
        let handle = thread::spawn(move || {
            let _ = handle_http_tap_conn(server, &up_addr, &TapPolicy::default(), false);
        });

        let body = format!("{}DROP TABLE users;", "x".repeat(450));
        let request = format!(
            "POST /query HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut client = client;
        client.write_all(request.as_bytes()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        handle.join().unwrap();

        assert!(response.contains("403 Forbidden"));
        assert!(matches!(upstream.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }
}
