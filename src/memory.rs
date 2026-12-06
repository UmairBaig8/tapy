use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{escape_json_str, parse_json, JsonValue};
use crate::workspace::{ProjectRecord, WorkspaceScan};

/// Persistent user configuration saved at `~/.tapy/config.toml` (or `$TAPY_HOME/config.toml`).
#[derive(Debug, Clone, Default)]
pub struct TapyConfig {
    pub brain: Option<String>,
    /// Multi-brain routing mode: `"auto"` (smart default), `"split"` (fast + coding), or `"single"`.
    pub brain_mode: Option<String>,
    /// Preferred fast/local brain priority list (comma-separated, e.g. `apple-ai,ollama:phi4`).
    pub fast_brain: Option<String>,
    /// Preferred coding/infra brain priority list (comma-separated, e.g. `agy,codex,command-code`).
    pub coding_brain: Option<String>,
    /// Preferred vision brain priority list (comma-separated, e.g. `agy,codex`).
    pub vision_brain: Option<String>,
    /// All brain IDs previously observed on this machine (used to highlight `[NEW]` CLIs/models like `phi`).
    pub seen_brains: Vec<String>,
    pub model: Option<String>,
    pub approved_brains: Vec<String>,
    pub auto_approve_mutate: bool,
    pub dock_hotkey: Option<String>,
    /// Optional custom CLI brain command template, e.g. `my-agent -p {{prompt}}` (or reads $TAPY_PROMPT).
    pub cli_cmd: Option<String>,
    /// Automatic per-project Shadow Git checkpointing (`None` = enabled by default, zero setup).
    pub shadow_undo: Option<bool>,
}

/// A single stored conversation turn in a project's rolling history.
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    pub timestamp: u64,
    pub prompt: String,
    pub answer: String,
}

/// Resolves tapy's home directory (`$TAPY_HOME` override, else `$HOME/.tapy`).
pub fn tapy_home() -> PathBuf {
    if let Ok(custom) = env::var("TAPY_HOME") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(".tapy");
    }
    PathBuf::from(".tapy")
}

pub fn config_path() -> PathBuf {
    tapy_home().join("config.toml")
}

pub fn load_config() -> TapyConfig {
    let path = config_path();
    let Ok(content) = fs::read_to_string(&path) else {
        return TapyConfig::default();
    };
    let mut cfg = TapyConfig::default();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        if val.is_empty() {
            continue;
        }
        match key {
            "brain" => cfg.brain = Some(val.to_string()),
            "brain_mode" => cfg.brain_mode = Some(val.to_string()),
            "fast_brain" => cfg.fast_brain = Some(val.to_string()),
            "coding_brain" => cfg.coding_brain = Some(val.to_string()),
            "vision_brain" => cfg.vision_brain = Some(val.to_string()),
            "seen_brains" => {
                cfg.seen_brains = val
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "model" => cfg.model = Some(val.to_string()),
            "approved_brains" => {
                cfg.approved_brains = val
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "auto_approve_mutate" => {
                cfg.auto_approve_mutate = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
            }
            "dock_hotkey" => cfg.dock_hotkey = Some(val.to_string()),
            "cli_cmd" => cfg.cli_cmd = Some(val.to_string()),
            "shadow_undo" => {
                cfg.shadow_undo = Some(matches!(
                    val.to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes" | "on"
                ));
            }
            _ => {}
        }
    }
    cfg
}

pub fn save_config(cfg: &TapyConfig) -> Result<PathBuf, String> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create config dir {}: {e}", parent.display()))?;
    }
    let mut out = String::from("# tapy local configuration (auto-managed)\n");
    if let Some(ref brain) = cfg.brain {
        out.push_str(&format!("brain = \"{}\"\n", brain.replace('"', "")));
    }
    if let Some(ref mode) = cfg.brain_mode {
        out.push_str(&format!("brain_mode = \"{}\"\n", mode.replace('"', "")));
    }
    if let Some(ref fast) = cfg.fast_brain {
        out.push_str(&format!("fast_brain = \"{}\"\n", fast.replace('"', "")));
    }
    if let Some(ref coding) = cfg.coding_brain {
        out.push_str(&format!("coding_brain = \"{}\"\n", coding.replace('"', "")));
    }
    if let Some(ref vision) = cfg.vision_brain {
        out.push_str(&format!("vision_brain = \"{}\"\n", vision.replace('"', "")));
    }
    if !cfg.seen_brains.is_empty() {
        out.push_str(&format!(
            "seen_brains = \"{}\"\n",
            cfg.seen_brains.join(",")
        ));
    }
    if let Some(ref model) = cfg.model {
        out.push_str(&format!("model = \"{}\"\n", model.replace('"', "")));
    }
    if !cfg.approved_brains.is_empty() {
        out.push_str(&format!(
            "approved_brains = \"{}\"\n",
            cfg.approved_brains.join(",")
        ));
    }
    if cfg.auto_approve_mutate {
        out.push_str("auto_approve_mutate = true\n");
    }
    if let Some(ref hk) = cfg.dock_hotkey {
        out.push_str(&format!("dock_hotkey = \"{}\"\n", hk.replace('"', "")));
    }
    if let Some(ref cmd) = cfg.cli_cmd {
        out.push_str(&format!("cli_cmd = \"{}\"\n", cmd.replace('"', "\\\"")));
    }
    if let Some(shadow) = cfg.shadow_undo {
        out.push_str(&format!("shadow_undo = {shadow}\n"));
    }
    fs::write(&path, out).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
}

pub fn set_dock_hotkey(hotkey: &str) -> Result<PathBuf, String> {
    let mut cfg = load_config();
    cfg.dock_hotkey = Some(hotkey.trim().to_string());
    save_config(&cfg)
}

pub fn set_auto_approve_mutate(enabled: bool) -> Result<PathBuf, String> {
    let mut cfg = load_config();
    cfg.auto_approve_mutate = enabled;
    save_config(&cfg)
}

pub fn set_default_model(model: Option<String>) -> Result<PathBuf, String> {
    let mut cfg = load_config();
    cfg.model = model.filter(|m| !m.trim().is_empty() && m != "default");
    save_config(&cfg)
}

pub fn record_approved_brain(brain_id: &str, set_default: bool) -> Result<PathBuf, String> {
    let mut cfg = load_config();
    if set_default {
        cfg.brain = Some(brain_id.to_string());
        cfg.brain_mode = Some("single".to_string());
    }
    if !cfg.approved_brains.iter().any(|b| b == brain_id) {
        cfg.approved_brains.push(brain_id.to_string());
    }
    if !cfg.seen_brains.iter().any(|b| b == brain_id) {
        cfg.seen_brains.push(brain_id.to_string());
    }
    save_config(&cfg)
}

pub fn save_brain_routing(
    mode: &str,
    fast_brain: Option<String>,
    coding_brain: Option<String>,
    vision_brain: Option<String>,
    single_brain: Option<String>,
    all_detected_ids: &[String],
) -> Result<PathBuf, String> {
    let mut cfg = load_config();
    cfg.brain_mode = Some(mode.to_string());
    cfg.fast_brain = fast_brain;
    cfg.coding_brain = coding_brain;
    cfg.vision_brain = vision_brain;
    if let Some(b) = single_brain {
        cfg.brain = Some(b);
    }
    for id in all_detected_ids {
        if !cfg.seen_brains.iter().any(|s| s == id) {
            cfg.seen_brains.push(id.clone());
        }
        if !cfg.approved_brains.iter().any(|s| s == id) {
            cfg.approved_brains.push(id.clone());
        }
    }
    save_config(&cfg)
}

pub fn reset_brain_routing() -> Result<PathBuf, String> {
    let mut cfg = load_config();
    cfg.brain = None;
    cfg.brain_mode = Some("auto".to_string());
    cfg.fast_brain = None;
    cfg.coding_brain = None;
    cfg.vision_brain = None;
    save_config(&cfg)
}

// ============================================================================
// Global User Profile (`~/.tapy/profile.mem`) & Per-Project Distilled Memory
// ============================================================================

pub fn global_profile_path() -> PathBuf {
    tapy_home().join("profile.mem")
}

/// Appends a concise, deduplicated global personalization fact (`~/.tapy/profile.mem`).
/// Stored unlimited on disk; only the top query-relevant facts are injected per prompt.
pub fn remember_global(fact: &str) -> Result<PathBuf, String> {
    let clean: String = fact
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(160)
        .collect();
    if clean.is_empty() {
        return Err("Global memory fact cannot be empty".to_string());
    }
    let path = global_profile_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let mut existing = read_global_profile();
    let low = clean.to_ascii_lowercase();
    if existing.iter().any(|e| e.to_ascii_lowercase() == low) {
        return Ok(path);
    }
    existing.push(clean);
    let mut out = String::from("# tapy global user profile (distilled facts, never raw chat)\n");
    for item in &existing {
        out.push_str(item);
        out.push('\n');
    }
    fs::write(&path, out).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
}

pub fn read_global_profile() -> Vec<String> {
    let path = global_profile_path();
    let Ok(content) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.strip_prefix("- ").unwrap_or(l).to_string())
        .collect()
}

pub fn clear_global_profile() -> Result<(), String> {
    let path = global_profile_path();
    if path.exists() {
        fs::remove_file(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
    }
    Ok(())
}

fn project_key(root: &Path) -> String {
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let s = canon.display().to_string();
    let slug: String = canon
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .take(24)
        .collect();
    let hash = fnv1a_64(s.as_bytes());
    format!("{slug}-{hash:08x}")
}

pub fn project_memory_path(root: &Path) -> PathBuf {
    tapy_home()
        .join("projects")
        .join(format!("{}.md", project_key(root)))
}

pub fn project_summary_path(root: &Path) -> PathBuf {
    tapy_home()
        .join("projects")
        .join(format!("{}.summaries.txt", project_key(root)))
}

pub fn project_history_path(root: &Path) -> PathBuf {
    tapy_home()
        .join("projects")
        .join(format!("{}.history.jsonl", project_key(root)))
}

/// Appends a concise, deduplicated persistent note scoped strictly to `root`.
pub fn remember_note(root: &Path, note: &str) -> Result<PathBuf, String> {
    let clean: String = note
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(180)
        .collect();
    if clean.is_empty() {
        return Err("Memory note cannot be empty".to_string());
    }
    let path = project_memory_path(root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create memory dir {}: {e}", parent.display()))?;
    }

    let existing = read_project_notes(root);
    let low = clean.to_ascii_lowercase();
    if existing.iter().any(|e| e.to_ascii_lowercase() == low) {
        return Ok(path);
    }

    let mut content = fs::read_to_string(&path).unwrap_or_else(|_| {
        format!("# tapy memory for {}\n\n", root.display())
    });
    content.push_str(&format!("- {clean}\n"));
    fs::write(&path, content).map_err(|e| format!("cannot write memory {}: {e}", path.display()))?;
    Ok(path)
}

pub fn read_project_notes(root: &Path) -> Vec<String> {
    let path = project_memory_path(root);
    let Ok(content) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- ").map(String::from))
        .collect()
}

/// Appends a compact 1-line rolling summary (<= 120 chars, NEVER raw chat) for this project.
pub fn append_session_summary(root: &Path, summary: &str) -> Result<(), String> {
    let clean: String = summary
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect();
    if clean.is_empty() {
        return Ok(());
    }
    let path = project_summary_path(root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create summary dir: {e}"))?;
    }
    let mut lines = read_session_summaries(root);
    if lines.last().map(|s| s.eq_ignore_ascii_case(&clean)).unwrap_or(false) {
        return Ok(());
    }
    lines.push(clean);
    if lines.len() > 25 {
        lines = lines.split_off(lines.len() - 25);
    }
    fs::write(&path, format!("{}\n", lines.join("\n")))
        .map_err(|e| format!("cannot write summaries: {e}"))?;
    Ok(())
}

pub fn read_session_summaries(root: &Path) -> Vec<String> {
    let path = project_summary_path(root);
    let Ok(content) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

pub fn append_history(root: &Path, prompt: &str, answer: &str) -> Result<(), String> {
    let path = project_history_path(root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create history dir: {e}"))?;
    }

    let mut entries = read_recent_history(root, 20);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let short_answer: String = answer.chars().take(400).collect();
    entries.push(HistoryEntry {
        timestamp: ts,
        prompt: prompt.chars().take(240).collect(),
        answer: short_answer,
    });

    // Keep rolling window of the 12 most recent turns.
    if entries.len() > 12 {
        let start = entries.len() - 12;
        entries = entries.split_off(start);
    }

    let mut out = String::new();
    for e in &entries {
        out.push_str(&format!(
            "{{\"ts\":{},\"prompt\":\"{}\",\"answer\":\"{}\"}}\n",
            e.timestamp,
            escape_json_str(&e.prompt),
            escape_json_str(&e.answer)
        ));
    }
    fs::write(&path, out).map_err(|e| format!("cannot write history: {e}"))?;
    Ok(())
}

pub fn read_recent_history(root: &Path, limit: usize) -> Vec<HistoryEntry> {
    let path = project_history_path(root);
    let Ok(content) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = parse_json(trimmed) {
            let ts = match v.get("ts") {
                Some(JsonValue::Number(n)) => *n as u64,
                _ => 0,
            };
            let prompt = v.get_str("prompt").unwrap_or("").to_string();
            let answer = v.get_str("answer").unwrap_or("").to_string();
            if !prompt.is_empty() {
                entries.push(HistoryEntry {
                    timestamp: ts,
                    prompt,
                    answer,
                });
            }
        }
    }
    if entries.len() > limit {
        entries.split_off(entries.len() - limit)
    } else {
        entries
    }
}

pub fn clear_project_memory(root: &Path) -> Result<(), String> {
    let mem = project_memory_path(root);
    let hist = project_history_path(root);
    let sum = project_summary_path(root);
    if mem.exists() {
        fs::remove_file(&mem).map_err(|e| format!("cannot remove {}: {e}", mem.display()))?;
    }
    if hist.exists() {
        fs::remove_file(&hist).map_err(|e| format!("cannot remove {}: {e}", hist.display()))?;
    }
    if sum.exists() {
        fs::remove_file(&sum).map_err(|e| format!("cannot remove {}: {e}", sum.display()))?;
    }
    Ok(())
}

pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// Retrieves ONLY the most relevant distilled global profile + project facts + latest 1-line summary
/// within a strict `max_chars` token budget (~160 tokens default). NEVER injects raw chat history.
pub fn format_relevant_memory_for_prompt(root: &Path, query: &str, max_chars: usize) -> String {
    let global = read_global_profile();
    let project = read_project_notes(root);
    let summaries = read_session_summaries(root);
    if global.is_empty() && project.is_empty() && summaries.is_empty() {
        return String::new();
    }

    let q_terms: Vec<String> = query
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() >= 3)
        .collect();

    let score_item = |text: &str, idx: usize, total: usize, is_global: bool| -> usize {
        let low = text.to_ascii_lowercase();
        let mut score = 0usize;
        for term in &q_terms {
            if low.contains(term) {
                score += 6;
            }
        }
        if is_global
            && (low.contains("style")
                || low.contains("prefer")
                || low.contains("tone")
                || low.contains("concise")
                || low.contains("always")
                || low.contains("workspace"))
        {
            score += 3;
        }
        // Small recency bonus (0..2) so newer facts break ties cleanly.
        if total > 0 && idx + 1 >= total.saturating_sub(2) {
            score += 2;
        }
        score
    };

    let rank = |items: &[String], is_global: bool| -> Vec<String> {
        let mut scored: Vec<(usize, usize, &String)> = items
            .iter()
            .enumerate()
            .map(|(i, s)| (score_item(s, i, items.len(), is_global), i, s))
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        scored.into_iter().map(|(_, _, s)| s.clone()).collect()
    };

    let top_global = rank(&global, true);
    let top_project = rank(&project, false);
    let top_summaries = rank(&summaries, false);

    let mut out = String::from("MEMORY (distilled, relevant):\n");
    let mut push_capped = |prefix: &str, item: &str| -> bool {
        let line = format!("{prefix}{item}\n");
        if out.len() + line.len() <= max_chars {
            out.push_str(&line);
            true
        } else {
            false
        }
    };

    for item in top_global.iter().take(4) {
        if !push_capped("- [user] ", item) {
            break;
        }
    }
    for item in top_project.iter().take(4) {
        if !push_capped("- [proj] ", item) {
            break;
        }
    }
    if let Some(latest) = summaries.last() {
        let _ = push_capped("- [last] ", latest);
    }
    for item in top_summaries.iter().take(2) {
        if summaries.last() == Some(item) {
            continue;
        }
        if !push_capped("- [sum] ", item) {
            break;
        }
    }

    if out == "MEMORY (distilled, relevant):\n" {
        String::new()
    } else {
        out
    }
}

/// Formats compact distilled memory (strict <= 640 chars / ~160 tokens, never raw Q&A).
pub fn format_memory_for_prompt(root: &Path) -> String {
    format_relevant_memory_for_prompt(root, "", 640)
}

// ============================================================================
// Fast Cached Workspace Index (`~/.tapy/cache/ws-<hash>.json`)
// ============================================================================

fn workspace_cache_path(ws_root: &Path) -> PathBuf {
    tapy_home()
        .join("cache")
        .join(format!("ws-{}.json", project_key(ws_root)))
}

fn dir_fingerprint(ws_root: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(ws_root) else {
        return 0;
    };
    let mut acc = 0xcbf29ce484222325u64;
    let mut names = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        names.push((name, mtime));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, mtime) in names {
        for b in name.as_bytes() {
            acc ^= *b as u64;
            acc = acc.wrapping_mul(0x100000001b3);
        }
        acc ^= mtime;
        acc = acc.wrapping_mul(0x100000001b3);
    }
    acc
}

pub fn load_cached_workspace(ws_root: &Path) -> Option<WorkspaceScan> {
    let started = std::time::Instant::now();
    let path = workspace_cache_path(ws_root);
    let content = fs::read_to_string(&path).ok()?;
    let json = parse_json(&content).ok()?;

    let expected_fp = dir_fingerprint(ws_root).to_string();
    if json.get_str("fingerprint") != Some(expected_fp.as_str()) {
        return None;
    }

    let arr = json.get("projects")?.as_array()?;
    let mut projects = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item.get_str("name")?.to_string();
        let description = item.get_str("description").unwrap_or("").to_string();
        let search_blob = item.get_str("search_blob").unwrap_or("").to_string();
        let days_ago = match item.get("days_ago") {
            Some(JsonValue::Number(n)) => *n as u64,
            _ => 0,
        };
        let stacks: Vec<String> = item
            .get("stacks")
            .and_then(|s| s.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();

        projects.push(ProjectRecord {
            name,
            stacks,
            description,
            git: None,
            days_ago,
            caches: Vec::new(),
            search_blob,
        });
    }

    Some(WorkspaceScan {
        root: ws_root.to_path_buf(),
        elapsed: started.elapsed(),
        projects,
    })
}

pub fn save_cached_workspace(scan: &WorkspaceScan) {
    let path = workspace_cache_path(&scan.root);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let fp = dir_fingerprint(&scan.root).to_string();

    let proj_vals: Vec<JsonValue> = scan
        .projects
        .iter()
        .map(|p| {
            let mut m = BTreeMap::new();
            m.insert("name".into(), JsonValue::String(p.name.clone()));
            m.insert(
                "stacks".into(),
                JsonValue::Array(
                    p.stacks
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            );
            m.insert("description".into(), JsonValue::String(p.description.clone()));
            m.insert("days_ago".into(), JsonValue::Number(p.days_ago as f64));
            m.insert("search_blob".into(), JsonValue::String(p.search_blob.clone()));
            JsonValue::Object(m)
        })
        .collect();

    let mut root_obj = BTreeMap::new();
    root_obj.insert("fingerprint".into(), JsonValue::String(fp));
    root_obj.insert("projects".into(), JsonValue::Array(proj_vals));
    let _ = fs::write(&path, JsonValue::Object(root_obj).to_json_string());
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_and_loads_config_project_notes_and_history_in_isolated_home() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let fake_home = std::env::temp_dir().join(format!("tapy_mem_home_{nanos}"));
        let fake_proj = std::env::temp_dir().join(format!("tapy_mem_proj_{nanos}"));
        fs::create_dir_all(&fake_proj).unwrap();

        env::set_var("TAPY_HOME", &fake_home);

        record_approved_brain("agy", true).unwrap();
        set_dock_hotkey("opt-space").unwrap();
        let cfg = load_config();
        assert_eq!(cfg.brain.as_deref(), Some("agy"));
        assert_eq!(cfg.dock_hotkey.as_deref(), Some("opt-space"));
        assert!(cfg.approved_brains.contains(&"agy".to_string()));

        remember_global("style: concise bullets").unwrap();
        remember_global("style: concise bullets").unwrap(); // deduped
        assert_eq!(read_global_profile().len(), 1);

        remember_note(&fake_proj, "dev server runs on :5173").unwrap();
        remember_note(&fake_proj, "postgres prod schema is analytics").unwrap();
        let notes = read_project_notes(&fake_proj);
        assert_eq!(notes.len(), 2);

        append_session_summary(&fake_proj, "Fixed Vite dev server introspection").unwrap();
        append_history(&fake_proj, "RAW_PROMPT_SHOULD_NOT_LEAK", "RAW_ANSWER").unwrap();
        let hist = read_recent_history(&fake_proj, 5);
        assert_eq!(hist.len(), 1);

        let prompt_block = format_relevant_memory_for_prompt(&fake_proj, "check postgres analytics", 600);
        assert!(prompt_block.contains("[user] style: concise bullets"));
        assert!(prompt_block.contains("postgres prod schema"));
        assert!(prompt_block.contains("[last] Fixed Vite dev server"));
        assert!(!prompt_block.contains("RAW_PROMPT_SHOULD_NOT_LEAK"));
        assert!(prompt_block.len() <= 600);

        clear_global_profile().unwrap();
        assert!(read_global_profile().is_empty());

        clear_project_memory(&fake_proj).unwrap();
        assert!(read_project_notes(&fake_proj).is_empty());

        env::remove_var("TAPY_HOME");
        let _ = fs::remove_dir_all(&fake_home);
        let _ = fs::remove_dir_all(&fake_proj);
    }
}
