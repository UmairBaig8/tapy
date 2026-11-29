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
    pub model: Option<String>,
    pub approved_brains: Vec<String>,
    pub auto_approve_mutate: bool,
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
    fs::write(&path, out).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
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
    }
    if !cfg.approved_brains.iter().any(|b| b == brain_id) {
        cfg.approved_brains.push(brain_id.to_string());
    }
    save_config(&cfg)
}

// ============================================================================
// Per-Project Memory (`~/.tapy/projects/<slug>-<hash>.md` & `.history.jsonl`)
// ============================================================================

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

pub fn project_history_path(root: &Path) -> PathBuf {
    tapy_home()
        .join("projects")
        .join(format!("{}.history.jsonl", project_key(root)))
}

/// Appends a concise persistent note scoped strictly to `root`.
pub fn remember_note(root: &Path, note: &str) -> Result<PathBuf, String> {
    let clean = note.trim();
    if clean.is_empty() {
        return Err("Memory note cannot be empty".to_string());
    }
    let path = project_memory_path(root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create memory dir {}: {e}", parent.display()))?;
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
    if mem.exists() {
        fs::remove_file(&mem).map_err(|e| format!("cannot remove {}: {e}", mem.display()))?;
    }
    if hist.exists() {
        fs::remove_file(&hist).map_err(|e| format!("cannot remove {}: {e}", hist.display()))?;
    }
    Ok(())
}

/// Formats compact per-project memory + last 3 turns for injection into the LLM prompt.
pub fn format_memory_for_prompt(root: &Path) -> String {
    let notes = read_project_notes(root);
    let history = read_recent_history(root, 3);
    if notes.is_empty() && history.is_empty() {
        return String::new();
    }

    let mut out = String::from("PROJECT MEMORY (scoped to this root):\n");
    if !notes.is_empty() {
        out.push_str("Saved notes:\n");
        for n in &notes {
            out.push_str(&format!("- {n}\n"));
        }
    }
    if !history.is_empty() {
        out.push_str("Recent prior turns:\n");
        for h in &history {
            out.push_str(&format!("  User: {}\n  Tapy: {}\n", h.prompt, h.answer));
        }
    }
    out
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
        let cfg = load_config();
        assert_eq!(cfg.brain.as_deref(), Some("agy"));
        assert!(cfg.approved_brains.contains(&"agy".to_string()));

        remember_note(&fake_proj, "dev server runs on :5173").unwrap();
        let notes = read_project_notes(&fake_proj);
        assert_eq!(notes, vec!["dev server runs on :5173"]);

        append_history(&fake_proj, "what port?", "port 5173").unwrap();
        let hist = read_recent_history(&fake_proj, 5);
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].prompt, "what port?");

        let prompt_block = format_memory_for_prompt(&fake_proj);
        assert!(prompt_block.contains(":5173"));

        clear_project_memory(&fake_proj).unwrap();
        assert!(read_project_notes(&fake_proj).is_empty());

        env::remove_var("TAPY_HOME");
        let _ = fs::remove_dir_all(&fake_home);
        let _ = fs::remove_dir_all(&fake_proj);
    }
}
