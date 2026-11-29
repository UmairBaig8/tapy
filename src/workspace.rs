use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::json::escape_json_str;
use crate::memory::{load_cached_workspace, save_cached_workspace};
use crate::sniffers::folder::{
    extract_json_string_field, extract_package_scripts, extract_toml_field,
};
use crate::sniffers::git::{inspect_git_repo, GitSummary};

/// Strict allowlist of build/dependency caches that `tapy clean` is permitted to remove.
pub const RECLAIMABLE_CACHES: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    "__pycache__",
];

#[derive(Debug, Clone)]
pub struct CacheBloat {
    /// Relative path from workspace root, e.g. `devbox/node_modules` or `devbox/src-tauri/target`
    pub rel_path: String,
    pub bytes: u64,
    pub project_days_ago: u64,
}

#[derive(Debug, Clone)]
pub struct ProjectRecord {
    pub name: String,
    pub stacks: Vec<String>,
    pub description: String,
    pub git: Option<GitSummary>,
    pub days_ago: u64,
    pub caches: Vec<CacheBloat>,
    pub search_blob: String,
}

#[derive(Debug, Clone)]
pub struct WorkspaceScan {
    pub root: PathBuf,
    pub elapsed: Duration,
    pub projects: Vec<ProjectRecord>,
}

#[derive(Debug, Clone)]
pub struct SearchHit<'a> {
    pub project: &'a ProjectRecord,
    pub score: usize,
    pub reasons: Vec<String>,
}

/// Scans all immediate child directories of `root` in parallel across bounded worker chunks.
pub fn scan_workspace(root: &Path, measure_bloat: bool) -> WorkspaceScan {
    let started = Instant::now();
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                return None;
            }
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                Some(e.path())
            } else {
                None
            }
        })
        .collect();
    dirs.sort();

    let worker_count = thread::available_parallelism()
        .map(|n| n.get().clamp(2, 12))
        .unwrap_or(4);
    let chunk_size = (dirs.len() / worker_count).max(1);

    let mut projects: Vec<ProjectRecord> = thread::scope(|scope| {
        let handles: Vec<_> = dirs
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|dir| inspect_child_project(root, dir, measure_bloat))
                        .collect::<Vec<_>>()
                })
            })
            .collect();

        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .flatten()
            .collect()
    });

    projects.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));

    WorkspaceScan {
        root: root.to_path_buf(),
        elapsed: started.elapsed(),
        projects,
    }
}

/// Fast workspace scan for `tapy find`: uses the mtime-fingerprinted cache in `~/.tapy/cache/`
/// unless `force_fresh` is true (drops repeat searches from ~450ms to < 5ms).
pub fn scan_workspace_cached(root: &Path, force_fresh: bool) -> (WorkspaceScan, bool) {
    if !force_fresh {
        if let Some(cached) = load_cached_workspace(root) {
            return (cached, true);
        }
    }
    let fresh = scan_workspace(root, false);
    save_cached_workspace(&fresh);
    (fresh, false)
}

fn inspect_child_project(ws_root: &Path, dir: &Path, measure_bloat: bool) -> ProjectRecord {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();

    let mut stacks = BTreeSet::new();
    let mut scripts = Vec::new();
    let mut dbs = Vec::new();
    let mut description = String::new();
    let mut search_parts = vec![name.to_ascii_lowercase()];

    let days_ago = dir_age_days(dir);

    // Inspect top-level files + 1 nested level (catches `src-tauri/Cargo.toml`, `backend/pyproject.toml`, etc.)
    let mut scan_dirs = vec![dir.to_path_buf()];
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if !fname.starts_with('.') && !RECLAIMABLE_CACHES.contains(&fname.as_str()) {
                    search_parts.push(fname.to_ascii_lowercase());
                    if fname == "src-tauri" {
                        stacks.insert("Tauri".to_string());
                    }
                    scan_dirs.push(path);
                }
            } else if ft.is_file() {
                search_parts.push(fname.to_ascii_lowercase());
                inspect_project_file(
                    dir,
                    &path,
                    &fname,
                    &mut stacks,
                    &mut scripts,
                    &mut dbs,
                    &mut description,
                    &mut search_parts,
                );
            }
        }
    }

    // Check immediate subdirs (depth 1) for nested manifests / DBs / sketches
    for sub in scan_dirs.into_iter().skip(1).take(16) {
        if let Ok(rd) = fs::read_dir(&sub) {
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                let path = entry.path();
                if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    inspect_project_file(
                        dir,
                        &path,
                        &fname,
                        &mut stacks,
                        &mut scripts,
                        &mut dbs,
                        &mut description,
                        &mut search_parts,
                    );
                }
            }
        }
    }

    // Grab a concise description from README.md or AGENTS.md if manifest didn't provide one
    for doc_name in ["README.md", "readme.md", "AGENTS.md"] {
        let doc = dir.join(doc_name);
        if doc.is_file() {
            if let Ok(text) = fs::read_to_string(&doc) {
                let snippet: String = text.chars().take(1200).collect();
                search_parts.push(snippet.to_ascii_lowercase());
                if description.is_empty() {
                    if let Some(line) = extract_readme_summary(&snippet) {
                        description = line;
                    }
                }
            }
        }
    }

    let git = inspect_git_repo(dir, true);
    if let Some(ref g) = git {
        search_parts.push(g.branch.to_ascii_lowercase());
        if let Some(ref r) = g.remote {
            search_parts.push(r.to_ascii_lowercase());
        }
        if let Some(ref s) = g.last_commit_subject {
            search_parts.push(s.to_ascii_lowercase());
        }
    }

    let caches = if measure_bloat {
        find_and_measure_caches(ws_root, dir, days_ago)
    } else {
        Vec::new()
    };

    let stacks_vec: Vec<String> = stacks.into_iter().collect();
    for st in &stacks_vec {
        search_parts.push(st.to_ascii_lowercase());
    }
    for s in &scripts {
        search_parts.push(s.to_ascii_lowercase());
    }
    for d in &dbs {
        search_parts.push(d.to_ascii_lowercase());
    }

    ProjectRecord {
        name,
        stacks: stacks_vec,
        description,
        git,
        days_ago,
        caches,
        search_blob: search_parts.join(" "),
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_project_file(
    proj_root: &Path,
    path: &Path,
    fname: &str,
    stacks: &mut BTreeSet<String>,
    scripts: &mut Vec<String>,
    dbs: &mut Vec<String>,
    description: &mut String,
    search_parts: &mut Vec<String>,
) {
    let lower = fname.to_ascii_lowercase();
    match lower.as_str() {
        "cargo.toml" => {
            stacks.insert("Rust".to_string());
            if let Ok(raw) = fs::read_to_string(path) {
                if raw.contains("tauri") {
                    stacks.insert("Tauri".to_string());
                }
                search_parts.push(raw.chars().take(1200).collect::<String>().to_ascii_lowercase());
            }
            if description.is_empty() {
                if let Some(desc) = extract_toml_field(path, "description") {
                    *description = desc;
                }
            }
        }
        "package.json" => {
            stacks.insert("Node".to_string());
            if let Ok(raw) = fs::read_to_string(path) {
                if raw.contains("react") {
                    stacks.insert("React".to_string());
                }
                if raw.contains("next") {
                    stacks.insert("Next.js".to_string());
                }
                if raw.contains("@tauri-apps") {
                    stacks.insert("Tauri".to_string());
                }
                search_parts.push(raw.chars().take(1500).collect::<String>().to_ascii_lowercase());
            }
            if scripts.is_empty() {
                *scripts = extract_package_scripts(path);
            }
            if description.is_empty() {
                if let Some(desc) = extract_json_string_field(path, "description") {
                    *description = desc;
                }
            }
        }
        "pyproject.toml" | "requirements.txt" => {
            stacks.insert("Python".to_string());
            if let Ok(raw) = fs::read_to_string(path) {
                search_parts.push(raw.chars().take(1000).collect::<String>().to_ascii_lowercase());
            }
        }
        "go.mod" => {
            stacks.insert("Go".to_string());
        }
        "dockerfile" | "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" => {
            stacks.insert("Docker".to_string());
        }
        "platformio.ini" | "sketch.yaml" => {
            stacks.insert("Arduino".to_string());
        }
        _ => {
            if lower.ends_with(".ino") {
                stacks.insert("Arduino".to_string());
            } else if lower.ends_with(".db")
                || lower.ends_with(".sqlite")
                || lower.ends_with(".sqlite3")
            {
                stacks.insert("SQLite".to_string());
                let rel = path
                    .strip_prefix(proj_root)
                    .unwrap_or(path)
                    .display()
                    .to_string();
                dbs.push(rel);
            } else if (lower.contains("openapi") || lower.contains("swagger"))
                && (lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml"))
            {
                stacks.insert("OpenAPI".to_string());
            }
        }
    }
}

fn extract_readme_summary(text: &str) -> Option<String> {
    for raw_line in text.lines().take(25) {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("![")
            || line.starts_with("[![")
            || line.starts_with("---")
            || line.starts_with("```")
        {
            continue;
        }
        let cleaned = line.trim_start_matches('>').trim();
        if cleaned.len() >= 12 {
            let short: String = cleaned.chars().take(110).collect();
            return Some(short);
        }
    }
    None
}

fn dir_age_days(dir: &Path) -> u64 {
    let Ok(meta) = fs::metadata(dir) else {
        return 0;
    };
    let Ok(modified) = meta.modified() else {
        return 0;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

fn find_and_measure_caches(
    ws_root: &Path,
    proj_dir: &Path,
    project_days_ago: u64,
) -> Vec<CacheBloat> {
    let mut found = Vec::new();
    collect_caches_depth(
        ws_root,
        proj_dir,
        project_days_ago,
        0,
        2,
        &mut found,
    );
    found
}

fn collect_caches_depth(
    ws_root: &Path,
    dir: &Path,
    project_days_ago: u64,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<CacheBloat>,
) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        if RECLAIMABLE_CACHES.contains(&name.as_str()) {
            let bytes = dir_size_bytes(&path);
            if bytes > 0 {
                let rel_path = path
                    .strip_prefix(ws_root)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                out.push(CacheBloat {
                    rel_path,
                    bytes,
                    project_days_ago,
                });
            }
        } else if depth < max_depth && !name.starts_with('.') {
            collect_caches_depth(
                ws_root,
                &path,
                project_days_ago,
                depth + 1,
                max_depth,
                out,
            );
        }
    }
}

fn dir_size_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_file() {
                if let Ok(m) = entry.metadata() {
                    total = total.saturating_add(m.len());
                }
            } else if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    total
}

/// Multi-term scored search across all scanned workspace projects.
pub fn search_workspace<'a>(scan: &'a WorkspaceScan, query: &str) -> Vec<SearchHit<'a>> {
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if terms.is_empty() {
        return Vec::new();
    }

    let mut hits = Vec::new();
    for proj in &scan.projects {
        let mut score = 0usize;
        let mut reasons = Vec::new();
        let name_low = proj.name.to_ascii_lowercase();
        let desc_low = proj.description.to_ascii_lowercase();
        let stacks_low: Vec<String> = proj.stacks.iter().map(|s| s.to_ascii_lowercase()).collect();

        for term in &terms {
            let mut matched = false;
            if name_low == *term {
                score += 10;
                reasons.push(format!("name={term}"));
                matched = true;
            } else if name_low.contains(term) {
                score += 6;
                reasons.push(format!("name~{term}"));
                matched = true;
            }
            if stacks_low.iter().any(|s| s.contains(term)) {
                score += 5;
                reasons.push(format!("stack:{term}"));
                matched = true;
            }
            if desc_low.contains(term) {
                score += 3;
                reasons.push(format!("summary~{term}"));
                matched = true;
            }
            if !matched && proj.search_blob.contains(term) {
                score += 2;
                reasons.push(format!("manifest/readme~{term}"));
            }
        }

        if score > 0 {
            hits.push(SearchHit {
                project: proj,
                score,
                reasons,
            });
        }
    }

    hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.project.name.cmp(&b.project.name)));
    hits
}

/// Strictly safe deletion of an allowlisted build/dependency cache folder inside `ws_root`.
pub fn clean_cache_dir(ws_root: &Path, rel_cache_path: &str) -> Result<u64, String> {
    let root_canon = ws_root
        .canonicalize()
        .map_err(|e| format!("Invalid workspace root: {e}"))?;
    let raw_target = ws_root.join(rel_cache_path.trim());

    let meta = fs::symlink_metadata(&raw_target)
        .map_err(|e| format!("Cache path '{}' not found: {e}", rel_cache_path))?;
    if meta.file_type().is_symlink() {
        return Err("Refusing to delete a symlink.".to_string());
    }
    if !meta.is_dir() {
        return Err(format!("'{}' is not a directory.", rel_cache_path));
    }

    let canon = raw_target
        .canonicalize()
        .map_err(|e| format!("Cannot resolve '{}': {e}", rel_cache_path))?;
    if !canon.starts_with(&root_canon) || canon == root_canon {
        return Err(format!(
            "Blocked: '{}' escapes workspace root.",
            rel_cache_path
        ));
    }

    let leaf = canon
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !RECLAIMABLE_CACHES.contains(&leaf) {
        return Err(format!(
            "Safety block: '{}' is not an allowlisted cache directory ({}).",
            leaf,
            RECLAIMABLE_CACHES.join(", ")
        ));
    }

    let bytes = dir_size_bytes(&canon);
    fs::remove_dir_all(&canon)
        .map_err(|e| format!("Failed removing {}: {e}", canon.display()))?;
    Ok(bytes)
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_radar_text(scan: &WorkspaceScan, dirty_only: bool) -> String {
    let mut out = String::new();
    let total = scan.projects.len();
    let git_repos: Vec<&ProjectRecord> = scan.projects.iter().filter(|p| p.git.is_some()).collect();
    let dirty: Vec<&ProjectRecord> = git_repos
        .iter()
        .copied()
        .filter(|p| {
            let g = p.git.as_ref().unwrap();
            g.dirty_count > 0 || g.ahead > 0
        })
        .collect();
    let untracked: Vec<&ProjectRecord> = scan.projects.iter().filter(|p| p.git.is_none()).collect();

    out.push_str(&format!(
        "tapy radar · {} · {} projects ({} git, {} dirty/unpushed, {} no-git) in {:.1}ms\n\n",
        scan.root.display(),
        total,
        git_repos.len(),
        dirty.len(),
        untracked.len(),
        scan.elapsed.as_secs_f64() * 1000.0
    ));

    if !dirty.is_empty() {
        out.push_str("DIRTY / UNPUSHED GIT REPOS:\n");
        for p in &dirty {
            let g = p.git.as_ref().unwrap();
            let mut flags = Vec::new();
            if g.dirty_count > 0 {
                flags.push(format!("{} dirty", g.dirty_count));
            }
            if g.ahead > 0 {
                flags.push(format!("↑{} unpushed", g.ahead));
            }
            if g.behind > 0 {
                flags.push(format!("↓{} behind", g.behind));
            }
            let stack = if p.stacks.is_empty() {
                "-".to_string()
            } else {
                p.stacks.join("/")
            };
            out.push_str(&format!(
                "  * {:<24} [{}] ({}) · {}\n",
                p.name,
                g.branch,
                flags.join(", "),
                stack
            ));
        }
        out.push('\n');
    }

    if dirty_only {
        if dirty.is_empty() {
            out.push_str("All Git repositories are clean and pushed.\n");
        }
        return out;
    }

    let clean_git: Vec<&ProjectRecord> = git_repos
        .iter()
        .copied()
        .filter(|p| {
            let g = p.git.as_ref().unwrap();
            g.dirty_count == 0 && g.ahead == 0
        })
        .collect();

    if !clean_git.is_empty() {
        out.push_str("CLEAN GIT REPOS:\n");
        for p in &clean_git {
            let g = p.git.as_ref().unwrap();
            let stack = if p.stacks.is_empty() {
                "-".to_string()
            } else {
                p.stacks.join("/")
            };
            let age = g.last_commit_age.as_deref().unwrap_or("?");
            out.push_str(&format!(
                "  ✓ {:<24} [{}] · {:<18} · last: {}\n",
                p.name, g.branch, stack, age
            ));
        }
        out.push('\n');
    }

    if !untracked.is_empty() {
        out.push_str(&format!("LOCAL FOLDERS (NO .git — {}):\n", untracked.len()));
        for p in &untracked {
            let stack = if p.stacks.is_empty() {
                "folder".to_string()
            } else {
                p.stacks.join("/")
            };
            out.push_str(&format!(
                "  · {:<24} {:<20} ({}d ago)\n",
                p.name, stack, p.days_ago
            ));
        }
    }

    out
}

pub fn format_radar_json(scan: &WorkspaceScan) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"root\": \"{}\",\n",
        escape_json_str(&scan.root.display().to_string())
    ));
    out.push_str(&format!(
        "  \"elapsed_ms\": {:.2},\n",
        scan.elapsed.as_secs_f64() * 1000.0
    ));
    out.push_str("  \"projects\": [\n");
    for (idx, p) in scan.projects.iter().enumerate() {
        let comma = if idx + 1 == scan.projects.len() { "" } else { "," };
        let stacks_json: Vec<String> = p
            .stacks
            .iter()
            .map(|s| format!("\"{}\"", escape_json_str(s)))
            .collect();
        let git_json = match &p.git {
            Some(g) => format!(
                "{{\"branch\": \"{}\", \"dirty\": {}, \"ahead\": {}, \"behind\": {}}}",
                escape_json_str(&g.branch),
                g.dirty_count,
                g.ahead,
                g.behind
            ),
            None => "null".to_string(),
        };
        out.push_str(&format!(
            "    {{\"name\": \"{}\", \"stacks\": [{}], \"days_ago\": {}, \"description\": \"{}\", \"git\": {}}}{}\n",
            escape_json_str(&p.name),
            stacks_json.join(", "),
            p.days_ago,
            escape_json_str(&p.description),
            git_json,
            comma
        ));
    }
    out.push_str("  ]\n}");
    out
}

pub fn format_bloat_text(scan: &WorkspaceScan, top_n: usize) -> String {
    let mut caches: Vec<&CacheBloat> = scan
        .projects
        .iter()
        .flat_map(|p| p.caches.iter())
        .collect();
    caches.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let total_bytes: u64 = caches.iter().map(|c| c.bytes).sum();
    let mut out = format!(
        "tapy bloat · {} · {} cache folder(s) · {} total reclaimable (scanned in {:.1}ms)\n\n",
        scan.root.display(),
        caches.len(),
        format_bytes(total_bytes),
        scan.elapsed.as_secs_f64() * 1000.0
    );

    if caches.is_empty() {
        out.push_str("No heavy build/dependency caches detected.\n");
        return out;
    }

    for item in caches.iter().take(top_n) {
        out.push_str(&format!(
            "  {:>9}  {:<42} ({}d ago)\n",
            format_bytes(item.bytes),
            item.rel_path,
            item.project_days_ago
        ));
    }
    if caches.len() > top_n {
        out.push_str(&format!(
            "  ... and {} more cache folder(s)\n",
            caches.len() - top_n
        ));
    }
    out.push_str("\nSafe cleanup example (requires CONFIRM):\n");
    if let Some(biggest) = caches.first() {
        out.push_str(&format!(
            "  tapy clean \"{}\" --dir \"{}\"\n",
            biggest.rel_path,
            scan.root.display()
        ));
    }
    out
}

pub fn format_search_text(scan: &WorkspaceScan, query: &str, hits: &[SearchHit<'_>]) -> String {
    let mut out = format!(
        "tapy find \"{}\" · searched {} projects in {:.1}ms · {} match(es)\n\n",
        query,
        scan.projects.len(),
        scan.elapsed.as_secs_f64() * 1000.0,
        hits.len()
    );
    if hits.is_empty() {
        out.push_str("No matching projects found.\n");
        return out;
    }
    for hit in hits.iter().take(15) {
        let p = hit.project;
        let stacks = if p.stacks.is_empty() {
            "-".to_string()
        } else {
            p.stacks.join("/")
        };
        out.push_str(&format!(
            "  [score:{:>2}] {:<24} ({}) — {}\n",
            hit.score,
            p.name,
            stacks,
            hit.reasons.join(", ")
        ));
        if !p.description.is_empty() {
            out.push_str(&format!("             {}\n", p.description));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn make_temp_ws(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("tapy_ws_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scans_searches_measures_and_safely_cleans_only_allowlisted_caches() {
        let ws = make_temp_ws("full");
        let proj = ws.join("alpha");
        fs::create_dir_all(proj.join("node_modules")).unwrap();
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::write(
            proj.join("package.json"),
            r#"{"name":"alpha","description":"Tauri desktop app with sqlite","dependencies":{"@tauri-apps/api":"2.0"}}"#,
        )
        .unwrap();
        fs::write(proj.join("node_modules").join("blob.bin"), vec![1u8; 4096]).unwrap();
        fs::write(proj.join("src").join("index.ts"), b"export const ok = true;").unwrap();

        let scan = scan_workspace(&ws, true);
        assert_eq!(scan.projects.len(), 1);
        assert!(scan.projects[0].stacks.iter().any(|s| s == "Tauri"));

        let hits = search_workspace(&scan, "tauri sqlite");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].project.name, "alpha");

        // Refuse deleting non-cache source dir!
        assert!(clean_cache_dir(&ws, "alpha/src").is_err());
        assert!(proj.join("src").exists());

        // Allow deleting allowlisted cache dir!
        let freed = clean_cache_dir(&ws, "alpha/node_modules").expect("should clean node_modules");
        assert!(freed >= 4096);
        assert!(!proj.join("node_modules").exists());

        let _ = fs::remove_dir_all(&ws);
    }
}
