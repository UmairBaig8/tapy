use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::drivers::truncate;
use crate::memory::tapy_home;
use crate::spinner::Spinner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogKind {
    Agent,
    Skill,
    Command,
}

impl CatalogKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CatalogKind::Agent => "agent",
            CatalogKind::Skill => "skill",
            CatalogKind::Command => "command",
        }
    }
}

/// A specialist Agent, Skill, or Command loaded dynamically from GitHub catalogs (`~/.tapy/catalog/`)
/// or local skill directories (`~/.agents/skills`, `~/.gemini/skills`) — zero bundled third-party code.
#[derive(Debug, Clone)]
pub struct CatalogItem {
    pub name: String,
    pub kind: CatalogKind,
    pub description: String,
    pub source_repo: String,
    pub plugin: Option<String>,
    pub path: PathBuf,
}

pub fn catalog_dir() -> PathBuf {
    tapy_home().join("catalog")
}

/// Shallow-clones a GitHub repo (e.g. `wshobson/agents` or full HTTPS URL) into `~/.tapy/catalog/<slug>`.
pub fn add_catalog_repo(repo_spec: &str) -> Result<(PathBuf, usize), String> {
    let (url, slug) = normalize_repo_spec(repo_spec)?;
    let root = catalog_dir();
    fs::create_dir_all(&root)
        .map_err(|e| format!("cannot create catalog dir {}: {e}", root.display()))?;
    let dest = root.join(&slug);

    if dest.exists() {
        let spinner = Spinner::start(format!("updating catalog '{slug}' from git…"));
        let out = Command::new("git")
            .args(["-C"])
            .arg(&dest)
            .args(["pull", "--ff-only"])
            .output();
        spinner.stop();
        let out = out.map_err(|e| format!("failed running git pull: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("git pull failed for {slug}: {err}"));
        }
    } else {
        let spinner = Spinner::start(format!("cloning '{url}' (shallow --depth 1)…"));
        let out = Command::new("git")
            .args(["clone", "--depth", "1", &url])
            .arg(&dest)
            .output();
        spinner.stop();
        let out = out.map_err(|e| format!("failed running git clone: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("git clone failed for {url}: {err}"));
        }
    }

    let items = scan_repo_items(&dest, &slug);
    Ok((dest, items.len()))
}

pub fn update_all_catalogs() -> Result<Vec<(String, Result<usize, String>)>, String> {
    let root = catalog_dir();
    let Ok(rd) = fs::read_dir(&root) else {
        return Ok(Vec::new());
    };
    let mut results = Vec::new();
    for entry in rd.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let slug = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        if !path.join(".git").exists() {
            continue;
        }
        let out = Command::new("git")
            .arg("-C")
            .arg(&path)
            .args(["pull", "--ff-only"])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let count = scan_repo_items(&path, &slug).len();
                results.push((slug, Ok(count)));
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                results.push((slug, Err(err)));
            }
            Err(e) => results.push((slug, Err(e.to_string()))),
        }
    }
    Ok(results)
}

pub fn remove_catalog_repo(slug: &str) -> Result<(), String> {
    let clean = slug.trim().replace('/', "-");
    let dest = catalog_dir().join(&clean);
    if !dest.exists() {
        return Err(format!("Catalog '{clean}' not found in {}", catalog_dir().display()));
    }
    fs::remove_dir_all(&dest).map_err(|e| format!("failed removing {}: {e}", dest.display()))
}

/// Discovers all runtime agents, skills, and commands across `~/.tapy/catalog/*`
/// plus already-installed local skills (`~/.agents/skills`, `~/.gemini/skills`).
pub fn list_all_items() -> Vec<CatalogItem> {
    let mut items = Vec::new();

    // 1. Git catalogs downloaded into `~/.tapy/catalog/`
    if let Ok(rd) = fs::read_dir(catalog_dir()) {
        let mut dirs: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|e| e.path())
            .collect();
        dirs.sort();
        for dir in dirs {
            let slug = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("catalog")
                .to_string();
            items.extend(scan_repo_items(&dir, &slug));
        }
    }

    // 2. Local already-installed skill folders (`~/.agents/skills`, `~/.gemini/skills`)
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        for (rel, label) in [
            (".agents/skills", "local:agents"),
            (".gemini/skills", "local:gemini"),
        ] {
            let dir = home.join(rel);
            if dir.is_dir() {
                scan_skills_folder(&dir, label, None, &mut items);
            }
        }
    }

    items.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.source_repo.cmp(&b.source_repo)));
    items
}

/// Finds an exact or best fuzzy match for `--agent <name>` or `--skill <name>`.
pub fn resolve_item(query: &str, preferred_kind: Option<CatalogKind>) -> Result<CatalogItem, String> {
    let items = list_all_items();
    let q = query.trim().to_ascii_lowercase();

    let matches_kind = |it: &CatalogItem| {
        preferred_kind
            .map(|k| it.kind == k)
            .unwrap_or(true)
    };

    // 1. Exact name + preferred kind
    if let Some(it) = items
        .iter()
        .find(|i| matches_kind(i) && i.name.to_ascii_lowercase() == q)
    {
        return Ok(it.clone());
    }
    // 2. Exact name any kind
    if let Some(it) = items.iter().find(|i| i.name.to_ascii_lowercase() == q) {
        return Ok(it.clone());
    }
    // 3. Substring match on name or plugin
    if let Some(it) = items.iter().find(|i| {
        matches_kind(i)
            && (i.name.to_ascii_lowercase().contains(&q)
                || i.plugin
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&q))
    }) {
        return Ok(it.clone());
    }

    Err(format!(
        "No agent/skill matching '{query}'. Add a Git catalog first (e.g. `tapy hub add wshobson/agents`) or run `tapy hub list`."
    ))
}

/// Loads the prompt/instructions body of an agent or skill (bounded cleanly so it never explodes context).
pub fn load_item_prompt(item: &CatalogItem) -> Result<String, String> {
    let raw = fs::read_to_string(&item.path)
        .map_err(|e| format!("failed reading {}: {e}", item.path.display()))?;
    let body = strip_frontmatter(&raw);
    Ok(format!(
        "ACTIVE {} PERSONA/SKILL: {} (source: {})\n{}\n",
        item.kind.as_str().to_ascii_uppercase(),
        item.name,
        item.source_repo,
        truncate(body.trim(), 5500)
    ))
}

/// Searches catalog items by keywords (matches name, plugin, description, source).
pub fn search_items<'a>(items: &'a [CatalogItem], query: &str) -> Vec<&'a CatalogItem> {
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if terms.is_empty() {
        return items.iter().collect();
    }

    let mut scored: Vec<(usize, &CatalogItem)> = Vec::new();
    for it in items {
        let name_l = it.name.to_ascii_lowercase();
        let desc_l = it.description.to_ascii_lowercase();
        let plug_l = it
            .plugin
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut score = 0usize;
        for t in &terms {
            if name_l == *t {
                score += 10;
            } else if name_l.contains(t) {
                score += 6;
            }
            if plug_l.contains(t) {
                score += 4;
            }
            if desc_l.contains(t) {
                score += 2;
            }
        }
        if score > 0 {
            scored.push((score, it));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
    scored.into_iter().map(|(_, it)| it).collect()
}

/// Scans `wshobson/agents` plugin layouts (`plugins/*/agents`, `plugins/*/skills`, `plugins/*/commands`),
/// standard layouts (`agents/`, `skills/`, `.agents/skills/`, `.claude/skills/`, `commands/`),
/// nested skill groups (`skills/<group>/<skill>/SKILL.md`), top-level `<skill>/SKILL.md`,
/// and single-skill repos (`SKILL.md` or `CLAUDE.md` at repo root).
pub fn scan_repo_items(repo_root: &Path, source_label: &str) -> Vec<CatalogItem> {
    let mut items = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();

    // 1. `plugins/<plugin>/{agents,skills,commands}` (wshobson/agents & Claude plugin marketplace format)
    let plugins_dir = repo_root.join("plugins");
    if let Ok(rd) = fs::read_dir(&plugins_dir) {
        for entry in rd.flatten() {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let plugin_name = entry.file_name().to_string_lossy().to_string();
            let p_path = entry.path();
            scan_md_folder(
                &p_path.join("agents"),
                CatalogKind::Agent,
                source_label,
                Some(&plugin_name),
                &mut items,
            );
            scan_skills_folder(
                &p_path.join("skills"),
                source_label,
                Some(&plugin_name),
                &mut items,
            );
            scan_md_folder(
                &p_path.join("commands"),
                CatalogKind::Command,
                source_label,
                Some(&plugin_name),
                &mut items,
            );
        }
    }

    // 2. Top-level & `.claude/` / `.agents/` standard layouts
    for rel in ["agents", ".claude/agents", "categories"] {
        scan_md_folder_recursive(
            &repo_root.join(rel),
            CatalogKind::Agent,
            source_label,
            None,
            &mut items,
            2,
        );
    }
    for rel in ["skills", ".agents/skills", ".claude/skills"] {
        scan_skills_folder(&repo_root.join(rel), source_label, None, &mut items);
    }
    for rel in ["commands", ".claude/commands"] {
        scan_md_folder(
            &repo_root.join(rel),
            CatalogKind::Command,
            source_label,
            None,
            &mut items,
        );
    }

    // 3. Top-level `<skill-name>/SKILL.md` directories (e.g. anthropics/skills, mattpocock/skills)
    scan_skills_folder(repo_root, source_label, None, &mut items);

    // 4. Single-skill repo with root `SKILL.md` (e.g. blader/humanizer, Nutlope/hallmark)
    let root_skill = repo_root.join("SKILL.md");
    if root_skill.is_file() {
        let fallback = source_label
            .rsplit('-')
            .next()
            .unwrap_or(source_label)
            .to_string();
        let (name, desc) = parse_md_metadata(&root_skill, &fallback);
        items.push(CatalogItem {
            name,
            kind: CatalogKind::Skill,
            description: desc,
            source_repo: source_label.to_string(),
            plugin: None,
            path: root_skill,
        });
    } else if items.is_empty() {
        // Fallback for single-file behavioral repos (e.g. CLAUDE.md at root)
        let root_claude = repo_root.join("CLAUDE.md");
        if root_claude.is_file() {
            let fallback = source_label.to_string();
            let (name, desc) = parse_md_metadata(&root_claude, &fallback);
            items.push(CatalogItem {
                name,
                kind: CatalogKind::Skill,
                description: desc,
                source_repo: source_label.to_string(),
                plugin: None,
                path: root_claude,
            });
        }
    }

    // Deduplicate by canonical/raw path
    items.retain(|it| seen_paths.insert(it.path.clone()));
    items
}

fn scan_md_folder_recursive(
    dir: &Path,
    kind: CatalogKind,
    source_repo: &str,
    plugin: Option<&str>,
    out: &mut Vec<CatalogItem>,
    max_depth: usize,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() && max_depth > 1 {
            let sub = entry.file_name().to_string_lossy().to_string();
            if sub.starts_with('.') {
                continue;
            }
            scan_md_folder_recursive(&path, kind, source_repo, plugin.or(Some(&sub)), out, max_depth - 1);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.ends_with(".md") || fname.eq_ignore_ascii_case("README.md") {
            continue;
        }
        let fallback_name = fname.trim_end_matches(".md").to_string();
        let (name, desc) = parse_md_metadata(&path, &fallback_name);
        out.push(CatalogItem {
            name,
            kind,
            description: desc,
            source_repo: source_repo.to_string(),
            plugin: plugin.map(String::from),
            path,
        });
    }
}

fn scan_md_folder(
    dir: &Path,
    kind: CatalogKind,
    source_repo: &str,
    plugin: Option<&str>,
    out: &mut Vec<CatalogItem>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.ends_with(".md") || fname.eq_ignore_ascii_case("README.md") {
            continue;
        }
        let fallback_name = fname.trim_end_matches(".md").to_string();
        let (name, desc) = parse_md_metadata(&path, &fallback_name);
        out.push(CatalogItem {
            name,
            kind,
            description: desc,
            source_repo: source_repo.to_string(),
            plugin: plugin.map(String::from),
            path,
        });
    }
}

fn scan_skills_folder(
    dir: &Path,
    source_repo: &str,
    plugin: Option<&str>,
    out: &mut Vec<CatalogItem>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let folder_name = entry.file_name().to_string_lossy().to_string();
        if folder_name == ".git" || folder_name == "node_modules" || folder_name == "target" {
            continue;
        }
        let sub_path = entry.path();
        let skill_md = sub_path.join("SKILL.md");
        if skill_md.is_file() {
            let (name, desc) = parse_md_metadata(&skill_md, &folder_name);
            out.push(CatalogItem {
                name,
                kind: CatalogKind::Skill,
                description: desc,
                source_repo: source_repo.to_string(),
                plugin: plugin.map(String::from),
                path: skill_md,
            });
            continue;
        }
        // Support 1-level nested skill categories (e.g. openai/skills `skills/.curated/<name>/SKILL.md`)
        if let Ok(sub_rd) = fs::read_dir(&sub_path) {
            for child in sub_rd.flatten() {
                if !child.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    continue;
                }
                let nested_md = child.path().join("SKILL.md");
                if !nested_md.is_file() {
                    continue;
                }
                let fallback = child.file_name().to_string_lossy().to_string();
                let (name, desc) = parse_md_metadata(&nested_md, &fallback);
                out.push(CatalogItem {
                    name,
                    kind: CatalogKind::Skill,
                    description: desc,
                    source_repo: source_repo.to_string(),
                    plugin: plugin.map(String::from).or_else(|| Some(folder_name.clone())),
                    path: nested_md,
                });
            }
        }
    }
}

pub fn normalize_repo_spec(spec: &str) -> Result<(String, String), String> {
    let trimmed = spec.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("Repository URL or owner/repo cannot be empty".into());
    }
    let url = if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("git@")
    {
        trimmed.to_string()
    } else if trimmed.split('/').count() == 2 {
        format!("https://github.com/{trimmed}.git")
    } else {
        return Err(format!(
            "Expected GitHub `owner/repo` or full Git URL (got '{trimmed}')"
        ));
    };

    // Derive a clean filesystem slug from the last two path segments.
    let no_git = url.trim_end_matches(".git");
    let parts: Vec<&str> = no_git
        .split(['/', ':'])
        .filter(|s| !s.is_empty())
        .collect();
    let slug = if parts.len() >= 2 {
        format!("{}-{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        parts.last().copied().unwrap_or("catalog").to_string()
    };
    let clean_slug: String = slug
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();

    Ok((url, clean_slug))
}

fn parse_md_metadata(path: &Path, fallback_name: &str) -> (String, String) {
    let Ok(content) = fs::read_to_string(path) else {
        return (fallback_name.to_string(), String::new());
    };
    let mut name = fallback_name.to_string();
    let mut desc = String::new();

    if let Some(rest) = content.strip_prefix("---") {
        if let Some(end) = rest.find("\n---") {
            let fm = &rest[..end];
            let mut in_desc_block = false;
            let mut block_parts: Vec<&str> = Vec::new();
            for line in fm.lines() {
                if in_desc_block {
                    if line.starts_with(' ') || line.starts_with('\t') {
                        let t = line.trim();
                        if !t.is_empty() {
                            block_parts.push(t);
                        }
                        continue;
                    } else {
                        in_desc_block = false;
                        if !block_parts.is_empty() {
                            desc = truncate(&block_parts.join(" "), 110);
                        }
                    }
                }
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    let val = v.trim().trim_matches('"').trim_matches('\'');
                    if key == "name" && !val.is_empty() {
                        name = val.to_string();
                    } else if key == "description" {
                        if matches!(val, "" | "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                            in_desc_block = true;
                            block_parts.clear();
                        } else {
                            desc = truncate(val, 110);
                        }
                    }
                }
            }
            if in_desc_block && !block_parts.is_empty() {
                desc = truncate(&block_parts.join(" "), 110);
            }
        }
    }

    if desc.is_empty() {
        let body = strip_frontmatter(&content);
        for line in body.lines().take(15) {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') && !t.starts_with("```") {
                desc = truncate(t, 110);
                break;
            }
        }
    }

    (name, desc)
}

fn strip_frontmatter(content: &str) -> &str {
    if let Some(rest) = content.strip_prefix("---") {
        if let Some(end) = rest.find("\n---") {
            let after = &rest[end + 4..];
            return after.trim_start_matches(['\r', '\n']);
        }
    }
    content
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn normalizes_github_shorthand_and_scans_wshobson_plugin_layout() {
        let (url, slug) = normalize_repo_spec("wshobson/agents").unwrap();
        assert_eq!(url, "https://github.com/wshobson/agents.git");
        assert_eq!(slug, "wshobson-agents");

        let (url2, slug2) = normalize_repo_spec("https://github.com/wshobson/agents").unwrap();
        assert_eq!(url2, "https://github.com/wshobson/agents");
        assert_eq!(slug2, "wshobson-agents");

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let repo = std::env::temp_dir().join(format!("tapy_cat_test_{nanos}"));
        let agents_dir = repo.join("plugins/rust-dev/agents");
        let skill_dir = repo.join("plugins/rust-dev/skills/async-rust");
        fs::create_dir_all(&agents_dir).unwrap();
        fs::create_dir_all(&skill_dir).unwrap();

        fs::write(
            agents_dir.join("rust-pro.md"),
            "---\nname: rust-pro\ndescription: Expert Rust systems engineer\n---\nAlways check lifetimes.\n",
        )
        .unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: async-rust\ndescription: Tokio and async patterns\n---\nAvoid blocking the executor.\n",
        )
        .unwrap();

        let items = scan_repo_items(&repo, "wshobson-agents");
        assert_eq!(items.len(), 2);
        assert!(items
            .iter()
            .any(|i| i.name == "rust-pro" && i.kind == CatalogKind::Agent));
        assert!(items
            .iter()
            .any(|i| i.name == "async-rust" && i.kind == CatalogKind::Skill));

        let hits = search_items(&items, "tokio");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "async-rust");

        let _ = fs::remove_dir_all(&repo);
    }
}
