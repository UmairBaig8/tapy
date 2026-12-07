use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::audit::sha256_hex;
use crate::drivers::custom::{custom_drivers_dir, parse_custom_driver_toml};
use crate::json::{parse_json, JsonValue};
use crate::memory::tapy_home;

const DEFAULT_REGISTRY_BASE: &str =
    "https://raw.githubusercontent.com/UmairBaig8/tapy/main/registry";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrySource {
    Remote(String),
    Local(PathBuf),
}

impl RegistrySource {
    pub fn label(&self) -> String {
        match self {
            RegistrySource::Remote(url) => url.clone(),
            RegistrySource::Local(p) => format!("local:{}", p.display()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryDemo {
    pub id: String,
    pub title: String,
    pub category: String,
    pub summary: String,
    pub path: String,
    pub sha256: String,
    pub runner: String,
    pub requires: Vec<String>,
    pub real_world: String,
    pub recipe: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryDriver {
    pub id: String,
    pub scheme: String,
    pub category: String,
    pub summary: String,
    pub path: String,
    pub sha256: String,
    pub requires: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryHub {
    pub id: String,
    pub repo: String,
    pub category: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryManifest {
    pub version: String,
    pub demos: Vec<RegistryDemo>,
    pub drivers: Vec<RegistryDriver>,
    pub hubs: Vec<RegistryHub>,
}

pub fn demos_cache_dir() -> PathBuf {
    tapy_home().join("demos")
}

fn manifest_cache_path() -> PathBuf {
    tapy_home().join("registry").join("manifest.json")
}

/// Discovers a local `registry/` directory (useful in a git checkout or offline dev).
fn find_local_registry_dir() -> Option<PathBuf> {
    if let Ok(cwd) = env::current_dir() {
        let candidate = cwd.join("registry");
        if candidate.join("manifest.json").is_file() {
            return Some(candidate);
        }
    }
    if let Ok(exe) = env::current_exe() {
        // Handle `<repo>/target/debug/tapy` or `<repo>/target/release/tapy`
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                let candidate = dir.join("registry");
                if candidate.join("manifest.json").is_file() {
                    return Some(candidate);
                }
                cur = dir.parent();
            }
        }
    }
    None
}

fn fetch_raw_bytes(source: &RegistrySource, rel_path: &str) -> Result<Vec<u8>, String> {
    let clean_rel = rel_path.trim_start_matches('/');
    if clean_rel.contains("..") || clean_rel.starts_with('\\') {
        return Err(format!("Unsafe registry path rejected: '{rel_path}'"));
    }
    match source {
        RegistrySource::Local(root) => {
            let full = root.join(clean_rel);
            fs::read(&full).map_err(|e| format!("Cannot read {}: {e}", full.display()))
        }
        RegistrySource::Remote(base) => {
            let url = format!("{}/{}", base.trim_end_matches('/'), clean_rel);
            let out = Command::new("curl")
                .args([
                    "-fsSL",
                    "--max-time",
                    "20",
                    "-H",
                    "User-Agent: tapy-registry",
                    &url,
                ])
                .output()
                .map_err(|e| format!("Failed invoking curl: {e}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!(
                    "Failed fetching {}: {}",
                    url,
                    if err.is_empty() {
                        out.status.to_string()
                    } else {
                        err
                    }
                ));
            }
            Ok(out.stdout)
        }
    }
}

/// Fetches a registry asset and strictly verifies its SHA-256 digest before returning bytes.
pub fn fetch_verified_bytes(
    source: &RegistrySource,
    rel_path: &str,
    expected_sha256: &str,
) -> Result<Vec<u8>, String> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "Invalid manifest SHA-256 for '{rel_path}': '{expected_sha256}'"
        ));
    }
    let bytes = fetch_raw_bytes(source, rel_path)?;
    let actual = sha256_hex(&bytes);
    if actual != expected {
        return Err(format!(
            "SHA-256 mismatch for '{rel_path}'!\n  expected: {expected}\n  actual:   {actual}\nRefusing to install or run tampered content."
        ));
    }
    Ok(bytes)
}

pub fn load_manifest() -> Result<(RegistryManifest, RegistrySource), String> {
    // 1. Explicit override via TAPY_REGISTRY_URL (supports http(s)://, file://, or local dir path)
    if let Ok(raw_override) = env::var("TAPY_REGISTRY_URL") {
        let trimmed = raw_override.trim();
        if !trimmed.is_empty() {
            let source = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                RegistrySource::Remote(trimmed.trim_end_matches('/').to_string())
            } else {
                let path_str = trimmed.strip_prefix("file://").unwrap_or(trimmed);
                RegistrySource::Local(PathBuf::from(path_str))
            };
            let bytes = fetch_raw_bytes(&source, "manifest.json")?;
            let text = String::from_utf8(bytes)
                .map_err(|e| format!("Registry manifest is not valid UTF-8: {e}"))?;
            let manifest = parse_manifest_json(&text)?;
            return Ok((manifest, source));
        }
    }

    // 2. Try default GitHub raw registry first
    let remote = RegistrySource::Remote(DEFAULT_REGISTRY_BASE.to_string());
    if let Ok(bytes) = fetch_raw_bytes(&remote, "manifest.json") {
        if let Ok(text) = String::from_utf8(bytes) {
            if let Ok(manifest) = parse_manifest_json(&text) {
                let cache = manifest_cache_path();
                if let Some(parent) = cache.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&cache, &text);
                return Ok((manifest, remote));
            }
        }
    }

    // 3. Fallback to local repo `registry/` if running from a checkout
    if let Some(local_dir) = find_local_registry_dir() {
        let local = RegistrySource::Local(local_dir);
        let bytes = fetch_raw_bytes(&local, "manifest.json")?;
        let text = String::from_utf8(bytes)
            .map_err(|e| format!("Local registry manifest is not valid UTF-8: {e}"))?;
        let manifest = parse_manifest_json(&text)?;
        return Ok((manifest, local));
    }

    // 4. Fallback to previously cached manifest if offline
    let cache = manifest_cache_path();
    if let Ok(text) = fs::read_to_string(&cache) {
        if let Ok(manifest) = parse_manifest_json(&text) {
            return Ok((manifest, remote));
        }
    }

    Err(format!(
        "Could not load tapy registry manifest from {DEFAULT_REGISTRY_BASE}/manifest.json (and no local registry found). Check network or set TAPY_REGISTRY_URL."
    ))
}

fn json_str_list(obj: &JsonValue, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_manifest_json(raw: &str) -> Result<RegistryManifest, String> {
    let root = parse_json(raw).map_err(|e| format!("Invalid registry manifest JSON: {e}"))?;
    let version = root
        .get_str("version")
        .unwrap_or("1")
        .trim()
        .to_string();

    let mut demos = Vec::new();
    if let Some(arr) = root.get("demos").and_then(|v| v.as_array()) {
        for item in arr {
            let id = item
                .get_str("id")
                .ok_or_else(|| "Demo entry missing 'id'".to_string())?
                .to_string();
            let path = item
                .get_str("path")
                .ok_or_else(|| format!("Demo '{id}' missing 'path'"))?
                .to_string();
            let sha256 = item
                .get_str("sha256")
                .ok_or_else(|| format!("Demo '{id}' missing 'sha256'"))?
                .to_string();
            demos.push(RegistryDemo {
                id,
                title: item.get_str("title").unwrap_or("").to_string(),
                category: item.get_str("category").unwrap_or("engineering").to_string(),
                summary: item.get_str("summary").unwrap_or("").to_string(),
                path,
                sha256,
                runner: item.get_str("runner").unwrap_or("sh").to_string(),
                requires: json_str_list(item, "requires"),
                real_world: item.get_str("real_world").unwrap_or("").to_string(),
                recipe: item.get_str("recipe").unwrap_or("").to_string(),
            });
        }
    }

    let mut drivers = Vec::new();
    if let Some(arr) = root.get("drivers").and_then(|v| v.as_array()) {
        for item in arr {
            let id = item
                .get_str("id")
                .ok_or_else(|| "Driver entry missing 'id'".to_string())?
                .to_string();
            let path = item
                .get_str("path")
                .ok_or_else(|| format!("Driver '{id}' missing 'path'"))?
                .to_string();
            let sha256 = item
                .get_str("sha256")
                .ok_or_else(|| format!("Driver '{id}' missing 'sha256'"))?
                .to_string();
            drivers.push(RegistryDriver {
                id,
                scheme: item.get_str("scheme").unwrap_or("").to_string(),
                category: item.get_str("category").unwrap_or("tools").to_string(),
                summary: item.get_str("summary").unwrap_or("").to_string(),
                path,
                sha256,
                requires: json_str_list(item, "requires"),
            });
        }
    }

    let mut hubs = Vec::new();
    if let Some(arr) = root.get("hubs").and_then(|v| v.as_array()) {
        for item in arr {
            let id = item
                .get_str("id")
                .ok_or_else(|| "Hub entry missing 'id'".to_string())?
                .to_string();
            let repo = item
                .get_str("repo")
                .ok_or_else(|| format!("Hub '{id}' missing 'repo'"))?
                .to_string();
            hubs.push(RegistryHub {
                id,
                repo,
                category: item.get_str("category").unwrap_or("general").to_string(),
                summary: item.get_str("summary").unwrap_or("").to_string(),
            });
        }
    }

    Ok(RegistryManifest {
        version,
        demos,
        drivers,
        hubs,
    })
}

fn resolve_demo_script(
    source: &RegistrySource,
    demo: &RegistryDemo,
    require_disk_cache: bool,
) -> Result<(PathBuf, String), String> {
    let filename = Path::new(&demo.path)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Invalid demo file path '{}'", demo.path))?;
    let dest_dir = demos_cache_dir().join(&demo.id);
    let dest_path = dest_dir.join(filename);

    // Reuse cached file only if its SHA-256 still matches the manifest digest
    if let Ok(existing) = fs::read(&dest_path) {
        if sha256_hex(&existing).eq_ignore_ascii_case(&demo.sha256) {
            let text = String::from_utf8_lossy(&existing).to_string();
            return Ok((dest_path, text));
        }
    }

    let bytes = fetch_verified_bytes(source, &demo.path, &demo.sha256)?;
    let write_res = fs::create_dir_all(&dest_dir)
        .and_then(|_| fs::write(&dest_path, &bytes));
    if let Err(e) = write_res {
        if require_disk_cache {
            return Err(format!("Cannot write {}: {e}", dest_path.display()));
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o755));
        }
    }

    let text = String::from_utf8_lossy(&bytes).to_string();
    Ok((dest_path, text))
}

pub fn run_demo_cmd(args: &[String]) {
    let auto_yes = args.iter().any(|a| a == "-y" || a == "--yes");
    let positional: Vec<&str> = args
        .iter()
        .filter(|a| *a != "-y" && *a != "--yes")
        .map(String::as_str)
        .collect();

    match positional.first().copied() {
        None | Some("list") | Some("ls") => {
            let filter = positional.get(1).copied();
            if let Err(err) = print_demo_list(filter) {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
        Some("inspect") | Some("show") | Some("cat") => {
            let Some(name) = positional.get(1) else {
                eprintln!("Usage: tapy demo inspect <demo_name>");
                eprintln!("Run `tapy demo list` to see available demos.");
                std::process::exit(1);
            };
            if let Err(err) = inspect_demo(name) {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
        Some("clean") => {
            let dir = demos_cache_dir();
            if dir.exists() {
                if let Err(err) = fs::remove_dir_all(&dir) {
                    eprintln!("\x1b[1;31merror:\x1b[0m Failed clearing {}: {err}", dir.display());
                    std::process::exit(1);
                }
                println!("\x1b[1;32m✓\x1b[0m Cleared cached demos in {}", dir.display());
            } else {
                println!("No cached demos to clean.");
            }
        }
        Some(name) => {
            if let Err(err) = execute_demo(name, auto_yes) {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
    }
}

fn print_demo_list(filter: Option<&str>) -> Result<(), String> {
    let (manifest, source) = load_manifest()?;
    let filter_norm = filter.map(|s| s.trim_start_matches('-').to_ascii_lowercase());

    println!(
        "\x1b[1;36mtapy demo\x1b[0m \x1b[2m· {} live runnable demos · SHA-256 verified · {}\x1b[0m\n",
        manifest.demos.len(),
        source.label()
    );

    let sections = [
        ("engineering", "Engineering & Safety Demos (disposable /tmp sandbox)"),
        ("games", "Live Web-Game Demos (isolated visible Chrome window)"),
    ];

    for (cat, heading) in sections {
        if let Some(ref f) = filter_norm {
            if f != cat && !cat.starts_with(f.as_str()) {
                continue;
            }
        }
        let items: Vec<&RegistryDemo> = manifest
            .demos
            .iter()
            .filter(|d| d.category.eq_ignore_ascii_case(cat))
            .collect();
        if items.is_empty() {
            continue;
        }
        println!("\x1b[1m{heading}:\x1b[0m");
        for d in items {
            let req = if d.requires.is_empty() {
                String::new()
            } else {
                format!(" \x1b[2m[needs: {}]\x1b[0m", d.requires.join(", "))
            };
            println!("  \x1b[1;32m{:<16}\x1b[0m {}{}", d.id, d.summary, req);
        }
        println!();
    }

    println!("\x1b[2mRun any demo live:    tapy demo <name>\x1b[0m");
    println!("\x1b[2mRead source / learn:  tapy demo inspect <name>\x1b[0m");
    Ok(())
}

fn find_demo<'a>(manifest: &'a RegistryManifest, raw_name: &str) -> Option<&'a RegistryDemo> {
    let needle = raw_name.trim().to_ascii_lowercase();
    manifest
        .demos
        .iter()
        .find(|d| d.id.eq_ignore_ascii_case(&needle))
}

fn inspect_demo(name: &str) -> Result<(), String> {
    let (manifest, source) = load_manifest()?;
    let demo = find_demo(&manifest, name).ok_or_else(|| {
        let avail: Vec<&str> = manifest.demos.iter().map(|d| d.id.as_str()).collect();
        format!(
            "Unknown demo '{name}'. Available demos: {}",
            avail.join(", ")
        )
    })?;

    let (path, content) = resolve_demo_script(&source, demo, false)?;
    println!(
        "\x1b[1;36m=== {} ({}) ===\x1b[0m",
        demo.title, demo.id
    );
    println!("Summary:    {}", demo.summary);
    if !demo.real_world.is_empty() {
        println!("Real-world: {}", demo.real_world);
    }
    println!(
        "Verified:   \x1b[32mSHA-256 {}…\x1b[0m  ({})",
        &demo.sha256[..16.min(demo.sha256.len())],
        path.display()
    );
    if !demo.recipe.is_empty() {
        println!("Recipe doc: {}", demo.recipe);
    }
    println!("\x1b[2m────────────────────────────────────────────────────────────\x1b[0m");
    print!("{content}");
    if !content.ends_with('\n') {
        println!();
    }
    println!("\x1b[2m────────────────────────────────────────────────────────────\x1b[0m");
    println!(
        "\x1b[2mRun live with: tapy demo {}   (or copy & hack {})\x1b[0m",
        demo.id,
        path.display()
    );
    Ok(())
}

fn execute_demo(name: &str, auto_yes: bool) -> Result<(), String> {
    let (manifest, source) = load_manifest()?;
    let demo = find_demo(&manifest, name).ok_or_else(|| {
        let avail: Vec<&str> = manifest.demos.iter().map(|d| d.id.as_str()).collect();
        format!(
            "Unknown demo '{name}'. Available demos: {}",
            avail.join(", ")
        )
    })?;

    let (script_path, _) = resolve_demo_script(&source, demo, true)?;
    println!(
        "\x1b[1;36mtapy demo {}\x1b[0m \x1b[2m· {} · SHA-256 verified ({}…)\x1b[0m",
        demo.id,
        demo.title,
        &demo.sha256[..12.min(demo.sha256.len())]
    );
    println!("  {}", demo.summary);
    if !demo.real_world.is_empty() {
        println!("  \x1b[2mReal-world pattern: {}\x1b[0m", demo.real_world);
    }
    println!("  \x1b[2mScript: {}\x1b[0m", script_path.display());

    if !auto_yes {
        if !io::stdin().is_terminal() {
            return Err("Non-interactive terminal: pass `-y` to run demo script, or use `tapy demo inspect <name>`.".into());
        }
        eprint!(
            "\nRun this SHA-256 verified demo now? (tip: `tapy demo inspect {}` to read source) [y/N]: ",
            demo.id
        );
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("Failed reading confirmation: {e}"))?;
        let ans = line.trim().to_ascii_lowercase();
        if ans != "y" && ans != "yes" {
            println!("Cancelled. Read the script anytime with `tapy demo inspect {}`.", demo.id);
            return Ok(());
        }
    }

    let current_exe = env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "tapy".to_string());

    let runner = if demo.runner.eq_ignore_ascii_case("python3") || demo.runner.eq_ignore_ascii_case("python") {
        "python3"
    } else {
        "sh"
    };

    println!();
    let status = Command::new(runner)
        .arg(&script_path)
        .env("TAPY_BIN", &current_exe)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("Failed starting '{runner}' for demo '{}': {e}", demo.id))?;

    if !status.success() {
        return Err(format!("Demo '{}' exited with status {status}", demo.id));
    }
    Ok(())
}

// ============================================================================
// Phase 2: Community TOML Driver Registry (`tapy drivers search/install/remove/update`)
// ============================================================================

pub fn search_remote_drivers(query: Option<&str>) -> Result<(), String> {
    let (manifest, source) = load_manifest()?;
    let q = query.unwrap_or("").trim().to_ascii_lowercase();
    let installed_dir = custom_drivers_dir();

    let matched: Vec<&RegistryDriver> = manifest
        .drivers
        .iter()
        .filter(|d| {
            q.is_empty()
                || d.id.to_ascii_lowercase().contains(&q)
                || d.scheme.to_ascii_lowercase().contains(&q)
                || d.category.to_ascii_lowercase().contains(&q)
                || d.summary.to_ascii_lowercase().contains(&q)
        })
        .collect();

    println!(
        "\x1b[1;36mtapy drivers registry\x1b[0m \x1b[2m· {} matching community TOML driver(s) · {}\x1b[0m\n",
        matched.len(),
        source.label()
    );

    if matched.is_empty() {
        println!("  No community drivers matched '{q}'.");
        println!("  Build your own in 30 seconds with: \x1b[1mtapy drivers --create \"{q}\"\x1b[0m");
        return Ok(());
    }

    for d in matched {
        let installed = installed_dir.join(format!("{}.toml", d.id)).is_file();
        let badge = if installed {
            "\x1b[32m✓\x1b[0m"
        } else {
            "\x1b[2m·\x1b[0m"
        };
        let req = if d.requires.is_empty() {
            String::new()
        } else {
            format!(" \x1b[2m[{}]\x1b[0m", d.requires.join(", "))
        };
        println!(
            "  {badge} \x1b[1m{:<15}\x1b[0m \x1b[36m{:<13}\x1b[0m {}{}",
            d.id, d.scheme, d.summary, req
        );
    }

    println!("\n\x1b[2mInstall any driver:  tapy drivers install <name> [name2 ...]\x1b[0m");
    println!("\x1b[2mBinary stays ~1.5 MB — drivers load dynamically from ~/.tapy/drivers/\x1b[0m");
    Ok(())
}

pub fn install_registry_drivers(names: &[String]) -> Result<(), String> {
    if names.is_empty() {
        return Err("Usage: tapy drivers install <driver_name> [driver_name2 ...]".into());
    }
    let (manifest, source) = load_manifest()?;
    let dir = custom_drivers_dir();
    fs::create_dir_all(&dir)
        .map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;

    for raw in names {
        let needle = raw.trim().to_ascii_lowercase();
        let Some(drv) = manifest
            .drivers
            .iter()
            .find(|d| d.id.eq_ignore_ascii_case(&needle))
        else {
            let avail: Vec<&str> = manifest.drivers.iter().map(|d| d.id.as_str()).collect();
            return Err(format!(
                "Driver '{raw}' not found in registry. Available: {}",
                avail.join(", ")
            ));
        };

        let bytes = fetch_verified_bytes(&source, &drv.path, &drv.sha256)?;
        let content = String::from_utf8(bytes)
            .map_err(|e| format!("Driver '{}' TOML is not valid UTF-8: {e}", drv.id))?;
        let dest = dir.join(format!("{}.toml", drv.id));

        // Strictly validate the TOML syntax & actions BEFORE writing to disk
        let parsed = parse_custom_driver_toml(&content, &dest)
            .map_err(|e| format!("Downloaded driver '{}' failed TOML validation: {e}", drv.id))?;

        fs::write(&dest, &content)
            .map_err(|e| format!("Cannot write {}: {e}", dest.display()))?;

        let actions: Vec<&str> = parsed.actions.keys().map(String::as_str).collect();
        println!(
            "\x1b[1;32m✓\x1b[0m Installed \x1b[1m{}\x1b[0m ({}) -> {} \x1b[2m[SHA-256 {}…]\x1b[0m",
            parsed.driver_name,
            parsed.scheme,
            dest.display(),
            &drv.sha256[..12.min(drv.sha256.len())]
        );
        println!(
            "  \x1b[2mActions: {} · Try: tapy inspect {}demo\x1b[0m",
            actions.join(", "),
            parsed.scheme
        );
    }
    Ok(())
}

pub fn remove_custom_driver(raw_name: &str) -> Result<(), String> {
    let clean: String = raw_name
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if clean.is_empty() {
        return Err("Driver name cannot be empty.".into());
    }
    let path = custom_drivers_dir().join(format!("{clean}.toml"));
    if !path.is_file() {
        return Err(format!("Driver '{clean}' is not installed at {}", path.display()));
    }
    fs::remove_file(&path).map_err(|e| format!("Cannot remove {}: {e}", path.display()))?;
    println!("\x1b[1;32m✓\x1b[0m Removed custom driver '{clean}' ({})", path.display());
    Ok(())
}

pub fn update_registry_drivers() -> Result<(), String> {
    let (manifest, source) = load_manifest()?;
    let dir = custom_drivers_dir();
    let mut updated = 0usize;
    let mut up_to_date = 0usize;

    for drv in &manifest.drivers {
        let dest = dir.join(format!("{}.toml", drv.id));
        if !dest.is_file() {
            continue;
        }
        let existing = fs::read(&dest).unwrap_or_default();
        if sha256_hex(&existing).eq_ignore_ascii_case(&drv.sha256) {
            up_to_date += 1;
            continue;
        }
        let bytes = fetch_verified_bytes(&source, &drv.path, &drv.sha256)?;
        let content = String::from_utf8(bytes)
            .map_err(|e| format!("Driver '{}' is not UTF-8: {e}", drv.id))?;
        parse_custom_driver_toml(&content, &dest)?;
        fs::write(&dest, &content)
            .map_err(|e| format!("Cannot update {}: {e}", dest.display()))?;
        println!(
            "  \x1b[1;32m↑\x1b[0m Updated \x1b[1m{}\x1b[0m ({}) [SHA-256 {}…]",
            drv.id,
            drv.scheme,
            &drv.sha256[..12.min(drv.sha256.len())]
        );
        updated += 1;
    }

    if updated == 0 && up_to_date == 0 {
        println!("No registry drivers installed yet. Browse with `tapy drivers search`.");
    } else {
        println!(
            "\x1b[1;32m✓\x1b[0m Registry drivers checked: {updated} updated, {up_to_date} already up to date."
        );
    }
    Ok(())
}

// ============================================================================
// Curated Agent & Skill Hub Directory (`tapy hub search/browse` + short-id add)
// ============================================================================

pub fn resolve_hub_shorthand(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains('/') || trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    if let Ok((manifest, _)) = load_manifest() {
        if let Some(h) = manifest
            .hubs
            .iter()
            .find(|h| h.id.eq_ignore_ascii_case(trimmed))
        {
            return h.repo.clone();
        }
    }
    trimmed.to_string()
}

pub fn search_remote_hubs(query: Option<&str>) -> Result<(), String> {
    let (manifest, source) = load_manifest()?;
    let q = query.unwrap_or("").trim().to_ascii_lowercase();
    let cat_dir = crate::catalog::catalog_dir();

    let matched: Vec<&RegistryHub> = manifest
        .hubs
        .iter()
        .filter(|h| {
            q.is_empty()
                || h.id.to_ascii_lowercase().contains(&q)
                || h.repo.to_ascii_lowercase().contains(&q)
                || h.category.to_ascii_lowercase().contains(&q)
                || h.summary.to_ascii_lowercase().contains(&q)
        })
        .collect();

    println!(
        "\x1b[1;36mtapy hub registry\x1b[0m \x1b[2m· {} curated agent/skill hub(s) · {}\x1b[0m\n",
        matched.len(),
        source.label()
    );

    if matched.is_empty() {
        println!("  No curated hubs matched '{q}'.");
        println!("  You can still add any GitHub repo directly: \x1b[1mtapy hub add <owner/repo>\x1b[0m");
        return Ok(());
    }

    for h in matched {
        let slug = h.repo.replace('/', "-");
        let installed = cat_dir.join(&slug).is_dir();
        let badge = if installed {
            "\x1b[32m✓\x1b[0m"
        } else {
            "\x1b[2m·\x1b[0m"
        };
        println!(
            "  {badge} \x1b[1m{:<20}\x1b[0m \x1b[36m{:<13}\x1b[0m {} \x1b[2m({})\x1b[0m",
            h.id, h.category, h.summary, h.repo
        );
    }

    println!("\n\x1b[2mInstall any hub by short ID or owner/repo:  tapy hub add humanizer superpowers\x1b[0m");
    println!("\x1b[2mThen use any skill with:                    tapy --skill humanizer \"...\"\x1b[0m");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_manifest_with_demos_and_drivers() {
        let raw = r#"{
          "version": "1",
          "demos": [
            {
              "id": "firewall",
              "title": "Prompt-Injection Firewall",
              "category": "engineering",
              "summary": "Blocks DROP TABLE in Rust",
              "path": "demos/firewall.sh",
              "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "runner": "sh",
              "requires": ["sqlite3"],
              "real_world": "Guard AI agents",
              "recipe": "docs/recipes/README.md"
            }
          ],
          "drivers": [
            {
              "id": "stripe",
              "scheme": "stripe://",
              "category": "payments",
              "summary": "Stripe CLI driver",
              "path": "drivers/stripe.toml",
              "sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
              "requires": ["stripe"]
            }
          ]
        }"#;
        let m = parse_manifest_json(raw).expect("manifest should parse");
        assert_eq!(m.demos.len(), 1);
        assert_eq!(m.demos[0].id, "firewall");
        assert_eq!(m.demos[0].requires, vec!["sqlite3"]);
        assert_eq!(m.drivers.len(), 1);
        assert_eq!(m.drivers[0].scheme, "stripe://");
    }

    #[test]
    fn fetch_verified_bytes_accepts_valid_and_rejects_tampered() {
        let tmp = env::temp_dir().join(format!("tapy-reg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("demos")).unwrap();
        let body = b"echo hello from tapy\n";
        fs::write(tmp.join("demos/hello.sh"), body).unwrap();
        let good_sha = sha256_hex(body);

        let src = RegistrySource::Local(tmp.clone());
        let ok = fetch_verified_bytes(&src, "demos/hello.sh", &good_sha).unwrap();
        assert_eq!(ok, body);

        let bad_sha = "0".repeat(64);
        let err = fetch_verified_bytes(&src, "demos/hello.sh", &bad_sha).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"));

        let trav = fetch_verified_bytes(&src, "../etc/passwd", &good_sha).unwrap_err();
        assert!(trav.contains("Unsafe registry path"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn repo_registry_manifest_matches_all_files_and_validates_all_drivers() {
        let repo_reg = Path::new(env!("CARGO_MANIFEST_DIR")).join("registry");
        let manifest_path = repo_reg.join("manifest.json");
        if !manifest_path.is_file() {
            return;
        }
        let raw = fs::read_to_string(&manifest_path).expect("read manifest.json");
        let manifest = parse_manifest_json(&raw).expect("parse manifest.json");
        let src = RegistrySource::Local(repo_reg.clone());

        assert!(
            manifest.demos.len() >= 10,
            "expected at least 10 demos in manifest"
        );
        for d in &manifest.demos {
            let bytes = fetch_verified_bytes(&src, &d.path, &d.sha256)
                .unwrap_or_else(|e| panic!("demo '{}' failed integrity check: {e}", d.id));
            assert!(!bytes.is_empty(), "demo '{}' should not be empty", d.id);
        }

        assert!(
            manifest.drivers.len() >= 200,
            "expected at least 200 community TOML drivers in manifest, found {}",
            manifest.drivers.len()
        );
        for drv in &manifest.drivers {
            let bytes = fetch_verified_bytes(&src, &drv.path, &drv.sha256)
                .unwrap_or_else(|e| panic!("driver '{}' failed integrity check: {e}", drv.id));
            let text = String::from_utf8(bytes).expect("driver TOML UTF-8");
            let parsed = parse_custom_driver_toml(&text, &repo_reg.join(&drv.path))
                .unwrap_or_else(|e| panic!("driver '{}' invalid TOML: {e}", drv.id));
            assert_eq!(
                parsed.scheme, drv.scheme,
                "scheme mismatch for driver '{}'",
                drv.id
            );
            assert!(
                !parsed.actions.is_empty(),
                "driver '{}' must define at least one action",
                drv.id
            );
        }

        assert!(
            manifest.hubs.len() >= 20,
            "expected at least 20 curated hubs in manifest, found {}",
            manifest.hubs.len()
        );
        for hub in &manifest.hubs {
            assert!(
                hub.repo.contains('/') && !hub.repo.contains(' '),
                "hub '{}' has invalid repo '{}'",
                hub.id,
                hub.repo
            );
        }
    }
}
