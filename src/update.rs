use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::parse_json;
use crate::llm::LlmBackend;
use crate::memory::load_config;
use crate::setup::run_interactive_brain_routing;

const GITHUB_REPO: &str = "UmairBaig8/tapy";
const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Checks GitHub Releases for a newer version of `tapy`, verifies its SHA-256 checksum,
/// and atomically replaces the currently running binary in place.
pub fn run_update(check_only: bool) -> Result<(), String> {
    println!(
        "\x1b[1;36mtapy update\x1b[0m \x1b[2m· current v{CURRENT_VERSION} · checking github.com/{GITHUB_REPO}…\x1b[0m"
    );

    let api_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
    let raw = curl_get_text(&api_url)?;
    let json = parse_json(&raw)
        .map_err(|e| format!("Failed parsing GitHub Release API response: {e}"))?;

    let latest_tag = json
        .get_str("tag_name")
        .ok_or_else(|| "GitHub Release response did not contain a tag_name.".to_string())?
        .trim()
        .to_string();

    if !version_is_newer(&latest_tag, CURRENT_VERSION) {
        println!(
            "\x1b[1;32m✓\x1b[0m You are already on the latest version (\x1b[1mv{CURRENT_VERSION}\x1b[0m; latest release: {latest_tag})."
        );
        if !check_only {
            offer_brain_refresh_after_update();
        }
        return Ok(());
    }

    println!(
        "  \x1b[1;33m↑\x1b[0m New release available: \x1b[1m{latest_tag}\x1b[0m (current: v{CURRENT_VERSION})"
    );
    if check_only {
        println!("  Run \x1b[1mtapy update\x1b[0m to install it.");
        return Ok(());
    }

    let triple = release_target_triple(env::consts::OS, env::consts::ARCH)?;
    let archive_name = format!("tapy-{triple}.tar.gz");
    let base_dl = format!("https://github.com/{GITHUB_REPO}/releases/download/{latest_tag}");
    let archive_url = format!("{base_dl}/{archive_name}");
    let sums_url = format!("{base_dl}/SHA256SUMS.txt");

    let tmp_dir = env::temp_dir().join(format!("tapy-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Failed creating temp dir {}: {e}", tmp_dir.display()))?;

    let result = download_verify_and_replace(&tmp_dir, &archive_name, &archive_url, &sums_url, &latest_tag);
    let _ = fs::remove_dir_all(&tmp_dir);
    result?;
    offer_brain_refresh_after_update();
    Ok(())
}

/// After `tapy update`, lets the user review newly discovered CLIs / Ollama models (like `phi4`)
/// or reset their multi-brain priorities in one keypress without extra flags.
fn offer_brain_refresh_after_update() {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return;
    }
    let all = LlmBackend::discover_all();
    if all.is_empty() {
        return;
    }
    let cfg = load_config();
    let newly = LlmBackend::find_newly_detected(&all, &cfg);
    println!();
    if !newly.is_empty() {
        println!(
            "\x1b[1;36m✨ Newly detected AI brain(s)/model(s):\x1b[0m {}",
            newly.join(", ")
        );
    } else {
        println!(
            "\x1b[2mDetected {} ready AI brain(s): {}\x1b[0m",
            all.len(),
            all.iter().map(|b| b.id.as_str()).collect::<Vec<_>>().join(", ")
        );
    }
    eprint!("Review or reset your multi-brain priorities now? [y/N]: ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_ok() {
        let ans = line.trim().to_ascii_lowercase();
        if ans == "y" || ans == "yes" {
            println!();
            let _ = run_interactive_brain_routing(&all);
        }
    }
}

fn download_verify_and_replace(
    tmp_dir: &Path,
    archive_name: &str,
    archive_url: &str,
    sums_url: &str,
    latest_tag: &str,
) -> Result<(), String> {
    let archive_path = tmp_dir.join(archive_name);
    let sums_path = tmp_dir.join("SHA256SUMS.txt");

    println!("  ↳ downloading {archive_name}…");
    curl_download(archive_url, &archive_path)?;
    curl_download(sums_url, &sums_path)?;

    let sums_text = fs::read_to_string(&sums_path)
        .map_err(|e| format!("Failed reading SHA256SUMS.txt: {e}"))?;
    let expected = extract_expected_sha256(&sums_text, archive_name).ok_or_else(|| {
        format!("Checksum for '{archive_name}' not found in SHA256SUMS.txt — aborting update.")
    })?;
    let actual = compute_sha256(&archive_path)?;
    if !actual.eq_ignore_ascii_case(&expected) {
        return Err(format!(
            "SHA-256 mismatch for {archive_name}!\n  expected: {expected}\n  actual:   {actual}"
        ));
    }
    println!("  \x1b[32m✓\x1b[0m SHA-256 verified ({}…)", &actual[..12.min(actual.len())]);

    let tar_out = Command::new("tar")
        .arg("-xzf")
        .arg(&archive_path)
        .arg("-C")
        .arg(tmp_dir)
        .output()
        .map_err(|e| format!("Failed running tar: {e}"))?;
    if !tar_out.status.success() {
        return Err(format!(
            "tar extraction failed: {}",
            String::from_utf8_lossy(&tar_out.stderr).trim()
        ));
    }

    let extracted_bin = tmp_dir.join("tapy");
    if !extracted_bin.is_file() {
        return Err(format!(
            "Archive {archive_name} did not contain expected 'tapy' binary."
        ));
    }

    let current_exe = env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| format!("Failed locating current tapy executable: {e}"))?;
    let parent_dir = current_exe
        .parent()
        .ok_or_else(|| "Cannot determine parent directory of current executable.".to_string())?;

    let staged = parent_dir.join(format!(".tapy.update.{}", std::process::id()));
    if let Err(e) = fs::copy(&extracted_bin, &staged) {
        return Err(format!(
            "Cannot write to {} ({e}). If installed via Homebrew, run `brew upgrade tapy`, or rerun with appropriate permissions.",
            parent_dir.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
    }

    if let Err(e) = fs::rename(&staged, &current_exe) {
        let _ = fs::remove_file(&staged);
        return Err(format!(
            "Failed replacing {} ({e}). If installed via Homebrew, run `brew upgrade tapy`.",
            current_exe.display()
        ));
    }

    println!(
        "\n\x1b[1;32m✓ Updated tapy to {latest_tag}\x1b[0m ({})",
        current_exe.display()
    );
    Ok(())
}

fn curl_get_text(url: &str) -> Result<String, String> {
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "15",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: tapy-updater",
            url,
        ])
        .output()
        .map_err(|e| format!("Failed invoking curl: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "Failed checking GitHub Releases ({}): {}",
            url,
            if err.is_empty() {
                out.status.to_string()
            } else {
                err
            }
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn curl_download(url: &str, dest: &PathBuf) -> Result<(), String> {
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "60",
            "-H",
            "User-Agent: tapy-updater",
            "-o",
        ])
        .arg(dest)
        .arg(url)
        .output()
        .map_err(|e| format!("Failed invoking curl: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "Download failed for {url}: {}",
            if err.is_empty() {
                out.status.to_string()
            } else {
                err
            }
        ));
    }
    Ok(())
}

fn compute_sha256(path: &Path) -> Result<String, String> {
    let attempts: &[(&str, &[&str])] = &[("shasum", &["-a", "256"]), ("sha256sum", &[])];
    for (bin, args) in attempts {
        if let Ok(out) = Command::new(bin).args(*args).arg(path).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(hash) = text.split_whitespace().next() {
                    return Ok(hash.to_string());
                }
            }
        }
    }
    Err("Neither `shasum` nor `sha256sum` is available to verify release checksum.".to_string())
}

pub fn extract_expected_sha256(sums_text: &str, filename: &str) -> Option<String> {
    for line in sums_text.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == filename || name.ends_with(&format!("/{filename}")) {
            return Some(hash.to_string());
        }
    }
    None
}

pub fn release_target_triple(os: &str, arch: &str) -> Result<&'static str, String> {
    match (os, arch) {
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-gnu"),
        _ => Err(format!(
            "No prebuilt release binary for {os}/{arch}. Install from source with `cargo install --git https://github.com/{GITHUB_REPO}`."
        )),
    }
}

pub fn version_is_newer(latest_tag: &str, current: &str) -> bool {
    let parse = |s: &str| -> (u64, u64, u64) {
        let clean = s.trim().trim_start_matches('v').split('-').next().unwrap_or("");
        let mut nums = clean.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
        (
            nums.next().unwrap_or(0),
            nums.next().unwrap_or(0),
            nums.next().unwrap_or(0),
        )
    };
    parse(latest_tag) > parse(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_correctly() {
        assert!(version_is_newer("v0.2.0", "0.1.0"));
        assert!(version_is_newer("v1.0.0", "0.9.9"));
        assert!(version_is_newer("0.1.1", "0.1.0"));
        assert!(!version_is_newer("v0.1.0", "0.1.0"));
        assert!(!version_is_newer("v0.0.9", "0.1.0"));
    }

    #[test]
    fn resolves_target_triples_and_checksums() {
        assert_eq!(
            release_target_triple("macos", "aarch64").unwrap(),
            "aarch64-apple-darwin"
        );
        assert_eq!(
            release_target_triple("linux", "x86_64").unwrap(),
            "x86_64-unknown-linux-gnu"
        );
        assert!(release_target_triple("windows", "x86_64").is_err());

        let sums = "aaaa1111  tapy-aarch64-apple-darwin.tar.gz\nbbbb2222  *tapy-x86_64-unknown-linux-gnu.tar.gz\n";
        assert_eq!(
            extract_expected_sha256(sums, "tapy-aarch64-apple-darwin.tar.gz").as_deref(),
            Some("aaaa1111")
        );
        assert_eq!(
            extract_expected_sha256(sums, "tapy-x86_64-unknown-linux-gnu.tar.gz").as_deref(),
            Some("bbbb2222")
        );
    }
}
