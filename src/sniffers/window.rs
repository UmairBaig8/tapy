use std::path::Path;
use std::process::Command;

use crate::model::{Confidence, Target, TargetKind, TargetScope};
use crate::sniffers::Sniffer;

/// Detects the currently active / frontmost desktop application without triggering
/// intrusive OS accessibility prompts (uses macOS `lsappinfo` natively).
pub struct WindowSniffer;

impl Sniffer for WindowSniffer {
    fn name(&self) -> &'static str {
        "app"
    }

    fn sniff(&self, _root: &Path) -> Vec<Target> {
        #[cfg(target_os = "macos")]
        {
            sniff_macos_front_app().into_iter().collect()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Vec::new()
        }
    }
}

#[cfg(target_os = "macos")]
fn sniff_macos_front_app() -> Option<Target> {
    let front_out = Command::new("lsappinfo").arg("front").output().ok()?;
    if !front_out.status.success() {
        return None;
    }
    let asn = String::from_utf8_lossy(&front_out.stdout).trim().to_string();
    if asn.is_empty() {
        return None;
    }

    let info_out = Command::new("lsappinfo")
        .args(["info", "-only", "name", "-only", "bundleid", "-app", &asn])
        .output()
        .ok()?;
    if !info_out.status.success() {
        return None;
    }

    let text = String::from_utf8_lossy(&info_out.stdout);
    let display_name = parse_lsappinfo_value(&text, "LSDisplayName")?;
    let bundle_id = parse_lsappinfo_value(&text, "CFBundleIdentifier")
        .unwrap_or_else(|| display_name.to_ascii_lowercase());

    Some(Target {
        uri: format!("app://{bundle_id}"),
        kind: TargetKind::App,
        scope: TargetScope::Global,
        name: format!("Active App: {display_name}"),
        summary: format!("Frontmost macOS desktop app ({bundle_id})"),
        source_sniffer: "app",
        confidence: Confidence::Medium,
        hints: vec!["macos".into(), "frontmost".into()],
    })
}

fn parse_lsappinfo_value(output: &str, key: &str) -> Option<String> {
    let prefix = format!("\"{key}\"=");
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            let cleaned = rest.trim().trim_matches('"');
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lsappinfo_output() {
        let sample = "\"LSDisplayName\"=\"Code\"\n\"CFBundleIdentifier\"=\"com.microsoft.VSCode\"\n";
        assert_eq!(
            parse_lsappinfo_value(sample, "LSDisplayName").as_deref(),
            Some("Code")
        );
        assert_eq!(
            parse_lsappinfo_value(sample, "CFBundleIdentifier").as_deref(),
            Some("com.microsoft.VSCode")
        );
    }
}
