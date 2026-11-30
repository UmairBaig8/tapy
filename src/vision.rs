use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::drivers::SafetyPolicy;
use crate::llm::{complete_image_with_fallback, ChatMessage, LlmBackend, TaskIntent};
use crate::sniffers::{sniff_all, SniffOptions};
use crate::spinner::Spinner;

/// Pure-Rust RFC 4648 base64 encoder (zero external crate dependencies).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Captures the current desktop screen to a compact PNG file suitable for multimodal LLMs.
pub fn capture_screen_png(out_path: &Path) -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("screencapture")
            .args(["-x", "-t", "png"])
            .arg(out_path)
            .output()
            .map_err(|e| format!("failed invoking screencapture: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!(
                "screencapture failed (grant Screen Recording permission to your terminal in System Settings -> Privacy & Security): {}",
                if err.is_empty() {
                    out.status.to_string()
                } else {
                    err
                }
            ));
        }
        // Downscale retina captures to max 1440px wide so vision payloads stay fast and crisp.
        let _ = Command::new("sips")
            .args(["-Z", "1440"])
            .arg(out_path)
            .output();
        Ok(out_path.to_path_buf())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let candidates: &[(&str, &[&str])] = &[
            ("grim", &[]),
            ("scrot", &[]),
            ("import", &["-window", "root"]),
        ];
        for (bin, args) in candidates {
            if let Ok(out) = Command::new(bin).args(*args).arg(out_path).output() {
                if out.status.success() && out_path.is_file() {
                    return Ok(out_path.to_path_buf());
                }
            }
        }
        Err(
            "No Linux screenshot utility found (`grim`, `scrot`, or ImageMagick `import`). Install one or pass `--image <path>`."
                .to_string(),
        )
    }
}

/// Captures the current screen (or reads `--image <path>`) and asks the configured AI brain to inspect it.
pub fn run_see(
    root: &Path,
    _policy: SafetyPolicy,
    prompt: &str,
    image_override: Option<PathBuf>,
) -> Result<(), String> {
    let chain = LlmBackend::discover_chain_for_task(TaskIntent::Vision)?;
    let primary = &chain[0];

    let (img_path, should_cleanup) = match image_override {
        Some(p) => {
            if !p.is_file() {
                return Err(format!("Image file not found: {}", p.display()));
            }
            (p, false)
        }
        None => {
            let tmp = std::env::temp_dir()
                .join(format!("tapy-vision-{}.png", std::process::id()));
            eprintln!("\x1b[2m  ↳ [see]  capturing screen…\x1b[0m");
            capture_screen_png(&tmp)?;
            (tmp, true)
        }
    };

    let size_kb = fs::metadata(&img_path)
        .map(|m| m.len() / 1024)
        .unwrap_or(0);
    let ctx = sniff_all(
        root,
        SniffOptions {
            folder: false,
            git: false,
            ports: false,
            hardware: false,
            app: true,
            cli: false,
            show_all: false,
        },
    );
    let active_app_hint = ctx
        .targets
        .iter()
        .find(|t| t.uri.starts_with("app://"))
        .map(|t| format!("Active frontmost app: {} ({})", t.name, t.summary))
        .unwrap_or_default();

    eprintln!(
        "\x1b[2mtapy see · {} ({}) · {} ({} KB)\x1b[0m",
        primary.label,
        primary.model,
        img_path.display(),
        size_kb
    );

    let system = format!(
        "You are tapy's visual screen sidecar. Inspect the attached screenshot accurately and answer the user's question concisely and directly. Focus on visible text, UI elements, error messages, and actionable next steps. Do not invent elements that are not visible.\n{active_app_hint}"
    );
    let messages = vec![ChatMessage::system(system), ChatMessage::user(prompt)];

    let spinner = Spinner::start(format!("analyzing screen with {}…", primary.label));
    let result = complete_image_with_fallback(&chain, &messages, &img_path);
    spinner.stop();

    if should_cleanup {
        let _ = fs::remove_file(&img_path);
    }

    let (answer, _) = result?;
    println!("{answer}");
    Ok(())
}

pub fn mime_type_for_image(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        _ => "image/png",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_rfc4648_base64_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
        assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn detects_image_mime_types() {
        assert_eq!(mime_type_for_image(Path::new("shot.png")), "image/png");
        assert_eq!(mime_type_for_image(Path::new("photo.JPG")), "image/jpeg");
        assert_eq!(mime_type_for_image(Path::new("ui.webp")), "image/webp");
    }
}
