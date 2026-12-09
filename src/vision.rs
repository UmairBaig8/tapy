use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::drivers::SafetyPolicy;
use crate::llm::{complete_image_with_fallback, ChatMessage, LlmBackend, TaskIntent};
use crate::memory::tapy_home;
use crate::sniffers::{sniff_all, SniffOptions};
use crate::spinner::Spinner;

#[cfg(target_os = "macos")]
const SCREEN_OCR_HELPER_SWIFT: &str = include_str!("screen_ocr_helper.swift");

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
            let tmp = std::env::temp_dir().join(format!("tapy-vision-{}.png", std::process::id()));
            eprintln!("\x1b[2m  ↳ [see]  capturing screen…\x1b[0m");
            capture_screen_png(&tmp)?;
            (tmp, true)
        }
    };

    let size_kb = fs::metadata(&img_path).map(|m| m.len() / 1024).unwrap_or(0);
    let ctx = sniff_all(
        root,
        SniffOptions {
            folder: false,
            git: false,
            ports: false,
            hardware: false,
            mcp: false,
            app: true,
            cli: false,
            ..SniffOptions::default()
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

/// Captures the live desktop screen and asks the configured Vision LLM chain to analyze it.
/// Used by `tapy dock` (Explain / Suggest / Fix) and any programmatic caller.
pub fn analyze_screen(
    root: &Path,
    prompt: &str,
    extra_context: &str,
) -> Result<(String, String), String> {
    let chain = LlmBackend::discover_chain_for_task(TaskIntent::Vision)?;
    let tmp = std::env::temp_dir().join(format!(
        "tapy-dock-vision-{}-{}.png",
        std::process::id(),
        crate::audit::now_ms()
    ));
    capture_screen_png(&tmp)?;

    let ctx = sniff_all(
        root,
        SniffOptions {
            folder: false,
            git: false,
            ports: false,
            hardware: false,
            mcp: false,
            app: true,
            cli: false,
            ..SniffOptions::default()
        },
    );
    let active_app_hint = ctx
        .targets
        .iter()
        .find(|t| t.uri.starts_with("app://"))
        .map(|t| format!("Active frontmost app: {} ({})", t.name, t.summary))
        .unwrap_or_default();

    let system = build_screen_system_prompt(&active_app_hint, extra_context);
    let messages = vec![ChatMessage::system(system), ChatMessage::user(prompt)];

    let result = complete_image_with_fallback(&chain, &messages, &tmp);
    let _ = fs::remove_file(&tmp);
    let (answer, backend) = result?;
    Ok((answer, backend.label.clone()))
}

/// Analyzes an already-captured image file (e.g. a user drag-selected screen region) with the Vision LLM chain.
pub fn analyze_image_file(
    img_path: &Path,
    prompt: &str,
    extra_context: &str,
) -> Result<(String, String), String> {
    if !img_path.is_file() {
        return Err(format!("Image file not found: {}", img_path.display()));
    }
    let chain = LlmBackend::discover_chain_for_task(TaskIntent::Vision)?;
    let mut system = String::from(
        "You're tapy, a sharp, warm human teammate looking at the user's selected screen area. Answer directly in 1 to 2 short, casual spoken sentences (under 35 words). Plain English only — no markdown, no bullets, no JSON, and never start with 'This region shows', 'This image', or 'Based on'.",
    );
    if !extra_context.trim().is_empty() {
        system.push('\n');
        system.push_str(extra_context.trim());
    }
    let messages = vec![ChatMessage::system(system), ChatMessage::user(prompt)];
    let (answer, backend) = complete_image_with_fallback(&chain, &messages, img_path)?;
    Ok((answer, backend.label.clone()))
}

pub fn build_screen_system_prompt(active_app_hint: &str, extra_context: &str) -> String {
    let mut system = String::from(
        "You are tapy, a concise on-screen technical sidecar. Inspect the attached screenshot accurately and respond directly in crisp Markdown. Focus on what is actually visible (errors, code, browser pages, terminal output, UI state) and give concrete, actionable next steps. Never invent text or UI elements that are not visible.",
    );
    if !active_app_hint.trim().is_empty() {
        system.push('\n');
        system.push_str(active_app_hint.trim());
    }
    if !extra_context.trim().is_empty() {
        system.push('\n');
        system.push_str(extra_context.trim());
    }
    system
}

/// Compiles (once) and caches the native macOS Apple Vision Neural Engine OCR helper (`~/.tapy/bin/tapy-ocr`).
#[cfg(target_os = "macos")]
pub fn ensure_ocr_binary() -> Result<PathBuf, String> {
    let bin_dir = tapy_home().join("bin");
    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("failed creating {}: {e}", bin_dir.display()))?;
    let bin_path = bin_dir.join("tapy-ocr");
    let stamp_path = bin_dir.join("tapy-ocr.sha256");
    let want_hash = crate::audit::sha256_hex(SCREEN_OCR_HELPER_SWIFT.as_bytes());

    if bin_path.is_file() {
        if let Ok(existing) = fs::read_to_string(&stamp_path) {
            if existing.trim() == want_hash {
                return Ok(bin_path);
            }
        }
    }

    let src_path = bin_dir.join("screen_ocr_helper.swift");
    fs::write(&src_path, SCREEN_OCR_HELPER_SWIFT)
        .map_err(|e| format!("failed writing OCR helper source: {e}"))?;

    let out = Command::new("swiftc")
        .args(["-O", "-framework", "Vision", "-framework", "ImageIO"])
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .map_err(|e| format!("failed running swiftc for OCR helper: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("swiftc failed compiling tapy-ocr: {err}"));
    }
    let _ = fs::write(&stamp_path, want_hash);
    Ok(bin_path)
}

/// Captures visible text on screen offline via Apple Neural Engine Vision OCR (~80-150ms, $0 tokens).
pub fn read_screen_ocr_fast(max_chars: usize) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let bin = ensure_ocr_binary()?;
        let out = Command::new(&bin)
            .args(["--max-chars", &max_chars.to_string()])
            .output()
            .map_err(|e| format!("failed executing tapy-ocr: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                format!("tapy-ocr exited with {}", out.status)
            } else {
                err
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = max_chars;
        Err("Fast native screen OCR is currently supported on macOS.".to_string())
    }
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
