use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::agent::run_turn;
use crate::drivers::{DriverRegistry, SafetyPolicy};
use crate::llm::{ChatMessage, LlmBackend};
use crate::memory::tapy_home;
use crate::sniffers::{sniff_all, SniffOptions};
use crate::spinner::Spinner;

const VOICE_HELPER_SWIFT: &str = include_str!("voice_helper.swift");

#[derive(Debug, Clone)]
pub struct ListenOptions {
    pub once: bool,
    pub push_to_talk: bool,
    pub speak: bool,
    pub voice: Option<String>,
    pub silence_secs: f64,
    pub max_secs: f64,
}

impl Default for ListenOptions {
    fn default() -> Self {
        Self {
            once: false,
            push_to_talk: false,
            speak: true,
            voice: None,
            silence_secs: 1.6,
            max_secs: 18.0,
        }
    }
}

/// Interactive voice / push-to-talk loop (`tapy listen`).
pub fn run_listen(root: &Path, policy: SafetyPolicy, opts: ListenOptions) -> Result<(), String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (root, policy, opts);
        return Err("Native voice mode (`tapy listen`) currently supports macOS.".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let ears_bin = ensure_ears_binary()?;
        let backend =
            LlmBackend::discover_or_authorize(policy.non_interactive, policy.auto_approve_mutate)?;

        let mut ctx = sniff_all(root, SniffOptions::default());
        let registry = DriverRegistry::default();
        let mut history: Vec<ChatMessage> = Vec::new();

        println!(
            "\x1b[1;36mtapy listen\x1b[0m \x1b[2m· {} · {} target(s) · voice: {} · {}\x1b[0m",
            backend.label,
            ctx.targets.len(),
            if opts.speak { "on" } else { "muted" },
            if opts.push_to_talk {
                "push-to-talk (Enter to speak)"
            } else if opts.once {
                "single-shot"
            } else {
                "continuous (say 'quit' or Ctrl+C to stop)"
            }
        );

        let stdin = io::stdin();
        loop {
            if opts.push_to_talk {
                print!("\x1b[2mPress Enter to speak (or type 'q' + Enter to quit)...\x1b[0m ");
                let _ = io::stdout().flush();
                let mut line = String::new();
                if stdin.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if matches!(
                    line.trim().to_ascii_lowercase().as_str(),
                    "q" | "quit" | "exit"
                ) {
                    break;
                }
            }

            let Some(transcript) = capture_speech(&ears_bin, opts.silence_secs, opts.max_secs)?
            else {
                if opts.once {
                    println!("\x1b[2m(no speech detected)\x1b[0m");
                    break;
                }
                continue;
            };

            println!("\x1b[1;36mYou:\x1b[0m {transcript}");

            let low = transcript.trim().to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "quit" | "exit" | "stop" | "goodbye" | "stop listening" | "bye tapy"
            ) {
                if opts.speak {
                    let _ = speak_text("See you later.", opts.voice.as_deref());
                }
                break;
            }
            if low == "resniff" || low == "refresh context" {
                ctx = sniff_all(root, SniffOptions::default());
                history.clear();
                let msg = format!("Refreshed context: {} targets ready.", ctx.targets.len());
                println!("{msg}\n");
                if opts.speak {
                    let _ = speak_text(&msg, opts.voice.as_deref());
                }
                if opts.once {
                    break;
                }
                continue;
            }

            match run_turn(
                &backend,
                &ctx,
                &registry,
                policy,
                &mut history,
                &transcript,
                None,
            ) {
                Ok(answer) => {
                    println!("\n{answer}\n");
                    if opts.speak {
                        let spoken = clean_for_speech(&answer);
                        if !spoken.is_empty() {
                            let _ = speak_text(&spoken, opts.voice.as_deref());
                        }
                    }
                }
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}\n");
                }
            }

            if opts.once {
                break;
            }
        }

        Ok(())
    }
}

/// Compiles the embedded Swift speech helper ONCE into `~/.tapy/bin/tapy-ears-<hash>`
/// so subsequent voice captures start in ~20ms with zero external installs.
pub fn ensure_ears_binary() -> Result<PathBuf, String> {
    let hash = fnv1a_64(VOICE_HELPER_SWIFT.as_bytes());
    let bin_dir = tapy_home().join("bin");
    let bin_path = bin_dir.join(format!("tapy-ears-{hash:08x}"));

    if bin_path.is_file() {
        return Ok(bin_path);
    }

    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("cannot create {}: {e}", bin_dir.display()))?;
    let src_path = bin_dir.join(format!("tapy-ears-{hash:08x}.swift"));
    fs::write(&src_path, VOICE_HELPER_SWIFT)
        .map_err(|e| format!("cannot write Swift speech helper: {e}"))?;

    let spinner = Spinner::start("compiling native macOS speech helper (first time only)…");
    let out = Command::new("swiftc")
        .args(["-O", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .output();
    spinner.stop();
    let _ = fs::remove_file(&src_path);

    let out = out.map_err(|e| {
        format!("swiftc not available ({e}). Install Xcode Command Line Tools (`xcode-select --install`).")
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("failed compiling macOS speech helper: {stderr}"));
    }

    Ok(bin_path)
}

#[cfg(target_os = "macos")]
fn capture_speech(
    ears_bin: &Path,
    silence_secs: f64,
    max_secs: f64,
) -> Result<Option<String>, String> {
    let child = Command::new(ears_bin)
        .args([
            "--silence",
            &format!("{silence_secs:.1}"),
            "--max",
            &format!("{max_secs:.1}"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed launching speech helper: {e}"))?;

    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for speech helper: {e}"))?;

    match out.status.code() {
        Some(0) => {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if text.is_empty() {
                Ok(None)
            } else {
                Ok(Some(text))
            }
        }
        Some(2) => Ok(None), // Clean silence timeout
        Some(code) => Err(format!("speech recognition stopped (exit {code})")),
        None => Err("speech recognition interrupted".to_string()),
    }
}

/// Speaks text aloud using macOS native `say` (cleaned of markdown noise).
pub fn speak_text(text: &str, voice: Option<&str>) -> Result<(), String> {
    let Some(mut child) = spawn_speak_process(text, voice, Some(192))? else {
        return Ok(());
    };
    let status = child
        .wait()
        .map_err(|e| format!("failed waiting on macOS `say`: {e}"))?;
    if !status.success() {
        return Err(format!("`say` exited with {status}"));
    }
    Ok(())
}

/// Spawns a cancellable macOS `say` process so callers (like `tapy dock`) can interrupt mid-sentence (barge-in).
pub fn spawn_speak_process(
    text: &str,
    voice: Option<&str>,
    rate_wpm: Option<u16>,
) -> Result<Option<std::process::Child>, String> {
    let clean = clean_for_speech(text);
    if clean.is_empty() {
        return Ok(None);
    }
    let mut cmd = Command::new("say");
    if let Some(r) = rate_wpm {
        cmd.args(["-r", &r.to_string()]);
    }
    if let Some(v) = voice {
        if !v.trim().is_empty() {
            cmd.args(["-v", v.trim()]);
        }
    }
    cmd.arg(&clean);
    let child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning macOS `say`: {e}"))?;
    Ok(Some(child))
}

/// Returns true if a spoken transcript is an explicit conversational stop command.
pub fn is_stop_phrase(text: &str) -> bool {
    let low = text.trim().to_ascii_lowercase();
    let trimmed = low.trim_end_matches(['.', '!', '?', ',']);
    matches!(
        trimmed,
        "stop"
            | "quit"
            | "exit"
            | "bye"
            | "goodbye"
            | "bye tapy"
            | "stop listening"
            | "never mind"
            | "nevermind"
            | "thanks"
            | "thank you"
            | "thanks tapy"
            | "that's all"
            | "done"
    )
}

/// Strips markdown syntax, code fences, and long URLs so TTS sounds natural and concise.
pub fn clean_for_speech(markdown: &str) -> String {
    let mut out = String::new();
    let mut in_code_block = false;

    for raw_line in markdown.lines() {
        let line = raw_line.trim();
        if line.starts_with("```") {
            in_code_block = !in_code_block;
            continue;
        }
        if in_code_block || line.is_empty() {
            continue;
        }
        let cleaned = line
            .trim_start_matches(['#', '-', '*', '•', '>', ' '])
            .replace("**", "")
            .replace("__", "")
            .replace('`', "");

        // Drop raw URLs so TTS doesn't spell out `https://...`
        let words: Vec<&str> = cleaned
            .split_whitespace()
            .filter(|w| !w.starts_with("http://") && !w.starts_with("https://"))
            .collect();
        if !words.is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&words.join(" "));
            if !out.ends_with(['.', '!', '?', ':']) {
                out.push('.');
            }
        }
        if out.len() >= 480 {
            break;
        }
    }

    out.trim().to_string()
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
    fn cleans_markdown_and_urls_for_natural_speech() {
        let md = "**Battery:** 19% (`charging`)\n- URL: https://youtube.com/watch?v=123\n```bash\necho hi\n```\nDone!";
        let spoken = clean_for_speech(md);
        assert!(!spoken.contains("**"));
        assert!(!spoken.contains('`'));
        assert!(!spoken.contains("https://"));
        assert!(!spoken.contains("echo hi"));
        assert!(spoken.contains("Battery: 19% (charging)."));
        assert!(spoken.contains("Done!"));
    }
}
