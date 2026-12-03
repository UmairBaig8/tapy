use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Universal CLI driver: dynamically introspects any binary via `--help`
/// and runs tokenized arguments directly (no shell interpolation).
pub struct CliDriver;

impl TargetDriver for CliDriver {
    fn name(&self) -> &'static str {
        "cli"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("cli://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let bin = extract_bin(uri)?;
        let help_text = probe_help(bin)?;
        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("CLI executable '{bin}' introspected via --help"),
            capabilities: vec![format!("run <args> (executes `{bin} <args>` directly)")],
            details: truncate(&help_text, 2400),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        let bin = extract_bin(&req.uri).unwrap_or("");
        let raw_args = combined_args(&req.action, &req.payload);
        let tokens = tokenize_args(&raw_args);
        classify_cli(bin, &tokens)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let bin = extract_bin(&req.uri)?;
        let raw_args = combined_args(&req.action, &req.payload);
        let tokens = tokenize_args(&raw_args);
        let tier = classify_cli(bin, &tokens);

        let output = Command::new(bin)
            .args(&tokens)
            .output()
            .map_err(|e| format!("failed to execute '{bin}': {e}"))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let mut combined = String::new();
        if !stdout.trim().is_empty() {
            combined.push_str(stdout.trim());
        }
        if !stderr.trim().is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str("[stderr] ");
            combined.push_str(stderr.trim());
        }
        if combined.is_empty() {
            combined = format!("(exited with status {})", output.status);
        }

        Ok(ActionResult {
            ok: output.status.success(),
            tier,
            output: truncate(&combined, 4000),
        })
    }
}

fn extract_bin(uri: &str) -> Result<&str, String> {
    let bin = uri.strip_prefix("cli://").unwrap_or("").trim();
    if bin.is_empty() || bin.contains('/') || bin.contains(' ') {
        return Err(format!("Invalid CLI URI '{uri}' (expected cli://<binary>)"));
    }
    Ok(bin)
}

fn combined_args(action: &str, payload: &str) -> String {
    let act = action.trim();
    let pay = payload.trim();
    if act.eq_ignore_ascii_case("run") || act.eq_ignore_ascii_case("exec") {
        pay.to_string()
    } else if pay.is_empty() {
        act.to_string()
    } else {
        format!("{act} {pay}")
    }
}

fn probe_help(bin: &str) -> Result<String, String> {
    for flag in ["--help", "-h", "--version"] {
        if let Ok(out) = Command::new(bin).arg(flag).output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let combined = if !stdout.trim().is_empty() {
                stdout.trim().to_string()
            } else {
                stderr.trim().to_string()
            };
            if !combined.is_empty() {
                return Ok(combined);
            }
        }
    }
    Err(format!("Could not introspect '{bin}' via --help/-h"))
}

/// Classifies a full shell/CLI command string (used by `tapy tap --hook` and `tapy tap run`).
pub fn classify_cli_command(cmd_line: &str) -> SafetyTier {
    let trimmed = cmd_line.trim();
    if trimmed.is_empty() {
        return SafetyTier::Read;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("rm -rf")
        || low.contains("rm -fr")
        || low.contains("mkfs")
        || low.contains("dd if=")
        || low.contains("shutdown")
        || low.contains("reboot")
        || low.contains("kill -9")
        || low.contains("| sh")
        || low.contains("| bash")
    {
        return SafetyTier::Destructive;
    }
    let tokens = tokenize_args(trimmed);
    let Some(bin) = tokens.first() else {
        return SafetyTier::Read;
    };
    let bin_name = std::path::Path::new(bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(bin.as_str());
    if matches!(
        bin_name,
        "ls" | "pwd" | "cat" | "head" | "tail" | "wc" | "which" | "whoami" | "date" | "uname"
            | "echo" | "rg" | "grep" | "find" | "stat" | "file" | "ps" | "df" | "du"
    ) && !low.contains('>')
    {
        return SafetyTier::Read;
    }
    if matches!(bin_name, "rm" | "rmdir" | "kill" | "killall" | "pkill") {
        return SafetyTier::Destructive;
    }
    classify_cli(bin_name, &tokens[1..])
}

fn classify_cli(bin: &str, args: &[String]) -> SafetyTier {
    if args.is_empty() {
        return SafetyTier::Read;
    }
    let first = args[0].as_str();
    if matches!(first, "--help" | "-h" | "--version" | "-V" | "help" | "version") {
        return SafetyTier::Read;
    }

    let joined = args.join(" ").to_ascii_lowercase();
    if joined.contains("--force")
        || joined.contains("reset --hard")
        || joined.contains("rm ")
        || joined.contains("prune")
        || joined.contains("destroy")
        || joined.contains("drop")
        || matches!(first, "rm" | "rmi" | "kill" | "delete" | "purge")
    {
        return SafetyTier::Destructive;
    }

    match bin {
        "git" => match first {
            "status" | "log" | "diff" | "show" | "branch" | "rev-parse" | "remote" | "tag" => {
                // Only read-only if no destructive flags like `-D`
                if args.iter().any(|a| a == "-D" || a == "-d" || a == "--delete") {
                    SafetyTier::Destructive
                } else {
                    SafetyTier::Read
                }
            }
            _ => SafetyTier::Mutate,
        },
        "docker" => match first {
            "ps" | "images" | "info" | "version" | "inspect" | "logs" | "stats" => SafetyTier::Read,
            _ => SafetyTier::Mutate,
        },
        "jq" => SafetyTier::Read,
        "curl" => {
            if args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-X" | "--request" | "-d" | "--data" | "--data-raw" | "-F" | "-o" | "-O"
                )
            }) {
                SafetyTier::Mutate
            } else {
                SafetyTier::Read
            }
        }
        _ => SafetyTier::Mutate,
    }
}

/// Simple quote-aware argument splitter (avoids passing strings to `sh -c`).
pub fn tokenize_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if !in_single => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if c.is_whitespace() && !in_single && !in_double => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_and_classifies_cli_safely() {
        let tokens = tokenize_args(r#"log -n 3 --pretty="oneline""#);
        assert_eq!(tokens, vec!["log", "-n", "3", "--pretty=oneline"]);
        assert_eq!(classify_cli("git", &tokens), SafetyTier::Read);

        let hard_reset = tokenize_args("reset --hard HEAD~1");
        assert_eq!(classify_cli("git", &hard_reset), SafetyTier::Destructive);
    }
}
