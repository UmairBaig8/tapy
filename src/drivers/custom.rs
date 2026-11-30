use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::json::extract_json_object;
use crate::llm::{ChatMessage, LlmBackend};
use crate::memory::tapy_home;
use crate::spinner::Spinner;

#[derive(Debug, Clone)]
pub struct CustomActionDef {
    pub tier: SafetyTier,
    pub cmd: String,
    pub description: String,
}

/// User-defined declarative driver loaded from `~/.tapy/drivers/*.toml`.
/// Lets users tap any custom `scheme://` with declared Read / Mutate / Destructive safety tiers
/// and shell-safe parameter passing (`$TAPY_TARGET`, `$TAPY_PAYLOAD`, or quoted `{{target}}`/`{{payload}}`).
#[derive(Debug, Clone)]
pub struct CustomDriver {
    pub driver_name: String,
    pub scheme: String,
    pub summary: String,
    pub introspect_cmd: Option<String>,
    pub actions: BTreeMap<String, CustomActionDef>,
    pub source_path: PathBuf,
}

impl TargetDriver for CustomDriver {
    fn name(&self) -> &'static str {
        "custom"
    }

    fn display_name(&self) -> &str {
        &self.driver_name
    }

    fn scheme_hint(&self) -> &str {
        &self.scheme
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with(&self.scheme)
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let target = uri.strip_prefix(&self.scheme).unwrap_or("").trim();
        let details = if let Some(ref cmd_tpl) = self.introspect_cmd {
            run_custom_shell(cmd_tpl, &self.driver_name, uri, target, "introspect", "")?
        } else {
            format!(
                "Custom driver '{}' loaded from {}",
                self.driver_name,
                self.source_path.display()
            )
        };

        let capabilities: Vec<String> = self
            .actions
            .iter()
            .map(|(act, def)| {
                if def.description.is_empty() {
                    format!("{act} ({})", def.tier)
                } else {
                    format!("{act} ({}) — {}", def.tier, def.description)
                }
            })
            .collect();

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("[{}] {}", self.driver_name, self.summary),
            capabilities,
            details: truncate(&details, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        let key = req.action.trim().to_ascii_lowercase();
        self.actions
            .get(&key)
            .map(|a| a.tier)
            .unwrap_or(SafetyTier::Mutate)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let key = req.action.trim().to_ascii_lowercase();
        let Some(def) = self.actions.get(&key) else {
            let avail: Vec<&str> = self.actions.keys().map(String::as_str).collect();
            return Err(format!(
                "Unknown action '{}' on custom driver '{}' ({}). Declared actions: {}",
                req.action,
                self.driver_name,
                self.scheme,
                if avail.is_empty() {
                    "(none)".to_string()
                } else {
                    avail.join(", ")
                }
            ));
        };

        let target = req.uri.strip_prefix(&self.scheme).unwrap_or("").trim();
        let output = run_custom_shell(
            &def.cmd,
            &self.driver_name,
            &req.uri,
            target,
            &key,
            req.payload.trim(),
        )?;
        Ok(ActionResult {
            ok: true,
            tier: def.tier,
            output: truncate(&output, 4000),
        })
    }
}

pub fn custom_drivers_dir() -> PathBuf {
    tapy_home().join("drivers")
}

/// Loads all valid `*.toml` custom driver definitions from `~/.tapy/drivers/`.
pub fn load_custom_drivers() -> Vec<CustomDriver> {
    let dir = custom_drivers_dir();
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("toml"))
                    .unwrap_or(false)
        })
        .collect();
    paths.sort();

    let mut drivers = Vec::new();
    for path in paths {
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(drv) = parse_custom_driver_toml(&content, &path) {
                drivers.push(drv);
            }
        }
    }
    drivers
}

/// Creates a ready-to-edit starter driver template at `~/.tapy/drivers/<name>.toml`.
pub fn scaffold_custom_driver(raw_name: &str) -> Result<PathBuf, String> {
    let clean: String = raw_name
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if clean.is_empty() {
        return Err("Driver name must contain ASCII letters or digits (e.g. `mytool`).".into());
    }
    let dir = custom_drivers_dir();
    fs::create_dir_all(&dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join(format!("{clean}.toml"));
    if path.exists() {
        return Err(format!("Custom driver already exists at {}", path.display()));
    }

    let template = format!(
        r#"# Custom tapy driver — loaded automatically from ~/.tapy/drivers/
# Test with:
#   tapy inspect {clean}://demo
#   tapy act {clean}://demo status
#   tapy watch {clean}://demo status --every 10s
#
# Environment variables passed safely to every command:
#   $TAPY_URI, $TAPY_TARGET, $TAPY_ACTION, $TAPY_PAYLOAD, $TAPY_DRIVER
# You can also use shell-quoted placeholders: {{{{target}}}}, {{{{payload}}}}, {{{{uri}}}}

name = "{clean}"
scheme = "{clean}://"
summary = "Custom driver for {clean}"
introspect = "printf 'Target: %s\\n' \"$TAPY_TARGET\""

[actions.status]
tier = "read"
description = "Read current target status"
cmd = "printf 'status=ok target=%s payload=%s\\n' \"$TAPY_TARGET\" \"$TAPY_PAYLOAD\""

[actions.run]
tier = "mutate"
description = "Trigger a state-changing action (prompts [y/N])"
cmd = "printf 'mutated target=%s payload=%s\\n' \"$TAPY_TARGET\" \"$TAPY_PAYLOAD\""

[actions.reset]
tier = "destructive"
description = "Reset or delete target state (requires typing CONFIRM)"
cmd = "printf 'reset target=%s\\n' \"$TAPY_TARGET\""
"#
    );

    fs::write(&path, template)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverBuilderReply {
    Ask(Vec<String>),
    Ready {
        name: String,
        toml: String,
        test_cmd: String,
    },
}

pub fn parse_driver_builder_reply(raw: &str) -> Result<DriverBuilderReply, String> {
    let json = extract_json_object(raw)
        .ok_or_else(|| format!("AI response did not contain valid JSON:\n{}", truncate(raw, 400)))?;
    let status = json.get_str("status").unwrap_or("");
    if status == "ask" {
        let qs: Vec<String> = json
            .get("questions")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if !qs.is_empty() {
            return Ok(DriverBuilderReply::Ask(qs));
        }
    }
    if let Some(toml) = json.get_str("toml").filter(|s| !s.trim().is_empty()) {
        let name = json
            .get_str("name")
            .unwrap_or("custom")
            .trim()
            .to_ascii_lowercase();
        let test_cmd = json
            .get_str("test_cmd")
            .unwrap_or("")
            .trim()
            .to_string();
        return Ok(DriverBuilderReply::Ready {
            name,
            toml: toml.to_string(),
            test_cmd,
        });
    }
    Err(format!("Unexpected builder JSON shape: {}", truncate(raw, 400)))
}

/// Interactive AI-guided custom driver builder (`tapy drivers --create [description]`).
/// Asks targeted clarifying questions first (URL/CLI/env var names/actions — never raw secrets),
/// validates the generated TOML & safety tiers, and lets you approve or revise before saving.
pub fn run_ai_driver_builder(initial_desc: &str, auto_yes: bool) -> Result<(), String> {
    let backend = LlmBackend::discover_or_authorize(false, auto_yes)?;

    let description = if initial_desc.trim().is_empty() {
        eprint!("\x1b[1;36mWhat do you want tapy to tap?\x1b[0m (e.g. Home Assistant, Jira, custom script): ");
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("failed reading input: {e}"))?;
        line.trim().to_string()
    } else {
        initial_desc.trim().to_string()
    };

    if description.is_empty() {
        return Err("Description cannot be empty.".into());
    }

    println!(
        "\x1b[1;36mtapy drivers --create\x1b[0m \x1b[2m· {} ({})\x1b[0m\n",
        backend.label, backend.model
    );

    let system_prompt = r#"You are tapy's interactive Custom Driver Builder.
Your job is to help the user create a clean, safe `~/.tapy/drivers/<name>.toml` driver WITHOUT them writing TOML or Rust.

CRITICAL RULES:
1. NEVER guess missing endpoints, URLs, CLI commands, or auth env var names. If key details are missing, ask 1 to 3 short, specific questions FIRST.
2. NEVER ask the user to paste raw passwords, tokens, or API keys — only ask for environment variable NAMES (e.g. `$HA_TOKEN`, `$SLACK_WEBHOOK_URL`).
3. Always respond with a SINGLE JSON object (no prose outside JSON):
   - When you need clarification first (recommended on turn 1 if anything is ambiguous):
     {"status": "ask", "questions": ["Short question 1?", "Short question 2?"]}
   - Once you have enough details to produce an accurate driver:
     {"status": "ready", "name": "<lowercase_slug>", "toml": "<full valid TOML>", "test_cmd": "tapy inspect <slug>://..."}

TOML DRIVER FORMAT:
```toml
name = "<slug>"
scheme = "<slug>://"
summary = "<one-line summary>"
introspect = "<safe read-only shell command>"

[actions.<action_name>]
tier = "read" | "mutate" | "destructive"
description = "<brief description>"
cmd = "<shell command using $TAPY_TARGET and $TAPY_PAYLOAD env vars>"
```
SAFETY RULES FOR GENERATED TOML:
- Read-only queries/GET/list/status -> `tier = "read"`
- State-changing POST/PUT/toggle/send/create -> `tier = "mutate"`
- Delete/reset/wipe/stop-prod -> `tier = "destructive"`
- Pass user inputs safely via double-quoted `$TAPY_TARGET` and `$TAPY_PAYLOAD` environment variables (avoid raw unquoted interpolation).
- Never hardcode secrets; reference `$ENV_VAR`."#;

    let mut history = vec![
        ChatMessage::system(system_prompt),
        ChatMessage::user(format!("I want to create a custom tapy driver for: {description}")),
    ];

    for _round in 0..6 {
        let spinner = Spinner::start(format!("designing driver with {}…", backend.label));
        let raw = backend.complete(&history);
        spinner.stop();
        let raw = raw?;
        history.push(ChatMessage::assistant(raw.clone()));

        match parse_driver_builder_reply(&raw)? {
            DriverBuilderReply::Ask(questions) => {
                println!("\x1b[1mA few quick questions so I don't guess:\x1b[0m");
                let mut answers = Vec::new();
                for (idx, q) in questions.iter().enumerate() {
                    println!("  \x1b[1;36m{}.\x1b[0m {q}", idx + 1);
                    eprint!("     \x1b[2m>\x1b[0m ");
                    let _ = io::stderr().flush();
                    let mut ans = String::new();
                    io::stdin()
                        .read_line(&mut ans)
                        .map_err(|e| format!("failed reading answer: {e}"))?;
                    answers.push(format!("Q{}: {q}\nA{}: {}", idx + 1, idx + 1, ans.trim()));
                }
                println!();
                history.push(ChatMessage::user(format!(
                    "User answers:\n{}\n\nIf you have enough info now, return status='ready' with the complete TOML driver.",
                    answers.join("\n")
                )));
            }
            DriverBuilderReply::Ready {
                name,
                toml,
                test_cmd,
            } => {
                let clean_slug: String = name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                let slug = if clean_slug.is_empty() {
                    "custom".to_string()
                } else {
                    clean_slug
                };
                let dest = custom_drivers_dir().join(format!("{slug}.toml"));

                // Validate parsed TOML and display exact safety tiers before asking to save!
                let parsed = parse_custom_driver_toml(&toml, &dest)?;
                println!("\x1b[1;36m─── Preview: {} ───\x1b[0m", dest.display());
                println!("{toml}");
                println!("\x1b[1;36m────────────────────────────────────\x1b[0m");
                println!(
                    "\x1b[1mParsed scheme:\x1b[0m {}  ·  \x1b[1mActions ({}):\x1b[0m",
                    parsed.scheme,
                    parsed.actions.len()
                );
                for (act, def) in &parsed.actions {
                    println!("  • {:<14} [{}] {}", act, def.tier, def.description);
                }
                println!();

                eprint!("Save this driver? [y]es / [n]o / or type feedback to revise: ");
                let _ = io::stderr().flush();
                let mut choice = String::new();
                io::stdin()
                    .read_line(&mut choice)
                    .map_err(|e| format!("failed reading choice: {e}"))?;
                let trimmed = choice.trim();
                let low = trimmed.to_ascii_lowercase();

                if low == "y" || low == "yes" {
                    let dir = custom_drivers_dir();
                    fs::create_dir_all(&dir)
                        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
                    fs::write(&dest, format!("{}\n", toml.trim()))
                        .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
                    println!(
                        "\n\x1b[1;32m✓ Saved custom driver!\x1b[0m ({})",
                        dest.display()
                    );
                    if !test_cmd.is_empty() {
                        println!("  Try it now: \x1b[1m{test_cmd}\x1b[0m");
                    } else {
                        println!(
                            "  Try it now: \x1b[1mtapy inspect {}demo\x1b[0m",
                            parsed.scheme
                        );
                    }
                    return Ok(());
                } else if low == "n" || low == "no" || low == "q" || low == "cancel" {
                    println!("Cancelled — nothing was saved.");
                    return Ok(());
                } else {
                    let feedback = if low == "r" || low == "revise" {
                        eprint!("What would you like to change? > ");
                        let _ = io::stderr().flush();
                        let mut fb = String::new();
                        io::stdin()
                            .read_line(&mut fb)
                            .map_err(|e| format!("failed reading feedback: {e}"))?;
                        fb.trim().to_string()
                    } else {
                        trimmed.to_string()
                    };
                    history.push(ChatMessage::user(format!(
                        "Please revise the TOML driver based on this feedback: {feedback}\nReturn status='ready' with the updated TOML."
                    )));
                }
            }
        }
    }

    Err("Reached maximum driver-builder turns without saving.".into())
}

pub fn parse_custom_driver_toml(content: &str, source_path: &Path) -> Result<CustomDriver, String> {
    let mut name = String::new();
    let mut scheme = String::new();
    let mut summary = String::new();
    let mut introspect_cmd: Option<String> = None;
    let mut actions: BTreeMap<String, CustomActionDef> = BTreeMap::new();
    let mut current_action: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = &line[1..line.len() - 1].trim();
            if let Some(act_name) = section.strip_prefix("actions.") {
                let key = act_name.trim().to_ascii_lowercase();
                if !key.is_empty() {
                    actions.entry(key.clone()).or_insert_with(|| CustomActionDef {
                        tier: SafetyTier::Mutate, // fail-closed default
                        cmd: String::new(),
                        description: String::new(),
                    });
                    current_action = Some(key);
                    continue;
                }
            }
            current_action = None;
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = unquote_toml_str(v.trim());

        if let Some(ref act_key) = current_action {
            if let Some(def) = actions.get_mut(act_key) {
                match key {
                    "tier" | "safety" => {
                        def.tier = match val.to_ascii_lowercase().as_str() {
                            "read" => SafetyTier::Read,
                            "destructive" => SafetyTier::Destructive,
                            _ => SafetyTier::Mutate,
                        };
                    }
                    "cmd" | "command" => def.cmd = val,
                    "description" | "desc" => def.description = val,
                    _ => {}
                }
            }
        } else {
            match key {
                "name" => name = val,
                "scheme" => scheme = val,
                "summary" | "description" => summary = val,
                "introspect" => {
                    if !val.is_empty() {
                        introspect_cmd = Some(val);
                    }
                }
                _ => {}
            }
        }
    }

    if name.is_empty() {
        name = source_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("custom")
            .to_string();
    }
    if scheme.is_empty() {
        scheme = format!("{name}://");
    } else if !scheme.contains("://") {
        scheme = format!("{scheme}://");
    }
    if summary.is_empty() {
        summary = format!("Custom user driver ({scheme})");
    }

    // Drop any action blocks missing a command.
    actions.retain(|_, v| !v.cmd.trim().is_empty());

    Ok(CustomDriver {
        driver_name: name,
        scheme,
        summary,
        introspect_cmd,
        actions,
        source_path: source_path.to_path_buf(),
    })
}

fn unquote_toml_str(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    } else if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn render_command(tpl: &str, uri: &str, target: &str, payload: &str) -> String {
    tpl.replace("{{uri}}", &shell_quote(uri))
        .replace("{{target}}", &shell_quote(target))
        .replace("{{payload}}", &shell_quote(payload))
}

fn run_custom_shell(
    cmd_tpl: &str,
    driver_name: &str,
    uri: &str,
    target: &str,
    action: &str,
    payload: &str,
) -> Result<String, String> {
    let rendered = render_command(cmd_tpl, uri, target, payload);
    let out = Command::new("sh")
        .arg("-c")
        .arg(&rendered)
        .env("TAPY_DRIVER", driver_name)
        .env("TAPY_URI", uri)
        .env("TAPY_TARGET", target)
        .env("TAPY_ACTION", action)
        .env("TAPY_PAYLOAD", payload)
        .output()
        .map_err(|e| format!("failed running custom driver '{driver_name}': {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() {
            format!("custom driver '{driver_name}' exited with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(if stdout.is_empty() {
        "(ok)".to_string()
    } else {
        stdout
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_custom_driver_enforces_safety_tiers_and_runs_safely() {
        let toml = r#"
name = "rig"
scheme = "rig://"
summary = "Lab sensor rig"
introspect = "echo intro:$TAPY_TARGET"

[actions.ping]
tier = "read"
cmd = "printf 'pong:%s:%s' \"$TAPY_TARGET\" \"$TAPY_PAYLOAD\""

[actions.flash]
cmd = "echo flashing {{target}}"

[actions.wipe]
tier = "destructive"
cmd = "echo wiping {{target}}"
"#;
        let drv = parse_custom_driver_toml(toml, Path::new("/tmp/rig.toml")).unwrap();
        assert_eq!(drv.display_name(), "rig");
        assert!(drv.can_handle("rig://bench-1"));
        assert!(!drv.can_handle("other://bench-1"));

        let read_req = ActionRequest {
            uri: "rig://bench-1".into(),
            action: "ping".into(),
            payload: "v1".into(),
        };
        assert_eq!(drv.classify_safety(&read_req), SafetyTier::Read);

        // Missing tier defaults fail-closed to Mutate.
        let mut_req = ActionRequest {
            uri: "rig://bench-1".into(),
            action: "flash".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&mut_req), SafetyTier::Mutate);

        let dest_req = ActionRequest {
            uri: "rig://bench-1".into(),
            action: "wipe".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&dest_req), SafetyTier::Destructive);

        let res = drv.act(&read_req).unwrap();
        assert!(res.ok);
        assert_eq!(res.output, "pong:bench-1:v1");

        // Verify AI builder JSON reply parser (both clarify & ready states)
        let ask_raw = r#"{"status":"ask","questions":["What is your base URL?","Which env var holds the token?"]}"#;
        assert_eq!(
            parse_driver_builder_reply(ask_raw).unwrap(),
            DriverBuilderReply::Ask(vec![
                "What is your base URL?".into(),
                "Which env var holds the token?".into()
            ])
        );
        let ready_raw = r#"{"status":"ready","name":"hue","toml":"name = \"hue\"\nscheme = \"hue://\"\n[actions.list]\ntier = \"read\"\ncmd = \"echo ok\"","test_cmd":"tapy inspect hue://lights"}"#;
        match parse_driver_builder_reply(ready_raw).unwrap() {
            DriverBuilderReply::Ready { name, test_cmd, .. } => {
                assert_eq!(name, "hue");
                assert_eq!(test_cmd, "tapy inspect hue://lights");
            }
            _ => panic!("expected Ready"),
        }
    }
}
