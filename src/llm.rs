use std::collections::BTreeMap;
use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::json::{parse_json, JsonValue};
use crate::memory::{load_config, record_approved_brain};
use crate::sniffers::ports::is_port_open;

#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".to_string(),
            content: content.into(),
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: content.into(),
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".to_string(),
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliBrainKind {
    Agy,
    Claude,
    Codex,
    Gemini,
    Opencode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderKind {
    Anthropic,
    OpenAiCompat {
        endpoint: String,
    },
    InstalledCli {
        kind: CliBrainKind,
        bin_path: PathBuf,
    },
}

#[derive(Debug, Clone)]
pub struct LlmBackend {
    /// Short stable identifier used in config & `TAPY_PROVIDER`, e.g. `agy`, `claude`, `ollama`, `gemini`.
    pub id: String,
    pub label: String,
    pub detail: String,
    pub model: String,
    pub api_key: Option<String>,
    pub provider: ProviderKind,
}

impl LlmBackend {
    /// Discovers ALL ready AI brains on this machine:
    /// 1. Installed AI CLIs (`agy`, `claude`, `codex`, `gemini`, `opencode`) — zero API keys needed
    /// 2. Local LLM runtimes (`ollama`, `lmstudio`)
    /// 3. Cloud API keys (`anthropic`, `openai`, `gemini-api`, `openrouter`)
    pub fn discover_all() -> Vec<Self> {
        let cfg = load_config();
        let model_override = env::var("TAPY_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or(cfg.model);

        let mut all = Vec::new();
        // Cloud API keys
        if let Some(b) = detect_anthropic(&model_override) {
            all.push(b);
        }
        if let Some(b) = detect_openai(&model_override) {
            all.push(b);
        }
        if let Some(b) = detect_gemini_api(&model_override) {
            all.push(b);
        }
        if let Some(b) = detect_openrouter(&model_override) {
            all.push(b);
        }
        // Local runtimes
        if let Some(b) = detect_ollama(&model_override) {
            all.push(b);
        }
        if let Some(b) = detect_lmstudio(&model_override) {
            all.push(b);
        }
        // First-class installed AI CLIs (already authenticated on user's machine)
        for cli in detect_installed_cli_brains(&model_override) {
            all.push(cli);
        }
        all
    }

    /// Zero-config brain resolver with one-time user permission:
    /// - If `TAPY_PROVIDER` is explicitly set -> uses it immediately.
    /// - If a saved & approved brain in `~/.tapy/config.toml` is ready -> uses it silently.
    /// - Otherwise shows all detected brains (including installed CLIs like `agy`, `claude`, `codex`)
    ///   and asks ONE simple permission question, saving your choice so you're never asked again!
    pub fn discover_or_authorize(non_interactive: bool, auto_yes: bool) -> Result<Self, String> {
        let all = Self::discover_all();
        if all.is_empty() {
            return Err(
                "No AI brain detected (no installed AI CLI like agy/claude/codex/gemini/opencode, no running Ollama, and no API key). Run `tapy setup`."
                    .to_string(),
            );
        }

        // 1. Explicit env override always wins.
        if let Ok(pref) = env::var("TAPY_PROVIDER") {
            let p = pref.trim().to_ascii_lowercase();
            if let Some(b) = all.iter().find(|b| b.id == p) {
                return Ok(b.clone());
            }
            return Err(format!(
                "TAPY_PROVIDER='{p}' is not available. Detected brains: {}",
                all.iter().map(|b| b.id.as_str()).collect::<Vec<_>>().join(", ")
            ));
        }

        // 2. Saved & approved default brain -> instant, zero prompts!
        let cfg = load_config();
        if let Some(ref saved) = cfg.brain {
            if let Some(b) = all.iter().find(|b| b.id == *saved) {
                return Ok(b.clone());
            }
        }

        // 3. First-time permission gate!
        if auto_yes {
            let chosen = all[0].clone();
            let _ = record_approved_brain(&chosen.id, true);
            return Ok(chosen);
        }

        if non_interactive {
            let list: Vec<&str> = all.iter().map(|b| b.id.as_str()).collect();
            return Err(format!(
                "Detected AI brain(s) [{}] but none is authorized yet. Run `tapy setup` interactively or pass `--yes` / `TAPY_PROVIDER={}`.",
                list.join(", "),
                all[0].id
            ));
        }

        prompt_brain_permission(&all)
    }

    pub fn complete(&self, messages: &[ChatMessage]) -> Result<String, String> {
        match &self.provider {
            ProviderKind::Anthropic => self.call_anthropic(messages),
            ProviderKind::OpenAiCompat { endpoint } => self.call_openai_compat(endpoint, messages),
            ProviderKind::InstalledCli { kind, bin_path } => {
                self.call_installed_cli(kind, bin_path, messages)
            }
        }
    }

    fn call_installed_cli(
        &self,
        kind: &CliBrainKind,
        bin_path: &PathBuf,
        messages: &[ChatMessage],
    ) -> Result<String, String> {
        let flattened = flatten_messages_for_cli(messages);
        let args = build_cli_brain_args(kind, &self.model, &flattened);

        let out = Command::new(bin_path)
            .args(&args)
            .output()
            .map_err(|e| format!("failed invoking {} ({}): {e}", self.label, bin_path.display()))?;

        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();

        // Self-heal when `agy` has no default model configured: probe `agy models` and retry once.
        if !out.status.success()
            && *kind == CliBrainKind::Agy
            && (self.model.is_empty() || self.model == "default")
            && (stderr.contains("plan model not specified")
                || stdout.contains("plan model not specified"))
        {
            if let Some(detected_model) = probe_first_agy_model(bin_path) {
                let retry_args = build_cli_brain_args(kind, &detected_model, &flattened);
                if let Ok(retry_out) = Command::new(bin_path).args(&retry_args).output() {
                    let r_stdout = String::from_utf8_lossy(&retry_out.stdout).trim().to_string();
                    let r_stderr = String::from_utf8_lossy(&retry_out.stderr).trim().to_string();
                    if retry_out.status.success() && !r_stdout.is_empty() {
                        return Ok(r_stdout);
                    }
                    return Err(format!(
                        "{} (retried with --model {}) exited with {}: {}",
                        self.label,
                        detected_model,
                        retry_out.status,
                        if r_stderr.is_empty() { r_stdout } else { r_stderr }
                    ));
                }
            }
            return Err(format!(
                "agy needs a model specified (`plan model not specified`). Run `agy models`, then `tapy setup --model <model_id>` (or switch brain with `tapy setup --use codex`)."
            ));
        }

        if !out.status.success() {
            return Err(format!(
                "{} exited with {}: {}",
                self.label,
                out.status,
                if stderr.is_empty() { stdout } else { stderr }
            ));
        }

        if stdout.is_empty() {
            return Err(format!("{} returned empty output", self.label));
        }

        Ok(stdout)
    }

    fn call_openai_compat(&self, endpoint: &str, messages: &[ChatMessage]) -> Result<String, String> {
        let msg_values: Vec<JsonValue> = messages
            .iter()
            .map(|m| {
                let mut obj = BTreeMap::new();
                obj.insert("role".into(), JsonValue::String(m.role.clone()));
                obj.insert("content".into(), JsonValue::String(m.content.clone()));
                JsonValue::Object(obj)
            })
            .collect();

        let mut body = BTreeMap::new();
        body.insert("model".into(), JsonValue::String(self.model.clone()));
        body.insert("messages".into(), JsonValue::Array(msg_values));
        body.insert("temperature".into(), JsonValue::Number(0.1));

        let payload = JsonValue::Object(body).to_json_string();
        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        if let Some(key) = &self.api_key {
            headers.push(("Authorization".to_string(), format!("Bearer {key}")));
        }

        let resp_text = curl_post_json(endpoint, &headers, &payload)?;
        let json = parse_json(&resp_text)
            .map_err(|e| format!("Invalid JSON from {}: {e}\nRaw: {resp_text}", self.label))?;

        if let Some(err) = json.get("error") {
            return Err(format!("{} API error: {}", self.label, err.to_json_string()));
        }

        json.get("choices")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .and_then(|first| first.get("message"))
            .and_then(|msg| msg.get_str("content"))
            .map(|s| s.to_string())
            .ok_or_else(|| format!("Unexpected response shape from {}: {resp_text}", self.label))
    }

    fn call_anthropic(&self, messages: &[ChatMessage]) -> Result<String, String> {
        let mut system_parts = Vec::new();
        let mut chat_msgs = Vec::new();

        for m in messages {
            if m.role == "system" {
                system_parts.push(m.content.as_str());
            } else {
                let mut obj = BTreeMap::new();
                obj.insert("role".into(), JsonValue::String(m.role.clone()));
                obj.insert("content".into(), JsonValue::String(m.content.clone()));
                chat_msgs.push(JsonValue::Object(obj));
            }
        }

        let mut body = BTreeMap::new();
        body.insert("model".into(), JsonValue::String(self.model.clone()));
        body.insert("max_tokens".into(), JsonValue::Number(1024.0));
        if !system_parts.is_empty() {
            body.insert("system".into(), JsonValue::String(system_parts.join("\n\n")));
        }
        body.insert("messages".into(), JsonValue::Array(chat_msgs));

        let payload = JsonValue::Object(body).to_json_string();
        let api_key = self
            .api_key
            .clone()
            .ok_or_else(|| "ANTHROPIC_API_KEY missing".to_string())?;
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("x-api-key".to_string(), api_key),
            ("anthropic-version".to_string(), "2023-06-01".to_string()),
        ];

        let resp_text = curl_post_json("https://api.anthropic.com/v1/messages", &headers, &payload)?;
        let json = parse_json(&resp_text)
            .map_err(|e| format!("Invalid JSON from Anthropic: {e}\nRaw: {resp_text}"))?;

        if let Some(err) = json.get("error") {
            return Err(format!("Anthropic API error: {}", err.to_json_string()));
        }

        let text = json
            .get("content")
            .and_then(|c| c.as_array())
            .map(|blocks| {
                blocks
                    .iter()
                    .filter_map(|b| b.get_str("text"))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .filter(|s| !s.is_empty());

        text.ok_or_else(|| format!("Unexpected response shape from Anthropic: {resp_text}"))
    }
}

/// Interactive one-time permission prompt when tapy detects ready AI brains on the system.
pub fn prompt_brain_permission(brains: &[LlmBackend]) -> Result<LlmBackend, String> {
    eprintln!("\x1b[1;36mtapy\x1b[0m detected ready AI brain(s) on your system:");
    for (idx, b) in brains.iter().enumerate() {
        eprintln!(
            "  \x1b[1m[{}]\x1b[0m {:<16} \x1b[2m({} · {})\x1b[0m",
            idx + 1,
            b.label,
            b.id,
            b.detail
        );
    }

    let chosen = if brains.len() == 1 {
        eprint!(
            "\nAllow tapy to use \x1b[1m{}\x1b[0m as your default AI brain? [Y/n]: ",
            brains[0].label
        );
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("failed reading input: {e}"))?;
        let ans = line.trim().to_ascii_lowercase();
        if ans == "n" || ans == "no" {
            return Err("Brain authorization declined by user.".to_string());
        }
        brains[0].clone()
    } else {
        eprint!(
            "\nPick a brain [1-{}] to authorize as default (Enter = 1, 'n' to cancel): ",
            brains.len()
        );
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("failed reading input: {e}"))?;
        let ans = line.trim().to_ascii_lowercase();
        if ans == "n" || ans == "no" {
            return Err("Brain authorization declined by user.".to_string());
        }
        let idx = if ans.is_empty() {
            0
        } else {
            ans.parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .filter(|&i| i < brains.len())
                .ok_or_else(|| format!("Invalid selection '{ans}'"))?
        };
        brains[idx].clone()
    };

    match record_approved_brain(&chosen.id, true) {
        Ok(path) => eprintln!(
            "\x1b[32m✓\x1b[0m Saved '{}' as default brain in {}\n",
            chosen.id,
            path.display()
        ),
        Err(e) => eprintln!(
            "\x1b[33m!\x1b[0m Using '{}' for this session (could not save config: {e})\n",
            chosen.id
        ),
    }

    Ok(chosen)
}

fn probe_first_agy_model(bin_path: &PathBuf) -> Option<String> {
    let out = Command::new(bin_path).arg("models").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_first_model_id(&text)
}

fn parse_first_model_id(output: &str) -> Option<String> {
    for raw_line in output.lines() {
        let line = raw_line.trim().trim_start_matches(['*', '-', '•', ' ']);
        if line.is_empty() || line.starts_with("NAME") || line.starts_with("MODEL") || line.starts_with("ID") {
            continue;
        }
        // Prefer tokens containing a recognized model prefix or hyphen/slash slug.
        for tok in line.split_whitespace() {
            let clean = tok.trim_matches(|c: char| c == '(' || c == ')' || c == ',' || c == ':');
            let low = clean.to_ascii_lowercase();
            if low.starts_with("gemini")
                || low.starts_with("claude")
                || low.starts_with("gpt")
                || low.starts_with("o3")
                || low.starts_with("o4")
                || low.contains("sonnet")
                || low.contains("flash")
            {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn build_cli_brain_args(kind: &CliBrainKind, model: &str, prompt: &str) -> Vec<String> {
    let has_model = !model.is_empty() && model != "default";
    let mut args = Vec::new();
    match kind {
        CliBrainKind::Agy => {
            args.push("--output-format".into());
            args.push("text".into());
            args.push("--disable-slash-commands".into());
            if has_model {
                args.push("--model".into());
                args.push(model.into());
            }
            // `--print` takes the prompt value directly (`--print=<prompt>` avoids flag-parsing ambiguity).
            args.push(format!("--print={prompt}"));
        }
        CliBrainKind::Claude => {
            args.push("--output-format".into());
            args.push("text".into());
            if has_model {
                args.push("--model".into());
                args.push(model.into());
            }
            args.push("-p".into());
            args.push(prompt.into());
        }
        CliBrainKind::Codex => {
            args.push("exec".into());
            if has_model {
                args.push("-m".into());
                args.push(model.into());
            }
            args.push(prompt.into());
        }
        CliBrainKind::Gemini => {
            if has_model {
                args.push("-m".into());
                args.push(model.into());
            }
            args.push("-p".into());
            args.push(prompt.into());
        }
        CliBrainKind::Opencode => {
            args.push("run".into());
            if has_model {
                args.push("-m".into());
                args.push(model.into());
            }
            args.push(prompt.into());
        }
    }
    args
}

fn flatten_messages_for_cli(messages: &[ChatMessage]) -> String {
    let mut out = String::new();
    for m in messages {
        match m.role.as_str() {
            "system" => {
                out.push_str("[SYSTEM INSTRUCTIONS]\n");
                out.push_str(&m.content);
                out.push_str("\n\n");
            }
            "user" => {
                out.push_str("[USER]\n");
                out.push_str(&m.content);
                out.push_str("\n\n");
            }
            "assistant" => {
                out.push_str("[ASSISTANT]\n");
                out.push_str(&m.content);
                out.push_str("\n\n");
            }
            _ => {}
        }
    }
    out.push_str("Respond now with a single JSON object per the SYSTEM INSTRUCTIONS above.");
    out
}

fn find_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    // Also check common user bin locations on macOS/Linux (`~/.local/bin`)
    if let Some(home) = env::var_os("HOME") {
        let local_bin = PathBuf::from(home).join(".local/bin").join(bin);
        if local_bin.is_file() {
            return Some(local_bin);
        }
    }
    None
}

fn detect_installed_cli_brains(model_override: &Option<String>) -> Vec<LlmBackend> {
    let specs: &[(&str, &str, CliBrainKind)] = &[
        ("agy", "Antigravity CLI", CliBrainKind::Agy),
        ("claude", "Claude Code CLI", CliBrainKind::Claude),
        ("codex", "Codex CLI", CliBrainKind::Codex),
        ("gemini", "Gemini CLI", CliBrainKind::Gemini),
        ("opencode", "OpenCode CLI", CliBrainKind::Opencode),
    ];

    let mut found = Vec::new();
    for (bin, label, kind) in specs {
        if let Some(path) = find_on_path(bin) {
            found.push(LlmBackend {
                id: (*bin).to_string(),
                label: (*label).to_string(),
                detail: path.display().to_string(),
                model: model_override
                    .clone()
                    .unwrap_or_else(|| "default".to_string()),
                api_key: None,
                provider: ProviderKind::InstalledCli {
                    kind: kind.clone(),
                    bin_path: path,
                },
            });
        }
    }
    found
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn detect_anthropic(model_override: &Option<String>) -> Option<LlmBackend> {
    let key = non_empty_env("ANTHROPIC_API_KEY")?;
    Some(LlmBackend {
        id: "anthropic".to_string(),
        label: "Anthropic API".to_string(),
        detail: "ANTHROPIC_API_KEY".to_string(),
        model: model_override
            .clone()
            .unwrap_or_else(|| "claude-sonnet-4-5".to_string()),
        api_key: Some(key),
        provider: ProviderKind::Anthropic,
    })
}

fn detect_openai(model_override: &Option<String>) -> Option<LlmBackend> {
    let key = non_empty_env("OPENAI_API_KEY")?;
    Some(LlmBackend {
        id: "openai".to_string(),
        label: "OpenAI API".to_string(),
        detail: "OPENAI_API_KEY".to_string(),
        model: model_override
            .clone()
            .unwrap_or_else(|| "gpt-4o-mini".to_string()),
        api_key: Some(key),
        provider: ProviderKind::OpenAiCompat {
            endpoint: "https://api.openai.com/v1/chat/completions".to_string(),
        },
    })
}

fn detect_gemini_api(model_override: &Option<String>) -> Option<LlmBackend> {
    let key = non_empty_env("GEMINI_API_KEY")?;
    Some(LlmBackend {
        id: "gemini-api".to_string(),
        label: "Google Gemini API".to_string(),
        detail: "GEMINI_API_KEY".to_string(),
        model: model_override
            .clone()
            .unwrap_or_else(|| "gemini-2.5-flash".to_string()),
        api_key: Some(key),
        provider: ProviderKind::OpenAiCompat {
            endpoint: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
                .to_string(),
        },
    })
}

fn detect_openrouter(model_override: &Option<String>) -> Option<LlmBackend> {
    let key = non_empty_env("OPENROUTER_API_KEY")?;
    Some(LlmBackend {
        id: "openrouter".to_string(),
        label: "OpenRouter API".to_string(),
        detail: "OPENROUTER_API_KEY".to_string(),
        model: model_override
            .clone()
            .unwrap_or_else(|| "openai/gpt-4o-mini".to_string()),
        api_key: Some(key),
        provider: ProviderKind::OpenAiCompat {
            endpoint: "https://openrouter.ai/api/v1/chat/completions".to_string(),
        },
    })
}

fn detect_ollama(model_override: &Option<String>) -> Option<LlmBackend> {
    if !is_port_open(11434) {
        return None;
    }
    let model = model_override
        .clone()
        .or_else(probe_first_ollama_model)
        .unwrap_or_else(|| "llama3.2".to_string());
    Some(LlmBackend {
        id: "ollama".to_string(),
        label: "Ollama (local)".to_string(),
        detail: "127.0.0.1:11434".to_string(),
        model,
        api_key: None,
        provider: ProviderKind::OpenAiCompat {
            endpoint: "http://127.0.0.1:11434/v1/chat/completions".to_string(),
        },
    })
}

fn detect_lmstudio(model_override: &Option<String>) -> Option<LlmBackend> {
    if !is_port_open(1234) {
        return None;
    }
    Some(LlmBackend {
        id: "lmstudio".to_string(),
        label: "LM Studio (local)".to_string(),
        detail: "127.0.0.1:1234".to_string(),
        model: model_override
            .clone()
            .unwrap_or_else(|| "local-model".to_string()),
        api_key: None,
        provider: ProviderKind::OpenAiCompat {
            endpoint: "http://127.0.0.1:1234/v1/chat/completions".to_string(),
        },
    })
}

fn probe_first_ollama_model() -> Option<String> {
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "2", "http://127.0.0.1:11434/api/tags"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let json = parse_json(&String::from_utf8_lossy(&out.stdout)).ok()?;
    json.get("models")?
        .as_array()?
        .first()?
        .get_str("name")
        .map(String::from)
}

fn curl_post_json(
    url: &str,
    headers: &[(String, String)],
    body: &str,
) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "--max-time", "45", "-X", "POST", "--data-binary", "@-"]);
    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    cmd.arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning curl for LLM call: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(body.as_bytes())
            .map_err(|e| format!("failed sending payload to curl: {e}"))?;
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for curl: {e}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("curl exited with status {}", out.status)
        } else {
            stderr
        });
    }

    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_non_interactive_args_for_cli_brains() {
        let agy = build_cli_brain_args(&CliBrainKind::Agy, "default", "hello");
        assert_eq!(
            agy,
            vec!["--output-format", "text", "--disable-slash-commands", "--print=hello"]
        );

        let claude = build_cli_brain_args(&CliBrainKind::Claude, "sonnet", "hello");
        assert_eq!(
            claude,
            vec!["--output-format", "text", "--model", "sonnet", "-p", "hello"]
        );

        let gemini = build_cli_brain_args(&CliBrainKind::Gemini, "default", "hello");
        assert_eq!(gemini, vec!["-p", "hello"]);

        let sample = "Available models:\n  * gemini-2.5-flash  Fast model\n  claude-sonnet-4-5\n";
        assert_eq!(
            parse_first_model_id(sample).as_deref(),
            Some("gemini-2.5-flash")
        );
    }
}
