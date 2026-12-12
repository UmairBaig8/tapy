use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::json::{parse_json, JsonValue};
#[cfg(target_os = "macos")]
use crate::memory::tapy_home;
use crate::memory::{load_config, save_brain_routing, TapyConfig};
use crate::sniffers::ports::is_port_open;
#[cfg(target_os = "macos")]
use crate::spinner::Spinner;
use crate::vision::{encode_base64, mime_type_for_image};

#[cfg(target_os = "macos")]
const APPLE_AI_HELPER_SWIFT: &str = include_str!("apple_ai_helper.swift");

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
    CommandCode,
    Hermes,
    Goose,
    Amp,
    CustomTemplate { template: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderKind {
    Anthropic,
    OpenAiCompat {
        endpoint: String,
    },
    AppleIntelligence,
    InstalledCli {
        kind: CliBrainKind,
        bin_path: PathBuf,
    },
}

/// Task category used by tapy's zero-config multi-brain router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskIntent {
    /// Quick status, macOS, calendar, watch ticks, short summaries -> prefers $0 local brains (apple-ai, ollama/phi).
    Quick,
    /// Code analysis, diffs, debugging, infra/cloud/DB multi-step work, specialist personas -> prefers strong coding CLIs / Cloud APIs.
    Coding,
    /// Screen or image inspection (`tapy see`) -> skips text-only brains (like apple-ai), prefers multimodal brains.
    Vision,
}

/// Classifies a natural-language prompt into `Quick` vs `Coding` for zero-config multi-model routing.
pub fn classify_prompt_intent(prompt: &str, has_persona: bool) -> TaskIntent {
    if has_persona || prompt.len() > 260 {
        return TaskIntent::Coding;
    }
    let low = prompt.to_ascii_lowercase();
    let coding_signals = [
        "code",
        "bug",
        "fix",
        "refactor",
        "review",
        "diff",
        "commit",
        "pr ",
        "pull request",
        "test",
        "build",
        "compile",
        "error",
        "stack trace",
        "traceback",
        "sql",
        "postgres",
        "docker",
        "k8s",
        "kube",
        "aws",
        "ssh",
        "deploy",
        "architecture",
        "implement",
        "write ",
        "edit ",
        "patch",
        "security",
        "audit",
        "optimize",
        "compare",
        "debug",
        "open ",
        "launch ",
        "minimize",
        "minimise",
        "maximize",
        "maximise",
        "hide ",
        "click ",
        "scroll ",
        "switch to ",
        "bring ",
        "on top",
    ];
    if coding_signals.iter().any(|k| low.contains(k)) {
        TaskIntent::Coding
    } else {
        TaskIntent::Quick
    }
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

static DISCOVER_CACHE: OnceLock<Mutex<Option<(Instant, Vec<LlmBackend>)>>> = OnceLock::new();
const DISCOVER_CACHE_TTL: Duration = Duration::from_secs(30);

impl LlmBackend {
    /// Cached brain discovery (30s TTL) so interactive Hover/Area/Talk requests never pay ~1s of
    /// redundant local port + CLI + Apple Intelligence probes on every turn.
    pub fn discover_all_cached() -> Vec<Self> {
        let lock = DISCOVER_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = lock.lock() {
            if let Some((ts, ref cached)) = *guard {
                if ts.elapsed() < DISCOVER_CACHE_TTL && !cached.is_empty() {
                    return cached.clone();
                }
            }
        }
        let fresh = Self::discover_all();
        if !fresh.is_empty() {
            if let Ok(mut guard) = lock.lock() {
                *guard = Some((Instant::now(), fresh.clone()));
            }
        }
        fresh
    }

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
        // Local runtimes (discovers EVERY installed Ollama model such as phi4, llama3.2, qwen, etc.)
        for b in detect_ollama_models(&model_override) {
            all.push(b);
        }
        if let Some(b) = detect_lmstudio(&model_override) {
            all.push(b);
        }
        if let Some(b) = detect_apple_intelligence() {
            all.push(b);
        }
        // First-class installed AI CLIs (already authenticated on user's machine)
        for cli in detect_installed_cli_brains(&model_override) {
            all.push(cli);
        }
        // Optional user-configured custom CLI brain (`TAPY_CLI_CMD` or `cli_cmd` in config.toml)
        if let Some(b) = detect_custom_cli_brain(&cfg.cli_cmd) {
            all.push(b);
        }
        all
    }

    pub fn is_local_fast(&self) -> bool {
        matches!(self.provider, ProviderKind::AppleIntelligence)
            || self.id == "ollama"
            || self.id.starts_with("ollama:")
            || self.id == "lmstudio"
    }

    pub fn supports_vision(&self) -> bool {
        if matches!(self.provider, ProviderKind::AppleIntelligence) {
            return false;
        }
        // Only treat Ollama models as vision-capable if their model name indicates a VLM,
        // avoiding wasted failed-fallback roundtrips on text-only local models like phi4/llama3.
        if self.id == "ollama" || self.id.starts_with("ollama:") {
            let low = self.model.to_ascii_lowercase();
            return [
                "vision",
                "vl",
                "llava",
                "gemma3",
                "minicpm",
                "moondream",
                "pixtral",
                "bakllava",
                "qwen2.5vl",
                "qwen3-vl",
                "mistral-small3",
            ]
            .iter()
            .any(|tag| low.contains(tag));
        }
        true
    }

    /// Returns any newly discovered brains/models (e.g. a newly pulled `ollama:phi4` or newly installed CLI)
    /// that were not present when the user last configured `tapy`.
    pub fn find_newly_detected(all: &[Self], cfg: &TapyConfig) -> Vec<String> {
        if cfg.seen_brains.is_empty() {
            return Vec::new();
        }
        all.iter()
            .filter(|b| !cfg.seen_brains.iter().any(|s| s == &b.id))
            .map(|b| b.id.clone())
            .collect()
    }

    /// Ranks all detected brains into an ordered primary + automatic fallback chain for a given `TaskIntent`.
    pub fn rank_for_task(all: &[Self], cfg: &TapyConfig, intent: TaskIntent) -> Vec<Self> {
        let mut pool: Vec<Self> = if intent == TaskIntent::Vision {
            all.iter()
                .filter(|b| b.supports_vision())
                .cloned()
                .collect()
        } else {
            all.to_vec()
        };
        if pool.is_empty() {
            pool = all.to_vec();
        }

        let find_by_id = |target: &str, list: &[Self]| -> Option<usize> {
            list.iter().position(|b| {
                b.id == target
                    || (target == "ollama" && b.id.starts_with("ollama:"))
                    || b.model.eq_ignore_ascii_case(target)
            })
        };

        let mode = cfg.brain_mode.as_deref().unwrap_or_else(|| {
            if cfg.brain.is_some() {
                "single"
            } else {
                "auto"
            }
        });

        let mut ordered: Vec<Self> = Vec::with_capacity(pool.len());
        let mut push_list = |csv: &str, rem: &mut Vec<Self>| {
            for item in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(idx) = find_by_id(item, rem) {
                    ordered.push(rem.remove(idx));
                }
            }
        };

        match mode {
            "single" => {
                if let Some(ref b) = cfg.brain {
                    push_list(b, &mut pool);
                }
            }
            "split" => match intent {
                TaskIntent::Quick => {
                    if let Some(ref f) = cfg.fast_brain {
                        push_list(f, &mut pool);
                    }
                    if let Some(ref c) = cfg.coding_brain {
                        push_list(c, &mut pool);
                    }
                }
                TaskIntent::Coding => {
                    if let Some(ref c) = cfg.coding_brain {
                        push_list(c, &mut pool);
                    }
                    if let Some(ref f) = cfg.fast_brain {
                        push_list(f, &mut pool);
                    }
                }
                TaskIntent::Vision => {
                    if let Some(ref v) = cfg.vision_brain {
                        push_list(v, &mut pool);
                    }
                    if let Some(ref c) = cfg.coding_brain {
                        push_list(c, &mut pool);
                    }
                }
            },
            _ => {
                // Zero-config Smart Auto routing:
                // - Quick: $0 local/on-device first (apple-ai, ollama/phi, lmstudio), then CLIs, then Cloud APIs
                // - Coding & Vision: strongest coding CLIs & Cloud APIs first, then local LLMs
                pool.sort_by_key(|b| smart_auto_priority(b, intent));
            }
        }

        // Sort remaining fallbacks cleanly by Smart Auto priority for this intent.
        pool.sort_by_key(|b| smart_auto_priority(b, intent));
        ordered.extend(pool);
        ordered
    }

    /// Zero-config multi-brain resolver returning an ordered primary + fallback chain for `intent`.
    pub fn discover_chain_for_task(intent: TaskIntent) -> Result<Vec<Self>, String> {
        let all = Self::discover_all_cached();
        if all.is_empty() {
            return Err(
                "No AI brain detected (no Apple Intelligence, Ollama, installed AI CLI, or API key). Run `tapy setup`."
                    .to_string(),
            );
        }
        let cfg = load_config();
        let newly = Self::find_newly_detected(&all, &cfg);
        if !newly.is_empty() {
            eprintln!(
                "\x1b[2m  ↳ [new]  detected new brain(s): {} · run `tapy setup` to prioritize\x1b[0m",
                newly.join(", ")
            );
        }
        Ok(Self::rank_for_task(&all, &cfg, intent))
    }

    /// Zero-config brain resolver:
    /// - Honors saved routing (`auto`, `split`, or `single`) in `~/.tapy/config.toml` immediately.
    /// - On very first run with zero config: automatically enables Smart Auto routing across all
    ///   detected brains (local $0 for quick tasks, coding CLI for deep tasks) — zero extra flags!
    pub fn discover_or_authorize(non_interactive: bool, auto_yes: bool) -> Result<Self, String> {
        let all = Self::discover_all();
        if all.is_empty() {
            return Err(
                "No AI brain detected (no Apple Intelligence, Ollama, installed AI CLI, or API key). Run `tapy setup`."
                    .to_string(),
            );
        }

        // Optional silent env override for scripting/CI compatibility.
        if let Ok(pref) = env::var("TAPY_PROVIDER") {
            let p = pref.trim().to_ascii_lowercase();
            if let Some(b) = all
                .iter()
                .find(|b| b.id == p || (p == "ollama" && b.id.starts_with("ollama:")))
            {
                return Ok(b.clone());
            }
        }

        let cfg = load_config();
        let has_config = cfg.brain_mode.is_some() || cfg.brain.is_some();
        if has_config || auto_yes || non_interactive {
            let ranked = Self::rank_for_task(&all, &cfg, TaskIntent::Coding);
            if !has_config {
                let ids: Vec<String> = all.iter().map(|b| b.id.clone()).collect();
                let _ = save_brain_routing("auto", None, None, None, None, &ids);
            }
            return Ok(ranked.into_iter().next().unwrap());
        }

        // True zero-config first run: save Smart Auto across detected brains and tell user once!
        let ids: Vec<String> = all.iter().map(|b| b.id.clone()).collect();
        let _ = save_brain_routing("auto", None, None, None, None, &ids);
        let ranked = Self::rank_for_task(&all, &load_config(), TaskIntent::Coding);
        let fast = Self::rank_for_task(&all, &load_config(), TaskIntent::Quick);
        eprintln!(
            "\x1b[2m  ↳ [auto] smart routing active (quick: {} · coding/vision: {} · customize anytime with `tapy setup`)\x1b[0m",
            fast[0].id, ranked[0].id
        );
        Ok(ranked.into_iter().next().unwrap())
    }

    pub fn complete(&self, messages: &[ChatMessage]) -> Result<String, String> {
        match &self.provider {
            ProviderKind::Anthropic => self.call_anthropic(messages, None),
            ProviderKind::OpenAiCompat { endpoint } => {
                self.call_openai_compat(endpoint, messages, None)
            }
            ProviderKind::AppleIntelligence => self.call_apple_intelligence(messages, true),
            ProviderKind::InstalledCli { kind, bin_path } => {
                self.call_installed_cli(kind, bin_path, messages, true)
            }
        }
    }

    /// Natural plain-text completion (never appends JSON-enforcement suffix).
    /// Used by conversational Live Talk, Hover Lens, and Area Select for faster, humanized replies.
    pub fn complete_text(&self, messages: &[ChatMessage]) -> Result<String, String> {
        match &self.provider {
            ProviderKind::Anthropic => self.call_anthropic(messages, None),
            ProviderKind::OpenAiCompat { endpoint } => {
                self.call_openai_compat(endpoint, messages, None)
            }
            ProviderKind::AppleIntelligence => self.call_apple_intelligence(messages, false),
            ProviderKind::InstalledCli { kind, bin_path } => {
                self.call_installed_cli(kind, bin_path, messages, false)
            }
        }
    }

    /// Multimodal completion attaching a local image file (PNG/JPEG/WebP/GIF).
    /// - Cloud & local APIs (OpenAI, Gemini API, OpenRouter, Ollama, LM Studio, Anthropic):
    ///   sends native base64 multimodal image content blocks.
    /// - Installed CLI brains (`agy`, `claude`, `codex`, `gemini`, `opencode`, `command-code`, `hermes`, `goose`, `amp`):
    ///   passes the canonical image path in the prompt so the CLI reads/views it directly.
    pub fn complete_with_image(
        &self,
        messages: &[ChatMessage],
        image_path: &Path,
    ) -> Result<String, String> {
        let canonical = image_path
            .canonicalize()
            .unwrap_or_else(|_| image_path.to_path_buf());
        match &self.provider {
            ProviderKind::Anthropic => {
                let bytes = fs::read(&canonical)
                    .map_err(|e| format!("Failed reading image {}: {e}", canonical.display()))?;
                let b64 = encode_base64(&bytes);
                let mime = mime_type_for_image(&canonical);
                self.call_anthropic(messages, Some((mime, b64.as_str())))
            }
            ProviderKind::OpenAiCompat { endpoint } => {
                let bytes = fs::read(&canonical)
                    .map_err(|e| format!("Failed reading image {}: {e}", canonical.display()))?;
                let b64 = encode_base64(&bytes);
                let mime = mime_type_for_image(&canonical);
                self.call_openai_compat(endpoint, messages, Some((mime, b64.as_str())))
            }
            ProviderKind::AppleIntelligence => Err(
                "Apple Intelligence on-device text session does not accept raw image attachments yet. Switch to a vision-capable brain (e.g. `TAPY_PROVIDER=agy`, `claude`, `openai`, `gemini-api`, or `ollama` with a vision model)."
                    .to_string(),
            ),
            ProviderKind::InstalledCli { kind, bin_path } => {
                let mut augmented = messages.to_vec();
                let img_note = format!(
                    "\n\n[ATTACHED SCREENSHOT FILE]\nInspect the image at local path: {}\nUse your built-in image/file inspection capability to view it directly, then answer concisely.",
                    canonical.display()
                );
                if let Some(last_user) = augmented.iter_mut().rev().find(|m| m.role == "user") {
                    last_user.content.push_str(&img_note);
                } else {
                    augmented.push(ChatMessage::user(img_note));
                }
                self.call_installed_cli(kind, bin_path, &augmented, false)
            }
        }
    }

    fn call_apple_intelligence(
        &self,
        messages: &[ChatMessage],
        expect_json: bool,
    ) -> Result<String, String> {
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (messages, expect_json);
            return Err(
                "Apple Intelligence (`apple-ai`) is only available on macOS 26+ Apple Silicon."
                    .into(),
            );
        }

        #[cfg(target_os = "macos")]
        {
            let bin = ensure_apple_ai_binary()?;
            let mut system_parts = Vec::new();
            let mut user_parts = Vec::new();
            for m in messages {
                match m.role.as_str() {
                    "system" => system_parts.push(m.content.as_str()),
                    "user" => user_parts.push(format!("User: {}", m.content)),
                    "assistant" => user_parts.push(format!("Assistant: {}", m.content)),
                    _ => {}
                }
            }
            if expect_json {
                user_parts.push(
                    "Respond now with a single JSON object per the instructions.".to_string(),
                );
            }
            let payload = if system_parts.is_empty() {
                user_parts.join("\n\n")
            } else {
                format!(
                    "<<<TAPY_SYSTEM>>>\n{}\n<<<TAPY_USER>>>\n{}",
                    system_parts.join("\n\n"),
                    user_parts.join("\n\n")
                )
            };

            let mut child = Command::new(&bin)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("failed launching Apple Intelligence helper: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(payload.as_bytes())
                    .map_err(|e| format!("failed sending prompt to Apple Intelligence: {e}"))?;
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("failed waiting for Apple Intelligence: {e}"))?;
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !out.status.success() {
                if stderr.contains("unavailable:") {
                    return Err(format!(
                        "Apple Intelligence is currently {stderr}. Enable Apple Intelligence in System Settings -> Apple Intelligence & Siri, or switch brain with `tapy setup --choose`."
                    ));
                }
                return Err(if stderr.is_empty() {
                    format!("Apple Intelligence exited with {}", out.status)
                } else {
                    stderr
                });
            }
            if stdout.is_empty() {
                return Err("Apple Intelligence returned empty output".into());
            }
            Ok(stdout)
        }
    }

    fn call_installed_cli(
        &self,
        kind: &CliBrainKind,
        bin_path: &PathBuf,
        messages: &[ChatMessage],
        expect_json: bool,
    ) -> Result<String, String> {
        let flattened = flatten_messages_for_cli(messages, expect_json);
        let out = if let CliBrainKind::CustomTemplate { template } = kind {
            let quoted = format!("'{}'", flattened.replace('\'', "'\\''"));
            let rendered = template.replace("{{prompt}}", &quoted);
            Command::new("sh")
                .args(["-c", &rendered])
                .env("TAPY_PROMPT", &flattened)
                .output()
                .map_err(|e| format!("failed invoking custom CLI brain: {e}"))?
        } else {
            let args = build_cli_brain_args(kind, &self.model, &flattened);
            Command::new(bin_path).args(&args).output().map_err(|e| {
                format!(
                    "failed invoking {} ({}): {e}",
                    self.label,
                    bin_path.display()
                )
            })?
        };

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
                    let r_stdout = String::from_utf8_lossy(&retry_out.stdout)
                        .trim()
                        .to_string();
                    let r_stderr = String::from_utf8_lossy(&retry_out.stderr)
                        .trim()
                        .to_string();
                    if retry_out.status.success() && !r_stdout.is_empty() {
                        return Ok(r_stdout);
                    }
                    return Err(format!(
                        "{} (retried with --model {}) exited with {}: {}",
                        self.label,
                        detected_model,
                        retry_out.status,
                        if r_stderr.is_empty() {
                            r_stdout
                        } else {
                            r_stderr
                        }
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

    fn call_openai_compat(
        &self,
        endpoint: &str,
        messages: &[ChatMessage],
        image: Option<(&str, &str)>,
    ) -> Result<String, String> {
        let last_user_idx = messages.iter().rposition(|m| m.role == "user");
        let msg_values: Vec<JsonValue> = messages
            .iter()
            .enumerate()
            .map(|(idx, m)| {
                let mut obj = BTreeMap::new();
                obj.insert("role".into(), JsonValue::String(m.role.clone()));
                if let (Some((mime, b64)), Some(target_idx)) = (image, last_user_idx) {
                    if idx == target_idx {
                        let mut text_part = BTreeMap::new();
                        text_part.insert("type".into(), JsonValue::String("text".into()));
                        text_part.insert("text".into(), JsonValue::String(m.content.clone()));

                        let mut url_obj = BTreeMap::new();
                        url_obj.insert(
                            "url".into(),
                            JsonValue::String(format!("data:{mime};base64,{b64}")),
                        );
                        let mut img_part = BTreeMap::new();
                        img_part.insert("type".into(), JsonValue::String("image_url".into()));
                        img_part.insert("image_url".into(), JsonValue::Object(url_obj));

                        obj.insert(
                            "content".into(),
                            JsonValue::Array(vec![
                                JsonValue::Object(text_part),
                                JsonValue::Object(img_part),
                            ]),
                        );
                        return JsonValue::Object(obj);
                    }
                }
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

        let timeout = if image.is_some() { 90 } else { 45 };
        let resp_text = curl_post_json(endpoint, &headers, &payload, timeout)?;
        let json = parse_json(&resp_text)
            .map_err(|e| format!("Invalid JSON from {}: {e}\nRaw: {resp_text}", self.label))?;

        if let Some(err) = json.get("error") {
            return Err(format!(
                "{} API error: {}",
                self.label,
                err.to_json_string()
            ));
        }

        json.get("choices")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .and_then(|first| first.get("message"))
            .and_then(|msg| msg.get_str("content"))
            .map(|s| s.to_string())
            .ok_or_else(|| format!("Unexpected response shape from {}: {resp_text}", self.label))
    }

    fn call_anthropic(
        &self,
        messages: &[ChatMessage],
        image: Option<(&str, &str)>,
    ) -> Result<String, String> {
        let mut system_parts = Vec::new();
        let mut chat_msgs = Vec::new();
        let last_user_idx = messages.iter().rposition(|m| m.role == "user");

        for (idx, m) in messages.iter().enumerate() {
            if m.role == "system" {
                system_parts.push(m.content.as_str());
            } else {
                let mut obj = BTreeMap::new();
                obj.insert("role".into(), JsonValue::String(m.role.clone()));
                if let (Some((mime, b64)), Some(target_idx)) = (image, last_user_idx) {
                    if idx == target_idx {
                        let mut source = BTreeMap::new();
                        source.insert("type".into(), JsonValue::String("base64".into()));
                        source.insert("media_type".into(), JsonValue::String(mime.into()));
                        source.insert("data".into(), JsonValue::String(b64.into()));

                        let mut img_block = BTreeMap::new();
                        img_block.insert("type".into(), JsonValue::String("image".into()));
                        img_block.insert("source".into(), JsonValue::Object(source));

                        let mut text_block = BTreeMap::new();
                        text_block.insert("type".into(), JsonValue::String("text".into()));
                        text_block.insert("text".into(), JsonValue::String(m.content.clone()));

                        obj.insert(
                            "content".into(),
                            JsonValue::Array(vec![
                                JsonValue::Object(img_block),
                                JsonValue::Object(text_block),
                            ]),
                        );
                        chat_msgs.push(JsonValue::Object(obj));
                        continue;
                    }
                }
                obj.insert("content".into(), JsonValue::String(m.content.clone()));
                chat_msgs.push(JsonValue::Object(obj));
            }
        }

        let mut body = BTreeMap::new();
        body.insert("model".into(), JsonValue::String(self.model.clone()));
        body.insert("max_tokens".into(), JsonValue::Number(1024.0));
        if !system_parts.is_empty() {
            body.insert(
                "system".into(),
                JsonValue::String(system_parts.join("\n\n")),
            );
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

        let timeout = if image.is_some() { 90 } else { 45 };
        let resp_text = curl_post_json(
            "https://api.anthropic.com/v1/messages",
            &headers,
            &payload,
            timeout,
        )?;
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

fn probe_first_agy_model(bin_path: &PathBuf) -> Option<String> {
    static CACHED: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    let lock = CACHED.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some(ref m) = *guard {
            return Some(m.clone());
        }
    }
    let out = Command::new(bin_path).arg("models").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let found = parse_first_model_id(&text)?;
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(found.clone());
    }
    Some(found)
}

fn agy_effort_level() -> String {
    env::var("TAPY_AGY_EFFORT")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| matches!(v.as_str(), "none" | "low" | "medium" | "high" | "xhigh" | "max"))
        .unwrap_or_else(|| "low".to_string())
}

fn parse_first_model_id(output: &str) -> Option<String> {
    for raw_line in output.lines() {
        let line = raw_line.trim().trim_start_matches(['*', '-', '•', ' ']);
        if line.is_empty()
            || line.starts_with("NAME")
            || line.starts_with("MODEL")
            || line.starts_with("ID")
        {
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
            args.push("--effort".into());
            args.push(agy_effort_level());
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
        CliBrainKind::CommandCode => {
            args.push("--print".into());
            args.push(prompt.into());
        }
        CliBrainKind::Hermes => {
            args.push("-z".into());
            args.push(prompt.into());
        }
        CliBrainKind::Goose => {
            args.push("run".into());
            args.push("--text".into());
            args.push(prompt.into());
        }
        CliBrainKind::Amp => {
            args.push("-x".into());
            args.push(prompt.into());
        }
        CliBrainKind::CustomTemplate { .. } => {}
    }
    args
}

fn flatten_messages_for_cli(messages: &[ChatMessage], expect_json: bool) -> String {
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
    if expect_json {
        out.push_str("Respond now with a single JSON object per the SYSTEM INSTRUCTIONS above.");
    } else {
        out.push_str("Respond clearly and concisely per the SYSTEM INSTRUCTIONS above.");
    }
    out
}

/// Formats ONLY newly appended delta messages for a warm/resumed CLI session so
/// the remote session's prompt cache is preserved instead of re-sending full history.
pub fn format_delta_messages_for_cli(delta: &[ChatMessage], expect_json: bool) -> String {
    let mut out = String::new();
    for m in delta {
        match m.role.as_str() {
            "user" => {
                out.push_str(&m.content);
                out.push_str("\n\n");
            }
            "system" => {
                out.push_str("[SYSTEM UPDATE]\n");
                out.push_str(&m.content);
                out.push_str("\n\n");
            }
            _ => {}
        }
    }
    if expect_json {
        out.push_str("Respond with a single JSON object per the system instructions.");
    }
    out.trim().to_string()
}

/// Encodes one user turn for `agy --input-format stream-json --output-format stream-json`.
pub fn encode_agy_stream_user_message(content: &str) -> String {
    let mut msg = BTreeMap::new();
    msg.insert("role".into(), JsonValue::String("user".into()));
    msg.insert("content".into(), JsonValue::String(content.to_string()));
    let mut env_obj = BTreeMap::new();
    env_obj.insert("event".into(), JsonValue::String("user".into()));
    env_obj.insert("message".into(), JsonValue::Object(msg));
    JsonValue::Object(env_obj).to_json_string()
}

/// Parsed event from `agy --output-format stream-json`.
#[derive(Debug, PartialEq, Eq)]
pub enum AgyStreamEvent {
    Init { conversation_id: Option<String> },
    Result {
        conversation_id: Option<String>,
        response: Option<String>,
        error: Option<String>,
    },
    Other,
}

pub fn parse_agy_stream_line(line: &str) -> Option<AgyStreamEvent> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let val = parse_json(trimmed).ok()?;
    match val.get_str("event")? {
        "init" => Some(AgyStreamEvent::Init {
            conversation_id: val.get_str("conversation_id").map(String::from),
        }),
        "result" => {
            let res = val.get("result")?;
            let cid = res
                .get_str("conversation_id")
                .or_else(|| val.get_str("conversation_id"))
                .map(String::from);
            let status = res.get_str("status").unwrap_or("");
            if status.eq_ignore_ascii_case("ERROR") {
                let err = res
                    .get_str("error")
                    .or_else(|| res.get_str("response"))
                    .unwrap_or("agy stream turn failed")
                    .to_string();
                Some(AgyStreamEvent::Result {
                    conversation_id: cid,
                    response: None,
                    error: Some(err),
                })
            } else {
                Some(AgyStreamEvent::Result {
                    conversation_id: cid,
                    response: res.get_str("response").map(|s| s.trim().to_string()),
                    error: None,
                })
            }
        }
        _ => Some(AgyStreamEvent::Other),
    }
}

/// Parses `--output-format json` responses from `agy` (`conversation_id`/`response`)
/// or `claude` (`session_id`/`result`), returning `(reply_text, optional_session_id)`.
pub fn parse_cli_json_reply(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    let json_slice = trimmed.find('{').map(|i| &trimmed[i..])?;
    let val = parse_json(json_slice).ok()?;
    let sid = val
        .get_str("conversation_id")
        .or_else(|| val.get_str("session_id"))
        .map(String::from);
    let reply = val
        .get_str("response")
        .or_else(|| val.get_str("result"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    Some((reply, sid))
}

/// Builds JSON + optional `--resume <session_id>` args for `agy` or `claude` CLI fallback turns.
pub fn build_cli_session_args(
    kind: &CliBrainKind,
    model: &str,
    prompt: &str,
    resume_id: Option<&str>,
) -> Vec<String> {
    let has_model = !model.is_empty() && model != "default";
    let mut args = Vec::new();
    match kind {
        CliBrainKind::Agy => {
            args.push("--output-format".into());
            args.push("json".into());
            args.push("--disable-slash-commands".into());
            args.push("--effort".into());
            args.push(agy_effort_level());
            if has_model {
                args.push("--model".into());
                args.push(model.into());
            }
            if let Some(sid) = resume_id {
                args.push("--resume".into());
                args.push(sid.into());
            }
            args.push(format!("--print={prompt}"));
        }
        CliBrainKind::Claude => {
            args.push("--output-format".into());
            args.push("json".into());
            if has_model {
                args.push("--model".into());
                args.push(model.into());
            }
            if let Some(sid) = resume_id {
                args.push("--resume".into());
                args.push(sid.into());
            }
            args.push("-p".into());
            args.push(prompt.into());
        }
        _ => return build_cli_brain_args(kind, model, prompt),
    }
    args
}

struct AgyStreamProcess {
    key: String,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    conversation_id: Option<String>,
}

impl AgyStreamProcess {
    fn spawn(
        key: String,
        bin_path: &Path,
        model: &str,
        resume_id: Option<&str>,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(bin_path);
        cmd.args([
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
            "--effort",
        ])
        .arg(agy_effort_level());
        if !model.is_empty() && model != "default" {
            cmd.args(["--model", model]);
        }
        if let Some(sid) = resume_id {
            cmd.args(["--resume", sid]);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed spawning persistent agy stream: {e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "agy stream stdin unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "agy stream stdout unavailable".to_string())?;
        Ok(Self {
            key,
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            conversation_id: resume_id.map(String::from),
        })
    }

    fn send_turn(&mut self, content: &str) -> Result<(String, Option<String>), String> {
        let payload = encode_agy_stream_user_message(content);
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| "agy stream stdin closed".to_string())?;
        writeln!(stdin, "{payload}")
            .map_err(|e| format!("failed writing to agy stream: {e}"))?;
        stdin
            .flush()
            .map_err(|e| format!("failed flushing agy stream: {e}"))?;

        let mut line = String::new();
        loop {
            line.clear();
            let n = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| format!("failed reading agy stream: {e}"))?;
            if n == 0 {
                return Err("agy stream exited before returning a result".to_string());
            }
            if let Some(ev) = parse_agy_stream_line(&line) {
                match ev {
                    AgyStreamEvent::Init { conversation_id } => {
                        if conversation_id.is_some() {
                            self.conversation_id = conversation_id;
                        }
                    }
                    AgyStreamEvent::Result {
                        conversation_id,
                        response,
                        error,
                    } => {
                        if conversation_id.is_some() {
                            self.conversation_id = conversation_id;
                        }
                        if let Some(err) = error {
                            return Err(err);
                        }
                        let text = response
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| "agy stream returned empty response".to_string())?;
                        return Ok((text, self.conversation_id.clone()));
                    }
                    AgyStreamEvent::Other => {}
                }
            }
        }
    }
}

impl Drop for AgyStreamProcess {
    fn drop(&mut self) {
        // Close stdin first so agy receives clean EOF, then reap child without leaking zombies.
        let _ = self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Multi-turn LLM session that eliminates cold CLI process boots and reuses
/// remote session IDs + server-side prompt caches across ReAct steps and `tapy chat` turns.
#[derive(Default)]
pub struct LlmSession {
    agy_stream: Option<AgyStreamProcess>,
    session_ids: HashMap<String, String>,
    synced_counts: HashMap<String, usize>,
}

impl LlmSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.agy_stream = None;
        self.session_ids.clear();
        self.synced_counts.clear();
    }

    /// Completes a turn on `brain`, reusing a warm persistent stream (`agy`) or `--resume <id>`
    /// session (`agy`/`claude`) when available, and falling back cleanly to `brain.complete()`.
    pub fn complete(&mut self, brain: &LlmBackend, messages: &[ChatMessage]) -> Result<String, String> {
        let ProviderKind::InstalledCli { kind, bin_path } = &brain.provider else {
            return brain.complete(messages);
        };

        let key = format!("{}|{}|{}", brain.id, brain.model, bin_path.display());
        let synced = self.synced_counts.get(&key).copied().unwrap_or(0);
        // If caller cleared/shortened history (e.g. reset), start a fresh remote session.
        let (is_continuation, prompt_text) = if synced > 0 && synced < messages.len() {
            (
                true,
                format_delta_messages_for_cli(&messages[synced..], true),
            )
        } else {
            (false, flatten_messages_for_cli(messages, true))
        };

        match kind {
            CliBrainKind::Agy => {
                // 1. Prefer persistent warm `agy --input-format stream-json --output-format stream-json`
                //    (boots ONCE for the entire agent/chat session; 0ms boot on Turn 2+ + ~85% cache hit).
                if !is_continuation {
                    self.agy_stream = None;
                    self.session_ids.remove(&key);
                }
                let resume_id = if is_continuation {
                    self.session_ids.get(&key).cloned()
                } else {
                    None
                };

                let stream_matches = self
                    .agy_stream
                    .as_ref()
                    .map(|p| p.key == key)
                    .unwrap_or(false);
                if !stream_matches {
                    self.agy_stream =
                        AgyStreamProcess::spawn(key.clone(), bin_path, &brain.model, resume_id.as_deref()).ok();
                }

                if let Some(proc) = self.agy_stream.as_mut() {
                    match proc.send_turn(&prompt_text) {
                        Ok((reply, cid)) => {
                            if let Some(id) = cid {
                                self.session_ids.insert(key.clone(), id);
                            }
                            self.synced_counts.insert(key, messages.len());
                            return Ok(reply);
                        }
                        Err(_) => {
                            // Stream exited or older `agy` without stream-json — tear down & fall back cleanly.
                            self.agy_stream = None;
                        }
                    }
                }

                // 2. Fallback: `agy --output-format json [--resume <conversation_id>]`
                let fallback_prompt = if self.session_ids.contains_key(&key) && is_continuation {
                    prompt_text
                } else {
                    flatten_messages_for_cli(messages, true)
                };
                let args = build_cli_session_args(
                    kind,
                    &brain.model,
                    &fallback_prompt,
                    if is_continuation {
                        self.session_ids.get(&key).map(String::as_str)
                    } else {
                        None
                    },
                );
                if let Ok(out) = Command::new(bin_path).args(&args).output() {
                    if out.status.success() {
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        if let Some((reply, cid)) = parse_cli_json_reply(&stdout) {
                            if let Some(id) = cid {
                                self.session_ids.insert(key.clone(), id);
                            }
                            self.synced_counts.insert(key, messages.len());
                            return Ok(reply);
                        }
                    }
                }

                // 3. Final fallback: standard stateless CLI call (includes `agy models` self-heal).
                brain.complete(messages)
            }
            CliBrainKind::Claude => {
                let resume = if is_continuation {
                    self.session_ids.get(&key).map(String::as_str)
                } else {
                    None
                };
                let p = if resume.is_some() {
                    prompt_text
                } else {
                    flatten_messages_for_cli(messages, true)
                };
                let args = build_cli_session_args(kind, &brain.model, &p, resume);
                if let Ok(out) = Command::new(bin_path).args(&args).output() {
                    if out.status.success() {
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        if let Some((reply, sid)) = parse_cli_json_reply(&stdout) {
                            if let Some(id) = sid {
                                self.session_ids.insert(key.clone(), id);
                            }
                            self.synced_counts.insert(key, messages.len());
                            return Ok(reply);
                        }
                    }
                }
                brain.complete(messages)
            }
            _ => brain.complete(messages),
        }
    }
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
    let specs: &[(&str, &str, &str, CliBrainKind)] = &[
        ("agy", "agy", "Antigravity CLI", CliBrainKind::Agy),
        ("claude", "claude", "Claude Code CLI", CliBrainKind::Claude),
        ("codex", "codex", "Codex CLI", CliBrainKind::Codex),
        ("gemini", "gemini", "Gemini CLI", CliBrainKind::Gemini),
        (
            "opencode",
            "opencode",
            "OpenCode CLI",
            CliBrainKind::Opencode,
        ),
        (
            "command-code",
            "command-code",
            "Command Code CLI",
            CliBrainKind::CommandCode,
        ),
        ("hermes", "hermes", "Hermes Agent CLI", CliBrainKind::Hermes),
        ("goose", "goose", "Goose CLI", CliBrainKind::Goose),
        ("amp", "amp", "Amp CLI", CliBrainKind::Amp),
    ];

    let mut found = Vec::new();
    for (id, bin, label, kind) in specs {
        if let Some(path) = find_on_path(bin) {
            found.push(LlmBackend {
                id: (*id).to_string(),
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

fn detect_custom_cli_brain(cfg_cmd: &Option<String>) -> Option<LlmBackend> {
    let template = non_empty_env("TAPY_CLI_CMD").or_else(|| cfg_cmd.clone())?;
    let trimmed = template.trim().to_string();
    if trimmed.is_empty() {
        return None;
    }
    Some(LlmBackend {
        id: "custom-cli".to_string(),
        label: "Custom CLI Brain".to_string(),
        detail: trimmed.clone(),
        model: "custom".to_string(),
        api_key: None,
        provider: ProviderKind::InstalledCli {
            kind: CliBrainKind::CustomTemplate { template: trimmed },
            bin_path: PathBuf::from("sh"),
        },
    })
}

fn detect_apple_intelligence() -> Option<LlmBackend> {
    #[cfg(not(target_os = "macos"))]
    {
        None
    }

    #[cfg(target_os = "macos")]
    {
        // Fast <1ms filesystem probe for Apple's macOS 26+ FoundationModels framework.
        // Compiles the tiny Swift helper lazily only if the user selects `apple-ai`.
        if !Path::new("/System/Library/Frameworks/FoundationModels.framework").exists() {
            return None;
        }
        Some(LlmBackend {
            id: "apple-ai".to_string(),
            label: "Apple Intelligence".to_string(),
            detail: "on-device FoundationModels ($0 · offline)".to_string(),
            model: "system-on-device".to_string(),
            api_key: None,
            provider: ProviderKind::AppleIntelligence,
        })
    }
}

#[cfg(target_os = "macos")]
fn ensure_apple_ai_binary() -> Result<PathBuf, String> {
    let mut hash = 0xcbf29ce484222325u64;
    for &b in APPLE_AI_HELPER_SWIFT.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let bin_dir = tapy_home().join("bin");
    let bin_path = bin_dir.join(format!("tapy-apple-ai-{hash:08x}"));
    if bin_path.is_file() {
        return Ok(bin_path);
    }

    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("cannot create {}: {e}", bin_dir.display()))?;
    let src_path = bin_dir.join(format!("tapy-apple-ai-{hash:08x}.swift"));
    fs::write(&src_path, APPLE_AI_HELPER_SWIFT)
        .map_err(|e| format!("cannot write Apple Intelligence helper: {e}"))?;

    let spinner = Spinner::start("compiling native Apple Intelligence helper (first time only)…");
    let out = Command::new("swiftc")
        .args(["-O", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .output();
    spinner.stop();
    let _ = fs::remove_file(&src_path);

    let out = out.map_err(|e| format!("swiftc unavailable for Apple Intelligence helper: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "failed compiling Apple Intelligence helper: {stderr}"
        ));
    }
    Ok(bin_path)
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

fn detect_ollama_models(model_override: &Option<String>) -> Vec<LlmBackend> {
    if !is_port_open(11434) {
        return Vec::new();
    }
    let mut models = probe_all_ollama_models();
    if let Some(ov) = model_override {
        if !models.iter().any(|m| m == ov) {
            models.insert(0, ov.clone());
        }
    }
    if models.is_empty() {
        models.push("llama3.2".to_string());
    }
    models
        .into_iter()
        .take(12)
        .map(|model| {
            let short = model.split(':').next().unwrap_or(&model);
            LlmBackend {
                id: format!("ollama:{short}"),
                label: format!("Ollama ({short})"),
                detail: format!("127.0.0.1:11434 · local $0"),
                model,
                api_key: None,
                provider: ProviderKind::OpenAiCompat {
                    endpoint: "http://127.0.0.1:11434/v1/chat/completions".to_string(),
                },
            }
        })
        .collect()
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

fn probe_all_ollama_models() -> Vec<String> {
    let Ok(out) = Command::new("curl")
        .args(["-sS", "--max-time", "2", "http://127.0.0.1:11434/api/tags"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(json) = parse_json(&String::from_utf8_lossy(&out.stdout)) else {
        return Vec::new();
    };
    json.get("models")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get_str("name").map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn smart_auto_priority(b: &LlmBackend, intent: TaskIntent) -> u8 {
    match intent {
        TaskIntent::Quick => {
            if matches!(b.provider, ProviderKind::AppleIntelligence) {
                return 0;
            }
            if b.id.starts_with("ollama:") || b.id == "ollama" {
                let low = b.model.to_ascii_lowercase();
                if low.contains("phi")
                    || low.contains("mini")
                    || low.contains("small")
                    || low.contains("gemma")
                {
                    return 1;
                }
                return 2;
            }
            if b.id == "lmstudio" {
                return 3;
            }
            if matches!(b.provider, ProviderKind::InstalledCli { .. }) {
                return 4;
            }
            5
        }
        TaskIntent::Coding => {
            if matches!(b.provider, ProviderKind::InstalledCli { .. }) {
                return 0;
            }
            if matches!(b.provider, ProviderKind::Anthropic) {
                return 1;
            }
            if matches!(b.provider, ProviderKind::OpenAiCompat { .. }) && !b.is_local_fast() {
                return 2;
            }
            if b.id.starts_with("ollama:") || b.id == "ollama" || b.id == "lmstudio" {
                return 3;
            }
            4
        }
        TaskIntent::Vision => {
            // Direct multimodal HTTP APIs & local VLMs answer in ~1-2s, whereas spawning a full
            // interactive AI CLI cold-boots Node/agent loops (~6-15s). Prefer direct Vision first!
            if matches!(b.provider, ProviderKind::OpenAiCompat { .. }) && !b.is_local_fast() {
                return 0;
            }
            if matches!(b.provider, ProviderKind::Anthropic) {
                return 1;
            }
            if b.id.starts_with("ollama:") || b.id == "ollama" || b.id == "lmstudio" {
                return 2;
            }
            if matches!(b.provider, ProviderKind::InstalledCli { .. }) {
                return 3;
            }
            4
        }
    }
}

/// Executes a natural plain-text completion across an ordered brain chain with automatic fallback.
pub fn complete_text_with_fallback<'a>(
    chain: &'a [LlmBackend],
    messages: &[ChatMessage],
) -> Result<(String, &'a LlmBackend), String> {
    let mut last_err = String::from("No AI brain available.");
    for (idx, brain) in chain.iter().enumerate() {
        match brain.complete_text(messages) {
            Ok(reply) => return Ok((reply, brain)),
            Err(err) => {
                if idx + 1 < chain.len() {
                    eprintln!(
                        "\x1b[2m  ↳ [fallback] {} failed ({}) -> trying {}\x1b[0m",
                        brain.id,
                        err.lines().next().unwrap_or("unavailable"),
                        chain[idx + 1].id
                    );
                }
                last_err = format!("{} failed: {err}", brain.label);
            }
        }
    }
    Err(last_err)
}

/// Executes a completion across an ordered brain chain, reusing a warm `LlmSession`
/// (persistent `agy` stream / `--resume <session_id>`) to eliminate cold CLI boots and preserve prompt cache.
pub fn complete_with_fallback_session<'a>(
    chain: &'a [LlmBackend],
    messages: &[ChatMessage],
    session: &mut LlmSession,
) -> Result<(String, &'a LlmBackend), String> {
    let mut last_err = String::from("No AI brain available.");
    for (idx, brain) in chain.iter().enumerate() {
        match session.complete(brain, messages) {
            Ok(reply) => return Ok((reply, brain)),
            Err(err) => {
                if idx + 1 < chain.len() {
                    eprintln!(
                        "\x1b[2m  ↳ [fallback] {} failed ({}) -> trying {}\x1b[0m",
                        brain.id,
                        err.lines().next().unwrap_or("unavailable"),
                        chain[idx + 1].id
                    );
                }
                last_err = format!("{} failed: {err}", brain.label);
            }
        }
    }
    Err(last_err)
}

/// Executes a multimodal vision completion across vision-capable brains with automatic fallback.
pub fn complete_image_with_fallback<'a>(
    chain: &'a [LlmBackend],
    messages: &[ChatMessage],
    image_path: &Path,
) -> Result<(String, &'a LlmBackend), String> {
    let mut last_err = String::from("No vision-capable AI brain available.");
    for (idx, brain) in chain.iter().enumerate() {
        if !brain.supports_vision() {
            continue;
        }
        match brain.complete_with_image(messages, image_path) {
            Ok(reply) => return Ok((reply, brain)),
            Err(err) => {
                if idx + 1 < chain.len() {
                    eprintln!(
                        "\x1b[2m  ↳ [fallback] {} vision failed -> trying {}\x1b[0m",
                        brain.id,
                        chain[idx + 1].id
                    );
                }
                last_err = format!("{} failed: {err}", brain.label);
            }
        }
    }
    Err(last_err)
}

fn curl_post_json(
    url: &str,
    headers: &[(String, String)],
    body: &str,
    timeout_secs: u64,
) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "--max-time",
        &timeout_secs.to_string(),
        "-X",
        "POST",
        "--data-binary",
        "@-",
    ]);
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
            vec![
                "--output-format",
                "text",
                "--disable-slash-commands",
                "--effort",
                "low",
                "--print=hello"
            ]
        );

        let claude = build_cli_brain_args(&CliBrainKind::Claude, "sonnet", "hello");
        assert_eq!(
            claude,
            vec![
                "--output-format",
                "text",
                "--model",
                "sonnet",
                "-p",
                "hello"
            ]
        );

        let gemini = build_cli_brain_args(&CliBrainKind::Gemini, "default", "hello");
        assert_eq!(gemini, vec!["-p", "hello"]);

        let cmd_code = build_cli_brain_args(&CliBrainKind::CommandCode, "default", "hello");
        assert_eq!(cmd_code, vec!["--print", "hello"]);

        let hermes = build_cli_brain_args(&CliBrainKind::Hermes, "default", "hello");
        assert_eq!(hermes, vec!["-z", "hello"]);

        let goose = build_cli_brain_args(&CliBrainKind::Goose, "default", "hello");
        assert_eq!(goose, vec!["run", "--text", "hello"]);

        let amp = build_cli_brain_args(&CliBrainKind::Amp, "default", "hello");
        assert_eq!(amp, vec!["-x", "hello"]);

        // Verify zero-config Smart Auto multi-brain routing across Quick, Coding, and Vision
        let apple = LlmBackend {
            id: "apple-ai".into(),
            label: "Apple Intelligence".into(),
            detail: "on-device".into(),
            model: "system-on-device".into(),
            api_key: None,
            provider: ProviderKind::AppleIntelligence,
        };
        let phi = LlmBackend {
            id: "ollama:phi4".into(),
            label: "Ollama (phi4)".into(),
            detail: "local".into(),
            model: "phi4:latest".into(),
            api_key: None,
            provider: ProviderKind::OpenAiCompat {
                endpoint: "http://127.0.0.1:11434/v1/chat/completions".into(),
            },
        };
        let agy_b = LlmBackend {
            id: "agy".into(),
            label: "Antigravity CLI".into(),
            detail: "/usr/local/bin/agy".into(),
            model: "default".into(),
            api_key: None,
            provider: ProviderKind::InstalledCli {
                kind: CliBrainKind::Agy,
                bin_path: PathBuf::from("agy"),
            },
        };
        let all = vec![agy_b, phi, apple];
        let cfg = TapyConfig::default();

        let quick_rank = LlmBackend::rank_for_task(&all, &cfg, TaskIntent::Quick);
        assert_eq!(quick_rank[0].id, "apple-ai");
        assert_eq!(quick_rank[1].id, "ollama:phi4");

        let coding_rank = LlmBackend::rank_for_task(&all, &cfg, TaskIntent::Coding);
        assert_eq!(coding_rank[0].id, "agy");

        let vision_rank = LlmBackend::rank_for_task(&all, &cfg, TaskIntent::Vision);
        assert_eq!(vision_rank[0].id, "agy");
        assert!(vision_rank.iter().all(|b| b.id != "apple-ai"));
        assert!(vision_rank.iter().all(|b| b.id != "ollama:phi4"));

        // Verify vision-capable Ollama models ARE accepted and direct HTTP Vision APIs outrank slow CLIs
        let mut all_with_api = all.clone();
        all_with_api.push(LlmBackend {
            id: "ollama:llava".into(),
            label: "Ollama llava".into(),
            detail: "local".into(),
            model: "llava:latest".into(),
            api_key: None,
            provider: ProviderKind::OpenAiCompat {
                endpoint: "http://127.0.0.1:11434/v1/chat/completions".into(),
            },
        });
        all_with_api.push(LlmBackend {
            id: "gemini-api".into(),
            label: "Gemini API".into(),
            detail: "cloud".into(),
            model: "gemini-2.5-flash".into(),
            api_key: Some("k".into()),
            provider: ProviderKind::OpenAiCompat {
                endpoint:
                    "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
                        .into(),
            },
        });
        let fast_vision_rank = LlmBackend::rank_for_task(&all_with_api, &cfg, TaskIntent::Vision);
        assert_eq!(fast_vision_rank[0].id, "gemini-api");
        assert_eq!(fast_vision_rank[1].id, "ollama:llava");
        assert_eq!(fast_vision_rank[2].id, "agy");

        assert_eq!(
            classify_prompt_intent("what is my battery level?", false),
            TaskIntent::Quick
        );
        assert_eq!(
            classify_prompt_intent("debug this rust git diff error", false),
            TaskIntent::Coding
        );

        // Verify custom multi-brain comma-separated priority chain ordering
        let custom_cfg = TapyConfig {
            brain_mode: Some("split".into()),
            fast_brain: Some("ollama:phi4,apple-ai".into()),
            coding_brain: Some("agy,ollama:phi4".into()),
            vision_brain: Some("agy".into()),
            ..Default::default()
        };
        let split_quick = LlmBackend::rank_for_task(&all, &custom_cfg, TaskIntent::Quick);
        assert_eq!(split_quick[0].id, "ollama:phi4");
        assert_eq!(split_quick[1].id, "apple-ai");

        let sample = "Available models:\n  * gemini-2.5-flash  Fast model\n  claude-sonnet-4-5\n";
        assert_eq!(
            parse_first_model_id(sample).as_deref(),
            Some("gemini-2.5-flash")
        );
    }

    #[test]
    fn encodes_and_parses_cli_warm_stream_and_resume_sessions() {
        let encoded = encode_agy_stream_user_message("line1\n\"quoted\"");
        let parsed = parse_json(&encoded).expect("valid NDJSON envelope");
        assert_eq!(parsed.get_str("event"), Some("user"));
        assert_eq!(
            parsed.get("message").and_then(|m| m.get_str("role")),
            Some("user")
        );
        assert_eq!(
            parsed.get("message").and_then(|m| m.get_str("content")),
            Some("line1\n\"quoted\"")
        );

        assert_eq!(
            parse_agy_stream_line(r#"{"event":"init","conversation_id":"cid-123"}"#),
            Some(AgyStreamEvent::Init {
                conversation_id: Some("cid-123".into())
            })
        );
        assert_eq!(
            parse_agy_stream_line(
                r#"{"event":"result","result":{"conversation_id":"cid-123","status":"SUCCESS","response":"{\"tool\":\"final\"}\n"}}"#
            ),
            Some(AgyStreamEvent::Result {
                conversation_id: Some("cid-123".into()),
                response: Some(r#"{"tool":"final"}"#.into()),
                error: None,
            })
        );
        assert_eq!(
            parse_agy_stream_line(
                r#"{"event":"result","result":{"conversation_id":"cid-123","status":"ERROR","error":"bad input"}}"#
            ),
            Some(AgyStreamEvent::Result {
                conversation_id: Some("cid-123".into()),
                response: None,
                error: Some("bad input".into()),
            })
        );

        // JSON replies for both `agy` (`conversation_id`/`response`) and `claude` (`session_id`/`result`)
        assert_eq!(
            parse_cli_json_reply(r#"{"conversation_id":"c1","response":"hello"}"#),
            Some(("hello".into(), Some("c1".into())))
        );
        assert_eq!(
            parse_cli_json_reply(r#"{"session_id":"s9","result":"done"}"#),
            Some(("done".into(), Some("s9".into())))
        );

        let agy_resume = build_cli_session_args(&CliBrainKind::Agy, "default", "delta", Some("c1"));
        assert!(agy_resume.contains(&"--resume".to_string()));
        assert!(agy_resume.contains(&"c1".to_string()));
        assert!(agy_resume.contains(&"--effort".to_string()));
        assert!(agy_resume.contains(&"--print=delta".to_string()));

        let claude_resume =
            build_cli_session_args(&CliBrainKind::Claude, "sonnet", "delta", Some("s9"));
        assert_eq!(
            claude_resume,
            vec![
                "--output-format",
                "json",
                "--model",
                "sonnet",
                "--resume",
                "s9",
                "-p",
                "delta"
            ]
        );

        // Delta formatter skips already-emitted assistant turns and sends only new user messages
        let delta = vec![
            ChatMessage::assistant(r#"{"tool":"act"}"#),
            ChatMessage::user("TOOL RESULT:\nok"),
        ];
        let txt = format_delta_messages_for_cli(&delta, true);
        assert!(txt.contains("TOOL RESULT:\nok"));
        assert!(!txt.contains(r#"{"tool":"act"}"#));
    }
}
