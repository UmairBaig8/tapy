mod conventions;
mod explicit;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit::sha256_hex;
use crate::context::resolve_context;
use crate::drivers::cli::tokenize_args;
use crate::json::escape_json_str;
use crate::workflow::{ImportProvenance, WorkflowSpec, WorkflowStep};

/// Distinguishes how a task was discovered so declared tasks are never confused with defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaskKind {
    /// Explicitly declared by the developer (Makefile, package.json, .vscode/tasks.json, scripts, etc.).
    Explicit,
    /// Native static request file (`.http`/`.rest`) compiled directly to tapy's built-in `http://` driver.
    Native,
    /// CI pipeline `run:`/`script:` step extraction (partial local preview; remote directives noted).
    Ci,
    /// Standard language/build-system lifecycle default inferred from a project manifest (`Cargo.toml`, `pom.xml`, etc.).
    Convention,
}

impl TaskKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskKind::Explicit => "explicit",
            TaskKind::Native => "native",
            TaskKind::Ci => "ci",
            TaskKind::Convention => "convention",
        }
    }
}

/// Honest execution readiness classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    /// Fully resolved and executable locally through tapy drivers.
    Ready,
    /// Requires runtime variables or credentials (`--var key=val` or env vars).
    NeedsConfig,
    /// Partial local extraction (e.g. CI workflow with `uses:`/`include:`/`matrix:` or unsupported directives).
    PreviewOnly,
}

impl Readiness {
    pub fn as_str(&self) -> &'static str {
        match self {
            Readiness::Ready => "ready",
            Readiness::NeedsConfig => "needs-config",
            Readiness::PreviewOnly => "preview-only",
        }
    }
}

/// A task or workflow discovered deterministically ($0 tokens, 0 subprocesses, 0 network)
/// from existing project manifests, task runners, IDE configs, CI files, or HTTP request files.
#[derive(Debug, Clone)]
pub struct ExternalTask {
    pub source: &'static str,
    pub kind: TaskKind,
    pub readiness: Readiness,
    pub name: String,
    pub qualified: String,
    pub description: String,
    pub file_path: PathBuf,
    pub required_vars: Vec<String>,
    pub diagnostics: Vec<String>,
    pub spec: WorkflowSpec,
}

/// Bounded discovery context: probes root + well-known shallow subproject directories
/// (`src/`, `apps/`, `packages/`, `libs/`, `services/`) without ever doing an unbounded recursive walk.
pub struct DiscoveryContext {
    pub root: PathBuf,
}

impl DiscoveryContext {
    pub fn for_dir(dir: &Path) -> Self {
        let root = resolve_context(dir).root;
        Self { root }
    }

    /// Returns direct child directories inside standard monorepo containers (`apps/`, `packages/`,
    /// `libs/`, `services/`, `src/`) — strictly bounded to depth 2, capped to keep latency predictable.
    pub fn bounded_subproject_dirs(&self, parents: &[&str], cap: usize) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        for parent in parents {
            let p = self.root.join(parent);
            let Ok(rd) = fs::read_dir(&p) else {
                continue;
            };
            let mut entries: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|child| {
                    child.is_dir()
                        && !child
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| {
                                n.starts_with('.')
                                    || matches!(
                                        n,
                                        "node_modules" | "target" | "dist" | "build" | ".venv" | "vendor"
                                    )
                            })
                            .unwrap_or(true)
                })
                .collect();
            entries.sort();
            for child in entries {
                if dirs.len() >= cap {
                    return dirs;
                }
                dirs.push(child);
            }
        }
        dirs
    }
}

/// Discovers all runnable tasks/workflows from standard developer files at the resolved project root.
/// Results are ordered cleanly: Declared (`Explicit` & `Native`) -> `Ci` -> `Convention`.
pub fn discover_external_tasks(dir: &Path) -> Vec<ExternalTask> {
    let ctx = DiscoveryContext::for_dir(dir);
    let mut out = Vec::new();
    out.extend(explicit::discover_all(&ctx));
    out.extend(conventions::discover_all(&ctx));

    // Deduplicate identical qualified IDs (explicit always wins over convention).
    let mut seen = HashSet::new();
    out.retain(|t| seen.insert(t.qualified.to_ascii_lowercase()));

    out.sort_by_key(|t| t.kind);
    out
}

/// Resolves a task query like `vscode:build`, `cargo:test`, `http:get-users`, `gha:ci`, or bare `build`.
/// Declared tasks (`Explicit` / `Native`) ALWAYS take precedence over inferred `Convention` tasks.
pub fn find_external_task(query: &str, dir: &Path) -> Option<ExternalTask> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }
    let q_low = q.to_ascii_lowercase();
    let tasks = discover_external_tasks(dir);

    // 1. Exact qualified match (`vscode:build`, `cargo:test`, `make:test`, `gha:ci`, etc.)
    if let Some(hit) = tasks
        .iter()
        .find(|t| t.qualified.eq_ignore_ascii_case(&q_low))
    {
        return Some(hit.clone());
    }
    // 2. Exact bare name match — because `tasks` is sorted Explicit -> Native -> Ci -> Convention,
    //    a declared task ALWAYS wins over a convention with the same bare name!
    if let Some(hit) = tasks.iter().find(|t| t.name.eq_ignore_ascii_case(&q_low)) {
        return Some(hit.clone());
    }
    // 3. Normalized slug match (spaces/underscores <-> hyphens)
    let norm = |s: &str| s.to_ascii_lowercase().replace([' ', '_'], "-");
    let q_norm = norm(q);
    tasks
        .into_iter()
        .find(|t| norm(&t.qualified) == q_norm || norm(&t.name) == q_norm)
}

/// Computes `sha256:<hex>` fingerprint for a source file (used in `[import]` provenance).
pub fn file_sha256_fingerprint(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(format!("sha256:{}", sha256_hex(&bytes)))
}

/// Formats discovered tasks as machine-readable JSON for `tapy discover --json` and coding agents.
pub fn format_discovered_json(root: &Path, tasks: &[ExternalTask]) -> String {
    let mut s = String::from("{");
    s.push_str(&format!(
        "\"root\":\"{}\",",
        escape_json_str(&root.display().to_string())
    ));
    s.push_str(&format!("\"count\":{},", tasks.len()));
    s.push_str("\"tasks\":[");
    for (i, t) in tasks.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('{');
        s.push_str(&format!("\"id\":\"{}\",", escape_json_str(&t.qualified)));
        s.push_str(&format!("\"name\":\"{}\",", escape_json_str(&t.name)));
        s.push_str(&format!("\"source\":\"{}\",", t.source));
        s.push_str(&format!("\"kind\":\"{}\",", t.kind.as_str()));
        s.push_str(&format!("\"readiness\":\"{}\",", t.readiness.as_str()));
        s.push_str(&format!(
            "\"description\":\"{}\",",
            escape_json_str(&t.description)
        ));
        let rel_file = t
            .file_path
            .strip_prefix(root)
            .unwrap_or(&t.file_path)
            .display()
            .to_string();
        s.push_str(&format!("\"file\":\"{}\",", escape_json_str(&rel_file)));
        s.push_str(&format!("\"steps\":{},", t.spec.steps.len()));
        s.push_str("\"required_vars\":[");
        for (vi, v) in t.required_vars.iter().enumerate() {
            if vi > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{}\"", escape_json_str(v)));
        }
        s.push_str("],\"diagnostics\":[");
        for (di, d) in t.diagnostics.iter().enumerate() {
            if di > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{}\"", escape_json_str(d)));
        }
        s.push_str("]}");
    }
    s.push_str("]}");
    s
}

/// Renders a `WorkflowSpec` (including optional `[import]` provenance) into clean, editable
/// `.tapy/workflows/<name>.toml` source.
pub fn render_workflow_toml(spec: &WorkflowSpec) -> String {
    let mut out = String::new();
    out.push_str(
        "# Imported into tapy workflow format — edit assertions, vars, or rollback freely\n",
    );
    out.push_str(&format!("name = \"{}\"\n", escape_toml_str(&spec.name)));
    if !spec.description.is_empty() {
        out.push_str(&format!(
            "description = \"{}\"\n",
            escape_toml_str(&spec.description)
        ));
    }
    out.push_str(&format!("checkpoint = {}\n", spec.checkpoint));
    out.push_str(&format!("rollback_on_fail = {}\n", spec.rollback_on_fail));

    if let Some(ref imp) = spec.import {
        out.push_str("\n[import]\n");
        out.push_str(&format!("source = \"{}\"\n", escape_toml_str(&imp.source)));
        if !imp.source_hash.is_empty() {
            out.push_str(&format!(
                "source_hash = \"{}\"\n",
                escape_toml_str(&imp.source_hash)
            ));
        }
        out.push_str(&format!(
            "strategy = \"{}\"\n",
            escape_toml_str(&imp.strategy)
        ));
        out.push_str(&format!(
            "compiler_version = \"{}\"\n",
            escape_toml_str(&imp.compiler_version)
        ));
    }

    if !spec.vars.is_empty() {
        out.push_str("\n[vars]\n");
        for (k, v) in &spec.vars {
            out.push_str(&format!("{k} = \"{}\"\n", escape_toml_str(v)));
        }
    }

    for st in &spec.steps {
        out.push_str("\n[[steps]]\n");
        out.push_str(&format!("id = \"{}\"\n", escape_toml_str(&st.id)));
        out.push_str(&format!("uri = \"{}\"\n", escape_toml_str(&st.uri)));
        out.push_str(&format!("action = \"{}\"\n", escape_toml_str(&st.action)));
        if !st.payload.is_empty() {
            out.push_str(&format!("payload = \"{}\"\n", escape_toml_str(&st.payload)));
        }
        if let Some(ref c) = st.assert_contains {
            out.push_str(&format!("assert_contains = \"{}\"\n", escape_toml_str(c)));
        }
        if let Some(ref nc) = st.assert_not_contains {
            out.push_str(&format!(
                "assert_not_contains = \"{}\"\n",
                escape_toml_str(nc)
            ));
        }
        if st.continue_on_error {
            out.push_str("continue_on_error = true\n");
        }
    }
    out
}

pub fn build_deterministic_import_spec(
    ext: &ExternalTask,
    root: &Path,
    new_name: &str,
) -> WorkflowSpec {
    let rel_source = ext
        .file_path
        .strip_prefix(root)
        .unwrap_or(&ext.file_path)
        .display()
        .to_string();
    let hash = file_sha256_fingerprint(&ext.file_path).unwrap_or_default();
    let mut spec = ext.spec.clone();
    spec.name = new_name.to_string();
    spec.import = Some(ImportProvenance {
        source: rel_source,
        source_hash: hash,
        strategy: "deterministic".to_string(),
        compiler_version: "1".to_string(),
    });
    spec
}

pub(crate) fn escape_toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Strips JSONC `//` line comments, `/* ... */` block comments, and trailing commas
/// while strictly preserving string literals and escape sequences.
pub fn strip_jsonc(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut no_comments = Vec::with_capacity(len);
    let mut i = 0;
    let mut in_str = false;

    while i < len {
        if in_str {
            let b = bytes[i];
            no_comments.push(b);
            if b == b'\\' && i + 1 < len {
                i += 1;
                no_comments.push(bytes[i]);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            no_comments.push(b'"');
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push(b'\n');
                }
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        no_comments.push(bytes[i]);
        i += 1;
    }

    let mut clean = Vec::with_capacity(no_comments.len());
    let mut j = 0;
    let n = no_comments.len();
    in_str = false;
    while j < n {
        if in_str {
            let b = no_comments[j];
            clean.push(b);
            if b == b'\\' && j + 1 < n {
                j += 1;
                clean.push(no_comments[j]);
            } else if b == b'"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if no_comments[j] == b'"' {
            in_str = true;
            clean.push(b'"');
            j += 1;
            continue;
        }
        if no_comments[j] == b',' {
            let mut k = j + 1;
            while k < n && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < n && (no_comments[k] == b'}' || no_comments[k] == b']') {
                j += 1;
                continue;
            }
        }
        clean.push(no_comments[j]);
        j += 1;
    }

    String::from_utf8_lossy(&clean).into_owned()
}

pub(crate) fn shell_cmd_to_step(id: &str, cmd_line: &str) -> WorkflowStep {
    let trimmed = cmd_line.trim();
    let needs_shell = trimmed.contains('\n')
        || trimmed.contains("&&")
        || trimmed.contains("||")
        || trimmed.contains('|')
        || trimmed.contains(';')
        || trimmed.contains('>')
        || trimmed.contains('<')
        || trimmed.contains('$')
        || trimmed.contains('`')
        || trimmed.contains('~');

    if !needs_shell {
        let tokens = tokenize_args(trimmed);
        if let Some(bin) = tokens.first() {
            if !bin.is_empty() && !bin.contains('/') && !bin.contains('=') {
                let args = tokens[1..]
                    .iter()
                    .map(|a| quote_cli_arg(a))
                    .collect::<Vec<_>>()
                    .join(" ");
                return WorkflowStep {
                    id: id.to_string(),
                    uri: format!("cli://{bin}"),
                    action: "run".into(),
                    payload: args,
                    assert_contains: None,
                    assert_not_contains: None,
                    continue_on_error: false,
                };
            }
        }
    }

    let escaped = trimmed.replace('\'', "'\\''");
    WorkflowStep {
        id: id.to_string(),
        uri: "cli://sh".into(),
        action: "run".into(),
        payload: format!("-c '{escaped}'"),
        assert_contains: None,
        assert_not_contains: None,
        continue_on_error: false,
    }
}

pub(crate) fn quote_cli_arg(arg: &str) -> String {
    if arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'') {
        format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

pub(crate) fn sanitize_step_id(raw: &str) -> String {
    let slug: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "step".to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn make_single_step_task(
    source: &'static str,
    kind: TaskKind,
    readiness: Readiness,
    name: String,
    description: String,
    file_path: PathBuf,
    step: WorkflowStep,
    checkpoint: bool,
    diagnostics: Vec<String>,
) -> ExternalTask {
    let qualified = format!("{source}:{name}");
    ExternalTask {
        source,
        kind,
        readiness,
        name,
        qualified: qualified.clone(),
        description: description.clone(),
        file_path,
        required_vars: Vec::new(),
        diagnostics,
        spec: WorkflowSpec {
            name: qualified,
            description,
            checkpoint,
            rollback_on_fail: false,
            import: None,
            vars: BTreeMap::new(),
            steps: vec![step],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;
    use crate::workflow::parse_workflow_toml;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tapy_tf_{label}_{nanos}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn strips_jsonc_comments_and_trailing_commas_safely() {
        let raw = r#"{
            // line comment with "quotes"
            "url": "https://example.com//keep-this/*and-this*/",
            /* block
               comment */
            "arr": [1, 2,],
        }"#;
        let clean = strip_jsonc(raw);
        let parsed = parse_json(&clean).expect("stripped JSONC must parse cleanly");
        assert_eq!(
            parsed.get_str("url"),
            Some("https://example.com//keep-this/*and-this*/")
        );
        assert_eq!(
            parsed.get("arr").and_then(|v| v.as_array()).map(|a| a.len()),
            Some(2)
        );
    }

    #[test]
    fn declared_tasks_take_priority_over_conventions_and_conventions_are_namespaced() {
        let dir = unique_tmp("priority");
        fs::write(dir.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        fs::write(
            dir.join("Makefile"),
            "test: ## Custom project test suite\n\tcargo nextest run\n",
        )
        .unwrap();

        let all = discover_external_tasks(&dir);
        let make_idx = all.iter().position(|t| t.qualified == "make:test").unwrap();
        let cargo_idx = all.iter().position(|t| t.qualified == "cargo:test").unwrap();
        assert!(
            make_idx < cargo_idx,
            "explicit tasks must sort before convention tasks"
        );
        assert_eq!(all[make_idx].kind, TaskKind::Explicit);
        assert_eq!(all[cargo_idx].kind, TaskKind::Convention);

        // Bare `test` resolves to declared `make:test`, never shadowed by convention `cargo:test`
        let bare = find_external_task("test", &dir).unwrap();
        assert_eq!(bare.qualified, "make:test");
        // Qualified `cargo:test` resolves cleanly
        let qual = find_external_task("cargo:test", &dir).unwrap();
        assert_eq!(qual.qualified, "cargo:test");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_vscode_zed_http_gitlab_docker_and_conventions() {
        let dir = unique_tmp("ecosystems");
        fs::write(dir.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        fs::create_dir_all(dir.join(".cargo")).unwrap();
        fs::write(dir.join(".cargo/config.toml"), "[alias]\nx = \"run --package xtask\"\n").unwrap();
        fs::write(dir.join("pom.xml"), "<project></project>").unwrap();
        fs::write(dir.join("go.mod"), "module example.com/app\n").unwrap();
        fs::write(dir.join("Dockerfile"), "FROM rust:1.80\n").unwrap();
        fs::write(
            dir.join("compose.yml"),
            "services:\n  api:\n    image: alpine\n  db:\n    image: postgres:16\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join(".vscode")).unwrap();
        fs::write(
            dir.join(".vscode/tasks.json"),
            r#"{
                // JSONC comment
                "version": "2.0.0",
                "tasks": [
                    {"label": "lint", "command": "cargo", "args": ["clippy"],},
                    {"label": "check", "command": "cargo", "args": ["test"], "dependsOn": ["lint"]},
                ]
            }"#,
        )
        .unwrap();
        fs::create_dir_all(dir.join(".zed")).unwrap();
        fs::write(
            dir.join(".zed/tasks.json"),
            r#"[{"label": "Zed Check", "command": "cargo", "args": ["check"]}]"#,
        )
        .unwrap();
        fs::create_dir_all(dir.join("http")).unwrap();
        fs::write(
            dir.join("http/api.http"),
            "### Get users\nGET {{baseUrl}}/api/users\nAuthorization: Bearer {{token}}\n",
        )
        .unwrap();
        fs::write(
            dir.join(".gitlab-ci.yml"),
            "include:\n  - template: Security.gitlab-ci.yml\ntest-job:\n  script:\n    - cargo test\n",
        )
        .unwrap();
        fs::write(dir.join("turbo.json"), r#"{"tasks":{"build":{},"lint":{}}}"#).unwrap();
        fs::create_dir_all(dir.join("scripts")).unwrap();
        fs::write(dir.join("scripts/release.sh"), "#!/usr/bin/env sh\necho hi\n").unwrap();

        let all = discover_external_tasks(&dir);
        let ids: Vec<&str> = all.iter().map(|t| t.qualified.as_str()).collect();
        for expected in [
            "vscode:check",
            "zed:Zed Check",
            "http:get-users",
            "turbo:build",
            "script:release",
            "gitlab:test-job",
            "cargo:x",
            "cargo:test",
            "maven:test",
            "go:test",
            "docker:build",
            "compose:up",
            "compose:api",
        ] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }

        // Verify native HTTP extraction & NeedsConfig readiness
        let http_task = find_external_task("http:get-users", &dir).unwrap();
        assert_eq!(http_task.kind, TaskKind::Native);
        assert_eq!(http_task.readiness, Readiness::NeedsConfig);
        assert_eq!(http_task.required_vars, vec!["baseUrl", "token"]);
        assert_eq!(http_task.spec.steps[0].uri, "{{vars.baseUrl}}/api/users");

        // Verify GitLab CI marks PreviewOnly with include diagnostic
        let gl_task = find_external_task("gitlab:test-job", &dir).unwrap();
        assert_eq!(gl_task.kind, TaskKind::Ci);
        assert_eq!(gl_task.readiness, Readiness::PreviewOnly);
        assert!(!gl_task.diagnostics.is_empty());

        // Verify provenance roundtrip
        let imported = build_deterministic_import_spec(&http_task, &dir, "api-users");
        let rendered = render_workflow_toml(&imported);
        let reparsed = parse_workflow_toml(&rendered, None).unwrap();
        let imp = reparsed.import.expect("import provenance must roundtrip");
        assert_eq!(imp.strategy, "deterministic");
        assert!(imp.source_hash.starts_with("sha256:"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_depth2_dotnet_and_nx_monorepo_projects() {
        let dir = unique_tmp("monorepo");
        fs::write(dir.join("nx.json"), r#"{"affected":{}}"#).unwrap();
        fs::create_dir_all(dir.join("apps/web")).unwrap();
        fs::write(
            dir.join("apps/web/project.json"),
            r#"{"name":"web","targets":{"build":{},"serve":{}}}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.join("src/Api")).unwrap();
        fs::write(dir.join("src/Api/Api.csproj"), "<Project></Project>").unwrap();

        let all = discover_external_tasks(&dir);
        let ids: Vec<&str> = all.iter().map(|t| t.qualified.as_str()).collect();
        assert!(ids.contains(&"nx:web:build"), "missing nx:web:build in {ids:?}");
        assert!(ids.contains(&"dotnet:build"), "missing dotnet:build in {ids:?}");

        let _ = fs::remove_dir_all(&dir);
    }
}
