use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::parse_json;
use crate::taskfiles::{
    make_single_step_task, quote_cli_arg, sanitize_step_id, shell_cmd_to_step, strip_jsonc,
    DiscoveryContext, ExternalTask, Readiness, TaskKind,
};
use crate::workflow::{WorkflowSpec, WorkflowStep};

/// Discovers explicit task runners, IDE tasks, monorepo graphs, cross-platform scripts,
/// static HTTP request files, and CI pipeline previews.
pub fn discover_all(ctx: &DiscoveryContext) -> Vec<ExternalTask> {
    let mut out = Vec::new();
    out.extend(discover_vscode_tasks(&ctx.root));
    out.extend(discover_zed_tasks(&ctx.root));
    out.extend(discover_makefile_tasks(&ctx.root));
    out.extend(discover_justfile_tasks(&ctx.root));
    out.extend(discover_package_json_tasks(&ctx.root));
    out.extend(discover_turbo_tasks(&ctx.root));
    out.extend(discover_nx_tasks(ctx));
    out.extend(discover_deno_tasks(&ctx.root));
    out.extend(discover_taskfile_tasks(&ctx.root));
    out.extend(discover_mise_tasks(&ctx.root));
    out.extend(discover_composer_tasks(&ctx.root));
    out.extend(discover_procfile_tasks(&ctx.root));
    out.extend(discover_scripts_dir(&ctx.root));
    out.extend(discover_http_files(&ctx.root));
    out.extend(discover_github_actions(&ctx.root));
    out.extend(discover_gitlab_ci(&ctx.root));
    out
}

// ---------------------------------------------------------------------------
// 1. VS Code / Cursor / Windsurf — `.vscode/tasks.json` (JSONC + dependsOn)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct VsCodeTaskRaw {
    label: String,
    command: Option<String>,
    args: Vec<String>,
    detail: String,
    depends_on: Vec<String>,
}

fn expand_vscode_vars(s: &str, root: &Path) -> String {
    let root_str = root.display().to_string();
    let base = root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("workspace");
    s.replace("${workspaceFolder}", &root_str)
        .replace("${fileWorkspaceFolder}", &root_str)
        .replace("${workspaceFolderBasename}", base)
}

fn discover_vscode_tasks(root: &Path) -> Vec<ExternalTask> {
    let path = root.join(".vscode").join("tasks.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(json) = parse_json(&strip_jsonc(&raw)) else {
        return Vec::new();
    };
    let Some(arr) = json.get("tasks").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut raw_tasks = Vec::new();
    for item in arr {
        let Some(label) = item
            .get_str("label")
            .or_else(|| item.get_str("taskName"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let command = item
            .get_str("command")
            .map(|c| expand_vscode_vars(c, root))
            .filter(|c| !c.trim().is_empty());

        let mut args = Vec::new();
        if let Some(a_arr) = item.get("args").and_then(|v| v.as_array()) {
            for a in a_arr {
                if let Some(s) = a.as_str() {
                    args.push(expand_vscode_vars(s, root));
                } else if let Some(v) = a.get_str("value") {
                    args.push(expand_vscode_vars(v, root));
                }
            }
        }
        let detail = item
            .get_str("detail")
            .map(str::trim)
            .unwrap_or("")
            .to_string();

        let mut depends_on = Vec::new();
        if let Some(dep) = item.get("dependsOn") {
            if let Some(s) = dep.as_str() {
                depends_on.push(s.to_string());
            } else if let Some(dep_arr) = dep.as_array() {
                for d in dep_arr {
                    if let Some(s) = d.as_str() {
                        depends_on.push(s.to_string());
                    }
                }
            }
        }

        raw_tasks.push(VsCodeTaskRaw {
            label: label.to_string(),
            command,
            args,
            detail,
            depends_on,
        });
    }

    let by_label: BTreeMap<String, &VsCodeTaskRaw> = raw_tasks
        .iter()
        .map(|t| (t.label.to_ascii_lowercase(), t))
        .collect();

    let mut out = Vec::new();
    for t in &raw_tasks {
        let mut steps = Vec::new();
        let mut visiting = HashSet::new();
        collect_vscode_steps(t, &by_label, &mut visiting, &mut steps);
        if steps.is_empty() {
            continue;
        }
        let mut diagnostics = Vec::new();
        let mut readiness = Readiness::Ready;
        for st in &steps {
            if st.payload.contains("${input:") || st.payload.contains("${file") {
                readiness = Readiness::NeedsConfig;
                diagnostics.push("Contains interactive VS Code variable (${input:...} / ${file})".into());
                break;
            }
        }
        let desc = if !t.detail.is_empty() {
            t.detail.clone()
        } else if let Some(ref c) = t.command {
            if t.args.is_empty() {
                c.clone()
            } else {
                format!("{c} {}", t.args.join(" "))
            }
        } else {
            format!("dependsOn: {}", t.depends_on.join(", "))
        };
        let qualified = format!("vscode:{}", t.label);
        out.push(ExternalTask {
            source: "vscode",
            kind: TaskKind::Explicit,
            readiness,
            name: t.label.clone(),
            qualified: qualified.clone(),
            description: desc.clone(),
            file_path: path.clone(),
            required_vars: Vec::new(),
            diagnostics,
            spec: WorkflowSpec {
                name: qualified,
                description: format!("VS Code task '{}' — {desc}", t.label),
                checkpoint: true,
                rollback_on_fail: false,
                import: None,
                vars: BTreeMap::new(),
                steps,
            },
        });
    }
    out
}

fn collect_vscode_steps(
    task: &VsCodeTaskRaw,
    by_label: &BTreeMap<String, &VsCodeTaskRaw>,
    visiting: &mut HashSet<String>,
    steps: &mut Vec<WorkflowStep>,
) {
    let key = task.label.to_ascii_lowercase();
    if !visiting.insert(key) {
        return;
    }
    for dep in &task.depends_on {
        if let Some(dep_task) = by_label.get(&dep.to_ascii_lowercase()) {
            collect_vscode_steps(dep_task, by_label, visiting, steps);
        }
    }
    if let Some(ref cmd) = task.command {
        let full = if task.args.is_empty() {
            cmd.clone()
        } else {
            let joined = task
                .args
                .iter()
                .map(|a| quote_cli_arg(a))
                .collect::<Vec<_>>()
                .join(" ");
            format!("{cmd} {joined}")
        };
        steps.push(shell_cmd_to_step(&sanitize_step_id(&task.label), &full));
    }
}

// ---------------------------------------------------------------------------
// 2. Zed IDE — `.zed/tasks.json` (JSONC array)
// ---------------------------------------------------------------------------

fn discover_zed_tasks(root: &Path) -> Vec<ExternalTask> {
    let path = root.join(".zed").join("tasks.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(json) = parse_json(&strip_jsonc(&raw)) else {
        return Vec::new();
    };
    let Some(arr) = json.as_array() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in arr {
        let Some(label) = item.get_str("label").map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(cmd) = item
            .get_str("command")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let args: Vec<String> = item
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let full = if args.is_empty() {
            cmd.to_string()
        } else {
            format!(
                "{cmd} {}",
                args.iter()
                    .map(|a| quote_cli_arg(a))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        };
        out.push(make_single_step_task(
            "zed",
            TaskKind::Explicit,
            Readiness::Ready,
            label.to_string(),
            full.clone(),
            path.clone(),
            shell_cmd_to_step(&sanitize_step_id(label), &full),
            true,
            Vec::new(),
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// 3. Makefile / GNUmakefile
// ---------------------------------------------------------------------------

fn discover_makefile_tasks(root: &Path) -> Vec<ExternalTask> {
    let Some(path) = ["Makefile", "GNUmakefile", "makefile"]
        .iter()
        .map(|f| root.join(f))
        .find(|p| p.is_file())
    else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        if line.starts_with('\t') || line.starts_with(' ') || line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        if rhs.starts_with('=') || lhs.contains('=') {
            continue;
        }
        let target = lhs.trim();
        if target.is_empty()
            || target.starts_with('.')
            || target.contains('%')
            || target.contains('$')
            || target.contains(' ')
        {
            continue;
        }
        if !seen.insert(target.to_string()) {
            continue;
        }
        let doc = rhs
            .split_once("##")
            .map(|(_, d)| d.trim().to_string())
            .unwrap_or_else(|| format!("make {target}"));
        out.push(make_single_step_task(
            "make",
            TaskKind::Explicit,
            Readiness::Ready,
            target.to_string(),
            doc,
            path.clone(),
            WorkflowStep {
                id: sanitize_step_id(target),
                uri: "cli://make".into(),
                action: "run".into(),
                payload: format!("-C \"{}\" {target}", root.display()),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            true,
            Vec::new(),
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// 4. Justfile / justfile
// ---------------------------------------------------------------------------

fn discover_justfile_tasks(root: &Path) -> Vec<ExternalTask> {
    let Some(path) = ["justfile", "Justfile", ".justfile"]
        .iter()
        .map(|f| root.join(f))
        .find(|p| p.is_file())
    else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut pending_doc = String::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            pending_doc.clear();
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            pending_doc = comment.trim().to_string();
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') || trimmed.starts_with('[') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once(':') else {
            pending_doc.clear();
            continue;
        };
        if rhs.starts_with('=') {
            pending_doc.clear();
            continue;
        }
        let header = lhs.trim().trim_start_matches('@');
        let first = header.split_whitespace().next().unwrap_or("");
        if first.is_empty()
            || first.starts_with('_')
            || matches!(
                first,
                "set" | "alias" | "export" | "import" | "mod" | "if" | "else"
            )
            || !first
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            pending_doc.clear();
            continue;
        }
        if !seen.insert(first.to_string()) {
            pending_doc.clear();
            continue;
        }
        let desc = if pending_doc.is_empty() {
            format!("just {first}")
        } else {
            std::mem::take(&mut pending_doc)
        };
        out.push(make_single_step_task(
            "just",
            TaskKind::Explicit,
            Readiness::Ready,
            first.to_string(),
            desc,
            path.clone(),
            WorkflowStep {
                id: sanitize_step_id(first),
                uri: "cli://just".into(),
                action: "run".into(),
                payload: format!("--justfile \"{}\" {first}", path.display()),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            true,
            Vec::new(),
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// 5. package.json (`"scripts"`)
// ---------------------------------------------------------------------------

fn discover_package_json_tasks(root: &Path) -> Vec<ExternalTask> {
    let path = root.join("package.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(json) = parse_json(&raw) else {
        return Vec::new();
    };
    let Some(scripts) = json.get("scripts").and_then(|v| v.as_object()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (name, val) in scripts {
        if name.trim().is_empty() {
            continue;
        }
        let cmd_str = val.as_str().unwrap_or("").trim().to_string();
        out.push(make_single_step_task(
            "pkg",
            TaskKind::Explicit,
            Readiness::Ready,
            name.clone(),
            cmd_str,
            path.clone(),
            WorkflowStep {
                id: sanitize_step_id(name),
                uri: "project://.".into(),
                action: "run_script".into(),
                payload: name.clone(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            true,
            Vec::new(),
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// 6. Turborepo (`turbo.json` JSONC — delegates to `npx turbo run <task>`)
// ---------------------------------------------------------------------------

fn discover_turbo_tasks(root: &Path) -> Vec<ExternalTask> {
    let path = root.join("turbo.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(json) = parse_json(&strip_jsonc(&raw)) else {
        return Vec::new();
    };
    let tasks_obj = json
        .get("tasks")
        .or_else(|| json.get("pipeline"))
        .and_then(|v| v.as_object());
    let Some(map) = tasks_obj else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for task_name in map.keys() {
        let clean = task_name.trim();
        if clean.is_empty() {
            continue;
        }
        out.push(make_single_step_task(
            "turbo",
            TaskKind::Explicit,
            Readiness::Ready,
            clean.to_string(),
            format!("Turborepo pipeline `turbo run {clean}`"),
            path.clone(),
            WorkflowStep {
                id: sanitize_step_id(&format!("turbo-{clean}")),
                uri: "cli://npx".into(),
                action: "run".into(),
                payload: format!("turbo run {clean}"),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            true,
            Vec::new(),
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// 7. Nx (`nx.json` + root & depth-2 `apps/*/project.json`, `packages/*/project.json`, `libs/*/project.json`)
// ---------------------------------------------------------------------------

fn discover_nx_tasks(ctx: &DiscoveryContext) -> Vec<ExternalTask> {
    let nx_root = ctx.root.join("nx.json");
    let root_proj = ctx.root.join("project.json");
    if !nx_root.is_file() && !root_proj.is_file() {
        return Vec::new();
    }

    let mut proj_files: Vec<PathBuf> = Vec::new();
    if root_proj.is_file() {
        proj_files.push(root_proj);
    }
    for sub in ctx.bounded_subproject_dirs(&["apps", "packages", "libs", "services"], 24) {
        let pj = sub.join("project.json");
        if pj.is_file() {
            proj_files.push(pj);
        }
    }

    let mut out = Vec::new();
    for pj in proj_files {
        let Ok(raw) = fs::read_to_string(&pj) else {
            continue;
        };
        let Ok(json) = parse_json(&strip_jsonc(&raw)) else {
            continue;
        };
        let proj_name = json
            .get_str("name")
            .map(String::from)
            .or_else(|| {
                pj.parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| "app".into());
        let Some(targets) = json.get("targets").and_then(|v| v.as_object()) else {
            continue;
        };
        for target_name in targets.keys() {
            let full = format!("{proj_name}:{target_name}");
            out.push(make_single_step_task(
                "nx",
                TaskKind::Explicit,
                Readiness::Ready,
                full.clone(),
                format!("Nx target `nx run {full}`"),
                pj.clone(),
                WorkflowStep {
                    id: sanitize_step_id(&format!("nx-{proj_name}-{target_name}")),
                    uri: "cli://npx".into(),
                    action: "run".into(),
                    payload: format!("nx run {full}"),
                    assert_contains: None,
                    assert_not_contains: None,
                    continue_on_error: false,
                },
                true,
                Vec::new(),
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 8. Deno (`deno.json` / `deno.jsonc`)
// ---------------------------------------------------------------------------

fn discover_deno_tasks(root: &Path) -> Vec<ExternalTask> {
    let Some(path) = ["deno.json", "deno.jsonc"]
        .iter()
        .map(|f| root.join(f))
        .find(|p| p.is_file())
    else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(json) = parse_json(&strip_jsonc(&raw)) else {
        return Vec::new();
    };
    let Some(tasks) = json.get("tasks").and_then(|v| v.as_object()) else {
        return Vec::new();
    };

    tasks
        .iter()
        .map(|(name, val)| {
            let desc = val
                .as_str()
                .or_else(|| val.get_str("description"))
                .or_else(|| val.get_str("command"))
                .unwrap_or("")
                .trim()
                .to_string();
            make_single_step_task(
                "deno",
                TaskKind::Explicit,
                Readiness::Ready,
                name.clone(),
                desc,
                path.clone(),
                WorkflowStep {
                    id: sanitize_step_id(name),
                    uri: "cli://deno".into(),
                    action: "run".into(),
                    payload: format!("task {name}"),
                    assert_contains: None,
                    assert_not_contains: None,
                    continue_on_error: false,
                },
                true,
                Vec::new(),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 9. Taskfile (`Taskfile.yml` / `Taskfile.yaml`)
// ---------------------------------------------------------------------------

fn discover_taskfile_tasks(root: &Path) -> Vec<ExternalTask> {
    let Some(path) = ["Taskfile.yml", "Taskfile.yaml", "taskfile.yml", "taskfile.yaml"]
        .iter()
        .map(|f| root.join(f))
        .find(|p| p.is_file())
    else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };

    let mut in_tasks = false;
    let mut task_indent: Option<usize> = None;
    let mut entries: Vec<(String, String)> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            in_tasks = trimmed == "tasks:";
            task_indent = None;
            continue;
        }
        if !in_tasks {
            continue;
        }
        let expected_indent = *task_indent.get_or_insert(indent);
        if indent == expected_indent {
            if let Some(name) = trimmed.strip_suffix(':') {
                let clean = name.trim().trim_matches(|c| c == '"' || c == '\'');
                if !clean.is_empty() && !clean.starts_with('_') {
                    entries.push((clean.to_string(), format!("task {clean}")));
                }
            }
        } else if indent > expected_indent {
            if let Some(desc_val) = trimmed.strip_prefix("desc:") {
                if let Some(last) = entries.last_mut() {
                    let clean = desc_val.trim().trim_matches(|c| c == '"' || c == '\'');
                    if !clean.is_empty() {
                        last.1 = clean.to_string();
                    }
                }
            }
        }
    }

    entries
        .into_iter()
        .map(|(name, desc)| {
            make_single_step_task(
                "task",
                TaskKind::Explicit,
                Readiness::Ready,
                name.clone(),
                desc,
                path.clone(),
                WorkflowStep {
                    id: sanitize_step_id(&name),
                    uri: "cli://task".into(),
                    action: "run".into(),
                    payload: format!("--dir \"{}\" {name}", root.display()),
                    assert_contains: None,
                    assert_not_contains: None,
                    continue_on_error: false,
                },
                true,
                Vec::new(),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 10. Mise (`mise.toml` / `.mise.toml` `[tasks]` + shallow `mise-tasks/` / `.mise/tasks/`)
// ---------------------------------------------------------------------------

fn discover_mise_tasks(root: &Path) -> Vec<ExternalTask> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for fname in ["mise.toml", ".mise.toml"] {
        let path = root.join(fname);
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let mut section = String::new();
        for raw_line in raw.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if let Some(task_name) = section.strip_prefix("tasks.") {
                    if !task_name.is_empty()
                        && !task_name.contains('.')
                        && seen.insert(task_name.to_string())
                    {
                        out.push(make_single_step_task(
                            "mise",
                            TaskKind::Explicit,
                            Readiness::Ready,
                            task_name.to_string(),
                            format!("mise run {task_name}"),
                            path.clone(),
                            WorkflowStep {
                                id: sanitize_step_id(task_name),
                                uri: "cli://mise".into(),
                                action: "run".into(),
                                payload: format!("run {task_name}"),
                                assert_contains: None,
                                assert_not_contains: None,
                                continue_on_error: false,
                            },
                            true,
                            Vec::new(),
                        ));
                    }
                }
                continue;
            }
            if section == "tasks" {
                if let Some((k, v)) = line.split_once('=') {
                    let key = k.trim().trim_matches(|c| c == '"' || c == '\'');
                    let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
                    if !key.is_empty() && seen.insert(key.to_string()) {
                        out.push(make_single_step_task(
                            "mise",
                            TaskKind::Explicit,
                            Readiness::Ready,
                            key.to_string(),
                            val.to_string(),
                            path.clone(),
                            WorkflowStep {
                                id: sanitize_step_id(key),
                                uri: "cli://mise".into(),
                                action: "run".into(),
                                payload: format!("run {key}"),
                                assert_contains: None,
                                assert_not_contains: None,
                                continue_on_error: false,
                            },
                            true,
                            Vec::new(),
                        ));
                    }
                }
            }
        }
    }

    for dir_rel in ["mise-tasks", ".mise/tasks"] {
        let dir = root.join(dir_rel);
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for f in files {
            let Some(name) = f.file_name().and_then(|n| n.to_str()).map(String::from) else {
                continue;
            };
            if name.starts_with('.') || !seen.insert(name.clone()) {
                continue;
            }
            let step_id = sanitize_step_id(&name);
            let desc = format!("mise file task ({dir_rel}/{name})");
            let payload = format!("run {name}");
            out.push(make_single_step_task(
                "mise",
                TaskKind::Explicit,
                Readiness::Ready,
                name,
                desc,
                f,
                WorkflowStep {
                    id: step_id,
                    uri: "cli://mise".into(),
                    action: "run".into(),
                    payload,
                    assert_contains: None,
                    assert_not_contains: None,
                    continue_on_error: false,
                },
                true,
                Vec::new(),
            ));
        }
    }

    out
}

// ---------------------------------------------------------------------------
// 11. Composer (`composer.json`) & Procfile
// ---------------------------------------------------------------------------

fn discover_composer_tasks(root: &Path) -> Vec<ExternalTask> {
    let path = root.join("composer.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(json) = parse_json(&raw) else {
        return Vec::new();
    };
    let Some(scripts) = json.get("scripts").and_then(|v| v.as_object()) else {
        return Vec::new();
    };

    scripts
        .iter()
        .filter(|(name, _)| !name.starts_with("post-") && !name.starts_with("pre-"))
        .map(|(name, val)| {
            let desc = val.as_str().unwrap_or("composer script").to_string();
            make_single_step_task(
                "composer",
                TaskKind::Explicit,
                Readiness::Ready,
                name.clone(),
                desc,
                path.clone(),
                WorkflowStep {
                    id: sanitize_step_id(name),
                    uri: "cli://composer".into(),
                    action: "run".into(),
                    payload: format!("run-script {name}"),
                    assert_contains: None,
                    assert_not_contains: None,
                    continue_on_error: false,
                },
                true,
                Vec::new(),
            )
        })
        .collect()
}

fn discover_procfile_tasks(root: &Path) -> Vec<ExternalTask> {
    let Some(path) = ["Procfile", "Procfile.dev"]
        .iter()
        .map(|f| root.join(f))
        .find(|p| p.is_file())
    else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((name, cmd)) = trimmed.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let cmd = cmd.trim();
        if name.is_empty() || cmd.is_empty() {
            continue;
        }
        out.push(make_single_step_task(
            "procfile",
            TaskKind::Explicit,
            Readiness::Ready,
            name.to_string(),
            cmd.to_string(),
            path.clone(),
            shell_cmd_to_step(&sanitize_step_id(name), cmd),
            false,
            Vec::new(),
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// 12. Cross-Platform Project Scripts (`scripts/*.{sh,ps1,bat,cmd}` — shallow scan only)
// ---------------------------------------------------------------------------

fn discover_scripts_dir(root: &Path) -> Vec<ExternalTask> {
    let dir = root.join("scripts");
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();

    let mut out = Vec::new();
    for p in paths.into_iter().take(25) {
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
        let step = match ext.as_str() {
            "sh" => WorkflowStep {
                id: sanitize_step_id(stem),
                uri: "cli://sh".into(),
                action: "run".into(),
                payload: format!("\"{rel}\""),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            "ps1" => WorkflowStep {
                id: sanitize_step_id(stem),
                uri: "cli://pwsh".into(),
                action: "run".into(),
                payload: format!("-File \"{rel}\""),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            "bat" | "cmd" => WorkflowStep {
                id: sanitize_step_id(stem),
                uri: "cli://cmd".into(),
                action: "run".into(),
                payload: format!("/C \"{rel}\""),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            _ => continue,
        };
        out.push(make_single_step_task(
            "script",
            TaskKind::Explicit,
            Readiness::Ready,
            stem.to_string(),
            format!("Project script {rel}"),
            p,
            step,
            true,
            Vec::new(),
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// 13. Native HTTP / REST Request Files (`*.http` / `*.rest` — static subset, shallow dirs only)
// ---------------------------------------------------------------------------

fn discover_http_files(root: &Path) -> Vec<ExternalTask> {
    let mut files = Vec::new();
    for dir in [root.to_path_buf(), root.join("http"), root.join("requests")] {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut found: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && matches!(
                        p.extension()
                            .and_then(|e| e.to_str())
                            .map(|e| e.to_ascii_lowercase())
                            .as_deref(),
                        Some("http") | Some("rest")
                    )
            })
            .collect();
        found.sort();
        files.extend(found);
    }

    let mut out = Vec::new();
    for path in files.into_iter().take(12) {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        out.extend(parse_http_request_file(&raw, &path));
    }
    out
}

fn parse_http_request_file(raw: &str, path: &Path) -> Vec<ExternalTask> {
    let mut file_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut blocks: Vec<(String, Vec<&str>)> = Vec::new();
    let mut current_title = String::new();
    let mut current_lines: Vec<&str> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("###") {
            if !current_lines.is_empty() {
                blocks.push((std::mem::take(&mut current_title), std::mem::take(&mut current_lines)));
            }
            current_title = rest.trim().to_string();
            continue;
        }
        if current_lines.is_empty() && trimmed.starts_with('@') {
            if let Some((k, v)) = trimmed[1..].split_once('=') {
                file_vars.insert(k.trim().to_string(), v.trim().to_string());
                continue;
            }
        }
        current_lines.push(line);
    }
    if !current_lines.is_empty() {
        blocks.push((current_title, current_lines));
    }

    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("request");
    let mut out = Vec::new();

    for (idx, (title, lines)) in blocks.into_iter().enumerate() {
        let mut method_url: Option<(String, String)> = None;
        let mut body_lines: Vec<&str> = Vec::new();
        let mut in_body = false;
        let mut has_script_handler = false;
        let mut required_vars: Vec<String> = Vec::new();

        for line in lines {
            let trimmed = line.trim();
            if trimmed.starts_with("> {%") || trimmed.starts_with("< {%") {
                has_script_handler = true;
                continue;
            }
            if method_url.is_none() {
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                    continue;
                }
                let mut parts = trimmed.split_whitespace();
                if let (Some(m), Some(u)) = (parts.next(), parts.next()) {
                    let m_up = m.to_ascii_uppercase();
                    if matches!(m_up.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD") {
                        collect_template_vars(u, &file_vars, &mut required_vars);
                        method_url = Some((m_up, u.to_string()));
                    }
                }
                continue;
            }
            if !in_body {
                if trimmed.is_empty() {
                    in_body = true;
                } else {
                    collect_template_vars(trimmed, &file_vars, &mut required_vars);
                }
            } else {
                collect_template_vars(line, &file_vars, &mut required_vars);
                body_lines.push(line);
            }
        }

        let Some((method, raw_url)) = method_url else {
            continue;
        };

        let normalized_url = rewrite_http_vars(&raw_url, &file_vars);
        let (uri, action) = split_http_uri_and_action(&method, &normalized_url);
        let payload = rewrite_http_vars(&body_lines.join("\n").trim(), &file_vars);

        let name = if title.is_empty() {
            format!("{stem}-{}", idx + 1)
        } else {
            sanitize_step_id(&title)
        };
        let mut diagnostics = Vec::new();
        if has_script_handler {
            diagnostics.push("Skipped JetBrains JS pre/post-request script block (static HTTP subset)".into());
        }
        let readiness = if has_script_handler {
            Readiness::PreviewOnly
        } else if !required_vars.is_empty() {
            diagnostics.push(format!(
                "Pass variables via --var ({})",
                required_vars.join(", ")
            ));
            Readiness::NeedsConfig
        } else {
            Readiness::Ready
        };

        let qualified = format!("http:{name}");
        let desc = format!("{method} {raw_url}");
        out.push(ExternalTask {
            source: "http",
            kind: TaskKind::Native,
            readiness,
            name: name.clone(),
            qualified: qualified.clone(),
            description: desc.clone(),
            file_path: path.to_path_buf(),
            required_vars,
            diagnostics,
            spec: WorkflowSpec {
                name: qualified,
                description: format!("HTTP request '{name}' — {desc}"),
                checkpoint: false,
                rollback_on_fail: false,
                import: None,
                vars: file_vars.clone(),
                steps: vec![WorkflowStep {
                    id: sanitize_step_id(&name),
                    uri,
                    action,
                    payload,
                    assert_contains: None,
                    assert_not_contains: None,
                    continue_on_error: false,
                }],
            },
        });
    }
    out
}

fn collect_template_vars(text: &str, known: &BTreeMap<String, String>, out: &mut Vec<String>) {
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let key = after[..end].trim();
        let bare = key
            .strip_prefix("vars.")
            .or_else(|| key.strip_prefix("env."))
            .unwrap_or(key);
        if !bare.is_empty() && !known.contains_key(bare) && !out.iter().any(|x| x == bare) {
            out.push(bare.to_string());
        }
        rest = &after[end + 2..];
    }
}

fn rewrite_http_vars(text: &str, known: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = after[..end].trim();
        if let Some(val) = known.get(key) {
            out.push_str(val);
        } else if key.starts_with("vars.") || key.starts_with("env.") {
            out.push_str(&format!("{{{{{key}}}}}"));
        } else {
            out.push_str(&format!("{{{{vars.{key}}}}}"));
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

fn split_http_uri_and_action(method: &str, url: &str) -> (String, String) {
    if let Some(scheme_pos) = url.find("://") {
        let after_scheme = &url[scheme_pos + 3..];
        if let Some(slash) = after_scheme.find('/') {
            let base = &url[..scheme_pos + 3 + slash];
            let path = &after_scheme[slash..];
            return (base.to_string(), format!("{method} {path}"));
        }
    }
    (url.to_string(), format!("{method} /"))
}

// ---------------------------------------------------------------------------
// 14. CI Previews — GitHub Actions (`.github/workflows/*.yml`) & GitLab CI (`.gitlab-ci.yml`)
// ---------------------------------------------------------------------------

fn discover_github_actions(root: &Path) -> Vec<ExternalTask> {
    let wf_dir = root.join(".github").join("workflows");
    let Ok(rd) = fs::read_dir(&wf_dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && matches!(
                    p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.to_ascii_lowercase())
                        .as_deref(),
                    Some("yml") | Some("yaml")
                )
        })
        .collect();
    paths.sort();

    let mut out = Vec::new();
    for path in paths {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("workflow")
            .to_string();
        let (display_name, steps, uses_count, has_matrix) = parse_github_actions(&raw);
        if steps.is_empty() {
            continue;
        }
        let mut diagnostics = Vec::new();
        if uses_count > 0 {
            diagnostics.push(format!(
                "Skipped {uses_count} remote `uses:` action(s) — local `run:` steps only"
            ));
        }
        if has_matrix {
            diagnostics.push("Workflow uses `strategy.matrix` — not expanded locally".into());
        }
        let readiness = if diagnostics.is_empty() {
            Readiness::Ready
        } else {
            Readiness::PreviewOnly
        };
        let qualified = format!("gha:{stem}");
        let desc = format!(
            "{} ({} run step(s){})",
            if display_name.is_empty() {
                &stem
            } else {
                &display_name
            },
            steps.len(),
            if uses_count > 0 {
                format!(", {uses_count} uses: skipped")
            } else {
                String::new()
            }
        );
        out.push(ExternalTask {
            source: "gha",
            kind: TaskKind::Ci,
            readiness,
            name: stem.clone(),
            qualified: qualified.clone(),
            description: desc.clone(),
            file_path: path.clone(),
            required_vars: Vec::new(),
            diagnostics,
            spec: WorkflowSpec {
                name: qualified,
                description: format!("GitHub Actions local preview — {desc}"),
                checkpoint: true,
                rollback_on_fail: false,
                import: None,
                vars: BTreeMap::new(),
                steps,
            },
        });
    }
    out
}

fn parse_github_actions(raw: &str) -> (String, Vec<WorkflowStep>, usize, bool) {
    let lines: Vec<&str> = raw.lines().collect();
    let mut wf_name = String::new();
    let mut steps = Vec::new();
    let mut current_step_name = String::new();
    let mut uses_count = 0usize;
    let mut has_matrix = false;
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();

        if indent == 0 {
            if let Some(rest) = trimmed.strip_prefix("name:") {
                wf_name = rest
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_string();
            }
            i += 1;
            continue;
        }
        if trimmed.starts_with("matrix:") {
            has_matrix = true;
        }
        if trimmed.starts_with("- uses:") || trimmed.starts_with("uses:") {
            uses_count += 1;
            i += 1;
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("- name:")
            .or_else(|| trimmed.strip_prefix("name:"))
        {
            current_step_name = rest
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string();
            i += 1;
            continue;
        }

        let run_part = trimmed
            .strip_prefix("- run:")
            .or_else(|| trimmed.strip_prefix("run:"));
        if let Some(rest) = run_part {
            let val = rest.trim();
            let cmd = if val == "|" || val == "|-" || val == ">" || val == ">-" {
                let mut block = Vec::new();
                i += 1;
                let mut block_indent: Option<usize> = None;
                while i < lines.len() {
                    let bl = lines[i];
                    if bl.trim().is_empty() {
                        block.push("");
                        i += 1;
                        continue;
                    }
                    let b_ind = bl.len() - bl.trim_start().len();
                    if b_ind <= indent {
                        break;
                    }
                    let base = *block_indent.get_or_insert(b_ind);
                    let slice = if bl.len() >= base { &bl[base..] } else { bl.trim() };
                    block.push(slice);
                    i += 1;
                }
                block.join("\n").trim().to_string()
            } else {
                i += 1;
                val.trim_matches(|c| c == '"' || c == '\'').to_string()
            };

            if !cmd.is_empty() {
                let id = if current_step_name.is_empty() {
                    format!("step-{}", steps.len() + 1)
                } else {
                    sanitize_step_id(&current_step_name)
                };
                steps.push(shell_cmd_to_step(&id, &cmd));
                current_step_name.clear();
            }
            continue;
        }
        i += 1;
    }

    (wf_name, steps, uses_count, has_matrix)
}

fn discover_gitlab_ci(root: &Path) -> Vec<ExternalTask> {
    let path = root.join(".gitlab-ci.yml");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };

    let has_include = raw.lines().any(|l| l.starts_with("include:"));
    let mut jobs: Vec<(String, Vec<String>, bool)> = Vec::new();
    let mut current_job: Option<String> = None;
    let mut current_scripts: Vec<String> = Vec::new();
    let mut current_has_extends = false;
    let mut in_script = false;
    let mut script_indent = 0usize;

    let reserved = [
        "stages",
        "variables",
        "default",
        "workflow",
        "include",
        "image",
        "services",
        "cache",
        "before_script",
        "after_script",
    ];

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            if let Some(job_name) = current_job.take() {
                if !current_scripts.is_empty() {
                    jobs.push((
                        job_name,
                        std::mem::take(&mut current_scripts),
                        current_has_extends,
                    ));
                }
            }
            current_scripts.clear();
            current_has_extends = false;
            in_script = false;

            if let Some(name) = trimmed.strip_suffix(':') {
                let clean = name.trim().trim_matches(|c| c == '"' || c == '\'');
                if !clean.is_empty()
                    && !clean.starts_with('.')
                    && !reserved.contains(&clean)
                {
                    current_job = Some(clean.to_string());
                }
            }
            continue;
        }

        if current_job.is_none() {
            continue;
        }
        if trimmed.starts_with("extends:") {
            current_has_extends = true;
            in_script = false;
            continue;
        }
        if trimmed == "script:" {
            in_script = true;
            script_indent = indent;
            continue;
        }
        if in_script {
            if indent <= script_indent && !trimmed.starts_with('-') {
                in_script = false;
                continue;
            }
            if let Some(cmd) = trimmed.strip_prefix('-') {
                let c = cmd.trim().trim_matches(|ch| ch == '"' || ch == '\'');
                if !c.is_empty() {
                    current_scripts.push(c.to_string());
                }
            }
        }
    }
    if let Some(job_name) = current_job.take() {
        if !current_scripts.is_empty() {
            jobs.push((job_name, current_scripts, current_has_extends));
        }
    }

    jobs.into_iter()
        .map(|(job, scripts, has_extends)| {
            let steps: Vec<WorkflowStep> = scripts
                .iter()
                .enumerate()
                .map(|(i, cmd)| shell_cmd_to_step(&format!("{}-{}", sanitize_step_id(&job), i + 1), cmd))
                .collect();
            let mut diagnostics = Vec::new();
            if has_include {
                diagnostics.push("GitLab `include:` templates are not resolved locally".into());
            }
            if has_extends {
                diagnostics.push("Job uses `extends:` inheritance — only direct `script:` steps shown".into());
            }
            let readiness = if diagnostics.is_empty() {
                Readiness::Ready
            } else {
                Readiness::PreviewOnly
            };
            let qualified = format!("gitlab:{job}");
            let desc = format!("GitLab CI job '{job}' ({} script step(s))", steps.len());
            ExternalTask {
                source: "gitlab",
                kind: TaskKind::Ci,
                readiness,
                name: job,
                qualified: qualified.clone(),
                description: desc.clone(),
                file_path: path.clone(),
                required_vars: Vec::new(),
                diagnostics,
                spec: WorkflowSpec {
                    name: qualified,
                    description: desc,
                    checkpoint: true,
                    rollback_on_fail: false,
                    import: None,
                    vars: BTreeMap::new(),
                    steps,
                },
            }
        })
        .collect()
}
