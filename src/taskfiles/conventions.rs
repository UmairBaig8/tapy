use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::parse_json;
use crate::taskfiles::{
    make_single_step_task, sanitize_step_id, strip_jsonc, DiscoveryContext, ExternalTask,
    Readiness, TaskKind,
};
use crate::workflow::WorkflowStep;

/// Discovers standard language/build-system conventions and container lifecycles
/// (Rust/Cargo, Go, Maven, Gradle, .NET, Python, C/C++ CMake, Flutter/Dart, Swift, Elixir, Docker/Compose).
pub fn discover_all(ctx: &DiscoveryContext) -> Vec<ExternalTask> {
    let mut out = Vec::new();
    out.extend(discover_rust_cargo(&ctx.root));
    out.extend(discover_go(&ctx.root));
    out.extend(discover_maven(&ctx.root));
    out.extend(discover_gradle(&ctx.root));
    out.extend(discover_dotnet(ctx));
    out.extend(discover_python(&ctx.root));
    out.extend(discover_cmake(&ctx.root));
    out.extend(discover_flutter_dart(&ctx.root));
    out.extend(discover_swift(&ctx.root));
    out.extend(discover_elixir(&ctx.root));
    out.extend(discover_docker_compose(&ctx.root));
    out
}

// ---------------------------------------------------------------------------
// 1. Rust / Cargo (`Cargo.toml` conventions + `.cargo/config.toml` explicit aliases)
// ---------------------------------------------------------------------------

fn discover_rust_cargo(root: &Path) -> Vec<ExternalTask> {
    let mut out = Vec::new();

    // Explicit `.cargo/config.toml` or `.cargo/config` `[alias]` entries first.
    for cfg in [".cargo/config.toml", ".cargo/config"] {
        let path = root.join(cfg);
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let mut in_alias = false;
        for raw_line in raw.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                in_alias = line[1..line.len() - 1].trim().eq_ignore_ascii_case("alias");
                continue;
            }
            if !in_alias {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().trim_matches(|c| c == '"' || c == '\'');
                let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
                if !key.is_empty() {
                    out.push(make_single_step_task(
                        "cargo",
                        TaskKind::Explicit,
                        Readiness::Ready,
                        key.to_string(),
                        format!("Cargo alias `{key}` = {val}"),
                        path.clone(),
                        WorkflowStep {
                            id: sanitize_step_id(key),
                            uri: "cli://cargo".into(),
                            action: "run".into(),
                            payload: key.to_string(),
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

    let manifest = root.join("Cargo.toml");
    if manifest.is_file() {
        for (name, args, desc, checkpoint) in [
            ("check", "check", "Cargo type-check workspace", false),
            ("test", "test", "Run Cargo unit & integration tests", false),
            ("build", "build", "Build Cargo debug artifacts", true),
            ("clippy", "clippy", "Run Cargo Clippy lints", false),
        ] {
            out.push(make_single_step_task(
                "cargo",
                TaskKind::Convention,
                Readiness::Ready,
                name.to_string(),
                desc.to_string(),
                manifest.clone(),
                WorkflowStep {
                    id: format!("cargo-{name}"),
                    uri: "cli://cargo".into(),
                    action: "run".into(),
                    payload: args.to_string(),
                    assert_contains: None,
                    assert_not_contains: None,
                    continue_on_error: false,
                },
                checkpoint,
                vec!["Standard Cargo lifecycle convention from Cargo.toml".into()],
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 2. Go (`go.mod` / `go.work`)
// ---------------------------------------------------------------------------

fn discover_go(root: &Path) -> Vec<ExternalTask> {
    let Some(manifest) = ["go.mod", "go.work"]
        .iter()
        .map(|f| root.join(f))
        .find(|p| p.is_file())
    else {
        return Vec::new();
    };
    [
        ("build", "build ./...", "Build all Go packages", true),
        ("test", "test ./...", "Run all Go tests", false),
        ("vet", "vet ./...", "Run `go vet` static analysis", false),
    ]
    .into_iter()
    .map(|(name, args, desc, checkpoint)| {
        make_single_step_task(
            "go",
            TaskKind::Convention,
            Readiness::Ready,
            name.to_string(),
            desc.to_string(),
            manifest.clone(),
            WorkflowStep {
                id: format!("go-{name}"),
                uri: "cli://go".into(),
                action: "run".into(),
                payload: args.to_string(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            checkpoint,
            vec!["Standard Go toolchain convention from go.mod".into()],
        )
    })
    .collect()
}

// ---------------------------------------------------------------------------
// 3. Java / Maven (`pom.xml`, preferring `./mvnw` wrapper when present)
// ---------------------------------------------------------------------------

fn discover_maven(root: &Path) -> Vec<ExternalTask> {
    let manifest = root.join("pom.xml");
    if !manifest.is_file() {
        return Vec::new();
    }
    let has_wrapper = root.join("mvnw").is_file();
    [
        ("compile", "compile", "Compile Maven sources", true),
        ("test", "test", "Run Maven test phase", false),
        ("package", "package", "Package Maven artifact", true),
        ("verify", "verify", "Run Maven verification & integration tests", false),
    ]
    .into_iter()
    .map(|(name, goal, desc, checkpoint)| {
        let step = if has_wrapper {
            WorkflowStep {
                id: format!("maven-{name}"),
                uri: "cli://sh".into(),
                action: "run".into(),
                payload: format!("-c './mvnw {goal}'"),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            }
        } else {
            WorkflowStep {
                id: format!("maven-{name}"),
                uri: "cli://mvn".into(),
                action: "run".into(),
                payload: goal.to_string(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            }
        };
        make_single_step_task(
            "maven",
            TaskKind::Convention,
            Readiness::Ready,
            name.to_string(),
            desc.to_string(),
            manifest.clone(),
            step,
            checkpoint,
            vec![if has_wrapper {
                "Standard Maven lifecycle via ./mvnw wrapper".into()
            } else {
                "Standard Maven lifecycle via mvn".into()
            }],
        )
    })
    .collect()
}

// ---------------------------------------------------------------------------
// 4. Gradle / Kotlin / Android (`build.gradle`, `build.gradle.kts`, preferring `./gradlew`)
// ---------------------------------------------------------------------------

fn discover_gradle(root: &Path) -> Vec<ExternalTask> {
    let Some(manifest) = [
        "build.gradle.kts",
        "build.gradle",
        "settings.gradle.kts",
        "settings.gradle",
    ]
    .iter()
    .map(|f| root.join(f))
    .find(|p| p.is_file())
    else {
        return Vec::new();
    };
    let has_wrapper = root.join("gradlew").is_file();
    [
        ("build", "build", "Run Gradle build lifecycle", true),
        ("test", "test", "Run Gradle test suite", false),
        ("check", "check", "Run Gradle verification checks", false),
    ]
    .into_iter()
    .map(|(name, goal, desc, checkpoint)| {
        let step = if has_wrapper {
            WorkflowStep {
                id: format!("gradle-{name}"),
                uri: "cli://sh".into(),
                action: "run".into(),
                payload: format!("-c './gradlew {goal}'"),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            }
        } else {
            WorkflowStep {
                id: format!("gradle-{name}"),
                uri: "cli://gradle".into(),
                action: "run".into(),
                payload: goal.to_string(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            }
        };
        make_single_step_task(
            "gradle",
            TaskKind::Convention,
            Readiness::Ready,
            name.to_string(),
            desc.to_string(),
            manifest.clone(),
            step,
            checkpoint,
            vec![format!(
                "Standard Gradle lifecycle via {} (run `gradle tasks` for dynamic project tasks)",
                if has_wrapper { "./gradlew" } else { "gradle" }
            )],
        )
    })
    .collect()
}

// ---------------------------------------------------------------------------
// 5. .NET / C# (`*.sln`, `*.slnx`, `*.csproj` at root or `src/*/*.csproj`)
// ---------------------------------------------------------------------------

fn discover_dotnet(ctx: &DiscoveryContext) -> Vec<ExternalTask> {
    let mut slns: Vec<PathBuf> = Vec::new();
    let mut csprojs: Vec<PathBuf> = Vec::new();

    if let Ok(rd) = fs::read_dir(&ctx.root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            match p.extension().and_then(|e| e.to_str()) {
                Some("sln") | Some("slnx") => slns.push(p),
                Some("csproj") | Some("fsproj") => csprojs.push(p),
                _ => {}
            }
        }
    }
    if slns.is_empty() && csprojs.is_empty() {
        for sub in ctx.bounded_subproject_dirs(&["src", "apps", "services"], 20) {
            if let Ok(rd) = fs::read_dir(&sub) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file()
                        && matches!(
                            p.extension().and_then(|e| e.to_str()),
                            Some("csproj") | Some("fsproj")
                        )
                    {
                        csprojs.push(p);
                    }
                }
            }
        }
    }
    slns.sort();
    csprojs.sort();

    let Some(primary) = slns.first().or_else(|| csprojs.first()).cloned() else {
        return Vec::new();
    };
    let mut diags = vec!["Standard .NET CLI lifecycle convention".to_string()];
    let target_arg = if slns.len() > 1 {
        diags.push(format!(
            "Multiple solution files detected ({}); pass explicit solution if needed",
            slns.len()
        ));
        String::new()
    } else if slns.len() == 1 {
        format!(
            " \"{}\"",
            slns[0]
                .strip_prefix(&ctx.root)
                .unwrap_or(&slns[0])
                .display()
        )
    } else if csprojs.len() == 1 {
        format!(
            " \"{}\"",
            csprojs[0]
                .strip_prefix(&ctx.root)
                .unwrap_or(&csprojs[0])
                .display()
        )
    } else {
        diags.push(format!(
            "Multiple .csproj files detected ({}) without a root .sln",
            csprojs.len()
        ));
        String::new()
    };

    [
        ("build", "build", "Build .NET solution/project", true),
        ("test", "test", "Run .NET unit tests", false),
        ("run", "run", "Run .NET application", false),
    ]
    .into_iter()
    .map(|(name, verb, desc, checkpoint)| {
        let payload = if verb == "run" && !csprojs.is_empty() && slns.is_empty() && csprojs.len() == 1 {
            format!(
                "run --project \"{}\"",
                csprojs[0]
                    .strip_prefix(&ctx.root)
                    .unwrap_or(&csprojs[0])
                    .display()
            )
        } else {
            format!("{verb}{target_arg}")
        };
        make_single_step_task(
            "dotnet",
            TaskKind::Convention,
            Readiness::Ready,
            name.to_string(),
            desc.to_string(),
            primary.clone(),
            WorkflowStep {
                id: format!("dotnet-{name}"),
                uri: "cli://dotnet".into(),
                action: "run".into(),
                payload,
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            checkpoint,
            diags.clone(),
        )
    })
    .collect()
}

// ---------------------------------------------------------------------------
// 6. Python (`pyproject.toml` poe/pdm/hatch/legacy-rye + conditional uv/pytest)
// ---------------------------------------------------------------------------

fn discover_python(root: &Path) -> Vec<ExternalTask> {
    let mut out = Vec::new();
    let pyproject = root.join("pyproject.toml");
    let has_uv = root.join("uv.lock").is_file();
    let mut has_pytest_config = root.join("pytest.ini").is_file() || root.join("tests").is_dir();

    if let Ok(raw) = fs::read_to_string(&pyproject) {
        let mut section = String::new();
        for raw_line in raw.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if section.starts_with("tool.pytest") {
                    has_pytest_config = true;
                }
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim().trim_matches(|c| c == '"' || c == '\'');
            let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
            if key.is_empty() {
                continue;
            }
            let runner: Option<(&'static str, &str, String)> = match section.as_str() {
                "tool.poe.tasks" => Some(("poe", "cli://poe", key.to_string())),
                "tool.pdm.scripts" => Some(("pdm", "cli://pdm", format!("run {key}"))),
                "tool.hatch.envs.default.scripts" => {
                    Some(("hatch", "cli://hatch", format!("run {key}")))
                }
                // Legacy Rye compatibility
                "tool.rye.scripts" => Some(("rye", "cli://rye", format!("run {key}"))),
                _ => None,
            };
            if let Some((src, uri, payload)) = runner {
                out.push(make_single_step_task(
                    src,
                    TaskKind::Explicit,
                    Readiness::Ready,
                    key.to_string(),
                    val.to_string(),
                    pyproject.clone(),
                    WorkflowStep {
                        id: sanitize_step_id(key),
                        uri: uri.to_string(),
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
    }

    // Only infer `python:test` when pytest is actually indicated (`[tool.pytest]`, `pytest.ini`, or `tests/`).
    if (pyproject.is_file() || has_uv) && has_pytest_config {
        let (uri, payload, note) = if has_uv {
            (
                "cli://uv",
                "run pytest",
                "Inferred Python pytest convention via uv.lock",
            )
        } else {
            (
                "cli://pytest",
                "",
                "Inferred Python pytest convention (pytest.ini / tests/ detected)",
            )
        };
        out.push(make_single_step_task(
            "python",
            TaskKind::Convention,
            Readiness::Ready,
            "test".to_string(),
            "Run Python pytest suite".to_string(),
            if pyproject.is_file() {
                pyproject
            } else {
                root.join("uv.lock")
            },
            WorkflowStep {
                id: "python-test".into(),
                uri: uri.into(),
                action: "run".into(),
                payload: payload.into(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            false,
            vec![note.into()],
        ));
    }

    out
}

// ---------------------------------------------------------------------------
// 7. C / C++ (`CMakePresets.json` explicit presets + `CMakeLists.txt` convention)
// ---------------------------------------------------------------------------

fn discover_cmake(root: &Path) -> Vec<ExternalTask> {
    let mut out = Vec::new();
    let presets = root.join("CMakePresets.json");
    if let Ok(raw) = fs::read_to_string(&presets) {
        if let Ok(json) = parse_json(&strip_jsonc(&raw)) {
            for (field, flag, verb) in [
                ("configurePresets", "--preset", "configure"),
                ("buildPresets", "--build --preset", "build"),
                ("testPresets", "--preset", "test"),
            ] {
                if let Some(arr) = json.get(field).and_then(|v| v.as_array()) {
                    for p in arr {
                        if matches!(p.get("hidden"), Some(crate::json::JsonValue::Bool(true))) {
                            continue;
                        }
                        let Some(name) = p.get_str("name").filter(|s| !s.is_empty()) else {
                            continue;
                        };
                        let desc = p
                            .get_str("displayName")
                            .or_else(|| p.get_str("description"))
                            .unwrap_or(name)
                            .to_string();
                        let (uri, payload) = if verb == "test" {
                            ("cli://ctest", format!("--preset {name}"))
                        } else {
                            ("cli://cmake", format!("{flag} {name}"))
                        };
                        out.push(make_single_step_task(
                            "cmake",
                            TaskKind::Explicit,
                            Readiness::Ready,
                            format!("{verb}-{name}"),
                            format!("CMake {verb} preset: {desc}"),
                            presets.clone(),
                            WorkflowStep {
                                id: sanitize_step_id(&format!("cmake-{verb}-{name}")),
                                uri: uri.into(),
                                action: "run".into(),
                                payload,
                                assert_contains: None,
                                assert_not_contains: None,
                                continue_on_error: false,
                            },
                            verb != "test",
                            Vec::new(),
                        ));
                    }
                }
            }
        }
    }

    let cmake_lists = root.join("CMakeLists.txt");
    if cmake_lists.is_file() {
        out.push(make_single_step_task(
            "cmake",
            TaskKind::Convention,
            Readiness::Ready,
            "configure".into(),
            "Configure CMake build directory (`cmake -B build`)".into(),
            cmake_lists.clone(),
            WorkflowStep {
                id: "cmake-configure".into(),
                uri: "cli://cmake".into(),
                action: "run".into(),
                payload: "-B build".into(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            true,
            vec!["Standard CMake convention from CMakeLists.txt".into()],
        ));
        out.push(make_single_step_task(
            "cmake",
            TaskKind::Convention,
            Readiness::Ready,
            "build".into(),
            "Build CMake targets (`cmake --build build`)".into(),
            cmake_lists,
            WorkflowStep {
                id: "cmake-build".into(),
                uri: "cli://cmake".into(),
                action: "run".into(),
                payload: "--build build".into(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            true,
            vec!["Standard CMake convention from CMakeLists.txt".into()],
        ));
    }

    out
}

// ---------------------------------------------------------------------------
// 8. Flutter / Dart (`pubspec.yaml`)
// ---------------------------------------------------------------------------

fn discover_flutter_dart(root: &Path) -> Vec<ExternalTask> {
    let manifest = root.join("pubspec.yaml");
    let Ok(raw) = fs::read_to_string(&manifest) else {
        return Vec::new();
    };
    let is_flutter = raw.contains("sdk: flutter") || raw.contains("\nflutter:");
    let (src, bin) = if is_flutter {
        ("flutter", "cli://flutter")
    } else {
        ("dart", "cli://dart")
    };
    [
        ("test", "test", "Run test suite"),
        ("analyze", "analyze", "Run static analyzer"),
    ]
    .into_iter()
    .map(|(name, args, desc)| {
        make_single_step_task(
            src,
            TaskKind::Convention,
            Readiness::Ready,
            name.into(),
            format!("{src} {desc}"),
            manifest.clone(),
            WorkflowStep {
                id: format!("{src}-{name}"),
                uri: bin.into(),
                action: "run".into(),
                payload: args.into(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            false,
            vec!["Standard Flutter/Dart convention from pubspec.yaml".into()],
        )
    })
    .collect()
}

// ---------------------------------------------------------------------------
// 9. Swift (`Package.swift`)
// ---------------------------------------------------------------------------

fn discover_swift(root: &Path) -> Vec<ExternalTask> {
    let manifest = root.join("Package.swift");
    if !manifest.is_file() {
        return Vec::new();
    }
    [
        ("build", "build", "Build Swift package", true),
        ("test", "test", "Run Swift package tests", false),
    ]
    .into_iter()
    .map(|(name, args, desc, checkpoint)| {
        make_single_step_task(
            "swift",
            TaskKind::Convention,
            Readiness::Ready,
            name.into(),
            desc.into(),
            manifest.clone(),
            WorkflowStep {
                id: format!("swift-{name}"),
                uri: "cli://swift".into(),
                action: "run".into(),
                payload: args.into(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            checkpoint,
            vec!["Standard SwiftPM convention from Package.swift".into()],
        )
    })
    .collect()
}

// ---------------------------------------------------------------------------
// 10. Elixir (`mix.exs`)
// ---------------------------------------------------------------------------

fn discover_elixir(root: &Path) -> Vec<ExternalTask> {
    let manifest = root.join("mix.exs");
    if !manifest.is_file() {
        return Vec::new();
    }
    [
        ("compile", "compile", "Compile Elixir project", true),
        ("test", "test", "Run Elixir ExUnit tests", false),
    ]
    .into_iter()
    .map(|(name, args, desc, checkpoint)| {
        make_single_step_task(
            "mix",
            TaskKind::Convention,
            Readiness::Ready,
            name.into(),
            desc.into(),
            manifest.clone(),
            WorkflowStep {
                id: format!("mix-{name}"),
                uri: "cli://mix".into(),
                action: "run".into(),
                payload: args.into(),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            checkpoint,
            vec!["Standard Elixir Mix convention from mix.exs".into()],
        )
    })
    .collect()
}

// ---------------------------------------------------------------------------
// 11. Docker (`Dockerfile`) & Docker Compose (`compose.yml` / `docker-compose.yml`)
// ---------------------------------------------------------------------------

fn discover_docker_compose(root: &Path) -> Vec<ExternalTask> {
    let mut out = Vec::new();
    let dockerfile = root.join("Dockerfile");
    if dockerfile.is_file() {
        let tag = root
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_step_id)
            .unwrap_or_else(|| "app".into());
        out.push(make_single_step_task(
            "docker",
            TaskKind::Convention,
            Readiness::Ready,
            "build".into(),
            format!("Build local Docker image `{tag}` from Dockerfile"),
            dockerfile,
            WorkflowStep {
                id: "docker-build".into(),
                uri: "cli://docker".into(),
                action: "run".into(),
                payload: format!("build -t {tag} ."),
                assert_contains: None,
                assert_not_contains: None,
                continue_on_error: false,
            },
            false,
            vec!["Standard Docker build convention from Dockerfile".into()],
        ));
    }

    let compose_path = [
        "compose.yml",
        "compose.yaml",
        "docker-compose.yml",
        "docker-compose.yaml",
    ]
    .iter()
    .map(|f| root.join(f))
    .find(|p| p.is_file());

    if let Some(path) = compose_path {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("compose.yml");
        for (name, args, desc) in [
            ("up", "compose up -d", "Start all Compose services detached"),
            ("down", "compose down", "Stop and remove Compose stack"),
            ("logs", "compose logs --tail=50", "Tail recent Compose logs"),
        ] {
            out.push(make_single_step_task(
                "compose",
                TaskKind::Convention,
                Readiness::Ready,
                name.into(),
                format!("{desc} ({file_name})"),
                path.clone(),
                WorkflowStep {
                    id: format!("compose-{name}"),
                    uri: "cli://docker".into(),
                    action: "run".into(),
                    payload: args.into(),
                    assert_contains: None,
                    assert_not_contains: None,
                    continue_on_error: false,
                },
                false,
                Vec::new(),
            ));
        }

        if let Ok(raw) = fs::read_to_string(&path) {
            for svc in extract_yaml_top_keys_under(&raw, "services") {
                out.push(make_single_step_task(
                    "compose",
                    TaskKind::Explicit,
                    Readiness::Ready,
                    svc.clone(),
                    format!("Start Compose service '{svc}' ({file_name})"),
                    path.clone(),
                    WorkflowStep {
                        id: sanitize_step_id(&format!("compose-{svc}")),
                        uri: "cli://docker".into(),
                        action: "run".into(),
                        payload: format!("compose up -d {svc}"),
                        assert_contains: None,
                        assert_not_contains: None,
                        continue_on_error: false,
                    },
                    false,
                    Vec::new(),
                ));
            }
        }
    }

    out
}

pub(crate) fn extract_yaml_top_keys_under(raw: &str, parent_key: &str) -> Vec<String> {
    let mut in_parent = false;
    let mut child_indent: Option<usize> = None;
    let mut keys = Vec::new();
    let mut seen = HashSet::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            in_parent = trimmed == format!("{parent_key}:");
            child_indent = None;
            continue;
        }
        if !in_parent {
            continue;
        }
        let expected = *child_indent.get_or_insert(indent);
        if indent == expected {
            if let Some(name) = trimmed.strip_suffix(':') {
                let clean = name.trim().trim_matches(|c| c == '"' || c == '\'');
                if !clean.is_empty() && !clean.starts_with('.') && seen.insert(clean.to_string()) {
                    keys.push(clean.to_string());
                }
            }
        }
    }
    keys
}
