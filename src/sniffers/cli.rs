use std::env;
use std::path::Path;

use crate::model::{Confidence, Target, TargetKind, TargetScope};
use crate::sniffers::Sniffer;

struct ToolDef {
    bin: &'static str,
    summary: &'static str,
}

const KNOWN_CLIS: &[ToolDef] = &[
    ToolDef { bin: "git", summary: "Version control & repo history" },
    ToolDef { bin: "cargo", summary: "Rust build, test & package manager" },
    ToolDef { bin: "node", summary: "Node.js JavaScript runtime" },
    ToolDef { bin: "python3", summary: "Python 3 interpreter" },
    ToolDef { bin: "go", summary: "Go toolchain" },
    ToolDef { bin: "docker", summary: "Container & compose runtime" },
    ToolDef { bin: "sqlite3", summary: "SQLite CLI query engine" },
    ToolDef { bin: "psql", summary: "PostgreSQL CLI client" },
    ToolDef { bin: "ffmpeg", summary: "Audio/video media processor" },
    ToolDef { bin: "arduino-cli", summary: "Arduino board compile/upload/monitor" },
    ToolDef { bin: "curl", summary: "HTTP request tool" },
    ToolDef { bin: "jq", summary: "JSON query processor" },
];

/// Fast, zero-subprocess PATH lookup to see which power CLIs are ready for dynamic `--help` binding.
pub struct CliSniffer;

impl Sniffer for CliSniffer {
    fn name(&self) -> &'static str {
        "cli"
    }

    fn sniff(&self, _root: &Path) -> Vec<Target> {
        let Some(path_var) = env::var_os("PATH") else {
            return Vec::new();
        };
        let dirs: Vec<_> = env::split_paths(&path_var).collect();

        let mut targets = Vec::new();
        for tool in KNOWN_CLIS {
            if let Some(found) = dirs.iter().map(|d| d.join(tool.bin)).find(|p| p.is_file()) {
                targets.push(Target {
                    uri: format!("cli://{}", tool.bin),
                    kind: TargetKind::Cli,
                    scope: TargetScope::Global,
                    name: tool.bin.to_string(),
                    summary: tool.summary.to_string(),
                    source_sniffer: "cli",
                    confidence: Confidence::Hint,
                    hints: vec![found.display().to_string()],
                });
            }
        }
        targets
    }
}
