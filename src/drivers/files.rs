use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::json::{parse_json, JsonValue};

/// Zero-dependency local file, log, CSV, JSON, and document driver (`file:///path/to/file`).
/// Streams large log files safely without OOM, parses CSV headers/rows, inspects JSON shapes,
/// and extracts text from `.docx`/`.rtf`/`.pdf` using built-in OS tools when available.
pub struct FileDriver;

impl TargetDriver for FileDriver {
    fn name(&self) -> &'static str {
        "file"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("file://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let path = resolve_file_uri(uri)?;
        let meta = fs::metadata(&path)
            .map_err(|e| format!("Cannot read metadata for {}: {e}", path.display()))?;
        if meta.is_dir() {
            let mut entries: Vec<String> = fs::read_dir(&path)
                .map_err(|e| format!("Cannot list {}: {e}", path.display()))?
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();
            entries.sort();
            return Ok(TargetIntrospection {
                uri: uri.to_string(),
                driver: self.name(),
                summary: format!("Directory {} ({} entries)", path.display(), entries.len()),
                capabilities: vec!["stats (read)".into()],
                details: truncate(&entries.join("\n"), 2500),
            });
        }

        let size = meta.len();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        let details = match ext.as_str() {
            "csv" | "tsv" => summarize_csv(&path, ext == "tsv", 8)?,
            "json" => summarize_json(&path)?,
            "pdf" | "docx" | "doc" | "rtf" => extract_doc_text(&path)?,
            _ => {
                let (lines, errs, tail) = scan_text_file(&path, 20)?;
                format!(
                    "Size: {} bytes · Lines: {} · Error/Warn lines: {}\n\n--- Tail (20 lines) ---\n{}",
                    size, lines, errs, tail
                )
            }
        };

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("File {} ({} bytes, .{})", path.display(), size, if ext.is_empty() { "txt" } else { &ext }),
            capabilities: vec![
                "tail [N] | head [N] | grep <pattern> | errors | csv [filter] | stats | read (read)"
                    .into(),
                "append <line> (mutate)".into(),
                "truncate | delete (destructive)".into(),
            ],
            details: truncate(&details, 3200),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_file_action(&req.action)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let path = resolve_file_uri(&req.uri)?;
        let action = req.action.trim().to_ascii_lowercase();
        let tier = classify_file_action(&action);
        let payload = req.payload.trim();

        let output = match action.as_str() {
            "tail" => {
                let n: usize = payload.parse().unwrap_or(50).clamp(1, 500);
                let (_, _, tail) = scan_text_file(&path, n)?;
                tail
            }
            "head" => {
                let n: usize = payload.parse().unwrap_or(50).clamp(1, 500);
                read_head_lines(&path, n)?
            }
            "grep" | "search" => {
                if payload.is_empty() {
                    return Err("file grep requires a search pattern payload".to_string());
                }
                grep_file(&path, payload, 60)?
            }
            "errors" => grep_errors(&path, 60)?,
            "csv" => {
                let is_tsv = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("tsv"))
                    .unwrap_or(false);
                if payload.is_empty() {
                    summarize_csv(&path, is_tsv, 15)?
                } else if let Ok(limit) = payload.parse::<usize>() {
                    summarize_csv(&path, is_tsv, limit.clamp(1, 100))?
                } else {
                    filter_csv(&path, payload, 40)?
                }
            }
            "stats" => {
                let meta = fs::metadata(&path)
                    .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
                let (lines, errs, _) = scan_text_file(&path, 0)?;
                format!(
                    "Path: {}\nBytes: {}\nLines: {}\nError/Warn lines: {}",
                    path.display(),
                    meta.len(),
                    lines,
                    errs
                )
            }
            "read" | "text" => {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if matches!(ext.as_str(), "pdf" | "docx" | "doc" | "rtf") {
                    extract_doc_text(&path)?
                } else {
                    read_head_lines(&path, 150)?
                }
            }
            "write" => {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                fs::write(&path, req.payload.as_bytes())
                    .map_err(|e| format!("Failed writing {}: {e}", path.display()))?;
                format!("Wrote {} bytes to {}", req.payload.len(), path.display())
            }
            "append" => {
                if payload.is_empty() {
                    return Err("append requires text payload".to_string());
                }
                let mut f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .map_err(|e| format!("Cannot open {} for append: {e}", path.display()))?;
                writeln!(f, "{payload}")
                    .map_err(|e| format!("Failed appending to {}: {e}", path.display()))?;
                format!("Appended 1 line to {}", path.display())
            }
            "truncate" => {
                fs::write(&path, "")
                    .map_err(|e| format!("Failed truncating {}: {e}", path.display()))?;
                format!("Truncated {}", path.display())
            }
            "delete" => {
                fs::remove_file(&path)
                    .map_err(|e| format!("Failed deleting {}: {e}", path.display()))?;
                format!("Deleted {}", path.display())
            }
            other => {
                return Err(format!(
                    "Unsupported file action '{other}'. Use tail, head, grep, errors, csv, stats, read, append, truncate, or delete."
                ));
            }
        };

        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

pub fn resolve_file_uri(uri: &str) -> Result<PathBuf, String> {
    let raw = uri
        .strip_prefix("file://")
        .ok_or_else(|| format!("Invalid file URI: {uri}"))?
        .trim();
    if raw.is_empty() {
        return Err("File URI path cannot be empty (e.g. file:///var/log/app.log)".into());
    }
    let expanded = if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            PathBuf::from(home).join(rest)
        } else {
            PathBuf::from(raw)
        }
    } else {
        PathBuf::from(raw)
    };
    Ok(expanded)
}

pub fn classify_file_action(action: &str) -> SafetyTier {
    match action.trim().to_ascii_lowercase().as_str() {
        "tail" | "head" | "grep" | "search" | "errors" | "csv" | "stats" | "read" | "text" => {
            SafetyTier::Read
        }
        "truncate" | "delete" => SafetyTier::Destructive,
        _ => SafetyTier::Mutate,
    }
}

fn scan_text_file(path: &Path, tail_n: usize) -> Result<(usize, usize, String), String> {
    let f = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let reader = BufReader::new(f);
    let mut ring: VecDeque<String> = VecDeque::with_capacity(tail_n.max(1));
    let mut total_lines = 0usize;
    let mut error_lines = 0usize;

    for line_res in reader.lines() {
        let Ok(line) = line_res else {
            break;
        };
        total_lines += 1;
        if is_error_line(&line) {
            error_lines += 1;
        }
        if tail_n > 0 {
            if ring.len() == tail_n {
                ring.pop_front();
            }
            ring.push_back(line);
        }
    }

    let joined = ring.into_iter().collect::<Vec<_>>().join("\n");
    Ok((total_lines, error_lines, joined))
}

fn read_head_lines(path: &Path, n: usize) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let reader = BufReader::new(f);
    let mut out = Vec::new();
    for line_res in reader.lines().take(n) {
        let Ok(line) = line_res else {
            break;
        };
        out.push(line);
    }
    Ok(out.join("\n"))
}

pub fn is_error_line(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    low.contains("error")
        || low.contains("fatal")
        || low.contains("panic")
        || low.contains("exception")
        || low.contains("traceback")
        || low.contains(" 500 ")
        || low.contains(" 502 ")
        || low.contains(" 503 ")
}

fn grep_file(path: &Path, pattern: &str, max_hits: usize) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let reader = BufReader::new(f);
    let needle = pattern.to_ascii_lowercase();
    let mut hits = Vec::new();
    let mut total_hits = 0usize;

    for (idx, line_res) in reader.lines().enumerate() {
        let Ok(line) = line_res else {
            break;
        };
        if line.to_ascii_lowercase().contains(&needle) {
            total_hits += 1;
            if hits.len() < max_hits {
                hits.push(format!("L{}: {}", idx + 1, line));
            }
        }
    }
    if hits.is_empty() {
        Ok(format!("(no matches for '{pattern}')"))
    } else {
        Ok(format!(
            "Found {total_hits} match(es) (showing {}):\n{}",
            hits.len(),
            hits.join("\n")
        ))
    }
}

fn grep_errors(path: &Path, max_hits: usize) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let reader = BufReader::new(f);
    let mut hits = VecDeque::with_capacity(max_hits);
    let mut total = 0usize;

    for (idx, line_res) in reader.lines().enumerate() {
        let Ok(line) = line_res else {
            break;
        };
        if is_error_line(&line) {
            total += 1;
            if hits.len() == max_hits {
                hits.pop_front();
            }
            hits.push_back(format!("L{}: {}", idx + 1, line));
        }
    }
    if total == 0 {
        Ok("(no error/fatal/exception/5xx lines detected)".to_string())
    } else {
        Ok(format!(
            "Detected {total} error line(s) (latest {}):\n{}",
            hits.len(),
            hits.into_iter().collect::<Vec<_>>().join("\n")
        ))
    }
}

pub fn parse_csv_row(line: &str, sep: char) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == sep {
            cols.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    cols.push(cur.trim().to_string());
    cols
}

fn summarize_csv(path: &Path, is_tsv: bool, preview_rows: usize) -> Result<String, String> {
    let sep = if is_tsv { '\t' } else { ',' };
    let f = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let reader = BufReader::new(f);
    let mut lines = reader.lines();
    let header_line = lines
        .next()
        .and_then(|r| r.ok())
        .ok_or_else(|| "CSV file is empty".to_string())?;
    let headers = parse_csv_row(&header_line, sep);

    let mut rows = Vec::new();
    let mut count = 0usize;
    for line_res in lines {
        let Ok(line) = line_res else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        count += 1;
        if rows.len() < preview_rows {
            rows.push(parse_csv_row(&line, sep).join(" | "));
        }
    }

    Ok(format!(
        "Columns ({}): {}\nData rows: {}\n\n--- Preview ({} rows) ---\n{}",
        headers.len(),
        headers.join(", "),
        count,
        rows.len(),
        rows.join("\n")
    ))
}

fn filter_csv(path: &Path, needle: &str, max_rows: usize) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let reader = BufReader::new(f);
    let mut lines = reader.lines();
    let header = lines.next().and_then(|r| r.ok()).unwrap_or_default();
    let q = needle.to_ascii_lowercase();
    let mut matched = Vec::new();
    for line_res in lines {
        let Ok(line) = line_res else {
            break;
        };
        if line.to_ascii_lowercase().contains(&q) {
            matched.push(line);
            if matched.len() >= max_rows {
                break;
            }
        }
    }
    Ok(format!(
        "Header: {header}\nMatched {} row(s):\n{}",
        matched.len(),
        matched.join("\n")
    ))
}

fn summarize_json(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if meta.len() > 2 * 1024 * 1024 {
        let head = read_head_lines(path, 35)?;
        return Ok(format!(
            "Large JSON file ({} bytes) — showing first 35 lines:\n{head}",
            meta.len()
        ));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    match parse_json(&raw) {
        Ok(JsonValue::Object(map)) => {
            let keys: Vec<String> = map.keys().take(40).cloned().collect();
            Ok(format!(
                "JSON Object with {} top-level key(s):\n  {}\n\n--- Preview ---\n{}",
                map.len(),
                keys.join(", "),
                truncate(&raw, 1800)
            ))
        }
        Ok(JsonValue::Array(arr)) => Ok(format!(
            "JSON Array with {} item(s).\n\n--- First item preview ---\n{}",
            arr.len(),
            arr.first()
                .map(|v| truncate(&v.to_json_string(), 1600))
                .unwrap_or_else(|| "(empty)".into())
        )),
        Ok(_) => Ok(truncate(&raw, 2000)),
        Err(_) => Ok(format!("JSON/JSONL preview:\n{}", truncate(&raw, 2000))),
    }
}

fn extract_doc_text(path: &Path) -> Result<String, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "pdf" {
        if let Ok(out) = Command::new("pdftotext").arg(path).arg("-").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !text.is_empty() {
                    return Ok(truncate(&text, 3500));
                }
            }
        }
        #[cfg(target_os = "macos")]
        if let Ok(out) = Command::new("mdls").arg(path).output() {
            if out.status.success() {
                return Ok(format!(
                    "PDF metadata (install `poppler` for full pdftotext extraction):\n{}",
                    truncate(&String::from_utf8_lossy(&out.stdout), 2500)
                ));
            }
        }
        return Err("Install `pdftotext` (poppler) to extract full text from PDF files.".into());
    }

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("textutil")
            .args(["-convert", "txt", "-stdout"])
            .arg(path)
            .output()
            .map_err(|e| format!("textutil failed: {e}"))?;
        if out.status.success() {
            return Ok(truncate(&String::from_utf8_lossy(&out.stdout), 3500));
        }
    }

    Err(format!("Unsupported binary document format '.{ext}' on this OS."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_csv_rows_detects_log_errors_and_classifies_file_safety() {
        assert_eq!(
            parse_csv_row("id,\"Smith, Jane\",42", ','),
            vec!["id", "Smith, Jane", "42"]
        );
        assert!(is_error_line("2026-11-30 ERROR Failed to connect to DB"));
        assert!(is_error_line("POST /api/pay 500 14ms"));
        assert!(!is_error_line("2026-11-30 INFO Server listening on :8080"));

        assert_eq!(classify_file_action("tail"), SafetyTier::Read);
        assert_eq!(classify_file_action("errors"), SafetyTier::Read);
        assert_eq!(classify_file_action("append"), SafetyTier::Mutate);
        assert_eq!(classify_file_action("truncate"), SafetyTier::Destructive);
        assert_eq!(classify_file_action("delete"), SafetyTier::Destructive);
    }
}
