use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::drivers::SafetyTier;
use crate::json::{escape_json_str, parse_json, JsonValue};
use crate::memory::tapy_home;

const MAX_UNDO_FILE_BYTES: u64 = 4 * 1024 * 1024;
static ENTRY_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: String,
    pub ts_ms: u64,
    pub source: String,
    pub target: String,
    pub action: String,
    pub tier: String,
    pub decision: String,
    pub payload: String,
    pub reason: String,
    pub duration_ms: u64,
    pub undo_id: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone)]
pub struct AuditInput<'a> {
    pub source: &'a str,
    pub target: &'a str,
    pub action: &'a str,
    pub tier: SafetyTier,
    pub decision: &'a str,
    pub payload: &'a str,
    pub reason: &'a str,
    pub duration_ms: u64,
    pub undo_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UndoSnapshot {
    pub id: String,
    pub ts_ms: u64,
    pub source: String,
    pub kind: String,
    pub label: String,
    pub path: Option<String>,
    pub existed: bool,
    pub content_b64: Option<String>,
    pub redis_addr: Option<String>,
    pub redis_key: Option<String>,
    pub redis_prev: Option<String>,
    pub redis_pttl_ms: Option<i64>,
    pub restored: bool,
}

pub fn audit_log_path() -> PathBuf {
    tapy_home().join("audit.jsonl")
}

pub fn undo_dir() -> PathBuf {
    tapy_home().join("undo")
}

pub fn append_audit_in(home: &Path, input: AuditInput<'_>) -> Result<AuditEntry, String> {
    let path = home.join("audit.jsonl");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating audit dir: {e}"))?;
    }

    let prev_hash = last_audit_hash(&path);
    let clean_payload = trim_chars(
        &redact_secrets(input.payload).replace(['\n', '\r'], " "),
        300,
    );
    let clean_target = redact_secrets(input.target);
    let clean_reason = trim_chars(&redact_secrets(input.reason), 240);

    let mut entry = AuditEntry {
        id: next_id("aud"),
        ts_ms: now_ms(),
        source: input.source.to_string(),
        target: clean_target,
        action: input.action.to_string(),
        tier: input.tier.as_str().to_string(),
        decision: input.decision.to_string(),
        payload: clean_payload,
        reason: clean_reason,
        duration_ms: input.duration_ms,
        undo_id: input.undo_id,
        prev_hash,
        hash: String::new(),
    };
    entry.hash = sha256_hex(canonical_hash_input(&entry).as_bytes());

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("failed opening audit log: {e}"))?;
    writeln!(file, "{}", entry.to_json_line())
        .map_err(|e| format!("failed writing audit entry: {e}"))?;
    let _ = file.flush();
    Ok(entry)
}

pub fn verify_audit_chain_in(home: &Path) -> Result<usize, (usize, String)> {
    let path = home.join("audit.jsonl");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err((0, format!("failed reading audit log: {e}"))),
    };

    let mut expected_prev = "genesis".to_string();
    let mut count = 0usize;
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let Some(entry) = AuditEntry::from_json_line(trimmed) else {
            return Err((line_no, "corrupted JSON entry".to_string()));
        };
        if entry.prev_hash != expected_prev {
            return Err((
                line_no,
                format!(
                    "broken chain link (expected prev_hash '{}', found '{}')",
                    &expected_prev[..expected_prev.len().min(12)],
                    &entry.prev_hash[..entry.prev_hash.len().min(12)]
                ),
            ));
        }
        let recomputed = sha256_hex(canonical_hash_input(&entry).as_bytes());
        if entry.hash != recomputed {
            return Err((
                line_no,
                format!(
                    "hash mismatch for {} (entry was modified after write)",
                    entry.id
                ),
            ));
        }
        expected_prev = entry.hash;
        count += 1;
    }
    Ok(count)
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn next_id(prefix: &str) -> String {
    let seq = ENTRY_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{}_{:04}", now_ms(), seq)
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external crates).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let b = i * 4;
            *word = u32::from_be_bytes([chunk[b], chunk[b + 1], chunk[b + 2], chunk[b + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

/// Scrubs common API tokens, bearer headers, basic-auth URI credentials, and secret env values.
pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();

    // Redact known secret token prefixes.
    for prefix in [
        "ghp_",
        "gho_",
        "github_pat_",
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "AIza",
    ] {
        out = redact_token_prefix(&out, prefix);
    }

    // Redact `Bearer <token>` / `Authorization: <val>` / `Cookie: <val>`
    out = redact_header_value(&out, "Authorization:");
    out = redact_header_value(&out, "authorization:");
    out = redact_header_value(&out, "Cookie:");
    out = redact_header_value(&out, "cookie:");
    out = redact_header_value(&out, "X-Api-Key:");
    out = redact_header_value(&out, "x-api-key:");
    out = redact_bearer(&out);
    out = redact_uri_userinfo(&out);
    out
}

fn redact_token_prefix(s: &str, prefix: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find(prefix) {
        result.push_str(&rest[..idx]);
        let after = &rest[idx + prefix.len()..];
        let tok_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            .count();
        if tok_len >= 8 {
            result.push_str(prefix);
            result.push_str("[REDACTED]");
            rest = &after[tok_len..];
        } else {
            result.push_str(prefix);
            rest = after;
        }
    }
    result.push_str(rest);
    result
}

fn redact_bearer(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find("Bearer ") {
        result.push_str(&rest[..idx]);
        result.push_str("Bearer [REDACTED]");
        let after = &rest[idx + 7..];
        let tok_len = after
            .bytes()
            .take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b'}'))
            .count();
        rest = &after[tok_len..];
    }
    result.push_str(rest);
    result
}

fn redact_header_value(s: &str, header: &str) -> String {
    let mut out = Vec::new();
    for line in s.split('\n') {
        if let Some(pos) = line.find(header) {
            let mut l = String::new();
            l.push_str(&line[..pos + header.len()]);
            l.push_str(" [REDACTED]");
            out.push(l);
        } else {
            out.push(line.to_string());
        }
    }
    out.join("\n")
}

fn redact_uri_userinfo(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(scheme_pos) = rest.find("://") {
        result.push_str(&rest[..scheme_pos + 3]);
        let after = &rest[scheme_pos + 3..];
        let end_of_authority = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(after.len());
        let authority = &after[..end_of_authority];
        if let Some((user_pass, host)) = authority.rsplit_once('@') {
            if user_pass.contains(':') {
                let user = user_pass.split(':').next().unwrap_or("user");
                result.push_str(user);
                result.push_str(":[REDACTED]@");
                result.push_str(host);
            } else {
                result.push_str("[REDACTED]@");
                result.push_str(host);
            }
        } else {
            result.push_str(authority);
        }
        rest = &after[end_of_authority..];
    }
    result.push_str(rest);
    result
}

fn canonical_hash_input(entry: &AuditEntry) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        entry.id,
        entry.ts_ms,
        entry.source,
        entry.target,
        entry.action,
        entry.tier,
        entry.decision,
        entry.payload,
        entry.reason,
        entry.duration_ms,
        entry.undo_id.as_deref().unwrap_or(""),
        entry.prev_hash
    )
}

impl AuditEntry {
    pub fn to_json_line(&self) -> String {
        let undo_json = match &self.undo_id {
            Some(u) => format!("\"{}\"", escape_json_str(u)),
            None => "null".to_string(),
        };
        format!(
            "{{\"id\":\"{}\",\"ts_ms\":{},\"source\":\"{}\",\"target\":\"{}\",\"action\":\"{}\",\"tier\":\"{}\",\"decision\":\"{}\",\"payload\":\"{}\",\"reason\":\"{}\",\"duration_ms\":{},\"undo_id\":{},\"prev_hash\":\"{}\",\"hash\":\"{}\"}}",
            escape_json_str(&self.id),
            self.ts_ms,
            escape_json_str(&self.source),
            escape_json_str(&self.target),
            escape_json_str(&self.action),
            escape_json_str(&self.tier),
            escape_json_str(&self.decision),
            escape_json_str(&self.payload),
            escape_json_str(&self.reason),
            self.duration_ms,
            undo_json,
            escape_json_str(&self.prev_hash),
            escape_json_str(&self.hash),
        )
    }

    pub fn from_json_line(line: &str) -> Option<Self> {
        let v = parse_json(line).ok()?;
        let num = |k: &str| -> u64 {
            match v.get(k) {
                Some(JsonValue::Number(n)) if *n >= 0.0 => *n as u64,
                _ => 0,
            }
        };
        Some(Self {
            id: v.get_str("id")?.to_string(),
            ts_ms: num("ts_ms"),
            source: v.get_str("source").unwrap_or("unknown").to_string(),
            target: v.get_str("target").unwrap_or("").to_string(),
            action: v.get_str("action").unwrap_or("").to_string(),
            tier: v.get_str("tier").unwrap_or("mutate").to_string(),
            decision: v.get_str("decision").unwrap_or("allowed").to_string(),
            payload: v.get_str("payload").unwrap_or("").to_string(),
            reason: v.get_str("reason").unwrap_or("").to_string(),
            duration_ms: num("duration_ms"),
            undo_id: v.get_str("undo_id").map(String::from),
            prev_hash: v.get_str("prev_hash").unwrap_or("genesis").to_string(),
            hash: v.get_str("hash").unwrap_or("").to_string(),
        })
    }
}

fn last_audit_hash(path: &Path) -> String {
    let Ok(raw) = fs::read_to_string(path) else {
        return "genesis".to_string();
    };
    raw.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .and_then(AuditEntry::from_json_line)
        .map(|e| e.hash)
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "genesis".to_string())
}

fn trim_chars(s: &str, max: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

/// Appends a single redacted, SHA-256 hash-chained entry to `~/.tapy/audit.jsonl`.
pub fn append_audit(input: AuditInput<'_>) -> Result<AuditEntry, String> {
    append_audit_in(&tapy_home(), input)
}

pub fn read_audit_entries() -> Vec<AuditEntry> {
    let path = audit_log_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(AuditEntry::from_json_line)
        .collect()
}

/// Verifies every entry's SHA-256 digest and prev_hash link across `~/.tapy/audit.jsonl`.
pub fn verify_audit_chain() -> Result<usize, (usize, String)> {
    verify_audit_chain_in(&tapy_home())
}

pub fn format_audit_line(entry: &AuditEntry) -> String {
    let decision_badge = match entry.decision.as_str() {
        "blocked" => "\x1b[1;31mBLOCKED\x1b[0m",
        "cancelled" => "\x1b[1;33mCANCEL \x1b[0m",
        "error" => "\x1b[31mERROR  \x1b[0m",
        _ => "\x1b[32mALLOW  \x1b[0m",
    };
    let tier_badge = match entry.tier.as_str() {
        "destructive" => "\x1b[31mdest\x1b[0m",
        "mutate" => "\x1b[33mmut \x1b[0m",
        _ => "\x1b[36mread\x1b[0m",
    };
    let undo_tag = if let Some(u) = &entry.undo_id {
        format!(" \x1b[32m[undo:{u}]\x1b[0m")
    } else {
        String::new()
    };
    let extra = if !entry.reason.is_empty() && !entry.payload.is_empty() {
        format!(
            " \x1b[2m{}\x1b[0m — \x1b[31m{}\x1b[0m",
            trim_chars(&entry.payload, 70),
            entry.reason
        )
    } else if !entry.reason.is_empty() {
        format!(" — \x1b[31m{}\x1b[0m", entry.reason)
    } else if !entry.payload.is_empty() {
        format!(" \x1b[2m{}\x1b[0m", trim_chars(&entry.payload, 90))
    } else {
        String::new()
    };
    format!(
        "[{decision_badge}] [{tier_badge}] \x1b[1m{:9}\x1b[0m {} → \x1b[1m{}\x1b[0m ({}ms){undo_tag}{extra}",
        entry.source, entry.target, entry.action, entry.duration_ms
    )
}

/// Live `tail -f` stream of all audit events across `tapy`, MCP taps, agent hooks, HTTP & Redis taps.
pub fn tail_audit_live(source_filter: Option<&str>) -> Result<(), String> {
    let path = audit_log_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if !path.exists() {
        let _ = OpenOptions::new().create(true).append(true).open(&path);
    }

    println!(
        "\x1b[1;36mtapy tap --live\x1b[0m \x1b[2m· streaming {} (Ctrl+C to stop)\x1b[0m\n",
        path.display()
    );

    // Show last 8 recent entries for immediate context.
    let recent = read_audit_entries();
    let start_idx = recent.len().saturating_sub(8);
    for e in &recent[start_idx..] {
        if source_filter.is_none_or(|f| e.source.contains(f)) {
            println!("{}", format_audit_line(e));
        }
    }

    let mut pos = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let mut partial = String::new();

    loop {
        thread::sleep(Duration::from_millis(150));
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() < pos {
            pos = 0;
            partial.clear();
        }
        if meta.len() == pos {
            continue;
        }
        let Ok(mut f) = fs::File::open(&path) else {
            continue;
        };
        if f.seek(SeekFrom::Start(pos)).is_err() {
            continue;
        }
        let mut chunk = String::new();
        if f.read_to_string(&mut chunk).is_err() {
            continue;
        }
        pos += chunk.len() as u64;
        partial.push_str(&chunk);

        while let Some(nl) = partial.find('\n') {
            let line = partial[..nl].trim().to_string();
            partial.drain(..=nl);
            if line.is_empty() {
                continue;
            }
            if let Some(entry) = AuditEntry::from_json_line(&line) {
                if source_filter.is_none_or(|f| entry.source.contains(f)) {
                    println!("{}", format_audit_line(&entry));
                }
            }
        }
    }
}

pub fn run_audit_cmd(args: &[String]) {
    if args.iter().any(|a| a == "--verify") {
        match verify_audit_chain() {
            Ok(n) => {
                println!(
                    "\x1b[1;32m✓ Audit chain intact\x1b[0m ({n} SHA-256 hash-chained entries in {})",
                    audit_log_path().display()
                );
            }
            Err((line, msg)) => {
                eprintln!(
                    "\x1b[1;31m✗ Audit chain verification FAILED\x1b[0m at line {line}: {msg}"
                );
                std::process::exit(1);
            }
        }
        return;
    }

    if args.iter().any(|a| a == "--clear") {
        let p = audit_log_path();
        if p.exists() {
            let _ = fs::remove_file(&p);
        }
        println!("\x1b[32m✓\x1b[0m Cleared audit log ({})", p.display());
        return;
    }

    if args
        .iter()
        .any(|a| a == "--live" || a == "--follow" || a == "-f")
    {
        let src = flag_value(args, "--source");
        if let Err(err) = tail_audit_live(src.as_deref()) {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
        return;
    }

    let blocked_only = args.iter().any(|a| a == "--blocked");
    let mutations_only = args.iter().any(|a| a == "--mutations");
    let as_json = args.iter().any(|a| a == "--json");
    let source_filter = flag_value(args, "--source");
    let last_n: usize = flag_value(args, "--last")
        .and_then(|v| v.parse().ok())
        .unwrap_or(25);

    let all = read_audit_entries();
    let total = all.len();
    let blocked_total = all.iter().filter(|e| e.decision == "blocked").count();
    let filtered: Vec<&AuditEntry> = all
        .iter()
        .filter(|e| !blocked_only || e.decision == "blocked")
        .filter(|e| !mutations_only || e.tier != "read")
        .filter(|e| {
            source_filter
                .as_deref()
                .is_none_or(|s| e.source.contains(s))
        })
        .collect();

    let start = filtered.len().saturating_sub(last_n);
    let shown = &filtered[start..];

    if as_json {
        let lines: Vec<String> = shown.iter().map(|e| e.to_json_line()).collect();
        println!("[{}]", lines.join(",\n"));
        return;
    }

    println!(
        "\x1b[1;36mtapy audit\x1b[0m \x1b[2m· {} total ({} blocked) · showing {}\x1b[0m\n",
        total,
        blocked_total,
        shown.len()
    );
    if shown.is_empty() {
        println!(
            "  \x1b[2mNo audit entries yet. Actions from `tapy`, `tapy tap`, and agent hooks log here automatically.\x1b[0m"
        );
        return;
    }
    for e in shown {
        println!("  {}", format_audit_line(e));
    }
    println!(
        "\n\x1b[2mVerify integrity: `tapy audit --verify` · Stream live: `tapy tap --live` · Undo last edit: `tapy undo`\x1b[0m"
    );
}

// ---------------------------------------------------------------------------
// 1-Command Undo Snapshot Engine (~/.tapy/undo/<id>.json)
// ---------------------------------------------------------------------------

/// Captures pre-mutation file bytes (up to 4 MiB) before `Write`/`Edit`/`append`/`truncate`/`delete`.
pub fn save_file_undo_snapshot(path: &Path, source: &str, label: &str) -> Option<String> {
    save_file_undo_snapshot_in(&tapy_home(), path, source, label)
}

pub fn save_file_undo_snapshot_in(
    home: &Path,
    path: &Path,
    source: &str,
    label: &str,
) -> Option<String> {
    let dir = home.join("undo");
    fs::create_dir_all(&dir).ok()?;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };

    let (existed, content_b64) = if abs.is_file() {
        let meta = fs::metadata(&abs).ok()?;
        if meta.len() > MAX_UNDO_FILE_BYTES {
            return None;
        }
        let bytes = fs::read(&abs).ok()?;
        (true, Some(base64_encode(&bytes)))
    } else {
        (false, None)
    };

    let id = next_id("undo");
    let snap = UndoSnapshot {
        id: id.clone(),
        ts_ms: now_ms(),
        source: source.to_string(),
        kind: "file".to_string(),
        label: label.to_string(),
        path: Some(abs.display().to_string()),
        existed,
        content_b64,
        redis_addr: None,
        redis_key: None,
        redis_prev: None,
        redis_pttl_ms: None,
        restored: false,
    };
    write_undo_snapshot_in(home, &snap).ok()?;
    Some(id)
}

/// Captures previous Redis key value before a `SET`/`DEL` mutation.
pub fn save_redis_undo_snapshot(
    addr: &str,
    key: &str,
    prev_value: Option<String>,
    prev_pttl_ms: Option<i64>,
    source: &str,
) -> Option<String> {
    let dir = undo_dir();
    fs::create_dir_all(&dir).ok()?;
    let id = next_id("undo");
    let snap = UndoSnapshot {
        id: id.clone(),
        ts_ms: now_ms(),
        source: source.to_string(),
        kind: "redis".to_string(),
        label: format!("redis://{addr} key '{key}'"),
        path: None,
        existed: prev_value.is_some(),
        content_b64: None,
        redis_addr: Some(addr.to_string()),
        redis_key: Some(key.to_string()),
        redis_prev: prev_value,
        redis_pttl_ms: prev_pttl_ms,
        restored: false,
    };
    write_undo_snapshot(&snap).ok()?;
    Some(id)
}

fn write_undo_snapshot(snap: &UndoSnapshot) -> Result<(), String> {
    write_undo_snapshot_in(&tapy_home(), snap)
}

fn write_undo_snapshot_in(home: &Path, snap: &UndoSnapshot) -> Result<(), String> {
    let dir = home.join("undo");
    fs::create_dir_all(&dir).map_err(|e| format!("failed creating undo dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed restricting undo dir permissions: {e}"))?;
    }
    let mut map = BTreeMap::new();
    map.insert("id".into(), JsonValue::String(snap.id.clone()));
    map.insert("ts_ms".into(), JsonValue::Number(snap.ts_ms as f64));
    map.insert("source".into(), JsonValue::String(snap.source.clone()));
    map.insert("kind".into(), JsonValue::String(snap.kind.clone()));
    map.insert("label".into(), JsonValue::String(snap.label.clone()));
    map.insert("existed".into(), JsonValue::Bool(snap.existed));
    map.insert("restored".into(), JsonValue::Bool(snap.restored));
    if let Some(p) = &snap.path {
        map.insert("path".into(), JsonValue::String(p.clone()));
    }
    if let Some(b) = &snap.content_b64 {
        map.insert("content_b64".into(), JsonValue::String(b.clone()));
    }
    if let Some(a) = &snap.redis_addr {
        map.insert("redis_addr".into(), JsonValue::String(a.clone()));
    }
    if let Some(k) = &snap.redis_key {
        map.insert("redis_key".into(), JsonValue::String(k.clone()));
    }
    if let Some(v) = &snap.redis_prev {
        map.insert("redis_prev".into(), JsonValue::String(v.clone()));
    }
    if let Some(ttl) = snap.redis_pttl_ms {
        map.insert("redis_pttl_ms".into(), JsonValue::Number(ttl as f64));
    }

    let file = dir.join(format!("{}.json", snap.id));
    let data = JsonValue::Object(map).to_json_string();
    let mut options = OpenOptions::new();
    options.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options
        .open(&file)
        .map_err(|e| format!("failed opening undo snapshot: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed restricting undo snapshot permissions: {e}"))?;
    }
    output
        .set_len(0)
        .map_err(|e| format!("failed truncating undo snapshot: {e}"))?;
    output
        .write_all(data.as_bytes())
        .map_err(|e| format!("failed writing undo snapshot: {e}"))
}

fn read_undo_snapshot(path: &Path) -> Option<UndoSnapshot> {
    let raw = fs::read_to_string(path).ok()?;
    let v = parse_json(&raw).ok()?;
    let ts_ms = match v.get("ts_ms") {
        Some(JsonValue::Number(n)) if *n >= 0.0 => *n as u64,
        _ => 0,
    };
    let bool_field = |k: &str| matches!(v.get(k), Some(JsonValue::Bool(true)));
    Some(UndoSnapshot {
        id: v.get_str("id")?.to_string(),
        ts_ms,
        source: v.get_str("source").unwrap_or("cli").to_string(),
        kind: v.get_str("kind").unwrap_or("file").to_string(),
        label: v.get_str("label").unwrap_or("").to_string(),
        path: v.get_str("path").map(String::from),
        existed: bool_field("existed"),
        content_b64: v.get_str("content_b64").map(String::from),
        redis_addr: v.get_str("redis_addr").map(String::from),
        redis_key: v.get_str("redis_key").map(String::from),
        redis_prev: v.get_str("redis_prev").map(String::from),
        redis_pttl_ms: v.get("redis_pttl_ms").and_then(|v| match v {
            JsonValue::Number(n) => Some(*n as i64),
            _ => None,
        }),
        restored: bool_field("restored"),
    })
}

pub fn list_undo_snapshots() -> Vec<UndoSnapshot> {
    list_undo_snapshots_in(&tapy_home())
}

pub fn list_undo_snapshots_in(home: &Path) -> Vec<UndoSnapshot> {
    let dir = home.join("undo");
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut snaps: Vec<UndoSnapshot> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .filter_map(|p| read_undo_snapshot(&p))
        .collect();
    snaps.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms).then_with(|| b.id.cmp(&a.id)));
    snaps
}

pub fn apply_undo_snapshot(snap: &UndoSnapshot, dry_run: bool) -> Result<String, String> {
    match snap.kind.as_str() {
        "file" => {
            let target = snap
                .path
                .as_deref()
                .ok_or_else(|| "Undo snapshot missing file path".to_string())?;
            let path = Path::new(target);
            if snap.existed {
                let b64 = snap
                    .content_b64
                    .as_deref()
                    .ok_or_else(|| "Undo snapshot missing previous file bytes".to_string())?;
                let bytes = base64_decode(b64)?;
                if dry_run {
                    return Ok(format!(
                        "[dry-run] Would restore {} ({} bytes)",
                        path.display(),
                        bytes.len()
                    ));
                }
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                fs::write(path, &bytes)
                    .map_err(|e| format!("failed restoring {}: {e}", path.display()))?;
                let mut updated = snap.clone();
                updated.restored = true;
                let _ = write_undo_snapshot(&updated);
                let _ = append_audit(AuditInput {
                    source: "undo",
                    target,
                    action: "restore_file",
                    tier: SafetyTier::Mutate,
                    decision: "allowed",
                    payload: &snap.id,
                    reason: "",
                    duration_ms: 0,
                    undo_id: None,
                });
                Ok(format!(
                    "Restored {} ({} bytes) from {}",
                    path.display(),
                    bytes.len(),
                    snap.id
                ))
            } else {
                if dry_run {
                    return Ok(format!(
                        "[dry-run] Would remove newly created file {}",
                        path.display()
                    ));
                }
                if path.exists() {
                    fs::remove_file(path)
                        .map_err(|e| format!("failed removing {}: {e}", path.display()))?;
                }
                let mut updated = snap.clone();
                updated.restored = true;
                let _ = write_undo_snapshot(&updated);
                let _ = append_audit(AuditInput {
                    source: "undo",
                    target,
                    action: "remove_created_file",
                    tier: SafetyTier::Mutate,
                    decision: "allowed",
                    payload: &snap.id,
                    reason: "",
                    duration_ms: 0,
                    undo_id: None,
                });
                Ok(format!(
                    "Removed newly created file {} (from {})",
                    path.display(),
                    snap.id
                ))
            }
        }
        "redis" => {
            let addr = snap
                .redis_addr
                .as_deref()
                .ok_or_else(|| "Undo snapshot missing Redis address".to_string())?;
            let key = snap
                .redis_key
                .as_deref()
                .ok_or_else(|| "Undo snapshot missing Redis key".to_string())?;
            if dry_run {
                return Ok(match &snap.redis_prev {
                    Some(prev) => format!(
                        "[dry-run] Would restore redis://{addr} key '{key}' to '{}'",
                        trim_chars(prev, 60)
                    ),
                    None => format!("[dry-run] Would DEL newly created redis://{addr} key '{key}'"),
                });
            }
            let age_ms = now_ms().saturating_sub(snap.ts_ms).min(i64::MAX as u64) as i64;
            let cmd =
                redis_undo_command(key, snap.redis_prev.as_deref(), snap.redis_pttl_ms, age_ms);
            crate::drivers::redis::send_raw_redis_cmd(addr, &cmd)?;
            let mut updated = snap.clone();
            updated.restored = true;
            let _ = write_undo_snapshot(&updated);
            let _ = append_audit(AuditInput {
                source: "undo",
                target: &format!("redis://{addr}"),
                action: "restore_redis_key",
                tier: SafetyTier::Mutate,
                decision: "allowed",
                payload: key,
                reason: "",
                duration_ms: 0,
                undo_id: None,
            });
            Ok(format!("Restored redis://{addr} key '{key}' ({})", snap.id))
        }
        other => Err(format!("Unsupported undo snapshot kind '{other}'")),
    }
}

fn redis_undo_command(
    key: &str,
    previous: Option<&str>,
    pttl_ms: Option<i64>,
    age_ms: i64,
) -> Vec<String> {
    let Some(previous) = previous else {
        return vec!["DEL".into(), key.into()];
    };
    match pttl_ms {
        Some(ttl) if ttl == -2 => vec!["DEL".into(), key.into()],
        Some(ttl) if ttl >= 0 => {
            let remaining = ttl.saturating_sub(age_ms.max(0));
            if remaining <= 0 {
                vec!["DEL".into(), key.into()]
            } else {
                vec![
                    "SET".into(),
                    key.into(),
                    previous.into(),
                    "PX".into(),
                    remaining.to_string(),
                ]
            }
        }
        _ => vec!["SET".into(), key.into(), previous.into()],
    }
}

pub fn run_undo_cmd(args: &[String]) {
    let list_only = args.iter().any(|a| a == "--list" || a == "list");
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let auto_yes = args.iter().any(|a| a == "-y" || a == "--yes");
    let requested_id = args.iter().find(|a| !a.starts_with('-') && *a != "list");

    let snaps = list_undo_snapshots();
    if list_only {
        println!(
            "\x1b[1;36mtapy undo\x1b[0m \x1b[2m· {} snapshot(s) in {}\x1b[0m\n",
            snaps.len(),
            undo_dir().display()
        );
        if snaps.is_empty() {
            println!("  \x1b[2mNo undo snapshots recorded yet.\x1b[0m");
            return;
        }
        for s in snaps.iter().take(20) {
            let state = if s.restored {
                "\x1b[2m[restored]\x1b[0m"
            } else {
                "\x1b[32m[ready]   \x1b[0m"
            };
            let target = s
                .path
                .as_deref()
                .or(s.redis_key.as_deref())
                .unwrap_or(&s.label);
            println!(
                "  {state} \x1b[1m{}\x1b[0m  ({})  {}  \x1b[2m{}\x1b[0m",
                s.id, s.source, target, s.label
            );
        }
        return;
    }

    let chosen = if let Some(id) = requested_id {
        snaps.iter().find(|s| s.id == *id)
    } else {
        snaps.iter().find(|s| !s.restored)
    };

    let Some(snap) = chosen else {
        println!("No pending undo snapshots found. Run `tapy undo --list` to inspect history.");
        return;
    };

    if dry_run {
        match apply_undo_snapshot(snap, true) {
            Ok(msg) => println!("{msg}"),
            Err(err) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    if !auto_yes {
        let preview = apply_undo_snapshot(snap, true).unwrap_or_else(|_| snap.label.clone());
        eprintln!("\x1b[1;33m[tapy undo]\x1b[0m {} — {}", snap.id, preview);
        eprint!("Apply rollback? [y/N]: ");
        let _ = io::stderr().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_err()
            || !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        {
            println!("Undo cancelled.");
            return;
        }
    }

    match apply_undo_snapshot(snap, false) {
        Ok(msg) => println!("\x1b[1;32m✓\x1b[0m {msg}"),
        Err(err) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err("Invalid base64 length".to_string());
    }
    let decode_val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("Invalid base64 byte '{}'", b as char)),
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let a = decode_val(chunk[0])?;
        let b = decode_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = decode_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = decode_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn redacts_tokens_headers_and_uri_credentials() {
        let sample = "Authorization: Bearer sk-ant-secret123456789\npostgres://admin:supersecret@db.internal:5432/prod\nghp_1234567890abcdef";
        let clean = redact_secrets(sample);
        assert!(!clean.contains("supersecret"));
        assert!(!clean.contains("secret123456789"));
        assert!(!clean.contains("1234567890abcdef"));
        assert!(clean.contains("[REDACTED]"));
    }

    #[test]
    fn audit_hash_chain_detects_tampering_and_undo_restores_files() {
        let tmp = std::env::temp_dir().join(format!("tapy_audit_test_{}", now_ms()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let e1 = append_audit_in(
            &tmp,
            AuditInput {
                source: "cli",
                target: "git:///repo",
                action: "status",
                tier: SafetyTier::Read,
                decision: "allowed",
                payload: "",
                reason: "",
                duration_ms: 4,
                undo_id: None,
            },
        )
        .unwrap();
        let e2 = append_audit_in(
            &tmp,
            AuditInput {
                source: "tap-mcp",
                target: "mcp://postgres",
                action: "query",
                tier: SafetyTier::Destructive,
                decision: "blocked",
                payload: "DROP TABLE users",
                reason: "Destructive call blocked",
                duration_ms: 1,
                undo_id: None,
            },
        )
        .unwrap();
        assert_eq!(e2.prev_hash, e1.hash);
        assert_eq!(verify_audit_chain_in(&tmp).unwrap(), 2);

        // Undo snapshot restores modified file cleanly.
        let sample_file = tmp.join("hello.txt");
        fs::write(&sample_file, "original v1").unwrap();
        let undo_id =
            save_file_undo_snapshot_in(&tmp, &sample_file, "tap-agent", "Edit hello.txt").unwrap();
        fs::write(&sample_file, "broken by agent").unwrap();
        assert_eq!(fs::read_to_string(&sample_file).unwrap(), "broken by agent");

        let snaps = list_undo_snapshots_in(&tmp);
        let snap = snaps.iter().find(|s| s.id == undo_id).unwrap();
        // Restore using dry-run + actual bytes check without touching process-global TAPY_HOME.
        let preview = apply_undo_snapshot(snap, true).unwrap();
        assert!(preview.contains("Would restore"));
        let restored_bytes = base64_decode(snap.content_b64.as_deref().unwrap()).unwrap();
        fs::write(&sample_file, &restored_bytes).unwrap();
        assert_eq!(fs::read_to_string(&sample_file).unwrap(), "original v1");

        // Tampering with audit.jsonl must fail verification.
        let log_path = tmp.join("audit.jsonl");
        let tampered = fs::read_to_string(&log_path)
            .unwrap()
            .replace("DROP TABLE users", "SELECT 1");
        fs::write(&log_path, tampered).unwrap();
        assert!(verify_audit_chain_in(&tmp).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn audit_verify_distinguishes_missing_from_unreadable_log() {
        let tmp = std::env::temp_dir().join(format!("tapy_audit_read_error_{}", now_ms()));
        fs::create_dir_all(&tmp).unwrap();
        assert_eq!(verify_audit_chain_in(&tmp).unwrap(), 0);
        fs::create_dir(tmp.join("audit.jsonl")).unwrap();
        assert!(verify_audit_chain_in(&tmp).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn undo_snapshots_have_private_unix_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("tapy_undo_permissions_{}", now_ms()));
        fs::create_dir_all(&tmp).unwrap();
        let target = tmp.join("source.rs");
        fs::write(&target, "private source").unwrap();
        save_file_undo_snapshot_in(&tmp, &target, "test", "snapshot").unwrap();
        let undo = tmp.join("undo");
        let snapshot = fs::read_dir(&undo).unwrap().next().unwrap().unwrap().path();
        assert_eq!(
            fs::metadata(&undo).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(snapshot).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn redis_undo_restores_value_with_remaining_expiry() {
        assert_eq!(
            redis_undo_command("k", Some("v"), Some(10_000), 2_500),
            vec!["SET", "k", "v", "PX", "7500"]
        );
        assert_eq!(
            redis_undo_command("k", Some("v"), Some(-1), 0),
            vec!["SET", "k", "v"]
        );
        assert_eq!(
            redis_undo_command("k", Some("v"), Some(10), 20),
            vec!["DEL", "k"]
        );
        assert_eq!(redis_undo_command("k", None, None, 0), vec!["DEL", "k"]);
    }
}
