use std::process::Command;

use crate::drivers::sqlite::classify_sql;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency DuckDB driver backed by the `duckdb` CLI.
/// Queries `.duckdb` databases, Parquet, CSV, and JSON files with `-readonly` enforcement on Reads.
pub struct DuckDbDriver;

impl TargetDriver for DuckDbDriver {
    fn name(&self) -> &'static str {
        "duckdb"
    }

    fn scheme_hint(&self) -> &str {
        "duckdb://"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("duckdb://") || uri.starts_with("db://duckdb://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let db_path = extract_duckdb_path(uri);
        let tables_out = run_duckdb(&db_path, "SHOW TABLES;", true)?;
        let version_out = run_duckdb(&db_path, "SELECT version();", true).unwrap_or_default();

        let details = format!(
            "DuckDB: {}\nTarget: {db_path}\n\n--- Tables ---\n{tables_out}\n",
            version_out.trim()
        );

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("DuckDB database ({db_path})"),
            capabilities: vec![
                "tables (SHOW TABLES — read)".into(),
                "schema [table] (DESCRIBE — read)".into(),
                "summarize <table> (SUMMARIZE stats — read)".into(),
                "query <SQL> (SELECT/SUMMARIZE/DESCRIBE/EXPLAIN = -readonly, INSERT/COPY = mutate, DROP/DELETE/ALTER = destructive)".into(),
            ],
            details: truncate(&details, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.to_ascii_lowercase().as_str() {
            "tables" | "schema" | "summarize" => SafetyTier::Read,
            _ => classify_duckdb_sql(&req.payload),
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let db_path = extract_duckdb_path(&req.uri);
        let action_low = req.action.to_ascii_lowercase();
        let (sql, tier) = match action_low.as_str() {
            "tables" => ("SHOW TABLES;".to_string(), SafetyTier::Read),
            "schema" => {
                let tbl = req.payload.trim();
                if tbl.is_empty() {
                    ("SHOW ALL TABLES;".to_string(), SafetyTier::Read)
                } else {
                    (format!("DESCRIBE {};", sanitize_ident(tbl)?), SafetyTier::Read)
                }
            }
            "summarize" => {
                let tbl = req.payload.trim();
                if tbl.is_empty() {
                    return Err("Provide a table or file path to summarize".to_string());
                }
                (format!("SUMMARIZE {};", sanitize_ident(tbl)?), SafetyTier::Read)
            }
            _ => {
                let raw = req.payload.trim();
                if raw.is_empty() {
                    return Err("SQL payload is empty".to_string());
                }
                (raw.to_string(), classify_duckdb_sql(raw))
            }
        };

        let readonly = tier == SafetyTier::Read;
        let output = run_duckdb(&db_path, &sql, readonly)?;
        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

pub fn extract_duckdb_path(uri: &str) -> String {
    let rest = uri
        .strip_prefix("db://duckdb://")
        .or_else(|| uri.strip_prefix("duckdb://"))
        .unwrap_or(uri)
        .trim();
    if rest.is_empty() || rest == ":memory:" || rest == "memory" {
        ":memory:".to_string()
    } else {
        rest.to_string()
    }
}

pub fn classify_duckdb_sql(sql: &str) -> SafetyTier {
    let trimmed = sql.trim();
    let first = trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    if matches!(
        first.as_str(),
        "SHOW" | "DESCRIBE" | "SUMMARIZE" | "EXPLAIN" | "PRAGMA"
    ) && !trimmed.contains(';')
    {
        return SafetyTier::Read;
    }
    if matches!(first.as_str(), "ATTACH" | "DETACH" | "TRUNCATE") {
        return SafetyTier::Destructive;
    }
    classify_sql(sql)
}

fn sanitize_ident(raw: &str) -> Result<String, String> {
    if raw.starts_with('\'') && raw.ends_with('\'') && !raw.contains(';') {
        return Ok(raw.to_string());
    }
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '/'))
        .collect();
    if clean.is_empty() {
        return Err("Invalid DuckDB table or path".to_string());
    }
    Ok(clean)
}

fn run_duckdb(db_path: &str, sql: &str, readonly: bool) -> Result<String, String> {
    let mut cmd = Command::new("duckdb");
    if readonly && db_path != ":memory:" {
        cmd.arg("-readonly");
    }
    cmd.args([db_path, "-c", sql]);

    let out = cmd
        .output()
        .map_err(|e| format!("failed running `duckdb` CLI (install via `brew install duckdb`): {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "duckdb command failed".to_string()
        } else {
            stderr
        });
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(if text.is_empty() {
        "(0 rows / ok)".to_string()
    } else {
        text
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_duckdb_uris_and_classifies_safety() {
        assert_eq!(extract_duckdb_path("duckdb:///tmp/analytics.duckdb"), "/tmp/analytics.duckdb");
        assert_eq!(extract_duckdb_path("duckdb://:memory:"), ":memory:");
        assert_eq!(extract_duckdb_path("duckdb://"), ":memory:");

        assert_eq!(classify_duckdb_sql("SUMMARIZE 'events.parquet'"), SafetyTier::Read);
        assert_eq!(classify_duckdb_sql("SELECT count(*) FROM 'data.csv'"), SafetyTier::Read);
        assert_eq!(classify_duckdb_sql("COPY events TO 'out.parquet'"), SafetyTier::Mutate);
        assert_eq!(classify_duckdb_sql("DROP TABLE events"), SafetyTier::Destructive);
        assert_eq!(classify_duckdb_sql("TRUNCATE TABLE events"), SafetyTier::Destructive);
    }
}
