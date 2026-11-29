use std::path::Path;
use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency SQLite driver backed by the system `sqlite3` binary.
/// Enforces SQL safety classification and `-readonly` execution for read queries.
pub struct SqliteDriver;

impl TargetDriver for SqliteDriver {
    fn name(&self) -> &'static str {
        "sqlite"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("db://sqlite://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let db_path = extract_path(uri)?;
        if !Path::new(db_path).is_file() {
            return Err(format!("SQLite file not found: {db_path}"));
        }

        let tables_out = run_sqlite(db_path, ".tables", true)?;
        let schema_out = run_sqlite(db_path, ".schema", true)?;

        let tables: Vec<&str> = tables_out.split_whitespace().collect();
        let summary = if tables.is_empty() {
            format!("Empty SQLite database at {db_path}")
        } else {
            format!(
                "SQLite database with {} table(s): {}",
                tables.len(),
                tables.join(", ")
            )
        };

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary,
            capabilities: vec![
                "query <SQL> (SELECT/PRAGMA = read, INSERT/UPDATE = mutate, DROP/DELETE = destructive)"
                    .into(),
            ],
            details: truncate(&schema_out, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_sql(&req.payload)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let db_path = extract_path(&req.uri)?;
        let sql = req.payload.trim();
        if sql.is_empty() {
            return Err("SQL payload is empty".to_string());
        }
        let tier = classify_sql(sql);
        let readonly = tier == SafetyTier::Read;
        let output = run_sqlite(db_path, sql, readonly)?;
        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

fn extract_path(uri: &str) -> Result<&str, String> {
    uri.strip_prefix("db://sqlite://")
        .filter(|p| !p.is_empty())
        .ok_or_else(|| format!("Invalid SQLite URI: {uri}"))
}

fn run_sqlite(db_path: &str, command: &str, readonly: bool) -> Result<String, String> {
    let mut cmd = Command::new("sqlite3");
    if readonly {
        cmd.arg("-readonly");
    }
    cmd.args(["-header", "-column", db_path, command]);
    let output = cmd
        .output()
        .map_err(|e| format!("failed to run sqlite3 CLI: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        return Err(if stderr.is_empty() {
            format!("sqlite3 exited with status {}", output.status)
        } else {
            stderr
        });
    }
    Ok(if stdout.is_empty() {
        "(0 rows / ok)".to_string()
    } else {
        stdout
    })
}

/// Inspects every semicolon-delimited statement and returns the highest risk tier.
pub fn classify_sql(sql: &str) -> SafetyTier {
    let mut highest = SafetyTier::Read;
    for stmt in sql.split(';') {
        let first_word = stmt
            .trim()
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        if first_word.is_empty() || first_word.starts_with("--") {
            continue;
        }
        let tier = match first_word.as_str() {
            "SELECT" | "PRAGMA" | "EXPLAIN" | "VALUES" | ".TABLES" | ".SCHEMA" => SafetyTier::Read,
            "WITH" => {
                // CTEs can wrap DELETE/UPDATE/INSERT
                let upper = stmt.to_ascii_uppercase();
                if upper.contains("DELETE ") || upper.contains("DROP ") {
                    SafetyTier::Destructive
                } else if upper.contains("INSERT ") || upper.contains("UPDATE ") {
                    SafetyTier::Mutate
                } else {
                    SafetyTier::Read
                }
            }
            "INSERT" | "UPDATE" | "CREATE" | "REPLACE" => SafetyTier::Mutate,
            "DROP" | "DELETE" | "TRUNCATE" | "ALTER" | "ATTACH" | "DETACH" | "VACUUM" => {
                SafetyTier::Destructive
            }
            _ => SafetyTier::Mutate,
        };
        if tier > highest {
            highest = tier;
        }
    }
    highest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_sql_safety_tiers() {
        assert_eq!(classify_sql("SELECT * FROM users LIMIT 5"), SafetyTier::Read);
        assert_eq!(classify_sql("PRAGMA table_info(users)"), SafetyTier::Read);
        assert_eq!(
            classify_sql("INSERT INTO users(name) VALUES ('a')"),
            SafetyTier::Mutate
        );
        assert_eq!(classify_sql("DROP TABLE users"), SafetyTier::Destructive);
        assert_eq!(
            classify_sql("SELECT 1; DELETE FROM users"),
            SafetyTier::Destructive
        );
    }
}
