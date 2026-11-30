use std::process::Command;

use crate::drivers::sqlite::classify_sql;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency PostgreSQL driver backed by `psql` CLI.
/// Enforces read-only transactions for Read-tier queries and 3-tier SQL safety gating.
pub struct PostgresDriver;

impl TargetDriver for PostgresDriver {
    fn name(&self) -> &'static str {
        "postgres"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("postgres://")
            || uri.starts_with("postgresql://")
            || uri.starts_with("db://postgres://")
            || uri.starts_with("db://postgresql://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let conn = normalize_pg_uri(uri);
        let tables_sql = "SELECT table_schema || '.' || table_name FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY 1 LIMIT 40;";
        let tables_out = run_psql(&conn, tables_sql, true)?;

        let cols_sql = "SELECT table_name, column_name, data_type FROM information_schema.columns WHERE table_schema = 'public' ORDER BY table_name, ordinal_position LIMIT 80;";
        let cols_out = run_psql(&conn, cols_sql, true).unwrap_or_default();

        let mut details = format!("--- Tables ---\n{tables_out}\n");
        if !cols_out.is_empty() && cols_out != "(0 rows / ok)" {
            details.push_str(&format!("\n--- Public Columns ---\n{cols_out}\n"));
        }

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("PostgreSQL database ({})", redact_pg_uri(&conn)),
            capabilities: vec![
                "tables (list non-system tables)".into(),
                "schema [table] (inspect columns)".into(),
                "query <SQL> (SELECT/EXPLAIN = read-only tx, INSERT/UPDATE = mutate, DROP/DELETE/ALTER = destructive)".into(),
            ],
            details: truncate(&details, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.to_ascii_lowercase().as_str() {
            "tables" | "schema" => SafetyTier::Read,
            _ => classify_sql(&req.payload),
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let conn = normalize_pg_uri(&req.uri);
        let action_low = req.action.to_ascii_lowercase();
        let (sql, tier) = match action_low.as_str() {
            "tables" => (
                "SELECT table_schema || '.' || table_name FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY 1 LIMIT 80;"
                    .to_string(),
                SafetyTier::Read,
            ),
            "schema" => {
                let table = req.payload.trim();
                let query = if table.is_empty() {
                    "SELECT table_name, column_name, data_type FROM information_schema.columns WHERE table_schema = 'public' ORDER BY table_name, ordinal_position LIMIT 120;"
                        .to_string()
                } else {
                    let safe_tbl = table.replace('\'', "''");
                    format!(
                        "SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_name = '{safe_tbl}' ORDER BY ordinal_position LIMIT 120;"
                    )
                };
                (query, SafetyTier::Read)
            }
            _ => {
                let raw = req.payload.trim();
                if raw.is_empty() {
                    return Err("SQL payload is empty".to_string());
                }
                (raw.to_string(), classify_sql(raw))
            }
        };
        let readonly = tier == SafetyTier::Read;
        let output = run_psql(&conn, &sql, readonly)?;
        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

fn normalize_pg_uri(uri: &str) -> String {
    uri.strip_prefix("db://").unwrap_or(uri).to_string()
}

pub fn redact_pg_uri(uri: &str) -> String {
    if let Some((scheme, rest)) = uri.split_once("://") {
        if let Some((_, host_part)) = rest.split_once('@') {
            return format!("{scheme}://***@{host_part}");
        }
    }
    uri.to_string()
}

fn run_psql(conn_uri: &str, sql: &str, readonly: bool) -> Result<String, String> {
    let mut cmd = Command::new("psql");
    cmd.args(["-X", "-v", "ON_ERROR_STOP=1", "-P", "pager=off", conn_uri, "-c", sql]);
    if readonly {
        cmd.env("PGOPTIONS", "-c default_transaction_read_only=on");
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run psql CLI ({e}). Ensure PostgreSQL client is installed."))?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() {
            format!("psql exited with status {}", out.status)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_pg_credentials_and_classifies_safety() {
        assert_eq!(
            redact_pg_uri("postgres://admin:topsecret@localhost:5432/prod"),
            "postgres://***@localhost:5432/prod"
        );
        let drv = PostgresDriver;
        assert!(drv.can_handle("postgres://127.0.0.1:5432"));
        assert!(drv.can_handle("db://postgresql://localhost/app"));

        let req = ActionRequest {
            uri: "postgres://127.0.0.1:5432".into(),
            action: "query".into(),
            payload: "DELETE FROM sessions".into(),
        };
        assert_eq!(drv.classify_safety(&req), SafetyTier::Destructive);
    }
}
