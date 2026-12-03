use std::process::Command;

use crate::drivers::sqlite::classify_sql;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency MySQL / MariaDB driver backed by the `mysql` CLI.
/// Passes credentials via `MYSQL_PWD` (never on CLI argv), redacts URIs, and enforces
/// read-only transactions for Read-tier queries.
pub struct MysqlDriver;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MysqlConn {
    pub user: Option<String>,
    pub password: Option<String>,
    pub host: String,
    pub port: u16,
    pub database: Option<String>,
}

impl TargetDriver for MysqlDriver {
    fn name(&self) -> &'static str {
        "mysql"
    }

    fn scheme_hint(&self) -> &str {
        "mysql://"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("mysql://")
            || uri.starts_with("mariadb://")
            || uri.starts_with("db://mysql://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let conn = parse_mysql_uri(uri);
        let tables_out = run_mysql(&conn, "SHOW TABLES;", true)?;
        let ver_out = run_mysql(&conn, "SELECT VERSION();", true).unwrap_or_default();

        let mut details = format!("Version: {}\n\n--- Tables ---\n{tables_out}\n", ver_out.trim());
        if let Some(db) = &conn.database {
            let safe_db = db.replace('\'', "''");
            let cols_sql = format!(
                "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = '{safe_db}' ORDER BY TABLE_NAME, ORDINAL_POSITION LIMIT 80;"
            );
            if let Ok(cols) = run_mysql(&conn, &cols_sql, true) {
                if !cols.is_empty() && cols != "(0 rows / ok)" {
                    details.push_str(&format!("\n--- Columns ---\n{cols}\n"));
                }
            }
        }

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("MySQL/MariaDB database ({})", redact_mysql_uri(uri)),
            capabilities: vec![
                "tables (SHOW TABLES — read)".into(),
                "schema [table] (DESCRIBE / information_schema — read)".into(),
                "query <SQL> (SELECT/SHOW/EXPLAIN = read-only tx, INSERT/UPDATE = mutate, DROP/DELETE/ALTER = destructive)".into(),
            ],
            details: truncate(&details, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.to_ascii_lowercase().as_str() {
            "tables" | "schema" | "status" => SafetyTier::Read,
            _ => classify_mysql_sql(&req.payload),
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let conn = parse_mysql_uri(&req.uri);
        let action_low = req.action.to_ascii_lowercase();
        let (sql, tier) = match action_low.as_str() {
            "tables" => ("SHOW TABLES;".to_string(), SafetyTier::Read),
            "status" => ("SHOW GLOBAL STATUS LIKE 'Threads_connected'; SELECT VERSION();".to_string(), SafetyTier::Read),
            "schema" => {
                let table = req.payload.trim();
                if table.is_empty() {
                    ("SHOW TABLES;".to_string(), SafetyTier::Read)
                } else {
                    let safe_tbl = table
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                        .collect::<String>();
                    if safe_tbl.is_empty() {
                        return Err("Invalid table name".to_string());
                    }
                    (format!("DESCRIBE `{safe_tbl}`;"), SafetyTier::Read)
                }
            }
            _ => {
                let raw = req.payload.trim();
                if raw.is_empty() {
                    return Err("SQL payload is empty".to_string());
                }
                (raw.to_string(), classify_mysql_sql(raw))
            }
        };

        let readonly = tier == SafetyTier::Read;
        let output = run_mysql(&conn, &sql, readonly)?;
        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

pub fn classify_mysql_sql(sql: &str) -> SafetyTier {
    let trimmed = sql.trim();
    let first = trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    if matches!(first.as_str(), "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN")
        && !trimmed.contains(';')
    {
        return SafetyTier::Read;
    }
    if matches!(first.as_str(), "GRANT" | "REVOKE" | "FLUSH" | "TRUNCATE") {
        return SafetyTier::Destructive;
    }
    classify_sql(sql)
}

pub fn parse_mysql_uri(uri: &str) -> MysqlConn {
    let rest = uri
        .strip_prefix("db://mysql://")
        .or_else(|| uri.strip_prefix("mysql://"))
        .or_else(|| uri.strip_prefix("mariadb://"))
        .unwrap_or(uri)
        .trim();

    let (authority, db_part) = match rest.split_once('/') {
        Some((a, d)) => (a, d.split('?').next().filter(|s| !s.is_empty()).map(String::from)),
        None => (rest, None),
    };

    let (creds, host_port) = match authority.rsplit_once('@') {
        Some((c, h)) => (Some(c), h),
        None => (None, authority),
    };

    let (user, password) = match creds {
        Some(c) => match c.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(c.to_string()), None),
        },
        None => (None, None),
    };

    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            if h.is_empty() { "127.0.0.1".to_string() } else { h.to_string() },
            p.parse().unwrap_or(3306),
        ),
        None => (
            if host_port.is_empty() { "127.0.0.1".to_string() } else { host_port.to_string() },
            3306,
        ),
    };

    MysqlConn {
        user,
        password,
        host,
        port,
        database: db_part,
    }
}

pub fn redact_mysql_uri(uri: &str) -> String {
    if let Some((scheme, rest)) = uri.split_once("://") {
        if let Some((creds, host_part)) = rest.rsplit_once('@') {
            let user = creds.split(':').next().unwrap_or("user");
            return format!("{scheme}://{user}:***@{host_part}");
        }
    }
    uri.to_string()
}

fn run_mysql(conn: &MysqlConn, sql: &str, readonly: bool) -> Result<String, String> {
    let effective_sql = if readonly {
        format!("SET SESSION TRANSACTION READ ONLY; {sql}")
    } else {
        sql.to_string()
    };

    let mut cmd = Command::new("mysql");
    cmd.args([
        "--batch",
        "--column-names",
        "-h",
        &conn.host,
        "-P",
        &conn.port.to_string(),
    ]);
    if let Some(u) = &conn.user {
        cmd.args(["-u", u]);
    }
    if let Some(p) = &conn.password {
        cmd.env("MYSQL_PWD", p);
    }
    if let Some(db) = &conn.database {
        cmd.arg(db);
    }
    cmd.args(["-e", &effective_sql]);

    let out = cmd.output().map_err(|e| {
        format!("failed running `mysql` CLI (install mysql-client or mariadb-client): {e}")
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "mysql command failed".to_string()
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
    fn parses_redacts_and_classifies_mysql_safety() {
        let c = parse_mysql_uri("mysql://root:s3cr3t@127.0.0.1:3307/shop?ssl=true");
        assert_eq!(c.user.as_deref(), Some("root"));
        assert_eq!(c.password.as_deref(), Some("s3cr3t"));
        assert_eq!(c.host, "127.0.0.1");
        assert_eq!(c.port, 3307);
        assert_eq!(c.database.as_deref(), Some("shop"));

        assert_eq!(
            redact_mysql_uri("mysql://root:s3cr3t@127.0.0.1:3307/shop"),
            "mysql://root:***@127.0.0.1:3307/shop"
        );
        assert_eq!(classify_mysql_sql("SHOW TABLES"), SafetyTier::Read);
        assert_eq!(classify_mysql_sql("SELECT * FROM users LIMIT 5"), SafetyTier::Read);
        assert_eq!(classify_mysql_sql("INSERT INTO users VALUES (1)"), SafetyTier::Mutate);
        assert_eq!(classify_mysql_sql("DROP TABLE users"), SafetyTier::Destructive);
        assert_eq!(classify_mysql_sql("TRUNCATE TABLE sessions"), SafetyTier::Destructive);
    }
}
