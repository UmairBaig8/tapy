use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::drivers::cli::tokenize_args;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Pure-Rust zero-dependency Redis RESP2 client driver (`redis://host[:port]`).
pub struct RedisDriver;

impl TargetDriver for RedisDriver {
    fn name(&self) -> &'static str {
        "redis"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("redis://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let addr = extract_redis_addr(uri);
        let ping = send_redis_cmd(&addr, &["PING".into()])?;
        let dbsize = send_redis_cmd(&addr, &["DBSIZE".into()]).unwrap_or_else(|_| "?".into());
        let info = send_redis_cmd(&addr, &["INFO".into(), "server".into()]).unwrap_or_default();
        let keyspace = send_redis_cmd(&addr, &["INFO".into(), "keyspace".into()]).unwrap_or_default();

        let mut details = format!("PING: {ping}\nDBSIZE: {dbsize}\n");
        for line in info.lines().chain(keyspace.lines()) {
            let t = line.trim();
            if t.starts_with("redis_version:")
                || t.starts_with("uptime_in_seconds:")
                || t.starts_with("db0:")
                || t.starts_with("db1:")
            {
                details.push_str(&format!("{t}\n"));
            }
        }

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("Live Redis server at {addr} (keys: {dbsize})"),
            capabilities: vec![
                "GET / KEYS / SCAN / HGETALL / LRANGE / TTL / INFO / DBSIZE (read)".into(),
                "SET / HSET / LPUSH / PUBLISH / EXPIRE / INCR (mutate)".into(),
                "DEL / UNLINK / FLUSHDB / FLUSHALL (destructive)".into(),
            ],
            details: truncate(&details, 2800),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        let tokens = build_redis_tokens(&req.action, &req.payload);
        let cmd = tokens
            .first()
            .map(|s| s.to_ascii_uppercase())
            .unwrap_or_default();
        classify_redis_cmd(&cmd)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let addr = extract_redis_addr(&req.uri);
        let tokens = build_redis_tokens(&req.action, &req.payload);
        if tokens.is_empty() {
            return Err("Redis command cannot be empty".to_string());
        }
        let tier = classify_redis_cmd(&tokens[0].to_ascii_uppercase());
        let output = send_redis_cmd(&addr, &tokens)?;
        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

pub fn classify_redis_cmd(cmd_upper: &str) -> SafetyTier {
    match cmd_upper {
        "PING" | "ECHO" | "INFO" | "DBSIZE" | "GET" | "MGET" | "HGET" | "HGETALL" | "HKEYS"
        | "HLEN" | "LRANGE" | "LLEN" | "SMEMBERS" | "SCARD" | "ZRANGE" | "ZCARD" | "TTL"
        | "PTTL" | "TYPE" | "EXISTS" | "KEYS" | "SCAN" | "STRLEN" | "TIME" => SafetyTier::Read,
        "DEL" | "UNLINK" | "FLUSHDB" | "FLUSHALL" | "SHUTDOWN" | "CONFIG" | "DEBUG" => {
            SafetyTier::Destructive
        }
        _ => SafetyTier::Mutate,
    }
}

fn build_redis_tokens(action: &str, payload: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let act = action.trim();
    if !act.is_empty() && !act.eq_ignore_ascii_case("cmd") && !act.eq_ignore_ascii_case("run") {
        tokens.extend(tokenize_args(act));
    }
    if !payload.trim().is_empty() {
        tokens.extend(tokenize_args(payload));
    }
    tokens
}

fn extract_redis_addr(uri: &str) -> String {
    let rest = uri
        .strip_prefix("redis://")
        .unwrap_or(uri)
        .trim()
        .trim_end_matches('/');
    // Strip optional auth `user:pass@` or trailing `/db`
    let host_part = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
    let host_only = host_part.split('/').next().unwrap_or("127.0.0.1:6379");
    if host_only.contains(':') {
        host_only.to_string()
    } else {
        format!("{host_only}:6379")
    }
}

pub fn encode_resp_command(args: &[String]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn send_redis_cmd(addr: &str, args: &[String]) -> Result<String, String> {
    let mut stream = TcpStream::connect(addr)
        .map_err(|e| format!("cannot connect to Redis at {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));

    let frame = encode_resp_command(args);
    stream
        .write_all(&frame)
        .map_err(|e| format!("Redis write error: {e}"))?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    read_resp_value(&mut reader)
}

fn read_resp_value<R: BufRead>(reader: &mut R) -> Result<String, String> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("Redis read error: {e}"))?;
    if n == 0 {
        return Err("Redis connection closed unexpectedly".to_string());
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut chars = trimmed.chars();
    let prefix = chars.next().ok_or_else(|| "Empty RESP line".to_string())?;
    let rest = chars.as_str();

    match prefix {
        '+' => Ok(rest.to_string()),
        '-' => Err(format!("Redis error: {rest}")),
        ':' => Ok(rest.to_string()),
        '$' => {
            let len: isize = rest
                .parse()
                .map_err(|_| format!("Invalid RESP bulk length '{rest}'"))?;
            if len < 0 {
                return Ok("(nil)".to_string());
            }
            let mut buf = vec![0u8; len as usize];
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("Redis bulk read error: {e}"))?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
            Ok(String::from_utf8_lossy(&buf).to_string())
        }
        '*' => {
            let count: isize = rest
                .parse()
                .map_err(|_| format!("Invalid RESP array length '{rest}'"))?;
            if count <= 0 {
                return Ok("[]".to_string());
            }
            let mut items = Vec::with_capacity((count as usize).min(100));
            for i in 0..count as usize {
                let item = read_resp_value(reader)?;
                if i < 100 {
                    items.push(item);
                }
            }
            Ok(items.join("\n"))
        }
        other => Err(format!("Unexpected RESP prefix '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_resp_and_classifies_redis_safety() {
        let wire = encode_resp_command(&["GET".into(), "foo".into()]);
        assert_eq!(wire, b"*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n");

        assert_eq!(classify_redis_cmd("GET"), SafetyTier::Read);
        assert_eq!(classify_redis_cmd("SET"), SafetyTier::Mutate);
        assert_eq!(classify_redis_cmd("FLUSHALL"), SafetyTier::Destructive);

        let mut cursor = std::io::Cursor::new(b"*2\r\n$5\r\nhello\r\n$5\r\nworld\r\n");
        assert_eq!(read_resp_value(&mut cursor).unwrap(), "hello\nworld");
    }
}
