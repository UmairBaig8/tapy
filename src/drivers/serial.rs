use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency Arduino & Serial hardware driver.
/// Supports both live USB/serial ports (`serial:///dev/...`) and sketch files (`hardware://sketch/...`).
pub struct SerialDriver;

impl TargetDriver for SerialDriver {
    fn name(&self) -> &'static str {
        "serial"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("serial://") || uri.starts_with("hardware://sketch/")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        if let Some(dev_path) = uri.strip_prefix("serial://") {
            introspect_serial_device(uri, dev_path)
        } else if let Some(sketch_path) = uri.strip_prefix("hardware://sketch/") {
            introspect_sketch(uri, sketch_path)
        } else {
            Err(format!("Unsupported hardware URI: {uri}"))
        }
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        let act = req.action.trim().to_ascii_lowercase();
        match act.as_str() {
            "read" | "listen" | "status" | "boards" | "info" => SafetyTier::Read,
            "send" | "write" | "compile" | "baud" => SafetyTier::Mutate,
            "upload" | "flash" | "reset" => SafetyTier::Destructive,
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let act = req.action.trim().to_ascii_lowercase();
        let tier = self.classify_safety(req);

        if let Some(dev_path) = req.uri.strip_prefix("serial://") {
            match act.as_str() {
                "boards" | "status" | "info" => {
                    let info = introspect_serial_device(&req.uri, dev_path)?;
                    Ok(ActionResult {
                        ok: true,
                        tier,
                        output: info.format_for_llm(),
                    })
                }
                "read" | "listen" => {
                    let (baud, secs) = parse_read_params(&req.payload);
                    if let Some(b) = baud {
                        configure_stty(dev_path, b)?;
                    }
                    let data = read_serial_timed(dev_path, Duration::from_secs(secs))?;
                    Ok(ActionResult {
                        ok: true,
                        tier,
                        output: if data.trim().is_empty() {
                            format!("(no serial bytes received from {dev_path} within {secs}s)")
                        } else {
                            truncate(&data, 3500)
                        },
                    })
                }
                "send" | "write" => {
                    let (baud, msg) = parse_send_params(&req.payload);
                    if msg.is_empty() {
                        return Err("send requires payload text (optional prefix: `baud=115200 <msg>`)".into());
                    }
                    if let Some(b) = baud {
                        configure_stty(dev_path, b)?;
                    }
                    let reply = write_and_read_serial(dev_path, &msg)?;
                    Ok(ActionResult {
                        ok: true,
                        tier,
                        output: if reply.trim().is_empty() {
                            format!("Sent '{}' to {dev_path} (no immediate response within 1s).", msg)
                        } else {
                            format!("Sent '{}' to {dev_path}.\nResponse:\n{}", msg, truncate(&reply, 3000))
                        },
                    })
                }
                "baud" => {
                    let baud: u32 = req
                        .payload
                        .trim()
                        .parse()
                        .map_err(|_| "baud requires an integer rate like 9600 or 115200".to_string())?;
                    configure_stty(dev_path, baud)?;
                    Ok(ActionResult {
                        ok: true,
                        tier,
                        output: format!("Configured {dev_path} to {baud} baud (raw, -echo)."),
                    })
                }
                other => Err(format!(
                    "Unsupported serial action '{other}' (supported: read, send, baud, boards)"
                )),
            }
        } else if let Some(sketch_path) = req.uri.strip_prefix("hardware://sketch/") {
            match act.as_str() {
                "read" | "info" => {
                    let text = fs::read_to_string(sketch_path)
                        .map_err(|e| format!("cannot read sketch {sketch_path}: {e}"))?;
                    Ok(ActionResult {
                        ok: true,
                        tier,
                        output: truncate(&text, 4000),
                    })
                }
                "boards" => {
                    let out = run_arduino_cli(&["board", "list"])?;
                    Ok(ActionResult {
                        ok: true,
                        tier,
                        output: out,
                    })
                }
                "compile" => {
                    let dir = sketch_dir(sketch_path);
                    let mut args = vec!["compile"];
                    let fqbn = req.payload.trim();
                    if !fqbn.is_empty() {
                        args.push("--fqbn");
                        args.push(fqbn);
                    }
                    args.push(dir);
                    let out = run_arduino_cli(&args)?;
                    Ok(ActionResult {
                        ok: true,
                        tier,
                        output: truncate(&out, 3500),
                    })
                }
                "upload" => {
                    let dir = sketch_dir(sketch_path);
                    let parts: Vec<&str> = req.payload.split_whitespace().collect();
                    let mut args = vec!["upload"];
                    for p in parts {
                        args.push(p);
                    }
                    args.push(dir);
                    let out = run_arduino_cli(&args)?;
                    Ok(ActionResult {
                        ok: true,
                        tier,
                        output: truncate(&out, 3500),
                    })
                }
                other => Err(format!(
                    "Unsupported sketch action '{other}' (supported: read, boards, compile, upload)"
                )),
            }
        } else {
            Err(format!("Unsupported hardware URI: {}", req.uri))
        }
    }
}

fn introspect_serial_device(uri: &str, dev_path: &str) -> Result<TargetIntrospection, String> {
    if !Path::new(dev_path).exists() {
        return Err(format!("Serial device not found: {dev_path}"));
    }

    let mut details = format!("Device path: {dev_path}\n");
    if let Some(stty_info) = query_stty(dev_path) {
        details.push_str(&format!("stty: {stty_info}\n"));
    }
    if let Ok(boards) = run_arduino_cli(&["board", "list"]) {
        details.push_str(&format!("\n--- arduino-cli board list ---\n{boards}\n"));
    }

    Ok(TargetIntrospection {
        uri: uri.to_string(),
        driver: "serial",
        summary: format!("Connected serial hardware device at {dev_path}"),
        capabilities: vec![
            "read [baud=9600] [secs=2] (read) — capture live serial telemetry".into(),
            "send [baud=9600] <command> (mutate) — write line to device & read response".into(),
            "baud <rate> (mutate) — set baud rate (9600, 115200, etc.)".into(),
            "boards (read) — list connected Arduino/serial boards".into(),
        ],
        details: truncate(&details, 2800),
    })
}

fn introspect_sketch(uri: &str, sketch_path: &str) -> Result<TargetIntrospection, String> {
    let content = fs::read_to_string(sketch_path)
        .map_err(|e| format!("Cannot read sketch {sketch_path}: {e}"))?;

    let baud = detect_sketch_baud(&content);
    let pins = detect_sketch_pins(&content);

    let mut details = String::new();
    if let Some(b) = baud {
        details.push_str(&format!("Detected Serial.begin baud: {b}\n"));
    }
    if !pins.is_empty() {
        details.push_str(&format!("Detected pin/config lines:\n{}\n", pins.join("\n")));
    }
    details.push_str(&format!("\n--- Preview ---\n{}", truncate(&content, 1600)));

    let summary = match baud {
        Some(b) => format!("Arduino/embedded sketch at {sketch_path} (Serial {b} baud)"),
        None => format!("Arduino/embedded sketch at {sketch_path}"),
    };

    Ok(TargetIntrospection {
        uri: uri.to_string(),
        driver: "serial",
        summary,
        capabilities: vec![
            "read (read) — read sketch source".into(),
            "boards (read) — detect attached boards via arduino-cli".into(),
            "compile [fqbn] (mutate) — compile sketch via arduino-cli".into(),
            "upload [-p /dev/... --fqbn ...] (destructive) — flash board via arduino-cli".into(),
        ],
        details: truncate(&details, 3000),
    })
}

fn sketch_dir(sketch_path: &str) -> &str {
    Path::new(sketch_path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or(".")
}

fn run_arduino_cli(args: &[&str]) -> Result<String, String> {
    let out = Command::new("arduino-cli")
        .args(args)
        .output()
        .map_err(|e| format!("arduino-cli unavailable ({e}). Install with `brew install arduino-cli`."))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() { stdout } else { stderr });
    }
    Ok(if stdout.is_empty() { "(ok)".into() } else { stdout })
}

fn stty_flag() -> &'static str {
    if cfg!(target_os = "macos") {
        "-f"
    } else {
        "-F"
    }
}

fn query_stty(dev_path: &str) -> Option<String> {
    let out = Command::new("stty")
        .args([stty_flag(), dev_path])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn configure_stty(dev_path: &str, baud: u32) -> Result<(), String> {
    let baud_str = baud.to_string();
    let out = Command::new("stty")
        .args([stty_flag(), dev_path, &baud_str, "raw", "-echo", "min", "0", "time", "5"])
        .output()
        .map_err(|e| format!("failed running stty: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("stty failed on {dev_path}: {err}"));
    }
    Ok(())
}

fn read_serial_timed(dev_path: &str, duration: Duration) -> Result<String, String> {
    let path = dev_path.to_string();
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let res = (|| -> Result<String, String> {
            let mut file = OpenOptions::new()
                .read(true)
                .open(&path)
                .map_err(|e| format!("cannot open {path}: {e}"))?;
            let mut collected = Vec::new();
            let mut buf = [0u8; 512];
            let deadline = std::time::Instant::now() + duration;
            while std::time::Instant::now() < deadline && collected.len() < 4096 {
                match file.read(&mut buf) {
                    Ok(0) => thread::sleep(Duration::from_millis(40)),
                    Ok(n) => collected.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(40));
                    }
                    Err(e) => return Err(format!("read error on {path}: {e}")),
                }
            }
            Ok(String::from_utf8_lossy(&collected).to_string())
        })();
        let _ = tx.send(res);
    });

    match rx.recv_timeout(duration + Duration::from_secs(1)) {
        Ok(res) => res,
        Err(_) => Ok(String::new()),
    }
}

fn write_and_read_serial(dev_path: &str, msg: &str) -> Result<String, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev_path)
        .map_err(|e| format!("cannot open {dev_path} for read/write: {e}"))?;

    let mut line = msg.to_string();
    if !line.ends_with('\n') {
        line.push('\n');
    }
    file.write_all(line.as_bytes())
        .map_err(|e| format!("write error on {dev_path}: {e}"))?;
    let _ = file.flush();
    drop(file);

    read_serial_timed(dev_path, Duration::from_millis(900))
}

/// Parses optional `baud=115200` and `secs=3` (or bare integer seconds) from payload.
pub fn parse_read_params(payload: &str) -> (Option<u32>, u64) {
    let mut baud = None;
    let mut secs = 2u64;
    for tok in payload.split_whitespace() {
        if let Some(b) = tok.strip_prefix("baud=") {
            baud = b.parse().ok();
        } else if let Some(s) = tok.strip_prefix("secs=") {
            if let Ok(v) = s.parse::<u64>() {
                secs = v.clamp(1, 10);
            }
        } else if let Ok(v) = tok.parse::<u64>() {
            secs = v.clamp(1, 10);
        }
    }
    (baud, secs)
}

/// Parses optional leading `baud=115200` prefix from a `send` payload.
pub fn parse_send_params(payload: &str) -> (Option<u32>, String) {
    let trimmed = payload.trim();
    if let Some((first, rest)) = trimmed.split_once(char::is_whitespace) {
        if let Some(b) = first.strip_prefix("baud=") {
            if let Ok(rate) = b.parse::<u32>() {
                return (Some(rate), rest.trim().to_string());
            }
        }
    }
    (None, trimmed.to_string())
}

pub fn detect_sketch_baud(source: &str) -> Option<u32> {
    let pos = source.find("Serial.begin(")?;
    let after = &source[pos + "Serial.begin(".len()..];
    let end = after.find(')')?;
    after[..end].trim().parse::<u32>().ok()
}

pub fn detect_sketch_pins(source: &str) -> Vec<String> {
    let mut pins = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.contains("pinMode(")
            || (trimmed.starts_with("#define") && trimmed.to_ascii_uppercase().contains("PIN"))
        {
            pins.push(trimmed.to_string());
            if pins.len() >= 10 {
                break;
            }
        }
    }
    pins
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_serial_params_and_detects_arduino_sketch_metadata() {
        assert_eq!(parse_read_params("baud=115200 secs=4"), (Some(115200), 4));
        assert_eq!(parse_read_params("3"), (None, 3));
        assert_eq!(
            parse_send_params("baud=9600 LED ON"),
            (Some(9600), "LED ON".to_string())
        );

        let sketch = r#"
            #define LED_PIN 13
            void setup() {
              Serial.begin(115200);
              pinMode(LED_PIN, OUTPUT);
            }
        "#;
        assert_eq!(detect_sketch_baud(sketch), Some(115200));
        assert_eq!(detect_sketch_pins(sketch).len(), 2);

        let drv = SerialDriver;
        let read_req = ActionRequest {
            uri: "serial:///dev/cu.usbmodem1".into(),
            action: "read".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&read_req), SafetyTier::Read);

        let send_req = ActionRequest {
            uri: "serial:///dev/cu.usbmodem1".into(),
            action: "send".into(),
            payload: "PING".into(),
        };
        assert_eq!(drv.classify_safety(&send_req), SafetyTier::Mutate);

        let upload_req = ActionRequest {
            uri: "hardware://sketch/blink.ino".into(),
            action: "upload".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&upload_req), SafetyTier::Destructive);
    }
}
