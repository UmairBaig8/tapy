use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::model::{Confidence, Target, TargetKind, TargetScope};
use crate::sniffers::Sniffer;

struct PortSpec {
    port: u16,
    label: &'static str,
    kind: TargetKind,
    scheme: &'static str,
    probe_http: bool,
}

const COMMON_PORTS: &[PortSpec] = &[
    PortSpec { port: 3000, label: "Local Dev Server", kind: TargetKind::Api, scheme: "http", probe_http: true },
    PortSpec { port: 3001, label: "Local Web/API", kind: TargetKind::Api, scheme: "http", probe_http: true },
    PortSpec { port: 4000, label: "Local API/GraphQL", kind: TargetKind::Api, scheme: "http", probe_http: true },
    PortSpec { port: 5000, label: "Local API Server", kind: TargetKind::Api, scheme: "http", probe_http: true },
    PortSpec { port: 5173, label: "Vite Dev Server", kind: TargetKind::Api, scheme: "http", probe_http: true },
    PortSpec { port: 8000, label: "Local API Server", kind: TargetKind::Api, scheme: "http", probe_http: true },
    PortSpec { port: 8080, label: "Local HTTP Service", kind: TargetKind::Api, scheme: "http", probe_http: true },
    PortSpec { port: 5432, label: "PostgreSQL", kind: TargetKind::Database, scheme: "postgres", probe_http: false },
    PortSpec { port: 3306, label: "MySQL", kind: TargetKind::Database, scheme: "mysql", probe_http: false },
    PortSpec { port: 6379, label: "Redis", kind: TargetKind::Database, scheme: "redis", probe_http: false },
    PortSpec { port: 27017, label: "MongoDB", kind: TargetKind::Database, scheme: "mongodb", probe_http: false },
    PortSpec { port: 1883, label: "MQTT Broker (IoT)", kind: TargetKind::Hardware, scheme: "mqtt", probe_http: false },
    PortSpec { port: 9222, label: "Live Browser (DevTools)", kind: TargetKind::Browser, scheme: "web", probe_http: true },
    PortSpec { port: 11434, label: "Ollama Local LLM", kind: TargetKind::Api, scheme: "http", probe_http: true },
    PortSpec { port: 1234, label: "LM Studio Local LLM", kind: TargetKind::Api, scheme: "http", probe_http: true },
];

/// Fast parallel TCP sniffer for live local servers, databases, MQTT brokers, browsers, and local LLMs.
pub struct PortSniffer;

impl Sniffer for PortSniffer {
    fn name(&self) -> &'static str {
        "ports"
    }

    fn sniff(&self, _root: &Path) -> Vec<Target> {
        let timeout = Duration::from_millis(35);

        thread::scope(|scope| {
            let handles: Vec<_> = COMMON_PORTS
                .iter()
                .map(|spec| {
                    scope.spawn(move || {
                        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), spec.port);
                        let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
                        let mut hints = vec!["localhost".to_string(), format!("port:{}", spec.port)];
                        let mut summary = format!("Live {} listening on 127.0.0.1:{}", spec.label, spec.port);

                        if spec.probe_http {
                            if let Some(server_hint) = quick_http_head(&mut stream, spec.port) {
                                // Skip macOS AirPlay Receiver (AirTunes) bound to :5000 by default.
                                if spec.port == 5000
                                    && server_hint.to_ascii_lowercase().contains("airtunes")
                                {
                                    return None;
                                }
                                summary = format!("{summary} ({server_hint})");
                                hints.push(server_hint);
                            }
                        }

                        Some(Target {
                            uri: format!("{}://127.0.0.1:{}", spec.scheme, spec.port),
                            kind: spec.kind,
                            scope: TargetScope::Global,
                            name: format!("{} (:{} )", spec.label, spec.port).replace(" )", ")"),
                            summary,
                            source_sniffer: "ports",
                            confidence: Confidence::High,
                            hints,
                        })
                    })
                })
                .collect();

            handles
                .into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .collect()
        })
    }
}

/// Checks if a single localhost port is currently open.
pub fn is_port_open(port: u16) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    TcpStream::connect_timeout(&addr, Duration::from_millis(35)).is_ok()
}

fn quick_http_head(stream: &mut TcpStream, port: u16) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(45)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(45)));
    let req = format!("HEAD / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;

    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    if !text.starts_with("HTTP/") {
        return None;
    }

    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("server") {
                return Some(format!("server: {}", v.trim()));
            }
        }
    }

    text.lines().next().map(|status| status.trim().to_string())
}
