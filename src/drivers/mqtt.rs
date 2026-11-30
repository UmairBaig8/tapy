use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Pure-Rust zero-dependency MQTT v3.1.1 client driver (`mqtt://host[:port]`) for IoT & Arduino brokers.
pub struct MqttDriver;

impl TargetDriver for MqttDriver {
    fn name(&self) -> &'static str {
        "mqtt"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("mqtt://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let addr = extract_mqtt_addr(uri);
        let mut stream = mqtt_connect(&addr)?;
        let _ = stream.write_all(&[0xE0, 0x00]); // DISCONNECT

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("Live MQTT v3.1.1 broker reachable at {addr}"),
            capabilities: vec![
                "sub <topic_filter> [secs=3] (read) — subscribe & capture live IoT messages (e.g. sensors/# 3)".into(),
                "pub <topic> <message> (mutate) — publish a QoS-0 message to an MQTT topic".into(),
            ],
            details: format!("Broker: {addr}\nHandshake: MQTT 3.1.1 CONNACK OK"),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.trim().to_ascii_lowercase().as_str() {
            "sub" | "subscribe" | "listen" | "ping" => SafetyTier::Read,
            "pub" | "publish" | "send" => SafetyTier::Mutate,
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let addr = extract_mqtt_addr(&req.uri);
        let action = req.action.trim().to_ascii_lowercase();
        let tier = self.classify_safety(req);

        match action.as_str() {
            "ping" => {
                let mut stream = mqtt_connect(&addr)?;
                let _ = stream.write_all(&[0xE0, 0x00]);
                Ok(ActionResult {
                    ok: true,
                    tier,
                    output: format!("MQTT broker {addr} CONNACK OK"),
                })
            }
            "pub" | "publish" | "send" => {
                let (topic, msg) = req
                    .payload
                    .trim()
                    .split_once(char::is_whitespace)
                    .ok_or_else(|| "pub payload must be `<topic> <message>`".to_string())?;
                let mut stream = mqtt_connect(&addr)?;
                let packet = encode_publish(topic.trim(), msg.trim().as_bytes());
                stream
                    .write_all(&packet)
                    .map_err(|e| format!("MQTT publish write error: {e}"))?;
                let _ = stream.write_all(&[0xE0, 0x00]);
                let _ = stream.flush();
                Ok(ActionResult {
                    ok: true,
                    tier,
                    output: format!("Published to '{}' on {}: {}", topic.trim(), addr, msg.trim()),
                })
            }
            "sub" | "subscribe" | "listen" => {
                let mut parts = req.payload.split_whitespace();
                let topic = parts.next().unwrap_or("#");
                let secs: u64 = parts
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(3)
                    .clamp(1, 10);

                let msgs = mqtt_subscribe_timed(&addr, topic, Duration::from_secs(secs))?;
                let output = if msgs.is_empty() {
                    format!("(no MQTT messages received on '{topic}' within {secs}s)")
                } else {
                    msgs.join("\n")
                };
                Ok(ActionResult {
                    ok: true,
                    tier,
                    output: truncate(&output, 3500),
                })
            }
            other => Err(format!(
                "Unsupported MQTT action '{other}' (supported: ping, sub <topic> [secs], pub <topic> <msg>)"
            )),
        }
    }
}

fn extract_mqtt_addr(uri: &str) -> String {
    let rest = uri
        .strip_prefix("mqtt://")
        .unwrap_or(uri)
        .trim()
        .trim_end_matches('/');
    let host_only = rest.split('/').next().unwrap_or("127.0.0.1:1883");
    if host_only.contains(':') {
        host_only.to_string()
    } else {
        format!("{host_only}:1883")
    }
}

fn encode_remaining_len(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}

fn encode_utf8_str(s: &str, out: &mut Vec<u8>) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

pub fn encode_connect(client_id: &str) -> Vec<u8> {
    let mut body = Vec::new();
    encode_utf8_str("MQTT", &mut body);
    body.push(4); // Protocol Level 4 (MQTT 3.1.1)
    body.push(0x02); // Clean Session
    body.extend_from_slice(&30u16.to_be_bytes()); // Keep Alive 30s
    encode_utf8_str(client_id, &mut body);

    let mut pkt = vec![0x10];
    encode_remaining_len(body.len(), &mut pkt);
    pkt.extend_from_slice(&body);
    pkt
}

pub fn encode_publish(topic: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    encode_utf8_str(topic, &mut body);
    body.extend_from_slice(payload);

    let mut pkt = vec![0x30]; // PUBLISH QoS 0
    encode_remaining_len(body.len(), &mut pkt);
    pkt.extend_from_slice(&body);
    pkt
}

pub fn encode_subscribe(packet_id: u16, topic_filter: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&packet_id.to_be_bytes());
    encode_utf8_str(topic_filter, &mut body);
    body.push(0x00); // QoS 0

    let mut pkt = vec![0x82]; // SUBSCRIBE
    encode_remaining_len(body.len(), &mut pkt);
    pkt.extend_from_slice(&body);
    pkt
}

fn mqtt_connect(addr: &str) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect(addr)
        .map_err(|e| format!("cannot connect to MQTT broker at {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let cid = format!("tapy-{}", std::process::id());
    let connect_pkt = encode_connect(&cid);
    stream
        .write_all(&connect_pkt)
        .map_err(|e| format!("MQTT connect write error: {e}"))?;

    let mut connack = [0u8; 4];
    stream
        .read_exact(&mut connack)
        .map_err(|e| format!("MQTT CONNACK read error: {e}"))?;
    if connack[0] != 0x20 || connack[3] != 0x00 {
        return Err(format!("MQTT broker rejected connection (code {})", connack[3]));
    }
    Ok(stream)
}

fn mqtt_subscribe_timed(
    addr: &str,
    topic_filter: &str,
    duration: Duration,
) -> Result<Vec<String>, String> {
    let mut stream = mqtt_connect(addr)?;
    let sub_pkt = encode_subscribe(1, topic_filter);
    stream
        .write_all(&sub_pkt)
        .map_err(|e| format!("MQTT subscribe write error: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));

    let deadline = Instant::now() + duration;
    let mut messages = Vec::new();

    while Instant::now() < deadline && messages.len() < 40 {
        let mut first = [0u8; 1];
        match stream.read_exact(&mut first) {
            Ok(()) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(_) => break,
        }
        let rem_len = match read_remaining_len(&mut stream) {
            Ok(l) if l <= 64 * 1024 => l,
            _ => break,
        };
        let mut body = vec![0u8; rem_len];
        if stream.read_exact(&mut body).is_err() {
            break;
        }

        // PUBLISH packet type is 3 (upper nibble 0x30)
        if (first[0] & 0xF0) == 0x30 && body.len() >= 2 {
            let topic_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            if 2 + topic_len <= body.len() {
                let topic = String::from_utf8_lossy(&body[2..2 + topic_len]);
                let qos = (first[0] >> 1) & 0x03;
                let payload_start = 2 + topic_len + if qos > 0 { 2 } else { 0 };
                if payload_start <= body.len() {
                    let payload = String::from_utf8_lossy(&body[payload_start..]);
                    messages.push(format!("[{topic}] {payload}"));
                }
            }
        }
    }

    let _ = stream.write_all(&[0xE0, 0x00]); // DISCONNECT
    Ok(messages)
}

fn read_remaining_len(stream: &mut TcpStream) -> Result<usize, String> {
    let mut mult = 1usize;
    let mut value = 0usize;
    for _ in 0..4 {
        let mut b = [0u8; 1];
        stream
            .read_exact(&mut b)
            .map_err(|e| format!("MQTT len read error: {e}"))?;
        value += ((b[0] & 0x7F) as usize) * mult;
        if (b[0] & 0x80) == 0 {
            return Ok(value);
        }
        mult *= 128;
    }
    Err("Malformed MQTT remaining length".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_mqtt_packets_and_classifies_safety() {
        let conn = encode_connect("tapy");
        assert_eq!(conn[0], 0x10);
        assert!(conn.windows(4).any(|w| w == b"MQTT"));

        let pub_pkt = encode_publish("home/temp", b"24.5");
        assert_eq!(pub_pkt[0], 0x30);
        assert!(pub_pkt.windows(9).any(|w| w == b"home/temp"));

        let drv = MqttDriver;
        assert!(drv.can_handle("mqtt://127.0.0.1:1883"));
        let sub_req = ActionRequest {
            uri: "mqtt://127.0.0.1:1883".into(),
            action: "sub".into(),
            payload: "sensors/# 2".into(),
        };
        assert_eq!(drv.classify_safety(&sub_req), SafetyTier::Read);

        let pub_req = ActionRequest {
            uri: "mqtt://127.0.0.1:1883".into(),
            action: "pub".into(),
            payload: "led/cmd ON".into(),
        };
        assert_eq!(drv.classify_safety(&pub_req), SafetyTier::Mutate);
    }
}
