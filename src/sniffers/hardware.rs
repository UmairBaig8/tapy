use std::fs;
use std::path::Path;

use crate::model::{Confidence, Target, TargetKind, TargetScope};
use crate::sniffers::Sniffer;

/// Detects attached USB/Serial hardware devices (Arduino, ESP32, CH340, CP210x, FTDI, etc.)
/// directly from `/dev` with zero external dependencies.
pub struct HardwareSniffer;

impl Sniffer for HardwareSniffer {
    fn name(&self) -> &'static str {
        "hardware"
    }

    fn sniff(&self, _root: &Path) -> Vec<Target> {
        let mut targets = Vec::new();
        let entries = match fs::read_dir("/dev") {
            Ok(rd) => rd,
            Err(_) => return targets,
        };

        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some((label, hint)) = classify_serial_device(&name) {
                let dev_path = format!("/dev/{name}");
                targets.push(Target {
                    uri: format!("serial://{dev_path}"),
                    kind: TargetKind::Hardware,
                    scope: TargetScope::Global,
                    name: format!("{label} ({name})"),
                    summary: format!("Connected serial hardware device at {dev_path}"),
                    source_sniffer: "hardware",
                    confidence: Confidence::High,
                    hints: vec!["serial".into(), hint.into()],
                });
            }
        }

        targets
    }
}

fn classify_serial_device(dev_name: &str) -> Option<(&'static str, &'static str)> {
    // macOS serial callout devices
    if dev_name.starts_with("cu.usbmodem") {
        return Some(("USB Serial / Arduino", "cdc-acm"));
    }
    if dev_name.starts_with("cu.wchusbserial") {
        return Some(("CH340 Serial / Arduino-ESP", "ch340"));
    }
    if dev_name.starts_with("cu.SLAB_USBtoUART") {
        return Some(("CP210x Serial / ESP32", "cp210x"));
    }
    if dev_name.starts_with("cu.usbserial") {
        return Some(("FTDI / USB Serial Device", "ftdi"));
    }

    // Linux serial devices
    if dev_name.starts_with("ttyACM") {
        return Some(("USB Serial / Arduino", "cdc-acm"));
    }
    if dev_name.starts_with("ttyUSB") {
        return Some(("USB Serial / ESP-FTDI", "usb-serial"));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_arduino_and_ignores_bluetooth() {
        assert!(classify_serial_device("cu.usbmodem14101").is_some());
        assert!(classify_serial_device("cu.SLAB_USBtoUART").is_some());
        assert!(classify_serial_device("ttyACM0").is_some());
        assert!(classify_serial_device("cu.Bluetooth-Incoming-Port").is_none());
    }
}
