use std::io::Write;
use std::process::{Command, Stdio};

use crate::drivers::app::parse_shortcut_spec;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Native macOS System, Mouse, Global Keyboard & Connected Accessories driver (`sys://macos`, `sys://local`, `mouse://`).
/// Zero external crates: uses direct CoreGraphics FFI for mouse events and native macOS tools for audio/clipboard/accessories.
pub struct SystemDriver;

impl TargetDriver for SystemDriver {
    fn name(&self) -> &'static str {
        "system"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("sys://") || uri.starts_with("system://") || uri.starts_with("mouse://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        #[cfg(not(target_os = "macos"))]
        {
            return Err(format!(
                "System/mouse/accessories driver currently supports macOS (got {uri})"
            ));
        }

        #[cfg(target_os = "macos")]
        {
            let status = build_system_status();
            Ok(TargetIntrospection {
                uri: uri.to_string(),
                driver: self.name(),
                summary: "macOS Host System (Mouse, Global Keyboard, Audio, Clipboard, Screen & Accessories)".to_string(),
                capabilities: vec![
                    "info / mouse_pos / volume / battery / clipboard / accessories (read)".into(),
                    "mouse_move <x,y> | mouse_click [x,y] | mouse_double_click [x,y] | mouse_right_click [x,y] | mouse_scroll <dy> (mutate)".into(),
                    "type <text> | shortcut <mods+key> (mutate — global keyboard)".into(),
                    "set_volume <0..100> | mute | unmute | media <pause|play|toggle|next|prev> (mutate — audio & video playback)".into(),
                    "clipboard_set <text> | dark_mode <on|off|toggle> | notify <title :: msg> | screenshot [path] (mutate)".into(),
                    "sleep | lock (destructive)".into(),
                ],
                details: truncate(&status, 2800),
            })
        }
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.trim().to_ascii_lowercase().as_str() {
            "info" | "status" | "mouse_pos" | "pos" | "volume" | "battery" | "clipboard"
            | "accessories" | "devices" | "bluetooth" | "audio" => SafetyTier::Read,
            "mouse_move" | "move" | "mouse_click" | "click" | "mouse_double_click"
            | "double_click" | "mouse_right_click" | "right_click" | "mouse_scroll" | "scroll"
            | "type" | "keystroke" | "shortcut" | "hotkey" | "set_volume" | "mute" | "unmute"
            | "media" | "pause" | "play" | "clipboard_set" | "copy" | "dark_mode" | "notify"
            | "screenshot" => SafetyTier::Mutate,
            "sleep" | "lock" | "shutdown" | "restart" => SafetyTier::Destructive,
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let action = req.action.trim().to_ascii_lowercase();
        let tier = self.classify_safety(req);

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (action, tier);
            return Err("System driver currently supports macOS only.".to_string());
        }

        #[cfg(target_os = "macos")]
        {
            let output = match action.as_str() {
                "info" | "status" => build_system_status(),
                "mouse_pos" | "pos" => {
                    let (x, y) = cg::mouse_position();
                    let (w, h) = cg::screen_size();
                    format!("Mouse: ({x:.0}, {y:.0}) · Screen: {w:.0}x{h:.0}")
                }
                "volume" | "audio" => read_volume()?,
                "battery" => read_battery()?,
                "clipboard" => read_clipboard()?,
                "accessories" | "devices" | "bluetooth" => read_accessories()?,

                // Mouse actions (CoreGraphics FFI)
                "mouse_move" | "move" => {
                    let (x, y) = parse_xy(&req.payload)?;
                    cg::mouse_move(x, y);
                    format!("Moved mouse to ({x:.0}, {y:.0})")
                }
                "mouse_click" | "click" => {
                    let (x, y) = resolve_optional_xy(&req.payload)?;
                    cg::mouse_click(x, y, false, 1);
                    format!("Left-clicked at ({x:.0}, {y:.0})")
                }
                "mouse_double_click" | "double_click" => {
                    let (x, y) = resolve_optional_xy(&req.payload)?;
                    cg::mouse_click(x, y, false, 2);
                    format!("Double-clicked at ({x:.0}, {y:.0})")
                }
                "mouse_right_click" | "right_click" => {
                    let (x, y) = resolve_optional_xy(&req.payload)?;
                    cg::mouse_click(x, y, true, 1);
                    format!("Right-clicked at ({x:.0}, {y:.0})")
                }
                "mouse_scroll" | "scroll" => {
                    let (dx, dy) = parse_scroll(&req.payload)?;
                    cg::mouse_scroll(dx, dy);
                    format!("Scrolled (dx={dx}, dy={dy})")
                }

                // Global Keyboard actions
                "type" | "keystroke" => {
                    if req.payload.is_empty() {
                        return Err("type requires text in payload".to_string());
                    }
                    let esc = escape_as(&req.payload);
                    run_osascript(&format!(
                        "tell application \"System Events\" to keystroke \"{esc}\""
                    ))?;
                    "Typed text globally.".to_string()
                }
                "shortcut" | "hotkey" => {
                    let combo = req.payload.trim();
                    if combo.is_empty() {
                        return Err("shortcut requires combo like 'cmd+space' or 'cmd+c'".into());
                    }
                    let (expr, mods) = parse_shortcut_spec(combo)?;
                    let using_clause = if mods.is_empty() {
                        String::new()
                    } else {
                        format!(" using {{{}}}", mods.join(", "))
                    };
                    run_osascript(&format!(
                        "tell application \"System Events\" to {expr}{using_clause}"
                    ))?;
                    format!("Sent global shortcut '{combo}'.")
                }

                // Audio / Clipboard / Display / Notifications
                "set_volume" => {
                    let vol: u8 = req
                        .payload
                        .trim()
                        .trim_end_matches('%')
                        .parse()
                        .map_err(|_| "set_volume requires an integer 0..100".to_string())?;
                    let clamped = vol.min(100);
                    run_osascript(&format!("set volume output volume {clamped}"))?;
                    format!("Set system output volume to {clamped}%.")
                }
                "mute" => {
                    run_osascript("set volume with output muted")?;
                    "Muted system audio.".to_string()
                }
                "unmute" => {
                    run_osascript("set volume without output muted")?;
                    "Unmuted system audio.".to_string()
                }
                "media" | "pause" | "play" => {
                    let cmd = if action == "media" {
                        req.payload.trim().to_ascii_lowercase()
                    } else {
                        action.clone()
                    };
                    control_media_playback(&cmd)?
                }
                "clipboard_set" | "copy" => {
                    write_clipboard(&req.payload)?;
                    format!(
                        "Copied {} char(s) to clipboard.",
                        req.payload.chars().count()
                    )
                }
                "dark_mode" => {
                    let mode = req.payload.trim().to_ascii_lowercase();
                    let expr = match mode.as_str() {
                        "on" | "true" | "dark" => "true",
                        "off" | "false" | "light" => "false",
                        _ => "not dark mode",
                    };
                    run_osascript(&format!(
                        "tell application \"System Events\" to tell appearance preferences to set dark mode to {expr}"
                    ))?;
                    let now = run_osascript(
                        "tell application \"System Events\" to tell appearance preferences to get dark mode",
                    )
                    .unwrap_or_else(|_| "updated".into());
                    format!("macOS Dark Mode is now: {now}")
                }
                "notify" => {
                    let (title, body) = match req.payload.split_once("::") {
                        Some((t, b)) => (t.trim(), b.trim()),
                        None => ("tapy", req.payload.trim()),
                    };
                    if body.is_empty() {
                        return Err("notify requires message text".into());
                    }
                    run_osascript(&format!(
                        "display notification \"{}\" with title \"{}\"",
                        escape_as(body),
                        escape_as(title)
                    ))?;
                    format!("Displayed notification: [{title}] {body}")
                }
                "screenshot" => {
                    let path = if req.payload.trim().is_empty() {
                        "/tmp/tapy-screenshot.png"
                    } else {
                        req.payload.trim()
                    };
                    let out = Command::new("screencapture")
                        .args(["-x", path])
                        .output()
                        .map_err(|e| format!("screencapture failed: {e}"))?;
                    if !out.status.success() {
                        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                    }
                    format!("Saved screenshot to {path}")
                }

                // Destructive system power actions
                "sleep" => {
                    let out = Command::new("pmset")
                        .arg("sleepnow")
                        .output()
                        .map_err(|e| format!("pmset failed: {e}"))?;
                    if !out.status.success() {
                        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                    }
                    "Put Mac to sleep.".to_string()
                }
                "lock" => {
                    run_osascript(
                        "tell application \"System Events\" to keystroke \"q\" using {command down, control down}",
                    )?;
                    "Locked screen.".to_string()
                }
                other => {
                    return Err(format!(
                        "Unsupported system action '{other}' (supported: info, mouse_pos, mouse_move, mouse_click, mouse_double_click, mouse_right_click, mouse_scroll, type, shortcut, volume, set_volume, mute, unmute, battery, clipboard, clipboard_set, accessories, dark_mode, notify, screenshot, sleep, lock)"
                    ));
                }
            };

            Ok(ActionResult {
                ok: true,
                tier,
                output: truncate(&output, 3500),
            })
        }
    }
}

pub fn parse_xy(payload: &str) -> Result<(f64, f64), String> {
    let cleaned = payload.trim().trim_start_matches('(').trim_end_matches(')');
    let parts: Vec<&str> = if cleaned.contains(',') {
        cleaned.split(',').map(str::trim).collect()
    } else {
        cleaned.split_whitespace().collect()
    };
    if parts.len() != 2 {
        return Err("Expected coordinates as `x,y` (e.g. `500, 300`)".to_string());
    }
    let x: f64 = parts[0]
        .parse()
        .map_err(|_| format!("Invalid x coordinate '{}'", parts[0]))?;
    let y: f64 = parts[1]
        .parse()
        .map_err(|_| format!("Invalid y coordinate '{}'", parts[1]))?;
    Ok((x, y))
}

#[cfg(target_os = "macos")]
fn resolve_optional_xy(payload: &str) -> Result<(f64, f64), String> {
    if payload.trim().is_empty() {
        Ok(cg::mouse_position())
    } else {
        parse_xy(payload)
    }
}

pub fn parse_scroll(payload: &str) -> Result<(i32, i32), String> {
    let t = payload.trim();
    if t.is_empty() {
        return Ok((0, -5));
    }
    if t.eq_ignore_ascii_case("up") {
        return Ok((0, 6));
    }
    if t.eq_ignore_ascii_case("down") {
        return Ok((0, -6));
    }
    let parts: Vec<&str> = if t.contains(',') {
        t.split(',').map(str::trim).collect()
    } else {
        t.split_whitespace().collect()
    };
    if parts.len() == 1 {
        let dy: i32 = parts[0]
            .parse()
            .map_err(|_| format!("Invalid scroll delta '{}'", parts[0]))?;
        Ok((0, dy))
    } else if parts.len() == 2 {
        let dx: i32 = parts[0]
            .parse()
            .map_err(|_| format!("Invalid scroll dx '{}'", parts[0]))?;
        let dy: i32 = parts[1]
            .parse()
            .map_err(|_| format!("Invalid scroll dy '{}'", parts[1]))?;
        Ok((dx, dy))
    } else {
        Err("Expected scroll delta `<dy>`, `<dx,dy>`, `up`, or `down`".to_string())
    }
}

#[cfg(target_os = "macos")]
fn control_media_playback(cmd: &str) -> Result<String, String> {
    let mode = match cmd {
        "pause" | "stop" => "pause",
        "play" | "resume" => "play",
        "next" | "skip" => "next",
        "prev" | "previous" => "prev",
        _ => "toggle",
    };

    // 1. Try controlling active HTML5 <video>/<audio> in running browsers (Chrome, Brave, Arc, Safari).
    if matches!(mode, "pause" | "play" | "toggle") {
        let js = match mode {
            "pause" => "(function(){var v=document.querySelector('video,audio');if(!v)return 'none';v.pause();return 'paused';})()",
            "play" => "(function(){var v=document.querySelector('video,audio');if(!v)return 'none';v.play();return 'playing';})()",
            _ => "(function(){var v=document.querySelector('video,audio');if(!v)return 'none';if(v.paused){v.play();return 'playing';}else{v.pause();return 'paused';}})()",
        };
        for (app, is_safari) in [
            ("Google Chrome", false),
            ("Arc", false),
            ("Brave Browser", false),
            ("Safari", true),
        ] {
            let script = if is_safari {
                format!(
                    "if application \"{app}\" is running then\n\
                       tell application \"{app}\" to do JavaScript (item 1 of argv) in current tab of front window\n\
                     else\n\
                       return \"off\"\n\
                     end if"
                )
            } else {
                format!(
                    "if application \"{app}\" is running then\n\
                       tell application \"{app}\" to execute active tab of front window javascript (item 1 of argv)\n\
                     else\n\
                       return \"off\"\n\
                     end if"
                )
            };
            if let Ok(out) = Command::new("osascript")
                .args([
                    "-e",
                    "on run argv",
                    "-e",
                    &script,
                    "-e",
                    "end run",
                    "--",
                    js,
                ])
                .output()
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if s == "paused" || s == "playing" {
                        return Ok(format!("Video in {app} is now {s}."));
                    }
                }
            }
        }
    }

    // 2. Try Spotify / Apple Music if running.
    for player in ["Spotify", "Music"] {
        let verb = match mode {
            "pause" => "pause",
            "play" => "play",
            "next" => "next track",
            "prev" => "previous track",
            _ => "playpause",
        };
        let script = format!(
            "if application \"{player}\" is running then\n\
               tell application \"{player}\" to {verb}\n\
               return \"ok\"\n\
             end if\n\
             return \"off\""
        );
        if let Ok(res) = run_osascript(&script) {
            if res.trim() == "ok" {
                return Ok(format!("Sent {mode} to {player}."));
            }
        }
    }

    // 3. Fallback: bring running browser to front and send Space (YouTube/Netflix/VLC play-pause).
    for app in [
        "Google Chrome",
        "Safari",
        "Arc",
        "Brave Browser",
        "VLC",
        "QuickTime Player",
    ] {
        let script = format!(
            "if application \"{app}\" is running then\n\
               tell application \"{app}\" to activate\n\
               delay 0.12\n\
               tell application \"System Events\" to key code 49\n\
               return \"ok\"\n\
             end if\n\
             return \"off\""
        );
        if let Ok(res) = run_osascript(&script) {
            if res.trim() == "ok" {
                return Ok(format!("Toggled playback in {app}."));
            }
        }
    }

    Err("No active video or media player found to control.".into())
}

#[cfg(target_os = "macos")]
fn build_system_status() -> String {
    let (mx, my) = cg::mouse_position();
    let (sw, sh) = cg::screen_size();
    let vol = read_volume().unwrap_or_else(|_| "unknown".into());
    let batt = read_battery().unwrap_or_else(|_| "unknown".into());
    let dark = run_osascript(
        "tell application \"System Events\" to tell appearance preferences to get dark mode",
    )
    .unwrap_or_else(|_| "unknown".into());

    format!(
        "Screen: {sw:.0}x{sh:.0}\nMouse: ({mx:.0}, {my:.0})\nAudio: {vol}\nDark Mode: {dark}\nBattery:\n{batt}"
    )
}

#[cfg(target_os = "macos")]
fn escape_as(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn run_osascript(script: &str) -> Result<String, String> {
    let out = Command::new("osascript")
        .args(["-e", script])
        .output()
        .map_err(|e| format!("failed to run osascript: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        if stderr.contains("1002") || stderr.contains("not allowed assistive access") {
            return Err(
                "macOS Accessibility permission required: enable your terminal app in System Settings -> Privacy & Security -> Accessibility."
                    .to_string(),
            );
        }
        return Err(if stderr.is_empty() {
            format!("osascript exited with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(stdout)
}

#[cfg(target_os = "macos")]
fn read_volume() -> Result<String, String> {
    run_osascript("get volume settings")
}

#[cfg(target_os = "macos")]
fn read_battery() -> Result<String, String> {
    let out = Command::new("pmset")
        .args(["-g", "batt"])
        .output()
        .map_err(|e| format!("pmset failed: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(target_os = "macos")]
fn read_clipboard() -> Result<String, String> {
    let out = Command::new("pbpaste")
        .output()
        .map_err(|e| format!("pbpaste failed: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    if text.is_empty() {
        Ok("(clipboard is empty)".to_string())
    } else {
        Ok(truncate(&text, 2500))
    }
}

#[cfg(target_os = "macos")]
fn write_clipboard(text: &str) -> Result<(), String> {
    let mut child = Command::new("pbcopy")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("pbcopy failed: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| format!("pbcopy write failed: {e}"))?;
    }
    let status = child
        .wait()
        .map_err(|e| format!("pbcopy wait failed: {e}"))?;
    if !status.success() {
        return Err(format!("pbcopy exited with {status}"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn read_accessories() -> Result<String, String> {
    let out = Command::new("system_profiler")
        .args([
            "SPAudioDataType",
            "SPCameraDataType",
            "SPBluetoothDataType",
            "-detailLevel",
            "mini",
        ])
        .output()
        .map_err(|e| format!("system_profiler failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    // Compact indentation to keep output tight and LLM-friendly.
    let lines: Vec<&str> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(90)
        .collect();
    Ok(lines.join("\n"))
}

/// Zero-dependency macOS CoreGraphics FFI bindings for mouse position, move, clicks, and scrolling.
#[cfg(target_os = "macos")]
mod cg {
    use std::ffi::c_void;
    use std::thread;
    use std::time::Duration;

    #[repr(C)]
    #[derive(Copy, Clone, Debug)]
    pub struct CGPoint {
        pub x: f64,
        pub y: f64,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug)]
    pub struct CGSize {
        pub width: f64,
        pub height: f64,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug)]
    pub struct CGRect {
        pub origin: CGPoint,
        pub size: CGSize,
    }

    type CGEventRef = *mut c_void;
    type CGEventSourceRef = *mut c_void;
    type CGDirectDisplayID = u32;

    const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
    const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
    const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
    const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
    const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
    const K_CG_MOUSE_BUTTON_LEFT: u32 = 0;
    const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
    const K_CG_HID_EVENT_TAP: u32 = 0;
    const K_CG_SCROLL_EVENT_UNIT_LINE: u32 = 1;
    const K_CG_MOUSE_EVENT_CLICK_STATE: u32 = 1;

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGMainDisplayID() -> CGDirectDisplayID;
        fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
        fn CGEventCreate(source: CGEventSourceRef) -> CGEventRef;
        fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
        fn CGEventCreateMouseEvent(
            source: CGEventSourceRef,
            mouse_type: u32,
            mouse_cursor_position: CGPoint,
            mouse_button: u32,
        ) -> CGEventRef;
        fn CGEventSetIntegerValueField(event: CGEventRef, field: u32, value: i64);
        fn CGEventCreateScrollWheelEvent2(
            source: CGEventSourceRef,
            units: u32,
            wheel_count: u32,
            wheel1: i32,
            wheel2: i32,
            wheel3: i32,
        ) -> CGEventRef;
        fn CGEventPost(tap: u32, event: CGEventRef);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    pub fn screen_size() -> (f64, f64) {
        unsafe {
            let bounds = CGDisplayBounds(CGMainDisplayID());
            (bounds.size.width, bounds.size.height)
        }
    }

    pub fn mouse_position() -> (f64, f64) {
        unsafe {
            let ev = CGEventCreate(std::ptr::null_mut());
            if ev.is_null() {
                return (0.0, 0.0);
            }
            let pt = CGEventGetLocation(ev);
            CFRelease(ev as *const c_void);
            (pt.x, pt.y)
        }
    }

    pub fn mouse_move(x: f64, y: f64) {
        unsafe {
            let pt = CGPoint { x, y };
            let ev = CGEventCreateMouseEvent(
                std::ptr::null_mut(),
                K_CG_EVENT_MOUSE_MOVED,
                pt,
                K_CG_MOUSE_BUTTON_LEFT,
            );
            if !ev.is_null() {
                CGEventPost(K_CG_HID_EVENT_TAP, ev);
                CFRelease(ev as *const c_void);
            }
        }
    }

    pub fn mouse_click(x: f64, y: f64, right: bool, clicks: i64) {
        mouse_move(x, y);
        thread::sleep(Duration::from_millis(20));

        let (down_ty, up_ty, btn) = if right {
            (
                K_CG_EVENT_RIGHT_MOUSE_DOWN,
                K_CG_EVENT_RIGHT_MOUSE_UP,
                K_CG_MOUSE_BUTTON_RIGHT,
            )
        } else {
            (
                K_CG_EVENT_LEFT_MOUSE_DOWN,
                K_CG_EVENT_LEFT_MOUSE_UP,
                K_CG_MOUSE_BUTTON_LEFT,
            )
        };

        let pt = CGPoint { x, y };
        for click_state in 1..=clicks.max(1) {
            unsafe {
                let down = CGEventCreateMouseEvent(std::ptr::null_mut(), down_ty, pt, btn);
                if !down.is_null() {
                    CGEventSetIntegerValueField(down, K_CG_MOUSE_EVENT_CLICK_STATE, click_state);
                    CGEventPost(K_CG_HID_EVENT_TAP, down);
                    CFRelease(down as *const c_void);
                }
                thread::sleep(Duration::from_millis(25));
                let up = CGEventCreateMouseEvent(std::ptr::null_mut(), up_ty, pt, btn);
                if !up.is_null() {
                    CGEventSetIntegerValueField(up, K_CG_MOUSE_EVENT_CLICK_STATE, click_state);
                    CGEventPost(K_CG_HID_EVENT_TAP, up);
                    CFRelease(up as *const c_void);
                }
            }
            thread::sleep(Duration::from_millis(35));
        }
    }

    pub fn mouse_scroll(dx: i32, dy: i32) {
        unsafe {
            let ev = CGEventCreateScrollWheelEvent2(
                std::ptr::null_mut(),
                K_CG_SCROLL_EVENT_UNIT_LINE,
                2,
                dy,
                dx,
                0,
            );
            if !ev.is_null() {
                CGEventPost(K_CG_HID_EVENT_TAP, ev);
                CFRelease(ev as *const c_void);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coordinates_scroll_and_classifies_system_safety() {
        assert_eq!(parse_xy("500, 300").unwrap(), (500.0, 300.0));
        assert_eq!(parse_xy("(120,240)").unwrap(), (120.0, 240.0));
        assert_eq!(parse_scroll("down").unwrap(), (0, -6));
        assert_eq!(parse_scroll("2, -4").unwrap(), (2, -4));

        let drv = SystemDriver;
        assert!(drv.can_handle("sys://macos"));
        assert!(drv.can_handle("mouse://local"));

        let read_req = ActionRequest {
            uri: "sys://macos".into(),
            action: "accessories".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&read_req), SafetyTier::Read);

        let click_req = ActionRequest {
            uri: "sys://macos".into(),
            action: "mouse_click".into(),
            payload: "500, 300".into(),
        };
        assert_eq!(drv.classify_safety(&click_req), SafetyTier::Mutate);

        let sleep_req = ActionRequest {
            uri: "sys://macos".into(),
            action: "sleep".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&sleep_req), SafetyTier::Destructive);
    }
}
