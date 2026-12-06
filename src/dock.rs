use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::memory::{load_config, set_dock_hotkey, tapy_home};
use crate::server::spawn_sidecar_server;
use crate::spinner::Spinner;

const OVERLAY_HELPER_SWIFT: &str = include_str!("overlay_helper.swift");
const LAUNCH_AGENT_LABEL: &str = "dev.tapy.dock";

#[derive(Debug, Clone)]
pub struct DockOptions {
    pub web_only: bool,
    pub port: Option<u16>,
    /// Optional explicit hotkey override (`cmd-shift-t` or `opt-space`). Persisted when supplied.
    pub hotkey: Option<String>,
    /// Keep attached to the current terminal instead of detaching cleanly into the macOS Menu Bar.
    pub foreground: bool,
    /// Internal flag set when spawned in detached background mode.
    pub detached: bool,
    pub start_hidden: bool,
    pub no_menubar: bool,
    pub stop: bool,
    pub install_autostart: bool,
    pub uninstall_autostart: bool,
}

impl Default for DockOptions {
    fn default() -> Self {
        Self {
            web_only: false,
            port: None,
            hotkey: None,
            foreground: false,
            detached: false,
            start_hidden: false,
            no_menubar: false,
            stop: false,
            install_autostart: false,
            uninstall_autostart: false,
        }
    }
}

fn dock_pid_path() -> PathBuf {
    tapy_home().join("dock.pid")
}

pub fn launch_agent_plist_path() -> Option<PathBuf> {
    env::var_os("HOME").map(|h| {
        PathBuf::from(h)
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{LAUNCH_AGENT_LABEL}.plist"))
    })
}

pub fn is_autostart_enabled() -> bool {
    launch_agent_plist_path()
        .map(|p| p.is_file())
        .unwrap_or(false)
}

pub fn resolve_hotkey(explicit: Option<&str>) -> String {
    if let Some(hk) = explicit {
        let norm = normalize_hotkey(hk);
        let _ = set_dock_hotkey(&norm);
        return norm;
    }
    load_config()
        .dock_hotkey
        .map(|s| normalize_hotkey(&s))
        .unwrap_or_else(|| "cmd-shift-t".to_string())
}

pub fn normalize_hotkey(spec: &str) -> String {
    match spec.trim().to_ascii_lowercase().as_str() {
        "opt-space" | "option-space" | "alt-space" => "opt-space".to_string(),
        _ => "cmd-shift-t".to_string(),
    }
}

pub fn hotkey_display(spec: &str) -> &'static str {
    if spec == "opt-space" {
        "⌥Space"
    } else {
        "⌘⇧T"
    }
}

/// Silently terminates any previously backgrounded `tapy dock` to prevent duplicate Menu Bar icons.
fn stop_existing_dock_quiet() -> Option<String> {
    let pid_file = dock_pid_path();
    let raw = fs::read_to_string(&pid_file).ok()?;
    let pid = raw.trim().to_string();
    if !pid.is_empty() {
        let _ = Command::new("pkill")
            .args(["-TERM", "-P", &pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("kill")
            .args(["-TERM", &pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = fs::remove_file(&pid_file);
    if pid.is_empty() {
        None
    } else {
        Some(pid)
    }
}

/// Stops any backgrounded `tapy dock` process tracked in `~/.tapy/dock.pid`.
pub fn stop_background_dock() -> Result<(), String> {
    match stop_existing_dock_quiet() {
        Some(pid) => println!("\x1b[32m✓\x1b[0m Stopped background tapy dock (PID {pid})."),
        None => println!("No background tapy dock running."),
    }
    Ok(())
}

/// Installs a user-level macOS LaunchAgent (`~/Library/LaunchAgents/dev.tapy.dock.plist`)
/// so the Menu Bar + global hotkey sidecar starts automatically at login (no sudo required).
pub fn install_autostart(root: &Path, hotkey_override: Option<&str>) -> Result<(), String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (root, hotkey_override);
        return Err("Login autostart LaunchAgent is macOS-only.".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let hotkey = resolve_hotkey(hotkey_override);
        // Pre-compile the native Swift helper now so login startup is instant (<50ms).
        let _ = ensure_dock_binary()?;

        let exe = env::current_exe()
            .and_then(|p| p.canonicalize())
            .map_err(|e| format!("cannot locate current tapy binary: {e}"))?;
        let plist_path = launch_agent_plist_path()
            .ok_or_else(|| "HOME is not set; cannot locate ~/Library/LaunchAgents".to_string())?;
        if let Some(parent) = plist_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }

        let plist = render_launch_agent_plist(&exe, root, &hotkey);
        fs::write(&plist_path, plist)
            .map_err(|e| format!("cannot write {}: {e}", plist_path.display()))?;

        // Reload cleanly with launchctl so it takes effect immediately without rebooting.
        let _ = stop_existing_dock_quiet();
        let _ = Command::new("launchctl")
            .args(["unload", "-w"])
            .arg(&plist_path)
            .output();
        let load = Command::new("launchctl")
            .args(["load", "-w"])
            .arg(&plist_path)
            .output()
            .map_err(|e| format!("failed invoking launchctl: {e}"))?;
        if !load.status.success() {
            let err = String::from_utf8_lossy(&load.stderr).trim().to_string();
            return Err(format!(
                "Wrote {} but launchctl load returned an error: {}",
                plist_path.display(),
                err
            ));
        }

        println!(
            "\x1b[1;32m✓\x1b[0m Installed macOS Menu Bar autostart (\x1b[1m{}\x1b[0m)",
            hotkey_display(&hotkey)
        );
        println!("  \x1b[2mLaunchAgent: {}\x1b[0m", plist_path.display());
        println!("  \x1b[2mRemove anytime with `tapy dock --no-autostart`\x1b[0m");
        Ok(())
    }
}

/// Removes the macOS Login LaunchAgent and stops the managed dock instance.
pub fn uninstall_autostart() -> Result<(), String> {
    #[cfg(not(target_os = "macos"))]
    {
        return Err("Login autostart LaunchAgent is macOS-only.".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let plist_path = launch_agent_plist_path()
            .ok_or_else(|| "HOME is not set; cannot locate ~/Library/LaunchAgents".to_string())?;
        if !plist_path.is_file() {
            println!("macOS Menu Bar autostart is not currently installed.");
            return Ok(());
        }
        let _ = Command::new("launchctl")
            .args(["unload", "-w"])
            .arg(&plist_path)
            .output();
        let _ = fs::remove_file(&plist_path);
        let _ = stop_existing_dock_quiet();
        println!(
            "\x1b[32m✓\x1b[0m Removed macOS Menu Bar autostart ({}).",
            plist_path.display()
        );
        Ok(())
    }
}

pub fn render_launch_agent_plist(exe: &Path, root: &Path, hotkey: &str) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let exe_s = esc(&exe.display().to_string());
    let root_s = esc(&root.display().to_string());
    let hk_s = esc(hotkey);
    let path_env = esc("/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCH_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_s}</string>
        <string>dock</string>
        <string>--detached</string>
        <string>--start-hidden</string>
        <string>--hotkey</string>
        <string>{hk_s}</string>
        <string>--dir</string>
        <string>{root_s}</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>{path_env}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>
"#
    )
}

/// Launches the Floating Desktop Sidecar Overlay (`tapy dock`).
/// On macOS, detaches cleanly into the Menu Bar by default so your terminal prompt returns immediately.
/// Pass `--foreground` to keep logs attached to your terminal, or `--web` for browser-only mode.
pub fn run_dock(root: &Path, opts: DockOptions) -> Result<(), String> {
    if opts.stop {
        return stop_background_dock();
    }
    if opts.install_autostart {
        return install_autostart(root, opts.hotkey.as_deref());
    }
    if opts.uninstall_autostart {
        return uninstall_autostart();
    }

    let hotkey = resolve_hotkey(opts.hotkey.as_deref());
    let should_detach =
        cfg!(target_os = "macos") && !opts.web_only && !opts.foreground && !opts.detached;

    if should_detach {
        #[cfg(target_os = "macos")]
        {
            let _ = ensure_dock_binary()?;
        }

        // Replace any already-running background dock cleanly (avoids duplicate Menu Bar icons).
        let _ = stop_existing_dock_quiet();

        let exe = env::current_exe()
            .map_err(|e| format!("cannot determine current tapy executable: {e}"))?;
        let mut cmd = Command::new(exe);
        cmd.arg("dock")
            .arg("--detached")
            .arg("--dir")
            .arg(root)
            .arg("--hotkey")
            .arg(&hotkey);
        if opts.start_hidden {
            cmd.arg("--start-hidden");
        }
        if opts.no_menubar {
            cmd.arg("--no-menubar");
        }
        if let Some(p) = opts.port {
            cmd.arg("--port").arg(p.to_string());
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = cmd
            .spawn()
            .map_err(|e| format!("failed spawning background tapy dock: {e}"))?;
        let pid = child.id();
        let _ = fs::create_dir_all(tapy_home());
        let _ = fs::write(dock_pid_path(), format!("{pid}\n"));

        let hk_display = hotkey_display(&hotkey);
        println!(
            "\x1b[1;32m✓\x1b[0m \x1b[1;36mtapy dock\x1b[0m live in Menu Bar (\x1b[1m{hk_display}\x1b[0m) · PID {pid}"
        );
        println!("  \x1b[2mToggle: click ✦ in Menu Bar or press {hk_display} · Stop: `tapy dock --stop` · Auto-start on login: `tapy dock --autostart`\x1b[0m");
        return Ok(());
    }

    let (port, server_handle) = spawn_sidecar_server(root.to_path_buf(), opts.port)?;
    let url = format!("http://127.0.0.1:{port}");

    if opts.web_only || !cfg!(target_os = "macos") {
        if !opts.detached {
            println!(
                "\x1b[1;36mtapy dock (web)\x1b[0m running at \x1b[1m{url}\x1b[0m (Ctrl+C to stop)"
            );
            #[cfg(target_os = "macos")]
            {
                let _ = Command::new("open").arg(&url).status();
            }
        }
        let _ = server_handle.join();
        if opts.detached {
            let _ = fs::remove_file(dock_pid_path());
        }
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        let dock_bin = ensure_dock_binary()?;
        let hk_display = hotkey_display(&hotkey);
        if !opts.detached {
            println!(
                "\x1b[1;36mtapy dock\x1b[0m \x1b[2m· Menu Bar + Global Hotkey ({}) at {} (foreground mode · Ctrl+C to quit)\x1b[0m",
                hk_display, url
            );
        }

        let mut cmd = Command::new(&dock_bin);
        cmd.args(["--url", &url, "--hotkey", &hotkey]);
        if opts.start_hidden {
            cmd.arg("--start-hidden");
        }
        if opts.no_menubar {
            cmd.arg("--no-menubar");
        }

        let status = cmd
            .status()
            .map_err(|e| format!("failed launching floating sidecar panel: {e}"))?;
        if opts.detached {
            let _ = fs::remove_file(dock_pid_path());
        }
        if !status.success() {
            return Err(format!("floating sidecar panel exited with {status}"));
        }
        drop(server_handle);
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        Ok(())
    }
}

/// Compiles the embedded Swift `NSPanel + Menu Bar + Hotkey` helper ONCE into `~/.tapy/bin/tapy-dock-<hash>`.
pub fn ensure_dock_binary() -> Result<PathBuf, String> {
    let hash = fnv1a_64(OVERLAY_HELPER_SWIFT.as_bytes());
    let bin_dir = tapy_home().join("bin");
    let bin_path = bin_dir.join(format!("tapy-dock-{hash:08x}"));

    if bin_path.is_file() {
        return Ok(bin_path);
    }

    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("cannot create {}: {e}", bin_dir.display()))?;
    let src_path = bin_dir.join(format!("tapy-dock-{hash:08x}.swift"));
    fs::write(&src_path, OVERLAY_HELPER_SWIFT)
        .map_err(|e| format!("cannot write Swift dock helper: {e}"))?;

    let spinner = Spinner::start("compiling native macOS Menu Bar sidecar (first time only)…");
    let out = Command::new("swiftc")
        .args([
            "-O",
            "-framework",
            "ApplicationServices",
            "-framework",
            "Vision",
            "-framework",
            "ImageIO",
            "-o",
        ])
        .arg(&bin_path)
        .arg(&src_path)
        .output();
    spinner.stop();
    let _ = fs::remove_file(&src_path);

    let out = out.map_err(|e| {
        format!("swiftc not available ({e}). Use `tapy dock --web` or install Xcode Command Line Tools.")
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "failed compiling floating sidecar helper: {stderr}"
        ));
    }

    Ok(bin_path)
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_hotkeys_and_renders_valid_launch_agent_plist() {
        assert_eq!(normalize_hotkey("opt-space"), "opt-space");
        assert_eq!(normalize_hotkey("option-space"), "opt-space");
        assert_eq!(normalize_hotkey("cmd-shift-t"), "cmd-shift-t");
        assert_eq!(hotkey_display("opt-space"), "⌥Space");
        assert_eq!(hotkey_display("cmd-shift-t"), "⌘⇧T");

        let plist = render_launch_agent_plist(
            Path::new("/usr/local/bin/tapy"),
            Path::new("/Users/demo"),
            "opt-space",
        );
        assert!(plist.contains("<string>dev.tapy.dock</string>"));
        assert!(plist.contains("<string>--start-hidden</string>"));
        assert!(plist.contains("<string>opt-space</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
    }
}
