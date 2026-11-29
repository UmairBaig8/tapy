use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::memory::tapy_home;
use crate::server::spawn_sidecar_server;
use crate::spinner::Spinner;

const OVERLAY_HELPER_SWIFT: &str = include_str!("overlay_helper.swift");

#[derive(Debug, Clone, Default)]
pub struct DockOptions {
    pub web_only: bool,
    pub port: Option<u16>,
}

/// Launches the Floating Desktop Sidecar Overlay (`tapy dock`).
/// Starts the pure-Rust loopback HTTP server and attaches a native macOS floating `NSPanel` (`WKWebView`).
pub fn run_dock(root: &Path, opts: DockOptions) -> Result<(), String> {
    let (port, server_handle) = spawn_sidecar_server(root.to_path_buf(), opts.port)?;
    let url = format!("http://127.0.0.1:{port}");

    if opts.web_only || !cfg!(target_os = "macos") {
        println!("\x1b[1;36mtapy dock (web)\x1b[0m running at \x1b[1m{url}\x1b[0m (Ctrl+C to stop)");
        #[cfg(target_os = "macos")]
        {
            let _ = Command::new("open").arg(&url).status();
        }
        let _ = server_handle.join();
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        let dock_bin = ensure_dock_binary()?;
        println!(
            "\x1b[1;36mtapy dock\x1b[0m \x1b[2m· floating sidecar at {} (close panel or Ctrl+C to exit)\x1b[0m",
            url
        );
        let status = Command::new(&dock_bin)
            .args(["--url", &url])
            .status()
            .map_err(|e| format!("failed launching floating sidecar panel: {e}"))?;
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

/// Compiles the embedded Swift `NSPanel + WKWebView` helper ONCE into `~/.tapy/bin/tapy-dock-<hash>`.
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

    let spinner = Spinner::start("compiling native macOS floating sidecar (first time only)…");
    let out = Command::new("swiftc")
        .args(["-O", "-o"])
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
        return Err(format!("failed compiling floating sidecar helper: {stderr}"));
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
