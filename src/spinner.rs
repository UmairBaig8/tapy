use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Zero-dependency animated spinner with elapsed timer on `stderr`.
/// Automatically disabled when `stderr` is not a TTY (pipes, CI, MCP).
/// Drops cleanly and erases its line before any stdout/stderr output prints.
pub struct Spinner {
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    is_tty: bool,
}

impl Spinner {
    pub fn start(message: impl Into<String>) -> Self {
        let is_tty = io::stderr().is_terminal();
        let running = Arc::new(AtomicBool::new(true));

        if !is_tty {
            return Self {
                running,
                handle: None,
                is_tty: false,
            };
        }

        let msg = message.into();
        let flag = Arc::clone(&running);
        let handle = thread::spawn(move || {
            let started = Instant::now();
            let mut idx = 0usize;
            while flag.load(Ordering::Relaxed) {
                let secs = started.elapsed().as_secs_f64();
                let frame = FRAMES[idx % FRAMES.len()];
                eprint!("\r\x1b[2K  \x1b[36m{frame}\x1b[0m \x1b[2m{msg} ({secs:.1}s)\x1b[0m");
                let _ = io::stderr().flush();
                idx = idx.wrapping_add(1);
                thread::sleep(Duration::from_millis(85));
            }
            eprint!("\r\x1b[2K");
            let _ = io::stderr().flush();
        });

        Self {
            running,
            handle: Some(handle),
            is_tty: true,
        }
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if self.running.swap(false, Ordering::SeqCst) {
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            } else if self.is_tty {
                eprint!("\r\x1b[2K");
                let _ = io::stderr().flush();
            }
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop_inner();
    }
}
