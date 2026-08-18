//! Best-effort outbound-connection monitoring for the target server
//! process, via OS connection tables rather than a real sandbox/packet
//! capture. Polls periodically and reports newly observed remote
//! endpoints for the target PID.
//!
//! Windows implementation shells out to `netstat -ano` (no extra
//! dependency, always present). Non-Windows platforms are a documented
//! limitation for now — see README.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const POLL_INTERVAL: Duration = Duration::from_millis(750);

/// Poll until `running` is set false, calling `on_new_connection` once per
/// distinct remote endpoint first observed for `pid`. Runs on the calling
/// thread — callers should spawn this on a dedicated thread.
pub fn watch(pid: u32, running: Arc<AtomicBool>, on_new_connection: impl Fn(&str)) {
    let seen: Mutex<HashSet<String>> = Mutex::new(HashSet::new());

    while running.load(Ordering::Relaxed) {
        for remote in poll_established_remotes(pid) {
            let mut seen = seen.lock().unwrap();
            if seen.insert(remote.clone()) {
                on_new_connection(&remote);
            }
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(target_os = "windows")]
fn poll_established_remotes(pid: u32) -> Vec<String> {
    let output = match std::process::Command::new("netstat").args(["-ano"]).output() {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut remotes = Vec::new();
    for line in text.lines() {
        // TCP rows: Proto  Local Address  Foreign Address  State  PID
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 || !cols[3].eq_ignore_ascii_case("ESTABLISHED") {
            continue;
        }
        if cols[4].parse::<u32>() == Ok(pid) {
            remotes.push(cols[2].to_string());
        }
    }
    remotes
}

#[cfg(not(target_os = "windows"))]
fn poll_established_remotes(_pid: u32) -> Vec<String> {
    // Documented limitation: no non-Windows connection-table lookup yet.
    Vec::new()
}
