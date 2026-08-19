//! Runtime MCP proxy: sits between an MCP client and a target MCP server
//! over stdio, transparently relaying every line while watching for
//! behavior static analysis can't see:
//!
//! - **Rug pulls**: a tool's `description` changing between one
//!   `tools/list` response and a later one in the same session, after the
//!   client already saw (and presumably approved) the original.
//! - **Unexpected outbound connections**: best-effort, via OS connection
//!   tables for the target process (see `netwatch`), not a sandbox.
//!
//! The client launches `sentrymcp proxy -- <target command>` in place of
//! the real server; this crate spawns the real target as a child process
//! and relays stdin/stdout byte-for-byte in both directions while
//! inspecting JSON-RPC traffic on the side.

pub mod event;
pub mod netwatch;

use anyhow::{Context, Result};
use event::{now_iso8601, ProxyEvent, ToolInfo};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub struct ProxyConfig {
    /// The target server command, e.g. `["node", "server.js"]`.
    pub target_cmd: Vec<String>,
    /// Where to write the JSON-lines event log. `None` disables the file
    /// (counts are still tracked and returned in `ProxySummary`).
    pub log_path: Option<PathBuf>,
    /// Whether to run the best-effort outbound-connection watcher.
    pub watch_network: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProxySummary {
    pub tool_changes: usize,
    pub network_connections: usize,
}

struct EventLog {
    file: Option<Mutex<File>>,
}

impl EventLog {
    fn open(path: &Option<PathBuf>) -> Result<Self> {
        let file = match path {
            Some(p) => Some(Mutex::new(File::create(p).with_context(|| {
                format!("failed to create proxy log file {}", p.display())
            })?)),
            None => None,
        };
        Ok(Self { file })
    }

    fn write(&self, event: &ProxyEvent) {
        let Some(file) = &self.file else { return };
        let Ok(line) = serde_json::to_string(event) else {
            return;
        };
        if let Ok(mut f) = file.lock() {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
        }
    }
}

/// Run the proxy until the target process exits or `client_in` hits EOF.
/// `client_in`/`client_out` stand in for the real MCP client's
/// stdin/stdout — the CLI passes the process's actual stdin/stdout; tests
/// pass an in-memory pipe.
pub fn run_proxy<R, W>(config: ProxyConfig, client_in: R, mut client_out: W) -> Result<ProxySummary>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    anyhow::ensure!(!config.target_cmd.is_empty(), "no target command given");

    let target_display = config.target_cmd.join(" ");
    let log = Arc::new(EventLog::open(&config.log_path)?);
    log.write(&ProxyEvent::SessionStart {
        target: target_display.clone(),
        timestamp: now_iso8601(),
    });

    let mut child = Command::new(&config.target_cmd[0])
        .args(&config.target_cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to spawn target command: {target_display}"))?;

    let child_stdin = child.stdin.take().expect("piped stdin");
    let child_stdout = child.stdout.take().expect("piped stdout");
    let child_pid = child.id();

    let pending_tool_requests: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let baseline: Arc<Mutex<Option<HashMap<String, String>>>> = Arc::new(Mutex::new(None));
    let tool_changes = Arc::new(AtomicUsize::new(0));
    let network_connections = Arc::new(AtomicUsize::new(0));

    // Thread A: client -> target. Records the ids of outgoing tools/list
    // requests so thread B can recognize their response.
    let pending_a = Arc::clone(&pending_tool_requests);
    let client_to_target = std::thread::spawn(move || {
        let mut reader = BufReader::new(client_in);
        let mut child_stdin = child_stdin;
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 {
                break;
            }
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&line) {
                if obj.get("method").and_then(Value::as_str) == Some("tools/list") {
                    if let Some(id) = obj.get("id") {
                        pending_a.lock().unwrap().insert(id.to_string());
                    }
                }
            }
            if child_stdin.write_all(line.as_bytes()).is_err() {
                break;
            }
            let _ = child_stdin.flush();
        }
        // child_stdin drops here, closing the target's stdin.
    });

    // Thread B: target -> client. Passes every line through unmodified,
    // and diffs tools/list responses against the session's baseline.
    let pending_b = Arc::clone(&pending_tool_requests);
    let baseline_b = Arc::clone(&baseline);
    let tool_changes_b = Arc::clone(&tool_changes);
    let log_b = Arc::clone(&log);
    let target_to_client = std::thread::spawn(move || {
        let mut reader = BufReader::new(child_stdout);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 {
                break;
            }
            if client_out.write_all(line.as_bytes()).is_err() {
                break;
            }
            let _ = client_out.flush();

            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&line) {
                let is_tools_response = obj
                    .get("id")
                    .map(|id| pending_b.lock().unwrap().remove(&id.to_string()))
                    .unwrap_or(false);
                if is_tools_response {
                    if let Some(tools) = obj
                        .get("result")
                        .and_then(|r| r.get("tools"))
                        .and_then(Value::as_array)
                    {
                        let current: Vec<ToolInfo> = tools
                            .iter()
                            .filter_map(|t| {
                                Some(ToolInfo {
                                    name: t.get("name")?.as_str()?.to_string(),
                                    description: t
                                        .get("description")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_string(),
                                })
                            })
                            .collect();
                        handle_tools_snapshot(current, &baseline_b, &tool_changes_b, &log_b);
                    }
                }
            }
        }
    });

    // Network watcher: runs for the target process's lifetime.
    let net_running = Arc::new(AtomicBool::new(config.watch_network));
    let net_handle = if config.watch_network {
        let running = Arc::clone(&net_running);
        let network_connections_w = Arc::clone(&network_connections);
        let log_w = Arc::clone(&log);
        Some(std::thread::spawn(move || {
            netwatch::watch(child_pid, running, |remote| {
                network_connections_w.fetch_add(1, Ordering::Relaxed);
                log_w.write(&ProxyEvent::NetworkConnection {
                    remote_addr: remote.to_string(),
                    timestamp: now_iso8601(),
                });
            });
        }))
    } else {
        None
    };

    target_to_client.join().ok();
    client_to_target.join().ok();
    // Both relay directions have hit EOF; the child should already be
    // finished or finishing.
    let _ = child.wait();

    net_running.store(false, Ordering::Relaxed);
    if let Some(h) = net_handle {
        let _ = h.join();
    }

    let summary = ProxySummary {
        tool_changes: tool_changes.load(Ordering::Relaxed),
        network_connections: network_connections.load(Ordering::Relaxed),
    };
    log.write(&ProxyEvent::SessionEnd {
        tool_changes: summary.tool_changes,
        network_connections: summary.network_connections,
        timestamp: now_iso8601(),
    });

    Ok(summary)
}

fn handle_tools_snapshot(
    current: Vec<ToolInfo>,
    baseline: &Arc<Mutex<Option<HashMap<String, String>>>>,
    tool_changes: &Arc<AtomicUsize>,
    log: &Arc<EventLog>,
) {
    let mut guard = baseline.lock().unwrap();
    match guard.as_mut() {
        None => {
            let map: HashMap<String, String> = current
                .iter()
                .map(|t| (t.name.clone(), t.description.clone()))
                .collect();
            log.write(&ProxyEvent::ToolsBaseline {
                tools: current,
                timestamp: now_iso8601(),
            });
            *guard = Some(map);
        }
        Some(map) => {
            for tool in current {
                match map.get(&tool.name) {
                    Some(prev) if prev != &tool.description => {
                        log.write(&ProxyEvent::RugPullDetected {
                            tool_name: tool.name.clone(),
                            old_description: prev.clone(),
                            new_description: tool.description.clone(),
                            timestamp: now_iso8601(),
                        });
                        tool_changes.fetch_add(1, Ordering::Relaxed);
                        map.insert(tool.name, tool.description);
                    }
                    Some(_) => {}
                    None => {
                        map.insert(tool.name, tool.description);
                    }
                }
            }
        }
    }
}
