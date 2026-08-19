use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub description: String,
}

/// A structured event in the proxy's JSON-lines session log.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProxyEvent {
    SessionStart {
        target: String,
        timestamp: String,
    },
    /// First `tools/list` response seen this session — establishes the
    /// baseline every later `tools/list` response is diffed against.
    ToolsBaseline {
        tools: Vec<ToolInfo>,
        timestamp: String,
    },
    /// A tool's description changed from what was first observed — the
    /// rug-pull signal.
    RugPullDetected {
        tool_name: String,
        old_description: String,
        new_description: String,
        timestamp: String,
    },
    /// A new outbound TCP connection from the target server process was
    /// observed (best-effort, via OS connection tables — see netwatch.rs).
    NetworkConnection {
        remote_addr: String,
        timestamp: String,
    },
    SessionEnd {
        tool_changes: usize,
        network_connections: usize,
        timestamp: String,
    },
}

/// UTC timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ`, computed from
/// scratch (no chrono/time dependency) via the standard days-from-civil
/// algorithm.
pub fn now_iso8601() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let days = (secs / 86400) as i64;
    let time_of_day = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    let hh = time_of_day / 3600;
    let mm = (time_of_day % 3600) / 60;
    let ss = time_of_day % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Howard Hinnant's `civil_from_days`: days-since-epoch (1970-01-01) to a
/// Gregorian (year, month, day) triple. Public-domain algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}
