use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    fn rank(self) -> u8 {
        match self {
            Severity::Low => 0,
            Severity::Medium => 1,
            Severity::High => 2,
            Severity::Critical => 3,
        }
    }
}

impl Ord for Severity {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for Severity {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Python,
    Javascript,
    Typescript,
}

impl Language {
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext {
            "py" | "pyi" => Some(Language::Python),
            "js" | "mjs" | "cjs" | "jsx" => Some(Language::Javascript),
            "ts" | "tsx" | "mts" | "cts" => Some(Language::Typescript),
            _ => None,
        }
    }
}

/// Detection category. Each category has its own matching mechanism in
/// `sentrymcp-core::engine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Line-level regex sink matching against raw source, with optional
    /// file-wide safe_indicators suppression. This is the P1 mechanism.
    CodeSink,
    /// Matches extracted MCP tool description text (docstrings /
    /// `description=`/`description:` fields) against phrase/unicode
    /// patterns, or flags description length outliers.
    ToolPoisoning,
    /// Auth/permission gaps: missing-auth transport exposure, hardcoded
    /// credentials, overprivileged scope declarations, credential leaks
    /// via logging. Uses the same sink_pattern + safe_indicators
    /// mechanism as CodeSink (see engine.rs) — it's a distinct category
    /// for reporting/reference purposes, and because some of its rules
    /// (missing-auth) are absence-of-pattern heuristics rather than
    /// confirmed sinks, which `confidence` below distinguishes.
    AuthPermission,
}

impl Default for Category {
    fn default() -> Self {
        Category::CodeSink
    }
}

/// How reliable a finding is. Distinct from `Severity` (impact if real):
/// a heuristic finding can still be high severity, it's just an
/// absence-of-pattern or fuzzy inference rather than a confirmed sink
/// match, and is more prone to false positives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A concrete pattern was matched — the standard case for code_sink
    /// and tool_poisoning rules.
    Confirmed,
    /// Inferred from the absence of an expected pattern, or from a fuzzy
    /// heuristic. Report but weight lower than `Confirmed` findings.
    Heuristic,
}

impl Default for Confidence {
    fn default() -> Self {
        Confidence::Confirmed
    }
}

/// A single detection rule as defined in TOML.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleDef {
    pub id: String,
    pub name: String,
    /// Languages this rule applies to. A single rule may cover several
    /// languages when the check itself is language-agnostic (e.g. a tool
    /// poisoning phrase pattern applies identically to Python and JS/TS).
    pub languages: Vec<Language>,
    pub severity: Severity,
    #[serde(default)]
    pub category: Category,
    /// Defaults to Confirmed. Set to "heuristic" for absence-of-pattern or
    /// fuzzy checks (see Confidence doc comment).
    #[serde(default)]
    pub confidence: Confidence,
    /// CWE id for code_sink rules (e.g. "CWE-22"), or an OWASP MCP Top 10
    /// reference for tool_poisoning/auth_permission rules (e.g.
    /// "MCP03:2025 Tool Poisoning") where a CWE doesn't fit.
    pub reference: String,
    pub description: String,
    pub remediation: String,

    // --- category = "code_sink" or "auth_permission" ---
    /// Regex matched against each line of raw source; a match is a
    /// candidate sink. Required for code_sink and auth_permission rules.
    #[serde(default)]
    pub sink_pattern: Option<String>,
    /// If any of these regexes match anywhere in the file, the finding is
    /// suppressed. For code_sink this means "boundary check already
    /// present"; for auth_permission's missing-auth rules it means "an
    /// auth pattern was found somewhere in the file", which is the whole
    /// mechanism those rules use to flag *absence* of auth.
    #[serde(default)]
    pub safe_indicators: Vec<String>,

    // --- category = "tool_poisoning" ---
    /// Literal phrases (case-insensitive, regex-escaped) matched against
    /// extracted tool description text; any match trips the rule. Prefer
    /// this over `text_pattern` for plain-English phrase lists.
    #[serde(default)]
    pub phrases: Vec<String>,
    /// Raw regex matched against extracted tool description text, for
    /// checks phrases can't express (e.g. unicode character ranges).
    #[serde(default)]
    pub text_pattern: Option<String>,
    /// If set, flags descriptions whose character length exceeds this
    /// threshold (informational "outlier" heuristic, not a pattern match).
    #[serde(default)]
    pub min_length: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuleFile {
    #[serde(rename = "rule")]
    pub rules: Vec<RuleDef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub rule_name: String,
    pub category: Category,
    pub confidence: Confidence,
    pub file: String,
    pub line: usize,
    pub severity: Severity,
    pub reference: String,
    pub message: String,
    pub remediation: String,
    pub snippet: String,
}
