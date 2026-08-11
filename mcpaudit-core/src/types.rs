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
/// `mcpaudit-core::engine`.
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
}

impl Default for Category {
    fn default() -> Self {
        Category::CodeSink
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
    /// CWE id for code_sink rules (e.g. "CWE-22"), or an OWASP MCP Top 10
    /// reference for tool_poisoning rules (e.g. "MCP03:2025 Tool
    /// Poisoning") where a CWE doesn't fit.
    pub reference: String,
    pub description: String,
    pub remediation: String,

    // --- category = "code_sink" ---
    /// Regex matched against each line of raw source; a match is a
    /// candidate sink. Required when category is code_sink.
    #[serde(default)]
    pub sink_pattern: Option<String>,
    /// If any of these regexes match anywhere in the file, the finding is
    /// suppressed (heuristic for "boundary check already present").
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
    pub file: String,
    pub line: usize,
    pub severity: Severity,
    pub reference: String,
    pub message: String,
    pub remediation: String,
    pub snippet: String,
}
