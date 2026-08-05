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

/// A single detection rule as defined in TOML.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleDef {
    pub id: String,
    pub name: String,
    pub language: Language,
    pub severity: Severity,
    pub cwe: String,
    pub description: String,
    pub remediation: String,
    /// Regex matched against each line; a match is a candidate sink.
    pub sink_pattern: String,
    /// If any of these regexes match anywhere in the file, the finding is
    /// suppressed (heuristic for "boundary check already present").
    #[serde(default)]
    pub safe_indicators: Vec<String>,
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
    pub file: String,
    pub line: usize,
    pub severity: Severity,
    pub cwe: String,
    pub message: String,
    pub remediation: String,
    pub snippet: String,
}
