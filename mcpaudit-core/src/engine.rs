use crate::types::{Finding, Language, RuleDef};
use anyhow::{Context, Result};
use regex::Regex;

/// A rule with its regexes pre-compiled.
pub struct CompiledRule {
    def: RuleDef,
    sink: Regex,
    safe_indicators: Vec<Regex>,
}

impl CompiledRule {
    pub fn compile(def: RuleDef) -> Result<Self> {
        let sink = Regex::new(&def.sink_pattern)
            .with_context(|| format!("invalid sink_pattern for rule {}", def.id))?;
        let safe_indicators = def
            .safe_indicators
            .iter()
            .map(|p| {
                Regex::new(p).with_context(|| format!("invalid safe_indicator for rule {}", def.id))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            def,
            sink,
            safe_indicators,
        })
    }
}

pub struct RuleSet {
    pub rules: Vec<CompiledRule>,
}

impl RuleSet {
    pub fn compile(defs: Vec<RuleDef>) -> Result<Self> {
        let rules = defs
            .into_iter()
            .map(CompiledRule::compile)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { rules })
    }

    /// Scan a single file's contents, returning all findings.
    pub fn scan_file(&self, path: &str, language: Language, contents: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for rule in &self.rules {
            if rule.def.language != language {
                continue;
            }
            // Heuristic: if a safe indicator appears anywhere in the file,
            // assume boundary validation is present and suppress this rule
            // for the whole file rather than trying to scope it precisely.
            if rule
                .safe_indicators
                .iter()
                .any(|re| re.is_match(contents))
            {
                continue;
            }
            for (idx, line) in contents.lines().enumerate() {
                if rule.sink.is_match(line) {
                    findings.push(Finding {
                        rule_id: rule.def.id.clone(),
                        rule_name: rule.def.name.clone(),
                        file: path.to_string(),
                        line: idx + 1,
                        severity: rule.def.severity,
                        cwe: rule.def.cwe.clone(),
                        message: rule.def.description.clone(),
                        remediation: rule.def.remediation.clone(),
                        snippet: line.trim().to_string(),
                    });
                }
            }
        }
        findings
    }
}
