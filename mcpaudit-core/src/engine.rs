use crate::extract::{self, DescriptionSpan};
use crate::types::{Category, Finding, Language, RuleDef};
use anyhow::{Context, Result};
use regex::Regex;

/// A rule with its regexes pre-compiled. Which fields are populated depends
/// on `def.category`:
/// - CodeSink / AuthPermission: `sink` is Some, `safe_indicators` may be
///   non-empty. Both categories share this mechanism; AuthPermission's
///   missing-auth rules lean on `safe_indicators` as the presence check
///   that suppresses a "no auth found" finding.
/// - ToolPoisoning: `text_pattern` is Some (built from `phrases` and/or the
///   raw `text_pattern` string) when the rule is pattern-based; None when
///   the rule is a pure `min_length` heuristic.
pub struct CompiledRule {
    def: RuleDef,
    sink: Option<Regex>,
    text_pattern: Option<Regex>,
    safe_indicators: Vec<Regex>,
}

impl CompiledRule {
    pub fn compile(def: RuleDef) -> Result<Self> {
        match def.category {
            Category::CodeSink | Category::AuthPermission => {
                let pattern = def.sink_pattern.as_deref().with_context(|| {
                    format!(
                        "rule {} is {:?} but has no sink_pattern",
                        def.id, def.category
                    )
                })?;
                let sink = Regex::new(pattern)
                    .with_context(|| format!("invalid sink_pattern for rule {}", def.id))?;
                let safe_indicators = def
                    .safe_indicators
                    .iter()
                    .map(|p| {
                        Regex::new(p)
                            .with_context(|| format!("invalid safe_indicator for rule {}", def.id))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(Self {
                    def,
                    sink: Some(sink),
                    text_pattern: None,
                    safe_indicators,
                })
            }
            Category::ToolPoisoning => {
                let text_pattern = if let Some(raw) = &def.text_pattern {
                    Some(
                        Regex::new(raw)
                            .with_context(|| format!("invalid text_pattern for rule {}", def.id))?,
                    )
                } else if !def.phrases.is_empty() {
                    let alternation = def
                        .phrases
                        .iter()
                        .map(|p| regex::escape(p))
                        .collect::<Vec<_>>()
                        .join("|");
                    Some(
                        Regex::new(&format!("(?i)({alternation})"))
                            .with_context(|| format!("invalid phrases for rule {}", def.id))?,
                    )
                } else {
                    None
                };
                if text_pattern.is_none() && def.min_length.is_none() {
                    anyhow::bail!(
                        "rule {} is tool_poisoning but has none of phrases/text_pattern/min_length",
                        def.id
                    );
                }
                Ok(Self {
                    def,
                    sink: None,
                    text_pattern,
                    safe_indicators: Vec::new(),
                })
            }
        }
    }

    fn applies_to(&self, language: Language) -> bool {
        self.def.languages.contains(&language)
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
        // Lazily extracted and cached: only computed if a tool_poisoning
        // rule actually applies to this file's language.
        let mut descriptions: Option<Vec<DescriptionSpan>> = None;

        for rule in &self.rules {
            if !rule.applies_to(language) {
                continue;
            }

            match rule.def.category {
                Category::CodeSink | Category::AuthPermission => {
                    let sink = rule
                        .sink
                        .as_ref()
                        .expect("code_sink/auth_permission rule always compiles a sink regex");
                    // If a safe indicator appears anywhere in the file,
                    // assume the mitigating pattern is present (a boundary
                    // check for code_sink, an auth check for
                    // auth_permission's missing-auth rules) and suppress
                    // this rule for the whole file rather than trying to
                    // scope it precisely.
                    if rule.safe_indicators.iter().any(|re| re.is_match(contents)) {
                        continue;
                    }
                    for (idx, line) in contents.lines().enumerate() {
                        if sink.is_match(line) {
                            findings.push(finding_from_rule(rule, path, idx + 1, line.trim()));
                        }
                    }
                }
                Category::ToolPoisoning => {
                    let descs = descriptions
                        .get_or_insert_with(|| extract::extract_descriptions(language, contents));
                    for d in descs {
                        let snippet: String = d.text.chars().take(80).collect();
                        if let Some(re) = &rule.text_pattern {
                            if re.is_match(&d.text) {
                                findings.push(finding_from_rule(rule, path, d.line, &snippet));
                            }
                        } else if let Some(min_len) = rule.def.min_length {
                            if d.text.chars().count() > min_len {
                                findings.push(finding_from_rule(rule, path, d.line, &snippet));
                            }
                        }
                    }
                }
            }
        }
        findings
    }
}

fn finding_from_rule(rule: &CompiledRule, path: &str, line: usize, snippet: &str) -> Finding {
    Finding {
        rule_id: rule.def.id.clone(),
        rule_name: rule.def.name.clone(),
        category: rule.def.category,
        confidence: rule.def.confidence,
        file: path.to_string(),
        line,
        severity: rule.def.severity,
        reference: rule.def.reference.clone(),
        message: rule.def.description.clone(),
        remediation: rule.def.remediation.clone(),
        snippet: snippet.to_string(),
    }
}
