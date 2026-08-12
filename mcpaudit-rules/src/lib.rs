use anyhow::{Context, Result};
use mcpaudit_core::{RuleDef, RuleFile, RuleSet};

const DEFAULT_RULES_TOML: &str = include_str!("../rules/default_rules.toml");
const TOOL_POISONING_RULES_TOML: &str = include_str!("../rules/tool_poisoning_rules.toml");

/// Parse a TOML rule document into rule definitions.
pub fn parse_rules(toml_src: &str) -> Result<Vec<RuleDef>> {
    let file: RuleFile = toml::from_str(toml_src).context("failed to parse rule TOML")?;
    Ok(file.rules)
}

/// Build the compiled default ruleset shipped with mcpaudit: the P1
/// code_sink rules plus the P2 tool_poisoning rules.
pub fn default_ruleset() -> Result<RuleSet> {
    let mut defs = parse_rules(DEFAULT_RULES_TOML)?;
    defs.extend(parse_rules(TOOL_POISONING_RULES_TOML)?);
    RuleSet::compile(defs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpaudit_core::Category;

    #[test]
    fn default_rules_parse_and_compile() {
        let ruleset = default_ruleset().expect("default rules should compile");
        assert!(!ruleset.rules.is_empty());
    }

    #[test]
    fn includes_both_categories() {
        let defs_code = parse_rules(DEFAULT_RULES_TOML).unwrap();
        let defs_poison = parse_rules(TOOL_POISONING_RULES_TOML).unwrap();
        assert!(defs_code.iter().all(|d| matches!(d.category, Category::CodeSink)));
        assert!(defs_poison
            .iter()
            .all(|d| matches!(d.category, Category::ToolPoisoning)));
    }
}
