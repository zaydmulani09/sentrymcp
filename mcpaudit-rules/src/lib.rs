use anyhow::{Context, Result};
use mcpaudit_core::{RuleDef, RuleFile, RuleSet};

const DEFAULT_RULES_TOML: &str = include_str!("../rules/default_rules.toml");

/// Parse a TOML rule document into rule definitions.
pub fn parse_rules(toml_src: &str) -> Result<Vec<RuleDef>> {
    let file: RuleFile = toml::from_str(toml_src).context("failed to parse rule TOML")?;
    Ok(file.rules)
}

/// Build the compiled default ruleset shipped with mcpaudit.
pub fn default_ruleset() -> Result<RuleSet> {
    let defs = parse_rules(DEFAULT_RULES_TOML)?;
    RuleSet::compile(defs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_parse_and_compile() {
        let ruleset = default_ruleset().expect("default rules should compile");
        assert!(!ruleset.rules.is_empty());
    }
}
