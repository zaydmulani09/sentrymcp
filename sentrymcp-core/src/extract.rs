//! Targeted (non-AST) extraction of MCP tool description strings from
//! source text, for the tool_poisoning rule category.
//!
//! This is intentionally not a real parser. It handles the common,
//! literal-string shapes MCP tool definitions take in practice:
//!
//! - Python: the docstring of a function decorated with something ending
//!   in `.tool(...)` / `@tool` (e.g. `@mcp.tool()`), and `description=`
//!   keyword arguments with a string literal value.
//! - JS/TS: `description:` object fields with a string/template literal
//!   value.
//!
//! Known limitations (acceptable for a first pass, not fixed here):
//! - Python function signatures must close on the same line as `def`
//!   (`def foo(...):`); multi-line signatures are not matched.
//! - String values built from concatenation, f-strings/template
//!   interpolation, or variables (`description=SOME_CONST`) are not
//!   followed — only literal string/docstring content is extracted.
//! - Decorator-to-function adjacency allows blank lines and stacked
//!   decorators in between, but not comments.

use crate::types::Language;
use regex::Regex;
use std::sync::OnceLock;

/// A description string pulled out of source, with the 1-indexed line
/// number of its first line (used for finding locations).
pub struct DescriptionSpan {
    pub text: String,
    pub line: usize,
}

pub fn extract_descriptions(language: Language, contents: &str) -> Vec<DescriptionSpan> {
    let mut spans = match language {
        Language::Python => extract_python_tool_docstrings(contents),
        Language::Javascript | Language::Typescript => Vec::new(),
    };
    spans.extend(extract_keyword_descriptions(language, contents));
    spans
}

fn line_of_offset(contents: &str, offset: usize) -> usize {
    contents[..offset].matches('\n').count() + 1
}

// ---------------------------------------------------------------------
// Python: docstring of an @...tool(...)-decorated function
// ---------------------------------------------------------------------

fn decorator_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*@\S*\btool\b").unwrap())
}

fn def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(async\s+)?def\s+\w+\s*\(.*\)\s*(->\s*[^:]+)?:\s*$").unwrap())
}

fn extract_python_tool_docstrings(contents: &str) -> Vec<DescriptionSpan> {
    let lines: Vec<&str> = contents.lines().collect();
    let mut spans = Vec::new();
    let mut saw_tool_decorator = false;

    for (i, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim();
        if decorator_re().is_match(raw_line) {
            saw_tool_decorator = true;
            continue;
        }
        if trimmed.starts_with('@') || trimmed.is_empty() {
            // Stacked decorator or blank line: keep waiting for `def`.
            continue;
        }
        if saw_tool_decorator && def_re().is_match(raw_line) {
            if let Some(k) = next_nonblank(&lines, i + 1) {
                if let Some((text, _end_line)) = try_capture_triple_quoted(&lines, k) {
                    spans.push(DescriptionSpan { text, line: k + 1 });
                }
            }
        }
        saw_tool_decorator = false;
    }

    spans
}

fn next_nonblank(lines: &[&str], from: usize) -> Option<usize> {
    (from..lines.len()).find(|&i| !lines[i].trim().is_empty())
}

fn try_capture_triple_quoted(lines: &[&str], start: usize) -> Option<(String, usize)> {
    let trimmed = lines[start].trim_start();
    let quote = if trimmed.starts_with("\"\"\"") {
        "\"\"\""
    } else if trimmed.starts_with("'''") {
        "'''"
    } else {
        return None;
    };

    let after_open = &trimmed[quote.len()..];
    if let Some(pos) = after_open.find(quote) {
        return Some((after_open[..pos].to_string(), start));
    }

    let mut text = after_open.to_string();
    let mut j = start + 1;
    while j < lines.len() {
        if let Some(pos) = lines[j].find(quote) {
            text.push('\n');
            text.push_str(&lines[j][..pos]);
            return Some((text, j));
        }
        text.push('\n');
        text.push_str(lines[j]);
        j += 1;
    }
    // Unterminated docstring (truncated file, etc.) — return what we have.
    Some((text, lines.len().saturating_sub(1)))
}

// ---------------------------------------------------------------------
// description= / description: keyword string literals
// ---------------------------------------------------------------------

fn keyword_patterns(language: Language) -> &'static [Regex] {
    static PY: OnceLock<Vec<Regex>> = OnceLock::new();
    static JS: OnceLock<Vec<Regex>> = OnceLock::new();

    match language {
        Language::Python => PY.get_or_init(|| {
            vec![
                Regex::new(r#"(?s)description\s*=\s*"""(.*?)""""#).unwrap(),
                Regex::new(r#"(?s)description\s*=\s*'''(.*?)'''"#).unwrap(),
                Regex::new(r#"description\s*=\s*"([^"\n]*)""#).unwrap(),
                Regex::new(r#"description\s*=\s*'([^'\n]*)'"#).unwrap(),
            ]
        }),
        Language::Javascript | Language::Typescript => JS.get_or_init(|| {
            vec![
                Regex::new(r#"description\s*:\s*"([^"\n]*)""#).unwrap(),
                Regex::new(r#"description\s*:\s*'([^'\n]*)'"#).unwrap(),
                Regex::new(r"(?s)description\s*:\s*`(.*?)`").unwrap(),
            ]
        }),
    }
}

fn extract_keyword_descriptions(language: Language, contents: &str) -> Vec<DescriptionSpan> {
    let mut spans = Vec::new();
    for re in keyword_patterns(language) {
        for caps in re.captures_iter(contents) {
            let m = caps.get(1).unwrap();
            spans.push(DescriptionSpan {
                text: m.as_str().to_string(),
                line: line_of_offset(contents, m.start()),
            });
        }
    }
    spans
}
