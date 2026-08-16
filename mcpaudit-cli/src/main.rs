use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use mcpaudit_core::{scan_directory, Category, Confidence, Finding, Severity};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "mcpaudit", version, about = "Static security scanner for MCP server source trees")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a local directory for MCP server vulnerabilities.
    Scan {
        /// Directory to scan.
        path: PathBuf,
        /// Emit findings as JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Scan { path, json } => {
            if !path.exists() {
                bail!("path does not exist: {}", path.display());
            }
            let ruleset = mcpaudit_rules::default_ruleset()?;
            let findings = scan_directory(&path, &ruleset)?;

            if json {
                print_json(&findings)?;
            } else {
                print_human(&findings, &path);
            }
        }
    }

    Ok(())
}

fn print_json(findings: &[Finding]) -> Result<()> {
    let out = serde_json::to_string_pretty(findings)?;
    println!("{out}");
    Ok(())
}

fn print_human(findings: &[Finding], root: &std::path::Path) {
    if findings.is_empty() {
        println!("mcpaudit: no findings in {}", root.display());
        return;
    }

    println!("mcpaudit scan results for {}\n", root.display());

    let code_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| matches!(f.category, Category::CodeSink))
        .collect();
    let poisoning_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| matches!(f.category, Category::ToolPoisoning))
        .collect();
    let auth_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| matches!(f.category, Category::AuthPermission))
        .collect();

    if !code_findings.is_empty() {
        println!("== Code Vulnerabilities ==\n");
        for f in &code_findings {
            print_finding(f);
        }
    }

    if !poisoning_findings.is_empty() {
        println!("== Tool Poisoning ==\n");
        for f in &poisoning_findings {
            print_finding(f);
        }
    }

    if !auth_findings.is_empty() {
        println!("== Auth & Permissions ==\n");
        for f in &auth_findings {
            print_finding(f);
        }
    }

    print_summary("code vulnerabilities", &code_findings);
    print_summary("tool poisoning", &poisoning_findings);
    print_summary("auth & permissions", &auth_findings);
    println!("total: {} findings", findings.len());
}

fn print_finding(f: &Finding) {
    let confidence_tag = match f.confidence {
        Confidence::Heuristic => " [heuristic]",
        Confidence::Confirmed => "",
    };
    println!(
        "[{}]{} {}:{}  {} ({})",
        f.severity, confidence_tag, f.file, f.line, f.rule_id, f.reference
    );
    println!("    {}", f.rule_name);
    println!("    > {}", f.snippet);
    println!("    fix: {}\n", f.remediation);
}

fn print_summary(label: &str, findings: &[&Finding]) {
    if findings.is_empty() {
        return;
    }
    let critical = findings.iter().filter(|f| matches!(f.severity, Severity::Critical)).count();
    let high = findings.iter().filter(|f| matches!(f.severity, Severity::High)).count();
    let medium = findings.iter().filter(|f| matches!(f.severity, Severity::Medium)).count();
    let low = findings.iter().filter(|f| matches!(f.severity, Severity::Low)).count();
    let heuristic = findings
        .iter()
        .filter(|f| matches!(f.confidence, Confidence::Heuristic))
        .count();

    print!(
        "summary ({label}): {} findings — {} critical, {} high, {} medium, {} low",
        findings.len(),
        critical,
        high,
        medium,
        low
    );
    if heuristic > 0 {
        print!(" ({heuristic} heuristic)");
    }
    println!();
}
