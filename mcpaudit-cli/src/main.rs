use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use mcpaudit_core::{scan_directory, Finding};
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

    for f in findings {
        println!(
            "[{}] {}:{}  {} ({})",
            f.severity, f.file, f.line, f.rule_id, f.cwe
        );
        println!("    {}", f.rule_name);
        println!("    > {}", f.snippet);
        println!("    fix: {}\n", f.remediation);
    }

    let critical = findings.iter().filter(|f| matches!(f.severity, mcpaudit_core::Severity::Critical)).count();
    let high = findings.iter().filter(|f| matches!(f.severity, mcpaudit_core::Severity::High)).count();
    let medium = findings.iter().filter(|f| matches!(f.severity, mcpaudit_core::Severity::Medium)).count();
    let low = findings.iter().filter(|f| matches!(f.severity, mcpaudit_core::Severity::Low)).count();

    println!(
        "summary: {} findings — {} critical, {} high, {} medium, {} low",
        findings.len(),
        critical,
        high,
        medium,
        low
    );
}
