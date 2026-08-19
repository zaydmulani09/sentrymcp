use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use sentrymcp_core::{scan_directory, Category, Confidence, Finding, Severity};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "sentrymcp", version, about = "Static security scanner for MCP server source trees")]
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
    /// Run a stdio MCP proxy in front of a target server, watching live
    /// traffic for tool-description rug pulls and unexpected outbound
    /// connections. Usage: sentrymcp proxy -- <target command> [args...]
    Proxy {
        /// Where to write the JSON-lines event log. Defaults to
        /// sentrymcp-proxy-<pid>.jsonl in the current directory.
        #[arg(long)]
        log: Option<PathBuf>,
        /// Disable the best-effort outbound-connection watcher.
        #[arg(long)]
        no_watch_network: bool,
        /// The target MCP server command, e.g. `node server.js`.
        #[arg(required = true, num_args = 1.., last = true)]
        target: Vec<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Scan { path, json } => {
            if !path.exists() {
                bail!("path does not exist: {}", path.display());
            }
            let ruleset = sentrymcp_rules::default_ruleset()?;
            let findings = scan_directory(&path, &ruleset)?;

            if json {
                print_json(&findings)?;
            } else {
                print_human(&findings, &path);
            }
        }
        Command::Proxy {
            log,
            no_watch_network,
            target,
        } => {
            let log_path = log.unwrap_or_else(|| {
                PathBuf::from(format!("sentrymcp-proxy-{}.jsonl", std::process::id()))
            });
            eprintln!(
                "sentrymcp proxy: target = {:?}, log = {}",
                target,
                log_path.display()
            );
            let config = sentrymcp_proxy::ProxyConfig {
                target_cmd: target,
                log_path: Some(log_path.clone()),
                watch_network: !no_watch_network,
            };
            let summary =
                sentrymcp_proxy::run_proxy(config, std::io::stdin(), std::io::stdout())?;

            eprintln!("\nsentrymcp proxy session summary:");
            eprintln!(
                "  {} tool definition(s) changed since first seen",
                summary.tool_changes
            );
            eprintln!(
                "  {} unexpected outbound connection(s) observed",
                summary.network_connections
            );
            eprintln!("  event log: {}", log_path.display());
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
        println!("sentrymcp: no findings in {}", root.display());
        return;
    }

    println!("sentrymcp scan results for {}\n", root.display());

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
