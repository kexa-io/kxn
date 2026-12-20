use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

pub mod alerts;
/// The version kxn reports: the release tag the binary was built for
/// (`KXN_BUILD_VERSION`, set by the release workflow, so a pre-release reads
/// `0.59.0-rc.138`), else the crate version.
pub const VERSION: &str = match option_env!("KXN_BUILD_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

mod auto_update;
mod targets;
mod update_notice;
mod commands;
mod audit_report;
mod compliance_report;
pub mod config;
pub mod output;
pub mod pdf;
pub mod remediation;
mod save;
pub mod telemetry;
pub mod table;
pub mod utils;

#[derive(Parser)]
#[command(name = "kxn", about = "Kexa Next Gen — Rust compliance scanner")]
#[command(version = VERSION)]
struct Cli {
    /// Path to kxn.toml config file
    #[arg(short = 'c', long = "config", global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize kxn: install the binary and register the MCP server with your AI agents
    Init(commands::init::InitArgs),
    /// Scan every target once and report by compliance control (SOC 2, NIS2, ISO 27001...)
    Audit(commands::audit::AuditArgs),
    /// Check a JSON resource against TOML rules (zero infra)
    Check(commands::check::CheckArgs),
    /// Scan resources from providers against rules
    Scan(commands::scan::ScanArgs),
    /// Gather resources from a Terraform provider
    Gather(commands::gather::GatherArgs),
    /// Show the objects of a target (json, jsonl, toml, toon, table): kxn get k8s://ctx/ns pods
    Get(commands::get::GetArgs),
    /// Show the metrics of a target as a table: kxn top k8s://ctx/ns
    Top(commands::get::TopArgs),
    /// Build an infrastructure graph (nodes + edges) with inter-object relations
    Graph(commands::graph::GraphArgs),
    /// Attack paths of an AWS account: internet or principal -> admin / public data
    Paths(commands::paths::PathsArgs),
    /// List rules from TOML files
    ListRules(commands::list_rules::ListRulesArgs),
    /// List available providers
    ListProviders(commands::list_providers::ListProvidersArgs),
    /// Start MCP server (stdio)
    Serve(commands::serve::ServeArgs),
    /// Manage community rules from kxn-rules repository
    Rules(commands::rules::RulesArgs),
    /// Show or collect logs: kxn logs k8s://ctx/ns/pod [-f], kxn logs ssh://host
    Logs(commands::logs::LogsArgs),
    /// Update kxn binary, rules, and CVE database
    Update(commands::update::UpdateArgs),
    /// Continuous compliance monitoring (gather + scan in a loop)
    Watch {
        #[command(subcommand)]
        action: Option<commands::watch::WatchAction>,
        #[command(flatten)]
        args: commands::watch::WatchArgs,
    },
    /// Continuous monitoring daemon with alerts (simple URI interface)
    Monitor(commands::monitor::MonitorArgs),
    /// List configured targets from kxn.toml
    ListTargets(commands::list_targets::ListTargetsArgs),
    /// Sync local CVE database from NVD, CISA KEV, and EPSS public feeds
    CveUpdate(commands::cve_update::CveUpdateArgs),
    /// Export tool schemas for AI agent integration (OpenAI, Anthropic formats)
    Tools(commands::tools::ToolsArgs),
    /// Scan and remediate compliance violations (list or apply fixes)
    Remediate(commands::remediate::RemediateArgs),
    /// Kubernetes CPU/memory right-sizing: usage vs requests → recommendations (text, json, toon, pdf)
    Recommend(commands::recommend::RecommendArgs),
    /// Anonymous usage statistics (opt-in): kxn telemetry on|off|status
    Telemetry(telemetry::TelemetryArgs),
}

impl Commands {
    /// The command name telemetry reports, `None` for no event.
    fn telemetry_name(&self) -> Option<&'static str> {
        Some(match self {
            Commands::Init(_) => "init",
            Commands::Audit(_) => "audit",
            Commands::Check(_) => "check",
            Commands::Scan(_) => "scan",
            Commands::Gather(_) => "gather",
            Commands::Get(_) => "get",
            Commands::Top(_) => "top",
            Commands::Graph(_) => "graph",
            Commands::ListRules(_) => "list-rules",
            Commands::ListProviders(_) => "list-providers",
            Commands::Serve(a) if a.mcp => "mcp",
            Commands::Serve(_) => "serve",
            Commands::Rules(_) => "rules",
            Commands::Logs(_) => "logs",
            Commands::Update(_) => "update",
            Commands::Watch { action: None, .. } => "watch",
            Commands::Watch { .. } => "watch-service",
            Commands::Monitor(_) => "monitor",
            Commands::ListTargets(_) => "list-targets",
            Commands::CveUpdate(_) => "cve-update",
            Commands::Tools(_) => "tools",
            Commands::Remediate(_) => "remediate",
            Commands::Recommend(_) => "recommend",
            Commands::Paths(_) => "paths",
            Commands::Telemetry(_) => return None,
        })
    }
}

/// Does this first argument name a target rather than a subcommand?
///
/// The scheme list belongs to the parser that will read the URI, not here: the
/// copy that used to live in this file had drifted four schemes behind it.
fn looks_like_uri(s: &str) -> bool {
    match s.split_once("://") {
        Some((scheme, _)) => kxn_providers::config::URI_SCHEMES
            .iter()
            .any(|known| scheme.eq_ignore_ascii_case(known)),
        None => false,
    }
}

/// Parse quick-scan args from raw args (when first arg is a URI)
fn parse_quick_args(args: Vec<String>) -> Result<commands::monitor::QuickScanArgs> {
    let uri = args[1].clone();
    let mut compliance = false;
    let mut alerts = Vec::new();
    let mut saves = Vec::new();
    let mut metrics = None;
    let mut rules_dir = None;
    let mut min_level = None;
    let mut frameworks: Vec<String> = Vec::new();
    let mut output = "text".to_string();
    let mut verbose = false;
    let mut preview_file = None;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--compliance" => compliance = true,
            "--alert" => {
                i += 1;
                if i < args.len() {
                    alerts.push(args[i].clone());
                }
            }
            "--metrics" => {
                i += 1;
                if i < args.len() {
                    metrics = args[i].parse().ok();
                }
            }
            "-R" | "--rules" => {
                i += 1;
                if i < args.len() {
                    rules_dir = Some(PathBuf::from(&args[i]));
                }
            }
            "-l" | "--min-level" => {
                i += 1;
                if i < args.len() {
                    min_level = args[i].parse().ok();
                }
            }
            "--framework" => {
                i += 1;
                if i < args.len() {
                    frameworks.extend(
                        args[i].split(',').map(str::trim).filter(|f| !f.is_empty()).map(String::from),
                    );
                }
            }
            "-o" | "--output" => {
                i += 1;
                if i < args.len() {
                    output = args[i].clone();
                }
            }
            "--save" => {
                i += 1;
                if i < args.len() {
                    saves.push(args[i].clone());
                }
            }
            "--preview-file" => {
                i += 1;
                if i < args.len() {
                    preview_file = Some(PathBuf::from(&args[i]));
                }
            }
            "-v" | "--verbose" => verbose = true,
            "--json" => output = "json".to_string(),
            // An unknown flag used to be skipped silently, so `--tag cis` or
            // `--include x` ran the whole rule set while the caller believed it
            // had filtered.
            other => anyhow::bail!(
                "Unknown option '{}' for a quick scan. Supported: --compliance, --alert, \
                 --save, --metrics, -R/--rules, -l/--min-level, --framework, -o/--output, --json, -v/--verbose, \
                 --preview-file (pulumi:// only)",
                other
            ),
        }
        i += 1;
    }

    if preview_file.is_some() && !uri.starts_with("pulumi://") {
        anyhow::bail!("--preview-file only applies to a pulumi:// target");
    }

    if !QUICK_OUTPUT_FORMATS.contains(&output.as_str()) {
        anyhow::bail!(
            "Unknown output format '{}'. Supported: {}",
            output,
            QUICK_OUTPUT_FORMATS.join(", ")
        );
    }

    Ok(commands::monitor::QuickScanArgs {
        uri,
        compliance,
        alerts,
        saves,
        metrics,
        rules_dir,
        min_level,
        frameworks,
        output,
        verbose,
        preview_file,
    })
}

/// Formats `output::format_output` renders; anything else fell back to text.
const QUICK_OUTPUT_FORMATS: &[&str] = &[
    "text", "json", "csv", "toml", "html", "minimal", "quiet", "compact", "ia", "ai",
];

// kxn is I/O-bound (waiting on network calls to the target APIs/DBs) and
// spends most of its life idle between scan intervals, so a single-threaded
// runtime avoids reserving a worker thread (and its stack) per host CPU
// core for parallelism this workload never uses. `spawn_blocking` calls
// (remediation, terraform CLI) still get their own on-demand blocking
// threads regardless of this flavor.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    // Quick scan: `kxn postgresql://user:pass@host:5432`
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() > 1 && looks_like_uri(&raw_args[1]) {
        telemetry::begin("quick-scan", &raw_args);
        let args = parse_quick_args(raw_args)?;
        update_notice::start();
        auto_update::start();
        let outcome: Result<i32> = async {
            let uris = targets::expand(&args.uri).await?;
            let mut worst = 0;
            for uri in &uris {
                if uris.len() > 1 {
                    println!("\n=== {} ===", uri);
                }
                let one = commands::monitor::QuickScanArgs {
                    uri: uri.clone(),
                    ..args.clone()
                };
                let code = if uri.starts_with("pulumi://") {
                    commands::pulumi::run_quick(one).await
                } else {
                    commands::monitor::run_quick_code(one).await
                };
                worst = worst.max(match code {
                    Ok(c) => c,
                    Err(e) if uris.len() > 1 => {
                        eprintln!("  skipped: {}", targets::short_error(&e));
                        2
                    }
                    Err(e) => return Err(e),
                });
            }
            Ok(worst)
        }
        .await;
        let (result, worst) = match outcome {
            Ok(w) => (Ok(()), w),
            Err(e) => (Err(e), 0),
        };
        tokio::join!(
            update_notice::finish(),
            telemetry::finish_with(telemetry::quick_outcome(&result, worst))
        );
        result?;
        if worst != 0 {
            std::process::exit(worst);
        }
        return Ok(());
    }

    let cli = Cli::parse();
    // Not for the MCP/webhook servers (stdout/stderr belong to the protocol
    // or a log collector) nor for `kxn update` itself.
    if !matches!(cli.command, Commands::Serve(_) | Commands::Update(_)) {
        update_notice::start();
    }

    if let Some(path) = &cli.config {
        config::set_explicit_config(path.clone());
    }
    // Not for the commands that update, configure or only report kxn itself.
    if !matches!(
        cli.command,
        Commands::Update(_) | Commands::CveUpdate(_) | Commands::Telemetry(_) | Commands::Init(_)
    ) {
        auto_update::start();
    }
    if let Some(name) = cli.command.telemetry_name() {
        let name = if auto_update::is_child() { "auto-update" } else { name };
        telemetry::begin(name, &raw_args);
    }

    let result = match cli.command {
        Commands::Init(args) => commands::init::run(args).await,
        Commands::Audit(args) => commands::audit::run(args, cli.config).await,
        Commands::Check(args) => commands::check::run(args).await,
        Commands::Scan(args) => commands::scan::run(args).await,
        Commands::Gather(args) => commands::gather::run(args).await,
        Commands::Get(args) => commands::get::run_get(args).await,
        Commands::Top(args) => commands::get::run_top(args).await,
        Commands::Graph(args) => commands::graph::run(args).await,
        Commands::Paths(args) => commands::paths::run(args).await,
        Commands::ListRules(args) => commands::list_rules::run(args),
        Commands::ListProviders(args) => commands::list_providers::run(args),
        Commands::Serve(mut args) => {
            if args.config.is_none() {
                args.config = cli.config.map(|p| p.to_string_lossy().to_string());
            }
            commands::serve::run(args).await
        }
        Commands::Rules(args) => commands::rules::run(args).await,
        Commands::Logs(args) => commands::logs::run(args, cli.config).await,
        Commands::Update(args) => commands::update::run(args).await,
        Commands::Watch { action, args } => match action {
            None => commands::watch::run(args, cli.config).await,
            Some(commands::watch::WatchAction::Install(a)) => commands::service::install(a),
            Some(commands::watch::WatchAction::Uninstall(a)) => commands::service::uninstall(a),
        },
        Commands::Monitor(args) => commands::monitor::run_monitor(args).await,
        Commands::ListTargets(args) => commands::list_targets::run(args),
        Commands::CveUpdate(args) => commands::cve_update::run(args).await,
        Commands::Tools(args) => commands::tools::run(args),
        Commands::Remediate(args) => commands::remediate::run(args).await,
        Commands::Recommend(args) => commands::recommend::run(args, cli.config).await,
        Commands::Telemetry(args) => telemetry::run(args),
    };
    tokio::join!(update_notice::finish(), telemetry::finish(&result));
    result
}
