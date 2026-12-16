//! # Paths command
//!
//! `kxn paths aws://<region>` reads an AWS account and prints its attack
//! paths: chains of steps from the internet or from a principal to an outcome
//! (administrator access, public data). See `docs/attack-paths.md`.
//!
//! The same paths are served to the rule engine as the `attack_path` object,
//! so `kxn aws://<region> --rules rules/aws-attack-paths.toml --save ...
//! --alert ...` stores and alerts on them like any other finding.

use std::io::Write;
use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;

use kxn_paths::Inventory;
use kxn_providers::native::aws::AwsProvider;

/// Arguments for the `paths` command.
#[derive(Args)]
pub struct PathsArgs {
    /// Target: aws://<region> (credentials from the environment, like a scan).
    /// Not needed with --inventory.
    pub target: Option<String>,

    /// Output format: text (default) or json.
    #[arg(short = 'o', long = "output", default_value = "text")]
    pub output: String,

    /// Analyze a saved inventory (JSON written by --dump-inventory) instead of
    /// reading AWS.
    #[arg(long = "inventory", conflicts_with = "target")]
    pub inventory: Option<PathBuf>,

    /// Also write the gathered inventory to this file, for a later offline
    /// run with --inventory.
    #[arg(long = "dump-inventory")]
    pub dump_inventory: Option<PathBuf>,

    /// Exit 0 even when paths are found (default: exit 1, like a scan with
    /// violations).
    #[arg(long = "no-fail")]
    pub no_fail: bool,
}

async fn gather(target: &str) -> Result<Inventory> {
    let (provider, config) =
        kxn_providers::parse_target_uri(target).map_err(|e| anyhow!("{}", e))?;
    if provider != "aws" {
        bail!("paths: only aws:// targets are supported (got {provider})");
    }
    let p = AwsProvider::new(config).map_err(|e| anyhow!("{}", e))?;
    p.attack_path_inventory()
        .await
        .map_err(|e| anyhow!("reading the AWS account: {}", e))
}

/// Entry point for the `paths` command.
pub async fn run(args: PathsArgs) -> Result<()> {
    let inventory = match (&args.inventory, &args.target) {
        (Some(file), _) => {
            let text = std::fs::read_to_string(file)
                .with_context(|| format!("reading {}", file.display()))?;
            serde_json::from_str::<Inventory>(&text)
                .with_context(|| format!("{} is not an attack path inventory", file.display()))?
        }
        (None, Some(target)) => gather(target).await?,
        (None, None) => bail!("paths: give a target (aws://<region>) or --inventory <file>"),
    };
    if let Some(out) = &args.dump_inventory {
        std::fs::write(out, serde_json::to_vec_pretty(&inventory)?)
            .with_context(|| format!("writing {}", out.display()))?;
    }

    let report = kxn_paths::analyze(&inventory);
    let rendered = match args.output.as_str() {
        "json" => serde_json::to_string_pretty(&report)? + "\n",
        "text" => kxn_paths::render_text(&report),
        other => bail!("paths: unknown output format '{other}' (expected text or json)"),
    };
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(rendered.as_bytes())?;
    stdout.flush()?;

    if !report.paths.is_empty() && !args.no_fail {
        std::process::exit(1);
    }
    Ok(())
}
