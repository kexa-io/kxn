//! `kxn audit`: scan every target of the infrastructure once and report by
//! compliance control, across all of them.
//!
//! The targets are the URIs given on the command line or, without any, every
//! `[[targets]]` entry of kxn.toml. Each is scanned like `kxn <uri>` (the rule
//! packs of its provider), then the results are merged per framework and per
//! control (see audit_report.rs). A target that cannot be reached does not
//! stop the audit: it is listed as not scanned and its rules count as not
//! evaluated, so a report never looks clean because a system was skipped.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use serde_json::Value;

use crate::audit_report::{self, TargetResult};
use kxn_rules::RuleFilter;

#[derive(Args)]
pub struct AuditArgs {
    /// Targets to audit (URIs). Without any, every [[targets]] entry of kxn.toml
    pub targets: Vec<String>,

    /// Frameworks to report on (nis2, soc2, gdpr, iso27001...). Default: every
    /// framework the loaded rules map to
    #[arg(long = "framework", value_delimiter = ',')]
    pub frameworks: Vec<String>,

    /// Path to the rules directory (default: ./rules, then the kxn rules cache)
    #[arg(short = 'R', long = "rules")]
    pub rules: Option<PathBuf>,

    /// Minimum severity level of the rules (0=info, 1=warning, 2=error, 3=fatal)
    #[arg(short = 'l', long = "min-level")]
    pub min_level: Option<u8>,

    /// Report format: text, json, markdown, html
    #[arg(short = 'o', long = "output", default_value = "text")]
    pub output: String,

    /// Write the report to this file instead of stdout
    #[arg(long = "output-file")]
    pub output_file: Option<PathBuf>,
}

const FORMATS: &[&str] = &["text", "json", "markdown", "md", "html"];

/// A target to scan: its display name (never with a password), the provider
/// that reads it and that provider's config.
struct Planned {
    name: String,
    provider: String,
    config: Result<Value, String>,
}

async fn plan(args: &AuditArgs, global_config: Option<PathBuf>) -> Result<Vec<Planned>> {
    let mut out = Vec::new();
    if !args.targets.is_empty() {
        for uri in &args.targets {
            for one in crate::targets::expand(uri).await? {
                let name = kxn_rules::secrets::redact(&one);
                match kxn_providers::parse_target_uri(&one) {
                    Ok((provider, config)) => out.push(Planned {
                        name,
                        provider,
                        config: Ok(config),
                    }),
                    Err(e) => out.push(Planned {
                        name,
                        provider: "?".into(),
                        config: Err(e.to_string()),
                    }),
                }
            }
        }
        return Ok(out);
    }

    let path = match global_config {
        Some(p) => p,
        None => crate::config::discover_config().ok_or_else(|| {
            anyhow::anyhow!(
                "No target: pass URIs (`kxn audit ssh://root@host k8s://...`) or add [[targets]] to \
                 kxn.toml (searched ./kxn.toml, ~/.config/kxn/kxn.toml, ~/.kxn.toml)"
            )
        })?,
    };
    let mut cfg = crate::config::load_config(&path)?;
    crate::config::resolve_targets(&mut cfg)
        .await
        .with_context(|| format!("resolving the secrets of {}", path.display()))?;
    if cfg.targets.is_empty() {
        anyhow::bail!("{} has no [[targets]]", path.display());
    }
    for tc in &cfg.targets {
        match kxn_providers::resolve_target(
            tc.uri.as_deref(),
            tc.provider.as_deref(),
            tc.config_json(),
        ) {
            Ok((provider, config)) => out.push(Planned {
                name: tc.name.clone(),
                provider,
                config: Ok(config),
            }),
            Err(e) => out.push(Planned {
                name: tc.name.clone(),
                provider: tc.provider.clone().unwrap_or_else(|| "?".into()),
                config: Err(e.to_string()),
            }),
        }
    }
    Ok(out)
}

async fn scan_one(p: Planned, args: &AuditArgs, rules_dir: &std::path::Path) -> TargetResult {
    let mut result = TargetResult {
        name: p.name.clone(),
        provider: p.provider.clone(),
        files: Vec::new(),
        summary: None,
        error: None,
    };
    let config = match p.config {
        Ok(c) => c,
        Err(e) => {
            result.error = Some(e);
            return result;
        }
    };
    let files = match super::monitor::auto_select_rules(&p.provider, true, rules_dir) {
        Ok(f) => f,
        Err(e) => {
            result.error = Some(format!("{e:#}"));
            return result;
        }
    };
    let filter = RuleFilter {
        min_level: args.min_level,
        frameworks: args.frameworks.clone(),
        ..Default::default()
    };
    result.files = filter.apply(&files);
    if result.files.is_empty() {
        result.error = Some(format!(
            "no rule pack for provider '{}' in {}",
            p.provider,
            rules_dir.display()
        ));
        return result;
    }

    let needed = kxn_rules::needed_objects(&result.files);
    let provider = match kxn_providers::create_native_provider(&p.provider, config) {
        Ok(pr) => pr,
        Err(e) => {
            result.error = Some(kxn_rules::secrets::redact_urls(&e.to_string()));
            return result;
        }
    };
    let wanted = (!needed.is_empty()).then_some(&needed);
    match kxn_providers::gather_selected(provider.as_ref(), wanted).await {
        Ok(gathered) => {
            result.summary = Some(super::watch::run_scan_pub(
                &p.name,
                super::monitor::rules_provider(&p.provider),
                &result.files,
                &gathered,
            ));
        }
        Err(e) => {
            let e = anyhow::anyhow!("{}", e);
            result.error = Some(kxn_rules::secrets::redact_urls(
                &crate::targets::short_error(&e),
            ));
        }
    }
    result
}

pub async fn run(args: AuditArgs, global_config: Option<PathBuf>) -> Result<()> {
    if !FORMATS.contains(&args.output.as_str()) {
        anyhow::bail!(
            "Unknown output format '{}'. Supported: text, json, markdown, html",
            args.output
        );
    }
    let planned = plan(&args, global_config).await?;

    let rules_dir = super::monitor::find_rules_dir(&args.rules);
    if args.rules.is_none() && rules_dir == super::rules::default_rules_dir() {
        let _ = super::rules::auto_pull(&rules_dir).await;
    }

    eprintln!(
        "kxn audit | {} target(s) | rules from {}",
        planned.len(),
        rules_dir.display()
    );
    let mut results = Vec::new();
    for p in planned {
        eprint!("  {} ({}) ... ", p.name, p.provider);
        let r = scan_one(p, &args, &rules_dir).await;
        match (&r.summary, &r.error) {
            (Some(s), _) => eprintln!("{} rules, {} failed", s.total, s.failed),
            (None, Some(e)) => eprintln!("not scanned: {e}"),
            (None, None) => eprintln!("not scanned"),
        }
        results.push(r);
    }

    let frameworks = if args.frameworks.is_empty() {
        audit_report::frameworks_in(&results)
    } else {
        args.frameworks.clone()
    };
    let report = audit_report::build(
        &results,
        &frameworks,
        chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
    );
    let rendered = match args.output.as_str() {
        "json" => serde_json::to_string_pretty(&report)? + "\n",
        "markdown" | "md" => audit_report::render_markdown(&report),
        "html" => audit_report::render_html(&report),
        _ => audit_report::render_text(&report),
    };
    match &args.output_file {
        Some(path) => {
            std::fs::write(path, rendered)
                .with_context(|| format!("writing {}", path.display()))?;
            eprintln!("Report written to {}", path.display());
        }
        None => print!("{rendered}"),
    }

    // 1: a control fails; 2: nothing could be evaluated (every target down
    // or empty), which must not read as compliant in a pipeline.
    let any_failed = report.frameworks.iter().any(|f| f.failed > 0);
    let any_evaluated = results
        .iter()
        .any(|r| r.summary.as_ref().is_some_and(|s| s.total > 0));
    if any_failed {
        std::process::exit(1);
    }
    if !any_evaluated {
        eprintln!("error: no target could be evaluated");
        std::process::exit(2);
    }
    Ok(())
}
