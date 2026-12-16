use anyhow::{Context, Result};
use clap::Args;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

use kxn_core::{ConditionNode, Rule};
use kxn_providers::native::kubernetes::{
    build_pod_efficiency, node_metrics_rows, pod_resource_rows, KubernetesProvider,
};
use kxn_providers::{create_native_provider, native_provider_names, resolve_target, Provider};
use kxn_rules::{parse_config, parse_directory, resolve_rules, RuleFilter, RuleFile};


/// `kxn watch` sub-actions. Without one, `kxn watch` runs the monitoring loop.
#[derive(clap::Subcommand, Debug)]
pub enum WatchAction {
    /// Install kxn watch as a systemd service (run as root)
    Install(super::service::InstallArgs),
    /// Remove the kxn watch systemd service (run as root)
    Uninstall(super::service::UninstallArgs),
}

#[derive(Args)]
pub struct WatchArgs {
    /// Provider name (e.g. ssh, postgresql, mysql, mongodb, http)
    #[arg(short, long)]
    pub provider: Option<String>,

    /// Provider config JSON
    #[arg(long = "provider-config", default_value = "{}", id = "provider_config")]
    pub provider_config_json: String,

    /// Path to kxn.toml config file
    #[arg(long = "config-file")]
    pub config_file: Option<PathBuf>,

    /// Path to TOML rules directory
    #[arg(short = 'R', long = "rules")]
    pub rules: Option<PathBuf>,

    /// Scan interval in seconds
    #[arg(short = 'n', long, default_value = "60")]
    pub interval: u64,

    /// Webhook URL for alerts (POST JSON on new failures)
    #[arg(short, long)]
    pub webhook: Vec<String>,

    /// Minimum alert interval in seconds (dedup window)
    #[arg(long, default_value = "3600")]
    pub alert_interval: u64,

    /// Expose Prometheus metrics on this port (e.g. 9090)
    #[arg(long)]
    pub metrics_port: Option<u16>,

    /// Address the metrics endpoint binds to. Defaults to every interface,
    /// which is what a Kubernetes scrape needs; set 127.0.0.1 to keep it local.
    #[arg(long = "metrics-bind", default_value = "0.0.0.0", requires = "metrics_port")]
    pub metrics_bind: String,

    /// Require this bearer token on the metrics endpoint. Without one the
    /// endpoint is open to anyone who can reach the port, and it publishes
    /// target names and — with `--metrics-resources` — the cluster's pods,
    /// containers and nodes.
    /// Also read from `KXN_METRICS_TOKEN`, so a deployment can pass it as a
    /// secret rather than on a command line every process can see.
    #[arg(long = "metrics-token", requires = "metrics_port")]
    pub metrics_token: Option<String>,

    /// Also expose per-container and per-node CPU/RAM gauges on the metrics
    /// endpoint (kxn_pod_cpu_millicores, kxn_pod_memory_mib,
    /// kxn_pod_*_request/limit_*, kxn_node_*). Kubernetes targets only.
    /// Off by default: adds 2–6 series per container.
    #[arg(long = "metrics-resources", requires = "metrics_port")]
    pub metrics_resources: bool,

    /// Kubernetes targets: sample container/node CPU & RAM on a dedicated fast
    /// loop (e.g. 10s, 5s, 1s) instead of the scan interval. Reads the kubelets
    /// directly below 15s (metrics-server cannot be fresher). Rules on
    /// pod_resource / node_metrics / pod_efficiency run on every sample.
    #[arg(long = "usage-interval")]
    pub usage_interval: Option<String>,

    /// How often the usage sampler writes avg/max rollups to the save
    /// backends (pod_resource, node_resource + 5m/1h tiers)
    #[arg(long = "usage-flush", default_value = "60s")]
    pub usage_flush: String,

    /// Output format: text, json, prometheus
    #[arg(short, long, default_value = "text")]
    pub output: String,

    /// Include rules matching glob patterns
    #[arg(short, long = "include")]
    pub include: Vec<String>,

    /// Exclude rules matching glob patterns
    #[arg(short = 'x', long = "exclude")]
    pub exclude: Vec<String>,

    /// Filter by tags
    #[arg(short, long = "tag")]
    pub tags: Vec<String>,

    /// Minimum severity level
    #[arg(short = 'l', long = "min-level")]
    pub min_level: Option<u8>,
    /// Only rules mapped to this compliance framework: NIS2, SOC2, GDPR (or
    /// RGPD), ISO-27001 (or iso), CIS, DORA... Repeat it or separate with
    /// commas for several
    #[arg(long = "framework", value_delimiter = ',')]
    pub frameworks: Vec<String>,

    /// Apply the remediations carried by the rules, on every scan cycle.
    /// Off by default: a rule's fix rewrites the target (`sed -i`,
    /// `systemctl restart`, a secret rotation), so the daemon never applies one
    /// unless asked. Per-target `remediate = true/false` in kxn.toml wins over
    /// this flag.
    #[arg(long)]
    pub remediate: bool,

    /// Show verbose output
    #[arg(short, long)]
    pub verbose: bool,
}

/// Rich violation with full context for AI agent remediation
#[derive(Clone, Default, serde::Serialize)]
pub struct Violation {
    pub rule: String,
    pub description: String,
    pub level: u8,
    pub level_label: String,
    pub object_type: String,
    pub object_content: Value,
    pub conditions: Value,
    pub messages: Vec<String>,
    pub provider: String,
    pub target: String,
    pub remediation_context: Value,
    /// Per-rule webhooks (from rule definition)
    pub rule_webhooks: Vec<String>,
    /// Compliance framework mappings
    pub compliance: Vec<kxn_core::ComplianceRef>,
    /// Remediation actions defined on the rule
    pub remediation_actions: Vec<kxn_core::RemediationAction>,
    /// `provider` declared in the rule file's `[metadata]`, when any. Used to
    /// refuse running a pack's remediation (e.g. linux-cis `systemctl …`)
    /// against a target of another provider whose objects share a name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_provider: Option<String>,
}

/// Remediation actions only run when the rule pack targets the same provider
/// as the scanned target (packs without `[metadata] provider` are trusted).
/// May this violation's remediation run against this target?
///
/// A pack must say which provider it is written for. Treating "no provider
/// declared" as "applies everywhere" made the guard opt-out: a pack that simply
/// omits `[metadata] provider` — a downloaded one, say — had its fixes run
/// against whatever target was being scanned. Every shipped pack that carries
/// remediations declares its provider, so requiring it costs nothing.
fn remediation_allowed(v: &Violation, target_provider: &str) -> bool {
    match v.rule_provider.as_deref() {
        Some(p) if !p.is_empty() => p == target_provider,
        _ => false,
    }
}

/// Alert dedup entry
struct AlertEntry {
    last_alerted: Instant,
}

/// Stable fingerprint of a violation's resource, so the dedup cache key
/// distinguishes *which* resource violated a rule, not just the rule
/// itself. Without this, two different resources violating the same rule
/// in the same scan (e.g. two different pods both tripping
/// `k8s-pod-high-restart-count`) collapse onto one cache entry — the
/// first insert makes the second look like a dedup hit and its alert is
/// silently dropped, even though it's a distinct, real violation.
///
/// The key is the resource's identity, not its whole payload. Hashing the
/// full payload made every value change look like a new resource: a
/// `cluster_stats` row carries all the cluster counters, so any unrelated
/// count moving re-sent the same alert. An object with a name-like field is
/// identified by it. An object without one is an aggregate, one per target
/// (cluster_stats, system_stats), and all its states share one key.
fn resource_fingerprint(content: &Value) -> u64 {
    use std::hash::{Hash, Hasher};
    const IDENTITY_KEYS: [&str; 5] = ["namespace", "pod", "container", "name", "node"];
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let mut identified = false;
    for key in IDENTITY_KEYS {
        if let Some(value) = content.get(key) {
            identified = true;
            key.hash(&mut hasher);
            value.to_string().hash(&mut hasher);
        }
    }
    if !identified {
        "aggregate".hash(&mut hasher);
    }
    hasher.finish()
}

/// POST a webhook payload, logging (not swallowing) delivery failures.
/// This is the only alerting mechanism the tool has — a network blip or
/// a rate-limited endpoint used to drop the alert with zero trace of it
/// ever happening.
async fn post_webhook(client: &reqwest::Client, url: &str, body: &Value) {
    if let Err(e) = client.post(url).json(body).send().await {
        // A webhook URL carries its token in the path, and reqwest's error
        // quotes the URL again: print neither in the clear.
        eprintln!(
            "[{}] webhook delivery failed url={}: {}",
            timestamp(),
            kxn_rules::secrets::redact_urls(url),
            kxn_rules::secrets::redact_urls(&e.to_string())
        );
    }
}

/// Per-target scan summary
#[derive(Clone, Default, serde::Serialize)]
pub struct ScanSummary {
    pub target: String,
    pub provider: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub by_level: [usize; 4],
    /// Rules that produced no verdict: pack aimed at another provider, or the
    /// object absent from the payload. Counted apart from `total` so a target
    /// scanned with the wrong pack cannot look like a clean run.
    pub not_evaluated: usize,
    /// Names of the rules counted in `not_evaluated`, for the per-control
    /// report of `--framework`. Not serialized: the JSON keeps its shape.
    #[serde(skip)]
    pub not_evaluated_rules: Vec<String>,
    pub violations: Vec<Violation>,
    pub duration_ms: u128,
}

/// Global metrics aggregating all targets
#[derive(Clone, Default)]
struct GlobalMetrics {
    summaries: Vec<ScanSummary>,
    /// Per-target resource gauge samples (`--metrics-resources`), keyed by
    /// target name then metric family, so the exposition can emit one
    /// HELP/TYPE header per family across all targets.
    resource_samples: HashMap<String, std::collections::BTreeMap<&'static str, Vec<String>>>,
}

type SharedMetrics = Arc<RwLock<GlobalMetrics>>;

pub async fn run(mut args: WatchArgs, global_config: Option<PathBuf>) -> Result<()> {
    // Merge global -c/--config with watch --config-file (global takes precedence)
    if args.config_file.is_none() {
        args.config_file = global_config;
    }
    // Try to load config file for multi-target mode
    let config_path = args.config_file.clone().or_else(|| {
        let default = PathBuf::from("kxn.toml");
        if default.exists() {
            Some(default)
        } else {
            None
        }
    });

    let mut scan_config = config_path
        .as_ref()
        .map(|p| parse_config(p).map_err(|e| anyhow::anyhow!("{}", e)))
        .transpose()?;

    // Resolve ${secret:...} placeholders in target URIs and config values
    if let Some(ref mut cfg) = scan_config {
        resolve_target_secrets(cfg).await?;
    }

    let targets = match resolve_targets(&args, &scan_config) {
        Ok(t) => t,
        Err(e) => {
            let error_msg = format!("{}", e);
            eprintln!("Configuration error: {}", error_msg);
            // Send webhook if configured
            if !args.webhook.is_empty() {
                let client = crate::alerts::shared_client();
                let payload = build_error_webhook_payload(
                    "global",
                    "config",
                    "config_error",
                    &error_msg,
                    0,
                );
                for url in &args.webhook {
                    post_webhook(client, url, &payload).await;
                }
            }
            return Err(e);
        }
    };
    if targets.is_empty() {
        let msg = "No targets configured. Use --provider or add [[targets]] to kxn.toml";
        if !args.webhook.is_empty() {
            let client = crate::alerts::shared_client();
            let payload = build_error_webhook_payload("global", "config", "config_error", msg, 0);
            for url in &args.webhook {
                post_webhook(client, url, &payload).await;
            }
        }
        anyhow::bail!("{}", msg);
    }

    let metrics: SharedMetrics = Arc::new(RwLock::new(GlobalMetrics::default()));

    // Start metrics server if requested
    if let Some(port) = args.metrics_port {
        let m = metrics.clone();
        let bind = args.metrics_bind.clone();
        let token = args
            .metrics_token
            .clone()
            .or_else(|| std::env::var("KXN_METRICS_TOKEN").ok())
            .filter(|t| !t.trim().is_empty());

        // The endpoint publishes target names, and with `--metrics-resources`
        // every pod, container and node of the cluster. Reachable from outside
        // the host with no token, that is an inventory anyone can read.
        let local_only = bind == "127.0.0.1" || bind == "localhost" || bind == "::1";
        if token.is_none() && !local_only {
            eprintln!(
                "warning: metrics on {bind}:{port} are served to anyone who can reach the port. \
                 Set --metrics-token, or bind 127.0.0.1."
            );
        }

        let addr = format!("{}:{}", bind, port);
        let shown = addr.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_metrics(addr, m, token).await {
                eprintln!("Metrics server error: {}", e);
            }
        });
        eprintln!("Prometheus metrics at http://{}/metrics", shown);
    }

    let save_configs: Arc<Vec<kxn_rules::SaveConfig>> = Arc::new(
        scan_config
            .as_ref()
            .map(|c| c.save.clone())
            .unwrap_or_default(),
    );

    let total_webhooks = if args.webhook.is_empty() {
        targets.iter().map(|t| t.webhooks.len()).max().unwrap_or(0)
    } else {
        args.webhook.len()
    };
    eprintln!(
        "kxn watch | {} target(s) | webhooks={} | save={}",
        targets.len(),
        total_webhooks,
        save_configs.len()
    );
    for t in &targets {
        eprintln!(
            "  {} | provider={} | rules={} | interval={}s",
            t.name,
            t.provider,
            t.rule_count,
            t.interval
        );
    }

    // Spawn one task per target (+ one usage sampler per Kubernetes target
    // that asked for it; its rules leave the main loop so alerts fire once).
    let mut handles = Vec::new();
    for mut target in targets {
        let metrics = metrics.clone();
        let mut sampler = None;
        if let Some(every) = target.usage_interval {
            if target.provider != "kubernetes" {
                eprintln!(
                    "  {} | usage_interval ignored: only Kubernetes targets have a usage sampler",
                    target.name
                );
            } else {
                let (usage_files, other_files) = split_usage_rules(&target.files);
                target.files = other_files;
                let usage_rules: usize = usage_files.iter().map(|(_, rf)| rf.rules.len()).sum();
                eprintln!(
                    "  {} | usage sampler every {}s, flush every {}s, {} usage rule(s){}",
                    target.name,
                    every,
                    target.usage_flush,
                    usage_rules,
                    if every < KUBELET_HOUSEKEEPING_SECS {
                        format!(" — note: kubelets refresh cAdvisor stats every {}s by default (--housekeeping-interval); shorter periods re-read the same sample", KUBELET_HOUSEKEEPING_SECS)
                    } else {
                        String::new()
                    }
                );
                sampler = Some(ResolvedTarget {
                    files: usage_files,
                    rule_count: usage_rules,
                    ..target.clone()
                });
            }
        }
        if let Some(st) = sampler {
            let opts = LoopOptions {
                output: args.output.clone(),
                verbose: args.verbose,
                resource_metrics: args.metrics_resources,
                usage_sampler: true,
            };
            let m = metrics.clone();
            let alert_interval = args.alert_interval;
            let global_webhooks = args.webhook.clone();
            let save_cfgs = save_configs.clone();
            handles.push(tokio::spawn(async move {
                run_usage_sampler(st, m, opts, alert_interval, global_webhooks, save_cfgs).await
            }));
        }
        let opts = LoopOptions {
            output: args.output.clone(),
            verbose: args.verbose,
            resource_metrics: args.metrics_resources,
            usage_sampler: target.usage_interval.is_some() && target.provider == "kubernetes",
        };
        let alert_interval = args.alert_interval;
        let global_webhooks = args.webhook.clone();
        let save_cfgs = save_configs.clone();

        handles.push(tokio::spawn(async move {
            run_target_loop(
                target,
                metrics,
                opts,
                alert_interval,
                global_webhooks,
                save_cfgs,
            )
            .await
        }));
    }

    // Wait for all (they loop forever unless error).
    //
    // A target that panics must not take the others down: `h.await?` propagated
    // the JoinError out of `run()`, so one bad target ended the whole daemon —
    // exactly when monitoring matters most. Each outcome is reported and the
    // loop carries on watching everything else.
    for h in handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("Target error: {}", e),
            Err(join_error) if join_error.is_panic() => {
                eprintln!(
                    "[{}] a target panicked and stopped being watched: {} — the other targets keep running",
                    timestamp(),
                    join_error
                );
            }
            Err(join_error) => eprintln!("Target task ended unexpectedly: {}", join_error),
        }
    }

    Ok(())
}

/// Resolved target ready for monitoring
#[derive(Clone)]
struct ResolvedTarget {
    name: String,
    provider: String,
    provider_config: Value,
    files: Vec<(String, RuleFile)>,
    rule_count: usize,
    interval: u64,
    webhooks: Vec<String>,
    /// Typed alert channels per severity from `[alerts]` (index = level, 0=info..3=fatal).
    channels: [Vec<(String, String)>; 4],
    /// Usage sampler period in seconds (Kubernetes only), None = disabled.
    usage_interval: Option<u64>,
    /// Usage sampler flush period in seconds.
    usage_flush: u64,
    /// Apply the rules' remediations on this target (`--remediate`, or
    /// `remediate = ...` on the target).
    remediate: bool,
}

/// Objects produced by the usage sampler; rules on them move to the fast
/// loop when `--usage-interval` is set.
const USAGE_OBJECTS: &[&str] = &["pod_resource", "pod_metrics", "node_metrics", "pod_efficiency"];

/// Split rule files into (rules on usage objects, everything else), keeping
/// file names so `[metadata]` (provider, …) travels with both halves.
type RuleFiles = Vec<(String, RuleFile)>;

fn split_usage_rules(files: &[(String, RuleFile)]) -> (RuleFiles, RuleFiles) {
    let mut usage = Vec::new();
    let mut other = Vec::new();
    for (name, rf) in files {
        let (u, o): (Vec<_>, Vec<_>) = rf
            .rules
            .iter()
            .cloned()
            .partition(|r| USAGE_OBJECTS.contains(&r.object.as_str()));
        if !u.is_empty() {
            usage.push((name.clone(), RuleFile { rules: u, ..rf.clone() }));
        }
        if !o.is_empty() {
            other.push((name.clone(), RuleFile { rules: o, ..rf.clone() }));
        }
    }
    (usage, other)
}

fn parse_secs(label: &str, v: &str) -> Result<u64> {
    let secs = kxn_rules::config::parse_duration_secs(v).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
    if secs <= 0 {
        anyhow::bail!("{label}: must be positive (got {v})");
    }
    Ok(secs as u64)
}

/// Resolve one `${secret:...}` / `${ENV_VAR}` reference (no-op when there is none).
async fn resolve_placeholders(value: &str) -> Result<String> {
    use kxn_rules::secrets::{self, SecretRef};

    let refs = secrets::extract_refs(value);
    if refs.is_empty() {
        return Ok(value.to_string());
    }
    let mut resolved = HashMap::new();
    for (placeholder, secret_ref) in &refs {
        let v = match secret_ref {
            SecretRef::EnvVar(name) => std::env::var(name)
                .map_err(|_| anyhow::anyhow!("env var ${{{name}}} not set"))?,
            SecretRef::Azure { vault, name } => {
                kxn_providers::secrets::azure_keyvault::get_secret(vault, name).await?
            }
            SecretRef::Aws { secret_name, key } => {
                kxn_providers::secrets::aws_secrets::get_secret(secret_name, key).await?
            }
            SecretRef::Vault { path, key } => {
                kxn_providers::secrets::hashicorp_vault::get_secret(path, key).await?
            }
            SecretRef::Gcp { project, name } => {
                kxn_providers::secrets::gcp_secrets::get_secret(project, name).await?
            }
        };
        resolved.insert(placeholder.clone(), v);
    }
    Ok(secrets::interpolate(value, &resolved))
}

/// Resolve secret references in every string of `kxn.toml` that can hold one:
/// target `uri`, `[targets.config]` values, target `webhook`, `[alerts]` and `[[save]]` urls.
async fn resolve_target_secrets(config: &mut kxn_rules::ScanConfig) -> Result<()> {
    for target in &mut config.targets {
        if let Some(uri) = target.uri.take() {
            target.uri = Some(resolve_placeholders(&uri).await?);
        }
        let keys: Vec<String> = target.config.keys().cloned().collect();
        for key in keys {
            if let Some(toml::Value::String(s)) = target.config.get(&key).cloned() {
                let v = resolve_placeholders(&s).await?;
                target.config.insert(key, toml::Value::String(v));
            }
        }
        for url in &mut target.webhook {
            *url = resolve_placeholders(url).await?;
        }
    }
    let routes = &mut config.alerts;
    for list in [&mut routes.info, &mut routes.warning, &mut routes.error, &mut routes.fatal] {
        for uri in list.iter_mut() {
            *uri = resolve_placeholders(uri).await?;
        }
    }
    for save in &mut config.save {
        save.url = resolve_placeholders(&save.url).await?;
    }
    Ok(())
}

fn resolve_targets(
    args: &WatchArgs,
    scan_config: &Option<kxn_rules::ScanConfig>,
) -> Result<Vec<ResolvedTarget>> {
    let native_names = native_provider_names();

    // If --provider is given, always use single-target CLI mode
    // Otherwise, check for [[targets]] in config file (daemon mode)
    let provider = args.provider.clone();

    if provider.is_none() {
        if let Some(ref config) = scan_config {
            if !config.targets.is_empty() {
                return resolve_config_targets(config, args, &native_names);
            }
        }
    }

    let provider = provider
        .ok_or_else(|| anyhow::anyhow!("--provider required (or add [[targets]] to kxn.toml)"))?;

    if !native_names.contains(&provider.as_str()) {
        anyhow::bail!(
            "Watch mode only supports native providers: {}",
            native_names.join(", ")
        );
    }

    let provider_config: Value =
        serde_json::from_str(&args.provider_config_json).context("Invalid config JSON")?;

    let files = load_rules_cli(args, scan_config)?;
    if files.is_empty() {
        anyhow::bail!("No rules match the filter criteria.");
    }

    let rule_count = files.iter().map(|(_, rf)| rf.rules.len()).sum();

    let usage_interval = match &args.usage_interval {
        Some(v) => Some(parse_secs("--usage-interval", v)?),
        None => None,
    };
    Ok(vec![ResolvedTarget {
        name: provider.clone(),
        provider: provider.clone(),
        provider_config,
        files,
        rule_count,
        interval: args.interval,
        webhooks: args.webhook.clone(),
        channels: Default::default(),
        usage_interval,
        usage_flush: parse_secs("--usage-flush", &args.usage_flush)?,
        remediate: args.remediate,
    }])
}

/// Parse `[alerts]` into `(type, url)` pairs per severity, using the CLI URI forms.
fn alert_channels(routes: &kxn_rules::AlertRoutes) -> Result<[Vec<(String, String)>; 4]> {
    let parse = |uris: &[String]| -> Result<Vec<(String, String)>> {
        uris.iter().map(|u| crate::alerts::parse_alert_uri(u)).collect()
    };
    Ok([
        parse(&routes.info)?,
        parse(&routes.warning)?,
        parse(&routes.error)?,
        parse(&routes.fatal)?,
    ])
}

/// Resolve a `[[targets]]` entry to the provider that scans it and that
/// provider's config. Thin wrapper over `kxn_providers::resolve_target`, shared
/// with the MCP tools so both accept the same target forms.
fn target_provider_config(tc: &kxn_rules::TargetConfig) -> Result<(String, Value)> {
    resolve_target(tc.uri.as_deref(), tc.provider.as_deref(), tc.config_json())
        .map_err(|e| anyhow::anyhow!("{}", e))
}

fn resolve_config_targets(
    config: &kxn_rules::ScanConfig,
    args: &WatchArgs,
    native_names: &[&str],
) -> Result<Vec<ResolvedTarget>> {
    let base_dir = args
        .config_file
        .as_ref()
        .and_then(|p| p.parent())
        .unwrap_or(std::path::Path::new("."));

    let all_files = load_config_rule_files(config, args, base_dir)?;
    let total_rules: usize = all_files.iter().map(|(_, rf)| rf.rules.len()).sum();
    if total_rules == 0 {
        anyhow::bail!(
            "No rules loaded for watch mode. Pass -R <rules dir>, add [rules] sets to kxn.toml, \
             or run `kxn rules pull` to fill the default directory."
        );
    }

    let mut targets = Vec::new();

    for tc in &config.targets {
        let (provider, config_value) = match target_provider_config(tc) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("Warning: skipping target '{}' — {}", tc.name, e);
                continue;
            }
        };
        // Aliases (`gws`, `k8s`, `gitea`…) name the same provider.
        let provider = match kxn_providers::canonical_provider_name(&provider) {
            Some(p) if native_names.contains(&p) => p,
            _ => {
                eprintln!(
                    "Warning: skipping target '{}' — provider '{}' not supported in watch mode",
                    tc.name, provider
                );
                continue;
            }
        };

        // Filter rules for this target
        let files = if tc.rules.is_empty() {
            all_files.clone()
        } else {
            filter_rules_for_target(&all_files, &tc.rules)
        };

        let rule_count = files.iter().map(|(_, rf)| rf.rules.len()).sum();

        let webhooks = if tc.webhook.is_empty() {
            args.webhook.clone()
        } else {
            tc.webhook.clone()
        };

        let usage_interval = match tc.usage_interval.as_deref().or(args.usage_interval.as_deref()) {
            Some(v) => Some(parse_secs(&format!("target '{}' usage_interval", tc.name), v)?),
            None => None,
        };
        let usage_flush = parse_secs(
            &format!("target '{}' usage_flush", tc.name),
            tc.usage_flush.as_deref().unwrap_or(&args.usage_flush),
        )?;

        targets.push(ResolvedTarget {
            name: tc.name.clone(),
            provider: provider.to_string(),
            provider_config: config_value,
            files,
            rule_count,
            interval: tc.interval.unwrap_or(args.interval),
            webhooks,
            channels: alert_channels(&config.alerts)?,
            usage_interval,
            usage_flush,
            remediate: tc.remediate.unwrap_or(args.remediate),
        });
    }

    Ok(targets)
}

/// Rules for config-file targets. Precedence: `-R` flag, then the `[rules]`
/// sets in kxn.toml, then the default rules directory (./rules, then
/// ~/.cache/kxn/rules). The `[rules]` include/exclude/tags/min_level filters
/// apply in every case.
fn load_config_rule_files(
    config: &kxn_rules::ScanConfig,
    args: &WatchArgs,
    base_dir: &std::path::Path,
) -> Result<Vec<(String, RuleFile)>> {
    let has_rule_sets = !config.rules.mandatory.is_empty() || !config.rules.optional.is_empty();

    let mut files = if args.rules.is_some() || !has_rule_sets {
        let dir = args
            .rules
            .clone()
            .unwrap_or_else(|| super::monitor::find_rules_dir(&None));
        parse_directory(&dir).map_err(|e| {
            anyhow::anyhow!("failed to load rules from {}: {}", dir.display(), e)
        })?
    } else {
        resolve_rules(config, base_dir, &[], &[], false, false)
            .map_err(|e| anyhow::anyhow!("{}", e))?
            .files
    };

    let filter = RuleFilter {
        include: config.rules.include.clone(),
        exclude: config.rules.exclude.clone(),
        tags: config.rules.tags.clone(),
        min_level: config.rules.min_level,
        frameworks: config.rules.frameworks.clone(),
        ..Default::default()
    };
    if !filter.is_empty() {
        files = filter.apply(&files);
    }
    Ok(files)
}

fn filter_rules_for_target(
    all_files: &[(String, RuleFile)],
    rule_names: &[String],
) -> Vec<(String, RuleFile)> {
    all_files
        .iter()
        .filter(|(name, _)| {
            rule_names.iter().any(|pattern| {
                if pattern.contains('*') {
                    glob_match(pattern, name)
                } else {
                    name == pattern || name.contains(pattern)
                }
            })
        })
        .cloned()
        .collect()
}

fn glob_match(pattern: &str, name: &str) -> bool {
    use std::sync::{LazyLock, Mutex};
    use std::collections::HashMap;
    static CACHE: LazyLock<Mutex<HashMap<String, regex::Regex>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let re = cache.entry(pattern.to_string()).or_insert_with(|| {
        let regex_str = pattern.replace('.', "\\.").replace('*', ".*");
        regex::Regex::new(&format!("^{}$", regex_str)).unwrap_or_else(|_| {
            regex::Regex::new("^$").unwrap()
        })
    });
    re.is_match(name)
}

fn load_rules_cli(
    args: &WatchArgs,
    scan_config: &Option<kxn_rules::ScanConfig>,
) -> Result<Vec<(String, RuleFile)>> {
    let config_path = args.config_file.clone();

    let rules_dir = args
        .rules
        .clone()
        .unwrap_or_else(|| PathBuf::from("./rules"));

    // --rules flag always takes precedence over config file rules
    let (mut files, config_filter) = if args.rules.is_some() {
        let files = parse_directory(&rules_dir).map_err(|e| anyhow::anyhow!("{}", e))?;
        (files, None)
    } else if let Some(ref config) = scan_config {
        let base_dir = config_path
            .as_ref()
            .and_then(|p| p.parent())
            .unwrap_or(std::path::Path::new("."));
        let resolved = resolve_rules(config, base_dir, &[], &[], false, false)
            .map_err(|e| anyhow::anyhow!("{}", e))?;
        (resolved.files, Some(resolved.filter))
    } else {
        let files = parse_directory(&rules_dir).map_err(|e| anyhow::anyhow!("{}", e))?;
        (files, None)
    };

    if let Some(cf) = config_filter {
        if !cf.is_empty() {
            files = cf.apply(&files);
        }
    }

    let filter = RuleFilter {
        include: args.include.clone(),
        exclude: args.exclude.clone(),
        tags: args.tags.clone(),
        min_level: args.min_level,
        frameworks: args.frameworks.clone(),
        ..Default::default()
    };
    if !filter.is_empty() {
        files = filter.apply(&files);
    }

    Ok(files)
}

/// Per-target loop knobs that come straight from the CLI flags.
struct LoopOptions {
    output: String,
    verbose: bool,
    /// `--metrics-resources`: publish CPU/RAM gauges from gathered objects.
    resource_metrics: bool,
    /// A usage sampler owns this target's CPU/RAM gauges and usage rules.
    usage_sampler: bool,
}

/// Default kubelet cAdvisor housekeeping period: the freshest a
/// `/stats/summary` sample can be without retuning the kubelets.
const KUBELET_HOUSEKEEPING_SECS: u64 = 10;

async fn run_target_loop(
    target: ResolvedTarget,
    metrics: SharedMetrics,
    opts: LoopOptions,
    alert_interval_secs: u64,
    global_webhooks: Vec<String>,
    save_configs: Arc<Vec<kxn_rules::SaveConfig>>,
) -> Result<()> {
    let LoopOptions { output, verbose, resource_metrics, usage_sampler } = opts;
    let target_webhooks = if target.webhooks.is_empty() {
        global_webhooks.clone()
    } else {
        target.webhooks.clone()
    };
    let mut alerts = AlertState::new(alert_interval_secs, target_webhooks.clone());
    let client = alerts.client;
    let mut iteration = 0u64;
    let needed_types = needed_resource_types(&target.files);

    loop {
        iteration += 1;
        let cycle_start = std::time::Instant::now();
        let batch_id = uuid::Uuid::new_v4().to_string();
        let now_ts = chrono::Utc::now();

        let gathered = match gather_needed(&target.provider, &target.provider_config, &needed_types).await {
            Ok(data) => data,
            Err(e) => {
                let error_msg = format!("{}", e);
                eprintln!("[{}] {} gather error: {}", timestamp(), target.name, error_msg);

                // Send error webhook
                let error_payload = build_error_webhook_payload(
                    &target.name,
                    &target.provider,
                    "gather_error",
                    &error_msg,
                    iteration,
                );
                for url in &target_webhooks {
                    post_webhook(client, url, &error_payload).await;
                }

                tokio::time::sleep(next_cycle_delay(target.interval, cycle_start)).await;
                continue;
            }
        };

        let summary = run_scan(&target.name, &target.provider, &target.files, &gathered);

        // Update global metrics
        {
            let mut m = metrics.write().await;
            m.summaries.retain(|s| s.target != target.name);
            m.summaries.push(summary.clone());
            if resource_metrics && !usage_sampler {
                m.resource_samples
                    .insert(target.name.clone(), render_resource_samples(&target.name, &gathered));
            }
        }

        // Output
        match output.as_str() {
            "json" => {
                let out = serde_json::json!({
                    "iteration": iteration,
                    "timestamp": now_ts.to_rfc3339(),
                    "target": target.name,
                    "provider": target.provider,
                    "total": summary.total,
                    "passed": summary.passed,
                    "failed": summary.failed,
                    "not_evaluated": summary.not_evaluated,
                    "duration_ms": summary.duration_ms,
                    "violations": summary.violations,
                });
                println!("{}", serde_json::to_string(&out)?);
            }
            "prometheus" => {
                print_prometheus(&target.name, &target.provider, &summary);
            }
            _ => {
                let status = if summary.failed == 0 { "OK" } else { "FAIL" };
                eprintln!(
                    "[{}] {} #{} {} | {}/{} passed | {}ms",
                    timestamp(),
                    target.name,
                    iteration,
                    status,
                    summary.passed,
                    summary.total,
                    summary.duration_ms,
                );
                if verbose {
                    for v in &summary.violations {
                        eprintln!(
                            "  FAIL  {} [{}] {}",
                            v.rule, v.level_label, v.description
                        );
                        for msg in &v.messages {
                            eprintln!("        {}", msg);
                        }
                    }
                }
            }
        }

        // Save results + raw metrics to databases
        if !save_configs.is_empty() {
            let records = build_save_records(&summary, &batch_id, now_ts);
            let mut metrics = crate::save::flatten_gathered(
                &gathered,
                &target.name,
                &target.provider,
                now_ts,
            );
            metrics.extend(crate::save::scan_count_metrics(
                &target.name,
                &target.provider,
                summary.total,
                summary.passed,
                summary.failed,
                summary.not_evaluated,
                now_ts,
            ));
            if let Err(e) = crate::save::save_all(&save_configs, &records, &metrics)
                .await
                .and_then(|o| o.into_result())
            {
                let error_msg = format!("{}", e);
                eprintln!("[{}] {} save error: {}", timestamp(), target.name, kxn_rules::secrets::redact_urls(&error_msg.to_string()));
                let error_payload = build_error_webhook_payload(
                    &target.name,
                    &target.provider,
                    "save_error",
                    &error_msg,
                    iteration,
                );
                for url in &target_webhooks {
                    post_webhook(client, url, &error_payload).await;
                }
            }

            // Persist raw gathered objects on every cycle so dashboards see
            // every kind kxn discovers, not just those a rule fires against.
            let raw = crate::save::flatten_gathered_resources(
                &gathered,
                &target.name,
                &target.provider,
                &batch_id,
                now_ts,
            );
            if let Err(e) = crate::save::save_raw_resources(&save_configs, &raw).await {
                eprintln!(
                    "[{}] {} raw resource save error: {}",
                    timestamp(),
                    target.name,
                    e
                );
            }
        }

        process_violations(&mut alerts, &target, &summary.violations, iteration).await;

        tokio::time::sleep(next_cycle_delay(target.interval, cycle_start)).await;
    }
}

/// Time left until the next cycle, so that cycles *start* every `interval`.
///
/// Sleeping the full interval after a scan that itself took minutes stretched
/// a 300 s target to one sample every 7–10 min, which time-series panels then
/// drew as holes. A cycle that overruns its interval starts the next one at
/// once.
fn next_cycle_delay(interval_secs: u64, cycle_start: std::time::Instant) -> Duration {
    Duration::from_secs(interval_secs).saturating_sub(cycle_start.elapsed())
}

/// Fast CPU/RAM loop for one Kubernetes target (`--usage-interval`).
///
/// Every period: one usage snapshot (kubelet `/stats/summary` directly when
/// the period is below metrics-server's 15 s resolution), rules on
/// pod_resource / node_metrics / pod_efficiency, Prometheus gauges, and a
/// sample pushed into the accumulator. Every `usage_flush`: avg/max rollups
/// to the save backends, pod specs and allocatable refreshed.
async fn run_usage_sampler(
    target: ResolvedTarget,
    metrics: SharedMetrics,
    opts: LoopOptions,
    alert_interval_secs: u64,
    global_webhooks: Vec<String>,
    save_configs: Arc<Vec<kxn_rules::SaveConfig>>,
) -> Result<()> {
    let every = Duration::from_secs(target.usage_interval.unwrap_or(KUBELET_HOUSEKEEPING_SECS));
    let flush_every = Duration::from_secs(target.usage_flush.max(1));
    let force_kubelet = every.as_secs() < 15;
    let provider = KubernetesProvider::new(target.provider_config.clone())
        .map_err(|e| anyhow::anyhow!("{}: usage sampler: {}", target.name, e))?;
    let webhooks = if target.webhooks.is_empty() { global_webhooks } else { target.webhooks.clone() };
    let mut alerts = AlertState::new(alert_interval_secs, webhooks);
    let sampler_name = format!("{}/usage", target.name);

    let mut pods_cache: Vec<Value> = match provider.list_pods_raw().await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[{}] {} usage sampler: pod specs unavailable, retrying each tick: {}", timestamp(), target.name, e);
            Vec::new()
        }
    };
    let mut allocatable = provider.node_allocatable().await.unwrap_or_default();
    let mut acc = crate::save::usage::UsageAccumulator::default();
    let mut last_flush = Instant::now();
    let mut tick = 0u64;
    let mut consecutive_errors = 0u32;
    let mut snapshot_ms: Vec<u128> = Vec::new();

    loop {
        tick += 1;
        let started = Instant::now();
        let snapshot = provider.usage_snapshot(force_kubelet).await;
        snapshot_ms.push(started.elapsed().as_millis());
        // Pod specs feed pod_efficiency (requests/limits, owner): without
        // them the usage rules stay silent, so keep retrying until loaded.
        if pods_cache.is_empty() {
            if let Ok(p) = provider.list_pods_raw().await {
                pods_cache = p;
            }
        }
        match snapshot {
            Ok(snap) => {
                consecutive_errors = 0;
                if opts.verbose {
                    eprintln!(
                        "[{}] {} usage #{} | {} containers | {} nodes | {}ms",
                        timestamp(), target.name, tick, snap.containers.len(), snap.nodes.len(), started.elapsed().as_millis()
                    );
                }
                let eff_rows = build_pod_efficiency(&pods_cache, &snap.containers);
                let node_of: HashMap<(String, String), String> = eff_rows
                    .iter()
                    .filter_map(|r| {
                        Some((
                            (r.get("namespace")?.as_str()?.to_string(), r.get("pod")?.as_str()?.to_string()),
                            r.get("node")?.as_str()?.to_string(),
                        ))
                    })
                    .collect();
                for u in &snap.containers {
                    let node = u
                        .node
                        .as_deref()
                        .or_else(|| node_of.get(&(u.namespace.clone(), u.pod.clone())).map(String::as_str));
                    acc.push_container(&u.namespace, &u.pod, &u.container, node, u.cpu_millicores, u.memory_mib);
                }
                for n in &snap.nodes {
                    acc.push_node(&n.name, allocatable.get(&n.name).copied(), n.cpu_millicores, n.memory_mib);
                }
                let gathered = serde_json::json!({
                    "pod_resource": pod_resource_rows(&snap.containers),
                    "node_metrics": node_metrics_rows(&snap.nodes, &allocatable),
                    "pod_efficiency": eff_rows,
                });

                if !target.files.is_empty() {
                    let summary = run_scan(&sampler_name, &target.provider, &target.files, &gathered);
                    {
                        let mut m = metrics.write().await;
                        m.summaries.retain(|s| s.target != sampler_name);
                        m.summaries.push(summary.clone());
                    }
                    if opts.verbose && summary.failed > 0 {
                        for v in &summary.violations {
                            eprintln!("  USAGE FAIL  {} [{}] {}", v.rule, v.level_label, v.description);
                        }
                    }
                    process_violations(&mut alerts, &target, &summary.violations, tick).await;
                }
                if opts.resource_metrics {
                    let mut m = metrics.write().await;
                    m.resource_samples
                        .insert(target.name.clone(), render_resource_samples(&target.name, &gathered));
                }
            }
            Err(e) => {
                consecutive_errors += 1;
                if consecutive_errors == 1 || consecutive_errors.is_multiple_of(30) {
                    eprintln!("[{}] {} usage sample error ({}x): {}", timestamp(), target.name, consecutive_errors, e);
                }
            }
        }

        if last_flush.elapsed() >= flush_every {
            if !acc.is_empty() {
                let now = chrono::Utc::now();
                let (pods, nodes) = acc.drain(now);
                let samples = pods.iter().map(|p| p.samples).max().unwrap_or(0);
                if opts.output != "json" {
                    let avg_ms = if snapshot_ms.is_empty() { 0 } else { snapshot_ms.iter().sum::<u128>() / snapshot_ms.len() as u128 };
                    eprintln!(
                        "[{}] {} usage flush | {} containers | {} nodes | {} samples/container | every {}s | snapshot {}ms avg",
                        timestamp(), target.name, pods.len(), nodes.len(), samples, every.as_secs(), avg_ms
                    );
                }
                snapshot_ms.clear();
                if !save_configs.is_empty() {
                    let t0 = Instant::now();
                    match crate::save::usage::save_usage(&save_configs, &pods, &nodes, &target.name, &target.provider, now).await {
                        Ok(()) => {
                            if opts.verbose {
                                eprintln!("[{}] {} usage save | {} rows | {}ms", timestamp(), target.name, pods.len() + nodes.len(), t0.elapsed().as_millis());
                            }
                        }
                        Err(e) => eprintln!("[{}] {} usage save error: {}", timestamp(), target.name, kxn_rules::secrets::redact_urls(&format!("{:#}", e))),
                    }
                }
            }
            match provider.list_pods_raw().await {
                Ok(p) => pods_cache = p,
                Err(e) => eprintln!("[{}] {} pod spec refresh failed: {}", timestamp(), target.name, e),
            }
            if let Ok(a) = provider.node_allocatable().await {
                allocatable = a;
            }
            last_flush = Instant::now();
        }

        tokio::time::sleep(every.saturating_sub(started.elapsed())).await;
    }
}

/// Alert dedup + remediation bookkeeping for one target loop.
struct AlertState {
    alert_cache: HashMap<String, AlertEntry>,
    skipped_remediations: std::collections::HashSet<String>,
    dedup: Duration,
    client: &'static reqwest::Client,
    webhooks: Vec<String>,
}

impl AlertState {
    fn new(dedup_secs: u64, webhooks: Vec<String>) -> Self {
        Self {
            alert_cache: HashMap::new(),
            skipped_remediations: std::collections::HashSet::new(),
            dedup: Duration::from_secs(dedup_secs),
            client: crate::alerts::shared_client(),
            webhooks,
        }
    }
}

/// Open the scanned target so its remediations run *on it*. Built on first use
/// and reused for the rest of the batch (provider constructors are lazy — no
/// connection is made until a command is sent). A failure here skips the
/// remediation: there is deliberately no local fallback, since a rule's
/// `sed -i /etc/... && systemctl reload ...` fix would otherwise rewrite the
/// configuration of the host running kxn.
fn open_target(
    cached: &mut Option<Arc<dyn Provider>>,
    provider_name: &str,
    provider_config: &Value,
) -> Result<Arc<dyn Provider>> {
    if let Some(p) = cached {
        return Ok(p.clone());
    }
    let p: Arc<dyn Provider> = create_native_provider(provider_name, provider_config.clone())
        .map_err(|e| anyhow::anyhow!("{}", e))?
        .into();
    *cached = Some(p.clone());
    Ok(p)
}

/// Send webhooks (deduplicated per rule × resource), run allowed remediations
/// and forget alerts whose violation cleared. Shared by the scan loop and the
/// usage sampler.
async fn process_violations(
    state: &mut AlertState,
    target: &ResolvedTarget,
    violations: &[Violation],
    iteration: u64,
) {
    let target_name = target.name.as_str();
    let target_provider = target.provider.as_str();
    let target_provider_config = &target.provider_config;

    // Send rich webhook alerts (global + per-rule)
    let now = Instant::now();
    // Handle on the scanned target, opened on first use: a `shell` remediation
    // is a fix for that target and must run there, not on this host.
    let mut target_handle: Option<Arc<dyn Provider>> = None;
    // A rule's fix is applied once per cycle, not once per violating resource:
    // one `/etc/passwd` scan can report the same rule on 130 users, and
    // re-running `systemctl restart sshd` 130 times fixes nothing extra.
    let mut remediated_rules: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for v in violations {
        let cache_key = format!(
            "{}:{}:{}",
            target_name,
            v.rule,
            resource_fingerprint(&v.object_content)
        );
        let should_alert = match state.alert_cache.get(&cache_key) {
            Some(entry) => now.duration_since(entry.last_alerted) >= state.dedup,
            None => true,
        };

        if should_alert {
            let payload = build_webhook_payload(v, iteration);

            // Send to target-level webhooks
            for url in &state.webhooks {
                let body = wrap_for_webhook(url, &payload, v);
                post_webhook(state.client, url, &body).await;
            }
            // Send to per-rule webhooks
            for url in &v.rule_webhooks {
                let body = wrap_for_webhook(url, &payload, v);
                post_webhook(state.client, url, &body).await;
            }

            // Typed channels for this severity (`[alerts]`).
            let channels = &target.channels[(v.level as usize).min(3)];
            if !channels.is_empty() {
                crate::alerts::send_alerts(channels, std::slice::from_ref(v), target_name).await;
            }

            if !state.webhooks.is_empty() || !v.rule_webhooks.is_empty() || !channels.is_empty() {
                state.alert_cache.insert(cache_key.clone(), AlertEntry { last_alerted: now });
            }

            // Execute remediation actions (if any defined on the rule),
            // but never a pack written for another provider: object names
            // overlap across providers (`services`, `users`, …) and a
            // linux-cis shell fix must not fire on a Kubernetes target.
            if !v.remediation_actions.is_empty() && !remediation_allowed(v, target_provider) {
                if state.skipped_remediations.insert(v.rule.clone()) {
                    eprintln!(
                        "[{}] {} remediation skipped for {}: rule pack targets provider '{}', target is '{}'",
                        timestamp(), target_name, v.rule,
                        v.rule_provider.as_deref().filter(|p| !p.is_empty())
                            .unwrap_or("(none declared)"),
                        target_provider
                    );
                }
            } else if !v.remediation_actions.is_empty() && !target.remediate {
                // Opt-in: a fix rewrites the target, so the daemon reports what
                // it could do and leaves the decision to the operator.
                if state.skipped_remediations.insert(v.rule.clone()) {
                    eprintln!(
                        "[{}] {} remediation available for {} ({} action(s)) — not applied; \
                         run with --remediate or set remediate = true on the target",
                        timestamp(), target_name, v.rule, v.remediation_actions.len()
                    );
                }
            } else if !v.remediation_actions.is_empty()
                && !remediated_rules.insert(v.rule.as_str())
            {
                // Already applied for this rule in this cycle.
            } else if !v.remediation_actions.is_empty() {
                match open_target(&mut target_handle, target_provider, target_provider_config) {
                    Ok(provider) => {
                        let ctx = crate::remediation::RemediationContext {
                            rule_name: v.rule.clone(),
                            rule_description: v.description.clone(),
                            level: v.level,
                            target: v.target.clone(),
                            provider: v.provider.clone(),
                            object_type: v.object_type.clone(),
                            object_content: v.object_content.clone(),
                            messages: v.messages.clone(),
                        };
                        let count = crate::remediation::execute_remediations(
                            &v.remediation_actions,
                            &ctx,
                            provider,
                        ).await;
                        if count > 0 {
                            eprintln!(
                                "[{}] {} remediation: {}/{} actions executed for {}",
                                timestamp(), target_name, count, v.remediation_actions.len(), v.rule
                            );
                        }
                    }
                    Err(e) => {
                        if state.skipped_remediations.insert(v.rule.clone()) {
                            eprintln!(
                                "[{}] {} remediation skipped for {}: cannot open target '{}': {}",
                                timestamp(), target_name, v.rule, target_provider, e
                            );
                        }
                    }
                }
            }
        }
    }

    // Clean resolved alerts
    let active: std::collections::HashSet<String> = violations
        .iter()
        .map(|v| {
            format!(
                "{}:{}:{}",
                target_name,
                v.rule,
                resource_fingerprint(&v.object_content)
            )
        })
        .collect();
    state.alert_cache.retain(|k, _| active.contains(k));
}

fn build_save_records(
    summary: &ScanSummary,
    batch_id: &str,
    timestamp: chrono::DateTime<chrono::Utc>,
) -> Vec<crate::save::ScanRecord> {
    // [save.tags] are per [[save]] block: save_all adds each block's own tags.
    // Merging them here sent every block's tags to every backend.
    let tags = std::collections::HashMap::new();

    summary
        .violations
        .iter()
        .map(|v| crate::save::ScanRecord {
            target: v.target.clone(),
            provider: v.provider.clone(),
            rule_name: v.rule.clone(),
            rule_description: v.description.clone(),
            level: v.level,
            level_label: v.level_label.clone(),
            object_type: v.object_type.clone(),
            object_content: v.object_content.clone(),
            error: true,
            messages: v.messages.clone(),
            conditions: v.conditions.clone(),
            compliance: v.compliance.clone(),
            batch_id: batch_id.to_string(),
            timestamp,
            tags: tags.clone(),
        })
        .collect()
}

/// Wrap payload for specific webhook providers (Discord, Slack, etc.)
fn wrap_for_webhook(url: &str, _raw_payload: &Value, v: &Violation) -> Value {
    if url.contains("discord.com/api/webhooks") {
        // Rich embed: each context piece (target, object type, namespace,
        // node, conditions, …) gets its own field so operators can scan the
        // alert at a glance. Drops the awkward "Pod: unknown" line for
        // cluster-scope violations where no resource identity exists.
        let (color, level_emoji) = match v.level {
            3 => (15158332u32, "🔴"), // red — fatal
            2 => (15105570u32, "🟠"), // dark orange — error
            1 => (15844367u32, "🟡"), // gold — warning
            _ => (3447003u32, "🔵"),  // blue — info
        };

        // Resource identity: K8s metadata.* first, flat fields next.
        // Rust probes (disk_usage, pod_resource, tls_certs…) emit flat objects
        // such as { kind, fs_kind, node, namespace, pod, pvc_name, used_pct, … }
        // — surface those identity hints so operators can locate the offender
        // without opening the dashboard.
        let resource_name = v
            .object_content
            .pointer("/metadata/name")
            .and_then(|n| n.as_str())
            .or_else(|| v.object_content.get("name").and_then(|n| n.as_str()))
            .or_else(|| v.object_content.get("pvc_name").and_then(|n| n.as_str()))
            .or_else(|| v.object_content.get("pod").and_then(|n| n.as_str()))
            .or_else(|| v.object_content.get("pod_name").and_then(|n| n.as_str()));
        let namespace = v
            .object_content
            .pointer("/metadata/namespace")
            .and_then(|n| n.as_str())
            .or_else(|| v.object_content.get("namespace").and_then(|n| n.as_str()));
        let node_name = v
            .object_content
            .pointer("/spec/nodeName")
            .and_then(|n| n.as_str())
            .or_else(|| v.object_content.get("node").and_then(|n| n.as_str()))
            .or_else(|| v.object_content.get("nodeName").and_then(|n| n.as_str()));
        let pvc_name = v.object_content.get("pvc_name").and_then(|n| n.as_str());
        let pod_name = v
            .object_content
            .get("pod")
            .or_else(|| v.object_content.get("pod_name"))
            .and_then(|n| n.as_str());
        let container_name = v
            .object_content
            .get("container")
            .or_else(|| v.object_content.get("container_name"))
            .and_then(|n| n.as_str());
        let kind_field = v.object_content.get("kind").and_then(|n| n.as_str());
        let fs_kind = v.object_content.get("fs_kind").and_then(|n| n.as_str());

        let mut fields: Vec<Value> = Vec::new();
        fields.push(serde_json::json!({
            "name": "Target", "value": format!("`{}`", v.target), "inline": true,
        }));
        fields.push(serde_json::json!({
            "name": "Object type", "value": format!("`{}`", v.object_type), "inline": true,
        }));
        fields.push(serde_json::json!({
            "name": "Severity", "value": v.level_label.to_uppercase(), "inline": true,
        }));
        if let Some(name) = resource_name {
            let display = match namespace {
                Some(ns) => format!("`{}/{}`", ns, name),
                None => format!("`{}`", name),
            };
            fields.push(serde_json::json!({
                "name": "Resource", "value": display, "inline": true,
            }));
        }
        if let Some(node) = node_name {
            fields.push(serde_json::json!({
                "name": "Node", "value": format!("`{}`", node), "inline": true,
            }));
        }
        // Surface PVC explicitly when present even if Resource was filled
        // from a sibling field — disk_usage rows for PVCs carry both `pod`
        // and `pvc_name` and operators want to see which volume is full.
        if let Some(pvc) = pvc_name {
            let already_in_resource = resource_name == Some(pvc);
            if !already_in_resource {
                fields.push(serde_json::json!({
                    "name": "PVC", "value": format!("`{}`", pvc), "inline": true,
                }));
            }
        }
        if let Some(pod) = pod_name {
            let already_in_resource = resource_name == Some(pod);
            if !already_in_resource {
                fields.push(serde_json::json!({
                    "name": "Pod", "value": format!("`{}`", pod), "inline": true,
                }));
            }
        }
        if let Some(container) = container_name {
            fields.push(serde_json::json!({
                "name": "Container", "value": format!("`{}`", container), "inline": true,
            }));
        }
        // For probes that emit a `kind` discriminator (e.g. disk_usage:
        // node/pvc, fs_kind: root/image) include a Scope field so the
        // alert is unambiguous: "Scope: node/root" vs "Scope: pvc".
        if let Some(kind) = kind_field {
            let scope = match fs_kind {
                Some(fs) => format!("`{}/{}`", kind, fs),
                None => format!("`{}`", kind),
            };
            fields.push(serde_json::json!({
                "name": "Scope", "value": scope, "inline": true,
            }));
        }
        if !v.messages.is_empty() {
            // Each message is `property OP threshold but got value` —
            // exactly the diff between expected and observed.
            let body = v
                .messages
                .iter()
                .map(|m| format!("• {}", m))
                .collect::<Vec<_>>()
                .join("\n");
            fields.push(serde_json::json!({
                "name": "Conditions failed", "value": body, "inline": false,
            }));
        }
        if !v.compliance.is_empty() {
            let refs = v
                .compliance
                .iter()
                .map(|c| format!("{} {}", c.framework, c.control))
                .collect::<Vec<_>>()
                .join(", ");
            fields.push(serde_json::json!({
                "name": "Compliance", "value": refs, "inline": false,
            }));
        }

        serde_json::json!({
            "embeds": [{
                "title": format!("{} {}", level_emoji, v.rule),
                "description": v.description,
                "color": color,
                "fields": fields,
                "footer": { "text": format!("kxn watch · {}", v.provider) },
                "timestamp": chrono::Utc::now().to_rfc3339(),
            }]
        })
    } else if url.contains("hooks.slack.com") {
        // Slack expects {"text": "message"}
        let text = format!(
            "*[{}]* `{}` — {}\n{}",
            v.level_label.to_uppercase(),
            v.rule,
            v.description,
            v.messages.join("\n"),
        );
        serde_json::json!({ "text": text })
    } else {
        // Generic webhook: send raw JSON payload
        _raw_payload.clone()
    }
}

fn build_error_webhook_payload(
    target: &str,
    provider: &str,
    error_type: &str,
    message: &str,
    iteration: u64,
) -> Value {
    serde_json::json!({
        "event": "kxn_error",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "iteration": iteration,
        "error_type": error_type,
        "target": target,
        "provider": provider,
        "message": message,
        "severity": "critical",
    })
}

fn build_webhook_payload(v: &Violation, iteration: u64) -> Value {
    serde_json::json!({
        "event": "compliance_violation",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "iteration": iteration,

        // Rule context
        "rule": {
            "name": v.rule,
            "description": v.description,
            "level": v.level,
            "level_label": v.level_label,
            "object_type": v.object_type,
            "conditions": v.conditions,
        },

        // Compliance framework mappings
        "compliance": v.compliance.iter().map(|c| {
            let mut m = serde_json::json!({
                "framework": c.framework,
                "control": c.control,
            });
            if let Some(ref s) = c.section {
                m["section"] = Value::String(s.clone());
            }
            m
        }).collect::<Vec<_>>(),

        // What was checked
        "resource": {
            "provider": v.provider,
            "target": v.target,
            "object_type": v.object_type,
            "content": v.object_content,
        },

        // What failed
        "failure": {
            "messages": v.messages,
        },

        // Remediation hints
        "remediation": v.remediation_context,
    })
}

fn conditions_to_json(conditions: &[ConditionNode]) -> Value {
    serde_json::to_value(conditions).unwrap_or(Value::Null)
}

fn build_remediation(rule: &Rule, object_content: &Value) -> Value {
    let mut hints = Vec::new();

    for cond in &rule.conditions {
        match cond {
            ConditionNode::Leaf(leaf) => {
                let actual = object_content.get(&leaf.property);
                hints.push(serde_json::json!({
                    "property": leaf.property,
                    "expected_condition": format!("{:?}", leaf.condition),
                    "expected_value": leaf.value,
                    "actual_value": actual,
                }));
            }
            ConditionNode::Parent(parent) => {
                hints.push(serde_json::json!({
                    "type": "compound",
                    "operator": format!("{:?}", parent.operator),
                    "description": parent.description,
                }));
            }
        }
    }

    serde_json::json!({
        "action": format!("Fix {} on {}", rule.name, rule.object),
        "details": hints,
    })
}

async fn gather_all(provider: &str, config: &Value) -> Result<Value> {
    let p = create_native_provider(provider, config.clone())
        .map_err(|e| anyhow::anyhow!("{}", e))?;

    let gathered = p
        .gather_all()
        .await
        .map_err(|e| anyhow::anyhow!("{}", e))?;

    let mut output = serde_json::Map::new();
    for (rt, resources) in gathered {
        output.insert(rt, Value::Array(resources));
    }

    Ok(Value::Object(output))
}

/// The `object` values referenced by a target's loaded rules — e.g. for a
/// kubernetes target with only `cluster_stats`/`pod_restarts` rules, this is
/// just those 2 names out of the provider's 68 available resource types.
fn needed_resource_types(files: &[(String, RuleFile)]) -> std::collections::HashSet<String> {
    files
        .iter()
        .flat_map(|(_, rf)| rf.rules.iter().map(|r| r.object.clone()))
        .filter(|o| !o.is_empty())
        .collect()
}

/// Like `gather_all`, but for the watch loop: fetches only the resource
/// types the target's own rules actually reference instead of every type
/// the provider supports. A provider with dozens of resource types (e.g.
/// kubernetes: 68) would otherwise pull and hold the entire cluster's state
/// in memory every cycle even when the loaded rules only look at a couple
/// of them. Falls back to a full gather if no rule `object` could be
/// determined, so behavior never regresses to "gathers nothing".
async fn gather_needed(
    provider: &str,
    config: &Value,
    needed: &std::collections::HashSet<String>,
) -> Result<Value> {
    if needed.is_empty() {
        return gather_all(provider, config).await;
    }

    let p = create_native_provider(provider, config.clone())
        .map_err(|e| anyhow::anyhow!("{}", e))?;

    let all_types = p
        .resource_types()
        .await
        .map_err(|e| anyhow::anyhow!("{}", e))?;

    let mut output = serde_json::Map::new();
    for rt in all_types {
        if !needed.contains(&rt) {
            continue;
        }
        match p.gather(&rt).await {
            Ok(items) => {
                output.insert(rt, Value::Array(items));
            }
            Err(e) => {
                tracing::warn!(resource_type = %rt, error = %e, "Gather failed for resource type");
                output.insert(rt, Value::Array(vec![serde_json::json!({"error": e.to_string()})]));
            }
        }
    }

    Ok(Value::Object(output))
}

/// Evaluate every loaded pack against one gathered payload.
///
/// The loop itself lives in `kxn_rules::scan`; what remains here is turning its
/// events into the `ScanSummary` the daemon publishes to Prometheus, webhooks
/// and the save backends.
///
/// Passing `target_provider` is a behaviour change worth stating: until now the
/// daemon evaluated every pack against every target, so an `azure-cis` rule was
/// scored against a Kubernetes target and counted in its pass rate. Those rules
/// are now reported as not evaluated instead of silently inflating `passed`.
fn run_scan(
    target_name: &str,
    provider_name: &str,
    files: &[(String, RuleFile)],
    resources: &Value,
) -> ScanSummary {
    let start = Instant::now();
    let mut summary = ScanSummary {
        target: target_name.to_string(),
        provider: provider_name.to_string(),
        ..Default::default()
    };

    let resource_list = if resources.is_array() {
        resources.as_array().cloned().unwrap_or_default()
    } else {
        vec![resources.clone()]
    };

    // `Rule` carries no provider of its own: the pack's metadata declares it,
    // and consumers of the violation payload (remediation guard, webhooks) key
    // on it, so it is looked up by pack name.
    let pack_providers: HashMap<&str, Option<String>> = files
        .iter()
        .map(|(name, rf)| {
            (
                name.as_str(),
                rf.metadata.as_ref().and_then(|m| m.provider.clone()),
            )
        })
        .collect();

    let opts = kxn_rules::ScanOptions {
        target_provider: Some(provider_name),
        // The daemon gathers only the objects the rules ask for, so an object
        // absent from the payload cannot be told apart from one no collector
        // produces. `kxn rules validate` is the command that makes that call.
        known_objects: None,
    };

    let totals = kxn_rules::scan(files, &resource_list, &opts, |event| match event {
        kxn_rules::Event::Pass { .. } => {}
        kxn_rules::Event::Violation {
            pack,
            rule,
            resource,
            failures,
        } => {
            let level_idx = std::cmp::min(rule.level as usize, 3);
            summary.by_level[level_idx] += 1;
            summary.violations.push(Violation {
                rule: rule.name.clone(),
                description: rule.description.clone(),
                level: rule.level as u8,
                level_label: match rule.level as u8 {
                    0 => "info",
                    1 => "warning",
                    2 => "error",
                    _ => "fatal",
                }
                .to_string(),
                object_type: rule.object.clone(),
                object_content: resource.clone(),
                conditions: conditions_to_json(&rule.conditions),
                messages: failures.iter().filter_map(|f| f.message.clone()).collect(),
                provider: provider_name.to_string(),
                target: target_name.to_string(),
                remediation_context: build_remediation(rule, resource),
                rule_webhooks: rule.webhook.clone(),
                compliance: rule.compliance.clone(),
                remediation_actions: rule.remediation.clone(),
                rule_provider: pack_providers.get(pack).cloned().flatten(),
            });
        }
        kxn_rules::Event::NotEvaluated { rule, .. } => {
            summary.not_evaluated_rules.push(rule.name.clone());
        }
    });

    summary.total = totals.evaluated();
    summary.passed = totals.passed;
    summary.failed = totals.failed;
    summary.not_evaluated = totals.not_evaluated;
    summary.duration_ms = start.elapsed().as_millis();
    summary
}

fn print_prometheus(target: &str, provider: &str, summary: &ScanSummary) {
    let labels = format!("provider=\"{}\",target=\"{}\"", provider, target);
    println!("# HELP kxn_rules_total Total rules evaluated");
    println!("# TYPE kxn_rules_total gauge");
    println!("kxn_rules_total{{{}}} {}", labels, summary.total);
    println!("# HELP kxn_rules_passed Rules that passed");
    println!("# TYPE kxn_rules_passed gauge");
    println!("kxn_rules_passed{{{}}} {}", labels, summary.passed);
    println!("# HELP kxn_rules_failed Rules that failed");
    println!("# TYPE kxn_rules_failed gauge");
    println!("kxn_rules_failed{{{}}} {}", labels, summary.failed);
    println!("# HELP kxn_scan_duration_ms Scan duration in milliseconds");
    println!("# TYPE kxn_scan_duration_ms gauge");
    println!(
        "kxn_scan_duration_ms{{{}}} {}",
        labels, summary.duration_ms
    );
    println!("# HELP kxn_violations_by_level Violations by severity level");
    println!("# TYPE kxn_violations_by_level gauge");
    for (i, label) in ["info", "warning", "error", "fatal"].iter().enumerate() {
        println!(
            "kxn_violations_by_level{{{},level=\"{}\"}} {}",
            labels, label, summary.by_level[i]
        );
    }
}

/// Full Prometheus text exposition: scan summaries for every target, then
/// the resource gauges collected with `--metrics-resources`, one HELP/TYPE
/// header per metric family.
fn render_exposition(m: &GlobalMetrics) -> String {
    let mut body = String::new();
    body.push_str("# HELP kxn_rules_total Total rules evaluated\n# TYPE kxn_rules_total gauge\n");
    for s in &m.summaries {
        body.push_str(&format!("kxn_rules_total{{{}}} {}\n", scan_labels(s), s.total));
    }
    body.push_str("# HELP kxn_rules_passed Rules that passed\n# TYPE kxn_rules_passed gauge\n");
    for s in &m.summaries {
        body.push_str(&format!("kxn_rules_passed{{{}}} {}\n", scan_labels(s), s.passed));
    }
    body.push_str("# HELP kxn_rules_failed Rules that failed\n# TYPE kxn_rules_failed gauge\n");
    for s in &m.summaries {
        body.push_str(&format!("kxn_rules_failed{{{}}} {}\n", scan_labels(s), s.failed));
    }
    body.push_str("# HELP kxn_scan_duration_ms Scan duration in milliseconds\n# TYPE kxn_scan_duration_ms gauge\n");
    for s in &m.summaries {
        body.push_str(&format!("kxn_scan_duration_ms{{{}}} {}\n", scan_labels(s), s.duration_ms));
    }
    body.push_str("# HELP kxn_violations_by_level Violations by severity level\n# TYPE kxn_violations_by_level gauge\n");
    for s in &m.summaries {
        for (i, level) in ["info", "warning", "error", "fatal"].iter().enumerate() {
            body.push_str(&format!(
                "kxn_violations_by_level{{{},level=\"{}\"}} {}\n",
                scan_labels(s),
                level,
                s.by_level[i]
            ));
        }
    }

    // Resource gauges: group samples of every target under one header.
    let mut families: std::collections::BTreeMap<&'static str, Vec<&String>> =
        std::collections::BTreeMap::new();
    for per_target in m.resource_samples.values() {
        for (family, lines) in per_target {
            families.entry(family).or_default().extend(lines.iter());
        }
    }
    for (family, lines) in families {
        let help = RESOURCE_FAMILIES
            .iter()
            .find(|(name, _)| *name == family)
            .map(|(_, h)| *h)
            .unwrap_or("");
        body.push_str(&format!("# HELP {family} {help}\n# TYPE {family} gauge\n"));
        for line in lines {
            body.push_str(line);
            body.push('\n');
        }
    }
    body
}

fn scan_labels(s: &ScanSummary) -> String {
    format!(
        "provider=\"{}\",target=\"{}\"",
        prom_escape(&s.provider),
        prom_escape(&s.target)
    )
}

/// Metric families emitted by `--metrics-resources`, with their HELP text.
const RESOURCE_FAMILIES: &[(&str, &str)] = &[
    ("kxn_pod_cpu_millicores", "Container CPU usage in millicores"),
    ("kxn_pod_memory_mib", "Container working-set memory in MiB"),
    ("kxn_pod_cpu_request_millicores", "Container CPU request in millicores (only when set)"),
    ("kxn_pod_cpu_limit_millicores", "Container CPU limit in millicores (only when set)"),
    ("kxn_pod_memory_request_mib", "Container memory request in MiB (only when set)"),
    ("kxn_pod_memory_limit_mib", "Container memory limit in MiB (only when set)"),
    ("kxn_node_cpu_millicores", "Node CPU usage in millicores"),
    ("kxn_node_memory_mib", "Node working-set memory in MiB"),
    ("kxn_node_cpu_allocatable_millicores", "Node allocatable CPU in millicores"),
    ("kxn_node_memory_allocatable_mib", "Node allocatable memory in MiB"),
];

/// Escape a label value per the Prometheus text format.
fn prom_escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// Build the per-container and per-node gauge samples for one target from
/// its gathered objects. Prefers `pod_efficiency` (usage + requests/limits),
/// falls back to `pod_resource` (usage only); nodes come from `node_metrics`.
/// Non-Kubernetes targets simply produce no samples.
fn render_resource_samples(
    target: &str,
    gathered: &Value,
) -> std::collections::BTreeMap<&'static str, Vec<String>> {
    let mut out: std::collections::BTreeMap<&'static str, Vec<String>> =
        std::collections::BTreeMap::new();
    let rows = |key: &str| -> Vec<&Value> {
        gathered
            .get(key)
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter(|r| r.get("error").is_none()).collect())
            .unwrap_or_default()
    };
    let s = |row: &Value, key: &str| -> String {
        prom_escape(row.get(key).and_then(|v| v.as_str()).unwrap_or(""))
    };
    let f = |row: &Value, key: &str| -> Option<f64> { row.get(key).and_then(|v| v.as_f64()) };
    let tgt = prom_escape(target);

    let mut containers = rows("pod_efficiency");
    let (usage_cpu_key, usage_mem_key) = if containers.is_empty() {
        containers = rows("pod_resource");
        ("cpu_millicores", "memory_mib")
    } else {
        ("cpu_usage_millicores", "memory_usage_mib")
    };
    for row in containers {
        let labels = format!(
            "target=\"{}\",namespace=\"{}\",pod=\"{}\",container=\"{}\",node=\"{}\",workload_kind=\"{}\",workload=\"{}\"",
            tgt,
            s(row, "namespace"),
            s(row, "pod"),
            s(row, "container"),
            s(row, "node"),
            s(row, "owner_kind"),
            s(row, "owner_name"),
        );
        let pairs: [(&'static str, &str); 6] = [
            ("kxn_pod_cpu_millicores", usage_cpu_key),
            ("kxn_pod_memory_mib", usage_mem_key),
            ("kxn_pod_cpu_request_millicores", "cpu_request_millicores"),
            ("kxn_pod_cpu_limit_millicores", "cpu_limit_millicores"),
            ("kxn_pod_memory_request_mib", "memory_request_mib"),
            ("kxn_pod_memory_limit_mib", "memory_limit_mib"),
        ];
        for (family, key) in pairs {
            if let Some(v) = f(row, key) {
                out.entry(family).or_default().push(format!("{family}{{{labels}}} {v}"));
            }
        }
    }

    for row in rows("node_metrics") {
        let labels = format!("target=\"{}\",node=\"{}\"", tgt, s(row, "name"));
        let pairs: [(&'static str, &str); 4] = [
            ("kxn_node_cpu_millicores", "cpu_millicores"),
            ("kxn_node_memory_mib", "memory_mib"),
            ("kxn_node_cpu_allocatable_millicores", "allocatable_cpu_millicores"),
            ("kxn_node_memory_allocatable_mib", "allocatable_memory_mib"),
        ];
        for (family, key) in pairs {
            if let Some(v) = f(row, key) {
                out.entry(family).or_default().push(format!("{family}{{{labels}}} {v}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod usage_sampler_tests {
    use super::*;

    #[test]
    fn splits_rules_by_object_and_keeps_metadata() {
        let toml = "[metadata]\nprovider = \"kubernetes\"\n\
            [[rules]]\nname = \"a\"\ndescription = \"d\"\nlevel = 1\nobject = \"pod_efficiency\"\n\
            [[rules.conditions]]\nproperty = \"x\"\ncondition = \"EQUAL\"\nvalue = 1\n\
            [[rules]]\nname = \"b\"\ndescription = \"d\"\nlevel = 1\nobject = \"pods\"\n\
            [[rules.conditions]]\nproperty = \"x\"\ncondition = \"EQUAL\"\nvalue = 1\n\
            [[rules]]\nname = \"c\"\ndescription = \"d\"\nlevel = 1\nobject = \"node_metrics\"\n\
            [[rules.conditions]]\nproperty = \"x\"\ncondition = \"EQUAL\"\nvalue = 1\n";
        let files = vec![("k".to_string(), kxn_rules::parse_string(toml).unwrap())];
        let (usage, other) = split_usage_rules(&files);
        assert_eq!(usage[0].1.rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["a", "c"]);
        assert_eq!(other[0].1.rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["b"]);
        assert_eq!(usage[0].1.metadata.as_ref().and_then(|m| m.provider.as_deref()), Some("kubernetes"));
        let (u2, o2) = split_usage_rules(&other);
        assert!(u2.is_empty() && o2.len() == 1);
    }

    #[test]
    fn durations_are_validated() {
        assert_eq!(parse_secs("x", "10s").unwrap(), 10);
        assert_eq!(parse_secs("x", "2m").unwrap(), 120);
        assert!(parse_secs("x", "0").is_err());
        assert!(parse_secs("x", "abc").is_err());
    }
}

#[cfg(test)]
mod remediation_guard_tests {
    use super::*;
    use serde_json::json;

    fn files(provider: Option<&str>) -> Vec<(String, RuleFile)> {
        let meta = provider.map(|p| format!("[metadata]\nprovider = \"{p}\"\n")).unwrap_or_default();
        let toml = format!(
            "{meta}[[rules]]\nname = \"svc-up\"\ndescription = \"d\"\nlevel = 2\nobject = \"services\"\n\
             [[rules.remediation]]\ntype = \"shell\"\ncommand = \"systemctl restart x\"\n\
             [[rules.conditions]]\nproperty = \"active\"\ncondition = \"EQUAL\"\nvalue = true\n"
        );
        vec![("t".into(), kxn_rules::parse_string(&toml).expect("toml"))]
    }

    #[test]
    fn violation_carries_rule_pack_provider() {
        let gathered = json!({"services": [{"name": "kube-dns", "active": false}]});
        let summary = run_scan("k8s", "kubernetes", &files(Some("kubernetes")), &gathered);
        assert_eq!(summary.violations.len(), 1);
        let v = &summary.violations[0];
        assert_eq!(v.rule_provider.as_deref(), Some("kubernetes"));
        assert!(!v.remediation_actions.is_empty());
        assert!(remediation_allowed(v, "kubernetes"));
        assert!(!remediation_allowed(v, "linux"));
    }

    /// A pack that declares nothing used to be trusted everywhere, which made
    /// the guard opt-out: omitting `[metadata] provider` was enough to have a
    /// pack's fixes run against any target. Every shipped pack with
    /// remediations declares its provider, so requiring it closes the bypass
    /// without costing anything.
    #[test]
    fn a_pack_declaring_no_provider_remediates_nothing() {
        let gathered = json!({"services": [{"name": "kube-dns", "active": false}]});
        let summary = run_scan("k8s", "kubernetes", &files(None), &gathered);
        assert_eq!(summary.violations.len(), 1);
        assert!(!remediation_allowed(&summary.violations[0], "kubernetes"));
    }

    /// The guard is now a second line of defence for the daemon: a pack aimed
    /// at another provider no longer produces a violation at all, and the rules
    /// it skipped are reported instead of being counted as passes.
    #[test]
    fn a_pack_for_another_provider_is_not_evaluated() {
        let gathered = json!({"services": [{"name": "kube-dns", "active": false}]});
        let summary = run_scan("k8s", "kubernetes", &files(Some("linux")), &gathered);
        assert!(summary.violations.is_empty());
        assert_eq!(summary.total, 0);
        assert_eq!(summary.passed, 0);
        assert_eq!(summary.not_evaluated, 1);
    }
}

#[cfg(test)]
mod resource_metrics_tests {
    use super::*;
    use serde_json::json;

    fn gathered() -> Value {
        json!({
            "pod_efficiency": [
                {"namespace": "app", "pod": "web-1", "container": "web", "node": "n1",
                 "owner_kind": "Deployment", "owner_name": "web",
                 "cpu_usage_millicores": 12.5, "memory_usage_mib": 200.0,
                 "cpu_request_millicores": 100.0, "memory_limit_mib": 512.0},
                {"error": "boom"}
            ],
            "node_metrics": [
                {"name": "n1", "cpu_millicores": 300.0, "memory_mib": 2048.0,
                 "allocatable_cpu_millicores": 4000.0, "allocatable_memory_mib": 8000.0}
            ]
        })
    }

    #[test]
    fn samples_from_pod_efficiency_and_nodes() {
        let out = render_resource_samples("k8s", &gathered());
        let cpu = &out["kxn_pod_cpu_millicores"];
        assert_eq!(cpu.len(), 1, "error rows are skipped");
        assert_eq!(
            cpu[0],
            "kxn_pod_cpu_millicores{target=\"k8s\",namespace=\"app\",pod=\"web-1\",container=\"web\",node=\"n1\",workload_kind=\"Deployment\",workload=\"web\"} 12.5"
        );
        assert!(out.contains_key("kxn_pod_cpu_request_millicores"));
        assert!(!out.contains_key("kxn_pod_cpu_limit_millicores"), "unset limit → no series");
        assert_eq!(out["kxn_node_memory_allocatable_mib"][0], "kxn_node_memory_allocatable_mib{target=\"k8s\",node=\"n1\"} 8000");
    }

    #[test]
    fn falls_back_to_pod_resource() {
        let g = json!({"pod_resource": [{"namespace": "a", "pod": "p", "container": "c", "cpu_millicores": 1.0, "memory_mib": 2.0}]});
        let out = render_resource_samples("t", &g);
        assert_eq!(out["kxn_pod_memory_mib"][0], "kxn_pod_memory_mib{target=\"t\",namespace=\"a\",pod=\"p\",container=\"c\",node=\"\",workload_kind=\"\",workload=\"\"} 2");
        assert!(render_resource_samples("t", &json!({"system_stats": []})).is_empty());
    }

    #[test]
    fn exposition_has_one_header_per_family_across_targets() {
        let mut m = GlobalMetrics::default();
        m.resource_samples.insert("a".into(), render_resource_samples("a", &gathered()));
        m.resource_samples.insert("b".into(), render_resource_samples("b", &gathered()));
        let body = render_exposition(&m);
        assert_eq!(body.matches("# TYPE kxn_pod_cpu_millicores gauge").count(), 1);
        assert_eq!(body.matches("kxn_pod_cpu_millicores{").count(), 2);
        assert!(body.starts_with("# HELP kxn_rules_total"));
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(prom_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}

/// Serve the Prometheus exposition.
///
/// The previous version answered every connection with the body, whatever the
/// request line said and whoever was asking: it never read the request at all.
/// It now reads the head, serves only `GET /metrics`, and — when a token is
/// configured — requires it.
async fn serve_metrics(
    addr: String,
    metrics: SharedMetrics,
    token: Option<String>,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(&addr).await?;

    loop {
        let (mut socket, _) = listener.accept().await?;
        let metrics = metrics.clone();
        let token = token.clone();

        // One slow client must not stop the others, and must not stop the
        // scan loop either.
        tokio::spawn(async move {
            let mut head = [0u8; 2048];
            let read = match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                socket.read(&mut head),
            )
            .await
            {
                Ok(Ok(n)) if n > 0 => n,
                _ => return,
            };
            let request = String::from_utf8_lossy(&head[..read]);

            let authorized = match &token {
                None => true,
                Some(expected) => request.lines().any(|l| {
                    l.strip_prefix("Authorization: Bearer ")
                        .or_else(|| l.strip_prefix("authorization: Bearer "))
                        .is_some_and(|got| got.trim() == expected)
                }),
            };
            if !authorized {
                let _ = socket
                    .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return;
            }

            let first = request.lines().next().unwrap_or("");
            if !first.starts_with("GET /metrics") {
                let _ = socket
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return;
            }

            let body = {
                let m = metrics.read().await;
                render_exposition(&m)
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        });
    }
}

fn timestamp() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

// --- Public API for monitor command ---


pub fn run_scan_pub(
    target_name: &str,
    provider_name: &str,
    files: &[(String, RuleFile)],
    resources: &Value,
) -> ScanSummary {
    let summary = run_scan(target_name, provider_name, files, resources);
    crate::telemetry::record_results(summary.total, summary.failed);
    summary
}

pub fn build_generic_alert_payload(violations: &[Violation], target_uri: &str) -> Value {
    serde_json::json!({
        "event": "kxn_violation",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "target": target_uri,
        "violation_count": violations.len(),
        "violations": violations.iter().map(|v| {
            serde_json::json!({
                "rule": v.rule,
                "description": v.description,
                "level": v.level,
                "level_label": v.level_label,
                "messages": v.messages,
                "compliance": v.compliance.iter().map(|c| {
                    let mut m = serde_json::json!({
                        "framework": c.framework,
                        "control": c.control,
                    });
                    if let Some(ref s) = c.section {
                        m["section"] = Value::String(s.clone());
                    }
                    m
                }).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cycles_start_every_interval_whatever_the_scan_took() {
        let started = std::time::Instant::now() - Duration::from_secs(120);
        let left = next_cycle_delay(300, started);
        assert!(left <= Duration::from_secs(180) && left > Duration::from_secs(170));
        // An overrun starts the next cycle immediately.
        let started = std::time::Instant::now() - Duration::from_secs(400);
        assert_eq!(next_cycle_delay(300, started), Duration::ZERO);
    }

    #[test]
    fn alert_channels_index_by_severity() {
        let routes = kxn_rules::AlertRoutes {
            fatal: vec!["slack://hooks.slack.com/services/T/B/x".into()],
            ..Default::default()
        };
        let channels = alert_channels(&routes).unwrap();
        assert!(channels[0].is_empty() && channels[1].is_empty() && channels[2].is_empty());
        assert_eq!(channels[3].len(), 1);
        assert_eq!(channels[3][0].0, "slack");
    }

    #[test]
    fn alert_channels_rejects_unknown_scheme() {
        let routes = kxn_rules::AlertRoutes {
            error: vec!["nope://x".into()],
            ..Default::default()
        };
        assert!(alert_channels(&routes).is_err());
    }

    /// Regression test: two distinct resources violating the same rule
    /// must get distinct dedup keys, or the second's alert would be
    /// silently dropped as a false-positive dedup hit (see doc comment
    /// on `resource_fingerprint`).
    #[test]
    fn resource_fingerprint_distinguishes_different_resources() {
        let pod_a = json!({"namespace": "default", "pod": "app-1", "restart_count": 25});
        let pod_b = json!({"namespace": "default", "pod": "app-2", "restart_count": 30});
        assert_ne!(
            resource_fingerprint(&pod_a),
            resource_fingerprint(&pod_b)
        );
    }

    #[test]
    fn resource_fingerprint_stable_for_identical_content() {
        let a = json!({"namespace": "default", "pod": "app-1", "restart_count": 25});
        let b = json!({"namespace": "default", "pod": "app-1", "restart_count": 25});
        assert_eq!(resource_fingerprint(&a), resource_fingerprint(&b));
    }

    /// Regression: an aggregate such as cluster_stats has no name, and its
    /// counters move on every scan. The same violation must keep one key,
    /// otherwise the alert is re-sent whenever an unrelated count changes.
    #[test]
    fn resource_fingerprint_ignores_counters_of_an_aggregate() {
        let before = json!({"pods_total": 120, "pods_running": 118, "total_restarts": 459});
        let after = json!({"pods_total": 121, "pods_running": 119, "total_restarts": 460});
        assert_eq!(resource_fingerprint(&before), resource_fingerprint(&after));
    }

    /// An aggregate and a named resource must never share a key.
    #[test]
    fn resource_fingerprint_separates_aggregate_from_named_resource() {
        let aggregate = json!({"pods_total": 120});
        let named = json!({"name": "node-1", "pods_total": 120});
        assert_ne!(resource_fingerprint(&aggregate), resource_fingerprint(&named));
    }

    #[test]
    fn resource_fingerprint_keeps_named_resources_with_changing_fields_apart() {
        let node_a = json!({"name": "node-1", "cpu_pct": 10});
        let node_b = json!({"name": "node-2", "cpu_pct": 10});
        assert_ne!(resource_fingerprint(&node_a), resource_fingerprint(&node_b));
    }

    /// A target whose rules only reference 2 object types (out of a
    /// provider that may support dozens) must only request those 2 —
    /// this is what keeps `gather_needed` from pulling the whole
    /// provider's resource set into memory every scan.
    #[test]
    fn needed_resource_types_matches_only_referenced_objects() {
        let toml_src = r#"
            [[rules]]
            name = "r1"
            level = 1
            object = "cluster_stats"
            conditions = [{ property = "total_restarts", condition = "INF", value = 100 }]

            [[rules]]
            name = "r2"
            level = 3
            object = "pod_restarts"
            conditions = [{ property = "restart_count", condition = "SUP", value = 20 }]

            [[rules]]
            name = "r3 (dup object)"
            level = 1
            object = "cluster_stats"
            conditions = [{ property = "warning_events", condition = "INF", value = 50 }]
        "#;
        let rule_file: RuleFile = toml::from_str(toml_src).unwrap();
        let files = vec![("cluster-health.toml".to_string(), rule_file)];

        let needed = needed_resource_types(&files);

        assert_eq!(needed.len(), 2);
        assert!(needed.contains("cluster_stats"));
        assert!(needed.contains("pod_restarts"));
        // The other 66 kubernetes resource types (deployments, secrets,
        // Istio/ArgoCD CRDs, etc.) are correctly absent.
        assert!(!needed.contains("deployments"));
    }

}

#[cfg(test)]
mod target_config_tests {
    use super::*;

    fn target(toml_src: &str) -> kxn_rules::TargetConfig {
        toml::from_str(toml_src).expect("valid target")
    }

    /// The form shipped in kxn.toml.example and docs/configuration.md: a URI
    /// and nothing else. It used to be skipped outright with "no provider
    /// specified", so the documented daemon config scanned nothing.
    #[test]
    fn uri_alone_resolves_provider_and_config() {
        let tc = target(
            "name = \"db\"\nuri = \"postgresql://kxn:s3cret@db.internal:5433/app\"\n",
        );
        let (provider, config) = target_provider_config(&tc).unwrap();
        assert_eq!(provider, "postgresql");
        assert_eq!(config["PG_HOST"], "db.internal");
        assert_eq!(config["PG_PORT"], "5433");
        assert_eq!(config["PG_USER"], "kxn");
    }

    #[test]
    fn explicit_provider_and_config_still_work() {
        let tc = target(
            "name = \"cve\"\nprovider = \"cve\"\n[config]\nKEYWORDS = \"openssh\"\n",
        );
        let (provider, config) = target_provider_config(&tc).unwrap();
        assert_eq!(provider, "cve");
        assert_eq!(config["KEYWORDS"], "openssh");
    }

    #[test]
    fn target_config_overlays_the_uri() {
        let tc = target(
            "name = \"k8s\"\nuri = \"kubernetes://in-cluster?namespace=kube-system\"\n\
             [config]\nK8S_NAMESPACE = \"prod\"\nK8S_INSECURE = \"true\"\n",
        );
        let (provider, config) = target_provider_config(&tc).unwrap();
        assert_eq!(provider, "kubernetes");
        assert_eq!(config["K8S_NAMESPACE"], "prod", "[targets.config] wins over the URI");
        assert_eq!(config["K8S_INSECURE"], "true");
    }

    #[test]
    fn neither_uri_nor_provider_is_an_error() {
        let tc = target("name = \"orphan\"\n");
        assert!(target_provider_config(&tc).is_err());
    }

    #[test]
    fn an_unparsable_uri_is_an_error_not_a_silent_skip() {
        let tc = target("name = \"weird\"\nuri = \"ftp://files.internal\"\n");
        let err = target_provider_config(&tc).unwrap_err().to_string();
        assert!(err.contains("scheme"), "got: {err}");
    }
}
