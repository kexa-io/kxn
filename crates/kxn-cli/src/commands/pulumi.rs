//! `kxn pulumi://<project>`: a Pulumi program, scanned before deployment.
//!
//! The program is previewed (or its preview / stack export read), its
//! resources mapped onto the objects of the AWS, Azure, GCP and Kubernetes
//! rule packs (`kxn_providers::pulumi`), and each cloud's payload scanned with
//! that cloud's packs. The findings are the usual kxn violations, with the
//! Pulumi URN, logical name and source position in `_pulumi`; rules that
//! depend on a value only known after deployment are listed apart.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use kxn_providers::pulumi::{self, Inventory, MapOptions, Program};
use kxn_rules::{RuleFile, RuleFilter};

use super::monitor::{auto_select_rules, find_rules_dir, QuickScanArgs};
use super::watch::ScanSummary;
use crate::table::{BOLD, DIM, RESET};

/// A rule left without a verdict because a value is unknown before deployment.
struct Undecided {
    rule: String,
    object: String,
    property: String,
    name: String,
    urn: String,
}

fn pulumi_meta<'a>(resource: &'a Value, key: &str) -> &'a str {
    resource.pointer(&format!("/_pulumi/{key}")).and_then(|v| v.as_str()).unwrap_or("")
}

fn merge(into: &mut ScanSummary, s: ScanSummary) {
    into.total += s.total;
    into.passed += s.passed;
    into.failed += s.failed;
    for (total, n) in into.by_level.iter_mut().zip(s.by_level) {
        *total += n;
    }
    into.not_evaluated += s.not_evaluated;
    into.not_evaluated_rules.extend(s.not_evaluated_rules);
    into.violations.extend(s.violations);
    into.duration_ms += s.duration_ms;
}

/// The packs for one cloud, filtered like a quick scan's.
fn packs(cloud: &str, args: &QuickScanArgs, dir: &std::path::Path) -> Result<Vec<(String, RuleFile)>> {
    let mut files = auto_select_rules(cloud, args.compliance, dir)?;
    if args.min_level.is_some() || !args.frameworks.is_empty() {
        let filter = RuleFilter {
            min_level: args.min_level,
            frameworks: args.frameworks.clone(),
            ..Default::default()
        };
        files = filter.apply(&files);
    }
    Ok(files)
}

fn summary_line(program: &Program, inv: &Inventory) -> String {
    let per_cloud: Vec<String> = inv
        .clouds
        .iter()
        .map(|(c, objects)| format!("{c} {}", objects.values().map(|v| v.as_array().map_or(0, |a| a.len())).sum::<usize>()))
        .collect();
    let custom = program.resources.iter().filter(|r| !r.type_token.starts_with("pulumi:")).count();
    format!(
        "{} resources from {}, {} mapped to {} records [{}], {} of unsupported types",
        custom,
        program.kind.label(),
        inv.supported,
        inv.records(),
        per_cloud.join(", "),
        inv.unsupported.values().sum::<usize>(),
    )
}

fn render_text(program: &Program, inv: &Inventory, summary: &ScanSummary, undecided: &[Undecided]) -> String {
    let mut out = String::new();
    out.push_str(&format!("{BOLD}Pulumi{RESET} {DIM}|{RESET} {}\n", summary_line(program, inv)));
    for n in &program.notes {
        out.push_str(&format!("  {DIM}{n}{RESET}\n"));
    }
    if !summary.violations.is_empty() {
        out.push_str(&format!("\n{BOLD}Where{RESET}\n"));
        for (i, v) in summary.violations.iter().enumerate() {
            let r = &v.object_content;
            let src = pulumi_meta(r, "source");
            out.push_str(&format!(
                "{DIM}{:>4}{RESET}  {}  {DIM}{}{}{RESET}\n      {DIM}{}{RESET}\n",
                i + 1,
                pulumi_meta(r, "name"),
                pulumi_meta(r, "type"),
                if src.is_empty() { String::new() } else { format!("  {src}") },
                pulumi_meta(r, "urn"),
            ));
        }
    }
    if !undecided.is_empty() {
        out.push_str(&format!(
            "\n{BOLD}Not evaluable before deployment{RESET} {DIM}({} — the value is decided when the resource is created){RESET}\n",
            undecided.len()
        ));
        for u in undecided {
            out.push_str(&format!("  {DIM}-{RESET} {}  {DIM}on{RESET} {}  {DIM}({}.{}){RESET}\n", u.rule, u.name, u.object, u.property));
        }
    }
    if !inv.unsupported.is_empty() {
        let list: Vec<String> = inv.unsupported.iter().map(|(t, n)| if *n > 1 { format!("{t} ×{n}") } else { t.clone() }).collect();
        out.push_str(&format!("\n{DIM}Not mapped (no rule reads them yet): {}{RESET}\n", list.join(", ")));
    }
    out
}

fn pulumi_json(program: &Program, inv: &Inventory, undecided: &[Undecided]) -> Value {
    json!({
        "source": program.kind.label(),
        "resources": program.resources.iter().filter(|r| !r.type_token.starts_with("pulumi:")).count(),
        "mapped": inv.supported,
        "records": inv.clouds.iter().map(|(c, o)| (c.clone(), json!(o.values().map(|v| v.as_array().map_or(0, |a| a.len())).sum::<usize>()))).collect::<serde_json::Map<_, _>>(),
        "unsupported_types": inv.unsupported,
        "notes": program.notes,
        "not_evaluable_before_deployment": undecided.iter().map(|u| json!({
            "rule": u.rule, "object": u.object, "property": u.property, "name": u.name, "urn": u.urn,
        })).collect::<Vec<_>>(),
    })
}

/// Every cloud's payload, scanned with that cloud's packs.
pub(crate) struct Scanned {
    pub summary: ScanSummary,
    pub files: Vec<(String, RuleFile)>,
    undecided: Vec<Undecided>,
    rule_count: usize,
    by_cloud: BTreeMap<String, usize>,
}

pub(crate) fn scan_inventory(
    inv: &Inventory,
    args: &QuickScanArgs,
    rules_dir: &std::path::Path,
    shown_uri: &str,
) -> Result<Scanned> {
    scan_with(inv, shown_uri, |cloud| packs(cloud, args, rules_dir))
}

fn scan_with(
    inv: &Inventory,
    shown_uri: &str,
    mut packs_for: impl FnMut(&str) -> Result<Vec<(String, RuleFile)>>,
) -> Result<Scanned> {
    let mut summary = ScanSummary {
        target: shown_uri.to_string(),
        provider: "pulumi".into(),
        ..Default::default()
    };
    let mut all_files: Vec<(String, RuleFile)> = Vec::new();
    let mut undecided: Vec<Undecided> = Vec::new();
    let mut rule_count = 0;
    let mut by_cloud: BTreeMap<String, usize> = BTreeMap::new();
    for (cloud, objects) in &inv.clouds {
        let files = packs_for(cloud)?;
        if files.is_empty() {
            continue;
        }
        rule_count += files.iter().map(|(_, rf)| rf.rules.len()).sum::<usize>();
        by_cloud.insert(cloud.clone(), files.len());
        let payload = Value::Object(objects.clone());
        let s = super::watch::run_scan_pub(shown_uri, cloud, &files, &payload);
        merge(&mut summary, s);
        let payloads = [payload];
        kxn_rules::scan(
            &files,
            &payloads,
            &kxn_rules::ScanOptions { target_provider: Some(cloud), known_objects: None },
            |e| {
                if let kxn_rules::Event::NotEvaluated {
                    rule,
                    reason: kxn_rules::NotEvaluated::UnknownValue { object, property },
                    resource: Some(r),
                    ..
                } = e
                {
                    undecided.push(Undecided {
                        rule: rule.name.clone(),
                        object,
                        property,
                        name: pulumi_meta(r, "name").to_string(),
                        urn: pulumi_meta(r, "urn").to_string(),
                    });
                }
            },
        );
        all_files.extend(files);
    }

    Ok(Scanned { summary, files: all_files, undecided, rule_count, by_cloud })
}

/// Quick scan of a Pulumi program; returns the exit code (0 compliant, 1
/// violations, 2 nothing could be evaluated).
pub async fn run_quick(args: QuickScanArgs) -> Result<i32> {
    let mut target = pulumi::Target::from_uri(&args.uri).map_err(|e| anyhow!("{e}"))?;
    if let Some(p) = &args.preview_file {
        target.preview_file = Some(p.clone());
    }
    let shown_uri = args.uri.clone();
    if target.preview_file.is_none() && target.path.is_dir() && !target.offline {
        eprintln!("kxn | {shown_uri} | running `pulumi preview` (throwaway local stack, fake credentials, nothing deployed)…");
    }
    let load_target = target.clone();
    let program = tokio::task::spawn_blocking(move || pulumi::load(&load_target))
        .await
        .map_err(|e| anyhow!("{e}"))?
        .map_err(|e| anyhow!("{e}"))?;
    let inv = pulumi::map_program(&program, &MapOptions { account_id: target.account_id.clone() });

    let rules_dir = find_rules_dir(&args.rules_dir);
    if args.rules_dir.is_none() && rules_dir == crate::commands::rules::default_rules_dir() {
        let _ = crate::commands::rules::auto_pull(&rules_dir).await;
    }

    let Scanned { summary, files: all_files, undecided, rule_count, by_cloud } =
        scan_inventory(&inv, &args, &rules_dir, &shown_uri)?;

    let packs_desc: Vec<String> = by_cloud.iter().map(|(c, n)| format!("{c}: {n}")).collect();
    eprintln!(
        "kxn | {} | {} ({}) from {}",
        shown_uri,
        crate::utils::count(rule_count, "rule"),
        if packs_desc.is_empty() { "no pack".to_string() } else { format!("packs {}", packs_desc.join(", ")) },
        rules_dir.display(),
    );
    if all_files.is_empty() && inv.records() > 0 {
        anyhow::bail!(
            "No rules for the program's clouds ({}) in {}",
            inv.clouds.keys().cloned().collect::<Vec<_>>().join(", "),
            rules_dir.display()
        );
    }

    match args.output.as_str() {
        "json" => {
            let mut v: Value = serde_json::from_str(&crate::output::format_output(&summary, "json", &shown_uri))?;
            v["pulumi"] = pulumi_json(&program, &inv, &undecided);
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        "text" => {
            print!("{}", crate::output::format_output(&summary, "text", &shown_uri));
            print!("{}", render_text(&program, &inv, &summary, &undecided));
        }
        other => print!("{}", crate::output::format_output(&summary, other, &shown_uri)),
    }
    let report_on = if !args.frameworks.is_empty() {
        args.frameworks.clone()
    } else if args.compliance {
        crate::compliance_report::frameworks_in(&all_files)
    } else {
        Vec::new()
    };
    if !report_on.is_empty() && args.output == "text" {
        print!("{}", crate::compliance_report::render(&all_files, &summary, &report_on));
    }

    if !args.saves.is_empty() {
        let save_configs: Vec<kxn_rules::SaveConfig> =
            args.saves.iter().map(|u| crate::save::parse_save_uri(u)).collect::<Result<_>>()?;
        let now = chrono::Utc::now();
        let records = super::monitor::violations_to_records(&summary.violations, "pulumi", now);
        let metrics = crate::save::scan_count_metrics(
            &shown_uri, "pulumi", summary.total, summary.passed, summary.failed, summary.not_evaluated, now,
        );
        match crate::save::save_all(&save_configs, &records, &metrics).await {
            Err(e) => eprintln!("Save error: {}", kxn_rules::secrets::redact_urls(&format!("{:#}", e))),
            Ok(outcome) if outcome.failures.is_empty() => eprintln!("Results saved to {} backend(s)", outcome.ok),
            Ok(outcome) => eprintln!(
                "Results saved to {} of {} backend(s); {} failed — {}",
                outcome.ok,
                save_configs.len(),
                outcome.failures.len(),
                outcome.failure_summary(),
            ),
        }
    }
    if !args.alerts.is_empty() && summary.failed > 0 {
        let alerts: Vec<(String, String)> =
            args.alerts.iter().map(|u| crate::alerts::parse_alert_uri(u)).collect::<Result<_>>()?;
        crate::alerts::send_alerts(&alerts, &summary.violations, &shown_uri).await;
        eprintln!("Alerts sent to {} destination(s)", alerts.len());
    }

    if summary.failed > 0 {
        return Ok(1);
    }
    if summary.total == 0 {
        eprintln!(
            "error: no rule could be evaluated on this program ({} resources mapped, {} rule(s) waiting for values known only after deployment)",
            inv.supported,
            undecided.len()
        );
        return Ok(2);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The packs these expectations were written against: a pack added later
    /// brings new findings of its own and must not break these tests.
    const PACKS: &[&str] = &[
        "aws-cis", "aws-iam-cis", "kubernetes", "kubernetes-cis", "kubernetes-resources",
        "azure-cis", "azure-best-practices", "gcp-cis", "gcp-best-practices",
    ];

    struct Outcome {
        violations: Vec<(String, String)>,
        undecided: Vec<(String, String)>,
        summary: ScanSummary,
    }

    fn scan_target(target: pulumi::Target, account: Option<&str>) -> Outcome {
        let program = pulumi::load(&target).expect("fixture loads");
        let inv = pulumi::map_program(&program, &MapOptions { account_id: account.map(String::from) });
        let rules = repo().join("rules");
        let s = scan_with(&inv, "pulumi://fixture", |cloud| {
            Ok(auto_select_rules(cloud, false, &rules)?
                .into_iter()
                .filter(|(n, _)| PACKS.contains(&n.as_str()))
                .collect())
        })
        .expect("scan runs");
        let mut violations: Vec<(String, String)> = s
            .summary
            .violations
            .iter()
            .map(|v| (v.rule.clone(), pulumi_meta(&v.object_content, "name").to_string()))
            .collect();
        violations.sort();
        let mut undecided: Vec<(String, String)> = s.undecided.iter().map(|u| (u.rule.clone(), u.name.clone())).collect();
        undecided.sort();
        Outcome { violations, undecided, summary: s.summary }
    }

    /// The fixture's `preview.json`, produced by the real `pulumi preview`.
    fn scan_fixture(name: &str, account: Option<&str>) -> Outcome {
        let dir = repo().join("tests/fixtures/pulumi").join(name);
        scan_target(pulumi::Target { path: dir.join("preview.json"), ..Default::default() }, account)
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = list.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        v.sort();
        v
    }

    #[test]
    fn aws_yaml_program_reports_exactly_its_misconfigurations() {
        let o = scan_fixture("aws-yaml", None);
        assert_eq!(
            o.violations,
            pairs(&[
                ("aws-cis-1.16-no-wildcard-iam-policies", "ci-role"),
                ("aws-cis-2.1.1-s3-restrict-public-buckets", "account-public-access"),
                ("aws-cis-2.1.2-s3-versioning", "scratch-bucket"),
                ("aws-cis-2.2.1-ebs-volume-encrypted", "data-plain"),
                ("aws-cis-2.3.1-rds-encryption-at-rest", "db-bad"),
                ("aws-cis-2.3.3-rds-no-public-access", "db-bad"),
                ("aws-cis-2.3.4-rds-multi-az", "db-bad"),
                ("aws-cis-2.3.6-rds-enhanced-monitoring", "db-bad"),
                ("aws-cis-2.8-ec2-imdsv2", "legacy-1"),
                ("aws-cis-3.2-cloudtrail-log-file-validation", "trail"),
                ("aws-cis-3.4-cloudtrail-cloudwatch-integration", "trail"),
                ("aws-cis-3.8-kms-key-rotation", "key-static"),
                ("aws-cis-5.2-no-open-ssh", "bastion-ssh"),
                ("aws-cis-5.3-no-open-rdp", "bastion-rdp"),
                ("aws-cis-5.4-no-open-all-traffic", "main-default-sg"),
                ("aws-cis-5.6-ec2-no-public-ip", "legacy-1"),
                ("aws-cis-lambda-no-public-access", "fn-public"),
                ("aws-iam-cis-1.17-no-admin-policy", "admin-policy"),
                ("aws-iam-no-star-principal", "open-role"),
                ("aws-iam-no-wildcard-action", "admin-policy"),
                ("aws-iam-no-wildcard-resource", "admin-policy"),
            ])
        );
        assert_eq!(
            o.undecided,
            pairs(&[
                ("aws-cis-2.2.1-ebs-volume-encrypted", "data-default"),
                ("aws-cis-2.3.5-rds-backup-retention", "db-bad"),
                ("aws-iam-no-cross-account-confused-deputy", "ci-role"),
            ])
        );
        // Findings point at the program: URN and the line of Pulumi.yaml.
        let ssh = o.summary.violations.iter().find(|v| v.rule == "aws-cis-5.2-no-open-ssh").unwrap();
        assert_eq!(
            pulumi_meta(&ssh.object_content, "urn"),
            "urn:pulumi:kxn-preview::kxn-fixture-aws-yaml::aws:ec2/securityGroupRule:SecurityGroupRule::bastion-ssh"
        );
        let line = std::fs::read_to_string(repo().join("tests/fixtures/pulumi/aws-yaml/Pulumi.yaml"))
            .unwrap()
            .lines()
            .position(|l| l == "  bastion-ssh:")
            .unwrap()
            + 1;
        assert_eq!(pulumi_meta(&ssh.object_content, "source"), format!("Pulumi.yaml:{line}"));
    }

    /// With the account known, the trust of `ci-role` (another account, no
    /// ExternalId) becomes a finding; trusting itself is fine.
    #[test]
    fn the_account_id_decides_the_cross_account_check() {
        let rule = ("aws-iam-no-cross-account-confused-deputy".to_string(), "ci-role".to_string());
        let other = scan_fixture("aws-yaml", Some("999999999999"));
        assert!(other.violations.contains(&rule));
        assert!(!other.undecided.contains(&rule));
        let same = scan_fixture("aws-yaml", Some("111122223333"));
        assert!(!same.violations.contains(&rule) && !same.undecided.contains(&rule));
    }

    #[test]
    fn aws_python_program_reports_exactly_its_misconfigurations() {
        let o = scan_fixture("aws-python", None);
        assert_eq!(
            o.violations,
            pairs(&[
                ("aws-cis-2.1.2-s3-versioning", "uploads"),
                ("aws-cis-3.1-cloudtrail-multi-region", "audit"),
                ("aws-cis-5.2-no-open-ssh", "admin-sg"),
                ("aws-cis-rds-cluster-encryption", "orders"),
                ("aws-iam-cis-1.17-no-admin-policy", "break-glass"),
                ("aws-iam-no-wildcard-action", "break-glass"),
                ("aws-iam-no-wildcard-resource", "break-glass"),
            ])
        );
        assert_eq!(
            o.undecided,
            pairs(&[
                ("aws-cis-2.8-ec2-imdsv2", "worker"),
                ("aws-cis-5.6-ec2-no-public-ip", "worker"),
                ("aws-iam-cis-1.17-no-admin-policy", "uploads-read"),
                ("aws-iam-cis-1.22-cloudshell-access", "uploads-read"),
                ("aws-iam-no-wildcard-action", "uploads-read"),
                ("aws-iam-no-wildcard-resource", "uploads-read"),
            ])
        );
        // Python reports where each resource is declared.
        let sg = o.summary.violations.iter().find(|v| v.rule == "aws-cis-5.2-no-open-ssh").unwrap();
        let line = std::fs::read_to_string(repo().join("tests/fixtures/pulumi/aws-python/__main__.py"))
            .unwrap()
            .lines()
            .position(|l| l.starts_with("admin_sg = aws.ec2.SecurityGroup("))
            .unwrap()
            + 1;
        assert_eq!(pulumi_meta(&sg.object_content, "source"), format!("__main__.py:{line}"));
    }

    #[test]
    fn kubernetes_manifests_are_judged_by_the_kubernetes_rules() {
        let o = scan_fixture("k8s-yaml", None);
        assert_eq!(
            o.violations,
            pairs(&[
                ("k8s-cis-5.1.6-sa-token-not-automounted", "legacy"),
                ("k8s-cis-5.2.2-no-host-pid", "debug"),
                ("k8s-cis-5.2.4-no-host-network", "legacy"),
                ("k8s-cis-5.2.6-run-as-non-root", "legacy"),
                ("k8s-cis-5.2.7-no-root-user", "legacy"),
                ("k8s-cis-5.7.1-no-default-namespace", "legacy"),
                ("k8s-cis-5.7.4-no-default-namespace-workloads", "legacy"),
                ("k8s-pod-resource-limits", "legacy"),
                ("k8s-sa-no-default", "legacy"),
            ])
        );
        assert_eq!(
            o.undecided,
            pairs(&[
                ("k8s-cis-5.7.1-no-default-namespace", "debug"),
                ("k8s-no-excessive-restarts", "api"),
                ("k8s-no-excessive-restarts", "debug"),
                ("k8s-no-excessive-restarts", "legacy"),
            ])
        );
    }

    #[test]
    fn gcp_program_reports_exactly_its_misconfigurations() {
        let expected = pairs(&[
            ("gcp-cis-3.10-iap-only-admin-access", "fw-ssh-world"),
            ("gcp-cis-3.6-ssh-restricted", "fw-ssh-world"),
            ("gcp-cis-5.2-uniform-bucket-level-access", "gcs-legacy"),
            ("gcp-storage-bucket-versioning", "gcs-legacy"),
            ("gcp-storage-public-access-prevention", "gcs-legacy"),
        ]);
        assert_eq!(scan_fixture("gcp-yaml", None).violations, expected);
        // The same program read without the CLI reaches the same verdicts.
        let dir = repo().join("tests/fixtures/pulumi/gcp-yaml");
        let offline = scan_target(pulumi::Target { path: dir, offline: true, ..Default::default() }, None);
        assert_eq!(offline.violations, expected);
    }

    /// Read without the CLI (the Azure Native plugin needs more memory than
    /// the test machine had to spare): literals as written, links followed
    /// through the `${resource.property}` references.
    #[test]
    fn azure_program_reports_exactly_its_misconfigurations() {
        let dir = repo().join("tests/fixtures/pulumi/azure-yaml");
        let o = scan_target(pulumi::Target { path: dir, offline: true, ..Default::default() }, None);
        assert_eq!(
            o.violations,
            pairs(&[
                ("azure-cis-7.1-nsg-rdp-restricted", "nsg-open"),
                ("azure-cis-7.2-nsg-ssh-restricted", "nsg-open"),
                ("azure-cis-9.1.2-smb-3-1-1-only", "stbad"),
                ("azure-cis-9.1.2-smb-3-1-1-only", "stgood"),
                ("azure-cis-9.1.3-smb-aes-256-gcm", "stbad"),
                ("azure-cis-9.1.3-smb-aes-256-gcm", "stgood"),
                ("azure-cis-9.2.1-blob-soft-delete", "stbad"),
                ("azure-cis-9.2.2-container-soft-delete", "stbad"),
                ("azure-cis-9.2.3-blob-versioning", "stbad"),
                ("azure-cis-9.3.1.1-key-rotation-reminders", "stbad"),
                ("azure-cis-9.3.1.3-shared-key-access-disabled", "stbad"),
                ("azure-cis-9.3.11-geo-redundant-storage", "stbad"),
                ("azure-cis-9.3.2.1-storage-private-endpoints", "stbad"),
                ("azure-cis-9.3.2.1-storage-private-endpoints", "stgood"),
                ("azure-cis-9.3.2.2-storage-public-network-access-disabled", "stbad"),
                ("azure-cis-9.3.2.3-storage-default-deny", "stbad"),
                ("azure-cis-9.3.3.1-storage-entra-authorization-default", "stbad"),
                ("azure-cis-9.3.4-secure-transfer-required", "stbad"),
                ("azure-cis-9.3.6-storage-tls-1-2", "stbad"),
                ("azure-cis-9.3.8-blob-anonymous-access-disabled", "stbad"),
                ("azure-storage-infrastructure-encryption", "stbad"),
            ])
        );
        assert_eq!(
            o.undecided,
            pairs(&[
                ("azure-cis-9.1.1-file-share-soft-delete", "stbad"),
                ("azure-cis-9.1.1-file-share-soft-delete", "stgood"),
                ("azure-cis-9.3.1.2-access-keys-regenerated", "stbad"),
                ("azure-cis-9.3.1.2-access-keys-regenerated", "stgood"),
                ("azure-cis-9.3.7-no-cross-tenant-replication", "stbad"),
            ])
        );
    }
}

