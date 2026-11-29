//! Attack paths for AWS.
//!
//! Compliance rules look at one resource at a time: this bucket is public,
//! that role has `*:*`. An attack path chains them: the internet reaches an
//! EC2 instance through an open security group, the instance runs with an
//! admin role, so the internet has admin. This crate builds that chain from a
//! gathered [`Inventory`] and reports each path that ends in an outcome:
//!
//! * [`Outcome::PublicExposureToAdmin`] — internet → workload (or a publicly
//!   assumable role) → administrator rights, directly, by role chaining or by
//!   an escalation primitive.
//! * [`Outcome::PrivilegeEscalation`] — a principal that can make itself
//!   administrator with a known IAM primitive (`iam:CreatePolicyVersion`,
//!   `iam:PassRole` + `ec2:RunInstances`, ...).
//! * [`Outcome::PublicData`] — a bucket readable anonymously, or data that a
//!   workload the internet reaches can read.
//!
//! Everything here is pure: no network, no clock. The gatherer lives in
//! `kxn-providers` (`native/aws/paths.rs`) and the command in `kxn-cli`
//! (`kxn paths`). `docs/attack-paths.md` describes the model and its limits.

pub mod graph;
pub mod inventory;
pub mod paths;
pub mod policy;
mod text;

use serde::Serialize;
use serde_json::{json, Value};

pub use graph::{Edge, EdgeKind, Graph, Node, NodeKind};
pub use inventory::Inventory;
pub use paths::{AttackPath, Outcome, Severity, Summary};
pub use text::render_text;

/// Version of the JSON report layout. Bumped only on a breaking change
/// (a field removed or its meaning changed); new fields do not bump it.
pub const SCHEMA_VERSION: u32 = 1;

/// What the analysis does not see. Shipped in every report so a reader of
/// "no path found" knows what that does and does not mean.
pub const LIMITS: &[&str] = &[
    "Policy conditions are not evaluated: an Allow with a Condition is assumed to apply and a Deny with a Condition is assumed not to; such steps are marked conditional and their path is one severity lower.",
    "Service control policies, resource control policies and session policies are not read: a path an SCP blocks is still reported.",
    "Permissions boundaries are applied to identity policies; resource-based policies other than role trust policies, S3 bucket policies and ACLs (KMS key policies, secret policies) are not read.",
    "Network exposure is a running instance with a public address and a security group open to 0.0.0.0/0 or ::/0; network ACLs, route tables and load balancers are not read.",
    "Lambda exposure is a function URL with AuthType NONE; API Gateway and other triggers are not read.",
    "Cross-account trust is not followed: only principals of the scanned account are graph nodes.",
    "Compute and secrets are read in the scanned region only; IAM is global and S3 buckets are read in every region.",
];

/// The whole result, in the layout `kxn paths --output json` prints.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub provider: &'static str,
    pub account_id: String,
    pub region: String,
    pub summary: Summary,
    pub paths: Vec<AttackPath>,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub limits: Vec<&'static str>,
    /// What could not be read while building the graph (a policy not
    /// gathered, a security group missing...). Paths through them may be
    /// missing.
    pub gaps: Vec<String>,
}

/// Build the graph of `inv` and find its attack paths.
pub fn analyze(inv: &Inventory) -> Report {
    let g = graph::build(inv);
    let paths = paths::find(&g);
    Report {
        schema_version: SCHEMA_VERSION,
        provider: "aws",
        account_id: inv.account_id.clone(),
        region: inv.region.clone(),
        summary: paths::summarize(&paths),
        paths,
        nodes: g.nodes.clone(),
        edges: g.edges.clone(),
        limits: LIMITS.to_vec(),
        gaps: g.gaps.clone(),
    }
}

/// One step in words: `IAM user dev --[iam:PassRole + ec2:RunInstances]--> IAM role admin`.
pub fn step_text(report: &Report, step: &Edge) -> String {
    let name = |id: &str| {
        report
            .nodes
            .iter()
            .find(|n| n.id == id)
            .map(|n| match n.kind {
                NodeKind::Internet | NodeKind::AccountAdmin => n.name.clone(),
                k => format!("{} {}", k.label(), n.name),
            })
            .unwrap_or_else(|| id.to_string())
    };
    let how = match &step.primitive {
        Some(p) => p.clone(),
        None => serde_json::to_value(step.kind)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default(),
    };
    format!("{} --[{how}]--> {}", name(&step.from), name(&step.to))
}

/// The paths as rule-engine resources (object `attack_path`): one per path,
/// flat fields a rule can filter on, `path_found: true` for the rule to fail.
pub fn rule_resources(report: &Report) -> Vec<Value> {
    report
        .paths
        .iter()
        .map(|p| {
            let short: Vec<&str> = std::iter::once(p.steps[0].from.as_str())
                .chain(p.steps.iter().map(|s| s.to.as_str()))
                .map(|id| {
                    report
                        .nodes
                        .iter()
                        .find(|n| n.id == id)
                        .map(|n| n.name.as_str())
                        .unwrap_or(id)
                })
                .collect();
            json!({
                "id": p.id,
                // What a violation shows as the resource.
                "name": short.join(" -> "),
                "outcome": p.outcome.as_str(),
                "severity": p.severity.as_str(),
                "level": p.level,
                "title": p.title,
                "source": p.source.id,
                "source_kind": p.source.kind,
                "target": p.target.id,
                "target_kind": p.target.kind,
                "step_count": p.steps.len(),
                "steps": p.steps.iter().map(|s| step_text(report, s)).collect::<Vec<_>>(),
                "primitives": p.steps.iter().filter_map(|s| s.primitive.clone()).collect::<Vec<_>>(),
                "conditional": p.conditional,
                "remediation": p.remediation,
                "account_id": report.account_id,
                "path_found": true,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
