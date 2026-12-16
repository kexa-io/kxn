//! Pulumi AWS resources → the objects of `aws-cis.toml` and `aws-iam-cis.toml`.
//!
//! The rules are written against Terraform's schema (`versioning.0.enabled`,
//! `metadata_options.0.http_tokens`), and Pulumi's AWS provider is generated
//! from the Terraform one: each input is the Terraform argument in camelCase,
//! and a nested block is an object instead of a list of one. The mapping is
//! therefore mostly renaming; the work is in the settings that live on another
//! resource (a bucket's versioning, a role's attached policies) and in the
//! values that are not decided until deployment.
//!
//! "Absent" is read the way AWS (or the provider's documented default) reads
//! it, and each such case is recorded under `_pulumi.defaults`. Where AWS
//! decides at creation from something outside the program (an account
//! default, the subnet), the field is unknown and the rule gets no verdict.

use serde_json::{json, Value};

use super::record::{self, tf_shape, In, Record, COMPUTED};
use super::{Ctx, Link, Resource};

pub(crate) const SUPPORTED: &[(&str, &[&str])] = &[
    ("aws:s3:Bucket / aws:s3:BucketV2", &["s3_bucket"]),
    ("aws:s3:BucketVersioning(V2), BucketServerSideEncryptionConfiguration(V2), BucketPublicAccessBlock", &["(read into s3_bucket)"]),
    ("aws:s3:AccountPublicAccessBlock", &["s3_account_public_access_block"]),
    ("aws:ec2:SecurityGroup / aws:ec2:DefaultSecurityGroup", &["security_group", "security_group_rule"]),
    ("aws:ec2:SecurityGroupRule, aws:vpc:SecurityGroupIngressRule / SecurityGroupEgressRule", &["security_group_rule"]),
    ("aws:rds:Instance", &["rds_instance"]),
    ("aws:rds:Cluster", &["rds_cluster"]),
    ("aws:ebs:Volume", &["ebs_volume"]),
    ("aws:ec2:Instance", &["instance"]),
    ("aws:iam:Policy, RolePolicy, UserPolicy, GroupPolicy", &["aws_iam_policy"]),
    ("aws:iam:Role (+ RolePolicy, RolePolicyAttachment)", &["iam_role", "aws_iam_role"]),
    ("aws:iam:AccountPasswordPolicy", &["iam_account_password_policy", "aws_iam_account_password_policy"]),
    ("aws:kms:Key", &["kms_key"]),
    ("aws:cloudtrail:Trail", &["cloudtrail"]),
    ("aws:lambda:Function (+ Permission)", &["lambda_function"]),
    ("aws:sns:Topic", &["sns_topic"]),
    ("aws:sqs:Queue", &["sqs_queue"]),
    ("aws:ecr:Repository", &["ecr_repository"]),
    ("aws:eks:Cluster", &["eks_cluster"]),
    ("aws:ec2:Vpc (+ FlowLog)", &["vpc"]),
    ("aws:secretsmanager:Secret (+ SecretRotation)", &["secrets_manager"]),
];

const BUCKETS: &[&str] = &["aws:s3:Bucket", "aws:s3:BucketV2"];
const VERSIONING: &[&str] = &["aws:s3:BucketVersioning", "aws:s3:BucketVersioningV2"];
const SSE: &[&str] = &["aws:s3:BucketServerSideEncryptionConfiguration", "aws:s3:BucketServerSideEncryptionConfigurationV2"];
const BUCKET_PAB: &[&str] = &["aws:s3:BucketPublicAccessBlock"];
const GROUPS: &[&str] = &["aws:ec2:SecurityGroup", "aws:ec2:DefaultSecurityGroup"];
const GROUP_RULES: &[&str] = &["aws:ec2:SecurityGroupRule"];
const VPC_INGRESS: &[&str] = &["aws:vpc:SecurityGroupIngressRule"];
const VPC_EGRESS: &[&str] = &["aws:vpc:SecurityGroupEgressRule"];
const POLICIES: &[&str] = &["aws:iam:Policy"];
const INLINE_POLICIES: &[&str] = &["aws:iam:RolePolicy", "aws:iam:UserPolicy", "aws:iam:GroupPolicy"];
const ROLES: &[&str] = &["aws:iam:Role"];
const ROLE_POLICY: &[&str] = &["aws:iam:RolePolicy"];
const ROLE_ATTACHMENTS: &[&str] = &["aws:iam:RolePolicyAttachment"];
const FUNCTIONS: &[&str] = &["aws:lambda:Function"];
const PERMISSIONS: &[&str] = &["aws:lambda:Permission"];
const SUBNETS: &[&str] = &["aws:ec2:Subnet"];
const VPCS: &[&str] = &["aws:ec2:Vpc"];
const FLOW_LOGS: &[&str] = &["aws:ec2:FlowLog"];
const SECRETS: &[&str] = &["aws:secretsmanager:Secret"];
const ROTATIONS: &[&str] = &["aws:secretsmanager:SecretRotation"];

const ADMINISTRATOR_ACCESS_ARN: &str = "arn:aws:iam::aws:policy/AdministratorAccess";

type Records = Vec<(&'static str, Value)>;

pub(crate) fn map(res: &Resource, ctx: &Ctx) -> Option<Records> {
    let k = res.key.as_str();
    let records = match k {
        _ if BUCKETS.contains(&k) => vec![("s3_bucket", s3_bucket(res, ctx))],
        // Read into the bucket they configure.
        _ if VERSIONING.contains(&k) || SSE.contains(&k) || BUCKET_PAB.contains(&k) => vec![],
        "aws:s3:AccountPublicAccessBlock" => vec![("s3_account_public_access_block", account_pab(res))],
        _ if GROUPS.contains(&k) => security_group(res, ctx),
        _ if GROUP_RULES.contains(&k) => vec![("security_group_rule", group_rule(res))],
        _ if VPC_INGRESS.contains(&k) => vec![("security_group_rule", vpc_rule(res, "ingress"))],
        _ if VPC_EGRESS.contains(&k) => vec![("security_group_rule", vpc_rule(res, "egress"))],
        "aws:rds:Instance" => vec![("rds_instance", rds_instance(res))],
        "aws:rds:Cluster" => vec![("rds_cluster", rds_cluster(res))],
        "aws:ebs:Volume" => vec![("ebs_volume", ebs_volume(res))],
        "aws:ec2:Instance" => vec![("instance", instance(res, ctx))],
        // A role's inline policy is also read into the role's record.
        _ if POLICIES.contains(&k) || INLINE_POLICIES.contains(&k) => vec![("aws_iam_policy", iam_policy(res))],
        _ if ROLES.contains(&k) => iam_role(res, ctx),
        _ if ROLE_ATTACHMENTS.contains(&k) => vec![],
        "aws:iam:AccountPasswordPolicy" => password_policy(res),
        "aws:kms:Key" => vec![("kms_key", kms_key(res))],
        "aws:cloudtrail:Trail" => vec![("cloudtrail", cloudtrail(res))],
        _ if FUNCTIONS.contains(&k) => vec![("lambda_function", lambda_function(res, ctx))],
        _ if PERMISSIONS.contains(&k) => vec![],
        "aws:sns:Topic" => vec![("sns_topic", kms_encrypted(res))],
        "aws:sqs:Queue" => vec![("sqs_queue", kms_encrypted(res))],
        "aws:ecr:Repository" => vec![("ecr_repository", ecr_repository(res))],
        "aws:eks:Cluster" => vec![("eks_cluster", eks_cluster(res))],
        _ if VPCS.contains(&k) => vec![("vpc", vpc(res, ctx))],
        _ if FLOW_LOGS.contains(&k) || ROTATIONS.contains(&k) || SUBNETS.contains(&k) => vec![],
        _ if SECRETS.contains(&k) => vec![("secrets_manager", secret(res, ctx))],
        _ => return None,
    };
    Some(records)
}

/// Identity strings a child may name its parent by: the given inputs, plus
/// `id`/`arn` which a stack export carries.
fn idents(r: &Resource, keys: &[&str]) -> Vec<String> {
    keys.iter()
        .chain(["id", "arn"].iter())
        .filter_map(|k| r.input(k).str().map(String::from))
        .collect()
}

fn bucket_ident(r: &Resource) -> Vec<String> {
    idents(r, &["bucket"])
}

/// Several sources for one boolean: true as soon as one is, unknown if one
/// is unknown and none is true.
fn any(values: impl IntoIterator<Item = Option<bool>>) -> Option<bool> {
    let mut unknown = false;
    for v in values {
        match v {
            Some(true) => return Some(true),
            None => unknown = true,
            Some(false) => {}
        }
    }
    if unknown {
        None
    } else {
        Some(false)
    }
}

fn set_tri(rec: &mut Record, key: &str, v: Option<bool>) {
    match v {
        Some(b) => {
            rec.set(key, b);
        }
        None => {
            rec.unknown(key);
        }
    }
}

// ───────────────────────────── S3 ─────────────────────────────

fn s3_bucket(res: &Resource, ctx: &Ctx) -> Value {
    let mut rec = Record::new(res);
    rec.name_input(res.input("bucket"));

    // Versioning: inline (the legacy `Bucket`'s `versioning` block, the
    // deprecated `versionings` list of `BucketV2`), else a versioning resource.
    let inline = match res.input("versioning.enabled") {
        In::Absent => res.input("versionings.0.enabled"),
        other => other,
    };
    let (children, unresolved) = ctx.children(res, VERSIONING, "bucket", BUCKETS, bucket_ident);
    let enabled = if !inline.is_absent() {
        inline.bool()
    } else if let Some(child) = children.last() {
        child.input("versioningConfiguration.status").str().map(|s| s == "Enabled")
    } else if unresolved {
        None
    } else {
        rec.default("versioning", json!([{ "enabled": false }]), "no versioning resource: S3 buckets are created unversioned");
        Some(false)
    };
    match enabled {
        Some(e) => {
            rec.set("versioning", json!([{ "enabled": e }]));
        }
        None => {
            rec.unknown("versioning.0.enabled");
        }
    }

    // Encryption: inline, else an encryption resource, else the SSE-S3 that
    // AWS has applied to every new bucket since January 2023 — the same thing
    // `GetBucketEncryption` reports once the bucket exists.
    let inline = match res.input("serverSideEncryptionConfiguration") {
        In::Absent => res.input("serverSideEncryptionConfigurations.0"),
        other => other,
    };
    let (sse, sse_unresolved) = ctx.children(res, SSE, "bucket", BUCKETS, bucket_ident);
    match inline {
        In::Known(v) => {
            rec.set("server_side_encryption_configuration", vec![tf_shape(v)]);
        }
        In::Unknown => {
            rec.unknown("server_side_encryption_configuration");
        }
        In::Absent => match sse.last().map(|c| c.input("rules")) {
            Some(In::Known(rules)) => {
                rec.set("server_side_encryption_configuration", vec![json!({ "rule": tf_shape(rules) })]);
            }
            Some(_) => {
                rec.unknown("server_side_encryption_configuration");
            }
            None if sse_unresolved => {
                rec.unknown("server_side_encryption_configuration");
            }
            None => {
                rec.default(
                    "server_side_encryption_configuration",
                    json!([{ "rule": [{ "apply_server_side_encryption_by_default": [{ "sse_algorithm": "AES256" }] }] }]),
                    "no encryption resource: AWS applies SSE-S3 to every new bucket (since January 2023)",
                );
            }
        },
    }

    // Not read by a rule today; carried so a finding on the bucket shows it.
    let (pab, _) = ctx.children(res, BUCKET_PAB, "bucket", BUCKETS, bucket_ident);
    if let Some(p) = pab.last() {
        rec.set(
            "public_access_block",
            json!([{
                "block_public_acls": p.input("blockPublicAcls").bool().unwrap_or(false),
                "block_public_policy": p.input("blockPublicPolicy").bool().unwrap_or(false),
                "ignore_public_acls": p.input("ignorePublicAcls").bool().unwrap_or(false),
                "restrict_public_buckets": p.input("restrictPublicBuckets").bool().unwrap_or(false),
            }]),
        );
    }
    rec.finish()
}

fn account_pab(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    for (input, field) in [
        ("blockPublicAcls", "block_public_acls"),
        ("blockPublicPolicy", "block_public_policy"),
        ("ignorePublicAcls", "ignore_public_acls"),
        ("restrictPublicBuckets", "restrict_public_buckets"),
    ] {
        rec.bool_input(field, res.input(input), Some((false, "provider default: false")));
    }
    rec.finish()
}

// ─────────────────────────── security groups ───────────────────────────

fn group_ident(r: &Resource) -> Vec<String> {
    idents(r, &["name"])
}

/// Terraform's ingress/egress entry, as a `security_group_rule`.
fn entry_rule(parent: &Resource, kind: &str, index: usize, entry: In) -> Value {
    let mut rec = Record::new(parent);
    rec.set("type", kind);
    rec.set("rule_index", index as u64);
    if let Some(n) = parent.input("name").str() {
        rec.set("security_group", n);
    }
    match entry {
        In::Known(e) => rule_fields(&mut rec, |k| record::input(e, k)),
        _ => {
            for f in ["from_port", "to_port", "protocol", "cidr_blocks", "ipv6_cidr_blocks"] {
                rec.unknown(f);
            }
        }
    }
    rec.finish()
}

/// Ports, protocol and CIDR lists of a rule; an absent CIDR list is none.
fn rule_fields<'a>(rec: &mut Record, get: impl Fn(&str) -> In<'a>) {
    for (input, field) in [("fromPort", "from_port"), ("toPort", "to_port"), ("protocol", "protocol")] {
        rec.str_input(field, get(input), None);
    }
    for (input, field) in [("cidrBlocks", "cidr_blocks"), ("ipv6CidrBlocks", "ipv6_cidr_blocks")] {
        match get(input) {
            In::Known(v) => rec.set(field, v.clone()),
            In::Absent => rec.set(field, json!([])),
            In::Unknown => rec.unknown(field),
        };
    }
}

fn security_group(res: &Resource, ctx: &Ctx) -> Records {
    let mut out = Vec::new();
    let default_group = res.key == "aws:ec2:DefaultSecurityGroup";
    let mut rec = Record::new(res);
    if default_group {
        rec.set("name", "default");
    } else {
        rec.name_input(res.input("name"));
    }

    // Inline rules, one `security_group_rule` each.
    let mut inline_count: Option<usize> = Some(0);
    for (input, kind) in [("ingress", "ingress"), ("egress", "egress")] {
        // The list as written, not `res.input`, which calls a list with one
        // unknown value anywhere inside unknown as a whole.
        match res.inputs.get(input) {
            Some(Value::Array(entries)) => {
                for (i, e) in entries.iter().enumerate() {
                    // Fields are read one by one: an unknown source group
                    // does not hide a known CIDR list.
                    let entry = if e.as_str() == Some(record::UNKNOWN) { In::Unknown } else { In::Known(e) };
                    out.push(("security_group_rule", entry_rule(res, kind, i, entry)));
                }
                if kind == "ingress" {
                    inline_count = inline_count.map(|_| entries.len());
                }
            }
            Some(Value::String(u)) if u == record::UNKNOWN && kind == "ingress" => {
                inline_count = None;
                out.push(("security_group_rule", entry_rule(res, kind, 0, In::Unknown)));
            }
            _ => {}
        }
    }

    // Rules declared as resources of their own.
    let (rules, rules_unresolved) = ctx.children(res, GROUP_RULES, "securityGroupId", GROUPS, group_ident);
    let ingress_rules = rules.iter().filter(|r| r.input("type").str() == Some("ingress")).count();
    let unknown_type = rules.iter().any(|r| r.input("type").str().is_none());
    let (vpc_rules, vpc_unresolved) = ctx.children(res, VPC_INGRESS, "securityGroupId", GROUPS, group_ident);
    let count = match inline_count {
        Some(n) if !rules_unresolved && !vpc_unresolved && !unknown_type => Some(n + ingress_rules + vpc_rules.len()),
        _ => None,
    };
    match count {
        Some(n) => {
            rec.set("ingress_rules_count", n as u64);
        }
        None => {
            rec.unknown("ingress_rules_count");
        }
    }
    out.insert(0, ("security_group", rec.finish()));
    out
}

fn group_rule(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    rec.str_input("type", res.input("type"), None);
    rule_fields(&mut rec, |k| res.input(k));
    rec.finish()
}

/// `aws.vpc.SecurityGroupIngressRule`: one CIDR per rule, and no port at
/// all for protocol `-1` (all traffic).
fn vpc_rule(res: &Resource, kind: &str) -> Value {
    let mut rec = Record::new(res);
    rec.set("type", kind);
    for (input, field) in [("fromPort", "from_port"), ("toPort", "to_port")] {
        match res.input(input) {
            In::Absent => {}
            other => {
                rec.str_input(field, other, None);
            }
        }
    }
    rec.str_input("protocol", res.input("ipProtocol"), None);
    for (input, field) in [("cidrIpv4", "cidr_blocks"), ("cidrIpv6", "ipv6_cidr_blocks")] {
        match res.input(input) {
            In::Known(v) => rec.set(field, json!([v])),
            In::Absent => rec.set(field, json!([])),
            In::Unknown => rec.unknown(field),
        };
    }
    rec.finish()
}

// ───────────────────────────── RDS / EBS / EC2 ─────────────────────────────

fn rds_instance(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    match res.input("identifier").str() {
        Some(id) => rec.set("id", id),
        None => rec.unknown("id"),
    };
    // A replica or a restore inherits these from its source.
    let inherits = !res.input("replicateSourceDb").is_absent() || !res.input("snapshotIdentifier").is_absent();
    let d = |v, why| if inherits { None } else { Some((v, why)) };
    rec.bool_input("storage_encrypted", res.input("storageEncrypted"), d(false, "provider default: not encrypted"));
    rec.bool_input("auto_minor_version_upgrade", res.input("autoMinorVersionUpgrade"), Some((true, "provider default: true")));
    rec.bool_input("publicly_accessible", res.input("publiclyAccessible"), Some((false, "provider default: false")));
    rec.bool_input("multi_az", res.input("multiAz"), d(false, "AWS default: single-AZ"));
    // AWS's CreateDBInstance default (1 day) and the provider documentation
    // (0) disagree, and Aurora instances take it from the cluster: unknown.
    rec.int_input("backup_retention_period", res.input("backupRetentionPeriod"), None);
    rec.int_input("monitoring_interval", res.input("monitoringInterval"), Some((0, "AWS default: enhanced monitoring off")));
    rec.finish()
}

fn rds_cluster(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    match res.input("clusterIdentifier").str() {
        Some(id) => rec.set("id", id),
        None => rec.unknown("id"),
    };
    let inherits = ["snapshotIdentifier", "replicationSourceIdentifier", "globalClusterIdentifier", "restoreToPointInTime", "s3Import"]
        .iter()
        .any(|k| !res.input(k).is_absent());
    let serverless_v1 = res.input("engineMode").str() == Some("serverless");
    let default = if serverless_v1 {
        Some((true, "serverless v1 clusters are always encrypted"))
    } else if inherits {
        None
    } else {
        Some((false, "provider default: not encrypted"))
    };
    rec.bool_input("storage_encrypted", res.input("storageEncrypted"), default);
    rec.finish()
}

fn ebs_volume(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    rec.unknown("id");
    // Unset, the volume follows the account's EBS-encryption-by-default
    // setting (or its snapshot): not knowable from the program.
    rec.bool_input("encrypted", res.input("encrypted"), None);
    rec.finish()
}

fn instance(res: &Resource, ctx: &Ctx) -> Value {
    let mut rec = Record::new(res);
    rec.unknown("id");
    // Unset, IMDSv2 depends on the AMI's `ImdsSupport` and the account's
    // instance-metadata defaults.
    match res.input("metadataOptions.httpTokens") {
        In::Known(v) => {
            rec.set("metadata_options", json!([{ "http_tokens": v }]));
        }
        _ => {
            rec.unknown("metadata_options.0.http_tokens");
        }
    }
    // Unset, the subnet's `mapPublicIpOnLaunch` decides.
    match res.input("associatePublicIpAddress") {
        In::Absent if res.input("subnetId").is_absent() => {
            rec.unknown("associate_public_ip_address");
        }
        In::Absent => match ctx.link(res, "subnetId", SUBNETS, |s| idents(s, &[])) {
            Link::To(subnet) => {
                rec.bool_input(
                    "associate_public_ip_address",
                    subnet.input("mapPublicIpOnLaunch"),
                    Some((false, "the subnet does not map public IPs on launch (provider default)")),
                );
            }
            _ => {
                rec.unknown("associate_public_ip_address");
            }
        },
        other => {
            rec.bool_input("associate_public_ip_address", other, None);
        }
    }
    rec.finish()
}

// ───────────────────────────── IAM ─────────────────────────────

fn strings(v: Option<&Value>) -> Vec<&str> {
    match v {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect(),
        _ => Vec::new(),
    }
}

fn statements(doc: &Value) -> Vec<&Value> {
    match doc.get("Statement") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(s @ Value::Object(_)) => vec![s],
        _ => Vec::new(),
    }
}

fn allows(stmt: &Value) -> bool {
    stmt.get("Effect").and_then(|e| e.as_str()) == Some("Allow")
}

/// A policy document input: a JSON string (what every SDK and
/// `getPolicyDocument` produce) or an object; `None` when not known yet.
fn document(inp: In) -> Option<Value> {
    match inp.known()? {
        Value::String(s) => serde_json::from_str(s).ok(),
        v @ Value::Object(_) => Some(v.clone()),
        _ => None,
    }
}

#[derive(Default, Clone, Copy)]
struct PolicyFlags {
    admin: bool,
    wildcard_action: bool,
    wildcard_resource: bool,
    cloudshell: bool,
}

fn policy_flags(doc: &Value) -> PolicyFlags {
    let mut f = PolicyFlags::default();
    for stmt in statements(doc).into_iter().filter(|s| allows(s)) {
        let actions = strings(stmt.get("Action"));
        let resources = strings(stmt.get("Resource"));
        let star_action = actions.iter().any(|a| *a == "*" || *a == "*:*");
        let star_resource = resources.contains(&"*");
        f.wildcard_action |= star_action;
        f.wildcard_resource |= star_resource;
        f.admin |= star_action && star_resource;
        f.cloudshell |= actions.iter().any(|a| a.eq_ignore_ascii_case("cloudshell:*"));
    }
    f
}

fn iam_policy(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    rec.name_input(res.input("name"));
    match document(res.input("policy")) {
        Some(doc) => {
            let f = policy_flags(&doc);
            rec.set("has_admin_access", f.admin)
                .set("has_wildcard_action", f.wildcard_action)
                .set("has_wildcard_resource", f.wildcard_resource)
                .set("allows_cloudshell_full_access", f.cloudshell);
        }
        None => {
            // Built from other resources' outputs (an ARN interpolated with
            // `jsonStringify`): the whole document is unknown before deployment.
            for k in ["has_admin_access", "has_wildcard_action", "has_wildcard_resource", "allows_cloudshell_full_access"] {
                rec.unknown(k);
            }
        }
    }
    rec.finish()
}

fn admin_doc(inp: In) -> Option<bool> {
    document(inp).map(|d| policy_flags(&d).admin)
}

fn condition_pins_caller(condition: Option<&Value>) -> bool {
    let Some(Value::Object(ops)) = condition else { return false };
    ops.values().any(|keys| match keys {
        Value::Object(m) => m.keys().any(|k| {
            let k = k.to_ascii_lowercase();
            k == "sts:externalid" || k == "aws:principalorgid" || k == "aws:principalorgpaths"
        }),
        _ => false,
    })
}

fn account_of(principal: &str) -> Option<String> {
    let acct = if principal.starts_with("arn:") { principal.split(':').nth(4)? } else { principal };
    (acct.len() == 12 && acct.bytes().all(|b| b.is_ascii_digit())).then(|| acct.to_string())
}

fn iam_role(res: &Resource, ctx: &Ctx) -> Records {
    let role_ident = |r: &Resource| idents(r, &["name"]);

    // Trust policy → aws_iam_role.
    let mut trust_rec = Record::new(res);
    trust_rec.name_input(res.input("name"));
    trust_rec.set("arn", COMPUTED);
    match document(res.input("assumeRolePolicy")) {
        Some(trust) => {
            let allow: Vec<&Value> = statements(&trust).into_iter().filter(|s| allows(s)).collect();
            let star = allow.iter().any(|s| match s.get("Principal") {
                Some(Value::String(p)) => p == "*",
                Some(p @ Value::Object(_)) => strings(p.get("AWS")).contains(&"*"),
                _ => false,
            });
            trust_rec.set("has_star_principal", star);
            let foreign: Vec<String> = allow
                .iter()
                .filter(|s| !condition_pins_caller(s.get("Condition")))
                .flat_map(|s| match s.get("Principal") {
                    Some(p @ Value::Object(_)) => strings(p.get("AWS")).into_iter().filter_map(account_of).collect(),
                    _ => Vec::new(),
                })
                .collect();
            match (&ctx.opts.account_id, foreign.is_empty()) {
                (_, true) => {
                    trust_rec.set("cross_account_without_external_id", false);
                }
                (Some(own), false) => {
                    trust_rec.set("cross_account_without_external_id", foreign.iter().any(|a| a != own));
                }
                // Whether the trusted account is another one depends on the
                // account the stack deploys to (`?account_id=`).
                (None, false) => {
                    trust_rec.unknown("cross_account_without_external_id");
                }
            }
        }
        None => {
            trust_rec.unknown("has_star_principal").unknown("cross_account_without_external_id");
        }
    }

    // Permissions → iam_role.has_admin_policy, from every source of policy.
    let mut perm = Record::new(res);
    perm.name_input(res.input("name"));
    perm.set("arn", COMPUTED);
    let mut sources: Vec<Option<bool>> = Vec::new();
    // Element by element: one ARN from another resource leaves the others known.
    match record::raw(&res.inputs, "managedPolicyArns") {
        Some(Value::Array(arns)) => {
            sources.extend(arns.iter().map(|a| match a.as_str() {
                Some(record::UNKNOWN) => None,
                other => Some(other == Some(ADMINISTRATOR_ACCESS_ARN)),
            }));
        }
        Some(Value::String(u)) if u == record::UNKNOWN => sources.push(None),
        _ => {}
    }
    match record::raw(&res.inputs, "inlinePolicies") {
        Some(Value::Array(list)) => {
            sources.extend(list.iter().map(|p| admin_doc(record::input(p, "policy"))));
        }
        Some(Value::String(u)) if u == record::UNKNOWN => sources.push(None),
        _ => {}
    }
    let (inline, inline_unresolved) = ctx.children(res, ROLE_POLICY, "role", ROLES, role_ident);
    sources.extend(inline.iter().map(|p| admin_doc(p.input("policy"))));
    let (attachments, att_unresolved) = ctx.children(res, ROLE_ATTACHMENTS, "role", ROLES, role_ident);
    sources.extend(attachments.iter().map(|a| attachment_is_admin(a, ctx)));
    if inline_unresolved && ctx.of_type(ROLE_POLICY).any(|p| admin_doc(p.input("policy")) != Some(false)) {
        sources.push(None);
    }
    if att_unresolved
        && ctx
            .of_type(ROLE_ATTACHMENTS)
            .filter(|a| matches!(ctx.link(a, "role", ROLES, role_ident), Link::Unresolved))
            .any(|a| attachment_is_admin(a, ctx) != Some(false))
    {
        sources.push(None);
    }
    set_tri(&mut perm, "has_admin_policy", any(sources));

    vec![("iam_role", perm.finish()), ("aws_iam_role", trust_rec.finish())]
}

/// Does this attachment attach AdministratorAccess, or a policy of the
/// program that grants `*:*`?
fn attachment_is_admin(a: &Resource, ctx: &Ctx) -> Option<bool> {
    match a.input("policyArn") {
        In::Known(Value::String(arn)) => Some(arn == ADMINISTRATOR_ACCESS_ARN),
        In::Unknown => match ctx.link(a, "policyArn", POLICIES, |p| idents(p, &[])) {
            Link::To(policy) => admin_doc(policy.input("policy")),
            _ => None,
        },
        _ => Some(false),
    }
}

fn password_policy(res: &Resource) -> Records {
    // Both objects carry the length and the reuse count; the full one adds
    // the character classes and the maximum age.
    let common = |rec: &mut Record| {
        rec.int_input("minimum_password_length", res.input("minimumPasswordLength"), Some((6, "provider default: 6")));
        // Left out when unset, as IAM leaves them out: a missing reuse count
        // fails its rule, a missing max age reads as "never expires".
        match res.input("passwordReusePrevention") {
            In::Absent => {}
            other => {
                rec.int_input("password_reuse_prevention", other, None);
            }
        }
    };
    let mut base = Record::new(res);
    common(&mut base);
    let mut full = Record::new(res);
    common(&mut full);
    for (input, field) in [
        ("requireUppercaseCharacters", "require_uppercase_characters"),
        ("requireLowercaseCharacters", "require_lowercase_characters"),
        ("requireNumbers", "require_numbers"),
        ("requireSymbols", "require_symbols"),
    ] {
        full.bool_input(field, res.input(input), Some((false, "provider default: false")));
    }
    match res.input("maxPasswordAge") {
        In::Absent => {}
        other => {
            full.int_input("max_password_age", other, None);
        }
    }
    vec![("aws_iam_account_password_policy", base.finish()), ("iam_account_password_policy", full.finish())]
}

// ───────────────────────────── the rest ─────────────────────────────

fn kms_key(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    rec.unknown("id");
    rec.set("arn", COMPUTED);
    rec.bool_input("rotation_enabled", res.input("enableKeyRotation"), Some((false, "provider default: rotation off")));
    rec.finish()
}

/// A required reference whose only question is "is it set": a value that
/// will exist, even if unknown now, is set.
fn set_or_computed(rec: &mut Record, field: &str, inp: In) {
    match inp {
        In::Known(v) => rec.set(field, v.clone()),
        In::Unknown => rec.set(field, COMPUTED),
        In::Absent => rec.set(field, ""),
    };
}

fn cloudtrail(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    rec.name_input(res.input("name"));
    set_or_computed(&mut rec, "s3_bucket_name", res.input("s3BucketName"));
    rec.bool_input("is_multi_region_trail", res.input("isMultiRegionTrail"), Some((false, "provider default: single region")));
    rec.bool_input("enable_log_file_validation", res.input("enableLogFileValidation"), Some((false, "provider default: off")));
    set_or_computed(&mut rec, "cloud_watch_logs_group_arn", res.input("cloudWatchLogsGroupArn"));
    rec.finish()
}

fn lambda_function(res: &Resource, ctx: &Ctx) -> Value {
    let mut rec = Record::new(res);
    rec.name_input(res.input("name"));
    match res.input("runtime") {
        // An image function has no runtime.
        In::Absent => rec.set("runtime", ""),
        other => rec.str_input("runtime", other, None),
    };
    let fn_ident = |f: &Resource| idents(f, &["name"]);
    let public = |p: &Resource| -> Option<bool> {
        let principal = p.input("principal").str()?;
        let scoped = ["sourceArn", "sourceAccount", "principalOrgId"].iter().any(|k| !p.input(k).is_absent());
        Some(principal == "*" && !scoped)
    };
    let (perms, unresolved) = ctx.children(res, PERMISSIONS, "function", FUNCTIONS, fn_ident);
    let mut sources: Vec<Option<bool>> = perms.iter().copied().map(&public).collect();
    if unresolved
        && ctx
            .of_type(PERMISSIONS)
            .filter(|p| matches!(ctx.link(p, "function", FUNCTIONS, fn_ident), Link::Unresolved))
            .any(|p| public(p) != Some(false))
    {
        sources.push(None);
    }
    set_tri(&mut rec, "policy_is_public", any(sources));
    rec.finish()
}

fn kms_encrypted(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    rec.name_input(res.input("name"));
    rec.set("arn", COMPUTED);
    set_or_computed(&mut rec, "kms_master_key_id", res.input("kmsMasterKeyId"));
    rec.finish()
}

fn ecr_repository(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    rec.name_input(res.input("name"));
    match res.input("imageScanningConfiguration.scanOnPush") {
        In::Absent => rec.default("image_scanning_configuration", json!([{ "scan_on_push": false }]), "provider default: no scan on push"),
        In::Unknown => rec.unknown("image_scanning_configuration.0.scan_on_push"),
        In::Known(v) => rec.set("image_scanning_configuration", json!([{ "scan_on_push": v }])),
    };
    match res.input("encryptionConfigurations.0.encryptionType") {
        In::Absent => rec.default("encryption_configuration", json!([{ "encryption_type": "AES256" }]), "AWS default: AES256"),
        In::Unknown => rec.unknown("encryption_configuration.0.encryption_type"),
        In::Known(v) => rec.set("encryption_configuration", json!([{ "encryption_type": v }])),
    };
    rec.finish()
}

fn eks_cluster(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    rec.name_input(res.input("name"));
    rec.bool_input("endpoint_public_access", res.input("vpcConfig.endpointPublicAccess"), Some((true, "AWS default: public endpoint")));
    match res.input("enabledClusterLogTypes") {
        In::Known(v) => rec.set("enabled_cluster_log_types", v.clone()),
        In::Absent => rec.default("enabled_cluster_log_types", json!([]), "AWS default: no control-plane log"),
        In::Unknown => rec.unknown("enabled_cluster_log_types"),
    };
    // `DIFFERENT ""`: no envelope encryption has to be the empty string.
    match res.input("encryptionConfig") {
        In::Known(v) => rec.set("encryption_config", vec![tf_shape(v)]),
        In::Absent => rec.set("encryption_config", ""),
        In::Unknown => rec.set("encryption_config", COMPUTED),
    };
    rec.finish()
}

fn vpc(res: &Resource, ctx: &Ctx) -> Value {
    let mut rec = Record::new(res);
    rec.unknown("id");
    let (logs, unresolved) = ctx.children(res, FLOW_LOGS, "vpcId", VPCS, |v| idents(v, &[]));
    match (logs.is_empty(), unresolved) {
        (false, _) => rec.set("enable_flow_logs", true),
        (true, false) => rec.set("enable_flow_logs", false),
        (true, true) => rec.unknown("enable_flow_logs"),
    };
    rec.finish()
}

fn secret(res: &Resource, ctx: &Ctx) -> Value {
    let mut rec = Record::new(res);
    rec.name_input(res.input("name"));
    let (rot, unresolved) = ctx.children(res, ROTATIONS, "secretId", SECRETS, |s| idents(s, &["name"]));
    match (rot.is_empty(), unresolved) {
        (false, _) => rec.set("rotation_enabled", true),
        (true, false) => rec.set("rotation_enabled", false),
        (true, true) => rec.unknown("rotation_enabled"),
    };
    rec.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_flags_read_allow_statements_only() {
        let doc = json!({ "Statement": [
            { "Effect": "Deny", "Action": "*", "Resource": "*" },
            { "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*" },
        ] });
        let f = policy_flags(&doc);
        assert!(!f.admin && !f.wildcard_action && f.wildcard_resource);
        let admin = json!({ "Statement": { "Effect": "Allow", "Action": "*", "Resource": "*" } });
        assert!(policy_flags(&admin).admin);
    }

    #[test]
    fn any_is_three_valued() {
        assert_eq!(any([Some(false), None, Some(true)]), Some(true));
        assert_eq!(any([Some(false), None]), None);
        assert_eq!(any([]), Some(false));
    }
}
