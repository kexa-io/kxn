//! What the analysis reads: an AWS account as a gatherer saw it.
//!
//! Every field is plain data so the analysis can be run on a snapshot (tests,
//! `kxn paths --inventory file.json`) as well as on a live gather. Policy
//! documents are kept as JSON values, already URL-decoded.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One AWS account (IAM is global) plus the compute of one region and the S3
/// buckets of every region.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Inventory {
    pub account_id: String,
    /// The region the compute (EC2, Lambda) and secrets were read in.
    pub region: String,
    pub users: Vec<User>,
    pub groups: Vec<Group>,
    pub roles: Vec<Role>,
    /// Every managed policy attached to something, AWS-managed ones included,
    /// with all of their versions.
    pub managed_policies: Vec<ManagedPolicy>,
    pub instances: Vec<Instance>,
    pub security_groups: Vec<SecurityGroup>,
    pub functions: Vec<Function>,
    pub buckets: Vec<Bucket>,
    pub secrets: Vec<DataResource>,
    pub kms_keys: Vec<DataResource>,
    /// The account-level S3 Block Public Access settings; `None` when none are
    /// configured.
    pub account_public_access_block: Option<PublicAccessBlock>,
}

/// An inline policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InlinePolicy {
    pub name: String,
    pub document: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct User {
    pub name: String,
    pub arn: String,
    /// Group names.
    pub groups: Vec<String>,
    pub inline_policies: Vec<InlinePolicy>,
    /// Managed policy ARNs.
    pub attached_policies: Vec<String>,
    pub permissions_boundary: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Group {
    pub name: String,
    pub arn: String,
    pub inline_policies: Vec<InlinePolicy>,
    pub attached_policies: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Role {
    pub name: String,
    pub arn: String,
    pub trust_policy: Value,
    pub inline_policies: Vec<InlinePolicy>,
    pub attached_policies: Vec<String>,
    pub permissions_boundary: Option<String>,
    /// ARNs of the instance profiles that hold this role.
    pub instance_profiles: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyVersion {
    pub version_id: String,
    pub is_default: bool,
    pub document: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ManagedPolicy {
    pub name: String,
    pub arn: String,
    pub versions: Vec<PolicyVersion>,
}

impl ManagedPolicy {
    pub fn default_version(&self) -> Option<&PolicyVersion> {
        self.versions.iter().find(|v| v.is_default)
    }

    /// AWS-managed policies (`arn:aws:iam::aws:policy/...`) cannot be edited
    /// by anyone in the account.
    pub fn is_aws_managed(&self) -> bool {
        self.arn.contains(":iam::aws:policy/")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Instance {
    pub id: String,
    pub arn: String,
    /// `running`, `stopped`...
    pub state: String,
    pub name: Option<String>,
    pub public_ip: Option<String>,
    /// IPv6 addresses are globally routable.
    pub ipv6_addresses: Vec<String>,
    pub security_groups: Vec<String>,
    pub instance_profile_arn: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IngressRule {
    /// `tcp`, `udp`, `icmp` or `-1` (all).
    pub protocol: String,
    pub from_port: Option<i64>,
    pub to_port: Option<i64>,
    pub ipv4_ranges: Vec<String>,
    pub ipv6_ranges: Vec<String>,
}

impl IngressRule {
    /// `tcp/22`, `tcp/80-443`, `all traffic`.
    pub fn describe(&self) -> String {
        if self.protocol == "-1" {
            return "all traffic".to_string();
        }
        match (self.from_port, self.to_port) {
            (Some(a), Some(b)) if a == b => format!("{}/{a}", self.protocol),
            (Some(a), Some(b)) => format!("{}/{a}-{b}", self.protocol),
            _ => self.protocol.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityGroup {
    pub id: String,
    pub name: String,
    pub ingress: Vec<IngressRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Function {
    pub name: String,
    pub arn: String,
    pub role_arn: String,
    /// `NONE` or `AWS_IAM` when the function has a function URL.
    pub url_auth_type: Option<String>,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PublicAccessBlock {
    pub block_public_acls: bool,
    pub ignore_public_acls: bool,
    pub block_public_policy: bool,
    pub restrict_public_buckets: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AclGrant {
    /// Group grantees: `http://acs.amazonaws.com/groups/global/AllUsers`.
    pub grantee_uri: Option<String>,
    pub permission: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Bucket {
    pub name: String,
    pub region: String,
    /// The bucket policy; `None` when the bucket has none.
    pub policy: Option<Value>,
    pub acl_grants: Vec<AclGrant>,
    pub public_access_block: Option<PublicAccessBlock>,
}

impl Bucket {
    pub fn arn(&self) -> String {
        format!("arn:aws:s3:::{}", self.name)
    }
}

/// A secret or a KMS key: something principals read, identified by ARN.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DataResource {
    pub name: String,
    pub arn: String,
}
