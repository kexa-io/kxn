//! Native AWS collector.
//!
//! # Why a generic collector and not one client per service
//!
//! The shape adopted in this repo (see `native/azure.rs`) is: one inventory
//! call per cloud, then one detail read per resource, then a normalizer that
//! renames the cloud's field names to the ones the rules read. AWS's equivalent
//! of the Azure Resource Manager listing is **Cloud Control API**
//! (`cloudcontrolapi.<region>.amazonaws.com`, `ListResources` + `GetResource`):
//! several hundred CloudFormation resource types behind one JSON-RPC protocol,
//! one signing name, one pagination scheme. Writing an S3 client, an RDS
//! client, an EKS client and so on would mean five XML dialects and five
//! pagination schemes for the same result.
//!
//! `aws_resources.rs` already reads Cloud Control-shaped payloads
//! (`TypeName` / `Identifier` / `Properties`) to extract resource relations, so
//! this is the shape the rest of the AWS code already expects.
//!
//! A handful of facts have no CloudFormation resource type at all — they are
//! account-level IAM reports rather than resources. Those get an explicit,
//! separately implemented IAM call: the credential report, the account summary,
//! the password policy, the virtual MFA device list and the server certificate
//! list. IAM speaks the old Query protocol and answers XML, which is why this
//! module carries a small XML reader (`xml.rs`).
//!
//! # The two rules this module is built around
//!
//! 1. **An object is declared in [`RESOURCE_TYPES`] only if every property its
//!    rules read is produced.** The rule engine turns a missing property into
//!    `Value::String("")` (`kxn-core/src/engine/evaluator.rs`), and `"" == true`
//!    is false, so a half-normalized object does not degrade into "unknown", it
//!    degrades into a *violation that is not real*. An object nothing produces
//!    is merely a gap; an object produced with holes is disinformation.
//!
//!    The same discipline applies per resource, not just per object: a
//!    normalizer returns `None` — and the resource is dropped with a warning —
//!    rather than emitting a record whose missing field would manufacture a
//!    finding.
//!
//! 2. **Never substitute a value for an answer the API did not give.** Where a
//!    field is absent *and AWS documents that absence as a value* (no
//!    `VersioningConfiguration` means a bucket was never versioned; no
//!    `CloudWatchLogsLogGroupArn` means the trail is not wired to CloudWatch),
//!    the documented meaning is used and the comment says so. Where absence is
//!    indistinguishable from a partial read, the resource is dropped instead.
//!
//! # Credentials
//!
//! Environment only, via [`Credentials::from_env`], session token included — see
//! `aws_sigv4.rs`. The IMDS and container-credential endpoints, `~/.aws/config`
//! profiles and `AWS_WEB_IDENTITY_TOKEN_FILE` are **not** implemented here; a
//! pod using IRSA has `AWS_ROLE_ARN` + `AWS_WEB_IDENTITY_TOKEN_FILE` and no key
//! pair, so it needs an `sts:AssumeRoleWithWebIdentity` exchange this module does
//! not do. What it does support is the case where something upstream has
//! already exported the three variables.

//!
//! # Layout
//!
//! Shared machinery lives here and in four helper modules; every AWS service
//! has its own file that declares the objects it gathers.
//!
//! * `mod.rs` — [`AwsProvider`], the object registry ([`REGISTRY`]), dispatch,
//!   and a per-scan memo ([`AwsProvider::memoized`]).
//! * `transport.rs` — endpoint resolution (`AWS_ENDPOINT_URL[_<SERVICE>]`),
//!   SigV4 signing and the three wire protocols: [`AwsProvider::query_call`]
//!   (Query/XML: IAM, EC2, RDS, SNS…), [`AwsProvider::json_call`]
//!   (`awsJson1.0`/`1.1`: Cloud Control, CloudWatch, KMS…) and
//!   [`AwsProvider::rest_call`] (REST: S3, EKS, Lambda…).
//! * `cloud_control.rs` — list + read every resource of a CloudFormation type.
//! * `xml.rs`, `util.rs` — the XML reader and value coercions.
//! * one file per service (`iam.rs`, `ec2.rs`, `s3.rs`…) — normalizers,
//!   native gatherers and a `pub(super) const OBJECTS: &[AwsObject]`.
//!
//! Adding a service: create `<service>.rs` with its `OBJECTS`, then add one
//! `mod <service>;` line and one `<service>::OBJECTS,` line to [`REGISTRY`].
//! `docs/providers.md` ("Adding an AWS service") has the full procedure.

mod cloud_control;
mod transport;
mod util;
mod xml;

mod cloudtrail;
mod cloudwatch;
mod ec2;
mod ecr;
mod eks;
mod iam;
mod kms;
mod rds;
mod s3;
mod sns;
mod sqs;

use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use serde_json::Value;
use tokio::sync::{Mutex, OnceCell};

use crate::aws_sigv4::Credentials;
use crate::error::ProviderError;
use crate::traits::Provider;

use transport::EndpointOverrides;

/// What every service module imports: `use super::prelude::*;`.
mod prelude {
    pub(super) use std::collections::HashMap;
    pub(super) use std::sync::Arc;

    pub(super) use chrono::{DateTime, Utc};
    pub(super) use serde_json::{json, Map, Value};

    #[cfg(test)]
    pub(super) use super::normalize;
    pub(super) use super::transport::{Host, Service};
    pub(super) use super::util::*;
    pub(super) use super::xml::*;
    pub(super) use super::{AwsObject, AwsProvider};
    pub(super) use crate::error::ProviderError;
}

// ───────────────────────────── registry ─────────────────────────────

/// Every service module's objects. **One line per module**, nothing else to
/// edit: [`RESOURCE_TYPES`] and [`AwsProvider::gather`] are derived from it.
const REGISTRY: &[&[AwsObject]] = &[
    cloudtrail::OBJECTS,
    cloudwatch::OBJECTS,
    ec2::OBJECTS,
    ecr::OBJECTS,
    eks::OBJECTS,
    iam::OBJECTS,
    kms::OBJECTS,
    rds::OBJECTS,
    s3::OBJECTS,
    sns::OBJECTS,
    sqs::OBJECTS,
];

/// The future a native gatherer returns.
pub(super) type GatherFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<Value>, ProviderError>> + Send + 'a>>;

/// A native gatherer: the provider and the object name being gathered (several
/// objects may share one function and shape their output by name).
pub(super) type GatherFn = for<'a> fn(&'a AwsProvider, &'a str) -> GatherFuture<'a>;

/// How one object is produced.
pub(super) enum Source {
    /// Every resource of one CloudFormation type, read through Cloud Control
    /// and passed through `normalize`; a `None` drops that resource with a
    /// warning (see rule 1 above).
    CloudControl {
        type_name: &'static str,
        normalize: fn(&Value) -> Option<Value>,
    },
    /// Anything else: a native API call, a join of several listings, an
    /// account-level report.
    Native(GatherFn),
}

/// One object a service module serves.
pub(super) struct AwsObject {
    pub(super) name: &'static str,
    pub(super) source: Source,
}

impl AwsObject {
    pub(super) const fn cloud_control(
        name: &'static str,
        type_name: &'static str,
        normalize: fn(&Value) -> Option<Value>,
    ) -> Self {
        Self {
            name,
            source: Source::CloudControl {
                type_name,
                normalize,
            },
        }
    }

    pub(super) const fn native(name: &'static str, gather: GatherFn) -> Self {
        Self {
            name,
            source: Source::Native(gather),
        }
    }
}

fn registered() -> impl Iterator<Item = &'static AwsObject> {
    REGISTRY.iter().flat_map(|module| module.iter())
}

fn lookup(object: &str) -> Option<&'static AwsObject> {
    registered().find(|o| o.name == object)
}

/// Cloud Control properties → the object shape the rules read, or `None` when
/// the object is not a Cloud Control one or a property a rule reads is not
/// answerable from this payload.
#[cfg(test)]
fn normalize(object: &str, props: &Value) -> Option<Value> {
    match lookup(object)?.source {
        Source::CloudControl { normalize, .. } => normalize(props),
        Source::Native(_) => None,
    }
}

/// Objects this provider serves, every property of every rule included.
///
/// Deliberately absent, with the reason in each case:
///
/// * `instance` — CIS 2.8 reads `metadata_options.0.http_tokens`.
///   `AWS::EC2::Instance` has no `MetadataOptions` property in CloudFormation
///   at all (IMDSv2 is only configurable through a launch template), so Cloud
///   Control cannot answer it and every instance would be reported as IMDSv1.
/// * `security_group_rule` — CIS 5.2/5.3 read a scalar `from_port`. An
///   "all traffic" ingress (`IpProtocol: -1`) has no `FromPort` in any AWS API,
///   and it is precisely the worst case. Any number written there is invented,
///   and leaving it out makes the two rules pass silently on a wide-open group.
/// * `cloudwatch_log_group` — the two rules require `retention_in_days > 0` and
///   `<= 365`. A log group with no retention never expires, which satisfies the
///   intent and fails both rules under every encoding available.
/// * `load_balancer` — `listener_protocol` is a property of a listener, not of
///   a load balancer; no load balancer payload can carry it, so
///   `aws-cis-elb-https-listener` would fire on every ALB in the account.
/// * `lambda_function` — `policy_is_public` needs the function's
///   resource-based policy. `AWS::Lambda::Function` has no policy property and
///   `AWS::Lambda::Permission` cannot be listed without knowing the statement
///   ids.
/// * `secrets_manager` — rotation lives on `AWS::SecretsManager::RotationSchedule`;
///   `AWS::SecretsManager::Secret` has no rotation field, so `rotation_enabled`
///   is unanswerable from the secret.
/// * `s3_account_public_access_block` and `ebs_encryption_by_default` — both are
///   account-level settings (`s3control:GetPublicAccessBlock`,
///   `ec2:GetEbsEncryptionByDefault`) with no CloudFormation resource type.
/// * `aws_iam_policy` — CIS 1.22 looks for the AWS-managed
///   `AWSCloudShellFullAccess`. Cloud Control's `AWS::IAM::ManagedPolicy` lists
///   customer-managed policies only, so `allows_cloudshell_full_access` would
///   be `false` in every account: a guaranteed false negative. It needs
///   `iam:ListPolicies(OnlyAttached)` + `iam:GetPolicyVersion`.
/// * `aws_accessanalyzer_analyzer` — the rule reads `status`, which is not in
///   the `AWS::AccessAnalyzer::Analyzer` schema. It needs the Access Analyzer
///   REST API (`GET /analyzer`), a third protocol.
///
/// Derived from [`REGISTRY`], sorted.
pub(crate) static RESOURCE_TYPES: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    let mut names: Vec<&'static str> = registered().map(|o| o.name).collect();
    names.sort_unstable();
    names
});

// ───────────────────────────── provider ─────────────────────────────

type MemoCell = Arc<OnceCell<Arc<dyn Any + Send + Sync>>>;

pub struct AwsProvider {
    region: String,
    /// Cloud Control throttles hard per account/region, so detail reads stay
    /// modest by default.
    concurrency: usize,
    /// `AWS_ENDPOINT_URL` / `AWS_ENDPOINT_URL_<SERVICE>`, read once.
    endpoints: EndpointOverrides,
    /// Cloud Control resources, keyed by CloudFormation type name. Several
    /// objects share a source (`AWS::IAM::Role` feeds both `iam_role` and
    /// `aws_iam_role`), and `gather_all` walks every object in turn.
    cloud_control: Mutex<HashMap<String, Arc<Vec<Value>>>>,
    /// Account- or region-level answers several objects share (the IAM
    /// credential report, the password policy…), fetched at most once per
    /// scan. See [`AwsProvider::memoized`].
    memo: Mutex<HashMap<&'static str, MemoCell>>,
}

impl AwsProvider {
    pub fn new(config: Value) -> Result<Self, ProviderError> {
        // No silent fallback to us-east-1. A compliance scan that quietly
        // inspects a region the operator did not mean reports "0 findings" for
        // the region they cared about, which is the most expensive possible
        // way to be wrong.
        let region = crate::config::get_config_or_env(&config, "REGION", Some("AWS"))
            .or_else(|| crate::config::get_config_or_env(&config, "DEFAULT_REGION", Some("AWS")))
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .ok_or_else(|| {
                ProviderError::InvalidConfig(
                    "no AWS region configured; set AWS_REGION or the provider's `region`"
                        .to_string(),
                )
            })?;

        let concurrency = crate::config::get_config_or_env(&config, "CONCURRENCY", Some("AWS"))
            .and_then(|c| c.parse().ok())
            .filter(|c| *c > 0)
            .unwrap_or(8);

        Ok(Self {
            region,
            concurrency,
            endpoints: EndpointOverrides::from_env(&config)?,
            cloud_control: Mutex::new(HashMap::new()),
            memo: Mutex::new(HashMap::new()),
        })
    }

    fn credentials(&self) -> Result<Credentials, ProviderError> {
        Credentials::resolve().map_err(|e| ProviderError::Auth(e.to_string()))
    }

    /// `fetch` at most once per scan under `key`, shared by every object that
    /// asks for it. A failure is not cached: the next caller tries again,
    /// rather than inheriting an error as if it were an answer.
    ///
    /// Keys are namespaced by service (`"iam.credential_report"`); one key must
    /// always be used with the same `T`.
    pub(super) async fn memoized<T, F, Fut>(
        &self,
        key: &'static str,
        fetch: F,
    ) -> Result<Arc<T>, ProviderError>
    where
        T: Any + Send + Sync,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, ProviderError>>,
    {
        let cell = self.memo.lock().await.entry(key).or_default().clone();
        let value = cell
            .get_or_try_init(|| async {
                fetch()
                    .await
                    .map(|v| Arc::new(v) as Arc<dyn Any + Send + Sync>)
            })
            .await?
            .clone();
        value.downcast::<T>().map_err(|_| {
            ProviderError::Api(format!("AWS: memo key {key} used with two different types"))
        })
    }
}

#[async_trait::async_trait]
impl Provider for AwsProvider {
    fn name(&self) -> &str {
        "aws"
    }

    async fn resource_types(&self) -> Result<Vec<String>, ProviderError> {
        Ok(RESOURCE_TYPES.iter().map(|s| s.to_string()).collect())
    }

    async fn gather(&self, resource_type: &str) -> Result<Vec<Value>, ProviderError> {
        // Any CloudFormation type (`AWS::Lambda::Function`), described as Cloud
        // Control returns it — for `kxn get`; no rule reads these.
        if resource_type.starts_with("AWS::") {
            return self.cloud_control_raw(resource_type).await;
        }
        let Some(object) = lookup(resource_type) else {
            return Err(ProviderError::UnsupportedResourceType(
                resource_type.to_string(),
            ));
        };
        match &object.source {
            Source::Native(gather) => gather(self, resource_type).await,
            Source::CloudControl {
                type_name,
                normalize,
            } => {
                let resources = self.cloud_control_resources(type_name).await?;
                Ok(resources
                    .iter()
                    .filter_map(|r| {
                        let props = r.get("Properties")?;
                        let normalized = normalize(props);
                        if normalized.is_none() {
                            tracing::warn!(
                                resource_type,
                                identifier = ?r.get("Identifier"),
                                "AWS: dropped — Cloud Control did not return every property the rules read"
                            );
                        }
                        normalized
                    })
                    .collect())
            }
        }
    }

    /// The default `gather_all` inserts `{"error": "..."}` as the single
    /// resource of a type that failed. For AWS that is actively harmful: the
    /// rules then read `is_multi_region_trail` off an error object, get `""`,
    /// and report a CloudTrail violation caused by a missing IAM permission.
    /// A type that cannot be collected is left out of the map instead — a gap
    /// the operator sees in the logs, not a finding they cannot reproduce.
    async fn gather_all(&self) -> Result<HashMap<String, Vec<Value>>, ProviderError> {
        let mut out = HashMap::new();
        for resource_type in RESOURCE_TYPES.iter() {
            match self.gather(resource_type).await {
                Ok(items) => {
                    out.insert((*resource_type).to_string(), items);
                }
                Err(e) => {
                    tracing::warn!(
                        resource_type, error = %e,
                        "AWS: resource type not collected; its rules will not be evaluated"
                    );
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ── declaration discipline ────────────────────────────────────────────

    #[test]
    fn declared_objects_are_unique() {
        let mut names: Vec<&str> = registered().map(|o| o.name).collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "an object is registered by two modules");
        assert_eq!(names, *RESOURCE_TYPES);
    }

    /// The catalogue before the split into one module per service. Losing an
    /// entry while moving code around would silently stop evaluating rules.
    #[test]
    fn every_object_served_before_the_split_is_still_served() {
        for object in [
            "aws_iam_account_password_policy",
            "aws_iam_account_summary",
            "aws_iam_credential_report",
            "aws_iam_role",
            "aws_iam_server_certificate",
            "aws_iam_support_role",
            "aws_iam_users",
            "aws_iam_virtual_mfa_devices",
            "cloudtrail",
            "ebs_volume",
            "ecr_repository",
            "eks_cluster",
            "iam_account_password_policy",
            "iam_role",
            "iam_user",
            "kms_key",
            "metrics",
            "rds_cluster",
            "rds_instance",
            "s3_bucket",
            "security_group",
            "sns_topic",
            "sqs_queue",
            "vpc",
        ] {
            assert!(
                RESOURCE_TYPES.contains(&object),
                "{object} is no longer registered"
            );
        }
    }

    #[test]
    fn cloud_control_objects_name_a_cloudformation_type() {
        for object in registered() {
            if let Source::CloudControl { type_name, .. } = object.source {
                assert!(
                    type_name.starts_with("AWS::") && type_name.matches("::").count() == 2,
                    "{}: {type_name} is not a CloudFormation type name",
                    object.name
                );
            }
        }
    }

    /// The objects deliberately left out must stay out: each was excluded
    /// because at least one property its rules read cannot be answered, and
    /// adding it back without that property manufactures findings.
    #[test]
    fn knowingly_unanswerable_objects_stay_out() {
        for object in [
            "instance",
            "security_group_rule",
            "cloudwatch_log_group",
            "load_balancer",
            "lambda_function",
            "secrets_manager",
            "s3_account_public_access_block",
            "ebs_encryption_by_default",
            "aws_iam_policy",
            "aws_accessanalyzer_analyzer",
        ] {
            assert!(
                !RESOURCE_TYPES.contains(&object),
                "{object} is declared but at least one property its rules read is unanswerable"
            );
        }
    }

    /// The reason for every "dropped rather than scored" decision above,
    /// pinned: the engine reads a missing property as an empty string, and an
    /// empty string satisfies none of the boolean rules.
    #[test]
    fn a_missing_property_is_read_as_an_empty_string_by_the_engine() {
        use kxn_core::engine::property::get_sub_property;
        let half_normalized = json!({ "s3_bucket_name": "b" });
        assert!(get_sub_property(&half_normalized, "is_multi_region_trail").is_none());
        // Which the evaluator turns into Value::String("") — and
        // check_equal(true, "") is false, i.e. a violation.
        assert!(!kxn_core::engine::conditions::check_equal(
            &json!(true),
            &json!("")
        ));
    }

    #[test]
    fn requires_an_explicit_region() {
        // A scanner that silently defaults to us-east-1 reports "no findings"
        // for the region the operator actually meant.
        let err = AwsProvider::new(json!({})).err();
        // The env of the test process may legitimately carry AWS_REGION; only
        // assert the failure shape when it does not.
        if std::env::var("AWS_REGION").is_err() && std::env::var("AWS_DEFAULT_REGION").is_err() {
            assert!(matches!(err, Some(ProviderError::InvalidConfig(_))));
        }
        let ok = AwsProvider::new(json!({ "region": "eu-west-3" })).unwrap();
        assert_eq!(ok.region, "eu-west-3");
        assert_eq!(ok.concurrency, 8);
    }
}
