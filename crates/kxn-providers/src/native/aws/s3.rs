//! S3: every bucket of the scanned region with the settings the rules read
//! (public access, policy, ACL, encryption, versioning, MFA delete, access
//! logging, Object Lock, lifecycle), and the account-level Block Public Access
//! configuration. Native REST calls, because the CloudFormation schema has no
//! ACL grants, no MFA delete status and no account-level setting.

use std::collections::BTreeMap;

use futures::stream::{self, StreamExt, TryStreamExt};

use super::prelude::*;
use super::respolicy::{parse_policy, policy_denies_insecure_transport, policy_is_public};
use super::restjson::is_aws_error;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("s3_bucket", |p, _| Box::pin(p.gather_s3_buckets())),
    AwsObject::native("s3_account_public_access_block", |p, _| {
        Box::pin(p.gather_s3_account_public_access_block())
    }),
];

/// `s3.<region>.amazonaws.com`, REST/XML. Buckets are addressed path-style
/// (`/<bucket>?<subresource>`), which works with endpoint overrides and
/// emulators; AWS still serves path-style requests on regional endpoints.
const S3: Service = Service {
    env_id: "S3",
    signing_name: "s3",
    host: Host::Regional("s3"),
};

/// `s3-control.<region>.amazonaws.com`, with the account in `x-amz-account-id`.
const S3_CONTROL: Service = Service {
    env_id: "S3_CONTROL",
    signing_name: "s3",
    host: Host::Regional("s3-control"),
};

/// `sts.<region>.amazonaws.com`, for the account id S3 Control needs.
const STS: Service = Service {
    env_id: "STS",
    signing_name: "sts",
    host: Host::Regional("sts"),
};

/// The four Block Public Access switches, from either level.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(super) struct PublicAccessBlock {
    block_public_acls: bool,
    ignore_public_acls: bool,
    block_public_policy: bool,
    restrict_public_buckets: bool,
}

impl PublicAccessBlock {
    /// `<PublicAccessBlockConfiguration>` content. A switch AWS leaves out is
    /// off, as the API reference states for every one of them.
    fn from_xml(doc: &Value) -> Option<Self> {
        let flag = |name: &str| match doc.get(name) {
            None => Some(false),
            Some(v) => as_bool(v),
        };
        Some(Self {
            block_public_acls: flag("BlockPublicAcls")?,
            ignore_public_acls: flag("IgnorePublicAcls")?,
            block_public_policy: flag("BlockPublicPolicy")?,
            restrict_public_buckets: flag("RestrictPublicBuckets")?,
        })
    }

    fn all(&self) -> bool {
        self.block_public_acls
            && self.ignore_public_acls
            && self.block_public_policy
            && self.restrict_public_buckets
    }

    fn to_json(self) -> Value {
        json!({
            "block_public_acls": self.block_public_acls,
            "ignore_public_acls": self.ignore_public_acls,
            "block_public_policy": self.block_public_policy,
            "restrict_public_buckets": self.restrict_public_buckets,
            "all_enabled": self.all(),
        })
    }
}

/// Everything read about one bucket, before it is shaped into the object.
#[derive(Debug, Default)]
struct BucketFacts {
    name: String,
    region: String,
    policy: Option<Value>,
    acl: Value,
    encryption: Option<Value>,
    versioning: Value,
    logging: Value,
    object_lock: Option<Value>,
    lifecycle: Option<Value>,
    public_access_block: Option<PublicAccessBlock>,
    object_ownership: Option<String>,
}

/// `LocationConstraint` → region: empty is us-east-1, `EU` the old name of
/// eu-west-1 (GetBucketLocation API reference).
fn location_to_region(location: &str) -> String {
    match location.trim() {
        "" => "us-east-1".to_string(),
        "EU" => "eu-west-1".to_string(),
        other => other.to_string(),
    }
}

const ALL_USERS: &str = "http://acs.amazonaws.com/groups/global/AllUsers";
const AUTHENTICATED_USERS: &str = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers";

/// Grants to everyone or to every AWS account, from a GetBucketAcl answer.
fn acl_public_grants(acl: &Value) -> Vec<String> {
    repeated(acl.get("AccessControlList"), "Grant")
        .into_iter()
        .filter_map(|g| {
            let uri = g.pointer("/Grantee/URI").and_then(|v| v.as_str())?;
            (uri == ALL_USERS || uri == AUTHENTICATED_USERS).then(|| {
                format!(
                    "{}:{}",
                    uri.rsplit('/').next().unwrap_or(uri),
                    g.get("Permission").and_then(|v| v.as_str()).unwrap_or("?")
                )
            })
        })
        .collect()
}

fn xml_str<'a>(v: &'a Value, path: &str) -> &'a str {
    v.pointer(path).and_then(|x| x.as_str()).unwrap_or_default()
}

/// The `s3_bucket` object. `account` is the account-level Block Public Access.
fn bucket_object(f: &BucketFacts, account: PublicAccessBlock) -> Value {
    let bucket_pab = f.public_access_block.unwrap_or_default();
    let acls_disabled = f.object_ownership.as_deref() == Some("BucketOwnerEnforced");

    // GetBucketVersioning answers an empty document for a bucket that was
    // never versioned: that is the answer "off", not a hole.
    let versioning_status = xml_str(&f.versioning, "/Status");
    let mfa_delete = xml_str(&f.versioning, "/MfaDelete") == "Enabled";

    // Since January 2023 every bucket answers an encryption configuration;
    // ServerSideEncryptionConfigurationNotFoundError (older emulators, very old
    // partitions) means no default encryption is configured.
    let sse_rules: Vec<Value> = f
        .encryption
        .as_ref()
        .map(|e| repeated(Some(e), "Rule").into_iter().cloned().collect())
        .unwrap_or_default();
    let sse_default = |field: &str| {
        sse_rules
            .first()
            .and_then(|r| r.pointer(&format!("/ApplyServerSideEncryptionByDefault/{field}")))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let sse_algorithm = sse_default("SSEAlgorithm");
    let sse_kms_key = sse_default("KMSMasterKeyID");

    let policy_public = f.policy.as_ref().is_some_and(policy_is_public);
    let acl_grants = acl_public_grants(&f.acl);
    let acl_public = !acl_grants.is_empty() && !acls_disabled;
    let restrict = account.restrict_public_buckets || bucket_pab.restrict_public_buckets;
    let ignore_acls = account.ignore_public_acls || bucket_pab.ignore_public_acls;
    let is_public = (policy_public && !restrict) || (acl_public && !ignore_acls);

    let logging_target = xml_str(&f.logging, "/LoggingEnabled/TargetBucket");
    let object_lock = f
        .object_lock
        .as_ref()
        .is_some_and(|o| xml_str(o, "/ObjectLockEnabled") == "Enabled");
    let lifecycle_rules = f
        .lifecycle
        .as_ref()
        .map(|l| {
            repeated(Some(l), "Rule")
                .into_iter()
                .filter(|r| xml_str(r, "/Status") == "Enabled")
                .count()
        })
        .unwrap_or(0);

    json!({
        "name": f.name,
        "region": f.region,
        // Terraform's list-of-one shape, read by rules/aws-cis.toml.
        "versioning": [{ "enabled": versioning_status == "Enabled" }],
        "versioning_status": if versioning_status.is_empty() { "Disabled" } else { versioning_status },
        "mfa_delete_enabled": mfa_delete,
        "server_side_encryption_configuration": if sse_rules.is_empty() { json!("") } else { json!(sse_rules) },
        "sse_algorithm": sse_algorithm,
        "sse_kms_key_id": sse_kms_key,
        "default_encryption_kms": sse_algorithm.starts_with("aws:kms"),
        "policy_exists": f.policy.is_some(),
        "policy_public": policy_public,
        "policy_denies_insecure_transport": f
            .policy
            .as_ref()
            .is_some_and(|p| policy_denies_insecure_transport(p, "s3")),
        "acl_public_grants": acl_grants,
        "acl_public": acl_public,
        "object_ownership": f.object_ownership.clone().unwrap_or_else(|| "ObjectWriter".into()),
        "acls_disabled": acls_disabled,
        "public_access_block": bucket_pab.to_json(),
        "public_access_block_all": bucket_pab.all(),
        "public_access_blocked": bucket_pab.all() || account.all(),
        "is_public": is_public,
        "logging_enabled": !logging_target.is_empty(),
        "logging_target_bucket": logging_target,
        "object_lock_enabled": object_lock,
        "lifecycle_rules_enabled": lifecycle_rules,
    })
}

impl AwsProvider {
    async fn s3_get(&self, bucket: &str, subresource: &str) -> Result<String, ProviderError> {
        self.rest_call(
            &S3,
            "GET",
            &format!("/{bucket}"),
            &[(subresource.to_string(), String::new())],
        )
        .await
    }

    /// A sub-resource that AWS answers with `absent_code` when it was never
    /// configured: that code is `None`, any other error is an error.
    async fn s3_optional(
        &self,
        bucket: &str,
        subresource: &str,
        absent_code: &str,
    ) -> Result<Option<String>, ProviderError> {
        match self.s3_get(bucket, subresource).await {
            Ok(text) => Ok(Some(text)),
            Err(e) if is_aws_error(&e, absent_code) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn s3_xml(&self, bucket: &str, subresource: &str) -> Result<Value, ProviderError> {
        let text = self.s3_get(bucket, subresource).await?;
        parse_s3_xml(&text, subresource)
    }

    async fn s3_optional_xml(
        &self,
        bucket: &str,
        subresource: &str,
        absent_code: &str,
    ) -> Result<Option<Value>, ProviderError> {
        match self.s3_optional(bucket, subresource, absent_code).await? {
            Some(text) => parse_s3_xml(&text, subresource).map(Some),
            None => Ok(None),
        }
    }

    /// The account id of the credentials, once per scan.
    pub(super) async fn caller_account_id(&self) -> Result<Arc<String>, ProviderError> {
        self.memoized("sts.account_id", || async {
            let doc = self
                .query_call(&STS, "2011-06-15", "GetCallerIdentity", &[])
                .await?;
            doc.pointer("/GetCallerIdentityResult/Account")
                .and_then(|v| v.as_str())
                .filter(|a| !a.is_empty())
                .map(String::from)
                .ok_or_else(|| {
                    ProviderError::Api("STS GetCallerIdentity: no Account in the answer".into())
                })
        })
        .await
    }

    /// Account-level Block Public Access (`s3control:GetPublicAccessBlock`).
    async fn s3_account_pab(&self) -> Result<Arc<PublicAccessBlock>, ProviderError> {
        self.memoized("s3.account_public_access_block", || async {
            let account = self.caller_account_id().await?;
            let mut headers = BTreeMap::new();
            headers.insert("x-amz-account-id".to_string(), account.to_string());
            headers.insert(
                "x-amz-content-sha256".to_string(),
                crate::aws_sigv4::EMPTY_PAYLOAD_SHA256.to_string(),
            );
            let what = "S3_CONTROL GetPublicAccessBlock";
            match self
                .signed_call(
                    &S3_CONTROL,
                    "GET",
                    "/v20180820/configuration/publicAccessBlock",
                    &[],
                    headers,
                    Vec::new(),
                    what,
                )
                .await
            {
                Ok(text) => parse_s3_xml(&text, "publicAccessBlock").and_then(|doc| {
                    PublicAccessBlock::from_xml(&doc)
                        .ok_or_else(|| ProviderError::Api(format!("{what}: not a boolean")))
                }),
                // Documented: no configuration means none of the four is on.
                Err(e) if is_aws_error(&e, "NoSuchPublicAccessBlockConfiguration") => {
                    Ok(PublicAccessBlock::default())
                }
                Err(e) => Err(e),
            }
        })
        .await
    }

    async fn gather_s3_account_public_access_block(&self) -> Result<Vec<Value>, ProviderError> {
        let pab = *self.s3_account_pab().await?;
        let account = self.caller_account_id().await?;
        let mut row = pab.to_json();
        row["account_id"] = json!(account.as_str());
        Ok(vec![row])
    }

    /// Bucket names of the scanned region. ListBuckets is global; it is asked
    /// for this region only (`bucket-region`) and each answer is checked,
    /// falling back to GetBucketLocation when `BucketRegion` is not returned.
    async fn s3_bucket_names(&self) -> Result<Vec<String>, ProviderError> {
        let mut names = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![
                ("bucket-region".to_string(), self.region.clone()),
                ("max-buckets".to_string(), "1000".to_string()),
            ];
            if let Some(t) = &token {
                query.push(("continuation-token".to_string(), t.clone()));
            }
            let text = self.rest_call(&S3, "GET", "/", &query).await?;
            let doc = parse_s3_xml(&text, "ListBuckets")?;
            for b in repeated(doc.get("Buckets"), "Bucket") {
                let Some(name) = b.get("Name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let region = match b.get("BucketRegion").and_then(|v| v.as_str()) {
                    Some(r) if !r.is_empty() => r.to_string(),
                    _ => match self.s3_get(name, "location").await {
                        Ok(text) => location_to_region(
                            parse_s3_xml(&text, "location")?
                                .as_str()
                                .unwrap_or_default(),
                        ),
                        Err(e) if is_aws_error(&e, "NoSuchBucket") => continue,
                        Err(e) => return Err(e),
                    },
                };
                if region == self.region {
                    names.push(name.to_string());
                }
            }
            token = doc
                .get("ContinuationToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(names);
            }
        }
    }

    async fn s3_bucket_facts(&self, name: String) -> Result<Option<BucketFacts>, ProviderError> {
        let policy = match self
            .s3_optional(&name, "policy", "NoSuchBucketPolicy")
            .await
        {
            Ok(p) => p,
            // Deleted between the listing and this read.
            Err(e) if is_aws_error(&e, "NoSuchBucket") => return Ok(None),
            Err(e) => return Err(e),
        };
        let policy = match policy {
            Some(text) => Some(parse_policy(&text).ok_or_else(|| {
                ProviderError::Api(format!("S3 GetBucketPolicy {name}: unparseable policy"))
            })?),
            None => None,
        };
        let pab = self
            .s3_optional_xml(
                &name,
                "publicAccessBlock",
                "NoSuchPublicAccessBlockConfiguration",
            )
            .await?
            .map(|doc| {
                PublicAccessBlock::from_xml(&doc).ok_or_else(|| {
                    ProviderError::Api(format!("S3 GetPublicAccessBlock {name}: not a boolean"))
                })
            })
            .transpose()?;
        let ownership = self
            .s3_optional_xml(&name, "ownershipControls", "OwnershipControlsNotFoundError")
            .await?
            .map(|doc| xml_str(&doc, "/Rule/ObjectOwnership").to_string())
            .filter(|o| !o.is_empty());

        Ok(Some(BucketFacts {
            acl: self.s3_xml(&name, "acl").await?,
            encryption: self
                .s3_optional_xml(
                    &name,
                    "encryption",
                    "ServerSideEncryptionConfigurationNotFoundError",
                )
                .await?,
            versioning: self.s3_xml(&name, "versioning").await?,
            logging: self.s3_xml(&name, "logging").await?,
            object_lock: self
                .s3_optional_xml(&name, "object-lock", "ObjectLockConfigurationNotFoundError")
                .await?,
            lifecycle: self
                .s3_optional_xml(&name, "lifecycle", "NoSuchLifecycleConfiguration")
                .await?,
            region: self.region.clone(),
            policy,
            public_access_block: pab,
            object_ownership: ownership,
            name,
        }))
    }

    async fn gather_s3_buckets(&self) -> Result<Vec<Value>, ProviderError> {
        // Read first: a bucket's exposure depends on the account switches, and
        // a failed read of those must fail the object, not read as "off".
        let account = *self.s3_account_pab().await?;
        let names = self.s3_bucket_names().await?;
        let facts: Vec<Option<BucketFacts>> = stream::iter(names)
            .map(|name| self.s3_bucket_facts(name))
            .buffer_unordered(self.concurrency)
            .try_collect()
            .await?;
        let mut buckets: Vec<Value> = facts
            .iter()
            .flatten()
            .map(|f| bucket_object(f, account))
            .collect();
        buckets.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Ok(buckets)
    }

    /// Exposure and access logging of one bucket, for the CloudTrail module.
    /// `Ok(None)` when the bucket does not exist.
    pub(super) async fn s3_bucket_summary(
        &self,
        name: &str,
    ) -> Result<Option<Value>, ProviderError> {
        let account = *self.s3_account_pab().await?;
        Ok(self
            .s3_bucket_facts(name.to_string())
            .await?
            .map(|f| bucket_object(&f, account)))
    }
}

/// S3 answers XML; an empty body (some sub-resources of an unconfigured
/// bucket) is an empty document.
fn parse_s3_xml(text: &str, what: &str) -> Result<Value, ProviderError> {
    if text.trim().is_empty() {
        return Ok(Value::String(String::new()));
    }
    parse_xml(text).ok_or_else(|| ProviderError::Api(format!("S3 {what}: unparseable XML")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kxn_core::engine::property::get_sub_property;

    fn xml(s: &str) -> Value {
        parse_xml(s).unwrap()
    }

    fn empty() -> Value {
        Value::String(String::new())
    }

    /// Response bodies from the S3 API reference (GetBucketAcl,
    /// GetBucketVersioning, GetBucketEncryption, GetBucketLogging):
    /// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketAcl.html
    #[test]
    fn a_bucket_with_a_public_read_acl_is_public_unless_acls_are_ignored() {
        let acl = xml(
            r#"<AccessControlPolicy><Owner><ID>75aa57f09aa0c8caeab4f8c24e99d10f8e7faeebf76c078efc7c6caea54ba06a</ID></Owner>
            <AccessControlList>
              <Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>75aa57f09aa0c8caeab4f8c24e99d10f8e7faeebf76c078efc7c6caea54ba06a</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant>
              <Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant>
            </AccessControlList></AccessControlPolicy>"#,
        );
        let facts = BucketFacts {
            name: "b".into(),
            acl,
            versioning: empty(),
            logging: empty(),
            ..Default::default()
        };
        let open = bucket_object(&facts, PublicAccessBlock::default());
        assert_eq!(open["acl_public"], json!(true));
        assert_eq!(open["is_public"], json!(true));
        assert_eq!(open["acl_public_grants"], json!(["AllUsers:READ"]));
        assert_eq!(open["versioning_status"], json!("Disabled"));
        assert_eq!(open["server_side_encryption_configuration"], json!(""));

        let account = PublicAccessBlock {
            ignore_public_acls: true,
            ..Default::default()
        };
        assert_eq!(bucket_object(&facts, account)["is_public"], json!(false));
    }

    #[test]
    fn versioning_encryption_and_logging_are_read_from_the_documented_bodies() {
        let facts = BucketFacts {
            name: "b".into(),
            acl: empty(),
            versioning: xml(
                r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>"#,
            ),
            encryption: Some(xml(
                r#"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>arn:aws:kms:us-east-1:111122223333:key/k</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>"#,
            )),
            logging: xml(
                r#"<BucketLoggingStatus xmlns="http://doc.s3.amazonaws.com/2006-03-01"><LoggingEnabled><TargetBucket>logs</TargetBucket><TargetPrefix>b/</TargetPrefix></LoggingEnabled></BucketLoggingStatus>"#,
            ),
            object_lock: Some(xml(
                r#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"#,
            )),
            lifecycle: Some(xml(
                r#"<LifecycleConfiguration><Rule><ID>a</ID><Status>Enabled</Status></Rule><Rule><ID>b</ID><Status>Disabled</Status></Rule></LifecycleConfiguration>"#,
            )),
            ..Default::default()
        };
        let b = bucket_object(&facts, PublicAccessBlock::default());
        assert_eq!(
            get_sub_property(&b, "versioning.0.enabled"),
            Some(&json!(true))
        );
        assert_eq!(b["mfa_delete_enabled"], json!(true));
        assert_eq!(b["sse_algorithm"], json!("aws:kms"));
        assert_eq!(b["default_encryption_kms"], json!(true));
        assert_ne!(b["server_side_encryption_configuration"], json!(""));
        assert_eq!(b["logging_enabled"], json!(true));
        assert_eq!(b["logging_target_bucket"], json!("logs"));
        assert_eq!(b["object_lock_enabled"], json!(true));
        assert_eq!(b["lifecycle_rules_enabled"], json!(1));
        assert_eq!(b["is_public"], json!(false));
    }

    #[test]
    fn a_public_policy_is_blocked_by_restrict_public_buckets() {
        let facts = BucketFacts {
            name: "b".into(),
            acl: empty(),
            versioning: empty(),
            logging: empty(),
            policy: Some(json!({"Statement": [{"Effect": "Allow", "Principal": "*",
                "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]})),
            ..Default::default()
        };
        assert_eq!(
            bucket_object(&facts, PublicAccessBlock::default())["is_public"],
            json!(true)
        );
        let restricted = PublicAccessBlock {
            restrict_public_buckets: true,
            ..Default::default()
        };
        let b = bucket_object(&facts, restricted);
        assert_eq!(b["policy_public"], json!(true));
        assert_eq!(b["is_public"], json!(false));
    }

    /// https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_GetPublicAccessBlock.html
    #[test]
    fn reads_the_account_public_access_block() {
        let doc = xml(
            r#"<?xml version="1.0" encoding="UTF-8"?><PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>"#,
        );
        let pab = PublicAccessBlock::from_xml(&doc).unwrap();
        assert!(pab.block_public_acls && !pab.restrict_public_buckets);
        assert!(!pab.all());
        assert!(PublicAccessBlock::from_xml(&json!({"BlockPublicAcls": "maybe"})).is_none());
    }

    #[test]
    fn bucket_locations_map_to_regions() {
        assert_eq!(location_to_region(""), "us-east-1");
        assert_eq!(location_to_region("EU"), "eu-west-1");
        assert_eq!(location_to_region("eu-west-3"), "eu-west-3");
    }
}
