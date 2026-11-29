//! Attack paths: the inventory `kxn-paths` analyzes, and the `attack_path`
//! object (one resource per path) the rule engine scores.
//!
//! This module reads what the analysis needs and nothing else, through its own
//! calls, so it does not depend on how the other service modules shape their
//! objects:
//!
//! * IAM `GetAccountAuthorizationDetails`: every user, group and role with
//!   inline policies, attached managed policies (all versions), trust
//!   policies, instance profiles and permissions boundaries, in one paginated
//!   call.
//! * STS `GetCallerIdentity`: the account id.
//! * EC2 `DescribeInstances` and `DescribeSecurityGroups` (scan region).
//! * Lambda `ListFunctions` and `GetFunctionUrlConfig` (scan region).
//! * S3 `ListBuckets`, then per bucket its location, policy, ACL and Block
//!   Public Access settings, in the bucket's own region; S3 Control
//!   `GetPublicAccessBlock` for the account.
//! * Secrets Manager `ListSecrets` and KMS `ListKeys` (scan region).
//!
//! Any failed call fails the whole analysis, except the answers AWS documents
//! as "not configured" (no bucket policy, no Block Public Access settings, no
//! function URL). A partial inventory would report "no attack path" for the
//! part it could not read, which is the one answer a reader trusts blindly.

use futures::stream::{self, StreamExt, TryStreamExt};
use kxn_paths::inventory::{
    AclGrant, Bucket, DataResource, Function, Group, IngressRule, InlinePolicy, Instance,
    Inventory, ManagedPolicy, PolicyVersion, PublicAccessBlock, Role, SecurityGroup, User,
};

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("attack_path", |p, _| {
    Box::pin(p.gather_attack_paths())
})];

const IAM: Service = Service {
    env_id: "IAM",
    signing_name: "iam",
    host: Host::Global {
        host: "iam.amazonaws.com",
        signing_region: "us-east-1",
    },
};
const STS: Service = Service {
    env_id: "STS",
    signing_name: "sts",
    host: Host::Regional("sts"),
};
const EC2: Service = Service {
    env_id: "EC2",
    signing_name: "ec2",
    host: Host::Regional("ec2"),
};
const LAMBDA: Service = Service {
    env_id: "LAMBDA",
    signing_name: "lambda",
    host: Host::Regional("lambda"),
};
const S3: Service = Service {
    env_id: "S3",
    signing_name: "s3",
    host: Host::Regional("s3"),
};
const SECRETS_MANAGER: Service = Service {
    env_id: "SECRETS_MANAGER",
    signing_name: "secretsmanager",
    host: Host::Regional("secretsmanager"),
};
const KMS: Service = Service {
    env_id: "KMS",
    signing_name: "kms",
    host: Host::Regional("kms"),
};

/// Is this error the code AWS uses to say "not configured"?
fn is_code(e: &ProviderError, code: &str) -> bool {
    match e {
        ProviderError::NotFound(m) | ProviderError::Api(m) => m.contains(&format!(" {code}:")),
        _ => false,
    }
}

/// A 404 that names nothing more precise (Lambda's errors carry their code
/// in a header, not in the body).
fn is_not_found(e: &ProviderError) -> bool {
    match e {
        ProviderError::NotFound(_) => true,
        ProviderError::Api(m) => m.contains("(404 Not Found)"),
        _ => false,
    }
}

// ───────────────────────── IAM ─────────────────────────

/// IAM returns policy documents percent-encoded; some emulators do not.
fn policy_document(raw: Option<&Value>) -> Value {
    let Some(text) = raw.and_then(|v| v.as_str()) else {
        return Value::Null;
    };
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        return v;
    }
    serde_json::from_str::<Value>(&percent_decode(text)).unwrap_or(Value::Null)
}

fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

fn inline(list: Option<&Value>) -> Vec<InlinePolicy> {
    members(list)
        .into_iter()
        .map(|m| InlinePolicy {
            name: text(m, "PolicyName"),
            document: policy_document(m.get("PolicyDocument")),
        })
        .collect()
}

fn attached(list: Option<&Value>) -> Vec<String> {
    members(list)
        .into_iter()
        .filter_map(|m| {
            m.get("PolicyArn")
                .and_then(|v| v.as_str())
                .map(String::from)
        })
        .collect()
}

fn boundary(v: &Value) -> Option<String> {
    v.pointer("/PermissionsBoundary/PermissionsBoundaryArn")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// The instance profiles of a role entry. Each profile lists its own `Roles`;
/// a profile that names other roles only is dropped. AWS lists only the
/// role's profiles here, but Moto lists every profile of the account under
/// every role, and trusting that would hand each instance every role.
fn role_instance_profiles(role: &Value) -> Vec<String> {
    let arn = role.get("Arn").and_then(|v| v.as_str()).unwrap_or_default();
    members(role.get("InstanceProfileList"))
        .into_iter()
        .filter(|p| {
            p.get("Roles").is_none()
                || members(p.get("Roles"))
                    .iter()
                    .any(|m| m.get("Arn").and_then(|v| v.as_str()) == Some(arn))
        })
        .filter_map(|p| p.get("Arn").and_then(|v| v.as_str()).map(String::from))
        .collect()
}

/// One `GetAccountAuthorizationDetailsResult` page into the inventory.
fn read_authorization_page(page: &Value, inv: &mut Inventory) {
    for u in members(page.get("UserDetailList")) {
        inv.users.push(User {
            name: text(u, "UserName"),
            arn: text(u, "Arn"),
            groups: members(u.get("GroupList"))
                .into_iter()
                .filter_map(|g| g.as_str().map(String::from))
                .collect(),
            inline_policies: inline(u.get("UserPolicyList")),
            attached_policies: attached(u.get("AttachedManagedPolicies")),
            permissions_boundary: boundary(u),
        });
    }
    for g in members(page.get("GroupDetailList")) {
        inv.groups.push(Group {
            name: text(g, "GroupName"),
            arn: text(g, "Arn"),
            inline_policies: inline(g.get("GroupPolicyList")),
            attached_policies: attached(g.get("AttachedManagedPolicies")),
        });
    }
    for r in members(page.get("RoleDetailList")) {
        inv.roles.push(Role {
            name: text(r, "RoleName"),
            arn: text(r, "Arn"),
            trust_policy: policy_document(r.get("AssumeRolePolicyDocument")),
            inline_policies: inline(r.get("RolePolicyList")),
            attached_policies: attached(r.get("AttachedManagedPolicies")),
            permissions_boundary: boundary(r),
            instance_profiles: role_instance_profiles(r),
        });
    }
    for p in members(page.get("Policies")) {
        inv.managed_policies.push(ManagedPolicy {
            name: text(p, "PolicyName"),
            arn: text(p, "Arn"),
            versions: members(p.get("PolicyVersionList"))
                .into_iter()
                .map(|v| PolicyVersion {
                    version_id: text(v, "VersionId"),
                    is_default: v.get("IsDefaultVersion").and_then(as_bool).unwrap_or(false),
                    document: policy_document(v.get("Document")),
                })
                .collect(),
        });
    }
}

// ───────────────────────── EC2 ─────────────────────────

fn read_instances(doc: &Value, region: &str, account: &str, out: &mut Vec<Instance>) {
    for reservation in repeated(doc.get("reservationSet"), "item") {
        for i in repeated(reservation.get("instancesSet"), "item") {
            let id = text(i, "instanceId");
            let mut groups: Vec<String> = repeated(i.get("groupSet"), "item")
                .into_iter()
                .map(|g| text(g, "groupId"))
                .collect();
            let mut ipv6 = Vec::new();
            for eni in repeated(i.get("networkInterfaceSet"), "item") {
                for g in repeated(eni.get("groupSet"), "item") {
                    let gid = text(g, "groupId");
                    if !groups.contains(&gid) {
                        groups.push(gid);
                    }
                }
                for a in repeated(eni.get("ipv6AddressesSet"), "item") {
                    let addr = text(a, "ipv6Address");
                    if !addr.is_empty() {
                        ipv6.push(addr);
                    }
                }
            }
            let name = repeated(i.get("tagSet"), "item")
                .into_iter()
                .find(|t| t.get("key").and_then(|k| k.as_str()) == Some("Name"))
                .map(|t| text(t, "value"));
            out.push(Instance {
                arn: format!("arn:aws:ec2:{region}:{account}:instance/{id}"),
                id,
                state: i
                    .pointer("/instanceState/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                name,
                public_ip: i
                    .get("ipAddress")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                ipv6_addresses: ipv6,
                security_groups: groups,
                instance_profile_arn: i
                    .pointer("/iamInstanceProfile/arn")
                    .and_then(|v| v.as_str())
                    .map(String::from),
            });
        }
    }
}

fn port(v: Option<&Value>) -> Option<i64> {
    v.and_then(|x| x.as_str()).and_then(|s| s.parse().ok())
}

fn read_security_groups(doc: &Value, out: &mut Vec<SecurityGroup>) {
    for g in repeated(doc.get("securityGroupInfo"), "item") {
        out.push(SecurityGroup {
            id: text(g, "groupId"),
            name: text(g, "groupName"),
            ingress: repeated(g.get("ipPermissions"), "item")
                .into_iter()
                .map(|p| IngressRule {
                    protocol: text(p, "ipProtocol"),
                    from_port: port(p.get("fromPort")),
                    to_port: port(p.get("toPort")),
                    ipv4_ranges: repeated(p.get("ipRanges"), "item")
                        .into_iter()
                        .map(|r| text(r, "cidrIp"))
                        .collect(),
                    ipv6_ranges: repeated(p.get("ipv6Ranges"), "item")
                        .into_iter()
                        .map(|r| text(r, "cidrIpv6"))
                        .collect(),
                })
                .collect(),
        });
    }
}

fn ec2_next_token(doc: &Value) -> Option<String> {
    doc.get("nextToken")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

// ───────────────────────── S3 ─────────────────────────

/// `GetBucketLocation`: an empty constraint is us-east-1, `EU` is eu-west-1.
fn bucket_region(doc: &Value) -> String {
    let raw = match doc {
        Value::String(s) => s.as_str(),
        other => other
            .get("LocationConstraint")
            .and_then(|v| v.as_str())
            .unwrap_or_default(),
    };
    match raw.trim() {
        "" => "us-east-1".to_string(),
        "EU" => "eu-west-1".to_string(),
        r => r.to_string(),
    }
}

fn read_acl(doc: &Value) -> Vec<AclGrant> {
    repeated(doc.get("AccessControlList"), "Grant")
        .into_iter()
        .map(|g| AclGrant {
            grantee_uri: g
                .pointer("/Grantee/URI")
                .and_then(|v| v.as_str())
                .map(String::from),
            permission: text(g, "Permission"),
        })
        .collect()
}

fn read_public_access_block(doc: &Value) -> PublicAccessBlock {
    let flag = |k: &str| doc.get(k).and_then(as_bool).unwrap_or(false);
    PublicAccessBlock {
        block_public_acls: flag("BlockPublicAcls"),
        ignore_public_acls: flag("IgnorePublicAcls"),
        block_public_policy: flag("BlockPublicPolicy"),
        restrict_public_buckets: flag("RestrictPublicBuckets"),
    }
}

fn xml(text: &str, what: &str) -> Result<Value, ProviderError> {
    parse_xml(text).ok_or_else(|| ProviderError::Api(format!("{what}: unparseable XML response")))
}

impl AwsProvider {
    /// The same provider, pointed at another region (S3 buckets answer in
    /// their own region only).
    fn in_region(&self, region: &str) -> AwsProvider {
        AwsProvider {
            region: region.to_string(),
            concurrency: self.concurrency,
            endpoints: self.endpoints.clone(),
            cloud_control: Default::default(),
            memo: Default::default(),
        }
    }

    async fn account_id(&self) -> Result<String, ProviderError> {
        let doc = self
            .query_call(&STS, "2011-06-15", "GetCallerIdentity", &[])
            .await?;
        doc.pointer("/GetCallerIdentityResult/Account")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .ok_or_else(|| ProviderError::Api("GetCallerIdentity: no Account".into()))
    }

    async fn read_iam(&self, inv: &mut Inventory) -> Result<(), ProviderError> {
        let mut marker: Option<String> = None;
        loop {
            let mut params = vec![("MaxItems", "1000".to_string())];
            if let Some(m) = &marker {
                params.push(("Marker", m.clone()));
            }
            let doc = self
                .query_call(
                    &IAM,
                    "2010-05-08",
                    "GetAccountAuthorizationDetails",
                    &params,
                )
                .await?;
            let page = doc
                .get("GetAccountAuthorizationDetailsResult")
                .ok_or_else(|| {
                    ProviderError::Api("GetAccountAuthorizationDetails: no result".into())
                })?;
            read_authorization_page(page, inv);
            marker = next_marker(page);
            if marker.is_none() {
                return Ok(());
            }
        }
    }

    async fn read_ec2(&self, inv: &mut Inventory) -> Result<(), ProviderError> {
        let mut token: Option<String> = None;
        loop {
            let mut params = vec![("MaxResults", "1000".to_string())];
            if let Some(t) = &token {
                params.push(("NextToken", t.clone()));
            }
            let doc = self
                .query_call(&EC2, "2016-11-15", "DescribeInstances", &params)
                .await?;
            read_instances(&doc, &self.region, &inv.account_id, &mut inv.instances);
            token = ec2_next_token(&doc);
            if token.is_none() {
                break;
            }
        }
        loop {
            let mut params = vec![("MaxResults", "1000".to_string())];
            if let Some(t) = &token {
                params.push(("NextToken", t.clone()));
            }
            let doc = self
                .query_call(&EC2, "2016-11-15", "DescribeSecurityGroups", &params)
                .await?;
            read_security_groups(&doc, &mut inv.security_groups);
            token = ec2_next_token(&doc);
            if token.is_none() {
                return Ok(());
            }
        }
    }

    async fn read_lambda(&self, inv: &mut Inventory) -> Result<(), ProviderError> {
        let mut marker: Option<String> = None;
        let mut functions = Vec::new();
        loop {
            let mut query = vec![("MaxItems".to_string(), "50".to_string())];
            if let Some(m) = &marker {
                query.push(("Marker".to_string(), m.clone()));
            }
            let raw = self
                .rest_call(&LAMBDA, "GET", "/2015-03-31/functions/", &query)
                .await?;
            let doc: Value = serde_json::from_str(&raw)
                .map_err(|e| ProviderError::Api(format!("ListFunctions: invalid JSON: {e}")))?;
            for f in doc
                .get("Functions")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                functions.push(Function {
                    name: text(f, "FunctionName"),
                    arn: text(f, "FunctionArn"),
                    role_arn: text(f, "Role"),
                    url_auth_type: None,
                    url: None,
                });
            }
            marker = doc
                .get("NextMarker")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from);
            if marker.is_none() {
                break;
            }
        }
        let concurrency = self.concurrency;
        inv.functions = stream::iter(functions)
            .map(|mut f| async move {
                let path = format!(
                    "/2021-10-31/functions/{}/url",
                    crate::aws_sigv4::encode_uri_path(&f.name)
                );
                match self.rest_call(&LAMBDA, "GET", &path, &[]).await {
                    Ok(raw) => {
                        let doc: Value = serde_json::from_str(&raw).map_err(|e| {
                            ProviderError::Api(format!("GetFunctionUrlConfig: invalid JSON: {e}"))
                        })?;
                        f.url_auth_type = doc
                            .get("AuthType")
                            .and_then(|v| v.as_str())
                            .map(String::from);
                        f.url = doc
                            .get("FunctionUrl")
                            .and_then(|v| v.as_str())
                            .map(String::from);
                    }
                    // No function URL: documented as ResourceNotFoundException.
                    Err(e) if is_not_found(&e) => {}
                    Err(e) => return Err(e),
                }
                Ok::<_, ProviderError>(f)
            })
            .buffer_unordered(concurrency)
            .try_collect()
            .await?;
        inv.functions.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(())
    }

    /// One S3 sub-resource of a bucket (`?policy`, `?acl`...), or `None` when
    /// AWS answers with `absent` (the documented "not configured" code).
    async fn bucket_sub(
        &self,
        bucket: &str,
        sub: &str,
        absent: Option<&str>,
    ) -> Result<Option<String>, ProviderError> {
        let path = format!("/{}", crate::aws_sigv4::encode_uri_path(bucket));
        match self
            .rest_call(&S3, "GET", &path, &[(sub.to_string(), String::new())])
            .await
        {
            Ok(t) => Ok(Some(t)),
            Err(e) if absent.is_some_and(|code| is_code(&e, code)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn read_bucket(&self, name: String) -> Result<Bucket, ProviderError> {
        let location = self
            .bucket_sub(&name, "location", None)
            .await?
            .unwrap_or_default();
        let region = bucket_region(&xml(&location, "GetBucketLocation")?);
        let here = self.in_region(&region);
        let policy = match here
            .bucket_sub(&name, "policy", Some("NoSuchBucketPolicy"))
            .await?
        {
            Some(t) => Some(serde_json::from_str::<Value>(&t).map_err(|e| {
                ProviderError::Api(format!("GetBucketPolicy {name}: invalid JSON: {e}"))
            })?),
            None => None,
        };
        let acl = here
            .bucket_sub(&name, "acl", None)
            .await?
            .unwrap_or_default();
        let acl_grants = read_acl(&xml(&acl, "GetBucketAcl")?);
        let public_access_block = match here
            .bucket_sub(
                &name,
                "publicAccessBlock",
                Some("NoSuchPublicAccessBlockConfiguration"),
            )
            .await?
        {
            Some(t) => Some(read_public_access_block(&xml(&t, "GetPublicAccessBlock")?)),
            None => None,
        };
        Ok(Bucket {
            name,
            region,
            policy,
            acl_grants,
            public_access_block,
        })
    }

    async fn read_s3(&self, inv: &mut Inventory) -> Result<(), ProviderError> {
        let raw = self.rest_call(&S3, "GET", "/", &[]).await?;
        let doc = xml(&raw, "ListBuckets")?;
        let names: Vec<String> = repeated(doc.get("Buckets"), "Bucket")
            .into_iter()
            .map(|b| text(b, "Name"))
            .filter(|n| !n.is_empty())
            .collect();
        let concurrency = self.concurrency;
        let mut buckets: Vec<Bucket> = stream::iter(names)
            .map(|n| self.read_bucket(n))
            .buffer_unordered(concurrency)
            .try_collect()
            .await?;
        buckets.sort_by(|a, b| a.name.cmp(&b.name));
        inv.buckets = buckets;

        // The account-level block lives on S3 Control, addressed by account.
        // Service needs 'static strings; this runs once per scan.
        let host: &'static str = Box::leak(
            format!(
                "{}.s3-control.{}.amazonaws.com",
                inv.account_id, self.region
            )
            .into_boxed_str(),
        );
        let region: &'static str = Box::leak(self.region.clone().into_boxed_str());
        let s3_control = Service {
            env_id: "S3_CONTROL",
            signing_name: "s3",
            host: Host::Global {
                host,
                signing_region: region,
            },
        };
        let mut headers = std::collections::BTreeMap::new();
        headers.insert("x-amz-account-id".to_string(), inv.account_id.clone());
        headers.insert(
            "x-amz-content-sha256".to_string(),
            crate::aws_sigv4::EMPTY_PAYLOAD_SHA256.to_string(),
        );
        inv.account_public_access_block = match self
            .signed_call(
                &s3_control,
                "GET",
                "/v20180820/configuration/publicAccessBlock",
                &[],
                headers,
                Vec::new(),
                "S3_CONTROL GetPublicAccessBlock",
            )
            .await
        {
            Ok(t) => {
                let doc = xml(&t, "GetPublicAccessBlock")?;
                // The REST answer wraps the flags in
                // PublicAccessBlockConfiguration; the root is already that.
                let inner = doc.get("PublicAccessBlockConfiguration").unwrap_or(&doc);
                Some(read_public_access_block(inner))
            }
            Err(e) if is_code(&e, "NoSuchPublicAccessBlockConfiguration") => None,
            Err(e) => return Err(e),
        };
        Ok(())
    }

    async fn read_secrets_and_keys(&self, inv: &mut Inventory) -> Result<(), ProviderError> {
        let mut token: Option<String> = None;
        loop {
            let mut body = json!({ "MaxResults": 100 });
            if let Some(t) = &token {
                body["NextToken"] = json!(t);
            }
            let doc = self
                .json_call(&SECRETS_MANAGER, "1.1", "secretsmanager.ListSecrets", &body)
                .await?;
            for s in doc
                .get("SecretList")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                inv.secrets.push(DataResource {
                    name: text(s, "Name"),
                    arn: text(s, "ARN"),
                });
            }
            token = doc
                .get("NextToken")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from);
            if token.is_none() {
                break;
            }
        }
        let mut marker: Option<String> = None;
        loop {
            let mut body = json!({ "Limit": 1000 });
            if let Some(m) = &marker {
                body["Marker"] = json!(m);
            }
            let doc = self
                .json_call(&KMS, "1.1", "TrentService.ListKeys", &body)
                .await?;
            for k in doc
                .get("Keys")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                inv.kms_keys.push(DataResource {
                    name: text(k, "KeyId"),
                    arn: text(k, "KeyArn"),
                });
            }
            let truncated = doc.get("Truncated").and_then(|v| v.as_bool()) == Some(true);
            marker = doc
                .get("NextMarker")
                .and_then(|v| v.as_str())
                .filter(|s| truncated && !s.is_empty())
                .map(String::from);
            if marker.is_none() {
                return Ok(());
            }
        }
    }

    /// Everything the attack path analysis reads, for this account and the
    /// scan region.
    pub async fn attack_path_inventory(&self) -> Result<Inventory, ProviderError> {
        let mut inv = Inventory {
            account_id: self.account_id().await?,
            region: self.region.clone(),
            ..Default::default()
        };
        self.read_iam(&mut inv).await?;
        self.read_ec2(&mut inv).await?;
        self.read_lambda(&mut inv).await?;
        self.read_s3(&mut inv).await?;
        self.read_secrets_and_keys(&mut inv).await?;
        Ok(inv)
    }

    /// The analysis of [`Self::attack_path_inventory`].
    pub async fn attack_paths(&self) -> Result<kxn_paths::Report, ProviderError> {
        Ok(kxn_paths::analyze(&self.attack_path_inventory().await?))
    }

    async fn gather_attack_paths(&self) -> Result<Vec<Value>, ProviderError> {
        let report = self.attack_paths().await?;
        for gap in &report.gaps {
            tracing::warn!(gap = %gap, "AWS attack paths: not fully read");
        }
        Ok(kxn_paths::rule_resources(&report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trimmed from the example response of GetAccountAuthorizationDetails,
    /// https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html
    /// (documents percent-encoded as IAM sends them).
    const AUTH_DETAILS: &str = r#"<GetAccountAuthorizationDetailsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <GetAccountAuthorizationDetailsResult>
    <IsTruncated>false</IsTruncated>
    <UserDetailList>
      <member>
        <GroupList><member>Admins</member></GroupList>
        <AttachedManagedPolicies/>
        <UserId>AIDACKCEVSQ6C2EXAMPLE</UserId>
        <Path>/</Path>
        <UserName>Alice</UserName>
        <Arn>arn:aws:iam::123456789012:user/Alice</Arn>
        <CreateDate>2013-10-14T18:32:24Z</CreateDate>
      </member>
      <member>
        <GroupList><member>Dev</member></GroupList>
        <AttachedManagedPolicies/>
        <UserPolicyList>
          <member>
            <PolicyName>DenyBillingAndIAMPolicy</PolicyName>
            <PolicyDocument>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%7B%22Effect%22%3A%22Deny%22%2C%22Action%22%3A%5B%22aws-portal%3A*%22%2C%22iam%3A*%22%5D%2C%22Resource%22%3A%22*%22%7D%7D</PolicyDocument>
          </member>
        </UserPolicyList>
        <UserName>Bob</UserName>
        <Arn>arn:aws:iam::123456789012:user/Bob</Arn>
        <PermissionsBoundary>
          <PermissionsBoundaryType>Policy</PermissionsBoundaryType>
          <PermissionsBoundaryArn>arn:aws:iam::123456789012:policy/Boundary</PermissionsBoundaryArn>
        </PermissionsBoundary>
      </member>
    </UserDetailList>
    <GroupDetailList>
      <member>
        <GroupId>AIDACKCEVSQ6C7EXAMPLE</GroupId>
        <AttachedManagedPolicies>
          <member>
            <PolicyName>AdministratorAccess</PolicyName>
            <PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn>
          </member>
        </AttachedManagedPolicies>
        <GroupName>Admins</GroupName>
        <Path>/</Path>
        <Arn>arn:aws:iam::123456789012:group/Admins</Arn>
        <GroupPolicyList/>
      </member>
    </GroupDetailList>
    <RoleDetailList>
      <member>
        <RolePolicyList/>
        <AttachedManagedPolicies>
          <member>
            <PolicyName>AmazonS3FullAccess</PolicyName>
            <PolicyArn>arn:aws:iam::aws:policy/AmazonS3FullAccess</PolicyArn>
          </member>
        </AttachedManagedPolicies>
        <InstanceProfileList>
          <member>
            <InstanceProfileId>AIPACKCEVSQ6C2EXAMPLE</InstanceProfileId>
            <Roles>
              <member>
                <RoleName>EC2role</RoleName>
                <Arn>arn:aws:iam::123456789012:role/EC2role</Arn>
              </member>
            </Roles>
            <InstanceProfileName>EC2role</InstanceProfileName>
            <Path>/</Path>
            <Arn>arn:aws:iam::123456789012:instance-profile/EC2role</Arn>
          </member>
        </InstanceProfileList>
        <RoleName>EC2role</RoleName>
        <Path>/</Path>
        <Arn>arn:aws:iam::123456789012:role/EC2role</Arn>
        <AssumeRolePolicyDocument>%7B%22Version%22%3A%222008-10-17%22%2C%22Statement%22%3A%5B%7B%22Sid%22%3A%22%22%2C%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22Service%22%3A%22ec2.amazonaws.com%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D</AssumeRolePolicyDocument>
      </member>
    </RoleDetailList>
    <Policies>
      <member>
        <PolicyName>create-update-delete-set-managed-policies</PolicyName>
        <DefaultVersionId>v1</DefaultVersionId>
        <Arn>arn:aws:iam::123456789012:policy/create-update-delete-set-managed-policies</Arn>
        <PolicyVersionList>
          <member>
            <Document>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%5B%22iam%3ACreatePolicy%22%2C%22iam%3ACreatePolicyVersion%22%5D%2C%22Resource%22%3A%22*%22%7D%7D</Document>
            <IsDefaultVersion>true</IsDefaultVersion>
            <VersionId>v1</VersionId>
          </member>
          <member>
            <Document>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22*%22%2C%22Resource%22%3A%22*%22%7D%7D</Document>
            <IsDefaultVersion>false</IsDefaultVersion>
            <VersionId>v0</VersionId>
          </member>
        </PolicyVersionList>
      </member>
    </Policies>
  </GetAccountAuthorizationDetailsResult>
</GetAccountAuthorizationDetailsResponse>"#;

    #[test]
    fn reads_the_authorization_details_example() {
        let doc = parse_xml(AUTH_DETAILS).unwrap();
        let mut inv = Inventory::default();
        read_authorization_page(&doc["GetAccountAuthorizationDetailsResult"], &mut inv);

        assert_eq!(inv.users.len(), 2);
        assert_eq!(inv.users[0].name, "Alice");
        assert_eq!(inv.users[0].groups, ["Admins"]);
        assert!(inv.users[0].inline_policies.is_empty());
        let bob = &inv.users[1];
        assert_eq!(
            bob.inline_policies[0].document["Statement"]["Effect"],
            json!("Deny")
        );
        assert_eq!(
            bob.permissions_boundary.as_deref(),
            Some("arn:aws:iam::123456789012:policy/Boundary")
        );

        assert_eq!(
            inv.groups[0].attached_policies,
            ["arn:aws:iam::aws:policy/AdministratorAccess"]
        );
        let role = &inv.roles[0];
        assert_eq!(
            role.trust_policy["Statement"][0]["Principal"]["Service"],
            json!("ec2.amazonaws.com")
        );
        assert_eq!(
            role.instance_profiles,
            ["arn:aws:iam::123456789012:instance-profile/EC2role"]
        );
        let p = &inv.managed_policies[0];
        assert_eq!(p.versions.len(), 2);
        assert_eq!(p.default_version().unwrap().version_id, "v1");
        assert_eq!(p.versions[1].document["Statement"]["Action"], json!("*"));

        // Fed to the analysis: Alice is admin through Admins, nobody escalates
        // (no one has the policy attached).
        inv.account_id = "123456789012".into();
        let report = kxn_paths::analyze(&inv);
        assert!(report
            .edges
            .iter()
            .any(|e| e.from.ends_with("user/Alice")
                && e.kind == kxn_paths::EdgeKind::AdminEquivalent));
    }

    /// Seen on Moto: every profile of the account under every role. Only the
    /// profiles whose `Roles` name the role are its own.
    #[test]
    fn a_role_keeps_only_the_instance_profiles_that_hold_it() {
        let doc = parse_xml(
            r#"<R><member>
  <Arn>arn:aws:iam::1:role/a</Arn>
  <InstanceProfileList>
    <member><Roles><member><Arn>arn:aws:iam::1:role/a</Arn></member></Roles>
      <Arn>arn:aws:iam::1:instance-profile/a</Arn></member>
    <member><Roles><member><Arn>arn:aws:iam::1:role/b</Arn></member></Roles>
      <Arn>arn:aws:iam::1:instance-profile/b</Arn></member>
  </InstanceProfileList>
</member></R>"#,
        )
        .unwrap();
        let role = members(Some(&doc))[0];
        assert_eq!(
            role_instance_profiles(role),
            ["arn:aws:iam::1:instance-profile/a"]
        );
    }

    #[test]
    fn plain_json_documents_are_read_as_is() {
        let v = json!(r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#);
        assert_eq!(
            policy_document(Some(&v))["Statement"][0]["Action"],
            json!("s3:*")
        );
        assert_eq!(policy_document(None), Value::Null);
    }

    /// Shape of the DescribeInstances example,
    /// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html
    #[test]
    fn reads_instances_and_security_groups() {
        let doc = parse_xml(
            r#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <requestId>8f7724cf-496f-496e-8fe3-example</requestId>
  <reservationSet><item>
    <reservationId>r-1234567890abcdef0</reservationId>
    <instancesSet><item>
      <instanceId>i-1234567890abcdef0</instanceId>
      <instanceState><code>16</code><name>running</name></instanceState>
      <ipAddress>54.194.252.215</ipAddress>
      <groupSet><item><groupId>sg-e4076980</groupId><groupName>SecurityGroup1</groupName></item></groupSet>
      <iamInstanceProfile><arn>arn:aws:iam::123456789012:instance-profile/web</arn><id>AIPA</id></iamInstanceProfile>
      <tagSet><item><key>Name</key><value>web-1</value></item></tagSet>
      <networkInterfaceSet><item>
        <groupSet><item><groupId>sg-extra</groupId></item></groupSet>
        <ipv6AddressesSet><item><ipv6Address>2001:db8:1234:1a00::123</ipv6Address></item></ipv6AddressesSet>
      </item></networkInterfaceSet>
    </item></instancesSet>
  </item></reservationSet>
</DescribeInstancesResponse>"#,
        )
        .unwrap();
        let mut out = Vec::new();
        read_instances(&doc, "eu-west-1", "123456789012", &mut out);
        assert_eq!(out.len(), 1);
        let i = &out[0];
        assert_eq!(i.state, "running");
        assert_eq!(i.public_ip.as_deref(), Some("54.194.252.215"));
        assert_eq!(i.security_groups, ["sg-e4076980", "sg-extra"]);
        assert_eq!(i.ipv6_addresses, ["2001:db8:1234:1a00::123"]);
        assert_eq!(i.name.as_deref(), Some("web-1"));
        assert_eq!(
            i.arn,
            "arn:aws:ec2:eu-west-1:123456789012:instance/i-1234567890abcdef0"
        );

        // DescribeSecurityGroups example,
        // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSecurityGroups.html
        let doc = parse_xml(
            r#"<DescribeSecurityGroupsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <securityGroupInfo><item>
    <groupId>sg-1a2b3c4d</groupId><groupName>WebServers</groupName>
    <ipPermissions>
      <item><ipProtocol>tcp</ipProtocol><fromPort>80</fromPort><toPort>80</toPort>
        <ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>
      <item><ipProtocol>-1</ipProtocol>
        <ipv6Ranges><item><cidrIpv6>::/0</cidrIpv6></item></ipv6Ranges></item>
    </ipPermissions>
  </item></securityGroupInfo>
</DescribeSecurityGroupsResponse>"#,
        )
        .unwrap();
        let mut sgs = Vec::new();
        read_security_groups(&doc, &mut sgs);
        assert_eq!(sgs[0].ingress.len(), 2);
        assert_eq!(sgs[0].ingress[0].describe(), "tcp/80");
        assert_eq!(sgs[0].ingress[0].ipv4_ranges, ["0.0.0.0/0"]);
        assert_eq!(sgs[0].ingress[1].describe(), "all traffic");
        assert_eq!(sgs[0].ingress[1].ipv6_ranges, ["::/0"]);
    }

    /// GetBucketLocation, GetBucketAcl and GetPublicAccessBlock examples from
    /// the Amazon S3 API reference.
    #[test]
    fn reads_bucket_location_acl_and_block() {
        let us_east_1 =
            parse_xml(r#"<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>"#)
                .unwrap();
        assert_eq!(bucket_region(&us_east_1), "us-east-1");
        let eu = parse_xml(
            r#"<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">EU</LocationConstraint>"#,
        )
        .unwrap();
        assert_eq!(bucket_region(&eu), "eu-west-1");
        let other = parse_xml(r#"<LocationConstraint>eu-west-3</LocationConstraint>"#).unwrap();
        assert_eq!(bucket_region(&other), "eu-west-3");

        let acl = parse_xml(
            r#"<AccessControlPolicy>
  <Owner><ID>75aa57f09aa0c8caeab4f8c24e99d10f8e7faeebf76c078efc7c6caea54ba06a</ID></Owner>
  <AccessControlList>
    <Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser">
      <ID>75aa57f09aa0c8caeab4f8c24e99d10f8e7faeebf76c078efc7c6caea54ba06a</ID></Grantee>
      <Permission>FULL_CONTROL</Permission></Grant>
    <Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group">
      <URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>
      <Permission>READ</Permission></Grant>
  </AccessControlList>
</AccessControlPolicy>"#,
        )
        .unwrap();
        let grants = read_acl(&acl);
        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0].grantee_uri, None);
        assert_eq!(
            grants[1].grantee_uri.as_deref(),
            Some("http://acs.amazonaws.com/groups/global/AllUsers")
        );

        let pab = parse_xml(
            r#"<PublicAccessBlockConfiguration>
  <BlockPublicAcls>TRUE</BlockPublicAcls><IgnorePublicAcls>FALSE</IgnorePublicAcls>
  <BlockPublicPolicy>FALSE</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets>
</PublicAccessBlockConfiguration>"#,
        )
        .unwrap();
        let b = read_public_access_block(&pab);
        assert!(b.block_public_acls && b.restrict_public_buckets);
        assert!(!b.ignore_public_acls && !b.block_public_policy);
    }

    #[test]
    fn not_configured_errors_are_recognised_and_others_are_not() {
        let e = ProviderError::Api(
            "S3 GET /b (404 Not Found) NoSuchBucketPolicy: <Error>...</Error>".into(),
        );
        assert!(is_code(&e, "NoSuchBucketPolicy"));
        assert!(!is_code(&e, "NoSuchPublicAccessBlockConfiguration"));
        assert!(is_not_found(&e));
        let denied = ProviderError::Auth("S3 (403 Forbidden) AccessDenied: ...".into());
        assert!(!is_code(&denied, "NoSuchBucketPolicy"));
        assert!(!is_not_found(&denied));
    }

    #[test]
    fn attack_path_is_registered() {
        assert!(super::super::RESOURCE_TYPES.contains(&"attack_path"));
    }
}
