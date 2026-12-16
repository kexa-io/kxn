//! AWS Organizations: whether the account belongs to an organization, and —
//! from the management account or a delegated administrator — which
//! organization policies (SCPs, tag, AI opt-out and backup policies) are
//! enabled and attached.

use super::policy::{policy_document, statement_covers_action, statements};
use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_organizations_organization", |p, _| {
        Box::pin(p.gather_organization())
    }),
    AwsObject::native("aws_organizations_policies", |p, _| {
        Box::pin(p.gather_organization_policies())
    }),
];

/// Organizations has a single endpoint in the `aws` partition.
const ORGANIZATIONS: Service = Service {
    env_id: "ORGANIZATIONS",
    signing_name: "organizations",
    host: Host::Global {
        host: "organizations.us-east-1.amazonaws.com",
        signing_region: "us-east-1",
    },
};

const NOT_IN_USE: &str = "AWSOrganizationsNotInUseException";

fn not_in_use(e: &ProviderError) -> bool {
    matches!(e, ProviderError::Api(m) if m.contains(NOT_IN_USE))
}

fn organization_object(org: Option<&Value>, own_account: &str) -> Value {
    match org {
        None => json!({
            "member_of_organization": false,
            "all_features_enabled": false,
            "is_management_account": false,
        }),
        Some(o) => json!({
            "member_of_organization": true,
            "organization_id": o.get("Id").cloned().unwrap_or(Value::Null),
            "all_features_enabled": o.get("FeatureSet").and_then(|v| v.as_str()) == Some("ALL"),
            "is_management_account":
                o.get("MasterAccountId").and_then(|v| v.as_str()) == Some(own_account),
        }),
    }
}

/// A policy type is enabled when the root lists it with status `ENABLED`.
fn root_enables(root: &Value, policy_type: &str) -> bool {
    root.get("PolicyTypes")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .any(|t| {
            t.get("Type").and_then(|v| v.as_str()) == Some(policy_type)
                && t.get("Status").and_then(|v| v.as_str()) == Some("ENABLED")
        })
}

/// An SCP that denies outside a list of regions: a `Deny` conditioned on
/// `aws:RequestedRegion`.
fn scp_restricts_regions(doc: &Value) -> bool {
    statements(doc).iter().any(|s| {
        s.get("Effect").and_then(|v| v.as_str()) == Some("Deny")
            && match s.get("Condition") {
                Some(Value::Object(ops)) => ops.values().any(|keys| {
                    keys.as_object().is_some_and(|m| {
                        m.keys()
                            .any(|k| k.eq_ignore_ascii_case("aws:RequestedRegion"))
                    })
                }),
                _ => false,
            }
    })
}

/// An SCP that denies `organizations:LeaveOrganization` without condition.
fn scp_denies_leaving(doc: &Value) -> bool {
    statements(doc).iter().any(|s| {
        s.get("Effect").and_then(|v| v.as_str()) == Some("Deny")
            && s.get("Condition").is_none()
            && statement_covers_action(s, "organizations:LeaveOrganization")
    })
}

/// Attached custom SCP documents and the per-type counts → the
/// `aws_organizations_policies` object.
fn policies_object(root: &Value, attached: &HashMap<&str, Vec<Value>>) -> Value {
    let scps = attached
        .get("SERVICE_CONTROL_POLICY")
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let count = |t: &str| attached.get(t).map(Vec::len).unwrap_or(0);
    json!({
        "scp_enabled": root_enables(root, "SERVICE_CONTROL_POLICY"),
        "tag_policies_enabled": root_enables(root, "TAG_POLICY"),
        "ai_opt_out_policies_enabled": root_enables(root, "AISERVICES_OPT_OUT_POLICY"),
        "backup_policies_enabled": root_enables(root, "BACKUP_POLICY"),
        "attached_scps_count": count("SERVICE_CONTROL_POLICY"),
        "attached_tag_policies_count": count("TAG_POLICY"),
        "attached_ai_opt_out_policies_count": count("AISERVICES_OPT_OUT_POLICY"),
        "attached_backup_policies_count": count("BACKUP_POLICY"),
        "region_restriction_scp_attached": scps.iter().any(scp_restricts_regions),
        "leave_organization_denied": scps.iter().any(scp_denies_leaving),
    })
}

impl AwsProvider {
    async fn orgs(&self, operation: &str, body: Value) -> Result<Value, ProviderError> {
        self.json_call(
            &ORGANIZATIONS,
            "1.1",
            &format!("AWSOrganizationsV20161128.{operation}"),
            &body,
        )
        .await
    }

    async fn orgs_pages(
        &self,
        operation: &str,
        base: Value,
        key: &str,
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut body = base.clone();
            if let Some(t) = &token {
                body["NextToken"] = json!(t);
            }
            let page = self.orgs(operation, body).await?;
            out.extend(
                page.get(key)
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default(),
            );
            token = page
                .get("NextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    async fn gather_organization(&self) -> Result<Vec<Value>, ProviderError> {
        let own = self.account_id().await?;
        match self.orgs("DescribeOrganization", json!({})).await {
            Ok(d) => Ok(vec![organization_object(d.get("Organization"), &own)]),
            // Organizations' answer for an account that belongs to none.
            Err(e) if not_in_use(&e) => Ok(vec![organization_object(None, &own)]),
            Err(e) => Err(e),
        }
    }

    /// Readable from the management account or a delegated administrator; a
    /// member account gets AccessDenied, and the object is then not collected.
    async fn gather_organization_policies(&self) -> Result<Vec<Value>, ProviderError> {
        let roots = match self.orgs_pages("ListRoots", json!({}), "Roots").await {
            Ok(r) => r,
            // Not in an organization: there are no organization policies to
            // describe, and `aws_organizations_organization` says why.
            Err(e) if not_in_use(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let root = roots
            .first()
            .ok_or_else(|| ProviderError::Api("Organizations ListRoots: no root".into()))?;
        let mut attached: HashMap<&str, Vec<Value>> = HashMap::new();
        for policy_type in [
            "SERVICE_CONTROL_POLICY",
            "TAG_POLICY",
            "AISERVICES_OPT_OUT_POLICY",
            "BACKUP_POLICY",
        ] {
            if !root_enables(root, policy_type) {
                continue;
            }
            let policies = self
                .orgs_pages("ListPolicies", json!({ "Filter": policy_type }), "Policies")
                .await?;
            for p in policies {
                // `FullAWSAccess` is attached everywhere by default and
                // restricts nothing.
                if p.get("AwsManaged").and_then(as_bool).unwrap_or(false) {
                    continue;
                }
                let Some(id) = p.get("Id").and_then(|v| v.as_str()) else {
                    continue;
                };
                let targets = self
                    .orgs_pages("ListTargetsForPolicy", json!({ "PolicyId": id }), "Targets")
                    .await?;
                if targets.is_empty() {
                    continue;
                }
                let described = self
                    .orgs("DescribePolicy", json!({ "PolicyId": id }))
                    .await?;
                let doc = described
                    .pointer("/Policy/Content")
                    .and_then(policy_document)
                    .unwrap_or(Value::Null);
                attached.entry(policy_type).or_default().push(doc);
            }
        }
        Ok(vec![policies_object(root, &attached)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DescribeOrganization example of the Organizations API reference
    /// (https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeOrganization.html).
    #[test]
    fn reads_the_organization() {
        let org = json!({
            "Arn": "arn:aws:organizations::111111111111:organization/o-exampleorgid",
            "FeatureSet": "ALL",
            "Id": "o-exampleorgid",
            "MasterAccountArn": "arn:aws:organizations::111111111111:account/o-exampleorgid/111111111111",
            "MasterAccountEmail": "bill@example.com",
            "MasterAccountId": "111111111111"
        });
        let o = organization_object(Some(&org), "111111111111");
        assert_eq!(o["member_of_organization"], json!(true));
        assert_eq!(o["all_features_enabled"], json!(true));
        assert_eq!(o["is_management_account"], json!(true));
        let member = organization_object(Some(&org), "222222222222");
        assert_eq!(member["is_management_account"], json!(false));
        assert_eq!(
            organization_object(None, "1")["member_of_organization"],
            json!(false)
        );
        assert!(not_in_use(&ProviderError::Api(
            "x (400) AWSOrganizationsNotInUseException: {}".into()
        )));
    }

    /// The region-restriction and leave-organization SCP examples of the
    /// Organizations user guide.
    #[test]
    fn reads_attached_scps() {
        let root = json!({ "Id": "r-examplerootid111", "PolicyTypes": [
            { "Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED" },
            { "Type": "TAG_POLICY", "Status": "PENDING_ENABLE" }
        ]});
        let regions = json!({ "Version": "2012-10-17", "Statement": [{
            "Sid": "DenyAllOutsideEU", "Effect": "Deny",
            "NotAction": ["iam:*", "organizations:*", "sts:*"], "Resource": "*",
            "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["eu-central-1", "eu-west-1"] } }
        }]});
        let leave = json!({ "Version": "2012-10-17", "Statement": [{
            "Effect": "Deny", "Action": ["organizations:LeaveOrganization"], "Resource": "*"
        }]});
        let mut attached = HashMap::new();
        attached.insert("SERVICE_CONTROL_POLICY", vec![regions, leave]);
        let o = policies_object(&root, &attached);
        assert_eq!(o["scp_enabled"], json!(true));
        assert_eq!(o["tag_policies_enabled"], json!(false));
        assert_eq!(o["attached_scps_count"], json!(2));
        assert_eq!(o["region_restriction_scp_attached"], json!(true));
        assert_eq!(o["leave_organization_denied"], json!(true));

        let none = policies_object(&root, &HashMap::new());
        assert_eq!(none["region_restriction_scp_attached"], json!(false));
        assert_eq!(none["leave_organization_denied"], json!(false));
    }
}
